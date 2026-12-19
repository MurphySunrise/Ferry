//! Turns a parsed profile into a running configuration: nodes, groups, rule
//! sets and the rule engine.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use async_trait::async_trait;
use ferry_common::{BoxDatagram, BoxStream, Dialer, Outbound, ProxyConfig, Target};
use regex::Regex;
use serde_json::Value;

use crate::config::{yaml_to_json, GroupConfig, Profile};
use crate::dispatcher::{Runtime, RuntimeState};
use crate::geoip::GeoIp;
use crate::proxies::{Group, GroupKind, OnFailure, PolicySource, Registry, GLOBAL};
use crate::rules::{RuleEngine, RuleSet};

pub struct LoadContext<'a> {
    /// The data directory; rule-set caches and relative paths live under it.
    pub dir: &'a Path,
    pub dialer: Dialer,
    pub geoip: Option<Arc<GeoIp>>,
    /// Saved choices for selector groups: group name -> member name.
    pub selected: &'a HashMap<String, String>,
    /// The user's own rules. They are placed before the profile's, so they
    /// win, and they are kept apart from it, so a subscription update does
    /// not lose them.
    pub extra_rules: &'a [String],
    /// The user's failure policy per group: group name -> `reject` or
    /// `direct`. It wins over the profile's `on-failure` key.
    pub on_failure: &'a HashMap<String, String>,
}

/// A remote rule set that still has to be downloaded or refreshed.
pub struct PendingSet {
    pub set: Arc<RuleSet>,
    pub url: String,
    pub cache: PathBuf,
    pub format: Option<String>,
}

pub struct Loaded {
    pub runtime: Runtime,
    pub pending_sets: Vec<PendingSet>,
    /// The rules use GEOIP but no database is loaded.
    pub wants_geoip: bool,
    pub warnings: Vec<String>,
    /// The user's own rules that do not do what they say, each with the
    /// reason: the ones that could not be understood (nothing matches them)
    /// and the ones whose policy is not usable (what they match is refused).
    pub custom_skipped: Vec<String>,
    /// Set when this runtime must not replace a working one: it could carry
    /// nothing at all. The reason is for the user.
    pub blocking: Option<String>,
}

#[cfg(feature = "full")]
fn build_node(cfg: &ProxyConfig, dialer: &Dialer) -> io::Result<Arc<dyn Outbound>> {
    ferry_proxy::build(cfg, dialer.clone())
}

#[cfg(feature = "full")]
fn builtins(dialer: &Dialer) -> (Arc<dyn Outbound>, Arc<dyn Outbound>) {
    (Arc::new(ferry_proxy::Direct::new(dialer.clone())), Arc::new(ferry_proxy::Reject::new()))
}

#[cfg(not(feature = "full"))]
fn build_node(cfg: &ProxyConfig, _dialer: &Dialer) -> io::Result<Arc<dyn Outbound>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, format!("此构建不含 {} 协议", cfg.kind)))
}

#[cfg(not(feature = "full"))]
fn builtins(dialer: &Dialer) -> (Arc<dyn Outbound>, Arc<dyn Outbound>) {
    (Arc::new(crate::builtin::Direct(dialer.clone())), Arc::new(crate::builtin::Reject))
}

/// Gives an outbound a second name (`REJECT-DROP` for `REJECT`).
struct Renamed {
    name: &'static str,
    inner: Arc<dyn Outbound>,
}

#[async_trait]
impl Outbound for Renamed {
    fn name(&self) -> &str {
        self.name
    }
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }
    fn supports_udp(&self) -> bool {
        self.inner.supports_udp()
    }
    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        self.inner.connect_tcp(target).await
    }
    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        self.inner.connect_udp().await
    }
}

/// Lists at most `limit` items and says how many more there are.
fn summarize(mut items: Vec<String>, limit: usize) -> Vec<String> {
    if items.len() > limit {
        let rest = items.len() - limit;
        items.truncate(limit);
        items.push(format!("……另有 {rest} 条同类提示"));
    }
    items
}

/// Builds the runtime for a profile.
pub fn load(profile: &Profile, ctx: &LoadContext<'_>) -> Loaded {
    build(profile, ctx, RuntimeState::Profile)
}

/// Builds the runtime for "no profile selected": DIRECT, REJECT and the
/// user's own rules, with everything else passed through directly.
pub fn passthrough(ctx: &LoadContext<'_>) -> Loaded {
    build(&Profile::default(), ctx, RuntimeState::NoProfile)
}

/// Says in the user's language why a node could not be built.
fn unusable_reason(cfg: &ProxyConfig, error: &io::Error) -> String {
    let text = error.to_string();
    let detail = text.strip_prefix(&format!("proxy {:?}: ", cfg.name)).unwrap_or(&text);
    match error.kind() {
        io::ErrorKind::Unsupported => format!("{} 协议或它的某个选项暂不支持（{detail}）", cfg.kind),
        _ => format!("节点配置有误（{detail}）"),
    }
}

fn build(profile: &Profile, ctx: &LoadContext<'_>, state: RuntimeState) -> Loaded {
    let mut warnings = profile.warnings.clone();
    let mut registry = Registry::default();

    // ---- nodes
    let (direct, reject) = builtins(&ctx.dialer);
    registry.add_node(direct);
    registry.add_node(reject.clone());
    registry.add_node(Arc::new(Renamed { name: "REJECT-DROP", inner: reject }));

    // A node that cannot be built stays known by name, as unavailable: what
    // refers to it is refused. It is never replaced by anything else.
    let mut skipped_nodes = Vec::new();
    let mut profile_nodes = Vec::new();
    let mut first_unusable: Option<String> = None;
    for cfg in &profile.proxies {
        match build_node(cfg, &ctx.dialer) {
            Ok(node) => {
                if registry.add_proxy_node(node, &cfg.server, &ctx.dialer) {
                    profile_nodes.push(cfg.name.clone());
                } else {
                    skipped_nodes.push(format!("节点 {} 重名，只保留第一个", cfg.name));
                }
            }
            Err(e) => {
                let reason = unusable_reason(cfg, &e);
                if registry.add_unavailable(&cfg.name, &reason) {
                    skipped_nodes.push(format!("节点 {} 不可用：{reason}", cfg.name));
                    first_unusable.get_or_insert(reason);
                } else {
                    skipped_nodes.push(format!("节点 {} 重名，只保留第一个", cfg.name));
                }
            }
        }
    }
    warnings.extend(summarize(skipped_nodes, 8));

    // ---- groups
    // A group of a kind that is not supported is unavailable in the same way.
    for cfg in &profile.groups {
        if GroupKind::parse(&cfg.kind).is_none() {
            let reason = format!("代理组类型 {} 暂不支持", cfg.kind);
            if registry.add_unavailable(&cfg.name, &reason) {
                warnings.push(format!("代理组 {} 不可用：{reason}；指向它的规则会拒绝连接", cfg.name));
            }
        }
    }
    // Only groups that will actually exist may be referenced by other groups.
    let mut planned: Vec<(&GroupConfig, GroupKind)> = Vec::new();
    for cfg in &profile.groups {
        let Some(kind) = GroupKind::parse(&cfg.kind) else { continue };
        if registry.declares(&cfg.name) || planned.iter().any(|(other, _)| other.name == cfg.name) {
            warnings.push(format!("代理组 {} 与已有名字重复，已跳过", cfg.name));
            continue;
        }
        planned.push((cfg, kind));
    }
    let group_names: Vec<&str> = planned.iter().map(|(cfg, _)| cfg.name.as_str()).collect();
    let mut lists: Vec<Members> = planned
        .iter()
        .map(|(cfg, _)| {
            if !cfg.providers.is_empty() {
                warnings.push(format!("代理组 {} 引用了节点集（use），当前版本不支持，这部分成员缺失", cfg.name));
            }
            group_members(cfg, &profile_nodes, &group_names, &registry, &mut warnings)
        })
        .collect();
    // Groups that refer to each other in a circle would never reach a node.
    for (at, member) in break_cycles(&group_names, &mut lists) {
        warnings.push(format!("代理组 {} 和 {member} 互相引用，已把 {member} 从 {} 的成员里去掉", group_names[at], group_names[at]));
        lists[at].unavailable.push((member, "和这个代理组互相引用".to_string()));
    }

    for ((cfg, kind), list) in planned.iter().zip(lists) {
        if list.usable.is_empty() {
            warnings.push(format!(
                "代理组 {} 没有可用成员，发往它的连接会被拒绝（失败策略可以在代理页修改）",
                cfg.name
            ));
        }
        let mut group = Group::new(&cfg.name, *kind, list.usable);
        group.unavailable = list.unavailable;
        if let Some(url) = cfg.url.as_ref().filter(|u| !u.is_empty()) {
            group.url = url.clone();
        }
        if let Some(interval) = cfg.interval {
            group.interval = interval;
        }
        if let Some(tolerance) = cfg.tolerance {
            group.tolerance = tolerance.min(u16::MAX as u64) as u16;
        }
        if *kind == GroupKind::Selector {
            // A selector starts on its first member. When that one cannot be
            // used it starts on the next that can, but not if that is DIRECT:
            // traffic the profile meant for a proxy does not slide onto a
            // direct connection because the proxy turned out unusable. The
            // group then stays on the unusable member and refuses until the
            // user chooses. DIRECT listed first is the profile's own default.
            let slid_to_direct = group.members.first().is_some_and(|first| {
                cfg.proxies.first() != Some(first)
                    && registry.node(first).is_some_and(|node| node.outbound.kind() == "Direct")
            });
            if slid_to_direct {
                if let Some(first) = cfg.proxies.first() {
                    group.hold_on_unusable(first);
                }
            }
            if let Some(saved) = ctx.selected.get(&cfg.name) {
                group.select(saved);
            }
        }
        if let Some(written) = cfg.on_failure.as_deref() {
            match OnFailure::parse(written) {
                Some(policy) => group.set_on_failure(policy, PolicySource::Profile),
                None => warnings.push(format!(
                    "代理组 {} 的 on-failure 只能是 reject 或 direct，写的是 {written}，按 reject 处理",
                    cfg.name
                )),
            }
        }
        apply_user_policy(&group, ctx);
        registry.add_group(group);
    }

    let mut global_members = registry.group_order.clone();
    global_members.extend(registry.node_order.iter().cloned());
    let global = Group::new(GLOBAL, GroupKind::Selector, global_members);
    // GLOBAL lists DIRECT among its members, but with a profile loaded it
    // must not start out there by itself: its first group, else its first
    // node, else REJECT. Going direct in global mode is the user's to choose.
    if state == RuntimeState::Profile && registry.group_order.is_empty() {
        global.select(profile_nodes.first().map(String::as_str).unwrap_or("REJECT"));
    }
    if let Some(saved) = ctx.selected.get(GLOBAL) {
        global.select(saved);
    }
    apply_user_policy(&global, ctx);
    registry.add_group(global);

    // ---- rule sets
    let mut sets = HashMap::new();
    let mut pending_sets = Vec::new();
    for (name, cfg) in &profile.rule_providers {
        let set = Arc::new(RuleSet::new(name, &cfg.behavior));
        let format = cfg.format.clone();
        if format.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("mrs")) {
            warnings.push(format!("规则集 {name} 是 mrs 二进制格式，当前版本不支持，它不会匹配任何连接"));
            sets.insert(name.clone(), set);
            continue;
        }
        match cfg.kind.to_ascii_lowercase().as_str() {
            "inline" => set.load_lines(cfg.payload.iter().map(String::as_str), ctx.geoip.as_ref()),
            "file" => match cfg.path.as_deref().map(|p| inside(ctx.dir, p)) {
                Some(Some(path)) => match std::fs::read_to_string(&path) {
                    Ok(text) => fill_set(&set, &text, format.as_deref(), ctx.geoip.as_ref(), &mut warnings),
                    Err(_) => warnings.push(format!("规则集 {name} 的本地文件读不到")),
                },
                Some(None) => warnings.push(format!(
                    "规则集 {name} 的路径指向数据目录之外，已忽略（只能用数据目录里的相对路径）"
                )),
                None => warnings.push(format!("规则集 {name} 没有写文件路径")),
            },
            "http" => match cfg.url.as_ref().filter(|u| !u.is_empty()) {
                Some(url) => {
                    let cache = set_cache_path(ctx.dir, name, url);
                    let max_age = Duration::from_secs(cfg.interval.filter(|i| *i > 0).unwrap_or(86_400));
                    let mut fresh = false;
                    if let Ok(text) = std::fs::read_to_string(&cache) {
                        fill_set(&set, &text, format.as_deref(), ctx.geoip.as_ref(), &mut warnings);
                        fresh = std::fs::metadata(&cache)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| SystemTime::now().duration_since(t).ok())
                            .is_some_and(|age| age < max_age);
                    }
                    if !fresh {
                        pending_sets.push(PendingSet { set: set.clone(), url: url.clone(), cache, format });
                    }
                }
                None => warnings.push(format!("规则集 {name} 没有下载地址")),
            },
            other => warnings.push(format!("规则集 {name} 的来源类型 {other} 不认识")),
        }
        sets.insert(name.clone(), set);
    }

    // ---- rules
    // A rule whose policy cannot be used stays in force and refuses; only a
    // line that cannot be understood is left out, and then the rules after
    // it decide (with nothing falling to direct at the end: see the router).
    let lines = ctx.extra_rules.iter().chain(profile.rules.iter());
    let (rules, report) = RuleEngine::build(lines, &sets, ctx.geoip.as_ref(), |t| registry.contains(t));
    // Problems are reported in order, the user's own first. Counting those
    // needs a second pass over just those few lines.
    let (_, own) = RuleEngine::build(ctx.extra_rules, &sets, ctx.geoip.as_ref(), |t| registry.contains(t));
    let refusal = |(line, target): &(String, String)| {
        let problem = registry.target_problem(target).unwrap_or_else(|| format!("策略 {target} 不可用"));
        format!("{line}（{problem}，命中的连接会被拒绝）")
    };
    let (own_skipped, their_skipped) = report.skipped.split_at(own.skipped.len().min(report.skipped.len()));
    let (own_refusing, their_refusing) = report.refusing.split_at(own.refusing.len().min(report.refusing.len()));
    let custom_rules = ctx.extra_rules.len() - own_skipped.len();
    let custom_skipped: Vec<String> = own_skipped.iter().cloned().chain(own_refusing.iter().map(refusal)).collect();
    if !own_skipped.is_empty() {
        warnings.push(format!("自定义规则里有 {} 条没有生效：", own_skipped.len()));
        warnings.extend(summarize(own_skipped.to_vec(), 8));
    }
    if !own_refusing.is_empty() {
        warnings.push(format!("自定义规则里有 {} 条指向用不了的策略：", own_refusing.len()));
        warnings.extend(summarize(own_refusing.iter().map(refusal).collect(), 8));
    }
    if !their_skipped.is_empty() {
        warnings.push(format!("有 {} 条规则没有生效：", their_skipped.len()));
        warnings.extend(summarize(their_skipped.to_vec(), 8));
    }
    if !their_refusing.is_empty() {
        warnings.push(format!("有 {} 条规则指向用不了的策略：", their_refusing.len()));
        warnings.extend(summarize(their_refusing.iter().map(refusal).collect(), 8));
    }
    let uses_geoip = rules.rules().iter().any(|r| &*r.kind == "GEOIP" && !r.payload.eq_ignore_ascii_case("LAN"));
    if state == RuntimeState::Profile && !rules.rules().iter().any(|r| &*r.kind == "MATCH") {
        warnings.push("配置里没有兜底的 MATCH 规则：没有任何规则匹配的连接会被拒绝".to_string());
    }

    // ---- can this configuration carry anything at all?
    // Deliberately narrow: the profile says where its nodes come from (a
    // `proxies:` list, or groups that take theirs from proxy providers), not
    // one node can be used, and no rule leads anywhere but to a refusal.
    // Such a runtime would refuse every connection, so it must not replace
    // one that works: this is what a subscription looks like after its
    // provider switched every node to a protocol Ferry does not speak.
    // Anything less than that is reported and left to the user, because
    // refusing what cannot be routed is already the safe outcome, and a
    // profile without nodes (only rules, say `MATCH,REJECT`) is the user's
    // own business.
    let mut blocking = None;
    let from_providers = profile.groups.iter().any(|g| !g.providers.is_empty());
    if state == RuntimeState::Profile && (profile.declared_proxies > 0 || from_providers) && profile_nodes.is_empty() {
        let mut targets: Vec<&str> = rules.rules().iter().map(|r| &*r.target).collect();
        targets.sort_unstable();
        targets.dedup();
        let carries = targets
            .iter()
            .any(|t| registry.route(t).is_ok_and(|r| r.node.outbound.kind() != "Reject"));
        if !carries {
            let nodes = if profile.declared_proxies > 0 {
                let why = first_unusable.map(|r| format!("，例如：{r}")).unwrap_or_default();
                format!("配置里的 {} 个节点一个都用不了{why}", profile.declared_proxies)
            } else {
                "配置里的节点都来自节点集（proxy-providers），当前版本还不支持".to_string()
            };
            blocking = Some(format!("{nodes}；也没有任何规则能让连接出去，启用它只会让所有连接被拒绝"));
        }
    }

    Loaded {
        runtime: Runtime { registry, rules, custom_rules, state },
        pending_sets,
        wants_geoip: uses_geoip && ctx.geoip.is_none(),
        warnings,
        custom_skipped,
        blocking,
    }
}

fn apply_user_policy(group: &Group, ctx: &LoadContext<'_>) {
    if let Some(policy) = ctx.on_failure.get(&group.name).and_then(|p| OnFailure::parse(p)) {
        group.set_on_failure(policy, PolicySource::User);
    }
}

/// The members a group's configuration names, sorted into the ones that can
/// be routed through and the ones that cannot, with the reason.
struct Members {
    usable: Vec<String>,
    unavailable: Vec<(String, String)>,
}

/// Removes the references that close a circle between groups. Returns, for
/// each one removed, the index of the group it was in and the member's name.
fn break_cycles(names: &[&str], lists: &mut [Members]) -> Vec<(usize, String)> {
    let index: HashMap<&str, usize> = names.iter().enumerate().map(|(i, name)| (*name, i)).collect();
    // 0: not visited, 1: on the current path, 2: done.
    let mut mark = vec![0u8; names.len()];
    let mut removed = Vec::new();
    for root in 0..names.len() {
        if mark[root] != 0 {
            continue;
        }
        mark[root] = 1;
        let mut path = vec![(root, 0usize)];
        while let Some(&(at, next)) = path.last() {
            let Some(member) = lists[at].usable.get(next) else {
                mark[at] = 2;
                path.pop();
                continue;
            };
            match index.get(member.as_str()).copied() {
                Some(child) if mark[child] == 1 => {
                    // Leads back onto the path: drop it and look at the same
                    // position again, which now holds the next member.
                    let member = lists[at].usable.remove(next);
                    removed.push((at, member));
                }
                Some(child) if mark[child] == 0 => {
                    path.last_mut().expect("the path is not empty").1 = next + 1;
                    mark[child] = 1;
                    path.push((child, 0));
                }
                _ => path.last_mut().expect("the path is not empty").1 = next + 1,
            }
        }
    }
    removed
}

fn group_members(
    cfg: &GroupConfig,
    profile_nodes: &[String],
    group_names: &[&str],
    registry: &Registry,
    warnings: &mut Vec<String>,
) -> Members {
    let compile = |pattern: &Option<String>, what: &str, warnings: &mut Vec<String>| {
        let pattern = pattern.as_ref().filter(|p| !p.is_empty())?;
        match Regex::new(pattern) {
            Ok(re) => Some(re),
            Err(_) => {
                warnings.push(format!("代理组 {} 的{what}正则无法编译，已忽略：{pattern}", cfg.name));
                None
            }
        }
    };
    let filter = compile(&cfg.filter, "筛选", warnings);
    let exclude = compile(&cfg.exclude_filter, "排除", warnings);

    let mut members: Vec<String> = Vec::new();
    let mut unavailable: Vec<(String, String)> = Vec::new();
    for name in &cfg.proxies {
        if members.contains(name) || unavailable.iter().any(|(n, _)| n == name) {
            continue;
        }
        if name == &cfg.name {
            unavailable.push((name.clone(), "代理组不能把自己当成员".to_string()));
        } else if registry.contains(name) || group_names.contains(&name.as_str()) {
            members.push(name.clone());
        } else {
            let reason = registry.unavailable(name).unwrap_or("配置里没有这个节点或代理组").to_string();
            unavailable.push((name.clone(), reason));
        }
    }
    if cfg.include_all || cfg.include_all_proxies {
        for name in profile_nodes {
            let wanted = filter.as_ref().is_none_or(|re| re.is_match(name))
                && !exclude.as_ref().is_some_and(|re| re.is_match(name));
            if wanted && !members.contains(name) {
                members.push(name.clone());
            }
        }
    }
    if !unavailable.is_empty() {
        warnings.push(format!(
            "代理组 {} 里有 {} 个成员用不了，不会被选用：{}",
            cfg.name,
            unavailable.len(),
            unavailable.iter().take(5).map(|(n, _)| n.as_str()).collect::<Vec<_>>().join("、")
        ));
    }
    // An empty group stays empty. Nothing is put in its place: what is sent
    // to it is refused, unless the group's failure policy says otherwise.
    Members { usable: members, unavailable }
}

/// Resolves a path taken from a profile against the data directory, refusing
/// anything that would leave it. A profile comes from a subscription server;
/// it must not be able to make the core open files elsewhere on the disk.
fn inside(dir: &Path, relative: &str) -> Option<PathBuf> {
    use std::path::Component;
    let path = Path::new(relative);
    let stays = path.components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    (stays && !relative.is_empty()).then(|| dir.join(path))
}

fn set_cache_path(dir: &Path, name: &str, url: &str) -> PathBuf {
    let mut hasher = DefaultHasher::new();
    url.hash(&mut hasher);
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    dir.join("rules").join(format!("{safe}-{:016x}.txt", hasher.finish()))
}

fn fill_set(set: &RuleSet, text: &str, format: Option<&str>, geoip: Option<&Arc<GeoIp>>, warnings: &mut Vec<String>) {
    match provider_lines(text, format) {
        Ok(lines) => set.load_lines(lines.iter().map(String::as_str), geoip),
        Err(e) => warnings.push(format!("规则集 {} 的内容无法解析：{e}", set.name)),
    }
}

/// Extracts the entries of a rule-provider file. YAML files hold them under
/// `payload:`; text files have one entry per line.
pub fn provider_lines(text: &str, format: Option<&str>) -> Result<Vec<String>> {
    let format = format.map(str::to_ascii_lowercase);
    if format.as_deref() == Some("mrs") {
        bail!("不支持 mrs 格式");
    }
    let looks_yaml = text.lines().any(|l| l.trim_end() == "payload:" || l.starts_with("payload:"));
    if format.as_deref() == Some("yaml") || (format.is_none() && looks_yaml) {
        let doc = yaml_to_json(text)?;
        let Some(Value::Array(items)) = doc.get("payload") else {
            bail!("YAML 里没有 payload 列表");
        };
        return Ok(items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect());
    }
    if text.trim_start().starts_with('<') {
        bail!("下载到的是网页而不是规则列表");
    }
    Ok(text.lines().map(str::to_string).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(dir: &'a Path, selected: &'a HashMap<String, String>) -> LoadContext<'a> {
        LoadContext { dir, dialer: Dialer::system(), geoip: None, selected, extra_rules: &[], on_failure: selected }
    }

    #[test]
    fn provider_paths_cannot_leave_the_data_directory() {
        let dir = Path::new("/data");
        assert_eq!(inside(dir, "rules/a.yaml"), Some(PathBuf::from("/data/rules/a.yaml")));
        assert_eq!(inside(dir, "./rules/a.yaml"), Some(PathBuf::from("/data/./rules/a.yaml")));
        for bad in ["/etc/passwd", "../secret", "rules/../../etc/passwd", "", "rules/.."] {
            assert_eq!(inside(dir, bad), None, "{bad}");
        }
    }

    #[test]
    fn reads_provider_files() {
        let yaml = "payload:\n  - '+.google.com'\n  - DOMAIN-SUFFIX,x.com\n";
        assert_eq!(provider_lines(yaml, None).unwrap(), ["+.google.com", "DOMAIN-SUFFIX,x.com"]);
        assert_eq!(provider_lines("a.com\n# c\nb.com\n", Some("text")).unwrap().len(), 3);
        assert!(provider_lines("<html>blocked</html>", None).is_err());
        assert!(provider_lines("", Some("mrs")).is_err());
    }

    #[test]
    fn builds_groups_rules_and_global_without_any_supported_node() {
        // Without the protocol crate every profile node is skipped, which is
        // exactly the degraded path that must still produce a usable runtime.
        let profile = Profile::parse(
            r#"
proxies:
  - {name: hk, type: made-up-protocol, server: s, port: 1}
proxy-groups:
  - {name: PROXY, type: select, proxies: [AUTO, hk, DIRECT]}
  - {name: AUTO, type: url-test, proxies: [hk], interval: 120, tolerance: 20}
  - {name: ALL, type: select, include-all: true, filter: "hk"}
  - {name: ODD, type: relay, proxies: [DIRECT]}
rule-providers:
  inline-ads: {type: inline, behavior: domain, payload: ['+.ads.test']}
  remote: {type: http, behavior: classical, url: "https://example.invalid/list.yaml"}
rules:
  - RULE-SET,inline-ads,REJECT
  - RULE-SET,remote,PROXY
  - DOMAIN-SUFFIX,x.test,PROXY
  - DOMAIN,y.test,NOWHERE
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
"#,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("ferry-loader-{}", std::process::id()));
        let selected: HashMap<String, String> = [("PROXY".to_string(), "DIRECT".to_string())].into_iter().collect();
        let loaded = load(
            &profile,
            &LoadContext {
                dir: &dir,
                dialer: Dialer::system(),
                geoip: None,
                selected: &selected,
                extra_rules: &[],
                on_failure: &HashMap::new(),
            },
        );
        let reg = &loaded.runtime.registry;

        assert_eq!(reg.group_order, ["PROXY", "AUTO", "ALL"]);
        let proxy = reg.group("PROXY").unwrap();
        assert_eq!(proxy.members, ["AUTO", "DIRECT"], "the unsupported node is not a usable member");
        assert_eq!(proxy.unavailable.len(), 1, "but it is still listed, with the reason");
        assert_eq!(proxy.unavailable[0].0, "hk");
        assert_eq!(proxy.now(), "DIRECT", "saved selection is restored");
        // Changed with fail-closed: a group whose members were all unusable
        // used to be given DIRECT as a member. It now stays empty and refuses.
        let auto = reg.group("AUTO").unwrap();
        assert_eq!((auto.members.clone(), auto.interval, auto.tolerance), (Vec::<String>::new(), 120, 20));
        assert_eq!(reg.group_status("AUTO").unwrap().exit, "REJECT");
        assert!(reg.group("ALL").unwrap().members.is_empty());
        assert!(reg.unavailable("hk").unwrap().contains("made-up-protocol"));
        // A group of an unsupported kind is known by name and unusable.
        assert!(reg.unavailable("ODD").unwrap().contains("relay"));
        assert!(reg.group(GLOBAL).unwrap().members.contains(&"REJECT-DROP".to_string()));
        assert_eq!(reg.resolve("REJECT-DROP").unwrap().0.outbound.kind(), "Reject");

        // Changed with fail-closed: the rule with an unknown policy used to
        // be dropped, letting what it matches fall through to GEOIP,CN,DIRECT
        // or MATCH. It is kept, and refuses.
        assert_eq!(loaded.runtime.rules.rules().len(), 6);
        assert!(reg.route("NOWHERE").is_err());
        assert!(loaded.blocking.is_none(), "GEOIP,CN,DIRECT can still carry something");
        assert_eq!(loaded.pending_sets.len(), 1);
        assert_eq!(loaded.pending_sets[0].url, "https://example.invalid/list.yaml");
        assert!(loaded.wants_geoip);
        assert!(loaded.warnings.iter().any(|w| w.contains("hk")));
        assert!(loaded.warnings.iter().any(|w| w.contains("relay")));
    }

    /// The per-address test works by pinning the dialer for the duration of
    /// one connection attempt. This checks the pin reaches the dial made
    /// inside the real protocol code.
    #[cfg(feature = "full")]
    #[tokio::test]
    async fn address_pinning_reaches_the_protocol_crate() {
        use ferry_common::{with_pinned_ip, Resolver};
        use std::net::IpAddr;

        struct Fixed(Vec<IpAddr>);
        #[async_trait]
        impl Resolver for Fixed {
            async fn resolve(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
                Ok(self.0.clone())
            }
        }

        // Something accepts on the IPv4 loopback only.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let (ip4, ip6): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "::1".parse().unwrap());
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip6, ip4])));
        let target = Target::domain("example.test", 80);

        for (kind, extra) in [
            ("ss", r#""cipher":"aes-128-gcm","password":"p""#),
            ("trojan", r#""password":"p","skip-cert-verify":true"#),
            ("vless", r#""uuid":"b831381d-6324-4d53-ad4f-8cda48b30811""#),
            ("vmess", r#""uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","alterId":0,"cipher":"auto""#),
            ("anytls", r#""password":"p","skip-cert-verify":true"#),
        ] {
            let json = format!(r#"{{"name":"n","type":"{kind}","server":"multi.test","port":{port},{extra}}}"#);
            let cfg: ProxyConfig = serde_json::from_str(&json).unwrap();
            let node = build_node(&cfg, &dialer).unwrap();
            let refused = tokio::time::timeout(
                Duration::from_secs(2),
                with_pinned_ip(ip6, node.connect_tcp(&target)),
            )
            .await;
            assert!(matches!(refused, Ok(Err(_))), "{kind}: pinned to an address with no listener must fail");
            assert!(dialer.preference("multi.test").is_none(), "{kind}: a pinned attempt leaves no trace");
        }

        // Plain TCP protocols connect without waiting for the server to speak.
        let cfg: ProxyConfig = serde_json::from_str(&format!(
            r#"{{"name":"n","type":"ss","server":"multi.test","port":{port},"cipher":"aes-128-gcm","password":"p"}}"#
        ))
        .unwrap();
        let node = build_node(&cfg, &dialer).unwrap();
        assert!(with_pinned_ip(ip4, node.connect_tcp(&target)).await.is_ok());
        // Unpinned, the first connection races both addresses and keeps the winner.
        assert!(node.connect_tcp(&target).await.is_ok());
        assert_eq!(dialer.preference("multi.test").unwrap()[0], ip4);
    }

    #[test]
    fn the_users_own_rules_come_first_and_report_what_did_not_fit() {
        let profile = Profile::parse(
            r#"
proxy-groups:
  - {name: PROXY, type: select, proxies: [DIRECT]}
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - DOMAIN,gone.test,NOWHERE
  - MATCH,PROXY
"#,
        )
        .unwrap();
        let dir = std::env::temp_dir();
        let selected = HashMap::new();
        let extra: Vec<String> = [
            "PROCESS-NAME,Skydive,PROXY",
            "PROCESS-NAME,Other,NOT-A-GROUP",
            "DOMAIN-SUFFIX,example.com,REJECT",
            "MADE-UP,x,PROXY",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let loaded = load(
            &profile,
            &LoadContext {
                dir: &dir,
                dialer: Dialer::system(),
                geoip: None,
                selected: &selected,
                extra_rules: &extra,
                on_failure: &selected,
            },
        );
        let rules: Vec<String> =
            loaded.runtime.rules.rules().iter().map(|r| format!("{},{},{}", r.kind, r.payload, r.target)).collect();
        // Changed with fail-closed: the two rules naming a policy that does
        // not exist (one the user's, one the subscription's) used to be
        // dropped. They stay in force, so that what they match is refused.
        assert_eq!(
            rules,
            [
                "PROCESS-NAME,Skydive,PROXY",
                "PROCESS-NAME,Other,NOT-A-GROUP",
                "DOMAIN-SUFFIX,example.com,REJECT",
                "DOMAIN-SUFFIX,example.com,DIRECT",
                "DOMAIN,gone.test,NOWHERE",
                "MATCH,,PROXY",
            ]
        );
        assert_eq!(loaded.runtime.custom_rules, 3, "only the line that cannot be read is not a rule");
        assert!(loaded.runtime.rules.uses_process());
        // Both are still reported to the user as not doing what they say:
        // first what cannot be read, then what refuses.
        assert_eq!(loaded.custom_skipped.len(), 2, "{:?}", loaded.custom_skipped);
        assert!(loaded.custom_skipped[0].starts_with("MADE-UP,x,PROXY"));
        assert!(loaded.custom_skipped[1].starts_with("PROCESS-NAME,Other,NOT-A-GROUP"));
        assert!(loaded.custom_skipped[1].contains("会被拒绝"));
        // The subscription's own bad rule is reported separately.
        assert!(loaded.warnings.iter().any(|w| w.contains("gone.test")));
        assert!(!loaded.custom_skipped.iter().any(|w| w.contains("gone.test")));
    }

    #[test]
    fn empty_profile_still_routes_direct() {
        let dir = std::env::temp_dir();
        let selected = HashMap::new();
        let loaded = passthrough(&ctx(&dir, &selected));
        assert_eq!(loaded.runtime.state, RuntimeState::NoProfile);
        assert!(loaded.runtime.rules.rules().is_empty());
        assert_eq!(loaded.runtime.registry.resolve("DIRECT").unwrap().1, ["DIRECT"]);
        assert_eq!(loaded.runtime.registry.resolve(GLOBAL).unwrap().1, ["DIRECT", GLOBAL]);
        assert!(loaded.warnings.is_empty());
    }

    fn load_text(yaml: &str, selected: &HashMap<String, String>, on_failure: &HashMap<String, String>) -> Loaded {
        let profile = Profile::parse(yaml).unwrap();
        let dir = std::env::temp_dir();
        load(
            &profile,
            &LoadContext { dir: &dir, dialer: Dialer::system(), geoip: None, selected, extra_rules: &[], on_failure },
        )
    }

    fn pairs(items: &[(&str, &str)]) -> HashMap<String, String> {
        items.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn nothing_unusable_is_replaced_by_direct() {
        let none = HashMap::new();
        let loaded = load_text(
            r#"
proxies:
  - {name: odd-1, type: made-up-protocol, server: s, port: 1}
  - {name: odd-2, type: made-up-protocol, server: s, port: 2}
  - {name: odd-1, type: made-up-protocol, server: s, port: 3}
proxy-groups:
  - {name: PICK, type: select, proxies: [odd-1, odd-2, ghost]}
  - {name: AUTO, type: url-test, proxies: [odd-1]}
  - {name: FB, type: fallback, include-all: true}
  - {name: LB, type: load-balance, proxies: []}
  - {name: SELF, type: select, proxies: [SELF]}
  - {name: KEEPS-DIRECT, type: select, proxies: [odd-1, DIRECT]}
  - {name: DIRECT-FIRST, type: select, proxies: [DIRECT, odd-1]}
  - {name: THEN-DIRECT, type: fallback, proxies: [odd-1, DIRECT]}
rules:
  - DOMAIN,a.test,PICK
  - DOMAIN,b.test,odd-2
  - DOMAIN,c.test,KEEPS-DIRECT
  - DOMAIN,d.test,DIRECT-FIRST
  - MATCH,AUTO
"#,
            &none,
            &none,
        );
        let reg = &loaded.runtime.registry;
        assert_eq!(loaded.runtime.state, RuntimeState::Profile);
        assert_eq!(reg.unavailable_order, ["odd-1", "odd-2"]);
        assert_eq!(reg.node_order, ["DIRECT", "REJECT", "REJECT-DROP"], "no stand-in node was made up");
        for name in ["PICK", "AUTO", "FB", "LB", "SELF"] {
            let group = reg.group(name).unwrap();
            assert!(group.members.is_empty(), "{name}: {:?}", group.members);
            let status = reg.group_status(name).unwrap();
            assert_eq!((status.state, status.exit.as_str()), ("empty", "REJECT"), "{name}");
        }
        // Why, member by member.
        let pick = reg.group("PICK").unwrap();
        let reasons: HashMap<&str, &str> = pick.unavailable.iter().map(|(n, r)| (n.as_str(), r.as_str())).collect();
        assert!(reasons["odd-1"].contains("made-up-protocol"));
        assert!(reasons["ghost"].contains("没有这个节点"));
        assert_eq!(reg.group("SELF").unwrap().unavailable[0].0, "SELF");
        // A rule naming the unusable node directly refuses too.
        assert!(reg.route("odd-2").is_err());
        // DIRECT the profile wrote as a member stays a member. But a selector
        // whose first member is unusable does not slide onto it: it stays on
        // the unusable one and refuses, until the user selects DIRECT.
        let keeps = reg.group("KEEPS-DIRECT").unwrap();
        assert_eq!(keeps.members, ["DIRECT"]);
        assert_eq!(keeps.now(), "odd-1");
        let status = reg.group_status("KEEPS-DIRECT").unwrap();
        assert_eq!((status.state, status.exit.as_str()), ("member-failed", "REJECT"));
        assert!(status.reason.unwrap().contains("made-up-protocol"));
        assert!(keeps.select("DIRECT"));
        let status = reg.group_status("KEEPS-DIRECT").unwrap();
        assert_eq!((status.state, status.exit.as_str(), status.by_policy), ("ok", "DIRECT", false));
        // DIRECT listed first is the profile's own default, and a fallback
        // group that lists DIRECT after its proxies means exactly that.
        assert_eq!(reg.group_status("DIRECT-FIRST").unwrap().exit, "DIRECT");
        assert_eq!(reg.group_status("THEN-DIRECT").unwrap().exit, "DIRECT");
        // The rule to DIRECT-FIRST can carry something, so this profile loads.
        assert!(loaded.blocking.is_none());
        assert_eq!(loaded.runtime.rules.rules().len(), 5);
        // GLOBAL does not start out on DIRECT by itself.
        assert_eq!(reg.group(GLOBAL).unwrap().now(), "PICK");
        assert!(loaded.warnings.iter().any(|w| w.contains("重名")));
        assert!(!loaded.warnings.iter().any(|w| w.contains("用 DIRECT 代替")));
    }

    #[test]
    fn a_profile_that_can_carry_nothing_is_blocking_and_others_are_not() {
        let none = HashMap::new();
        let blocking = |yaml: &str| load_text(yaml, &none, &none).blocking;
        let nodes = "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n";
        let groups = "proxy-groups:\n  - {name: PROXY, type: select, proxies: [odd]}\n";

        // Nodes declared, none usable, every rule ends in a refusal.
        let why = blocking(&format!("{nodes}{groups}rules:\n  - DOMAIN,a.test,REJECT\n  - MATCH,PROXY\n")).unwrap();
        assert!(why.contains("1 个节点") && why.contains("made-up-protocol"), "{why}");
        // The same without any rule at all.
        assert!(blocking(&format!("{nodes}{groups}")).is_some());
        // An entry that cannot even be read counts as declared.
        assert!(blocking("proxies:\n  - not-a-map\nrules:\n  - MATCH,NOWHERE\n").is_some());

        // One rule the user wrote for DIRECT is enough to be worth loading.
        assert!(blocking(&format!("{nodes}{groups}rules:\n  - DOMAIN,a.test,DIRECT\n  - MATCH,PROXY\n")).is_none());
        // So is a group whose policy the profile itself sets to direct.
        let permissive = groups.replace("proxies: [odd]", "proxies: [odd], on-failure: direct");
        assert!(blocking(&format!("{nodes}{permissive}rules:\n  - MATCH,PROXY\n")).is_none());
        // A profile that declares no nodes is the user's own business.
        assert!(blocking("proxy-groups:\n  - {name: G, type: select, proxies: []}\nrules:\n  - MATCH,G\n").is_none());
        // ... unless its nodes were to come from proxy providers, which
        // cannot be read yet: nothing in it could ever carry a connection.
        let why = blocking("proxy-groups:\n  - {name: G, type: select, use: [p1]}\nrules:\n  - MATCH,G\n").unwrap();
        assert!(why.contains("proxy-providers"), "{why}");
        assert!(blocking("proxy-groups:\n  - {name: G, type: select, use: [p1]}\nrules:\n  - DOMAIN,a.test,DIRECT\n  - MATCH,G\n").is_none());
        assert!(blocking("rules:\n  - MATCH,REJECT\n").is_none());

        // With no groups and no usable node, GLOBAL starts on REJECT.
        let loaded = load_text(&format!("{nodes}rules:\n  - MATCH,DIRECT\n"), &none, &none);
        assert_eq!(loaded.runtime.registry.group(GLOBAL).unwrap().now(), "REJECT");
        // ... unless the user chose otherwise.
        let chosen = pairs(&[(GLOBAL, "DIRECT")]);
        let loaded = load_text(&format!("{nodes}rules:\n  - MATCH,DIRECT\n"), &chosen, &none);
        assert_eq!(loaded.runtime.registry.group(GLOBAL).unwrap().now(), "DIRECT");
        // No profile at all is the pass-through, and never blocking.
        let dir = std::env::temp_dir();
        let empty = passthrough(&ctx(&dir, &none));
        assert!(empty.blocking.is_none());
        assert_eq!(empty.runtime.registry.group(GLOBAL).unwrap().now(), "DIRECT");
    }

    #[test]
    fn the_failure_policy_comes_from_the_profile_and_the_user_wins() {
        let yaml = r#"
proxy-groups:
  - {name: A, type: select, proxies: [], on-failure: direct}
  - {name: B, type: select, proxies: []}
  - {name: C, type: select, proxies: [], on-failure: DIRECT}
  - {name: D, type: select, proxies: [], on-failure: sideways}
rules:
  - MATCH,A
"#;
        let none = HashMap::new();
        let loaded = load_text(yaml, &none, &none);
        let reg = &loaded.runtime.registry;
        let of = |reg: &Registry, name: &str| {
            let g = reg.group(name).unwrap();
            (g.on_failure(), g.policy_source())
        };
        assert_eq!(of(reg, "A"), (OnFailure::Direct, PolicySource::Profile));
        assert_eq!(of(reg, "B"), (OnFailure::Reject, PolicySource::Default));
        assert_eq!(of(reg, "C"), (OnFailure::Direct, PolicySource::Profile));
        assert_eq!(of(reg, "D"), (OnFailure::Reject, PolicySource::Default), "an unknown value is not permission");
        assert!(loaded.warnings.iter().any(|w| w.contains("sideways")));
        assert_eq!(reg.group_status("A").unwrap().exit, "DIRECT");
        assert_eq!(reg.group_status("B").unwrap().exit, "REJECT");

        let user = pairs(&[("A", "reject"), ("B", "direct"), (GLOBAL, "direct"), ("C", "nonsense")]);
        let loaded = load_text(yaml, &none, &user);
        let reg = &loaded.runtime.registry;
        assert_eq!(of(reg, "A"), (OnFailure::Reject, PolicySource::User), "the user's reject beats the profile's direct");
        assert_eq!(of(reg, "B"), (OnFailure::Direct, PolicySource::User));
        assert_eq!(of(reg, "C"), (OnFailure::Direct, PolicySource::Profile), "a setting that cannot be read changes nothing");
        assert_eq!(of(reg, GLOBAL), (OnFailure::Direct, PolicySource::User));
        assert_eq!(reg.group_status("A").unwrap().exit, "REJECT");
    }

    #[test]
    fn groups_that_contain_each_other_are_untangled() {
        let none = HashMap::new();
        let loaded = load_text(
            r#"
proxy-groups:
  - {name: A, type: fallback, proxies: [B, C]}
  - {name: B, type: fallback, proxies: [C, A]}
  - {name: C, type: fallback, proxies: [A, B, DIRECT]}
  - {name: LOOP, type: select, proxies: [LOOP2]}
  - {name: LOOP2, type: select, proxies: [LOOP]}
rules:
  - MATCH,A
"#,
            &none,
            &none,
        );
        let reg = &loaded.runtime.registry;
        // The references that close a circle are gone; the rest remain.
        assert_eq!(reg.group("A").unwrap().members, ["B", "C"]);
        assert_eq!(reg.group("B").unwrap().members, ["C"]);
        assert_eq!(reg.group("C").unwrap().members, ["DIRECT"]);
        assert_eq!(reg.group("C").unwrap().unavailable.len(), 2);
        assert_eq!(reg.resolve("A").unwrap().1, ["DIRECT", "C", "B", "A"]);
        // A circle with no way out is two empty groups.
        assert_eq!(reg.group("LOOP").unwrap().members, ["LOOP2"]);
        assert!(reg.group("LOOP2").unwrap().members.is_empty());
        assert_eq!(reg.group_status("LOOP").unwrap().state, "member-failed");
        assert!(loaded.warnings.iter().any(|w| w.contains("互相引用")));
    }
}
