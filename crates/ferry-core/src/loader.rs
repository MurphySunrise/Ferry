//! Turns a parsed profile into a running configuration: nodes (the
//! profile's own and its proxy providers'), groups, rule sets and the rule
//! engine.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use async_trait::async_trait;
use ferry_common::{BoxDatagram, BoxStream, Dialer, Outbound, ProxyConfig, Target};
use regex::Regex;
use serde_json::Value;

use crate::compat::{Facts, NodeFailure};
use crate::config::{yaml_to_json, GroupConfig, Profile, ProxyProviderConfig};
use crate::dispatcher::{Runtime, RuntimeState};
use crate::geoip::GeoIp;
use crate::providers::{self, Fetched, HealthCheck, NodeFilter, Plan, ProviderEntry};
use crate::proxies::{Group, GroupKind, OnFailure, PolicySource, Registry, DEFAULT_TEST_URL, GLOBAL};
use crate::rules::{Inputs, PortSet, RuleEngine, RuleSet, HOLD_TARGET, PROGRAM_HOLD_TARGET, UNREADABLE_TARGET};

pub struct LoadContext<'a> {
    /// The data directory; rule-set caches and relative paths live under it.
    pub dir: &'a Path,
    /// The dialer proxy nodes reach their servers with. Its resolver is the
    /// one for proxy servers' own names (`proxy-server-nameserver`).
    pub dialer: Dialer,
    /// The dialer DIRECT (and `type: direct` entries) connect with, which
    /// resolves destinations with the ordinary resolver. `None`: `dialer`.
    pub direct_dialer: Option<Dialer>,
    /// GEOSITE categories the DNS section names (`geosite:x` keys,
    /// `fallback-filter.geosite`), decoded together with the rules' own.
    pub dns_geosite: &'a [String],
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
    /// Provider and rule-set content downloaded for this load and not
    /// stored yet (see `providers::prefetch`). It wins over the cache, and
    /// is written to the cache only when the configuration is swapped in.
    pub fetched: Option<&'a Fetched>,
    /// The running configuration of the same profile, when this load
    /// replaces it: test results, automatic groups' choices, unsaved
    /// selections and providers' update history carry over.
    pub previous: Option<&'a Registry>,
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
    /// Downloaded content this configuration was built from, to be written
    /// to the cache once it is running: (path, content).
    pub cache_writes: Vec<(PathBuf, Vec<u8>)>,
    /// Background work for the providers and GEOSITE (`providers::spawn`).
    pub plan: Plan,
    /// The rule providers by name, for the DNS layer's `rule-set:` keys.
    pub rule_sets: HashMap<String, Arc<RuleSet>>,
    /// The GEOSITE categories decoded for this load (the rules' and the DNS
    /// section's), by request as written in lower case. Empty while the data
    /// file is missing.
    pub geosite: HashMap<String, Arc<crate::geosite::GeoSiteSet>>,
    /// Whether the GEOSITE data file is missing (or unusable).
    pub geosite_missing: bool,
    /// What in the profile does not take effect as written (`compat`),
    /// without the DNS, port and listener findings, which the core adds.
    pub report: crate::compat::Report,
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

#[cfg(feature = "full")]
fn protocol_known(kind: &str) -> bool {
    ferry_proxy::supports(kind)
}

#[cfg(not(feature = "full"))]
fn protocol_known(_kind: &str) -> bool {
    false
}

/// A node that could not be built, for the compatibility report.
fn node_failure(cfg: &ProxyConfig, error: &io::Error, reason: &str, provider: Option<&str>) -> NodeFailure {
    NodeFailure {
        name: cfg.name.clone(),
        kind: cfg.kind.clone(),
        provider: provider.map(str::to_string),
        unknown_protocol: !protocol_known(&cfg.kind),
        unsupported: error.kind() == io::ErrorKind::Unsupported,
        reason: reason.to_string(),
    }
}

/// Whether a node configuration can be built, and if not, why (for the user).
pub fn buildable(cfg: &ProxyConfig) -> Result<(), String> {
    build_node(cfg, &Dialer::system()).map(|_| ()).map_err(|e| unusable_reason(cfg, &e))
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

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// What a provider's content turned out to be.
struct Content {
    items: Vec<Value>,
    source: &'static str,
    loaded_at: Option<SystemTime>,
    hash: Option<u64>,
}

/// Finds a provider's content: inline, its file, or (for `http`) what was
/// just downloaded, else the cache. Returns the content (if any), the path
/// involved, and why there is none or it is not the newest.
fn provider_content(
    name: &str,
    cfg: &ProxyProviderConfig,
    ctx: &LoadContext<'_>,
    cache_writes: &mut Vec<(PathBuf, Vec<u8>)>,
) -> (Option<Content>, Option<PathBuf>, Option<String>) {
    let parsed = |bytes: &[u8], source, loaded_at| {
        providers::parse_content(bytes).map(|items| Content {
            items,
            source,
            loaded_at,
            hash: Some(providers::stable_hash(bytes)),
        })
    };
    match cfg.kind.to_ascii_lowercase().as_str() {
        "inline" => (Some(Content { items: cfg.payload.clone(), source: "inline", loaded_at: None, hash: None }), None, None),
        "file" => match cfg.path.as_deref().map(|p| inside(ctx.dir, p)) {
            Some(Some(path)) => match std::fs::read(&path) {
                Ok(bytes) => match parsed(&bytes, "file", modified(&path)) {
                    Ok(c) => (Some(c), Some(path), None),
                    Err(e) => (None, Some(path), Some(format!("文件内容无法使用：{e}"))),
                },
                Err(e) => (None, Some(path), Some(format!("文件读不到：{e}"))),
            },
            Some(None) => (None, None, Some("路径指向数据目录之外（只能用数据目录里的相对路径）".into())),
            None => (None, None, Some("没有写文件路径".into())),
        },
        "http" => {
            let Some(url) = cfg.url.as_ref().filter(|u| !u.is_empty()) else {
                return (None, None, Some("没有下载地址".into()));
            };
            let path = providers::cache_path(ctx.dir, name, url);
            let mut problem = None;
            if let Some(body) = ctx.fetched.and_then(|f| f.bodies.get(&path)) {
                match parsed(body, "download", Some(SystemTime::now())) {
                    Ok(c) => {
                        cache_writes.push((path.clone(), body.clone()));
                        return (Some(c), Some(path), None);
                    }
                    Err(e) => problem = Some(format!("下载到的内容无法使用：{e}")),
                }
            }
            match std::fs::read(&path) {
                Ok(bytes) => match parsed(&bytes, "cache", modified(&path)) {
                    Ok(c) => (Some(c), Some(path), problem),
                    Err(e) => (None, Some(path), Some(problem.unwrap_or(format!("缓存无法使用：{e}")))),
                },
                Err(_) => {
                    let why = problem.unwrap_or_else(|| match ctx.fetched.and_then(|f| f.errors.get(&path)) {
                        Some(e) => format!("首次下载失败：{e}"),
                        None => "还没有下载".to_string(),
                    });
                    (None, Some(path), Some(why))
                }
            }
        }
        other => (None, None, Some(format!("节点集类型 {other} 不认识（只支持 http、file、inline）"))),
    }
}

fn health_check(name: &str, cfg: &ProxyProviderConfig, warnings: &mut Vec<String>) -> Option<HealthCheck> {
    let hc = cfg.health_check.as_ref().filter(|h| h.enable)?;
    let expected = match hc.expected_status.as_deref().map(str::trim).filter(|s| !s.is_empty() && *s != "*") {
        None => None,
        Some(text) => match PortSet::parse(text) {
            Some(set) => Some((set, text.to_string())),
            None => {
                warnings.push(format!("节点集 {name} 的 expected-status 写法不认识（{text}），已忽略"));
                None
            }
        },
    };
    Some(HealthCheck {
        url: hc.url.clone().filter(|u| !u.is_empty()).unwrap_or_else(|| DEFAULT_TEST_URL.to_string()),
        interval: Duration::from_secs(hc.interval.unwrap_or(300).max(10)),
        timeout: Duration::from_millis(hc.timeout.unwrap_or(5000).clamp(100, 60_000)),
        lazy: hc.lazy.unwrap_or(true),
        expected_text: expected.as_ref().map(|(_, t)| t.clone()),
        expected: expected.map(|(s, _)| s),
    })
}

/// Loads one provider's nodes into the registry. `reserved` holds the
/// names that are not nodes yet but are taken (groups, GLOBAL).
fn load_provider(
    name: &str,
    cfg: &ProxyProviderConfig,
    ctx: &LoadContext<'_>,
    registry: &mut Registry,
    reserved: &HashSet<String>,
    node_types: &mut HashMap<String, String>,
    warnings: &mut Vec<String>,
    cache_writes: &mut Vec<(PathBuf, Vec<u8>)>,
    failures: &mut Vec<NodeFailure>,
) -> ProviderEntry {
    let (content, path, load_error) = provider_content(name, cfg, ctx, cache_writes);
    let status: Arc<parking_lot::Mutex<providers::ProviderStatus>> =
        ctx.previous.and_then(|r| r.provider(name)).map(|p| p.status.clone()).unwrap_or_default();
    // A first download that failed just now counts as an attempt, so that
    // the update task does not try again at once.
    if let Some(error) = path.as_ref().and_then(|p| ctx.fetched.and_then(|f| f.errors.get(p))) {
        let mut st = status.lock();
        st.last_attempt = Some(SystemTime::now());
        st.last_error = Some(format!("下载失败：{error}"));
        st.failures = st.failures.saturating_add(1);
    }
    let mut nodes = Vec::new();
    let mut renamed = Vec::new();
    let mut first_unusable = None;
    let declared = content.as_ref().map_or(0, |c| c.items.len());
    if let Some(content) = &content {
        let (configs, broken) = providers::node_configs(&content.items, cfg, name, warnings);
        let mut take = |base: &str, registry: &Registry| {
            let unique = providers::unique_name(base, name, |n| registry.declares(n) || reserved.contains(n));
            if unique != base {
                renamed.push(format!("{base} → {unique}"));
            }
            unique
        };
        for mut node in configs {
            node.name = take(&node.name, registry);
            match build_node(&node, dialer_for(&node, ctx)) {
                Ok(outbound) => {
                    registry.add_proxy_node(outbound, &node.server, dialer_for(&node, ctx));
                }
                Err(e) => {
                    let reason = unusable_reason(&node, &e);
                    failures.push(node_failure(&node, &e, &reason, Some(name)));
                    first_unusable.get_or_insert(reason.clone());
                    registry.add_unavailable(&node.name, &reason);
                }
            }
            node_types.insert(node.name.clone(), node.kind.clone());
            nodes.push(node.name);
        }
        for (base, reason) in broken {
            let unique = take(&base, registry);
            failures.push(NodeFailure {
                name: unique.clone(),
                kind: String::new(),
                provider: Some(name.to_string()),
                unknown_protocol: false,
                unsupported: false,
                reason: reason.clone(),
            });
            first_unusable.get_or_insert(reason.clone());
            registry.add_unavailable(&unique, &reason);
            nodes.push(unique);
        }
    }
    let usable = nodes.iter().filter(|n| registry.contains(n)).count();
    if !renamed.is_empty() {
        warnings.push(format!(
            "节点集 {name} 里有 {} 个节点和已有的名字重复，已改名：{}",
            renamed.len(),
            renamed.iter().take(3).cloned().collect::<Vec<_>>().join("，")
        ));
    }
    match (&content, &load_error) {
        (None, Some(why)) => warnings.push(format!("节点集 {name} 没有节点：{why}")),
        (Some(_), Some(why)) => warnings.push(format!("节点集 {name} 用的是之前的内容：{why}")),
        _ => {}
    }
    if content.is_some() && usable == 0 {
        let why = first_unusable.map(|r| format!("，例如：{r}")).unwrap_or_default();
        warnings.push(match declared {
            0 => format!("节点集 {name} 是空的"),
            n => format!("节点集 {name} 的 {n} 个节点一个都用不了{why}"),
        });
    }
    let kind = cfg.kind.to_ascii_lowercase();
    ProviderEntry {
        name: name.to_string(),
        url: cfg.url.clone().filter(|_| kind == "http"),
        interval: cfg.interval.unwrap_or(0),
        health: health_check(name, cfg, warnings),
        kind,
        path,
        nodes,
        usable,
        source: content.as_ref().map_or("none", |c| c.source),
        loaded_at: content.as_ref().and_then(|c| c.loaded_at),
        content_hash: content.as_ref().and_then(|c| c.hash),
        load_error,
        config: cfg.clone(),
        status,
    }
}

static GEOSITE_RULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)GEOSITE\s*,\s*([^,()\s]+)").expect("valid regex"));

/// The GEOSITE categories some rule names.
fn geosite_requests<'a>(lines: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = lines
        .flat_map(|l| GEOSITE_RULE.captures_iter(l).map(|c| c[1].to_ascii_lowercase()).collect::<Vec<_>>())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The dialer a node configuration is built with: a `type: direct` entry
/// connects to destinations, not to a proxy server, so it resolves them like
/// DIRECT does.
fn dialer_for<'c>(cfg: &ProxyConfig, ctx: &'c LoadContext<'_>) -> &'c Dialer {
    match &ctx.direct_dialer {
        Some(direct) if cfg.kind.eq_ignore_ascii_case("direct") => direct,
        _ => &ctx.dialer,
    }
}

fn build(profile: &Profile, ctx: &LoadContext<'_>, state: RuntimeState) -> Loaded {
    let mut warnings = profile.warnings.clone();
    let mut facts = Facts::default();
    let mut registry = Registry::default();
    let mut cache_writes = Vec::new();

    // ---- nodes
    let (direct, reject) = builtins(ctx.direct_dialer.as_ref().unwrap_or(&ctx.dialer));
    registry.add_node(direct);
    registry.add_node(reject.clone());
    registry.add_node(Arc::new(Renamed { name: "REJECT-DROP", inner: reject }));

    // A node that cannot be built stays known by name, as unavailable: what
    // refers to it is refused. It is never replaced by anything else.
    let mut skipped_nodes = Vec::new();
    let mut profile_nodes = Vec::new();
    let mut first_unusable: Option<String> = None;
    let mut node_types: HashMap<String, String> = HashMap::new();
    for cfg in &profile.proxies {
        match build_node(cfg, dialer_for(cfg, ctx)) {
            Ok(node) => {
                if registry.add_proxy_node(node, &cfg.server, dialer_for(cfg, ctx)) {
                    profile_nodes.push(cfg.name.clone());
                    node_types.insert(cfg.name.clone(), cfg.kind.clone());
                } else {
                    skipped_nodes.push(format!("节点 {} 重名，只保留第一个", cfg.name));
                    facts.duplicate_nodes.push(cfg.name.clone());
                }
            }
            Err(e) => {
                let reason = unusable_reason(cfg, &e);
                if registry.add_unavailable(&cfg.name, &reason) {
                    skipped_nodes.push(format!("节点 {} 不可用：{reason}", cfg.name));
                    facts.node_failures.push(node_failure(cfg, &e, &reason, None));
                    first_unusable.get_or_insert(reason);
                } else {
                    skipped_nodes.push(format!("节点 {} 重名，只保留第一个", cfg.name));
                    facts.duplicate_nodes.push(cfg.name.clone());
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
                facts.unsupported_groups.push((cfg.name.clone(), cfg.kind.clone()));
            }
        }
    }
    // Only groups that will actually exist may be referenced by other groups.
    let mut planned: Vec<(&GroupConfig, GroupKind)> = Vec::new();
    for cfg in &profile.groups {
        let Some(kind) = GroupKind::parse(&cfg.kind) else { continue };
        if registry.declares(&cfg.name) || cfg.name == GLOBAL || planned.iter().any(|(other, _)| other.name == cfg.name) {
            warnings.push(format!("代理组 {} 与已有名字重复，已跳过", cfg.name));
            facts.duplicate_groups.push(cfg.name.clone());
            continue;
        }
        planned.push((cfg, kind));
    }
    let group_names: Vec<&str> = planned.iter().map(|(cfg, _)| cfg.name.as_str()).collect();

    // ---- proxy providers, after the groups have their names
    let reserved: HashSet<String> = group_names.iter().map(|n| n.to_string()).chain([GLOBAL.to_string()]).collect();
    for (name, cfg) in &profile.proxy_providers {
        let before = warnings.len();
        let entry = load_provider(
            name,
            cfg,
            ctx,
            &mut registry,
            &reserved,
            &mut node_types,
            &mut warnings,
            &mut cache_writes,
            &mut facts.node_failures,
        );
        // What the report does not work out from the entry itself.
        let covered = [format!("节点集 {name} 没有节点"), format!("节点集 {name} 用的是之前的内容"), format!("节点集 {name} 是空的")];
        for note in &warnings[before..] {
            if !covered.iter().any(|c| note.starts_with(c.as_str())) && !note.contains("一个都用不了") {
                facts.provider_notes.push((name.clone(), note.clone()));
            }
        }
        registry.providers.push(Arc::new(entry));
    }
    facts.profile_nodes = profile_nodes.len();
    let provider_usable: usize = registry.providers.iter().map(|p| p.usable).sum();

    let mut lists: Vec<Members> = Vec::with_capacity(planned.len());
    for (cfg, _) in &planned {
        let before = warnings.len();
        lists.push(group_members(cfg, &profile_nodes, &group_names, &registry, &node_types, &mut warnings));
        // The filter notes; unusable members are reported member by member.
        let summary = format!("代理组 {} 里有 ", cfg.name);
        for note in &warnings[before..] {
            if !note.starts_with(summary.as_str()) {
                facts.group_notes.push((cfg.name.clone(), note.clone()));
            }
        }
    }
    // Groups that refer to each other in a circle would never reach a node.
    for (at, member) in break_cycles(&group_names, &mut lists) {
        warnings.push(format!("代理组 {} 和 {member} 互相引用，已把 {member} 从 {} 的成员里去掉", group_names[at], group_names[at]));
        facts.cycles.push((group_names[at].to_string(), member.clone()));
        lists[at].unavailable.push((member, "和这个代理组互相引用".to_string()));
    }

    // Test results carry over from the configuration this one replaces.
    if let Some(previous) = ctx.previous {
        for name in &registry.node_order {
            if let (Some(new), Some(old)) = (registry.node(name), previous.node(name)) {
                new.inherit(old);
            }
        }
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
        let before = ctx.previous.and_then(|r| r.group(&cfg.name)).filter(|g| g.kind == *kind).map(|g| g.now());
        if *kind == GroupKind::Selector {
            // A selector starts on its first member. When the member that
            // was asked for cannot be used (the one the profile lists first
            // is unusable; the saved choice is no longer a member: removed
            // or renamed by a provider update, or kept out by the group's
            // filters), it stands in with the first member that can, and
            // remembers that nobody chose that: the stand-in carries
            // connections only while it does not end on a direct outbound,
            // however many groups down (`Registry::route` checks, for every
            // connection). When the stand-in is DIRECT itself the group is
            // left on the name that was asked for, which is not a member
            // and so refuses, until the user chooses. DIRECT listed first
            // is the profile's own default.
            let mut wanted: Option<(String, String)> = None;
            if let (Some(listed), Some(first)) = (cfg.proxies.first(), group.members.first()) {
                if listed != first {
                    let why = group.unavailable.iter().find(|(name, _)| name == listed).map(|(_, why)| why.clone());
                    wanted = Some((listed.clone(), why.unwrap_or_else(|| "配置里列在最前面的成员用不了".into())));
                }
            }
            // What it was on before this reload, unless the user saved a choice.
            if let Some(before) = &before {
                group.restore_now(before);
            }
            let mut saved_gone = false;
            if let Some(saved) = ctx.selected.get(&cfg.name) {
                if group.select(saved) {
                    wanted = None;
                } else if !group.members.is_empty() {
                    saved_gone = true;
                    wanted = Some((
                        saved.clone(),
                        "上次选中的节点已经不是这个组的成员，可能被节点集更新移除或改名，或被筛选条件排除了".into(),
                    ));
                }
            }
            if let Some((name, why)) = wanted {
                if registry.node(&group.now()).is_some_and(|node| node.outbound.kind() == "Direct") {
                    group.hold_on_unusable(&name);
                    if saved_gone {
                        group.unavailable.push((name.clone(), why.clone()));
                    }
                }
                group.fall_back_from(&name, &why);
            }
        } else if let Some(before) = &before {
            group.restore_now(before);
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
        let first_node = profile_nodes.first().or_else(|| {
            registry.providers.iter().flat_map(|p| p.nodes.iter()).find(|n| registry.contains(n))
        });
        global.select(first_node.map(String::as_str).unwrap_or("REJECT"));
    }
    if let Some(before) = ctx.previous.and_then(|r| r.group(GLOBAL)).map(|g| g.now()) {
        global.restore_now(&before);
    }
    if let Some(saved) = ctx.selected.get(GLOBAL) {
        // A saved choice that is gone: the group stands in with what it
        // starts on, as long as that does not end on a direct outbound.
        if !global.select(saved) {
            global.fall_back_from(saved, "上次选中的节点或代理组已经不在配置里");
        }
    }
    apply_user_policy(&global, ctx);
    registry.add_group(global);

    // ---- rule sets
    let mut sets = HashMap::new();
    let mut pending_sets = Vec::new();
    let mut retry_sets = Vec::new();
    for (name, cfg) in &profile.rule_providers {
        let set = Arc::new(RuleSet::new(name, &cfg.behavior));
        let format = cfg.format.clone();
        let mut problem: Option<String> = None;
        match cfg.kind.to_ascii_lowercase().as_str() {
            "inline" if is_mrs(format.as_deref()) => problem = Some("inline 规则集不能是 mrs 格式".into()),
            "inline" => set.load_lines(cfg.payload.iter().map(String::as_str), ctx.geoip.as_ref()),
            "file" => match cfg.path.as_deref().map(|p| inside(ctx.dir, p)) {
                Some(Some(path)) => match std::fs::read(&path) {
                    Ok(bytes) => {
                        if let Err(e) = fill_from_bytes(&set, &bytes, format.as_deref(), ctx.geoip.as_ref()) {
                            problem = Some(format!("内容无法解析：{e:#}"));
                        }
                    }
                    Err(_) => problem = Some("本地文件读不到".into()),
                },
                Some(None) => problem = Some("路径指向数据目录之外，已忽略（只能用数据目录里的相对路径）".into()),
                None => problem = Some("没有写文件路径".into()),
            },
            "http" => match cfg.url.as_ref().filter(|u| !u.is_empty()) {
                Some(url) => {
                    let cache = set_cache_path(ctx.dir, name, url, format.as_deref());
                    let max_age = Duration::from_secs(cfg.interval.filter(|i| *i > 0).unwrap_or(86_400));
                    let mut fresh = false;
                    if let Some(body) = ctx.fetched.and_then(|f| f.bodies.get(&cache)) {
                        match fill_from_bytes(&set, body, format.as_deref(), ctx.geoip.as_ref()) {
                            Ok(()) => {
                                cache_writes.push((cache.clone(), body.clone()));
                                fresh = true;
                            }
                            Err(e) => problem = Some(format!("下载到的内容无法解析：{e:#}")),
                        }
                    }
                    if !fresh {
                        if let Ok(bytes) = std::fs::read(&cache) {
                            match fill_from_bytes(&set, &bytes, format.as_deref(), ctx.geoip.as_ref()) {
                                Ok(()) => {
                                    fresh = modified(&cache)
                                        .and_then(|t| SystemTime::now().duration_since(t).ok())
                                        .is_some_and(|age| age < max_age);
                                }
                                Err(e) => problem = problem.or(Some(format!("缓存无法解析：{e:#}"))),
                            }
                        } else if problem.is_none() {
                            problem = Some(match ctx.fetched.and_then(|f| f.errors.get(&cache)) {
                                Some(e) => format!("首次下载失败：{e}"),
                                None => "还没有下载".into(),
                            });
                        }
                    }
                    if !set.ready() {
                        retry_sets.push((set.clone(), url.clone(), cache.clone(), format.clone()));
                    }
                    if !fresh {
                        pending_sets.push(PendingSet { set: set.clone(), url: url.clone(), cache, format });
                    }
                }
                None => problem = Some("没有下载地址".into()),
            },
            other => problem = Some(format!("来源类型 {other} 不认识")),
        }
        if let Some(why) = problem {
            facts.rule_sets.push((name.clone(), why.clone(), set.ready()));
            if set.ready() {
                warnings.push(format!("规则集 {name} 用的是之前的内容：{why}"));
            } else {
                warnings.push(format!(
                    "规则集 {name} 还没有内容（{why}）：在它载入之前，经过它、按后面的规则本该直连的连接会被拒绝"
                ));
            }
        }
        sets.insert(name.clone(), set);
    }

    // ---- GEOSITE
    let all_lines = || ctx.extra_rules.iter().chain(profile.rules.iter()).chain(profile.sub_rules.values().flatten());
    let mut requests = geosite_requests(all_lines());
    requests.extend(ctx.dns_geosite.iter().map(|c| c.trim().to_ascii_lowercase()));
    requests.sort();
    requests.dedup();
    let geosite = if requests.is_empty() {
        crate::geosite::Data::Missing
    } else {
        let (data, problem) = crate::geosite::open(ctx.dir, &requests);
        if let Some(problem) = problem {
            facts.geosite_problem = Some(problem.clone());
            warnings.push(problem);
        }
        data
    };
    let lookup = |code: &str| -> Result<Option<Arc<crate::geosite::GeoSiteSet>>, String> {
        match &geosite {
            crate::geosite::Data::Missing => Ok(None),
            crate::geosite::Data::Loaded(map) => map
                .get(&code.trim().to_ascii_lowercase())
                .cloned()
                .map(Some)
                .ok_or_else(|| format!("GEOSITE 数据里没有 {code} 这个分类")),
        }
    };
    let inputs = Inputs { sets: &sets, geoip: ctx.geoip.as_ref(), geosite: &lookup, sub_rules: &profile.sub_rules };

    // ---- rules
    // A rule whose policy cannot be used stays in force and refuses; only a
    // line that cannot be understood is left out, and then the rules after
    // it decide (with nothing falling to direct at the end: see the router).
    let lines = ctx.extra_rules.iter().chain(profile.rules.iter());
    let (rules, report) = RuleEngine::build_with(lines, &inputs, |t| registry.contains(t));
    // Problems are reported in order, the user's own first. Counting those
    // needs a second pass over just those few lines.
    let (_, own) = RuleEngine::build_with(ctx.extra_rules, &inputs, |t| registry.contains(t));
    let refusal = |(line, target): &(String, String)| {
        let problem = registry.target_problem(target).unwrap_or_else(|| format!("策略 {target} 不可用"));
        format!("{line}（{problem}，命中的连接会被拒绝）")
    };
    let (own_skipped, their_skipped) = report.skipped.split_at(own.skipped.len().min(report.skipped.len()));
    let (own_refusing, their_refusing) = report.refusing.split_at(own.refusing.len().min(report.refusing.len()));
    let custom_rules = ctx.extra_rules.len() - own_skipped.iter().filter(|s| !s.starts_with("sub-rules ")).count();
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
    facts.skipped = report.skipped.clone();
    facts.refusing = report.refusing.clone();
    facts.own_skipped = own_skipped.len();
    facts.own_refusing = own_refusing.len();
    facts.has_match = rules.rules().iter().any(|r| &*r.kind == "MATCH");
    if state == RuntimeState::Profile && !facts.has_match {
        warnings.push("配置里没有兜底的 MATCH 规则：没有任何规则匹配的连接会被拒绝".to_string());
    }
    // For rules whose data is not loaded yet and lines that cannot be read
    // (see `rules`). Whether one of them stands in a connection's way is
    // decided per connection, from where the policies lead at that moment.
    registry.add_refusal(
        HOLD_TARGET,
        "前面有规则集或 GEOSITE 数据还没有载入，那条规则指向的策略现在不是直连，这个连接本来可能该走那里；按后面的规则它会直连，所以先拒绝，数据载入后自动恢复",
    );
    registry.add_refusal(
        PROGRAM_HOLD_TARGET,
        "前面有一条按程序分流的规则，这个连接的程序认不出来（系统不让读、权限不够，或同一端口有几个不同程序），那条规则指向的策略现在不是直连，这个连接可能就是那个程序的；按后面的规则它会直连，所以拒绝",
    );
    registry.add_refusal(
        UNREADABLE_TARGET,
        "前面有一条读不懂的规则（规则类型不支持、写法有误，或引用的规则集、sub-rules 不存在），它指向的策略现在不是直连，这个连接本来可能该走那里；按后面的规则它会直连，所以拒绝。改好或删掉那条规则后恢复",
    );
    let geosite_missing = matches!(geosite, crate::geosite::Data::Missing);
    // The DNS section's categories need the file as much as the rules do.
    let wants_geosite = rules.wants_geosite() || (geosite_missing && !ctx.dns_geosite.is_empty());
    if rules.wants_geosite() {
        warnings.push(
            "GEOSITE 数据还没有下载：在它就绪之前，经过 GEOSITE 规则、按后面的规则本该直连的连接会被拒绝".to_string(),
        );
    }

    // ---- can this configuration carry anything at all?
    // Deliberately narrow: the profile says where its nodes come from (a
    // `proxies:` list, or proxy providers), not one node can be used (after
    // the providers were loaded from their cache or first download), and
    // no rule leads anywhere but to a refusal. Such a runtime would refuse
    // every connection, so it must not replace one that works: this is
    // what a subscription looks like after its provider switched every
    // node to a protocol Ferry does not speak, or when its node list cannot
    // be downloaded. Anything less than that is reported and left to the
    // user, because refusing what cannot be routed is already the safe
    // outcome, and a profile without nodes (only rules, say `MATCH,REJECT`)
    // is the user's own business.
    let mut blocking = None;
    let from_providers = !profile.proxy_providers.is_empty()
        || profile.groups.iter().any(|g| !g.providers.is_empty() || g.include_all_providers);
    let declares_nodes = profile.declared_proxies > 0 || from_providers;
    if state == RuntimeState::Profile && declares_nodes && profile_nodes.is_empty() && provider_usable == 0 {
        let targets = rules.targets();
        let carries = targets.iter().any(|t| registry.peek(t).is_ok_and(|r| r.node.outbound.kind() != "Reject"));
        if !carries {
            let mut parts = Vec::new();
            if profile.declared_proxies > 0 {
                let why = first_unusable.map(|r| format!("，例如：{r}")).unwrap_or_default();
                parts.push(format!("配置里的 {} 个节点一个都用不了{why}", profile.declared_proxies));
            }
            if from_providers {
                let why: Vec<String> = registry
                    .providers
                    .iter()
                    .map(|p| match &p.load_error {
                        Some(e) if p.nodes.is_empty() => format!("{}：{e}", p.name),
                        _ if p.nodes.is_empty() => format!("{}：没有节点", p.name),
                        _ => format!("{}：{} 个节点都用不了", p.name, p.nodes.len()),
                    })
                    .collect();
                parts.push(if why.is_empty() {
                    "代理组引用的节点集（proxy-providers）在配置里不存在".to_string()
                } else {
                    format!("节点集里没有可用的节点（{}）", why.join("；"))
                });
            }
            blocking = Some(format!("{}；也没有任何规则能让连接出去，启用它只会让所有连接被拒绝", parts.join("，")));
        }
    }
    facts.blocking = blocking.clone();
    facts.geosite_pending = rules.wants_geosite();
    facts.geoip_missing = rules.wants_geoip();
    let report = match state {
        RuntimeState::Profile => crate::compat::analyze(&crate::compat::Input {
            profile,
            registry: &registry,
            facts: &facts,
            extra_rules: ctx.extra_rules,
        }),
        _ => crate::compat::Report::default(),
    };

    Loaded {
        wants_geoip: rules.wants_geoip(),
        runtime: Runtime { registry, rules, custom_rules, state },
        pending_sets,
        warnings,
        custom_skipped,
        blocking,
        cache_writes,
        plan: Plan {
            wants_geosite,
            geosite_url: profile.geox_url.geosite.clone().filter(|u| !u.is_empty()),
            retry_sets,
        },
        rule_sets: sets,
        geosite: match geosite {
            crate::geosite::Data::Loaded(map) => map,
            crate::geosite::Data::Missing => HashMap::new(),
        },
        geosite_missing,
        report,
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

/// A group's members: the ones it lists (`proxies`), then the ones it
/// gathers: every profile node (`include-all`, `include-all-proxies`) and
/// the nodes of its providers (`use`, or every provider with `include-all`
/// or `include-all-providers`). `filter`, `exclude-filter` and
/// `exclude-type` apply to the gathered ones, as in mihomo.
fn group_members(
    cfg: &GroupConfig,
    profile_nodes: &[String],
    group_names: &[&str],
    registry: &Registry,
    node_types: &HashMap<String, String>,
    warnings: &mut Vec<String>,
) -> Members {
    let filter =
        NodeFilter::new(&cfg.filter, &cfg.exclude_filter, &cfg.exclude_type, &format!("代理组 {} ", cfg.name), warnings);
    let keeps = |name: &str| {
        let kinds = [
            node_types.get(name).map(String::as_str).unwrap_or(""),
            registry.node(name).map(|n| n.outbound.kind()).unwrap_or(""),
        ];
        filter.keeps(name, kinds[0]) && (kinds[1].is_empty() || filter.keeps(name, kinds[1]))
    };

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
            if keeps(name) && !members.contains(name) {
                members.push(name.clone());
            }
        }
    }
    let mut wanted: Vec<&str> = cfg.providers.iter().map(String::as_str).collect();
    if cfg.include_all || cfg.include_all_providers {
        wanted.extend(registry.providers.iter().map(|p| p.name.as_str()));
    }
    let mut seen = HashSet::new();
    for provider in wanted {
        if !seen.insert(provider) {
            continue;
        }
        let Some(entry) = registry.provider(provider) else {
            unavailable.push((provider.to_string(), "配置里没有这个节点集（proxy-providers）".to_string()));
            continue;
        };
        if entry.nodes.is_empty() {
            let why = entry.load_error.clone().unwrap_or_else(|| "节点集是空的".into());
            unavailable.push((format!("节点集 {provider}"), why));
            continue;
        }
        for name in &entry.nodes {
            if !keeps(name) || members.contains(name) || unavailable.iter().any(|(n, _)| n == name) {
                continue;
            }
            match registry.unavailable(name) {
                Some(reason) => unavailable.push((name.clone(), reason.to_string())),
                None if registry.contains(name) => members.push(name.clone()),
                None => {}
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

fn is_mrs(format: Option<&str>) -> bool {
    format.is_some_and(|f| f.eq_ignore_ascii_case("mrs"))
}

/// Where a remote rule set is cached.
pub fn set_cache_path(dir: &Path, name: &str, url: &str, format: Option<&str>) -> PathBuf {
    let mut hasher = DefaultHasher::new();
    url.hash(&mut hasher);
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    let ext = if is_mrs(format) { "mrs" } else { "txt" };
    dir.join("rules").join(format!("{safe}-{:016x}.{ext}", hasher.finish()))
}

/// Replaces a rule set's content from a file or a download: MRS (binary),
/// YAML with `payload:`, or plain text lines.
pub fn fill_from_bytes(set: &RuleSet, bytes: &[u8], format: Option<&str>, geoip: Option<&Arc<GeoIp>>) -> Result<()> {
    if is_mrs(format) {
        let (content, count) = crate::mrs::parse(bytes, &set.behavior)?;
        set.load_mrs(content, count);
        return Ok(());
    }
    let text = String::from_utf8_lossy(bytes);
    let lines = provider_lines(&text, format)?;
    set.load_lines(lines.iter().map(String::as_str), geoip);
    Ok(())
}

/// Extracts the entries of a rule-provider file. YAML files hold them under
/// `payload:`; text files have one entry per line.
pub fn provider_lines(text: &str, format: Option<&str>) -> Result<Vec<String>> {
    let format = format.map(str::to_ascii_lowercase);
    if format.as_deref() == Some("mrs") {
        bail!("mrs 是二进制格式，不能按文本读");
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
        LoadContext { dir, dialer: Dialer::system(), direct_dialer: None, dns_geosite: &[], geoip: None, selected, extra_rules: &[], on_failure: selected, fetched: None, previous: None }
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
                dialer: Dialer::system(), direct_dialer: None, dns_geosite: &[],
                geoip: None,
                selected: &selected,
                extra_rules: &[],
                on_failure: &HashMap::new(),
                fetched: None,
                previous: None,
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
                dialer: Dialer::system(), direct_dialer: None, dns_geosite: &[],
                geoip: None,
                selected: &selected,
                extra_rules: &extra,
                on_failure: &selected,
                fetched: None,
                previous: None,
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
            &LoadContext { dir: &dir, dialer: Dialer::system(), direct_dialer: None, dns_geosite: &[], geoip: None, selected, extra_rules: &[], on_failure, fetched: None, previous: None },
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
        // the unusable one and refuses, until the user selects DIRECT. (The
        // state used to read `member-failed`; since P5 item 03 a selector
        // that waits for the user says so, and says which member it wanted.)
        let keeps = reg.group("KEEPS-DIRECT").unwrap();
        assert_eq!(keeps.members, ["DIRECT"]);
        assert_eq!(keeps.now(), "odd-1");
        let status = reg.group_status("KEEPS-DIRECT").unwrap();
        assert_eq!((status.state, status.exit.as_str()), ("needs-choice", "REJECT"));
        assert_eq!(status.wanted.as_ref().map(|(name, _)| name.as_str()), Some("odd-1"));
        assert!(status.reason.unwrap().contains("made-up-protocol"));
        assert!(keeps.select("DIRECT"));
        let status = reg.group_status("KEEPS-DIRECT").unwrap();
        assert_eq!((status.state, status.exit.as_str(), status.by_policy), ("ok", "DIRECT", false));
        assert_eq!(status.wanted, None, "the user chose: nothing is standing in for anything");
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

    /// P5 item 03: a selector that cannot be on the member that was asked
    /// for (the saved choice, or the one the profile lists first). Proxy
    /// nodes are needed, so this is for the full build.
    #[cfg(feature = "full")]
    #[test]
    fn a_selector_that_cannot_have_what_was_asked_for_stands_in_or_waits() {
        const YAML: &str = r#"
proxies:
  - {name: HK 1, type: socks5, server: 127.0.0.1, port: 1}
  - {name: HK 2, type: socks5, server: 127.0.0.1, port: 2}
  - {name: US 1, type: socks5, server: 127.0.0.1, port: 3}
  - {name: odd, type: made-up-protocol, server: s, port: 4}
proxy-groups:
  - {name: FILTERED, type: select, include-all: true, filter: HK}
  - {name: EXCLUDED, type: select, include-all: true, exclude-filter: "US|odd"}
  - {name: DIRECT-FIRST, type: select, proxies: [DIRECT], include-all: true, filter: HK}
  - {name: NEST, type: select, proxies: [DIRECT, HK 1]}
  - {name: DEEP, type: select, proxies: [NEST]}
  - {name: FIRST-GONE, type: select, proxies: [odd, DEEP, HK 2]}
  - {name: FIRST-GONE-OK, type: select, proxies: [odd, HK 2, DIRECT]}
  - {name: KEPT, type: select, proxies: [HK 1, US 1]}
rules:
  - MATCH,FILTERED
"#;
        let profile = Profile::parse(YAML).unwrap();
        let dir = std::env::temp_dir();
        let none = HashMap::new();
        let run = |selected: &HashMap<String, String>, previous: Option<&Registry>| {
            let ctx = LoadContext { dir: &dir, dialer: Dialer::system(), direct_dialer: None, dns_geosite: &[], geoip: None, selected, extra_rules: &[], on_failure: &none, fetched: None, previous };
            load(&profile, &ctx)
        };
        // (state, now, exit, wanted)
        let view = |reg: &Registry, name: &str| {
            let s = reg.group_status(name).unwrap_or_else(|| panic!("no group {name}"));
            (s.state, s.now, s.exit, s.wanted.map(|(name, _)| name))
        };
        let row = |state: &'static str, now: &str, exit: &str, wanted: Option<&str>| (state, now.to_string(), exit.to_string(), wanted.map(str::to_string));

        // US 1 is a node of the profile, saved for groups whose filters keep it out.
        let saved = pairs(&[("FILTERED", "US 1"), ("EXCLUDED", "US 1"), ("DIRECT-FIRST", "US 1"), ("KEPT", "US 1"), (GLOBAL, "nowhere")]);
        let loaded = run(&saved, None);
        let reg = &loaded.runtime.registry;
        assert_eq!(reg.group("FILTERED").unwrap().members, ["HK 1", "HK 2"]);
        assert_eq!(reg.group("EXCLUDED").unwrap().members, ["HK 1", "HK 2"]);
        assert_eq!(reg.group("DIRECT-FIRST").unwrap().members, ["DIRECT", "HK 1", "HK 2"]);
        // Never through US 1: the first member stands in, and says so.
        assert_eq!(view(reg, "FILTERED"), row("ok", "HK 1", "HK 1", Some("US 1")));
        assert_eq!(view(reg, "EXCLUDED"), row("ok", "HK 1", "HK 1", Some("US 1")));
        // Where the stand-in would be DIRECT the group waits, shown on the
        // name that is gone, which is listed with the reason.
        assert_eq!(view(reg, "DIRECT-FIRST"), row("needs-choice", "US 1", "REJECT", Some("US 1")));
        let waiting = reg.group("DIRECT-FIRST").unwrap();
        assert!(waiting.unavailable.iter().any(|(name, why)| name == "US 1" && why.contains("筛选")), "{:?}", waiting.unavailable);
        // A saved choice that is still a member is simply in force.
        assert_eq!(view(reg, "KEPT"), row("ok", "US 1", "US 1", None));

        // The member the profile lists first is unusable; the next one is a
        // group that ends on DIRECT two levels down. Nobody chose that.
        assert_eq!(reg.group("FIRST-GONE").unwrap().members, ["DEEP", "HK 2"]);
        assert_eq!(view(reg, "FIRST-GONE"), row("needs-choice", "DEEP", "REJECT", Some("odd")));
        assert_eq!(view(reg, "DEEP"), row("ok", "NEST", "DIRECT", None), "DEEP itself is on what the profile wrote");
        let reason = reg.group_status("FIRST-GONE").unwrap().reason.unwrap();
        assert!(reason.contains("odd") && reason.contains("made-up-protocol") && reason.contains("DEEP"), "{reason}");
        // The next one is a proxy node: it stands in.
        assert_eq!(view(reg, "FIRST-GONE-OK"), row("ok", "HK 2", "HK 2", Some("odd")));
        // GLOBAL with a saved choice that is gone: on its first group, which
        // stands in as long as it does not end on DIRECT.
        assert_eq!(view(reg, GLOBAL), row("ok", "FILTERED", "HK 1", Some("nowhere")));

        // NEST moves to a proxy: FIRST-GONE's stand-in is usable now.
        assert!(reg.group("NEST").unwrap().select("HK 1"));
        assert_eq!(view(reg, "FIRST-GONE"), row("ok", "DEEP", "HK 1", Some("odd")));

        // A reload (a provider update, a rule set arriving) keeps all of
        // it: where the groups were is put back, and that is not a choice.
        let saved_nest = pairs(&[("FILTERED", "US 1"), ("DIRECT-FIRST", "US 1"), ("NEST", "HK 1")]);
        let again = run(&saved_nest, Some(reg));
        let reg2 = &again.runtime.registry;
        assert_eq!(view(reg2, "FILTERED"), row("ok", "HK 1", "HK 1", Some("US 1")));
        assert_eq!(view(reg2, "DIRECT-FIRST"), row("needs-choice", "US 1", "REJECT", Some("US 1")));
        assert_eq!(view(reg2, "FIRST-GONE"), row("ok", "DEEP", "HK 1", Some("odd")));
        assert!(reg2.group("NEST").unwrap().select("DIRECT"));
        assert_eq!(view(reg2, "FIRST-GONE"), row("needs-choice", "DEEP", "REJECT", Some("odd")));
        // Without the saved choice for NEST the profile's own first member
        // (DIRECT) is what NEST is on; with a choice saved for the groups
        // themselves, everything is ordinary.
        let chosen = pairs(&[("FILTERED", "HK 2"), ("DIRECT-FIRST", "DIRECT"), ("FIRST-GONE", "DEEP")]);
        let third = run(&chosen, Some(reg2));
        let reg3 = &third.runtime.registry;
        assert_eq!(view(reg3, "FILTERED"), row("ok", "HK 2", "HK 2", None));
        assert_eq!(view(reg3, "DIRECT-FIRST"), row("ok", "DIRECT", "DIRECT", None));
        assert_eq!(view(reg3, "FIRST-GONE"), row("ok", "DEEP", "DIRECT", None), "the user chose DEEP, knowing where it leads");
    }

    /// P5 item 03: a `filter` or `exclude-filter` that is not a regular
    /// expression used to be dropped with a warning, which let every node
    /// in. Now it never lets in more than what was written.
    #[cfg(feature = "full")]
    #[test]
    fn a_filter_that_cannot_be_read_never_widens_what_a_group_or_provider_takes() {
        let none = HashMap::new();
        let loaded = load_text(
            r#"
proxies:
  - {name: HK 1, type: socks5, server: 127.0.0.1, port: 1}
  - {name: US 1, type: socks5, server: 127.0.0.1, port: 2}
proxy-providers:
  bad-exclude:
    type: inline
    exclude-filter: "HK["
    payload:
      - {name: P-HK, type: socks5, server: 127.0.0.1, port: 3}
      - {name: P-US, type: socks5, server: 127.0.0.1, port: 4}
  bad-filter:
    type: inline
    filter: "US("
    payload:
      - {name: Q-US, type: socks5, server: 127.0.0.1, port: 5}
  good:
    type: inline
    filter: "US"
    payload:
      - {name: R-HK, type: socks5, server: 127.0.0.1, port: 6}
      - {name: R-US, type: socks5, server: 127.0.0.1, port: 7}
proxy-groups:
  - {name: BAD-FILTER, type: select, include-all-proxies: true, filter: "US("}
  - {name: BAD-EXCLUDE, type: select, include-all-proxies: true, exclude-filter: "HK["}
  - {name: HALF, type: select, include-all-proxies: true, filter: "US(`^US"}
  - {name: HALF-EXCLUDE, type: select, include-all-proxies: true, exclude-filter: "HK`HK["}
  - {name: LISTED, type: select, proxies: [HK 1], include-all-proxies: true, exclude-filter: "["}
  - {name: FINE, type: select, include-all-proxies: true, filter: "HK|US", exclude-filter: "US"}
  - {name: PROVIDERS, type: select, include-all-providers: true}
rules:
  - MATCH,FINE
"#,
            &none,
            &none,
        );
        let reg = &loaded.runtime.registry;
        let members = |name: &str| reg.group(name).unwrap().members.clone();
        assert!(members("BAD-FILTER").is_empty(), "{:?}", members("BAD-FILTER"));
        assert!(members("BAD-EXCLUDE").is_empty(), "{:?}", members("BAD-EXCLUDE"));
        assert_eq!(members("HALF"), ["US 1"], "the pattern that can be read still selects");
        assert!(members("HALF-EXCLUDE").is_empty(), "one unreadable exclusion is enough not to know");
        assert_eq!(members("LISTED"), ["HK 1"], "members listed by name are not subject to the filters");
        assert_eq!(members("FINE"), ["HK 1"]);
        assert_eq!(members("PROVIDERS"), ["R-US"], "the providers with unreadable filters give nothing");
        for name in ["BAD-FILTER", "BAD-EXCLUDE", "HALF-EXCLUDE"] {
            let status = reg.group_status(name).unwrap();
            assert_eq!((status.state, status.exit.as_str()), ("empty", "REJECT"), "{name}");
        }
        // Said in so many words, for the group and for the provider.
        let said = |parts: &[&str]| loaded.warnings.iter().any(|w| parts.iter().all(|p| w.contains(p)));
        assert!(said(&["代理组 BAD-FILTER", "筛选", "US(", "不匹配任何节点"]), "{:?}", loaded.warnings);
        assert!(said(&["代理组 BAD-EXCLUDE", "排除", "HK[", "一个节点都不收"]), "{:?}", loaded.warnings);
        assert!(said(&["节点集 bad-exclude", "排除", "HK["]), "{:?}", loaded.warnings);
        assert!(said(&["节点集 bad-filter", "筛选", "US("]), "{:?}", loaded.warnings);
        assert!(!loaded.warnings.iter().any(|w| w.contains("已忽略")), "nothing is ignored any more");
    }
}
