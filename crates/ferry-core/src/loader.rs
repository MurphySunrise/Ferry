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
use crate::dispatcher::Runtime;
use crate::geoip::GeoIp;
use crate::proxies::{Group, GroupKind, Registry, GLOBAL};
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
    /// The user's own rules that did not take effect, each with the reason.
    pub custom_skipped: Vec<String>,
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

pub fn load(profile: &Profile, ctx: &LoadContext<'_>) -> Loaded {
    let mut warnings = profile.warnings.clone();
    let mut registry = Registry::default();

    // ---- nodes
    let (direct, reject) = builtins(&ctx.dialer);
    registry.add_node(direct);
    registry.add_node(reject.clone());
    registry.add_node(Arc::new(Renamed { name: "REJECT-DROP", inner: reject }));

    let mut skipped_nodes = Vec::new();
    let mut profile_nodes = Vec::new();
    for cfg in &profile.proxies {
        match build_node(cfg, &ctx.dialer) {
            Ok(node) => {
                if registry.add_proxy_node(node, &cfg.server, &ctx.dialer) {
                    profile_nodes.push(cfg.name.clone());
                } else {
                    skipped_nodes.push(format!("节点 {} 重名，只保留第一个", cfg.name));
                }
            }
            Err(e) => skipped_nodes.push(format!("节点 {} 已跳过：{}", cfg.name, e)),
        }
    }
    warnings.extend(summarize(skipped_nodes, 8));

    // ---- groups
    // Only groups that will actually exist may be referenced by other groups.
    let group_names: Vec<&str> = profile
        .groups
        .iter()
        .filter(|g| GroupKind::parse(&g.kind).is_some())
        .map(|g| g.name.as_str())
        .collect();
    for cfg in &profile.groups {
        let Some(kind) = GroupKind::parse(&cfg.kind) else {
            warnings.push(format!("代理组 {} 的类型 {} 暂不支持，已跳过", cfg.name, cfg.kind));
            continue;
        };
        if !cfg.providers.is_empty() {
            warnings.push(format!("代理组 {} 引用了节点集（use），当前版本不支持，这部分成员缺失", cfg.name));
        }
        let members = group_members(cfg, &profile_nodes, &group_names, &registry, &mut warnings);
        let mut group = Group::new(&cfg.name, kind, members);
        if let Some(url) = cfg.url.as_ref().filter(|u| !u.is_empty()) {
            group.url = url.clone();
        }
        if let Some(interval) = cfg.interval {
            group.interval = interval;
        }
        if let Some(tolerance) = cfg.tolerance {
            group.tolerance = tolerance.min(u16::MAX as u64) as u16;
        }
        if kind == GroupKind::Selector {
            if let Some(saved) = ctx.selected.get(&cfg.name) {
                group.select(saved);
            }
        }
        if !registry.add_group(group) {
            warnings.push(format!("代理组 {} 与已有名字重复，已跳过", cfg.name));
        }
    }

    let mut global_members = registry.group_order.clone();
    global_members.extend(registry.node_order.iter().cloned());
    let global = Group::new(GLOBAL, GroupKind::Selector, global_members);
    if let Some(saved) = ctx.selected.get(GLOBAL) {
        global.select(saved);
    }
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
    let lines = ctx.extra_rules.iter().chain(profile.rules.iter());
    let (rules, mut skipped) = RuleEngine::build(lines, &sets, ctx.geoip.as_ref(), |t| registry.contains(t));
    // Skipped rules are reported in order, the user's own first. Counting
    // them needs a second pass over just those few lines.
    let custom_skipped: Vec<String> = {
        let (_, own) = RuleEngine::build(ctx.extra_rules, &sets, ctx.geoip.as_ref(), |t| registry.contains(t));
        skipped.drain(..own.len().min(skipped.len())).collect()
    };
    let custom_rules = ctx.extra_rules.len() - custom_skipped.len();
    if !custom_skipped.is_empty() {
        warnings.push(format!("自定义规则里有 {} 条没有生效：", custom_skipped.len()));
        warnings.extend(summarize(custom_skipped.clone(), 8));
    }
    if !skipped.is_empty() {
        let total = skipped.len();
        warnings.push(format!("有 {total} 条规则没有生效："));
        warnings.extend(summarize(skipped, 8));
    }
    let uses_geoip = rules.rules().iter().any(|r| &*r.kind == "GEOIP" && !r.payload.eq_ignore_ascii_case("LAN"));

    Loaded {
        runtime: Runtime { registry, rules, custom_rules },
        pending_sets,
        wants_geoip: uses_geoip && ctx.geoip.is_none(),
        warnings,
        custom_skipped,
    }
}

fn group_members(
    cfg: &GroupConfig,
    profile_nodes: &[String],
    group_names: &[&str],
    registry: &Registry,
    warnings: &mut Vec<String>,
) -> Vec<String> {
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
    let mut missing = Vec::new();
    for name in &cfg.proxies {
        if name == &cfg.name {
            continue;
        }
        if registry.contains(name) || group_names.contains(&name.as_str()) {
            if !members.contains(name) {
                members.push(name.clone());
            }
        } else {
            missing.push(name.clone());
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
    if !missing.is_empty() {
        warnings.push(format!(
            "代理组 {} 里有 {} 个成员不存在（可能是不支持的节点），已去掉：{}",
            cfg.name,
            missing.len(),
            missing.iter().take(5).cloned().collect::<Vec<_>>().join("、")
        ));
    }
    if members.is_empty() {
        warnings.push(format!("代理组 {} 没有可用成员，临时用 DIRECT 代替", cfg.name));
        members.push("DIRECT".to_string());
    }
    members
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
        LoadContext { dir, dialer: Dialer::system(), geoip: None, selected, extra_rules: &[] }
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
        let loaded = load(&profile, &ctx(&dir, &selected));
        let reg = &loaded.runtime.registry;

        assert_eq!(reg.group_order, ["PROXY", "AUTO", "ALL"]);
        let proxy = reg.group("PROXY").unwrap();
        assert_eq!(proxy.members, ["AUTO", "DIRECT"], "the unsupported node is dropped");
        assert_eq!(proxy.now(), "DIRECT", "saved selection is restored");
        let auto = reg.group("AUTO").unwrap();
        assert_eq!((auto.members.clone(), auto.interval, auto.tolerance), (vec!["DIRECT".to_string()], 120, 20));
        assert!(reg.group(GLOBAL).unwrap().members.contains(&"REJECT-DROP".to_string()));
        assert_eq!(reg.resolve("REJECT-DROP").unwrap().0.outbound.kind(), "Reject");

        assert_eq!(loaded.runtime.rules.rules().len(), 5, "the rule with an unknown policy is dropped");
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
            &LoadContext { dir: &dir, dialer: Dialer::system(), geoip: None, selected: &selected, extra_rules: &extra },
        );
        let rules: Vec<String> =
            loaded.runtime.rules.rules().iter().map(|r| format!("{},{},{}", r.kind, r.payload, r.target)).collect();
        assert_eq!(
            rules,
            [
                "PROCESS-NAME,Skydive,PROXY",
                "DOMAIN-SUFFIX,example.com,REJECT",
                "DOMAIN-SUFFIX,example.com,DIRECT",
                "MATCH,,PROXY",
            ]
        );
        assert_eq!(loaded.runtime.custom_rules, 2);
        assert!(loaded.runtime.rules.uses_process());
        assert_eq!(loaded.custom_skipped.len(), 2, "{:?}", loaded.custom_skipped);
        assert!(loaded.custom_skipped[0].starts_with("PROCESS-NAME,Other,NOT-A-GROUP"));
        assert!(loaded.custom_skipped[1].starts_with("MADE-UP,x,PROXY"));
        // The subscription's own bad rule is reported separately.
        assert!(loaded.warnings.iter().any(|w| w.contains("gone.test")));
        assert!(!loaded.custom_skipped.iter().any(|w| w.contains("gone.test")));
    }

    #[test]
    fn empty_profile_still_routes_direct() {
        let dir = std::env::temp_dir();
        let selected = HashMap::new();
        let loaded = load(&Profile::default(), &ctx(&dir, &selected));
        assert!(loaded.runtime.rules.rules().is_empty());
        assert_eq!(loaded.runtime.registry.resolve("DIRECT").unwrap().1, ["DIRECT"]);
        assert_eq!(loaded.runtime.registry.resolve(GLOBAL).unwrap().1, ["DIRECT", GLOBAL]);
        assert!(loaded.warnings.is_empty());
    }
}
