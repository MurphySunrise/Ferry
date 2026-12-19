//! Clash-format profile parsing.
//!
//! Parsing is deliberately forgiving: a subscription with one malformed node
//! or an unknown key should still load. Each list entry is decoded on its own
//! and a bad entry is skipped with a warning.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use ferry_common::ProxyConfig;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Default)]
pub struct Profile {
    pub general: General,
    pub dns: DnsSection,
    /// The `dns:` mapping as written, for the DNS layer's own reader
    /// (`ferry_dns::RawDnsConfig`), which knows every key. `None` when the
    /// profile has no such mapping.
    pub dns_raw: Option<Value>,
    pub tun: TunSection,
    pub proxies: Vec<ProxyConfig>,
    /// How many entries `proxies:` has in the file, including the ones that
    /// could not be read at all.
    pub declared_proxies: usize,
    pub groups: Vec<GroupConfig>,
    pub rules: Vec<String>,
    pub rule_providers: BTreeMap<String, RuleProviderConfig>,
    /// `proxy-providers:` by name.
    pub proxy_providers: BTreeMap<String, ProxyProviderConfig>,
    /// `sub-rules:` lists by name, for SUB-RULE.
    pub sub_rules: BTreeMap<String, Vec<String>>,
    pub geox_url: GeoxUrl,
    /// Human-readable notes about things that were skipped while parsing.
    pub warnings: Vec<String>,
    /// Keys the profile writes that Ferry does not read (or reads from its
    /// own settings instead), for the compatibility report. Keys of single
    /// `proxies:` entries are not here: which ones a node reads depends on
    /// its protocol (see `compat`).
    pub unknown_keys: Vec<UnknownKey>,
    /// The top-level keys as written, for checks on sections Ferry does not
    /// keep (`tun:`, `hosts:`, the ports).
    pub top_keys: Vec<String>,
}

/// Where an [`UnknownKey`] was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyScope {
    /// The top level. `settings` is true for keys Ferry knows but takes
    /// from its own settings instead (`mixed-port`, `mode`, `tun`, …).
    Top { settings: bool },
    Group(String),
    RuleProvider(String),
    ProxyProvider(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownKey {
    pub scope: KeyScope,
    pub key: String,
}

/// Top-level keys the loader reads. Keep in step with [`Profile::parse`],
/// `dns::plan` (`dns`, `ipv6`) and `listeners::parse`.
pub const TOP_KEYS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "rules",
    "rule-providers",
    "proxy-providers",
    "sub-rules",
    "dns",
    "ipv6",
    "geox-url",
    "listeners",
];

/// Top-level keys that mean something to Clash but that Ferry takes from
/// its own settings (or does not need): reported as such, not as unknown.
pub const TOP_SETTINGS_KEYS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "allow-lan",
    "bind-address",
    "mode",
    "log-level",
    "tun",
    "external-controller",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "secret",
    "profile",
    "geodata-mode",
    "geo-auto-update",
    "geo-update-interval",
    "unified-delay",
    "tcp-concurrent",
    "find-process-mode",
    "keep-alive-interval",
    "keep-alive-idle",
    "disable-keep-alive",
];

/// The keys of a `proxy-groups:` entry that [`GroupConfig`] reads.
pub const GROUP_KEYS: &[&str] = &[
    "name",
    "type",
    "proxies",
    "use",
    "url",
    "interval",
    "tolerance",
    "filter",
    "exclude-filter",
    "include-all",
    "include-all-proxies",
    "include-all-providers",
    "exclude-type",
    "on-failure",
];

/// The keys of a `rule-providers:` entry that [`RuleProviderConfig`] reads.
pub const RULE_PROVIDER_KEYS: &[&str] = &["type", "behavior", "format", "url", "path", "interval", "payload"];

/// The keys of a `proxy-providers:` entry that [`ProxyProviderConfig`] reads.
pub const PROXY_PROVIDER_KEYS: &[&str] =
    &["type", "url", "path", "interval", "filter", "exclude-filter", "exclude-type", "health-check", "override", "payload"];

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct General {
    pub mixed_port: Option<u16>,
    pub port: Option<u16>,
    pub socks_port: Option<u16>,
    pub allow_lan: Option<bool>,
    pub mode: Option<String>,
    pub log_level: Option<String>,
    pub ipv6: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct DnsSection {
    pub enable: Option<bool>,
    pub ipv6: Option<bool>,
    pub fake_ip_range: Option<String>,
    #[serde(deserialize_with = "string_list")]
    pub fake_ip_filter: Vec<String>,
    #[serde(deserialize_with = "string_list")]
    pub nameserver: Vec<String>,
    #[serde(deserialize_with = "string_list")]
    pub default_nameserver: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct TunSection {
    pub enable: Option<bool>,
    pub mtu: Option<u16>,
    /// Not used (Ferry's TUN mode answers DNS itself); read for the
    /// compatibility report.
    #[serde(deserialize_with = "string_list")]
    pub dns_hijack: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct GeoxUrl {
    pub mmdb: Option<String>,
    pub geosite: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct GroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, deserialize_with = "string_list")]
    pub proxies: Vec<String>,
    /// Proxy providers whose nodes are members (`use`).
    #[serde(default, rename = "use", deserialize_with = "string_list")]
    pub providers: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub tolerance: Option<u64>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub exclude_filter: Option<String>,
    #[serde(default)]
    pub include_all: bool,
    #[serde(default)]
    pub include_all_proxies: bool,
    #[serde(default)]
    pub include_all_providers: bool,
    /// Node types to leave out, `|`-separated (`ss|http`).
    #[serde(default)]
    pub exclude_type: Option<String>,
    /// Ferry extension: what the group does when it has no usable member,
    /// `reject` (the default) or `direct`. The user's own setting wins.
    #[serde(default)]
    pub on_failure: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RuleProviderConfig {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default = "default_behavior")]
    pub behavior: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default, deserialize_with = "string_list")]
    pub payload: Vec<String>,
}

/// One entry of `proxy-providers:`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyProviderConfig {
    /// `http`, `file` or `inline`.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Seconds between updates of an `http` provider; 0 or absent: never.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub interval: Option<u64>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub exclude_filter: Option<String>,
    #[serde(default)]
    pub exclude_type: Option<String>,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    /// Fields set on every node: `additional-prefix`, `additional-suffix`,
    /// and any node field (`udp`, `skip-cert-verify`...).
    #[serde(default, rename = "override")]
    pub override_: Option<serde_json::Map<String, Value>>,
    /// The nodes of an `inline` provider.
    #[serde(default)]
    pub payload: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct HealthCheckConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub url: Option<String>,
    /// Seconds.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub interval: Option<u64>,
    /// Milliseconds.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub timeout: Option<u64>,
    /// Only test while a group using the provider is in use (default true).
    #[serde(default)]
    pub lazy: Option<bool>,
    /// `204`, `200/204`, `200-299`: answers that count as working.
    #[serde(default, deserialize_with = "scalar_opt")]
    pub expected_status: Option<String>,
}

fn lenient_u64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    })
}

fn scalar_opt<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(scalar_to_string(&Value::deserialize(d)?))
}

fn default_behavior() -> String {
    "classical".into()
}

/// Accepts a missing key, `null`, a single scalar or a list of scalars.
fn string_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Null => Vec::new(),
        Value::Array(items) => items.iter().filter_map(scalar_to_string).collect(),
        other => scalar_to_string(&other).into_iter().collect(),
    })
}

fn scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Parses YAML text into a JSON value tree, resolving anchors and `<<` merges.
pub fn yaml_to_json(text: &str) -> Result<Value> {
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).context("YAML 语法错误")?;
    doc.apply_merge().context("YAML 合并键（<<）无法展开")?;
    serde_json::to_value(&doc).context("YAML 内容无法转换")
}

impl Profile {
    pub fn parse(text: &str) -> Result<Profile> {
        let doc = yaml_to_json(text)?;
        let Value::Object(map) = doc else {
            anyhow::bail!("配置文件的顶层不是键值表，可能不是 Clash 格式的订阅");
        };

        let mut warnings = Vec::new();
        // Only the scalar top-level keys: cloning the whole document here
        // would copy every proxy and rule just to read six settings.
        let scalars: serde_json::Map<String, Value> = map
            .iter()
            .filter(|(_, v)| !v.is_array() && !v.is_object())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let general: General = serde_json::from_value(Value::Object(scalars)).unwrap_or_else(|e| {
            warnings.push(format!("通用设置有无法识别的值，已用默认值：{e}"));
            General::default()
        });

        let mut profile = Profile {
            general,
            dns: section(&map, "dns", &mut warnings),
            dns_raw: map.get("dns").filter(|v| v.is_object()).cloned(),
            tun: section(&map, "tun", &mut warnings),
            geox_url: section(&map, "geox-url", &mut warnings),
            ..Default::default()
        };

        profile.declared_proxies = list(&map, "proxies").len();
        for (i, item) in list(&map, "proxies").iter().enumerate() {
            match ProxyConfig::deserialize(item) {
                Ok(p) if !p.name.is_empty() => profile.proxies.push(p),
                Ok(_) => warnings.push(format!("第 {} 个节点没有名字，已跳过", i + 1)),
                Err(e) => warnings.push(format!("第 {} 个节点无法解析，已跳过：{e}", i + 1)),
            }
        }
        for (i, item) in list(&map, "proxy-groups").iter().enumerate() {
            match GroupConfig::deserialize(item) {
                Ok(g) => profile.groups.push(g),
                Err(e) => warnings.push(format!("第 {} 个代理组无法解析，已跳过：{e}", i + 1)),
            }
        }
        profile.rules = list(&map, "rules").iter().filter_map(scalar_to_string).collect();

        if let Some(Value::Object(providers)) = map.get("rule-providers") {
            for (name, item) in providers {
                match serde_json::from_value::<RuleProviderConfig>(item.clone()) {
                    Ok(p) => {
                        profile.rule_providers.insert(name.clone(), p);
                    }
                    Err(e) => warnings.push(format!("规则集 {name} 无法解析，已跳过：{e}")),
                }
            }
        }
        match map.get("proxy-providers") {
            Some(Value::Object(providers)) => {
                for (name, item) in providers {
                    match serde_json::from_value::<ProxyProviderConfig>(item.clone()) {
                        Ok(p) => {
                            profile.proxy_providers.insert(name.clone(), p);
                        }
                        Err(e) => warnings.push(format!("节点集 {name} 无法解析，已跳过：{e}")),
                    }
                }
            }
            None | Some(Value::Null) => {}
            Some(_) => warnings.push("proxy-providers 不是键值表，已忽略".into()),
        }
        match map.get("sub-rules") {
            Some(Value::Object(lists)) => {
                for (name, item) in lists {
                    let lines = match item {
                        Value::Array(items) => items.iter().filter_map(scalar_to_string).collect(),
                        _ => {
                            warnings.push(format!("sub-rules 里的 {name} 不是列表，已忽略"));
                            continue;
                        }
                    };
                    profile.sub_rules.insert(name.clone(), lines);
                }
            }
            None | Some(Value::Null) => {}
            Some(_) => warnings.push("sub-rules 不是键值表，已忽略".into()),
        }

        profile.warnings = warnings;
        profile.top_keys = map.keys().cloned().collect();
        profile.unknown_keys = unknown_keys(&map);
        Ok(profile)
    }
}

/// The keys of the profile that are not in the lists above.
fn unknown_keys(map: &serde_json::Map<String, Value>) -> Vec<UnknownKey> {
    let mut out = Vec::new();
    for key in map.keys() {
        if TOP_KEYS.contains(&key.as_str()) {
            continue;
        }
        // Includes keys that only hold a YAML anchor (`pg: &pg {...}`): they
        // are reported too, as information, since nothing tells them apart.
        let settings = TOP_SETTINGS_KEYS.contains(&key.as_str());
        out.push(UnknownKey { scope: KeyScope::Top { settings }, key: key.clone() });
    }
    let entry_keys = |item: &Value, known: &[&str], scope: KeyScope, out: &mut Vec<UnknownKey>| {
        if let Value::Object(fields) = item {
            for key in fields.keys().filter(|k| !known.contains(&k.as_str())) {
                out.push(UnknownKey { scope: scope.clone(), key: key.clone() });
            }
        }
    };
    for item in list(map, "proxy-groups") {
        let name = item.get("name").and_then(scalar_to_string).unwrap_or_default();
        entry_keys(item, GROUP_KEYS, KeyScope::Group(name), &mut out);
    }
    for (section, known, scope) in [
        ("rule-providers", RULE_PROVIDER_KEYS, KeyScope::RuleProvider as fn(String) -> KeyScope),
        ("proxy-providers", PROXY_PROVIDER_KEYS, KeyScope::ProxyProvider as fn(String) -> KeyScope),
    ] {
        if let Some(Value::Object(entries)) = map.get(section) {
            for (name, item) in entries {
                entry_keys(item, known, scope(name.clone()), &mut out);
            }
        }
    }
    out
}

fn section<T: DeserializeOwned + Default>(
    map: &serde_json::Map<String, Value>,
    key: &str,
    warnings: &mut Vec<String>,
) -> T {
    match map.get(key) {
        None | Some(Value::Null) => T::default(),
        Some(v) => serde_json::from_value(v.clone()).unwrap_or_else(|e| {
            warnings.push(format!("{key} 部分有无法识别的值，已用默认值：{e}"));
            T::default()
        }),
    }
}

fn list<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> &'a [Value] {
    match map.get(key) {
        Some(Value::Array(items)) => items,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
mixed-port: 7890
allow-lan: false
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [223.5.5.5, "https://doh.pub/dns-query"]
  fake-ip-filter:
    - "*.lan"
pg: &pg {type: url-test, url: "http://www.gstatic.com/generate_204", interval: 300}
proxies:
  - {name: hk1, type: ss, server: a.example.com, port: 8388, cipher: aes-128-gcm, password: x, udp: true}
  - {name: jp1, type: trojan, server: b.example.com, port: "443", password: y}
  - {type: ss, server: nameless}
  - not-a-map
proxy-groups:
  - {name: PROXY, type: select, proxies: [AUTO, hk1, jp1, DIRECT]}
  - {name: AUTO, <<: *pg, proxies: [hk1, jp1]}
rule-providers:
  ads: {type: http, behavior: domain, url: "https://example.com/ads.yaml", interval: 86400}
rules:
  - RULE-SET,ads,REJECT
  - DOMAIN-SUFFIX,google.com,PROXY
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
"#;

    #[test]
    fn parses_a_typical_profile() {
        let p = Profile::parse(SAMPLE).unwrap();
        assert_eq!(p.general.mixed_port, Some(7890));
        assert_eq!(p.proxies.len(), 2);
        assert_eq!(p.declared_proxies, 4, "unreadable entries count as declared");
        assert_eq!(p.proxies[1].port, 443);
        assert_eq!(p.groups.len(), 2);
        assert_eq!(p.groups[1].kind, "url-test");
        assert_eq!(p.groups[1].interval, Some(300));
        assert_eq!(p.groups[0].on_failure, None);
        let p2 = Profile::parse("proxy-groups:\n  - {name: G, type: select, proxies: [DIRECT], on-failure: direct}\n").unwrap();
        assert_eq!(p2.groups[0].on_failure.as_deref(), Some("direct"));
        assert_eq!(p.rules.len(), 4);
        assert_eq!(p.rule_providers["ads"].behavior, "domain");
        assert_eq!(p.dns.nameserver.len(), 2);
        assert_eq!(p.warnings.len(), 2, "{:?}", p.warnings);
    }

    #[test]
    fn parses_proxy_providers_and_sub_rules() {
        let p = Profile::parse(
            r#"
proxy-providers:
  remote:
    type: http
    url: "http://127.0.0.1:1/p.yaml"
    interval: "3600"
    filter: "HK|JP"
    health-check: {enable: true, url: "http://x.test/gen", interval: 300, lazy: false, expected-status: 204, timeout: 3000}
    override: {additional-prefix: "[R] ", udp: true}
  local: {type: inline, payload: [{name: a, type: ss, server: s, port: 1}]}
  broken: {url: x}
proxy-groups:
  - {name: G, type: select, use: [remote, local], include-all-providers: true, exclude-type: "ss|http"}
sub-rules:
  s1: ["DOMAIN,a.test,G", "MATCH,DIRECT"]
  bad: 3
rules:
  - SUB-RULE,(NETWORK,tcp),s1
"#,
        )
        .unwrap();
        let remote = &p.proxy_providers["remote"];
        assert_eq!((remote.kind.as_str(), remote.interval), ("http", Some(3600)));
        let hc = remote.health_check.as_ref().unwrap();
        assert!(hc.enable && hc.lazy == Some(false));
        assert_eq!((hc.expected_status.as_deref(), hc.timeout, hc.interval), (Some("204"), Some(3000), Some(300)));
        assert_eq!(remote.override_.as_ref().unwrap()["additional-prefix"], "[R] ");
        assert_eq!(p.proxy_providers["local"].payload.len(), 1);
        assert!(!p.proxy_providers.contains_key("broken"));
        assert_eq!(p.groups[0].providers, ["remote", "local"]);
        assert!(p.groups[0].include_all_providers);
        assert_eq!(p.groups[0].exclude_type.as_deref(), Some("ss|http"));
        assert_eq!(p.sub_rules["s1"], ["DOMAIN,a.test,G", "MATCH,DIRECT"]);
        assert_eq!(p.warnings.len(), 2, "{:?}", p.warnings);
    }

    #[test]
    fn rejects_non_profile_text() {
        assert!(Profile::parse("just some text").is_err());
        assert!(Profile::parse("{{{").is_err());
    }
}
