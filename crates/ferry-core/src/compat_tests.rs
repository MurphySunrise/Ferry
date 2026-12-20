//! The compatibility report, item by item, with made-up profiles. Nodes
//! point at `.test` names and loopback; nothing is dialled.

use std::collections::HashMap;
use std::path::Path;

use ferry_common::Dialer;

use super::*;
use crate::config::Profile;
use crate::loader::{self, LoadContext, Loaded};

fn load_with(yaml: &str, extra_rules: &[String]) -> Loaded {
    let profile = Profile::parse(yaml).unwrap();
    let none = HashMap::new();
    let dir = std::env::temp_dir().join(format!("ferry-compat-{}", std::process::id()));
    loader::load(
        &profile,
        &LoadContext {
            dir: Path::new(&dir),
            dialer: Dialer::system(),
            direct_dialer: None,
            dns_geosite: &[],
            geoip: None,
            selected: &none,
            extra_rules,
            on_failure: &none,
            fetched: None,
            previous: None,
        },
    )
}

fn report(yaml: &str) -> Report {
    load_with(yaml, &[]).report
}

fn of(report: &Report, category: Category) -> Vec<&Finding> {
    report.findings.iter().filter(|f| f.category == category).collect()
}

/// The one finding of `category` whose message contains `text`.
fn find<'r>(report: &'r Report, category: Category, text: &str) -> &'r Finding {
    let found: Vec<&Finding> = of(report, category).into_iter().filter(|f| f.message.contains(text)).collect();
    assert_eq!(found.len(), 1, "{category:?} / {text}: {:#?}", report.findings);
    found[0]
}

fn none_of(report: &Report, category: Category, text: &str) {
    assert!(
        !of(report, category).iter().any(|f| f.message.contains(text)),
        "{category:?} should not mention {text}: {:#?}",
        report.findings
    );
}

const SS: &str = "type: ss, server: a.test, port: 8388, cipher: aes-128-gcm, password: p";
const TROJAN: &str = "type: trojan, server: b.test, port: 443, password: p";

#[test]
fn a_clean_profile_needs_no_decision() {
    let r = report(&format!(
        r#"
proxies:
  - {{name: hk, {SS}}}
  - {{name: jp, {TROJAN}, sni: b.test}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [AUTO, hk, jp, DIRECT]}}
  - {{name: AUTO, type: url-test, proxies: [hk, jp], interval: 300}}
rules:
  - DOMAIN-SUFFIX,example.test,PROXY
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
"#
    ));
    assert_eq!(r.verdict(), "ok", "{:#?}", r.findings);
    assert_eq!(r.count(Severity::Warning), 0);
    // A missing GeoIP database is downloaded by itself: information only.
    assert_eq!(find(&r, Category::Rules, "GeoIP").severity, Severity::Info);
    // Ordinary rules to DIRECT are the user's business.
    assert!(of(&r, Category::Direct).is_empty(), "{:#?}", r.findings);
    let s = &r.summary;
    assert_eq!((s.nodes_declared, s.nodes_loaded, s.groups, s.groups_empty, s.rules), (2, 2, 2, 0, 4));
}

#[test]
fn item_1_nodes_are_counted_and_what_does_not_load_is_named() {
    let r = report(&format!(
        r#"
proxies:
  - {{name: a, {SS}}}
  - {{name: b, {SS}}}
  - {{name: a, {TROJAN}}}
  - not-a-map
  - {{type: ss, server: nameless.test}}
  - {{name: bad-uuid, type: vless, server: c.test, port: 443, uuid: nope}}
  - {{name: bad-uuid-2, type: vless, server: c.test, port: 443, uuid: nope}}
proxy-groups:
  - {{name: G, type: select, proxies: [a, b]}}
rules:
  - MATCH,G
"#
    ));
    assert_eq!(r.summary.nodes_declared, 7);
    assert_eq!(r.summary.nodes_loaded, 2);
    let unreadable = find(&r, Category::Nodes, "无法读取");
    assert!(unreadable.message.starts_with('2'), "{}", unreadable.message);
    assert_eq!(unreadable.items.len(), 2);
    assert_eq!(find(&r, Category::Nodes, "重名").items, ["a"]);
    let wrong = find(&r, Category::Nodes, "uuid");
    assert_eq!((wrong.severity, wrong.items.len()), (Severity::Warning, 2), "grouped by reason");
    assert!(wrong.message.contains("不会改成直连"));
    assert_eq!(r.verdict(), "warning");
}

#[test]
fn item_1_providers_without_nodes() {
    let r = report(&format!(
        r#"
proxy-providers:
  empty: {{type: inline, payload: []}}
  never: {{type: http, url: "http://127.0.0.1:9/never.yaml"}}
  odd: {{type: inline, payload: [{{name: x, type: hysteria2, server: s.test, port: 1}}]}}
  fine: {{type: inline, payload: [{{name: y, {SS}}}]}}
proxy-groups:
  - {{name: G, type: select, use: [empty, never, odd, fine]}}
rules:
  - MATCH,G
"#
    ));
    assert_eq!((r.summary.providers, r.summary.provider_nodes, r.summary.provider_nodes_loaded), (4, 2, 1));
    find(&r, Category::Nodes, "节点集 empty 没有节点");
    assert!(find(&r, Category::Nodes, "节点集 never 没有节点").message.contains("还没有下载"));
    find(&r, Category::Nodes, "节点集 odd 的 1 个节点一个都用不了");
    none_of(&r, Category::Nodes, "fine");
    // The provider's node of an unknown protocol is in 13.2, with where it is.
    assert_eq!(find(&r, Category::Protocols, "hysteria2").location.as_deref(), Some("proxy-providers › odd"));
}

#[test]
fn item_2_unsupported_protocols_options_and_group_types() {
    let r = report(&format!(
        r#"
proxies:
  - {{name: h1, type: hysteria2, server: a.test, port: 443, password: p}}
  - {{name: h2, type: hysteria2, server: a.test, port: 444, password: p}}
  - {{name: t1, type: tuic, server: a.test, port: 443}}
  - {{name: v1, type: vless, server: a.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, flow: xtls-rprx-vision}}
  - {{name: ok, {SS}}}
proxy-groups:
  - {{name: CHAIN, type: relay, proxies: [ok]}}
  - {{name: G, type: select, proxies: [h1, h2, t1, v1, ok]}}
rules:
  - DOMAIN,a.test,CHAIN
  - MATCH,G
"#
    ));
    let hy = find(&r, Category::Protocols, "不支持 hysteria2 协议");
    assert_eq!(hy.items, ["h1", "h2"]);
    assert_eq!(hy.location.as_deref(), Some("proxies"));
    find(&r, Category::Protocols, "不支持 tuic 协议");
    assert_eq!(find(&r, Category::Protocols, "flow").items, ["v1"]);
    let relay = find(&r, Category::Protocols, "relay");
    assert_eq!(relay.location.as_deref(), Some("proxy-groups › CHAIN"));
    // The rule to the relay group refuses; that is a rule not taking effect.
    assert!(find(&r, Category::Rules, "CHAIN").items[0].contains("rules #1"));
    assert!(r.findings.iter().all(|f| f.severity != Severity::Blocking));
}

#[test]
fn item_3_settings_that_are_not_read() {
    let r = report(&format!(
        r#"
mixed-port: 7890
mode: global
external-controller: 127.0.0.1:9090
hosts: {{"router.lan": 192.168.1.1}}
authentication: ["u:p"]
sniffer: {{enable: true}}
some-future-key: 1
anchors: &a {{interval: 300}}
proxies:
  - {{name: n1, {TROJAN}, client-fingerprint: chrome, tfo: true}}
  - {{name: n2, {TROJAN}, tfo: true}}
  - {{name: n3, {SS}, dialer-proxy: HOP}}
proxy-groups:
  - {{name: G, type: load-balance, proxies: [n1, n2], strategy: consistent-hashing, lazy: true}}
  - {{name: H, type: select, proxies: [n3], on-failure: sideways, hidden: true}}
  - {{name: HOP, type: select, proxies: [n1]}}
rule-providers:
  r1: {{type: inline, behavior: domain, payload: [a.test], proxy: G}}
rules:
  - MATCH,G
"#
    ));
    let settings = find(&r, Category::Fields, "由 Ferry 自己的设置决定");
    assert_eq!(settings.severity, Severity::Info);
    for key in ["mixed-port", "mode", "external-controller"] {
        assert!(settings.items.iter().any(|k| k == key), "{key}: {:?}", settings.items);
    }
    let unknown = find(&r, Category::Fields, "不认识这些顶层设置");
    for key in ["sniffer", "some-future-key", "anchors"] {
        assert!(unknown.items.iter().any(|k| k == key), "{key}: {:?}", unknown.items);
    }
    // Keys whose loss changes behaviour are warnings of their own.
    assert_eq!(find(&r, Category::Fields, "hosts").severity, Severity::Warning);
    assert_eq!(find(&r, Category::Fields, "authentication").severity, Severity::Warning);
    // Per group key, per provider key, per node key.
    assert!(find(&r, Category::Fields, "strategy").items.contains(&"G".to_string()));
    find(&r, Category::Fields, "lazy");
    assert_eq!(find(&r, Category::Fields, "hidden").items, ["H"]);
    assert_eq!(find(&r, Category::Fields, "规则集的 proxy").items, ["r1"]);
    assert_eq!(find(&r, Category::Fields, "节点设置 tfo").items, ["n1", "n2"]);
    assert_eq!(find(&r, Category::Fields, "节点设置 client-fingerprint").items, ["n1"]);
    // Keys the protocol reads are not reported.
    none_of(&r, Category::Fields, "节点设置 password");
    none_of(&r, Category::Fields, "节点设置 cipher");
    // An on-failure value that cannot be read.
    assert_eq!(find(&r, Category::Fields, "sideways").location.as_deref(), Some("proxy-groups › H"));
    // dialer-proxy is about where the connection to the server goes.
    let chained = find(&r, Category::Direct, "dialer-proxy");
    assert_eq!((chained.severity, chained.items.clone()), (Severity::Warning, vec!["n3".to_string()]));
}

#[test]
fn item_4_rules_that_do_not_take_effect() {
    let own: Vec<String> = vec!["MADE-UP,x,DIRECT".into(), "DOMAIN,own.test,GONE".into()];
    let r = load_with(
        &format!(
            r#"
proxies:
  - {{name: n, {SS}}}
  - {{name: h, type: hysteria2, server: a.test, port: 1}}
proxy-groups:
  - {{name: G, type: select, proxies: [n]}}
rule-providers:
  remote: {{type: http, behavior: domain, url: "http://127.0.0.1:9/never.txt"}}
rules:
  - IP-ASN,13335,G
  - IP-ASN,15169,G
  - IP-CIDR,not-a-net,G
  - GEOSITE,google,G
  - RULE-SET,remote,G
  - DOMAIN,h.test,h
  - MATCH,G
  - DOMAIN,late.test,DIRECT
"#
        ),
        &own,
    )
    .report;
    let asn = find(&r, Category::Rules, "IP-ASN");
    assert_eq!(asn.items, ["rules #1：IP-ASN,13335,G", "rules #2：IP-ASN,15169,G"]);
    let bad = find(&r, Category::Rules, "网段格式无效");
    assert_eq!(bad.location.as_deref(), Some("rules #3"));
    find(&r, Category::Rules, "GEOSITE 数据还没有下载");
    let set = find(&r, Category::Rules, "规则集 remote 还没有内容");
    assert_eq!((set.severity, set.location.as_deref()), (Severity::Warning, Some("rule-providers › remote")));
    // A rule to a node that cannot be used refuses what it matches.
    assert_eq!(find(&r, Category::Rules, "h 用不了").items, ["rules #6：DOMAIN,h.test,h"]);
    assert_eq!(find(&r, Category::Rules, "MATCH 后面").location.as_deref(), Some("rules #7"));
    // The user's own rules are located as such.
    assert_eq!(find(&r, Category::Rules, "MADE-UP").items, ["自定义规则 #1：MADE-UP,x,DIRECT"]);
    assert_eq!(find(&r, Category::References, "GONE").items, ["自定义规则 #2：DOMAIN,own.test,GONE"]);
    assert_eq!((r.summary.rules, r.summary.rules_skipped), (8, 4));
}

#[test]
fn item_5_missing_groups_providers_and_lists() {
    let yaml = format!(
        r#"
proxies:
  - {{name: n, {SS}}}
proxy-groups:
  - {{name: G, type: select, proxies: [n, GHOST, ALSO-GONE], use: [nowhere]}}
sub-rules:
  s1: ["DOMAIN,a.test,G"]
rules:
  - DOMAIN,x.test,NOPE
  - DOMAIN,y.test,NOPE
  - RULE-SET,missing-set,G
  - SUB-RULE,(NETWORK,tcp),no-list
  - MATCH,G
listeners:
  - {{name: in, type: mixed, port: 17991, proxy: NOT-THERE}}
"#
    );
    let r = report(&yaml);
    let members = find(&r, Category::References, "代理组 G 引用的 2 个节点或代理组在配置里没有");
    assert_eq!(members.items, ["GHOST", "ALSO-GONE"]);
    assert_eq!(find(&r, Category::References, "use").items, ["nowhere"]);
    let nope = find(&r, Category::References, "NOPE");
    assert!(nope.message.contains("2 条规则"), "{}", nope.message);
    assert_eq!(nope.items, ["rules #1：DOMAIN,x.test,NOPE", "rules #2：DOMAIN,y.test,NOPE"]);
    assert_eq!(find(&r, Category::References, "missing-set").location.as_deref(), Some("rules #3"));
    find(&r, Category::References, "no-list");
    // Listeners: checked by the core with the section it parsed.
    let section = crate::listeners::parse(&yaml);
    let loaded = load_with(&yaml, &[]);
    let refs = listener_refs(&section, &loaded.runtime.registry);
    assert_eq!(refs.len(), 1);
    assert_eq!((refs[0].category, refs[0].location.as_deref()), (Category::References, Some("listeners › in")));
}

#[test]
fn item_6_empty_groups_say_why_and_what_happens() {
    let r = report(&format!(
        r#"
proxies:
  - {{name: hk, {SS}}}
  - {{name: odd, type: hysteria2, server: a.test, port: 1}}
proxy-groups:
  - {{name: NONE, type: select, proxies: []}}
  - {{name: FILTERED, type: select, include-all: true, filter: "^jp"}}
  - {{name: UNUSABLE, type: url-test, proxies: [odd]}}
  - {{name: LENIENT, type: select, proxies: [odd], on-failure: direct}}
  - {{name: OK, type: select, proxies: [hk]}}
rules:
  - MATCH,OK
"#
    ));
    assert_eq!(r.summary.groups_empty, 4);
    assert!(find(&r, Category::EmptyGroups, "NONE").message.contains("没有写成员"));
    assert!(find(&r, Category::EmptyGroups, "FILTERED").message.contains("筛选条件"));
    let unusable = find(&r, Category::EmptyGroups, "UNUSABLE");
    assert!(unusable.message.contains("odd") && unusable.message.contains("拒绝"), "{}", unusable.message);
    assert!(find(&r, Category::EmptyGroups, "LENIENT").message.contains("直连"));
    none_of(&r, Category::EmptyGroups, "代理组 OK");
    // The lenient one goes direct right now: that is flagged as such.
    assert_eq!(find(&r, Category::Direct, "LENIENT").severity, Severity::Warning);
}

#[test]
fn item_7_circles_between_groups_and_sub_rules() {
    let r = report(
        r#"
proxy-groups:
  - {name: A, type: select, proxies: [B, DIRECT]}
  - {name: B, type: select, proxies: [A]}
  - {name: SELF, type: select, proxies: [SELF, DIRECT]}
sub-rules:
  s1: ["SUB-RULE,(NETWORK,udp),s2", "MATCH,A"]
  s2: ["SUB-RULE,(NETWORK,udp),s1"]
rules:
  - SUB-RULE,(NETWORK,udp),s1
  - MATCH,A
"#,
    );
    find(&r, Category::Cycles, "互相引用");
    assert_eq!(find(&r, Category::Cycles, "SELF").location.as_deref(), Some("proxy-groups › SELF"));
    let sub = find(&r, Category::Cycles, "引用了自己");
    assert!(sub.location.as_deref().unwrap().starts_with("sub-rules › "), "{sub:?}");
}

#[test]
fn item_9_ports_clash_with_each_other_and_with_the_machine() {
    let yaml = r#"
mixed-port: 7890
port: 7890
socks-port: 17994
dns: {listen: "0.0.0.0:17994"}
listeners:
  - {name: on-mixed, type: mixed, port: 17990}
  - {name: first, type: http, port: 17991}
  - {name: second, type: socks, port: 17991}
  - {name: taken, type: mixed, port: 17992}
  - {name: kept, type: mixed, port: 17993}
  - {name: ours, type: mixed, port: 17995}
  - {name: weird, type: redir, port: 17996}
  - {name: off, type: mixed, port: 17997}
"#;
    let profile = Profile::parse(yaml).unwrap();
    let section = crate::listeners::parse(yaml);
    let overrides: BTreeMap<String, bool> = [("off".to_string(), false)].into_iter().collect();
    let kept: SocketAddr = "127.0.0.1:17993".parse().unwrap();
    let running = vec![("kept".to_string(), kept)];
    let ctx = PortContext { mixed_port: 17990, allow_lan: false, overrides: &overrides, running: &running, pid: 4242 };
    let probe = |addr: SocketAddr| -> Vec<PortHolder> {
        let holder = |pid: u32, name: &str| PortHolder { local: addr, pid, name: name.into() };
        match addr.port() {
            17992 => vec![holder(77, "otherd")],
            17993 => vec![holder(4242, "ferry")],
            17995 => vec![holder(4242, "ferry")],
            _ => Vec::new(),
        }
    };
    let found = ports(&profile, &section, &ctx, &probe);
    let r = Report { summary: Summary::default(), findings: found };
    let at = |name: &str| format!("listeners › {name}");
    assert!(find(&r, Category::Ports, "on-mixed").message.contains("混合端口"));
    assert_eq!(find(&r, Category::Ports, "「second」").location, Some(at("second")));
    assert!(!r.findings.iter().any(|f| f.location == Some(at("first"))), "the first listener keeps its port");
    let taken = find(&r, Category::Ports, "「taken」");
    assert!(taken.message.contains("otherd") && taken.message.contains("77"), "{}", taken.message);
    assert!(!r.findings.iter().any(|f| f.location == Some(at("kept"))), "a running listener keeps its socket");
    assert!(find(&r, Category::Ports, "「ours」").message.contains("Ferry 自己"));
    assert!(!r.findings.iter().any(|f| f.location == Some(at("off"))), "turned off by the user");
    assert_eq!(find(&r, Category::Fields, "「weird」").severity, Severity::Warning);
    // The profile's own port keys: Clash would clash, Ferry does not open them.
    let keys = find(&r, Category::Ports, "mixed-port 和 port");
    assert_eq!(keys.severity, Severity::Info);
    assert!(find(&r, Category::Ports, "socks-port 和 dns.listen").message.contains("Ferry 不打开"));
    assert!(find(&r, Category::Ports, "mixed-port 7890 不生效").message.contains("17990"));
    assert!(r.findings.iter().all(|f| f.severity != Severity::Blocking), "ports never block");
}

#[test]
fn item_10_what_may_go_direct_is_flagged_not_judged() {
    let r = report(&format!(
        r#"
proxies:
  - {{name: hk, {SS}}}
  - {{name: home, type: direct}}
  - {{name: odd, type: hysteria2, server: a.test, port: 1}}
proxy-groups:
  - {{name: SAFE, type: select, proxies: [hk], on-failure: direct}}
  - {{name: GONE, type: select, proxies: [odd], on-failure: direct}}
  - {{name: FAST, type: url-test, proxies: [hk, DIRECT]}}
  - {{name: FB-FIRST, type: fallback, proxies: [DIRECT, hk]}}
  - {{name: FB-LAST, type: fallback, proxies: [hk, DIRECT]}}
  - {{name: PICK, type: select, proxies: [DIRECT, hk]}}
  - {{name: LB, type: load-balance, proxies: [hk, home]}}
rules:
  - GEOIP,CN,DIRECT
  - DOMAIN-SUFFIX,cn,DIRECT
  - DOMAIN-SUFFIX,lan,home
  - IP-CIDR,0.0.0.0/0,DIRECT,no-resolve
  - DST-PORT,443,DIRECT
  - NETWORK,udp,DIRECT
  - DOMAIN-KEYWORD,a,DIRECT
  - MATCH,DIRECT
"#
    ));
    assert_eq!(find(&r, Category::Direct, "SAFE").severity, Severity::Info);
    assert_eq!(find(&r, Category::Direct, "GONE").severity, Severity::Warning);
    assert_eq!(find(&r, Category::Direct, "FAST").severity, Severity::Warning);
    assert_eq!(find(&r, Category::Direct, "FB-FIRST").severity, Severity::Warning);
    assert_eq!(find(&r, Category::Direct, "FB-LAST").severity, Severity::Info);
    assert_eq!(find(&r, Category::Direct, "PICK").severity, Severity::Info);
    assert!(find(&r, Category::Direct, "LB").message.contains("home"));
    assert_eq!(find(&r, Category::Direct, "类型是 direct").items, ["home"]);
    for (rule, why) in [("rules #4", "所有地址"), ("rules #5", "443"), ("rules #6", "UDP"), ("rules #7", "关键词")] {
        let f = find(&r, Category::Direct, why);
        assert_eq!((f.severity, f.location.as_deref()), (Severity::Warning, Some(rule)));
    }
    // Ordinary direct rules are not flagged.
    for rule in ["rules #1", "rules #2", "rules #3"] {
        assert!(!r.findings.iter().any(|f| f.location.as_deref() == Some(rule)), "{rule}");
    }
    assert_eq!(find(&r, Category::Direct, "MATCH,DIRECT").severity, Severity::Info);
}

#[test]
fn item_11_what_may_break_the_network() {
    // Nodes that all fail, but a DIRECT rule: loads, with a warning.
    let r = report(
        r#"
proxies:
  - {name: odd, type: hysteria2, server: a.test, port: 1}
proxy-groups:
  - {name: A, type: select, proxies: [odd]}
  - {name: B, type: url-test, proxies: [odd]}
tun: {enable: true, dns-hijack: ["any:53"]}
dns: {enable: false}
rules:
  - DOMAIN,lan.test,DIRECT
  - MATCH,A
"#,
    );
    find(&r, Category::Outage, "没有一个节点能用");
    find(&r, Category::Outage, "所有代理组现在都走不通");
    assert!(find(&r, Category::Outage, "兜底规则指向的代理组 A").message.contains("拒绝"));
    assert_eq!(find(&r, Category::Outage, "dns-hijack").severity, Severity::Info);
    assert_eq!(r.verdict(), "warning");

    // No MATCH, and MATCH to something that does not exist.
    let r = report("proxies:\n  - {name: n, type: direct}\nrules:\n  - DOMAIN,a.test,n\n");
    find(&r, Category::Outage, "没有兜底的 MATCH");
    let r = report("rules:\n  - DOMAIN,a.test,DIRECT\n  - MATCH,NOWHERE\n");
    find(&r, Category::Outage, "兜底规则指向的策略用不了");

    // A profile that can carry nothing at all is the one blocking case
    // here, as it was before the report existed.
    let loaded = load_with("proxies:\n  - {name: odd, type: hysteria2, server: a.test, port: 1}\nrules:\n  - MATCH,odd\n", &[]);
    assert!(loaded.blocking.is_some());
    assert_eq!(loaded.report.verdict(), "blocking");
    let blocking = find(&loaded.report, Category::Outage, "不会启用");
    assert_eq!(blocking.severity, Severity::Blocking);
    assert_eq!(loaded.report.count(Severity::Blocking), 1);
}

#[test]
fn item_8_dns_findings_are_sorted_into_the_report() {
    let problem = |code: &'static str| ferry_dns::DnsProblem { code, message: "m".into() };
    let f = dns_finding(&problem("enhanced-mode-ignored"), false);
    assert_eq!((f.severity, f.category, f.location.as_deref()), (Severity::Warning, Category::Dns, Some("dns")));
    assert!(f.message.contains("enhanced-mode"));
    assert_eq!(dns_finding(&problem("unknown-key"), false).category, Category::Fields);
    assert_eq!(dns_finding(&problem("listen-ignored"), false).severity, Severity::Info);
    assert_eq!(dns_finding(&problem("fake-ip-range-overlaps-local"), false).category, Category::Outage);
    let f = dns_finding(&problem("respect-rules-needs-proxy-server-nameserver"), true);
    assert_eq!((f.severity, f.category), (Severity::Blocking, Category::Dns));
}

#[test]
fn every_warning_is_new_after_an_update_only_if_it_was_not_there() {
    let base = format!("proxies:\n  - {{name: n, {SS}}}\nproxy-groups:\n  - {{name: G, type: select, proxies: [n]}}\nrules:\n  - MATCH,G\n");
    let before = report(&format!("{base}  - DOMAIN,a.test,GONE\n"));
    let mut after = report(&format!("{base}  - DOMAIN,a.test,GONE\n  - IP-ASN,1,G\n"));
    after.mark_new(&before);
    assert!(after.has_new_problems());
    assert!(!find(&after, Category::References, "GONE").new);
    assert!(find(&after, Category::Rules, "IP-ASN").new);
    let mut same = report(&format!("{base}  - DOMAIN,a.test,GONE\n"));
    same.mark_new(&before);
    assert!(!same.has_new_problems());
}

/// P5 item 02: what makes a finding the same problem in the next version of
/// a profile, and which new findings hold an update back.
#[test]
fn an_update_is_held_by_new_risks_and_not_by_the_same_problem_moved_or_recounted() {
    let finding = |severity, category, message: &str, at: &str| Finding::new(severity, category, message).at(at);
    let same = |a: &Finding, b: &Finding| a.identity() == b.identity();
    let (w, i) = (Severity::Warning, Severity::Info);

    // The position of a rule and a count are not part of the problem ...
    let rule = finding(i, Category::Direct, "兜底规则是 MATCH,DIRECT：没有匹配到其他规则的连接都直连", "rules #57");
    assert!(same(&rule, &finding(i, Category::Direct, &rule.message, "rules #58")));
    let nodes = finding(w, Category::Protocols, "不支持 hysteria2 协议：8 个节点用不了；它们不会被选用，也不会改成直连", "proxies");
    assert!(same(&nodes, &finding(w, Category::Protocols, &nodes.message.replace("8 个", "12 个"), "proxies")));
    let refused = Finding::new(w, Category::Rules, "规则指向的 HK1 用不了（没有可用成员）：2 条规则命中的连接会被拒绝");
    assert!(same(&refused, &Finding::new(w, Category::Rules, refused.message.replace("2 条", "3 条"))));
    // ... names, reasons, ports, addresses and the place are.
    assert!(!same(&refused, &Finding::new(w, Category::Rules, refused.message.replace("HK1", "HK2"))));
    assert!(!same(&nodes, &finding(w, Category::Protocols, &nodes.message.replace("hysteria2", "tuic"), "proxies")));
    assert!(!same(&nodes, &finding(w, Category::Nodes, &nodes.message, "proxies")));
    let broad = |ports: &str| {
        let message = format!("这条直连规则范围很大（所有发往 {ports} 端口的连接）：这些连接都会直连，排在它后面的规则管不到它们");
        finding(w, Category::Direct, &message, "rules #3")
    };
    assert!(!same(&broad("80"), &broad("443")) && !same(&broad("80"), &broad("443、80")));
    let group = |name: &str| finding(i, Category::Direct, &format!("代理组 {name} 默认选中直连（配置把直连列在第一个）"), &format!("proxy-groups › {name}"));
    assert!(!same(&group("组 1"), &group("组 2")));
    let port = |n: u16| finding(w, Category::Ports, &format!("端口 {n} 已被其他程序占用，监听器「x」不会启动"), "listeners › x");
    assert!(!same(&port(18101), &port(18102)));

    // Risky: every warning, and everything about direct connections.
    assert!(nodes.risky() && rule.risky() && group("G").risky());
    assert!(!finding(i, Category::Fields, "Ferry 不认识这些顶层设置，已忽略", "顶层").risky());
    assert!(!finding(i, Category::Rules, "MATCH 后面还有 3 条规则，它们永远不会用到", "rules #9").risky());

    // New: not in the version before and not accepted before.
    let before = Report { findings: vec![nodes.clone()], ..Default::default() };
    let unknown = finding(i, Category::Fields, "Ferry 不认识这些顶层设置，已忽略", "顶层");
    let mut after = Report { findings: vec![finding(w, Category::Protocols, &nodes.message.replace("8 个", "9 个"), "proxies"), unknown, rule.clone()], ..Default::default() };
    after.mark_new(&before);
    assert_eq!(after.findings.iter().map(|f| f.new).collect::<Vec<_>>(), [false, true, true]);
    assert_eq!(after.new_risks().map(|f| f.message.as_str()).collect::<Vec<_>>(), [rule.message.as_str()], "the new info line is no risk");
    assert!(after.has_new_problems());
    let json = after.to_json();
    assert_eq!(json["newRisks"], json!(1));
    let marked: Vec<bool> = json["findings"].as_array().unwrap().iter().map(|f| f["risk"] == json!(true)).collect();
    assert_eq!(marked.iter().filter(|m| **m).count(), 1);
    assert_eq!(after.new_risks_json()[0]["message"], json!(rule.message));
    after.mark_new_given(&before, &[finding(i, Category::Direct, &rule.message, "rules #2").identity()]);
    assert!(!after.has_new_problems(), "accepted before, at another position");
    assert_eq!(after.to_json()["newRisks"], json!(0));
}

/// Everything at once, the way a large subscription mixes it, plus the shape
/// the API sends.
#[test]
fn a_big_mixed_profile() {
    let mut yaml = String::from("mixed-port: 7890\nmode: rule\nhosts: {a.lan: 10.0.0.1}\nproxies:\n");
    for i in 0..60 {
        yaml.push_str(&format!("  - {{name: ss-{i}, {SS}, udp: true, tfo: true}}\n"));
    }
    for i in 0..40 {
        yaml.push_str(&format!("  - {{name: hy-{i}, type: hysteria2, server: h.test, port: 443}}\n"));
    }
    yaml.push_str("  - {name: ss-0, type: ss, server: dup.test, port: 1, cipher: aes-128-gcm, password: p}\n  - broken\n");
    yaml.push_str(
        r#"proxy-providers:
  inline: {type: inline, payload: [{name: p-1, type: trojan, server: t.test, port: 443, password: p}, {name: p-2, type: tuic, server: t.test, port: 1}]}
proxy-groups:
  - {name: PROXY, type: select, proxies: [AUTO, HK, DIRECT, MISSING], use: [inline, gone]}
  - {name: AUTO, type: url-test, include-all-proxies: true, filter: "^ss-", lazy: true}
  - {name: HK, type: fallback, proxies: [hy-0, hy-1, AUTO]}
  - {name: EMPTY, type: select, include-all: true, filter: "^nothing"}
  - {name: LOOP1, type: select, proxies: [LOOP2]}
  - {name: LOOP2, type: select, proxies: [LOOP1, DIRECT]}
  - {name: CHAIN, type: relay, proxies: [ss-1, ss-2]}
rule-providers:
  remote: {type: http, behavior: classical, url: "http://127.0.0.1:9/r.yaml"}
rules:
  - RULE-SET,remote,PROXY
  - DOMAIN-SUFFIX,example.test,PROXY
  - IP-ASN,13335,PROXY
  - DOMAIN,chain.test,CHAIN
  - DOMAIN,x.test,NOT-A-GROUP
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - IP-CIDR,0.0.0.0/0,DIRECT
  - MATCH,PROXY
  - DOMAIN,never.test,PROXY
"#,
    );
    for i in 0..500 {
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,site{i}.test,PROXY\n"));
    }
    let loaded = load_with(&yaml, &[]);
    assert!(loaded.blocking.is_none(), "warnings never refuse a profile");
    let r = &loaded.report;
    assert_eq!(r.verdict(), "warning");
    assert_eq!(r.count(Severity::Blocking), 0);
    for category in [
        Category::Nodes,
        Category::Protocols,
        Category::Fields,
        Category::Rules,
        Category::References,
        Category::EmptyGroups,
        Category::Cycles,
        Category::Direct,
    ] {
        assert!(!of(r, category).is_empty(), "{category:?}: {:#?}", r.findings);
    }
    let s = &r.summary;
    assert_eq!((s.nodes_declared, s.nodes_loaded), (102, 60));
    assert_eq!((s.provider_nodes, s.provider_nodes_loaded), (2, 1));
    assert_eq!((s.groups, s.rules), (7, 510));
    // 40 nodes of one protocol: one finding, the names cut short.
    let hy = find(r, Category::Protocols, "hysteria2");
    assert_eq!((hy.items.len(), hy.count), (MAX_ITEMS, 40));
    assert!(hy.message.contains("40 个节点"));
    // 60 nodes with the same unknown key: one finding too.
    assert_eq!(find(r, Category::Fields, "节点设置 tfo").count, 60);

    let json = r.to_json();
    assert_eq!(json["verdict"], "warning");
    assert_eq!(json["counts"]["blocking"], 0);
    assert_eq!(json["counts"]["warning"].as_u64().unwrap() as usize, r.count(Severity::Warning));
    assert_eq!(json["summary"]["nodesDeclared"], 102);
    assert_eq!(json["categories"].as_array().unwrap().len(), 11);
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), r.findings.len());
    assert_eq!(findings[0]["item"], "13.1", "in the order of the task list");
    let items: Vec<&str> = findings.iter().map(|f| f["item"].as_str().unwrap()).collect();
    let mut sorted = items.clone();
    sorted.sort_by_key(|i| i.trim_start_matches("13.").parse::<u32>().unwrap());
    assert_eq!(items, sorted);
    assert!(findings.iter().all(|f| f["message"].as_str().is_some_and(|m| !m.is_empty())));
}

#[test]
fn unreadable_text_is_one_blocking_finding() {
    let r = Report::unreadable("YAML 语法错误");
    assert_eq!(r.verdict(), "blocking");
    assert!(r.blocking_text().contains("YAML"));
}

/// The check, the staged import and update, and consent, through the HTTP
/// API of a core running in a temporary directory, with a loopback
/// subscription server. Only loopback ports; nothing on the machine changes.
mod through_the_api {
    use serde_json::{json, Value};

    use crate::core::testing::*;

    struct Api {
        base: String,
        secret: String,
        client: reqwest::Client,
    }

    impl Api {
        async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
            let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
            let mut request = self.client.request(method, format!("{}{path}", self.base)).bearer_auth(&self.secret);
            if let Some(body) = body {
                request = request.header("content-type", "application/json").body(body.to_string());
            }
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            let text = response.text().await.unwrap();
            (status, serde_json::from_str(&text).unwrap_or(Value::Null))
        }
    }

    fn warnings_of(report: &Value) -> Vec<String> {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["severity"] == "warning")
            .map(|f| f["message"].as_str().unwrap().to_string())
            .collect()
    }

    const CLEAN: &str = "proxies:\n  - {name: n, type: ss, server: a.test, port: 8388, cipher: aes-128-gcm, password: p}\nproxy-groups:\n  - {name: G, type: select, proxies: [n]}\nrules:\n  - MATCH,G\n";

    /// With a listener that cannot run: found only by the port check, which
    /// must compare the same way for the stored version and the new one.
    fn with_warnings() -> String {
        let more = CLEAN.replace("rules:\n", "  - {name: h, type: hysteria2, server: h.test, port: 1}\nrules:\n  - DOMAIN,x.test,NOPE\n");
        format!("listeners:\n  - {{name: odd, type: redir, port: 17999}}\n{more}")
    }

    #[tokio::test]
    async fn check_then_import_or_update_with_consent() {
        let dir = TempDir::new("compat-api");
        let core = start(&dir, json!({})).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api {
            base: format!("http://{}", listener.local_addr().unwrap()),
            secret: core.secret.clone(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
        };
        let server = crate::api::serve(core.clone(), listener);
        let profiles = || core.profiles.list().len();

        // A clean profile: nothing to decide, imported with its token.
        let (status, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "content": CLEAN }))).await;
        assert_eq!((status, checked["report"]["verdict"].as_str()), (200, Some("ok")), "{checked}");
        let stage = checked["stage"].as_str().unwrap().to_string();
        let (status, imported) =
            api.call("POST", "/ferry/profiles", Some(json!({ "stage": stage, "name": "clean" }))).await;
        assert_eq!(status, 200, "{imported}");
        assert_eq!((imported["name"].as_str(), imported["report"]["verdict"].as_str()), (Some("clean"), Some("ok")));
        assert_eq!(core.active_profile().as_deref(), imported["id"].as_str(), "the first profile is put to use");
        // A token is used once.
        let (status, _) = api.call("POST", "/ferry/profiles", Some(json!({ "stage": stage }))).await;
        assert_eq!(status, 400);

        // Warnings: the import needs the user's consent.
        let (_, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "content": with_warnings() }))).await;
        let report = &checked["report"];
        assert_eq!(report["verdict"], "warning");
        let warnings = warnings_of(report);
        assert!(warnings.iter().any(|w| w.contains("hysteria2")) && warnings.iter().any(|w| w.contains("NOPE")), "{warnings:?}");
        let stage = checked["stage"].as_str().unwrap().to_string();
        let (status, refused) = api.call("POST", "/ferry/profiles", Some(json!({ "stage": stage }))).await;
        assert_eq!(status, 409, "{refused}");
        assert!(refused["message"].as_str().unwrap().contains("确认"));
        assert_eq!(profiles(), 1, "nothing stored without consent");
        let (status, imported) =
            api.call("POST", "/ferry/profiles", Some(json!({ "stage": stage, "accept": true }))).await;
        assert_eq!((status, imported["report"]["verdict"].as_str()), (200, Some("warning")));
        assert_eq!(profiles(), 2);

        // A profile that can carry nothing: blocking, no token, not stored.
        let blocking = "proxies:\n  - {name: h, type: hysteria2, server: h.test, port: 1}\nrules:\n  - MATCH,h\n";
        let (_, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "content": blocking }))).await;
        assert_eq!((checked["report"]["verdict"].as_str(), checked["stage"].is_null()), (Some("blocking"), true));
        let (status, _) = api.call("POST", "/ferry/profiles", Some(json!({ "content": blocking }))).await;
        assert_eq!(status, 400);
        // Text that is not a profile, and a DNS section the DNS layer cannot
        // run: blocking as well; DNS warnings are not.
        let (_, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "content": "just text" }))).await;
        assert_eq!(checked["report"]["verdict"], "blocking");
        let dns = |section: &str| format!("dns:\n{section}{CLEAN}");
        let (_, checked) = api
            .call("POST", "/ferry/profiles/check", Some(json!({ "content": dns("  respect-rules: true\n  nameserver: ['udp://127.0.0.1:9']\n") })))
            .await;
        let blocking: Vec<&Value> =
            checked["report"]["findings"].as_array().unwrap().iter().filter(|f| f["severity"] == "blocking").collect();
        assert!(!blocking.is_empty() && blocking.iter().all(|f| f["category"] == "dns"), "{checked}");
        let (_, checked) = api
            .call("POST", "/ferry/profiles/check", Some(json!({ "content": dns("  enhanced-mode: redir-host\n  nameserver: ['udp://127.0.0.1:9']\n") })))
            .await;
        assert_eq!(checked["report"]["verdict"], "warning");
        assert!(checked["report"]["findings"].as_array().unwrap().iter().any(|f| f["category"] == "dns" && f["message"].as_str().unwrap().contains("enhanced-mode")));
        assert_eq!(profiles(), 2, "a check stores nothing");

        // A port already taken on this machine (here by the test itself,
        // which is this process: reported as one of Ferry's own ports).
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let yaml = format!("listeners:\n  - {{name: extra, type: mixed, port: {port}}}\n{CLEAN}");
        let (_, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "content": yaml }))).await;
        let ports: Vec<&Value> =
            checked["report"]["findings"].as_array().unwrap().iter().filter(|f| f["category"] == "ports").collect();
        assert_eq!(ports.len(), 1, "{checked}");
        assert!(ports[0]["message"].as_str().unwrap().contains(&port.to_string()));
        drop(taken);

        // Without a token, as before: imported, with the report attached.
        let (status, legacy) = api.call("POST", "/ferry/profiles", Some(json!({ "content": with_warnings() }))).await;
        assert_eq!((status, legacy["report"]["verdict"].as_str()), (200, Some("warning")));
        assert_eq!(profiles(), 3);

        server.abort();
        core.shutdown().await;
    }

    #[tokio::test]
    async fn an_update_with_new_problems_needs_consent_and_old_ones_do_not() {
        let dir = TempDir::new("compat-update");
        let core = start(&dir, json!({})).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api {
            base: format!("http://{}", listener.local_addr().unwrap()),
            secret: core.secret.clone(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
        };
        let server = crate::api::serve(core.clone(), listener);
        let sub = Subscription::new(CLEAN).await;
        let (status, meta) = api.call("POST", "/ferry/profiles", Some(json!({ "url": sub.url }))).await;
        assert_eq!(status, 200, "{meta}");
        let id = meta["id"].as_str().unwrap().to_string();
        let running = core.dispatcher.runtime.load_full();

        // The subscription now brings problems.
        sub.serve(200, &with_warnings());
        let (_, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "id": id, "update": true }))).await;
        let report = &checked["report"];
        assert_eq!(report["verdict"], "warning", "{checked}");
        let new: Vec<&Value> = report["findings"].as_array().unwrap().iter().filter(|f| f["new"] == true).collect();
        assert!(new.len() >= 2, "{report}");
        let stage = checked["stage"].as_str().unwrap().to_string();
        let path = format!("/ferry/profiles/{id}/update");
        let (status, _) = api.call("POST", &path, Some(json!({ "stage": stage }))).await;
        assert_eq!(status, 409);
        assert_eq!(core.profiles.read(&id).unwrap(), CLEAN, "the stored file is unchanged");
        assert!(std::sync::Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "and so is the running configuration");
        // A token cannot update another profile, or be used as an import.
        let (status, _) = api.call("POST", "/ferry/profiles", Some(json!({ "stage": stage, "accept": true }))).await;
        assert_eq!(status, 400);
        let (_, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "id": id, "update": true }))).await;
        let stage = checked["stage"].as_str().unwrap().to_string();
        let (status, updated) = api.call("POST", &path, Some(json!({ "stage": stage, "accept": true }))).await;
        assert_eq!((status, updated["report"]["verdict"].as_str()), (200, Some("warning")));
        assert_eq!(core.profiles.read(&id).unwrap(), with_warnings());

        // The same problems again: nothing new, no question asked.
        let (_, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "id": id, "update": true }))).await;
        assert!(checked["report"]["findings"].as_array().unwrap().iter().all(|f| f["new"].is_null()), "{checked}");
        let stage = checked["stage"].as_str().unwrap().to_string();
        let (status, _) = api.call("POST", &path, Some(json!({ "stage": stage }))).await;
        assert_eq!(status, 200);
        // An update without a body works as it always did.
        let (status, updated) = api.call("POST", &path, None).await;
        assert_eq!((status, updated["id"].as_str()), (200, Some(id.as_str())));
        // The stored profile can be checked as it is.
        let (status, checked) = api.call("POST", "/ferry/profiles/check", Some(json!({ "id": id }))).await;
        assert_eq!((status, checked["report"]["verdict"].as_str(), checked["stage"].is_null()), (200, Some("warning"), true));

        server.abort();
        core.shutdown().await;
    }
}
