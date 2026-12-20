//! The compatibility report: what in a profile will not take effect as
//! written, worked out before the profile is put to use (task list, 13).
//!
//! The loader builds the report ([`analyze`]) from the profile and from what
//! building the runtime found out ([`Facts`]); the core adds what only it
//! knows: the DNS layer's findings ([`dns_finding`]), the ports and the
//! listeners ([`ports`], [`listener_refs`]). It is one list of findings, each
//! with a severity, the item of section 13 it belongs to ([`Category`]), a
//! message for the user and where in the profile it is.
//!
//! Severities:
//! - `blocking`: the profile must not replace the running configuration.
//!   These are exactly the cases the core refused before this report
//!   existed: text that is not a profile, a profile that can carry nothing
//!   at all (`Loaded::blocking`), a DNS section the DNS layer cannot run. No
//!   finding of this module blocks on its own: a profile that loaded before
//!   still loads.
//! - `warning`: something will not do what the profile says (a node, rule,
//!   group, port or setting). Ferry handles it safely (what cannot be routed
//!   is refused, never sent direct), but the user should know; the GUI asks
//!   before it imports such a profile.
//! - `info`: worth knowing, nothing to decide.
//!
//! An update of a stored profile (P5 item 02) is checked against the version
//! it replaces. What the update brings that the stored version does not have
//! and the user has not accepted for this profile before is `new`
//! ([`Report::mark_new_given`], by [`Finding::identity`]). Of the new
//! findings, these need the user's word before the update is applied,
//! whoever asked for the update ([`Finding::risky`]):
//! - every `warning` (and `blocking`, which is refused outright);
//! - every finding of [`Category::Direct`], also an `info` one: it says that
//!   connections may now leave directly (a catch-all to DIRECT, a group that
//!   starts on DIRECT or falls back to it, a `type: direct` node).
//!
//! `info` findings of the other categories never hold an update back.
//!
//! The messages flag; they do not judge. A rule to DIRECT is the user's
//! choice, so only rules that send (almost) everything direct are called
//! out, and a profile's own `on-failure: direct` is reported as what it is.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;

use serde::Serialize;
use serde_json::{json, Value};

use crate::config::{KeyScope, Profile};
use crate::listeners;
use crate::process::PortHolder;
use crate::proxies::{GroupKind, OnFailure, PolicySource, Registry};
use crate::rules::PortSet;

/// One finding lists at most this many names; `count` has the full number.
const MAX_ITEMS: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Blocking,
    Warning,
    Info,
}

/// The items 13.1 to 13.11 of the task list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    /// 13.1 How many nodes there are and how many load.
    Nodes,
    /// 13.2 Protocols (and group types, protocol options) not supported.
    Protocols,
    /// 13.3 Settings that are not read.
    Fields,
    /// 13.4 Rules that do not take effect.
    Rules,
    /// 13.5 References to groups, nodes, providers or lists that are missing.
    References,
    /// 13.6 Groups without a usable member.
    EmptyGroups,
    /// 13.7 Groups or sub-rules that refer to each other in a circle.
    Cycles,
    /// 13.8 DNS settings that conflict or do not apply.
    Dns,
    /// 13.9 Ports that clash.
    Ports,
    /// 13.10 What may connect directly without the user expecting it.
    Direct,
    /// 13.11 What may leave the network not working.
    Outage,
}

impl Category {
    pub const ALL: [Category; 11] = [
        Category::Nodes,
        Category::Protocols,
        Category::Fields,
        Category::Rules,
        Category::References,
        Category::EmptyGroups,
        Category::Cycles,
        Category::Dns,
        Category::Ports,
        Category::Direct,
        Category::Outage,
    ];

    pub fn item(self) -> &'static str {
        match self {
            Category::Nodes => "13.1",
            Category::Protocols => "13.2",
            Category::Fields => "13.3",
            Category::Rules => "13.4",
            Category::References => "13.5",
            Category::EmptyGroups => "13.6",
            Category::Cycles => "13.7",
            Category::Dns => "13.8",
            Category::Ports => "13.9",
            Category::Direct => "13.10",
            Category::Outage => "13.11",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Category::Nodes => "节点加载",
            Category::Protocols => "不支持的协议",
            Category::Fields => "不生效的设置项",
            Category::Rules => "未生效的规则",
            Category::References => "缺失的代理组、节点集",
            Category::EmptyGroups => "空代理组",
            Category::Cycles => "循环引用",
            Category::Dns => "DNS 设置",
            Category::Ports => "端口冲突",
            Category::Direct => "可能意外直连",
            Category::Outage => "可能导致断网",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub severity: Severity,
    pub category: Category,
    /// The item of the task list, `13.1` … `13.11`.
    pub item: &'static str,
    pub message: String,
    /// Where in the profile: `proxy-groups › 节点选择`, `rules #12`, …
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// The names concerned, when one finding stands for several.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<String>,
    /// How many there are in all, when `items` had to be cut short.
    #[serde(skip_serializing_if = "is_zero")]
    pub count: usize,
    /// For an update: the version running now does not have this finding.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub new: bool,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl Finding {
    pub fn new(severity: Severity, category: Category, message: impl Into<String>) -> Finding {
        Finding {
            severity,
            category,
            item: category.item(),
            message: message.into(),
            location: None,
            items: Vec::new(),
            count: 0,
            new: false,
        }
    }

    pub fn at(mut self, location: impl Into<String>) -> Finding {
        self.location = Some(location.into());
        self
    }

    pub fn with_items(mut self, mut items: Vec<String>) -> Finding {
        if items.len() > MAX_ITEMS {
            self.count = items.len();
            items.truncate(MAX_ITEMS);
        }
        self.items = items;
        self
    }

    /// The same finding within one report.
    fn same(&self, other: &Finding) -> bool {
        self.category == other.category && self.message == other.message && self.location == other.location
    }

    /// What makes this finding the same problem in another version of the
    /// profile: for "new in this update" and for what the user has accepted
    /// (kept per profile, see `profiles`). It is the item of the task list,
    /// where it is and what it says, without the two things that change
    /// when the problem does not: the position of a rule in the list (rules
    /// added above it move it) and how many nodes or rules a finding that
    /// counts them stands for (`3 个节点用不了：…` and `4 个节点用不了：…`
    /// are one problem). Names, reasons, ports and addresses are part of it.
    pub fn identity(&self) -> String {
        let location = self.location.as_deref().unwrap_or("");
        let location = match location.rsplit_once(" #") {
            Some((list, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => list,
            _ => location,
        };
        format!("{}|{}|{}", self.item, location, without_counts(&self.message))
    }

    /// Whether an update that brings this finding needs the user's word
    /// before it is applied (see the module documentation).
    pub fn risky(&self) -> bool {
        self.severity != Severity::Info || self.category == Category::Direct
    }
}

/// `message` with every count (`12 个…`, `3 条…`) replaced by `N`.
fn without_counts(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        // Digits that continue a name or a number (`HK1`, `1.2.3.4`, `:443`)
        // are not a count: a count stands alone, after a space or CJK text.
        let alone = rest[..start].chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric() && !".:/-_".contains(c));
        let len = rest[start..].find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len() - start);
        let after = &rest[start + len..];
        out.push_str(&rest[..start]);
        if alone && (after.starts_with(" 个") || after.starts_with(" 条")) {
            out.push('N');
        } else {
            out.push_str(&rest[start..start + len]);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn warning(category: Category, message: impl Into<String>) -> Finding {
    Finding::new(Severity::Warning, category, message)
}

fn info(category: Category, message: impl Into<String>) -> Finding {
    Finding::new(Severity::Info, category, message)
}

/// The numbers at the top of the report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// `proxies:` entries as written, readable or not.
    pub nodes_declared: usize,
    /// Of those, the ones that can be used.
    pub nodes_loaded: usize,
    pub providers: usize,
    /// Nodes that came from proxy providers, and the usable ones.
    pub provider_nodes: usize,
    pub provider_nodes_loaded: usize,
    pub groups: usize,
    pub groups_empty: usize,
    /// The profile's rules (without the user's own).
    pub rules: usize,
    /// Rules (the profile's and the user's) that could not be read.
    pub rules_skipped: usize,
    /// Rules in force whose policy cannot be used: what they match is refused.
    pub rules_refusing: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

impl Report {
    /// The report of text that could not be read as a profile at all.
    pub fn unreadable(message: &str) -> Report {
        let finding =
            Finding::new(Severity::Blocking, Category::Fields, format!("配置无法读取，不会生效：{message}"));
        Report { summary: Summary::default(), findings: vec![finding] }
    }

    pub fn push(&mut self, finding: Finding) {
        if !self.findings.iter().any(|f| f.same(&finding) && f.severity == finding.severity) {
            self.findings.push(finding);
        }
    }

    pub fn extend(&mut self, findings: impl IntoIterator<Item = Finding>) {
        for finding in findings {
            self.push(finding);
        }
    }

    /// Adds a blocking finding (a reason the profile is refused) unless one
    /// says the same already.
    pub fn block(&mut self, category: Category, message: &str) {
        if !self.findings.iter().any(|f| f.severity == Severity::Blocking && f.message.contains(message)) {
            self.push(Finding::new(Severity::Blocking, category, message));
        }
    }

    pub fn count(&self, severity: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == severity).count()
    }

    pub fn is_blocking(&self) -> bool {
        self.count(Severity::Blocking) > 0
    }

    /// `blocking`, `warning` (the user should decide) or `ok` (at most
    /// information).
    pub fn verdict(&self) -> &'static str {
        if self.is_blocking() {
            "blocking"
        } else if self.count(Severity::Warning) > 0 {
            "warning"
        } else {
            "ok"
        }
    }

    /// The blocking findings, for an error message.
    pub fn blocking_text(&self) -> String {
        let reasons: Vec<&str> =
            self.findings.iter().filter(|f| f.severity == Severity::Blocking).map(|f| f.message.as_str()).collect();
        reasons.join("；")
    }

    /// Marks the findings `before` does not have: what an update brings.
    pub fn mark_new(&mut self, before: &Report) {
        self.mark_new_given(before, &[]);
    }

    /// [`mark_new`], where a finding the user accepted for this profile
    /// before (`accepted`: identities, see [`Finding::identity`]) is not new
    /// either.
    ///
    /// [`mark_new`]: Report::mark_new
    pub fn mark_new_given(&mut self, before: &Report, accepted: &[String]) {
        let known: std::collections::HashSet<String> =
            before.findings.iter().map(Finding::identity).chain(accepted.iter().cloned()).collect();
        for finding in &mut self.findings {
            finding.new = !known.contains(&finding.identity());
        }
    }

    /// The findings an update must not bring without the user's word: new
    /// ones (see [`mark_new`]) that are [`risky`].
    ///
    /// [`mark_new`]: Report::mark_new
    /// [`risky`]: Finding::risky
    pub fn new_risks(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.new && f.risky())
    }

    /// Whether the update needs the user's word: the one check for an
    /// update in the GUI, the automatic update and the plain update call.
    pub fn has_new_problems(&self) -> bool {
        self.new_risks().next().is_some()
    }

    /// The new risks, for the API and for keeping with a held update: the
    /// findings as in [`to_json`], most severe first.
    ///
    /// [`to_json`]: Report::to_json
    pub fn new_risks_json(&self) -> Vec<Value> {
        let mut risks: Vec<&Finding> = self.new_risks().collect();
        risks.sort_by_key(|f| (f.severity, f.category));
        risks.into_iter().map(finding_json).collect()
    }

    /// For the API; findings in the order of the task list, the most
    /// severe first within an item.
    pub fn to_json(&self) -> Value {
        let mut findings = self.findings.clone();
        findings.sort_by_key(|f| (f.category, f.severity));
        let categories: Vec<Value> = Category::ALL
            .iter()
            .map(|c| json!({ "key": c, "item": c.item(), "title": c.title() }))
            .collect();
        json!({
            "verdict": self.verdict(),
            "counts": {
                "blocking": self.count(Severity::Blocking),
                "warning": self.count(Severity::Warning),
                "info": self.count(Severity::Info),
            },
            "summary": self.summary,
            "categories": categories,
            // For an update: how many findings need the user's word.
            "newRisks": self.new_risks().count(),
            "findings": findings.iter().map(finding_json).collect::<Vec<_>>(),
        })
    }
}

/// A finding for the API: its fields, and `risk` when an update that brings
/// it waits for the user (see [`Finding::risky`]).
fn finding_json(finding: &Finding) -> Value {
    let mut value = serde_json::to_value(finding).unwrap_or_default();
    if finding.new && finding.risky() {
        value["risk"] = json!(true);
    }
    value
}

/// Why one node (the profile's or a provider's) could not be built.
#[derive(Clone, Debug)]
pub struct NodeFailure {
    pub name: String,
    /// The protocol as written.
    pub kind: String,
    /// The provider it came from; `None` for the profile's own `proxies:`.
    pub provider: Option<String>,
    /// The protocol is one Ferry does not speak at all.
    pub unknown_protocol: bool,
    /// The protocol, or an option the node asks for, is not supported (as
    /// opposed to a node written wrong).
    pub unsupported: bool,
    pub reason: String,
}

/// What building the runtime found out, for [`analyze`]. Filled in by the
/// loader as it goes; everything else the report needs it reads from the
/// profile and the finished registry and rules.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub node_failures: Vec<NodeFailure>,
    /// Profile nodes dropped because an earlier one had the name.
    pub duplicate_nodes: Vec<String>,
    /// How many of the profile's own nodes can be used.
    pub profile_nodes: usize,
    /// Groups of a type Ferry does not have: (name, type).
    pub unsupported_groups: Vec<(String, String)>,
    pub duplicate_groups: Vec<String>,
    /// References removed because they closed a circle: (group, member).
    pub cycles: Vec<(String, String)>,
    /// Minor notes about a provider: (provider, note).
    pub provider_notes: Vec<(String, String)>,
    /// Notes about a group's filters: (group, note).
    pub group_notes: Vec<(String, String)>,
    /// Rule providers with a problem: (name, problem, whether it has content).
    pub rule_sets: Vec<(String, String, bool)>,
    pub geosite_problem: Option<String>,
    /// GEOSITE rules wait for the data file.
    pub geosite_pending: bool,
    /// GEOIP rules have no database yet.
    pub geoip_missing: bool,
    /// The rule engine's report, the user's own rules first.
    pub skipped: Vec<String>,
    pub refusing: Vec<(String, String)>,
    /// How many of `skipped` and `refusing` are the user's own rules.
    pub own_skipped: usize,
    pub own_refusing: usize,
    pub has_match: bool,
    /// `Loaded::blocking`.
    pub blocking: Option<String>,
}

/// Everything [`analyze`] looks at.
pub struct Input<'a> {
    pub profile: &'a Profile,
    pub registry: &'a Registry,
    pub facts: &'a Facts,
    /// The user's own rules, which come before the profile's.
    pub extra_rules: &'a [String],
}

/// Builds the report from a loaded profile (the DNS, port and listener
/// findings are added by the caller).
pub fn analyze(input: &Input<'_>) -> Report {
    let mut report = Report { summary: summary(input), findings: Vec::new() };
    nodes(input, &mut report);
    protocols(input, &mut report);
    fields(input, &mut report);
    rules(input, &mut report);
    groups(input, &mut report);
    direct(input, &mut report);
    outage(input, &mut report);
    report
}

fn summary(input: &Input<'_>) -> Summary {
    let (profile, registry, facts) = (input.profile, input.registry, input.facts);
    let groups_empty = registry.group_order.iter().filter(|g| registry.group(g).is_some_and(|g| g.members.is_empty())).count();
    Summary {
        nodes_declared: profile.declared_proxies,
        nodes_loaded: facts.profile_nodes,
        providers: registry.providers.len(),
        provider_nodes: registry.providers.iter().map(|p| p.nodes.len()).sum(),
        provider_nodes_loaded: registry.providers.iter().map(|p| p.usable).sum(),
        groups: profile.groups.len(),
        groups_empty,
        rules: profile.rules.len(),
        rules_skipped: facts.skipped.len(),
        rules_refusing: facts.refusing.len(),
    }
}

/// `proxies › name` or `proxy-providers › provider › name`.
fn node_location(failure: &NodeFailure) -> String {
    match &failure.provider {
        Some(p) => format!("proxy-providers › {p}"),
        None => "proxies".to_string(),
    }
}

/// Groups items by a key, keeping the order in which keys first appear.
fn grouped<K: Eq + std::hash::Hash + Clone, V>(items: impl IntoIterator<Item = (K, V)>) -> Vec<(K, Vec<V>)> {
    let mut order: Vec<K> = Vec::new();
    let mut map: HashMap<K, Vec<V>> = HashMap::new();
    for (k, v) in items {
        if !map.contains_key(&k) {
            order.push(k.clone());
        }
        map.entry(k).or_default().push(v);
    }
    order.into_iter().map(|k| {
        let v = map.remove(&k).unwrap_or_default();
        (k, v)
    }).collect()
}

// ---------------------------------------------------------------- 13.1

fn nodes(input: &Input<'_>, report: &mut Report) {
    let (profile, facts) = (input.profile, input.facts);
    let unreadable = profile.declared_proxies.saturating_sub(profile.proxies.len());
    if unreadable > 0 {
        let notes: Vec<String> =
            profile.warnings.iter().filter(|w| w.starts_with('第') && w.contains("个节点")).cloned().collect();
        report.push(
            warning(Category::Nodes, format!("{unreadable} 个节点的写法无法读取，已跳过"))
                .at("proxies")
                .with_items(notes),
        );
    }
    if !facts.duplicate_nodes.is_empty() {
        report.push(
            warning(
                Category::Nodes,
                format!("{} 个节点和前面的节点重名，只保留了第一个", facts.duplicate_nodes.len()),
            )
            .at("proxies")
            .with_items(facts.duplicate_nodes.clone()),
        );
    }
    // Nodes written wrong (as opposed to unsupported: 13.2), by reason.
    let wrong = facts.node_failures.iter().filter(|f| !f.unsupported).map(|f| ((node_location(f), f.reason.clone()), f.name.clone()));
    for ((location, reason), names) in grouped(wrong) {
        report.push(
            warning(Category::Nodes, format!("{} 个节点用不了：{reason}；它们不会被选用，也不会改成直连", names.len()))
                .at(location)
                .with_items(names),
        );
    }
    for provider in &input.registry.providers {
        let at = format!("proxy-providers › {}", provider.name);
        let why = provider.load_error.clone().unwrap_or_default();
        if provider.nodes.is_empty() {
            let why = if why.is_empty() { "内容是空的".to_string() } else { why };
            report.push(warning(Category::Nodes, format!("节点集 {} 没有节点：{why}", provider.name)).at(at));
        } else if !why.is_empty() {
            report.push(info(Category::Nodes, format!("节点集 {} 用的是之前的内容：{why}", provider.name)).at(at));
        } else if provider.usable == 0 {
            report.push(
                warning(Category::Nodes, format!("节点集 {} 的 {} 个节点一个都用不了", provider.name, provider.nodes.len()))
                    .at(at),
            );
        }
    }
    for (provider, note) in &facts.provider_notes {
        report.push(info(Category::Nodes, note.clone()).at(format!("proxy-providers › {provider}")));
    }
}

// ---------------------------------------------------------------- 13.2

fn protocols(input: &Input<'_>, report: &mut Report) {
    let facts = input.facts;
    let unknown = facts
        .node_failures
        .iter()
        .filter(|f| f.unknown_protocol)
        .map(|f| ((f.kind.trim().to_ascii_lowercase(), node_location(f)), f.name.clone()));
    for ((kind, location), names) in grouped(unknown) {
        let kind = if kind.is_empty() { "（没写类型）".to_string() } else { kind };
        report.push(
            warning(
                Category::Protocols,
                format!("不支持 {kind} 协议：{} 个节点用不了；它们不会被选用，也不会改成直连", names.len()),
            )
            .at(location)
            .with_items(names),
        );
    }
    let options = facts
        .node_failures
        .iter()
        .filter(|f| f.unsupported && !f.unknown_protocol)
        .map(|f| ((f.reason.clone(), node_location(f)), f.name.clone()));
    for ((reason, location), names) in grouped(options) {
        report.push(
            warning(Category::Protocols, format!("{reason}：{} 个节点用不了；它们不会被选用，也不会改成直连", names.len()))
                .at(location)
                .with_items(names),
        );
    }
    for (name, kind) in &facts.unsupported_groups {
        report.push(
            warning(
                Category::Protocols,
                format!("代理组类型 {kind} 不支持：代理组 {name} 用不了，指向它的规则会拒绝连接"),
            )
            .at(format!("proxy-groups › {name}")),
        );
    }
}

// ---------------------------------------------------------------- 13.3

/// Top-level keys whose loss changes what the profile does, with why.
const TOP_KEYS_THAT_MATTER: &[(&str, &str)] = &[
    ("hosts", "hosts 里的静态解析不生效，这些域名会按 DNS 正常解析"),
    ("authentication", "authentication 对混合端口不生效：Ferry 的混合端口不要求用户名和密码（只有打开“允许局域网连接”时其他设备才连得上）；listeners 里没有写 users 的监听器会沿用它"),
    ("skip-auth-prefixes", "skip-auth-prefixes 不生效：Ferry 的混合端口本来就不要求密码，而要求密码的监听器对所有来源都要求"),
    ("lan-allowed-ips", "lan-allowed-ips 不生效：打开“允许局域网连接”后，局域网里的设备都能连上混合端口"),
    ("lan-disallowed-ips", "lan-disallowed-ips 不生效：打开“允许局域网连接”后，这些地址也能连上混合端口"),
    ("tunnels", "tunnels（端口转发）不生效，这些本地端口不会打开"),
    ("redir-port", "redir-port 不生效，透明代理端口不会打开"),
    ("tproxy-port", "tproxy-port 不生效，透明代理端口不会打开"),
];

fn fields(input: &Input<'_>, report: &mut Report) {
    let profile = input.profile;
    let mut settings = Vec::new();
    let mut unknown_top = Vec::new();
    let mut per_group: Vec<(String, String)> = Vec::new();
    let mut per_rule_provider: Vec<(String, String)> = Vec::new();
    let mut per_proxy_provider: Vec<(String, String)> = Vec::new();
    for key in &profile.unknown_keys {
        match &key.scope {
            KeyScope::Top { settings: true } => settings.push(key.key.clone()),
            KeyScope::Top { settings: false } => match TOP_KEYS_THAT_MATTER.iter().find(|(k, _)| *k == key.key) {
                Some((k, why)) => report.push(warning(Category::Fields, *why).at(*k)),
                None => unknown_top.push(key.key.clone()),
            },
            KeyScope::Group(name) => per_group.push((key.key.clone(), name.clone())),
            KeyScope::RuleProvider(name) => per_rule_provider.push((key.key.clone(), name.clone())),
            KeyScope::ProxyProvider(name) => per_proxy_provider.push((key.key.clone(), name.clone())),
        }
    }
    if !settings.is_empty() {
        report.push(
            info(Category::Fields, "这些设置由 Ferry 自己的设置决定（设置页），配置里写的不生效")
                .at("顶层")
                .with_items(settings),
        );
    }
    if !unknown_top.is_empty() {
        report.push(
            info(Category::Fields, "Ferry 不认识这些顶层设置，已忽略（只放 YAML 锚点的键也会列在这里）")
                .at("顶层")
                .with_items(unknown_top),
        );
    }
    for (key, groups) in grouped(per_group) {
        let message = match key.as_str() {
            "strategy" => "代理组的 strategy 不生效：Ferry 的负载均衡组总是轮流使用成员".to_string(),
            "disable-udp" => "代理组的 disable-udp 不生效：UDP 也会经过这个组".to_string(),
            "lazy" | "timeout" | "max-failed-times" | "expected-status" => {
                format!("代理组的测速设置 {key} 不生效，按 Ferry 的默认方式测速")
            }
            _ => format!("代理组的 {key} 设置不生效"),
        };
        report.push(info(Category::Fields, message).at("proxy-groups").with_items(groups));
    }
    for (key, names) in grouped(per_rule_provider) {
        let message = match key.as_str() {
            "proxy" => "规则集的 proxy 不生效：Ferry 先直接下载，失败了再经自己的混合端口下载".to_string(),
            _ => format!("规则集的 {key} 设置不生效"),
        };
        report.push(info(Category::Fields, message).at("rule-providers").with_items(names));
    }
    for (key, names) in grouped(per_proxy_provider) {
        let message = match key.as_str() {
            "proxy" => "节点集的 proxy 不生效：Ferry 先直接下载，失败了再经自己的混合端口下载".to_string(),
            _ => format!("节点集的 {key} 设置不生效"),
        };
        report.push(info(Category::Fields, message).at("proxy-providers").with_items(names));
    }
    proxy_keys(input, report);

    // What the parser had to skip, besides unreadable nodes (13.1).
    let skipped: Vec<String> =
        profile.warnings.iter().filter(|w| !(w.starts_with('第') && w.contains("个节点"))).cloned().collect();
    if !skipped.is_empty() {
        report.push(warning(Category::Fields, "配置里有部分内容无法读取，已跳过").with_items(skipped));
    }
    for name in &input.facts.duplicate_groups {
        report.push(
            warning(Category::Fields, format!("代理组 {name} 和前面的代理组或节点重名，已跳过"))
                .at(format!("proxy-groups › {name}")),
        );
    }
    for group in &profile.groups {
        if let Some(written) = group.on_failure.as_deref() {
            if OnFailure::parse(written).is_none() {
                report.push(
                    warning(
                        Category::Fields,
                        format!("on-failure 只能是 reject 或 direct，写的是 {written}，按 reject 处理"),
                    )
                    .at(format!("proxy-groups › {}", group.name)),
                );
            }
        }
    }
    for (group, note) in &input.facts.group_notes {
        report.push(warning(Category::Fields, note.clone()).at(format!("proxy-groups › {group}")));
    }
}

/// Keys of `proxies:` entries the node's protocol does not read, one
/// finding per key. `dialer-proxy` is about where traffic goes (13.10).
#[cfg(feature = "full")]
fn proxy_keys(input: &Input<'_>, report: &mut Report) {
    let mut per_key: Vec<(String, String)> = Vec::new();
    let mut chained: Vec<(String, String)> = Vec::new();
    for cfg in &input.profile.proxies {
        // Nodes that cannot be used are reported for that already.
        if input.registry.node(&cfg.name).is_none() {
            continue;
        }
        let Some(known) = ferry_proxy::known_keys(&cfg.kind) else { continue };
        for key in cfg.extra.keys().filter(|k| !known.contains(&k.as_str())) {
            if key == "dialer-proxy" {
                let via = cfg.extra.get(key).and_then(Value::as_str).unwrap_or("").to_string();
                chained.push((via, cfg.name.clone()));
            } else {
                per_key.push((key.clone(), cfg.name.clone()));
            }
        }
    }
    for (key, names) in grouped(per_key) {
        report.push(
            info(Category::Fields, format!("节点设置 {key} 不生效（{} 个节点）", names.len())).at("proxies").with_items(names),
        );
    }
    for (via, names) in grouped(chained) {
        report.push(
            warning(
                Category::Direct,
                format!(
                    "dialer-proxy（经 {via} 连接节点）不生效：这些节点会从本机直接连它们的服务器，不经过 {via}；服务器会看到本机的地址"
                ),
            )
            .at("proxies")
            .with_items(names),
        );
    }
}

#[cfg(not(feature = "full"))]
fn proxy_keys(_: &Input<'_>, _: &mut Report) {}

// ---------------------------------------------------------------- 13.4, 13.5, 13.7 (rules)

/// One rule line as written.
struct Line<'l> {
    kind: String,
    payload: &'l str,
    target: &'l str,
}

fn split_rule(line: &str) -> Option<Line<'_>> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    let kind = parts.first()?.to_ascii_uppercase();
    match kind.as_str() {
        "MATCH" | "FINAL" => Some(Line { kind: "MATCH".into(), payload: "", target: parts.get(1)? }),
        // Logical rules and SUB-RULE have commas inside: not looked into.
        "AND" | "OR" | "NOT" | "SUB-RULE" => None,
        _ => Some(Line { kind, payload: parts.get(1)?, target: parts.get(2)? }),
    }
}

/// Where each rule line the engine reported on is: the user's own rules
/// first (`自定义规则 #n`), then the profile's (`rules #n`), then lines of
/// sub-rule lists (`sub-rules › name`).
struct Locator<'a> {
    /// Line -> its positions not handed out yet, for the user's own rules
    /// and the profile's.
    own: HashMap<&'a str, Vec<usize>>,
    rules: HashMap<&'a str, Vec<usize>>,
}

impl<'a> Locator<'a> {
    fn new(own: &'a [String], rules: &'a [String]) -> Locator<'a> {
        let index = |lines: &'a [String]| {
            let mut map: HashMap<&'a str, Vec<usize>> = HashMap::new();
            for (i, line) in lines.iter().enumerate().rev() {
                map.entry(line.as_str()).or_default().push(i);
            }
            map
        };
        Locator { own: index(own), rules: index(rules) }
    }

    /// Splits a report entry `line（why）` (or `sub-rules x：line（why）`)
    /// into where it is, the line and the reason.
    fn locate(&mut self, entry: &str, own: bool) -> (String, String, String) {
        if let Some(rest) = entry.strip_prefix("sub-rules ") {
            if let Some((list, rest)) = rest.split_once('：') {
                let (line, why) = split_why(rest);
                return (format!("sub-rules › {list}"), line, why);
            }
        }
        // A refusing rule is reported as the bare line, a skipped one with
        // its reason after it.
        let (line, why) = match self.position(entry, own) {
            Some(_) => (entry.to_string(), String::new()),
            None => split_why(entry),
        };
        let at = match self.position(&line, own) {
            Some(i) => {
                self.take(&line, own);
                if own { format!("自定义规则 #{}", i + 1) } else { format!("rules #{}", i + 1) }
            }
            None if own => "自定义规则".to_string(),
            None => "rules".to_string(),
        };
        (at, line, why)
    }

    fn position(&self, line: &str, own: bool) -> Option<usize> {
        let map = if own { &self.own } else { &self.rules };
        map.get(line).and_then(|v| v.last().copied())
    }

    fn take(&mut self, line: &str, own: bool) {
        let map = if own { &mut self.own } else { &mut self.rules };
        if let Some(v) = map.get_mut(line) {
            v.pop();
        }
    }
}

/// `line（why）` into the line and the reason; the reason may hold
/// parentheses of its own.
fn split_why(entry: &str) -> (String, String) {
    let Some(body) = entry.strip_suffix('）') else { return (entry.to_string(), String::new()) };
    let mut depth = 0usize;
    for (i, c) in body.char_indices().rev() {
        match c {
            '）' => depth += 1,
            '（' if depth == 0 => return (body[..i].to_string(), body[i + '（'.len_utf8()..].to_string()),
            '（' => depth -= 1,
            _ => {}
        }
    }
    (entry.to_string(), String::new())
}

fn rules(input: &Input<'_>, report: &mut Report) {
    let (facts, registry) = (input.facts, input.registry);
    // Indexing every rule line costs a little on large profiles: only when
    // there is something to locate.
    let empty: &[String] = &[];
    let anything = !facts.skipped.is_empty() || !facts.refusing.is_empty();
    let mut at = if anything { Locator::new(input.extra_rules, &input.profile.rules) } else { Locator::new(empty, empty) };

    // Lines that could not be read: nothing matches them, the rules after
    // them decide.
    let mut unknown_kinds: Vec<(String, String)> = Vec::new();
    for (i, entry) in facts.skipped.iter().enumerate() {
        let own = i < facts.own_skipped;
        let (location, line, why) = at.locate(entry, own);
        let shown = format!("{location}：{line}");
        if why.contains("不支持这种规则类型") {
            let kind = line.split(',').next().unwrap_or("").trim().to_ascii_uppercase();
            unknown_kinds.push((kind, shown));
        } else if why.contains("不存在的规则集") {
            let set = line.split(',').nth(1).unwrap_or("").trim().to_string();
            report.push(
                warning(Category::References, format!("规则引用的规则集 {set} 在 rule-providers 里没有，这条规则不生效"))
                    .at(location)
                    .with_items(vec![line]),
            );
        } else if why.contains("sub-rules") && why.contains("没有名为") {
            report.push(warning(Category::References, format!("{why}，这条规则不生效")).at(location).with_items(vec![line]));
        } else if why.contains("引用了自己") {
            report.push(warning(Category::Cycles, format!("{why}，这条规则不生效")).at(location).with_items(vec![line]));
        } else {
            report.push(
                warning(Category::Rules, format!("规则不生效（{why}），命中它的连接交给后面的规则")).at(location).with_items(vec![line]),
            );
        }
    }
    for (kind, lines) in grouped(unknown_kinds) {
        report.push(
            warning(
                Category::Rules,
                format!("不支持 {kind} 类型的规则：{} 条规则不生效，命中它们的连接交给后面的规则", lines.len()),
            )
            .with_items(lines),
        );
    }

    // Rules in force whose policy cannot be used: what they match is refused.
    let mut missing: Vec<(String, String)> = Vec::new();
    let mut unusable: Vec<(String, String)> = Vec::new();
    for (i, (entry, target)) in facts.refusing.iter().enumerate() {
        let own = i < facts.own_refusing;
        let (location, line, _) = at.locate(entry, own);
        let shown = format!("{location}：{line}");
        if registry.declares(target) {
            unusable.push((target.clone(), shown));
        } else {
            missing.push((target.clone(), shown));
        }
    }
    for (target, lines) in grouped(missing) {
        report.push(
            warning(
                Category::References,
                format!("规则指向的 {target} 在配置里没有（不是节点也不是代理组）：{} 条规则命中的连接会被拒绝", lines.len()),
            )
            .with_items(lines),
        );
    }
    for (target, lines) in grouped(unusable) {
        let why = registry.unavailable(&target).unwrap_or("不可用").to_string();
        report.push(
            warning(Category::Rules, format!("规则指向的 {target} 用不了（{why}）：{} 条规则命中的连接会被拒绝", lines.len()))
                .with_items(lines),
        );
    }

    for (name, problem, ready) in &facts.rule_sets {
        let at = format!("rule-providers › {name}");
        report.push(if *ready {
            info(Category::Rules, format!("规则集 {name} 用的是之前的内容：{problem}")).at(at)
        } else {
            warning(
                Category::Rules,
                format!("规则集 {name} 还没有内容（{problem}）：载入之前它的规则匹配不到；经过它、按后面的规则本该直连的连接会被拒绝"),
            )
            .at(at)
        });
    }
    if let Some(problem) = &facts.geosite_problem {
        report.push(warning(Category::Rules, problem.clone()));
    }
    if facts.geosite_pending {
        report.push(warning(
            Category::Rules,
            "GEOSITE 数据还没有下载：下载完成前 GEOSITE 规则匹配不到；经过它们、按后面的规则本该直连的连接会被拒绝",
        ));
    }
    if facts.geoip_missing {
        report.push(info(
            Category::Rules,
            "还没有 GeoIP 数据库（会自动下载）：下载完成前 GEOIP 规则匹配不到，这些连接按后面的规则走",
        ));
    }
    // What comes after MATCH is never reached.
    if let Some(i) = input.profile.rules.iter().position(|l| split_rule(l).is_some_and(|l| l.kind == "MATCH")) {
        let after = input.profile.rules.len() - i - 1;
        if after > 0 {
            report.push(
                info(Category::Rules, format!("MATCH 后面还有 {after} 条规则，它们永远不会用到")).at(format!("rules #{}", i + 1)),
            );
        }
    }
}

// ---------------------------------------------------------------- 13.5, 13.6, 13.7 (groups)

fn groups(input: &Input<'_>, report: &mut Report) {
    let (profile, registry, facts) = (input.profile, input.registry, input.facts);
    for cfg in &profile.groups {
        let at = format!("proxy-groups › {}", cfg.name);
        // Only groups that exist (not skipped as duplicates or unsupported).
        let Some(group) = registry.group(&cfg.name) else { continue };
        let missing: Vec<String> = cfg
            .proxies
            .iter()
            .filter(|n| **n != cfg.name && !registry.declares(n) && registry.group(n).is_none())
            .cloned()
            .collect();
        if !missing.is_empty() {
            report.push(
                warning(Category::References, format!("代理组 {} 引用的 {} 个节点或代理组在配置里没有", cfg.name, missing.len()))
                    .at(at.clone())
                    .with_items(missing),
            );
        }
        let missing_providers: Vec<String> =
            cfg.providers.iter().filter(|p| registry.provider(p).is_none()).cloned().collect();
        if !missing_providers.is_empty() {
            report.push(
                warning(
                    Category::References,
                    format!("代理组 {} 用到的节点集（use）在 proxy-providers 里没有", cfg.name),
                )
                .at(at.clone())
                .with_items(missing_providers),
            );
        }
        if cfg.proxies.iter().any(|n| *n == cfg.name) {
            report.push(warning(Category::Cycles, format!("代理组 {} 把自己列为成员，已去掉", cfg.name)).at(at.clone()));
        }

        // 13.6
        if group.members.is_empty() {
            let why = match group.unavailable.first() {
                Some((name, reason)) => {
                    let more = if group.unavailable.len() > 1 { format!(" 等 {} 个成员", group.unavailable.len()) } else { String::new() };
                    format!("{name}{more}用不了（{reason}）")
                }
                None if cfg.filter.is_some() || cfg.exclude_filter.is_some() || cfg.exclude_type.is_some() => {
                    "筛选条件（filter / exclude-filter / exclude-type）没有留下任何节点".to_string()
                }
                None => "没有写成员".to_string(),
            };
            let then = if group.on_failure() == OnFailure::Direct {
                "按它的失败策略，发往它的连接会直连"
            } else {
                "发往它的连接会被拒绝（失败策略可以在代理页修改）"
            };
            report.push(warning(Category::EmptyGroups, format!("代理组 {} 没有可用成员：{why}；{then}", cfg.name)).at(at));
        } else if let Some(status) = registry.group_status(&cfg.name).filter(|s| s.state != "ok" && !s.by_policy) {
            if status.state != "all-dead" {
                let why = innermost(&status.reason.unwrap_or_default());
                report.push(
                    warning(Category::EmptyGroups, format!("代理组 {} 现在走不通：{why}；发往它的连接会被拒绝", cfg.name)).at(at),
                );
            }
        }
    }
    for (group, member) in &facts.cycles {
        report.push(
            warning(
                Category::Cycles,
                format!("代理组 {group} 和 {member} 互相引用（可能经过其他代理组），已把 {member} 从 {group} 的成员里去掉"),
            )
            .at(format!("proxy-groups › {group}")),
        );
    }
}

/// A group's failure reason nests the reason of each member it went
/// through; the innermost one is the cause.
fn innermost(reason: &str) -> String {
    let Some(close) = reason.find('）') else { return reason.to_string() };
    let Some(open) = reason[..close].rfind('（') else { return reason.to_string() };
    let head = reason.split('（').next().unwrap_or(reason);
    let inner = &reason[open + '（'.len_utf8()..close];
    if head.len() == open { reason.to_string() } else { format!("{head}（{inner}）") }
}

// ---------------------------------------------------------------- 13.10

/// Why a rule line sends (almost) every connection to its policy, if it does.
fn broad(line: &Line<'_>) -> Option<String> {
    let payload = line.payload.trim();
    match line.kind.as_str() {
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            let prefix = payload.split('/').nth(1)?.trim().parse::<u8>().ok()?;
            (prefix == 0).then(|| format!("{payload} 是所有地址"))
        }
        "NETWORK" => Some(format!("所有 {} 连接", payload.to_ascii_uppercase())),
        "DST-PORT" => {
            let set = PortSet::parse(payload)?;
            let common: Vec<&str> = [(443, "443"), (80, "80")].iter().filter(|(p, _)| set.contains(*p)).map(|(_, s)| *s).collect();
            (!common.is_empty()).then(|| format!("所有发往 {} 端口的连接", common.join("、")))
        }
        "DOMAIN-KEYWORD" if payload.chars().count() <= 2 => Some(format!("关键词 {payload} 太短，几乎所有域名都含有它")),
        "DOMAIN-SUFFIX" if payload.trim_start_matches('.').is_empty() => Some("空后缀匹配所有域名".into()),
        "DOMAIN-REGEX" if matches!(payload, ".*" | ".+" | "^.*$" | "^.+$" | ".") => Some(format!("正则 {payload} 匹配所有域名")),
        _ => None,
    }
}

fn direct(input: &Input<'_>, report: &mut Report) {
    let (profile, registry) = (input.profile, input.registry);
    let is_direct = |name: &str| registry.node(name).is_some_and(|n| n.outbound.kind() == "Direct");
    let has_proxies = input.facts.profile_nodes > 0 || registry.providers.iter().any(|p| p.usable > 0);

    // Failure policies that go direct.
    for name in &registry.group_order {
        let Some(group) = registry.group(name) else { continue };
        if group.on_failure() != OnFailure::Direct {
            continue;
        }
        let at = format!("proxy-groups › {name}");
        let now = registry.group_status(name).is_some_and(|s| s.by_policy);
        let whose = match group.policy_source() {
            PolicySource::User => "你在代理页设置的失败策略",
            _ => "配置写的 on-failure: direct",
        };
        report.push(if now {
            warning(Category::Direct, format!("代理组 {name} 现在没有可用成员，按{whose}，发往它的连接正在直连")).at(at)
        } else {
            info(Category::Direct, format!("代理组 {name} 的成员都不可用时会改为直连（{whose}）")).at(at)
        });
    }

    // Automatic groups that may pick DIRECT by themselves.
    for cfg in &profile.groups {
        let Some(group) = registry.group(&cfg.name) else { continue };
        let at = format!("proxy-groups › {}", cfg.name);
        let direct_members: Vec<String> = group.members.iter().filter(|m| is_direct(m)).cloned().collect();
        if direct_members.is_empty() {
            continue;
        }
        let first_is_direct = group.members.first().is_some_and(|m| is_direct(m));
        match group.kind {
            GroupKind::UrlTest | GroupKind::LoadBalance => report.push(
                warning(
                    Category::Direct,
                    format!(
                        "代理组 {} 是{}，成员里有直连（{}）：它可能自己选中直连",
                        cfg.name,
                        if group.kind == GroupKind::UrlTest { "自动测速组" } else { "负载均衡组" },
                        direct_members.join("、")
                    ),
                )
                .at(at),
            ),
            GroupKind::Fallback if first_is_direct => report.push(
                warning(
                    Category::Direct,
                    format!("代理组 {} 是故障转移组，第一个成员就是直连：它总是直连，后面的代理用不到", cfg.name),
                )
                .at(at),
            ),
            GroupKind::Fallback => report.push(
                info(Category::Direct, format!("代理组 {} 的代理成员都不可用时会改走直连（配置把直连列为后备）", cfg.name)).at(at),
            ),
            GroupKind::Selector if is_direct(&group.now()) && has_proxies => {
                report.push(info(Category::Direct, format!("代理组 {} 默认选中直连（配置把直连列在第一个）", cfg.name)).at(at))
            }
            GroupKind::Selector => {}
        }
    }

    // `type: direct` entries under other names.
    let direct_nodes: Vec<String> = registry
        .node_order
        .iter()
        .filter(|n| n.as_str() != "DIRECT" && is_direct(n))
        .cloned()
        .collect();
    if !direct_nodes.is_empty() {
        report.push(
            info(Category::Direct, "这些节点的类型是 direct：经过它们的连接是直连，不经过代理").at("proxies").with_items(direct_nodes),
        );
    }

    // Rules: a catch-all to DIRECT, and rules that send almost everything
    // direct ahead of the others.
    for (i, text) in profile.rules.iter().enumerate() {
        let Some(line) = split_rule(text) else { continue };
        if !is_direct(line.target) {
            continue;
        }
        let at = format!("rules #{}", i + 1);
        if line.kind == "MATCH" {
            if has_proxies {
                report.push(info(Category::Direct, "兜底规则是 MATCH,DIRECT：没有匹配到其他规则的连接都直连").at(at));
            }
            break;
        }
        if let Some(why) = broad(&line) {
            report.push(
                warning(
                    Category::Direct,
                    format!("这条直连规则范围很大（{why}）：这些连接都会直连，排在它后面的规则管不到它们"),
                )
                .at(at)
                .with_items(vec![text.clone()]),
            );
        }
    }
}

// ---------------------------------------------------------------- 13.11

fn outage(input: &Input<'_>, report: &mut Report) {
    let (profile, registry, facts) = (input.profile, input.registry, input.facts);
    if let Some(why) = &facts.blocking {
        report.block(Category::Outage, &format!("这份配置不会启用：{why}"));
        return;
    }
    let declares_nodes = profile.declared_proxies > 0 || !registry.providers.is_empty();
    let usable = facts.profile_nodes + registry.providers.iter().map(|p| p.usable).sum::<usize>();
    if declares_nodes && usable == 0 {
        report.push(warning(
            Category::Outage,
            "没有一个节点能用：只有直连和拒绝的规则在起作用，要走代理的连接都会被拒绝",
        ));
    }
    let groups: Vec<&String> = registry.group_order.iter().collect();
    if !groups.is_empty() {
        let dead = groups.iter().filter(|g| registry.group_status(g).is_some_and(|s| s.exit == "REJECT")).count();
        if dead == groups.len() && groups.len() > 1 {
            report.push(warning(Category::Outage, "所有代理组现在都走不通：发往代理组的连接都会被拒绝"));
        }
    }
    if !facts.has_match && !profile.rules.is_empty() {
        report.push(warning(Category::Outage, "配置里没有兜底的 MATCH 规则：没有匹配到任何规则的连接会被拒绝"));
    }
    if let Some((i, line)) = profile.rules.iter().enumerate().find_map(|(i, l)| split_rule(l).filter(|l| l.kind == "MATCH").map(|l| (i, l))) {
        let target = line.target;
        let at = format!("rules #{}", i + 1);
        if let Some(problem) = registry.target_problem(target) {
            report.push(warning(Category::Outage, format!("兜底规则指向的策略用不了（{problem}）：没有匹配到其他规则的连接都会被拒绝")).at(at));
        } else if let Some(status) = registry.group_status(target).filter(|s| s.exit == "REJECT") {
            let why = innermost(&status.reason.unwrap_or_default());
            report.push(
                warning(Category::Outage, format!("兜底规则指向的代理组 {target} 现在走不通（{why}）：没有匹配到其他规则的连接都会被拒绝"))
                    .at(at),
            );
        }
    }
    let tun_hijack = !profile.tun.dns_hijack.is_empty();
    let dns_off = profile.dns_raw.as_ref().and_then(|d| d.get("enable")).and_then(Value::as_bool) == Some(false);
    if tun_hijack && dns_off {
        report.push(
            info(
                Category::Outage,
                "配置要在 TUN 里劫持 DNS（dns-hijack），却关掉了 DNS（dns.enable: false）。在 Clash 里这会让 TUN 下无法解析域名；Ferry 总是用自己的 DNS，TUN 模式下照常应答，不受影响",
            )
            .at("tun"),
        );
    }
}

// ---------------------------------------------------------------- 13.8 (DNS)

/// One finding of the DNS layer, in the report's terms. `blocking`: the
/// DNS layer cannot run the section (the profile is refused).
#[cfg(feature = "full")]
pub fn dns_finding(problem: &ferry_dns::DnsProblem, blocking: bool) -> Finding {
    let message = crate::dns::describe(problem);
    if blocking {
        return Finding::new(Severity::Blocking, Category::Dns, format!("{message}；这份配置不会启用")).at("dns");
    }
    let (severity, category) = match problem.code {
        "unknown-key" => (Severity::Info, Category::Fields),
        "builtin-nameservers" | "bootstrap-builtin" | "listen-ignored" | "dns-enable-ignored" | "domain-set-pending"
        | "geosite-pending" | "fake-ip-range6-unused" | "fallback-geoip-unavailable" | "fake-ip-range-kept"
        | "nameserver-option-ignored" | "server-names-itself" | "policy-key-empty" => (Severity::Info, Category::Dns),
        "fake-ip-range-overlaps-local" | "proxy-server-nameserver-unusable" | "policy-no-usable-server" => {
            (Severity::Warning, Category::Outage)
        }
        _ => (Severity::Warning, Category::Dns),
    };
    Finding::new(severity, category, message).at("dns")
}

// ---------------------------------------------------------------- 13.9 (ports), listeners

/// What the ports check needs to know about Ferry itself.
pub struct PortContext<'a> {
    /// Ferry's own mixed port, from its settings.
    pub mixed_port: u16,
    pub allow_lan: bool,
    /// The user's on/off choices for listeners.
    pub overrides: &'a BTreeMap<String, bool>,
    /// Listeners running now (name, address): their ports are not "in use"
    /// for the new profile's listeners (see [`ports`]).
    pub running: &'a [(String, SocketAddr)],
    /// This process: ports it holds besides those are its other ports.
    pub pid: u32,
}

/// Ports that clash: the profile's listeners with Ferry's mixed port, with
/// each other and with what already listens on this machine (`probe`, a
/// read of the system's socket table: nothing is bound or disturbed), and
/// the profile's own port keys, which Ferry does not open.
pub fn ports(
    profile: &Profile,
    section: &listeners::Section,
    ctx: &PortContext<'_>,
    probe: &dyn Fn(SocketAddr) -> Vec<PortHolder>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for plan in listeners::plan(&section.specs, ctx.overrides, ctx.mixed_port, ctx.allow_lan) {
        let name = &plan.spec.name;
        let at = format!("listeners › {name}");
        match &plan.blocked {
            Some(("conflict", why)) => {
                out.push(warning(Category::Ports, format!("监听器「{name}」不会启动：{why}")).at(at));
                continue;
            }
            Some(("unsupported", why)) => {
                out.push(warning(Category::Fields, format!("监听器「{name}」不会启动：{why}")).at(at));
                continue;
            }
            Some(_) => continue,
            None => {}
        }
        let Some(addr) = plan.addr else { continue };
        // A port one of Ferry's running listeners holds is free by the time
        // this profile's listeners start: the ones it no longer has stop
        // first, and one with the same name and address keeps its socket.
        let ours = ctx.running.iter().any(|(_, a)| a.port() == addr.port());
        let holders: Vec<PortHolder> = probe(addr).into_iter().filter(|h| !(ours && h.pid == ctx.pid)).collect();
        if let Some(holder) = holders.first() {
            let who = if holder.pid == ctx.pid {
                "Ferry 自己的其他端口（比如控制接口）".to_string()
            } else if holder.name.is_empty() {
                format!("进程 {}", holder.pid)
            } else {
                format!("「{}」（进程 {}）", holder.name, holder.pid)
            };
            out.push(warning(Category::Ports, format!("端口 {} 已被{who}占用，监听器「{name}」不会启动", addr.port())).at(at));
        }
        for note in &plan.spec.notes {
            out.push(info(Category::Fields, format!("监听器「{name}」：{note}")).at(format!("listeners › {name}")));
        }
    }
    for warning_text in &section.warnings {
        out.push(warning(Category::Fields, format!("监听器：{warning_text}")).at("listeners"));
    }

    // The profile's own port keys: Clash would open them, Ferry does not.
    let general = &profile.general;
    let mut keys: Vec<(String, u16)> = [("mixed-port", general.mixed_port), ("port", general.port), ("socks-port", general.socks_port)]
        .into_iter()
        .filter_map(|(k, p)| p.filter(|p| *p != 0).map(|p| (k.to_string(), p)))
        .collect();
    if let Some(port) = dns_listen_port(profile) {
        keys.push(("dns.listen".into(), port));
    }
    let listener_ports: Vec<(String, u16)> =
        section.specs.iter().filter(|s| s.port != 0).map(|s| (format!("监听器「{}」", s.name), s.port)).collect();
    for (i, (key, port)) in keys.iter().enumerate() {
        let clash: Vec<&str> = keys[i + 1..]
            .iter()
            .chain(listener_ports.iter())
            .filter(|(_, p)| p == port)
            .map(|(k, _)| k.as_str())
            .collect();
        if !clash.is_empty() {
            out.push(
                info(
                    Category::Ports,
                    format!(
                        "配置里 {key} 和 {} 都是端口 {port}：在 Clash 里会冲突；Ferry 不打开 {key}（只用设置里的混合端口和 listeners），所以不受影响",
                        clash.join("、")
                    ),
                )
                .at("顶层"),
            );
        }
    }
    if let Some(port) = general.mixed_port.filter(|p| *p != 0 && *p != ctx.mixed_port) {
        out.push(
            info(Category::Ports, format!("配置写的 mixed-port {port} 不生效，Ferry 的混合端口是设置里的 {}", ctx.mixed_port))
                .at("mixed-port"),
        );
    }
    out
}

/// The port of `dns.listen` (`0.0.0.0:53`, `:1053`, `[::]:53`).
fn dns_listen_port(profile: &Profile) -> Option<u16> {
    let text = profile.dns_raw.as_ref()?.get("listen")?.as_str()?.trim().to_string();
    text.rsplit_once(':')?.1.parse().ok().filter(|p| *p != 0)
}

/// Listeners whose `proxy:` names nothing usable (13.5).
pub fn listener_refs(section: &listeners::Section, registry: &Registry) -> Vec<Finding> {
    section
        .specs
        .iter()
        .filter(|s| s.problem.is_none())
        .filter_map(|spec| {
            let proxy = spec.proxy.as_deref()?;
            let problem = registry.target_problem(proxy)?;
            let category = if registry.declares(proxy) { Category::Rules } else { Category::References };
            Some(
                warning(category, format!("监听器「{}」的 proxy 用不了（{problem}）：经它的连接都会被拒绝", spec.name))
                    .at(format!("listeners › {}", spec.name)),
            )
        })
        .collect()
}

// The fixtures use real protocols (ss, trojan…), which only the full build has.
#[cfg(all(test, feature = "full"))]
#[path = "compat_tests.rs"]
mod tests;

/// A valid new file can still remove a restriction. Compare the two versions
/// after marking ordinary findings, so earlier approvals of a generic message
/// never authorise removal of an unrelated binding or protected destination.
pub(crate) fn check_transition(old: &str, new: &str, report: &mut Report) {
    let mut hold = |message: &str, field: &str| {
        let mut finding = warning(Category::Direct, message).at(field);
        finding.new = true;
        report.push(finding);
    };
    let (Ok(before), Ok(after)) = (Profile::parse(old), Profile::parse(new)) else {
        hold("无法对比更新前后的出口限制，请核对后再应用", "rules");
        return;
    };
    let has_nodes = |p: &Profile| !p.proxies.is_empty() || !p.proxy_providers.is_empty();
    if has_nodes(&before) && !has_nodes(&after) {
        hold("更新会移除所有节点和节点集，原有代理出口将不可用", "proxies");
    }
    #[cfg(feature = "full")]
    {
        let blocks = |p: &Profile| crate::dns::plan(Some(p)).is_ok_and(|plan| plan.ipv6() == ferry_dns::Ipv6Policy::Block);
        if blocks(&before) && !blocks(&after) {
            hold("更新会取消 IPv6 阻断", "dns.ipv6-policy");
        }
    }
    let previous = listeners::parse(old);
    for next in listeners::parse(new).specs {
        for prior in previous.specs.iter().filter(|s| s.name == next.name || s.port == next.port) {
            if prior.proxy.is_some() && prior.proxy != next.proxy {
                hold("独立端口指定的出口被替换或取消", &format!("listeners › {}", next.name));
            }
            if !prior.users.is_empty() && next.users.is_empty() {
                hold("独立端口将不再要求身份验证", &format!("listeners › {}", next.name));
            }
        }
    }

    let mut direct = std::collections::HashSet::from(["DIRECT"]);
    direct.extend(after.proxies.iter().filter(|p| p.kind.eq_ignore_ascii_case("direct")).map(|p| p.name.as_str()));
    if before.proxies.iter().any(|p| !p.kind.eq_ignore_ascii_case("direct") && direct.contains(p.name.as_str())) {
        hold("原有代理节点变成了同名直连出口", "proxies");
    }

    // A direct rule moved ahead of a previous exception no longer protects
    // that destination. Compare the prefix of each existing direct rule.
    let mut prior_positions = HashMap::new();
    for (index, line) in before.rules.iter().enumerate() {
        prior_positions.entry(line.trim()).or_insert(index);
    }
    let mut seen = std::collections::HashSet::new();
    let mut checked = 0;
    for line in &after.rules {
        let parts = crate::rules::split_top(line);
        let catch_all = matches!(parts[0].to_ascii_uppercase().as_str(), "MATCH" | "FINAL");
        let target = parts.get(if catch_all { 1 } else { 2 });
        if target.is_some_and(|name| direct.contains(name)) {
            if let Some(&end) = prior_positions.get(line.trim()) {
                while checked < end {
                    let earlier = before.rules[checked].trim();
                    checked += 1;
                    let prev = crate::rules::split_top(earlier);
                    if !seen.contains(earlier) && !prev.get(2).is_some_and(|name| direct.contains(name)) {
                        hold("直连规则之前的保护规则已删除、修改或后移，请核对出口", "rules");
                        return;
                    }
                }
            } else if !catch_all {
                hold("新增了可能让部分流量直接连接的规则", "rules");
            }
        }
        seen.insert(line.trim());
    }
}
