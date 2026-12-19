//! Rule matching.
//!
//! Clash semantics are "first matching rule wins", which the reference cores
//! implement as a linear scan. Profiles routinely carry tens of thousands of
//! DOMAIN / DOMAIN-SUFFIX / IP-CIDR rules, so here those three kinds are put in
//! hash indexes that return the *lowest rule number* that matches, and all
//! DOMAIN-KEYWORD rules are compiled into one Aho-Corasick automaton that
//! finds every keyword in a single pass over the name. Everything else
//! (regex, GeoIP, ports, rule sets, MATCH) stays in an ordered "slow" list
//! that is scanned only up to the best indexed hit. The result is identical
//! to a linear scan.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use arc_swap::ArcSwap;
use ferry_common::Network;
use ipnet::IpNet;
use regex::Regex;

use crate::geoip::GeoIp;

const NONE: u32 = u32::MAX;

// ---------------------------------------------------------------- domain set

#[derive(Default, Debug)]
pub struct DomainSet {
    exact: HashSet<String>,
    /// Matches the name itself and every subdomain.
    suffix: HashSet<String>,
    /// Matches subdomains only.
    sub_only: HashSet<String>,
}

impl DomainSet {
    /// Accepts the rule-provider "domain" syntax: `example.com` (exact),
    /// `+.example.com` (name and subdomains), `.example.com` / `*.example.com`
    /// (subdomains only).
    pub fn insert_pattern(&mut self, pattern: &str) {
        let p = pattern.trim().trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase();
        if p.is_empty() {
            return;
        }
        if let Some(rest) = p.strip_prefix("+.") {
            self.suffix.insert(rest.to_string());
        } else if let Some(rest) = p.strip_prefix("*.") {
            self.sub_only.insert(rest.to_string());
        } else if let Some(rest) = p.strip_prefix('.') {
            self.sub_only.insert(rest.to_string());
        } else {
            self.exact.insert(p);
        }
    }

    pub fn insert_exact(&mut self, d: &str) {
        self.exact.insert(d.to_ascii_lowercase());
    }

    pub fn insert_suffix(&mut self, d: &str) {
        self.suffix.insert(d.trim_start_matches('.').to_ascii_lowercase());
    }

    pub fn contains(&self, domain: &str) -> bool {
        if self.exact.contains(domain) || self.suffix.contains(domain) {
            return true;
        }
        let mut rest = domain;
        while let Some(pos) = rest.find('.') {
            rest = &rest[pos + 1..];
            if self.suffix.contains(rest) || self.sub_only.contains(rest) {
                return true;
            }
        }
        false
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.sub_only.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------- CIDR index

/// Maps networks to a number and answers "lowest number among all networks
/// containing this address". One hash map per prefix length in use.
#[derive(Default, Debug)]
pub struct CidrIndex {
    v4: Vec<(u8, HashMap<u32, u32>)>,
    v6: Vec<(u8, HashMap<u128, u32>)>,
}

fn mask4(bits: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        bits & (u32::MAX << (32 - len as u32))
    }
}

fn mask6(bits: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        bits & (u128::MAX << (128 - len as u32))
    }
}

impl CidrIndex {
    pub fn insert(&mut self, net: IpNet, value: u32) {
        match net {
            IpNet::V4(n) => {
                let len = n.prefix_len();
                let key = mask4(u32::from(n.addr()), len);
                let map = match self.v4.iter().position(|(l, _)| *l == len) {
                    Some(i) => &mut self.v4[i].1,
                    None => {
                        self.v4.push((len, HashMap::new()));
                        &mut self.v4.last_mut().unwrap().1
                    }
                };
                let e = map.entry(key).or_insert(value);
                *e = (*e).min(value);
            }
            IpNet::V6(n) => {
                let len = n.prefix_len();
                let key = mask6(u128::from(n.addr()), len);
                let map = match self.v6.iter().position(|(l, _)| *l == len) {
                    Some(i) => &mut self.v6[i].1,
                    None => {
                        self.v6.push((len, HashMap::new()));
                        &mut self.v6.last_mut().unwrap().1
                    }
                };
                let e = map.entry(key).or_insert(value);
                *e = (*e).min(value);
            }
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        let mut best = NONE;
        match ip.to_canonical() {
            IpAddr::V4(a) => {
                let bits = u32::from(a);
                for (len, map) in &self.v4 {
                    if let Some(v) = map.get(&mask4(bits, *len)) {
                        best = best.min(*v);
                    }
                }
            }
            IpAddr::V6(a) => {
                let bits = u128::from(a);
                for (len, map) in &self.v6 {
                    if let Some(v) = map.get(&mask6(bits, *len)) {
                        best = best.min(*v);
                    }
                }
            }
        }
        (best != NONE).then_some(best)
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

// ---------------------------------------------------------------- port set

#[derive(Debug, Clone, Default)]
pub struct PortSet(Vec<(u16, u16)>);

impl PortSet {
    /// `443`, `8000-9000`, or several separated by `/`.
    pub fn parse(s: &str) -> Option<PortSet> {
        let mut ranges = Vec::new();
        for part in s.split('/').map(str::trim).filter(|p| !p.is_empty()) {
            let (a, b) = match part.split_once('-') {
                Some((a, b)) => (a.trim().parse().ok()?, b.trim().parse().ok()?),
                None => {
                    let p: u16 = part.parse().ok()?;
                    (p, p)
                }
            };
            ranges.push(if a <= b { (a, b) } else { (b, a) });
        }
        (!ranges.is_empty()).then_some(PortSet(ranges))
    }

    pub fn contains(&self, port: u16) -> bool {
        self.0.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }
}

// ---------------------------------------------------------------- rule sets

#[derive(Default, Debug)]
pub struct RuleSetData {
    pub domains: DomainSet,
    pub cidrs: CidrIndex,
    others: Vec<Matcher>,
    pub entries: usize,
}

/// The contents of one rule provider. Contents can be swapped after a
/// background refresh without rebuilding the engine.
#[derive(Debug)]
pub struct RuleSet {
    pub name: String,
    pub behavior: String,
    data: ArcSwap<RuleSetData>,
}

impl RuleSet {
    pub fn new(name: &str, behavior: &str) -> Self {
        Self {
            name: name.to_string(),
            behavior: behavior.to_ascii_lowercase(),
            data: ArcSwap::from_pointee(RuleSetData::default()),
        }
    }

    pub fn entries(&self) -> usize {
        self.data.load().entries
    }

    /// Replaces the contents from the provider's payload lines.
    pub fn load_lines<'a>(&self, lines: impl Iterator<Item = &'a str>, geoip: Option<&Arc<GeoIp>>) {
        let mut data = RuleSetData::default();
        for raw in lines {
            let line = raw.trim().trim_matches(|c| c == '\'' || c == '"');
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            data.entries += 1;
            match self.behavior.as_str() {
                "domain" => data.domains.insert_pattern(line),
                "ipcidr" => {
                    if let Some(net) = parse_net(line) {
                        data.cidrs.insert(net, 0);
                    }
                }
                _ => {
                    let mut parts = line.split(',').map(str::trim);
                    let (Some(kind), Some(payload)) = (parts.next(), parts.next()) else { continue };
                    match kind.to_ascii_uppercase().as_str() {
                        "DOMAIN" => data.domains.insert_exact(payload),
                        "DOMAIN-SUFFIX" => data.domains.insert_suffix(payload),
                        "IP-CIDR" | "IP-CIDR6" => {
                            if let Some(net) = parse_net(payload) {
                                data.cidrs.insert(net, 0);
                            }
                        }
                        other => {
                            if let Ok(m) = parse_matcher(other, payload, &HashMap::new(), geoip) {
                                data.others.push(m);
                            }
                        }
                    }
                }
            }
        }
        self.data.store(Arc::new(data));
    }

    fn matches(&self, input: &MatchInput<'_>) -> bool {
        let data = self.data.load();
        if let Some(d) = input.domain {
            if !data.domains.is_empty() && data.domains.contains(d) {
                return true;
            }
        }
        if let Some(ip) = input.ip {
            if !data.cidrs.is_empty() && data.cidrs.lookup(ip).is_some() {
                return true;
            }
        }
        data.others.iter().any(|m| m.matches(input))
    }
}

// ---------------------------------------------------------------- matchers

#[derive(Debug)]
enum Matcher {
    /// DOMAIN, DOMAIN-SUFFIX and IP-CIDR live in the engine's indexes.
    Indexed,
    DomainKeyword(String),
    DomainRegex(Regex),
    SrcIpCidr(IpNet),
    GeoIp { code: String, db: Option<Arc<GeoIp>> },
    DstPort(PortSet),
    SrcPort(PortSet),
    Network(Network),
    /// Executable file name, compared without regard to case.
    ProcessName(String),
    ProcessPath(String),
    ProcessNameRegex(Regex),
    ProcessPathRegex(Regex),
    RuleSet(Arc<RuleSet>),
    Match,
}

impl Matcher {
    /// Whether the rule looks at the program that opened the connection.
    fn needs_process(&self) -> bool {
        match self {
            Matcher::ProcessName(_)
            | Matcher::ProcessPath(_)
            | Matcher::ProcessNameRegex(_)
            | Matcher::ProcessPathRegex(_) => true,
            // A classical rule set may gain process rules on any refresh.
            Matcher::RuleSet(set) => set.behavior != "domain" && set.behavior != "ipcidr",
            _ => false,
        }
    }

    /// Whether the rule looks at the destination IP.
    fn needs_ip(&self) -> bool {
        match self {
            Matcher::GeoIp { .. } => true,
            Matcher::RuleSet(set) => set.behavior != "domain",
            _ => false,
        }
    }

    fn matches(&self, input: &MatchInput<'_>) -> bool {
        match self {
            Matcher::Indexed => false,
            Matcher::DomainKeyword(k) => input.domain.is_some_and(|d| d.contains(k.as_str())),
            Matcher::DomainRegex(r) => input.domain.is_some_and(|d| r.is_match(d)),
            Matcher::SrcIpCidr(net) => net.contains(&input.src.ip().to_canonical()),
            Matcher::GeoIp { code, db } => match input.ip {
                None => false,
                Some(ip) if code == "LAN" => crate::geoip::is_lan(ip),
                Some(ip) => db.as_ref().is_some_and(|db| db.country_is(ip, code)),
            },
            Matcher::DstPort(ports) => ports.contains(input.dst_port),
            Matcher::SrcPort(ports) => ports.contains(input.src.port()),
            Matcher::Network(n) => *n == input.network,
            Matcher::ProcessName(name) => input.programs().any(|(n, _)| n.eq_ignore_ascii_case(name)),
            Matcher::ProcessPath(path) => input.programs().any(|(_, p)| p == path),
            Matcher::ProcessNameRegex(r) => input.programs().any(|(n, _)| r.is_match(n)),
            Matcher::ProcessPathRegex(r) => input.programs().any(|(_, p)| !p.is_empty() && r.is_match(p)),
            Matcher::RuleSet(set) => set.matches(input),
            Matcher::Match => true,
        }
    }
}

fn parse_net(s: &str) -> Option<IpNet> {
    let s = s.trim();
    s.parse::<IpNet>().ok().or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

fn parse_matcher(
    kind: &str,
    payload: &str,
    sets: &HashMap<String, Arc<RuleSet>>,
    geoip: Option<&Arc<GeoIp>>,
) -> Result<Matcher, String> {
    Ok(match kind {
        "DOMAIN" | "DOMAIN-SUFFIX" | "IP-CIDR" | "IP-CIDR6" => Matcher::Indexed,
        "DOMAIN-KEYWORD" => Matcher::DomainKeyword(payload.to_ascii_lowercase()),
        "DOMAIN-REGEX" => Matcher::DomainRegex(Regex::new(payload).map_err(|e| format!("正则无效：{e}"))?),
        "SRC-IP-CIDR" => Matcher::SrcIpCidr(parse_net(payload).ok_or("网段格式无效")?),
        "GEOIP" => Matcher::GeoIp { code: payload.to_ascii_uppercase(), db: geoip.cloned() },
        "DST-PORT" => Matcher::DstPort(PortSet::parse(payload).ok_or("端口格式无效")?),
        "SRC-PORT" => Matcher::SrcPort(PortSet::parse(payload).ok_or("端口格式无效")?),
        "NETWORK" => Matcher::Network(match payload.to_ascii_lowercase().as_str() {
            "tcp" => Network::Tcp,
            "udp" => Network::Udp,
            _ => return Err("NETWORK 只能是 tcp 或 udp".into()),
        }),
        "PROCESS-NAME" if !payload.is_empty() => Matcher::ProcessName(payload.to_string()),
        "PROCESS-PATH" if !payload.is_empty() => Matcher::ProcessPath(payload.to_string()),
        "PROCESS-NAME-REGEX" => {
            Matcher::ProcessNameRegex(Regex::new(payload).map_err(|e| format!("正则无效：{e}"))?)
        }
        "PROCESS-PATH-REGEX" => {
            Matcher::ProcessPathRegex(Regex::new(payload).map_err(|e| format!("正则无效：{e}"))?)
        }
        "RULE-SET" => Matcher::RuleSet(sets.get(payload).cloned().ok_or("引用了不存在的规则集")?),
        "MATCH" | "FINAL" => Matcher::Match,
        _ => return Err("当前版本不支持这种规则类型".into()),
    })
}

// ---------------------------------------------------------------- engine

#[derive(Debug)]
pub struct Rule {
    /// One of a dozen type names, shared by every rule of that type.
    pub kind: Arc<str>,
    pub payload: String,
    /// A policy name, shared by every rule that points at it.
    pub target: Arc<str>,
    matcher: Matcher,
    no_resolve: bool,
}

pub struct MatchInput<'a> {
    /// Lower-case domain, when the destination is known by name.
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    /// True when `ip` was resolved from `domain` only because a rule asked for
    /// it. `no-resolve` rules placed before that rule must then not see it.
    pub ip_lazy: bool,
    pub src: SocketAddr,
    pub dst_port: u16,
    pub network: Network,
    /// File name and full path of the program that opened the connection.
    pub process: Option<&'a str>,
    pub process_path: Option<&'a str>,
    /// Name and path of the program it was opened by or for, when different.
    pub process_origin: Option<(&'a str, &'a str)>,
}

impl<'a> MatchInput<'a> {
    /// (name, path) of every program with a claim on the connection.
    fn programs(&self) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.process.map(|name| (name, self.process_path.unwrap_or(""))).into_iter().chain(self.process_origin)
    }
}

/// What [`RuleEngine::build`] has to say about the lines it was given.
#[derive(Default, Debug)]
pub struct BuildReport {
    /// Lines that could not be turned into a rule (unknown type, bad
    /// payload), each with the reason. Nothing matches them, so the rules
    /// after them decide.
    pub skipped: Vec<String>,
    /// Rules that are in force but name a policy that cannot be used, as
    /// (line, policy). What they match is refused; it must not fall through
    /// to a later rule that the user did not mean for it.
    pub refusing: Vec<(String, String)>,
}

#[derive(Default)]
pub struct RuleEngine {
    rules: Vec<Rule>,
    domain_exact: HashMap<String, u32>,
    domain_suffix: HashMap<String, u32>,
    /// Every IP-CIDR rule.
    cidr_all: CidrIndex,
    /// IP-CIDR rules at or after `first_resolve`.
    cidr_late: CidrIndex,
    /// Every DOMAIN-KEYWORD pattern, and for each the lowest rule using it.
    keywords: Option<AhoCorasick>,
    keyword_rules: Vec<u32>,
    slow: Vec<u32>,
    /// Number of the first rule that needs the destination IP and does not say
    /// `no-resolve`; `NONE` when there is none.
    first_resolve: u32,
    /// Whether any rule asks which program opened the connection.
    uses_process: bool,
}

impl RuleEngine {
    /// Builds the engine from profile rule lines. `usable_target` tells whether
    /// a policy name can be routed through. A rule whose policy cannot is kept
    /// all the same and reported as refusing: the router will find nothing
    /// behind the name and refuse the connection, which is what must happen
    /// to traffic the user meant for a proxy that is not there. Only a line
    /// that cannot be understood at all is left out.
    pub fn build<'a>(
        lines: impl IntoIterator<Item = &'a String>,
        sets: &HashMap<String, Arc<RuleSet>>,
        geoip: Option<&Arc<GeoIp>>,
        usable_target: impl Fn(&str) -> bool,
    ) -> (RuleEngine, BuildReport) {
        let mut engine = RuleEngine { first_resolve: NONE, ..Default::default() };
        let mut skipped = Vec::new();
        let mut refusing = Vec::new();
        let mut pending_cidrs: Vec<(IpNet, u32)> = Vec::new();
        let mut keyword_first: HashMap<String, u32> = HashMap::new();
        // Tens of thousands of rules use a handful of distinct type and
        // policy names; keep one copy of each.
        let mut shared: HashMap<String, Arc<str>> = HashMap::new();
        let mut share = |s: &str| -> Arc<str> {
            match shared.get(s) {
                Some(a) => a.clone(),
                None => {
                    let a: Arc<str> = Arc::from(s);
                    shared.insert(s.to_string(), a.clone());
                    a
                }
            }
        };

        for line in lines {
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            let kind = parts.first().map(|k| k.to_ascii_uppercase()).unwrap_or_default();
            let (payload, target, flags) = match kind.as_str() {
                "MATCH" | "FINAL" if parts.len() >= 2 => ("", parts[1], &parts[2..]),
                "AND" | "OR" | "NOT" | "SUB-RULE" => {
                    skipped.push(format!("{line}（当前版本不支持逻辑规则）"));
                    continue;
                }
                _ if parts.len() >= 3 => (parts[1], parts[2], &parts[3..]),
                _ => {
                    skipped.push(format!("{line}（格式不完整）"));
                    continue;
                }
            };
            if target.is_empty() {
                skipped.push(format!("{line}（没有写策略）"));
                continue;
            }
            let matcher = match parse_matcher(&kind, payload, sets, geoip) {
                Ok(m) => m,
                Err(why) => {
                    skipped.push(format!("{line}（{why}）"));
                    continue;
                }
            };
            if matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6") && parse_net(payload).is_none() {
                skipped.push(format!("{line}（网段格式无效）"));
                continue;
            }
            if !usable_target(target) {
                refusing.push((line.to_string(), target.to_string()));
            }
            let no_resolve = flags.iter().any(|f| f.eq_ignore_ascii_case("no-resolve"));
            let idx = engine.rules.len() as u32;

            let mut needs_ip = matcher.needs_ip();
            engine.uses_process |= matcher.needs_process();
            match kind.as_str() {
                "DOMAIN" => {
                    engine.domain_exact.entry(payload.to_ascii_lowercase()).or_insert(idx);
                }
                "DOMAIN-SUFFIX" => {
                    let key = payload.trim_start_matches('.').to_ascii_lowercase();
                    engine.domain_suffix.entry(key).or_insert(idx);
                }
                "DOMAIN-KEYWORD" => {
                    keyword_first.entry(payload.to_ascii_lowercase()).or_insert(idx);
                }
                "IP-CIDR" | "IP-CIDR6" => {
                    // Checked above, before the rule was counted.
                    if let Some(net) = parse_net(payload) {
                        needs_ip = true;
                        engine.cidr_all.insert(net, idx);
                        pending_cidrs.push((net, idx));
                    }
                }
                _ => engine.slow.push(idx),
            }
            if needs_ip && !no_resolve && engine.first_resolve == NONE {
                engine.first_resolve = idx;
            }
            engine.rules.push(Rule {
                kind: share(if kind == "FINAL" { "MATCH" } else { &kind }),
                payload: payload.to_string(),
                target: share(target),
                matcher,
                no_resolve,
            });
        }

        for (net, idx) in pending_cidrs {
            if idx >= engine.first_resolve {
                engine.cidr_late.insert(net, idx);
            }
        }
        if !keyword_first.is_empty() {
            let (patterns, rules): (Vec<String>, Vec<u32>) = keyword_first.into_iter().unzip();
            match AhoCorasick::new(&patterns) {
                Ok(automaton) => {
                    engine.keywords = Some(automaton);
                    engine.keyword_rules = rules;
                }
                // Cannot realistically fail; if it does, fall back to scanning.
                Err(_) => {
                    engine.slow.extend(rules);
                    engine.slow.sort_unstable();
                }
            }
        }
        (engine, BuildReport { skipped, refusing })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn rule(&self, index: usize) -> &Rule {
        &self.rules[index]
    }

    /// True when some rule looks at the program behind a connection, so the
    /// caller should find it out before calling [`find`].
    ///
    /// [`find`]: RuleEngine::find
    pub fn uses_process(&self) -> bool {
        self.uses_process
    }

    /// True when a rule before `best` needs the destination IP, so the caller
    /// should resolve the domain and call [`find`] again with `ip_lazy`.
    ///
    /// [`find`]: RuleEngine::find
    pub fn wants_ip(&self, best: Option<usize>) -> bool {
        self.first_resolve < best.map(|b| b as u32).unwrap_or(NONE)
    }

    /// Number of the first matching rule.
    pub fn find(&self, input: &MatchInput<'_>) -> Option<usize> {
        let mut best = NONE;

        if let Some(domain) = input.domain {
            if let Some(i) = self.domain_exact.get(domain) {
                best = best.min(*i);
            }
            if !self.domain_suffix.is_empty() {
                let mut rest = domain;
                loop {
                    if let Some(i) = self.domain_suffix.get(rest) {
                        best = best.min(*i);
                    }
                    match rest.find('.') {
                        Some(pos) => rest = &rest[pos + 1..],
                        None => break,
                    }
                }
            }
            if let Some(automaton) = &self.keywords {
                for hit in automaton.find_overlapping_iter(domain) {
                    best = best.min(self.keyword_rules[hit.pattern().as_usize()]);
                }
            }
        }

        if let Some(ip) = input.ip {
            let index = if input.ip_lazy { &self.cidr_late } else { &self.cidr_all };
            if let Some(i) = index.lookup(ip) {
                best = best.min(i);
            }
        }

        for &i in &self.slow {
            if i >= best {
                break;
            }
            let rule = &self.rules[i as usize];
            if input.ip_lazy && rule.no_resolve && i < self.first_resolve && rule.matcher.needs_ip() {
                continue;
            }
            if rule.matcher.matches(input) {
                best = i;
                break;
            }
        }

        (best != NONE).then_some(best as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(lines: &[&str]) -> RuleEngine {
        let lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
        let (e, report) = RuleEngine::build(&lines, &HashMap::new(), None, |_| true);
        assert!(report.skipped.is_empty() && report.refusing.is_empty(), "{report:?}");
        e
    }

    fn input<'a>(domain: Option<&'a str>, ip: Option<&str>, port: u16) -> MatchInput<'a> {
        MatchInput {
            domain,
            ip: ip.map(|s| s.parse().unwrap()),
            ip_lazy: false,
            src: "127.0.0.1:50000".parse().unwrap(),
            dst_port: port,
            network: Network::Tcp,
            process: None,
            process_path: None,
            process_origin: None,
        }
    }

    #[test]
    fn routes_by_program() {
        let e = engine(&[
            "PROCESS-PATH,/Applications/Exact.app/Contents/MacOS/Exact,PATH",
            "PROCESS-NAME,Skydive,NAME",
            "PROCESS-NAME-REGEX,(?i)^codex,NAME-RE",
            "PROCESS-PATH-REGEX,^/opt/tools/,PATH-RE",
            "DOMAIN-SUFFIX,example.com,DOMAIN",
            "MATCH,FINAL",
        ]);
        assert!(e.uses_process());
        let by = |name: Option<&str>, path: Option<&str>, domain: Option<&str>| {
            let mut i = input(domain, Some("203.0.113.9"), 443);
            i.process = name;
            i.process_path = path;
            e.rule(e.find(&i).unwrap()).target.to_string()
        };
        assert_eq!(by(Some("Skydive"), Some("/Users/a/.codex/skydive/Skydive.app/Contents/MacOS/Skydive"), None), "NAME");
        assert_eq!(by(Some("skydive"), None, None), "NAME", "case does not matter for names");
        assert_eq!(by(Some("Skydive Helper"), None, None), "FINAL", "the whole name must match");
        assert_eq!(by(Some("Exact"), Some("/Applications/Exact.app/Contents/MacOS/Exact"), None), "PATH");
        assert_eq!(by(Some("Exact"), Some("/tmp/Exact"), None), "FINAL");
        assert_eq!(by(Some("Codex (Aperitif)"), None, None), "NAME-RE");
        assert_eq!(by(Some("x"), Some("/opt/tools/bin/x"), None), "PATH-RE");
        // A program rule placed first wins over a later domain rule, and an
        // unknown program falls through to the rules after it.
        assert_eq!(by(Some("Skydive"), None, Some("www.example.com")), "NAME");
        assert_eq!(by(None, None, Some("www.example.com")), "DOMAIN");
        assert_eq!(by(None, None, None), "FINAL");

        // A system helper working for an app is matched as the app too.
        let mut i = input(None, Some("203.0.113.9"), 443);
        i.process = Some("com.apple.WebKit.Networking");
        i.process_origin = Some(("Skydive", "/Users/a/.codex/skydive/Skydive.app/Contents/MacOS/Skydive"));
        assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "NAME");
        i.process_origin = Some(("x", "/opt/tools/bin/x"));
        assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "PATH-RE");
        i.process_origin = None;
        assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "FINAL");

        assert!(!engine(&["DOMAIN,a.test,X", "MATCH,Y"]).uses_process());
        let (_, report) = RuleEngine::build(
            &["PROCESS-NAME,,X".to_string(), "PROCESS-NAME-REGEX,(,X".to_string()],
            &HashMap::new(),
            None,
            |_| true,
        );
        assert_eq!(report.skipped.len(), 2, "{report:?}");
    }

    /// Reference implementation: plain first-match scan.
    fn linear(e: &RuleEngine, i: &MatchInput<'_>) -> Option<usize> {
        e.rules.iter().position(|r| match &*r.kind {
            "DOMAIN" => i.domain == Some(r.payload.as_str()),
            "DOMAIN-SUFFIX" => i.domain.is_some_and(|d| {
                d == r.payload || d.ends_with(&format!(".{}", r.payload))
            }),
            "IP-CIDR" | "IP-CIDR6" => {
                i.ip.is_some_and(|ip| parse_net(&r.payload).unwrap().contains(&ip.to_canonical()))
            }
            _ => r.matcher.matches(i),
        })
    }

    #[test]
    fn first_match_wins_across_indexes() {
        let e = engine(&[
            "DOMAIN,api.example.com,A",
            "DOMAIN-KEYWORD,track,B",
            "DOMAIN-SUFFIX,example.com,C",
            "IP-CIDR,10.0.0.0/8,D,no-resolve",
            "DST-PORT,22/8000-8100,E",
            "IP-CIDR,10.1.0.0/16,F",
            "DOMAIN-SUFFIX,com,G",
            "MATCH,H",
        ]);
        let cases = [
            (Some("api.example.com"), None, 443, "A"),
            (Some("track.example.com"), None, 443, "B"),
            (Some("www.example.com"), None, 443, "C"),
            (Some("example.com"), None, 443, "C"),
            (Some("notexample.com"), None, 443, "G"),
            (None, Some("10.1.2.3"), 443, "D"),
            (None, Some("192.168.1.1"), 8050, "E"),
            (Some("foo.org"), None, 22, "E"),
            (Some("foo.org"), None, 443, "H"),
            (None, Some("::ffff:10.1.2.3"), 443, "D"),
        ];
        for (domain, ip, port, want) in cases {
            let i = input(domain, ip, port);
            let got = e.find(&i).unwrap();
            assert_eq!(&*e.rule(got).target, want, "{domain:?} {ip:?} {port}");
            assert_eq!(Some(got), linear(&e, &i), "differs from linear scan: {domain:?} {ip:?}");
        }
    }

    #[test]
    fn keyword_automaton_matches_like_substring_search() {
        let e = engine(&[
            "DOMAIN-KEYWORD,google,A",
            "DOMAIN-KEYWORD,oogle,B",
            "DOMAIN-KEYWORD,GooGle,C",
            "DOMAIN-SUFFIX,example.com,D",
            "DOMAIN-KEYWORD,ample,E",
            "DOMAIN-KEYWORD,le.c,F",
            "MATCH,Z",
        ]);
        for domain in ["www.google.com", "oogle.net", "example.com", "sample.org", "apple.cn", "none.test", "x.ample.example.com"] {
            let i = input(Some(domain), None, 443);
            assert_eq!(e.find(&i), linear(&e, &i), "{domain}");
        }
        let target = |d| e.rule(e.find(&input(Some(d), None, 443)).unwrap()).target.to_string();
        assert_eq!(target("www.google.com"), "A");
        assert_eq!(target("oogle.net"), "B", "a longer keyword must not hide a shorter overlapping one");
        assert_eq!(target("sample.org"), "E");
        assert_eq!(target("apple.cn"), "F", "keywords may span a dot");
    }

    #[test]
    fn lazy_resolution_follows_clash_semantics() {
        let e = engine(&[
            "IP-CIDR,1.1.1.0/24,EARLY,no-resolve",
            "DOMAIN-SUFFIX,direct.test,DOMAIN",
            "IP-CIDR,1.1.0.0/16,LATE",
            "MATCH,FINAL",
        ]);
        // Matched by a domain rule placed before the first resolving rule: no DNS.
        let hit = e.find(&input(Some("a.direct.test"), None, 443));
        assert_eq!(&*e.rule(hit.unwrap()).target, "DOMAIN");
        assert!(!e.wants_ip(hit));

        // Falls through to MATCH, but a resolving IP rule sits before it.
        let hit = e.find(&input(Some("other.test"), None, 443));
        assert_eq!(&*e.rule(hit.unwrap()).target, "FINAL");
        assert!(e.wants_ip(hit));

        // After resolving, the no-resolve rule that came first must stay blind.
        let mut i = input(Some("other.test"), Some("1.1.1.1"), 443);
        i.ip_lazy = true;
        assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "LATE");
        // A connection made straight to the IP sees every IP rule.
        assert_eq!(&*e.rule(e.find(&input(None, Some("1.1.1.1"), 443)).unwrap()).target, "EARLY");
    }

    #[test]
    fn rule_sets_and_skips() {
        let ads = Arc::new(RuleSet::new("ads", "domain"));
        ads.load_lines(["+.ads.test", "exact.test", ".sub.test", "# comment"].into_iter(), None);
        let lan = Arc::new(RuleSet::new("lan", "classical"));
        lan.load_lines(["IP-CIDR,192.168.0.0/16", "DOMAIN-SUFFIX,lan", "DST-PORT,5353"].into_iter(), None);
        assert_eq!(ads.entries(), 3);
        let sets: HashMap<String, Arc<RuleSet>> =
            [("ads".to_string(), ads), ("lan".to_string(), lan)].into_iter().collect();
        let lines: Vec<String> = [
            "RULE-SET,ads,REJECT",
            "RULE-SET,lan,DIRECT",
            "RULE-SET,missing,DIRECT",
            "GEOSITE,cn,DIRECT",
            "AND,((DOMAIN,a.com),(NETWORK,UDP)),REJECT",
            "DOMAIN,x.test,NOPE",
            "MATCH,PROXY",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (e, report) = RuleEngine::build(&lines, &sets, None, |t| t != "NOPE");
        // Three lines cannot be understood and match nothing.
        assert_eq!(report.skipped.len(), 3, "{report:?}");
        // The rule to a policy that is not there stays in force, so that
        // what it matches is refused instead of falling through to MATCH.
        assert_eq!(report.refusing, [("DOMAIN,x.test,NOPE".to_string(), "NOPE".to_string())]);
        let target = |d: Option<&str>, ip: Option<&str>, port| {
            e.rule(e.find(&input(d, ip, port)).unwrap()).target.to_string()
        };
        assert_eq!(target(Some("x.test"), None, 80), "NOPE");
        assert_eq!(target(Some("x.ads.test"), None, 80), "REJECT");
        assert_eq!(target(Some("ads.test"), None, 80), "REJECT");
        assert_eq!(target(Some("sub.test"), None, 80), "PROXY");
        assert_eq!(target(Some("a.sub.test"), None, 80), "REJECT");
        assert_eq!(target(Some("printer.lan"), None, 80), "DIRECT");
        assert_eq!(target(None, Some("192.168.3.4"), 80), "DIRECT");
        assert_eq!(target(Some("foo.test"), None, 5353), "DIRECT");
        assert_eq!(target(Some("foo.test"), None, 80), "PROXY");
    }

    /// Not a correctness test: prints how long one lookup takes with a large
    /// rule list, against the plain scan. Run with
    /// `cargo test --release -p ferry-core --no-default-features -- --ignored --nocapture bench`.
    #[test]
    #[ignore]
    fn bench_lookup_against_linear_scan() {
        let mut lines = Vec::new();
        for i in 0..30_000u32 {
            lines.push(match i % 10 {
                0..=5 => format!("DOMAIN-SUFFIX,site{i}.example,T"),
                6 | 7 => format!("DOMAIN,www.host{i}.example,T"),
                8 => format!("IP-CIDR,{}.{}.{}.0/24,T,no-resolve", 11 + i % 200, i % 250, i % 199),
                _ => format!("DOMAIN-KEYWORD,kw{i}zz,T"),
            });
        }
        lines.push("MATCH,END".into());
        let (e, _) = RuleEngine::build(&lines, &HashMap::new(), None, |_| true);
        let queries: Vec<String> = (0..2000u32).map(|n| format!("cdn{n}.unlisted{}.example", n % 37)).collect();
        let time = |f: &dyn Fn(&MatchInput<'_>) -> Option<usize>| {
            let start = std::time::Instant::now();
            let mut hits = 0usize;
            for q in &queries {
                hits += f(&input(Some(q), None, 443)).unwrap();
            }
            (start.elapsed().as_nanos() as f64 / queries.len() as f64, hits)
        };
        let (indexed, a) = time(&|i| e.find(i));
        let (scan, b) = time(&|i| linear(&e, i));
        assert_eq!(a, b);
        println!("30001 rules, domain that only matches MATCH: indexed {indexed:.0} ns, linear scan {scan:.0} ns per lookup");
    }

    #[test]
    fn indexed_lookup_matches_linear_scan_on_many_rules() {
        let mut lines = Vec::new();
        for i in 0..3000u32 {
            lines.push(match i % 5 {
                0 => format!("DOMAIN-SUFFIX,s{}.test,T{i}", i % 700),
                1 => format!("DOMAIN,h{}.s{}.test,T{i}", i % 13, i % 300),
                2 => format!("IP-CIDR,10.{}.{}.0/24,T{i},no-resolve", i % 200, i % 7),
                3 => format!("DOMAIN-KEYWORD,kw{}x,T{i}", i % 97),
                _ => format!("IP-CIDR,10.{}.0.0/16,T{i}", i % 150),
            });
        }
        lines.push("MATCH,END".into());
        let (e, report) = RuleEngine::build(&lines, &HashMap::new(), None, |_| true);
        assert!(report.skipped.is_empty());
        for n in 0..2000u32 {
            let domain = format!("h{}.s{}.test", n % 17, n % 900);
            let kw = format!("a.kw{}x.org", n % 120);
            let ip = format!("10.{}.{}.9", n % 256, n % 9);
            for i in [input(Some(&domain), None, 443), input(Some(&kw), None, 443), input(None, Some(&ip), 443)] {
                assert_eq!(e.find(&i), linear(&e, &i));
            }
        }
    }
}
