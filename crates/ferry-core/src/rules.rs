//! Rule matching.
//!
//! Clash semantics are "first matching rule wins", which the reference cores
//! implement as a linear scan. Profiles routinely carry tens of thousands of
//! DOMAIN / DOMAIN-SUFFIX / IP-CIDR rules, so here those three kinds are put in
//! hash indexes that return the *lowest rule number* that matches, and all
//! DOMAIN-KEYWORD rules are compiled into one Aho-Corasick automaton that
//! finds every keyword in a single pass over the name. Everything else
//! (regex, GeoIP, GEOSITE, ports, programs, rule sets, logical rules,
//! SUB-RULE, MATCH) stays in an ordered "slow" list that is scanned only up
//! to the best indexed hit. The result is identical to a linear scan.
//!
//! Logical rules (`AND`, `OR`, `NOT`, nested to any depth, mihomo syntax
//! `AND,((DOMAIN,a.com),(NETWORK,UDP)),PROXY`) and `SUB-RULE` go to the slow
//! list, with one refinement: an `AND` with a DOMAIN, DOMAIN-SUFFIX or
//! DOMAIN-KEYWORD condition, an `OR` made only of such conditions, and a
//! SUB-RULE whose condition is one of those, can only match names that the
//! domain condition matches. They are filed under that domain in a second
//! set of indexes ("gates") and evaluated only for names that hit the gate,
//! so a profile full of `AND,((DOMAIN-SUFFIX,x),(NETWORK,UDP)),...` does not
//! turn every lookup into a scan of all of them.
//!
//! `SUB-RULE,(condition),name`: when the condition matches, the rules of
//! `sub-rules: name:` are tried in order; the first that matches decides
//! (it may be a SUB-RULE itself). When none does, matching goes on after the
//! SUB-RULE line, as in mihomo. Lists that refer back to themselves are
//! refused when the profile is loaded.
//!
//! ## `no-resolve` and lazy resolution
//!
//! A rule that needs the destination IP and does not say `no-resolve` makes
//! the router resolve a domain, but only when no earlier rule decided the
//! connection (`wants_ip`). After resolving, rules placed before the first
//! such rule do not see the IP if they say `no-resolve` (Clash semantics).
//! Inside a logical rule each condition carries its own `no-resolve`; a
//! `no-resolve` written after the whole logical rule applies to all of its
//! conditions. A logical rule that needs the IP is not decided from the
//! domain alone in the first pass: its IP conditions count as unknown, and
//! if that leaves the rule undecided it is evaluated again once the IP is
//! known. (If resolving fails, such a rule does not match; mihomo would
//! evaluate a `NOT` of an IP condition as true there.)
//!
//! ## Programs that are not known (fail closed)
//!
//! The router names the program behind a connection only when the
//! kernel's tables point at one program without doubt (a socket owned by
//! another user's process gives the name, not the path). A program
//! condition (PROCESS-NAME, -PATH, their -REGEX and -WILDCARD forms) about
//! a connection whose program (or, for the path forms, path) is not known
//! is *undecided*: it does not match, and `NOT` of it does not match
//! either, so `NOT,((PROCESS-NAME,x))` never sends an unidentified
//! connection anywhere by guessing that it is not `x`. In `AND`, a false
//! condition still makes the whole false; in `OR`, a true one makes it
//! true; otherwise undecided wins over true/false. An undecided rule is
//! passed over like one that does not match.
//!
//! That is for a connection with no program behind it as far as the
//! kernel's tables go (nothing fits: a machine on the LAN, a socket that is
//! gone). For TUN datagrams, even an empty lookup can mean that the
//! sender was hidden, so the dispatcher treats it as uncertain too.
//! When a program is there but could not be named
//! ([`MatchInput::process_hidden`]: the system would not say, or sockets
//! of several programs fit), the program condition is *pending* instead,
//! as described next, with its own refusal ([`PROGRAM_HOLD_TARGET`]): a
//! `PROCESS-NAME,x,PROXY` in front of `MATCH,DIRECT` does not let a
//! connection that may be x's leave by DIRECT (P5 item 07).
//!
//! The values combine as: `AND` is false if any part is false, else the
//! "most unknown" of its parts (true < undecided < pending < needs-IP);
//! `OR` is true if any part is true, else the most unknown; `NOT` swaps
//! true and false and keeps the rest.
//!
//! ## Rule data that is not there yet (fail closed)
//!
//! A RULE-SET whose content has not been loaded (first download pending or
//! failed, file unreadable, content that could not be parsed) and a GEOSITE
//! rule while the GEOSITE database is missing cannot say whether they match.
//! Treating them as "no match", as before, let a connection that the
//! profile meant for a proxy fall through to a later DIRECT rule. Treating
//! them as "refuse" would stop everything after them, including the
//! download fallback that goes through the proxy. So matching is
//! three-valued: such a condition is *pending*, `AND`/`OR`/`NOT` combine
//! pending in the obvious way, and a pending rule is passed over, with this
//! one exception: when the connection, by the rule that finally decides
//! it, leaves by DIRECT, and a pending rule before that one would have
//! sent it anywhere else, the connection is refused instead, with the
//! reason. Connections a pending rule would only have sent to a proxy or
//! refused anyway are not affected. There is no waiting: the loader
//! downloads missing rule sets before a configuration is swapped in (see
//! `providers::prefetch`), so this only applies when that download failed.
//!
//! Both halves of that exception are about what the policies do *now*, and
//! neither is the engine's to know: a group that lists DIRECT is on DIRECT
//! or not as the user selects, as its members pass or fail their tests, as
//! its failure policy is set. So nothing about it is worked out when the
//! profile is loaded. [`RuleEngine::lookup`] returns the rule that decides
//! together with the pending rules it passed ([`Found`]); the router
//! routes the connection, and only when it actually leaves by DIRECT asks
//! [`Found::hold`], which asks the router about each pending rule's policy:
//! does a connection sent there now leave by DIRECT, whatever member is
//! picked? If not for any of them, the refusal takes the decision's place.
//! "The group has a DIRECT member" or "may fall back to DIRECT" is not
//! "leaves by DIRECT": while such a group is on a proxy or on REJECT, the
//! pending rule naming it stands for a proxy or a refusal.
//!
//! A line of the main list that cannot be understood at all (an unknown
//! rule type, a payload that does not parse, a RULE-SET or a SUB-RULE list
//! that does not exist) is left out, but where it stood is remembered with
//! the policy it names: it is pending for good. A connection that a later
//! rule sends out by DIRECT is refused when such a line before it names a
//! policy that does not lead only to DIRECT right now (or names a SUB-RULE
//! list), in the same way as above; mihomo refuses such a profile as a
//! whole. A line
//! without a policy says nothing about where it meant to send anything and
//! is left out as before. An unreadable line inside a sub-rule list (a
//! circle between lists included) stays in its list as a rule that is
//! pending for good, with the same effect when the list is entered.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use arc_swap::ArcSwap;
use ferry_common::Network;
use ipnet::IpNet;
use regex::Regex;

use crate::geoip::GeoIp;
use crate::geosite::GeoSiteSet;

const NONE: u32 = u32::MAX;

/// Logical rules nested deeper than this are refused.
const MAX_NESTING: usize = 32;

/// The policy a connection is sent to when a pending rule set stops it from
/// falling through to DIRECT. The loader registers it as a refusal.
pub const HOLD_TARGET: &str = "（规则数据未就绪）";

/// The policy a connection is sent to when an unreadable rule line before
/// the DIRECT rule that would decide it might have sent it elsewhere. The
/// loader registers it as a refusal.
pub const UNREADABLE_TARGET: &str = "（有规则读不懂）";

/// The policy a connection is sent to when a program rule before the DIRECT
/// rule that would decide it could not be evaluated because the program
/// behind the connection could not be named for certain. The loader
/// registers it as a refusal.
pub const PROGRAM_HOLD_TARGET: &str = "（无法确定程序）";

// ---------------------------------------------------------------- domain set

/// A wildcard pattern of labels: `*` is one label, a leading `+` any number
/// of labels including none, a leading `.` (stored as `Many1`) at least one.
#[derive(Debug, Clone, PartialEq)]
enum Label {
    Lit(String),
    One,
    Many0,
    Many1,
}

fn labels_match(pattern: &[Label], labels: &[&str]) -> bool {
    match pattern.first() {
        None => labels.is_empty(),
        Some(Label::Lit(l)) => labels.first().is_some_and(|x| x == l) && labels_match(&pattern[1..], &labels[1..]),
        Some(Label::One) => !labels.is_empty() && labels_match(&pattern[1..], &labels[1..]),
        Some(Label::Many0) => (0..=labels.len()).any(|k| labels_match(&pattern[1..], &labels[k..])),
        Some(Label::Many1) => (1..=labels.len()).any(|k| labels_match(&pattern[1..], &labels[k..])),
    }
}

#[derive(Default, Debug)]
pub struct DomainSet {
    exact: HashSet<String>,
    /// Matches the name itself and every subdomain.
    suffix: HashSet<String>,
    /// Matches subdomains only, at any depth.
    sub_only: HashSet<String>,
    /// Matches names exactly one label longer.
    one_level: HashSet<String>,
    /// Anything else with wildcards; rare, matched label by label.
    patterns: Vec<Vec<Label>>,
}

fn plain(s: &str) -> bool {
    !s.contains('*') && !s.contains('+')
}

impl DomainSet {
    /// Accepts the rule-provider "domain" syntax: `example.com` (exact),
    /// `+.example.com` (name and subdomains), `.example.com` (subdomains
    /// only), `*.example.com` (exactly one more label; mihomo's meaning,
    /// changed from "any subdomain" in this version), and `*` labels
    /// elsewhere (`www.*.example.com`).
    pub fn insert_pattern(&mut self, pattern: &str) {
        let p = pattern.trim().trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase();
        let p = p.trim_end_matches('.');
        if p.is_empty() {
            return;
        }
        if let Some(rest) = p.strip_prefix("+.").filter(|r| plain(r)) {
            self.suffix.insert(rest.to_string());
        } else if let Some(rest) = p.strip_prefix("*.").filter(|r| plain(r)) {
            self.one_level.insert(rest.to_string());
        } else if let Some(rest) = p.strip_prefix('.').filter(|r| plain(r)) {
            self.sub_only.insert(rest.to_string());
        } else if plain(p) {
            self.exact.insert(p.to_string());
        } else {
            self.insert_glob(p);
        }
    }

    fn insert_glob(&mut self, p: &str) {
        let (first, rest) = match p.strip_prefix('.') {
            Some(rest) => (Some(Label::Many1), rest),
            None => (None, p),
        };
        let mut labels: Vec<Label> = first.into_iter().collect();
        for (i, l) in rest.split('.').enumerate() {
            labels.push(match l {
                "*" => Label::One,
                "+" if i == 0 => Label::Many0,
                other => Label::Lit(other.to_string()),
            });
        }
        self.patterns.push(labels);
    }

    /// A key of an MRS domain set (see `mrs`): `+.x` there means
    /// subdomains only.
    pub fn insert_mrs_key(&mut self, key: &str) {
        match key.strip_prefix("+.") {
            Some(rest) if plain(rest) => {
                self.sub_only.insert(rest.to_string());
            }
            Some(rest) => self.insert_glob(&format!(".{rest}")),
            None => self.insert_pattern(key),
        }
    }

    pub fn insert_exact(&mut self, d: &str) {
        self.exact.insert(d.to_ascii_lowercase());
    }

    pub fn insert_suffix(&mut self, d: &str) {
        self.suffix.insert(d.trim_start_matches('.').to_ascii_lowercase());
    }

    /// `domain` must be lower case.
    pub fn contains(&self, domain: &str) -> bool {
        if self.exact.contains(domain) || self.suffix.contains(domain) {
            return true;
        }
        let mut rest = domain;
        let mut first = true;
        while let Some(pos) = rest.find('.') {
            rest = &rest[pos + 1..];
            if self.suffix.contains(rest) || self.sub_only.contains(rest) || (first && self.one_level.contains(rest)) {
                return true;
            }
            first = false;
        }
        if self.patterns.is_empty() {
            return false;
        }
        let labels: Vec<&str> = domain.split('.').collect();
        self.patterns.iter().any(|p| labels_match(p, &labels))
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.sub_only.len() + self.one_level.len() + self.patterns.len()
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

/// An address as one number: IPv6 as it is, IPv4 mapped into
/// `::ffff:0:0/96` (the MRS convention).
pub fn ip_key(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(a) => (0xffffu128 << 32) | u32::from(a) as u128,
        IpAddr::V6(a) => u128::from(a),
    }
}

/// Sorted, merged inclusive address ranges (from MRS ipcidr sets).
#[derive(Default, Debug)]
pub struct IpRanges(Vec<(u128, u128)>);

impl IpRanges {
    pub fn new(mut ranges: Vec<(u128, u128)>) -> IpRanges {
        ranges.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
        for (a, b) in ranges {
            match merged.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        IpRanges(merged)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let key = ip_key(ip);
        let at = self.0.partition_point(|(a, _)| *a <= key);
        at > 0 && self.0[at - 1].1 >= key
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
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

// ---------------------------------------------------------------- wildcards

/// `*` any run of characters (including none and `/`), `?` one character.
#[derive(Debug, Clone)]
pub struct Wildcard(Vec<char>);

impl Wildcard {
    pub fn new(pattern: &str) -> Wildcard {
        Wildcard(pattern.chars().collect())
    }

    pub fn matches(&self, text: &str) -> bool {
        let text: Vec<char> = text.chars().collect();
        let p = &self.0;
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star: Option<usize> = None;
        let mut mark = 0usize;
        while ti < text.len() {
            if pi < p.len() && (p[pi] == '?' || p[pi] == text[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == '*' {
                star = Some(pi);
                mark = ti;
                pi += 1;
            } else if let Some(s) = star {
                pi = s + 1;
                mark += 1;
                ti = mark;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '*' {
            pi += 1;
        }
        pi == p.len()
    }
}

// ---------------------------------------------------------------- rule sets

#[derive(Default, Debug)]
pub struct RuleSetData {
    pub domains: DomainSet,
    pub cidrs: CidrIndex,
    pub ranges: IpRanges,
    others: Vec<Cond>,
    pub entries: usize,
}

/// The contents of one rule provider. Contents can be swapped after a
/// background refresh without rebuilding the engine.
#[derive(Debug)]
pub struct RuleSet {
    pub name: String,
    pub behavior: String,
    data: ArcSwap<RuleSetData>,
    /// Content has been loaded at least once. Until then the set is
    /// pending: see the module documentation.
    ready: AtomicBool,
    /// How many times content was stored. The DNS layer drops its cached
    /// answers when this moves (P5 item 05, see `dns::Sets`).
    revision: AtomicU64,
}

impl RuleSet {
    pub fn new(name: &str, behavior: &str) -> Self {
        Self {
            name: name.to_string(),
            behavior: behavior.to_ascii_lowercase(),
            data: ArcSwap::from_pointee(RuleSetData::default()),
            ready: AtomicBool::new(false),
            revision: AtomicU64::new(0),
        }
    }

    pub fn entries(&self) -> usize {
        self.data.load().entries
    }

    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Different after every (re)load of the content.
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    fn store(&self, data: RuleSetData) {
        self.data.store(Arc::new(data));
        self.ready.store(true, Ordering::Release);
        // Last: whoever sees the new number also sees the new content.
        self.revision.fetch_add(1, Ordering::Release);
    }

    /// Replaces the contents from the provider's payload lines.
    pub fn load_lines<'a>(&self, lines: impl Iterator<Item = &'a str>, geoip: Option<&Arc<GeoIp>>) {
        let mut data = RuleSetData::default();
        let none = no_geosite;
        let empty = HashMap::new();
        let ctx = ParseCtx { sets: &empty, geoip, geosite: &none };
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
                    let parts = split_top(line);
                    let kind = parts[0].to_ascii_uppercase();
                    let payload = parts.get(1).copied().unwrap_or("");
                    match kind.as_str() {
                        "DOMAIN" => data.domains.insert_exact(payload),
                        "DOMAIN-SUFFIX" => data.domains.insert_suffix(payload),
                        "IP-CIDR" | "IP-CIDR6" => {
                            if let Some(net) = parse_net(payload) {
                                data.cidrs.insert(net, 0);
                            }
                        }
                        _ => {
                            if let Ok(c) = parse_cond(line, &ctx, 0) {
                                data.others.push(c);
                            }
                        }
                    }
                }
            }
        }
        self.store(data);
    }

    /// Replaces the contents from a decoded MRS file.
    pub fn load_mrs(&self, content: crate::mrs::Content, count: usize) {
        let mut data = RuleSetData { entries: count, ..Default::default() };
        match content {
            crate::mrs::Content::Domain(keys) => {
                for key in &keys {
                    data.domains.insert_mrs_key(key);
                }
            }
            crate::mrs::Content::IpCidr(ranges) => data.ranges = IpRanges::new(ranges),
        }
        self.store(data);
    }

    /// Whether `domain` (lower case) is in the set by its domain entries;
    /// `None` while the set is not loaded. For the DNS layer.
    pub fn contains_domain(&self, domain: &str) -> Option<bool> {
        self.ready().then(|| {
            let data = self.data.load();
            data.domains.contains(domain) || data.others.iter().any(|condition| match condition {
                Cond::Leaf { m: Matcher::DomainKeyword(k), .. } => domain.contains(k.as_str()),
                Cond::Leaf { m: Matcher::DomainRegex(re), .. } => re.is_match(domain),
                Cond::Leaf { m: Matcher::DomainWildcard(pattern), .. } => pattern.matches(domain),
                _ => false,
            })
        })
    }

    fn evaluate(&self, input: &MatchInput<'_>, ip: Option<IpAddr>) -> Tri {
        let data = self.data.load();
        if let Some(d) = input.domain {
            if !data.domains.is_empty() && data.domains.contains(d) {
                return Tri::Yes;
            }
        }
        if let Some(ip) = ip {
            if !data.cidrs.is_empty() && data.cidrs.lookup(ip).is_some() {
                return Tri::Yes;
            }
            if !data.ranges.is_empty() && data.ranges.contains(ip) {
                return Tri::Yes;
            }
        }
        // Classical entries see the IP the set itself sees.
        let view = Visible { ip, hidden: false };
        // A classical list is a disjunction. A definite match wins;
        // an unidentifiable owner cannot turn into a definite miss.
        let mut result = Tri::No;
        for condition in &data.others {
            match eval_cond(condition, input, view) {
                Tri::Yes => return Tri::Yes,
                Tri::Pending => result = Tri::Pending,
                Tri::Undecided if result == Tri::No => result = Tri::Undecided,
                _ => {}
            }
        }
        result
    }
}

// ---------------------------------------------------------------- matchers

#[derive(Debug)]
enum Matcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    DomainWildcard(Wildcard),
    IpCidr(IpNet),
    SrcIpCidr(IpNet),
    GeoIp { code: String, db: Option<Arc<GeoIp>> },
    GeoSite(Arc<GeoSiteSet>),
    /// A GEOSITE rule while the database is missing: pending.
    GeoSitePending,
    DstPort(PortSet),
    SrcPort(PortSet),
    Network(Network),
    /// Executable file name, compared without regard to case.
    ProcessName(String),
    ProcessPath(String),
    ProcessNameRegex(Regex),
    ProcessPathRegex(Regex),
    /// Name compared without regard to case.
    ProcessNameWildcard(Wildcard),
    ProcessPathWildcard(Wildcard),
    RuleSet(Arc<RuleSet>),
    Match,
    /// Stands for a line of a sub-rule list that could not be understood
    /// but names a policy: pending for good (see the module documentation).
    Unreadable,
}

impl Matcher {
    /// Whether the rule looks at the program that opened the connection.
    fn needs_process(&self) -> bool {
        match self {
            Matcher::ProcessName(_)
            | Matcher::ProcessPath(_)
            | Matcher::ProcessNameRegex(_)
            | Matcher::ProcessPathRegex(_)
            | Matcher::ProcessNameWildcard(_)
            | Matcher::ProcessPathWildcard(_) => true,
            // A classical rule set may gain process rules on any refresh.
            Matcher::RuleSet(set) => set.behavior != "domain" && set.behavior != "ipcidr",
            _ => false,
        }
    }

    /// Whether the rule looks at the destination IP.
    fn needs_ip(&self) -> bool {
        match self {
            Matcher::IpCidr(_) | Matcher::GeoIp { .. } => true,
            Matcher::RuleSet(set) => set.behavior != "domain",
            _ => false,
        }
    }

    /// For a program matcher: whether what it looks at is unknown for this
    /// connection (no program identified; for a path matcher, no path).
    fn program_unknown(&self, input: &MatchInput<'_>) -> bool {
        match self {
            Matcher::ProcessName(_) | Matcher::ProcessNameRegex(_) | Matcher::ProcessNameWildcard(_) => input.process.is_none(),
            Matcher::ProcessPath(_) | Matcher::ProcessPathRegex(_) | Matcher::ProcessPathWildcard(_) => {
                input.process.is_none() || input.process_path.is_none_or(str::is_empty)
            }
            _ => false,
        }
    }

    /// Whether the condition can be pending (see the module documentation).
    fn may_pend(&self) -> bool {
        matches!(self, Matcher::RuleSet(_) | Matcher::GeoSitePending | Matcher::Unreadable) || self.is_program()
    }

    /// A program condition (PROCESS-NAME, -PATH and their forms).
    fn is_program(&self) -> bool {
        matches!(
            self,
            Matcher::ProcessName(_)
                | Matcher::ProcessPath(_)
                | Matcher::ProcessNameRegex(_)
                | Matcher::ProcessPathRegex(_)
                | Matcher::ProcessNameWildcard(_)
                | Matcher::ProcessPathWildcard(_)
        )
    }

    fn evaluate(&self, input: &MatchInput<'_>, ip: Option<IpAddr>) -> Tri {
        let matched = match self {
            Matcher::Domain(d) => input.domain == Some(d.as_str()),
            Matcher::DomainSuffix(s) => input.domain.is_some_and(|d| {
                d == s || (d.len() > s.len() && d.ends_with(s.as_str()) && d.as_bytes()[d.len() - s.len() - 1] == b'.')
            }),
            Matcher::DomainKeyword(k) => input.domain.is_some_and(|d| d.contains(k.as_str())),
            Matcher::DomainRegex(r) => input.domain.is_some_and(|d| r.is_match(d)),
            Matcher::DomainWildcard(w) => input.domain.is_some_and(|d| w.matches(d)),
            Matcher::IpCidr(net) => ip.is_some_and(|ip| net.contains(&ip.to_canonical())),
            Matcher::SrcIpCidr(net) => net.contains(&input.src.ip().to_canonical()),
            Matcher::GeoIp { code, db } => match ip {
                None => false,
                Some(ip) if code == "LAN" => crate::geoip::is_lan(ip),
                Some(ip) => db.as_ref().is_some_and(|db| db.country_is(ip, code)),
            },
            Matcher::GeoSite(site) => input.domain.is_some_and(|d| site.contains(d)),
            Matcher::GeoSitePending | Matcher::Unreadable => false,
            Matcher::DstPort(ports) => ports.contains(input.dst_port),
            Matcher::SrcPort(ports) => ports.contains(input.src.port()),
            Matcher::Network(n) => *n == input.network,
            Matcher::ProcessName(name) => input.programs().any(|(n, _)| n.eq_ignore_ascii_case(name)),
            Matcher::ProcessPath(path) => input.programs().any(|(_, p)| p == path),
            Matcher::ProcessNameRegex(r) => input.programs().any(|(n, _)| r.is_match(n)),
            Matcher::ProcessPathRegex(r) => input.programs().any(|(_, p)| !p.is_empty() && r.is_match(p)),
            Matcher::ProcessNameWildcard(w) => input.programs().any(|(n, _)| w.matches(&n.to_lowercase())),
            Matcher::ProcessPathWildcard(w) => input.programs().any(|(_, p)| !p.is_empty() && w.matches(p)),
            Matcher::RuleSet(set) => return set.evaluate(input, ip),
            Matcher::Match => true,
        };
        if matched { Tri::Yes } else { Tri::No }
    }
}

/// Three-valued match result, plus "needs the IP" for the first pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tri {
    No,
    Yes,
    /// Asks about the program behind the connection, which is not known
    /// for certain (not found, several candidates, another user's process,
    /// or not looked up). Never matches, and `NOT` of it does not either.
    Undecided,
    /// Depends on rule data that is not loaded.
    Pending,
    /// Depends on the destination IP, which is not known yet but can be.
    NeedIp,
}

/// What IP a condition sees.
#[derive(Clone, Copy)]
struct Visible {
    ip: Option<IpAddr>,
    /// The IP was resolved lazily and the rule is before the first
    /// resolving rule: `no-resolve` conditions must not see it.
    hidden: bool,
}

/// A rule's condition: one matcher, or a logical combination.
#[derive(Debug)]
enum Cond {
    Leaf { m: Matcher, no_resolve: bool },
    And(Vec<Cond>),
    Or(Vec<Cond>),
    Not(Box<Cond>),
}

/// A domain an `AND`/`OR`/SUB-RULE can only match through.
#[derive(Debug, Clone)]
enum Gate {
    Exact(String),
    Suffix(String),
    Keyword(String),
}

impl Cond {
    fn any_leaf(&self, f: &dyn Fn(&Matcher, bool) -> bool) -> bool {
        match self {
            Cond::Leaf { m, no_resolve } => f(m, *no_resolve),
            Cond::And(cs) | Cond::Or(cs) => cs.iter().any(|c| c.any_leaf(f)),
            Cond::Not(c) => c.any_leaf(f),
        }
    }

    /// Needs the IP and will ask for it.
    fn resolving(&self) -> bool {
        self.any_leaf(&|m, nr| m.needs_ip() && !nr)
    }

    fn needs_process(&self) -> bool {
        self.any_leaf(&|m, _| m.needs_process())
    }

    fn may_pend(&self) -> bool {
        self.any_leaf(&|m, _| m.may_pend())
    }

    fn set_no_resolve(&mut self) {
        match self {
            Cond::Leaf { no_resolve, .. } => *no_resolve = true,
            Cond::And(cs) | Cond::Or(cs) => cs.iter_mut().for_each(Cond::set_no_resolve),
            Cond::Not(c) => c.set_no_resolve(),
        }
    }

    /// Domains this condition can only be true through, if there are such.
    fn gate(&self) -> Option<Vec<Gate>> {
        match self {
            Cond::Leaf { m: Matcher::Domain(d), .. } => Some(vec![Gate::Exact(d.clone())]),
            Cond::Leaf { m: Matcher::DomainSuffix(s), .. } => Some(vec![Gate::Suffix(s.clone())]),
            Cond::Leaf { m: Matcher::DomainKeyword(k), .. } if !k.is_empty() => Some(vec![Gate::Keyword(k.clone())]),
            Cond::Leaf { .. } | Cond::Not(_) => None,
            // The narrowest gate of any condition will do.
            Cond::And(cs) => cs.iter().filter_map(Cond::gate).min_by_key(Vec::len),
            Cond::Or(cs) => {
                let mut all = Vec::new();
                for c in cs {
                    all.extend(c.gate()?);
                }
                (!all.is_empty()).then_some(all)
            }
        }
    }
}

fn eval_leaf(m: &Matcher, no_resolve: bool, input: &MatchInput<'_>, view: Visible) -> Tri {
    match m {
        Matcher::RuleSet(set) if !set.ready() => return Tri::Pending,
        Matcher::GeoSitePending | Matcher::Unreadable => return Tri::Pending,
        _ => {}
    }
    let ip = if no_resolve && view.hidden { None } else { view.ip };
    let result = m.evaluate(input, ip);
    if result != Tri::No {
        return result;
    }
    // A program rule that did not match only says "no" when the program is
    // known; the router names a program only when it is certain. When a
    // program is there but could not be named, the rule may well have
    // matched: pending, so that the connection does not fall through to
    // DIRECT in its place.
    if m.program_unknown(input) {
        return if input.process_hidden { Tri::Pending } else { Tri::Undecided };
    }
    // Not known yet, but the router can find out: ask instead of saying no.
    if m.needs_ip() && !no_resolve && view.ip.is_none() && input.domain.is_some() {
        return Tri::NeedIp;
    }
    Tri::No
}

fn eval_cond(cond: &Cond, input: &MatchInput<'_>, view: Visible) -> Tri {
    match cond {
        Cond::Leaf { m, no_resolve } => eval_leaf(m, *no_resolve, input, view),
        Cond::And(cs) => {
            let mut acc = Tri::Yes;
            for c in cs {
                match eval_cond(c, input, view) {
                    Tri::No => return Tri::No,
                    t => acc = acc.max(t),
                }
            }
            acc
        }
        Cond::Or(cs) => {
            let mut acc = Tri::No;
            for c in cs {
                match eval_cond(c, input, view) {
                    Tri::Yes => return Tri::Yes,
                    t => acc = acc.max(t),
                }
            }
            acc
        }
        Cond::Not(c) => match eval_cond(c, input, view) {
            Tri::Yes => Tri::No,
            Tri::No => Tri::Yes,
            other => other,
        },
    }
}

fn parse_net(s: &str) -> Option<IpNet> {
    let s = s.trim();
    s.parse::<IpNet>().ok().or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

/// How GEOSITE rules find their data: `Ok(Some)` the category,
/// `Ok(None)` the database is not there yet, `Err` the reason the rule
/// cannot be used (no such category).
pub type GeoSiteLookup<'a> = &'a dyn Fn(&str) -> Result<Option<Arc<GeoSiteSet>>, String>;

fn no_geosite(_: &str) -> Result<Option<Arc<GeoSiteSet>>, String> {
    Err("没有 GEOSITE 数据".into())
}

struct ParseCtx<'a> {
    sets: &'a HashMap<String, Arc<RuleSet>>,
    geoip: Option<&'a Arc<GeoIp>>,
    geosite: GeoSiteLookup<'a>,
}

fn regex(payload: &str) -> Result<Regex, String> {
    Regex::new(payload).map_err(|e| format!("正则无效：{e}"))
}

fn parse_matcher(kind: &str, payload: &str, ctx: &ParseCtx<'_>) -> Result<Matcher, String> {
    let nonempty = |what: &str| if payload.is_empty() { Err(format!("{what} 没有写内容")) } else { Ok(()) };
    Ok(match kind {
        "DOMAIN" => Matcher::Domain(payload.to_ascii_lowercase()),
        "DOMAIN-SUFFIX" => Matcher::DomainSuffix(payload.trim_start_matches('.').to_ascii_lowercase()),
        "DOMAIN-KEYWORD" => Matcher::DomainKeyword(payload.to_ascii_lowercase()),
        "DOMAIN-REGEX" => Matcher::DomainRegex(regex(payload)?),
        "DOMAIN-WILDCARD" => {
            nonempty(kind)?;
            Matcher::DomainWildcard(Wildcard::new(&payload.to_ascii_lowercase()))
        }
        "IP-CIDR" | "IP-CIDR6" => Matcher::IpCidr(parse_net(payload).ok_or("网段格式无效")?),
        "SRC-IP-CIDR" => Matcher::SrcIpCidr(parse_net(payload).ok_or("网段格式无效")?),
        "GEOIP" => Matcher::GeoIp { code: payload.to_ascii_uppercase(), db: ctx.geoip.cloned() },
        "GEOSITE" => {
            nonempty(kind)?;
            match (ctx.geosite)(payload)? {
                Some(site) => Matcher::GeoSite(site),
                None => Matcher::GeoSitePending,
            }
        }
        "DST-PORT" => Matcher::DstPort(PortSet::parse(payload).ok_or("端口格式无效")?),
        "SRC-PORT" => Matcher::SrcPort(PortSet::parse(payload).ok_or("端口格式无效")?),
        "NETWORK" => Matcher::Network(match payload.to_ascii_lowercase().as_str() {
            "tcp" => Network::Tcp,
            "udp" => Network::Udp,
            _ => return Err("NETWORK 只能是 tcp 或 udp".into()),
        }),
        "PROCESS-NAME" if !payload.is_empty() => Matcher::ProcessName(payload.to_string()),
        "PROCESS-PATH" if !payload.is_empty() => Matcher::ProcessPath(payload.to_string()),
        "PROCESS-NAME-REGEX" => Matcher::ProcessNameRegex(regex(payload)?),
        "PROCESS-PATH-REGEX" => Matcher::ProcessPathRegex(regex(payload)?),
        "PROCESS-NAME-WILDCARD" => {
            nonempty(kind)?;
            Matcher::ProcessNameWildcard(Wildcard::new(&payload.to_lowercase()))
        }
        "PROCESS-PATH-WILDCARD" => {
            nonempty(kind)?;
            Matcher::ProcessPathWildcard(Wildcard::new(payload))
        }
        "RULE-SET" => Matcher::RuleSet(ctx.sets.get(payload).cloned().ok_or("引用了不存在的规则集")?),
        "MATCH" | "FINAL" => Matcher::Match,
        _ => return Err("当前版本不支持这种规则类型".into()),
    })
}

/// Splits at commas that are not inside parentheses.
pub(crate) fn split_top(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(s[start..].trim());
    out
}

/// The text inside one pair of parentheses that encloses all of `s`.
fn strip_parens(s: &str) -> Option<&str> {
    let s = s.trim();
    if !s.starts_with('(') {
        return None;
    }
    let mut depth = 0i32;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (i == s.len() - 1).then(|| s[1..i].trim());
                }
            }
            _ => {}
        }
    }
    None
}

fn is_logical(kind: &str) -> bool {
    matches!(kind, "AND" | "OR" | "NOT")
}

/// Parses a condition: `DOMAIN,a.com`, `IP-CIDR,1.0.0.0/8,no-resolve`, or
/// `AND,((...),(...))`, `NOT,((...))` to any depth.
fn parse_cond(text: &str, ctx: &ParseCtx<'_>, depth: usize) -> Result<Cond, String> {
    if depth > MAX_NESTING {
        return Err("逻辑规则嵌套太深".into());
    }
    let parts = split_top(text);
    let kind = parts[0].to_ascii_uppercase();
    if is_logical(&kind) {
        let body = parts.get(1).filter(|b| !b.is_empty()).ok_or("逻辑规则缺少条件")?;
        let inner = strip_parens(body).ok_or("逻辑规则的条件要写成 ((条件),(条件))")?;
        let mut children = Vec::new();
        for piece in split_top(inner).into_iter().filter(|p| !p.is_empty()) {
            let sub = strip_parens(piece).ok_or_else(|| format!("条件 {piece} 要写在括号里"))?;
            children.push(parse_cond(sub, ctx, depth + 1)?);
        }
        let mut cond = match kind.as_str() {
            "NOT" if children.len() == 1 => Cond::Not(Box::new(children.pop().expect("one"))),
            "NOT" => return Err("NOT 只能有一个条件".into()),
            _ if children.is_empty() => return Err("逻辑规则缺少条件".into()),
            "AND" => Cond::And(children),
            _ => Cond::Or(children),
        };
        if parts[2..].iter().any(|f| f.eq_ignore_ascii_case("no-resolve")) {
            cond.set_no_resolve();
        }
        return Ok(cond);
    }
    if matches!(kind.as_str(), "MATCH" | "FINAL" | "SUB-RULE") {
        return Err(format!("条件里不能用 {kind}"));
    }
    let payload = parts.get(1).ok_or("格式不完整")?;
    let no_resolve = parts[2..].iter().any(|f| f.eq_ignore_ascii_case("no-resolve"));
    Ok(Cond::Leaf { m: parse_matcher(&kind, payload, ctx)?, no_resolve })
}

// ---------------------------------------------------------------- engine

#[derive(Debug)]
pub struct Rule {
    /// One of a dozen type names, shared by every rule of that type.
    pub kind: Arc<str>,
    pub payload: String,
    /// A policy name, shared by every rule that points at it. For SUB-RULE
    /// the name of the sub-rule list.
    pub target: Arc<str>,
    cond: Cond,
    /// SUB-RULE: the list tried when the condition matches.
    sub: Option<usize>,
    /// The refusal returned when this rule is pending in front of a DIRECT
    /// decision; `NONE` for rules that cannot be pending.
    hold: u32,
    resolving: bool,
    /// The main rule this one is reached from (itself for main rules); the
    /// position that decides lazy resolution.
    pos: u32,
    /// A rule or condition that needs the IP comes before this one on the
    /// way through SUB-RULE lists.
    ip_before: bool,
}

impl Rule {
    /// Whether this is a SUB-RULE line, whose `target` names a list.
    pub fn is_sub_rule(&self) -> bool {
        self.sub.is_some()
    }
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
    /// A program on this machine is behind the connection but could not be
    /// named for certain: the system would not say (another user's process
    /// without root, a sandbox, socket tables that cannot be read), or
    /// sockets of several programs fit. A program condition that this
    /// leaves open is pending, not undecided (see the module documentation).
    pub process_hidden: bool,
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

/// What rules can refer to besides policies.
pub struct Inputs<'a> {
    pub sets: &'a HashMap<String, Arc<RuleSet>>,
    pub geoip: Option<&'a Arc<GeoIp>>,
    pub geosite: GeoSiteLookup<'a>,
    /// The profile's `sub-rules:` lists.
    pub sub_rules: &'a BTreeMap<String, Vec<String>>,
}

#[derive(Default)]
pub struct RuleEngine {
    /// The profile's rules, then the rules of the sub-rule lists, then the
    /// refusals that stand in for pending rules.
    rules: Vec<Rule>,
    /// How many of `rules` are the main list.
    main: usize,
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
    /// Logical rules and SUB-RULEs that can only match through a domain.
    gate_exact: HashMap<String, Vec<u32>>,
    gate_suffix: HashMap<String, Vec<u32>>,
    gate_keywords: Option<AhoCorasick>,
    gate_keyword_rules: Vec<Vec<u32>>,
    /// Sub-rule lists, as indexes into `rules`.
    sub_lists: Vec<Vec<u32>>,
    /// Number of the first rule that needs the destination IP and does not say
    /// `no-resolve`; `NONE` when there is none.
    first_resolve: u32,
    /// Whether any rule asks which program opened the connection.
    uses_process: bool,
    /// Unreadable lines of the main list: (number of the rule that follows
    /// them, the policy they name, the refusal that stands in for them).
    blind: Vec<(u32, Arc<str>, u32)>,
}

/// One line taken apart.
struct Line<'l> {
    kind: String,
    payload: &'l str,
    target: &'l str,
    flags: Vec<&'l str>,
}

fn split_line(line: &str) -> Result<Line<'_>, String> {
    let kind = line.split(',').next().unwrap_or("").trim().to_ascii_uppercase();
    // Logical rules and SUB-RULE carry commas inside parentheses; everything
    // else is split plainly, as before (a regex may contain parentheses).
    let parts: Vec<&str> =
        if is_logical(&kind) || kind == "SUB-RULE" { split_top(line) } else { line.split(',').map(str::trim).collect() };
    match kind.as_str() {
        "MATCH" | "FINAL" if parts.len() >= 2 => Ok(Line { kind, payload: "", target: parts[1], flags: parts[2..].to_vec() }),
        _ if parts.len() >= 3 => Ok(Line { kind, payload: parts[1], target: parts[2], flags: parts[3..].to_vec() }),
        _ => Err("格式不完整".into()),
    }
}

/// Builds rules, main and sub-rule lists.
struct Compiler<'a, 'c> {
    ctx: ParseCtx<'a>,
    sub_rules: &'a BTreeMap<String, Vec<String>>,
    usable_target: &'c dyn Fn(&str) -> bool,
    shared: HashMap<String, Arc<str>>,
    /// Rules of the sub-rule lists, numbered from 0 here.
    subs: Vec<Rule>,
    sub_lists: Vec<Vec<u32>>,
    /// Lists being compiled, to refuse circles.
    open: Vec<String>,
    report: BuildReport,
    /// Unreadable main lines that name a policy: (number of the rule that
    /// follows, kind, payload, policy).
    blind: Vec<(u32, String, String, String)>,
}

impl Compiler<'_, '_> {
    fn share(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.shared.get(s) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(s);
        self.shared.insert(s.to_string(), a.clone());
        a
    }

    /// Turns one line into a rule, or says why it cannot be one. `where_`
    /// prefixes reports for lines of a sub-rule list; `pos` and `ip_before`
    /// say where it is reached from.
    fn rule(&mut self, line: &str, where_: &str, pos: u32, ip_before: bool) -> Result<Rule, String> {
        let l = split_line(line)?;
        if l.target.is_empty() {
            return Err("没有写策略".into());
        }
        let no_resolve = l.flags.iter().any(|f| f.eq_ignore_ascii_case("no-resolve"));
        let (cond, sub) = if is_logical(&l.kind) {
            let mut cond = parse_cond(&format!("{},{}", l.kind, l.payload), &self.ctx, 0)?;
            if no_resolve {
                cond.set_no_resolve();
            }
            (cond, None)
        } else if l.kind == "SUB-RULE" {
            let inner = strip_parens(l.payload).ok_or("SUB-RULE 的条件要写在括号里")?;
            let mut cond = parse_cond(inner, &self.ctx, 0)?;
            if no_resolve {
                cond.set_no_resolve();
            }
            let list = self.list(l.target, pos, ip_before || cond.resolving())?;
            (cond, Some(list))
        } else {
            let m = parse_matcher(&l.kind, l.payload, &self.ctx)?;
            (Cond::Leaf { m, no_resolve }, None)
        };
        if sub.is_none() && !(self.usable_target)(l.target) {
            self.report.refusing.push((format!("{where_}{line}"), l.target.to_string()));
        }
        let mut resolving = cond.resolving();
        if let Some(list) = sub {
            resolving |= self.sub_lists[list].iter().any(|&r| self.subs[r as usize].resolving);
        }
        let kind = if l.kind == "FINAL" { "MATCH".to_string() } else { l.kind };
        Ok(Rule {
            kind: self.share(&kind),
            payload: l.payload.to_string(),
            target: self.share(l.target),
            cond,
            sub,
            hold: NONE,
            resolving,
            pos,
            ip_before,
        })
    }

    /// Compiles the sub-rule list `name` for one SUB-RULE that refers to
    /// it (each reference gets its own copy, so that every rule knows the
    /// way it is reached); returns its number.
    fn list(&mut self, name: &str, pos: u32, mut ip_before: bool) -> Result<usize, String> {
        if self.open.iter().any(|n| n == name) {
            return Err(format!("sub-rules 里的 {name} 引用了自己（{} → {name}）", self.open.join(" → ")));
        }
        let lines = self.sub_rules.get(name).ok_or_else(|| format!("没有名为 {name} 的 sub-rules"))?;
        self.open.push(name.to_string());
        let mut members = Vec::new();
        let where_ = format!("sub-rules {name}：");
        for line in lines.clone() {
            match self.rule(&line, &where_, pos, ip_before) {
                Ok(rule) => {
                    ip_before |= rule.resolving;
                    members.push(self.subs.len() as u32);
                    self.subs.push(rule);
                }
                Err(why) => {
                    self.report.skipped.push(format!("{where_}{line}（{why}）"));
                    // Kept as a rule that is pending for good, so that what
                    // it might have sent elsewhere does not fall through
                    // the list to a later DIRECT rule.
                    if let Ok(l) = split_line(&line) {
                        if !l.target.is_empty() {
                            members.push(self.subs.len() as u32);
                            let (kind, target) = (self.share(&l.kind), self.share(l.target));
                            self.subs.push(Rule {
                                kind,
                                payload: l.payload.to_string(),
                                target,
                                cond: Cond::Leaf { m: Matcher::Unreadable, no_resolve: false },
                                sub: None,
                                hold: NONE,
                                resolving: false,
                                pos,
                                ip_before,
                            });
                        }
                    }
                }
            }
        }
        self.open.pop();
        self.sub_lists.push(members);
        Ok(self.sub_lists.len() - 1)
    }
}

/// What a lookup passed on its way: the pending rules, in order. Empty
/// (and never allocated) unless rule data is missing.
#[derive(Default)]
struct Scan {
    pending: Vec<u32>,
}

/// What [`RuleEngine::lookup`] found: the rule that decides, and what was
/// in doubt before it.
pub struct Found<'e> {
    engine: &'e RuleEngine,
    rule: Option<u32>,
    pending: Vec<u32>,
}

impl<'e> Found<'e> {
    /// What the router does with it, for tests: `only_direct` answers both
    /// for the deciding rule's policy and for the ones in doubt.
    #[cfg(test)]
    fn settled(&self, only_direct: &dyn Fn(&str) -> bool) -> Option<usize> {
        let rule = self.rule()?;
        let held = if only_direct(&self.engine.rules[rule].target) { self.hold(only_direct) } else { None };
        held.or(Some(rule))
    }

    /// Number of the rule that decides the connection: the first matching
    /// rule, or the sub-rule a matching SUB-RULE leads to.
    pub fn rule(&self) -> Option<usize> {
        self.rule.map(|r| r as usize)
    }

    /// For a connection that, by [`rule`], leaves by DIRECT: the refusal
    /// that takes its place when a pending rule or an unreadable line
    /// before the deciding rule would have sent it elsewhere (see the
    /// module documentation). `only_direct` says whether a connection sent
    /// to a policy right now leaves by DIRECT whatever happens; it is asked
    /// once per policy, and not at all when nothing was in doubt.
    ///
    /// The caller decides whether the connection leaves by DIRECT, from
    /// where it was actually routed, and calls this only then.
    ///
    /// [`rule`]: Found::rule
    pub fn hold(&self, only_direct: &dyn Fn(&str) -> bool) -> Option<usize> {
        let engine = self.engine;
        let decided = &engine.rules[self.rule? as usize];
        if self.pending.is_empty() && engine.blind.is_empty() {
            return None;
        }
        let mut asked: Vec<(&'e str, bool)> = Vec::new();
        let mut direct = |policy: &'e str| match asked.iter().find(|(name, _)| *name == policy) {
            Some((_, answer)) => *answer,
            None => {
                let answer = only_direct(policy);
                asked.push((policy, answer));
                answer
            }
        };
        for &i in &self.pending {
            let hold = engine.rules[i as usize].hold;
            if hold != NONE && engine.leads_elsewhere(i, &mut direct) {
                return Some(hold as usize);
            }
        }
        // An unreadable line before it that might have sent it elsewhere.
        engine.blind.iter().find(|(pos, target, _)| *pos <= decided.pos && !direct(target)).map(|&(_, _, hold)| hold as usize)
    }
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
        let none = BTreeMap::new();
        let inputs = Inputs { sets, geoip, geosite: &no_geosite, sub_rules: &none };
        Self::build_with(lines, &inputs, usable_target)
    }

    /// [`build`] with GEOSITE data and sub-rule lists.
    ///
    /// [`build`]: RuleEngine::build
    pub fn build_with<'a>(
        lines: impl IntoIterator<Item = &'a String>,
        inputs: &Inputs<'_>,
        usable_target: impl Fn(&str) -> bool,
    ) -> (RuleEngine, BuildReport) {
        let mut c = Compiler {
            ctx: ParseCtx { sets: inputs.sets, geoip: inputs.geoip, geosite: inputs.geosite },
            sub_rules: inputs.sub_rules,
            usable_target: &usable_target,
            shared: HashMap::new(),
            subs: Vec::new(),
            sub_lists: Vec::new(),
            open: Vec::new(),
            report: BuildReport::default(),
            blind: Vec::new(),
        };
        let mut main = Vec::new();
        for line in lines {
            match c.rule(line, "", main.len() as u32, false) {
                Ok(rule) => main.push(rule),
                Err(why) => {
                    c.report.skipped.push(format!("{line}（{why}）"));
                    if let Ok(l) = split_line(line) {
                        if !l.target.is_empty() {
                            c.blind.push((main.len() as u32, l.kind, l.payload.to_string(), l.target.to_string()));
                        }
                    }
                }
            }
        }

        let mut engine = RuleEngine { first_resolve: NONE, main: main.len(), ..Default::default() };
        let offset = main.len() as u32;
        engine.sub_lists = c.sub_lists.iter().map(|l| l.iter().map(|r| r + offset).collect()).collect();
        let mut pending_cidrs: Vec<(IpNet, u32)> = Vec::new();
        let mut keyword_first: HashMap<String, u32> = HashMap::new();
        let mut gate_keyword: HashMap<String, Vec<u32>> = HashMap::new();
        for (idx, rule) in main.iter().enumerate() {
            let idx = idx as u32;
            engine.uses_process |= rule.cond.needs_process();
            match (&*rule.kind, &rule.cond) {
                ("DOMAIN", Cond::Leaf { m: Matcher::Domain(d), .. }) => {
                    engine.domain_exact.entry(d.clone()).or_insert(idx);
                }
                ("DOMAIN-SUFFIX", Cond::Leaf { m: Matcher::DomainSuffix(s), .. }) => {
                    engine.domain_suffix.entry(s.clone()).or_insert(idx);
                }
                ("DOMAIN-KEYWORD", Cond::Leaf { m: Matcher::DomainKeyword(k), .. }) => {
                    keyword_first.entry(k.clone()).or_insert(idx);
                }
                ("IP-CIDR" | "IP-CIDR6", Cond::Leaf { m: Matcher::IpCidr(net), .. }) => {
                    engine.cidr_all.insert(*net, idx);
                    pending_cidrs.push((*net, idx));
                }
                (kind, cond) => match cond.gate().filter(|_| is_logical(kind) || kind == "SUB-RULE") {
                    Some(gates) => {
                        for gate in gates {
                            let list = match gate {
                                Gate::Exact(d) => engine.gate_exact.entry(d).or_default(),
                                Gate::Suffix(s) => engine.gate_suffix.entry(s).or_default(),
                                Gate::Keyword(k) => gate_keyword.entry(k).or_default(),
                            };
                            if list.last() != Some(&idx) {
                                list.push(idx);
                            }
                        }
                    }
                    None => engine.slow.push(idx),
                },
            }
            if rule.resolving && engine.first_resolve == NONE {
                engine.first_resolve = idx;
            }
        }
        for rule in &c.subs {
            engine.uses_process |= rule.cond.needs_process();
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
        if !gate_keyword.is_empty() {
            let (patterns, rules): (Vec<String>, Vec<Vec<u32>>) = gate_keyword.into_iter().unzip();
            match AhoCorasick::new(&patterns) {
                Ok(automaton) => {
                    engine.gate_keywords = Some(automaton);
                    engine.gate_keyword_rules = rules;
                }
                Err(_) => {
                    engine.slow.extend(rules.into_iter().flatten());
                    engine.slow.sort_unstable();
                    engine.slow.dedup();
                }
            }
        }

        engine.rules = main;
        engine.rules.append(&mut c.subs);
        // A refusal for every rule that can be pending.
        let count = engine.rules.len();
        for i in 0..count {
            if !engine.rules[i].cond.may_pend() {
                continue;
            }
            let unreadable = matches!(engine.rules[i].cond, Cond::Leaf { m: Matcher::Unreadable, .. });
            // Pending only for want of the program, never for rule data.
            let program = !engine.rules[i].cond.any_leaf(&|m, _| m.may_pend() && !m.is_program());
            let target = if unreadable {
                UNREADABLE_TARGET
            } else if program {
                PROGRAM_HOLD_TARGET
            } else {
                HOLD_TARGET
            };
            let hold = Rule {
                kind: engine.rules[i].kind.clone(),
                payload: engine.rules[i].payload.clone(),
                target: Arc::from(target),
                cond: Cond::Leaf { m: Matcher::Match, no_resolve: false },
                sub: None,
                hold: NONE,
                resolving: false,
                // Which rule a held connection would have reached depends
                // on the connection; resolve whenever anything could need it.
                pos: NONE,
                ip_before: false,
            };
            engine.rules[i].hold = engine.rules.len() as u32;
            engine.rules.push(hold);
        }
        // And one for every unreadable line that names a policy.
        for (pos, kind, payload, target) in std::mem::take(&mut c.blind) {
            let hold = engine.rules.len() as u32;
            engine.rules.push(Rule {
                kind: c.share(&kind),
                payload,
                target: Arc::from(UNREADABLE_TARGET),
                cond: Cond::Leaf { m: Matcher::Match, no_resolve: false },
                sub: None,
                hold: NONE,
                resolving: false,
                pos: NONE,
                ip_before: false,
            });
            engine.blind.push((pos, c.share(&target), hold));
        }
        (engine, c.report)
    }

    /// The profile's rules (and the user's own before them), in order.
    pub fn rules(&self) -> &[Rule] {
        &self.rules[..self.main]
    }

    /// The rules of the sub-rule list `name`.
    pub fn sub_rules(&self, rule: &Rule) -> Vec<&Rule> {
        rule.sub.map(|l| self.sub_lists[l].iter().map(|&r| &self.rules[r as usize]).collect()).unwrap_or_default()
    }

    /// Any rule a [`Found`] names: one of [`rules`], a rule of a sub-rule
    /// list, or a refusal standing in for a pending rule (its target is
    /// [`HOLD_TARGET`], [`PROGRAM_HOLD_TARGET`] or [`UNREADABLE_TARGET`], its kind and payload those
    /// of the pending rule).
    ///
    /// [`rules`]: RuleEngine::rules
    pub fn rule(&self, index: usize) -> &Rule {
        &self.rules[index]
    }

    /// True when some rule looks at the program behind a connection, so the
    /// caller should find it out before calling [`lookup`].
    ///
    /// [`lookup`]: RuleEngine::lookup
    pub fn uses_process(&self) -> bool {
        self.uses_process
    }

    /// Whether a GEOIP rule (other than `GEOIP,LAN`) anywhere has no database.
    pub fn wants_geoip(&self) -> bool {
        self.rules.iter().any(|r| {
            r.cond.any_leaf(&|m, _| matches!(m, Matcher::GeoIp { code, db } if code != "LAN" && db.is_none()))
        })
    }

    /// Whether a GEOSITE rule is waiting for the database.
    pub fn wants_geosite(&self) -> bool {
        self.rules.iter().any(|r| r.cond.any_leaf(&|m, _| matches!(m, Matcher::GeoSitePending)))
    }

    /// Every policy a rule (or a sub-rule) can send a connection to.
    pub fn targets(&self) -> Vec<&str> {
        let mut t: Vec<&str> = self.rules.iter().filter(|r| r.sub.is_none()).map(|r| &*r.target).collect();
        t.retain(|t| *t != HOLD_TARGET && *t != PROGRAM_HOLD_TARGET);
        t.sort_unstable();
        t.dedup();
        t
    }

    /// Whether rule `i` may send a connection somewhere other than DIRECT,
    /// as the policies stand now.
    fn leads_elsewhere<'e>(&'e self, i: u32, direct: &mut dyn FnMut(&'e str) -> bool) -> bool {
        let rule = &self.rules[i as usize];
        match rule.sub {
            None => !direct(&rule.target),
            Some(list) => self.sub_lists[list].iter().any(|&r| self.leads_elsewhere(r, direct)),
        }
    }

    /// True when a rule before `best` needs the destination IP, so the caller
    /// should resolve the domain and call [`lookup`] again with `ip_lazy`.
    ///
    /// [`lookup`]: RuleEngine::lookup
    pub fn wants_ip(&self, best: Option<usize>) -> bool {
        match best.and_then(|b| self.rules.get(b)) {
            Some(rule) => self.first_resolve < rule.pos || rule.ip_before,
            None => self.first_resolve != NONE,
        }
    }

    /// Evaluates rule `i`, sitting at main position `pos`. Returns the rule
    /// that decides (itself, or one of its sub-rules).
    fn eval_rule(&self, i: u32, pos: u32, input: &MatchInput<'_>, scan: &mut Scan) -> Option<u32> {
        let rule = &self.rules[i as usize];
        let view = Visible { ip: input.ip, hidden: input.ip_lazy && pos < self.first_resolve };
        match eval_cond(&rule.cond, input, view) {
            Tri::Yes => match rule.sub {
                None => Some(i),
                Some(list) => self.sub_lists[list].iter().find_map(|&r| self.eval_rule(r, pos, input, scan)),
            },
            Tri::Pending => {
                scan.pending.push(i);
                None
            }
            Tri::No | Tri::Undecided | Tri::NeedIp => None,
        }
    }

    /// The rule that decides the connection, with the pending rules passed
    /// on the way to it (see [`Found`] and the module documentation).
    pub fn lookup(&self, input: &MatchInput<'_>) -> Found<'_> {
        let mut best = NONE;
        let mut candidates: Vec<u32> = Vec::new();

        if let Some(domain) = input.domain {
            if let Some(i) = self.domain_exact.get(domain) {
                best = best.min(*i);
            }
            if let Some(list) = self.gate_exact.get(domain) {
                candidates.extend(list);
            }
            if !self.domain_suffix.is_empty() || !self.gate_suffix.is_empty() {
                let mut rest = domain;
                loop {
                    if let Some(i) = self.domain_suffix.get(rest) {
                        best = best.min(*i);
                    }
                    if let Some(list) = self.gate_suffix.get(rest) {
                        candidates.extend(list);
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
            if let Some(automaton) = &self.gate_keywords {
                for hit in automaton.find_overlapping_iter(domain) {
                    candidates.extend(&self.gate_keyword_rules[hit.pattern().as_usize()]);
                }
            }
        }

        if let Some(ip) = input.ip {
            let index = if input.ip_lazy { &self.cidr_late } else { &self.cidr_all };
            if let Some(i) = index.lookup(ip) {
                best = best.min(i);
            }
        }

        if candidates.len() > 1 {
            candidates.sort_unstable();
            candidates.dedup();
        }
        let mut scan = Scan::default();
        let mut decided = (best != NONE).then_some(best);
        // The slow list and the gated candidates, merged in rule order, up
        // to the best indexed hit.
        let (mut s, mut g) = (0usize, 0usize);
        loop {
            let next = match (self.slow.get(s), candidates.get(g)) {
                (Some(&a), Some(&b)) if a <= b => {
                    s += 1;
                    a
                }
                (_, Some(&b)) => {
                    g += 1;
                    b
                }
                (Some(&a), None) => {
                    s += 1;
                    a
                }
                (None, None) => break,
            };
            if next >= best {
                break;
            }
            if let Some(hit) = self.eval_rule(next, next, input, &mut scan) {
                decided = Some(hit);
                break;
            }
        }
        Found { engine: self, rule: decided, pending: scan.pending }
    }

    /// Reference implementation for tests: every rule in order, no index.
    #[cfg(test)]
    fn lookup_linear(&self, input: &MatchInput<'_>) -> Found<'_> {
        let mut scan = Scan::default();
        let decided = (0..self.main as u32).find_map(|i| self.eval_rule(i, i, input, &mut scan));
        Found { engine: self, rule: decided, pending: scan.pending }
    }

    /// For tests that have no groups: the decision as the router would take
    /// it when the only policy that leaves by DIRECT is the one named
    /// DIRECT.
    #[cfg(test)]
    fn find(&self, input: &MatchInput<'_>) -> Option<usize> {
        self.lookup(input).settled(&|policy| policy == "DIRECT")
    }

    #[cfg(test)]
    fn linear(&self, input: &MatchInput<'_>) -> Option<usize> {
        self.lookup_linear(input).settled(&|policy| policy == "DIRECT")
    }
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
