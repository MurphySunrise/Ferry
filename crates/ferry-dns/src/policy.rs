//! Per-domain choices: which upstream group a name goes to
//! (`nameserver-policy`), and when the fallback servers' answer replaces the
//! main one (`fallback-filter`).

use std::collections::HashMap;
use std::net::IpAddr;

use crate::fakeip::DomainFilter;
use crate::hooks::{DomainSets, GeoIp};

/// A key that names a set of domains instead of a pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetKey {
    Geosite(String),
    RuleSet(String),
}

impl SetKey {
    /// Whether `domain` is in the set. `None`: it cannot be told (no hook,
    /// no such set, or its data is not loaded). That is not "no": callers
    /// decide what an unanswered question means, see
    /// [`OnPolicyUnavailable`](crate::OnPolicyUnavailable).
    pub fn contains(&self, sets: Option<&dyn DomainSets>, domain: &str) -> Option<bool> {
        let sets = sets?;
        match self {
            SetKey::Geosite(code) => sets.geosite(code, domain),
            SetKey::RuleSet(name) => sets.rule_set(name, domain),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            SetKey::Geosite(code) => format!("geosite:{code}"),
            SetKey::RuleSet(name) => format!("rule-set:{name}"),
        }
    }
}

/// One element of a policy key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KeyPart {
    /// `example.com`, `+.example.com`, `.example.com`, `*.example.com`.
    Domain(String),
    Set(SetKey),
}

/// Splits a `nameserver-policy` key into its elements:
/// `geosite:cn,private` is two geosite categories, `rule-set:a,b` two rule
/// sets, `+.a.com,b.com` two domain patterns. Empty elements are dropped.
pub(crate) fn split_key(key: &str) -> Vec<KeyPart> {
    let key = key.trim();
    let lower = key.to_ascii_lowercase();
    let parts = |rest: &str| -> Vec<String> {
        rest.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
    };
    if lower.starts_with("geosite:") {
        // Category names are case-insensitive.
        parts(&lower["geosite:".len()..]).into_iter().map(|c| KeyPart::Set(SetKey::Geosite(c))).collect()
    } else if lower.starts_with("rule-set:") {
        // Rule set names are the profile's own, so their spelling is kept.
        parts(&key["rule-set:".len()..]).into_iter().map(|n| KeyPart::Set(SetKey::RuleSet(n))).collect()
    } else {
        parts(&lower)
            .into_iter()
            .map(|p| KeyPart::Domain(p.trim_end_matches('.').to_string()))
            .filter(|p| !matches!(p, KeyPart::Domain(d) if d.is_empty()))
            .collect()
    }
}

/// How a pattern matched; later variants are more specific.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MatchKind {
    /// `+.example.com` or `.example.com`.
    Suffix,
    /// A pattern with `*` labels.
    Wildcard,
    /// The name itself.
    Exact,
}

/// Domain patterns mapped to entry numbers, answering "which entry is the
/// most specific match for this name".
///
/// Specificity, highest first:
/// 1. more labels spelled out in the pattern (`+.a.example.com` beats
///    `+.example.com`; a `*` label spells nothing out);
/// 2. for the same number: the exact name, then a `*` wildcard, then a
///    suffix (`+.` / `.`);
/// 3. for a complete tie: the entry that comes first in the configuration.
///
/// Exact and suffix patterns are hash lookups (one per label of the name);
/// only wildcard patterns are scanned.
#[derive(Default)]
pub(crate) struct DomainTable {
    exact: HashMap<String, usize>,
    /// `+.x`: the name `x` and everything under it.
    suffix: HashMap<String, usize>,
    /// `.x`: everything under `x`, not `x` itself.
    sub_only: HashMap<String, usize>,
    wildcard: Vec<(Vec<String>, usize)>,
}

impl DomainTable {
    /// Adds `pattern` for entry number `entry`. A pattern that is already
    /// there keeps its first entry.
    pub fn insert(&mut self, pattern: &str, entry: usize) {
        let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            return;
        }
        if let Some(rest) = p.strip_prefix("+.") {
            self.suffix.entry(rest.to_string()).or_insert(entry);
        } else if let Some(rest) = p.strip_prefix('.') {
            self.sub_only.entry(rest.to_string()).or_insert(entry);
        } else if p.contains('*') {
            let labels: Vec<String> = p.split('.').map(str::to_string).collect();
            if !self.wildcard.iter().any(|(known, _)| *known == labels) {
                self.wildcard.push((labels, entry));
            }
        } else {
            self.exact.entry(p).or_insert(entry);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffix.is_empty() && self.sub_only.is_empty() && self.wildcard.is_empty()
    }

    /// The entry of the most specific pattern matching `domain` (lower-case,
    /// no trailing dot).
    pub fn lookup(&self, domain: &str) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        // (labels spelled out, kind, entry): larger is better, except the
        // entry number, where smaller is.
        let mut best: Option<(usize, MatchKind, usize)> = None;
        let mut offer = |labels: usize, kind: MatchKind, entry: usize| {
            let better = match best {
                None => true,
                Some((l, k, e)) => (labels, kind) > (l, k) || ((labels, kind) == (l, k) && entry < e),
            };
            if better {
                best = Some((labels, kind, entry));
            }
        };
        let total = domain.split('.').count();
        if let Some(&entry) = self.exact.get(domain) {
            offer(total, MatchKind::Exact, entry);
        }
        if let Some(&entry) = self.suffix.get(domain) {
            offer(total, MatchKind::Suffix, entry);
        }
        let mut rest = domain;
        let mut labels = total;
        while let Some((_, parent)) = rest.split_once('.') {
            labels -= 1;
            if let Some(&entry) = self.suffix.get(parent) {
                offer(labels, MatchKind::Suffix, entry);
            }
            if let Some(&entry) = self.sub_only.get(parent) {
                offer(labels, MatchKind::Suffix, entry);
            }
            rest = parent;
        }
        if !self.wildcard.is_empty() {
            let name: Vec<&str> = domain.split('.').collect();
            for (pattern, entry) in &self.wildcard {
                if pattern.len() == name.len() && pattern.iter().zip(&name).all(|(p, l)| p == "*" || p == l) {
                    let spelled = pattern.iter().filter(|p| *p != "*").count();
                    offer(spelled, MatchKind::Wildcard, *entry);
                }
            }
        }
        best.map(|(_, _, entry)| entry)
    }
}

/// `nameserver-policy`, compiled: which entry a name belongs to.
///
/// Precedence, the same as mihomo's:
/// 1. The keys are tried in configuration order and the first one that
///    matches wins.
/// 2. Domain keys that follow one another directly (`+.a.com`, then
///    `www.a.com`, then `b.com`) form one group, and inside a group the most
///    specific pattern wins wherever it stands (see [`DomainTable`]).
/// 3. Each `geosite:` / `rule-set:` element is a step of its own, matched by
///    asking the domain-set hook. Without the hook, or for a set the hook
///    cannot answer for (no such set, data not loaded), the step neither
///    matches nor fails to match: the table then says [`Verdict::Unknown`]
///    and the caller decides (`on-policy-unavailable`).
///
/// So a set key written before a domain key takes the names the two have in
/// common: put specific domain keys first.
#[derive(Default)]
pub(crate) struct PolicyTable {
    steps: Vec<Step>,
}

/// What a [`PolicyTable`] says about a name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict<'a> {
    /// This entry claims the name.
    Entry(usize),
    /// No entry claims it.
    NoEntry,
    /// It cannot be told which entry, if any, the name belongs to.
    Unknown(Unknown<'a>),
}

/// A name that met sets that could not be asked before anything claimed it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unknown<'a> {
    /// The first such set, in configuration order.
    pub first: &'a SetKey,
    /// The entries of all such sets, in configuration order. Never empty;
    /// the name belongs to the first of them whose set holds it.
    pub entries: Vec<usize>,
    /// Where the name belongs when none of those sets holds it: the entry
    /// that claims it after them, or `None` for no entry.
    pub otherwise: Option<usize>,
}

enum Step {
    Domains(DomainTable),
    Set(SetKey, usize),
}

impl PolicyTable {
    /// Adds one element of entry number `entry`. Elements must be added in
    /// configuration order.
    pub fn insert(&mut self, part: &KeyPart, entry: usize) {
        match part {
            KeyPart::Domain(pattern) => match self.steps.last_mut() {
                Some(Step::Domains(table)) => table.insert(pattern, entry),
                _ => {
                    let mut table = DomainTable::default();
                    table.insert(pattern, entry);
                    self.steps.push(Step::Domains(table));
                }
            },
            KeyPart::Set(key) => self.steps.push(Step::Set(key.clone(), entry)),
        }
    }

    /// Which entry `domain` belongs to. A set that cannot be asked makes the
    /// answer [`Verdict::Unknown`], unless the name ends up in that very
    /// entry anyway (`rule-set:a,b` with `a` unavailable and the name in
    /// `b`).
    pub fn lookup<'a>(&'a self, domain: &str, sets: Option<&dyn DomainSets>) -> Verdict<'a> {
        let mut unknown: Option<Unknown<'a>> = None;
        let mut claimed = None;
        for step in &self.steps {
            let hit = match step {
                Step::Domains(table) => table.lookup(domain),
                Step::Set(key, entry) => match key.contains(sets, domain) {
                    Some(true) => Some(*entry),
                    Some(false) => None,
                    None => {
                        unknown.get_or_insert_with(|| Unknown { first: key, entries: Vec::new(), otherwise: None }).entries.push(*entry);
                        None
                    }
                },
            };
            if hit.is_some() {
                claimed = hit;
                break;
            }
        }
        match (unknown, claimed) {
            (None, Some(entry)) => Verdict::Entry(entry),
            (None, None) => Verdict::NoEntry,
            (Some(unknown), Some(entry)) if unknown.entries.iter().all(|e| *e == entry) => Verdict::Entry(entry),
            (Some(mut unknown), claimed) => {
                unknown.otherwise = claimed;
                Verdict::Unknown(unknown)
            }
        }
    }

    /// Every `geosite:` / `rule-set:` key of the table, in configuration
    /// order.
    pub fn set_keys(&self) -> impl Iterator<Item = &SetKey> {
        self.steps.iter().filter_map(|step| match step {
            Step::Set(key, _) => Some(key),
            Step::Domains(_) => None,
        })
    }
}

/// Whether any of `keys` holds `domain`: yes when one says so, no when all
/// say no, and `None` when none says yes and at least one cannot be asked.
pub(crate) fn any_holds(keys: &[SetKey], sets: Option<&dyn DomainSets>, domain: &str) -> Option<bool> {
    let mut all_answered = true;
    for key in keys {
        match key.contains(sets, domain) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => all_answered = false,
        }
    }
    all_answered.then_some(false)
}

/// An address range such as `240.0.0.0/4` or `fc00::/7`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cidr {
    v4: bool,
    network: u128,
    mask: u128,
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Cidr> {
        let text = text.trim();
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = addr.parse().ok()?;
        let width: u32 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix: u32 = match prefix {
            Some(p) => p.parse().ok().filter(|p| *p <= width)?,
            None => width,
        };
        let value = match addr {
            IpAddr::V4(ip) => u32::from(ip) as u128,
            IpAddr::V6(ip) => u128::from(ip),
        };
        let all = if width == 32 { u32::MAX as u128 } else { u128::MAX };
        let mask = if prefix == 0 { 0 } else { (all << (width - prefix)) & all };
        Some(Cidr { v4: addr.is_ipv4(), network: value & mask, mask })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (ip.to_canonical(), self.v4) {
            (IpAddr::V4(ip), true) => (u32::from(ip) as u128) & self.mask == self.network,
            (IpAddr::V6(ip), false) => u128::from(ip) & self.mask == self.network,
            _ => false,
        }
    }

    /// The first and last address of the range, as numbers.
    pub fn bounds(&self) -> (bool, u128, u128) {
        let all = if self.v4 { u32::MAX as u128 } else { u128::MAX };
        (self.v4, self.network, self.network | (!self.mask & all))
    }

    pub fn overlaps(&self, other: &Cidr) -> bool {
        let (v4, lo, hi) = self.bounds();
        let (other_v4, other_lo, other_hi) = other.bounds();
        v4 == other_v4 && lo <= other_hi && other_lo <= hi
    }
}

/// Addresses `fallback-filter.geoip` never sends to the fallback servers:
/// RFC 1918 and unique-local space (what mihomo's check exempts).
fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.segments()[0] & 0xfe00 == 0xfc00,
    }
}

/// `fallback-filter`, compiled.
///
/// mihomo's logic, which this follows: for an A or AAAA question that no
/// `nameserver-policy` entry claims
/// - a name matching `domain` or `geosite` is asked of the fallback servers
///   only; so is a name that may be in a `geosite` category that cannot be
///   asked (data not loaded), unless `on-policy-unavailable` is `skip`: the
///   fallback servers see the name either way, the main servers only if it
///   is not in the category;
/// - otherwise the main and the fallback servers are asked at the same time,
///   and the main answer stands when it holds addresses and none of them is
///   suspicious;
/// - an address is suspicious when it lies in one of `ipcidr`, or when
///   `geoip` is on, the address is not private, and the database places it
///   in a country other than `geoip-code`. An address the database does not
///   know is not suspicious (mihomo's default MMDB mode does the same);
/// - without a GeoIP hook nothing can be placed, and then every non-private
///   address counts as suspicious: the fallback servers, which are there to
///   be trusted, decide (and [`DnsConfig::validate`](crate::DnsConfig::validate)
///   warns);
/// - in every other case (error, no addresses, a suspicious address) the
///   fallback servers' answer is used, whatever it is.
pub(crate) struct FallbackFilter {
    geoip: bool,
    code: String,
    cidrs: Vec<Cidr>,
    domains: DomainFilter,
    has_domains: bool,
    geosites: Vec<SetKey>,
}

impl FallbackFilter {
    pub fn new(cfg: &crate::config::FallbackFilterConfig) -> Self {
        Self {
            geoip: cfg.geoip,
            code: cfg.geoip_code.trim().to_ascii_uppercase(),
            cidrs: cfg.ipcidr.iter().filter_map(|c| Cidr::parse(c)).collect(),
            domains: DomainFilter::new(&cfg.domain),
            has_domains: !cfg.domain.is_empty(),
            geosites: cfg
                .geosite
                .iter()
                .map(|code| code.trim().to_ascii_lowercase())
                .filter(|code| !code.is_empty())
                .map(SetKey::Geosite)
                .collect(),
        }
    }

    /// Whether `domain` is asked of the fallback servers only. `None`: it
    /// cannot be told, because a `geosite` category that might hold the name
    /// cannot be asked.
    pub fn only_fallback(&self, domain: &str, sets: Option<&dyn DomainSets>) -> Option<bool> {
        if self.has_domains && self.domains.matches(domain) {
            return Some(true);
        }
        any_holds(&self.geosites, sets, domain)
    }

    /// The `geosite` categories of the filter.
    pub fn set_keys(&self) -> impl Iterator<Item = &SetKey> {
        self.geosites.iter()
    }

    /// Whether an answer holding `ip` must be replaced by the fallback
    /// servers' answer.
    pub fn suspicious(&self, ip: IpAddr, geoip: Option<&dyn GeoIp>) -> bool {
        if self.cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return true;
        }
        if self.geoip && !is_private(ip) {
            return match geoip {
                None => true,
                Some(db) => db.country(ip.to_canonical()).is_some_and(|c| !c.eq_ignore_ascii_case(&self.code)),
            };
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_split_into_parts() {
        let domain = |d: &str| KeyPart::Domain(d.to_string());
        assert_eq!(split_key("WWW.Example.com."), vec![domain("www.example.com")]);
        assert_eq!(split_key("+.a.com, b.com ,,*.c.com"), vec![domain("+.a.com"), domain("b.com"), domain("*.c.com")]);
        assert_eq!(
            split_key("geosite:CN,private"),
            vec![KeyPart::Set(SetKey::Geosite("cn".into())), KeyPart::Set(SetKey::Geosite("private".into()))]
        );
        assert_eq!(
            split_key("RULE-SET:Streaming,local"),
            vec![KeyPart::Set(SetKey::RuleSet("Streaming".into())), KeyPart::Set(SetKey::RuleSet("local".into()))]
        );
        assert!(split_key("  ").is_empty());
        assert!(split_key("geosite:").is_empty());
    }

    #[test]
    fn the_most_specific_pattern_wins_whatever_the_order() {
        let mut t = DomainTable::default();
        for (entry, pattern) in
            ["+.example.com", "+.a.example.com", "*.a.example.com", "x.a.example.com", ".only.example", "*.*.wild.example", "+.b.wild.example"]
                .iter()
                .enumerate()
        {
            t.insert(pattern, entry);
        }
        // A longer suffix beats a shorter one.
        assert_eq!(t.lookup("example.com"), Some(0));
        assert_eq!(t.lookup("www.example.com"), Some(0));
        assert_eq!(t.lookup("a.example.com"), Some(1));
        assert_eq!(t.lookup("deep.y.a.example.com"), Some(1));
        // Same number of labels spelled out: wildcard beats suffix, exact beats both.
        assert_eq!(t.lookup("y.a.example.com"), Some(2));
        assert_eq!(t.lookup("x.a.example.com"), Some(3));
        // `.x` does not cover `x` itself.
        assert_eq!(t.lookup("only.example"), None);
        assert_eq!(t.lookup("sub.only.example"), Some(4));
        // A suffix that spells out more than a wildcard does wins.
        assert_eq!(t.lookup("a.c.wild.example"), Some(5));
        assert_eq!(t.lookup("a.b.wild.example"), Some(6));
        assert_eq!(t.lookup("other.test"), None);

        // The same answers with the patterns inserted in reverse.
        let mut r = DomainTable::default();
        for (entry, pattern) in ["x.a.example.com", "*.a.example.com", "+.a.example.com", "+.example.com"].iter().enumerate() {
            r.insert(pattern, entry);
        }
        assert_eq!(r.lookup("x.a.example.com"), Some(0));
        assert_eq!(r.lookup("y.a.example.com"), Some(1));
        assert_eq!(r.lookup("z.y.a.example.com"), Some(2));
        assert_eq!(r.lookup("www.example.com"), Some(3));

        // A complete tie goes to the earlier entry; a repeated pattern keeps its first.
        let mut tie = DomainTable::default();
        tie.insert(".tie.example", 0);
        tie.insert("+.tie.example", 1);
        tie.insert("+.tie.example", 2);
        assert_eq!(tie.lookup("a.tie.example"), Some(0));
        assert_eq!(tie.lookup("tie.example"), Some(1));
    }

    struct Sets;
    impl DomainSets for Sets {
        fn geosite(&self, code: &str, domain: &str) -> Option<bool> {
            match code {
                "cn" => Some(domain.ends_with(".cn") || domain == "both.example"),
                "ads" => Some(domain.starts_with("ads.") || domain == "both.example"),
                _ => None,
            }
        }
        fn rule_set(&self, name: &str, domain: &str) -> Option<bool> {
            (name == "Mine").then(|| domain.ends_with(".mine.example"))
        }
    }

    #[test]
    fn keys_are_tried_in_order_and_neighbouring_domain_keys_form_one_group() {
        let mut t = PolicyTable::default();
        let keys = [
            "+.special.cn",       // 0: before the sets, so it wins for its names
            "x.special.cn,b.com", // 1: same group as 0, more specific for x.special.cn
            "geosite:ads",        // 2
            "geosite:cn,missing", // 3
            "+.late.cn",          // 4: after geosite:cn, which takes its names
            "rule-set:Mine",      // 5
        ];
        for (entry, key) in keys.iter().enumerate() {
            for part in split_key(key) {
                t.insert(&part, entry);
            }
        }
        let sets: Option<&dyn DomainSets> = Some(&Sets);
        let entry = Verdict::Entry;
        assert_eq!(t.lookup("ads.special.cn", sets), entry(0), "a domain key written first beats any later set");
        assert_eq!(t.lookup("x.special.cn", sets), entry(1), "the most specific pattern inside one group");
        assert_eq!(t.lookup("b.com", sets), entry(1));
        assert_eq!(t.lookup("ads.site.cn", sets), entry(2), "the first set in configuration order");
        assert_eq!(t.lookup("both.example", sets), entry(2));
        assert_eq!(t.lookup("www.site.cn", sets), entry(3));
        assert_eq!(t.lookup("www.late.cn", sets), entry(3), "a set written first takes the names it shares with a later domain key");

        // geosite:missing (entry 3) cannot be asked. A name no step before it
        // claims may belong to it: neither "entry 5" nor "no entry" is known.
        let missing = SetKey::Geosite("missing".into());
        assert_eq!(
            t.lookup("a.mine.example", sets),
            Verdict::Unknown(Unknown { first: &missing, entries: vec![3], otherwise: Some(5) })
        );
        assert_eq!(
            t.lookup("www.example.org", sets),
            Verdict::Unknown(Unknown { first: &missing, entries: vec![3], otherwise: None })
        );

        // Without the hook no set can be asked. The patterns written before
        // the first set still decide; after it nothing is certain. (Before
        // P5 item 05 this said "no entry" and "entry 4": a set that could not
        // be asked counted as one that does not hold the name.)
        let ads = SetKey::Geosite("ads".into());
        assert_eq!(t.lookup("ads.special.cn", None), entry(0));
        assert_eq!(
            t.lookup("www.site.cn", None),
            Verdict::Unknown(Unknown { first: &ads, entries: vec![2, 3, 3, 5], otherwise: None })
        );
        assert_eq!(
            t.lookup("www.late.cn", None),
            Verdict::Unknown(Unknown { first: &ads, entries: vec![2, 3, 3], otherwise: Some(4) })
        );
    }

    #[test]
    fn a_table_without_unavailable_sets_is_never_unknown() {
        let mut t = PolicyTable::default();
        for (entry, key) in ["geosite:cn", "+.a.example", "rule-set:Mine", "geosite:ads"].iter().enumerate() {
            for part in split_key(key) {
                t.insert(&part, entry);
            }
        }
        let sets: Option<&dyn DomainSets> = Some(&Sets);
        assert_eq!(t.lookup("x.cn", sets), Verdict::Entry(0));
        assert_eq!(t.lookup("x.a.example", sets), Verdict::Entry(1));
        assert_eq!(t.lookup("x.mine.example", sets), Verdict::Entry(2));
        assert_eq!(t.lookup("ads.example.org", sets), Verdict::Entry(3));
        assert_eq!(t.lookup("www.example.org", sets), Verdict::NoEntry);
        assert_eq!(t.set_keys().map(SetKey::describe).collect::<Vec<_>>(), ["geosite:cn", "rule-set:Mine", "geosite:ads"]);

        // A set that cannot be asked, and a later element of the same entry
        // that holds the name: the entry is certain whatever the set says.
        let mut same = PolicyTable::default();
        for part in split_key("geosite:missing,cn") {
            same.insert(&part, 0);
        }
        assert_eq!(same.lookup("x.cn", sets), Verdict::Entry(0));
        assert!(matches!(same.lookup("x.example.org", sets), Verdict::Unknown(_)));
    }

    #[test]
    fn cidr_ranges() {
        let c = Cidr::parse("240.0.0.0/4").unwrap();
        assert!(c.contains("240.1.2.3".parse().unwrap()) && c.contains("255.255.255.255".parse().unwrap()));
        assert!(!c.contains("239.255.255.255".parse().unwrap()));
        assert!(c.contains("::ffff:241.0.0.1".parse().unwrap()), "a mapped address is its IPv4 self");
        let c6 = Cidr::parse("fc00::/7").unwrap();
        assert!(c6.contains("fdfe:dcba:9876::3".parse().unwrap()) && !c6.contains("2001:db8::1".parse().unwrap()));
        assert!(!c6.contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("10.1.2.3").unwrap().contains("10.1.2.3".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        for bad in ["10.0.0.0/33", "nonsense", "fc00::/129", "10.0.0.0/x"] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
        assert!(Cidr::parse("198.18.0.0/16").unwrap().overlaps(&Cidr::parse("198.18.4.0/24").unwrap()));
        assert!(Cidr::parse("198.0.0.0/8").unwrap().overlaps(&Cidr::parse("198.18.0.0/16").unwrap()));
        assert!(!Cidr::parse("198.18.0.0/16").unwrap().overlaps(&Cidr::parse("198.19.0.0/16").unwrap()));
        assert!(!Cidr::parse("fc00::/7").unwrap().overlaps(&Cidr::parse("10.0.0.0/8").unwrap()));
    }

    struct Countries;
    impl GeoIp for Countries {
        fn country(&self, ip: IpAddr) -> Option<String> {
            match ip.to_string().as_str() {
                "1.1.1.1" => Some("cn".into()),
                "8.8.8.8" => Some("US".into()),
                _ => None,
            }
        }
    }

    #[test]
    fn fallback_filter_decisions() {
        let cfg = crate::config::FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".into(),
            ipcidr: vec!["240.0.0.0/4".into(), "bogus".into()],
            domain: vec!["+.blocked.example".into()],
            geosite: vec!["ADS".into()],
        };
        let f = FallbackFilter::new(&cfg);
        let geo: Option<&dyn GeoIp> = Some(&Countries);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(!f.suspicious(ip("1.1.1.1"), geo), "the wanted country, in any letter case");
        assert!(f.suspicious(ip("8.8.8.8"), geo), "another country");
        assert!(!f.suspicious(ip("9.9.9.9"), geo), "an address the database does not know (mihomo, MMDB mode)");
        assert!(!f.suspicious(ip("192.168.1.1"), geo) && !f.suspicious(ip("fd00::1"), geo), "private space");
        assert!(f.suspicious(ip("250.1.1.1"), geo), "listed range");
        assert!(f.suspicious(ip("1.1.1.1"), None), "no database: nothing is known to be in the country");
        assert!(!f.suspicious(ip("10.0.0.1"), None));

        let sets: Option<&dyn DomainSets> = Some(&Sets);
        assert_eq!(f.only_fallback("www.blocked.example", sets), Some(true));
        assert_eq!(f.only_fallback("ads.site.example", sets), Some(true));
        assert_eq!(f.only_fallback("www.example.org", sets), Some(false));
        // Without the hook the category cannot be asked: not "no" (which is
        // what this said before P5 item 05), but "cannot tell". A listed
        // domain is still certain.
        assert_eq!(f.only_fallback("ads.site.example", None), None);
        assert_eq!(f.only_fallback("www.blocked.example", None), Some(true));

        // With geoip off only the listed ranges count.
        let off = FallbackFilter::new(&crate::config::FallbackFilterConfig { geoip: false, ..cfg });
        assert!(!off.suspicious(ip("8.8.8.8"), geo) && off.suspicious(ip("250.1.1.1"), geo));
        // An empty domain list matches nothing.
        let none = FallbackFilter::new(&crate::config::FallbackFilterConfig::default());
        assert_eq!(none.only_fallback("anything.example", sets), Some(false));
        assert_eq!(none.only_fallback("anything.example", None), Some(false), "no category to ask: certain");
    }
}
