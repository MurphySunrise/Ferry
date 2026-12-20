//! Configuration: the typed [`DnsConfig`] a [`Dns`](crate::Dns) is built
//! from, the profile's `dns:` section as written ([`RawDnsConfig`], with
//! mihomo's key names), and the checks that say what is wrong with either
//! ([`DnsConfig::validate`]).

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;

use crate::fakeip::{FakeIpPool, FakeIpPool6};
use crate::hooks::DnsHooks;
use crate::policy::{split_key, Cidr, DomainTable, KeyPart, SetKey};
use crate::upstream::{Route, Spec};

/// Servers used when a configuration names none at all.
pub(crate) const BUILTIN_NAMESERVERS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];

/// What happens to IPv6, as far as names are concerned.
///
/// In this crate:
/// - `Disabled`: AAAA questions get an empty NOERROR answer and
///   [`Dns::resolve`](crate::Dns::resolve) returns IPv4 addresses only.
///   That is all it does: it suppresses IPv6 answers, it does not disable
///   IPv6. Whatever is sent to an IPv6 address anyway (a literal, an
///   address cached earlier, an application with its own resolver) is not
///   this policy's concern and, with it, nobody else's. Its name in a
///   configuration is `suppress-aaaa`; the old name `disabled` is still
///   read and means exactly the same.
/// - `Block`: the same answers as `Disabled`, and in addition the caller
///   is asked to stop IPv6 from leaving (TUN takes IPv6 in and refuses it,
///   the core refuses IPv6 destinations). This crate only carries the
///   choice; see [`Ipv6Policy::answers_aaaa`].
/// - `Proxy`: IPv6 is treated like IPv4. A name that gets a fake IPv4
///   address gets a fake IPv6 address too when an IPv6 fake range is
///   configured; without one its AAAA answer is empty, so applications stay
///   on the fake IPv4 address (never a real address, which would let the
///   connection slip past the name-based routing).
/// - `Direct`: AAAA questions always get the real answer. Applications then
///   connect to real IPv6 addresses, which do not come from the fake range;
///   whether those connections are captured is the TUN layer's decision.
///
/// Capturing IPv6 packets is not this crate's job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Policy {
    Proxy,
    Direct,
    Disabled,
    Block,
}

impl Ipv6Policy {
    /// Whether AAAA questions get an answer other than the empty one (and
    /// whether resolving for Ferry's own connections may return IPv6).
    pub fn answers_aaaa(self) -> bool {
        matches!(self, Ipv6Policy::Proxy | Ipv6Policy::Direct)
    }

    /// The name a configuration uses: `proxy`, `direct`, `suppress-aaaa`
    /// (for [`Ipv6Policy::Disabled`]) or `block`.
    pub fn as_str(self) -> &'static str {
        match self {
            Ipv6Policy::Proxy => "proxy",
            Ipv6Policy::Direct => "direct",
            Ipv6Policy::Disabled => "suppress-aaaa",
            Ipv6Policy::Block => "block",
        }
    }
}

impl std::str::FromStr for Ipv6Policy {
    type Err = String;

    /// `proxy`, `direct`, `suppress-aaaa` or `block`, in any letter case.
    /// `disabled` is the old name of `suppress-aaaa` and is still read.
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "proxy" => Ok(Ipv6Policy::Proxy),
            "direct" => Ok(Ipv6Policy::Direct),
            "suppress-aaaa" | "disabled" => Ok(Ipv6Policy::Disabled),
            "block" => Ok(Ipv6Policy::Block),
            other => Err(format!("`{other}` is not an IPv6 policy (proxy, direct, suppress-aaaa or block)")),
        }
    }
}

impl<'de> Deserialize<'de> for Ipv6Policy {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(de::Error::custom)
    }
}

/// What happens to a name when a `geosite:` / `rule-set:` key cannot be
/// evaluated: the set does not exist, or its data is not loaded (a rule set
/// still being downloaded or unreadable, GEOSITE data missing). The name may
/// or may not belong to the set, so where it would have gone is not known.
///
/// `on-policy-unavailable` in the `dns:` section; Ferry's own key.
///
/// The choice is only consulted when it makes a difference. In
/// `nameserver-policy` / `proxy-server-nameserver-policy`: a name an earlier
/// entry claims is not affected, and neither is a name that would reach the
/// very same servers whether the set holds it or not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnPolicyUnavailable {
    /// The default. The name is not sent to any server it might not belong
    /// to: the lookup fails (`SERVFAIL` to an application), with the reason.
    /// Elsewhere the choice that asks the fewest servers is taken: a name
    /// that may be in a `fallback-filter.geosite` category is asked of the
    /// fallback servers only, and in whitelist mode a name that may be in a
    /// `fake-ip-filter` set gets a fake address.
    #[default]
    Reject,
    /// The set is taken to hold the name: it goes to that entry's servers
    /// (the first such entry in configuration order). Elsewhere as `Reject`.
    Policy,
    /// The set is taken not to hold the name: the entry is passed over, and
    /// later entries or `nameserver` / `fallback` get the name. This is what
    /// mihomo does, and what Ferry did before this option existed; it sends
    /// names of the set to servers the entry was written to keep them from.
    Skip,
}

impl OnPolicyUnavailable {
    /// As written in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            OnPolicyUnavailable::Reject => "reject",
            OnPolicyUnavailable::Policy => "policy",
            OnPolicyUnavailable::Skip => "skip",
        }
    }

    /// What a set that cannot be asked means for names, for findings.
    pub fn effect(self) -> &'static str {
        match self {
            OnPolicyUnavailable::Reject => {
                "names it may hold are not resolved and not sent to other servers (on-policy-unavailable: reject)"
            }
            OnPolicyUnavailable::Policy => "it is taken to hold every name no earlier entry claims (on-policy-unavailable: policy)",
            OnPolicyUnavailable::Skip => {
                "it is taken to hold no name, so names of the set go to the other servers (on-policy-unavailable: skip)"
            }
        }
    }
}

impl std::str::FromStr for OnPolicyUnavailable {
    type Err = String;

    /// `reject`, `policy` or `skip`, in any letter case.
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "reject" => Ok(OnPolicyUnavailable::Reject),
            "policy" => Ok(OnPolicyUnavailable::Policy),
            "skip" => Ok(OnPolicyUnavailable::Skip),
            other => Err(format!("`{other}` is not a choice for on-policy-unavailable (reject, policy or skip)")),
        }
    }
}

/// Which names `fake-ip-filter` describes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    /// Listed names get real answers, all others fake addresses (the default).
    #[default]
    Blacklist,
    /// Only listed names get fake addresses.
    Whitelist,
}

/// One `nameserver-policy` entry, in configuration order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyEntry {
    /// A domain (`example.com`), a suffix (`+.example.com`), `geosite:xxx`,
    /// `rule-set:name`, or a comma-separated list of the same kind.
    pub key: String,
    /// The servers names matching the key are sent to.
    pub servers: Vec<String>,
}

impl PolicyEntry {
    pub fn new(key: impl Into<String>, servers: &[&str]) -> Self {
        Self { key: key.into(), servers: servers.iter().map(|s| s.to_string()).collect() }
    }
}

/// `fallback-filter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FallbackFilterConfig {
    pub geoip: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<String>,
    pub domain: Vec<String>,
    pub geosite: Vec<String>,
}

impl Default for FallbackFilterConfig {
    /// mihomo's defaults: `geoip: true`, `geoip-code: CN`, nothing else.
    fn default() -> Self {
        Self { geoip: true, geoip_code: "CN".to_string(), ipcidr: Vec::new(), domain: Vec::new(), geosite: Vec::new() }
    }
}

/// Answer cache limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    /// Answers kept at most; the least recently used go first.
    pub size: usize,
    /// An answer is kept at least this long, whatever its TTL says. Guards
    /// against servers that hand out TTLs of a second or two.
    pub min_ttl: u32,
    /// An answer is kept at most this long.
    pub max_ttl: u32,
    /// How long "no such name" / "no such record" is remembered when the
    /// answer carries no SOA record to say.
    pub negative_ttl: u32,
    /// Upper bound for the SOA-given negative TTL.
    pub max_negative_ttl: u32,
    /// Seconds an expired answer may still be served while a fresh one is
    /// fetched in the background. 0 (the default) turns this off.
    pub serve_stale: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self { size: 4096, min_ttl: 10, max_ttl: 3600, negative_ttl: 30, max_negative_ttl: 300, serve_stale: 0 }
    }
}

#[derive(Clone, Debug)]
pub struct DnsConfig {
    /// Upstreams: `223.5.5.5`, `udp://1.1.1.1:53`, `tcp://...`,
    /// `https://dns.alidns.com/dns-query`, `tls://dns.alidns.com`.
    /// Entries Ferry cannot use are skipped and reported by
    /// [`validate`](Self::validate). An entry may end in `#name` to go
    /// through that proxy, `#RULES` to follow the rules, `#DIRECT` to go
    /// direct whatever `respect_rules` says.
    pub nameservers: Vec<String>,
    /// Servers given by IP, reached directly, used only to resolve the
    /// hostnames of the other servers.
    pub default_nameservers: Vec<String>,
    /// Range fake addresses come from, e.g. `198.18.0.1/16`.
    pub fake_ip_range: String,
    /// Domains that get real answers: `*.lan`, `+.local`, exact names,
    /// `geosite:xxx`, `rule-set:name`.
    pub fake_ip_filter: Vec<String>,
    /// When false, AAAA queries get an empty NOERROR answer. Kept for
    /// existing callers: [`ipv6_policy`](Self::ipv6_policy), when set, decides
    /// instead; when not, `true` means [`Ipv6Policy::Proxy`] and `false`
    /// [`Ipv6Policy::Disabled`].
    pub ipv6: bool,

    /// The explicit IPv6 policy. `None`: derived from `ipv6`.
    pub ipv6_policy: Option<Ipv6Policy>,
    /// Range fake IPv6 addresses come from, e.g. `fdfe:dcba:9876::1/64`.
    /// `None` (the default): no fake IPv6 addresses are handed out. Set it
    /// only once the TUN device routes this range.
    pub fake_ip_range6: Option<String>,
    pub fake_ip_filter_mode: FakeIpFilterMode,
    /// [`Dns::resolve`](crate::Dns::resolve) lists IPv6 addresses first.
    /// The default is IPv4 first.
    pub prefer_ipv6: bool,
    /// How long [`Dns::resolve`](crate::Dns::resolve) waits for the
    /// preferred address family once only the other one has produced
    /// addresses, in milliseconds. Default 50 (RFC 8305's "resolution
    /// delay").
    pub dual_stack_grace_ms: u64,
    /// `nameserver-policy`.
    pub nameserver_policy: Vec<PolicyEntry>,
    /// `fallback`: servers whose answer replaces the main one when
    /// `fallback_filter` says so.
    pub fallback: Vec<String>,
    pub fallback_filter: FallbackFilterConfig,
    /// `proxy-server-nameserver`: the only servers asked for the proxy
    /// servers' own host names. Always reached directly.
    pub proxy_server_nameservers: Vec<String>,
    /// `proxy-server-nameserver-policy`.
    pub proxy_server_nameserver_policy: Vec<PolicyEntry>,
    /// `respect-rules`: queries to `nameservers`, `fallback` and policy
    /// servers travel as the routing rules say, through the
    /// [`UpstreamDialer`](crate::UpstreamDialer) hook.
    pub respect_rules: bool,
    /// `on-policy-unavailable`: what happens to a name when a `geosite:` /
    /// `rule-set:` key cannot be evaluated. Default: [`OnPolicyUnavailable::Reject`].
    pub on_policy_unavailable: OnPolicyUnavailable,
    pub cache: CacheConfig,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            nameservers: BUILTIN_NAMESERVERS.iter().map(|s| s.to_string()).collect(),
            default_nameservers: Vec::new(),
            fake_ip_range: "198.18.0.1/16".to_string(),
            fake_ip_filter: default_fake_ip_filter(),
            ipv6: false,
            ipv6_policy: None,
            fake_ip_range6: None,
            fake_ip_filter_mode: FakeIpFilterMode::Blacklist,
            prefer_ipv6: false,
            dual_stack_grace_ms: 50,
            nameserver_policy: Vec::new(),
            fallback: Vec::new(),
            fallback_filter: FallbackFilterConfig::default(),
            proxy_server_nameservers: Vec::new(),
            proxy_server_nameserver_policy: Vec::new(),
            respect_rules: false,
            on_policy_unavailable: OnPolicyUnavailable::Reject,
            cache: CacheConfig::default(),
        }
    }
}

/// Names that break when given a fake address: local networks, connectivity
/// probes, time servers, and peer-to-peer rendezvous servers whose protocols
/// carry the address itself.
pub fn default_fake_ip_filter() -> Vec<String> {
    [
        "*.lan",
        "+.local",
        "+.localdomain",
        "+.home.arpa",
        "localhost.ptlogin2.qq.com",
        // Captive portal and connectivity checks.
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
        // Time.
        "time.*.com",
        "time.*.gov",
        "time.*.edu.cn",
        "time.*.apple.com",
        "time1.*.com",
        "time2.*.com",
        "ntp.*.com",
        "ntp1.*.com",
        "ntp2.*.com",
        "+.pool.ntp.org",
        "+.ntp.org.cn",
        "time1.cloud.tencent.com",
        // STUN.
        "stun.*.*",
        "stun.*.*.*",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// One finding of [`DnsConfig::validate`] or [`RawDnsConfig::to_config`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsProblem {
    /// Stable identifier, for callers that show their own text.
    pub code: &'static str,
    /// What is wrong and what happens because of it, in English.
    pub message: String,
}

impl fmt::Display for DnsProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

/// The findings about a configuration, by severity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsReport {
    /// The configuration cannot be used: [`Dns::new`](crate::Dns::new)
    /// refuses it.
    pub blocking: Vec<DnsProblem>,
    /// The configuration works, but not everything in it takes effect.
    pub warnings: Vec<DnsProblem>,
}

impl DnsReport {
    pub fn is_usable(&self) -> bool {
        self.blocking.is_empty()
    }

    /// Whether a finding with this code is present, at either severity.
    pub fn has(&self, code: &str) -> bool {
        self.blocking.iter().chain(&self.warnings).any(|p| p.code == code)
    }

    pub(crate) fn block(&mut self, code: &'static str, message: String) {
        self.blocking.push(DnsProblem { code, message });
    }

    pub(crate) fn warn(&mut self, code: &'static str, message: String) {
        self.warnings.push(DnsProblem { code, message });
    }
}

/// A server that will be built, and how it is reached.
pub(crate) struct ServerPlan {
    pub spec: Spec,
    /// Through the upstream dialer instead of a direct socket.
    pub routed: bool,
}

/// A named list of servers asked together.
pub(crate) struct GroupPlan {
    pub name: String,
    pub servers: Vec<ServerPlan>,
}

pub(crate) struct PolicyPlan {
    pub parts: Vec<KeyPart>,
    pub group: GroupPlan,
}

/// A configuration worked out: what will be built, and what was found.
pub(crate) struct Plan {
    pub main: GroupPlan,
    /// `Some` whenever fallback servers are configured, usable or not.
    pub fallback: Option<GroupPlan>,
    pub policy: Vec<PolicyPlan>,
    /// The proxy-server resolver; `None` when none is configured (the main
    /// resolver then answers for proxy servers too).
    pub proxy: Option<(GroupPlan, Vec<PolicyPlan>)>,
    pub bootstrap: Vec<Spec>,
    pub ipv6: Ipv6Policy,
    pub report: DnsReport,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Main,
    Fallback,
    Policy,
    ProxyServer,
    Bootstrap,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Main => "nameserver",
            Role::Fallback => "fallback",
            Role::Policy => "nameserver-policy",
            Role::ProxyServer => "proxy-server-nameserver",
            Role::Bootstrap => "default-nameserver",
        }
    }

    /// Roles whose servers are always reached directly: they exist so that
    /// something can be resolved without any tunnel.
    fn direct_only(self) -> bool {
        matches!(self, Role::ProxyServer | Role::Bootstrap)
    }
}

struct Planner<'a> {
    cfg: &'a DnsConfig,
    hooks: &'a DnsHooks,
    fake4: Option<FakeIpPool>,
    fake6: Option<FakeIpPool6>,
    report: DnsReport,
    /// Whether any planned server is given by name.
    needs_bootstrap: bool,
}

impl Planner<'_> {
    fn in_fake_range(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => self.fake4.as_ref().is_some_and(|p| p.contains(ip)),
            IpAddr::V6(ip) => self.fake6.as_ref().is_some_and(|p| p.contains(ip)),
        }
    }

    fn servers(&mut self, entries: &[String], role: Role, context: &str) -> Vec<ServerPlan> {
        let mut out: Vec<ServerPlan> = Vec::new();
        for entry in entries {
            let spec = match Spec::parse(entry) {
                Ok(spec) => spec,
                Err(why) => {
                    self.report.warn("nameserver-unsupported", format!("{context}: `{entry}` is skipped: {why}"));
                    continue;
                }
            };
            if !spec.ignored.is_empty() {
                self.report.warn(
                    "nameserver-option-ignored",
                    format!("{context}: `{entry}`: the option(s) {} have no effect", spec.ignored.join(", ")),
                );
            }
            if let Some(ip) = spec.ip {
                if self.in_fake_range(ip) {
                    self.report.block(
                        "nameserver-in-fake-ip-range",
                        format!("{context}: `{entry}` lies inside the fake-ip range, so queries to it would come back to Ferry itself"),
                    );
                    continue;
                }
            }
            let routed = match spec.route {
                Route::Default => self.cfg.respect_rules && !role.direct_only(),
                Route::Direct => false,
                Route::Rules | Route::Via(_) => true,
            };
            if routed && role.direct_only() {
                self.report.warn(
                    "nameserver-must-be-direct",
                    format!("{context}: `{entry}` is skipped: {} servers are always reached directly, and this entry asks for a proxy", role.name()),
                );
                continue;
            }
            if routed && self.hooks.dialer.is_none() && spec.route != Route::Default {
                self.report.warn(
                    "nameserver-needs-dialer",
                    format!("{context}: `{entry}` is skipped: it asks to go through a proxy or the rules, which needs the upstream dialer hook (it is never sent directly instead)"),
                );
                continue;
            }
            if role == Role::Bootstrap && !spec.is_literal() {
                self.report.warn(
                    "default-nameserver-not-ip",
                    format!("{context}: `{entry}` is skipped: a default-nameserver must be given by IP address"),
                );
                continue;
            }
            if out.iter().any(|known| known.spec.label == spec.label) {
                continue;
            }
            if !spec.is_literal() {
                self.needs_bootstrap = true;
            }
            out.push(ServerPlan { spec, routed });
        }
        out
    }

    fn policy(&mut self, entries: &[PolicyEntry], option: &str, role: Role) -> Vec<PolicyPlan> {
        let mut out = Vec::new();
        for entry in entries {
            let context = format!("{option} `{}`", entry.key);
            let parts = split_key(&entry.key);
            if parts.is_empty() {
                self.report.warn("policy-key-empty", format!("{context}: the key names nothing and is ignored"));
                continue;
            }
            for part in &parts {
                if let KeyPart::Set(key) = part {
                    self.check_set(key, &context, None);
                }
            }
            let servers = self.servers(&entry.servers, role, &context);
            if servers.is_empty() {
                self.report.warn(
                    "policy-no-usable-server",
                    format!("{context}: none of its servers can be used; names matching it fail to resolve (they are not sent to other servers)"),
                );
            }
            // A server whose own name the entry sends to that server.
            let mut own = DomainTable::default();
            for part in &parts {
                if let KeyPart::Domain(pattern) = part {
                    own.insert(pattern, 0);
                }
            }
            for server in &servers {
                if !server.spec.is_literal() && own.lookup(&server.spec.host.to_ascii_lowercase()).is_some() {
                    self.report.warn(
                        "server-names-itself",
                        format!("{context}: `{}` would be asked for its own address; Ferry resolves server names through default-nameserver only, so the entry does not apply to the server's own name", server.spec.label),
                    );
                }
            }
            out.push(PolicyPlan { parts, group: GroupPlan { name: context, servers } });
        }
        out
    }

    /// Warns when a `geosite:` / `rule-set:` key cannot be evaluated, and
    /// says what that means for names under the configured
    /// `on-policy-unavailable`. `effect` overrides that text where the
    /// choice does not decide (the fake-IP and fallback filters).
    fn check_set(&mut self, key: &SetKey, context: &str, effect: Option<&str>) {
        let effect = effect.unwrap_or(self.cfg.on_policy_unavailable.effect());
        let Some(sets) = self.hooks.domain_sets.as_deref() else {
            self.report.warn(
                "domain-set-unsupported",
                format!("{context}: {} needs the domain-set hook, which is not supplied; {effect}", key.describe()),
            );
            return;
        };
        if key.contains(Some(sets), "probe.invalid").is_none() {
            self.report.warn(
                "domain-set-missing",
                format!("{context}: {} cannot be evaluated (no such set, or its data is not loaded); {effect}", key.describe()),
            );
        }
    }
}

/// Address space a fake range must not touch at all.
const FORBIDDEN_V4: [&str; 4] = ["0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"];
/// Address space that real networks use; a fake range there may collide.
const LOCAL_V4: [&str; 5] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"];

pub(crate) fn plan(cfg: &DnsConfig, hooks: &DnsHooks) -> Plan {
    let mut report = DnsReport::default();

    // The fake ranges first: servers are checked against them.
    let fake4 = match FakeIpPool::new(&cfg.fake_ip_range) {
        Ok(pool) => {
            let (lo, hi) = pool.bounds();
            let range = Cidr::parse(&format!("{lo}/{}", 32 - (u32::from(hi) - u32::from(lo) + 1).trailing_zeros()));
            let touches = |list: &[&str]| -> Option<String> {
                let range = range?;
                list.iter().find(|other| Cidr::parse(other).is_some_and(|o| o.overlaps(&range))).map(|s| s.to_string())
            };
            if let Some(other) = touches(&FORBIDDEN_V4) {
                report.block(
                    "fake-ip-range-reserved",
                    format!("fake-ip-range {} overlaps {other}, which cannot carry ordinary traffic", cfg.fake_ip_range),
                );
            } else if let Some(other) = touches(&LOCAL_V4) {
                report.warn(
                    "fake-ip-range-overlaps-local",
                    format!("fake-ip-range {} overlaps {other}; hosts of a local network in that range become unreachable", cfg.fake_ip_range),
                );
            }
            Some(pool)
        }
        Err(e) => {
            report.block("fake-ip-range-invalid", e.to_string());
            None
        }
    };
    let ipv6 = cfg.ipv6_policy.unwrap_or(if cfg.ipv6 { Ipv6Policy::Proxy } else { Ipv6Policy::Disabled });
    let fake6 = match cfg.fake_ip_range6.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        None => None,
        Some(range) => match FakeIpPool6::new(range) {
            Ok(pool) => {
                if pool.network().segments()[0] & 0xfe00 != 0xfc00 {
                    report.warn(
                        "fake-ip-range6-not-local",
                        format!("fake-ip-range6 {range} is not unique-local space (fc00::/7); real hosts in it become unreachable"),
                    );
                }
                if ipv6 != Ipv6Policy::Proxy {
                    report.warn(
                        "fake-ip-range6-unused",
                        format!("fake-ip-range6 {range} is set, but fake IPv6 addresses are only handed out when the IPv6 policy is `proxy`"),
                    );
                }
                Some(pool)
            }
            Err(e) => {
                report.block("fake-ip-range6-invalid", e.to_string());
                None
            }
        },
    };

    let mut p = Planner { cfg, hooks, fake4, fake6, report, needs_bootstrap: false };

    // nameserver
    let main_entries: Vec<String> = if cfg.nameservers.is_empty() {
        p.report.warn(
            "builtin-nameservers",
            format!("no nameserver is configured; the built-in ones are used: {}", BUILTIN_NAMESERVERS.join(", ")),
        );
        BUILTIN_NAMESERVERS.iter().map(|s| s.to_string()).collect()
    } else {
        cfg.nameservers.clone()
    };
    let main = GroupPlan { name: "nameserver".to_string(), servers: p.servers(&main_entries, Role::Main, "nameserver") };
    if main.servers.is_empty() {
        p.report.block(
            "no-usable-nameserver",
            format!("none of the configured nameservers is usable: {}", main_entries.join(", ")),
        );
    }

    // fallback and its filter
    let filter = &cfg.fallback_filter;
    let fallback = if cfg.fallback.is_empty() {
        if !filter.ipcidr.is_empty() || !filter.domain.is_empty() || !filter.geosite.is_empty() {
            p.report.warn("fallback-filter-unused", "fallback-filter is set but there are no fallback servers; it has no effect".to_string());
        }
        None
    } else {
        let servers = p.servers(&cfg.fallback, Role::Fallback, "fallback");
        if servers.is_empty() {
            p.report.warn(
                "fallback-unusable",
                "none of the fallback servers can be used; names that need the fallback answer fail to resolve (the main answer is not used instead)".to_string(),
            );
        }
        if filter.geoip && hooks.geoip.is_none() {
            p.report.warn(
                "fallback-geoip-unavailable",
                format!("fallback-filter.geoip needs the GeoIP hook, which is not supplied; no address can be shown to be in {}, so the fallback servers decide every answer that is not a private address", filter.geoip_code),
            );
        }
        for cidr in &filter.ipcidr {
            if Cidr::parse(cidr).is_none() {
                p.report.warn("fallback-filter-ipcidr-invalid", format!("fallback-filter.ipcidr: `{cidr}` is not an address range and is ignored"));
            }
        }
        for code in &filter.geosite {
            let key = SetKey::Geosite(code.trim().to_ascii_lowercase());
            let effect = match cfg.on_policy_unavailable {
                OnPolicyUnavailable::Skip => "names in it are asked of the main servers too (on-policy-unavailable: skip)",
                _ => "until it can be asked, every name is asked of the fallback servers only, so that none of its names reaches the main servers",
            };
            p.check_set(&key, "fallback-filter.geosite", Some(effect));
        }
        Some(GroupPlan { name: "fallback".to_string(), servers })
    };

    let policy = p.policy(&cfg.nameserver_policy, "nameserver-policy", Role::Policy);

    // proxy-server-nameserver
    let proxy = if cfg.proxy_server_nameservers.is_empty() {
        if !cfg.proxy_server_nameserver_policy.is_empty() {
            p.report.warn(
                "proxy-server-policy-unused",
                "proxy-server-nameserver-policy is set without proxy-server-nameserver; it has no effect".to_string(),
            );
        }
        None
    } else {
        let servers = p.servers(&cfg.proxy_server_nameservers, Role::ProxyServer, "proxy-server-nameserver");
        if servers.is_empty() {
            p.report.block(
                "proxy-server-nameserver-unusable",
                "none of the proxy-server-nameserver entries can be used, so no proxy server given by name could be reached".to_string(),
            );
        }
        let policy = p.policy(&cfg.proxy_server_nameserver_policy, "proxy-server-nameserver-policy", Role::ProxyServer);
        Some((GroupPlan { name: "proxy-server-nameserver".to_string(), servers }, policy))
    };

    if cfg.respect_rules {
        if cfg.proxy_server_nameservers.is_empty() {
            p.report.block(
                "respect-rules-needs-proxy-server-nameserver",
                "respect-rules is on, so proxy-server-nameserver must be set: otherwise a proxy server's name would be resolved through that proxy".to_string(),
            );
        }
        if hooks.dialer.is_none() {
            p.report.block(
                "respect-rules-needs-dialer",
                "respect-rules is on but the upstream dialer hook is not supplied; queries are not sent directly instead".to_string(),
            );
        }
    }

    // fake-ip-filter entries that name sets
    for entry in &cfg.fake_ip_filter {
        for part in split_key(entry) {
            if let KeyPart::Set(key) = part {
                let effect = match (cfg.fake_ip_filter_mode, cfg.on_policy_unavailable) {
                    (FakeIpFilterMode::Blacklist, _) => "until it can be asked, its names get fake addresses like any other name",
                    (FakeIpFilterMode::Whitelist, OnPolicyUnavailable::Skip) => {
                        "its names get real answers instead of fake addresses (on-policy-unavailable: skip)"
                    }
                    (FakeIpFilterMode::Whitelist, _) => "until it can be asked, every name gets a fake address, so that none of its names is sent to a server",
                };
                p.check_set(&key, "fake-ip-filter", Some(effect));
            }
        }
    }

    // Bootstrap: who resolves the servers given by name.
    let mut bootstrap: Vec<Spec> =
        p.servers(&cfg.default_nameservers, Role::Bootstrap, "default-nameserver").into_iter().map(|s| s.spec).collect();
    if bootstrap.is_empty() {
        let direct_literals = |group: &GroupPlan| -> Vec<Spec> {
            group.servers.iter().filter(|s| !s.routed && s.spec.is_literal()).map(|s| s.spec.clone()).collect()
        };
        bootstrap = direct_literals(&main);
        if bootstrap.is_empty() {
            if let Some((group, _)) = &proxy {
                bootstrap = direct_literals(group);
            }
        }
        if bootstrap.is_empty() {
            bootstrap = BUILTIN_NAMESERVERS.iter().filter_map(|s| Spec::parse(s).ok()).collect();
            if p.needs_bootstrap {
                p.report.warn(
                    "bootstrap-builtin",
                    format!("some servers are given by name and no server given by IP can resolve them (set default-nameserver); the built-in {} are asked for the servers' names", BUILTIN_NAMESERVERS.join(", ")),
                );
            }
        }
    }

    Plan { main, fallback, policy, proxy, bootstrap, ipv6, report: p.report }
}

impl DnsConfig {
    /// Checks the configuration without building anything or touching the
    /// network. `hooks` are the hooks the [`Dns`](crate::Dns) will be built
    /// with (`&DnsHooks::default()` for none): several findings depend on
    /// which ones are there.
    ///
    /// `blocking` findings make [`Dns::new`](crate::Dns::new) fail;
    /// `warnings` say which parts of the configuration do not take effect.
    pub fn validate(&self, hooks: &DnsHooks) -> DnsReport {
        plan(self, hooks).report
    }

    /// The IPv6 policy in force: the explicit one, or the one `ipv6` implies.
    pub fn effective_ipv6_policy(&self) -> Ipv6Policy {
        self.ipv6_policy.unwrap_or(if self.ipv6 { Ipv6Policy::Proxy } else { Ipv6Policy::Disabled })
    }
}

// ---- The profile's `dns:` section as written ------------------------------

/// A string, a list of strings, or nothing.
fn string_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or a list of strings")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(vec![v.to_string()])
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<Scalar>()? {
                out.push(item.0);
            }
            Ok(out)
        }
    }
    d.deserialize_any(V)
}

/// A scalar read as text: YAML turns an unquoted `8.8` or `53` into a number.
struct Scalar(String);

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Scalar;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Scalar, E> {
                Ok(Scalar(v.to_string()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Scalar, E> {
                Ok(Scalar(v.to_string()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Scalar, E> {
                Ok(Scalar(v.to_string()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Scalar, E> {
                Ok(Scalar(v.to_string()))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Scalar, E> {
                Ok(Scalar(v.to_string()))
            }
        }
        d.deserialize_any(V)
    }
}

/// A map from key to one server or a list, kept in the order it was written.
fn policy_map<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PolicyEntry>, D::Error> {
    struct Servers(Vec<String>);
    impl<'de> Deserialize<'de> for Servers {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            string_list(d).map(Servers)
        }
    }
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Vec<PolicyEntry>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map from domain to nameserver(s)")
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some((key, servers)) = map.next_entry::<Scalar, Servers>()? {
                out.push(PolicyEntry { key: key.0, servers: servers.0 });
            }
            Ok(out)
        }
    }
    d.deserialize_any(V)
}

/// `fallback-filter` as written.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawFallbackFilter {
    pub geoip: Option<bool>,
    pub geoip_code: Option<String>,
    #[serde(deserialize_with = "string_list")]
    pub ipcidr: Vec<String>,
    #[serde(deserialize_with = "string_list")]
    pub domain: Vec<String>,
    #[serde(deserialize_with = "string_list")]
    pub geosite: Vec<String>,
}

/// The profile's `dns:` section, with mihomo's key names. Deserialize it
/// from the YAML mapping, then call [`to_config`](Self::to_config).
///
/// `ipv6-policy` (`proxy` / `direct` / `suppress-aaaa`, formerly `disabled` / `block`) and
/// `on-policy-unavailable` (`reject` / `policy` / `skip`, see
/// [`OnPolicyUnavailable`]) are Ferry's own keys; all others are mihomo's. Keys this type does not know end up in `other`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawDnsConfig {
    pub enable: Option<bool>,
    pub ipv6: Option<bool>,
    pub ipv6_policy: Option<Ipv6Policy>,
    pub enhanced_mode: Option<String>,
    pub listen: Option<String>,
    pub respect_rules: Option<bool>,
    /// Ferry's own key: `reject` (the default), `policy` or `skip`.
    pub on_policy_unavailable: Option<String>,
    pub fake_ip_range: Option<String>,
    pub fake_ip_range6: Option<String>,
    #[serde(deserialize_with = "string_list")]
    pub fake_ip_filter: Vec<String>,
    pub fake_ip_filter_mode: Option<String>,
    #[serde(deserialize_with = "string_list")]
    pub default_nameserver: Vec<String>,
    #[serde(deserialize_with = "string_list")]
    pub nameserver: Vec<String>,
    #[serde(deserialize_with = "string_list")]
    pub fallback: Vec<String>,
    pub fallback_filter: Option<RawFallbackFilter>,
    #[serde(deserialize_with = "policy_map")]
    pub nameserver_policy: Vec<PolicyEntry>,
    #[serde(deserialize_with = "string_list")]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(deserialize_with = "policy_map")]
    pub proxy_server_nameserver_policy: Vec<PolicyEntry>,
    /// Every key not listed above.
    #[serde(flatten)]
    pub other: BTreeMap<String, IgnoredAny>,
}

impl RawDnsConfig {
    /// The typed configuration, and what in the section does not carry over.
    ///
    /// - No `nameserver`: the built-in servers.
    /// - `fake-ip-filter` adds to Ferry's default list (it replaces it in
    ///   whitelist mode, where the defaults would make no sense).
    /// - `ipv6: true` means [`Ipv6Policy::Proxy`] unless `ipv6-policy` says
    ///   otherwise.
    ///
    /// The findings here are about the section's text; run
    /// [`DnsConfig::validate`] on the result for the rest.
    pub fn to_config(&self) -> (DnsConfig, Vec<DnsProblem>) {
        let mut problems = Vec::new();
        let mut note = |code: &'static str, message: String| problems.push(DnsProblem { code, message });
        let mut cfg = DnsConfig::default();

        if self.nameserver.is_empty() {
            note(
                "builtin-nameservers",
                format!("no nameserver is configured; the built-in ones are used: {}", BUILTIN_NAMESERVERS.join(", ")),
            );
        } else {
            cfg.nameservers = self.nameserver.clone();
        }
        cfg.default_nameservers = self.default_nameserver.clone();
        if let Some(range) = self.fake_ip_range.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
            cfg.fake_ip_range = range.to_string();
        }
        cfg.fake_ip_range6 =
            self.fake_ip_range6.as_deref().map(str::trim).filter(|r| !r.is_empty()).map(str::to_string);
        match self.fake_ip_filter_mode.as_deref().map(|m| m.trim().to_ascii_lowercase()) {
            None => {}
            Some(mode) if mode == "blacklist" || mode.is_empty() => {}
            Some(mode) if mode == "whitelist" => cfg.fake_ip_filter_mode = FakeIpFilterMode::Whitelist,
            Some(mode) => note(
                "fake-ip-filter-mode-unknown",
                format!("fake-ip-filter-mode `{mode}` is not known; blacklist is used"),
            ),
        }
        if cfg.fake_ip_filter_mode == FakeIpFilterMode::Whitelist {
            cfg.fake_ip_filter = self.fake_ip_filter.clone();
        } else {
            cfg.fake_ip_filter.extend(self.fake_ip_filter.iter().cloned());
        }
        cfg.ipv6 = self.ipv6.unwrap_or(false);
        cfg.ipv6_policy = self.ipv6_policy;
        cfg.nameserver_policy = self.nameserver_policy.clone();
        cfg.fallback = self.fallback.clone();
        if let Some(raw) = &self.fallback_filter {
            let defaults = FallbackFilterConfig::default();
            cfg.fallback_filter = FallbackFilterConfig {
                geoip: raw.geoip.unwrap_or(defaults.geoip),
                geoip_code: raw.geoip_code.clone().filter(|c| !c.trim().is_empty()).unwrap_or(defaults.geoip_code),
                ipcidr: raw.ipcidr.clone(),
                domain: raw.domain.clone(),
                geosite: raw.geosite.clone(),
            };
        }
        cfg.proxy_server_nameservers = self.proxy_server_nameserver.clone();
        cfg.proxy_server_nameserver_policy = self.proxy_server_nameserver_policy.clone();
        cfg.respect_rules = self.respect_rules.unwrap_or(false);
        if let Some(written) = self.on_policy_unavailable.as_deref().filter(|w| !w.trim().is_empty()) {
            match written.parse() {
                Ok(choice) => cfg.on_policy_unavailable = choice,
                // The default is the choice that sends nothing anywhere.
                Err(why) => note("on-policy-unavailable-unknown", format!("{why}; reject is used")),
            }
        }

        if let Some(mode) = self.enhanced_mode.as_deref().map(|m| m.trim().to_ascii_lowercase()) {
            if mode != "fake-ip" && !mode.is_empty() {
                note(
                    "enhanced-mode-ignored",
                    format!("enhanced-mode `{mode}` is not supported; Ferry's TUN mode always answers with fake addresses"),
                );
            }
        }
        if let Some(listen) = self.listen.as_deref().filter(|l| !l.trim().is_empty()) {
            note("listen-ignored", format!("listen `{listen}` is ignored; Ferry answers DNS inside TUN mode only"));
        }
        for key in self.other.keys() {
            note("unknown-key", format!("`{key}` is not supported and has no effect"));
        }
        (cfg, problems)
    }
}

/// P5 item 06: the names of the IPv6 policies. The one that only suppresses
/// AAAA answers is `suppress-aaaa`; `disabled`, its old name, still reads
/// as exactly that and never as `block`.
#[cfg(test)]
mod ipv6_policy_names {
    use super::*;

    #[test]
    fn old_and_new_names_are_read_and_block_is_its_own_policy() {
        for (text, policy) in [
            ("proxy", Ipv6Policy::Proxy),
            ("direct", Ipv6Policy::Direct),
            ("disabled", Ipv6Policy::Disabled),
            ("suppress-aaaa", Ipv6Policy::Disabled),
            (" Suppress-AAAA ", Ipv6Policy::Disabled),
            ("block", Ipv6Policy::Block),
            ("BLOCK", Ipv6Policy::Block),
        ] {
            assert_eq!(text.parse::<Ipv6Policy>(), Ok(policy), "{text}");
        }
        for bad in ["off", "none", "", "disable", "blocked"] {
            assert!(bad.parse::<Ipv6Policy>().is_err(), "{bad} must not be read as some policy");
        }
        // What is written back never says "disabled".
        assert_eq!(Ipv6Policy::Disabled.as_str(), "suppress-aaaa");
        for policy in [Ipv6Policy::Proxy, Ipv6Policy::Direct, Ipv6Policy::Disabled, Ipv6Policy::Block] {
            assert_eq!(policy.as_str().parse::<Ipv6Policy>(), Ok(policy));
        }
        assert!(Ipv6Policy::Proxy.answers_aaaa() && Ipv6Policy::Direct.answers_aaaa());
        assert!(!Ipv6Policy::Disabled.answers_aaaa() && !Ipv6Policy::Block.answers_aaaa());

        // In a profile's dns section, and the old boolean beside it.
        let read = |yaml: &str| -> Ipv6Policy {
            let raw: RawDnsConfig = serde_yaml_ng::from_str(yaml).unwrap();
            raw.to_config().0.effective_ipv6_policy()
        };
        assert_eq!(read("ipv6-policy: disabled"), Ipv6Policy::Disabled);
        assert_eq!(read("ipv6-policy: suppress-aaaa"), Ipv6Policy::Disabled);
        assert_eq!(read("ipv6-policy: block"), Ipv6Policy::Block);
        assert_eq!(read("ipv6: false"), Ipv6Policy::Disabled, "the old boolean is AAAA suppression, not a block");
        assert_eq!(read("ipv6: true\nipv6-policy: block"), Ipv6Policy::Block, "ipv6-policy decides when both are written");
    }
}
