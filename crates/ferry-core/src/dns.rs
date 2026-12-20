//! The DNS layer (`ferry-dns`) as the core runs it.
//!
//! - [`plan`] turns a profile's `dns:` section into a [`DnsConfig`], with
//!   mihomo's key names (`ferry_dns::RawDnsConfig`), and works out the IPv6
//!   policy (see [`plan`]).
//! - The hooks the DNS layer asks for are backed by the core: [`Sets`] by the
//!   profile's rule providers and GEOSITE data, [`Countries`] by the MMDB,
//!   and [`RuleDialer`] by the dispatcher's routing.
//! - [`describe`] says the DNS layer's findings in the user's language.
//! - [`fingerprint`] and [`ChangeDetector`] let the core's network watcher
//!   (`core::watch_network`) notice network changes and drop what the DNS layer
//!   learned on the old network.
//!
//! The `Dns` itself is created once per process (its fake-IP pools must
//! outlive profile reloads) and reconfigured with `Dns::reload` whenever a
//! configuration is swapped in, through the same validated swap as the rest
//! of the profile: a `dns:` section the DNS layer cannot use refuses the
//! profile, and what was running keeps running.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use ferry_common::{BoxDatagram, BoxStream, InboundKind, Network, ProcessState, Session, Target};
use ferry_dns::{DnsConfig, DnsProblem, DomainSets, GeoIp, Ipv6Policy, RawDnsConfig, UpstreamDialer, UpstreamTarget};
use tracing::debug;

use crate::config::Profile;
use crate::dispatcher::{Dispatcher, OwnRoute};
use crate::geosite::GeoSiteSet;
use crate::rules::RuleSet;

/// How long a DNS query through a proxy may take to get its connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// What a profile's `dns:` section turns into.
#[derive(Clone, Debug)]
pub struct Plan {
    pub cfg: DnsConfig,
    /// What in the section does not carry over (`RawDnsConfig::to_config`)
    /// and the core's own notes. Validation findings come later, with the
    /// hooks.
    pub notes: Vec<DnsProblem>,
    /// GEOSITE categories the section names (`geosite:x` keys in either
    /// policy, `fake-ip-filter`, `fallback-filter.geosite`), lower case.
    pub geosite: Vec<String>,
    /// Rule providers the section names (`rule-set:x`).
    pub rule_sets: Vec<String>,
}

impl Plan {
    /// The effective IPv6 policy.
    pub fn ipv6(&self) -> Ipv6Policy {
        self.cfg.effective_ipv6_policy()
    }
}

/// The IPv6 fake range used when the profile names none: the TUN device's
/// default IPv6 network, so that the device and the DNS layer agree.
pub const DEFAULT_FAKE_RANGE6: &str = ferry_tun::DEFAULT_ADDRESS6;

/// Reads the profile's `dns:` section. `Err` (for the user) when the section
/// cannot be read at all: using defaults instead would send every query to
/// servers the profile does not name, so the profile is refused instead.
///
/// IPv6 policy, first that applies:
/// 1. `dns.ipv6-policy` (`proxy`, `direct`, `suppress-aaaa`, `block`;
///    Ferry's key; `disabled` is the old name of `suppress-aaaa`);
/// 2. top-level `ipv6: false`: `suppress-aaaa`;
/// 3. `dns.ipv6: true`: `proxy`;
/// 4. otherwise `suppress-aaaa` (`Ipv6Policy::Disabled`: AAAA answers are
///    empty and nothing else is done about IPv6; only `block` stops it).
///    That is mihomo's default for `dns.ipv6` (false), and what Ferry did
///    before IPv6 support: no AAAA answers, no
///    IPv6 in the tunnel. A profile that says nothing about IPv6 behaves as
///    it always did.
///
/// With `proxy`, fake IPv6 addresses come from `dns.fake-ip-range6`, or the
/// TUN device's default IPv6 network. With the other policies no IPv6 fake
/// range is set (a `fake-ip-range6` in the profile is noted as unused).
pub fn plan(profile: Option<&Profile>) -> Result<Plan, String> {
    let Some(profile) = profile else {
        // No profile: the built-in servers, as before; nothing to report.
        let (cfg, _) = RawDnsConfig::default().to_config();
        return Ok(Plan { cfg, notes: Vec::new(), geosite: Vec::new(), rule_sets: Vec::new() });
    };
    let raw: RawDnsConfig = match &profile.dns_raw {
        None => RawDnsConfig::default(),
        Some(value) => serde_json::from_value(value.clone()).map_err(|e| {
            format!("DNS 设置（dns 部分）无法读取：{e}。为免查询被发到订阅没有写的服务器，这份配置不会启用")
        })?,
    };
    let (mut cfg, mut notes) = raw.to_config();
    if raw.enable == Some(false) {
        notes.push(DnsProblem {
            code: "dns-enable-ignored",
            message: "enable: false has no effect: Ferry always resolves through its own DNS layer, configured by this section".into(),
        });
    }
    if cfg.ipv6_policy.is_none() && profile.general.ipv6 == Some(false) {
        cfg.ipv6_policy = Some(Ipv6Policy::Disabled);
    }
    if cfg.effective_ipv6_policy() == Ipv6Policy::Proxy {
        cfg.fake_ip_range6.get_or_insert_with(|| DEFAULT_FAKE_RANGE6.to_string());
    } else if let Some(range) = cfg.fake_ip_range6.take() {
        notes.push(DnsProblem {
            code: "fake-ip-range6-unused",
            message: format!("fake-ip-range6 {range} is not used: fake IPv6 addresses are only handed out when the IPv6 policy is `proxy`"),
        });
    }

    let mut geosite = BTreeSet::new();
    let mut rule_sets = BTreeSet::new();
    let keys = cfg
        .nameserver_policy
        .iter()
        .chain(&cfg.proxy_server_nameserver_policy)
        .map(|e| e.key.as_str())
        .chain(cfg.fake_ip_filter.iter().map(String::as_str));
    for key in keys {
        let lower = key.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("geosite:") {
            geosite.extend(rest.split(',').map(str::trim).filter(|c| !c.is_empty()).map(str::to_string));
        } else if lower.starts_with("rule-set:") {
            // Rule provider names keep their letter case.
            let rest = &key.trim()["rule-set:".len()..];
            rule_sets.extend(rest.split(',').map(str::trim).filter(|c| !c.is_empty()).map(str::to_string));
        }
    }
    geosite.extend(cfg.fallback_filter.geosite.iter().map(|c| c.trim().to_ascii_lowercase()).filter(|c| !c.is_empty()));
    Ok(Plan { cfg, notes, geosite: geosite.into_iter().collect(), rule_sets: rule_sets.into_iter().collect() })
}

/// What the configuration being built has of the sets the DNS section
/// names, said before the DNS layer says "cannot be evaluated" about data
/// that exists but is not loaded yet. What that means for names is the
/// section's `on-policy-unavailable` (by default they are not resolved, and
/// not sent to other servers; see `ferry_dns::OnPolicyUnavailable`).
pub fn pending_notes(plan: &Plan, rule_sets: &HashMap<String, Arc<RuleSet>>, geosite_missing: bool) -> Vec<DnsProblem> {
    let effect = plan.cfg.on_policy_unavailable.effect();
    let mut out = Vec::new();
    for name in &plan.rule_sets {
        if let Some(set) = rule_sets.get(name) {
            if !set.ready() {
                out.push(DnsProblem {
                    code: "domain-set-pending",
                    message: format!("rule-set:{name} is not loaded yet; until it is, {effect}"),
                });
            } else if set.behavior == "ipcidr" {
                out.push(DnsProblem {
                    code: "domain-set-not-domains",
                    message: format!("rule-set:{name} holds address ranges, not domains; it matches no name"),
                });
            }
        }
    }
    if geosite_missing && !plan.geosite.is_empty() {
        out.push(DnsProblem {
            code: "geosite-pending",
            message: format!(
                "the GEOSITE data is not downloaded yet ({}); until it is, for each of them: {effect}",
                plan.geosite.iter().map(|c| format!("geosite:{c}")).collect::<Vec<_>>().join(", ")
            ),
        });
    }
    out
}

/// Drops the DNS layer's "cannot be evaluated" findings about sets that
/// [`pending_notes`] already explains.
pub fn without_explained(findings: Vec<DnsProblem>, pending: &[DnsProblem]) -> Vec<DnsProblem> {
    findings
        .into_iter()
        .filter(|p| {
            p.code != "domain-set-missing"
                || !pending.iter().any(|n| match n.code {
                    "domain-set-pending" | "domain-set-not-domains" => n
                        .message
                        .split_whitespace()
                        .next()
                        .is_some_and(|key| p.message.contains(&format!(": {key} cannot be evaluated"))),
                    "geosite-pending" => p.message.contains(": geosite:"),
                    _ => false,
                })
        })
        .collect()
}

/// Whether a finding made when the configuration was loaded is still true.
/// `unavailable` is `Dns::unavailable_sets()` now: a rule set that was "not
/// loaded yet" and has loaded since (it is filled in place, without a
/// reload) is no longer a finding.
pub fn still_true(problem: &DnsProblem, unavailable: &[String]) -> bool {
    match problem.code {
        "domain-set-pending" => {
            problem.message.split_whitespace().next().is_some_and(|key| unavailable.iter().any(|set| set == key))
        }
        _ => true,
    }
}

// ---------------------------------------------------------------- hooks

/// `geosite:` and `rule-set:` keys, backed by the configuration's own data.
///
/// Three answers (see `ferry_dns::DomainSets`): in the set, not in the set,
/// and `None` for "cannot tell": a rule provider the profile does not have,
/// one whose content has not loaded (download pending or failed, file
/// unreadable, content that does not parse), a GEOSITE category that is not
/// in the data, or GEOSITE data that is missing altogether. The DNS layer
/// does not take `None` for "not in the set".
pub struct Sets {
    rule_sets: HashMap<String, Arc<RuleSet>>,
    /// By category request, lower case (`google`, `google@cn`).
    geosite: HashMap<String, Arc<GeoSiteSet>>,
    /// The rule sets the DNS section names: the ones whose reloads matter.
    watched: Vec<Arc<RuleSet>>,
}

impl Sets {
    pub fn new(plan: &Plan, rule_sets: &HashMap<String, Arc<RuleSet>>, geosite: &HashMap<String, Arc<GeoSiteSet>>) -> Sets {
        Sets {
            watched: plan.rule_sets.iter().filter_map(|name| rule_sets.get(name).cloned()).collect(),
            rule_sets: rule_sets.clone(),
            geosite: geosite.clone(),
        }
    }
}

impl DomainSets for Sets {
    fn geosite(&self, code: &str, domain: &str) -> Option<bool> {
        self.geosite.get(&code.trim().to_ascii_lowercase()).map(|set| set.contains(domain))
    }

    fn rule_set(&self, name: &str, domain: &str) -> Option<bool> {
        let set = self.rule_sets.get(name)?;
        if set.behavior == "ipcidr" {
            // Address ranges only: once loaded it holds no name, for certain.
            return set.ready().then_some(false);
        }
        set.contains_domain(domain)
    }

    /// Rule sets are filled in place when a download finishes (first load,
    /// retry, periodic refresh), without a reload of the configuration:
    /// each such load moves this number, and the DNS layer then drops the
    /// answers it cached under the old content. (GEOSITE data arrives with
    /// a reload, which starts from empty caches anyway.)
    fn revision(&self) -> u64 {
        self.watched.iter().map(|set| set.revision()).sum()
    }
}

/// `fallback-filter.geoip`, backed by `Country.mmdb`.
pub struct Countries(pub Arc<crate::geoip::GeoIp>);

impl GeoIp for Countries {
    fn country(&self, ip: IpAddr) -> Option<String> {
        self.0.country(ip)
    }
}

/// Carries DNS queries the way the configuration says (`respect-rules`,
/// `#RULES`, `#name`): through the dispatcher's routing, with the outbound
/// it picks. Fail closed: a REJECT, a refusal, or a proxy or group that
/// cannot be used fails the query; nothing is sent directly instead. Only a
/// route that is DIRECT (by rule, mode, or a group's failure policy the
/// user set) makes [`udp`](UpstreamDialer::udp) answer `None` ("send it
/// directly").
///
/// The proxy nodes' own server names are resolved by their dialer, which is
/// built with `Dns::proxy_server_resolver` (never `Dns::resolve`), in this
/// task: nothing here spawns, so the DNS layer's loop detection, which is
/// task-local, sees the whole chain.
///
/// The dispatcher holds the DNS layer (its resolver) and the DNS layer holds
/// this; the link back is weak and set once the dispatcher exists.
#[derive(Default)]
pub struct RuleDialer {
    dispatcher: OnceLock<Weak<Dispatcher>>,
}

impl RuleDialer {
    pub fn new() -> Arc<RuleDialer> {
        Arc::new(RuleDialer::default())
    }

    pub fn attach(&self, dispatcher: &Arc<Dispatcher>) {
        let _ = self.dispatcher.set(Arc::downgrade(dispatcher));
    }

    async fn route(&self, server: &UpstreamTarget, network: Network) -> io::Result<OwnRoute> {
        let dispatcher = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| io::Error::other("内核还没有准备好，DNS 查询不能按规则发出"))?;
        let label = match &server.host {
            Some(host) => format!("{host}（{}）", server.addr),
            None => server.addr.to_string(),
        };
        let refused = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, format!("发往 DNS 服务器 {label} 的查询被拒绝：{why}"));
        let route = match &server.via {
            Some(name) => dispatcher.route_named(name),
            None => {
                // The server's address is the destination, its configured
                // name (if any) what domain rules see. Ferry itself is the
                // program: program rules match nothing.
                let unspecified: SocketAddr = ([0, 0, 0, 0], 0).into();
                let mut session = Session::new(network, InboundKind::Socks5, unspecified, Target::from(server.addr));
                session.sniffed_host = server.host.clone();
                session.process_state = ProcessState::Skipped;
                dispatcher.route_own(&mut session).await
            }
        }
        .map_err(refused)?;
        if route.node.outbound.kind() == "Reject" {
            return Err(refused(format!("{} 指向 {}", route.rule, route.chains.first().cloned().unwrap_or_default())));
        }
        debug!(
            "[DNS] {} {label} 规则 {} 经由 {}",
            network.as_str().to_ascii_uppercase(),
            route.rule,
            route.chains.iter().rev().cloned().collect::<Vec<_>>().join(" → ")
        );
        Ok(route)
    }
}

#[async_trait]
impl UpstreamDialer for RuleDialer {
    async fn tcp(&self, server: &UpstreamTarget) -> io::Result<BoxStream> {
        let route = self.route(server, Network::Tcp).await?;
        let target = server.target();
        match tokio::time::timeout(CONNECT_TIMEOUT, route.node.outbound.connect_tcp(&target)).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("经 {} 连接 DNS 服务器 {target} 超时", route.node.outbound.name()))),
        }
    }

    async fn udp(&self, server: &UpstreamTarget) -> io::Result<Option<BoxDatagram>> {
        let route = self.route(server, Network::Udp).await?;
        let outbound = &route.node.outbound;
        if outbound.kind() == "Direct" {
            return Ok(None);
        }
        if !outbound.supports_udp() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{} 不支持 UDP，DNS 服务器 {} 的 UDP 查询不会改为直连（可以改用 tcp:// 或 https:// 的写法）", outbound.name(), server.addr),
            ));
        }
        match tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect_udp()).await {
            Ok(result) => result.map(Some),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("经 {} 建立 UDP 通道超时", outbound.name()))),
        }
    }
}

// ---------------------------------------------------------------- findings

/// One finding in the user's language: what it means, then the DNS layer's
/// own text (which names the entry concerned).
pub fn describe(problem: &DnsProblem) -> String {
    let what = match problem.code {
        "builtin-nameservers" => "没有写 nameserver，使用内置的 223.5.5.5 和 119.29.29.29",
        "bootstrap-builtin" => "有按域名写的 DNS 服务器，但没有可用的 default-nameserver，用内置服务器解析它们的地址",
        "enhanced-mode-ignored" => "enhanced-mode 只支持 fake-ip，这项设置不生效",
        "listen-ignored" => "listen 不生效：Ferry 只在 TUN 模式里应答 DNS",
        "unknown-key" => "有不支持的设置项，不生效",
        "dns-enable-ignored" => "enable: false 不生效：Ferry 总是用自己的 DNS，按这一节的设置解析",
        "fake-ip-filter-mode-unknown" => "fake-ip-filter-mode 写法不认识，按 blacklist 处理",
        "nameserver-unsupported" => "有 DNS 服务器的写法不支持，已跳过",
        "nameserver-option-ignored" => "DNS 服务器后面的部分选项不生效",
        "nameserver-in-fake-ip-range" => "DNS 服务器的地址落在 fake-ip 网段里，查询会绕回 Ferry 自己",
        "nameserver-must-be-direct" => "proxy-server-nameserver 和 default-nameserver 只能直连，要求走代理的条目已跳过",
        "nameserver-needs-dialer" => "要求走代理或规则的 DNS 服务器无法按要求发出，已跳过（不会改为直连）",
        "default-nameserver-not-ip" => "default-nameserver 必须写 IP 地址，按域名写的已跳过",
        "policy-key-empty" => "nameserver-policy 有一条的键是空的，已忽略",
        "domain-set-unsupported" => "nameserver-policy 等处用到的 geosite / rule-set 无法查询，可能属于它的域名按 on-policy-unavailable 处理（默认不解析，也不发给别的服务器）",
        "domain-set-missing" => "nameserver-policy 等处用到的 geosite 分类或规则集不存在或没有数据，无法判断域名是否属于它；可能属于它的域名按 on-policy-unavailable 处理（默认不解析，也不发给别的服务器）",
        "domain-set-pending" => "nameserver-policy 等处用到的规则集还没有载入；载入前可能属于它的域名按 on-policy-unavailable 处理（默认不解析，也不发给别的服务器），载入后自动恢复",
        "domain-set-not-domains" => "nameserver-policy 等处用到的规则集是 IP 网段类型，匹配不到任何域名",
        "geosite-pending" => "GEOSITE 数据还没有下载；下载前可能属于这些分类的域名按 on-policy-unavailable 处理（默认不解析，也不发给别的服务器），下载后自动恢复",
        "on-policy-unavailable-unknown" => "on-policy-unavailable 只能写 reject、policy 或 skip，按 reject 处理",
        "policy-no-usable-server" => "nameserver-policy 有一条没有可用的服务器，匹配它的域名会解析失败（不会改问别的服务器）",
        "server-names-itself" => "nameserver-policy 让某个 DNS 服务器解析它自己的域名，这一点不生效（服务器域名只用 default-nameserver 解析）",
        "fake-ip-range-reserved" => "fake-ip-range 和保留地址重叠，无法使用",
        "fake-ip-range-overlaps-local" => "fake-ip-range 和局域网地址重叠，这个网段里的局域网设备会连不上",
        "fake-ip-range-invalid" => "fake-ip-range 写法不对",
        "fake-ip-range-kept" => "fake-ip 网段运行中不能更换，重启内核后生效",
        "fake-ip-range6-not-local" => "fake-ip-range6 不在 fc00::/7 内，这个网段里的真实主机会连不上",
        "fake-ip-range6-unused" => "fake-ip-range6 只在 IPv6 策略为 proxy 时使用，现在不生效",
        "fake-ip-range6-invalid" => "fake-ip-range6 写法不对",
        "no-usable-nameserver" => "nameserver 里没有一个能用的服务器",
        "fallback-filter-unused" => "写了 fallback-filter 但没有 fallback 服务器，不生效",
        "fallback-unusable" => "fallback 服务器都用不了，需要 fallback 结果的域名会解析失败（不会改用主服务器的结果）",
        "fallback-geoip-unavailable" => "还没有 GeoIP 数据库，fallback-filter.geoip 无法判断，非私有地址的结果都以 fallback 为准",
        "fallback-filter-ipcidr-invalid" => "fallback-filter.ipcidr 有一项写法不对，已忽略",
        "proxy-server-policy-unused" => "写了 proxy-server-nameserver-policy 但没有 proxy-server-nameserver，不生效",
        "proxy-server-nameserver-unusable" => "proxy-server-nameserver 一个都用不了，按域名写的代理服务器将无法连接",
        "respect-rules-needs-proxy-server-nameserver" => "开了 respect-rules 就必须写 proxy-server-nameserver，否则代理服务器的域名要经它自己去解析",
        "respect-rules-needs-dialer" => "respect-rules 需要按规则发出查询，但这一功能不可用",
        _ => return format!("DNS：{}", problem.message),
    };
    format!("DNS：{what}（{}）", problem.message)
}

// ---------------------------------------------------------------- network

/// How often [`watch_network`] looks at the interfaces.
pub const NETWORK_CHECK_EVERY: Duration = Duration::from_secs(5);

/// The machine's network as far as answers depend on it: every address of
/// every interface that is up, loopback and link-local IPv6 left out.
pub type Fingerprint = BTreeSet<(String, IpAddr)>;

/// Reads the interface addresses (`getifaddrs`, no subprocess).
pub fn fingerprint() -> Fingerprint {
    let mut out = Fingerprint::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that stays valid
    // until freeifaddrs; every pointer is checked before it is read.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return out;
        }
        let mut cursor = list;
        while !cursor.is_null() {
            let entry = &*cursor;
            cursor = entry.ifa_next;
            let up = entry.ifa_flags & (libc::IFF_UP as u32) != 0 && entry.ifa_flags & (libc::IFF_LOOPBACK as u32) == 0;
            if !up || entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(entry.ifa_name).to_string_lossy().into_owned();
            let ip = match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    IpAddr::from(u32::from_be(sin.sin_addr.s_addr).to_be_bytes())
                }
                libc::AF_INET6 => {
                    let sin6 = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                    let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if ip.segments()[0] & 0xffc0 == 0xfe80 {
                        continue; // link-local: changes with nothing that matters here
                    }
                    IpAddr::V6(ip)
                }
                _ => continue,
            };
            out.insert((name, ip));
        }
        libc::freeifaddrs(list);
    }
    out
}

/// Decides, from one look to the next, whether the network changed.
#[derive(Default)]
pub struct ChangeDetector {
    last: Option<(Fingerprint, Instant, SystemTime)>,
}

impl ChangeDetector {
    /// `seen` is the current fingerprint, `mono` and `wall` the two clocks
    /// now. A change is: different addresses, or the wall clock having run
    /// well ahead of the monotonic one (which stops while the machine
    /// sleeps), i.e. a wake from sleep. The first look is never a change.
    pub fn observe(&mut self, seen: Fingerprint, mono: Instant, wall: SystemTime) -> Option<&'static str> {
        let verdict = match &self.last {
            None => None,
            Some((before, mono0, wall0)) => {
                let slept = wall
                    .duration_since(*wall0)
                    .ok()
                    .and_then(|w| w.checked_sub(mono.duration_since(*mono0)))
                    .is_some_and(|gap| gap > Duration::from_secs(30));
                if slept {
                    Some("从休眠中唤醒")
                } else if *before != seen {
                    Some("网络地址变了")
                } else {
                    None
                }
            }
        };
        self.last = Some((seen, mono, wall));
        verdict
    }
}
