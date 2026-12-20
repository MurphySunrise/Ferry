//! Takes connections from the inbounds, decides where they go and relays them.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use ferry_common::{
    BoxStream, Host, InboundHandler, InboundKind, Network, OutboundDatagram, ProcessState, Resolver, Session, Target,
    UdpAssociation,
};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::process::{Identity, Query};
use crate::proxies::{Node, Registry, GLOBAL};
use crate::rules::{MatchInput, RuleEngine};
use crate::stats::{ConnGuard, Outcome, Stats};

/// Relay buffers start small, so the many connections that sit idle or only
/// exchange keep-alives cost little. They grow while a transfer keeps filling
/// them, so bulk transfers move in large chunks, and shrink again as soon as
/// the transfer pauses: with thousands of connections, what matters is that
/// only the ones moving data right now hold a large buffer.
const RELAY_BUF_MIN: usize = 4 * 1024;
const RELAY_BUF_MAX: usize = 64 * 1024;
/// Full reads in a row before a buffer grows to the next size.
const RELAY_GROW_AFTER: u8 = 4;
/// A grown buffer that sees no data for this long goes back to the minimum.
const RELAY_SHRINK_AFTER: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(4);
/// Most destinations one UDP association remembers reply addresses for.
const UDP_ORIGINS_MAX: usize = 1024;
/// Most destinations of one UDP association listed in the connection table
/// at once; the one silent longest makes room for a new one.
const UDP_FLOWS_MAX: usize = 128;
/// A destination of a UDP association that saw nothing sent for this long
/// leaves the connection table (it comes back with the next packet).
const UDP_FLOW_IDLE: Duration = Duration::from_secs(60);
/// How often a UDP association checks whether its socket still belongs to
/// the program it was attributed to: the port may have been closed and
/// taken by another program, or its pid reused, while the association lives.
const UDP_REIDENTIFY_EVERY: Duration = Duration::from_secs(5);
/// Pause before trying again to open a UDP tunnel that just failed to open.
const UDP_RETRY_AFTER: Duration = Duration::from_secs(3);
/// With more open connections than this, the owning program is looked up only
/// when a rule needs it: the lookup reads the kernel's whole socket table.
const IDENTIFY_FOR_DISPLAY_MAX: usize = 512;
/// How long the surviving direction may stay silent after the other one ended.
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(30);
/// Refused connections are logged once per reason in this long; a program
/// that keeps retrying would otherwise fill the log with the same line.
const REFUSAL_LOG_EVERY: Duration = Duration::from_secs(5);
/// Most distinct refusal reasons remembered for that.
const REFUSAL_REASONS_MAX: usize = 256;
/// A UDP destination that is refused (or cannot be carried) packet after
/// packet is entered in the list of ended connections once in this long.
const UDP_FAILURE_NOTE_EVERY: Duration = Duration::from_secs(30);
/// Most destinations one UDP association remembers that for.
const UDP_FAILURE_NOTES_MAX: usize = 256;

/// Reasons in the list of ended connections.
const EXPIRED_FAKE_IP: &str = "目标是已过期的假地址（fake-ip），查不到它代表哪个域名；程序重新解析域名后即可连接";
const REJECTED: &str = "规则把它交给了 REJECT";
const LAN_TO_LOCAL: &str = "局域网设备不能经代理访问本机自己的服务";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Rule = 0,
    Global = 1,
    Direct = 2,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        Some(match s.to_ascii_lowercase().as_str() {
            "rule" => Mode::Rule,
            "global" => Mode::Global,
            "direct" => Mode::Direct,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Rule => "rule",
            Mode::Global => "global",
            Mode::Direct => "direct",
        }
    }

    fn from_u8(v: u8) -> Mode {
        match v {
            1 => Mode::Global,
            2 => Mode::Direct,
            _ => Mode::Rule,
        }
    }
}

/// What kind of configuration is running. It decides what happens to a
/// connection that nothing in the configuration speaks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeState {
    /// No profile is selected, as on a fresh install: the core passes
    /// everything through directly. This is the one state in which a
    /// connection no rule matched goes out, and the interface says so.
    NoProfile,
    /// A profile is loaded. Only what its rules, its groups or the user say
    /// may go direct does; a connection no rule matches is refused.
    Profile,
    /// There is no valid configuration to run (the first load failed, or
    /// nothing has been loaded yet). Every connection is refused, in every
    /// mode, with this reason.
    Blocked(String),
}

/// Everything that is replaced as a unit when a profile is (re)loaded.
pub struct Runtime {
    pub registry: Registry,
    pub rules: RuleEngine,
    /// How many of the first rules are the user's own rather than the
    /// subscription's.
    pub custom_rules: usize,
    pub state: RuntimeState,
}

impl Runtime {
    /// A runtime that refuses everything. It has no outbounds at all, so
    /// nothing in it could carry a connection even by mistake.
    pub fn blocked(reason: impl Into<String>) -> Runtime {
        Runtime {
            registry: Registry::default(),
            rules: RuleEngine::default(),
            custom_rules: 0,
            state: RuntimeState::Blocked(reason.into()),
        }
    }
}

/// Until something is loaded, nothing passes.
impl Default for Runtime {
    fn default() -> Self {
        Runtime::blocked("内核还没有载入配置")
    }
}

/// Reverse lookup for the fake-IP pool.
pub trait FakeIp: Send + Sync {
    fn is_fake_ip(&self, ip: IpAddr) -> bool;
    fn fake_to_domain(&self, ip: IpAddr) -> Option<String>;
    /// Whether `ip` is the TUN device's own address, which the source of
    /// every connection the routes bring into the tunnel is. A connection
    /// from another address of this machine came in by strict mode's
    /// firewall rule. `None`: cannot tell.
    fn is_tunnel_address(&self, _ip: IpAddr) -> Option<bool> {
        None
    }
}

pub struct Names {
    pub resolver: Arc<dyn Resolver>,
    pub fake: Option<Arc<dyn FakeIp>>,
}

pub struct Dispatcher {
    stop: tokio::sync::watch::Sender<bool>,
    pub(crate) app_exits: ArcSwap<crate::exits::Exits>,
    pub runtime: ArcSwap<Runtime>,
    pub names: ArcSwap<Names>,
    pub stats: Arc<Stats>,
    mode: AtomicU8,
    /// Signalled when a connection of this very process arrives through TUN.
    /// Ferry's own sockets are bound to the physical interface and never
    /// enter the tunnel by routing, so this means something is steering them
    /// back in: strict mode's firewall rules failing to recognise Ferry.
    pub self_capture: Notify,
    /// When each refusal reason was last logged, and how many refusals for
    /// the same reason went unlogged since.
    refusals: Mutex<HashMap<String, (Instant, u32)>>,
    refused: AtomicU64,
    /// [`UDP_REIDENTIFY_EVERY`], in milliseconds; tests shorten it.
    udp_reidentify_ms: AtomicU64,
    /// The IPv6 policy is `direct`: TUN connections to real (not fake) IPv6
    /// addresses go out directly instead of by the rules.
    ipv6_direct: AtomicBool,
    /// The IPv6 policy `block`: see [`Dispatcher::set_ipv6_block`].
    ipv6_block: AtomicBool,
}

/// Where a connection Ferry opens for itself goes (a DNS query that
/// respects the rules): see [`Dispatcher::route_own`].
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub(crate) struct OwnRoute {
    pub node: Arc<Node>,
    /// As Clash reports it: the node first, then each enclosing group.
    pub chains: Vec<String>,
    /// The rule that decided, for logs.
    pub rule: String,
}

struct Route {
    node: Arc<Node>,
    chains: Vec<String>,
    rule: String,
    payload: String,
    /// Set when the exit is DIRECT only by a group's failure policy: why.
    fallback: Option<String>,
}

/// A connection that is not carried, and why. This is not the user's own
/// REJECT, which is a route like any other: it is the configuration having
/// nothing usable for the connection.
struct Refusal {
    /// For the user; refusals with the same reason share one log line.
    reason: String,
    /// The rule that sent the connection there, if one did.
    rule: Option<String>,
    /// The same as (rule type, payload, policy), for the connection list.
    decided: Option<(String, String, String)>,
}

impl Refusal {
    /// Enters the refused connection in the list of ended connections.
    fn record(&self, stats: &Stats, session: Session, association: Option<Uuid>) {
        let (chains, kind, payload) = match &self.decided {
            Some((kind, payload, policy)) => (vec![policy.clone()], kind.clone(), payload.clone()),
            None => (Vec::new(), String::new(), String::new()),
        };
        stats.record_unrouted(session, chains, kind, payload, association, Outcome::Refused, &self.reason);
    }
}

enum Decision {
    Go(Route),
    Refuse(Refusal),
}

impl Dispatcher {
    pub(crate) fn stop(&self) {
        self.stop.send_replace(true);
    }

    pub(crate) fn stopping(&self) -> bool {
        *self.stop.borrow()
    }

    pub(crate) async fn until_stop(&self) {
        let _ = self.stop.subscribe().wait_for(|v| *v).await;
    }

    pub fn new(names: Names, stats: Arc<Stats>) -> Dispatcher {
        Dispatcher {
            stop: tokio::sync::watch::channel(false).0,
            runtime: ArcSwap::from_pointee(Runtime::default()),
            app_exits: ArcSwap::from_pointee(Default::default()),
            names: ArcSwap::from_pointee(names),
            stats,
            mode: AtomicU8::new(Mode::Rule as u8),
            self_capture: Notify::new(),
            refusals: Mutex::new(HashMap::new()),
            refused: AtomicU64::new(0),
            udp_reidentify_ms: AtomicU64::new(UDP_REIDENTIFY_EVERY.as_millis() as u64),
            ipv6_direct: AtomicBool::new(false),
            ipv6_block: AtomicBool::new(false),
        }
    }

    /// Sets whether TUN connections to real IPv6 addresses go out directly
    /// (the IPv6 policy `direct`) or by the rules like IPv4 (`proxy`).
    pub fn set_ipv6_direct(&self, direct: bool) {
        self.ipv6_direct.store(direct, Ordering::Relaxed);
    }

    /// Sets whether IPv6 destinations are refused (the IPv6 policy `block`):
    /// a connection or a UDP packet to an IPv6 address is then refused
    /// before anything is dialled, whichever entry it came through (the
    /// mixed port, a listener, TUN, Ferry's own connections), in every
    /// mode and whatever the rules or a listener's proxy say. IPv4-mapped
    /// addresses are IPv4 and are not affected.
    pub fn set_ipv6_block(&self, block: bool) {
        self.ipv6_block.store(block, Ordering::Relaxed);
    }

    /// Whether IPv6 destinations are being refused; see
    /// [`set_ipv6_block`](Self::set_ipv6_block).
    pub fn ipv6_block(&self) -> bool {
        self.ipv6_block.load(Ordering::Relaxed)
    }

    /// Routes a connection Ferry itself opens, exactly as one from an
    /// application would be routed: mode, rules, groups and their failure
    /// policies, the blocked state. `Err` is the refusal, for the caller to
    /// fail with; nothing in here falls back to a direct connection.
    ///
    /// The session's target should be an IP address (with the name, if any,
    /// in `sniffed_host`): a rule that needs an address then never makes
    /// this resolve anything.
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub(crate) async fn route_own(&self, session: &mut Session) -> Result<OwnRoute, String> {
        let rt = self.runtime.load_full();
        match self.route(&rt, session).await {
            Decision::Go(route) => {
                let rule = if route.payload.is_empty() { route.rule } else { format!("{}({})", route.rule, route.payload) };
                Ok(OwnRoute { node: route.node, chains: route.chains, rule })
            }
            Decision::Refuse(refusal) => Err(match refusal.rule {
                Some(rule) => format!("{}（规则 {rule}）", refusal.reason),
                None => refusal.reason,
            }),
        }
    }

    /// Where the policy (proxy or group) `name` leads right now, for
    /// connections Ferry opens for itself. `Err`: why it cannot be used.
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub(crate) fn route_named(&self, name: &str) -> Result<OwnRoute, String> {
        let rt = self.runtime.load();
        if let RuntimeState::Blocked(why) = &rt.state {
            return Err(format!("没有可用的配置：{why}"));
        }
        match rt.registry.route(name) {
            Ok(resolved) => Ok(OwnRoute { node: resolved.node, chains: resolved.chain, rule: format!("指定 {name}") }),
            Err(failure) => Err(failure.reason),
        }
    }

    fn udp_reidentify_every(&self) -> Duration {
        Duration::from_millis(self.udp_reidentify_ms.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(crate) fn set_udp_reidentify_every(&self, every: Duration) {
        self.udp_reidentify_ms.store(every.as_millis() as u64, Ordering::Relaxed);
    }

    /// How many connections (and UDP packets) were refused because the
    /// configuration had nothing usable for them.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    pub fn mode(&self) -> Mode {
        Mode::from_u8(self.mode.load(Ordering::Relaxed))
    }

    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(mode as u8, Ordering::Relaxed);
    }

    /// Swaps a fake IP back to the domain it stands for. `Err` means the
    /// address is in the fake range but no longer mapped, so the connection
    /// cannot be routed anywhere meaningful.
    fn restore_domain(&self, target: &Target) -> Result<Option<Target>, ()> {
        let Host::Ip(ip) = target.host else { return Ok(None) };
        let names = self.names.load();
        let Some(fake) = names.fake.as_ref() else { return Ok(None) };
        if !fake.is_fake_ip(ip) {
            return Ok(None);
        }
        match fake.fake_to_domain(ip) {
            Some(domain) => Ok(Some(Target::domain(domain, target.port))),
            None => Err(()),
        }
    }

    /// Decides where a connection goes. Every way to a direct connection in
    /// here is one the user asked for: direct mode, a rule or a group member
    /// naming DIRECT, a group's failure policy, or having no profile at all.
    /// Whatever else cannot be routed is refused.
    async fn route(&self, rt: &Runtime, session: &mut Session) -> Decision {
        self.route_keeping(rt, session, &[]).await
    }

    /// [`route`](Self::route) for a UDP flow under way that went out through
    /// the chain `keep`: a load-balancing group the flow reaches again keeps
    /// the member it gave it (see [`Registry::route_keeping`]).
    async fn route_keeping(&self, rt: &Runtime, session: &mut Session, keep: &[String]) -> Decision {
        if let RuntimeState::Blocked(why) = &rt.state {
            return Decision::Refuse(Refusal { reason: format!("没有可用的配置：{why}"), rule: None, decided: None });
        }
        let to = |name: &str, kind: &str, payload: &str| match rt.registry.route_keeping(name, keep) {
            Ok(resolved) => Decision::Go(Route {
                node: resolved.node,
                chains: resolved.chain,
                rule: kind.to_string(),
                payload: payload.to_string(),
                fallback: resolved.fallback.map(|f| f.reason),
            }),
            Err(failure) => Decision::Refuse(Refusal {
                reason: failure.reason,
                rule: Some(if payload.is_empty() { format!("{kind} → {name}") } else { format!("{kind}({payload}) → {name}") }),
                decided: Some((kind.to_string(), payload.to_string(), name.to_string())),
            }),
        };
        // The IPv6 policy `block` comes before everything else that could
        // send the connection somewhere.
        if self.ipv6_block.load(Ordering::Relaxed) {
            if let Host::Ip(IpAddr::V6(ip)) = session.target.host {
                if ip.to_ipv4_mapped().is_none() {
                    return Decision::Refuse(Refusal {
                        reason: "IPv6 已设为阻止（dns.ipv6-policy: block），不连接 IPv6 地址".to_string(),
                        rule: Some("IPv6 → block".to_string()),
                        decided: Some(("IPv6".to_string(), "block".to_string(), "REJECT".to_string())),
                    });
                }
            }
        }
        // Protected traffic may never use a group fallback, another
        // listener policy, IPv6-direct, global mode or the no-profile default.
        if let Some((app, pin)) = self.app_exits.load().matched(session) {
            let refuse = |why: &str| Decision::Refuse(Refusal {
                reason: format!("{} 出口保护：{why}", app.label()),
                rule: Some(format!("{} → {}", app.label(), pin.name)),
                decided: Some(("AppExit".into(), app.label().into(), "REJECT".into())),
            });
            if app == crate::exits::App::Claude && session.network == Network::Udp {
                return refuse("禁止 UDP，应用可改用 TCP");
            }
            if session.special_proxy.as_ref().is_some_and(|p| p != &pin.name) {
                return refuse("独立监听器的出口与指定出口冲突");
            }
            if !pin.valid(&rt.registry, app) {
                return refuse("节点不可用或配置已变化，请核对后重新确认");
            }
            return match to(&pin.name, "AppExit", app.label()) {
                Decision::Go(route) if route.fallback.is_none()
                    && !matches!(route.node.outbound.kind(), "Direct" | "Reject")
                    && rt.registry.exit_ids.get(&route.node.name).is_some_and(|id| pin.members.contains(id)) =>
                    Decision::Go(route),
                _ => refuse("没有可用的已确认出口，连接已停止"),
            };
        }
        // A listener with its own proxy sends everything there, in every
        // mode and past every rule; if that proxy cannot carry it, nothing
        // else does.
        if let Some(proxy) = &session.special_proxy {
            return to(proxy, "Listener", session.inbound_name.as_deref().unwrap_or_default());
        }
        // The IPv6 policy `direct`: what TUN captures towards a real IPv6
        // address (the DNS layer handed the application a real AAAA answer)
        // goes out directly, as the user chose. Fake IPv6 addresses were
        // turned back into names before this point and follow the rules.
        if session.inbound == InboundKind::Tun && self.ipv6_direct.load(Ordering::Relaxed) {
            if let Host::Ip(IpAddr::V6(ip)) = session.target.host {
                if ip.to_ipv4_mapped().is_none() {
                    return to("DIRECT", "IPv6", "direct");
                }
            }
        }
        match self.mode() {
            Mode::Direct => return to("DIRECT", "Direct", ""),
            Mode::Global => return to(GLOBAL, "Global", ""),
            Mode::Rule => {}
        }

        let domain = session.target.domain_str().or(session.sniffed_host.as_deref()).map(str::to_owned);
        let process = session.process.clone();
        let process_path = session.process_path.clone();
        let process_origin = session.process_origin.clone();
        let mut input = MatchInput {
            domain: domain.as_deref(),
            ip: session.target.socket_addr().map(|a| a.ip()).or(session.resolved_ip),
            ip_lazy: false,
            src: session.source,
            dst_port: session.target.port,
            network: session.network,
            process: process.as_deref(),
            process_path: process_path.as_deref(),
            process_origin: process_origin.as_ref().map(|(name, path)| (name.as_str(), path.as_str())),
            // An empty lookup for a TUN datagram does not prove that it
            // came from outside this machine. The kernel may omit the owner.
            // Keep earlier program rules pending instead of assuming a miss.
            process_hidden: matches!(session.process_state, ProcessState::Denied | ProcessState::Ambiguous(_))
                || (session.inbound == InboundKind::Tun
                    && session.network == Network::Udp
                    && session.process_state == ProcessState::Unknown),
        };
        let mut hit = rt.rules.lookup(&input);
        if let (None, Some(name)) = (input.ip, input.domain) {
            if rt.rules.wants_ip(hit.rule()) {
                let resolver = self.names.load().resolver.clone();
                match tokio::time::timeout(RESOLVE_TIMEOUT, resolver.resolve(name)).await {
                    Ok(Ok(ips)) if !ips.is_empty() => {
                        let ip = ips.iter().find(|ip| ip.is_ipv4()).copied().unwrap_or(ips[0]);
                        session.resolved_ip = Some(ip);
                        input.ip = Some(ip);
                        input.ip_lazy = true;
                        hit = rt.rules.lookup(&input);
                    }
                    _ => debug!("规则匹配时解析 {name} 失败，跳过需要 IP 的规则"),
                }
            }
        }

        match hit.rule() {
            Some(index) => {
                let rule = rt.rules.rule(index);
                let decision = to(&rule.target, &rule.kind, &rule.payload);
                // About to leave by DIRECT, as routed just now (by the rule
                // itself, a group's selection or a failure policy). If a
                // rule before this one could not be evaluated (its rule set
                // is not loaded, the line cannot be read) and names a
                // policy that would not send the connection out by DIRECT
                // as things stand, the connection may have been meant for
                // that policy: it is refused instead. Asked here, per
                // connection, because selections, test results and failure
                // policies change while the configuration runs.
                let direct = matches!(&decision, Decision::Go(route) if route.node.outbound.kind() == "Direct");
                match direct.then(|| hit.hold(&|policy| rt.registry.only_direct(policy))).flatten() {
                    Some(held) => {
                        let stand_in = rt.rules.rule(held);
                        to(&stand_in.target, &stand_in.kind, &stand_in.payload)
                    }
                    None => decision,
                }
            }
            // Nothing speaks for this connection. Without a profile the core
            // is a pass-through; with one, a connection the profile says
            // nothing about does not get out on its own.
            None => match rt.state {
                RuntimeState::NoProfile => to("DIRECT", "Match", ""),
                _ => Decision::Refuse(Refusal {
                    reason: "没有规则匹配，配置里也没有兜底的 MATCH 规则".to_string(),
                    rule: None,
                    decided: None,
                }),
            },
        }
    }

    /// Counts a refusal and says whether to log it now: `Some(n)` at most
    /// once per reason every few seconds, with `n` the refusals for that
    /// reason that went unlogged since the last line.
    fn note_refusal(&self, reason: &str, now: Instant) -> Option<u32> {
        self.refused.fetch_add(1, Ordering::Relaxed);
        let mut seen = self.refusals.lock();
        if seen.len() >= REFUSAL_REASONS_MAX && !seen.contains_key(reason) {
            seen.retain(|_, (at, _)| now.duration_since(*at) < REFUSAL_LOG_EVERY);
            if seen.len() >= REFUSAL_REASONS_MAX {
                seen.clear();
            }
        }
        match seen.get_mut(reason) {
            Some((at, unlogged)) if now.duration_since(*at) < REFUSAL_LOG_EVERY => {
                *unlogged += 1;
                None
            }
            Some((at, unlogged)) => {
                *at = now;
                Some(std::mem::take(unlogged))
            }
            None => {
                seen.insert(reason.to_string(), (now, 0));
                Some(0)
            }
        }
    }

    /// Logs a refused connection with its reason.
    fn report_refusal(&self, session: &Session, target: &Target, refusal: &Refusal) {
        let Some(unlogged) = self.note_refusal(&refusal.reason, Instant::now()) else { return };
        let rule = refusal.rule.as_ref().map(|r| format!("（规则 {r}）")).unwrap_or_default();
        let more = match unlogged {
            0 => String::new(),
            n => format!("；此前另有 {n} 个连接因同样原因被拒绝"),
        };
        warn!(
            "[{}] {} → {} 已拒绝：{}{rule}{more}",
            session.network.as_str().to_ascii_uppercase(),
            session.source,
            target,
            refusal.reason
        );
    }

    /// Finds out which program is behind the session: for rules that route by
    /// program, and so that the connection list can say whose traffic it is.
    /// The kernel is consulted once per connection or UDP association. Under
    /// heavy load the lookup is kept only where a rule depends on it.
    ///
    /// `remote` is where the application's socket is connected to, when the
    /// caller knows it from the packet (TUN: the destination as the
    /// application addressed it, before a fake IP is turned back into a
    /// name). The mixed port and listeners give their own address in
    /// `session.inbound_addr` instead.
    ///
    /// Sets `session.process_state`; a program is named only when the
    /// kernel's tables point at one program without doubt (see
    /// [`crate::process`]), so program rules never match on a guess.
    ///
    /// Returns false for a connection that must not be carried at all: one
    /// that Ferry itself opened and that came back in through TUN. Relaying
    /// it would open another connection that comes back the same way.
    ///
    /// `since`: a reading of the socket table made at or after this moment
    /// will do (see [`crate::process::identify_since`]); the moment the
    /// connection was seen, so that connections arriving together share one
    /// reading of the table.
    #[must_use]
    fn identify(&self, rt: &Runtime, session: &mut Session, remote: Option<SocketAddr>, since: Instant) -> bool {
        let decides_route = self.app_exits.load().enabled()
            || (self.mode() == Mode::Rule && session.special_proxy.is_none() && rt.rules.uses_process());
        session.process = None;
        session.process_path = None;
        session.process_pid = None;
        session.process_origin = None;
        // Under TUN the lookup also guards against the loop described above,
        // so it is never skipped there.
        if !decides_route && session.inbound != InboundKind::Tun && self.stats.count() > IDENTIFY_FOR_DISPLAY_MAX {
            session.process_state = ProcessState::Skipped;
            return true;
        }
        let remote = match (session.inbound, session.network) {
            (InboundKind::Tun, _) => remote,
            (_, Network::Tcp) => session.inbound_addr,
            // A SOCKS5 client's UDP socket is connected to the relay port, if
            // at all, which the session does not carry.
            (_, Network::Udp) => None,
        };
        let mut found =
            crate::process::identify_since(&Query { network: session.network, local: session.source, remote }, since);
        if found == Identity::Unknown && session.network == Network::Udp {
            // A SOCKS5 UDP association is also known by its TCP control
            // connection: the application that asked for it.
            if let Some(control) = session.control_source {
                let query = Query { network: Network::Tcp, local: control, remote: session.inbound_addr };
                found = crate::process::identify_since(&query, since);
            }
        }
        let me = std::process::id();
        let mine = match &found {
            Identity::Found(p) => p.pid == me,
            Identity::Ambiguous(all) => all.iter().any(|p| p.pid == me),
            _ => false,
        };
        if session.inbound == InboundKind::Tun && mine {
            self.self_capture.notify_one();
            return false;
        }
        session.process_state = match found {
            Identity::Found(info) => {
                session.process_origin = info.origin.map(|o| (o.name, o.path));
                session.process_pid = Some(info.pid);
                session.process = Some(info.name);
                session.process_path = (!info.path.is_empty()).then_some(info.path);
                ProcessState::Ok
            }
            Identity::Denied(info) => {
                // The kernel's short name is certain; only the path is missing.
                session.process_pid = Some(info.pid);
                session.process = (!info.name.is_empty()).then_some(info.name);
                ProcessState::Denied
            }
            Identity::Ambiguous(all) => ProcessState::Ambiguous(all.iter().map(|p| p.label()).collect()),
            Identity::Unknown => ProcessState::Unknown,
            // The system would not let the socket tables be read: as denied
            // as it gets, with not even a pid.
            Identity::Unavailable => ProcessState::Denied,
        };
        true
    }

    /// Whether to hold a connection for its first bytes to learn the host
    /// name: only when it came addressed to a bare IP, rules are in play, and
    /// the port is one where the client speaks first.
    fn should_sniff(&self, session: &Session) -> bool {
        (self.mode() == Mode::Rule || self.app_exits.load().claude.is_some())
            && matches!(session.target.host, Host::Ip(_))
            && crate::sniff::PORTS.contains(&session.target.port)
    }

    /// With "allow LAN" on, other machines can use the mixed port. They must
    /// not be able to use it to reach services that listen only on this
    /// machine's loopback interface (the control API among them), which is
    /// what a direct connection to 127.0.0.1 or to a name resolving there
    /// would do. Local applications are not restricted, and neither is TUN,
    /// whose traffic always originates on this machine.
    async fn forbidden_for_remote_client(&self, session: &Session, route: &Route) -> bool {
        if session.inbound == InboundKind::Tun || session.source.ip().to_canonical().is_loopback() {
            return false;
        }
        if route.node.outbound.kind() != "Direct" {
            return false; // the far end of a proxy has its own loopback
        }
        let local = |ip: IpAddr| {
            let ip = ip.to_canonical();
            ip.is_loopback() || ip.is_unspecified()
        };
        match &session.target.host {
            Host::Ip(ip) => local(*ip),
            Host::Domain(name) => {
                if let Some(ip) = session.resolved_ip {
                    if local(ip) {
                        return true;
                    }
                }
                let resolver = self.names.load().resolver.clone();
                match tokio::time::timeout(RESOLVE_TIMEOUT, resolver.resolve(name)).await {
                    Ok(Ok(ips)) => ips.into_iter().any(local),
                    // Unresolvable here means the direct dial fails too.
                    _ => false,
                }
            }
        }
    }

    /// Notes how a TUN connection got into the tunnel (see
    /// [`Session::steered`]).
    fn note_takeover(&self, session: &mut Session) {
        if session.inbound != InboundKind::Tun {
            return;
        }
        session.addressed = session.target.socket_addr();
        let names = self.names.load();
        session.steered = names.fake.as_ref().and_then(|f| f.is_tunnel_address(session.source.ip())).map(|own| !own);
    }

    // A reload closes connections already present in Stats, but cannot
    // see pending routes (e.g. sniffing or opening a UDP tunnel). Register
    // first, then check the exact snapshots, including same-name changes.
    fn current_route(&self, rt: &Arc<Runtime>, exits: &Arc<crate::exits::Exits>) -> bool {
        Arc::ptr_eq(rt, &self.runtime.load()) && Arc::ptr_eq(exits, &self.app_exits.load())
    }

    fn log_route(session: &Session, route: &Route) {
        let via = route.chains.iter().rev().cloned().collect::<Vec<_>>().join(" → ");
        let rule = if route.payload.is_empty() {
            route.rule.clone()
        } else {
            format!("{}({})", route.rule, route.payload)
        };
        let mut what = session.target.to_string();
        if let Some(host) = &session.sniffed_host {
            what = format!("{what}（{host}）");
        }
        let who = match (&session.process, &session.process_origin) {
            (Some(name), Some((origin, _))) => format!("{} [{name}，来自 {origin}]", session.source),
            (Some(name), None) => format!("{} [{name}]", session.source),
            (None, _) => match &session.process_state {
                ProcessState::Ambiguous(all) => format!("{} [程序不确定：{}]", session.source, all.join("、")),
                _ => session.source.to_string(),
            },
        };
        let via = match &route.fallback {
            Some(why) => format!("{via}（{why}，按失败策略直连）"),
            None => via,
        };
        info!(
            "[{}] {} → {}  规则 {}  经由 {}",
            session.network.as_str().to_ascii_uppercase(),
            who,
            what,
            rule,
            via
        );
    }
}

#[async_trait]
impl InboundHandler for Dispatcher {
    async fn stopped(&self) {
        self.until_stop().await;
    }

    async fn handle_tcp(&self, stream: BoxStream, session: Session) {
        tokio::select! {
            biased;
            _ = self.until_stop() => {},
            _ = self.relay_tcp(stream, session) => {},
        }
    }

    async fn handle_udp(&self, assoc: Box<dyn UdpAssociation>, session: Session) {
        tokio::select! {
            biased;
            _ = self.until_stop() => {},
            _ = self.relay_udp(assoc, session) => {},
        }
    }
}

impl Dispatcher {
    async fn relay_tcp(&self, mut stream: BoxStream, mut session: Session) {
        // The application's socket was in the kernel's table by now.
        let seen = Instant::now();
        // Where the application's socket is connected, as it addressed it.
        let addressed = session.target.socket_addr();
        self.note_takeover(&mut session);
        match self.restore_domain(&session.target) {
            Ok(Some(target)) => session.target = target,
            Ok(None) => {}
            Err(()) => {
                debug!("[TCP] {} → {} 是已过期的 fake-ip，丢弃", session.source, session.target);
                self.stats.record_unrouted(session, Vec::new(), String::new(), String::new(), None, Outcome::Refused, EXPIRED_FAKE_IP);
                return;
            }
        }
        let exits = self.app_exits.load_full();
        let rt = self.runtime.load_full();
        // Before sniffing: a program that sends its request and closes at
        // once may be gone from the socket table a moment later.
        if !self.identify(&rt, &mut session, addressed, seen) {
            debug!("[TCP] {} → {} 是 Ferry 自己的连接又回到了虚拟网卡，丢弃", session.source, session.target);
            return;
        }
        if self.should_sniff(&session) {
            let (prefix, host) = crate::sniff::peek(&mut stream).await;
            session.sniffed_host = host;
            if !prefix.is_empty() {
                stream = Box::new(crate::inbound::Prefixed { prefix, inner: stream });
            }
        }
        let route = match self.route(&rt, &mut session).await {
            Decision::Go(route) => route,
            Decision::Refuse(refusal) => {
                self.report_refusal(&session, &session.target, &refusal);
                refusal.record(&self.stats, session, None);
                return;
            }
        };
        Self::log_route(&session, &route);
        if route.node.outbound.kind() == "Reject" {
            self.stats.record_unrouted(session, route.chains, route.rule, route.payload, None, Outcome::Rejected, REJECTED);
            return;
        }
        if self.forbidden_for_remote_client(&session, &route).await {
            warn!("[TCP] 拒绝局域网设备 {} 访问本机服务 {}", session.source, session.target);
            self.stats.record_unrouted(session, route.chains, route.rule, route.payload, None, Outcome::Refused, LAN_TO_LOCAL);
            return;
        }

        let outbound = route.node.outbound.clone();
        let target = session.target.clone();
        let conn = self.stats.track(session, route.chains, route.rule, route.payload);
        if !self.current_route(&rt, &exits) {
            conn.finish(Outcome::Refused, "建立连接期间配置或应用出口已变化，请重试");
            return;
        }
        drop(exits);
        drop(rt);
        if let Some(why) = &route.fallback {
            conn.set_fallback(why);
        }
        let remote = tokio::select! {
            biased;
            _ = conn.closed() => return,
            r = tokio::time::timeout(CONNECT_TIMEOUT, ferry_common::net::noting_dial(outbound.connect_tcp(&target))) => match r {
                Ok((Ok(s), dialled)) => {
                    conn.set_connected(dialled);
                    s
                }
                Ok((Err(e), _)) => {
                    warn!("[TCP] 经 {} 连接 {} 失败：{}", outbound.name(), target, e);
                    conn.finish(Outcome::Failed, &format!("经 {} 连接失败：{e}", outbound.name()));
                    return;
                }
                Err(_) => {
                    warn!("[TCP] 经 {} 连接 {} 超时", outbound.name(), target);
                    conn.finish(
                        Outcome::Failed,
                        &format!("经 {} 连接超时：{} 秒内没有建立", outbound.name(), CONNECT_TIMEOUT.as_secs()),
                    );
                    return;
                }
            },
        };

        tokio::select! {
            biased;
            _ = conn.closed() => {}
            r = relay(stream, remote, &conn) => {
                if let Err(e) = r {
                    debug!("[TCP] {} 结束：{}", target, e);
                    conn.finish(Outcome::Error, &format!("传输中断：{e}"));
                }
            }
        }
    }

    async fn relay_udp(&self, assoc: Box<dyn UdpAssociation>, mut session: Session) {
        let seen = Instant::now();
        let assoc: Arc<dyn UdpAssociation> = Arc::from(assoc);
        session.network = Network::Udp;
        let addressed = session.target.socket_addr();
        self.note_takeover(&mut session);
        if !self.identify(&self.runtime.load_full(), &mut session, addressed, seen) {
            debug!("[UDP] {} 是 Ferry 自己的数据又回到了虚拟网卡，丢弃", session.source);
            return;
        }
        let mut identified_at = Instant::now();
        // Every destination is routed on its own, packet by packet, with the
        // configuration current at that packet; each is listed on its own
        // with its route and its bytes (see `UdpFlow`).
        let association = Uuid::new_v4();
        let flow_closed = Arc::new(Notify::new());
        let mut flows: HashMap<Target, UdpFlow> = HashMap::new();
        let origins: Origins = Arc::default();
        // One tunnel per node, replaced when it dies (a proxy server restart
        // or a network blip must not black-hole the application's socket for
        // as long as it keeps sending) and when a reload rebuilt its node.
        let mut tunnels: HashMap<String, UdpTunnel> = HashMap::new();
        let mut next_tunnel = 0u64;
        // After a failed attempt, packets for that node are dropped for a
        // moment instead of each one waiting on a new connection attempt.
        let mut retry_at: HashMap<String, tokio::time::Instant> = HashMap::new();
        let mut readers = tokio::task::JoinSet::new();
        let mut swept_at = Instant::now();
        // When a destination that is not carried was last entered in the
        // list of ended connections: once in a while, not per packet.
        let mut failure_notes: HashMap<Target, Instant> = HashMap::new();
        let note_failure = |failure_notes: &mut HashMap<Target, Instant>, target: &Target| -> bool {
            let now = Instant::now();
            if failure_notes.get(target).is_some_and(|at| now.duration_since(*at) < UDP_FAILURE_NOTE_EVERY) {
                return false;
            }
            if failure_notes.len() >= UDP_FAILURE_NOTES_MAX {
                failure_notes.retain(|_, at| now.duration_since(*at) < UDP_FAILURE_NOTE_EVERY);
                if failure_notes.len() >= UDP_FAILURE_NOTES_MAX {
                    failure_notes.clear();
                }
            }
            failure_notes.insert(target.clone(), now);
            true
        };

        loop {
            let (data, dst) = tokio::select! {
                r = assoc.recv() => match r {
                    Ok(p) => p,
                    Err(_) => break,
                },
                _ = flow_closed.notified() => {
                    // Closed from the API or by a change of selection: the
                    // destination is routed afresh by its next packet.
                    let closed: Vec<Target> = flows.iter().filter(|(_, f)| f.conn.is_closed()).map(|(t, _)| t.clone()).collect();
                    for target in closed {
                        if let Some(flow) = flows.remove(&target) {
                            forget(&origins, &flow.conn);
                        }
                    }
                    continue;
                }
            };
            // JoinSet retains finished/aborted tasks until joined. A client
            // can keep this association alive through many tunnel retries.
            while readers.try_join_next().is_some() {}
            let exits = self.app_exits.load_full();
            let rt = self.runtime.load_full();

            // The socket behind the association may have changed hands: a
            // SOCKS5 client sending from a new socket, or the port closed and
            // taken by another program (or its pid reused) while this
            // association lives. Look again rather than keep a stale owner.
            let moved = assoc.source().filter(|source| *source != session.source);
            let every = self.udp_reidentify_every();
            if moved.is_some() || identified_at.elapsed() >= every {
                // Only a reading made after this packet arrived will do,
                // for the periodic check too: the port may have passed to
                // another program since any earlier reading, which would
                // still show the old owner (P5 item 07). Checks that arrive
                // together still share one reading.
                if let Some(source) = moved {
                    session.source = source;
                }
                let since = Instant::now();
                let before = owner(&session);
                let previous_pid = session.process_pid;
                if !self.identify(&rt, &mut session, dst.socket_addr(), since) {
                    debug!("[UDP] {} 是 Ferry 自己的数据又回到了虚拟网卡，丢弃", session.source);
                    break;
                }
                identified_at = Instant::now();
                let after = owner(&session);
                if moved.is_some() || previous_pid != session.process_pid || after != before {
                    info!("[UDP] 来源或所属程序变了，当前来源 {}，程序 {} → {}", session.source, describe_owner(&before), describe_owner(&after));
                    // A tunnel can still receive replies addressed to the previous
                    // sender. Stop its reader before using the new attribution,
                    // even when the new socket belongs to the same executable.
                    readers.shutdown().await;
                    tunnels.clear();
                    retry_at.clear();
                    failure_notes.clear();
                    for (_, flow) in flows.drain() {
                        flow.conn.finish(Outcome::Closed, "来源或所属程序变了，之后的数据记在新的一行");
                        forget(&origins, &flow.conn);
                    }
                }
            }

            let mut packet_session = session.clone();
            if packet_session.inbound == InboundKind::Tun {
                packet_session.addressed = dst.socket_addr();
            }
            let out_target = match self.restore_domain(&dst) {
                Ok(Some(t)) => t,
                Ok(None) => dst.clone(),
                Err(()) => {
                    if note_failure(&mut failure_notes, &dst) {
                        packet_session.target = dst.clone();
                        self.stats.record_unrouted(packet_session, Vec::new(), String::new(), String::new(), Some(association), Outcome::Refused, EXPIRED_FAKE_IP);
                    }
                    continue;
                }
            };
            packet_session.target = out_target.clone();
            // The packet is routed afresh, so rules, reloads and selections
            // apply to flows under way; but a flow keeps the member a
            // load-balancing group gave it when it began (see `UdpFlow`).
            let keep: &[String] = match flows.get(&out_target) {
                // A flow closed from outside (the API, a group's selection
                // or failure policy changing) starts over as a new one.
                Some(flow) if !flow.repick && !flow.conn.is_closed() => &flow.chains,
                _ => &[],
            };
            let route = match self.route_keeping(&rt, &mut packet_session, keep).await {
                Decision::Go(route) => route,
                Decision::Refuse(refusal) => {
                    self.report_refusal(&packet_session, &out_target, &refusal);
                    drop_flow(&mut flows, &origins, &out_target, "之后的数据被拒绝");
                    if note_failure(&mut failure_notes, &out_target) {
                        refusal.record(&self.stats, packet_session, Some(association));
                    }
                    continue;
                }
            };
            let unrouted = if route.node.outbound.kind() == "Reject" {
                Some((Outcome::Rejected, REJECTED.to_string()))
            } else if self.forbidden_for_remote_client(&packet_session, &route).await {
                Some((Outcome::Refused, LAN_TO_LOCAL.to_string()))
            } else if !route.node.outbound.supports_udp() {
                debug!("[UDP] {} 不支持 UDP，丢弃发往 {} 的数据", route.node.name, out_target);
                Some((Outcome::Refused, format!("{} 不支持 UDP，数据被丢弃（不会改走直连）", route.node.name)))
            } else {
                None
            };
            if let Some((outcome, why)) = unrouted {
                drop_flow(&mut flows, &origins, &out_target, "之后的数据不再转发");
                if note_failure(&mut failure_notes, &out_target) {
                    self.stats.record_unrouted(packet_session, route.chains, route.rule, route.payload, Some(association), outcome, &why);
                }
                continue;
            }

            if !self.current_route(&rt, &exits) {
                drop_flow(&mut flows, &origins, &out_target, "路由期间配置已变化，丢弃当前数据");
                continue;
            }
            let name = route.node.name.clone();
            if tunnels.get(&name).is_some_and(|t| !t.alive.load(Ordering::Acquire) || !Arc::ptr_eq(&t.node, &route.node)) {
                if let Some(old) = tunnels.remove(&name) {
                    old.reader.abort();
                }
            }
            let (tunnel_id, socket, alive, dialled) = match tunnels.get(&name) {
                Some(t) => (t.id, t.socket.clone(), t.alive.clone(), t.dialled),
                None => {
                    if retry_at.get(&name).is_some_and(|t| tokio::time::Instant::now() < *t) {
                        if let Some(flow) = flows.get_mut(&out_target) {
                            flow.repick = true;
                        }
                        continue;
                    }
                    let opened =
                        tokio::time::timeout(CONNECT_TIMEOUT, ferry_common::net::noting_dial(route.node.outbound.connect_udp())).await;
                    let (socket, dialled): (Arc<dyn OutboundDatagram>, _) = match opened {
                        Ok((Ok(s), dialled)) => (Arc::from(s), dialled),
                        failed => {
                            let why = match failed {
                                Ok((Err(e), _)) => format!("经 {name} 建立 UDP 通道失败：{e}"),
                                _ => format!("经 {name} 建立 UDP 通道超时：{} 秒内没有建立", CONNECT_TIMEOUT.as_secs()),
                            };
                            warn!("[UDP] {why}");
                            retry_at.insert(name.clone(), tokio::time::Instant::now() + UDP_RETRY_AFTER);
                            // The node the flow was kept on cannot be reached:
                            // its next packet is balanced like a new flow's.
                            if let Some(flow) = flows.get_mut(&out_target) {
                                flow.repick = true;
                            }
                            if note_failure(&mut failure_notes, &out_target) {
                                self.stats.record_unrouted(packet_session, route.chains, route.rule, route.payload, Some(association), Outcome::Failed, &why);
                            }
                            continue;
                        }
                    };
                    retry_at.remove(&name);
                    if !self.current_route(&rt, &exits) {
                        drop_flow(&mut flows, &origins, &out_target, "建立 UDP 通道期间出口已变化");
                        continue;
                    }
                    let alive = Arc::new(AtomicBool::new(true));
                    let id = next_tunnel;
                    next_tunnel += 1;
                    let reader = readers.spawn(udp_replies(
                        id,
                        socket.clone(),
                        alive.clone(),
                        assoc.clone(),
                        origins.clone(),
                        self.stats.clone(),
                    ));
                    tunnels.insert(
                        name.clone(),
                        UdpTunnel { id, node: route.node.clone(), socket: socket.clone(), alive: alive.clone(), reader, dialled },
                    );
                    (id, socket, alive, dialled)
                }
            };

            // This destination's entry: kept while its route stays the same,
            // replaced when it changes (rules, a reload, a selection).
            let same = flows.get(&out_target).is_some_and(|f| !f.conn.is_closed() && f.is(&route));
            if !same {
                drop_flow(&mut flows, &origins, &out_target, "路由变了（规则、配置或选择），之后的数据记在新的一行");
                if flows.len() >= UDP_FLOWS_MAX {
                    if let Some(oldest) = flows.iter().min_by_key(|(_, f)| f.last).map(|(t, _)| t.clone()) {
                        drop_flow(&mut flows, &origins, &oldest, "这个 UDP 套接字的目标太多，最久没有数据的移出列表");
                    }
                }
                Self::log_route(&packet_session, &route);
                let conn = Arc::new(self.stats.track_flow(
                    packet_session.clone(),
                    route.chains.clone(),
                    route.rule.clone(),
                    route.payload.clone(),
                    association,
                    flow_closed.clone(),
                ));
                if let Some(why) = &route.fallback {
                    conn.set_fallback(why);
                }
                conn.set_connected(dialled);
                flows.insert(out_target.clone(), UdpFlow::new(&route, conn));
            }
            if !self.current_route(&rt, &exits) {
                drop_flow(&mut flows, &origins, &out_target, "发送前配置或应用出口已变化");
                continue;
            }
            let Some(flow) = flows.get_mut(&out_target) else { continue };
            flow.last = Instant::now();
            flow.repick = false;
            let conn = flow.conn.clone();

            {
                // A socket that talks to ever more peers (DHT, P2P) must not
                // grow this without end. Starting over only costs replies
                // from long-silent peers their address rewrite.
                let mut map = origins.lock();
                let key = (tunnel_id, out_target.clone());
                if map.len() >= UDP_ORIGINS_MAX && !map.contains_key(&key) {
                    map.clear();
                }
                map.insert(key, (dst, conn.clone()));
            }
            let sent = tokio::select! {
                biased;
                _ = conn.closed() => {
                    // A partially written framed stream is no longer safe
                    // to reuse after cancellation. Reopen on the next send.
                    alive.store(false, Ordering::Release);
                    if let Some(old) = tunnels.remove(&name) {
                        old.reader.abort();
                    }
                    forget(&origins, &conn);
                    continue;
                }
                result = socket.send_to(&data, &out_target) => result,
            };
            match sent {
                Ok(()) => conn.add_upload(data.len()),
                Err(e) => {
                    debug!("[UDP] 经 {name} 发往 {out_target} 失败，下个包重建通道：{e}");
                    // Opening a UDP socket can succeed while every send
                    // fails. Let the next datagram choose a healthy member.
                    flow.repick = true;
                    alive.store(false, Ordering::Release);
                }
            }

            if swept_at.elapsed() >= UDP_FLOW_IDLE / 4 {
                swept_at = Instant::now();
                let idle: Vec<Target> =
                    flows.iter().filter(|(_, f)| f.last.elapsed() >= UDP_FLOW_IDLE).map(|(t, _)| t.clone()).collect();
                for target in idle {
                    drop_flow(&mut flows, &origins, &target, "60 秒没有发出数据，移出列表（再有数据会重新出现）");
                }
                retry_at.retain(|_, at| *at > tokio::time::Instant::now());
                let live: std::collections::HashSet<_> =
                    flows.values().map(|f| Arc::as_ptr(&f.node) as usize).collect();
                tunnels.retain(|_, tunnel| {
                    if live.contains(&(Arc::as_ptr(&tunnel.node) as usize)) {
                        return true;
                    }
                    tunnel.reader.abort();
                    false
                });
            }
        }
        readers.abort_all();
    }
}

/// Destination as sent to the outbound, per tunnel -> destination as the
/// application addressed it, and the entry its bytes count towards.
type Origins = Arc<Mutex<HashMap<(u64, Target), (Target, Arc<ConnGuard>)>>>;

/// One destination of a UDP association: the route its packets take and
/// its own entry in the connection table, so that destinations sent
/// different ways each show their real exit and their own byte counts.
///
/// It is also what a UDP flow is: protocol UDP, the application's socket
/// (the association: its source address and port, and the program found
/// behind it) and one destination as the application addressed it. A
/// load-balancing group chooses a member when the flow begins and the
/// flow keeps it (`chains`, passed to [`Registry::route_keeping`]) until
/// the flow ends: idle for [`UDP_FLOW_IDLE`], pushed out by
/// [`UDP_FLOWS_MAX`], closed (from the API, a change of selection or
/// failure policy of a group on its chain, a reload that closes
/// connections), its program changing, or the association ending. A
/// member failing its health check, or its tunnel failing to open
/// (`repick`), makes the next packet choose again.
struct UdpFlow {
    node: Arc<Node>,
    chains: Vec<String>,
    rule: String,
    payload: String,
    conn: Arc<ConnGuard>,
    last: Instant,
    /// The tunnel through the flow's node could not be opened: route the
    /// next packet without keeping the member.
    repick: bool,
}

impl UdpFlow {
    fn new(route: &Route, conn: Arc<ConnGuard>) -> UdpFlow {
        UdpFlow {
            node: route.node.clone(),
            chains: route.chains.clone(),
            rule: route.rule.clone(),
            payload: route.payload.clone(),
            conn,
            last: Instant::now(),
            repick: false,
        }
    }

    /// Whether `route` is the route this flow was opened with.
    fn is(&self, route: &Route) -> bool {
        Arc::ptr_eq(&self.node, &route.node) && self.chains == route.chains && self.rule == route.rule && self.payload == route.payload
    }
}

/// One outbound socket of a UDP association.
struct UdpTunnel {
    id: u64,
    /// The node it was opened through. A reload builds new nodes; a tunnel
    /// of a node that is no longer the one routed to is not used again.
    node: Arc<Node>,
    socket: Arc<dyn OutboundDatagram>,
    alive: Arc<AtomicBool>,
    reader: tokio::task::AbortHandle,
    /// The server address it was opened to, when known.
    dialled: Option<ferry_common::DialNote>,
}

/// Removes every reply mapping that counts towards `conn`.
fn forget(origins: &Origins, conn: &Arc<ConnGuard>) {
    origins.lock().retain(|_, (_, c)| !Arc::ptr_eq(c, conn));
}

/// Takes `target`'s entry out of the connection table, if it has one;
/// `why` goes with it into the list of ended connections.
fn drop_flow(flows: &mut HashMap<Target, UdpFlow>, origins: &Origins, target: &Target, why: &str) {
    if let Some(flow) = flows.remove(target) {
        flow.conn.finish(Outcome::Closed, why);
        forget(origins, &flow.conn);
    }
}

/// Who a session is attributed to, for telling whether that changed.
type Owner = (Option<String>, Option<String>, Option<(String, String)>, ProcessState);

fn owner(session: &Session) -> Owner {
    (session.process.clone(), session.process_path.clone(), session.process_origin.clone(), session.process_state.clone())
}

fn describe_owner(owner: &Owner) -> String {
    match owner {
        (Some(name), ..) => name.clone(),
        (None, _, _, state) => format!("（{}）", state.as_str()),
    }
}

/// Copies replies from one outbound socket back to the application, and
/// counts them towards the destination they come from. Clears `alive` when
/// the socket stops delivering, which makes the sender replace it.
async fn udp_replies(
    tunnel: u64,
    socket: Arc<dyn OutboundDatagram>,
    alive: Arc<AtomicBool>,
    assoc: Arc<dyn UdpAssociation>,
    origins: Origins,
    stats: Arc<Stats>,
) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(_) => {
                alive.store(false, Ordering::Release);
                return;
            }
        };
        // The app must see the reply coming from the address it sent to (the
        // fake IP under TUN, the name a SOCKS5 client gave), and its bytes
        // count towards that destination's entry. Outbounds report a reply
        // to a name as coming from that name (DIRECT and the protocols whose
        // packets carry no address know it from the socket or stream it came
        // in on; the others give each name an association of its own), so
        // the reply is matched by exactly the destination it was sent to.
        // Anything else is not guessed at, by port or otherwise: it goes to
        // the app as it came and counts towards no entry.
        let from = match from.host {
            Host::Ip(IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
                Some(v4) => Target::ip(IpAddr::V4(v4), from.port),
                None => from,
            },
            _ => from,
        };
        let found = origins.lock().get(&(tunnel, from.clone())).cloned();
        let (origin, conn) = match found {
            Some((origin, conn)) => (origin, Some(conn)),
            None => (from, None),
        };
        if conn.as_ref().is_some_and(|c| c.is_closed()) {
            continue;
        }
        if assoc.send(&buf[..n], &origin).await.is_err() {
            return;
        }
        match conn {
            Some(conn) => conn.add_download(n),
            None => stats.add_unattributed_download(n),
        }
    }
}

/// Copies both directions until both ends are done. A clean end-of-stream on
/// one side is passed on as a half-close and the other direction keeps going
/// while it is active; an error on either side tears the whole thing down.
async fn relay(local: BoxStream, remote: BoxStream, conn: &crate::stats::Conn) -> io::Result<()> {
    let (local_r, mut local_w) = tokio::io::split(local);
    let (remote_r, mut remote_w) = tokio::io::split(remote);
    let (up_done, down_done) = (AtomicBool::new(false), AtomicBool::new(false));
    let (wake_up, wake_down) = (Notify::new(), Notify::new());

    let up = async {
        let r = pump(local_r, &mut remote_w, |n| conn.add_upload(n), &down_done, &wake_up).await;
        up_done.store(true, Ordering::Release);
        wake_down.notify_one();
        if r.is_ok() {
            let _ = remote_w.shutdown().await;
        }
        r
    };
    let down = async {
        let r = pump(remote_r, &mut local_w, |n| conn.add_download(n), &up_done, &wake_down).await;
        down_done.store(true, Ordering::Release);
        wake_up.notify_one();
        if r.is_ok() {
            let _ = local_w.shutdown().await;
        }
        r
    };
    tokio::try_join!(up, down).map(|_| ())
}

/// What one wait in [`pump`] ended with.
enum Step {
    Read(usize),
    /// The other direction finished; re-check how to wait.
    Woken,
    /// The other direction is done and this one stayed silent too long.
    Expired,
}

async fn pump<R, W>(
    mut reader: R,
    writer: &mut W,
    count: impl Fn(usize),
    peer_done: &AtomicBool,
    wake: &Notify,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUF_MIN];
    let mut full_reads = 0u8;
    loop {
        let grown = buf.len() > RELAY_BUF_MIN;
        let step = async {
            if peer_done.load(Ordering::Acquire) {
                match tokio::time::timeout(HALF_CLOSE_IDLE, reader.read(&mut buf)).await {
                    Ok(r) => r.map(Step::Read),
                    Err(_) => Ok(Step::Expired),
                }
            } else {
                tokio::select! {
                    r = reader.read(&mut buf) => r.map(Step::Read),
                    _ = wake.notified() => Ok(Step::Woken),
                }
            }
        };
        let step = if grown {
            // A grown buffer is only worth keeping while data keeps coming.
            match tokio::time::timeout(RELAY_SHRINK_AFTER, step).await {
                Ok(step) => step?,
                Err(_) => {
                    buf = vec![0u8; RELAY_BUF_MIN];
                    full_reads = 0;
                    continue;
                }
            }
        } else {
            step.await?
        };
        let n = match step {
            Step::Read(0) | Step::Expired => return Ok(()),
            Step::Read(n) => n,
            Step::Woken => continue,
        };
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        count(n);

        // Grow only for a sustained transfer: several full reads in a row.
        if n == buf.len() && buf.len() < RELAY_BUF_MAX {
            full_reads += 1;
            if full_reads >= RELAY_GROW_AFTER {
                buf.resize(buf.len() * 4, 0);
                full_reads = 0;
            }
        } else {
            full_reads = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxies::{Group, GroupKind};
    use ferry_common::{Outbound, SystemResolver};
    use tokio::io::duplex;

    /// Echoes whatever is sent, prefixed by its own name, so tests can tell
    /// which outbound a connection went through.
    struct Echo(&'static str);

    #[async_trait]
    impl Outbound for Echo {
        fn name(&self) -> &str {
            self.0
        }
        fn kind(&self) -> &'static str {
            if self.0 == "REJECT" {
                "Reject"
            } else {
                "Direct"
            }
        }
        async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
            let (a, mut b) = duplex(4096);
            let tag = format!("{}|{}|", self.0, target);
            tokio::spawn(async move {
                let _ = b.write_all(tag.as_bytes()).await;
                let mut buf = [0u8; 1024];
                while let Ok(n) = b.read(&mut buf).await {
                    if n == 0 || b.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(a))
        }
    }

    struct OneFake;
    impl FakeIp for OneFake {
        fn is_fake_ip(&self, ip: IpAddr) -> bool {
            matches!(ip, IpAddr::V4(a) if a.octets()[..2] == [198, 18])
        }
        fn fake_to_domain(&self, ip: IpAddr) -> Option<String> {
            (ip == "198.18.0.5".parse::<IpAddr>().unwrap()).then(|| "blocked.test".to_string())
        }
    }

    fn dispatcher() -> Arc<Dispatcher> {
        dispatcher_with(&["DOMAIN-SUFFIX,blocked.test,REJECT", "DOMAIN-SUFFIX,proxied.test,PROXY", "MATCH,DIRECT"])
    }

    fn dispatcher_with(rules: &[&str]) -> Arc<Dispatcher> {
        let mut registry = Registry::default();
        for n in ["DIRECT", "REJECT", "node-a", "node-b"] {
            registry.add_node(Arc::new(Echo(n)));
        }
        registry.add_group(Group::new("PROXY", GroupKind::Selector, vec!["node-a".into(), "node-b".into()]));
        registry.add_group(Group::new(GLOBAL, GroupKind::Selector, vec!["node-b".into(), "DIRECT".into()]));
        let lines: Vec<String> = rules.iter().map(|s| s.to_string()).collect();
        let (rules, report) = RuleEngine::build(&lines, &HashMap::new(), None, |t| registry.contains(t));
        assert!(report.skipped.is_empty());
        let d = Dispatcher::new(
            Names { resolver: Arc::new(SystemResolver), fake: Some(Arc::new(OneFake)) },
            Arc::new(Stats::default()),
        );
        d.runtime.store(Arc::new(Runtime { registry, rules, custom_rules: 0, state: RuntimeState::Profile }));
        Arc::new(d)
    }

    async fn talk(d: &Arc<Dispatcher>, target: Target) -> String {
        let (mut app, core_side) = duplex(4096);
        let session = Session::new(Network::Tcp, InboundKind::Http, "127.0.0.1:40000".parse().unwrap(), target);
        let d2 = d.clone();
        let task = tokio::spawn(async move { d2.handle_tcp(Box::new(core_side), session).await });
        let _ = app.write_all(b"ping").await;
        let _ = app.shutdown().await;
        let mut out = Vec::new();
        let _ = app.read_to_end(&mut out).await;
        task.await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn routes_by_rule_mode_and_selection() {
        let d = dispatcher();
        assert_eq!(talk(&d, Target::domain("x.proxied.test", 443)).await, "node-a|x.proxied.test:443|ping");
        assert_eq!(talk(&d, Target::domain("other.test", 80)).await, "DIRECT|other.test:80|ping");
        assert_eq!(talk(&d, Target::domain("blocked.test", 80)).await, "");

        d.runtime.load().registry.group("PROXY").unwrap().select("node-b");
        assert_eq!(talk(&d, Target::domain("proxied.test", 443)).await, "node-b|proxied.test:443|ping");

        d.set_mode(Mode::Global);
        assert_eq!(talk(&d, Target::domain("blocked.test", 80)).await, "node-b|blocked.test:80|ping");
        d.set_mode(Mode::Direct);
        assert_eq!(talk(&d, Target::domain("x.proxied.test", 443)).await, "DIRECT|x.proxied.test:443|ping");
    }

    async fn talk_from(d: &Arc<Dispatcher>, source: &str, inbound: InboundKind, target: Target) -> String {
        let (mut app, core_side) = duplex(4096);
        let session = Session::new(Network::Tcp, inbound, source.parse().unwrap(), target);
        let d2 = d.clone();
        let task = tokio::spawn(async move { d2.handle_tcp(Box::new(core_side), session).await });
        let _ = app.shutdown().await;
        let mut out = Vec::new();
        let _ = app.read_to_end(&mut out).await;
        task.await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn lan_clients_cannot_reach_loopback_services_through_the_proxy() {
        let d = dispatcher();
        let lan = "192.168.1.50:40000";
        let api = || Target::from_host_port("127.0.0.1", 9790);
        // A machine on the LAN: loopback targets are refused, by address and by name.
        assert_eq!(talk_from(&d, lan, InboundKind::Http, api()).await, "");
        assert_eq!(talk_from(&d, lan, InboundKind::Socks5, Target::from_host_port("::1", 80)).await, "");
        assert_eq!(talk_from(&d, lan, InboundKind::Http, Target::from_host_port("0.0.0.0", 80)).await, "");
        assert_eq!(talk_from(&d, lan, InboundKind::Http, Target::domain("localhost", 9790)).await, "");
        // Everything else still works for it, including proxied names.
        assert_eq!(talk_from(&d, lan, InboundKind::Http, Target::from_host_port("8.8.8.8", 53)).await, "DIRECT|8.8.8.8:53|");
        assert_eq!(
            talk_from(&d, lan, InboundKind::Http, Target::domain("x.proxied.test", 443)).await,
            "node-a|x.proxied.test:443|"
        );
        // Local applications and TUN are not restricted.
        assert_eq!(talk_from(&d, "127.0.0.1:40000", InboundKind::Http, api()).await, "DIRECT|127.0.0.1:9790|");
        assert_eq!(talk_from(&d, "198.18.0.1:40000", InboundKind::Tun, api()).await, "DIRECT|127.0.0.1:9790|");
        assert_eq!(talk_from(&d, "[::ffff:127.0.0.1]:40000", InboundKind::Http, api()).await, "DIRECT|127.0.0.1:9790|");
    }

    /// A UDP outbound that echoes, whose tunnels each die after two packets.
    struct FlakyUdp {
        opened: Arc<std::sync::atomic::AtomicUsize>,
    }

    struct FlakyTunnel {
        sent: std::sync::atomic::AtomicUsize,
        replies: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, Target)>>,
        tx: Mutex<Option<tokio::sync::mpsc::UnboundedSender<(Vec<u8>, Target)>>>,
    }

    #[async_trait]
    impl OutboundDatagram for FlakyTunnel {
        async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
            if self.sent.fetch_add(1, Ordering::SeqCst) >= 2 {
                self.tx.lock().take(); // the tunnel is gone: receivers see the end too
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if let Some(tx) = self.tx.lock().as_ref() {
                let _ = tx.send((data.to_vec(), target.clone()));
            }
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
            match self.replies.lock().await.recv().await {
                Some((data, from)) => {
                    buf[..data.len()].copy_from_slice(&data);
                    Ok((data.len(), from))
                }
                None => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    #[async_trait]
    impl Outbound for FlakyUdp {
        fn name(&self) -> &str {
            "DIRECT"
        }
        fn kind(&self) -> &'static str {
            "Direct"
        }
        fn supports_udp(&self) -> bool {
            true
        }
        async fn connect_tcp(&self, _: &Target) -> io::Result<BoxStream> {
            Err(io::ErrorKind::Unsupported.into())
        }
        async fn connect_udp(&self) -> io::Result<ferry_common::BoxDatagram> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(FlakyTunnel {
                sent: Default::default(),
                replies: tokio::sync::Mutex::new(rx),
                tx: Mutex::new(Some(tx)),
            }))
        }
    }

    /// The application side of a UDP association, driven by the test.
    struct TestAssoc {
        outgoing: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(bytes::Bytes, Target)>>,
        incoming: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    }

    #[async_trait]
    impl UdpAssociation for TestAssoc {
        async fn recv(&self) -> io::Result<(bytes::Bytes, Target)> {
            self.outgoing.lock().await.recv().await.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
        }
        async fn send(&self, data: &[u8], _from: &Target) -> io::Result<()> {
            self.incoming.send(data.to_vec()).map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
    }

    #[tokio::test]
    async fn a_dead_udp_tunnel_is_replaced_on_the_next_packet() {
        let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut registry = Registry::default();
        registry.add_node(Arc::new(FlakyUdp { opened: opened.clone() }));
        let (rules, _) = RuleEngine::build(&["MATCH,DIRECT".to_string()], &HashMap::new(), None, |_| true);
        let d = Arc::new(Dispatcher::new(
            Names { resolver: Arc::new(SystemResolver), fake: None },
            Arc::new(Stats::default()),
        ));
        d.runtime.store(Arc::new(Runtime { registry, rules, custom_rules: 0, state: RuntimeState::Profile }));

        let (app_tx, outgoing) = tokio::sync::mpsc::unbounded_channel();
        let (incoming, mut app_rx) = tokio::sync::mpsc::unbounded_channel();
        let assoc = TestAssoc { outgoing: tokio::sync::Mutex::new(outgoing), incoming };
        let target = Target::from_host_port("9.9.9.9", 53);
        let session = Session::new(Network::Udp, InboundKind::Socks5, "127.0.0.1:40000".parse().unwrap(), target.clone());
        let d2 = d.clone();
        let task = tokio::spawn(async move { d2.handle_udp(Box::new(assoc), session).await });

        let mut echoed = Vec::new();
        for i in 0..7u8 {
            app_tx.send((bytes::Bytes::from(vec![i]), target.clone())).unwrap();
            if let Ok(Some(reply)) = tokio::time::timeout(Duration::from_millis(200), app_rx.recv()).await {
                echoed.push(reply[0]);
            }
        }
        drop(app_tx);
        task.await.unwrap();
        // Each tunnel carries two packets and fails the third; that packet is
        // lost (UDP), and the one after it goes through a fresh tunnel.
        assert_eq!(echoed, [0, 1, 3, 4, 6]);
        assert_eq!(opened.load(Ordering::SeqCst), 3);
        assert_eq!(d.stats.count(), 0);
    }

    #[tokio::test]
    async fn fake_ips_are_turned_back_into_domains() {
        let d = dispatcher();
        // 198.18.0.5 stands for blocked.test, which the rules reject.
        assert_eq!(talk(&d, Target::from_host_port("198.18.0.5", 443)).await, "");
        // An unmapped address in the fake range is dropped, not sent out.
        assert_eq!(talk(&d, Target::from_host_port("198.18.9.9", 443)).await, "");
        assert_eq!(talk(&d, Target::from_host_port("8.8.8.8", 53)).await, "DIRECT|8.8.8.8:53|ping");
        assert_eq!(d.stats.count(), 0, "finished connections leave the table");
        let (up, down) = d.stats.totals();
        assert_eq!(up, 4);
        assert_eq!(down as usize, "DIRECT|8.8.8.8:53|ping".len());
    }

    /// Sends `payload` to `target` as an application at `source` would and
    /// returns everything that came back.
    async fn exchange(d: &Arc<Dispatcher>, source: std::net::SocketAddr, target: Target, payload: &[u8]) -> Vec<u8> {
        let (mut app, core_side) = duplex(64 * 1024);
        let session = Session::new(Network::Tcp, InboundKind::Socks5, source, target);
        let d2 = d.clone();
        let task = tokio::spawn(async move { d2.handle_tcp(Box::new(core_side), session).await });
        let _ = app.write_all(payload).await;
        let _ = app.shutdown().await;
        let mut out = Vec::new();
        let _ = app.read_to_end(&mut out).await;
        task.await.unwrap();
        out
    }

    #[tokio::test]
    async fn a_bare_ip_is_routed_by_the_name_in_its_first_bytes() {
        let d = dispatcher();
        let src = "127.0.0.1:40000".parse().unwrap();
        let ip = |port| Target::from("203.0.113.9".parse::<IpAddr>().map(|ip| std::net::SocketAddr::new(ip, port)).unwrap());

        // TLS: the server name picks the rule; the address stays the
        // destination and the hello reaches the far end byte for byte.
        let hello = crate::sniff::tests::hello("media.proxied.test");
        let got = exchange(&d, src, ip(443), &hello).await;
        let tag = b"node-a|203.0.113.9:443|";
        assert_eq!(&got[..tag.len()], tag, "{}", String::from_utf8_lossy(&got[..40.min(got.len())]));
        assert_eq!(&got[tag.len()..], &hello[..]);

        let got = exchange(&d, src, ip(443), &crate::sniff::tests::hello("elsewhere.test")).await;
        assert!(got.starts_with(b"DIRECT|203.0.113.9:443|"));

        // Plain HTTP: the Host header.
        let request = b"GET / HTTP/1.1\r\nHost: www.proxied.test\r\n\r\n";
        let got = exchange(&d, src, ip(80), request).await;
        assert_eq!(got, [b"node-a|203.0.113.9:80|".as_slice(), request].concat());
        let got = exchange(&d, src, ip(80), b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n").await;
        assert!(got.is_empty(), "a sniffed name can also be rejected");

        // Neither TLS nor HTTP: routed by address, nothing lost.
        assert_eq!(exchange(&d, src, ip(443), b"ping").await, b"DIRECT|203.0.113.9:443|ping");
        // A port where the server speaks first is not held up waiting.
        let started = std::time::Instant::now();
        assert_eq!(exchange(&d, src, ip(22), b"").await, b"DIRECT|203.0.113.9:22|");
        assert!(started.elapsed() < crate::sniff::WAIT);
        // Outside rule mode there is nothing to decide.
        d.set_mode(Mode::Direct);
        let got = exchange(&d, src, ip(443), &hello).await;
        assert!(got.starts_with(b"DIRECT|203.0.113.9:443|"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn connections_are_routed_by_the_program_that_opened_them() {
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap().to_string();
        let d = dispatcher_with(&[&format!("PROCESS-NAME,{name},PROXY"), "MATCH,DIRECT"]);

        // A real socket of this process stands in for the application.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mine = client.local_addr().unwrap();
        let got = exchange(&d, mine, Target::domain("other.test", 80), b"hi").await;
        assert_eq!(got, b"node-a|other.test:80|hi");

        // The same rule also covers what cannot be matched by name: a bare IP.
        let bare = Target::from("203.0.113.9:3478".parse::<std::net::SocketAddr>().unwrap());
        assert_eq!(exchange(&d, mine, bare, b"hi").await, b"node-a|203.0.113.9:3478|hi");

        // A port no socket owns belongs to no program.
        let nobody = {
            let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap()
        };
        assert_eq!(exchange(&d, nobody, Target::domain("other.test", 80), b"hi").await, b"DIRECT|other.test:80|hi");

        // Without a program rule the program is still found, for display.
        let plain = dispatcher();
        let rt = plain.runtime.load_full();
        let mut session = Session::new(Network::Tcp, InboundKind::Socks5, mine, Target::domain("other.test", 80));
        assert!(plain.identify(&rt, &mut session, None, Instant::now()));
        assert_eq!(session.process_state, ProcessState::Ok);
        assert_eq!(session.process.as_deref(), Some(name.as_str()));
        assert_eq!(session.process_path.as_deref().map(std::path::Path::new), Some(me.as_path()));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn its_own_connection_coming_back_through_tun_is_dropped_and_reported() {
        let d = dispatcher();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mine = client.local_addr().unwrap();

        let (mut app, core_side) = duplex(4096);
        let session = Session::new(Network::Tcp, InboundKind::Tun, mine, Target::domain("other.test", 80));
        let d2 = d.clone();
        let task = tokio::spawn(async move { d2.handle_tcp(Box::new(core_side), session).await });
        let mut out = Vec::new();
        let _ = app.read_to_end(&mut out).await;
        task.await.unwrap();
        assert!(out.is_empty(), "nothing is relayed");
        tokio::time::timeout(Duration::from_secs(1), d.self_capture.notified())
            .await
            .expect("the loop is reported");

        // The same socket seen on the mixed port is an ordinary client: tests
        // and tools on this machine do connect to the proxy from this process.
        let got = exchange(&d, mine, Target::domain("other.test", 80), b"hi").await;
        assert_eq!(got, b"DIRECT|other.test:80|hi");
    }

    // ---------------------------------------------------------- fail closed

    /// A registry of echo outbounds: DIRECT, REJECT and two proxy nodes.
    fn echo_registry() -> Registry {
        let mut registry = Registry::default();
        for n in ["DIRECT", "REJECT", "node-a", "node-b"] {
            registry.add_node(Arc::new(Echo(n)));
        }
        registry
    }

    fn dispatcher_of(registry: Registry, rules: &[&str], state: RuntimeState) -> Arc<Dispatcher> {
        let lines: Vec<String> = rules.iter().map(|s| s.to_string()).collect();
        let (rules, _) = RuleEngine::build(&lines, &HashMap::new(), None, |t| registry.contains(t));
        let d = Dispatcher::new(Names { resolver: Arc::new(SystemResolver), fake: None }, Arc::new(Stats::default()));
        d.runtime.store(Arc::new(Runtime { registry, rules, custom_rules: 0, state }));
        Arc::new(d)
    }

    #[tokio::test]
    async fn nothing_is_carried_before_a_configuration_is_loaded_or_when_it_is_blocked() {
        // A dispatcher that was never given a runtime.
        let fresh = Arc::new(Dispatcher::new(
            Names { resolver: Arc::new(SystemResolver), fake: None },
            Arc::new(Stats::default()),
        ));
        assert!(matches!(fresh.runtime.load().state, RuntimeState::Blocked(_)));
        for mode in [Mode::Rule, Mode::Global, Mode::Direct] {
            fresh.set_mode(mode);
            assert_eq!(talk(&fresh, Target::domain("any.test", 80)).await, "", "{mode:?}");
        }
        assert_eq!(fresh.refused(), 3);

        // Blocked refuses even with outbounds present, in every mode.
        let mut runtime = Runtime::blocked("测试");
        runtime.registry = echo_registry();
        runtime.registry.add_group(Group::new(GLOBAL, GroupKind::Selector, vec!["DIRECT".into()]));
        let d = dispatcher_of(Registry::default(), &[], RuntimeState::Profile);
        d.runtime.store(Arc::new(runtime));
        for mode in [Mode::Rule, Mode::Global, Mode::Direct] {
            d.set_mode(mode);
            assert_eq!(talk(&d, Target::domain("any.test", 80)).await, "", "{mode:?}");
        }
    }

    #[tokio::test]
    async fn a_connection_no_rule_matches_is_refused_unless_there_is_no_profile() {
        let rules = ["DOMAIN-SUFFIX,direct.test,DIRECT", "DOMAIN-SUFFIX,proxied.test,node-a"];
        // With a profile loaded, what no rule speaks for does not get out.
        let d = dispatcher_of(echo_registry(), &rules, RuntimeState::Profile);
        assert_eq!(talk(&d, Target::domain("unlisted.test", 80)).await, "");
        assert_eq!(talk(&d, Target::from_host_port("8.8.8.8", 53)).await, "");
        assert_eq!(d.refused(), 2);
        // The rules the user wrote still do what they say, DIRECT included.
        assert_eq!(talk(&d, Target::domain("a.direct.test", 80)).await, "DIRECT|a.direct.test:80|ping");
        assert_eq!(talk(&d, Target::domain("a.proxied.test", 80)).await, "node-a|a.proxied.test:80|ping");
        assert_eq!(d.refused(), 2);

        // Without a profile the core is a pass-through, as on a fresh install.
        let d = dispatcher_of(echo_registry(), &["DOMAIN-SUFFIX,blocked.test,REJECT"], RuntimeState::NoProfile);
        assert_eq!(talk(&d, Target::domain("unlisted.test", 80)).await, "DIRECT|unlisted.test:80|ping");
        assert_eq!(talk(&d, Target::domain("blocked.test", 80)).await, "");
        assert_eq!(d.refused(), 0, "the user's own REJECT is a route, not a failure");
    }

    #[tokio::test]
    async fn a_rule_whose_policy_is_missing_or_unusable_refuses_instead_of_falling_through() {
        let mut registry = echo_registry();
        registry.add_unavailable("hy2-node", "hysteria2 协议暂不支持");
        registry.add_group(Group::new("EMPTY", GroupKind::Selector, vec![]));
        let d = dispatcher_of(
            registry,
            &[
                "DOMAIN-SUFFIX,gone.test,NOWHERE",
                "DOMAIN-SUFFIX,hy2.test,hy2-node",
                "DOMAIN-SUFFIX,empty.test,EMPTY",
                "MATCH,DIRECT",
            ],
            RuntimeState::Profile,
        );
        // Each of these would have reached MATCH,DIRECT had its rule been dropped.
        for name in ["www.gone.test", "www.hy2.test", "www.empty.test"] {
            assert_eq!(talk(&d, Target::domain(name, 443)).await, "", "{name}");
        }
        assert_eq!(d.refused(), 3);
        // The catch-all the user wrote still catches everything else.
        assert_eq!(talk(&d, Target::domain("other.test", 443)).await, "DIRECT|other.test:443|ping");

        // Global mode goes where GLOBAL points and nowhere else.
        let mut registry = echo_registry();
        registry.add_group(Group::new("EMPTY", GroupKind::Selector, vec![]));
        registry.add_group(Group::new(GLOBAL, GroupKind::Selector, vec!["EMPTY".into(), "DIRECT".into()]));
        let d = dispatcher_of(registry, &["MATCH,DIRECT"], RuntimeState::Profile);
        d.set_mode(Mode::Global);
        assert_eq!(talk(&d, Target::domain("other.test", 443)).await, "", "no silent DIRECT behind GLOBAL");
        // A registry without GLOBAL at all: the same.
        let d = dispatcher_of(echo_registry(), &["MATCH,DIRECT"], RuntimeState::Profile);
        d.set_mode(Mode::Global);
        assert_eq!(talk(&d, Target::domain("other.test", 443)).await, "");
    }

    #[tokio::test]
    async fn a_failing_group_refuses_or_goes_direct_as_its_policy_says() {
        use crate::proxies::{OnFailure, PolicySource};
        let mut registry = echo_registry();
        registry.add_group(Group::new("EMPTY", GroupKind::UrlTest, vec![]));
        registry.add_group(Group::new("PROXY", GroupKind::Selector, vec!["EMPTY".into(), "node-a".into()]));
        let d = dispatcher_of(registry, &["MATCH,PROXY"], RuntimeState::Profile);
        let target = || Target::domain("site.test", 443);
        assert_eq!(talk(&d, target()).await, "", "refused by default");

        let rt = d.runtime.load_full();
        rt.registry.group("EMPTY").unwrap().set_on_failure(OnFailure::Direct, PolicySource::User);
        assert_eq!(talk(&d, target()).await, "DIRECT|site.test:443|ping", "direct only by the user's policy");
        rt.registry.group("EMPTY").unwrap().set_on_failure(OnFailure::Reject, PolicySource::User);
        assert_eq!(talk(&d, target()).await, "");
        // The enclosing group's policy catches a failure of the member it selected.
        rt.registry.group("PROXY").unwrap().set_on_failure(OnFailure::Direct, PolicySource::User);
        assert_eq!(talk(&d, target()).await, "DIRECT|site.test:443|ping");
        rt.registry.group("PROXY").unwrap().set_on_failure(OnFailure::Reject, PolicySource::User);
        // Selecting a member that works needs no policy.
        assert!(rt.registry.group("PROXY").unwrap().select("node-a"));
        assert_eq!(talk(&d, target()).await, "node-a|site.test:443|ping");
    }

    /// A proxy node whose server cannot be reached.
    struct Unreachable;

    #[async_trait]
    impl Outbound for Unreachable {
        fn name(&self) -> &str {
            "down"
        }
        fn kind(&self) -> &'static str {
            "Shadowsocks"
        }
        async fn connect_tcp(&self, _: &Target) -> io::Result<BoxStream> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    #[tokio::test]
    async fn a_proxy_that_cannot_be_reached_fails_the_connection_without_retrying_direct() {
        let mut registry = echo_registry();
        registry.add_node(Arc::new(Unreachable));
        registry.add_group(Group::new("PROXY", GroupKind::Selector, vec!["down".into(), "DIRECT".into()]));
        let d = dispatcher_of(registry, &["MATCH,PROXY"], RuntimeState::Profile);
        assert_eq!(talk(&d, Target::domain("site.test", 443)).await, "", "the chosen node is down: no data, no DIRECT");
        assert_eq!(d.refused(), 0, "a failed dial is not a routing refusal");
        assert_eq!(d.stats.count(), 0);
        // DIRECT is used when the user selects it, and only then.
        d.runtime.load().registry.group("PROXY").unwrap().select("DIRECT");
        assert_eq!(talk(&d, Target::domain("site.test", 443)).await, "DIRECT|site.test:443|ping");
    }

    /// A proxy node that dials its "server" (a local listener) with the
    /// real dialer, so the dial is noted like any protocol's.
    struct Dialling(std::net::SocketAddr);

    #[async_trait]
    impl Outbound for Dialling {
        fn name(&self) -> &str {
            "dialling"
        }
        fn kind(&self) -> &'static str {
            "Trojan"
        }
        async fn connect_tcp(&self, _: &Target) -> io::Result<BoxStream> {
            let dialer = ferry_common::Dialer::system();
            Ok(Box::new(dialer.tcp(&Target::from(self.0)).await?))
        }
    }

    /// 12.15 and 12.11: connections that are refused, rejected or fail are
    /// listed with the reason, and a carried one with where it was dialled.
    #[tokio::test]
    async fn ended_connections_are_listed_with_their_reason_and_server_address() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let mut registry = echo_registry();
        registry.add_node(Arc::new(Unreachable));
        registry.add_node(Arc::new(Dialling(server_addr)));
        registry.add_group(Group::new("EMPTY", GroupKind::Selector, vec![]));
        let d = dispatcher_of(
            registry,
            &[
                "DOMAIN-SUFFIX,ads.test,REJECT",
                "DOMAIN-SUFFIX,empty.test,EMPTY",
                "DOMAIN-SUFFIX,down.test,down",
                "DOMAIN-SUFFIX,via.test,dialling",
            ],
            RuntimeState::Profile,
        );
        assert_eq!(talk(&d, Target::domain("x.ads.test", 443)).await, "");
        assert_eq!(talk(&d, Target::domain("x.empty.test", 443)).await, "");
        assert_eq!(talk(&d, Target::domain("x.down.test", 443)).await, "");
        assert_eq!(talk(&d, Target::domain("nothing.test", 443)).await, "");
        assert_eq!(talk(&d, Target::domain("x.via.test", 443)).await, "ping");

        let recent = d.stats.recent();
        let of = |host: &str| recent.iter().find(|e| e.host == host).unwrap_or_else(|| panic!("{host} not listed")).clone();
        let rejected = of("x.ads.test");
        assert_eq!((rejected.outcome, rejected.rule.as_str(), rejected.chains.clone()), (Outcome::Rejected, "DOMAIN-SUFFIX", vec!["REJECT".to_string()]));
        let refused = of("x.empty.test");
        assert_eq!(refused.outcome, Outcome::Refused);
        assert_eq!((refused.rule.as_str(), refused.rule_payload.as_str(), refused.chains.clone()), ("DOMAIN-SUFFIX", "empty.test", vec!["EMPTY".to_string()]));
        assert!(!refused.reason.is_empty());
        let unmatched = of("nothing.test");
        assert_eq!(unmatched.outcome, Outcome::Refused);
        assert!(unmatched.reason.contains("MATCH"), "{}", unmatched.reason);
        let failed = of("x.down.test");
        assert_eq!(failed.outcome, Outcome::Failed);
        assert!(failed.reason.contains("down") && !failed.connected, "{}", failed.reason);
        let carried = of("x.via.test");
        assert_eq!((carried.outcome, carried.connected), (Outcome::Closed, true));
        assert_eq!(carried.dialled.map(|n| (n.addr, n.reused)), Some((server_addr, false)), "the server address actually dialled");
        assert_eq!((carried.upload, carried.download), (4, 4));
        assert_eq!(d.stats.count(), 0);
    }

    struct TunFake;
    impl FakeIp for TunFake {
        fn is_fake_ip(&self, ip: IpAddr) -> bool {
            OneFake.is_fake_ip(ip)
        }
        fn fake_to_domain(&self, ip: IpAddr) -> Option<String> {
            OneFake.fake_to_domain(ip)
        }
        fn is_tunnel_address(&self, ip: IpAddr) -> Option<bool> {
            Some(ip == "198.18.0.1".parse::<IpAddr>().unwrap())
        }
    }

    /// 12.12 and 12.6: how TUN took a connection over, and the destination
    /// as the application addressed it (a fake address stays one).
    #[tokio::test]
    async fn tun_connections_tell_routes_from_strict_mode_and_keep_the_fake_address() {
        let d = dispatcher_of(echo_registry(), &["MATCH,DIRECT"], RuntimeState::Profile);
        d.names.store(Arc::new(Names { resolver: Arc::new(SystemResolver), fake: Some(Arc::new(TunFake)) }));
        let fake = Target::from("198.18.0.5:80".parse::<std::net::SocketAddr>().unwrap());
        assert_eq!(talk_from(&d, "198.18.0.1:40001", InboundKind::Tun, fake.clone()).await, "DIRECT|blocked.test:80|");
        assert_eq!(talk_from(&d, "192.0.2.7:40002", InboundKind::Tun, fake).await, "DIRECT|blocked.test:80|");
        let expired = Target::from("198.18.0.9:80".parse::<std::net::SocketAddr>().unwrap());
        assert_eq!(talk_from(&d, "198.18.0.1:40003", InboundKind::Tun, expired).await, "");
        assert_eq!(talk_from(&d, "127.0.0.1:40004", InboundKind::Socks5, Target::domain("a.test", 80)).await, "DIRECT|a.test:80|");

        let recent = d.stats.recent();
        let by_port = |port: u16| recent.iter().find(|e| e.session.source.port() == port).unwrap().clone();
        let routed = by_port(40001);
        assert_eq!(routed.session.takeover(), ferry_common::Takeover::Tun);
        assert_eq!(routed.session.addressed, Some("198.18.0.5:80".parse().unwrap()));
        assert_eq!(routed.host, "blocked.test");
        assert_eq!(by_port(40002).session.takeover(), ferry_common::Takeover::TunStrict);
        let gone = by_port(40003);
        assert_eq!((gone.outcome, gone.reason.as_str()), (Outcome::Refused, EXPIRED_FAKE_IP));
        assert_eq!(by_port(40004).session.takeover(), ferry_common::Takeover::MixedPort);
        assert_eq!(by_port(40004).session.addressed, None);
    }

    #[test]
    fn refusals_are_logged_once_per_reason_every_few_seconds() {
        let d = dispatcher_of(echo_registry(), &[], RuntimeState::Profile);
        let start = Instant::now();
        assert_eq!(d.note_refusal("甲", start), Some(0), "the first one is logged");
        for i in 1..=40 {
            assert_eq!(d.note_refusal("甲", start + Duration::from_millis(i * 100)), None);
        }
        assert_eq!(d.note_refusal("乙", start + Duration::from_secs(1)), Some(0), "another reason has its own line");
        assert_eq!(d.note_refusal("甲", start + REFUSAL_LOG_EVERY), Some(40), "then one line says how many more");
        assert_eq!(d.note_refusal("甲", start + REFUSAL_LOG_EVERY * 2), Some(0));
        assert_eq!(d.refused(), 44);
        // The memory of reasons is bounded.
        for i in 0..(REFUSAL_REASONS_MAX * 3) {
            d.note_refusal(&format!("原因 {i}"), start + REFUSAL_LOG_EVERY * 3);
        }
        assert!(d.refusals.lock().len() <= REFUSAL_REASONS_MAX);
    }

    #[tokio::test]
    async fn udp_packets_with_no_usable_route_are_dropped_not_sent_direct() {
        let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut registry = Registry::default();
        registry.add_node(Arc::new(FlakyUdp { opened: opened.clone() })); // named DIRECT
        registry.add_group(Group::new("EMPTY", GroupKind::Selector, vec![]));
        let lines = ["DST-PORT,53,DIRECT".to_string(), "DST-PORT,443,EMPTY".to_string()];
        let (rules, _) = RuleEngine::build(&lines, &HashMap::new(), None, |t| registry.contains(t));
        let d = Arc::new(Dispatcher::new(
            Names { resolver: Arc::new(SystemResolver), fake: None },
            Arc::new(Stats::default()),
        ));
        d.runtime.store(Arc::new(Runtime { registry, rules, custom_rules: 0, state: RuntimeState::Profile }));

        let (app_tx, outgoing) = tokio::sync::mpsc::unbounded_channel();
        let (incoming, mut app_rx) = tokio::sync::mpsc::unbounded_channel();
        let assoc = TestAssoc { outgoing: tokio::sync::Mutex::new(outgoing), incoming };
        let session =
            Session::new(Network::Udp, InboundKind::Socks5, "127.0.0.1:40000".parse().unwrap(), Target::from_host_port("9.9.9.9", 443));
        let d2 = d.clone();
        let task = tokio::spawn(async move { d2.handle_udp(Box::new(assoc), session).await });

        // To the empty group (443) and to a port no rule covers (5000): dropped.
        for target in [Target::from_host_port("9.9.9.9", 443), Target::from_host_port("9.9.9.9", 5000)] {
            app_tx.send((bytes::Bytes::from_static(b"x"), target)).unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(150), app_rx.recv()).await.is_err());
        }
        assert_eq!(opened.load(Ordering::SeqCst), 0, "no direct socket was opened for them");
        assert_eq!(d.refused(), 2);
        // 12.15: listed as refused, once per destination however many
        // packets follow.
        for _ in 0..5 {
            app_tx.send((bytes::Bytes::from_static(b"x"), Target::from_host_port("9.9.9.9", 443))).unwrap();
        }
        assert!(tokio::time::timeout(Duration::from_millis(150), app_rx.recv()).await.is_err());
        let recent = d.stats.recent();
        assert_eq!(recent.len(), 2, "{:?}", recent.iter().map(|e| e.session.target.to_string()).collect::<Vec<_>>());
        assert!(recent.iter().all(|e| e.outcome == Outcome::Refused && e.association.is_some() && e.session.network == Network::Udp));
        assert!(recent.iter().any(|e| e.session.target.port == 443 && e.chains == ["EMPTY"]));
        // The rule that says DIRECT works on the same association.
        app_tx.send((bytes::Bytes::from_static(b"y"), Target::from_host_port("9.9.9.9", 53))).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(1), app_rx.recv()).await.unwrap().unwrap();
        assert_eq!(reply, b"y");
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        drop(app_tx);
        task.await.unwrap();
    }

    // ------------------------------------------------- UDP per destination

    /// A UDP outbound that echoes every packet and records which node sent
    /// it where.
    #[derive(Default)]
    struct TestPause {
        entered: Notify,
        resume: Notify,
    }

    impl TestPause {
        async fn wait(&self) {
            self.entered.notify_one();
            self.resume.notified().await;
        }
    }

    struct RecordUdp {
        pause: Arc<TestPause>,
        name: &'static str,
        log: Arc<Mutex<Vec<(String, String)>>>,
        opened: Arc<std::sync::atomic::AtomicUsize>,
        /// Nodes whose server is down: no new tunnel opens, open ones fail.
        down: Arc<Mutex<Vec<&'static str>>>,
    }

    struct RecordTunnel {
        pause: Arc<TestPause>,
        name: &'static str,
        log: Arc<Mutex<Vec<(String, String)>>>,
        down: Arc<Mutex<Vec<&'static str>>>,
        tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, Target)>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, Target)>>,
    }

    #[async_trait]
    impl OutboundDatagram for RecordTunnel {
        async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
            if self.down.lock().contains(&"pause-send") {
                self.pause.wait().await;
            }
            let send_only = self.name == "node-a" && self.down.lock().contains(&"send-only");
            if send_only || self.down.lock().contains(&self.name) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.log.lock().push((self.name.to_string(), target.to_string()));
            let mut reply = data.to_vec();
            reply.extend_from_slice(b"!");
            let _ = self.tx.send((reply, target.clone()));
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
            match self.rx.lock().await.recv().await {
                Some((data, from)) => {
                    buf[..data.len()].copy_from_slice(&data);
                    Ok((data.len(), from))
                }
                None => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    #[async_trait]
    impl Outbound for RecordUdp {
        fn name(&self) -> &str {
            self.name
        }
        fn kind(&self) -> &'static str {
            if self.name == "DIRECT" {
                "Direct"
            } else {
                "Shadowsocks"
            }
        }
        fn supports_udp(&self) -> bool {
            true
        }
        async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
            Echo(self.name).connect_tcp(target).await
        }
        async fn connect_udp(&self) -> io::Result<ferry_common::BoxDatagram> {
            if self.down.lock().contains(&"pause-open") {
                self.pause.wait().await;
            }
            if self.down.lock().contains(&self.name) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            self.opened.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(RecordTunnel {
                pause: self.pause.clone(),
                name: self.name,
                log: self.log.clone(),
                down: self.down.clone(),
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
    }

    /// Nodes DIRECT, node-a and node-b recording into one log, and the
    /// runtime for `rules` over them. A new call builds new node objects, as
    /// a reload does.
    struct UdpWorld {
        pause: Arc<TestPause>,
        log: Arc<Mutex<Vec<(String, String)>>>,
        opened: Arc<std::sync::atomic::AtomicUsize>,
        down: Arc<Mutex<Vec<&'static str>>>,
    }

    impl UdpWorld {
        fn new() -> UdpWorld {
            UdpWorld { pause: Arc::default(), log: Arc::default(), opened: Arc::default(), down: Arc::default() }
        }

        fn runtime(&self, rules: &[&str]) -> Arc<Runtime> {
            let mut registry = Registry::default();
            for name in ["DIRECT", "node-a", "node-b"] {
                registry.add_node(Arc::new(RecordUdp {
                    pause: self.pause.clone(),
                    name,
                    log: self.log.clone(),
                    opened: self.opened.clone(),
                    down: self.down.clone(),
                }));
            }
            registry.add_node(Arc::new(Echo("REJECT")));
            registry.add_group(Group::new("PROXY", GroupKind::Selector, vec!["node-a".into(), "node-b".into()]));
            registry.add_group(Group::new("LB", GroupKind::LoadBalance, vec!["node-a".into(), "node-b".into()]));
            let lines: Vec<String> = rules.iter().map(|s| s.to_string()).collect();
            let (rules, report) = RuleEngine::build(&lines, &HashMap::new(), None, |t| registry.contains(t));
            assert!(report.skipped.is_empty(), "{:?}", report.skipped);
            Arc::new(Runtime { registry, rules, custom_rules: 0, state: RuntimeState::Profile })
        }

        fn dispatcher(&self, rules: &[&str]) -> Arc<Dispatcher> {
            let d = Dispatcher::new(Names { resolver: Arc::new(SystemResolver), fake: None }, Arc::new(Stats::default()));
            d.runtime.store(self.runtime(rules));
            Arc::new(d)
        }

        fn sent(&self) -> Vec<(String, String)> {
            std::mem::take(&mut *self.log.lock())
        }
    }

    /// The application's side of one UDP association, whose source the test
    /// can move (a SOCKS5 client sending from a new socket).
    struct AppSide {
        outgoing: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(bytes::Bytes, Target)>>,
        incoming: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, Target)>,
        source: Arc<Mutex<Option<std::net::SocketAddr>>>,
    }

    #[async_trait]
    impl UdpAssociation for AppSide {
        async fn recv(&self) -> io::Result<(bytes::Bytes, Target)> {
            self.outgoing.lock().await.recv().await.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
        }
        async fn send(&self, data: &[u8], from: &Target) -> io::Result<()> {
            self.incoming.send((data.to_vec(), from.clone())).map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
        fn source(&self) -> Option<std::net::SocketAddr> {
            *self.source.lock()
        }
    }

    struct App {
        tx: Option<tokio::sync::mpsc::UnboundedSender<(bytes::Bytes, Target)>>,
        rx: tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, Target)>,
        source: Arc<Mutex<Option<std::net::SocketAddr>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl App {
        fn open(d: &Arc<Dispatcher>, source: std::net::SocketAddr, first: Target) -> App {
            App::open_from(d, InboundKind::Socks5, source, first)
        }

        fn open_from(d: &Arc<Dispatcher>, inbound: InboundKind, source: std::net::SocketAddr, first: Target) -> App {
            let (tx, outgoing) = tokio::sync::mpsc::unbounded_channel();
            let (incoming, rx) = tokio::sync::mpsc::unbounded_channel();
            let source_cell = Arc::new(Mutex::new(None));
            let side = AppSide { outgoing: tokio::sync::Mutex::new(outgoing), incoming, source: source_cell.clone() };
            let session = Session::new(Network::Udp, inbound, source, first);
            let d = d.clone();
            let task = tokio::spawn(async move { d.handle_udp(Box::new(side), session).await });
            App { tx: Some(tx), rx, source: source_cell, task }
        }

        /// Sends and waits for the echo; `None` when nothing came back.
        async fn ask(&mut self, to: &str, data: &[u8]) -> Option<(Vec<u8>, Target)> {
            self.tx.as_ref().unwrap().send((bytes::Bytes::copy_from_slice(data), Target::from_host_port_str(to))).unwrap();
            tokio::time::timeout(Duration::from_millis(300), self.rx.recv()).await.ok().flatten()
        }

        async fn close(mut self) {
            self.tx.take();
            self.task.await.unwrap();
        }
    }

    trait FromHostPortStr {
        fn from_host_port_str(s: &str) -> Target;
    }

    impl FromHostPortStr for Target {
        fn from_host_port_str(s: &str) -> Target {
            let (host, port) = s.rsplit_once(':').unwrap();
            Target::from_host_port(host, port.parse().unwrap())
        }
    }

    /// Entries of the connection table: (destination, exit, upload, download).
    fn table(d: &Dispatcher) -> Vec<(String, String, u64, u64)> {
        let mut rows: Vec<_> = d
            .stats
            .snapshot()
            .iter()
            .map(|c| {
                (
                    c.session.target.to_string(),
                    c.chains.first().cloned().unwrap_or_default(),
                    c.upload.load(Ordering::Relaxed),
                    c.download.load(Ordering::Relaxed),
                )
            })
            .collect();
        rows.sort();
        rows
    }

    /// 8.4, 8.5: one socket, three destinations, three routes; each listed
    /// with its own exit and its own bytes, under one association.
    #[tokio::test]
    async fn one_udp_socket_to_several_destinations_is_routed_and_counted_per_destination() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["DST-PORT,53,node-a", "DST-PORT,443,PROXY", "MATCH,DIRECT"]);
        let mut app = App::open(&d, "127.0.0.1:40001".parse().unwrap(), Target::from_host_port("9.9.9.9", 53));

        let (reply, from) = app.ask("9.9.9.9:53", b"abc").await.unwrap();
        assert_eq!((reply.as_slice(), from.to_string().as_str()), (&b"abc!"[..], "9.9.9.9:53"), "the reply comes from where it was sent");
        app.ask("9.9.9.9:53", b"de").await.unwrap();
        app.ask("1.1.1.1:443", b"fghij").await.unwrap();
        app.ask("8.8.8.8:5000", b"klmnopq").await.unwrap();
        let sent: Vec<(String, String)> = world.sent();
        let want: Vec<(String, String)> = [("node-a", "9.9.9.9:53"), ("node-a", "9.9.9.9:53"), ("node-a", "1.1.1.1:443"), ("DIRECT", "8.8.8.8:5000")]
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        assert_eq!(sent, want, "PROXY has node-a selected");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            table(&d),
            [
                ("1.1.1.1:443".to_string(), "node-a".to_string(), 5, 6),
                ("8.8.8.8:5000".to_string(), "DIRECT".to_string(), 7, 8),
                ("9.9.9.9:53".to_string(), "node-a".to_string(), 5, 7),
            ]
        );
        let snapshot = d.stats.snapshot();
        assert!(snapshot.iter().all(|c| c.association.is_some() && c.association == snapshot[0].association), "one association");
        let proxied = snapshot.iter().find(|c| c.session.target.port == 443).unwrap();
        assert_eq!((proxied.chains.as_slice(), proxied.rule.as_str()), (&["node-a".to_string(), "PROXY".to_string()][..], "DST-PORT"));

        // Closing one destination's entry (from the API) drops only that
        // entry; its next packet is routed and listed afresh.
        let id = snapshot.iter().find(|c| c.session.target.port == 5000).unwrap().id;
        assert!(d.stats.close(&id));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(table(&d).len(), 2);
        app.ask("8.8.8.8:5000", b"x").await.unwrap();
        assert_eq!(table(&d).iter().find(|r| r.0 == "8.8.8.8:5000").unwrap().2, 1);
        assert_eq!(world.opened.load(Ordering::SeqCst), 2, "one tunnel per node, not per destination");

        app.close().await;
        assert_eq!(d.stats.count(), 0);
        let (up, down) = d.stats.totals();
        assert_eq!((up, down), (18, 23));
    }

    /// 8.6: what an association sends next follows the configuration in
    /// force for that packet; a node rebuilt by a reload gets a new tunnel.
    /// A TCP connection keeps the route it was opened with.
    #[tokio::test]
    async fn existing_associations_follow_rule_changes_and_tcp_keeps_its_route() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["DST-PORT,53,node-a", "MATCH,DIRECT"]);
        let mut app = App::open(&d, "127.0.0.1:40002".parse().unwrap(), Target::from_host_port("9.9.9.9", 53));
        app.ask("9.9.9.9:53", b"1").await.unwrap();

        // A TCP connection through node-a, open across the change.
        let (mut tcp, core_side) = duplex(4096);
        let session = Session::new(Network::Tcp, InboundKind::Socks5, "127.0.0.1:40003".parse().unwrap(), Target::from_host_port("9.9.9.9", 53));
        let d2 = d.clone();
        let tcp_task = tokio::spawn(async move { d2.handle_tcp(Box::new(core_side), session).await });
        tcp.write_all(b"before").await.unwrap();
        let mut got = vec![0u8; "node-a|9.9.9.9:53|before".len()];
        tcp.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"node-a|9.9.9.9:53|before");

        d.runtime.store(world.runtime(&["DST-PORT,53,node-b", "MATCH,DIRECT"]));
        app.ask("9.9.9.9:53", b"2").await.unwrap();
        assert_eq!(world.sent(), [("node-a".to_string(), "9.9.9.9:53".to_string()), ("node-b".to_string(), "9.9.9.9:53".to_string())]);
        let udp: Vec<Vec<String>> =
            d.stats.snapshot().iter().filter(|c| c.session.network == Network::Udp).map(|c| c.chains.clone()).collect();
        assert_eq!(udp, [vec!["node-b".to_string()]], "the entry was replaced, not added to");

        // Same rules, new node objects (a reload): the old tunnel is not reused.
        let opened = world.opened.load(Ordering::SeqCst);
        d.runtime.store(world.runtime(&["DST-PORT,53,node-b", "MATCH,DIRECT"]));
        app.ask("9.9.9.9:53", b"3").await.unwrap();
        assert_eq!(world.opened.load(Ordering::SeqCst), opened + 1);

        // A rule that now refuses: dropped, and its entry goes.
        d.runtime.store(world.runtime(&["DST-PORT,53,REJECT", "MATCH,DIRECT"]));
        assert!(app.ask("9.9.9.9:53", b"4").await.is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!d.stats.snapshot().iter().any(|c| c.session.network == Network::Udp), "{:?}", table(&d));

        // The TCP connection still goes where it went.
        tcp.write_all(b"after").await.unwrap();
        let mut got = [0u8; 5];
        tcp.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"after");
        let tcp_row = d.stats.snapshot().into_iter().find(|c| c.session.network == Network::Tcp).unwrap();
        assert_eq!(tcp_row.chains, ["node-a"]);
        drop(tcp);
        tcp_task.await.unwrap();
        app.close().await;
    }

    #[tokio::test]
    async fn a_new_udp_source_starts_a_fresh_flow_even_for_the_same_program() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["MATCH,node-a"]);
        let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut app = App::open(&d, first.local_addr().unwrap(), Target::from_host_port("192.0.2.91", 3478));
        app.ask("192.0.2.91:3478", b"1").await.unwrap();
        *app.source.lock() = Some(second.local_addr().unwrap());
        app.ask("192.0.2.91:3478", b"2").await.unwrap();
        assert_eq!(world.opened.load(Ordering::SeqCst), 2);
        let rows = d.stats.snapshot();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].session.source, second.local_addr().unwrap());
        app.close().await;
    }

    #[tokio::test]
    async fn tun_udp_without_a_visible_owner_respects_earlier_program_rules() {
        let world = UdpWorld::new();
        // No kernel socket for this synthetic TUN source. An empty lookup
        // cannot distinguish an invisible sender from a closed socket.
        let source = "192.0.2.77:48234".parse().unwrap();
        let target = Target::from_host_port("192.0.2.91", 3478);
        let d = world.dispatcher(&["PROCESS-NAME,Example,node-a", "MATCH,DIRECT"]);
        let mut app = App::open_from(&d, InboundKind::Tun, source, target.clone());
        assert!(app.ask("192.0.2.91:3478", b"1").await.is_none());
        assert!(world.sent().is_empty());
        let row = d.stats.recent().into_iter().next().unwrap();
        assert_eq!(row.session.process_state, ProcessState::Unknown);
        assert_eq!(row.chains[0], crate::rules::PROGRAM_HOLD_TARGET);
        app.close().await;

        // Keep an explicit higher-priority decision and a proxied fallback.
        for (rules, expected) in [
            (["DST-PORT,3478,DIRECT", "PROCESS-NAME,Example,node-a", "MATCH,node-b"], "DIRECT"),
            (["DST-PORT,80,DIRECT", "PROCESS-NAME,Example,node-a", "MATCH,node-b"], "node-b"),
        ] {
            let d = world.dispatcher(&rules);
            let mut app = App::open_from(&d, InboundKind::Tun, source, target.clone());
            app.ask("192.0.2.91:3478", b"2").await.unwrap();
            assert_eq!(world.sent()[0].0, expected);
            app.close().await;
        }
    }

    /// 8.3, 8.7, 8.8: the program behind an association is looked up for
    /// each new association, and again when its socket may have changed
    /// hands; a program rule follows what is found, never a stale owner.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn udp_associations_are_identified_afresh() {
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap().to_string();
        let world = UdpWorld::new();
        let d = world.dispatcher(&[&format!("PROCESS-NAME,{name},node-a"), "MATCH,DIRECT"]);
        d.set_udp_reidentify_every(Duration::from_millis(100));

        // An application socket of this process.
        let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut app = App::open(&d, first.local_addr().unwrap(), Target::from_host_port("9.9.9.9", 53));
        app.ask("9.9.9.9:53", b"1").await.unwrap();
        assert_eq!(world.sent()[0].0, "node-a");
        let row = d.stats.snapshot().remove(0);
        assert_eq!((row.session.process.as_deref(), &row.session.process_state), (Some(name.as_str()), &ProcessState::Ok));

        // The application closes that socket and opens a new one: a new
        // association, looked up on its own.
        drop(first);
        let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut app2 = App::open(&d, second.local_addr().unwrap(), Target::from_host_port("9.9.9.9", 53));
        app2.ask("9.9.9.9:53", b"2").await.unwrap();
        assert_eq!(world.sent()[0].0, "node-a");

        // The first association outlives its socket (TUN keeps one for a
        // minute of silence). Once nobody owns the port, its next packet is
        // no longer this program's.
        tokio::time::sleep(Duration::from_millis(150)).await;
        app.ask("9.9.9.9:53", b"3").await.unwrap();
        assert_eq!(world.sent()[0].0, "DIRECT", "a closed socket's port is not the program's any more");
        let row = d.stats.snapshot().into_iter().find(|c| c.session.source != second.local_addr().unwrap()).unwrap();
        assert_eq!((row.session.process.as_deref(), &row.session.process_state, row.chains[0].as_str()), (None, &ProcessState::Unknown, "DIRECT"));

        // A SOCKS5 client that starts sending from another socket is looked
        // up again at once, without waiting for the interval.
        d.set_udp_reidentify_every(Duration::from_secs(3600));
        let nobody = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap()
        };
        *app2.source.lock() = Some(nobody);
        app2.ask("9.9.9.9:53", b"4").await.unwrap();
        assert_eq!(world.sent()[0].0, "DIRECT");
        *app2.source.lock() = Some(second.local_addr().unwrap());
        app2.ask("9.9.9.9:53", b"5").await.unwrap();
        assert_eq!(world.sent()[0].0, "node-a");
        app.close().await;
        app2.close().await;
    }

    #[tokio::test]
    async fn p54_pending_tcp_must_not_use_the_profile_before_a_reload() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["MATCH,DIRECT"]);
        let (mut client, stream) = duplex(4096);
        let s = Session::new(Network::Tcp, InboundKind::Socks5,
            "127.0.0.1:50101".parse().unwrap(), Target::from_host_port("192.0.2.1", 80));
        let run = d.handle_tcp(Box::new(stream), s);
        tokio::pin!(run);
        tokio::select! {
            biased;
            _ = &mut run => panic!("should wait for HTTP host"),
            _ = std::future::ready(()) => {}
        }
        d.runtime.store(world.runtime(&["MATCH,REJECT"]));
        client.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n").await.unwrap();
        client.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), run).await.unwrap();
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();
        assert!(data.is_empty(), "request went out on the old route");
    }

    #[tokio::test]
    async fn p54_pending_udp_open_cannot_use_the_old_exit() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["MATCH,DIRECT"]);
        world.down.lock().push("pause-open");
        let to = Target::from_host_port("192.0.2.9", 3478);
        let app = App::open(&d, "127.0.0.1:50101".parse().unwrap(), to.clone());
        app.tx.as_ref().unwrap().send((bytes::Bytes::from_static(b"pending"), to)).unwrap();
        tokio::time::timeout(Duration::from_secs(2), world.pause.entered.notified()).await.unwrap();
        d.app_exits.store(Arc::new(crate::exits::Exits {
            skydive: Some(crate::exits::Pin { name: "missing".into(), members: vec![[1; 32]] }),
            udp_target: Some("192.0.2.9:3478".parse().unwrap()), ..Default::default()
        }));
        d.stats.close_all();
        world.pause.resume.notify_one();
        app.close().await;
        assert!(world.sent().is_empty(), "the old direct route was used after locking the exit");
    }

    #[tokio::test]
    async fn p54_closing_a_flow_cancels_an_unsent_datagram() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["MATCH,node-a"]);
        world.down.lock().push("pause-send");
        let to = Target::from_host_port("192.0.2.9", 3478);
        let app = App::open(&d, "127.0.0.1:50101".parse().unwrap(), to.clone());
        app.tx.as_ref().unwrap().send((bytes::Bytes::from_static(b"pending"), to)).unwrap();
        tokio::time::timeout(Duration::from_secs(2), world.pause.entered.notified()).await.unwrap();
        d.stats.close_all();
        world.pause.resume.notify_one();
        app.close().await;
        assert!(world.sent().is_empty(), "a pending send survived close");
    }

    #[tokio::test]
    async fn app_exit_guards_are_independent_of_mode_and_refuse_changed_routes() {
        use crate::exits::{App as Kind, Exits, Pin};
        let world = UdpWorld::new();
        let d = world.dispatcher(&["MATCH,DIRECT"]);
        let mut rt = world.runtime(&["MATCH,DIRECT"]);
        let r = &mut Arc::get_mut(&mut rt).unwrap().registry;
        r.exit_ids.insert("node-a".into(), [1;32]);
        r.exit_ids.insert("node-b".into(), [2;32]);
        r.add_group(Group::new("line",GroupKind::Fallback,vec!["node-a".into(),"node-b".into()]));
        assert!(Pin::create(r,"DIRECT",Kind::Claude).is_err());
        assert!(Pin::create(r,"PROXY",Kind::Claude).is_err());
        let pins = Exits {
            claude: Some(Pin::create(r,"line",Kind::Claude).unwrap()),
            skydive: Some(Pin::create(r,"node-b",Kind::Skydive).unwrap()),
            udp_target: Some("192.0.2.9:3478".parse().unwrap()),
        };
        d.app_exits.store(Arc::new(pins));
        d.runtime.store(rt.clone());
        let src = "192.0.2.1:42100".parse().unwrap();
        let mut web = Session::new(Network::Tcp, InboundKind::Tun, src, Target::domain("API.Claude.AI.",443));
        for mode in [Mode::Direct,Mode::Rule,Mode::Global] {
            d.set_mode(mode);
            assert!(matches!(d.route(&rt,&mut web).await,Decision::Go(r) if r.node.name == "node-a"));
        }
        d.set_mode(Mode::Direct);
        web.network = Network::Udp;
        assert!(matches!(d.route(&rt,&mut web).await,Decision::Refuse(_)));
        web.network = Network::Tcp;
        web.target = Target::domain("notclaude.ai",443);
        assert!(matches!(d.route(&rt,&mut web).await,Decision::Go(r) if r.node.name == "DIRECT"));
        web.process = Some("Claude Helper (Renderer)".into());
        assert!(matches!(d.route(&rt,&mut web).await,Decision::Go(r) if r.node.name == "node-a"));
        web.special_proxy = Some("DIRECT".into());
        assert!(matches!(d.route(&rt,&mut web).await,Decision::Refuse(_)));
        web.special_proxy = None;
        rt.registry.node("node-a").unwrap().record(0);
        assert!(matches!(d.route(&rt,&mut web).await,Decision::Go(r) if r.node.name == "node-b"));
        rt.registry.node("node-b").unwrap().record(0);
        assert!(matches!(d.route(&rt,&mut web).await,Decision::Refuse(_)));
        assert!(matches!(d.route(&world.runtime(&["MATCH,DIRECT"]),&mut web).await,Decision::Refuse(_)));

        let mut app = App::open_from(&d,InboundKind::Tun,src,Target::from_host_port("192.0.2.9",3478));
        app.ask("192.0.2.9:3478",b"1").await.unwrap();
        *app.source.lock() = Some("192.0.2.1:42101".parse().unwrap());
        app.ask("192.0.2.9:3478",b"2").await.unwrap();
        let sent = world.sent();
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().all(|(via,_)| via == "node-b"));
        d.runtime.store(world.runtime(&["MATCH,DIRECT"]));
        assert!(app.ask("192.0.2.9:3478",b"3").await.is_none());
        assert!(world.sent().is_empty());
        app.close().await;
    }

    /// 8.2: a port shared by two programs is ambiguous; a program rule
    /// matches neither, both are listed. P5 item 07: and the connection does
    /// not fall through to `MATCH,DIRECT` either, since it may be either
    /// program's: it is refused. A last rule that is not DIRECT is followed.
    /// Where the other process cannot be looked at (a sandbox), it is
    /// listed without a name, with the same outcome.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_port_shared_by_two_programs_matches_no_program_rule() {
        use crate::process::tests::{reuseport_udp, sees_other_processes, Holder, OtherProgram};
        let sees = sees_other_processes();
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap().to_string();
        let world = UdpWorld::new();
        let d = world.dispatcher(&[&format!("PROCESS-NAME,{name},node-a"), "PROCESS-NAME,ferry-other-program,node-b", "MATCH,DIRECT"]);

        let mine = reuseport_udp("127.0.0.1:0".parse().unwrap());
        let at = mine.local_addr().unwrap();
        let other = OtherProgram::new();
        let holder = Holder::start(&other.0, at);
        let mut app = App::open(&d, at, Target::from_host_port("9.9.9.9", 53));
        assert_eq!(app.ask("9.9.9.9:53", b"1").await, None);
        assert!(world.sent().is_empty(), "neither program's rule matched a guess, and it did not leave by DIRECT");
        let row = d.stats.recent().remove(0);
        assert_eq!((row.chains[0].as_str(), row.rule.as_str()), (crate::rules::PROGRAM_HOLD_TARGET, "PROCESS-NAME"));
        match &row.session.process_state {
            ProcessState::Ambiguous(all) => {
                assert_eq!(all.len(), 2, "{all:?}");
                assert!(all.iter().any(|c| c.starts_with(&name)), "{all:?}");
                let other = if sees { "ferry-other-program (" } else { "? (" };
                assert!(all.iter().any(|c| c.starts_with(other)), "others visible: {sees}: {all:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(row.session.process, None);
        app.close().await;

        // The same, with a last rule that does not go out directly.
        let d = world.dispatcher(&[&format!("PROCESS-NAME,{name},node-a"), "MATCH,node-b"]);
        let mut app = App::open(&d, at, Target::from_host_port("9.9.9.9", 53));
        app.ask("9.9.9.9:53", b"2").await.unwrap();
        assert_eq!(world.sent()[0].0, "node-b");
        app.close().await;
        drop(holder);
    }

    /// 15.8: the port an association comes from passes from this program to
    /// another one (the first closed its socket, the second bound the same
    /// port). The association's next packets follow the new owner's rule
    /// once it is looked up again, never the old owner's. (A TCP connection
    /// is looked up when it arrives; see the test above for a port nobody
    /// owns.) P5 item 07: where the new owner cannot be looked at (a
    /// sandbox), it is reported as denied with its pid, and its packets are
    /// refused rather than given to the old owner's rule or to DIRECT.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_port_taken_over_by_another_program_does_not_keep_the_old_attribution() {
        use crate::process::tests::{sees_other_processes, Holder, OtherProgram};
        let sees = sees_other_processes();
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap().to_string();
        let world = UdpWorld::new();
        let d = world.dispatcher(&[&format!("PROCESS-NAME,{name},node-a"), "PROCESS-NAME,ferry-other-program,node-b", "MATCH,DIRECT"]);
        d.set_udp_reidentify_every(Duration::from_millis(100));

        let mine = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = mine.local_addr().unwrap();
        let mut app = App::open(&d, at, Target::from_host_port("9.9.9.9", 53));
        app.ask("9.9.9.9:53", b"1").await.unwrap();
        assert_eq!(world.sent()[0].0, "node-a");

        // This program lets the port go; another program takes it.
        drop(mine);
        let other = OtherProgram::new();
        let holder = Holder::start(&other.0, at);
        // The re-check uses a reading made after the packet arrived (P5
        // item 07; it used to accept one from the last fifth of the
        // period, which could predate the change of hands), so the very
        // first round already sees the new owner.
        // What a packet was given: the node it went out by, or "refused".
        let exit = |sent: Vec<(String, String)>| sent.first().map_or("refused".to_string(), |(node, _)| node.clone());
        tokio::time::sleep(Duration::from_millis(150)).await;
        app.ask("9.9.9.9:53", b"2").await;
        let first = exit(world.sent());
        let new_owner = if sees { "node-b" } else { "refused" };
        assert_eq!(first, new_owner, "never the old owner's node-a, nor nobody's DIRECT");
        tokio::time::sleep(Duration::from_millis(150)).await;
        app.ask("9.9.9.9:53", b"2").await;
        assert_eq!(exit(world.sent()), new_owner, "the new owner's rule (others visible: {sees})");
        if sees {
            let row = d.stats.snapshot().into_iter().find(|c| c.session.network == Network::Udp).unwrap();
            assert_eq!(row.session.process.as_deref(), Some("ferry-other-program"));
            assert_eq!(row.session.process_pid, Some(holder.pid));
            assert_eq!(row.chains[0], "node-b");
        } else {
            // The refused packet: the new owner's pid, nothing named.
            let row = d.stats.recent().into_iter().find(|c| c.session.network == Network::Udp).unwrap();
            assert_eq!(row.chains[0], crate::rules::PROGRAM_HOLD_TARGET);
            assert_eq!((row.session.process.as_deref(), row.session.process_pid), (None, Some(holder.pid)));
            assert_eq!(row.session.process_state, ProcessState::Denied);
        }

        // And when it lets the port go too: nobody's, so no program rule.
        drop(holder);
        tokio::time::sleep(Duration::from_millis(150)).await;
        app.ask("9.9.9.9:53", b"3").await.unwrap();
        world.sent();
        tokio::time::sleep(Duration::from_millis(150)).await;
        app.ask("9.9.9.9:53", b"3").await.unwrap();
        assert_eq!(world.sent()[0].0, "DIRECT");
        let row = d.stats.snapshot().into_iter().find(|c| c.session.network == Network::Udp).unwrap();
        assert_eq!((row.session.process.as_deref(), &row.session.process_state), (None, &ProcessState::Unknown));
        app.close().await;
    }

    /// P5 item 07: the periodic re-check of an association does not take
    /// its answer from a reading of the socket table made before the packet
    /// that triggers it. Here a reading is made (by any other lookup) while
    /// this program still holds the port, late in the period; the port then
    /// passes to another program, whose packet follows. That reading still
    /// shows the old owner, so using it would send the new owner's packet
    /// by the old owner's rule.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_reading_from_before_a_takeover_is_not_used_for_the_new_owners_packets() {
        use crate::process::tests::{sees_other_processes, Holder, OtherProgram};
        let sees = sees_other_processes();
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap().to_string();
        let world = UdpWorld::new();
        let d = world.dispatcher(&[&format!("PROCESS-NAME,{name},node-a"), "PROCESS-NAME,ferry-other-program,node-b", "MATCH,DIRECT"]);
        d.set_udp_reidentify_every(Duration::from_millis(1000));

        let mine = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = mine.local_addr().unwrap();
        let mut app = App::open(&d, at, Target::from_host_port("9.9.9.9", 53));
        app.ask("9.9.9.9:53", b"1").await.unwrap();
        assert_eq!(world.sent()[0].0, "node-a");

        // Late in the period some other lookup reads the table.
        tokio::time::sleep(Duration::from_millis(900)).await;
        let query = Query { network: Network::Udp, local: at, remote: None };
        assert!(matches!(crate::process::identify_since(&query, Instant::now()), Identity::Found(p) if p.pid == std::process::id()));
        drop(mine);
        let other = OtherProgram::new();
        let holder = Holder::start(&other.0, at);
        tokio::time::sleep(Duration::from_millis(200)).await;
        app.ask("9.9.9.9:53", b"2").await;
        let exit = world.sent().first().map_or("refused".to_string(), |(node, _)| node.clone());
        assert_eq!(exit, if sees { "node-b" } else { "refused" }, "the new owner's packet (others visible: {sees})");
        app.close().await;
        drop(holder);
    }

    /// A listener's own proxy: every mode, past every rule, and nowhere
    /// else when it cannot carry the connection.
    #[tokio::test]
    async fn a_listeners_proxy_overrides_rules_and_mode_and_fails_closed() {
        let d = dispatcher();
        let through = |proxy: &'static str, target: Target| {
            let d = d.clone();
            async move {
                let (mut app, core_side) = duplex(4096);
                let mut session = Session::new(Network::Tcp, InboundKind::Http, "127.0.0.1:40000".parse().unwrap(), target);
                session.inbound_name = Some("l".into());
                session.special_proxy = Some(proxy.into());
                let task = tokio::spawn(async move { d.handle_tcp(Box::new(core_side), session).await });
                let _ = app.shutdown().await;
                let mut out = Vec::new();
                let _ = app.read_to_end(&mut out).await;
                task.await.unwrap();
                String::from_utf8_lossy(&out).into_owned()
            }
        };
        // blocked.test is rejected by the rules; the listener's proxy wins.
        assert_eq!(through("node-b", Target::domain("blocked.test", 80)).await, "node-b|blocked.test:80|");
        assert_eq!(through("PROXY", Target::domain("other.test", 80)).await, "node-a|other.test:80|");
        d.set_mode(Mode::Direct);
        assert_eq!(through("node-b", Target::domain("other.test", 80)).await, "node-b|other.test:80|");
        let before = d.refused();
        assert_eq!(through("NOWHERE", Target::domain("other.test", 80)).await, "");
        assert_eq!(d.refused(), before + 1, "refused, not sent direct");
    }

    // ------------------------------- P5 08: load balancing chooses per flow

    /// The nodes the packets to `to` left through, in order.
    fn exits_to(sent: &[(String, String)], to: &str) -> Vec<String> {
        sent.iter().filter(|(_, t)| t == to).map(|(node, _)| node.clone()).collect()
    }

    /// P5 08: a load-balancing group chooses when a UDP flow (one socket,
    /// one destination) begins; the flow's later packets keep that exit.
    /// Another destination of the same socket is a flow of its own. TCP
    /// connections are still balanced one by one.
    #[tokio::test]
    async fn a_udp_flow_keeps_the_exit_load_balancing_gave_it() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["DST-PORT,443,LB", "MATCH,DIRECT"]);
        let mut app = App::open(&d, "127.0.0.1:40101".parse().unwrap(), Target::from_host_port("9.9.9.9", 443));
        for i in 0..6u8 {
            app.ask("9.9.9.9:443", &[i]).await.unwrap();
        }
        assert_eq!(exits_to(&world.sent(), "9.9.9.9:443"), ["node-a"; 6], "one flow, one exit");

        for i in 0..6u8 {
            app.ask("1.1.1.1:443", &[i]).await.unwrap();
            app.ask("9.9.9.9:443", &[i]).await.unwrap();
        }
        let sent = world.sent();
        assert_eq!(exits_to(&sent, "1.1.1.1:443"), ["node-b"; 6], "the second flow got the next member");
        assert_eq!(exits_to(&sent, "9.9.9.9:443"), ["node-a"; 6]);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            table(&d),
            [("1.1.1.1:443".to_string(), "node-b".to_string(), 6, 12), ("9.9.9.9:443".to_string(), "node-a".to_string(), 12, 24)],
            "one row per flow with all its bytes"
        );

        // Two flows were balanced, so the group is at its first member again.
        assert_eq!(talk(&d, Target::from_host_port("9.9.9.9", 443)).await, "node-a|9.9.9.9:443|ping");
        assert_eq!(talk(&d, Target::from_host_port("9.9.9.9", 443)).await, "node-b|9.9.9.9:443|ping");
        app.close().await;
    }

    /// P5 08: a rule change or a reload that still leads the flow to the
    /// same group keeps its exit. A member that fails its health check, or
    /// whose tunnel cannot be reopened, loses the flow to another member,
    /// where the flow then stays, also once the first one works again.
    #[tokio::test]
    async fn a_pinned_udp_flow_survives_reloads_and_leaves_a_failed_node() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["DST-PORT,443,LB", "MATCH,DIRECT"]);
        let mut other = App::open(&d, "127.0.0.1:40102".parse().unwrap(), Target::from_host_port("8.8.8.8", 443));
        other.ask("8.8.8.8:443", b"x").await.unwrap();
        let mut app = App::open(&d, "127.0.0.1:40103".parse().unwrap(), Target::from_host_port("9.9.9.9", 443));
        app.ask("9.9.9.9:443", b"1").await.unwrap();
        assert_eq!(exits_to(&world.sent(), "9.9.9.9:443"), ["node-b"]);

        // Another rule, then a reload (new nodes, the group's turn back at
        // its first member): both still lead to LB.
        d.runtime.store(world.runtime(&["IP-CIDR,9.9.9.9/32,LB", "MATCH,DIRECT"]));
        app.ask("9.9.9.9:443", b"2").await.unwrap();
        app.ask("9.9.9.9:443", b"3").await.unwrap();
        d.runtime.store(world.runtime(&["IP-CIDR,9.9.9.9/32,LB", "MATCH,DIRECT"]));
        app.ask("9.9.9.9:443", b"4").await.unwrap();
        app.ask("9.9.9.9:443", b"5").await.unwrap();
        assert_eq!(exits_to(&world.sent(), "9.9.9.9:443"), ["node-b"; 4]);

        // node-b fails its health check: the flow moves, and stays moved.
        let node_b = d.runtime.load().registry.node("node-b").unwrap().clone();
        node_b.record(0);
        for i in 0..3u8 {
            app.ask("9.9.9.9:443", &[i]).await.unwrap();
        }
        node_b.record(80);
        for i in 0..3u8 {
            app.ask("9.9.9.9:443", &[i]).await.unwrap();
        }
        assert_eq!(exits_to(&world.sent(), "9.9.9.9:443"), ["node-a"; 6]);

        // node-a's server goes away with no health check noticing: packets
        // are lost until the flow is moved, then all arrive.
        world.down.lock().push("node-a");
        let mut lost = 0;
        while app.ask("9.9.9.9:443", b"?").await.is_none() {
            lost += 1;
            assert!(lost <= 4, "the flow should have left node-a");
        }
        world.down.lock().clear();
        for i in 0..5u8 {
            app.ask("9.9.9.9:443", &[i]).await.unwrap();
        }
        assert_eq!(exits_to(&world.sent(), "9.9.9.9:443"), ["node-b"; 6]);
        let rows = table(&d);
        assert_eq!(rows.iter().filter(|r| r.0 == "9.9.9.9:443").count(), 1, "{rows:?}");
        other.close().await;
        app.close().await;
    }

    /// P5 08: many sockets at once, each one flow through LB: every flow
    /// stays on one member, and the group alternates per flow, so with no
    /// packet moving it on the members get exactly half each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_udp_flows_are_balanced_by_flow_not_by_packet() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["DST-PORT,443,LB", "MATCH,DIRECT"]);
        let mut tasks = Vec::new();
        for i in 0..64u16 {
            let d = d.clone();
            tasks.push(tokio::spawn(async move {
                let to = format!("10.0.0.{i}:443");
                let source = format!("127.0.0.1:{}", 41000 + i).parse().unwrap();
                let mut app = App::open(&d, source, Target::from_host_port_str(&to));
                for j in 0..20u8 {
                    app.ask(&to, &[j]).await.expect("every packet is answered");
                }
                app.close().await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let sent = world.sent();
        assert_eq!(sent.len(), 64 * 20);
        let mut exit_of: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
        for (node, to) in &sent {
            exit_of.entry(to.clone()).or_default().insert(node.clone());
        }
        assert_eq!(exit_of.len(), 64);
        assert!(exit_of.values().all(|nodes| nodes.len() == 1), "a flow switched exits");
        let on_a = exit_of.values().filter(|nodes| nodes.contains("node-a")).count();
        assert_eq!((on_a, 64 - on_a), (32, 32));
        assert_eq!(d.stats.count(), 0);
    }

    /// P5 08: a long-lived flow, looked up again every few milliseconds,
    /// keeps its exit and its one row.
    #[tokio::test]
    async fn a_long_lived_udp_flow_keeps_its_exit_across_reidentification() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["DST-PORT,443,LB", "MATCH,DIRECT"]);
        d.set_udp_reidentify_every(Duration::from_millis(10));
        let mut app = App::open(&d, "127.0.0.1:40104".parse().unwrap(), Target::from_host_port("9.9.9.9", 443));
        for i in 0..40u8 {
            app.ask("9.9.9.9:443", &[i]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(exits_to(&world.sent(), "9.9.9.9:443"), ["node-a"; 40]);
        assert_eq!(table(&d), [("9.9.9.9:443".to_string(), "node-a".to_string(), 40, 80)]);
        app.close().await;
    }

    // ------------------------------- P5 09: who a UDP reply comes from

    /// Fake IPs 198.18.0.1 and .2 for a.test and b.test.
    struct TwoFakes;
    impl FakeIp for TwoFakes {
        fn is_fake_ip(&self, ip: IpAddr) -> bool {
            matches!(ip, IpAddr::V4(a) if a.octets()[..2] == [198, 18])
        }
        fn fake_to_domain(&self, ip: IpAddr) -> Option<String> {
            match ip.to_string().as_str() {
                "198.18.0.1" => Some("a.test".into()),
                "198.18.0.2" => Some("b.test".into()),
                _ => None,
            }
        }
    }

    /// A UDP outbound that, like a protocol that cannot tell names apart,
    /// reports every reply to a name as coming from 10.0.0.1, the address
    /// all names resolve to. A packet starting with `slow` is answered late.
    struct OneAddress;

    struct OneAddressTunnel {
        tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, Target)>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, Target)>>,
    }

    #[async_trait]
    impl OutboundDatagram for OneAddressTunnel {
        async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
            let from = match target.host {
                Host::Domain(_) => Target::from_host_port("10.0.0.1", target.port),
                Host::Ip(_) => target.clone(),
            };
            let (tx, reply) = (self.tx.clone(), data.to_vec());
            let late = data.starts_with(b"slow");
            tokio::spawn(async move {
                if late {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                let _ = tx.send((reply, from));
            });
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
            match self.rx.lock().await.recv().await {
                Some((data, from)) => {
                    buf[..data.len()].copy_from_slice(&data);
                    Ok((data.len(), from))
                }
                None => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    #[async_trait]
    impl Outbound for OneAddress {
        fn name(&self) -> &str {
            "node-x"
        }
        fn kind(&self) -> &'static str {
            "Socks5"
        }
        fn supports_udp(&self) -> bool {
            true
        }
        async fn connect_tcp(&self, _: &Target) -> io::Result<BoxStream> {
            Err(io::ErrorKind::Unsupported.into())
        }
        async fn connect_udp(&self) -> io::Result<ferry_common::BoxDatagram> {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(OneAddressTunnel { tx, rx: tokio::sync::Mutex::new(rx) }))
        }
    }

    fn one_address_runtime() -> Arc<Runtime> {
        let mut registry = Registry::default();
        registry.add_node(Arc::new(OneAddress));
        registry.add_node(Arc::new(Echo("REJECT")));
        let lines = ["MATCH,node-x".to_string()];
        let (rules, report) = RuleEngine::build(&lines, &HashMap::new(), None, |t| registry.contains(t));
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        Arc::new(Runtime { registry, rules, custom_rules: 0, state: RuntimeState::Profile })
    }

    /// P5 09: a reply the outbound reports from an address that is not one
    /// the association sent to is not pinned on a destination that merely
    /// has the same port. Before, a late reply to a.test, whose entry had
    /// been closed, reached the application as coming from b.test and was
    /// counted on b.test's entry.
    #[tokio::test]
    async fn a_udp_reply_is_never_matched_to_a_destination_by_its_port() {
        let d = Arc::new(Dispatcher::new(
            Names { resolver: Arc::new(SystemResolver), fake: Some(Arc::new(TwoFakes)) },
            Arc::new(Stats::default()),
        ));
        d.runtime.store(one_address_runtime());
        let mut app = App::open_from(&d, InboundKind::Tun, "127.0.0.1:40201".parse().unwrap(), Target::from_host_port("198.18.0.1", 443));
        app.tx.as_ref().unwrap().send((bytes::Bytes::from_static(b"slow-a"), Target::from_host_port("198.18.0.1", 443))).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        // a.test's entry is closed (from the API) before its reply is in.
        let id = d.stats.snapshot().iter().find(|c| c.session.target.to_string() == "a.test:443").unwrap().id;
        assert!(d.stats.close(&id));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let (reply, from) = app.ask("198.18.0.2:443", b"b").await.unwrap();
        assert_eq!(reply, b"b");
        assert_eq!(from.to_string(), "10.0.0.1:443", "no reply to a name reported as the name: none is guessed");
        let (reply, from) = tokio::time::timeout(Duration::from_secs(1), app.rx.recv()).await.unwrap().unwrap();
        assert_eq!(reply, b"slow-a");
        assert_ne!(from.to_string(), "198.18.0.2:443", "a.test's late reply is not b.test's");
        assert_eq!(from.to_string(), "10.0.0.1:443");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let rows = table(&d);
        assert_eq!(rows, [("b.test:443".to_string(), "node-x".to_string(), 1, 0)], "nothing counted on b.test that was not its own");
        app.close().await;
    }

    /// A resolver for the DIRECT outbound: `.test` names are 127.0.0.1.
    #[cfg(feature = "full")]
    struct TestNames;

    #[cfg(feature = "full")]
    #[async_trait]
    impl Resolver for TestNames {
        async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
            match host.ends_with(".test") {
                true => Ok(vec![[127, 0, 0, 1].into()]),
                false => Err(io::ErrorKind::NotFound.into()),
            }
        }
    }

    /// P5 09, the whole path through the real DIRECT outbound to a loopback
    /// echo server: two names that resolve to the same address, and that
    /// address itself, all on one port and one application socket. Every
    /// reply reaches the application from where it was sent (the fake IP
    /// under TUN, the name for a SOCKS5 client) and counts towards its own
    /// entry.
    #[cfg(feature = "full")]
    #[tokio::test]
    async fn udp_replies_from_one_address_for_two_names_keep_their_names() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let mut registry = Registry::default();
        let dialer = ferry_common::Dialer::new(Arc::new(TestNames));
        registry.add_node(Arc::new(ferry_proxy::Direct::new(dialer)));
        registry.add_node(Arc::new(ferry_proxy::Reject::new()));
        let (rules, _) = RuleEngine::build(&["MATCH,DIRECT".to_string()], &HashMap::new(), None, |t| registry.contains(t));
        let d = Arc::new(Dispatcher::new(
            Names { resolver: Arc::new(TestNames), fake: Some(Arc::new(TwoFakes)) },
            Arc::new(Stats::default()),
        ));
        d.runtime.store(Arc::new(Runtime { registry, rules, custom_rules: 0, state: RuntimeState::Profile }));

        let cases = [
            (InboundKind::Tun, ["198.18.0.1", "198.18.0.2", "127.0.0.1"]),
            (InboundKind::Socks5, ["a.test", "b.test", "127.0.0.1"]),
        ];
        for (inbound, hosts) in cases {
            let to: Vec<String> = hosts.iter().map(|h| format!("{h}:{port}")).collect();
            let mut app = App::open_from(&d, inbound, "127.0.0.1:40202".parse().unwrap(), Target::from_host_port_str(&to[0]));
            for round in 0..3u8 {
                for (i, to) in to.iter().enumerate() {
                    app.tx.as_ref().unwrap().send((bytes::Bytes::copy_from_slice(&[i as u8, round]), Target::from_host_port_str(to))).unwrap();
                }
                for _ in 0..to.len() {
                    let (reply, from) = tokio::time::timeout(Duration::from_secs(2), app.rx.recv()).await.unwrap().unwrap();
                    assert_eq!(reply[1], round);
                    assert_eq!(from.to_string(), to[reply[0] as usize], "{inbound:?}: the reply to {} came from {from}", to[reply[0] as usize]);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            let rows = table(&d);
            let want: Vec<(String, String, u64, u64)> = {
                let mut w: Vec<_> = ["a.test", "b.test", "127.0.0.1"].iter().map(|h| (format!("{h}:{port}"), "DIRECT".to_string(), 6, 6)).collect();
                w.sort();
                w
            };
            assert_eq!(rows, want, "{inbound:?}: each destination counts its own bytes");
            app.close().await;
        }
    }

    #[tokio::test]
    async fn repeated_send_errors_leave_the_failed_member_even_if_open_succeeds() {
        let world = UdpWorld::new();
        let d = world.dispatcher(&["MATCH,LB"]);
        let mut app = App::open(&d, "127.0.0.1:41510".parse().unwrap(), Target::from_host_port("192.0.2.1", 3478));
        let to = "192.0.2.1:3478";
        app.ask(to, b"first").await.unwrap();
        assert_eq!(exits_to(&world.sent(), to), ["node-a"]);
        world.down.lock().push("send-only");
        assert!(app.ask(to, b"lost").await.is_none());
        for _ in 0..3 {
            app.ask(to, b"new").await.unwrap();
        }
        assert_eq!(exits_to(&world.sent(), to), ["node-b"; 3]);
        app.close().await;
    }
}
