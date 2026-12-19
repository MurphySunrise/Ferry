//! Takes connections from the inbounds, decides where they go and relays them.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use ferry_common::{
    BoxStream, Host, InboundHandler, InboundKind, Network, OutboundDatagram, Resolver, Session, Target,
    UdpAssociation,
};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::proxies::{Node, Registry, GLOBAL};
use crate::rules::{MatchInput, RuleEngine};
use crate::stats::Stats;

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
}

pub struct Names {
    pub resolver: Arc<dyn Resolver>,
    pub fake: Option<Arc<dyn FakeIp>>,
}

pub struct Dispatcher {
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
}

enum Decision {
    Go(Route),
    Refuse(Refusal),
}

impl Dispatcher {
    pub fn new(names: Names, stats: Arc<Stats>) -> Dispatcher {
        Dispatcher {
            runtime: ArcSwap::from_pointee(Runtime::default()),
            names: ArcSwap::from_pointee(names),
            stats,
            mode: AtomicU8::new(Mode::Rule as u8),
            self_capture: Notify::new(),
            refusals: Mutex::new(HashMap::new()),
            refused: AtomicU64::new(0),
        }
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
        if let RuntimeState::Blocked(why) = &rt.state {
            return Decision::Refuse(Refusal { reason: format!("没有可用的配置：{why}"), rule: None });
        }
        let to = |name: &str, kind: &str, payload: &str| match rt.registry.route(name) {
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
            }),
        };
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
        };
        let mut hit = rt.rules.find(&input);
        if let (None, Some(name)) = (input.ip, input.domain) {
            if rt.rules.wants_ip(hit) {
                let resolver = self.names.load().resolver.clone();
                match tokio::time::timeout(RESOLVE_TIMEOUT, resolver.resolve(name)).await {
                    Ok(Ok(ips)) if !ips.is_empty() => {
                        let ip = ips.iter().find(|ip| ip.is_ipv4()).copied().unwrap_or(ips[0]);
                        session.resolved_ip = Some(ip);
                        input.ip = Some(ip);
                        input.ip_lazy = true;
                        hit = rt.rules.find(&input);
                    }
                    _ => debug!("规则匹配时解析 {name} 失败，跳过需要 IP 的规则"),
                }
            }
        }

        match hit {
            Some(index) => {
                let rule = rt.rules.rule(index);
                to(&rule.target, &rule.kind, &rule.payload)
            }
            // Nothing speaks for this connection. Without a profile the core
            // is a pass-through; with one, a connection the profile says
            // nothing about does not get out on its own.
            None => match rt.state {
                RuntimeState::NoProfile => to("DIRECT", "Match", ""),
                _ => Decision::Refuse(Refusal {
                    reason: "没有规则匹配，配置里也没有兜底的 MATCH 规则".to_string(),
                    rule: None,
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
    /// Returns false for a connection that must not be carried at all: one
    /// that Ferry itself opened and that came back in through TUN. Relaying
    /// it would open another connection that comes back the same way.
    #[must_use]
    fn identify(&self, rt: &Runtime, session: &mut Session) -> bool {
        if session.process.is_some() {
            return true;
        }
        let decides_route = self.mode() == Mode::Rule && rt.rules.uses_process();
        // Under TUN the lookup also guards against the loop described above,
        // so it is never skipped there.
        if !decides_route && session.inbound != InboundKind::Tun && self.stats.count() > IDENTIFY_FOR_DISPLAY_MAX {
            return true;
        }
        let found = crate::process::lookup(session.network, session.source).or_else(|| {
            // A SOCKS5 UDP association is known by its TCP control connection.
            (session.network == Network::Udp && session.inbound != InboundKind::Tun)
                .then(|| crate::process::lookup(Network::Tcp, session.source))
                .flatten()
        });
        if let Some(found) = found {
            if session.inbound == InboundKind::Tun && found.pid == std::process::id() {
                self.self_capture.notify_one();
                return false;
            }
            session.process_origin = found.origin.map(|o| (o.name, o.path));
            session.process = Some(found.name);
            session.process_path = (!found.path.is_empty()).then_some(found.path);
        }
        true
    }

    /// Whether to hold a connection for its first bytes to learn the host
    /// name: only when it came addressed to a bare IP, rules are in play, and
    /// the port is one where the client speaks first.
    fn should_sniff(&self, session: &Session) -> bool {
        self.mode() == Mode::Rule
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
            (None, _) => session.source.to_string(),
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
    async fn handle_tcp(&self, mut stream: BoxStream, mut session: Session) {
        match self.restore_domain(&session.target) {
            Ok(Some(target)) => session.target = target,
            Ok(None) => {}
            Err(()) => {
                debug!("[TCP] {} → {} 是已过期的 fake-ip，丢弃", session.source, session.target);
                return;
            }
        }
        let rt = self.runtime.load_full();
        // Before sniffing: a program that sends its request and closes at
        // once may be gone from the socket table a moment later.
        if !self.identify(&rt, &mut session) {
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
                return;
            }
        };
        Self::log_route(&session, &route);
        if route.node.outbound.kind() == "Reject" {
            return;
        }
        if self.forbidden_for_remote_client(&session, &route).await {
            warn!("[TCP] 拒绝局域网设备 {} 访问本机服务 {}", session.source, session.target);
            return;
        }

        let outbound = route.node.outbound.clone();
        let target = session.target.clone();
        let conn = self.stats.track(session, route.chains, route.rule, route.payload);
        let remote = tokio::select! {
            r = tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect_tcp(&target)) => match r {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    warn!("[TCP] 经 {} 连接 {} 失败：{}", outbound.name(), target, e);
                    return;
                }
                Err(_) => {
                    warn!("[TCP] 经 {} 连接 {} 超时", outbound.name(), target);
                    return;
                }
            },
            _ = conn.closed() => return,
        };

        tokio::select! {
            r = relay(stream, remote, &conn) => {
                if let Err(e) = r {
                    debug!("[TCP] {} 结束：{}", target, e);
                }
            }
            _ = conn.closed() => {}
        }
    }

    async fn handle_udp(&self, assoc: Box<dyn UdpAssociation>, mut session: Session) {
        let assoc: Arc<dyn UdpAssociation> = Arc::from(assoc);
        session.network = Network::Udp;
        if !self.identify(&self.runtime.load_full(), &mut session) {
            debug!("[UDP] {} 是 Ferry 自己的数据又回到了虚拟网卡，丢弃", session.source);
            return;
        }
        // Destination as sent to the outbound -> destination as the app addressed it.
        let origins: Arc<Mutex<HashMap<Target, Target>>> = Arc::default();
        // One tunnel per outbound, with a flag its reply task clears when the
        // tunnel dies. A dead tunnel is replaced on the next packet, so a
        // proxy server restart or a network blip does not black-hole the
        // application's socket for as long as it keeps sending.
        let mut sockets: HashMap<String, (Arc<dyn OutboundDatagram>, Arc<AtomicBool>)> = HashMap::new();
        // After a failed attempt, packets for that outbound are dropped for a
        // moment instead of each one waiting on a new connection attempt.
        let mut retry_at: HashMap<String, tokio::time::Instant> = HashMap::new();
        let mut readers = tokio::task::JoinSet::new();
        let mut conn = None;

        loop {
            let (data, dst) = match assoc.recv().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let out_target = match self.restore_domain(&dst) {
                Ok(Some(t)) => t,
                Ok(None) => dst.clone(),
                Err(()) => continue,
            };

            let mut packet_session = session.clone();
            packet_session.network = Network::Udp;
            packet_session.target = out_target.clone();
            let rt = self.runtime.load_full();
            let route = match self.route(&rt, &mut packet_session).await {
                Decision::Go(route) => route,
                Decision::Refuse(refusal) => {
                    self.report_refusal(&packet_session, &out_target, &refusal);
                    continue;
                }
            };
            if route.node.outbound.kind() == "Reject" {
                continue;
            }
            if self.forbidden_for_remote_client(&packet_session, &route).await {
                continue;
            }
            if !route.node.outbound.supports_udp() {
                debug!("[UDP] {} 不支持 UDP，丢弃发往 {} 的数据", route.node.name, out_target);
                continue;
            }

            let conn = conn.get_or_insert_with(|| {
                Self::log_route(&packet_session, &route);
                Arc::new(self.stats.track(
                    packet_session.clone(),
                    route.chains.clone(),
                    route.rule.clone(),
                    route.payload.clone(),
                ))
            });

            let name = &route.node.name;
            if sockets.get(name).is_some_and(|(_, alive)| !alive.load(Ordering::Acquire)) {
                sockets.remove(name);
            }
            let (socket, alive) = match sockets.get(name) {
                Some(entry) => entry.clone(),
                None => {
                    if retry_at.get(name).is_some_and(|t| tokio::time::Instant::now() < *t) {
                        continue;
                    }
                    let opened = tokio::time::timeout(CONNECT_TIMEOUT, route.node.outbound.connect_udp()).await;
                    let socket: Arc<dyn OutboundDatagram> = match opened {
                        Ok(Ok(s)) => Arc::from(s),
                        failed => {
                            match failed {
                                Ok(Err(e)) => warn!("[UDP] 经 {name} 建立通道失败：{e}"),
                                _ => warn!("[UDP] 经 {name} 建立通道超时"),
                            }
                            retry_at.insert(name.clone(), tokio::time::Instant::now() + UDP_RETRY_AFTER);
                            continue;
                        }
                    };
                    retry_at.remove(name);
                    let alive = Arc::new(AtomicBool::new(true));
                    sockets.insert(name.clone(), (socket.clone(), alive.clone()));
                    readers.spawn(udp_replies(
                        socket.clone(),
                        alive.clone(),
                        assoc.clone(),
                        origins.clone(),
                        conn.clone(),
                    ));
                    (socket, alive)
                }
            };

            {
                // A socket that talks to ever more peers (DHT, P2P) must not
                // grow this without end. Starting over only costs replies
                // from long-silent peers their address rewrite.
                let mut map = origins.lock();
                if map.len() >= UDP_ORIGINS_MAX && !map.contains_key(&out_target) {
                    map.clear();
                }
                map.insert(out_target.clone(), dst);
            }
            match socket.send_to(&data, &out_target).await {
                Ok(()) => conn.add_upload(data.len()),
                Err(e) => {
                    debug!("[UDP] 经 {name} 发往 {out_target} 失败，下个包重建通道：{e}");
                    alive.store(false, Ordering::Release);
                }
            }
            if conn.is_closed() {
                break;
            }
        }
        readers.abort_all();
    }
}

/// Copies replies from one outbound socket back to the application. Clears
/// `alive` when the socket stops delivering, which makes the sender replace it.
async fn udp_replies(
    socket: Arc<dyn OutboundDatagram>,
    alive: Arc<AtomicBool>,
    assoc: Arc<dyn UdpAssociation>,
    origins: Arc<Mutex<HashMap<Target, Target>>>,
    conn: Arc<crate::stats::ConnGuard>,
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
        // The app must see the reply coming from the address it sent to. A
        // proxy answers a domain target with the resolved IP, so fall back to
        // the destination with the same port when there is exactly one.
        let origin = {
            let map = origins.lock();
            map.get(&from).cloned().or_else(|| {
                let mut same_port = map.iter().filter(|(sent, _)| sent.port == from.port);
                match (same_port.next(), same_port.next()) {
                    (Some((_, origin)), None) => Some(origin.clone()),
                    _ => None,
                }
            })
        };
        let origin = origin.unwrap_or(from);
        if assoc.send(&buf[..n], &origin).await.is_err() {
            return;
        }
        conn.add_download(n);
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
        assert!(plain.identify(&rt, &mut session));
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
        // The rule that says DIRECT works on the same association.
        app_tx.send((bytes::Bytes::from_static(b"y"), Target::from_host_port("9.9.9.9", 53))).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(1), app_rx.recv()).await.unwrap().unwrap();
        assert_eq!(reply, b"y");
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        drop(app_tx);
        task.await.unwrap();
    }
}
