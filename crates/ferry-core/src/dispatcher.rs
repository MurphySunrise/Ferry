//! Takes connections from the inbounds, decides where they go and relays them.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use ferry_common::{
    BoxStream, Host, InboundHandler, Network, OutboundDatagram, Resolver, Session, Target, UdpAssociation,
};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::proxies::{Node, Registry, GLOBAL};
use crate::rules::{MatchInput, RuleEngine};
use crate::stats::Stats;

/// Relay buffers start small, so the many connections that sit idle or only
/// exchange keep-alives cost little, and grow while a transfer keeps filling
/// them, so bulk transfers still move in large chunks.
const RELAY_BUF_MIN: usize = 4 * 1024;
const RELAY_BUF_MAX: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(4);
/// How long the surviving direction may stay silent after the other one ended.
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(30);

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

/// Everything that is replaced as a unit when a profile is (re)loaded.
#[derive(Default)]
pub struct Runtime {
    pub registry: Registry,
    pub rules: RuleEngine,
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
}

struct Route {
    node: Arc<Node>,
    chains: Vec<String>,
    rule: String,
    payload: String,
}

impl Dispatcher {
    pub fn new(names: Names, stats: Arc<Stats>) -> Dispatcher {
        Dispatcher {
            runtime: ArcSwap::from_pointee(Runtime::default()),
            names: ArcSwap::from_pointee(names),
            stats,
            mode: AtomicU8::new(Mode::Rule as u8),
        }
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

    async fn route(&self, rt: &Runtime, session: &mut Session) -> Option<Route> {
        let fixed = |name: &str, label: &str| {
            rt.registry.resolve(name).map(|(node, chains)| Route {
                node,
                chains,
                rule: label.to_string(),
                payload: String::new(),
            })
        };
        match self.mode() {
            Mode::Direct => return fixed("DIRECT", "Direct"),
            Mode::Global => return fixed(GLOBAL, "Global").or_else(|| fixed("DIRECT", "Global")),
            Mode::Rule => {}
        }

        let domain = session.target.domain_str().map(str::to_owned);
        let mut input = MatchInput {
            domain: domain.as_deref(),
            ip: session.target.socket_addr().map(|a| a.ip()).or(session.resolved_ip),
            ip_lazy: false,
            src: session.source,
            dst_port: session.target.port,
            network: session.network,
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
                let (node, chains) = rt.registry.resolve(&rule.target)?;
                Some(Route { node, chains, rule: rule.kind.to_string(), payload: rule.payload.clone() })
            }
            None => fixed("DIRECT", "Match"),
        }
    }

    fn log_route(session: &Session, route: &Route) {
        let via = route.chains.iter().rev().cloned().collect::<Vec<_>>().join(" → ");
        let rule = if route.payload.is_empty() {
            route.rule.clone()
        } else {
            format!("{}({})", route.rule, route.payload)
        };
        info!(
            "[{}] {} → {}  规则 {}  经由 {}",
            session.network.as_str().to_ascii_uppercase(),
            session.source,
            session.target,
            rule,
            via
        );
    }
}

#[async_trait]
impl InboundHandler for Dispatcher {
    async fn handle_tcp(&self, stream: BoxStream, mut session: Session) {
        match self.restore_domain(&session.target) {
            Ok(Some(target)) => session.target = target,
            Ok(None) => {}
            Err(()) => {
                debug!("[TCP] {} → {} 是已过期的 fake-ip，丢弃", session.source, session.target);
                return;
            }
        }
        let rt = self.runtime.load_full();
        let Some(route) = self.route(&rt, &mut session).await else {
            warn!("[TCP] {} → {} 找不到可用的出口", session.source, session.target);
            return;
        };
        Self::log_route(&session, &route);
        if route.node.outbound.kind() == "Reject" {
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

    async fn handle_udp(&self, assoc: Box<dyn UdpAssociation>, session: Session) {
        let assoc: Arc<dyn UdpAssociation> = Arc::from(assoc);
        // Destination as sent to the outbound -> destination as the app addressed it.
        let origins: Arc<Mutex<HashMap<Target, Target>>> = Arc::default();
        let mut sockets: HashMap<String, Arc<dyn OutboundDatagram>> = HashMap::new();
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
            let Some(route) = self.route(&rt, &mut packet_session).await else { continue };
            if route.node.outbound.kind() == "Reject" {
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

            let socket = match sockets.get(&route.node.name) {
                Some(s) => s.clone(),
                None => {
                    let opened = tokio::time::timeout(CONNECT_TIMEOUT, route.node.outbound.connect_udp()).await;
                    let socket: Arc<dyn OutboundDatagram> = match opened {
                        Ok(Ok(s)) => Arc::from(s),
                        Ok(Err(e)) => {
                            warn!("[UDP] 经 {} 建立通道失败：{}", route.node.name, e);
                            continue;
                        }
                        Err(_) => {
                            warn!("[UDP] 经 {} 建立通道超时", route.node.name);
                            continue;
                        }
                    };
                    sockets.insert(route.node.name.clone(), socket.clone());
                    readers.spawn(udp_replies(socket.clone(), assoc.clone(), origins.clone(), conn.clone()));
                    socket
                }
            };

            origins.lock().insert(out_target.clone(), dst);
            match socket.send_to(&data, &out_target).await {
                Ok(()) => conn.add_upload(data.len()),
                Err(e) => debug!("[UDP] 发往 {} 失败：{}", out_target, e),
            }
            if conn.is_closed() {
                break;
            }
        }
        readers.abort_all();
    }
}

/// Copies replies from one outbound socket back to the application.
async fn udp_replies(
    socket: Arc<dyn OutboundDatagram>,
    assoc: Arc<dyn UdpAssociation>,
    origins: Arc<Mutex<HashMap<Target, Target>>>,
    conn: Arc<crate::stats::ConnGuard>,
) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(_) => return,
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
    loop {
        let n = if peer_done.load(Ordering::Acquire) {
            match tokio::time::timeout(HALF_CLOSE_IDLE, reader.read(&mut buf)).await {
                Ok(r) => r?,
                Err(_) => return Ok(()),
            }
        } else {
            tokio::select! {
                r = reader.read(&mut buf) => r?,
                _ = wake.notified() => continue,
            }
        };
        if n == 0 {
            return Ok(());
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        count(n);
        if n == buf.len() && buf.len() < RELAY_BUF_MAX {
            buf.resize(buf.len() * 4, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxies::{Group, GroupKind};
    use ferry_common::{InboundKind, Outbound, SystemResolver};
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
        let mut registry = Registry::default();
        for n in ["DIRECT", "REJECT", "node-a", "node-b"] {
            registry.add_node(Arc::new(Echo(n)));
        }
        registry.add_group(Group::new("PROXY", GroupKind::Selector, vec!["node-a".into(), "node-b".into()]));
        registry.add_group(Group::new(GLOBAL, GroupKind::Selector, vec!["node-b".into(), "DIRECT".into()]));
        let lines: Vec<String> = ["DOMAIN-SUFFIX,blocked.test,REJECT", "DOMAIN-SUFFIX,proxied.test,PROXY", "MATCH,DIRECT"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (rules, skipped) = RuleEngine::build(&lines, &HashMap::new(), None, |t| registry.contains(t));
        assert!(skipped.is_empty());
        let d = Dispatcher::new(
            Names { resolver: Arc::new(SystemResolver), fake: Some(Arc::new(OneFake)) },
            Arc::new(Stats::default()),
        );
        d.runtime.store(Arc::new(Runtime { registry, rules }));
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
}
