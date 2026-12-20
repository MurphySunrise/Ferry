//! Outgoing sockets.
//!
//! Every socket Ferry itself opens to the outside world (to proxy servers, to
//! direct destinations, to upstream DNS) must be created here. When TUN mode is
//! on, the default route points at the TUN device, so these sockets are pinned
//! to the physical interface; otherwise Ferry would capture its own traffic.

pub mod quality;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::{Host, Target};

use quality::{Book, DEFAULT_ADDRESS_TTL};
pub use quality::{AddressReport, ChoiceKind, HostReport, Sample, Score};

static OUTBOUND_IF: AtomicU32 = AtomicU32::new(0);

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Pins all future outgoing sockets to the interface with this index
/// (`if_nametoindex`). `None` removes the pin.
pub fn set_outbound_interface(index: Option<u32>) {
    OUTBOUND_IF.store(index.unwrap_or(0), Ordering::Relaxed);
}

pub fn outbound_interface() -> Option<u32> {
    NonZeroU32::new(OUTBOUND_IF.load(Ordering::Relaxed)).map(NonZeroU32::get)
}

fn pin(sock: SockRef<'_>, v6: bool) -> io::Result<()> {
    let Some(index) = NonZeroU32::new(OUTBOUND_IF.load(Ordering::Relaxed)) else {
        return Ok(());
    };
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        if v6 {
            sock.bind_device_by_index_v6(Some(index))
        } else {
            sock.bind_device_by_index_v4(Some(index))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = (sock, v6, index);
        Ok(())
    }
}

/// A destination on this machine. Such traffic never leaves through the
/// physical interface, and a socket pinned there cannot reach it at all
/// (connect fails with "can't assign requested address"), so it is never
/// pinned. It cannot loop into the TUN either: loopback has its own route.
fn stays_local(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// TCP keepalive on outgoing connections: the first probe after this long
/// without traffic in either direction…
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
/// …then one probe this often…
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// …and the connection is given up after this many unanswered probes.
pub const KEEPALIVE_PROBES: u32 = 4;

/// Probes an idle outgoing connection, so that one whose path died (the
/// proxy server went away, a NAT on the way forgot the mapping, the network
/// changed under it) fails within about two minutes instead of the system's
/// two hours, and the connection or pooled session on it is released. A
/// server that is merely quiet answers the probes from its kernel, so a
/// quiet connection is kept as long as both ends want it. The same values
/// as the mixed port's inbound side.
fn keep_alive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_PROBES);
    if SockRef::from(stream).set_tcp_keepalive(&keepalive).is_err() {
        // At least the system's default timing.
        let _ = SockRef::from(stream).set_keepalive(true);
    }
}

/// Connects a TCP socket to `addr`, pinned to the outbound interface unless
/// `addr` is on this machine.
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    // A burst of local clients can finish the SOCKS handshake faster
    // than a local service drains its listen queue. Bound only in-flight
    // loopback connects. Established streams and WAN dials hold no slots.
    static LOCAL: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(12);
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let _slot = if addr.ip().to_canonical().is_loopback() {
        Some(tokio::time::timeout_at(deadline, LOCAL.acquire()).await
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "本机连接队列已满"))?
            .map_err(io::Error::other)?)
    } else {
        None
    };
    let socket = if addr.is_ipv6() { TcpSocket::new_v6()? } else { TcpSocket::new_v4()? };
    if !stays_local(addr.ip()) {
        pin(SockRef::from(&socket), addr.is_ipv6())?;
    }
    let stream = tokio::time::timeout_at(deadline, socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect to {addr} timed out")))??;
    stream.set_nodelay(true)?;
    keep_alive(&stream);
    Ok(stream)
}

/// Binds an unconnected UDP socket on an ephemeral port, pinned to the
/// outbound interface. For a socket that talks to one known peer, use
/// [`bind_udp_for`], which also works when that peer is on this machine.
pub fn bind_udp(v6: bool) -> io::Result<UdpSocket> {
    bind_udp_socket(v6, true)
}

/// Binds a UDP socket meant for `peer`: pinned to the outbound interface,
/// unless the peer is on this machine (a local DNS server, a local proxy).
pub fn bind_udp_for(peer: SocketAddr) -> io::Result<UdpSocket> {
    bind_udp_socket(peer.is_ipv6(), !stays_local(peer.ip()))
}

fn bind_udp_socket(v6: bool, pinned: bool) -> io::Result<UdpSocket> {
    let domain = if v6 { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if pinned {
        pin(SockRef::from(&sock), v6)?;
    }
    let bind: SocketAddr = if v6 {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    sock.bind(&bind.into())?;
    UdpSocket::from_std(sock.into())
}

/// Turns a hostname into IP addresses without going through the fake-IP DNS.
#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>>;

    /// [`resolve`](Resolver::resolve), together with how long the answer
    /// stays valid (the DNS TTL), when the resolver knows it.
    async fn resolve_with_ttl(&self, host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
        Ok((self.resolve(host).await?, None))
    }
}

/// Uses the operating system's resolver. Only safe while TUN mode is off: with
/// DNS hijacking on, the OS would hand back fake IPs.
pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let addrs = tokio::net::lookup_host((host, 0)).await?;
        Ok(addrs.map(|a| a.ip()).collect())
    }
}

tokio::task_local! {
    /// While set, [`Dialer::resolve`] answers every domain with this address.
    static PINNED_IP: IpAddr;
    static PROBE: ();
}

/// A measurement can skip a busy local pool without penalizing the server.
pub async fn as_probe<F: Future>(fut: F) -> F::Output {
    PROBE.scope((), fut).await
}

pub fn is_probe() -> bool {
    PROBE.try_with(|_| ()).is_ok()
}

/// Runs `fut` with every domain the dialer resolves forced to `ip`. Used to
/// test one particular address of a proxy server: the protocol code needs no
/// change, it dials its server by name as usual and lands on `ip`. Nothing
/// the dialer remembers changes while an address is pinned; the test reports
/// its result with [`Dialer::record_tests`].
pub async fn with_pinned_ip<F: Future>(ip: IpAddr, fut: F) -> F::Output {
    PINNED_IP.scope(ip, fut).await
}

/// The address pinned with [`with_pinned_ip`] for the current task, if any.
pub fn pinned_ip() -> Option<IpAddr> {
    PINNED_IP.try_with(|ip| *ip).ok()
}

/// Where a connection's way out was actually dialled: the address of the
/// proxy server (or, for a direct connection, of the destination) that the
/// socket ended up connected to, after name resolution and address racing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialNote {
    pub addr: SocketAddr,
    /// No new connection was made: an existing one to `addr` was reused
    /// (a pooled AnyTLS session).
    pub reused: bool,
}

tokio::task_local! {
    static DIAL_NOTE: Arc<Mutex<Option<DialNote>>>;
}

/// Runs `fut` and reports where it dialled out to, as noted by
/// [`note_dial`] in the same task (the dialer does it for every connection
/// it makes and every UDP socket it opens for a server). When several dials
/// happen, the last one counts: an encrypted DNS upstream asked for the
/// server's name is dialled before the server itself.
pub async fn noting_dial<F: Future>(fut: F) -> (F::Output, Option<DialNote>) {
    let note = Arc::new(Mutex::new(None));
    let out = DIAL_NOTE.scope(note.clone(), fut).await;
    let dialled = *note.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    (out, dialled)
}

/// Records, for [`noting_dial`], that the current task's connection went
/// out through `addr`. Does nothing outside `noting_dial`.
pub fn note_dial(addr: SocketAddr, reused: bool) {
    let _ = DIAL_NOTE.try_with(|note| {
        *note.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(DialNote { addr, reused });
    });
}

/// At most this many addresses are tried for one connection.
const MAX_CANDIDATES: usize = 6;
/// How long a connection attempt gets before the next address is tried in
/// parallel (RFC 8305's "Connection Attempt Delay"). Longer for an address
/// known to be slow to connect: twice its usual connect time, at most
/// [`MAX_ATTEMPT_DELAY`].
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const MAX_ATTEMPT_DELAY: Duration = Duration::from_secs(2);

type ConnectFn = Arc<dyn Fn(SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>> + Send + Sync>;

struct Shared {
    book: Mutex<Book>,
    /// Whether IPv6 addresses may be used (the DNS IPv6 policy).
    ipv6: AtomicBool,
    /// Stronger than AAAA suppression. Also covers literal and pinned peers.
    block_v6: AtomicBool,
    /// Counts network changes.
    generation: AtomicU64,
    connect: ConnectFn,
}

/// Resolves and connects. Outbound protocols get one of these and use it for
/// every connection to their server.
///
/// A server name often resolves to several addresses and the first one is not
/// always the one that works best (or at all). The dialer keeps a record per
/// host (see [`quality`]): tests report their results with
/// [`record_tests`](Dialer::record_tests), connections report theirs on
/// their own, and the best address is chosen from delay, failures and
/// stability, with hysteresis. Connections try the chosen address first and
/// the others staggered after it (RFC 8305): the next one starts when the
/// previous fails or after [`ATTEMPT_DELAY`]. Addresses live by their DNS
/// TTL; a network change drops every choice.
#[derive(Clone)]
pub struct Dialer {
    resolver: Arc<dyn Resolver>,
    shared: Arc<Shared>,
}

impl Dialer {
    pub fn new(resolver: Arc<dyn Resolver>) -> Self {
        let connect: ConnectFn = Arc::new(|addr| Box::pin(connect_tcp(addr)));
        Self::with_connector(resolver, connect)
    }

    fn with_connector(resolver: Arc<dyn Resolver>, connect: ConnectFn) -> Self {
        Self {
            resolver,
            shared: Arc::new(Shared {
                book: Mutex::new(Book::default()),
                ipv6: AtomicBool::new(true),
                block_v6: AtomicBool::new(false),
                generation: AtomicU64::new(0),
                connect,
            }),
        }
    }

    pub fn system() -> Self {
        Self::new(Arc::new(SystemResolver))
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        self.shared.book.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether IPv6 addresses of a name may be used. On by default; off
    /// under the DNS IPv6 policy `disabled`. IP literals are not affected.
    pub fn set_ipv6(&self, enabled: bool) {
        self.shared.ipv6.store(enabled, Ordering::Relaxed);
        self.book().set_ipv6(enabled);
    }

    pub fn ipv6(&self) -> bool {
        self.shared.ipv6.load(Ordering::Relaxed)
    }

    pub fn block_ipv6(&self, blocked: bool) {
        self.shared.block_v6.store(blocked, Ordering::Release);
    }

    fn check_peer(&self, ip: IpAddr) -> io::Result<()> {
        if ip.is_ipv6() && self.shared.block_v6.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 is blocked by policy"));
        }
        Ok(())
    }

    fn allowed(&self, ip: &IpAddr) -> bool {
        ip.is_ipv4() || (self.ipv6() && self.check_peer(*ip).is_ok())
    }

    fn literal(host: &str) -> Option<IpAddr> {
        host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok()
    }

    /// The resolver's answer in its own order, without duplicates and
    /// without families that may not be used, and its TTL. The book takes
    /// it in.
    async fn answer(&self, host: &str) -> io::Result<(Vec<IpAddr>, Duration)> {
        let generation = self.network_generation();
        let (ips, ttl) = self.resolver.resolve_with_ttl(host).await?;
        let mut out: Vec<IpAddr> = Vec::with_capacity(ips.len());
        for ip in ips {
            if self.allowed(&ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        let ttl = ttl.unwrap_or(DEFAULT_ADDRESS_TTL);
        let mut book = self.book();
        if generation != self.network_generation() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "解析时网络已切换"));
        }
        book.observe(host, &out, ttl, Instant::now());
        Ok((out, ttl))
    }

    /// Every address of `host`, straight from the resolver, IPv4 first.
    /// IPv6 addresses are left out while IPv6 is off.
    pub async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Some(ip) = Self::literal(host) {
            self.check_peer(ip)?;
            return Ok(vec![ip]);
        }
        let mut ips = self.answer(host).await?.0;
        ips.sort_by_key(|ip| ip.is_ipv6());
        Ok(ips)
    }

    /// Sets the address order for `host`, best first. Empty forgets it.
    pub fn prefer(&self, host: &str, order: Vec<IpAddr>) {
        self.book().prefer(host, &order, Instant::now());
    }

    /// The chosen order for `host`, if it is still fresh: addresses DNS
    /// still vouches for, of families that may be used.
    pub fn preference(&self, host: &str) -> Option<Vec<IpAddr>> {
        let order: Vec<IpAddr> =
            self.book().preference(host, Instant::now())?.into_iter().filter(|ip| self.allowed(ip)).collect();
        (!order.is_empty()).then_some(order)
    }

    /// Every chosen order that is still fresh.
    pub fn preferences(&self) -> Vec<(String, Vec<IpAddr>)> {
        self.book().preferences(Instant::now())
    }

    /// Which of `ips` (addresses of `host`) a routine test should cover now:
    /// every one now and then, after a network change or when something is
    /// new or failing; otherwise only the one in use.
    pub fn tests_due(&self, host: &str, ips: &[IpAddr]) -> Vec<IpAddr> {
        self.book().tests_due(host, ips, Instant::now())
    }

    /// Takes in test results for addresses of `host` (`None`: the test
    /// failed) and chooses again. `sweep`: every address was tested.
    pub fn record_tests(&self, host: &str, results: &[(IpAddr, Option<u16>)], sweep: bool) {
        self.record_current_tests(self.network_generation(), host, results, sweep);
    }

    /// Compare under the same lock as network invalidation.
    pub fn record_current_tests(&self, generation: u64, host: &str, results: &[(IpAddr, Option<u16>)], sweep: bool) -> bool {
        let mut book = self.book();
        if self.network_generation() != generation { return false; }
        book.record_tests(host, results, sweep, Instant::now());
        true
    }

    /// Everything known about the addresses of `host`.
    pub fn address_report(&self, host: &str) -> Option<HostReport> {
        let mut report = self.book().report(host, Instant::now())?;
        if !self.ipv6() {
            report.addresses.retain(|a| a.ip.is_ipv4());
            if report.chosen.is_some_and(|ip| ip.is_ipv6()) {
                report.chosen = None;
                report.choice = ChoiceKind::None;
            }
        }
        Some(report)
    }

    /// The machine's network changed: every choice is dropped (the next
    /// connection tries addresses in DNS order again and the next test
    /// covers all of them), measurements stay but are marked stale.
    pub fn on_network_change(&self) {
        let mut book = self.book();
        book.network_changed();
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// How many network changes this dialer has been told about.
    pub fn network_generation(&self) -> u64 {
        self.shared.generation.load(Ordering::SeqCst)
    }

    /// The record of every host, for saving (`addresses.json`, version 2).
    pub fn export_state(&self) -> Vec<u8> {
        let saved = self.book().save(Instant::now());
        serde_json::to_vec_pretty(&saved).unwrap_or_default()
    }

    /// Loads what [`export_state`](Dialer::export_state) wrote, or the
    /// older `{host: [addresses]}` format. Returns how many hosts it took in.
    pub fn import_state(&self, bytes: &[u8]) -> io::Result<usize> {
        self.book().restore(bytes, Instant::now()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// All addresses for `target`, best first: the chosen order, then the
    /// rest of the DNS answer with the families taking turns.
    pub async fn resolve(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        Ok(self.candidates(target).await?.0)
    }

    async fn candidates(&self, target: &Target) -> io::Result<(Vec<SocketAddr>, Duration)> {
        let host = match &target.host {
            Host::Ip(ip) => {
                self.check_peer(*ip)?;
                return Ok((vec![SocketAddr::new(*ip, target.port)], DEFAULT_ADDRESS_TTL));
            }
            Host::Domain(d) => d,
        };
        if let Some(ip) = pinned_ip().or_else(|| Self::literal(host)) {
            self.check_peer(ip)?;
            return Ok((vec![SocketAddr::new(ip, target.port)], DEFAULT_ADDRESS_TTL));
        }
        let (ips, ttl) = match self.answer(host).await {
            Ok((answer, ttl)) => (self.book().candidates(host, &answer, Instant::now()), ttl),
            // A tested address is still worth trying while DNS is down.
            Err(e) => match self.book().fallback(host, Instant::now()) {
                ips if ips.iter().any(|ip| self.allowed(ip)) => (ips, DEFAULT_ADDRESS_TTL),
                _ => return Err(e),
            },
        };
        let addrs: Vec<SocketAddr> =
            ips.into_iter().filter(|ip| self.allowed(ip)).map(|ip| SocketAddr::new(ip, target.port)).collect();
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("no address found for {host}")));
        }
        Ok((addrs, ttl))
    }

    /// Resolves `target` and connects. Several addresses are tried in turn,
    /// best first, each one starting when the one before failed or did not
    /// answer within [`ATTEMPT_DELAY`]; the first connection wins and the
    /// others are dropped. What happened is remembered (unless an address
    /// is pinned).
    pub async fn tcp(&self, target: &Target) -> io::Result<TcpStream> {
        let generation = self.network_generation();
        let (mut addrs, ttl) = self.candidates(target).await?;
        if generation != self.network_generation() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "选择入口时网络已切换"));
        }
        addrs.truncate(MAX_CANDIDATES);
        let host = target.domain_str().filter(|_| pinned_ip().is_none());
        self.staggered(host, addrs, ttl, generation).await
    }

    fn attempt_delay(&self, host: Option<&str>, ip: IpAddr) -> Duration {
        let Some(host) = host else { return ATTEMPT_DELAY };
        let connect_ms = self
            .book()
            .report(host, Instant::now())
            .and_then(|r| r.addresses.into_iter().find(|a| a.ip == ip))
            .and_then(|a| a.connect_ms);
        match connect_ms {
            Some(ms) => Duration::from_secs_f64(2.0 * ms / 1000.0).clamp(ATTEMPT_DELAY, MAX_ATTEMPT_DELAY),
            None => ATTEMPT_DELAY,
        }
    }

    async fn staggered(&self, host: Option<&str>, addrs: Vec<SocketAddr>, ttl: Duration, generation: u64) -> io::Result<TcpStream> {
        type Attempt = (SocketAddr, Instant, io::Result<TcpStream>);
        let launch = |set: &mut tokio::task::JoinSet<Attempt>, addr: SocketAddr| {
            let dialer = self.clone();
            set.spawn(async move {
                let started = Instant::now();
                let result = match dialer.check_peer(addr.ip()) {
                    Ok(()) => (dialer.shared.connect)(addr).await,
                    Err(e) => Err(e),
                };
                (addr, started, result)
            });
        };
        let mut attempts = tokio::task::JoinSet::new();
        let mut tried: Vec<(IpAddr, bool, Duration)> = Vec::new();
        let mut last = None;
        let mut next = 0;
        let mut winner = None;
        if let Some(first) = addrs.first() {
            launch(&mut attempts, *first);
            next = 1;
        }
        let mut wait = addrs.first().map_or(ATTEMPT_DELAY, |a| self.attempt_delay(host, a.ip()));
        while !attempts.is_empty() {
            tokio::select! {
                joined = attempts.join_next() => {
                    let Some(joined) = joined else { break };
                    let Ok((addr, started, result)) = joined else { continue };
                    match result {
                        Ok(stream) => {
                            tried.push((addr.ip(), true, started.elapsed()));
                            winner = Some((addr, stream));
                            break;
                        }
                        Err(e) => {
                            tried.push((addr.ip(), false, started.elapsed()));
                            last = Some(e);
                            // Fall through to the next address at once.
                            if next < addrs.len() {
                                launch(&mut attempts, addrs[next]);
                                wait = self.attempt_delay(host, addrs[next].ip());
                                next += 1;
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(wait), if next < addrs.len() => {
                    launch(&mut attempts, addrs[next]);
                    wait = self.attempt_delay(host, addrs[next].ip());
                    next += 1;
                }
            }
        }
        // Dropping the set cancels the attempts still running.
        drop(attempts);
        if let Some(host) = host {
            let all: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
            let won = winner.as_ref().map(|(addr, _)| addr.ip());
            let mut book = self.book();
            if generation == self.network_generation() {
                book.connected(host, &tried, won, &all, ttl, Instant::now());
            }
        }
        match winner {
            Some((addr, stream)) => {
                note_dial(addr, false);
                Ok(stream)
            }
            None => Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to"))),
        }
    }

    /// Resolves `target` to its best address and returns a UDP socket of the
    /// matching family together with that address.
    pub async fn udp(&self, target: &Target) -> io::Result<(UdpSocket, SocketAddr)> {
        let addr = self.resolve(target).await?[0];
        let socket = bind_udp_for(addr)?;
        note_dial(addr, false);
        Ok((socket, addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    struct Fixed(Vec<IpAddr>);

    #[async_trait]
    impl Resolver for Fixed {
        async fn resolve(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn p54_loopback_slots_are_released_before_the_connections_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut pending = tokio::task::JoinSet::new();
        for _ in 0..48 {
            pending.spawn(connect_tcp(addr));
        }
        let mut held = Vec::new();
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            while let Some(result) = pending.join_next().await {
                held.push(result.unwrap().unwrap());
                held.push(listener.accept().await.unwrap().0);
            }
        }).await.expect("established sockets must not consume dial slots");
        assert_eq!(held.len(), 96);
    }

    /// Outgoing connections probe an idle peer after a minute instead of the
    /// system's two hours.
    #[tokio::test]
    async fn outgoing_connections_use_short_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = connect_tcp(listener.local_addr().unwrap()).await.unwrap();
        let sock = SockRef::from(&stream);
        assert!(sock.keepalive().unwrap());
        assert_eq!(sock.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
        assert_eq!(sock.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
        assert_eq!(sock.tcp_keepalive_retries().unwrap(), KEEPALIVE_PROBES);
    }

    /// The address a connection ended up on is reported to whoever asked
    /// with `noting_dial`, and only to it.
    #[tokio::test]
    async fn the_address_dialled_is_noted_for_the_caller() {
        let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = good.local_addr().unwrap().port();
        // Nothing listens on the first address; the dial falls through to
        // the second, and that is the one noted.
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip("127.0.0.3"), ip("127.0.0.1")])));
        let target = Target::domain("server.test", port);
        let (stream, noted) = noting_dial(dialer.tcp(&target)).await;
        let stream = stream.unwrap();
        assert_eq!(noted, Some(DialNote { addr: stream.peer_addr().unwrap(), reused: false }));
        assert_eq!(noted.unwrap().addr.port(), port);
        // Outside `noting_dial` nothing is kept anywhere.
        dialer.tcp(&target).await.unwrap();
        let ((), noted) = noting_dial(async {}).await;
        assert_eq!(noted, None);
        // UDP sockets for a server are noted too.
        let ((socket, addr), noted) = {
            let (r, n) = noting_dial(dialer.udp(&target)).await;
            (r.unwrap(), n)
        };
        drop(socket);
        assert_eq!(noted.map(|n| n.addr), Some(addr));
    }

    /// Loopback must stay reachable while outgoing sockets are pinned to a
    /// physical interface, which is the state TUN mode puts the process in.
    /// The pin is process-wide, so this test restores it before returning and
    /// uses an interface index that exists on every Mac (lo0 is 1, so the
    /// first other interface).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn loopback_is_reachable_while_pinned() {
        let Some(index) = (2..64u32).find(|i| {
            let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
            // SAFETY: the buffer is IF_NAMESIZE long, as if_indextoname requires.
            !unsafe { libc::if_indextoname(*i, name.as_mut_ptr()) }.is_null()
        }) else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = echo.local_addr().unwrap();

        set_outbound_interface(Some(index));
        let tcp = connect_tcp(tcp_addr).await;
        let udp = async {
            let socket = bind_udp_for(udp_addr)?;
            socket.connect(udp_addr).await?;
            socket.send(b"ping").await
        }
        .await;
        set_outbound_interface(None);

        assert!(tcp.is_ok(), "TCP to loopback while pinned: {:?}", tcp.err());
        assert_eq!(udp.ok(), Some(4), "connected UDP to loopback while pinned");
    }

    #[tokio::test]
    async fn falls_through_to_the_address_that_answers_and_remembers_it() {
        // Only the IPv4 loopback listens; the name also resolves to ::1.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip("::1"), ip("127.0.0.1")])));
        let target = Target::domain("multi.test", port);

        assert!(dialer.preference("multi.test").is_none());
        let stream = dialer.tcp(&target).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), ip("127.0.0.1"));
        assert_eq!(dialer.preference("multi.test").unwrap(), [ip("127.0.0.1"), ip("::1")]);
        assert_eq!(dialer.resolve(&target).await.unwrap()[0].ip(), ip("127.0.0.1"));
        let report = dialer.address_report("multi.test").unwrap();
        assert_eq!(report.choice, ChoiceKind::FirstToAnswer);
    }

    #[tokio::test]
    async fn a_dead_preferred_address_is_demoted_and_the_next_one_used() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip("127.0.0.1"), ip("::1")])));
        let target = Target::domain("multi.test", port);

        // A test said ::1 was best, but nothing listens there any more.
        dialer.prefer("multi.test", vec![ip("::1"), ip("127.0.0.1")]);
        let stream = dialer.tcp(&target).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), ip("127.0.0.1"));
        assert_eq!(dialer.preference("multi.test").unwrap(), [ip("127.0.0.1"), ip("::1")]);
        let report = dialer.address_report("multi.test").unwrap();
        assert_eq!((report.choice, report.previous), (ChoiceKind::FailedOver, Some(ip("::1"))));
        let dead = report.addresses.iter().find(|a| a.ip == ip("::1")).unwrap();
        assert_eq!(dead.connect_failures, 1);
    }

    #[tokio::test]
    async fn pinning_overrides_resolution_without_touching_preferences() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip("::1"), ip("127.0.0.1")])));
        let target = Target::domain("multi.test", port);

        let pinned = with_pinned_ip(ip("127.0.0.1"), dialer.resolve(&target)).await.unwrap();
        assert_eq!(pinned, [SocketAddr::new(ip("127.0.0.1"), port)]);
        assert!(with_pinned_ip(ip("::1"), dialer.tcp(&target)).await.is_err());
        assert!(with_pinned_ip(ip("127.0.0.1"), dialer.tcp(&target)).await.is_ok());
        assert!(dialer.preference("multi.test").is_none(), "a pinned attempt must not change the order");
        assert!(dialer.address_report("multi.test").is_none(), "nor record anything");
        assert_eq!(dialer.lookup("10.1.2.3").await.unwrap(), [ip("10.1.2.3")]);
    }

    #[tokio::test]
    async fn pinned_ip_tells_whether_the_task_runs_pinned() {
        assert_eq!(pinned_ip(), None);
        assert_eq!(with_pinned_ip(ip("::1"), async { pinned_ip() }).await, Some(ip("::1")));
        // Nested: the inner pin wins, and the outer one is back afterwards.
        let nested = with_pinned_ip(ip("127.0.0.1"), async {
            let inner = with_pinned_ip(ip("::1"), async { pinned_ip() }).await;
            (inner, pinned_ip())
        })
        .await;
        assert_eq!(nested, (Some(ip("::1")), Some(ip("127.0.0.1"))));
        // Not inherited by spawned tasks (task-local).
        let spawned = with_pinned_ip(ip("::1"), async { tokio::spawn(async { pinned_ip() }).await.unwrap() }).await;
        assert_eq!(spawned, None);
        // The older probe through the dialer still works the same way.
        let dialer = Dialer::new(Arc::new(Fixed(vec![])));
        let probe = Target::domain("0.0.0.0", 0);
        assert!(dialer.resolve(&probe).await.unwrap()[0].ip().is_unspecified());
        let pinned = with_pinned_ip(ip("::1"), dialer.resolve(&probe)).await.unwrap();
        assert_eq!(pinned[0].ip(), ip("::1"));
    }

    /// A connector that makes some addresses hang or refuse and records the
    /// attempts; the rest connect for real (to loopback).
    fn scripted(hang: &[&str], refuse: &[&str]) -> (ConnectFn, Arc<Mutex<Vec<IpAddr>>>) {
        let hang: Vec<IpAddr> = hang.iter().map(|s| ip(s)).collect();
        let refuse: Vec<IpAddr> = refuse.iter().map(|s| ip(s)).collect();
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = log.clone();
        let connect: ConnectFn = Arc::new(move |addr: SocketAddr| {
            seen.lock().unwrap().push(addr.ip());
            let (hang, refuse) = (hang.contains(&addr.ip()), refuse.contains(&addr.ip()));
            Box::pin(async move {
                if hang {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if refuse {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                connect_tcp(addr).await
            })
        });
        (connect, log)
    }

    #[tokio::test]
    async fn a_silent_address_gets_company_after_the_attempt_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (connect, log) = scripted(&["127.0.0.2"], &[]);
        let dialer = Dialer::with_connector(Arc::new(Fixed(vec![ip("127.0.0.2"), ip("127.0.0.1")])), connect);
        let target = Target::domain("multi.test", port);

        let started = Instant::now();
        let stream = dialer.tcp(&target).await.unwrap();
        let took = started.elapsed();
        assert_eq!(stream.peer_addr().unwrap().ip(), ip("127.0.0.1"));
        assert!(took >= ATTEMPT_DELAY && took < Duration::from_secs(2), "{took:?}");
        assert_eq!(*log.lock().unwrap(), [ip("127.0.0.2"), ip("127.0.0.1")]);
        // The one that answered is the choice; the silent one was cancelled,
        // not refused, so it is not counted as failed.
        let report = dialer.address_report("multi.test").unwrap();
        assert_eq!(report.chosen, Some(ip("127.0.0.1")));
        assert!(report.addresses.iter().all(|a| a.connect_failures == 0));

        // Next time the choice goes first and nothing else is tried.
        log.lock().unwrap().clear();
        let started = Instant::now();
        dialer.tcp(&target).await.unwrap();
        assert!(started.elapsed() < ATTEMPT_DELAY);
        assert_eq!(*log.lock().unwrap(), [ip("127.0.0.1")]);
    }

    #[tokio::test]
    async fn a_refused_address_is_passed_over_without_waiting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (connect, log) = scripted(&[], &["127.0.0.2", "127.0.0.3"]);
        let resolver = Fixed(vec![ip("127.0.0.2"), ip("127.0.0.3"), ip("127.0.0.1")]);
        let dialer = Dialer::with_connector(Arc::new(resolver), connect);
        let started = Instant::now();
        dialer.tcp(&Target::domain("multi.test", port)).await.unwrap();
        assert!(started.elapsed() < ATTEMPT_DELAY, "{:?}", started.elapsed());
        assert_eq!(*log.lock().unwrap(), [ip("127.0.0.2"), ip("127.0.0.3"), ip("127.0.0.1")]);

        // Everything refuses: the error comes back, nothing hangs.
        let (connect, _) = scripted(&[], &["127.0.0.2", "127.0.0.3"]);
        let dialer = Dialer::with_connector(Arc::new(Fixed(vec![ip("127.0.0.2"), ip("127.0.0.3")])), connect);
        let err = dialer.tcp(&Target::domain("multi.test", port)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn a_pinned_address_is_the_only_one_tried_even_when_it_hangs() {
        let (connect, log) = scripted(&["127.0.0.2"], &[]);
        let dialer = Dialer::with_connector(Arc::new(Fixed(vec![ip("127.0.0.2"), ip("127.0.0.1")])), connect);
        let target = Target::domain("multi.test", 9);
        let attempt = with_pinned_ip(ip("127.0.0.2"), dialer.tcp(&target));
        assert!(tokio::time::timeout(Duration::from_millis(600), attempt).await.is_err(), "no fallback while pinned");
        assert_eq!(*log.lock().unwrap(), [ip("127.0.0.2")]);
        assert!(dialer.address_report("multi.test").is_none());
    }

    #[tokio::test]
    async fn ipv6_off_leaves_ipv6_addresses_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (connect, log) = scripted(&[], &[]);
        let dialer = Dialer::with_connector(Arc::new(Fixed(vec![ip("::1"), ip("127.0.0.1")])), connect);
        dialer.set_ipv6(false);
        let target = Target::domain("multi.test", port);
        assert_eq!(dialer.lookup("multi.test").await.unwrap(), [ip("127.0.0.1")]);
        assert_eq!(dialer.resolve(&target).await.unwrap(), [SocketAddr::new(ip("127.0.0.1"), port)]);
        dialer.prefer("multi.test", vec![ip("::1"), ip("127.0.0.1")]);
        assert_eq!(dialer.preference("multi.test").unwrap(), [ip("127.0.0.1")]);
        dialer.tcp(&target).await.unwrap();
        assert_eq!(*log.lock().unwrap(), [ip("127.0.0.1")]);
        assert!(dialer.address_report("multi.test").unwrap().addresses.iter().all(|a| a.ip.is_ipv4()));
        // An IPv6 literal is what the user wrote; it is not filtered.
        assert_eq!(dialer.resolve(&Target::domain("::1", 1)).await.unwrap()[0].ip(), ip("::1"));
        dialer.set_ipv6(true);
        assert_eq!(dialer.preference("multi.test").unwrap(), [ip("::1"), ip("127.0.0.1")]);
    }

    /// Answers with whatever the test put in, with a TTL; fails when empty.
    struct Scripted(Mutex<(Vec<IpAddr>, Duration)>);

    #[async_trait]
    impl Resolver for Scripted {
        async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
            Ok(self.resolve_with_ttl(host).await?.0)
        }
        async fn resolve_with_ttl(&self, _host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
            let (ips, ttl) = self.0.lock().unwrap().clone();
            if ips.is_empty() {
                return Err(io::Error::other("DNS is down"));
            }
            Ok((ips, Some(ttl)))
        }
    }

    #[tokio::test]
    async fn an_address_dropped_from_dns_is_used_only_until_its_ttl_runs_out() {
        let resolver = Arc::new(Scripted(Mutex::new((vec![ip("127.0.0.2"), ip("127.0.0.1")], Duration::from_secs(1)))));
        let dialer = Dialer::new(resolver.clone());
        let target = Target::domain("multi.test", 9);
        dialer.prefer("multi.test", vec![ip("127.0.0.2"), ip("127.0.0.1")]);
        assert_eq!(dialer.resolve(&target).await.unwrap()[0].ip(), ip("127.0.0.2"));

        // The server moved: DNS now gives only 127.0.0.1.
        resolver.0.lock().unwrap().0 = vec![ip("127.0.0.1")];
        let ips = |addrs: Vec<SocketAddr>| addrs.into_iter().map(|a| a.ip()).collect::<Vec<_>>();
        assert_eq!(ips(dialer.resolve(&target).await.unwrap()), [ip("127.0.0.2"), ip("127.0.0.1")], "still within its TTL");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(ips(dialer.resolve(&target).await.unwrap()), [ip("127.0.0.1")]);
        assert_eq!(dialer.preference("multi.test").unwrap(), [ip("127.0.0.1")]);

        // DNS down: what it vouched for until recently is still tried.
        resolver.0.lock().unwrap().0.clear();
        assert_eq!(ips(dialer.resolve(&target).await.unwrap()), [ip("127.0.0.1")]);
        // A name never seen fails with the DNS error.
        assert!(dialer.resolve(&Target::domain("other.test", 9)).await.is_err());
    }

    #[tokio::test]
    async fn tests_choose_with_hysteresis_and_a_network_change_starts_over() {
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let dialer = Dialer::new(Arc::new(Fixed(vec![a, b])));
        dialer.lookup("multi.test").await.unwrap();
        dialer.record_tests("multi.test", &[(a, Some(100)), (b, Some(110))], true);
        assert_eq!(dialer.preference("multi.test").unwrap(), [a, b]);
        // b clearly better, but only once: no switch yet.
        dialer.record_tests("multi.test", &[(a, Some(200)), (b, Some(10))], true);
        assert_eq!(dialer.preference("multi.test").unwrap()[0], a);
        assert_eq!(dialer.address_report("multi.test").unwrap().choice, ChoiceKind::Holding);
        dialer.record_tests("multi.test", &[(a, Some(200)), (b, Some(10))], true);
        assert_eq!(dialer.preference("multi.test").unwrap()[0], b);
        assert_eq!(dialer.tests_due("multi.test", &[a, b]), [b]);

        assert_eq!(dialer.network_generation(), 0);
        dialer.on_network_change();
        assert_eq!(dialer.network_generation(), 1);
        assert!(!dialer.record_current_tests(0, "multi.test", &[(a, Some(1))], true));
        assert_eq!(dialer.preference("multi.test"), None);
        let report = dialer.address_report("multi.test").unwrap();
        assert!(report.addresses.iter().all(|r| r.stale && !r.history.is_empty()));
        assert_eq!(dialer.tests_due("multi.test", &[a, b]), [a, b]);
        // Connections go back to DNS order until something is learned.
        let order: Vec<IpAddr> =
            dialer.resolve(&Target::domain("multi.test", 1)).await.unwrap().iter().map(|s| s.ip()).collect();
        assert_eq!(order, [a, b]);
    }

    #[tokio::test]
    async fn state_survives_a_save_and_load() {
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let dialer = Dialer::new(Arc::new(Fixed(vec![a, b])));
        dialer.lookup("multi.test").await.unwrap();
        dialer.record_tests("multi.test", &[(a, Some(100)), (b, None)], true);
        let saved = dialer.export_state();
        let text = String::from_utf8(saved.clone()).unwrap();
        assert!(text.contains("\"version\": 2") && text.contains("multi.test"), "{text}");

        let other = Dialer::new(Arc::new(Fixed(vec![a, b])));
        assert_eq!(other.import_state(&saved).unwrap(), 1);
        assert_eq!(other.preference("multi.test").unwrap(), [a, b]);
        let (x, y) = (other.address_report("multi.test").unwrap(), dialer.address_report("multi.test").unwrap());
        assert_eq!((x.chosen, x.choice), (y.chosen, y.choice));
        for (p, q) in x.addresses.iter().zip(&y.addresses) {
            assert_eq!((p.ip, &p.history, p.score), (q.ip, &q.history, q.score));
        }
        assert!(other.import_state(b"[1, 2]").is_err());
    }
}
