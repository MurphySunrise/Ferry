//! Outgoing sockets.
//!
//! Every socket Ferry itself opens to the outside world (to proxy servers, to
//! direct destinations, to upstream DNS) must be created here. When TUN mode is
//! on, the default route points at the TUN device, so these sockets are pinned
//! to the physical interface; otherwise Ferry would capture its own traffic.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::{Host, Target};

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

/// Connects a TCP socket to `addr`, pinned to the outbound interface unless
/// `addr` is on this machine.
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv6() { TcpSocket::new_v6()? } else { TcpSocket::new_v4()? };
    if !stays_local(addr.ip()) {
        pin(SockRef::from(&socket), addr.is_ipv6())?;
    }
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect to {addr} timed out")))??;
    stream.set_nodelay(true)?;
    let _ = SockRef::from(&stream).set_keepalive(true);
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
}

/// Runs `fut` with every domain the dialer resolves forced to `ip`. Used to
/// test one particular address of a proxy server: the protocol code needs no
/// change, it dials its server by name as usual and lands on `ip`.
pub async fn with_pinned_ip<F: Future>(ip: IpAddr, fut: F) -> F::Output {
    PINNED_IP.scope(ip, fut).await
}

/// How long a remembered address order is trusted before it is looked at again.
const PREFERENCE_TTL: Duration = Duration::from_secs(30 * 60);
/// At most this many addresses are raced or tried for one host.
const MAX_CANDIDATES: usize = 6;

struct Preference {
    /// Best first.
    order: Vec<IpAddr>,
    at: Instant,
}

/// Resolves and connects. Outbound protocols get one of these and use it for
/// every connection to their server.
///
/// A server name often resolves to several addresses and the first one is not
/// always the one that works best (or at all). The dialer therefore remembers
/// an order per host: the first connection races all addresses and keeps the
/// winner, a full test can set the order explicitly with [`Dialer::prefer`],
/// and an address that stops answering loses its place.
#[derive(Clone)]
pub struct Dialer {
    resolver: Arc<dyn Resolver>,
    preferences: Arc<Mutex<HashMap<String, Preference>>>,
}

impl Dialer {
    pub fn new(resolver: Arc<dyn Resolver>) -> Self {
        Self { resolver, preferences: Arc::default() }
    }

    pub fn system() -> Self {
        Self::new(Arc::new(SystemResolver))
    }

    /// Every address of `host`, straight from the resolver, IPv4 first.
    pub async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let mut ips = self.resolver.resolve(host).await?;
        ips.sort_by_key(|ip| ip.is_ipv6());
        ips.dedup();
        Ok(ips)
    }

    /// Sets the address order for `host`, best first, as found by a test.
    pub fn prefer(&self, host: &str, order: Vec<IpAddr>) {
        let mut map = self.preferences.lock().unwrap();
        if order.is_empty() {
            map.remove(host);
        } else {
            map.insert(host.to_string(), Preference { order, at: Instant::now() });
        }
    }

    /// The remembered order for `host`, if it is still fresh.
    pub fn preference(&self, host: &str) -> Option<Vec<IpAddr>> {
        let map = self.preferences.lock().unwrap();
        map.get(host).filter(|p| p.at.elapsed() < PREFERENCE_TTL).map(|p| p.order.clone())
    }

    /// Every remembered order that is still fresh, for saving across restarts.
    pub fn preferences(&self) -> Vec<(String, Vec<IpAddr>)> {
        let map = self.preferences.lock().unwrap();
        let mut all: Vec<(String, Vec<IpAddr>)> = map
            .iter()
            .filter(|(_, p)| p.at.elapsed() < PREFERENCE_TTL)
            .map(|(host, p)| (host.clone(), p.order.clone()))
            .collect();
        all.sort();
        all
    }

    fn forget(&self, host: &str, ip: IpAddr) {
        let mut map = self.preferences.lock().unwrap();
        if let Some(p) = map.get_mut(host) {
            p.order.retain(|known| *known != ip);
            if p.order.is_empty() {
                map.remove(host);
            }
        }
    }

    /// All addresses for `target`: remembered order first, then IPv4, then IPv6.
    pub async fn resolve(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        let host = match &target.host {
            Host::Ip(ip) => return Ok(vec![SocketAddr::new(*ip, target.port)]),
            Host::Domain(d) => d,
        };
        if let Ok(ip) = PINNED_IP.try_with(|ip| *ip) {
            return Ok(vec![SocketAddr::new(ip, target.port)]);
        }
        let preferred = self.preference(host).unwrap_or_default();
        let mut ips = match self.lookup(host).await {
            Ok(ips) => ips,
            // A tested address is still worth trying when DNS is down.
            Err(e) if preferred.is_empty() => return Err(e),
            Err(_) => Vec::new(),
        };
        if ips.is_empty() && preferred.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("no address found for {host}")));
        }
        ips.retain(|ip| !preferred.contains(ip));
        Ok(preferred.into_iter().chain(ips).map(|ip| SocketAddr::new(ip, target.port)).collect())
    }

    /// Resolves `target` and connects. With several untested addresses they
    /// are raced and the first to answer is kept and remembered; with a known
    /// order the best is tried first and the rest are fallbacks.
    pub async fn tcp(&self, target: &Target) -> io::Result<TcpStream> {
        let mut addrs = self.resolve(target).await?;
        addrs.truncate(MAX_CANDIDATES);
        let host = target.domain_str();
        let pinned = PINNED_IP.try_with(|_| ()).is_ok();

        if let (Some(host), false, true) = (host, pinned, addrs.len() > 1) {
            if self.preference(host).is_none() {
                return self.race(host, addrs).await;
            }
        }

        let mut last = None;
        for addr in addrs {
            match connect_tcp(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    if let (Some(host), false) = (host, pinned) {
                        self.forget(host, addr.ip());
                    }
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to")))
    }

    /// Connects to every address at once and keeps the first that answers.
    async fn race(&self, host: &str, addrs: Vec<SocketAddr>) -> io::Result<TcpStream> {
        let mut attempts = tokio::task::JoinSet::new();
        for addr in &addrs {
            let addr = *addr;
            attempts.spawn(async move { (addr, connect_tcp(addr).await) });
        }
        let mut last = None;
        while let Some(joined) = attempts.join_next().await {
            match joined {
                Ok((addr, Ok(stream))) => {
                    // Winner first, the others keep their resolver order.
                    let mut order = vec![addr.ip()];
                    order.extend(addrs.iter().map(|a| a.ip()).filter(|ip| *ip != addr.ip()));
                    self.prefer(host, order);
                    return Ok(stream);
                }
                Ok((_, Err(e))) => last = Some(e),
                Err(_) => {}
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to")))
    }

    /// Resolves `target` to its best address and returns a UDP socket of the
    /// matching family together with that address.
    pub async fn udp(&self, target: &Target) -> io::Result<(UdpSocket, SocketAddr)> {
        let addr = self.resolve(target).await?[0];
        Ok((bind_udp_for(addr)?, addr))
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
    async fn races_addresses_and_remembers_the_one_that_answers() {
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
    }

    #[tokio::test]
    async fn a_dead_preferred_address_is_dropped_and_the_next_one_used() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip("127.0.0.1"), ip("::1")])));
        let target = Target::domain("multi.test", port);

        // A test said ::1 was best, but nothing listens there any more.
        dialer.prefer("multi.test", vec![ip("::1"), ip("127.0.0.1")]);
        let stream = dialer.tcp(&target).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), ip("127.0.0.1"));
        assert_eq!(dialer.preference("multi.test").unwrap(), [ip("127.0.0.1")]);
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
        assert!(dialer.preference("multi.test").is_none(), "a pinned attempt must not change the order");
        assert_eq!(dialer.lookup("10.1.2.3").await.unwrap(), [ip("10.1.2.3")]);
    }
}
