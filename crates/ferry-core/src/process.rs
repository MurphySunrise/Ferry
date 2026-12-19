//! Finds which local process owns a socket, so rules can route by program
//! (`PROCESS-NAME`, `PROCESS-PATH`).
//!
//! The inbound knows the application's side of a connection only as an
//! address and a port. The kernel's socket table maps that back to a process.
//! Seeing other users' processes needs root, which the core has whenever TUN
//! is on; as an ordinary user the lookup still covers that user's programs.

use std::net::{IpAddr, SocketAddr};

use ferry_common::Network;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Full path of the executable; empty when the kernel would not tell.
    pub path: String,
    /// File name of the executable.
    pub name: String,
    /// A second program with a claim on the socket, when there is one: the
    /// program that created it and handed it to `pid`, or the application a
    /// system helper opened it for (WebKit's network process works that way
    /// for every app that embeds a web view). Rules match either program.
    pub origin: Option<Box<ProcessInfo>>,
}

/// The process whose socket is bound to `local`, if it can be told.
pub fn lookup(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
    imp::lookup(network, local)
}

/// A socket in the kernel's tables, with the program that owns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedSocket {
    pub network: Network,
    /// The address and port it is bound to; the wildcard address when it is
    /// not bound to one.
    pub local: SocketAddr,
    pub pid: u32,
    /// File name of the executable; empty when the kernel would not tell.
    pub name: String,
    /// Full path of the executable; empty when the kernel would not tell.
    pub path: String,
    /// The program the socket was created by or for, when that is another
    /// one (see [`ProcessInfo::origin`]): name and path.
    pub origin: Option<(String, String)>,
}

/// Every TCP and UDP socket in the kernel's tables with its owner. See
/// [`sockets_where`].
pub fn sockets() -> Vec<OwnedSocket> {
    sockets_where(|_, _| true)
}

/// The sockets for which `keep(network, local address)` says yes, with
/// their owners. The filter runs before the owner is looked up, so sockets
/// that are of no interest cost nothing beyond the table walk. Each process
/// is looked up once per call, however many sockets it has.
///
/// Without root only the calling user's programs can be named; sockets of
/// other users' processes come with an empty name when even the short name
/// is off limits.
pub fn sockets_where(keep: impl Fn(Network, SocketAddr) -> bool) -> Vec<OwnedSocket> {
    imp::sockets_where(&keep)
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // Each socket in `net.inet.{tcp,udp}.pcblist_n` is a run of records, every
    // one starting with its length and a kind tag and padded to 8 bytes. Walking
    // by those headers, instead of assuming a fixed size per socket, keeps this
    // working when a macOS release grows one of the records.
    const XSO_SOCKET: u32 = 0x001;
    const XSO_INPCB: u32 = 0x010;

    // struct xinpcb_n (packed to 4 bytes)
    const INP_LPORT: usize = 18;
    const INP_VFLAG: usize = 44;
    const INP_LADDR: usize = 64;
    const INP_MIN_LEN: usize = 80;
    const INP_IPV4: u8 = 0x1;
    const INP_IPV6: u8 = 0x2;

    // struct xsocket_n (packed to 4 bytes)
    const SO_LAST_PID: usize = 68;
    const SO_E_PID: usize = 72;
    const SO_MIN_LEN: usize = 76;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Entry {
        pub port: u16,
        pub v4: Option<Ipv4Addr>,
        pub v6: Option<Ipv6Addr>,
        /// The process that last used the socket.
        pub pid: u32,
        /// The process it was created by or for; 0 when the same or unknown.
        pub origin: u32,
    }

    fn sysctl(name: &CStr) -> Option<Vec<u8>> {
        // The table can grow between asking for its size and reading it.
        for _ in 0..3 {
            let mut len: libc::size_t = 0;
            // SAFETY: a null buffer with a length pointer asks only for the size.
            let rc = unsafe {
                libc::sysctlbyname(name.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0)
            };
            if rc != 0 {
                return None;
            }
            let mut buf = vec![0u8; len + len / 8 + 4096];
            let mut got: libc::size_t = buf.len();
            // SAFETY: `buf` is writable for `got` bytes.
            let rc = unsafe {
                libc::sysctlbyname(name.as_ptr(), buf.as_mut_ptr().cast(), &mut got, std::ptr::null_mut(), 0)
            };
            if rc == 0 {
                buf.truncate(got);
                return Some(buf);
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
                return None;
            }
        }
        None
    }

    fn u32_at(buf: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap())
    }

    pub(super) fn parse(buf: &[u8]) -> Vec<Entry> {
        let mut out = Vec::new();
        if buf.len() < 8 {
            return out;
        }
        // The table starts (and ends) with a `struct xinpgen`.
        let mut at = u32_at(buf, 0) as usize;
        let mut pending: Option<Entry> = None;
        while at + 8 <= buf.len() {
            let len = u32_at(buf, at) as usize;
            let kind = u32_at(buf, at + 4);
            if len < 8 || at + len > buf.len() {
                break;
            }
            let rec = &buf[at..at + len];
            match kind {
                XSO_INPCB if len >= INP_MIN_LEN => {
                    let flag = rec[INP_VFLAG];
                    let addr = &rec[INP_LADDR..INP_LADDR + 16];
                    pending = Some(Entry {
                        port: u16::from_be_bytes([rec[INP_LPORT], rec[INP_LPORT + 1]]),
                        // An IPv4 address sits in the last four bytes of the field.
                        v4: (flag & INP_IPV4 != 0)
                            .then(|| Ipv4Addr::new(addr[12], addr[13], addr[14], addr[15])),
                        v6: (flag & INP_IPV6 != 0)
                            .then(|| Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap())),
                        pid: 0,
                        origin: 0,
                    });
                }
                XSO_SOCKET if len >= SO_MIN_LEN => {
                    if let Some(mut entry) = pending.take() {
                        let effective = u32_at(rec, SO_E_PID);
                        let last = u32_at(rec, SO_LAST_PID);
                        entry.pid = if last != 0 { last } else { effective };
                        entry.origin = if effective != entry.pid { effective } else { 0 };
                        if entry.pid != 0 && entry.port != 0 {
                            out.push(entry);
                        }
                    }
                }
                _ => {}
            }
            at += (len + 7) & !7;
        }
        out
    }

    /// Picks the socket that best fits `local`: the exact address first, then a
    /// socket bound to the wildcard address, then the only socket on that port.
    pub(super) fn pick(entries: &[Entry], local: SocketAddr) -> Option<Entry> {
        let ip = local.ip().to_canonical();
        let mut wildcard = None;
        let mut same_port: Vec<Entry> = Vec::new();
        for e in entries.iter().filter(|e| e.port == local.port()) {
            let (exact, any) = match ip {
                IpAddr::V4(want) => match e.v4 {
                    Some(have) => (have == want, have.is_unspecified()),
                    None => continue,
                },
                IpAddr::V6(want) => match e.v6 {
                    Some(have) => (have == want, have.is_unspecified()),
                    None => continue,
                },
            };
            if exact {
                return Some(*e);
            }
            if any {
                wildcard.get_or_insert(*e);
            }
            same_port.push(*e);
        }
        wildcard.or_else(|| {
            same_port.dedup_by_key(|e| e.pid);
            (same_port.len() == 1).then(|| same_port[0])
        })
    }

    fn describe(pid: u32) -> ProcessInfo {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` is writable for its whole length.
        let n = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n > 0 {
            let path = String::from_utf8_lossy(&buf[..n as usize]).into_owned();
            let name = path.rsplit('/').next().unwrap_or_default().to_string();
            return ProcessInfo { pid, path, name, origin: None };
        }
        // The path of another user's process is off limits without root, but
        // its short name may still be readable.
        let mut short = [0u8; 256];
        // SAFETY: as above.
        let n = unsafe { libc::proc_name(pid as libc::c_int, short.as_mut_ptr().cast(), short.len() as u32) };
        let name = if n > 0 { String::from_utf8_lossy(&short[..n as usize]).into_owned() } else { String::new() };
        ProcessInfo { pid, path: String::new(), name, origin: None }
    }

    pub(super) fn entries(network: Network) -> Vec<Entry> {
        let name = match network {
            Network::Tcp => c"net.inet.tcp.pcblist_n",
            Network::Udp => c"net.inet.udp.pcblist_n",
        };
        sysctl(name).map(|buf| parse(&buf)).unwrap_or_default()
    }

    pub fn lookup(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
        let entry = pick(&entries(network), local)?;
        let mut info = describe(entry.pid);
        if entry.origin != 0 {
            let origin = describe(entry.origin);
            if !origin.name.is_empty() {
                if info.name.is_empty() {
                    return Some(origin);
                }
                info.origin = Some(Box::new(origin));
            }
        }
        (!info.name.is_empty()).then_some(info)
    }

    /// The local address of a table entry: IPv4 when the socket carries
    /// IPv4 (a dual-stack socket bound to the wildcard shows as 0.0.0.0).
    pub(super) fn local_of(entry: &Entry) -> SocketAddr {
        let ip = match (entry.v4, entry.v6) {
            (Some(v4), _) => IpAddr::V4(v4),
            (None, Some(v6)) => IpAddr::V6(v6),
            (None, None) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        SocketAddr::new(ip, entry.port)
    }

    pub fn sockets_where(keep: &dyn Fn(Network, SocketAddr) -> bool) -> Vec<OwnedSocket> {
        use std::collections::HashMap;
        // One scan: a pid is looked up once, and cannot be reused by another
        // process within it in any way that matters.
        let mut known: HashMap<u32, (String, String)> = HashMap::new();
        let mut describe_once = |pid: u32| -> (String, String) {
            known
                .entry(pid)
                .or_insert_with(|| {
                    let info = describe(pid);
                    (info.name, info.path)
                })
                .clone()
        };
        let mut out = Vec::new();
        for network in [Network::Tcp, Network::Udp] {
            for entry in entries(network) {
                let local = local_of(&entry);
                if !keep(network, local) {
                    continue;
                }
                let (name, path) = describe_once(entry.pid);
                let origin = (entry.origin != 0)
                    .then(|| describe_once(entry.origin))
                    .filter(|(name, _)| !name.is_empty());
                out.push(OwnedSocket { network, local, pid: entry.pid, name, path, origin });
            }
        }
        out
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::*;

    pub fn lookup(_: Network, _: SocketAddr) -> Option<ProcessInfo> {
        None
    }

    pub fn sockets_where(_: &dyn Fn(Network, SocketAddr) -> bool) -> Vec<OwnedSocket> {
        Vec::new()
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::imp::{pick, Entry};
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};

    fn me() -> (u32, String) {
        (std::process::id(), std::env::current_exe().unwrap().canonicalize().unwrap().display().to_string())
    }

    fn assert_is_me(found: Option<ProcessInfo>, what: &str) {
        let (pid, path) = me();
        let found = found.unwrap_or_else(|| panic!("{what}: no process found"));
        assert_eq!(found.pid, pid, "{what}");
        assert_eq!(found.origin, None, "{what}: a socket this process made for itself");
        assert_eq!(std::fs::canonicalize(&found.path).unwrap().display().to_string(), path, "{what}");
        assert_eq!(found.name, path.rsplit('/').next().unwrap(), "{what}");
    }

    // These read the real kernel table, so they also check the record offsets
    // against the macOS version the tests run on.

    #[test]
    fn finds_the_owner_of_a_tcp_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        assert_is_me(lookup(Network::Tcp, client.local_addr().unwrap()), "tcp v4");

        let listener = TcpListener::bind("[::1]:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        assert_is_me(lookup(Network::Tcp, client.local_addr().unwrap()), "tcp v6");
    }

    #[test]
    fn finds_the_owner_of_a_udp_socket() {
        let bound = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_is_me(lookup(Network::Udp, bound.local_addr().unwrap()), "udp bound to an address");

        // Most programs bind UDP to the wildcard address; the packet's source
        // is then whichever interface address the kernel chose.
        let any = UdpSocket::bind("0.0.0.0:0").unwrap();
        let seen = SocketAddr::new("127.0.0.1".parse().unwrap(), any.local_addr().unwrap().port());
        assert_is_me(lookup(Network::Udp, seen), "udp bound to the wildcard");

        // A dual-stack socket sending IPv4.
        let dual = UdpSocket::bind("[::]:0").unwrap();
        let seen = SocketAddr::new("127.0.0.1".parse().unwrap(), dual.local_addr().unwrap().port());
        assert_is_me(lookup(Network::Udp, seen), "dual-stack udp");
    }

    #[test]
    fn an_unused_port_has_no_owner() {
        let port = {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        assert_eq!(lookup(Network::Udp, SocketAddr::new("127.0.0.1".parse().unwrap(), port)), None);
    }

    #[test]
    fn prefers_the_exact_address_then_the_wildcard() {
        let v4 = |ip: [u8; 4], port, pid| Entry { port, v4: Some(Ipv4Addr::from(ip)), v6: None, pid, origin: 0 };
        let entries = [
            v4([0, 0, 0, 0], 5000, 1),
            v4([10, 0, 0, 2], 5000, 2),
            v4([10, 0, 0, 3], 6000, 3),
            v4([10, 0, 0, 4], 7000, 4),
            v4([10, 0, 0, 5], 7000, 5),
            Entry { port: 8000, v4: None, v6: Some(Ipv6Addr::LOCALHOST), pid: 6, origin: 0 },
        ];
        let at = |s: &str| pick(&entries, s.parse().unwrap()).map(|e| e.pid);
        assert_eq!(at("10.0.0.2:5000"), Some(2));
        assert_eq!(at("10.0.0.9:5000"), Some(1), "wildcard socket");
        assert_eq!(at("10.0.0.9:6000"), Some(3), "only socket on that port");
        assert_eq!(at("10.0.0.9:7000"), None, "two candidates, neither fits");
        assert_eq!(at("[::ffff:10.0.0.2]:5000"), Some(2), "mapped address");
        assert_eq!(at("127.0.0.1:8000"), None, "wrong family");
        assert_eq!(at("[::1]:8000"), Some(6));
        assert_eq!(at("10.0.0.2:9999"), None);
    }

    #[test]
    fn lists_sockets_with_their_owners() {
        let (pid, path) = me();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (u, t) = (udp.local_addr().unwrap(), listener.local_addr().unwrap());
        let found = sockets_where(|network, local| (network, local) == (Network::Udp, u) || (network, local) == (Network::Tcp, t));
        assert_eq!(found.len(), 2, "{found:?}");
        for socket in &found {
            assert_eq!(socket.pid, pid);
            assert_eq!(socket.name, path.rsplit('/').next().unwrap());
            assert_eq!(std::fs::canonicalize(&socket.path).unwrap().display().to_string(), path);
            assert_eq!(socket.origin, None);
        }
        assert!(found.iter().any(|s| s.network == Network::Udp && s.local == u));
        assert!(found.iter().any(|s| s.network == Network::Tcp && s.local == t));
        // The filter sees wildcard sockets as such.
        let any = UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = any.local_addr().unwrap().port();
        let wild = sockets_where(|network, local| network == Network::Udp && local.port() == port);
        assert_eq!(wild.len(), 1);
        assert!(wild[0].local.ip().is_unspecified(), "{:?}", wild[0]);
        assert!(sockets().len() >= 3);
    }

    /// What strict mode's socket scan costs: the whole table walk, and the
    /// walk with the owner looked up only for sockets bound to a specific,
    /// non-loopback IPv4 address (what the core does every second).
    ///
    /// `cargo test --release -p ferry-core --lib -- --ignored --nocapture socket_scan_cost`
    #[test]
    #[ignore]
    fn socket_scan_cost() {
        let steerable = |_: Network, local: SocketAddr| match local.ip() {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_loopback(),
            IpAddr::V6(_) => false,
        };
        let n = 200;
        let started = std::time::Instant::now();
        let mut all = 0;
        for _ in 0..n {
            all = sockets().len();
        }
        let full = started.elapsed() / n;
        let started = std::time::Instant::now();
        let mut kept = 0;
        for _ in 0..n {
            kept = sockets_where(steerable).len();
        }
        let filtered = started.elapsed() / n;
        let tcp = super::imp::entries(Network::Tcp).len();
        let udp = super::imp::entries(Network::Udp).len();
        println!("{tcp} TCP + {udp} UDP sockets; all with owners: {full:?} per scan ({all} sockets); steerable only: {filtered:?} per scan ({kept} sockets)");
    }

    /// `cargo test --release -p ferry-core --lib -- --ignored --nocapture lookup_cost`
    #[test]
    #[ignore]
    fn lookup_cost() {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        for (network, addr) in [(Network::Tcp, client.local_addr().unwrap()), (Network::Udp, udp.local_addr().unwrap())] {
            let n = 2000;
            let started = std::time::Instant::now();
            for _ in 0..n {
                assert!(lookup(network, addr).is_some());
            }
            let sockets = super::imp::entries(network).len();
            println!("{network:?}: {:?} per lookup, {sockets} sockets in the table", started.elapsed() / n);
        }
    }
}
