//! Finds which local process owns a socket, so rules can route by program
//! (`PROCESS-NAME`, `PROCESS-PATH`).
//!
//! The inbound knows the application's side of a connection only as an
//! address and a port. The kernel's socket table maps that back to a process.
//! Seeing other users' processes in full needs root, which the core has
//! whenever TUN is on; as an ordinary user the lookup still covers that
//! user's programs.
//!
//! What counts as a match, and what does not:
//!
//! - A socket bound to the very address (and port) the connection came from
//!   matches. A socket bound to the wildcard address on that port matches
//!   only when no socket is bound to the exact address. A socket on the same
//!   port but bound to another specific address never matches: a port alone
//!   says nothing about who sent a packet.
//! - When the far end of the connection is known (the inbound's own address,
//!   or the destination under TUN), a socket connected somewhere else does
//!   not match. A TCP socket that is not connected (a listener) never opened
//!   a connection, so it does not match a TCP connection.
//! - When several sockets fit (`SO_REUSEPORT`, or several processes sharing
//!   one socket) and they belong to the same program, that program is the
//!   answer. When they belong to different programs, the answer is
//!   [`Identity::Ambiguous`] with all of them, and nothing is guessed.
//!
//! The socket table is read at most once for lookups that need it at the
//! same time (11.3, 11.4): each lookup says from when on a reading of the
//! table will do for it ([`identify_since`]), normally the moment its
//! connection arrived. The application's socket existed before its first
//! packet did, so a table read after that moment answers exactly what a
//! fresh read would; nothing older is ever used. A burst of connections
//! then costs one table read instead of one each, and strict mode's scan
//! shares those reads too. Processes are not cached: each lookup asks the
//! kernel about each candidate afresh. A process id can be reused once its
//! process has exited, so the process found for an id is also checked to
//! have started before the table was read; one that started after it cannot
//! own a socket that was in it. A process whose start time cannot be read
//! is not named at all ([`Identity::Denied`]).
//!
//! What can be read depends on the caller (P5 item 07, measured on macOS
//! 26.4; see `examples/process_visibility.rs`): the socket tables, for
//! every user; for a process of another user, without root, the path
//! (`proc_pidpath`) but not `proc_pidinfo` or `proc_name`, so the start
//! time comes from `kern.proc.pid`, which `ps` uses too. A sandbox can
//! hide other processes altogether, the caller's own children included:
//! their sockets are then [`Identity::Denied`] without a name, or
//! [`Identity::Ambiguous`] when they share a port with a process that can
//! be named.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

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
    /// When the process started, in microseconds since the Unix epoch, if
    /// the kernel would tell.
    pub start: Option<u64>,
}

impl ProcessInfo {
    /// What tells programs apart for rules: name, path and origin.
    fn program(&self) -> (&str, &str, Option<(&str, &str)>) {
        (&self.name, &self.path, self.origin.as_deref().map(|o| (o.name.as_str(), o.path.as_str())))
    }

    /// "name (pid)", for showing a candidate.
    pub fn label(&self) -> String {
        let name = if self.name.is_empty() { "?" } else { &self.name };
        format!("{name} ({})", self.pid)
    }
}

/// The connection to find the owner of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query {
    pub network: Network,
    /// The application's address: the connection's source.
    pub local: SocketAddr,
    /// Where the application's socket is connected to, when known.
    pub remote: Option<SocketAddr>,
}

/// What a lookup found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    /// One program owns the socket (possibly through several processes of
    /// that program sharing it).
    Found(ProcessInfo),
    /// No socket in the tables fits.
    Unknown,
    /// Sockets of different programs fit; all of them.
    Ambiguous(Vec<ProcessInfo>),
    /// The socket belongs to a process this core may not look at in full
    /// (another user's process without root, or any other process when the
    /// core runs under a sandbox that hides other processes), or whose start
    /// time cannot be read, so that it cannot be told apart from a later
    /// process under the same pid. What could be read: the pid, and the
    /// short name if the kernel gave it (never when the start time is
    /// unknown).
    Denied(ProcessInfo),
    /// The socket tables could not be read at all (the system refused the
    /// `sysctl`). Nobody can be named, and nobody can be ruled out.
    Unavailable,
}

/// Who owns the socket a connection came from. See the module docs for
/// what counts as a match. Uses a reading of the table made from now on.
pub fn identify(query: &Query) -> Identity {
    imp::identify(query, Instant::now())
}

/// Like [`identify`], with any reading of the table made at or after
/// `since` (none made before it). Pass the moment the connection was seen:
/// its socket was in the table from then on, so such a reading is as good
/// as a fresh one, and lookups for connections that arrive together share
/// one reading.
pub fn identify_since(query: &Query, since: Instant) -> Identity {
    imp::identify(query, since)
}

/// The process whose socket is bound to `local`, if it can be told without
/// doubt. Same as [`identify`] without a far end, keeping only a clear answer.
pub fn lookup(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
    match identify(&Query { network, local, remote: None }) {
        Identity::Found(info) => Some(info),
        _ => None,
    }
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
    imp::sockets_where(&keep, Instant::now())
}

/// [`sockets_where`] with any reading of the tables made at or after
/// `since`; see [`identify_since`].
pub fn sockets_where_since(keep: impl Fn(Network, SocketAddr) -> bool, since: Instant) -> Vec<OwnedSocket> {
    imp::sockets_where(&keep, since)
}

/// A TCP socket that holds a port without being connected (a listener).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortHolder {
    pub local: SocketAddr,
    pub pid: u32,
    /// Empty when the kernel would not tell.
    pub name: String,
}

/// TCP sockets that listen on (or are bound to) `want`'s port at an address
/// that overlaps `want`'s: the same address, or either of them the wildcard.
/// Binding `want` would clash with each of them, even where the system
/// would let the bind through (`SO_REUSEADDR` lets a wildcard bind succeed
/// next to a specific one, which leaves the two sharing the port).
pub fn tcp_port_holders(want: SocketAddr) -> Vec<PortHolder> {
    imp::tcp_port_holders(want)
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Condvar, Mutex};

    // Each socket in `net.inet.{tcp,udp}.pcblist_n` is a run of records, every
    // one starting with its length and a kind tag and padded to 8 bytes. Walking
    // by those headers, instead of assuming a fixed size per socket, keeps this
    // working when a macOS release grows one of the records.
    pub(super) const XSO_SOCKET: u32 = 0x001;
    pub(super) const XSO_INPCB: u32 = 0x010;

    // struct xinpcb_n (packed to 4 bytes)
    pub(super) const INP_FPORT: usize = 16;
    pub(super) const INP_LPORT: usize = 18;
    pub(super) const INP_VFLAG: usize = 44;
    pub(super) const INP_FADDR: usize = 48;
    pub(super) const INP_LADDR: usize = 64;
    pub(super) const INP_MIN_LEN: usize = 80;
    pub(super) const INP_IPV4: u8 = 0x1;
    pub(super) const INP_IPV6: u8 = 0x2;

    // struct xsocket_n (packed to 4 bytes)
    pub(super) const SO_LAST_PID: usize = 68;
    pub(super) const SO_E_PID: usize = 72;
    pub(super) const SO_MIN_LEN: usize = 76;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Entry {
        pub port: u16,
        pub v4: Option<Ipv4Addr>,
        pub v6: Option<Ipv6Addr>,
        /// The far end; port 0 when the socket is not connected.
        pub fport: u16,
        pub fv4: Option<Ipv4Addr>,
        pub fv6: Option<Ipv6Addr>,
        /// The process that last used the socket.
        pub pid: u32,
        /// The process it was created by or for; 0 when the same or unknown.
        pub origin: u32,
    }

    impl Entry {
        fn local_ip(&self, v4: bool) -> Option<IpAddr> {
            if v4 {
                self.v4.map(IpAddr::V4)
            } else {
                self.v6.map(IpAddr::V6)
            }
        }

        fn foreign_ip(&self, v4: bool) -> Option<IpAddr> {
            if v4 {
                self.fv4.map(IpAddr::V4)
            } else {
                self.fv6.map(IpAddr::V6)
            }
        }
    }

    /// Memory for one reading of a table, mapped from the kernel and
    /// unmapped when dropped. A table with a few thousand sockets is several
    /// megabytes; taken from the allocator, every such buffer would stay
    /// with the process after it is freed (the allocator keeps large freed
    /// blocks for reuse), so a burst of lookups left it hundreds of
    /// megabytes larger.
    struct Mapped {
        ptr: *mut u8,
        len: usize,
    }

    impl Mapped {
        fn new(len: usize) -> Option<Mapped> {
            // SAFETY: an anonymous private mapping at an address of the
            // kernel's choosing.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            (p != libc::MAP_FAILED).then(|| Mapped { ptr: p.cast(), len })
        }

        fn bytes(&self, len: usize) -> &[u8] {
            // SAFETY: the mapping is readable for `self.len` bytes (zeros
            // where nothing was written) and lives as long as `self`.
            unsafe { std::slice::from_raw_parts(self.ptr, len.min(self.len)) }
        }
    }

    impl Drop for Mapped {
        fn drop(&mut self) {
            // SAFETY: the mapping made in `new`.
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
        }
    }

    /// Reads a table and parses it.
    fn sysctl_entries(name: &CStr) -> Option<Vec<Entry>> {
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
            let buf = Mapped::new(len + len / 8 + 4096)?;
            let mut got: libc::size_t = buf.len;
            // SAFETY: `buf` is writable for `got` bytes.
            let rc = unsafe {
                libc::sysctlbyname(name.as_ptr(), buf.ptr.cast(), &mut got, std::ptr::null_mut(), 0)
            };
            if rc == 0 {
                return Some(parse(buf.bytes(got)));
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
                    let (v4, v6) = (flag & INP_IPV4 != 0, flag & INP_IPV6 != 0);
                    let laddr = &rec[INP_LADDR..INP_LADDR + 16];
                    let faddr = &rec[INP_FADDR..INP_FADDR + 16];
                    // An IPv4 address sits in the last four bytes of the field.
                    let ip4 = |a: &[u8]| Ipv4Addr::new(a[12], a[13], a[14], a[15]);
                    let ip6 = |a: &[u8]| Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap());
                    pending = Some(Entry {
                        port: u16::from_be_bytes([rec[INP_LPORT], rec[INP_LPORT + 1]]),
                        v4: v4.then(|| ip4(laddr)),
                        v6: v6.then(|| ip6(laddr)),
                        fport: u16::from_be_bytes([rec[INP_FPORT], rec[INP_FPORT + 1]]),
                        fv4: v4.then(|| ip4(faddr)),
                        fv6: v6.then(|| ip6(faddr)),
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

    /// The sockets that could have sent the connection: those bound to its
    /// exact source address, or failing any, those bound to the wildcard
    /// address on its port. See the module docs.
    pub(super) fn candidates(entries: &[Entry], query: &Query) -> Vec<Entry> {
        let ip = query.local.ip().to_canonical();
        let v4 = ip.is_ipv4();
        let remote = query.remote.map(|r| SocketAddr::new(r.ip().to_canonical(), r.port()));
        let (mut exact, mut wildcard) = (Vec::new(), Vec::new());
        for e in entries.iter().filter(|e| e.port == query.local.port()) {
            let Some(have) = e.local_ip(v4) else { continue };
            let tier = if have == ip {
                &mut exact
            } else if have.is_unspecified() {
                &mut wildcard
            } else {
                continue; // the same port on another address is another socket
            };
            let connected = e.fport != 0;
            if query.network == Network::Tcp && !connected {
                continue; // a listener did not open this connection
            }
            if let (true, Some(remote)) = (connected, remote) {
                let same = e.fport == remote.port() && e.foreign_ip(remote.is_ipv4()) == Some(remote.ip());
                if !same {
                    continue; // connected somewhere else
                }
            }
            tier.push(*e);
        }
        if exact.is_empty() {
            wildcard
        } else {
            exact
        }
    }

    /// Microseconds since the Unix epoch.
    fn now_micros() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }

    /// What the kernel says about one process.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Described {
        pub info: ProcessInfo,
        /// Another user's process whose path this core may not read.
        pub denied: bool,
    }

    /// The process's owner and start time, from `proc_pidinfo`.
    fn bsd_info(pid: u32) -> Option<(u32, u64, String)> {
        // SAFETY: a zeroed proc_bsdinfo is a valid value of this plain C struct.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: `info` is writable for `size` bytes.
        let n = unsafe {
            libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size)
        };
        if n != size {
            return None;
        }
        let start = info.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(info.pbi_start_tvusec);
        let name_bytes: Vec<u8> = info.pbi_name.iter().chain(info.pbi_comm.iter()).map(|&c| c as u8).collect();
        let name_of = |bytes: &[u8]| {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        };
        let mut name = name_of(&name_bytes[..info.pbi_name.len()]);
        if name.is_empty() {
            name = name_of(&name_bytes[info.pbi_name.len()..]);
        }
        Some((info.pbi_uid, start, name))
    }

    /// The owner and start time of a process from `sysctl kern.proc.pid`,
    /// which every user may read (`ps` uses it), unlike
    /// `proc_pidinfo(PROC_PIDTBSDINFO)` for another user's process without
    /// root. `None` when the process does not exist or the answer does not
    /// have the expected layout.
    pub(super) fn kinfo(pid: u32) -> Option<(u32, u64)> {
        // struct kinfo_proc on 64-bit macOS: kp_proc (struct extern_proc)
        // starts with p_starttime (a struct timeval) and has p_pid at 40;
        // kp_eproc.e_ucred.cr_uid is at 420. Checked against proc_pidinfo
        // by a test.
        const SIZE: usize = 648;
        const P_PID: usize = 40;
        const CR_UID: usize = 420;
        let mut buf = [0u8; SIZE];
        let mut len: libc::size_t = SIZE;
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid as libc::c_int];
        // SAFETY: `buf` is writable for `len` bytes; `mib` holds 4 names.
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), 4, buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0)
        };
        // A pid nobody has answers with nothing at all.
        if rc != 0 || len != SIZE || u32_at(&buf, P_PID) != pid {
            return None;
        }
        let sec = i64::from_ne_bytes(buf[0..8].try_into().unwrap());
        let usec = i32::from_ne_bytes(buf[8..12].try_into().unwrap());
        let start = u64::try_from(sec).ok()?.saturating_mul(1_000_000).saturating_add(u64::try_from(usec).ok()?);
        Some((u32_at(&buf, CR_UID), start))
    }

    /// Looks one process up. `None` when it no longer exists, or when the
    /// process now under this pid started after `scanned_at` (the pid was
    /// reused: the socket's owner is gone). A process whose start time
    /// cannot be read at all is described as denied, with nothing named:
    /// it could be a newer process under the same pid.
    pub(super) fn describe(pid: u32, scanned_at: u64) -> Option<Described> {
        let bsd = bsd_info(pid);
        let (uid, start) = match &bsd {
            Some((uid, start, _)) => (Some(*uid), Some(*start)),
            None => kinfo(pid).map_or((None, None), |(uid, start)| (Some(uid), Some(start))),
        };
        if start.is_some_and(|start| start > scanned_at) {
            return None;
        }
        let unknown_start =
            || Some(Described { info: ProcessInfo { pid, path: String::new(), name: String::new(), origin: None, start: None }, denied: true });
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` is writable for its whole length.
        let n = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n > 0 {
            if start.is_none() {
                return unknown_start();
            }
            let path = String::from_utf8_lossy(&buf[..n as usize]).into_owned();
            let name = path.rsplit('/').next().unwrap_or_default().to_string();
            return Some(Described { info: ProcessInfo { pid, path, name, origin: None, start }, denied: false });
        }
        let gone = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        if gone && start.is_none() {
            return None;
        }
        if start.is_none() {
            return unknown_start();
        }
        // The path of another user's process is off limits without root, but
        // its short name may still be readable.
        let mut short = [0u8; 256];
        // SAFETY: as above.
        let n = unsafe { libc::proc_name(pid as libc::c_int, short.as_mut_ptr().cast(), short.len() as u32) };
        let mut name = if n > 0 { String::from_utf8_lossy(&short[..n as usize]).into_owned() } else { String::new() };
        if name.is_empty() {
            name = bsd.as_ref().map(|(_, _, name)| name.clone()).unwrap_or_default();
        }
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let denied = me != 0 && uid.is_none_or(|uid| uid != me);
        Some(Described { info: ProcessInfo { pid, path: String::new(), name, origin: None, start }, denied })
    }

    /// `None` when the table cannot be read.
    pub(super) fn entries(network: Network) -> Option<Vec<Entry>> {
        let name = match network {
            Network::Tcp => c"net.inet.tcp.pcblist_n",
            Network::Udp => c"net.inet.udp.pcblist_n",
        };
        sysctl_entries(name)
    }

    /// One reading of a socket table.
    pub(super) struct Table {
        /// When the reading began. Every socket in it existed at some point
        /// at or after this.
        pub read_at: Instant,
        /// The same moment as wall-clock microseconds, for telling reused
        /// process ids apart (see [`describe`]).
        pub scanned_at: u64,
        pub entries: Vec<Entry>,
        /// False when the system would not let the table be read: `entries`
        /// is then empty without meaning that no socket fits.
        pub readable: bool,
    }

    /// The latest reading of one table, and whether one is under way.
    #[derive(Default)]
    struct Slot {
        latest: Option<Arc<Table>>,
        reading: bool,
    }

    struct Tables {
        slots: [Mutex<Slot>; 2],
        read: [Condvar; 2],
    }

    static TABLES: Tables = Tables {
        slots: [Mutex::new(Slot { latest: None, reading: false }), Mutex::new(Slot { latest: None, reading: false })],
        read: [Condvar::new(), Condvar::new()],
    };

    /// Clears the "reading" mark even if the reading panics, so that the
    /// lookups waiting for it do not wait forever.
    struct Reading(usize);

    impl Drop for Reading {
        fn drop(&mut self) {
            let mut slot = TABLES.slots[self.0].lock().unwrap_or_else(|e| e.into_inner());
            slot.reading = false;
            TABLES.read[self.0].notify_all();
        }
    }

    /// A reading of `network`'s table that began at or after `since`: the
    /// latest one if it qualifies, otherwise a new one. One reading at a
    /// time; lookups that arrive while one is under way wait for it, and
    /// read again only if it began too early for them.
    pub(super) fn table(network: Network, since: Instant) -> Arc<Table> {
        let i = match network {
            Network::Tcp => 0,
            Network::Udp => 1,
        };
        let mut slot = TABLES.slots[i].lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(table) = slot.latest.as_ref().filter(|t| t.read_at >= since) {
                return table.clone();
            }
            if !slot.reading {
                break;
            }
            slot = TABLES.read[i].wait(slot).unwrap_or_else(|e| e.into_inner());
        }
        slot.reading = true;
        drop(slot);
        let reading = Reading(i);
        let read_at = Instant::now();
        let scanned_at = now_micros();
        let read = entries(network);
        let readable = read.is_some();
        let table = Arc::new(Table { read_at, scanned_at, entries: read.unwrap_or_default(), readable });
        TABLES.slots[i].lock().unwrap_or_else(|e| e.into_inner()).latest = Some(table.clone());
        drop(reading);
        table
    }

    /// Turns the fitting sockets into an answer, asking `describe` about
    /// each distinct process once.
    pub(super) fn decide(found: &[Entry], mut describe: impl FnMut(u32) -> Option<Described>) -> Identity {
        let mut owners: Vec<(u32, u32)> = found.iter().map(|e| (e.pid, e.origin)).collect();
        owners.sort_unstable();
        owners.dedup();
        let mut seen: HashMap<u32, Option<Described>> = HashMap::new();
        let mut whois = |pid: u32| seen.entry(pid).or_insert_with(|| describe(pid)).clone();
        let mut programs: Vec<(ProcessInfo, bool)> = Vec::new();
        for (pid, origin) in owners {
            let Some(Described { mut info, denied }) = whois(pid) else { continue };
            if origin != 0 {
                if let Some(o) = whois(origin).filter(|o| !o.info.name.is_empty()) {
                    if info.name.is_empty() {
                        // Nothing readable about the user of the socket:
                        // the program it was made for stands in.
                        programs.push((o.info, o.denied));
                        continue;
                    }
                    info.origin = Some(Box::new(o.info));
                }
            }
            programs.push((info, denied));
        }
        match programs.len() {
            0 => Identity::Unknown,
            _ if programs.iter().all(|(p, _)| p.program() == programs[0].0.program()) => {
                let (info, denied) = programs.swap_remove(0);
                if denied || info.name.is_empty() {
                    Identity::Denied(info)
                } else {
                    Identity::Found(info)
                }
            }
            _ => Identity::Ambiguous(programs.into_iter().map(|(p, _)| p).collect()),
        }
    }

    pub fn identify(query: &Query, since: Instant) -> Identity {
        let table = table(query.network, since);
        if !table.readable {
            return Identity::Unavailable;
        }
        let found = candidates(&table.entries, query);
        decide(&found, |pid| describe(pid, table.scanned_at))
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

    pub fn sockets_where(keep: &dyn Fn(Network, SocketAddr) -> bool, since: Instant) -> Vec<OwnedSocket> {
        // One scan: a pid is looked up once, and cannot be reused by another
        // process within it in any way that matters.
        // The two tables may have been read at different moments; a process
        // is checked against the reading its socket was found in.
        let tables = [table(Network::Tcp, since), table(Network::Udp, since)];
        let mut known: HashMap<(u32, u64), (String, String)> = HashMap::new();
        let mut describe_once = |pid: u32, scanned_at: u64| -> (String, String) {
            known
                .entry((pid, scanned_at))
                .or_insert_with(|| {
                    describe(pid, scanned_at).map(|d| (d.info.name, d.info.path)).unwrap_or_default()
                })
                .clone()
        };
        let mut out = Vec::new();
        for (network, table) in [Network::Tcp, Network::Udp].into_iter().zip(&tables) {
            for entry in table.entries.iter().copied() {
                let local = local_of(&entry);
                if !keep(network, local) {
                    continue;
                }
                let (name, path) = describe_once(entry.pid, table.scanned_at);
                let origin = (entry.origin != 0)
                    .then(|| describe_once(entry.origin, table.scanned_at))
                    .filter(|(name, _)| !name.is_empty());
                out.push(OwnedSocket { network, local, pid: entry.pid, name, path, origin });
            }
        }
        out
    }

    pub(super) fn holders(entries: &[Entry], want: SocketAddr) -> Vec<Entry> {
        let want_ip = want.ip().to_canonical();
        entries
            .iter()
            .filter(|e| e.port == want.port() && e.fport == 0)
            .filter(|e| {
                e.local_ip(want_ip.is_ipv4())
                    .is_some_and(|have| have == want_ip || have.is_unspecified() || want_ip.is_unspecified())
            })
            .copied()
            .collect()
    }

    pub fn tcp_port_holders(want: SocketAddr) -> Vec<PortHolder> {
        let scanned_at = now_micros();
        holders(&entries(Network::Tcp).unwrap_or_default(), want)
            .into_iter()
            .map(|e| PortHolder {
                local: local_of(&e),
                pid: e.pid,
                name: describe(e.pid, scanned_at).map(|d| d.info.name).unwrap_or_default(),
            })
            .collect()
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::*;

    pub fn identify(_: &Query, _: Instant) -> Identity {
        Identity::Unknown
    }

    pub fn sockets_where(_: &dyn Fn(Network, SocketAddr) -> bool, _: Instant) -> Vec<OwnedSocket> {
        Vec::new()
    }

    pub fn tcp_port_holders(_: SocketAddr) -> Vec<PortHolder> {
        Vec::new()
    }
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) mod tests {
    use super::imp::{candidates, decide, parse, Described, Entry};
    use super::*;
    use std::io::{BufRead, BufReader, Write as _};
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd};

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
        assert!(found.start.is_some_and(|s| s > 0), "{what}: start time known");
    }

    fn query(network: Network, local: SocketAddr, remote: Option<SocketAddr>) -> Query {
        Query { network, local, remote }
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

    /// What TUN hands the core for an IPv6 connection: the application's
    /// IPv6 socket, its source and the address it connected to.
    #[test]
    fn identifies_ipv6_sockets_with_their_remote_end() {
        let is_me = |found: Identity, what: &str| match found {
            Identity::Found(info) => assert_is_me(Some(info), what),
            other => panic!("{what}: {other:?}"),
        };
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let local = client.local_addr().unwrap();
        assert!(local.is_ipv6());
        is_me(identify(&query(Network::Tcp, local, Some(listener.local_addr().unwrap()))), "tcp v6 with remote");
        // The wrong remote end is not this socket.
        let elsewhere: SocketAddr = "[::1]:9".parse().unwrap();
        assert!(!matches!(identify(&query(Network::Tcp, local, Some(elsewhere))), Identity::Found(_)), "remote checked");

        let udp = UdpSocket::bind("[::1]:0").unwrap();
        is_me(identify(&query(Network::Udp, udp.local_addr().unwrap(), None)), "udp v6 bound to ::1");
        // A wildcard IPv6 socket sending from a v6 address.
        let any6 = UdpSocket::bind("[::]:0").unwrap();
        let seen = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), any6.local_addr().unwrap().port());
        is_me(identify(&query(Network::Udp, seen, None)), "udp v6 wildcard");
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
        let at = SocketAddr::new("127.0.0.1".parse().unwrap(), port);
        assert_eq!(identify(&query(Network::Udp, at, None)), Identity::Unknown);
    }

    /// 8.1: a socket on the same port but another address is not the owner,
    /// and a connected socket is matched by its far end too.
    #[test]
    fn the_same_port_alone_is_not_enough() {
        let bound = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = bound.local_addr().unwrap().port();
        // The old lookup named this process: "the only socket on that port".
        let elsewhere = SocketAddr::new("127.0.0.9".parse().unwrap(), port);
        assert_eq!(identify(&query(Network::Udp, elsewhere, None)), Identity::Unknown);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = TcpStream::connect(server).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let local = client.local_addr().unwrap();
        assert!(matches!(identify(&query(Network::Tcp, local, Some(server))), Identity::Found(_)));
        let other_end: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(identify(&query(Network::Tcp, local, Some(other_end))), Identity::Unknown, "connected elsewhere");
        // A listener's own port, with no connection on it: a listener is not
        // a connection's source.
        let idle = TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(identify(&query(Network::Tcp, idle.local_addr().unwrap(), None)), Identity::Unknown, "a listener opens no connection");

        // A UDP socket connected to one peer did not send to another.
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let connected = UdpSocket::bind("127.0.0.1:0").unwrap();
        connected.connect(peer.local_addr().unwrap()).unwrap();
        let src = connected.local_addr().unwrap();
        assert!(matches!(identify(&query(Network::Udp, src, Some(peer.local_addr().unwrap()))), Identity::Found(_)));
        assert_eq!(identify(&query(Network::Udp, src, Some(other_end))), Identity::Unknown);
    }

    fn v4(ip: [u8; 4], port: u16, pid: u32) -> Entry {
        Entry { port, v4: Some(Ipv4Addr::from(ip)), v6: None, fport: 0, fv4: Some(Ipv4Addr::UNSPECIFIED), fv6: None, pid, origin: 0 }
    }

    #[test]
    fn prefers_the_exact_address_then_the_wildcard() {
        let mut connected = v4([10, 0, 0, 7], 9000, 8);
        connected.fport = 443;
        connected.fv4 = Some(Ipv4Addr::new(1, 1, 1, 1));
        let entries = [
            v4([0, 0, 0, 0], 5000, 1),
            v4([10, 0, 0, 2], 5000, 2),
            v4([10, 0, 0, 3], 6000, 3),
            v4([10, 0, 0, 4], 7000, 4),
            v4([10, 0, 0, 5], 7000, 5),
            Entry { port: 8000, v4: None, v6: Some(Ipv6Addr::LOCALHOST), fport: 0, fv4: None, fv6: Some(Ipv6Addr::UNSPECIFIED), pid: 6, origin: 0 },
            connected,
        ];
        let at = |s: &str| {
            let pids: Vec<u32> = candidates(&entries, &query(Network::Udp, s.parse().unwrap(), None)).iter().map(|e| e.pid).collect();
            pids
        };
        assert_eq!(at("10.0.0.2:5000"), [2]);
        assert_eq!(at("10.0.0.9:5000"), [1], "wildcard socket");
        assert!(at("10.0.0.9:6000").is_empty(), "the only socket on the port, but bound elsewhere");
        assert!(at("10.0.0.9:7000").is_empty(), "two candidates, neither fits");
        assert_eq!(at("[::ffff:10.0.0.2]:5000"), [2], "mapped address");
        assert!(at("127.0.0.1:8000").is_empty(), "wrong family");
        assert_eq!(at("[::1]:8000"), [6]);
        assert!(at("10.0.0.2:9999").is_empty());
        // The far end.
        let with = |remote: &str| candidates(&entries, &query(Network::Udp, "10.0.0.7:9000".parse().unwrap(), Some(remote.parse().unwrap()))).len();
        assert_eq!(with("1.1.1.1:443"), 1);
        assert_eq!(with("1.1.1.1:53"), 0);
        assert_eq!(with("[::ffff:1.1.1.1]:443"), 1);
        // A TCP connection comes only from a connected socket.
        assert!(candidates(&entries, &query(Network::Tcp, "10.0.0.2:5000".parse().unwrap(), None)).is_empty());
        assert_eq!(candidates(&entries, &query(Network::Tcp, "10.0.0.7:9000".parse().unwrap(), None)).len(), 1);
    }

    fn described(pid: u32, name: &str, path: &str) -> Option<Described> {
        Some(Described {
            info: ProcessInfo { pid, path: path.into(), name: name.into(), origin: None, start: Some(1) },
            denied: false,
        })
    }

    /// 8.2: sockets of one program agree; sockets of two programs do not,
    /// and then nothing is guessed. 8.8: denied is its own answer.
    #[test]
    fn several_owners_of_one_port() {
        let found = [v4([127, 0, 0, 1], 5000, 10), v4([127, 0, 0, 1], 5000, 11), v4([127, 0, 0, 1], 5000, 10)];
        let same = |pid| described(pid, "app", "/Applications/App.app/Contents/MacOS/app");
        match decide(&found, same) {
            Identity::Found(info) => assert_eq!((info.pid, info.name.as_str()), (10, "app")),
            other => panic!("{other:?}"),
        }
        let different = |pid| if pid == 10 { described(pid, "app", "/a/app") } else { described(pid, "other", "/b/other") };
        match decide(&found, different) {
            Identity::Ambiguous(all) => {
                let labels: Vec<String> = all.iter().map(ProcessInfo::label).collect();
                assert_eq!(labels, ["app (10)", "other (11)"]);
            }
            other => panic!("{other:?}"),
        }
        // A candidate whose process is gone (or whose pid was reused since
        // the scan) drops out.
        let gone = |pid| if pid == 11 { None } else { described(pid, "app", "/a/app") };
        assert!(matches!(decide(&found, gone), Identity::Found(info) if info.pid == 10));
        assert_eq!(decide(&found, |_| None), Identity::Unknown);
        assert_eq!(decide(&[], |_| described(1, "x", "/x")), Identity::Unknown);
        // Another user's process without root: its short name at most.
        let denied = |pid| Some(Described { info: ProcessInfo { pid, path: String::new(), name: "nobodyd".into(), origin: None, start: None }, denied: true });
        assert!(matches!(decide(&found[..1], denied), Identity::Denied(info) if info.name == "nobodyd"));
        let nothing = |pid| Some(Described { info: ProcessInfo { pid, path: String::new(), name: String::new(), origin: None, start: None }, denied: false });
        assert!(matches!(decide(&found[..1], nothing), Identity::Denied(info) if info.pid == 10));
    }

    /// 8.9: a socket a system helper opened for an app names both: the
    /// helper (the process using it) and the app it was opened for. The
    /// record is built by hand the way the kernel lays it out for a
    /// delegated socket (`so_e_pid` set to the app); doing it for real needs
    /// a privilege only system helpers have.
    #[test]
    fn a_delegated_socket_names_the_helper_and_the_app() {
        let inpcb = |port: u16| {
            let mut rec = vec![0u8; 104];
            rec[0..4].copy_from_slice(&104u32.to_ne_bytes());
            rec[4..8].copy_from_slice(&imp::XSO_INPCB.to_ne_bytes());
            rec[imp::INP_LPORT..imp::INP_LPORT + 2].copy_from_slice(&port.to_be_bytes());
            rec[imp::INP_FPORT..imp::INP_FPORT + 2].copy_from_slice(&443u16.to_be_bytes());
            rec[imp::INP_VFLAG] = imp::INP_IPV4;
            rec[imp::INP_LADDR + 12..imp::INP_LADDR + 16].copy_from_slice(&[192, 168, 1, 20]);
            rec[imp::INP_FADDR + 12..imp::INP_FADDR + 16].copy_from_slice(&[17, 253, 144, 10]);
            rec
        };
        let socket = |last: u32, effective: u32| {
            let mut rec = vec![0u8; 80];
            rec[0..4].copy_from_slice(&80u32.to_ne_bytes());
            rec[4..8].copy_from_slice(&imp::XSO_SOCKET.to_ne_bytes());
            rec[imp::SO_LAST_PID..imp::SO_LAST_PID + 4].copy_from_slice(&last.to_ne_bytes());
            rec[imp::SO_E_PID..imp::SO_E_PID + 4].copy_from_slice(&effective.to_ne_bytes());
            rec
        };
        let mut buf = vec![0u8; 24];
        buf[0..4].copy_from_slice(&24u32.to_ne_bytes());
        buf.extend(inpcb(50000));
        buf.extend(socket(300, 700)); // WebKit networking (300) for the app (700)
        buf.extend(inpcb(50001));
        buf.extend(socket(701, 0)); // an ordinary socket
        buf.extend(vec![0u8; 24]);
        let entries = parse(&buf);
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].pid, entries[0].origin, entries[0].fport), (300, 700, 443));
        assert_eq!((entries[1].pid, entries[1].origin), (701, 0));

        let q = query(Network::Tcp, "192.168.1.20:50000".parse().unwrap(), Some("17.253.144.10:443".parse().unwrap()));
        let names = |pid| match pid {
            300 => described(pid, "com.apple.WebKit.Networking", "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"),
            700 => described(pid, "Skydive", "/Applications/Skydive.app/Contents/MacOS/Skydive"),
            _ => None,
        };
        match decide(&candidates(&entries, &q), names) {
            Identity::Found(info) => {
                assert_eq!(info.name, "com.apple.WebKit.Networking");
                assert_eq!(info.origin.unwrap().name, "Skydive");
            }
            other => panic!("{other:?}"),
        }
        // When the helper cannot be named, the app it worked for stands in.
        let only_app = |pid| if pid == 700 { described(pid, "Skydive", "/Applications/Skydive.app/Contents/MacOS/Skydive") } else {
            Some(Described { info: ProcessInfo { pid, path: String::new(), name: String::new(), origin: None, start: None }, denied: true })
        };
        assert!(matches!(decide(&candidates(&entries, &q), only_app), Identity::Found(info) if info.name == "Skydive"));
    }

    /// 8.7: a pid whose process started after the table was read belongs to
    /// a new process; the socket's owner is gone.
    #[test]
    fn a_reused_pid_is_not_taken_for_the_old_process() {
        let pid = std::process::id();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as u64;
        let mine = imp::describe(pid, now).expect("this process started before now");
        assert!(mine.info.start.unwrap() < now && !mine.denied);
        assert_eq!(imp::describe(pid, 1_000_000), None, "a table read in 1970 cannot have held this process's socket");
        // A process that exited is not described at all.
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let gone = child.id();
        child.wait().unwrap();
        assert_eq!(imp::describe(gone, now + 60_000_000), None);
    }

    /// P5 item 07: the start time and owner read from `kern.proc.pid` (the
    /// fallback for another user's process, where `proc_pidinfo` is denied
    /// without root) agree with `proc_pidinfo`, which checks the offsets
    /// against the macOS version the tests run on. A pid nobody has gives
    /// nothing.
    #[test]
    fn the_start_time_of_a_process_is_read_the_same_both_ways() {
        let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
        for pid in [std::process::id(), child.id()] {
            // SAFETY: a zeroed proc_bsdinfo is valid and writable for its size.
            let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
            let n = unsafe { libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
            let (uid, start) = imp::kinfo(pid).expect("kern.proc.pid answers for a live process");
            if n != size {
                println!("proc_pidinfo is not allowed here; kern.proc.pid gave uid {uid}, start {start}");
                continue;
            }
            assert_eq!(uid, info.pbi_uid, "pid {pid}");
            assert_eq!(start, info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec, "pid {pid}");
        }
        let _ = child.kill();
        let gone = child.id();
        child.wait().unwrap();
        assert_eq!(imp::kinfo(gone), None);
    }

    /// `socket(2)` + `SO_REUSEPORT` + `bind(2)`, which std cannot do.
    pub(crate) fn reuseport_udp(at: SocketAddr) -> UdpSocket {
        let SocketAddr::V4(at) = at else { panic!("IPv4 only") };
        // SAFETY: plain socket calls on a descriptor this function owns.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            assert!(fd >= 0);
            let one: libc::c_int = 1;
            let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            assert_eq!(libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, (&one as *const libc::c_int).cast(), size), 0);
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = at.port().to_be();
            addr.sin_addr.s_addr = u32::from(*at.ip()).to_be();
            let rc = libc::bind(fd, (&addr as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t);
            assert_eq!(rc, 0, "bind {at}: {}", std::io::Error::last_os_error());
            UdpSocket::from_raw_fd(fd)
        }
    }

    /// Runs as a child process of the test below: holds a UDP socket on the
    /// port it is given, with `SO_REUSEPORT`, until its stdin closes.
    #[test]
    #[ignore]
    fn helper_hold_udp_port() {
        let Ok(at) = std::env::var("FERRY_TEST_HOLD_UDP") else { return };
        let socket = reuseport_udp(at.parse().unwrap());
        let _ = socket.local_addr();
        println!("READY");
        std::io::stdout().flush().unwrap();
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    /// Another process holding `at` with `SO_REUSEPORT`, running `exe` (a
    /// copy of the test binary under another name, or the binary itself).
    pub(crate) struct Holder {
        child: std::process::Child,
        pub pid: u32,
    }

    impl Holder {
        pub(crate) fn start(exe: &std::path::Path, at: SocketAddr) -> Holder {
            let mut child = std::process::Command::new(exe)
                .args(["--exact", "process::tests::helper_hold_udp_port", "--ignored", "--nocapture", "--test-threads=1"])
                .env("FERRY_TEST_HOLD_UDP", at.to_string())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap_or_else(|e| panic!("this environment cannot run a second program ({}): {e}", exe.display()));
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            loop {
                match lines.next() {
                    Some(Ok(line)) if line.contains("READY") => break,
                    Some(Ok(_)) => continue,
                    other => panic!("helper did not start: {other:?}"),
                }
            }
            let pid = child.id();
            Holder { child, pid }
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.wait();
        }
    }

    /// A copy of the test binary under another name in the temporary
    /// directory: a "different program" for the kernel. Removed on drop.
    pub(crate) struct OtherProgram(pub std::path::PathBuf);

    impl OtherProgram {
        pub(crate) fn new() -> OtherProgram {
            let dir = std::env::temp_dir().join(format!("ferry-other-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()));
            let path = dir.join("ferry-other-program");
            std::fs::create_dir_all(&dir)
                .and_then(|_| std::fs::copy(std::env::current_exe().unwrap(), &path))
                .unwrap_or_else(|e| panic!("this environment cannot make a second program in {}: {e}", dir.display()));
            OtherProgram(path)
        }
    }

    impl Drop for OtherProgram {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// Whether this environment lets the lookup name another process of
    /// this user, found out the way a socket's owner is looked up: a child
    /// is started and described. A sandbox can forbid it even for this
    /// process's own children (P5 item 07; `examples/process_visibility.rs`).
    /// The tests with a second process check the real owner where it can
    /// be seen, and otherwise that it is reported as not identifiable,
    /// never as somebody else.
    pub(crate) fn sees_other_processes() -> bool {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap_or_else(|e| panic!("this environment cannot start a second process: {e}"));
        let later = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as u64 + 60_000_000;
        let found = imp::describe(child.id(), later);
        let _ = child.kill();
        let _ = child.wait();
        let seen = found.as_ref().is_some_and(|d| !d.denied && !d.info.name.is_empty() && d.info.start.is_some());
        println!("[probe] another process of this user can be named: {seen} ({found:?})");
        seen
    }

    /// 8.2 with real sockets: two sockets of this process on one port agree;
    /// a second process of the same program agrees too; a different program
    /// on the same port makes the answer ambiguous, listing both. Where the
    /// second process cannot be named, it is not taken to be the same
    /// program either: ambiguous, with it listed without a name.
    #[test]
    fn a_shared_port_is_ambiguous_only_between_different_programs() {
        let sees = sees_other_processes();
        let first = reuseport_udp("127.0.0.1:0".parse().unwrap());
        let at = first.local_addr().unwrap();
        let _second = reuseport_udp(at);
        let q = query(Network::Udp, at, None);
        assert!(matches!(identify(&q), Identity::Found(info) if info.pid == std::process::id()), "two sockets, one process");
        let both = |all: &[ProcessInfo], other: u32| {
            let mut pids: Vec<u32> = all.iter().map(|p| p.pid).collect();
            pids.sort_unstable();
            let mut want = vec![std::process::id(), other];
            want.sort_unstable();
            assert_eq!(pids, want, "{all:?}");
            let unnamed = all.iter().find(|p| p.pid == other).is_some_and(|p| p.name.is_empty() && p.path.is_empty());
            assert_eq!(unnamed, !sees, "the other process is named exactly when it can be seen: {all:?}");
        };

        let same_program = Holder::start(&std::env::current_exe().unwrap(), at);
        match identify(&q) {
            Identity::Found(info) if sees => assert!([std::process::id(), same_program.pid].contains(&info.pid)),
            Identity::Ambiguous(all) if !sees => both(&all, same_program.pid),
            other => panic!("one program in two processes (others visible: {sees}): {other:?}"),
        }
        drop(same_program);

        let other = OtherProgram::new();
        let holder = Holder::start(&other.0, at);
        match identify(&q) {
            Identity::Ambiguous(all) => {
                both(&all, holder.pid);
                assert_eq!(all.iter().any(|p| p.name == "ferry-other-program"), sees, "{all:?}");
            }
            other => panic!("two programs (others visible: {sees}): {other:?}"),
        }
        assert_eq!(lookup(Network::Udp, at), None, "no guess");
        drop(holder);
        assert!(matches!(identify(&q), Identity::Found(info) if info.pid == std::process::id()), "the other one left");
    }

    /// A socket made by this process and used by a child it handed the
    /// descriptor to. Shows what the kernel itself records about such a
    /// hand-over (no delegation privilege involved): the process that used
    /// the socket last is the one reported. Where the child cannot be
    /// looked at, it is still the one reported, as denied and unnamed:
    /// never this process, which made the socket.
    #[test]
    fn a_socket_handed_to_a_child_is_reported_for_the_process_using_it() {
        let sees = sees_other_processes();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = socket.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        // Connected, so that the child's plain write is a send on it.
        socket.connect(peer.local_addr().unwrap()).unwrap();
        let fd = socket.as_raw_fd();
        // SAFETY: clearing close-on-exec on a descriptor this test owns.
        unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
        // The child sends one packet on the inherited descriptor, then waits.
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("printf x >&{fd}; read line")])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // SAFETY: as above, back to close-on-exec.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let mut buf = [0u8; 8];
        assert_eq!(peer.recv(&mut buf).unwrap(), 1, "the child's packet arrived");
        let q = query(Network::Udp, at, Some(peer.local_addr().unwrap()));
        match identify(&q) {
            Identity::Found(info) if sees => {
                assert_eq!(info.pid, child.id(), "the last user of the socket: {info:?}");
                // Whether the creator shows up as the origin is the kernel's
                // business (it does only for delegated sockets); either way
                // the rules see the program that sent.
                assert!(info.origin.is_none() || info.origin.as_ref().unwrap().pid == std::process::id(), "{info:?}");
            }
            Identity::Denied(info) if !sees => {
                assert_eq!(info.pid, child.id(), "the last user of the socket: {info:?}");
                assert!(info.name.is_empty() && info.path.is_empty() && info.origin.is_none(), "{info:?}");
            }
            other => panic!("others visible: {sees}: {other:?}"),
        }
        drop(child.stdin.take());
        child.wait().unwrap();
        // The last user is gone: its pid names nobody, and nobody else is
        // named in its place.
        assert_eq!(identify(&q), Identity::Unknown);
        // Used again here, it is this process's again.
        socket.send(b"y").unwrap();
        assert!(matches!(identify(&q), Identity::Found(info) if info.pid == std::process::id()));
    }

    /// 11.3: a reading of the table serves every lookup that may use it,
    /// and never one for a connection that arrived after it began.
    #[test]
    fn table_readings_are_shared_but_never_older_than_asked() {
        use std::time::Instant;
        let first = super::imp::table(Network::Udp, Instant::now());
        let again = super::imp::table(Network::Udp, first.read_at);
        assert!(again.read_at >= first.read_at);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let since = Instant::now();
        let fresh = super::imp::table(Network::Udp, since);
        assert!(fresh.read_at >= since, "a reading from before the socket existed is not used");
        assert!(fresh.entries.iter().any(|e| e.port == port), "the new socket is in it");
        assert!(matches!(identify_since(&query(Network::Udp, socket.local_addr().unwrap(), None), since), Identity::Found(_)));
    }

    #[test]
    fn finds_what_holds_a_tcp_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let held = tcp_port_holders(at);
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].pid, std::process::id());
        assert_eq!(tcp_port_holders(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), at.port())).len(), 1, "a wildcard bind overlaps");
        assert!(tcp_port_holders(SocketAddr::new("127.0.0.9".parse().unwrap(), at.port())).is_empty(), "another address does not");
        // A connection on that port does not hold it; the listener gone, nothing does.
        let _c = TcpStream::connect(at).unwrap();
        drop(listener);
        assert!(tcp_port_holders(at).is_empty());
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
        let tcp = super::imp::entries(Network::Tcp).unwrap_or_default().len();
        let udp = super::imp::entries(Network::Udp).unwrap_or_default().len();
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
            let sockets = super::imp::entries(network).unwrap_or_default().len();
            println!("{network:?}: {:?} per lookup, {sockets} sockets in the table", started.elapsed() / n);
        }
        // P5 item 07: describing another user's process (pid 1, root) as an
        // ordinary user takes the `kern.proc.pid` path for its start time.
        let n = 2000;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as u64;
        let started = std::time::Instant::now();
        for _ in 0..n {
            assert!(super::imp::describe(1, now).is_some());
        }
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        println!("describe(pid 1) as uid {uid}: {:?} each", started.elapsed() / n);
        let started = std::time::Instant::now();
        for _ in 0..n {
            assert!(super::imp::kinfo(1).is_some());
        }
        println!("kern.proc.pid alone: {:?} each", started.elapsed() / n);
    }
}
