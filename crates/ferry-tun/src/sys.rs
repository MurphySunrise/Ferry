//! Everything Ferry changes on the host for TUN mode: the device's addresses,
//! the routes, and the system DNS setting. All of it goes through
//! [`CommandRunner`] so it can be tested without touching the machine, and all
//! of it is written to a state file first so a crash can be undone later.
//!
//! IPv6 (when captured) adds the device's IPv6 address and the two halves of
//! the IPv6 space as routes; the routes are recorded and undone like the
//! IPv4 ones. The system DNS setting stays a single IPv4 address: the
//! system resolver asks AAAA questions over it as well, so an IPv6 DNS
//! address would add nothing but a second address to restore.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub(crate) const STATE_FILE: &str = "tun-state.json";

const IFCONFIG: &str = "/sbin/ifconfig";
const ROUTE: &str = "/sbin/route";
const NETSTAT: &str = "/usr/sbin/netstat";
const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const DSCACHEUTIL: &str = "/usr/bin/dscacheutil";
const KILLALL: &str = "/usr/bin/killall";

/// The two halves of the IPv4 space. Together they outrank the default route
/// without replacing it, so deleting them restores the original routing.
const SPLIT_ROUTES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
/// The same for IPv6, added only when IPv6 is captured. The physical
/// interface's own IPv6 networks and link-local scopes have routes of their
/// own, more specific than these, and stay where they are.
const SPLIT_ROUTES6: [&str; 2] = ["::/1", "8000::/1"];

/// Runs a system command and returns its standard output.
pub trait CommandRunner: Send + Sync + 'static {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String>;

    /// Like [`run`](Self::run), but the result also holds what the command
    /// wrote to standard error, after its standard output. `pfctl` reports
    /// some of its results there. The default suits runners that have no
    /// separate error stream.
    fn run_with_stderr(&self, program: &str, args: &[&str]) -> io::Result<String> {
        self.run(program, args)
    }
}

/// Runs commands for real.
pub struct SystemRunner;

impl SystemRunner {
    fn output(program: &str, args: &[&str]) -> io::Result<std::process::Output> {
        let output = std::process::Command::new(program).args(args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
            return Err(io::Error::other(format!("{program} {} failed: {detail}", args.join(" "))));
        }
        Ok(output)
    }
}

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
        let output = Self::output(program, args)?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn run_with_stderr(&self, program: &str, args: &[&str]) -> io::Result<String> {
        let output = Self::output(program, args)?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Ok(text)
    }
}

/// Returned (inside an `io::Error`) when the machine has no default route.
#[derive(Debug)]
pub(crate) struct NoDefaultRoute;

impl std::fmt::Display for NoDefaultRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no default route: the machine appears to be offline")
    }
}

impl std::error::Error for NoDefaultRoute {}

/// What a running TUN changed on the host; enough to undo it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TunState {
    pub device: String,
    pub routes: Vec<String>,
    pub dns: Option<DnsState>,
    /// Takeovers of other network services that could not be undone when
    /// they should have been; they are retried until they succeed.
    #[serde(default)]
    pub pending: Vec<DnsState>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DnsState {
    /// Network service name as networksetup knows it, e.g. "Wi-Fi".
    pub service: String,
    /// DNS servers that were set by hand before; empty means "from DHCP".
    pub previous: Vec<String>,
    /// The address the service was pointed at. The old setting is only put
    /// back while the service still has exactly this one; anything else was
    /// set by somebody else since and is theirs. Empty in old records.
    #[serde(default)]
    pub ours: String,
}

impl DnsState {
    /// Whether every field could be passed to networksetup as it stands.
    fn is_well_formed(&self) -> bool {
        !self.service.is_empty()
            && !self.service.starts_with('-')
            && self.previous.iter().all(|s| s.parse::<IpAddr>().is_ok())
            && (self.ours.is_empty() || self.ours.parse::<IpAddr>().is_ok())
    }
}

/// `198.18.0.1/16` -> (198.18.0.0, 16).
pub(crate) fn parse_cidr(s: &str) -> io::Result<(Ipv4Addr, u8)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TUN address: {s}"));
    let (addr, prefix) = s.trim().split_once('/').ok_or_else(bad)?;
    let addr: Ipv4Addr = addr.parse().map_err(|_| bad())?;
    let prefix: u8 = prefix.parse().map_err(|_| bad())?;
    if !(8..=29).contains(&prefix) {
        return Err(bad());
    }
    Ok((Ipv4Addr::from(u32::from(addr) & u32::from(netmask(prefix))), prefix))
}

/// `fdfe:dcba:9876::1/64` -> (fdfe:dcba:9876::, 64). The host part is
/// ignored. The network must be ordinary unicast space that is not
/// link-local, and leave room for the device (`::1`) and DNS (`::2`)
/// addresses: prefix lengths /16 to /124, as for the DNS layer's IPv6 pool.
pub(crate) fn parse_cidr6(s: &str) -> io::Result<(Ipv6Addr, u8)> {
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TUN IPv6 address {s}: {why}"));
    let (addr, prefix) = s.trim().split_once('/').ok_or_else(|| bad("expected address/prefix"))?;
    let addr: Ipv6Addr = addr.parse().map_err(|_| bad("not an IPv6 address"))?;
    let prefix: u8 = prefix.parse().map_err(|_| bad("not a prefix length"))?;
    if !(16..=124).contains(&prefix) {
        return Err(bad("the prefix must be between /16 and /124"));
    }
    let network = Ipv6Addr::from(u128::from(addr) & (u128::MAX << (128 - prefix as u32)));
    let top = network.segments()[0];
    // ::/8 holds the unspecified, loopback and IPv4-carrying forms;
    // ff00::/8 is multicast; fe80::/10 is link-local.
    if top >> 8 == 0 || top >> 8 == 0xff || top & 0xffc0 == 0xfe80 {
        return Err(bad("the range must be ordinary unicast space, such as fdfe:dcba:9876::/64"));
    }
    Ok((network, prefix))
}

/// The first host of an IPv6 network: the device's own address.
pub(crate) fn first_host6(network: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(network) + 1)
}

pub(crate) fn netmask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0))
}

/// The interface of the primary default route in `netstat -rn -f inet` output.
pub(crate) fn parse_default_interface(netstat: &str) -> Option<String> {
    let mut fallback = None;
    for line in netstat.lines() {
        let mut cols = line.split_whitespace();
        if cols.next() != Some("default") {
            continue;
        }
        let (Some(_gateway), Some(flags), Some(netif)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        // "I" marks a route scoped to one interface: a secondary default that
        // only sockets bound to that interface use.
        if !flags.contains('I') {
            return Some(netif.to_string());
        }
        fallback.get_or_insert_with(|| netif.to_string());
    }
    fallback
}

/// The interface of the primary (not interface-scoped) default route in
/// `netstat -rn -f inet6` output. Unlike [`parse_default_interface`] a
/// scoped default does not count: those belong to tunnels and secondary
/// interfaces that ordinary traffic does not use.
pub(crate) fn parse_primary_default6(netstat: &str) -> Option<String> {
    netstat.lines().find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        match cols.as_slice() {
            ["default", _gateway, flags, netif, ..] if !flags.contains('I') => Some(netif.to_string()),
            _ => None,
        }
    })
}

/// Every IPv6 network route in `netstat -rn -f inet6` output, as (network,
/// prefix length, interface). Host routes and link-local scopes are left out.
pub(crate) fn parse_routes6(netstat: &str) -> Vec<(Ipv6Addr, u8, String)> {
    netstat
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let [destination, _gateway, _flags, netif, ..] = cols.as_slice() else { return None };
            let (network, prefix) = destination.split_once('/')?;
            if network.contains('%') {
                return None;
            }
            Some((network.parse().ok()?, prefix.parse().ok()?, netif.to_string()))
        })
        .collect()
}

/// The IPv6 addresses `ifconfig <device> inet6` lists, with the words that
/// follow each (`tentative`, `duplicated`, ...). Link-local ones are left out.
pub(crate) fn parse_inet6_addresses(ifconfig: &str) -> Vec<(Ipv6Addr, Vec<String>)> {
    ifconfig
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next() != Some("inet6") {
                return None;
            }
            let address = words.next()?;
            if address.contains('%') {
                return None;
            }
            Some((address.parse().ok()?, words.map(str::to_string).collect()))
        })
        .collect()
}

/// The network service that owns `device` in
/// `networksetup -listnetworkserviceorder` output.
pub(crate) fn parse_service_for_device(order: &str, device: &str) -> Option<String> {
    let needle = format!("Device: {device})");
    let mut service: Option<&str> = None;
    for line in order.lines() {
        let line = line.trim();
        if line.starts_with("(Hardware Port:") {
            if line.ends_with(&needle) {
                return service.map(str::to_string);
            }
        } else if let Some((index, name)) = line.strip_prefix('(').and_then(|l| l.split_once(") ")) {
            // "(1) Wi-Fi", or "(*) Name" for a disabled service.
            if index == "*" || index.chars().all(|c| c.is_ascii_digit()) {
                service = Some(name.trim());
            }
        }
    }
    None
}

/// Every network service name in `networksetup -listnetworkserviceorder`
/// output, disabled ones included.
pub(crate) fn parse_service_names(order: &str) -> Vec<String> {
    order
        .lines()
        .filter_map(|line| line.trim().strip_prefix('(')?.split_once(") "))
        .filter(|(index, _)| *index == "*" || (!index.is_empty() && index.chars().all(|c| c.is_ascii_digit())))
        .map(|(_, name)| name.trim().to_string())
        .collect()
}

/// The addresses in `networksetup -getdnsservers` output; empty when it says
/// that none are set.
pub(crate) fn parse_dns_servers(output: &str) -> Vec<String> {
    output.lines().map(str::trim).filter(|l| l.parse::<IpAddr>().is_ok()).map(str::to_string).collect()
}

/// Gives the device its address and makes the device's own network reachable
/// through it. Both vanish with the device, so there is nothing to undo.
pub(crate) fn configure_device(
    runner: &dyn CommandRunner,
    device: &str,
    address: Ipv4Addr,
    network: Ipv4Addr,
    prefix: u8,
    mtu: u16,
) -> io::Result<()> {
    let address = address.to_string();
    let mask = netmask(prefix).to_string();
    let mtu = mtu.to_string();
    // A utun is point-to-point: local address, then the peer (the same here).
    runner.run(IFCONFIG, &[device, "inet", &address, &address, "netmask", &mask, "up"])?;
    runner.run(IFCONFIG, &[device, "mtu", &mtu])?;
    let net = format!("{network}/{prefix}");
    if let Err(e) = runner.run(ROUTE, &["-n", "add", "-net", &net, "-interface", device]) {
        // Some systems add this route themselves when the address is set.
        tracing::debug!("route for {net} not added: {e}");
    }
    Ok(())
}

/// The device's IPv6 side, when IPv6 is captured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ipv6Device {
    /// The device's own address (the network's first host).
    pub address: Ipv6Addr,
    pub network: Ipv6Addr,
    pub prefix: u8,
}

/// Gives the device its IPv6 address and makes the device's IPv6 network
/// reachable through it. Like the IPv4 address, both vanish with the device.
///
/// Duplicate address detection is switched off on the device first: there
/// is nobody on a utun to collide with, and without it the address is usable
/// at once instead of after a second of being tentative. If that switch is
/// refused, detection runs and the stack leaves its probe unanswered, which
/// makes the address usable a moment later all the same.
pub(crate) fn configure_device6(runner: &dyn CommandRunner, device: &str, v6: &Ipv6Device) -> io::Result<()> {
    if let Err(e) = runner.run(IFCONFIG, &[device, "inet6", "-dad"]) {
        tracing::debug!("duplicate address detection not switched off on {device}: {e}");
    }
    let address = v6.address.to_string();
    let prefix = v6.prefix.to_string();
    runner.run(IFCONFIG, &[device, "inet6", &address, "prefixlen", &prefix, "alias"])?;
    let net = format!("{}/{}", v6.network, v6.prefix);
    if let Err(e) = runner.run(ROUTE, &["-n", "add", "-inet6", "-net", &net, "-interface", device]) {
        // Usually there already, put in by the kernel with the address.
        tracing::debug!("route for {net} not added: {e}");
    }
    Ok(())
}

/// `128.0.0.0/1` -> (128.0.0.0, 1), as Ferry records its split routes.
fn parse_route4(route: &str) -> Option<(Ipv4Addr, u8)> {
    let (network, prefix) = route.split_once('/')?;
    Some((network.parse().ok()?, prefix.parse().ok()?))
}

/// `8000::/1` -> (8000::, 1).
fn parse_route6(route: &str) -> Option<(Ipv6Addr, u8)> {
    let (network, prefix) = route.split_once('/')?;
    Some((network.parse().ok()?, prefix.parse().ok()?))
}

fn is_ipv6_route(route: &str) -> bool {
    route.contains(':')
}

/// Adds or deletes one of the split routes through `device`.
fn split_route(runner: &dyn CommandRunner, action: &str, route: &str, device: &str) -> io::Result<String> {
    if is_ipv6_route(route) {
        runner.run(ROUTE, &["-n", action, "-inet6", "-net", route, "-interface", device])
    } else {
        runner.run(ROUTE, &["-n", action, "-net", route, "-interface", device])
    }
}

fn set_dns(runner: &dyn CommandRunner, service: &str, servers: &[String]) -> io::Result<()> {
    let mut args = vec!["-setdnsservers", service];
    if servers.is_empty() {
        // networksetup's word for "clear the manual setting".
        args.push("Empty");
    } else {
        args.extend(servers.iter().map(String::as_str));
    }
    runner.run(NETWORKSETUP, &args).map(drop)
}

fn flush_dns_cache(runner: &dyn CommandRunner) {
    let _ = runner.run(DSCACHEUTIL, &["-flushcache"]);
    let _ = runner.run(KILLALL, &["-HUP", "mDNSResponder"]);
}

fn same_address(a: &str, b: &str) -> bool {
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Whether `servers` (a service's current manual setting) is exactly the
/// address `ours` and nothing else.
fn is_only(servers: &[String], ours: &str) -> bool {
    !ours.is_empty() && servers.len() == 1 && same_address(&servers[0], ours)
}

/// Puts one service's DNS setting back to what it was before the takeover.
/// If the service no longer carries the address we gave it, somebody changed
/// it in the meantime (the user by hand, another program); that setting is
/// theirs and is left alone, which counts as done.
fn restore_dns(runner: &dyn CommandRunner, dns: &DnsState) -> io::Result<()> {
    if !dns.ours.is_empty() {
        let out = runner.run(NETWORKSETUP, &["-getdnsservers", &dns.service])?;
        if !is_only(&parse_dns_servers(&out), &dns.ours) {
            tracing::info!(service = %dns.service, "DNS setting was changed since the takeover; leaving it as it is");
            return Ok(());
        }
    }
    set_dns(runner, &dns.service, &dns.previous)
}

/// Undoes every DNS takeover recorded in `state`. Records that could not be
/// undone are left in `state.pending`, and the first error is returned.
fn restore_all_dns(runner: &dyn CommandRunner, state: &mut TunState) -> io::Result<()> {
    let records: Vec<DnsState> = state.dns.take().into_iter().chain(state.pending.drain(..)).collect();
    if records.is_empty() {
        return Ok(());
    }
    let mut first_error = None;
    for record in records {
        if let Err(e) = restore_dns(runner, &record) {
            tracing::warn!(service = %record.service, "could not restore the DNS setting: {e}");
            state.pending.push(record);
            first_error.get_or_insert(e);
        }
    }
    flush_dns_cache(runner);
    first_error.map_or(Ok(()), Err)
}

/// Deletes the routes recorded in `state`.
///
/// Only for a device that is still ours. After a crash the kernel has already
/// destroyed the device and its routes, and the same utun number may belong
/// to another program by now; deleting "our" routes then would cut that
/// program's traffic.
fn delete_routes(runner: &dyn CommandRunner, state: &mut TunState) {
    for route in state.routes.drain(..) {
        let _ = split_route(runner, "delete", &route, &state.device);
    }
}

/// Larger than any state file this crate writes.
const MAX_STATE_BYTES: u64 = 64 * 1024;

/// Creates a fresh, private (mode 0600) temporary file in `dir`, which is made
/// if it is missing. The file is opened with `O_EXCL | O_NOFOLLOW`: a name
/// that already exists, including a symbolic link somebody planted, makes the
/// open fail instead of being written through. `stem` only makes the name
/// recognisable.
pub(crate) fn create_temp(dir: &Path, stem: &str) -> io::Result<(std::fs::File, PathBuf)> {
    use std::os::unix::fs::OpenOptionsExt;
    static SEQUENCE: AtomicU32 = AtomicU32::new(0);

    std::fs::create_dir_all(dir)?;
    let mut attempt = 0;
    loop {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let tmp = dir.join(format!(
            ".{stem}.{}.{nanos:08x}.{}.tmp",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp);
        match opened {
            Ok(file) => return Ok((file, tmp)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 8 => attempt += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Writes a state file through a fresh temporary file (see [`create_temp`])
/// that is then renamed into place, so a crash never leaves half a file. The
/// rename replaces whatever sits at `path` itself.
pub(crate) fn write_state<T: Serialize>(path: &Path, state: &T) -> io::Result<()> {
    use std::io::Write;

    let dir = path.parent().unwrap_or(Path::new("."));
    let stem = path.file_name().and_then(|name| name.to_str()).unwrap_or(STATE_FILE);
    let json = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
    let (mut file, tmp) = create_temp(dir, stem)?;
    let written = file.write_all(&json).and_then(|()| file.sync_all());
    drop(file);
    written.and_then(|()| std::fs::rename(&tmp, path)).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// What looking at a state file found.
pub(crate) enum Peek<T> {
    Missing,
    /// There is something at the path, but not a file to act on; why not.
    Rejected(String),
    Found(T),
}

/// Looks at a state file without changing anything. Only a small regular
/// file of our own with the expected contents is accepted.
pub(crate) fn peek_state<T: DeserializeOwned>(path: &Path) -> io::Result<Peek<T>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let rejected = |why: &str| Ok(Peek::Rejected(why.to_string()));
    // Never follow a link, and never wait on a pipe put there instead.
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Peek::Missing),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return rejected("it is a symbolic link"),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return rejected("it is not a regular file");
    }
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } {
        return rejected("it belongs to another user");
    }
    if meta.len() > MAX_STATE_BYTES {
        return rejected("it is too large");
    }
    let mut raw = Vec::new();
    file.take(MAX_STATE_BYTES).read_to_end(&mut raw)?;
    match serde_json::from_slice::<T>(&raw) {
        Ok(state) => Ok(Peek::Found(state)),
        Err(e) => rejected(&format!("it cannot be parsed: {e}")),
    }
}

/// Reads a state file. Anything that is not a small regular file of our
/// own with the expected contents is discarded without being acted on: this
/// process may be root, and the file tells it which settings to change.
pub(crate) fn read_state<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match peek_state(path)? {
        Peek::Found(state) => Ok(Some(state)),
        Peek::Missing => Ok(None),
        Peek::Rejected(why) => {
            tracing::warn!("ignoring state file {}: {why}", path.display());
            let _ = std::fs::remove_file(path);
            Ok(None)
        }
    }
}

/// The DNS takeovers recorded in the state file at `path` that may be acted
/// on: well-formed, and naming a network service this machine really has.
fn load_records(runner: &dyn CommandRunner, path: &Path) -> io::Result<Vec<DnsState>> {
    let Some(state) = read_state::<TunState>(path)? else {
        return Ok(Vec::new());
    };
    let mut records: Vec<DnsState> = Vec::new();
    for record in state.dns.into_iter().chain(state.pending) {
        if !record.is_well_formed() {
            tracing::warn!(service = %record.service, "ignoring a malformed record in the TUN state file");
        } else if !records.iter().any(|r| r.service == record.service) {
            records.push(record);
        }
    }
    if records.is_empty() {
        return Ok(records);
    }
    let order = runner.run(NETWORKSETUP, &["-listnetworkserviceorder"])?;
    let known = parse_service_names(&order);
    records.retain(|record| {
        let exists = known.contains(&record.service);
        if !exists {
            tracing::warn!(service = %record.service, "ignoring a TUN state record for a network service that does not exist");
        }
        exists
    });
    Ok(records)
}

/// Replays the rollback recorded by a run that did not shut down cleanly.
/// Only DNS settings are restored: the device died with its process and took
/// its routes along (see [`delete_routes`]).
pub(crate) fn recover_with(runner: &dyn CommandRunner, state_dir: &Path) -> io::Result<()> {
    let path = state_dir.join(STATE_FILE);
    let mut state = TunState { pending: load_records(runner, &path)?, ..TunState::default() };
    if !state.pending.is_empty() {
        tracing::warn!("undoing the network changes of a previous run");
    }
    if let Err(e) = restore_all_dns(runner, &mut state) {
        // Keep exactly what is still to do, so the next start tries again.
        write_state(&path, &state)?;
        return Err(e);
    }
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The host-side changes of one running TUN.
pub(crate) struct System {
    runner: Arc<dyn CommandRunner>,
    state_path: PathBuf,
    /// Where the system DNS setting is pointed while the TUN is up.
    dns_address: Ipv4Addr,
    /// Set when IPv6 is captured.
    ipv6: Option<Ipv6Device>,
    inner: Mutex<Inner>,
}

struct Inner {
    state: TunState,
    /// Interface currently carrying the default route.
    interface: String,
    installed: bool,
}

impl System {
    pub fn new(runner: Arc<dyn CommandRunner>, state_dir: &Path, device: &str, dns_address: Ipv4Addr) -> Self {
        Self {
            runner,
            state_path: state_dir.join(STATE_FILE),
            dns_address,
            ipv6: None,
            inner: Mutex::new(Inner {
                state: TunState { device: device.to_string(), ..TunState::default() },
                interface: String::new(),
                installed: false,
            }),
        }
    }

    /// Captures IPv6 as well: [`install`](Self::install) then adds the IPv6
    /// split routes, and [`reapply_ipv6`](Self::reapply_ipv6) keeps the
    /// device's IPv6 address and those routes in place.
    pub fn with_ipv6(mut self, ipv6: Option<Ipv6Device>) -> Self {
        self.ipv6 = ipv6;
        self
    }

    /// The network service that owns `interface`, if there is one.
    fn service_for(&self, interface: &str) -> Option<String> {
        let order = self.runner.run(NETWORKSETUP, &["-listnetworkserviceorder"]).ok()?;
        parse_service_for_device(&order, interface)
    }

    /// The record for taking over `service`: what to put back afterwards.
    ///
    /// Normally that is what the service has now, leaving out our own address
    /// (a leftover from a run whose record was lost must never be
    /// "restored"). If an earlier takeover of this service is still waiting
    /// in `pending` and the service still carries the address it was given
    /// then, that record already knows the real previous setting and is used
    /// up here.
    fn takeover_record(&self, service: String, pending: &mut Vec<DnsState>) -> Option<DnsState> {
        let ours = self.dns_address.to_string();
        let out = self.runner.run(NETWORKSETUP, &["-getdnsservers", &service]).ok()?;
        let current = parse_dns_servers(&out);
        let leftover = pending.iter().position(|r| r.service == service).map(|i| pending.remove(i));
        let previous = match leftover {
            Some(old) if is_only(&current, &old.ours) => old.previous,
            _ => current.into_iter().filter(|s| !same_address(s, &ours)).collect(),
        };
        Some(DnsState { service, previous, ours })
    }

    /// Tries again to undo the takeovers that could not be undone earlier.
    fn retry_pending(&self, inner: &mut Inner) {
        let waiting = std::mem::take(&mut inner.state.pending);
        let before = waiting.len();
        for record in waiting {
            if restore_dns(&*self.runner, &record).is_err() {
                inner.state.pending.push(record);
            }
        }
        if inner.state.pending.len() != before {
            flush_dns_cache(&*self.runner);
            if let Err(e) = write_state(&self.state_path, &inner.state) {
                tracing::warn!("could not update the TUN state file: {e}");
            }
        }
    }

    /// Installs the routes and takes over system DNS. The plan is on disk
    /// before the first change; on failure everything is undone.
    pub fn install(&self, default_interface: &str) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        inner.interface = default_interface.to_string();
        inner.state.routes.clear();
        // Whatever an earlier run changed and nobody could undo since (its
        // `recover` failed as well) stays on record; writing a fresh file
        // over it would forget the settings that were there before Ferry.
        inner.state.pending = load_records(&*self.runner, &self.state_path)?;
        inner.state.dns = self
            .service_for(default_interface)
            .and_then(|service| self.takeover_record(service, &mut inner.state.pending));
        if inner.state.dns.is_none() {
            tracing::warn!(
                "no network service found for {default_interface}; system DNS is left alone, so names may bypass Ferry"
            );
        }
        write_state(&self.state_path, &inner.state)?;
        inner.installed = true;

        let routes6: &[&str] = if self.ipv6.is_some() { &SPLIT_ROUTES6 } else { &[] };
        let result: io::Result<()> = (|| {
            for &route in SPLIT_ROUTES.iter().chain(routes6) {
                // If another program already owns this route the add fails,
                // and the route is not recorded, so rollback leaves it alone.
                split_route(&*self.runner, "add", route, &inner.state.device)?;
                inner.state.routes.push(route.to_string());
            }
            write_state(&self.state_path, &inner.state)?;
            if let Some(dns) = &inner.state.dns {
                set_dns(&*self.runner, &dns.service, &[self.dns_address.to_string()])?;
                flush_dns_cache(&*self.runner);
            }
            Ok(())
        })();
        if result.is_err() {
            delete_routes(&*self.runner, &mut inner.state);
            // DNS was either not touched or its change failed; a service is
            // only restored if it really carries our address.
            let _ = restore_all_dns(&*self.runner, &mut inner.state);
            if inner.state.pending.is_empty() {
                let _ = std::fs::remove_file(&self.state_path);
            } else {
                let _ = write_state(&self.state_path, &inner.state);
            }
            inner.installed = false;
        }
        result
    }

    /// Called when the default route may have moved to another interface
    /// (Wi-Fi to Ethernet, wake from sleep). Moves the DNS takeover to the
    /// new service. Returns whether the interface changed.
    pub fn interface_changed(&self, interface: &str) -> io::Result<bool> {
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        if inner.installed && !inner.state.pending.is_empty() {
            self.retry_pending(inner);
        }
        if inner.interface == interface {
            return Ok(false);
        }
        inner.interface = interface.to_string();
        if !inner.installed {
            return Ok(true);
        }
        let service = self.service_for(interface);
        if service.as_ref() == inner.state.dns.as_ref().map(|d| &d.service) {
            return Ok(true);
        }
        if let Some(old) = inner.state.dns.take() {
            if let Err(e) = restore_dns(&*self.runner, &old) {
                tracing::warn!(service = %old.service, "could not restore DNS on the old network service: {e}");
                // Not forgotten: retried on every later check, at shutdown,
                // and by `recover` after that.
                inner.state.pending.push(old);
            }
        }
        inner.state.dns = service.and_then(|service| self.takeover_record(service, &mut inner.state.pending));
        write_state(&self.state_path, &inner.state)?;
        if let Some(dns) = &inner.state.dns {
            set_dns(&*self.runner, &dns.service, &[self.dns_address.to_string()])?;
        }
        flush_dns_cache(&*self.runner);
        Ok(true)
    }

    /// Checks that the device still has its IPv6 address and that the IPv6
    /// split routes recorded by [`install`](Self::install) are still in the
    /// routing table, and puts back whatever has gone. Called by the monitor
    /// after network changes and on its timer. Does nothing unless IPv6 is
    /// captured; the routes are only looked at once installed. Returns what
    /// was put back.
    pub fn reapply_ipv6(&self) -> io::Result<Vec<String>> {
        let Some(v6) = self.ipv6 else { return Ok(Vec::new()) };
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        let device = inner.state.device.clone();
        let mut repaired = Vec::new();

        let listed = self.runner.run(IFCONFIG, &[&device, "inet6"])?;
        match parse_inet6_addresses(&listed).into_iter().find(|(address, _)| *address == v6.address) {
            Some((_, words)) => {
                if words.iter().any(|w| w == "duplicated" || w == "detached") {
                    tracing::warn!(device = %device, address = %v6.address, "the TUN IPv6 address is marked {}", words.join(" "));
                }
            }
            None => {
                configure_device6(&*self.runner, &device, &v6)?;
                repaired.push(format!("address {}", v6.address));
            }
        }

        if !inner.installed {
            return Ok(repaired);
        }
        let wanted: Vec<String> = inner.state.routes.iter().filter(|r| is_ipv6_route(r)).cloned().collect();
        if wanted.is_empty() {
            return Ok(repaired);
        }
        let table = parse_routes6(&self.runner.run(NETSTAT, &["-rn", "-f", "inet6"])?);
        for route in wanted {
            let Some((network, prefix)) = parse_route6(&route) else { continue };
            if table.iter().any(|(n, p, netif)| (*n, *p) == (network, prefix) && *netif == device) {
                continue;
            }
            // Gone: put it back. A route that somebody else holds now makes
            // the add fail; ours stays on record either way, and deleting it
            // at rollback names our device, so theirs is never touched.
            match split_route(&*self.runner, "add", &route, &device) {
                Ok(_) => repaired.push(format!("route {route}")),
                Err(e) => tracing::warn!("could not put the IPv6 route {route} back on {device}: {e}"),
            }
        }
        Ok(repaired)
    }

    /// Undoes the routes and the DNS takeover. Safe to call more than once;
    /// after a failure, calling it again retries what is left.
    pub fn rollback(&self) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        if !inner.installed {
            return Ok(());
        }
        delete_routes(&*self.runner, &mut inner.state);
        if let Err(e) = restore_all_dns(&*self.runner, &mut inner.state) {
            // What is still to undo stays on disk for `recover`.
            let _ = write_state(&self.state_path, &inner.state);
            return Err(e);
        }
        inner.installed = false;
        match std::fs::remove_file(&self.state_path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Reads back from the system what [`install`](Self::install) changed,
    /// and changes nothing: the routing table (`netstat -rn`, once per
    /// address family in use) for each split route recorded, on this device;
    /// and the DNS servers of the service that was taken over
    /// (`networksetup -getdnsservers`), which must still be exactly the
    /// tunnel's address. A command that fails is an error: nothing could be
    /// confirmed then, which is not the same as something being missing.
    pub fn verify(&self) -> io::Result<TunCheck> {
        let inner = self.inner.lock().unwrap();
        let mut check = TunCheck { installed: inner.installed, ..TunCheck::default() };
        if !inner.installed {
            return Ok(check);
        }
        let device = inner.state.device.as_str();
        let (wanted6, wanted4): (Vec<&String>, Vec<&String>) = inner.state.routes.iter().partition(|r| is_ipv6_route(r));
        if !wanted4.is_empty() {
            let table = parse_routes4(&self.runner.run(NETSTAT, &["-rn", "-f", "inet"])?);
            for route in wanted4 {
                let found = parse_route4(route)
                    .is_some_and(|(network, prefix)| table.iter().any(|(n, p, netif)| (*n, *p) == (network, prefix) && netif == device));
                if found { &mut check.routes_present } else { &mut check.routes_missing }.push(route.clone());
            }
        }
        if !wanted6.is_empty() {
            let table = parse_routes6(&self.runner.run(NETSTAT, &["-rn", "-f", "inet6"])?);
            for route in wanted6 {
                let found = parse_route6(route)
                    .is_some_and(|(network, prefix)| table.iter().any(|(n, p, netif)| (*n, *p) == (network, prefix) && netif == device));
                if found { &mut check.routes_present } else { &mut check.routes_missing }.push(route.clone());
            }
        }
        if let Some(dns) = &inner.state.dns {
            let out = self.runner.run(NETWORKSETUP, &["-getdnsservers", &dns.service])?;
            let ours = if dns.ours.is_empty() { self.dns_address.to_string() } else { dns.ours.clone() };
            check.dns_service = Some(dns.service.clone());
            check.dns_ours = Some(is_only(&parse_dns_servers(&out), &ours));
        }
        Ok(check)
    }
}

/// What [`System::verify`] read back: the host changes of a running TUN as
/// the system has them now, not as Ferry recorded making them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunCheck {
    /// Routes and DNS were installed (`auto_route`); when false there was
    /// nothing to read back.
    pub installed: bool,
    /// Split routes Ferry added that the routing table has, on the device.
    pub routes_present: Vec<String>,
    /// Split routes Ferry added that the routing table no longer has on the
    /// device (deleted, or taken by another interface).
    pub routes_missing: Vec<String>,
    /// The network service whose DNS was pointed at the tunnel; `None` when
    /// no service was found for the default interface and DNS was left alone.
    pub dns_service: Option<String>,
    /// Whether that service still lists exactly the tunnel's DNS address.
    pub dns_ours: Option<bool>,
}

/// Every IPv4 network route in `netstat -rn -f inet` output, as (network,
/// prefix length, interface). macOS shortens networks by dropping trailing
/// zero octets (`0/1`, `128.0/1`, `198.18/15`); entries without a prefix
/// (hosts, `default`) are left out.
pub(crate) fn parse_routes4(netstat: &str) -> Vec<(Ipv4Addr, u8, String)> {
    netstat
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let [destination, _gateway, _flags, netif, ..] = cols.as_slice() else { return None };
            let (network, prefix) = destination.split_once('/')?;
            let mut octets = [0u8; 4];
            let parts: Vec<&str> = network.split('.').collect();
            if parts.is_empty() || parts.len() > 4 {
                return None;
            }
            for (slot, part) in octets.iter_mut().zip(&parts) {
                *slot = part.parse().ok()?;
            }
            let prefix: u8 = prefix.parse().ok()?;
            (prefix <= 32).then(|| (Ipv4Addr::from(octets), prefix, netif.to_string()))
        })
        .collect()
}

/// Name of the interface carrying the default route, via `runner`.
pub(crate) fn default_interface_name(runner: &dyn CommandRunner) -> io::Result<String> {
    let table = runner.run(NETSTAT, &["-rn", "-f", "inet"])?;
    parse_default_interface(&table).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, NoDefaultRoute))
}

/// Name of the interface carrying the primary IPv6 default route, via
/// `runner`; `None` when the machine has no IPv6 default route.
pub(crate) fn default_interface_name6(runner: &dyn CommandRunner) -> io::Result<Option<String>> {
    let table = runner.run(NETSTAT, &["-rn", "-f", "inet6"])?;
    Ok(parse_primary_default6(&table))
}

pub(crate) fn interface_index(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated string for the call's duration.
    match unsafe { libc::if_nametoindex(c_name.as_ptr()) } {
        0 => None,
        index => Some(index),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Records every command and answers from a table of canned outputs. It
    /// also remembers what `-setdnsservers` set, so `-getdnsservers` reports
    /// it afterwards, as the real tool does.
    #[derive(Default)]
    pub(crate) struct FakeRunner {
        pub log: Mutex<Vec<String>>,
        /// (command prefix, output or error message)
        pub replies: Mutex<Vec<(String, Result<String, String>)>>,
        dns: Mutex<std::collections::HashMap<String, Vec<String>>>,
    }

    impl FakeRunner {
        pub fn reply(&self, prefix: &str, output: &str) {
            self.replies.lock().unwrap().push((prefix.to_string(), Ok(output.to_string())));
        }
        pub fn fail(&self, prefix: &str, message: &str) {
            self.replies.lock().unwrap().push((prefix.to_string(), Err(message.to_string())));
        }
        pub fn take_log(&self) -> Vec<String> {
            std::mem::take(&mut *self.log.lock().unwrap())
        }
        /// Somebody other than Ferry changes a service's DNS servers.
        pub fn set_dns_by_hand(&self, service: &str, servers: &[&str]) {
            self.dns.lock().unwrap().insert(service.to_string(), servers.iter().map(|s| s.to_string()).collect());
        }
        pub fn dns_of(&self, service: &str) -> Option<Vec<String>> {
            self.dns.lock().unwrap().get(service).cloned()
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
            let line = format!("{} {}", program.rsplit('/').next().unwrap(), args.join(" "));
            self.log.lock().unwrap().push(line.clone());
            // Later replies override earlier ones with the same prefix.
            let canned = self.replies.lock().unwrap().iter().rev().find(|(p, _)| line.starts_with(p.as_str())).cloned();
            if let Some((_, Err(message))) = &canned {
                return Err(io::Error::other(message.clone()));
            }
            match args {
                ["-setdnsservers", service, servers @ ..] => {
                    let servers = servers.iter().filter(|s| **s != "Empty").map(|s| s.to_string()).collect();
                    self.dns.lock().unwrap().insert(service.to_string(), servers);
                }
                ["-getdnsservers", service] => {
                    if let Some(set) = self.dns.lock().unwrap().get(*service) {
                        return Ok(match set.is_empty() {
                            true => format!("There aren't any DNS Servers set on {service}.\n"),
                            false => set.join("\n") + "\n",
                        });
                    }
                }
                _ => {}
            }
            Ok(canned.and_then(|(_, reply)| reply.ok()).unwrap_or_default())
        }
    }

    const SERVICE_ORDER: &str = "An asterisk (*) denotes that a network service is disabled.\n\
        (1) USB 10/100/1000 LAN\n(Hardware Port: USB 10/100/1000 LAN, Device: en7)\n\n\
        (2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n\
        (*) Old (VPN) Thing\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n";

    const NETSTAT_WIFI: &str = "Routing tables\n\nInternet:\n\
        Destination        Gateway            Flags               Netif Expire\n\
        default            192.168.1.1        UGScg                 en0       \n\
        default            link#22            UCSIg           bridge100      !\n\
        127                127.0.0.1          UCS                   lo0       \n\
        0/1                utun7              USc                 utun7       \n";

    fn system(runner: &Arc<FakeRunner>, dir: &Path) -> System {
        System::new(runner.clone(), dir, "utun7", Ipv4Addr::new(198, 18, 0, 2))
    }

    pub(crate) fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ferry-tun-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    pub(crate) fn runner_with_wifi() -> Arc<FakeRunner> {
        let runner = Arc::new(FakeRunner::default());
        runner.reply("networksetup -listnetworkserviceorder", SERVICE_ORDER);
        runner.reply("networksetup -getdnsservers Wi-Fi", "There aren't any DNS Servers set on Wi-Fi.\n");
        runner.reply("networksetup -getdnsservers USB 10/100/1000 LAN", "192.168.7.1\n1.1.1.1\n");
        runner.reply("netstat", NETSTAT_WIFI);
        runner
    }

    #[test]
    fn parsers() {
        assert_eq!(parse_default_interface(NETSTAT_WIFI).as_deref(), Some("en0"));
        // Only a scoped default: still better than nothing.
        assert_eq!(
            parse_default_interface("default  link#22  UCSIg  bridge100  !\n").as_deref(),
            Some("bridge100")
        );
        assert_eq!(parse_default_interface("Routing tables\n\nInternet:\n"), None);

        assert_eq!(parse_service_for_device(SERVICE_ORDER, "en0").as_deref(), Some("Wi-Fi"));
        assert_eq!(parse_service_for_device(SERVICE_ORDER, "en7").as_deref(), Some("USB 10/100/1000 LAN"));
        assert_eq!(parse_service_for_device(SERVICE_ORDER, "bridge0").as_deref(), Some("Old (VPN) Thing"));
        assert_eq!(parse_service_for_device(SERVICE_ORDER, "en9"), None);
        // "en" must not match "en0".
        assert_eq!(parse_service_for_device(SERVICE_ORDER, "en"), None);

        assert_eq!(parse_service_names(SERVICE_ORDER), vec!["USB 10/100/1000 LAN", "Wi-Fi", "Old (VPN) Thing"]);

        assert_eq!(parse_dns_servers("There aren't any DNS Servers set on Wi-Fi.\n"), Vec::<String>::new());
        assert_eq!(parse_dns_servers("192.168.1.1\n2400:3200::1\n"), vec!["192.168.1.1", "2400:3200::1"]);

        assert_eq!(parse_cidr("198.18.0.1/16").unwrap(), (Ipv4Addr::new(198, 18, 0, 0), 16));
        assert!(parse_cidr("198.18.0.1").is_err());
        assert!(parse_cidr("198.18.0.1/31").is_err());
        assert_eq!(netmask(16), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(netmask(29), Ipv4Addr::new(255, 255, 255, 248));
    }

    #[test]
    fn device_configuration_commands() {
        let runner = FakeRunner::default();
        configure_device(&runner, "utun7", Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 0), 16, 1500)
            .unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "ifconfig utun7 inet 198.18.0.1 198.18.0.1 netmask 255.255.0.0 up",
                "ifconfig utun7 mtu 1500",
                "route -n add -net 198.18.0.0/16 -interface utun7",
            ]
        );
        // The network route may already exist; that is not a failure.
        runner.fail("route -n add", "route: writing to routing socket: File exists");
        configure_device(&runner, "utun7", Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 0), 16, 1500)
            .unwrap();
        // The address is what matters.
        runner.fail("ifconfig utun7 inet", "ifconfig: ioctl (SIOCAIFADDR): permission denied");
        assert!(configure_device(&runner, "utun7", Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 0), 16, 1500)
            .is_err());
    }

    #[test]
    fn install_and_rollback() {
        let dir = temp_dir("install");
        let runner = runner_with_wifi();
        let sys = system(&runner, &dir);
        sys.install("en0").unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "networksetup -listnetworkserviceorder",
                "networksetup -getdnsservers Wi-Fi",
                "route -n add -net 0.0.0.0/1 -interface utun7",
                "route -n add -net 128.0.0.0/1 -interface utun7",
                "networksetup -setdnsservers Wi-Fi 198.18.0.2",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder",
            ]
        );
        // The plan is on disk while the TUN is up.
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(saved.device, "utun7");
        assert_eq!(saved.routes, vec!["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(saved.dns, Some(DnsState { service: "Wi-Fi".into(), previous: vec![], ours: "198.18.0.2".into() }));
        assert!(saved.pending.is_empty());

        sys.rollback().unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "route -n delete -net 0.0.0.0/1 -interface utun7",
                "route -n delete -net 128.0.0.0/1 -interface utun7",
                "networksetup -getdnsservers Wi-Fi",
                "networksetup -setdnsservers Wi-Fi Empty",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder",
            ]
        );
        assert!(!dir.join(STATE_FILE).exists());
        // A second rollback does nothing.
        sys.rollback().unwrap();
        assert!(runner.take_log().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `netstat -rn -f inet` with both split routes on utun7, in macOS's
    /// shortened notation.
    pub(crate) const NETSTAT_OURS: &str = "Routing tables\n\nInternet:\n\
        Destination        Gateway            Flags               Netif Expire\n\
        0/1                198.18.0.1         UGSc                utun7       \n\
        default            192.168.1.1        UGScg                 en0       \n\
        127                127.0.0.1          UCS                   lo0       \n\
        127.0.0.1          127.0.0.1          UH                    lo0       \n\
        128.0/1            198.18.0.1         UGSc                utun7       \n\
        198.18/15          link#24            UCS                 utun7      !\n\
        192.168.1          link#11            UCS                   en0      !\n";

    #[test]
    fn ipv4_routes_are_read_in_the_short_notation() {
        let routes = parse_routes4(NETSTAT_OURS);
        let ours: Vec<_> = routes.iter().filter(|(_, _, netif)| netif == "utun7").map(|(n, p, _)| (n.to_string(), *p)).collect();
        assert_eq!(ours, vec![("0.0.0.0".into(), 1), ("128.0.0.0".into(), 1), ("198.18.0.0".into(), 15)]);
        // Hosts, `default` and classful entries without a prefix are not network routes.
        assert!(!routes.iter().any(|(_, _, netif)| netif == "lo0"));
        assert!(parse_routes4("1.2.3.4.5/8 x UGSc en0\n300/8 x UGSc en0\n10/40 x U en0\n").is_empty());
    }

    /// 14.4: whether TUN is in effect is read back from the routing table
    /// and the DNS setting, never taken from what install recorded.
    #[test]
    fn verify_reads_routes_and_dns_back_from_the_system() {
        let dir = temp_dir("verify");
        let runner = runner_with_wifi();
        let sys = system(&runner, &dir);
        // Nothing installed: nothing to read back, and nothing is run.
        assert_eq!(sys.verify().unwrap(), TunCheck::default());
        assert!(runner.take_log().is_empty());

        sys.install("en0").unwrap();
        runner.take_log();
        runner.reply("netstat -rn -f inet", NETSTAT_OURS);
        let check = sys.verify().unwrap();
        assert_eq!(runner.take_log(), vec!["netstat -rn -f inet", "networksetup -getdnsservers Wi-Fi"], "reads only");
        assert!(check.installed);
        assert_eq!(check.routes_present, vec!["0.0.0.0/1", "128.0.0.0/1"]);
        assert!(check.routes_missing.is_empty());
        assert_eq!((check.dns_service.as_deref(), check.dns_ours), (Some("Wi-Fi"), Some(true)));

        // One route gone, the other moved to another interface; DNS changed by hand.
        runner.reply(
            "netstat -rn -f inet",
            "Destination Gateway Flags Netif Expire\n0/1 192.168.1.1 UGSc en0\n128.1/16 198.18.0.1 UGSc utun7\n",
        );
        runner.set_dns_by_hand("Wi-Fi", &["1.1.1.1"]);
        let check = sys.verify().unwrap();
        assert!(check.routes_present.is_empty());
        assert_eq!(check.routes_missing, vec!["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(check.dns_ours, Some(false));

        // A read that fails confirms nothing: an error, not "missing".
        runner.fail("netstat -rn -f inet", "netstat: sysctl: Operation not permitted");
        assert!(sys.verify().is_err());
        sys.rollback().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_covers_the_ipv6_routes_when_ipv6_is_captured() {
        let dir = temp_dir("verify6");
        let runner = runner_with_wifi();
        runner.reply("ifconfig utun7 inet6", IFCONFIG6_OURS);
        let sys = system6(&runner, &dir);
        sys.install("en0").unwrap();
        // Replies match by prefix, later ones first: inet before inet6.
        runner.reply("netstat -rn -f inet", NETSTAT_OURS);
        runner.reply("netstat -rn -f inet6", NETSTAT6_OURS);
        let check = sys.verify().unwrap();
        assert_eq!(check.routes_present, vec!["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
        runner.reply("netstat -rn -f inet6", &NETSTAT6_OURS.replace("\n8000::/1 ", "\n8000::/2 "));
        assert_eq!(sys.verify().unwrap().routes_missing, vec!["8000::/1"]);
        sys.rollback().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_dns_servers_are_restored() {
        let dir = temp_dir("manual-dns");
        let runner = runner_with_wifi();
        let sys = system(&runner, &dir);
        sys.install("en7").unwrap();
        sys.rollback().unwrap();
        let log = runner.take_log();
        assert!(log.contains(&"networksetup -setdnsservers USB 10/100/1000 LAN 198.18.0.2".to_string()));
        assert!(log.contains(&"networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1 1.1.1.1".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn our_own_address_is_never_recorded_as_previous() {
        let dir = temp_dir("leftover");
        let runner = runner_with_wifi();
        // A crashed run left our address behind and its state file was lost.
        runner.reply("networksetup -getdnsservers Wi-Fi", "198.18.0.2\n");
        let sys = system(&runner, &dir);
        sys.install("en0").unwrap();
        sys.rollback().unwrap();
        assert!(runner.take_log().contains(&"networksetup -setdnsservers Wi-Fi Empty".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_install_is_undone() {
        let dir = temp_dir("failed");
        let runner = runner_with_wifi();
        runner.fail("route -n add -net 128.0.0.0/1", "route: writing to routing socket: Operation not permitted");
        let sys = system(&runner, &dir);
        let err = sys.install("en0").unwrap_err();
        assert!(err.to_string().contains("not permitted"));
        let log = runner.take_log();
        // Only the route that was really added is taken out again: the one
        // that failed may belong to another program.
        assert!(log.contains(&"route -n delete -net 0.0.0.0/1 -interface utun7".to_string()));
        assert!(!log.contains(&"route -n delete -net 128.0.0.0/1 -interface utun7".to_string()));
        assert!(!log.contains(&"networksetup -setdnsservers Wi-Fi 198.18.0.2".to_string()));
        assert!(!dir.join(STATE_FILE).exists());
        // Nothing is left to roll back.
        sys.rollback().unwrap();
        assert!(runner.take_log().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_replays_a_crashed_run() {
        let dir = temp_dir("recover");
        let runner = runner_with_wifi();
        // Nothing to do without a state file.
        recover_with(&*runner, &dir).unwrap();
        assert!(runner.take_log().is_empty());

        // Simulate a crash: install, then forget the System without rollback.
        system(&runner, &dir).install("en7").unwrap();
        runner.take_log();
        assert!(dir.join(STATE_FILE).exists());

        // Only DNS is restored. The device died with the process and took
        // its routes along; "utun7" may be somebody else's device by now.
        recover_with(&*runner, &dir).unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "networksetup -listnetworkserviceorder",
                "networksetup -getdnsservers USB 10/100/1000 LAN",
                "networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1 1.1.1.1",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder",
            ]
        );
        assert!(!dir.join(STATE_FILE).exists());

        // If DNS cannot be restored the file stays, so the next start retries.
        system(&runner, &dir).install("en0").unwrap();
        runner.fail("networksetup -setdnsservers Wi-Fi Empty", "needs admin");
        assert!(recover_with(&*runner, &dir).is_err());
        assert!(dir.join(STATE_FILE).exists());

        // A corrupt file is discarded rather than blocking start-up forever.
        std::fs::write(dir.join(STATE_FILE), b"{not json").unwrap();
        recover_with(&*runner, &dir).unwrap();
        assert!(!dir.join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_takeover_follows_the_default_interface() {
        let dir = temp_dir("switch");
        let runner = runner_with_wifi();
        let sys = system(&runner, &dir);
        sys.install("en0").unwrap();
        runner.take_log();

        assert!(!sys.interface_changed("en0").unwrap());
        assert!(runner.take_log().is_empty());

        assert!(sys.interface_changed("en7").unwrap());
        assert_eq!(
            runner.take_log(),
            vec![
                "networksetup -listnetworkserviceorder",
                "networksetup -getdnsservers Wi-Fi",
                "networksetup -setdnsservers Wi-Fi Empty",
                "networksetup -getdnsservers USB 10/100/1000 LAN",
                "networksetup -setdnsservers USB 10/100/1000 LAN 198.18.0.2",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder",
            ]
        );
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(
            saved.dns,
            Some(DnsState {
                service: "USB 10/100/1000 LAN".into(),
                previous: vec!["192.168.7.1".into(), "1.1.1.1".into()],
                ours: "198.18.0.2".into(),
            })
        );

        sys.rollback().unwrap();
        assert!(runner
            .take_log()
            .contains(&"networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1 1.1.1.1".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_interface_lookup() {
        let runner = runner_with_wifi();
        assert_eq!(default_interface_name(&*runner).unwrap(), "en0");
        let offline = FakeRunner::default();
        assert_eq!(default_interface_name(&offline).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(interface_index("lo0").is_some());
        assert_eq!(interface_index("nonexistent99"), None);
    }

    #[test]
    fn planted_links_are_not_written_through() {
        let dir = temp_dir("planted");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"precious").unwrap();
        // The fixed temporary name older versions used, and the state file itself.
        std::os::unix::fs::symlink(&victim, dir.join("tun-state.json.tmp")).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(STATE_FILE)).unwrap();

        let runner = runner_with_wifi();
        let sys = system(&runner, &dir);
        sys.install("en0").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        let meta = std::fs::symlink_metadata(dir.join(STATE_FILE)).unwrap();
        assert!(meta.file_type().is_file(), "the link was replaced by a real file");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        sys.rollback().unwrap();
        // Nothing but the planted link and its target is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_acts_only_on_a_state_file_it_can_trust() {
        let dir = temp_dir("untrusted");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(STATE_FILE);
        let no_changes = |runner: &FakeRunner| !runner.take_log().iter().any(|l| l.contains("-setdnsservers"));

        // A link to a perfectly valid record somewhere else is not followed.
        let elsewhere = dir.join("elsewhere.json");
        let record = r#"{"device":"utun0","routes":[],"dns":{"service":"Wi-Fi","previous":["203.0.113.66"]}}"#;
        std::fs::write(&elsewhere, record).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let runner = runner_with_wifi();
        recover_with(&*runner, &dir).unwrap();
        assert!(no_changes(&runner));
        assert!(std::fs::symlink_metadata(&path).is_err(), "the link is removed");
        assert!(elsewhere.exists());

        // A pipe does not hang the caller.
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated string.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        recover_with(&*runner, &dir).unwrap();
        assert!(no_changes(&runner));
        assert!(!path.exists());

        // A service this machine does not have, an option in place of a
        // service name, and servers that are not addresses.
        for forged in [
            r#"{"device":"u","routes":[],"dns":{"service":"No Such Service","previous":["203.0.113.66"]}}"#,
            r#"{"device":"u","routes":[],"dns":{"service":"-setwebproxy","previous":[]}}"#,
            r#"{"device":"u","routes":[],"dns":{"service":"Wi-Fi","previous":["Empty; rm -rf /"]}}"#,
            r#"{"device":"u","routes":[],"dns":null,"pending":[{"service":"Wi-Fi","previous":[],"ours":"x"}]}"#,
        ] {
            std::fs::write(&path, forged).unwrap();
            recover_with(&*runner, &dir).unwrap();
            assert!(no_changes(&runner), "{forged}");
            assert!(!path.exists());
        }

        // Oversized.
        std::fs::write(&path, vec![b' '; (MAX_STATE_BYTES + 1) as usize]).unwrap();
        recover_with(&*runner, &dir).unwrap();
        assert!(no_changes(&runner));
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_setting_changed_by_someone_else_is_left_alone() {
        // Changed after a crash: `recover` must not put the old value back.
        let dir = temp_dir("changed-after-crash");
        let runner = runner_with_wifi();
        system(&runner, &dir).install("en0").unwrap();
        runner.set_dns_by_hand("Wi-Fi", &["9.9.9.9"]);
        runner.take_log();
        recover_with(&*runner, &dir).unwrap();
        assert!(!runner.take_log().iter().any(|l| l.contains("-setdnsservers")));
        assert_eq!(runner.dns_of("Wi-Fi").unwrap(), vec!["9.9.9.9"]);
        assert!(!dir.join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);

        // Changed while running: neither must rollback.
        let dir = temp_dir("changed-while-running");
        let runner = runner_with_wifi();
        let sys = system(&runner, &dir);
        sys.install("en0").unwrap();
        runner.set_dns_by_hand("Wi-Fi", &["9.9.9.9", "198.18.0.2"]);
        sys.rollback().unwrap();
        assert_eq!(runner.dns_of("Wi-Fi").unwrap(), vec!["9.9.9.9", "198.18.0.2"]);
        assert!(!dir.join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_takeover_that_cannot_be_undone_on_a_switch_is_kept_and_retried() {
        let dir = temp_dir("switch-failure");
        let runner = runner_with_wifi();
        let sys = system(&runner, &dir);
        sys.install("en7").unwrap();
        // Restoring the LAN service fails when the default route moves to Wi-Fi.
        runner.fail("networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1", "configd is busy");
        assert!(sys.interface_changed("en0").unwrap());
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(saved.dns.as_ref().unwrap().service, "Wi-Fi");
        assert_eq!(saved.pending.len(), 1);
        assert_eq!(saved.pending[0].service, "USB 10/100/1000 LAN");
        assert_eq!(saved.pending[0].previous, vec!["192.168.7.1", "1.1.1.1"]);

        // Still failing at the next check: still on record.
        assert!(!sys.interface_changed("en0").unwrap());
        assert_eq!(runner.dns_of("USB 10/100/1000 LAN").unwrap(), vec!["198.18.0.2"]);

        // Once the command works again the next check finishes the job.
        runner.reply("networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1", "");
        assert!(!sys.interface_changed("en0").unwrap());
        assert_eq!(runner.dns_of("USB 10/100/1000 LAN").unwrap(), vec!["192.168.7.1", "1.1.1.1"]);
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert!(saved.pending.is_empty());

        // The same failure at shutdown: rollback reports it, keeps the record,
        // and `recover` completes it later.
        assert!(sys.interface_changed("en7").unwrap());
        runner.fail("networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1", "configd is busy");
        assert!(sys.rollback().is_err());
        assert_eq!(runner.dns_of("Wi-Fi").unwrap(), Vec::<String>::new());
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!((saved.dns, saved.pending.len()), (None, 1));
        runner.reply("networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1", "");
        recover_with(&*runner, &dir).unwrap();
        assert_eq!(runner.dns_of("USB 10/100/1000 LAN").unwrap(), vec!["192.168.7.1", "1.1.1.1"]);
        assert!(!dir.join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_recover_could_not_replay_survives_the_next_start() {
        let dir = temp_dir("failed-recover");
        let runner = runner_with_wifi();
        // A crashed run took over two services; the user had servers of their own on both.
        runner.set_dns_by_hand("Wi-Fi", &["198.18.0.2"]);
        runner.set_dns_by_hand("USB 10/100/1000 LAN", &["198.18.0.2"]);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(STATE_FILE),
            r#"{"device":"utun4","routes":[],
                "dns":{"service":"Wi-Fi","previous":["8.8.8.8"],"ours":"198.18.0.2"},
                "pending":[{"service":"USB 10/100/1000 LAN","previous":["192.168.7.1"],"ours":"198.18.0.2"}]}"#,
        )
        .unwrap();
        runner.fail("networksetup -setdnsservers Wi-Fi 8.8.8.8", "temporarily failing");
        runner.fail("networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1", "temporarily failing");
        assert!(recover_with(&*runner, &dir).is_err());

        // `start` carries on regardless; the new record must not forget either.
        let sys = system(&runner, &dir);
        sys.install("en0").unwrap();
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(
            saved.dns,
            Some(DnsState { service: "Wi-Fi".into(), previous: vec!["8.8.8.8".into()], ours: "198.18.0.2".into() })
        );
        assert_eq!(saved.pending.len(), 1);

        runner.reply("networksetup -setdnsservers Wi-Fi 8.8.8.8", "");
        runner.reply("networksetup -setdnsservers USB 10/100/1000 LAN 192.168.7.1", "");
        sys.rollback().unwrap();
        assert_eq!(runner.dns_of("Wi-Fi").unwrap(), vec!["8.8.8.8"]);
        assert_eq!(runner.dns_of("USB 10/100/1000 LAN").unwrap(), vec!["192.168.7.1"]);
        assert!(!dir.join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // IPv6
    // -----------------------------------------------------------------------

    pub(crate) fn v6_device() -> Ipv6Device {
        let network: Ipv6Addr = "fdfe:dcba:9876::".parse().unwrap();
        Ipv6Device { address: first_host6(network), network, prefix: 64 }
    }

    fn system6(runner: &Arc<FakeRunner>, dir: &Path) -> System {
        system(runner, dir).with_ipv6(Some(v6_device()))
    }

    /// `netstat -rn -f inet6` while our routes are in place, in the layout
    /// this machine's netstat uses.
    pub(crate) const NETSTAT6_OURS: &str = "Routing tables\n\nInternet6:\n\
        Destination                             Gateway                                 Flags               Netif Expire\n\
        default                                 fe80::1%en0                             UGcg                  en0       \n\
        default                                 fe80::%utun0                            UGcIg               utun0       \n\
        ::/1                                    utun7                                   USc                 utun7       \n\
        ::1                                     ::1                                     UHL                   lo0       \n\
        8000::/1                                utun7                                   USc                 utun7       \n\
        fdfe:dcba:9876::/64                     fdfe:dcba:9876::1                       Uc                  utun7       \n\
        fe80::%lo0/64                           fe80::1%lo0                             UcI                   lo0       \n\
        ff00::/8                                ::1                                     UmCI                  lo0       \n";

    pub(crate) const IFCONFIG6_OURS: &str = "utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\
        \tinet6 fe80::1c2b:3cff:fe4d:5e6f%utun7 prefixlen 64 scopeid 0x1a \n\
        \tinet6 fdfe:dcba:9876::1 prefixlen 64 \n\
        \tnd6 options=201<PERFORMNUD,DAD>\n";

    #[test]
    fn ipv6_parsers() {
        let (network, prefix) = parse_cidr6("fdfe:dcba:9876::1/64").unwrap();
        assert_eq!((network, prefix), ("fdfe:dcba:9876::".parse().unwrap(), 64));
        assert_eq!(first_host6(network), "fdfe:dcba:9876::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(parse_cidr6(" 2001:db8:ff::/48 ").unwrap().1, 48);
        for bad in ["fdfe::1", "fdfe::/8", "fdfe::/125", "::1/64", "ff02::/16", "fe80::/64", "198.18.0.1/16", "x/64"] {
            assert!(parse_cidr6(bad).is_err(), "{bad}");
        }

        assert_eq!(parse_primary_default6(NETSTAT6_OURS).as_deref(), Some("en0"));
        // Only scoped defaults (as on this machine without IPv6): none.
        let scoped_only = "default  fe80::%utun0  UGcIg  utun0\ndefault  fe80::%utun1  UGcIg  utun1\n";
        assert_eq!(parse_primary_default6(scoped_only), None);
        assert_eq!(parse_primary_default6(""), None);

        let routes = parse_routes6(NETSTAT6_OURS);
        let ours: Vec<_> = routes.iter().filter(|(_, _, netif)| netif == "utun7").map(|(n, p, _)| (n.to_string(), *p)).collect();
        assert_eq!(ours, vec![("::".into(), 1), ("8000::".into(), 1), ("fdfe:dcba:9876::".into(), 64)]);
        // Scoped link-local networks are not taken for global ones.
        assert!(!routes.iter().any(|(n, _, _)| n.is_unicast_link_local()));

        let addresses = parse_inet6_addresses(IFCONFIG6_OURS);
        assert_eq!(addresses, vec![("fdfe:dcba:9876::1".parse().unwrap(), vec!["prefixlen".to_string(), "64".to_string()])]);
        assert!(parse_inet6_addresses("utun7: flags=8051<UP> mtu 1500\n").is_empty());
    }

    #[test]
    fn ipv6_device_configuration_commands() {
        let runner = FakeRunner::default();
        configure_device6(&runner, "utun7", &v6_device()).unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "ifconfig utun7 inet6 -dad",
                "ifconfig utun7 inet6 fdfe:dcba:9876::1 prefixlen 64 alias",
                "route -n add -inet6 -net fdfe:dcba:9876::/64 -interface utun7",
            ]
        );
        // Neither the DAD switch nor the network route is essential.
        runner.fail("ifconfig utun7 inet6 -dad", "ifconfig: unknown option");
        runner.fail("route -n add -inet6", "route: writing to routing socket: File exists");
        configure_device6(&runner, "utun7", &v6_device()).unwrap();
        // The address is.
        runner.fail("ifconfig utun7 inet6 fdfe", "ifconfig: ioctl (SIOCAIFADDR_IN6): permission denied");
        assert!(configure_device6(&runner, "utun7", &v6_device()).is_err());
    }

    #[test]
    fn install_and_rollback_with_ipv6() {
        let dir = temp_dir("install6");
        let runner = runner_with_wifi();
        let sys = system6(&runner, &dir);
        sys.install("en0").unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "networksetup -listnetworkserviceorder",
                "networksetup -getdnsservers Wi-Fi",
                "route -n add -net 0.0.0.0/1 -interface utun7",
                "route -n add -net 128.0.0.0/1 -interface utun7",
                "route -n add -inet6 -net ::/1 -interface utun7",
                "route -n add -inet6 -net 8000::/1 -interface utun7",
                // DNS stays one IPv4 address: AAAA questions travel over it too.
                "networksetup -setdnsservers Wi-Fi 198.18.0.2",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder",
            ]
        );
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(saved.routes, vec!["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);

        sys.rollback().unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "route -n delete -net 0.0.0.0/1 -interface utun7",
                "route -n delete -net 128.0.0.0/1 -interface utun7",
                "route -n delete -inet6 -net ::/1 -interface utun7",
                "route -n delete -inet6 -net 8000::/1 -interface utun7",
                "networksetup -getdnsservers Wi-Fi",
                "networksetup -setdnsservers Wi-Fi Empty",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder",
            ]
        );
        assert!(!dir.join(STATE_FILE).exists());
        sys.rollback().unwrap();
        assert!(runner.take_log().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn with_ipv6_disabled_no_ipv6_command_is_run() {
        let dir = temp_dir("no-ipv6");
        let runner = runner_with_wifi();
        let sys = system(&runner, &dir).with_ipv6(None);
        sys.install("en0").unwrap();
        assert!(sys.reapply_ipv6().unwrap().is_empty());
        sys.interface_changed("en7").unwrap();
        sys.rollback().unwrap();
        recover_with(&*runner, &dir).unwrap();
        let log = runner.take_log();
        assert!(!log.is_empty());
        for line in &log {
            assert!(!line.contains("inet6") && !line.contains("::"), "IPv6 command while IPv6 is off: {line}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_ipv6_route_undoes_the_whole_install() {
        let dir = temp_dir("failed6");
        let runner = runner_with_wifi();
        // Another program holds 8000::/1 already.
        runner.fail("route -n add -inet6 -net 8000::/1", "route: writing to routing socket: File exists");
        let sys = system6(&runner, &dir);
        assert!(sys.install("en0").is_err());
        let log = runner.take_log();
        for undone in ["0.0.0.0/1", "128.0.0.0/1"] {
            assert!(log.contains(&format!("route -n delete -net {undone} -interface utun7")), "{undone}");
        }
        assert!(log.contains(&"route -n delete -inet6 -net ::/1 -interface utun7".to_string()));
        // Theirs is left alone, and DNS was never touched.
        assert!(!log.iter().any(|l| l.contains("delete -inet6 -net 8000::/1")));
        assert!(!log.iter().any(|l| l.contains("-setdnsservers")));
        assert!(!dir.join(STATE_FILE).exists());
        sys.rollback().unwrap();
        assert!(runner.take_log().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_after_a_crash_with_ipv6_restores_only_dns() {
        let dir = temp_dir("recover6");
        let runner = runner_with_wifi();
        system6(&runner, &dir).install("en0").unwrap();
        runner.take_log();
        // The device, its IPv6 address and every route through it died with
        // the process; "utun7" may be somebody else's by now.
        recover_with(&*runner, &dir).unwrap();
        let log = runner.take_log();
        assert!(log.contains(&"networksetup -setdnsservers Wi-Fi Empty".to_string()));
        assert!(!log.iter().any(|l| l.starts_with("route") || l.starts_with("ifconfig")), "{log:?}");
        assert!(!dir.join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_ipv6_puts_back_what_has_gone() {
        let dir = temp_dir("reapply6");
        let runner = runner_with_wifi();
        let sys = system6(&runner, &dir);
        // Before install (auto_route off): only the address is looked at.
        runner.reply("ifconfig utun7 inet6", IFCONFIG6_OURS);
        assert!(sys.reapply_ipv6().unwrap().is_empty());
        assert_eq!(runner.take_log(), vec!["ifconfig utun7 inet6"]);

        sys.install("en0").unwrap();
        runner.take_log();
        // All in place: nothing is changed.
        runner.reply("netstat -rn -f inet6", NETSTAT6_OURS);
        assert!(sys.reapply_ipv6().unwrap().is_empty());
        assert_eq!(runner.take_log(), vec!["ifconfig utun7 inet6", "netstat -rn -f inet6"]);

        // A route has gone, and another program's route for the same network
        // on its own device does not count as ours.
        let without = NETSTAT6_OURS.replace(
            "8000::/1                                utun7                                   USc                 utun7",
            "8000::/1                                utun9                                   USc                 utun9",
        );
        runner.reply("netstat -rn -f inet6", &without);
        assert_eq!(sys.reapply_ipv6().unwrap(), vec!["route 8000::/1"]);
        assert_eq!(
            runner.take_log(),
            vec!["ifconfig utun7 inet6", "netstat -rn -f inet6", "route -n add -inet6 -net 8000::/1 -interface utun7"]
        );

        // The address has gone: device configured again.
        runner.reply("ifconfig utun7 inet6", "utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n");
        runner.reply("netstat -rn -f inet6", NETSTAT6_OURS);
        assert_eq!(sys.reapply_ipv6().unwrap(), vec!["address fdfe:dcba:9876::1"]);
        let log = runner.take_log();
        assert!(log.contains(&"ifconfig utun7 inet6 fdfe:dcba:9876::1 prefixlen 64 alias".to_string()));

        // A route that cannot be put back stays on record and is still
        // deleted (by our device's name) at rollback.
        runner.reply("ifconfig utun7 inet6", IFCONFIG6_OURS);
        runner.reply("netstat -rn -f inet6", &without);
        runner.fail("route -n add -inet6 -net 8000::/1", "route: writing to routing socket: File exists");
        assert!(sys.reapply_ipv6().unwrap().is_empty());
        runner.take_log();
        sys.rollback().unwrap();
        assert!(runner.take_log().contains(&"route -n delete -inet6 -net 8000::/1 -interface utun7".to_string()));

        // After rollback the routes are not looked at any more.
        assert!(sys.reapply_ipv6().unwrap().is_empty());
        assert_eq!(runner.take_log(), vec!["ifconfig utun7 inet6"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv6_default_route_lookup() {
        let runner = runner_with_wifi();
        runner.reply("netstat -rn -f inet6", NETSTAT6_OURS);
        assert_eq!(default_interface_name6(&*runner).unwrap().as_deref(), Some("en0"));
        runner.reply("netstat -rn -f inet6", "Routing tables\n\nInternet6:\n");
        assert_eq!(default_interface_name6(&*runner).unwrap(), None);
        // The IPv4 lookup is not confused by the IPv6 table and vice versa.
        assert_eq!(default_interface_name(&*runner).unwrap(), "en0");
    }

    #[test]
    fn no_default_route_is_recognisable() {
        let offline = FakeRunner::default();
        let err = default_interface_name(&offline).unwrap_err();
        assert!(crate::is_no_default_route(&err));
        assert!(err.to_string().contains("no default route"));
        assert!(!crate::is_no_default_route(&io::Error::new(io::ErrorKind::NotFound, "interface en9 has no index")));
        assert!(!crate::is_no_default_route(&io::Error::other("anything else")));
    }
}
