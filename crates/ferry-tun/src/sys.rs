//! Everything Ferry changes on the host for TUN mode: the device's address,
//! the routes, and the system DNS setting. All of it goes through
//! [`CommandRunner`] so it can be tested without touching the machine, and all
//! of it is written to a state file first so a crash can be undone later.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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

/// Runs a system command and returns its standard output.
pub trait CommandRunner: Send + Sync + 'static {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String>;
}

/// Runs commands for real.
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
        let output = std::process::Command::new(program).args(args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
            return Err(io::Error::other(format!("{program} {} failed: {detail}", args.join(" "))));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// What a running TUN changed on the host; enough to undo it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TunState {
    pub device: String,
    pub routes: Vec<String>,
    pub dns: Option<DnsState>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DnsState {
    /// Network service name as networksetup knows it, e.g. "Wi-Fi".
    pub service: String,
    /// DNS servers that were set by hand before; empty means "from DHCP".
    pub previous: Vec<String>,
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

/// Undoes everything recorded in `state`. A failed DNS restore is returned.
///
/// `delete_routes` must only be true while the device named in `state` is
/// still ours. After a crash the kernel has already destroyed the device and
/// its routes, and the same utun number may belong to another program by now;
/// deleting "our" routes then would cut that program's traffic.
pub(crate) fn rollback_state(runner: &dyn CommandRunner, state: &TunState, delete_routes: bool) -> io::Result<()> {
    if delete_routes {
        for route in &state.routes {
            let _ = runner.run(ROUTE, &["-n", "delete", "-net", route, "-interface", &state.device]);
        }
    }
    if let Some(dns) = &state.dns {
        set_dns(runner, &dns.service, &dns.previous)?;
        flush_dns_cache(runner);
    }
    Ok(())
}

fn write_state(path: &Path, state: &TunState) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
    // Write then rename, so a crash never leaves half a file.
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)
}

/// Replays the rollback recorded by a run that did not shut down cleanly.
pub(crate) fn recover_with(runner: &dyn CommandRunner, state_dir: &Path) -> io::Result<()> {
    let path = state_dir.join(STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match serde_json::from_slice::<TunState>(&raw) {
        Ok(state) => {
            tracing::warn!(device = %state.device, "undoing the network changes of a previous run");
            rollback_state(runner, &state, false)?;
        }
        Err(e) => tracing::warn!("ignoring unreadable TUN state file: {e}"),
    }
    std::fs::remove_file(&path)
}

/// The host-side changes of one running TUN.
pub(crate) struct System {
    runner: Arc<dyn CommandRunner>,
    state_path: PathBuf,
    /// Where the system DNS setting is pointed while the TUN is up.
    dns_address: Ipv4Addr,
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
            inner: Mutex::new(Inner {
                state: TunState { device: device.to_string(), routes: Vec::new(), dns: None },
                interface: String::new(),
                installed: false,
            }),
        }
    }

    /// Reads the DNS servers currently set by hand on `service`, leaving out
    /// our own address (a leftover from a run whose state file was lost must
    /// never be "restored").
    fn previous_dns(&self, service: &str) -> io::Result<Vec<String>> {
        let ours = self.dns_address.to_string();
        let out = self.runner.run(NETWORKSETUP, &["-getdnsservers", service])?;
        Ok(parse_dns_servers(&out).into_iter().filter(|s| *s != ours).collect())
    }

    fn dns_state_for(&self, interface: &str) -> Option<DnsState> {
        let order = self.runner.run(NETWORKSETUP, &["-listnetworkserviceorder"]).ok()?;
        let service = parse_service_for_device(&order, interface)?;
        let previous = self.previous_dns(&service).ok()?;
        Some(DnsState { service, previous })
    }

    /// Installs the routes and takes over system DNS. The plan is on disk
    /// before the first change; on failure everything is undone.
    pub fn install(&self, default_interface: &str) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.interface = default_interface.to_string();
        inner.state.routes.clear();
        inner.state.dns = self.dns_state_for(default_interface);
        if inner.state.dns.is_none() {
            tracing::warn!(
                "no network service found for {default_interface}; system DNS is left alone, so names may bypass Ferry"
            );
        }
        write_state(&self.state_path, &inner.state)?;
        inner.installed = true;

        let inner = &mut *inner;
        let result: io::Result<()> = (|| {
            for route in SPLIT_ROUTES {
                // If another program already owns this route the add fails,
                // and the route is not recorded, so rollback leaves it alone.
                self.runner.run(ROUTE, &["-n", "add", "-net", route, "-interface", &inner.state.device])?;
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
            // DNS was either not touched or its change failed; restoring the
            // recorded value is harmless in both cases.
            let _ = rollback_state(&*self.runner, &inner.state, true);
            let _ = std::fs::remove_file(&self.state_path);
            inner.installed = false;
            inner.state.routes.clear();
            inner.state.dns = None;
        }
        result
    }

    /// Called when the default route moved to another interface (Wi-Fi to
    /// Ethernet, wake from sleep). Moves the DNS takeover to the new service.
    /// Returns whether anything changed.
    pub fn interface_changed(&self, interface: &str) -> io::Result<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.interface == interface {
            return Ok(false);
        }
        inner.interface = interface.to_string();
        if !inner.installed {
            return Ok(true);
        }
        let new_dns = self.dns_state_for(interface);
        if new_dns.as_ref().map(|d| &d.service) == inner.state.dns.as_ref().map(|d| &d.service) {
            return Ok(true);
        }
        if let Some(old) = inner.state.dns.take() {
            if let Err(e) = set_dns(&*self.runner, &old.service, &old.previous) {
                tracing::warn!(service = %old.service, "could not restore DNS on the old network service: {e}");
            }
        }
        inner.state.dns = new_dns;
        write_state(&self.state_path, &inner.state)?;
        if let Some(dns) = &inner.state.dns {
            set_dns(&*self.runner, &dns.service, &[self.dns_address.to_string()])?;
            flush_dns_cache(&*self.runner);
        }
        Ok(true)
    }

    /// Undoes the routes and the DNS takeover. Safe to call more than once.
    pub fn rollback(&self) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.installed {
            return Ok(());
        }
        rollback_state(&*self.runner, &inner.state, true)?;
        inner.installed = false;
        inner.state.routes.clear();
        inner.state.dns = None;
        match std::fs::remove_file(&self.state_path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// Name of the interface carrying the default route, via `runner`.
pub(crate) fn default_interface_name(runner: &dyn CommandRunner) -> io::Result<String> {
    let table = runner.run(NETSTAT, &["-rn", "-f", "inet"])?;
    parse_default_interface(&table)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no default route: the machine appears to be offline"))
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

    /// Records every command and answers from a table of canned outputs.
    #[derive(Default)]
    pub(crate) struct FakeRunner {
        pub log: Mutex<Vec<String>>,
        /// (command prefix, output or error message)
        pub replies: Mutex<Vec<(String, Result<String, String>)>>,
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
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
            let line = format!("{} {}", program.rsplit('/').next().unwrap(), args.join(" "));
            self.log.lock().unwrap().push(line.clone());
            // Later replies override earlier ones with the same prefix.
            for (prefix, reply) in self.replies.lock().unwrap().iter().rev() {
                if line.starts_with(prefix.as_str()) {
                    return reply.clone().map_err(io::Error::other);
                }
            }
            Ok(String::new())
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

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ferry-tun-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn runner_with_wifi() -> Arc<FakeRunner> {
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
        assert_eq!(saved.dns, Some(DnsState { service: "Wi-Fi".into(), previous: vec![] }));

        sys.rollback().unwrap();
        assert_eq!(
            runner.take_log(),
            vec![
                "route -n delete -net 0.0.0.0/1 -interface utun7",
                "route -n delete -net 128.0.0.0/1 -interface utun7",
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
                "networksetup -getdnsservers USB 10/100/1000 LAN",
                "networksetup -setdnsservers Wi-Fi Empty",
                "networksetup -setdnsservers USB 10/100/1000 LAN 198.18.0.2",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder",
            ]
        );
        let saved: TunState = serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(
            saved.dns,
            Some(DnsState { service: "USB 10/100/1000 LAN".into(), previous: vec!["192.168.7.1".into(), "1.1.1.1".into()] })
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
}
