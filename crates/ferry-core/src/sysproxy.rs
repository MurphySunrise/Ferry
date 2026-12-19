//! macOS system proxy settings, through `networksetup` and `scutil`.
//!
//! Turning the system proxy on is a takeover of settings that belong to the
//! user and that other programs also write, so it is done as a transaction
//! with a record on disk:
//!
//! 1. Every enabled network service is read first: web, secure web and SOCKS
//!    proxy (enabled, host, port, whether authentication is on), the automatic
//!    configuration (PAC) URL and its switch, automatic discovery, and the
//!    bypass list.
//! 2. Those originals go into `sysproxy-state.json` in the data directory
//!    (owner-only, written atomically) before the first setting is changed.
//! 3. The services are pointed at `127.0.0.1:<port>` and read back. If any
//!    step fails, or the read-back is not what was written, everything is put
//!    back and the takeover fails as a whole.
//! 4. Restoring writes each original back, and only then is the record
//!    removed. A record that is still there at the next start means the last
//!    run died while holding the proxy; [`recover`] finishes the job.
//!
//! # Whose setting is it
//!
//! A service is **held by someone else** when one of its three proxies is on
//! and points anywhere but Ferry's own port on loopback, or when a PAC URL is
//! on. [`take_over`] refuses those unless `force` is given; with `force` the
//! other program's settings are what gets saved, and what comes back later.
//!
//! Restoring is decided field by field. A field is written back only while it
//! still holds the value Ferry put there; a field that holds anything else
//! was changed by somebody since and is theirs, so it is left as it is and
//! reported. (Going field by field rather than service by service matters
//! when, say, the user edits the bypass list while Ferry is on: the three
//! proxies must still come off, or the machine is left pointing at a port
//! nobody listens on.) "The value Ferry put there" for a proxy is
//! `127.0.0.1` with one of the ports in the record, switched on or off: off
//! is what the fallback of `ferry sysproxy clear` leaves behind when it
//! cannot read the record.
//!
//! # What is never touched
//!
//! * Credentials. Only the "Authenticated Proxy Enabled" flag is read. The
//!   `-set…proxy` commands are never given the optional `authenticated`,
//!   `username` and `password` arguments. `networksetup` cannot switch that
//!   flag back on without being handed the user name and password, so a
//!   service that has it on for any of the three proxies is **not taken
//!   over at all**, forced or not; it is reported as skipped.
//! * The PAC URL itself. Only its switch is turned off and on again.
//! * Disabled services (the ones `networksetup` lists with a `*`). They
//!   carry no traffic. [`reconcile`] takes them over once they are enabled.
//!   A service that is disabled while Ferry holds it keeps its entry in the
//!   record (marked absent) and is still put back by [`restore`], disabled
//!   or not, so it cannot come back on later pointing at a closed port.
//!   (A service whose own name starts with `*` cannot be told from a
//!   disabled one in that listing and is treated as disabled.)
//! * Tunnel interfaces: a service whose device is a `utun` is skipped, so
//!   the proxy is never set on the tunnel itself. (Ferry's own TUN device
//!   is not a network service at all, so it never shows up in the listing;
//!   this is for a service that does sit on a `utun`. A VPN service that
//!   `networksetup` lists without a device, such as Tailscale's, is an
//!   ordinary service here and is taken over like the others: while it is
//!   the primary service, its proxy settings are the ones the system uses.)
//!
//! # Removed and added services
//!
//! A service that disappears (unplugged, deleted) or is disabled while Ferry
//! holds the proxy stays in the record and is not an error; it is restored
//! when it is next seen, by [`restore`], [`recover`] or a later takeover. A
//! service that appears is handled by [`reconcile`] like at takeover: its
//! originals are recorded first, then Ferry's settings are written, unless
//! another program holds it (then it is left alone and reported once, not on
//! every call).
//!
//! # Limits of `networksetup`
//!
//! * `-set…proxy` always switches the proxy on. Putting back "off, with a
//!   host filled in" therefore takes two commands, and for the moment
//!   between them that host is switched on.
//! * Putting back "off, with nothing filled in" means passing an empty host.
//!   Whether a given macOS version accepts that has not been tried on a real
//!   machine (nothing here may be written during development). So the result
//!   is read back: the proxy is off either way, and if the empty host was
//!   refused the leftover `127.0.0.1:<port>` in the switched-off field is
//!   reported as a note, not as a failure.
//!
//! # System proxy and TUN together
//!
//! Each connection is handled once, whichever of the two picks it up:
//!
//! * A program that honours the system proxy connects to the mixed port on
//!   `127.0.0.1`. Loopback is routed over `lo0` and never enters the tunnel,
//!   so the tunnel does not see that connection. Ferry receives a host name,
//!   decides, and dials out on a socket bound to the physical interface,
//!   which the tunnel's routes do not apply to.
//! * A program that ignores the system proxy resolves the name (to a fake
//!   address while TUN is on) and connects; that goes into the tunnel and is
//!   handled there. The mixed port is not involved.
//! * The bypass list Ferry writes always holds the loopback names and
//!   addresses and the tunnel's own range ([`DEFAULT_TUNNEL_RANGE`], plus the
//!   configured fake-address range when it lies elsewhere). Without the
//!   tunnel range a program that resolves first and then asks the proxy for
//!   the address would send `CONNECT 198.18.x.y` to the mixed port (the
//!   dispatcher maps a fake address back to its name on any inbound, so that
//!   would work too); with it, that program connects directly and the tunnel
//!   picks the connection up. Either way it is handled once, and nothing
//!   addressed to Ferry itself (the mixed port, the control API, the
//!   tunnel's gateway and DNS address) is sent through Ferry.
//!
//! What this module cannot guarantee by itself: with strict mode's firewall
//! rules, sockets bound to a physical interface are steered into the tunnel
//! as well, and it is those rules (in `ferry-tun`) that must keep exempting
//! Ferry's own sockets. And a destination in the private ranges on the
//! bypass list is reached directly by the program, so with TUN on it is the
//! tunnel, not the mixed port, that decides about it: handled once, but by
//! the other path.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::fsutil;

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const SCUTIL: &str = "/usr/sbin/scutil";

/// The takeover record, in the data directory.
pub const RECORD_FILE: &str = "sysproxy-state.json";
const LOCK_FILE: &str = ".sysproxy.lock";
const RECORD_VERSION: u32 = 1;

/// The host Ferry writes into the proxy fields.
const FERRY_HOST: &str = "127.0.0.1";

/// The block the tunnel and the fake addresses live in by default
/// (`198.18.0.1/16`), widened to the whole benchmarking range it is part of.
pub const DEFAULT_TUNNEL_RANGE: &str = "198.18.0.0/15";

/// Always on the bypass list: loopback first, then link-local and private
/// networks. The tunnel's range is appended by [`bypass_list`].
const BASE_BYPASS: &[&str] = &[
    "127.0.0.1",
    "127.0.0.0/8",
    "localhost",
    "::1",
    "*.local",
    "169.254.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

// ---------------------------------------------------------------- commands

/// Runs a system command and returns its standard output; a command that
/// exits with an error status is an `Err`. Everything this module does to the
/// machine goes through here, so tests can stand in a model of the machine.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String>;
}

/// Runs commands for real.
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
        let output = std::process::Command::new(program).args(args).stdin(std::process::Stdio::null()).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = format!("{} {}", stdout.trim(), stderr.trim());
            // Only the verb: the other arguments are service names and hosts.
            return Err(io::Error::other(format!("{} 失败：{}", args.first().unwrap_or(&""), detail.trim())));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Every `networksetup` verb this module can emit. Commands are only ever
/// built from this list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verb {
    ListServices,
    ListOrder,
    GetWeb,
    GetSecure,
    GetSocks,
    GetBypass,
    GetPac,
    GetDiscovery,
    SetWeb,
    SetSecure,
    SetSocks,
    SetWebState,
    SetSecureState,
    SetSocksState,
    SetBypass,
    SetPacState,
    SetDiscovery,
}

impl Verb {
    #[cfg(test)]
    const ALL: [Verb; 17] = [
        Verb::ListServices,
        Verb::ListOrder,
        Verb::GetWeb,
        Verb::GetSecure,
        Verb::GetSocks,
        Verb::GetBypass,
        Verb::GetPac,
        Verb::GetDiscovery,
        Verb::SetWeb,
        Verb::SetSecure,
        Verb::SetSocks,
        Verb::SetWebState,
        Verb::SetSecureState,
        Verb::SetSocksState,
        Verb::SetBypass,
        Verb::SetPacState,
        Verb::SetDiscovery,
    ];

    fn flag(self) -> &'static str {
        match self {
            Verb::ListServices => "-listallnetworkservices",
            Verb::ListOrder => "-listnetworkserviceorder",
            Verb::GetWeb => "-getwebproxy",
            Verb::GetSecure => "-getsecurewebproxy",
            Verb::GetSocks => "-getsocksfirewallproxy",
            Verb::GetBypass => "-getproxybypassdomains",
            Verb::GetPac => "-getautoproxyurl",
            Verb::GetDiscovery => "-getproxyautodiscovery",
            Verb::SetWeb => "-setwebproxy",
            Verb::SetSecure => "-setsecurewebproxy",
            Verb::SetSocks => "-setsocksfirewallproxy",
            Verb::SetWebState => "-setwebproxystate",
            Verb::SetSecureState => "-setsecurewebproxystate",
            Verb::SetSocksState => "-setsocksfirewallproxystate",
            Verb::SetBypass => "-setproxybypassdomains",
            Verb::SetPacState => "-setautoproxystate",
            Verb::SetDiscovery => "-setproxyautodiscovery",
        }
    }
}

fn networksetup(runner: &dyn CommandRunner, verb: Verb, args: &[&str]) -> io::Result<String> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push(verb.flag());
    full.extend_from_slice(args);
    runner.run(NETWORKSETUP, &full)
}

/// One of the three proxies a network service has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Web,
    Secure,
    Socks,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Web, Kind::Secure, Kind::Socks];

    fn get(self) -> Verb {
        match self {
            Kind::Web => Verb::GetWeb,
            Kind::Secure => Verb::GetSecure,
            Kind::Socks => Verb::GetSocks,
        }
    }

    fn set(self) -> Verb {
        match self {
            Kind::Web => Verb::SetWeb,
            Kind::Secure => Verb::SetSecure,
            Kind::Socks => Verb::SetSocks,
        }
    }

    fn state(self) -> Verb {
        match self {
            Kind::Web => Verb::SetWebState,
            Kind::Secure => Verb::SetSecureState,
            Kind::Socks => Verb::SetSocksState,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Kind::Web => "HTTP 代理",
            Kind::Secure => "HTTPS 代理",
            Kind::Socks => "SOCKS 代理",
        }
    }

    fn of(self, settings: &ServiceSettings) -> &ProxyEntry {
        match self {
            Kind::Web => &settings.web,
            Kind::Secure => &settings.secure,
            Kind::Socks => &settings.socks,
        }
    }

    fn of_mut(self, settings: &mut ServiceSettings) -> &mut ProxyEntry {
        match self {
            Kind::Web => &mut settings.web,
            Kind::Secure => &mut settings.secure,
            Kind::Socks => &mut settings.socks,
        }
    }
}

// ---------------------------------------------------------------- settings

/// One proxy of one service, as `networksetup -get…proxy` shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEntry {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
    /// "Authenticated Proxy Enabled". The user name and password behind it
    /// are never read.
    pub authenticated: bool,
}

impl ProxyEntry {
    fn target(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }
}

/// Everything about one network service that a takeover may change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceSettings {
    pub web: ProxyEntry,
    pub secure: ProxyEntry,
    pub socks: ProxyEntry,
    /// Automatic proxy configuration URL; `None` when none is filled in.
    pub pac_url: Option<String>,
    pub pac_enabled: bool,
    pub auto_discovery: bool,
    pub bypass: Vec<String>,
}

impl ServiceSettings {
    fn any_authenticated(&self) -> bool {
        Kind::ALL.iter().any(|k| k.of(self).authenticated)
    }
}

fn unreadable(what: &str, text: &str) -> io::Error {
    let shown: String = text.chars().take(120).collect();
    io::Error::new(io::ErrorKind::InvalidData, format!("看不懂 networksetup 输出的{what}：{shown:?}"))
}

/// The value of a `Key: value` line. The value may itself contain colons
/// (an IPv6 address, a URL), so only the first one separates.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k.trim() == key).then(|| v.trim())
    })
}

/// Parses `-getwebproxy`, `-getsecurewebproxy` or `-getsocksfirewallproxy`.
fn parse_proxy(text: &str) -> io::Result<ProxyEntry> {
    let bad = || unreadable("代理设置", text);
    let enabled = match field(text, "Enabled").ok_or_else(bad)? {
        "Yes" => true,
        "No" => false,
        _ => return Err(bad()),
    };
    let server = field(text, "Server").ok_or_else(bad)?.to_string();
    let port = field(text, "Port").ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let authenticated = match field(text, "Authenticated Proxy Enabled").ok_or_else(bad)? {
        "1" => true,
        "0" => false,
        _ => return Err(bad()),
    };
    Ok(ProxyEntry { enabled, server, port, authenticated })
}

/// Parses `-getautoproxyurl` into the URL and its switch.
fn parse_pac(text: &str) -> io::Result<(Option<String>, bool)> {
    let bad = || unreadable("自动代理配置", text);
    let url = match field(text, "URL").ok_or_else(bad)? {
        "" | "(null)" => None,
        url => Some(url.to_string()),
    };
    let enabled = match field(text, "Enabled").ok_or_else(bad)? {
        "Yes" => true,
        "No" => false,
        _ => return Err(bad()),
    };
    Ok((url, enabled))
}

/// Parses `-getproxyautodiscovery`.
fn parse_discovery(text: &str) -> io::Result<bool> {
    match field(text, "Auto Proxy Discovery") {
        Some("On") => Ok(true),
        Some("Off") => Ok(false),
        _ => Err(unreadable("自动发现代理", text)),
    }
}

/// Parses `-getproxybypassdomains`: one entry per line, or a sentence saying
/// there are none.
fn parse_bypass(text: &str) -> Vec<String> {
    if text.trim_start().starts_with("There aren't any bypass domains set") {
        return Vec::new();
    }
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// A line of `-listallnetworkservices`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Listed {
    name: String,
    /// Listed with a leading `*`.
    disabled: bool,
}

fn parse_listing(text: &str) -> Vec<Listed> {
    text.lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty() && !l.starts_with("An asterisk (*) denotes"))
        .map(|l| match l.strip_prefix('*') {
            Some(name) => Listed { name: name.to_string(), disabled: true },
            None => Listed { name: l.to_string(), disabled: false },
        })
        .collect()
}

/// Network services that are switched on (Wi-Fi, Ethernet, ...).
pub fn parse_services(listing: &str) -> Vec<String> {
    parse_listing(listing).into_iter().filter(|s| !s.disabled).map(|s| s.name).collect()
}

/// Service name to device name, from `-listnetworkserviceorder`:
///
/// ```text
/// (1) Ethernet
/// (Hardware Port: Ethernet, Device: en0)
/// ```
fn parse_devices(text: &str) -> HashMap<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut devices = HashMap::new();
    for pair in lines.windows(2) {
        let Some(port) = pair[1].strip_prefix("(Hardware Port: ").and_then(|l| l.strip_suffix(')')) else {
            continue;
        };
        // "(3) Name" or "(*) Name"; the name may contain parentheses itself.
        let Some((_, name)) = pair[0].strip_prefix('(').and_then(|l| l.split_once(") ")) else {
            continue;
        };
        if let Some(at) = port.rfind(", Device: ") {
            devices.insert(name.to_string(), port[at + ", Device: ".len()..].to_string());
        }
    }
    devices
}

/// Extracts the enabled HTTP proxy from `scutil --proxy` output.
pub fn parse_scutil(text: &str) -> Option<(String, u16)> {
    if field(text, "HTTPEnable")? != "1" {
        return None;
    }
    Some((field(text, "HTTPProxy")?.to_string(), field(text, "HTTPPort")?.parse().ok()?))
}

fn list_services(runner: &dyn CommandRunner) -> Result<Vec<Listed>> {
    let text = networksetup(runner, Verb::ListServices, &[]).context("读取网络服务列表失败")?;
    Ok(parse_listing(&text))
}

/// Device of every service; empty when the listing cannot be read, which
/// only means no service is recognised as a tunnel.
fn service_devices(runner: &dyn CommandRunner) -> HashMap<String, String> {
    networksetup(runner, Verb::ListOrder, &[]).map(|t| parse_devices(&t)).unwrap_or_default()
}

fn is_tunnel(devices: &HashMap<String, String>, service: &str) -> bool {
    devices.get(service).is_some_and(|d| d.starts_with("utun"))
}

fn snapshot(runner: &dyn CommandRunner, service: &str) -> io::Result<ServiceSettings> {
    let get = |verb: Verb| networksetup(runner, verb, &[service]);
    let (pac_url, pac_enabled) = parse_pac(&get(Verb::GetPac)?)?;
    Ok(ServiceSettings {
        web: parse_proxy(&get(Kind::Web.get())?)?,
        secure: parse_proxy(&get(Kind::Secure.get())?)?,
        socks: parse_proxy(&get(Kind::Socks.get())?)?,
        pac_url,
        pac_enabled,
        auto_discovery: parse_discovery(&get(Verb::GetDiscovery)?)?,
        bypass: parse_bypass(&get(Verb::GetBypass)?),
    })
}

/// Reads several services at once; each read is half a dozen short commands.
fn snapshot_all(runner: &dyn CommandRunner, services: &[String]) -> Vec<io::Result<ServiceSettings>> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = services.iter().map(|s| scope.spawn(move || snapshot(runner, s))).collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err(io::Error::other("读取网络服务设置时出错"))))
            .collect()
    })
}

/// `networksetup` says this about a service it does not know (exit status 8).
fn is_gone(error: &io::Error) -> bool {
    error.to_string().contains("Unable to find item in network database")
}

// ---------------------------------------------------------------- ownership

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether a proxy field points at Ferry: loopback and one of Ferry's ports.
fn points_at_ferry(entry: &ProxyEntry, ports: &[u16]) -> bool {
    is_loopback_host(&entry.server) && ports.contains(&entry.port)
}

/// What Ferry has written during this takeover; used to tell its own values
/// from anybody else's.
struct Ours<'a> {
    ports: &'a [u16],
    bypass: &'a [Vec<String>],
}

impl Ours<'_> {
    /// Exactly what Ferry writes into a proxy field, switched on or off.
    fn kind(&self, entry: &ProxyEntry) -> bool {
        entry.server == FERRY_HOST && self.ports.contains(&entry.port) && !entry.authenticated
    }

    fn bypass(&self, list: &[String]) -> bool {
        self.bypass.iter().any(|b| b == list)
    }
}

/// A proxy field that Ferry may put back: its own value, or, while a
/// restore of this service was under way, the original host that the first
/// of the two restoring commands has already written.
fn kind_is_ours(current: &ProxyEntry, original: &ProxyEntry, ours: &Ours, restoring: bool) -> bool {
    ours.kind(current)
        || (restoring
            && current.server == original.server
            && current.port == original.port
            && current.authenticated == original.authenticated)
}

/// Removes the query and any user name from a PAC URL before it is shown.
fn redact_url(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or(url);
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let authority_end = rest.find('/').unwrap_or(rest.len());
            match rest[..authority_end].rfind('@') {
                Some(at) => format!("{scheme}://{}", &rest[at + 1..]),
                None => url.to_string(),
            }
        }
        None => url.to_string(),
    }
}

/// In what ways somebody else holds this service's proxy settings.
fn holders_of(settings: &ServiceSettings, ports: &[u16]) -> Vec<String> {
    let mut held = Vec::new();
    for kind in Kind::ALL {
        let entry = kind.of(settings);
        if entry.enabled && !points_at_ferry(entry, ports) {
            let auth = if entry.authenticated { "（带认证）" } else { "" };
            held.push(format!("{}指向 {}{auth}", kind.label(), entry.target()));
        }
    }
    if settings.pac_enabled {
        match &settings.pac_url {
            Some(url) => held.push(format!("启用了自动代理配置 {}", redact_url(url))),
            None => held.push("启用了自动代理配置（没有填地址）".to_string()),
        }
    }
    held
}

/// A service whose proxy settings belong to another program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Holder {
    pub service: String,
    /// For example `HTTP 代理指向 10.0.0.2:3128`.
    pub what: String,
}

/// Why [`take_over`] refused: other programs hold the system proxy. Nothing
/// was changed. Find it with `error.downcast_ref::<HeldByOther>()` to offer
/// the user a forced takeover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldByOther {
    pub holders: Vec<Holder>,
}

impl fmt::Display for HeldByOther {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("系统代理已被其他程序占用：")?;
        for (i, holder) in self.holders.iter().enumerate() {
            if i > 0 {
                f.write_str("；")?;
            }
            write!(f, "「{}」的{}", holder.service, holder.what)?;
        }
        f.write_str("。Ferry 没有改动任何设置；确认要接管的话请选择强制接管，Ferry 退出时会把它们恢复成现在的样子")
    }
}

impl std::error::Error for HeldByOther {}

// ---------------------------------------------------------------- the record

/// One service Ferry has changed, and what it was before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    service: String,
    original: ServiceSettings,
    /// Not among the enabled services when last looked at: unplugged,
    /// removed or switched off. Kept, because it may come back still
    /// carrying Ferry's values.
    #[serde(default)]
    absent: bool,
    /// A restore of this service has started. Until it is finished, the
    /// original host switched on is a half-done restore, not the user's doing.
    #[serde(default)]
    restoring: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    version: u32,
    /// True while Ferry means to hold the proxy. False when only unfinished
    /// restores are left (a service that failed or is not there right now).
    holding: bool,
    /// Every port Ferry has pointed services at during this takeover. More
    /// than one only while the port is being changed.
    ports: Vec<u16>,
    /// Every bypass list Ferry has written during this takeover.
    bypass: Vec<Vec<String>>,
    services: Vec<Entry>,
    /// Services last reported as deliberately not taken over, with the
    /// reason. [`reconcile`] looks at them again on every call (they may have
    /// been freed), but only reports one whose reason is new.
    #[serde(default)]
    passed_over: Vec<ServiceNote>,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            version: RECORD_VERSION,
            holding: false,
            ports: Vec::new(),
            bypass: Vec::new(),
            services: Vec::new(),
            passed_over: Vec::new(),
        }
    }
}

impl Record {
    fn entry(&self, service: &str) -> Option<&Entry> {
        self.services.iter().find(|e| e.service == service)
    }

    fn entry_mut(&mut self, service: &str) -> Option<&mut Entry> {
        self.services.iter_mut().find(|e| e.service == service)
    }

    fn upsert(&mut self, entry: Entry) {
        match self.entry_mut(&entry.service) {
            Some(existing) => *existing = entry,
            None => self.services.push(entry),
        }
    }

    fn remove(&mut self, service: &str) {
        self.services.retain(|e| e.service != service);
    }

    /// Whether every value could be handed to `networksetup` as it stands.
    fn is_well_formed(&self) -> bool {
        let entry_ok = |p: &ProxyEntry| !p.server.starts_with('-') && !p.server.contains(['\n', '\0']);
        self.version == RECORD_VERSION
            && self.services.iter().all(|e| {
                !e.service.is_empty()
                    && !e.service.starts_with('-')
                    && Kind::ALL.iter().all(|k| entry_ok(k.of(&e.original)))
                    && e.original.bypass.iter().all(|b| !b.is_empty() && !b.contains(['\n', '\0']))
            })
    }
}

/// Remembers a bypass list that read back spelled differently from how it
/// was written, so it is still recognised as Ferry's. The list being written
/// stays last.
fn remember_spelling(record: &mut Record, spelling: Vec<String>) {
    if !record.bypass.contains(&spelling) {
        record.bypass.insert(0, spelling);
    }
}

fn record_path(dir: &Path) -> PathBuf {
    dir.join(RECORD_FILE)
}

/// `Ok(None)` when there is no record. An unreadable or malformed file is an
/// error: it must not be mistaken for "nothing to restore".
fn load_record(dir: &Path) -> Result<Option<Record>> {
    let path = record_path(dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("读不了系统代理接管记录 {}", path.display())),
    };
    let record: Record =
        serde_json::from_slice(&bytes).with_context(|| format!("系统代理接管记录 {} 已损坏", path.display()))?;
    if !record.is_well_formed() {
        bail!("系统代理接管记录 {} 的内容不对", path.display());
    }
    Ok(Some(record))
}

fn save_record(dir: &Path, record: &Record) -> Result<()> {
    let path = record_path(dir);
    let bytes = serde_json::to_vec_pretty(record).context("无法生成系统代理接管记录")?;
    fsutil::write_private(&path, &bytes).with_context(|| format!("写不了系统代理接管记录 {}", path.display()))
}

fn remove_record(dir: &Path) -> Result<()> {
    match std::fs::remove_file(record_path(dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).context("删不掉系统代理接管记录"),
    }
}

/// Moves a record that cannot be used out of the way, keeping it for a look.
fn set_aside(dir: &Path) {
    let _ = std::fs::rename(record_path(dir), dir.join("sysproxy-state.unreadable.json"));
}

/// One operation at a time, within this process and between processes (the
/// core, and `ferry sysproxy clear` run by the desktop app).
struct Gate {
    _process: parking_lot::MutexGuard<'static, ()>,
    _file: Option<std::fs::File>,
}

fn gate(dir: Option<&Path>) -> Gate {
    static PROCESS: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let process = PROCESS.lock();
    let file = dir.and_then(|dir| {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(LOCK_FILE))
            .ok()?;
        // SAFETY: the descriptor is open for the duration of the call. The
        // lock goes away when the file is closed, however this process ends.
        (unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0).then_some(file)
    });
    Gate { _process: process, _file: file }
}

// ---------------------------------------------------------------- planning

/// One `networksetup` write, without the service name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    verb: Verb,
    args: Vec<String>,
}

impl Step {
    fn new(verb: Verb, args: &[&str]) -> Self {
        Self { verb, args: args.iter().map(|a| a.to_string()).collect() }
    }

    fn run(&self, runner: &dyn CommandRunner, service: &str) -> io::Result<()> {
        let mut args = vec![service];
        args.extend(self.args.iter().map(String::as_str));
        networksetup(runner, self.verb, &args).map(drop)
    }
}

fn bypass_step(list: &[String]) -> Step {
    if list.is_empty() {
        // The documented way to say "no entries".
        return Step::new(Verb::SetBypass, &["Empty"]);
    }
    Step { verb: Verb::SetBypass, args: list.to_vec() }
}

/// The bypass list Ferry writes. `tunnel_range` is the configured
/// fake-address range (`198.18.0.1/16` style); it is added when it lies
/// outside [`DEFAULT_TUNNEL_RANGE`], which is always there.
pub fn bypass_list(tunnel_range: Option<&str>) -> Vec<String> {
    let mut list: Vec<String> = BASE_BYPASS.iter().map(|s| s.to_string()).collect();
    list.push(DEFAULT_TUNNEL_RANGE.to_string());
    let default: ipnet::IpNet = DEFAULT_TUNNEL_RANGE.parse().expect("default tunnel range");
    if let Some(custom) = tunnel_range.and_then(|r| r.trim().parse::<ipnet::IpNet>().ok()) {
        let custom = custom.trunc();
        if !default.contains(&custom) {
            list.push(custom.to_string());
        }
    }
    list
}

/// What a service looks like once Ferry holds it.
fn desired(current: &ServiceSettings, port: u16, bypass: &[String]) -> ServiceSettings {
    let ferry = ProxyEntry { enabled: true, server: FERRY_HOST.to_string(), port, authenticated: false };
    ServiceSettings {
        web: ferry.clone(),
        secure: ferry.clone(),
        socks: ferry,
        pac_url: current.pac_url.clone(),
        pac_enabled: false,
        auto_discovery: false,
        bypass: bypass.to_vec(),
    }
}

/// The writes that take `current` to Ferry's settings; none for a field that
/// is already right. The bypass list goes first, so that loopback is exempt
/// by the time a proxy is switched on.
fn takeover_steps(current: &ServiceSettings, port: u16, bypass: &[String]) -> Vec<Step> {
    let want = desired(current, port, bypass);
    let mut steps = Vec::new();
    if current.bypass != want.bypass {
        steps.push(bypass_step(&want.bypass));
    }
    if current.auto_discovery {
        steps.push(Step::new(Verb::SetDiscovery, &["off"]));
    }
    if current.pac_enabled {
        steps.push(Step::new(Verb::SetPacState, &["off"]));
    }
    for kind in Kind::ALL {
        if kind.of(current) != kind.of(&want) {
            steps.push(Step::new(kind.set(), &[FERRY_HOST, &port.to_string()]));
        }
    }
    steps
}

/// What stands between a service and its original settings.
#[derive(Debug, Default)]
struct Diff {
    /// Writes that put back the fields still holding Ferry's values.
    steps: Vec<Step>,
    /// Something that matters is not as it was: a proxy that should be off
    /// is on (or the reverse), the PAC switch, discovery, the bypass list.
    essential: bool,
    /// Fields changed by somebody else since; left alone.
    foreign: Vec<String>,
    /// A switched-off proxy whose host field still holds Ferry's address.
    residue: Vec<String>,
}

fn restore_diff(current: &ServiceSettings, original: &ServiceSettings, ours: &Ours, restoring: bool) -> Diff {
    let mut diff = Diff::default();
    for kind in Kind::ALL {
        let (now, was) = (kind.of(current), kind.of(original));
        if now == was {
            continue;
        }
        if !kind_is_ours(now, was, ours, restoring) {
            let state = if now.enabled { "开着" } else { "关着" };
            diff.foreign.push(format!("{}已被改成 {}（{state}）", kind.label(), now.target()));
            continue;
        }
        if was.authenticated {
            // Never recorded by a takeover; a record edited by hand.
            diff.foreign.push(format!("{}原来带认证，无法在不接触账号密码的情况下恢复", kind.label()));
            continue;
        }
        let same_host = now.server == was.server && now.port == was.port;
        if !same_host {
            // An empty host with port 0 is "nothing filled in"; both
            // arguments are passed empty then.
            let port = if was.server.is_empty() && was.port == 0 { String::new() } else { was.port.to_string() };
            diff.steps.push(Step::new(kind.set(), &[&was.server, &port]));
        }
        if !was.enabled {
            // Setting the host switches the proxy on, so this always follows.
            diff.steps.push(Step::new(kind.state(), &["off"]));
        } else if same_host {
            diff.steps.push(Step::new(kind.state(), &["on"]));
        }
        if now.enabled || was.enabled {
            diff.essential = true;
        } else {
            diff.residue.push(format!("{}已关闭，但服务器一栏还留着 {}", kind.label(), now.target()));
        }
    }
    if current.pac_enabled != original.pac_enabled {
        if !current.pac_enabled && current.pac_url == original.pac_url {
            diff.steps.push(Step::new(Verb::SetPacState, &["on"]));
            diff.essential = true;
        } else {
            diff.foreign.push("自动代理配置已被改动".to_string());
        }
    }
    if current.auto_discovery != original.auto_discovery {
        if !current.auto_discovery {
            diff.steps.push(Step::new(Verb::SetDiscovery, &["on"]));
            diff.essential = true;
        } else {
            diff.foreign.push("自动发现代理已被打开".to_string());
        }
    }
    if current.bypass != original.bypass {
        if ours.bypass(&current.bypass) {
            diff.steps.push(bypass_step(&original.bypass));
            diff.essential = true;
        } else {
            diff.foreign.push("绕过列表已被改动".to_string());
        }
    }
    diff
}

/// The original to keep for a service that already has an entry: fields that
/// still hold Ferry's values (or the old original) keep the old original;
/// a field somebody else has changed since is theirs now, and its new value
/// is what a later restore must bring back.
fn merge_original(entry: &Entry, current: &ServiceSettings, ours: &Ours) -> ServiceSettings {
    let mut original = entry.original.clone();
    for kind in Kind::ALL {
        let now = kind.of(current);
        if now != kind.of(&original) && !kind_is_ours(now, kind.of(&original), ours, entry.restoring) {
            *kind.of_mut(&mut original) = now.clone();
        }
    }
    if current.pac_url != original.pac_url {
        original.pac_url = current.pac_url.clone();
        original.pac_enabled = current.pac_enabled;
    } else if current.pac_enabled {
        original.pac_enabled = true;
    }
    if current.auto_discovery {
        original.auto_discovery = true;
    }
    if current.bypass != original.bypass && !ours.bypass(&current.bypass) {
        original.bypass = current.bypass.clone();
    }
    original
}

/// A proxy that is on and points at Ferry is not an original worth bringing
/// back: after Ferry exits it would point at a closed port. It is recorded
/// as off. (This is what a service looks like when an earlier Ferry left its
/// settings behind and the record is gone.)
fn sanitised(mut original: ServiceSettings, ports: &[u16]) -> ServiceSettings {
    for kind in Kind::ALL {
        let entry = kind.of_mut(&mut original);
        if entry.enabled && points_at_ferry(entry, ports) {
            entry.enabled = false;
        }
    }
    original
}

fn same_entries(a: &[String], b: &[String]) -> bool {
    let normal = |list: &[String]| {
        let mut v: Vec<String> = list.iter().map(|s| s.to_ascii_lowercase()).collect();
        v.sort();
        v.dedup();
        v
    };
    normal(a) == normal(b)
}

/// Whether a service that was just written is really pointing at Ferry.
/// `Ok(true)` when the bypass list came back spelled differently from how it
/// was written (same entries); the caller then remembers that spelling too.
fn verify_takeover(now: &ServiceSettings, port: u16, bypass: &[String]) -> Result<bool, String> {
    for kind in Kind::ALL {
        let entry = kind.of(now);
        if !(entry.enabled && entry.server == FERRY_HOST && entry.port == port) {
            return Err(format!("{}写入后复查不是 {FERRY_HOST}:{port}", kind.label()));
        }
    }
    if now.pac_enabled {
        return Err("自动代理配置关不掉".to_string());
    }
    if now.auto_discovery {
        return Err("自动发现代理关不掉".to_string());
    }
    if now.bypass == bypass {
        return Ok(false);
    }
    if same_entries(&now.bypass, bypass) {
        return Ok(true);
    }
    Err("绕过列表写入后复查不一致".to_string())
}

// ---------------------------------------------------------------- reports

/// A service and something to tell the user about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceNote {
    pub service: String,
    pub reason: String,
}

fn note(service: &str, reason: impl Into<String>) -> ServiceNote {
    ServiceNote { service: service.to_string(), reason: reason.into() }
}

fn join_notes(notes: &[ServiceNote]) -> String {
    notes.iter().map(|n| format!("「{}」{}", n.service, n.reason)).collect::<Vec<_>>().join("；")
}

/// What [`take_over`] and [`reconcile`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverReport {
    /// Whether Ferry holds the system proxy after this call. `false` from
    /// [`reconcile`] means the takeover is gone (cleared from outside) and
    /// [`take_over`] has to be called again if the proxy is still wanted.
    pub holding: bool,
    /// Services this call left pointing at Ferry. For [`reconcile`], only the
    /// ones it has just taken over.
    pub applied: Vec<String>,
    /// Services deliberately not touched, with the reason.
    pub skipped: Vec<ServiceNote>,
    pub warnings: Vec<String>,
}

/// What [`restore`] and [`recover`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    /// There was a record to restore from.
    pub had_record: bool,
    /// Services written back to their original settings.
    pub restored: Vec<String>,
    /// Services, or fields of them, that somebody else changed since the
    /// takeover and that were therefore left as they are.
    pub left_alone: Vec<ServiceNote>,
    /// Services that are not there right now. Their originals stay in the
    /// record and are put back when they reappear.
    pub pending: Vec<String>,
    /// Harmless leftovers, such as Ferry's address in a switched-off field.
    pub notes: Vec<ServiceNote>,
    /// Services that could not be put back. The record keeps them.
    pub failed: Vec<ServiceNote>,
}

impl RestoreReport {
    fn into_result(self) -> Result<RestoreReport> {
        if self.failed.is_empty() {
            return Ok(self);
        }
        bail!("系统代理没有完全恢复：{}。接管记录已保留，下次会再试", join_notes(&self.failed))
    }
}

/// What a service's proxy settings are doing right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceState {
    /// All three proxies point at Ferry.
    Ours,
    /// Some point at Ferry, some do not.
    Partial,
    /// Another program's proxy or PAC is on.
    Other,
    Off,
    /// The service itself is switched off.
    Disabled,
    /// A tunnel interface; never given a proxy.
    Tunnel,
    /// Could not be read.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    pub service: String,
    pub state: ServiceState,
    /// What it points at, or what went wrong; empty when there is nothing to add.
    pub detail: String,
    /// Ferry has this service's original settings on record.
    pub recorded: bool,
}

/// The real state of the system proxy, read from the system, not from what
/// Ferry believes it did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysProxyStatus {
    /// A takeover record exists.
    pub record: bool,
    /// The record says Ferry holds the proxy (as opposed to only having
    /// unfinished restores in it).
    pub holding: bool,
    /// The system is sending HTTP traffic to `127.0.0.1:<port>` right now.
    pub effective: bool,
    pub services: Vec<ServiceStatus>,
    /// Recorded services that are not there right now.
    pub pending: Vec<String>,
    pub error: Option<String>,
}

/// What `ferry sysproxy clear` did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearReport {
    /// The exact restore from the record, when there was one to read.
    pub restore: Option<RestoreReport>,
    /// Services that still had a proxy pointing at the port and had it
    /// switched off, without a record to restore from.
    pub turned_off: Vec<String>,
    pub warnings: Vec<String>,
}

impl ClearReport {
    /// Whether anything was changed.
    pub fn cleared(&self) -> bool {
        !self.turned_off.is_empty() || self.restore.as_ref().is_some_and(|r| !r.restored.is_empty())
    }
}

// ---------------------------------------------------------------- operations

struct Plan {
    service: String,
    original: ServiceSettings,
    steps: Vec<Step>,
}

/// [`take_over_with`] against a given runner.
pub fn take_over_using(
    runner: &dyn CommandRunner,
    dir: &Path,
    port: u16,
    force: bool,
    tunnel_range: Option<&str>,
) -> Result<TakeoverReport> {
    let _ = fsutil::create_dir_all(dir);
    let _gate = gate(Some(dir));
    take_over_locked(runner, dir, port, force, tunnel_range)
}

fn take_over_locked(
    runner: &dyn CommandRunner,
    dir: &Path,
    port: u16,
    force: bool,
    tunnel_range: Option<&str>,
) -> Result<TakeoverReport> {
    if port == 0 {
        bail!("本地端口无效，不能把系统代理指过去");
    }
    let mut report = TakeoverReport::default();
    let old = match load_record(dir) {
        Ok(record) => record,
        Err(e) => {
            set_aside(dir);
            report.warnings.push(format!("{e:#}；已另存，按没有记录处理"));
            None
        }
    };
    let listed = list_services(runner)?;
    let devices = service_devices(runner);
    let bypass = bypass_list(tunnel_range);

    // Holding already: this call changes the port or repairs, and a service
    // that another program holds is passed over instead of stopping it.
    let already_holding = old.as_ref().is_some_and(|r| r.holding);
    let mut record = old.clone().unwrap_or_default();
    if !record.ports.contains(&port) {
        record.ports.push(port);
    }
    // The list being written now is always the last one in the history.
    record.bypass.retain(|b| b != &bypass);
    record.bypass.push(bypass.clone());

    let mut targets = Vec::new();
    for service in &listed {
        if service.disabled {
            report.skipped.push(note(&service.name, "已停用，没有改动；启用后会自动接管"));
        } else if is_tunnel(&devices, &service.name) {
            report.skipped.push(note(&service.name, "是隧道接口，不给它设置代理"));
        } else {
            targets.push(service.name.clone());
        }
    }
    if targets.is_empty() {
        bail!("没有找到已启用的网络服务");
    }

    let mut plans = Vec::new();
    let mut holders = Vec::new();
    {
        let ours = Ours { ports: &record.ports, bypass: &record.bypass };
        for (name, snap) in targets.iter().zip(snapshot_all(runner, &targets)) {
            let current = match snap {
                Ok(current) => current,
                Err(e) => {
                    report.skipped.push(note(name, format!("读不出它的代理设置，没有改动：{e}")));
                    continue;
                }
            };
            let held = holders_of(&current, &record.ports);
            if !held.is_empty() && !force {
                if already_holding {
                    report.skipped.push(note(name, format!("已被其他程序占用（{}），没有改动", held.join("，"))));
                }
                holders.extend(held.into_iter().map(|what| Holder { service: name.clone(), what }));
                continue;
            }
            if current.any_authenticated() {
                report.skipped.push(note(
                    name,
                    "设有带认证的代理；恢复它需要账号密码，而 Ferry 不接触账号密码，所以没有改动这个服务",
                ));
                continue;
            }
            let original = match record.entry(name) {
                Some(entry) => merge_original(entry, &current, &ours),
                None => current.clone(),
            };
            plans.push(Plan {
                service: name.clone(),
                original: sanitised(original, &record.ports),
                steps: takeover_steps(&current, port, &bypass),
            });
        }
    }
    if plans.is_empty() || (!holders.is_empty() && !already_holding) {
        if already_holding {
            // Nothing is left that Ferry could hold. Whatever still carries
            // its values is put back, so the record does not linger.
            let _ = restore_locked(runner, dir);
        }
        if !holders.is_empty() {
            return Err(HeldByOther { holders }.into());
        }
        bail!("没有可以接管的网络服务：{}", join_notes(&report.skipped));
    }

    record.holding = true;
    record.passed_over = report.skipped.clone();
    for entry in &mut record.services {
        entry.absent = !plans.iter().any(|p| p.service == entry.service);
    }
    for plan in &plans {
        record.upsert(Entry {
            service: plan.service.clone(),
            original: plan.original.clone(),
            absent: false,
            restoring: false,
        });
    }
    // The originals are on disk before anything is changed.
    if old.as_ref() != Some(&record) {
        save_record(dir, &record)?;
    }

    let mut failure = None;
    'apply: for plan in &plans {
        for step in &plan.steps {
            if let Err(e) = step.run(runner, &plan.service) {
                failure = Some(format!("「{}」{e}", plan.service));
                break 'apply;
            }
        }
    }
    let mut variants = Vec::new();
    if failure.is_none() {
        let written: Vec<String> = plans.iter().filter(|p| !p.steps.is_empty()).map(|p| p.service.clone()).collect();
        for (name, snap) in written.iter().zip(snapshot_all(runner, &written)) {
            let checked = snap.map_err(|e| e.to_string()).and_then(|now| {
                verify_takeover(&now, port, &bypass).map(|respelled| respelled.then_some(now.bypass))
            });
            match checked {
                Ok(Some(spelling)) => variants.push(spelling),
                Ok(None) => {}
                Err(why) => {
                    failure = Some(format!("「{name}」{why}"));
                    break;
                }
            }
        }
    }
    if let Some(why) = failure {
        // Everything goes back, including what an earlier call had taken over.
        for spelling in variants {
            remember_spelling(&mut record, spelling);
        }
        let _ = save_record(dir, &record);
        return Err(match restore_locked(runner, dir) {
            Ok(rolled) if rolled.failed.is_empty() => {
                anyhow::anyhow!("接管系统代理失败：{why}。改过的设置已经恢复原状")
            }
            Ok(rolled) => anyhow::anyhow!(
                "接管系统代理失败：{why}。恢复原状时又出错：{}；接管记录已保留，下次启动会再试",
                join_notes(&rolled.failed)
            ),
            Err(e) => anyhow::anyhow!("接管系统代理失败：{why}。恢复原状也没有成功：{e:#}；接管记录已保留，下次启动会再试"),
        });
    }

    // Every present service now carries this port and this list; older ones
    // are only kept while a service that may still carry them is away.
    let before = record.clone();
    if !record.services.iter().any(|e| e.absent) {
        record.ports = vec![port];
        record.bypass = vec![bypass.clone()];
    }
    for spelling in variants {
        remember_spelling(&mut record, spelling);
    }
    if record != before {
        save_record(dir, &record)?;
    }

    report.holding = true;
    report.applied = plans.into_iter().map(|p| p.service).collect();
    Ok(report)
}

/// Runs every step, also after one has failed: the step that switches a
/// proxy off comes last and must not be skipped.
fn run_steps(runner: &dyn CommandRunner, service: &str, steps: &[Step]) -> Option<String> {
    let mut first_error = None;
    for step in steps {
        if let Err(e) = step.run(runner, service) {
            first_error.get_or_insert(e.to_string());
        }
    }
    first_error
}

/// [`restore`] against a given runner. Failed services are in the report.
pub fn restore_using(runner: &dyn CommandRunner, dir: &Path) -> Result<RestoreReport> {
    let _gate = gate(Some(dir));
    restore_locked(runner, dir)
}

fn restore_locked(runner: &dyn CommandRunner, dir: &Path) -> Result<RestoreReport> {
    let Some(mut record) = load_record(dir)? else {
        return Ok(RestoreReport::default());
    };
    let listed = list_services(runner)?;
    let mut report = RestoreReport { had_record: true, ..Default::default() };
    let (ports, lists) = (record.ports.clone(), record.bypass.clone());
    let ours = Ours { ports: &ports, bypass: &lists };

    // A disabled service is still there and still has its settings.
    let (present, missing): (Vec<String>, Vec<String>) =
        record.services.iter().map(|e| e.service.clone()).partition(|name| listed.iter().any(|l| &l.name == name));
    report.pending = missing;

    let mut work: Vec<(String, Vec<Step>)> = Vec::new();
    let mut done: Vec<String> = Vec::new();
    for (name, snap) in present.iter().zip(snapshot_all(runner, &present)) {
        let entry = record.entry(name).expect("entry of a present service");
        match snap {
            Err(e) if is_gone(&e) => report.pending.push(name.clone()),
            Err(e) => report.failed.push(note(name, format!("读不出它的代理设置：{e}"))),
            Ok(current) => {
                let diff = restore_diff(&current, &entry.original, &ours, entry.restoring);
                if !diff.foreign.is_empty() {
                    report.left_alone.push(note(name, format!("{}，保持现状", diff.foreign.join("，"))));
                }
                if diff.steps.is_empty() {
                    done.push(name.clone());
                } else {
                    work.push((name.clone(), diff.steps));
                }
            }
        }
    }

    record.holding = false;
    for entry in &mut record.services {
        entry.absent = report.pending.contains(&entry.service);
        entry.restoring |= work.iter().any(|(name, _)| name == &entry.service);
    }
    for name in &done {
        record.remove(name);
    }
    if !work.is_empty() {
        // Says, before the first write, that these services are mid-restore.
        save_record(dir, &record)?;
    }

    let errors: Vec<Option<String>> = work.iter().map(|(name, steps)| run_steps(runner, name, steps)).collect();
    let names: Vec<String> = work.iter().map(|(name, _)| name.clone()).collect();
    for ((name, snap), error) in names.iter().zip(snapshot_all(runner, &names)).zip(errors) {
        let original = record.entry(name).expect("entry of a restored service").original.clone();
        match snap {
            Err(e) => report.failed.push(note(name, error.unwrap_or_else(|| format!("恢复后读不出它的设置：{e}")))),
            Ok(now) => {
                let after = restore_diff(&now, &original, &ours, true);
                if after.essential {
                    report.failed.push(note(name, error.unwrap_or_else(|| "恢复后复查，设置仍不是原来的样子".to_string())));
                } else {
                    if !after.residue.is_empty() {
                        report.notes.push(note(name, after.residue.join("，")));
                    }
                    report.restored.push(name.clone());
                    record.remove(name);
                }
            }
        }
    }

    if record.services.is_empty() {
        remove_record(dir)?;
    } else {
        save_record(dir, &record)?;
    }
    Ok(report)
}

/// [`recover`] against a given runner.
pub fn recover_using(runner: &dyn CommandRunner, dir: &Path) -> Result<Option<RestoreReport>> {
    let _gate = gate(Some(dir));
    match load_record(dir) {
        Ok(None) => Ok(None),
        Ok(Some(_)) => restore_locked(runner, dir).map(Some),
        Err(e) => {
            set_aside(dir);
            Err(e.context("上次运行留下的系统代理接管记录用不了，已另存为 sysproxy-state.unreadable.json"))
        }
    }
}

/// Puts one service back after a failed attempt to take it over.
fn undo_service(runner: &dyn CommandRunner, service: &str, original: &ServiceSettings, ours: &Ours) -> bool {
    let Ok(current) = snapshot(runner, service) else { return false };
    let diff = restore_diff(&current, original, ours, true);
    run_steps(runner, service, &diff.steps);
    snapshot(runner, service).is_ok_and(|now| !restore_diff(&now, original, ours, true).essential)
}

/// [`reconcile`] against a given runner.
pub fn reconcile_using(runner: &dyn CommandRunner, dir: &Path, port: u16) -> Result<TakeoverReport> {
    let _gate = gate(Some(dir));
    let mut report = TakeoverReport::default();
    let Some(mut record) = load_record(dir)?.filter(|r| r.holding) else {
        return Ok(report);
    };
    report.holding = true;
    let saved = record.clone();
    let listed = list_services(runner)?;
    let enabled: Vec<&str> = listed.iter().filter(|l| !l.disabled).map(|l| l.name.as_str()).collect();

    // A service that has gone, or been switched off, stays on record.
    for entry in &mut record.services {
        if !enabled.contains(&entry.service.as_str()) {
            entry.absent = true;
        }
    }
    let mut fresh: Vec<String> = enabled
        .iter()
        .filter(|name| record.entry(name).is_none_or(|e| e.absent))
        .map(|name| name.to_string())
        .collect();
    if !fresh.is_empty() {
        let devices = service_devices(runner);
        fresh.retain(|name| {
            let tunnel = is_tunnel(&devices, name);
            if tunnel {
                report.skipped.push(note(name, "是隧道接口，不给它设置代理"));
            }
            !tunnel
        });
    }
    if fresh.is_empty() {
        settle_passed_over(&mut record, &mut report);
        if record != saved {
            save_record(dir, &record)?;
        }
        return Ok(report);
    }

    if !record.ports.contains(&port) {
        record.ports.push(port);
    }
    let bypass = match record.bypass.last() {
        Some(list) => list.clone(),
        None => {
            record.bypass.push(bypass_list(None));
            bypass_list(None)
        }
    };
    let (ports, lists) = (record.ports.clone(), record.bypass.clone());
    let ours = Ours { ports: &ports, bypass: &lists };

    let mut plans = Vec::new();
    for (name, snap) in fresh.iter().zip(snapshot_all(runner, &fresh)) {
        let current = match snap {
            Ok(current) => current,
            Err(e) => {
                report.skipped.push(note(name, format!("读不出它的代理设置，没有改动：{e}")));
                continue;
            }
        };
        let held = holders_of(&current, &ports);
        if !held.is_empty() {
            report.skipped.push(note(name, format!("已被其他程序占用（{}），没有改动", held.join("，"))));
            continue;
        }
        if current.any_authenticated() {
            report.skipped.push(note(name, "设有带认证的代理，Ferry 不接触账号密码，没有改动"));
            continue;
        }
        let original = match record.entry(name) {
            Some(entry) => merge_original(entry, &current, &ours),
            None => current.clone(),
        };
        plans.push(Plan {
            service: name.clone(),
            original: sanitised(original, &ports),
            steps: takeover_steps(&current, port, &bypass),
        });
    }
    for plan in &plans {
        record.upsert(Entry {
            service: plan.service.clone(),
            original: plan.original.clone(),
            absent: false,
            restoring: false,
        });
    }
    if record != saved {
        save_record(dir, &record)?;
    }

    for plan in &plans {
        let mut failure = plan.steps.iter().find_map(|step| step.run(runner, &plan.service).err().map(|e| e.to_string()));
        if failure.is_none() && !plan.steps.is_empty() {
            match snapshot(runner, &plan.service).map_err(|e| e.to_string()).and_then(|now| {
                verify_takeover(&now, port, &bypass).map(|respelled| respelled.then_some(now.bypass))
            }) {
                Ok(Some(spelling)) => remember_spelling(&mut record, spelling),
                Ok(None) => {}
                Err(why) => failure = Some(why),
            }
        }
        match failure {
            None => report.applied.push(plan.service.clone()),
            Some(why) => {
                // Only this service is put back; the takeover as a whole stands.
                if let Some(entry) = record.entry_mut(&plan.service) {
                    entry.restoring = true;
                }
                save_record(dir, &record)?;
                if undo_service(runner, &plan.service, &plan.original, &ours) {
                    record.remove(&plan.service);
                    report.skipped.push(note(&plan.service, format!("接管失败，已恢复原状：{why}")));
                } else {
                    if let Some(entry) = record.entry_mut(&plan.service) {
                        entry.absent = true;
                    }
                    report.skipped.push(note(&plan.service, format!("接管失败，恢复原状也没有成功，稍后再试：{why}")));
                }
            }
        }
    }
    settle_passed_over(&mut record, &mut report);
    save_record(dir, &record)?;
    Ok(report)
}

/// Remembers what this [`reconcile`] passed over, and leaves in the report
/// only what was not already reported (by it or by the takeover) for the
/// same reason. A service that is passed over call after call is then
/// reported once, not every few seconds.
fn settle_passed_over(record: &mut Record, report: &mut TakeoverReport) {
    let now = report.skipped.clone();
    report.skipped.retain(|n| !record.passed_over.contains(n));
    record.passed_over = now;
}

fn classify(settings: &ServiceSettings, port: u16) -> (ServiceState, String) {
    let ports = [port];
    let held = holders_of(settings, &ports);
    let ours: Vec<&str> = Kind::ALL
        .iter()
        .filter(|k| k.of(settings).enabled && points_at_ferry(k.of(settings), &ports))
        .map(|k| k.label())
        .collect();
    if !held.is_empty() {
        let state = if ours.is_empty() { ServiceState::Other } else { ServiceState::Partial };
        return (state, held.join("，"));
    }
    match ours.len() {
        3 => (ServiceState::Ours, String::new()),
        0 => (ServiceState::Off, String::new()),
        _ => (ServiceState::Partial, format!("只有{}指向 Ferry", ours.join("、"))),
    }
}

/// [`status`] against a given runner.
pub fn status_using(runner: &dyn CommandRunner, dir: &Path, port: u16) -> SysProxyStatus {
    let mut status = SysProxyStatus::default();
    let record = match load_record(dir) {
        Ok(record) => record,
        Err(e) => {
            status.record = true;
            status.error = Some(format!("{e:#}"));
            None
        }
    };
    if let Some(record) = &record {
        status.record = true;
        status.holding = record.holding;
    }
    status.effective = runner
        .run(SCUTIL, &["--proxy"])
        .is_ok_and(|out| parse_scutil(&out) == Some((FERRY_HOST.to_string(), port)));
    let listed = match list_services(runner) {
        Ok(listed) => listed,
        Err(e) => {
            status.error = Some(format!("{e:#}"));
            return status;
        }
    };
    let devices = service_devices(runner);
    let recorded = |name: &str| record.as_ref().is_some_and(|r| r.entry(name).is_some());
    let readable: Vec<String> = listed
        .iter()
        .filter(|l| !l.disabled && !is_tunnel(&devices, &l.name))
        .map(|l| l.name.clone())
        .collect();
    let mut snaps = readable.iter().zip(snapshot_all(runner, &readable));
    for service in &listed {
        let (state, detail) = if service.disabled {
            (ServiceState::Disabled, String::new())
        } else if is_tunnel(&devices, &service.name) {
            (ServiceState::Tunnel, String::new())
        } else {
            match snaps.next() {
                Some((_, Ok(settings))) => classify(&settings, port),
                Some((_, Err(e))) => (ServiceState::Unknown, e.to_string()),
                None => (ServiceState::Unknown, String::new()),
            }
        };
        status.services.push(ServiceStatus {
            recorded: recorded(&service.name),
            service: service.name.clone(),
            state,
            detail,
        });
    }
    if let Some(record) = &record {
        status.pending = record
            .services
            .iter()
            .filter(|e| !listed.iter().any(|l| l.name == e.service))
            .map(|e| e.service.clone())
            .collect();
    }
    status
}

/// Switches off, service by service, exactly those proxies that are on and
/// point at `port` on loopback. For when there is no record to restore from.
fn turn_off_stale(runner: &dyn CommandRunner, port: u16) -> Result<Vec<String>> {
    let listed = list_services(runner)?;
    let devices = service_devices(runner);
    let names: Vec<String> =
        listed.iter().filter(|l| !is_tunnel(&devices, &l.name)).map(|l| l.name.clone()).collect();
    let mut turned_off = Vec::new();
    let mut failed = Vec::new();
    for (name, snap) in names.iter().zip(snapshot_all(runner, &names)) {
        let Ok(settings) = snap else { continue };
        let stale: Vec<Kind> = Kind::ALL
            .into_iter()
            .filter(|k| k.of(&settings).enabled && points_at_ferry(k.of(&settings), &[port]))
            .collect();
        if stale.is_empty() {
            continue;
        }
        let steps: Vec<Step> = stale.iter().map(|k| Step::new(k.state(), &["off"])).collect();
        match run_steps(runner, name, &steps) {
            None => turned_off.push(name.clone()),
            Some(e) => failed.push(note(name, e)),
        }
    }
    if turned_off.is_empty() && !failed.is_empty() {
        bail!("关不掉指向本机的系统代理：{}", join_notes(&failed));
    }
    Ok(turned_off)
}

/// [`clear`] against a given runner.
pub fn clear_using(runner: &dyn CommandRunner, dir: Option<&Path>, port: u16) -> Result<ClearReport> {
    let _gate = gate(dir);
    let mut report = ClearReport::default();
    if let Some(dir) = dir {
        match load_record(dir) {
            Ok(None) => {}
            Ok(Some(_)) => match restore_locked(runner, dir) {
                Ok(restored) => {
                    if !restored.failed.is_empty() {
                        report.warnings.push(format!("按记录恢复时出错：{}", join_notes(&restored.failed)));
                    }
                    report.restore = Some(restored);
                }
                Err(e) => report.warnings.push(format!("按记录恢复没有成功：{e:#}")),
            },
            // Most likely the record of the root service, which this user
            // cannot read. The service restores from it when it next starts.
            Err(e) => report.warnings.push(format!("{e:#}")),
        }
    }
    // Whatever the record did not cover and still points at the dead port.
    report.turned_off = turn_off_stale(runner, port)?;
    Ok(report)
}

// ---------------------------------------------------------------- public API

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work).await.context("系统代理操作被中断")?
}

/// Takes the system proxy over: saves every service's original settings to
/// the record in `dir`, then points the enabled services at
/// `127.0.0.1:<port>`.
///
/// Fails without changing anything when another program holds the proxy on
/// any service (the error is a [`HeldByOther`]), unless `force` is set; then
/// those are taken over too and their settings are what [`restore`] brings
/// back. Fails as a whole, with everything rolled back (Ferry then holds
/// nothing), when a write fails or does not read back as written.
///
/// Calling it again while holding (for a new port, to repair, or at startup
/// over the record of a run that died) keeps the originals already on
/// record. Such a call passes over a service another program holds, listing
/// it as skipped, and only fails with [`HeldByOther`] when no service is
/// left for Ferry to hold.
pub async fn take_over(dir: &Path, port: u16, force: bool) -> Result<TakeoverReport> {
    take_over_with(dir, port, force, None).await
}

/// [`take_over`], also putting the configured fake-address range
/// (`198.18.0.1/16` style) on the bypass list when it is not the default.
pub async fn take_over_with(dir: &Path, port: u16, force: bool, tunnel_range: Option<&str>) -> Result<TakeoverReport> {
    let (dir, range) = (dir.to_path_buf(), tunnel_range.map(str::to_string));
    blocking(move || take_over_using(&SystemRunner, &dir, port, force, range.as_deref())).await
}

/// Puts every recorded service back exactly as it was, field by field, and
/// only where the field still holds what Ferry wrote. The record is removed
/// once nothing is left to do. A service that could not be put back stays in
/// the record and makes this an error naming it; calling again retries.
/// With no record this does nothing.
pub async fn restore(dir: &Path) -> Result<RestoreReport> {
    let dir = dir.to_path_buf();
    blocking(move || restore_using(&SystemRunner, &dir)?.into_result()).await
}

/// For startup: a record that is still there means the last run ended while
/// holding the proxy (or left a restore unfinished). Restores from it under
/// the same rules as [`restore`]. `None` when there is no record.
pub async fn recover(dir: &Path) -> Result<Option<RestoreReport>> {
    let dir = dir.to_path_buf();
    blocking(move || recover_using(&SystemRunner, &dir)?.map(RestoreReport::into_result).transpose()).await
}

/// For a periodic check while holding: takes over services that have
/// appeared (or been enabled, or come back) since, and notes the ones that
/// have gone. A new service another program already holds is left alone and
/// reported as skipped (once: a service passed over for the same reason as
/// last time is looked at again, in case it has been freed, but not
/// reported again); a failure on one service is rolled back for that
/// service only. Costs one short command when nothing has changed and no
/// service is being passed over. Does nothing, and says `holding: false`,
/// when Ferry does not hold the proxy; if the proxy is still wanted, the
/// caller then calls [`take_over`] again (the record was settled from
/// outside, e.g. by `ferry sysproxy clear` while the core was unreachable).
pub async fn reconcile(dir: &Path, port: u16) -> Result<TakeoverReport> {
    let dir = dir.to_path_buf();
    blocking(move || reconcile_using(&SystemRunner, &dir, port)).await
}

/// The real state, read from the system: per service whether it points at
/// Ferry, at something else, or nowhere, and whether a record exists. Reads
/// every service (a few dozen short commands), so call it on demand, not on
/// every status poll.
pub async fn status(dir: &Path, port: u16) -> SysProxyStatus {
    let path = dir.to_path_buf();
    tokio::task::spawn_blocking(move || status_using(&SystemRunner, &path, port)).await.unwrap_or_else(|e| {
        SysProxyStatus { error: Some(format!("读取系统代理状态被中断：{e}")), ..Default::default() }
    })
}

/// For when the core is gone and may have left the proxy pointing at its
/// port: restores from the record in `dir` when there is a readable one,
/// then switches off any proxy that still points at `127.0.0.1:<port>`.
/// Leaves everything else alone.
pub async fn clear(dir: Option<&Path>, port: u16) -> Result<ClearReport> {
    let dir = dir.map(Path::to_path_buf);
    blocking(move || clear_using(&SystemRunner, dir.as_deref(), port)).await
}

// ------------------------------------------------- the old, record-less calls

fn legacy_apply(runner: &dyn CommandRunner, steps_for: impl Fn() -> Vec<Step>) -> Result<()> {
    let listed = list_services(runner)?;
    let devices = service_devices(runner);
    let services: Vec<&Listed> = listed.iter().filter(|l| !l.disabled && !is_tunnel(&devices, &l.name)).collect();
    if services.is_empty() {
        bail!("没有找到已启用的网络服务");
    }
    let mut done = 0;
    let mut last_error = None;
    for service in services {
        match steps_for().iter().try_for_each(|step| step.run(runner, &service.name)) {
            Ok(()) => done += 1,
            Err(e) => last_error = Some(e),
        }
    }
    match (done, last_error) {
        (0, Some(e)) => Err(e.into()),
        _ => Ok(()),
    }
}

fn legacy_enable(runner: &dyn CommandRunner, port: u16) -> Result<()> {
    legacy_apply(runner, || {
        let mut steps = vec![bypass_step(&bypass_list(None))];
        steps.extend(Kind::ALL.iter().map(|k| Step::new(k.set(), &[FERRY_HOST, &port.to_string()])));
        steps
    })
}

fn legacy_disable(runner: &dyn CommandRunner) -> Result<()> {
    legacy_apply(runner, || Kind::ALL.iter().map(|k| Step::new(k.state(), &["off"])).collect())
}

/// Points every enabled service at the local port without saving anything
/// and without looking at what is there. Kept for callers that have not
/// moved to [`take_over`] yet.
pub async fn enable(port: u16) -> Result<()> {
    blocking(move || legacy_enable(&SystemRunner, port)).await
}

/// Switches the three proxies off on every enabled service, whoever set
/// them. Kept for callers that have not moved to [`restore`] yet.
pub async fn disable() -> Result<()> {
    blocking(|| legacy_disable(&SystemRunner)).await
}

/// Whether the system currently sends HTTP traffic to `127.0.0.1:port`.
pub async fn points_at(port: u16) -> bool {
    tokio::task::spawn_blocking(move || {
        SystemRunner
            .run(SCUTIL, &["--proxy"])
            .is_ok_and(|out| parse_scutil(&out) == Some((FERRY_HOST.to_string(), port)))
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
#[path = "sysproxy_tests.rs"]
mod tests;
