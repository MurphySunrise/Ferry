//! Tests for the system proxy takeover. Nothing here touches the machine:
//! every command goes to [`Machine`], a model of the network services whose
//! state can be compared before and after.

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use super::*;

const PORT: u16 = 7890;

// ------------------------------------------------------------ the model

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FakeProxy {
    enabled: bool,
    server: String,
    port: u16,
    auth: bool,
    /// Never to be read, written or changed by the code under test.
    user: String,
    password: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FakeService {
    name: String,
    disabled: bool,
    device: String,
    web: FakeProxy,
    secure: FakeProxy,
    socks: FakeProxy,
    pac_url: Option<String>,
    pac_on: bool,
    discovery: bool,
    bypass: Vec<String>,
}

type FailWhen = Box<dyn Fn(usize, &[&str]) -> bool + Send>;

/// Answers `networksetup` and `scutil` the way the real tools do (the
/// formats are the ones captured in `parses_what_this_machine_prints`).
struct Machine {
    services: Mutex<Vec<FakeService>>,
    /// Every `networksetup` invocation, in order.
    log: Mutex<Vec<Vec<String>>>,
    writes: AtomicUsize,
    /// Given the number of writes so far and the arguments: fail this write?
    fail_when: Mutex<FailWhen>,
    /// A write with this verb exits successfully without changing anything.
    silent: Mutex<Option<String>>,
    /// The other way real `networksetup` might treat an empty host.
    reject_empty_host: Mutex<bool>,
    /// Where the record should be, and what was there at the first write.
    record_at: Mutex<Option<PathBuf>>,
    record_at_first_write: Mutex<Option<Option<String>>>,
}

impl Machine {
    fn new(services: Vec<FakeService>) -> Self {
        Self {
            services: Mutex::new(services),
            log: Mutex::new(Vec::new()),
            writes: AtomicUsize::new(0),
            fail_when: Mutex::new(Box::new(|_, _| false)),
            silent: Mutex::new(None),
            reject_empty_host: Mutex::new(false),
            record_at: Mutex::new(None),
            record_at_first_write: Mutex::new(None),
        }
    }

    fn state(&self) -> Vec<FakeService> {
        self.services.lock().unwrap().clone()
    }

    fn get(&self, name: &str) -> FakeService {
        self.state().into_iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no service {name}"))
    }

    /// Somebody other than Ferry changes a service.
    fn edit(&self, name: &str, change: impl FnOnce(&mut FakeService)) {
        let mut services = self.services.lock().unwrap();
        change(services.iter_mut().find(|s| s.name == name).unwrap_or_else(|| panic!("no service {name}")));
    }

    fn add(&self, service: FakeService) {
        self.services.lock().unwrap().push(service);
    }

    fn unplug(&self, name: &str) -> FakeService {
        let mut services = self.services.lock().unwrap();
        let at = services.iter().position(|s| s.name == name).unwrap_or_else(|| panic!("no service {name}"));
        services.remove(at)
    }

    fn fail_when(&self, when: impl Fn(usize, &[&str]) -> bool + Send + 'static) {
        *self.fail_when.lock().unwrap() = Box::new(when);
        self.writes.store(0, Ordering::SeqCst);
    }

    fn heal(&self) {
        self.fail_when(|_, _| false);
        *self.silent.lock().unwrap() = None;
    }

    fn log(&self) -> Vec<Vec<String>> {
        self.log.lock().unwrap().clone()
    }

    fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }

    /// The write commands issued so far, as text.
    fn written(&self) -> Vec<String> {
        self.log().iter().filter(|c| c[0].starts_with("-set")).map(|c| c.join(" ")).collect()
    }

    fn written_to(&self, service: &str) -> Vec<String> {
        self.log().iter().filter(|c| c[0].starts_with("-set") && c[1] == service).map(|c| c.join(" ")).collect()
    }
}

fn show_proxy(p: &FakeProxy) -> String {
    format!(
        "Enabled: {}\nServer: {}\nPort: {}\nAuthenticated Proxy Enabled: {}\n",
        if p.enabled { "Yes" } else { "No" },
        p.server,
        p.port,
        p.auth as u8
    )
}

impl CommandRunner for Machine {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
        if program == SCUTIL {
            assert_eq!(args, ["--proxy"], "scutil is only ever asked to show the proxy");
            let services = self.services.lock().unwrap();
            let primary = services.iter().find(|s| !s.disabled);
            return Ok(match primary.filter(|s| s.web.enabled) {
                Some(s) => format!(
                    "<dictionary> {{\n  HTTPEnable : 1\n  HTTPPort : {}\n  HTTPProxy : {}\n}}\n",
                    s.web.port, s.web.server
                ),
                None => "<dictionary> {\n  FTPPassive : 1\n}\n".to_string(),
            });
        }
        assert_eq!(program, NETWORKSETUP, "no other program may be run");
        self.log.lock().unwrap().push(args.iter().map(|a| a.to_string()).collect());
        let verb = args[0];

        let mut services = self.services.lock().unwrap();
        if verb == "-listallnetworkservices" {
            let mut out = "An asterisk (*) denotes that a network service is disabled.\n".to_string();
            for s in services.iter() {
                out += &format!("{}{}\n", if s.disabled { "*" } else { "" }, s.name);
            }
            return Ok(out);
        }
        if verb == "-listnetworkserviceorder" {
            let mut out = "An asterisk (*) denotes that a network service is disabled.\n".to_string();
            for (i, s) in services.iter().enumerate() {
                let mark = if s.disabled { "*".to_string() } else { (i + 1).to_string() };
                out += &format!("({mark}) {}\n(Hardware Port: {}, Device: {})\n\n", s.name, s.name, s.device);
            }
            return Ok(out);
        }

        let writing = verb.starts_with("-set");
        if writing {
            let n = self.writes.fetch_add(1, Ordering::SeqCst);
            if n == 0 || self.record_at_first_write.lock().unwrap().is_none() {
                if let Some(path) = self.record_at.lock().unwrap().as_ref() {
                    *self.record_at_first_write.lock().unwrap() = Some(std::fs::read_to_string(path).ok());
                }
            }
            if (self.fail_when.lock().unwrap())(n, args) {
                return Err(io::Error::other(format!("{verb} 失败：** Error: The parameters were not valid.")));
            }
            if self.silent.lock().unwrap().as_deref() == Some(verb) {
                return Ok(String::new());
            }
        }
        let name = args.get(1).copied().expect("a service name");
        let Some(s) = services.iter_mut().find(|s| s.name == name) else {
            return Err(io::Error::other(format!("{verb} 失败：** Error: Unable to find item in network database.")));
        };
        let on = |word: &str| match word {
            "on" => true,
            "off" => false,
            other => panic!("{verb} takes on or off, not {other:?}"),
        };
        match verb {
            "-getwebproxy" => return Ok(show_proxy(&s.web)),
            "-getsecurewebproxy" => return Ok(show_proxy(&s.secure)),
            "-getsocksfirewallproxy" => return Ok(show_proxy(&s.socks)),
            "-getproxybypassdomains" => {
                return Ok(match s.bypass.is_empty() {
                    true => format!("There aren't any bypass domains set on {name}.\n"),
                    false => s.bypass.join("\n") + "\n",
                })
            }
            "-getautoproxyurl" => {
                return Ok(format!(
                    "URL: {}\nEnabled: {}\n",
                    s.pac_url.as_deref().unwrap_or("(null)"),
                    if s.pac_on { "Yes" } else { "No" }
                ))
            }
            "-getproxyautodiscovery" => {
                return Ok(format!("Auto Proxy Discovery: {}\n", if s.discovery { "On" } else { "Off" }))
            }
            "-setwebproxy" | "-setsecurewebproxy" | "-setsocksfirewallproxy" => {
                assert_eq!(args.len(), 4, "the authenticated/username/password arguments must never be passed");
                if args[2].is_empty() && *self.reject_empty_host.lock().unwrap() {
                    return Err(io::Error::other(format!("{verb} 失败：** Error: The parameters were not valid.")));
                }
                let proxy = match verb {
                    "-setwebproxy" => &mut s.web,
                    "-setsecurewebproxy" => &mut s.secure,
                    _ => &mut s.socks,
                };
                // The worst the real tool could do to a proxy with
                // authentication: forget it. If the code under test ever
                // wrote to such a proxy, the exact-restore tests would fail.
                *proxy = FakeProxy {
                    enabled: true,
                    server: args[2].to_string(),
                    port: if args[3].is_empty() { 0 } else { args[3].parse().expect("a port number") },
                    ..Default::default()
                };
            }
            "-setwebproxystate" => s.web.enabled = on(args[2]),
            "-setsecurewebproxystate" => s.secure.enabled = on(args[2]),
            "-setsocksfirewallproxystate" => s.socks.enabled = on(args[2]),
            "-setproxybypassdomains" => {
                assert!(args.len() >= 3, "at least one entry, or Empty");
                s.bypass = match &args[2..] {
                    ["Empty"] => Vec::new(),
                    list => list.iter().map(|d| d.to_string()).collect(),
                };
            }
            "-setautoproxystate" => s.pac_on = on(args[2]),
            "-setproxyautodiscovery" => s.discovery = on(args[2]),
            other => panic!("unexpected networksetup verb {other}"),
        }
        Ok(String::new())
    }
}

// ------------------------------------------------------------ fixtures

/// A service as macOS creates it: everything off, the default bypass list.
fn plain(name: &str, device: &str) -> FakeService {
    FakeService {
        name: name.to_string(),
        device: device.to_string(),
        bypass: vec!["*.local".to_string(), "169.254/16".to_string()],
        ..Default::default()
    }
}

fn proxy(enabled: bool, server: &str, port: u16) -> FakeProxy {
    FakeProxy { enabled, server: server.to_string(), port, ..Default::default() }
}

/// Off, but with an old host left in the fields, and no bypass entries.
fn usb() -> FakeService {
    FakeService {
        web: proxy(false, "10.0.0.9", 8080),
        secure: proxy(false, "10.0.0.9", 8080),
        socks: proxy(false, "fd00::9", 1080),
        bypass: Vec::new(),
        ..plain("USB 10/100/1000 LAN (2)", "en7")
    }
}

/// A PAC URL filled in but off, discovery on, its own bypass list.
fn ethernet_cn() -> FakeService {
    FakeService {
        pac_url: Some("http://wpad.corp.example/proxy.pac".to_string()),
        discovery: true,
        bypass: vec!["*.corp.example".to_string(), "10.1.0.0/16".to_string()],
        ..plain("以太网 适配器", "en5")
    }
}

/// Authentication switched on (with credentials) on a proxy that is off.
fn auth_idle() -> FakeService {
    FakeService {
        web: FakeProxy {
            enabled: false,
            server: "proxy.corp.example".into(),
            port: 3128,
            auth: true,
            user: "alice".into(),
            password: "s3cret-pass".into(),
        },
        ..plain("Corp (auth)", "en8")
    }
}

/// Another program's proxy, switched on.
fn office() -> FakeService {
    FakeService {
        web: proxy(true, "10.0.0.2", 3128),
        secure: proxy(true, "10.0.0.2", 3128),
        bypass: vec!["intranet.example".to_string()],
        ..plain("Office", "en9")
    }
}

/// Another local proxy program, on loopback but not on Ferry's port.
fn other_local() -> FakeService {
    FakeService {
        web: proxy(true, "127.0.0.1", 7897),
        secure: proxy(true, "127.0.0.1", 7897),
        socks: proxy(true, "127.0.0.1", 7897),
        bypass: vec!["localhost".to_string(), "<local>".to_string()],
        ..plain("Other Local", "en10")
    }
}

fn pac_net() -> FakeService {
    FakeService {
        pac_url: Some("https://user:token@pac.example/proxy.pac?key=abc".to_string()),
        pac_on: true,
        ..plain("PacNet", "en11")
    }
}

/// An authenticated proxy that is on.
fn auth_live() -> FakeService {
    FakeService {
        secure: FakeProxy {
            enabled: true,
            server: "gate.corp.example".into(),
            port: 8443,
            auth: true,
            user: "bob".into(),
            password: "hunter2-pass".into(),
        },
        ..plain("Corp Live", "en12")
    }
}

fn disabled_bridge() -> FakeService {
    FakeService { disabled: true, ..plain("Thunderbolt Bridge", "bridge0") }
}

fn tunnel() -> FakeService {
    plain("Ferry Tunnel", "utun7")
}

/// Services nobody else holds.
fn quiet_machine() -> Machine {
    Machine::new(vec![plain("Wi-Fi", "en0"), usb(), ethernet_cn(), auth_idle(), disabled_bridge(), tunnel()])
}

/// The same, plus services other programs hold.
fn busy_machine() -> Machine {
    let mut services = quiet_machine().state();
    services.extend([office(), other_local(), pac_net(), auth_live()]);
    Machine::new(services)
}

/// A data directory under the system temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ferry-sysproxy-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn has_record(&self) -> bool {
        self.0.join(RECORD_FILE).exists()
    }

    fn record_text(&self) -> String {
        std::fs::read_to_string(self.0.join(RECORD_FILE)).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ferry_proxy(port: u16) -> FakeProxy {
    proxy(true, "127.0.0.1", port)
}

fn assert_points_at_ferry(service: &FakeService, port: u16, bypass: &[String]) {
    assert_eq!(service.web, ferry_proxy(port), "{}", service.name);
    assert_eq!(service.secure, ferry_proxy(port), "{}", service.name);
    assert_eq!(service.socks, ferry_proxy(port), "{}", service.name);
    assert!(!service.pac_on && !service.discovery, "{}", service.name);
    assert_eq!(service.bypass, bypass, "{}", service.name);
}

fn names(notes: &[ServiceNote]) -> Vec<&str> {
    notes.iter().map(|n| n.service.as_str()).collect()
}

// ------------------------------------------------------------ parsing

#[test]
fn parses_what_this_machine_prints() {
    // Captured with the read-only commands on the development machine
    // (macOS 26, Darwin 25.4), byte for byte.
    let listing = "An asterisk (*) denotes that a network service is disabled.\nEthernet\nThunderbolt Bridge\nWi-Fi\nTailscale\n";
    assert_eq!(parse_services(listing), ["Ethernet", "Thunderbolt Bridge", "Wi-Fi", "Tailscale"]);

    let order = "An asterisk (*) denotes that a network service is disabled.\n\
        (1) Ethernet\n(Hardware Port: Ethernet, Device: en0)\n\n\
        (2) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n\
        (3) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en1)\n\n\
        (4) Tailscale\n(Hardware Port: io.tailscale.ipn.macsys, Device: )\n\n";
    let devices = parse_devices(order);
    assert_eq!(devices["Ethernet"], "en0");
    assert_eq!(devices["Thunderbolt Bridge"], "bridge0");
    assert_eq!(devices["Tailscale"], "", "a VPN service has no device");
    assert!(!is_tunnel(&devices, "Tailscale") && !is_tunnel(&devices, "Wi-Fi"));

    let off = "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n";
    assert_eq!(parse_proxy(off).unwrap(), ProxyEntry::default());
    assert_eq!(parse_pac("URL: (null)\nEnabled: No\n").unwrap(), (None, false));
    assert!(!parse_discovery("Auto Proxy Discovery: Off\n").unwrap());
    assert_eq!(parse_bypass("*.local\n169.254/16\n"), ["*.local", "169.254/16"]);
    assert!(parse_bypass("There aren't any bypass domains set on Tailscale.\n").is_empty());

    let scutil = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n}\n";
    assert_eq!(parse_scutil(scutil), None);
    // What an unknown service gets (exit status 8).
    assert!(is_gone(&io::Error::other("-getwebproxy 失败：** Error: Unable to find item in network database.")));
    assert!(!is_gone(&io::Error::other("-getautoproxyurl 失败：** Error: The parameters were not valid.")));
}

#[test]
fn parses_edge_cases() {
    // Names with spaces, parentheses, slashes and non-ASCII; disabled ones.
    let listing = "An asterisk (*) denotes that a network service is disabled.\n\
        USB 10/100/1000 LAN (2)\n*Thunderbolt Bridge\n以太网 适配器\niPhone USB\n*旧的 (VPN) 服务\n";
    assert_eq!(
        parse_listing(listing),
        [
            Listed { name: "USB 10/100/1000 LAN (2)".into(), disabled: false },
            Listed { name: "Thunderbolt Bridge".into(), disabled: true },
            Listed { name: "以太网 适配器".into(), disabled: false },
            Listed { name: "iPhone USB".into(), disabled: false },
            Listed { name: "旧的 (VPN) 服务".into(), disabled: true },
        ]
    );
    assert_eq!(parse_services(listing), ["USB 10/100/1000 LAN (2)", "以太网 适配器", "iPhone USB"]);
    assert!(parse_listing("").is_empty());

    let order = "An asterisk (*) denotes that a network service is disabled.\n\
        (1) USB 10/100/1000 LAN (2)\n(Hardware Port: USB 10/100/1000 LAN, Device: en7)\n\n\
        (*) 旧的 (VPN) 服务\n(Hardware Port: L2TP, Device: ppp0)\n\n\
        (12) My Tunnel\n(Hardware Port: Odd, Device: thing, Device: utun4)\n";
    let devices = parse_devices(order);
    assert_eq!(devices["USB 10/100/1000 LAN (2)"], "en7");
    assert_eq!(devices["旧的 (VPN) 服务"], "ppp0");
    assert_eq!(devices["My Tunnel"], "utun4");
    assert!(is_tunnel(&devices, "My Tunnel") && !is_tunnel(&devices, "unknown"));

    // On, with authentication; the server may be an IPv6 address.
    let on = "Enabled: Yes\nServer: proxy.corp.example\nPort: 3128\nAuthenticated Proxy Enabled: 1\n";
    assert_eq!(
        parse_proxy(on).unwrap(),
        ProxyEntry { enabled: true, server: "proxy.corp.example".into(), port: 3128, authenticated: true }
    );
    let v6 = "Enabled: No\nServer: fd00::9\nPort: 1080\nAuthenticated Proxy Enabled: 0\n";
    assert_eq!(parse_proxy(v6).unwrap().server, "fd00::9");
    // Anything unexpected is an error, never a guess.
    assert!(parse_proxy("Enabled: Maybe\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n").is_err());
    assert!(parse_proxy("Enabled: No\nServer: \nPort: x\nAuthenticated Proxy Enabled: 0\n").is_err());
    assert!(parse_proxy("Enabled: No\nServer: \nPort: 0\n").is_err());
    assert!(parse_proxy("** Error: The parameters were not valid.\n").is_err());

    assert_eq!(
        parse_pac("URL: https://pac.example:8443/a.pac?x=1\nEnabled: Yes\n").unwrap(),
        (Some("https://pac.example:8443/a.pac?x=1".into()), true)
    );
    assert!(parse_pac("Enabled: Yes\n").is_err());
    assert!(parse_discovery("Auto Proxy Discovery: On\n").unwrap());
    assert!(parse_discovery("").is_err());
    assert!(parse_bypass("There aren't any bypass domains set on USB 10/100/1000 LAN (2).\n").is_empty());
    assert_eq!(parse_bypass("localhost\n\n  *.corp \n"), ["localhost", "*.corp"]);

    let on = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n}";
    assert_eq!(parse_scutil(on), Some(("127.0.0.1".into(), 7890)));
    assert_eq!(parse_scutil("<dictionary> {\n  HTTPEnable : 0\n}"), None);

    assert!(is_loopback_host("127.0.0.1") && is_loopback_host("localhost") && is_loopback_host("LOCALHOST"));
    assert!(is_loopback_host("::1") && is_loopback_host("[::1]") && is_loopback_host("127.8.9.1"));
    assert!(!is_loopback_host("10.0.0.1") && !is_loopback_host("") && !is_loopback_host("localhost.example"));

    assert_eq!(redact_url("https://user:token@pac.example/proxy.pac?key=abc"), "https://pac.example/proxy.pac");
    assert_eq!(redact_url("http://wpad/wpad.dat"), "http://wpad/wpad.dat");
    assert_eq!(redact_url("file:///Users/me/a@b.pac"), "file:///Users/me/a@b.pac");
}

/// The model answers in the same format as the real tool, so the whole
/// read path is exercised by every test below.
#[test]
fn the_model_round_trips_through_the_parsers() {
    let machine = busy_machine();
    let read = snapshot(&machine, "Corp Live").unwrap();
    assert_eq!(
        read.secure,
        ProxyEntry { enabled: true, server: "gate.corp.example".into(), port: 8443, authenticated: true }
    );
    let read = snapshot(&machine, "PacNet").unwrap();
    assert_eq!(read.pac_url.as_deref(), Some("https://user:token@pac.example/proxy.pac?key=abc"));
    assert!(read.pac_enabled);
    let read = snapshot(&machine, "USB 10/100/1000 LAN (2)").unwrap();
    assert!(read.bypass.is_empty());
    assert_eq!(read.socks, ProxyEntry { enabled: false, server: "fd00::9".into(), port: 1080, authenticated: false });
    assert!(is_gone(&snapshot(&machine, "Nope").unwrap_err()));
}

// ------------------------------------------------------------ 3.1 / 3.2

#[test]
fn take_over_then_restore_is_exact() {
    let machine = quiet_machine();
    let before = machine.state();
    let dir = Scratch::new("exact");

    let report = take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert!(report.holding);
    assert_eq!(report.applied, ["Wi-Fi", "USB 10/100/1000 LAN (2)", "以太网 适配器"]);
    assert_eq!(names(&report.skipped), ["Thunderbolt Bridge", "Ferry Tunnel", "Corp (auth)"]);
    assert!(dir.has_record());

    let bypass = bypass_list(None);
    for name in &report.applied {
        assert_points_at_ferry(&machine.get(name), PORT, &bypass);
    }
    // The PAC URL is kept; only its switch is touched.
    assert_eq!(machine.get("以太网 适配器").pac_url.as_deref(), Some("http://wpad.corp.example/proxy.pac"));
    // Not touched at all: disabled, the tunnel, the one with authentication.
    for name in ["Thunderbolt Bridge", "Ferry Tunnel", "Corp (auth)"] {
        assert_eq!(machine.get(name), before.iter().find(|s| s.name == name).cloned().unwrap());
        assert!(machine.written_to(name).is_empty(), "{name} was written to");
    }

    let restored = restore_using(&machine, dir.path()).unwrap();
    assert_eq!(restored.restored, ["Wi-Fi", "USB 10/100/1000 LAN (2)", "以太网 适配器"]);
    assert!(restored.failed.is_empty() && restored.left_alone.is_empty() && restored.pending.is_empty());
    assert!(restored.notes.is_empty(), "{:?}", restored.notes);
    assert_eq!(machine.state(), before, "every service is exactly as it was");
    assert!(!dir.has_record(), "the record goes once the system is back as it was");
}

#[test]
fn the_record_is_private_and_on_disk_before_the_first_write() {
    let machine = quiet_machine();
    let dir = Scratch::new("first");
    *machine.record_at.lock().unwrap() = Some(dir.path().join(RECORD_FILE));

    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();

    let seen = machine.record_at_first_write.lock().unwrap().clone().expect("there were writes");
    let seen = seen.expect("the record existed when the first setting was changed");
    let record: Record = serde_json::from_str(&seen).unwrap();
    assert!(record.holding);
    assert_eq!(record.ports, [PORT]);
    // It already held the originals of every service about to be changed.
    let usb_original = &record.entry("USB 10/100/1000 LAN (2)").unwrap().original;
    assert_eq!(usb_original.web, ProxyEntry { enabled: false, server: "10.0.0.9".into(), port: 8080, authenticated: false });
    assert!(usb_original.bypass.is_empty());
    let cn = &record.entry("以太网 适配器").unwrap().original;
    assert!(cn.auto_discovery && !cn.pac_enabled);
    assert_eq!(cn.pac_url.as_deref(), Some("http://wpad.corp.example/proxy.pac"));
    assert_eq!(cn.bypass, ["*.corp.example", "10.1.0.0/16"]);
    assert_eq!(record.services.len(), 3);

    let mode = std::fs::metadata(dir.path().join(RECORD_FILE)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn nothing_is_written_where_nothing_needs_to_change() {
    let machine = quiet_machine();
    let dir = Scratch::new("idle");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    let first = machine.written();
    // Wi-Fi: bypass and three proxies. USB: the same. 以太网: also discovery.
    assert_eq!(first.len(), 4 + 4 + 5, "{first:#?}");

    // Already pointing at Ferry: a second call writes nothing at all.
    machine.clear_log();
    let again = take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert_eq!(again.applied.len(), 3);
    assert!(machine.written().is_empty(), "{:#?}", machine.written());

    // Only the field that drifted is rewritten.
    machine.edit("Wi-Fi", |s| s.socks.enabled = false);
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert_eq!(machine.written(), ["-setsocksfirewallproxy Wi-Fi 127.0.0.1 7890"]);

    // Restoring: nothing for fields that are already as they were.
    machine.clear_log();
    restore_using(&machine, dir.path()).unwrap();
    let wifi = machine.written_to("Wi-Fi");
    assert_eq!(wifi.len(), 3 * 2 + 1, "{wifi:#?}");
    assert!(!machine.written().iter().any(|c| c.contains("-setautoproxy")), "the PAC switch never changed");

    // And with no record there is nothing to do: not one command.
    machine.clear_log();
    let nothing = restore_using(&machine, dir.path()).unwrap();
    assert!(!nothing.had_record);
    assert!(machine.log().is_empty());
}

#[test]
fn an_empty_bypass_list_is_restored_as_empty() {
    let machine = Machine::new(vec![usb()]);
    let dir = Scratch::new("empty");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert!(!machine.get("USB 10/100/1000 LAN (2)").bypass.is_empty());
    machine.clear_log();
    restore_using(&machine, dir.path()).unwrap();
    assert!(machine.written().contains(&"-setproxybypassdomains USB 10/100/1000 LAN (2) Empty".to_string()));
    assert_eq!(machine.state(), vec![usb()]);
}

#[test]
fn a_refused_empty_host_leaves_the_proxy_off_and_says_so() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    *machine.reject_empty_host.lock().unwrap() = true;
    let dir = Scratch::new("residue");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();

    let report = restore_using(&machine, dir.path()).unwrap();
    assert_eq!(report.restored, ["Wi-Fi"]);
    assert!(report.failed.is_empty());
    assert_eq!(names(&report.notes), ["Wi-Fi"]);
    assert!(report.notes[0].reason.contains("127.0.0.1:7890"), "{:?}", report.notes);
    let wifi = machine.get("Wi-Fi");
    assert!(!wifi.web.enabled && !wifi.secure.enabled && !wifi.socks.enabled);
    assert_eq!(wifi.bypass, ["*.local", "169.254/16"]);
    assert!(!dir.has_record());
}

// ------------------------------------------------------------ 3.3

#[test]
fn refuses_when_someone_else_holds_the_proxy() {
    let machine = busy_machine();
    let before = machine.state();
    let dir = Scratch::new("held");

    let error = take_over_using(&machine, dir.path(), PORT, false, None).unwrap_err();
    let held = error.downcast_ref::<HeldByOther>().expect("a HeldByOther error");
    let what = |service: &str| -> Vec<&str> {
        held.holders.iter().filter(|h| h.service == service).map(|h| h.what.as_str()).collect()
    };
    assert_eq!(what("Office"), ["HTTP 代理指向 10.0.0.2:3128", "HTTPS 代理指向 10.0.0.2:3128"]);
    assert_eq!(what("Other Local").len(), 3);
    assert!(what("Other Local")[0].contains("127.0.0.1:7897"));
    assert_eq!(what("PacNet"), ["启用了自动代理配置 https://pac.example/proxy.pac"]);
    assert_eq!(what("Corp Live"), ["HTTPS 代理指向 gate.corp.example:8443（带认证）"]);
    assert!(what("Wi-Fi").is_empty());
    let message = error.to_string();
    assert!(message.contains("「Office」") && message.contains("10.0.0.2:3128"), "{message}");
    assert!(!message.contains("token") && !message.contains("key=abc"), "the PAC URL is shown without secrets");

    assert!(machine.written().is_empty(), "a refusal changes nothing");
    assert_eq!(machine.state(), before);
    assert!(!dir.has_record(), "and leaves no record");
}

#[test]
fn force_takes_over_and_later_brings_the_other_settings_back() {
    let machine = busy_machine();
    let before = machine.state();
    let dir = Scratch::new("force");

    let report = take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    assert_eq!(
        report.applied,
        ["Wi-Fi", "USB 10/100/1000 LAN (2)", "以太网 适配器", "Office", "Other Local", "PacNet"]
    );
    // Authentication, live or not, is never taken over.
    assert_eq!(names(&report.skipped), ["Thunderbolt Bridge", "Ferry Tunnel", "Corp (auth)", "Corp Live"]);
    let bypass = bypass_list(None);
    for name in &report.applied {
        assert_points_at_ferry(&machine.get(name), PORT, &bypass);
    }
    assert_eq!(machine.get("Corp Live"), auth_live());
    assert_eq!(machine.get("Corp (auth)"), auth_idle());

    let restored = restore_using(&machine, dir.path()).unwrap();
    assert!(restored.failed.is_empty());
    assert_eq!(machine.state(), before, "the other programs' settings are back, exactly");
    assert!(!dir.has_record());
}

#[test]
fn restore_leaves_alone_what_someone_changed_meanwhile() {
    let machine = quiet_machine();
    let before = machine.state();
    let dir = Scratch::new("changed");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();

    // Another program takes Wi-Fi for itself.
    let theirs = |s: &mut FakeService| {
        s.web = proxy(true, "127.0.0.1", 7897);
        s.secure = proxy(true, "127.0.0.1", 7897);
        s.socks = proxy(true, "127.0.0.1", 7897);
        s.bypass = vec!["their.list".to_string()];
    };
    machine.edit("Wi-Fi", theirs);
    // The user adds an entry to the bypass list of another service.
    machine.edit("USB 10/100/1000 LAN (2)", |s| s.bypass.push("added.by.user".to_string()));
    let usb_bypass = machine.get("USB 10/100/1000 LAN (2)").bypass;
    machine.clear_log();

    let report = restore_using(&machine, dir.path()).unwrap();
    assert!(report.failed.is_empty());
    assert_eq!(names(&report.left_alone), ["Wi-Fi", "USB 10/100/1000 LAN (2)"]);
    assert!(report.left_alone[0].reason.contains("127.0.0.1:7897"), "{:?}", report.left_alone);
    assert!(report.left_alone[1].reason.contains("绕过列表"), "{:?}", report.left_alone);

    // Wi-Fi: not one write, and still the other program's.
    assert!(machine.written_to("Wi-Fi").is_empty());
    let mut expected = plain("Wi-Fi", "en0");
    theirs(&mut expected);
    assert_eq!(machine.get("Wi-Fi"), expected);

    // USB: the proxies still held Ferry's values, so they are put back; the
    // list the user edited stays as the user left it.
    let usb_now = machine.get("USB 10/100/1000 LAN (2)");
    assert_eq!((&usb_now.web, &usb_now.secure, &usb_now.socks), (&usb().web, &usb().secure, &usb().socks));
    assert_eq!(usb_now.bypass, usb_bypass);
    assert!(!machine.written_to("USB 10/100/1000 LAN (2)").iter().any(|c| c.contains("bypass")));

    // The untouched one is exact, and the record is finished with.
    assert_eq!(machine.get("以太网 适配器"), before.iter().find(|s| s.name == "以太网 适配器").cloned().unwrap());
    assert!(!dir.has_record());
}

#[test]
fn a_changed_pac_is_not_switched_back_on() {
    let machine = Machine::new(vec![pac_net()]);
    let dir = Scratch::new("pac");
    take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    assert!(!machine.get("PacNet").pac_on);
    machine.edit("PacNet", |s| s.pac_url = Some("http://elsewhere.example/new.pac".to_string()));

    let report = restore_using(&machine, dir.path()).unwrap();
    assert!(report.left_alone[0].reason.contains("自动代理配置"));
    let now = machine.get("PacNet");
    assert!(!now.pac_on, "a PAC that is no longer the saved one stays off");
    assert_eq!(now.pac_url.as_deref(), Some("http://elsewhere.example/new.pac"));
    assert!(!now.web.enabled && !now.secure.enabled && !now.socks.enabled, "Ferry's own proxies still come off");
}

#[test]
fn a_pac_switch_that_is_on_counts_as_held_even_without_a_url() {
    let bare = FakeService { pac_on: true, ..plain("Bare PAC", "en13") };
    let machine = Machine::new(vec![bare.clone()]);
    let dir = Scratch::new("bare-pac");
    let error = take_over_using(&machine, dir.path(), PORT, false, None).unwrap_err();
    let held = error.downcast_ref::<HeldByOther>().unwrap();
    assert_eq!(held.holders[0].what, "启用了自动代理配置（没有填地址）");
    assert!(machine.written().is_empty());

    take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    assert!(!machine.get("Bare PAC").pac_on);
    restore_using(&machine, dir.path()).unwrap();
    assert_eq!(machine.get("Bare PAC"), bare);
}

// ------------------------------------------------------------ 3.4

/// How many writes a clean takeover of `machine` needs.
fn writes_of_takeover(machine: Machine, force: bool) -> usize {
    let dir = Scratch::new("count");
    take_over_using(&machine, dir.path(), PORT, force, None).unwrap();
    machine.written().len()
}

#[test]
fn a_failure_at_any_step_rolls_everything_back() {
    let total = writes_of_takeover(busy_machine(), true);
    assert!(total > 20);
    for failing in 0..total {
        let machine = busy_machine();
        let before = machine.state();
        let dir = Scratch::new("rollback");
        machine.fail_when(move |n, _| n == failing);

        let error = take_over_using(&machine, dir.path(), PORT, true, None).unwrap_err().to_string();
        assert!(error.contains("接管系统代理失败") && error.contains("恢复原状"), "step {failing}: {error}");
        assert_eq!(machine.state(), before, "step {failing}: everything is back as it was");
        assert!(!dir.has_record(), "step {failing}: no record is left once the rollback is complete");
    }
}

#[test]
fn a_write_that_silently_does_nothing_is_caught_and_rolled_back() {
    for verb in ["-setsocksfirewallproxy", "-setproxybypassdomains", "-setproxyautodiscovery"] {
        let machine = quiet_machine();
        let before = machine.state();
        let dir = Scratch::new("silent");
        *machine.silent.lock().unwrap() = Some(verb.to_string());

        let error = take_over_using(&machine, dir.path(), PORT, false, None).unwrap_err().to_string();
        assert!(error.contains("复查") || error.contains("关不掉"), "{verb}: {error}");
        // The rollback could not use the broken verb either; whatever it
        // could not put back is still on record.
        machine.heal();
        if dir.has_record() {
            restore_using(&machine, dir.path()).unwrap();
        }
        assert_eq!(machine.state(), before, "{verb}");
        assert!(!dir.has_record(), "{verb}");
    }
}

#[test]
fn a_failed_restore_keeps_the_record_and_names_the_service() {
    let machine = quiet_machine();
    let before = machine.state();
    let dir = Scratch::new("keep");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();

    machine.fail_when(|_, args| args[1] == "以太网 适配器");
    let report = restore_using(&machine, dir.path()).unwrap();
    assert_eq!(names(&report.failed), ["以太网 适配器"]);
    assert_eq!(report.restored, ["Wi-Fi", "USB 10/100/1000 LAN (2)"]);
    let error = report.into_result().unwrap_err().to_string();
    assert!(error.contains("「以太网 适配器」") && error.contains("记录已保留"), "{error}");

    // The record now holds exactly the one that is still to do.
    let record = load_record(dir.path()).unwrap().expect("the record is kept");
    assert!(!record.holding);
    assert_eq!(record.services.iter().map(|e| e.service.as_str()).collect::<Vec<_>>(), ["以太网 适配器"]);
    assert_points_at_ferry(&machine.get("以太网 适配器"), PORT, &bypass_list(None));

    machine.heal();
    let second = restore_using(&machine, dir.path()).unwrap();
    assert_eq!(second.restored, ["以太网 适配器"]);
    assert_eq!(machine.state(), before);
    assert!(!dir.has_record());
}

#[test]
fn a_failed_change_of_port_puts_everything_back() {
    let machine = quiet_machine();
    let before = machine.state();
    let dir = Scratch::new("port-fail");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    machine.fail_when(|n, _| n == 4);
    let error = take_over_using(&machine, dir.path(), 7891, false, None).unwrap_err().to_string();
    assert!(error.contains("已经恢复原状"), "{error}");
    assert_eq!(machine.state(), before);
    assert!(!dir.has_record());
}

// ------------------------------------------------------------ 3.5

#[test]
fn recovers_from_the_record_of_a_run_that_died() {
    let machine = busy_machine();
    let before = machine.state();
    let dir = Scratch::new("crash");
    assert_eq!(recover_using(&machine, dir.path()).unwrap(), None, "no record, nothing to recover");
    assert!(machine.log().is_empty());

    take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    // The process dies here. All that is left is the record.
    let report = recover_using(&machine, dir.path()).unwrap().expect("there was a record");
    assert!(report.had_record && report.failed.is_empty());
    assert_eq!(report.restored.len(), 6);
    assert_eq!(machine.state(), before);
    assert!(!dir.has_record());
}

#[test]
fn a_takeover_after_a_death_adopts_the_record_instead_of_losing_the_originals() {
    let machine = busy_machine();
    let before = machine.state();
    let dir = Scratch::new("adopt");
    take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    let saved = load_record(dir.path()).unwrap().unwrap();

    // The process dies and the next one wants the proxy again, without
    // force and without recovering first. The services already point at
    // Ferry, so nothing is written, and the originals on record (other
    // programs' settings among them) are the ones from before the first run.
    machine.clear_log();
    let report = take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert_eq!(report.applied.len(), 6);
    assert_eq!(names(&report.skipped), ["Thunderbolt Bridge", "Ferry Tunnel", "Corp (auth)", "Corp Live"]);
    assert!(machine.written().is_empty());
    assert_eq!(load_record(dir.path()).unwrap().unwrap().services, saved.services);

    restore_using(&machine, dir.path()).unwrap();
    assert_eq!(machine.state(), before);
    assert!(!dir.has_record());
}

#[test]
fn recovers_from_a_death_at_any_point_of_a_takeover() {
    let total = writes_of_takeover(busy_machine(), true);
    for died_at in 0..=total {
        let machine = busy_machine();
        let before = machine.state();
        let dir = Scratch::new("mid-take");
        // From this write on nothing gets through: neither the rest of the
        // takeover nor its rollback.
        machine.fail_when(move |n, _| n >= died_at);
        let result = take_over_using(&machine, dir.path(), PORT, true, None);
        assert_eq!(result.is_ok(), died_at == total, "died at {died_at}");

        machine.heal();
        let report = recover_using(&machine, dir.path()).unwrap();
        if died_at > 0 {
            let report = report.expect("a record was left behind");
            assert!(report.failed.is_empty(), "died at {died_at}: {:?}", report.failed);
        }
        assert_eq!(machine.state(), before, "died at {died_at}");
        assert!(!dir.has_record(), "died at {died_at}");
    }
}

#[test]
fn recovers_from_a_death_at_any_point_of_a_restore() {
    let total = {
        let machine = busy_machine();
        let dir = Scratch::new("count-restore");
        take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
        machine.clear_log();
        restore_using(&machine, dir.path()).unwrap();
        machine.written().len()
    };
    assert!(total > 20);
    for died_at in 0..total {
        let machine = busy_machine();
        let before = machine.state();
        let dir = Scratch::new("mid-restore");
        take_over_using(&machine, dir.path(), PORT, true, None).unwrap();

        machine.fail_when(move |n, _| n >= died_at);
        let report = restore_using(&machine, dir.path()).unwrap();
        assert!(!report.failed.is_empty(), "died at {died_at}");
        assert!(dir.has_record(), "died at {died_at}: an unfinished restore stays on record");

        machine.heal();
        let report = recover_using(&machine, dir.path()).unwrap().expect("a record");
        assert!(report.failed.is_empty(), "died at {died_at}: {:?}", report.failed);
        assert_eq!(machine.state(), before, "died at {died_at}");
        assert!(!dir.has_record(), "died at {died_at}");
    }
}

#[test]
fn a_record_that_cannot_be_read_is_set_aside_not_obeyed() {
    let machine = quiet_machine();
    let dir = Scratch::new("corrupt");
    std::fs::write(dir.path().join(RECORD_FILE), b"{ not json").unwrap();
    assert!(recover_using(&machine, dir.path()).is_err());
    assert!(!dir.has_record());
    assert!(dir.path().join("sysproxy-state.unreadable.json").exists());
    assert!(machine.written().is_empty());

    // A record whose values could not be passed to networksetup safely.
    let mut record = Record { holding: true, ports: vec![PORT], ..Default::default() };
    record.services.push(Entry {
        service: "-setv6off".into(),
        original: ServiceSettings::default(),
        absent: false,
        restoring: false,
    });
    std::fs::write(dir.path().join(RECORD_FILE), serde_json::to_vec(&record).unwrap()).unwrap();
    assert!(load_record(dir.path()).is_err());

    // A takeover does not trip over it either.
    let report = take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert_eq!(report.warnings.len(), 1);
    assert_eq!(report.applied.len(), 3);
}

#[test]
fn settings_left_by_an_earlier_ferry_are_not_restored_as_on() {
    // No record, yet the service already points at Ferry's port: an older
    // version, or a lost record. Its "original" must not be "on".
    let stale = FakeService {
        web: ferry_proxy(PORT),
        secure: ferry_proxy(PORT),
        socks: ferry_proxy(PORT),
        bypass: bypass_list(None),
        ..plain("Wi-Fi", "en0")
    };
    let machine = Machine::new(vec![stale]);
    let dir = Scratch::new("stale");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert!(machine.written().is_empty(), "it is already where it should be");

    restore_using(&machine, dir.path()).unwrap();
    let wifi = machine.get("Wi-Fi");
    assert!(!wifi.web.enabled && !wifi.secure.enabled && !wifi.socks.enabled);
    assert!(!dir.has_record());
}

// ------------------------------------------------------------ clear

#[test]
fn clear_restores_from_the_record_when_there_is_one() {
    let machine = busy_machine();
    let before = machine.state();
    let dir = Scratch::new("clear");
    take_over_using(&machine, dir.path(), PORT, true, None).unwrap();

    let report = clear_using(&machine, Some(dir.path()), PORT).unwrap();
    assert!(report.cleared());
    assert_eq!(report.restore.as_ref().unwrap().restored.len(), 6);
    assert!(report.turned_off.is_empty() && report.warnings.is_empty());
    assert_eq!(machine.state(), before);
    assert!(!dir.has_record());

    let again = clear_using(&machine, Some(dir.path()), PORT).unwrap();
    assert!(!again.cleared());
    assert!(machine.state() == before);
}

#[test]
fn clear_without_a_record_only_switches_off_what_points_at_the_port() {
    let mut half = plain("Half", "en3");
    half.web = ferry_proxy(PORT);
    half.secure = proxy(true, "10.0.0.2", 3128);
    half.socks = proxy(false, "127.0.0.1", PORT);
    let mut ours = plain("Wi-Fi", "en0");
    (ours.web, ours.secure, ours.socks) = (ferry_proxy(PORT), ferry_proxy(PORT), ferry_proxy(PORT));
    let machine = Machine::new(vec![ours, half, office(), other_local(), auth_live(), tunnel()]);
    let before = machine.state();

    let report = clear_using(&machine, None, PORT).unwrap();
    assert!(report.cleared());
    assert_eq!(report.turned_off, ["Wi-Fi", "Half"]);
    assert_eq!(
        machine.written(),
        [
            "-setwebproxystate Wi-Fi off",
            "-setsecurewebproxystate Wi-Fi off",
            "-setsocksfirewallproxystate Wi-Fi off",
            "-setwebproxystate Half off",
        ]
    );
    for name in ["Office", "Other Local", "Corp Live", "Ferry Tunnel"] {
        assert_eq!(machine.get(name), before.iter().find(|s| s.name == name).cloned().unwrap());
    }
    assert!(machine.get("Half").secure.enabled, "somebody else's proxy on the same service stays on");

    machine.clear_log();
    let again = clear_using(&machine, None, PORT).unwrap();
    assert!(!again.cleared());
    assert!(machine.written().is_empty());
}

#[test]
fn a_takeover_parked_by_the_fallback_is_still_restored_exactly() {
    // The desktop app could not read the record (the root service's), so
    // `clear` only switched the proxies off. The record is still there.
    let machine = quiet_machine();
    let before = machine.state();
    let dir = Scratch::new("parked");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();

    let report = clear_using(&machine, None, PORT).unwrap();
    assert_eq!(report.turned_off.len(), 3);
    assert!(dir.has_record());
    assert!(!machine.get("Wi-Fi").web.enabled);
    assert_eq!(machine.get("Wi-Fi").web.server, "127.0.0.1");

    let recovered = recover_using(&machine, dir.path()).unwrap().unwrap();
    assert_eq!(recovered.restored.len(), 3);
    assert_eq!(machine.state(), before);
    assert!(!dir.has_record());
}

// ------------------------------------------------------------ 3.6

#[test]
fn reconcile_takes_over_new_services_and_tolerates_removed_ones() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    let dir = Scratch::new("reconcile");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();

    // Nothing has changed: one listing, nothing else.
    machine.clear_log();
    let quiet = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert!(quiet.holding && quiet.applied.is_empty() && quiet.skipped.is_empty());
    assert_eq!(machine.log(), [["-listallnetworkservices"]]);

    // A USB adapter is plugged in.
    machine.add(usb());
    *machine.record_at.lock().unwrap() = Some(dir.path().join(RECORD_FILE));
    machine.fail_when(|_, _| false);
    let report = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(report.applied, ["USB 10/100/1000 LAN (2)"]);
    assert_points_at_ferry(&machine.get("USB 10/100/1000 LAN (2)"), PORT, &bypass_list(None));
    let seen = machine.record_at_first_write.lock().unwrap().clone().unwrap().unwrap();
    assert!(seen.contains("USB 10/100/1000 LAN (2)"), "its original was on record before it was changed");

    // It is unplugged again: no error, and its original stays on record.
    let carried = machine.unplug("USB 10/100/1000 LAN (2)");
    machine.clear_log();
    let report = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert!(report.holding && report.applied.is_empty() && report.skipped.is_empty());
    assert!(machine.written().is_empty());
    let record = load_record(dir.path()).unwrap().unwrap();
    assert!(record.entry("USB 10/100/1000 LAN (2)").unwrap().absent);
    assert_eq!(record.entry("USB 10/100/1000 LAN (2)").unwrap().original.web.server, "10.0.0.9");

    // It comes back still carrying Ferry's values: nothing to write, and the
    // saved original is still the real one.
    machine.add(carried);
    machine.clear_log();
    let report = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(report.applied, ["USB 10/100/1000 LAN (2)"]);
    assert!(machine.written().is_empty());

    restore_using(&machine, dir.path()).unwrap();
    assert_eq!(machine.state(), vec![plain("Wi-Fi", "en0"), usb()]);
    assert!(!dir.has_record());
}

#[test]
fn a_service_that_is_gone_at_restore_time_is_restored_when_it_returns() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0"), usb()]);
    let dir = Scratch::new("pending");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    let carried = machine.unplug("USB 10/100/1000 LAN (2)");

    let report = restore_using(&machine, dir.path()).unwrap();
    assert_eq!(report.restored, ["Wi-Fi"]);
    assert_eq!(report.pending, ["USB 10/100/1000 LAN (2)"]);
    assert!(report.failed.is_empty(), "a missing service is not a failure");
    assert!(report.clone().into_result().is_ok());
    let record = load_record(dir.path()).unwrap().expect("kept for the service that is away");
    assert!(!record.holding);
    assert_eq!(record.services.len(), 1);
    // Not holding: a periodic check does nothing.
    assert!(!reconcile_using(&machine, dir.path(), PORT).unwrap().holding);

    machine.add(carried);
    let report = recover_using(&machine, dir.path()).unwrap().unwrap();
    assert_eq!(report.restored, ["USB 10/100/1000 LAN (2)"]);
    assert_eq!(machine.state(), vec![plain("Wi-Fi", "en0"), usb()]);
    assert!(!dir.has_record());
}

#[test]
fn reconcile_handles_disabled_held_authenticated_and_tunnel_services() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0"), disabled_bridge()]);
    let dir = Scratch::new("reconcile-kinds");
    let first = take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert_eq!(names(&first.skipped), ["Thunderbolt Bridge"]);
    assert!(machine.written_to("Thunderbolt Bridge").is_empty());

    // Still disabled: left alone, not even read.
    machine.clear_log();
    reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(machine.log().len(), 1);

    // New arrivals: one held by another program, one with authentication,
    // one tunnel. None of them is touched; none is an error.
    machine.add(office());
    machine.add(auth_idle());
    machine.add(tunnel());
    machine.clear_log();
    let report = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert!(report.applied.is_empty());
    assert_eq!(names(&report.skipped), ["Ferry Tunnel", "Office", "Corp (auth)"]);
    assert!(report.skipped[1].reason.contains("10.0.0.2:3128"), "{:?}", report.skipped);
    assert!(machine.written().is_empty());
    assert_eq!(machine.get("Office"), office());
    let record = load_record(dir.path()).unwrap().unwrap();
    assert!(record.entry("Office").is_none() && record.entry("Corp (auth)").is_none());

    // The disabled one is enabled: now it is taken over.
    machine.edit("Thunderbolt Bridge", |s| s.disabled = false);
    let report = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(report.applied, ["Thunderbolt Bridge"]);
    assert_points_at_ferry(&machine.get("Thunderbolt Bridge"), PORT, &bypass_list(None));

    // And disabled again while Ferry holds it: kept on record, and still
    // restored at the end, so it does not come back pointing at Ferry.
    machine.edit("Thunderbolt Bridge", |s| s.disabled = true);
    reconcile_using(&machine, dir.path(), PORT).unwrap();
    restore_using(&machine, dir.path()).unwrap();
    assert_eq!(machine.get("Thunderbolt Bridge"), disabled_bridge());
    assert_eq!(machine.get("Wi-Fi"), plain("Wi-Fi", "en0"));
    assert!(!dir.has_record());
}

#[test]
fn reconcile_rolls_back_only_the_service_that_failed() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    let dir = Scratch::new("reconcile-fail");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    machine.add(usb());
    machine.fail_when(|n, _| n == 2);

    let report = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert!(report.holding && report.applied.is_empty());
    assert_eq!(names(&report.skipped), ["USB 10/100/1000 LAN (2)"]);
    assert_eq!(machine.get("USB 10/100/1000 LAN (2)"), usb(), "back as it was");
    assert_points_at_ferry(&machine.get("Wi-Fi"), PORT, &bypass_list(None));
    assert!(load_record(dir.path()).unwrap().unwrap().entry("USB 10/100/1000 LAN (2)").is_none());

    // The next round succeeds.
    machine.heal();
    assert_eq!(reconcile_using(&machine, dir.path(), PORT).unwrap().applied, ["USB 10/100/1000 LAN (2)"]);
}

#[test]
fn reconcile_without_a_takeover_does_nothing() {
    let machine = quiet_machine();
    let dir = Scratch::new("reconcile-none");
    let report = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert!(!report.holding && report.applied.is_empty());
    assert!(machine.log().is_empty());
}

#[test]
fn a_new_port_keeps_the_saved_originals() {
    let machine = quiet_machine();
    let before = machine.state();
    let dir = Scratch::new("port");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    let saved = load_record(dir.path()).unwrap().unwrap().services;

    machine.clear_log();
    take_over_using(&machine, dir.path(), 7891, false, None).unwrap();
    assert_eq!(machine.written().len(), 9, "three proxies on each of three services");
    assert_points_at_ferry(&machine.get("Wi-Fi"), 7891, &bypass_list(None));
    let record = load_record(dir.path()).unwrap().unwrap();
    assert_eq!(record.services, saved);
    assert_eq!(record.ports, [7891]);

    restore_using(&machine, dir.path()).unwrap();
    assert_eq!(machine.state(), before);
}

#[test]
fn while_holding_a_service_someone_else_took_is_passed_over() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    let dir = Scratch::new("holding-held");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    // Another program's service appears; the periodic check leaves it alone.
    machine.add(office());
    assert_eq!(names(&reconcile_using(&machine, dir.path(), PORT).unwrap().skipped), ["Office"]);

    // Changing the port is not stopped by it, and does not touch it.
    let report = take_over_using(&machine, dir.path(), 7891, false, None).unwrap();
    assert_eq!(report.applied, ["Wi-Fi"]);
    assert_eq!(names(&report.skipped), ["Office"]);
    assert!(report.skipped[0].reason.contains("10.0.0.2:3128"));
    assert_eq!(machine.get("Office"), office());
    assert_points_at_ferry(&machine.get("Wi-Fi"), 7891, &bypass_list(None));

    restore_using(&machine, dir.path()).unwrap();
    assert_eq!(machine.state(), vec![plain("Wi-Fi", "en0"), office()]);
}

#[test]
fn reconcile_reports_a_passed_over_service_once_and_takes_it_when_freed() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    let dir = Scratch::new("passed-over");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    // A new service held by another program appears while Ferry holds.
    let mut other = office();
    other.name = "Office 2".into();
    machine.add(other);

    let first = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(names(&first.skipped), ["Office 2"]);
    for _ in 0..3 {
        let again = reconcile_using(&machine, dir.path(), PORT).unwrap();
        assert!(again.skipped.is_empty() && again.applied.is_empty(), "reported once: {again:?}");
    }
    // It points somewhere else now: that is news.
    machine.edit("Office 2", |s| s.web = proxy(true, "10.0.0.3", 3128));
    let moved = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(names(&moved.skipped), ["Office 2"]);
    assert!(moved.skipped[0].reason.contains("10.0.0.3:3128"));
    assert_eq!(machine.get("Office 2").web, proxy(true, "10.0.0.3", 3128), "still not touched");

    // The other program lets go: the next round takes it over, originals first.
    machine.edit("Office 2", |s| {
        s.web.enabled = false;
        s.secure.enabled = false;
    });
    let freed = machine.get("Office 2");
    let taken = reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(taken.applied, ["Office 2"]);
    assert!(taken.skipped.is_empty());
    restore_using(&machine, dir.path()).unwrap();
    assert_eq!(machine.get("Office 2"), freed);
    assert_eq!(machine.get("Wi-Fi"), plain("Wi-Fi", "en0"));
    assert!(!dir.has_record());
}

#[test]
fn a_takeover_over_a_dead_runs_record_gives_way_to_whoever_holds_the_proxy_now() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0"), usb()]);
    let dir = Scratch::new("superseded");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    // Ferry dies; another program takes every service for itself.
    for name in ["Wi-Fi", "USB 10/100/1000 LAN (2)"] {
        machine.edit(name, |s| {
            s.web = proxy(true, "127.0.0.1", 7897);
            s.secure = proxy(true, "127.0.0.1", 7897);
            s.socks = proxy(true, "127.0.0.1", 7897);
            s.bypass = vec!["their.list".to_string()];
        });
    }
    let theirs = machine.state();
    machine.clear_log();

    // The next start asks for the proxy again, without force.
    let error = take_over_using(&machine, dir.path(), PORT, false, None).unwrap_err();
    assert_eq!(error.downcast_ref::<HeldByOther>().unwrap().holders.len(), 6);
    assert!(machine.written().is_empty());
    assert_eq!(machine.state(), theirs);
    assert!(!dir.has_record(), "the old record is settled, not left saying Ferry holds the proxy");
}

#[test]
fn a_field_changed_by_hand_while_holding_becomes_the_new_original() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    let dir = Scratch::new("merge");
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    machine.edit("Wi-Fi", |s| s.bypass = vec!["mine.example".to_string()]);

    // Taking over again writes Ferry's list back, but remembers the user's.
    take_over_using(&machine, dir.path(), PORT, false, None).unwrap();
    assert_eq!(machine.get("Wi-Fi").bypass, bypass_list(None));
    restore_using(&machine, dir.path()).unwrap();
    let mut expected = plain("Wi-Fi", "en0");
    expected.bypass = vec!["mine.example".to_string()];
    assert_eq!(machine.get("Wi-Fi"), expected);
}

// ------------------------------------------------------------ 3.7

#[test]
fn the_bypass_list_always_covers_loopback_and_the_tunnel() {
    let must = ["127.0.0.1", "127.0.0.0/8", "localhost", "::1", "198.18.0.0/15"];
    for range in [None, Some("198.18.0.1/16"), Some("100.64.0.1/10"), Some("garbage"), Some("")] {
        let list = bypass_list(range);
        for entry in must {
            assert!(list.iter().any(|e| e == entry), "{range:?} lacks {entry}");
        }
    }
    // The default fake-address range lies inside the default entry.
    assert_eq!(bypass_list(Some("198.18.0.1/16")), bypass_list(None));
    // A range elsewhere is added, as a network address.
    assert_eq!(bypass_list(Some("100.64.0.1/10")).last().unwrap(), "100.64.0.0/10");
    assert_eq!(bypass_list(Some("fd00:1234::1/64")).last().unwrap(), "fd00:1234::/64");

    // And it is what actually lands on the services, by either entry point.
    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    let dir = Scratch::new("bypass");
    take_over_using(&machine, dir.path(), PORT, false, Some("100.64.0.1/10")).unwrap();
    let written = machine.get("Wi-Fi").bypass;
    for entry in must.iter().chain(&["100.64.0.0/10"]) {
        assert!(written.iter().any(|e| e == entry), "missing {entry}");
    }
    // A service that appears later gets the same list.
    machine.add(plain("Later", "en4"));
    reconcile_using(&machine, dir.path(), PORT).unwrap();
    assert_eq!(machine.get("Later").bypass, written);
    restore_using(&machine, dir.path()).unwrap();

    let machine = Machine::new(vec![plain("Wi-Fi", "en0")]);
    legacy_enable(&machine, PORT).unwrap();
    for entry in must {
        assert!(machine.get("Wi-Fi").bypass.iter().any(|e| e == entry));
    }
}

#[test]
fn the_tunnel_itself_never_gets_a_proxy() {
    let machine = Machine::new(vec![tunnel(), plain("Wi-Fi", "en0")]);
    let dir = Scratch::new("tunnel");
    let report = take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    assert_eq!(report.applied, ["Wi-Fi"]);
    reconcile_using(&machine, dir.path(), PORT).unwrap();
    legacy_enable(&machine, PORT).unwrap();
    legacy_disable(&machine).unwrap();
    clear_using(&machine, Some(dir.path()), PORT).unwrap();
    assert!(machine.written_to("Ferry Tunnel").is_empty());
    assert_eq!(machine.get("Ferry Tunnel"), tunnel());

    // Only the tunnel is up: there is nothing to take over.
    let machine = Machine::new(vec![tunnel()]);
    assert!(take_over_using(&machine, dir.path(), PORT, false, None).is_err());
    assert!(machine.written().is_empty());
}

// ------------------------------------------------------------ credentials, verbs

/// Runs everything the module can do against a machine with other
/// programs' settings and authenticated proxies on it.
fn everything(machine: &Machine, dir: &Path) {
    let _ = take_over_using(machine, dir, PORT, false, None);
    take_over_using(machine, dir, PORT, true, Some("100.64.0.1/10")).unwrap();
    status_using(machine, dir, PORT);
    machine.add(plain("Later", "en4"));
    reconcile_using(machine, dir, PORT).unwrap();
    take_over_using(machine, dir, 7891, true, None).unwrap();
    restore_using(machine, dir).unwrap();
    take_over_using(machine, dir, PORT, true, None).unwrap();
    recover_using(machine, dir).unwrap();
    take_over_using(machine, dir, PORT, true, None).unwrap();
    clear_using(machine, Some(dir), PORT).unwrap();
    clear_using(machine, None, PORT).unwrap();
}

#[test]
fn credentials_are_never_read_written_or_lost() {
    let machine = busy_machine();
    let dir = Scratch::new("secrets");
    *machine.record_at.lock().unwrap() = Some(dir.path().join(RECORD_FILE));
    let secrets = ["alice", "s3cret-pass", "bob", "hunter2-pass"];

    take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    let record = dir.record_text();
    for secret in secrets {
        assert!(!record.contains(secret), "the record holds {secret}");
    }
    restore_using(&machine, dir.path()).unwrap();
    everything(&machine, dir.path());

    // The services with authentication are exactly as they were, user name
    // and password included, and were never written to.
    assert_eq!(machine.get("Corp (auth)"), auth_idle());
    assert_eq!(machine.get("Corp Live"), auth_live());
    assert!(machine.written_to("Corp (auth)").is_empty() && machine.written_to("Corp Live").is_empty());
    for command in machine.log() {
        for secret in secrets {
            assert!(!command.iter().any(|a| a.contains(secret)), "{command:?}");
        }
        // The model also panics on this; here for every command at once.
        if matches!(command[0].as_str(), "-setwebproxy" | "-setsecurewebproxy" | "-setsocksfirewallproxy") {
            assert_eq!(command.len(), 4, "{command:?}");
        }
    }
}

#[test]
fn only_these_networksetup_verbs_can_ever_be_emitted() {
    let reads = [
        "-listallnetworkservices",
        "-listnetworkserviceorder",
        "-getwebproxy",
        "-getsecurewebproxy",
        "-getsocksfirewallproxy",
        "-getproxybypassdomains",
        "-getautoproxyurl",
        "-getproxyautodiscovery",
    ];
    let writes = [
        "-setwebproxy",
        "-setsecurewebproxy",
        "-setsocksfirewallproxy",
        "-setwebproxystate",
        "-setsecurewebproxystate",
        "-setsocksfirewallproxystate",
        "-setproxybypassdomains",
        "-setautoproxystate",
        "-setproxyautodiscovery",
    ];
    // Every command is built from `Verb`; this is the whole of it. Notably
    // absent: -setautoproxyurl (the PAC URL is never written) and anything
    // outside the proxy settings.
    let mut all: Vec<&str> = Verb::ALL.iter().map(|v| v.flag()).collect();
    all.sort_unstable();
    let mut expected: Vec<&str> = reads.iter().chain(&writes).copied().collect();
    expected.sort_unstable();
    assert_eq!(all, expected);

    // And what really goes out, across everything the module does, stays
    // inside it (the model panics on any other program or verb as well).
    let machine = busy_machine();
    let dir = Scratch::new("verbs");
    everything(&machine, dir.path());
    legacy_enable(&machine, PORT).unwrap();
    legacy_disable(&machine).unwrap();
    let mut used: Vec<String> = machine.log().into_iter().map(|c| c[0].clone()).collect();
    used.sort();
    used.dedup();
    for verb in &used {
        assert!(expected.contains(&verb.as_str()), "{verb}");
    }
    assert_eq!(used.len(), expected.len(), "the scenario exercises every verb: {used:?}");
}

// ------------------------------------------------------------ status, old calls

#[test]
fn status_reports_what_the_system_really_does() {
    let machine = busy_machine();
    let dir = Scratch::new("status");
    let state = |status: &SysProxyStatus, name: &str| {
        status.services.iter().find(|s| s.service == name).map(|s| s.state).unwrap()
    };

    let before = status_using(&machine, dir.path(), PORT);
    assert!(!before.record && !before.holding && !before.effective);
    assert_eq!(state(&before, "Wi-Fi"), ServiceState::Off);
    assert_eq!(state(&before, "Office"), ServiceState::Other);
    assert_eq!(state(&before, "Other Local"), ServiceState::Other);
    assert_eq!(state(&before, "PacNet"), ServiceState::Other);
    assert_eq!(state(&before, "Thunderbolt Bridge"), ServiceState::Disabled);
    assert_eq!(state(&before, "Ferry Tunnel"), ServiceState::Tunnel);
    let office = before.services.iter().find(|s| s.service == "Office").unwrap();
    assert!(office.detail.contains("10.0.0.2:3128") && !office.recorded);

    take_over_using(&machine, dir.path(), PORT, true, None).unwrap();
    let held = status_using(&machine, dir.path(), PORT);
    assert!(held.record && held.holding && held.effective);
    assert_eq!(state(&held, "Wi-Fi"), ServiceState::Ours);
    assert_eq!(state(&held, "Office"), ServiceState::Ours);
    assert_eq!(state(&held, "Corp Live"), ServiceState::Other, "skipped, and reported as it is");
    assert!(held.services.iter().find(|s| s.service == "Office").unwrap().recorded);

    // The switch says "on", the system says otherwise: status shows the system.
    machine.edit("Wi-Fi", |s| s.socks.enabled = false);
    machine.edit("Office", |s| s.web = proxy(true, "10.0.0.2", 3128));
    let drifted = status_using(&machine, dir.path(), PORT);
    assert_eq!(state(&drifted, "Wi-Fi"), ServiceState::Partial);
    assert_eq!(state(&drifted, "Office"), ServiceState::Partial);
    assert!(drifted.holding);

    machine.unplug("以太网 适配器");
    assert_eq!(status_using(&machine, dir.path(), PORT).pending, ["以太网 适配器"]);
    // Reading the status never writes.
    machine.clear_log();
    status_using(&machine, dir.path(), PORT);
    assert!(machine.written().is_empty());
}

#[test]
fn the_old_calls_still_do_what_they_did() {
    let machine = Machine::new(vec![plain("Wi-Fi", "en0"), disabled_bridge(), plain("USB", "en7")]);
    legacy_enable(&machine, PORT).unwrap();
    assert_points_at_ferry(&machine.get("Wi-Fi"), PORT, &bypass_list(None));
    assert_points_at_ferry(&machine.get("USB"), PORT, &bypass_list(None));
    assert_eq!(machine.get("Thunderbolt Bridge"), disabled_bridge());

    machine.clear_log();
    legacy_disable(&machine).unwrap();
    assert_eq!(machine.written().len(), 6);
    assert!(!machine.get("Wi-Fi").web.enabled && !machine.get("USB").socks.enabled);

    // One service failing is tolerated; all failing is an error.
    machine.fail_when(|_, args| args[1] == "USB");
    legacy_enable(&machine, PORT).unwrap();
    machine.fail_when(|_, _| true);
    assert!(legacy_enable(&machine, PORT).is_err());
    assert!(legacy_enable(&Machine::new(vec![disabled_bridge()]), PORT).is_err());
}
