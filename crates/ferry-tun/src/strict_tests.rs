//! Tests of strict mode. pf is played by [`FakePf`], which keeps an anchor,
//! its table, the enable references and whether pf is on, the way the real
//! one does as far as Ferry can tell; nothing here needs root or touches the
//! live pf. The only real pfctl that runs is `pfctl -n` (a dry run, which
//! loads nothing), in [`pfctl_accepts_the_generated_text`].

use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::sys::tests::temp_dir;

const BOOT: &str = "11111111-2222-3333-4444-555555555555";
const STOCK_MAIN: &str = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
const UP: u32 = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
const P2P: u32 = UP | libc::IFF_POINTOPOINT as u32;
const LOOPBACK: u32 = UP | libc::IFF_LOOPBACK as u32;
const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// en0's address in [`lan`]; en7's in [`multi`].
const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const ROUTE: &str = "route-to (utun7 198.18.0.1)";
const DRY_RUN: &str = "pfctl -n -vv -a com.apple/250.Ferry -o none -f <file>";
const LOAD: &str = "pfctl -a com.apple/250.Ferry -o none -f <file>";
const FLUSH: &str = "pfctl -a com.apple/250.Ferry -F all";
const LIST: &str = "pfctl -a com.apple/250.Ferry -sr";
const SHOW_TABLE: &str = "pfctl -a com.apple/250.Ferry -t ferry_local -T show";

// ---------------------------------------------------------------------------
// The stand-in for pf
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PfState {
    main: String,
    /// pf was switched on by somebody else, without a reference of ours.
    on_by_others: bool,
    tokens: Vec<String>,
    /// The anchor's rules, as `pfctl -a <anchor> -sr` lists them.
    rules: Vec<String>,
    /// The anchor's table, if it has one.
    table: Option<Vec<String>>,
    /// The next load succeeds but nothing arrives in the anchor.
    swallow_next_load: bool,
}

struct FakePf {
    log: Mutex<Vec<String>>,
    state: Mutex<PfState>,
    next_token: AtomicU64,
    /// Commands starting with one of these fail, the way given.
    failing: Mutex<Vec<(String, Failure)>>,
    /// If set, the record in this directory as it was when each command
    /// ran: what a crash at that moment would leave.
    watch: Mutex<Option<(PathBuf, Vec<(String, Option<StrictState>)>)>>,
}

/// How a command fails.
#[derive(Clone, Copy, Debug)]
enum Failure {
    /// Some error of pfctl's.
    Simulated,
    /// Not allowed: not root, or pf refuses (`/dev/pf: Permission denied`).
    Denied,
    /// The runner gave up waiting (the real one has no timeout; a runner
    /// that had one would report it like this).
    TimedOut,
    /// pfctl could not be run at all.
    NotRun,
    /// pfctl does not know the reference (as after somebody's `pfctl -d`).
    UnknownToken,
}

impl FakePf {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            log: Mutex::new(Vec::new()),
            state: Mutex::new(PfState { main: STOCK_MAIN.to_string(), ..PfState::default() }),
            next_token: AtomicU64::new(15307889221735170211),
            failing: Mutex::new(Vec::new()),
            watch: Mutex::new(None),
        })
    }
    fn fail(&self, prefix: &str) {
        self.fail_as(prefix, Failure::Simulated);
    }
    fn fail_as(&self, prefix: &str, how: Failure) {
        self.failing.lock().unwrap().push((prefix.to_string(), how));
    }
    fn watch(&self, dir: &Path) {
        *self.watch.lock().unwrap() = Some((dir.to_path_buf(), Vec::new()));
    }
    fn watched(&self) -> Vec<(String, Option<StrictState>)> {
        self.watch.lock().unwrap().take().map(|(_, seen)| seen).unwrap_or_default()
    }
    /// pf was switched on by somebody else as well.
    fn enable_by_somebody(&self) {
        self.state.lock().unwrap().on_by_others = true;
    }
    fn mend(&self) {
        self.failing.lock().unwrap().clear();
    }
    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
    fn rules(&self) -> Vec<String> {
        self.state.lock().unwrap().rules.clone()
    }
    fn table(&self) -> Option<Vec<String>> {
        self.state.lock().unwrap().table.clone()
    }
    fn tokens(&self) -> Vec<String> {
        self.state.lock().unwrap().tokens.clone()
    }
    fn enabled(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.on_by_others || !state.tokens.is_empty()
    }
    /// Somebody runs `pfctl -d`: pf goes off and every reference with it.
    fn disable_by_somebody(&self) {
        let mut state = self.state.lock().unwrap();
        state.on_by_others = false;
        state.tokens.clear();
    }
    /// Somebody runs `pfctl -a <our anchor> -F all`.
    fn flush_by_somebody(&self) {
        let mut state = self.state.lock().unwrap();
        state.rules.clear();
        state.table = None;
    }

    /// The rules and the table definition in a rule file.
    fn read_file(file: &str) -> io::Result<(Vec<String>, Option<Vec<String>>)> {
        use std::os::unix::fs::PermissionsExt;
        // Only ever a private temporary file of Ferry's, never under /etc.
        assert!(Path::new(file).starts_with(std::env::temp_dir()), "{file}");
        let meta = std::fs::symlink_metadata(file)?;
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(file)?;
        let (mut rules, mut table) = (Vec::new(), None);
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            if let Some(rest) = line.strip_prefix(&format!("table <{TABLE}> const {{")) {
                let entries = rest.trim_end_matches('}').split(',').map(|e| e.trim().to_string());
                table = Some(entries.filter(|e| !e.is_empty()).collect());
            } else if line.starts_with("pass out quick on ") && line.ends_with(" keep state") {
                rules.push(line.to_string());
            } else {
                return Err(io::Error::other(format!("pfctl: syntax error in: {line}")));
            }
        }
        Ok((rules, table))
    }

    /// Returns (standard output, standard error).
    fn exec(&self, program: &str, args: &[&str]) -> io::Result<(String, String)> {
        assert_eq!(program, PFCTL);
        // The rule file's name is different every time.
        let shown: Vec<&str> = args.iter().map(|a| if a.contains("strict-rules") { "<file>" } else { *a }).collect();
        let line = format!("pfctl {}", shown.join(" "));
        self.log.lock().unwrap().push(line.clone());
        if let Some((dir, seen)) = &mut *self.watch.lock().unwrap() {
            let record = std::fs::read(dir.join(STRICT_FILE)).ok().map(|b| serde_json::from_slice(&b).unwrap());
            seen.push((line.clone(), record));
        }
        let failing = self.failing.lock().unwrap().iter().find(|(p, _)| line.starts_with(p.as_str())).map(|(_, how)| *how);
        if let Some(how) = failing {
            // As `SystemRunner` words a command that exits with an error.
            let failed = |detail: &str| io::Error::other(format!("{PFCTL} {} failed: {detail}", args.join(" ")));
            return Err(match how {
                Failure::Simulated => io::Error::other(format!("{line} failed: simulated")),
                Failure::Denied => failed("pfctl: /dev/pf: Permission denied"),
                Failure::TimedOut => io::Error::new(io::ErrorKind::TimedOut, format!("{line} timed out")),
                Failure::NotRun => io::Error::new(io::ErrorKind::NotFound, "No such file or directory (os error 2)"),
                Failure::UnknownToken => failed("pfctl: DIOCSTOPREF: Invalid argument"),
            });
        }
        let warning = "pfctl: Use of -f option, could result in flushing of rules\n".to_string();
        let mut state = self.state.lock().unwrap();
        Ok(match args {
            ["-sr"] => (state.main.clone(), String::new()),
            ["-s", "info"] => {
                let on = state.on_by_others || !state.tokens.is_empty();
                let status = if on { "Enabled for 0 days 00:12:34" } else { "Disabled" };
                (
                    format!("Status: {status}              Debug: Urgent\n\nState Table        Total\n"),
                    "No ALTQ support in kernel\nALTQ related functions disabled\n".to_string(),
                )
            }
            ["-a", ANCHOR, "-sr"] => {
                // pf does not know an anchor that holds nothing.
                if state.rules.is_empty() && state.table.is_none() {
                    return Err(io::Error::other("pfctl: DIOCGETRULES: Invalid argument"));
                }
                (state.rules.iter().map(|r| format!("{r}\n")).collect(), String::new())
            }
            ["-n", "-vv", "-a", ANCHOR, "-o", "none", "-f", file] => {
                // As the real dry run prints it: the table, then each rule
                // numbered, with the table's size in the reference and a
                // bracketed line after it.
                let (rules, table) = Self::read_file(file)?;
                let mut out = String::new();
                if let Some(table) = &table {
                    out.push_str(&format!("table <{TABLE}> const {{ {} }}\n", table.join(" ")));
                }
                for (n, rule) in rules.iter().enumerate() {
                    let counted = rule.replace(&format!("<{TABLE}>"), &format!("<{TABLE}:0>"));
                    out.push_str(&format!("@{n} {counted}\n  [ Owner : nil          Priority : 0     ]\n"));
                }
                (out, warning)
            }
            ["-a", ANCHOR, "-o", "none", "-f", file] => {
                let (rules, table) = Self::read_file(file)?;
                if !std::mem::take(&mut state.swallow_next_load) {
                    (state.rules, state.table) = (rules, table);
                }
                (String::new(), warning)
            }
            ["-a", ANCHOR, "-F", "all"] => {
                state.rules.clear();
                state.table = None;
                (String::new(), "rules cleared\nnat cleared\n0 tables deleted.\n".to_string())
            }
            ["-a", ANCHOR, "-t", TABLE, "-T", "show"] => match &state.table {
                Some(table) => (table.iter().map(|e| format!("   {e}\n")).collect(), String::new()),
                None => return Err(io::Error::other("pfctl: Table does not exist.")),
            },
            ["-E"] => {
                let token = self.next_token.fetch_add(1, Ordering::Relaxed).to_string();
                state.tokens.push(token.clone());
                (String::new(), format!("No ALTQ support in kernel\npf enabled\nToken : {token}\n"))
            }
            ["-X", token] => {
                let Some(at) = state.tokens.iter().position(|t| t == token) else {
                    return Err(io::Error::other("pfctl: DIOCSTOPREF: Invalid argument"));
                };
                state.tokens.remove(at);
                (String::new(), String::new())
            }
            // "killed N states" goes to standard error.
            ["-k", source, "-k", destination] => {
                source.parse::<Ipv4Addr>().expect("-k is given an IPv4 address");
                destination.parse::<Ipv4Addr>().expect("-k is given an IPv4 address");
                (String::new(), "killed 1 states from 1 sources and 0 destinations\n".to_string())
            }
            other => panic!("unexpected pfctl arguments: {other:?}"),
        })
    }
}

impl CommandRunner for FakePf {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
        self.exec(program, args).map(|(stdout, _)| stdout)
    }
    fn run_with_stderr(&self, program: &str, args: &[&str]) -> io::Result<String> {
        self.exec(program, args).map(|(stdout, stderr)| stdout + &stderr)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn ifaddr(name: &str, flags: u32, addr: [u8; 4], mask: [u8; 4]) -> IfAddr {
    IfAddr { name: name.to_string(), flags, addr: Ipv4Addr::from(addr), mask: Ipv4Addr::from(mask) }
}

fn net(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Net4 {
    Net4::new(Ipv4Addr::new(a, b, c, d), prefix)
}

/// A machine on one public Wi-Fi network.
fn lan() -> Vec<IfAddr> {
    vec![
        ifaddr("lo0", LOOPBACK, [127, 0, 0, 1], [255, 0, 0, 0]),
        ifaddr("en0", UP, PUBLIC.octets(), [255, 255, 255, 0]),
        ifaddr("utun7", P2P, [198, 18, 0, 1], [255, 255, 0, 0]),
    ]
}

/// A machine with Wi-Fi, a wired link with a public address, a bridge, our
/// tunnel and other people's.
fn multi() -> Vec<IfAddr> {
    vec![
        ifaddr("lo0", LOOPBACK, [127, 0, 0, 1], [255, 0, 0, 0]),
        ifaddr("en0", UP, [192, 168, 1, 20], [255, 255, 255, 0]),
        ifaddr("en7", UP, PUBLIC.octets(), [255, 255, 255, 0]),
        ifaddr("bridge100", UP, [192, 168, 64, 1], [255, 255, 255, 0]),
        // Ferry's own device.
        ifaddr("utun7", P2P, [198, 18, 0, 1], [255, 255, 0, 0]),
        // Tailscale, a PPP link.
        ifaddr("utun4", P2P, [100, 101, 102, 103], [255, 255, 255, 255]),
        ifaddr("ppp0", P2P, [198, 51, 100, 9], [255, 255, 255, 255]),
        // Down.
        ifaddr("en9", 0, [192, 168, 9, 2], [255, 255, 255, 0]),
    ]
}

fn udp(ip: Ipv4Addr, port: u16) -> SteerSocket {
    SteerSocket { proto: SteerProto::Udp, local: SocketAddrV4::new(ip, port) }
}

fn tcp(ip: Ipv4Addr, port: u16) -> SteerSocket {
    SteerSocket { proto: SteerProto::Tcp, local: SocketAddrV4::new(ip, port) }
}

fn target(tcp: bool, udp: bool, networks: &[([u8; 4], u8)], ports: &[(u16, u16)]) -> SteerTarget {
    SteerTarget {
        tcp,
        udp,
        networks: networks.iter().map(|(a, p)| (Ipv4Addr::from(*a), *p)).collect(),
        ports: ports.to_vec(),
    }
}

fn sockets(list: &[SteerSocket]) -> StrictScope {
    StrictScope { sockets: list.to_vec(), targets: Vec::new() }
}

/// The scope used by most tests: one UDP socket of a WebRTC call on en0.
fn call() -> StrictScope {
    sockets(&[udp(PUBLIC, 49980)])
}

fn strict_with(pf: &Arc<FakePf>, dir: &Path, addrs: impl Fn() -> Vec<IfAddr> + Send + Sync + 'static) -> Strict {
    Strict::with(pf.clone(), dir, "utun7", GATEWAY, BOOT.to_string(), Box::new(addrs))
}

fn strict_on(pf: &Arc<FakePf>, dir: &Path) -> Strict {
    strict_with(pf, dir, lan)
}

fn saved(dir: &Path) -> StrictState {
    serde_json::from_slice(&std::fs::read(dir.join(STRICT_FILE)).unwrap()).unwrap()
}

/// The lines of `text` that are not comments.
fn rule_lines(text: &str) -> Vec<&str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
}

/// What a whole load does: dry run, load, enable (the first time), check.
fn load_log(enable: bool, table: bool) -> Vec<String> {
    let mut log = vec![DRY_RUN.to_string(), LOAD.to_string()];
    if enable {
        log.push("pfctl -E".to_string());
    }
    log.extend(["pfctl -s info", LIST, "pfctl -sr"].map(String::from));
    if table {
        log.push(SHOW_TABLE.to_string());
    }
    log
}

// ---------------------------------------------------------------------------
// Rule text
// ---------------------------------------------------------------------------

#[test]
fn socket_rules_name_one_socket_on_the_interface_that_owns_it() {
    let scope = sockets(&[udp(PUBLIC, 49980), tcp(PUBLIC, 49981)]);
    let plan = plan("utun7", GATEWAY, &lan(), &scope);
    let table = "table <ferry_local> const { 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, \
                 203.0.113.0/24, 224.0.0.0/4, 255.255.255.255 }";
    let rules = [
        "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto tcp from 203.0.113.7 port = 49981 \
         to ! <ferry_local> flags S/SA keep state",
        "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from 203.0.113.7 port = 49980 \
         to ! <ferry_local> keep state",
    ];
    assert_eq!(rule_lines(&plan.text), [&[table][..], &rules[..]].concat());
    assert_eq!(plan.rules, rules);
    assert_eq!(plan.sockets, vec![tcp(PUBLIC, 49981), udp(PUBLIC, 49980)]);
    assert!(plan.targets.is_empty() && plan.skipped.is_empty());
    // The comment says what this is and how to remove it by hand.
    assert!(plan.text.starts_with("# Ferry strict mode."));
    assert!(plan.text.contains("sudo pfctl -a 'com.apple/250.Ferry' -F all"));

    // Nothing but steering: no inbound pass, no loopback, tunnel or local
    // pass, no owner match, no IPv6, no block, no rule for everything.
    for line in &plan.rules {
        assert!(line.starts_with("pass out quick on en0 route-to "), "{line}");
        for never in ["pass in", "user", "group", "inet6", "block", " all ", "lo0", "on utun7"] {
            assert!(!line.contains(never), "{never} in {line}");
        }
    }

    // Device and next hop are the caller's.
    let other = super::plan("utun3", Ipv4Addr::new(10, 255, 0, 1), &lan(), &scope);
    assert!(other.rules.iter().all(|r| r.contains(" route-to (utun3 10.255.0.1) ")));
}

#[test]
fn target_rules_name_their_destinations_on_every_physical_interface() {
    let scope = StrictScope {
        sockets: Vec::new(),
        targets: vec![
            // TURN servers: a network and two port ranges, written untidily.
            target(false, true, &[([20, 222, 121, 77], 24)], &[(50000, 50100), (3478, 3478)]),
            // Any non-local destination, but only port 443.
            target(true, false, &[], &[(443, 443)]),
        ],
    };
    let plan = plan("utun7", GATEWAY, &lan(), &scope);
    assert_eq!(
        plan.rules,
        vec![
            "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from any to 20.222.121.0/24 \
             port = 3478 keep state",
            "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from any to 20.222.121.0/24 \
             port 50000:50100 keep state",
            "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto tcp from any to ! <ferry_local> \
             port = 443 flags S/SA keep state",
        ]
    );
    // In normal form: the network masked, the ports sorted.
    assert_eq!(
        plan.targets,
        vec![
            target(false, true, &[([20, 222, 121, 0], 24)], &[(3478, 3478), (50000, 50100)]),
            target(true, false, &[], &[(443, 443)]),
        ]
    );
    assert!(plan.table.is_some(), "the target without networks uses the table");

    // Targets that name their networks need no table.
    let named = StrictScope { sockets: Vec::new(), targets: scope.targets[..1].to_vec() };
    let without = super::plan("utun7", GATEWAY, &lan(), &named);
    assert!(without.table.is_none());
    assert!(!without.text.contains("table"));

    // TCP and UDP, adjacent ranges merged, several networks.
    let both = StrictScope {
        sockets: Vec::new(),
        targets: vec![target(
            true,
            true,
            &[([198, 51, 100, 0], 24), ([192, 0, 2, 0], 24)],
            &[(3479, 3480), (3478, 3478), (3481, 3500)],
        )],
    };
    let rules = super::plan("utun7", GATEWAY, &lan(), &both).rules;
    let tail = |r: &String| r.split(" inet ").nth(1).unwrap().to_string();
    assert_eq!(
        rules.iter().map(tail).collect::<Vec<_>>(),
        vec![
            "proto tcp from any to 192.0.2.0/24 port 3478:3500 flags S/SA keep state",
            "proto tcp from any to 198.51.100.0/24 port 3478:3500 flags S/SA keep state",
            "proto udp from any to 192.0.2.0/24 port 3478:3500 keep state",
            "proto udp from any to 198.51.100.0/24 port 3478:3500 keep state",
        ]
    );
}

#[test]
fn a_target_that_would_steer_everything_is_refused() {
    let refused = [
        target(true, true, &[], &[]),
        target(true, false, &[([0, 0, 0, 0], 0)], &[]),
        target(false, true, &[], &[(1, 65535)]),
        target(false, true, &[], &[(1, 1000), (1001, 65535)]),
        // Half the Internet in pieces, without a port.
        target(true, true, &[([1, 2, 3, 4], 4)], &[]),
        // Malformed.
        target(false, false, &[], &[(443, 443)]),
        target(true, false, &[], &[(0, 10)]),
        target(true, false, &[], &[(10, 5)]),
        target(true, false, &[([1, 2, 3, 4], 33)], &[]),
    ];
    for bad in &refused {
        let scope = StrictScope { sockets: Vec::new(), targets: vec![bad.clone()] };
        let err = normal_scope(&scope).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}");
        assert!(plan("utun7", GATEWAY, &lan(), &scope).rules.is_empty(), "{bad}");
    }
    let err = normal_scope(&StrictScope { sockets: Vec::new(), targets: vec![refused[0].clone()] }).unwrap_err();
    assert!(err.to_string().contains("would steer everything"), "{err}");
    // A network of /8 without a port, or any port range short of all, is a
    // scope.
    assert!(normal_target(&target(true, false, &[([20, 0, 0, 0], 8)], &[])).is_ok());
    assert!(normal_target(&target(true, false, &[], &[(1, 65534)])).is_ok());

    // Through a running strict mode: an error, and nothing changes.
    let dir = temp_dir("strict-refuse");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    let before = pf.rules();
    pf.take_log();
    let scope = StrictScope { sockets: vec![udp(PUBLIC, 1)], targets: vec![refused[0].clone()] };
    assert_eq!(strict.set_scope(&scope).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert!(pf.take_log().is_empty(), "pfctl is not run");
    assert_eq!(pf.rules(), before);
    assert!(strict.status().in_effect);
    // And at the start: before pf is even asked.
    let fresh = FakePf::new();
    assert!(strict_on(&fresh, &dir).start(&scope).is_err());
    assert!(fresh.take_log().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_text_is_sorted_and_each_rule_written_once() {
    let a = udp(PUBLIC, 5000);
    let b = tcp(PUBLIC, 6000);
    let c = udp(PUBLIC, 4000);
    let wide = target(true, true, &[([20, 0, 0, 0], 8)], &[(443, 443)]);
    // Inside `wide`'s network, so it comes to one of `wide`'s rules.
    let inner = target(true, false, &[([20, 1, 0, 0], 16), ([20, 0, 0, 0], 8)], &[(443, 443)]);
    let one = StrictScope { sockets: vec![a, b, c, a], targets: vec![wide.clone(), inner.clone(), wide.clone()] };
    let two = StrictScope { sockets: vec![c, b, a], targets: vec![inner, wide] };
    let mut reversed = lan();
    reversed.reverse();
    let first = plan("utun7", GATEWAY, &lan(), &one);
    assert_eq!(first, plan("utun7", GATEWAY, &reversed, &two));
    assert_eq!(first, plan("utun7", GATEWAY, &lan(), &one), "the same every time");

    let mut seen = HashSet::new();
    assert!(first.rules.iter().all(|r| seen.insert(r)), "a rule twice: {:#?}", first.rules);
    assert_eq!(first.sockets, vec![tcp(PUBLIC, 6000), udp(PUBLIC, 4000), udp(PUBLIC, 5000)]);
    // Three sockets, and `wide`'s two rules (TCP, UDP), `inner`'s being one of them.
    assert_eq!(first.rules.len(), 5);
    assert_eq!(rule_lines(&first.text).len(), 6, "the table and the rules");
}

#[test]
fn the_local_table() {
    assert_eq!(
        local_table(&multi(), "utun7"),
        vec![
            net(10, 0, 0, 0, 8),
            net(169, 254, 0, 0, 16),
            net(172, 16, 0, 0, 12),
            net(192, 168, 0, 0, 16),
            // en7's public network is local all the same.
            net(203, 0, 113, 0, 24),
            net(224, 0, 0, 0, 4),
            net(255, 255, 255, 255, 32),
        ]
    );
    // Another program's tunnel, our own device and a PPP peer are not local.
    let table = local_table(&multi(), "utun7");
    for never in [Ipv4Addr::new(100, 101, 102, 103), Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 51, 100, 9)] {
        assert!(!table.iter().any(|n| n.contains(&Net4::new(never, 32))), "{never}");
    }
    // Without any network, the fixed ranges.
    assert_eq!(local_table(&[], "utun7"), {
        let mut fixed = LOCAL_RANGES.to_vec();
        fixed.sort();
        fixed
    });
}

#[test]
fn subnet_computation() {
    let addrs = [
        ifaddr("lo0", LOOPBACK, [127, 0, 0, 1], [255, 0, 0, 0]),
        // The default interface has a public address here.
        ifaddr("en0", UP, [203, 0, 113, 57], [255, 255, 255, 0]),
        // Private: covered by the fixed ranges already.
        ifaddr("en7", UP, [192, 168, 7, 20], [255, 255, 255, 0]),
        ifaddr("bridge100", UP, [172, 20, 10, 1], [255, 255, 255, 240]),
        // Carrier-grade NAT space is not one of the fixed ranges.
        ifaddr("en5", UP, [100, 72, 3, 9], [255, 255, 252, 0]),
        // A second address in a network inside en0's, and en0's again.
        ifaddr("en0", UP, [203, 0, 113, 130], [255, 255, 255, 128]),
        ifaddr("en8", UP, [203, 0, 113, 99], [255, 255, 255, 0]),
        // Our own device and somebody else's tunnel.
        ifaddr("utun7", P2P, [198, 18, 0, 1], [255, 255, 0, 0]),
        ifaddr("utun3", P2P, [100, 100, 1, 2], [255, 255, 255, 255]),
        // Down.
        ifaddr("en9", 0, [198, 51, 100, 4], [255, 255, 255, 0]),
        // Netmasks that must never widen the table: everything, a mask with
        // holes, a host.
        ifaddr("en10", UP, [8, 8, 8, 8], [0, 0, 0, 0]),
        ifaddr("en11", UP, [9, 9, 9, 9], [128, 0, 0, 0]),
        ifaddr("en12", UP, [198, 51, 100, 9], [255, 0, 255, 0]),
        ifaddr("en13", UP, [198, 51, 100, 77], [255, 255, 255, 255]),
    ];
    assert_eq!(connected_subnets(&addrs, "utun7"), vec![net(100, 72, 0, 0, 22), net(203, 0, 113, 0, 24)]);
    // The device is left out by name even if its flags say nothing.
    let odd = [ifaddr("utun7", UP, [198, 18, 0, 1], [255, 255, 0, 0])];
    assert!(connected_subnets(&odd, "utun7").is_empty());
    assert_eq!(connected_subnets(&odd, "utun9"), vec![net(198, 18, 0, 0, 16)]);
    assert!(connected_subnets(&[], "utun7").is_empty());

    assert_eq!(net(203, 0, 113, 57, 24).to_string(), "203.0.113.0/24");
    assert_eq!(net(255, 255, 255, 255, 32).to_string(), "255.255.255.255");
    assert!(net(10, 0, 0, 0, 8).contains(&net(10, 9, 8, 0, 24)));
    assert!(!net(10, 9, 8, 0, 24).contains(&net(10, 0, 0, 0, 8)));
    assert!(!net(172, 16, 0, 0, 12).contains(&net(172, 32, 0, 0, 16)));
}

#[test]
fn several_interfaces_and_other_tunnels() {
    let addrs = multi();
    assert_eq!(physical_interfaces(&addrs, "utun7"), ["bridge100", "en0", "en7"]);
    // Our device is left out by name even if its flags say nothing.
    assert!(physical_interfaces(&[ifaddr("utun7", UP, [198, 18, 0, 1], [255, 255, 0, 0])], "utun7").is_empty());

    let scope = StrictScope {
        sockets: vec![
            // On the wired link and on Wi-Fi.
            udp(PUBLIC, 5000),
            udp(Ipv4Addr::new(192, 168, 1, 20), 5001),
            // On another program's tunnel, our own, a link that is down.
            udp(Ipv4Addr::new(100, 101, 102, 103), 5002),
            udp(GATEWAY, 5003),
            udp(Ipv4Addr::new(192, 168, 9, 2), 5004),
            // Not bound to an address, an address nobody has, no port.
            udp(Ipv4Addr::UNSPECIFIED, 5005),
            udp(Ipv4Addr::new(8, 8, 8, 8), 5006),
            tcp(PUBLIC, 0),
        ],
        targets: vec![target(true, false, &[], &[(443, 443)])],
    };
    let plan = plan("utun7", GATEWAY, &addrs, &scope);
    let on = |name: &str| plan.rules.iter().filter(|r| r.starts_with(&format!("pass out quick on {name} "))).count();
    // The socket on en7 is steered on en7 only, the one on en0 on en0 only;
    // the target on every physical interface.
    assert!(plan.rules.contains(&format!(
        "pass out quick on en7 {ROUTE} inet proto udp from 203.0.113.7 port = 5000 to ! <ferry_local> keep state"
    )));
    assert!(plan.rules.contains(&format!(
        "pass out quick on en0 {ROUTE} inet proto udp from 192.168.1.20 port = 5001 to ! <ferry_local> keep state"
    )));
    assert!(!plan.rules.iter().any(|r| r.contains("port = 5000") && !r.contains(" on en7 ")));
    assert_eq!((on("en7"), on("en0"), on("bridge100")), (2, 2, 1));
    assert_eq!(plan.rules.len(), 5);
    assert_eq!(plan.sockets, vec![udp(Ipv4Addr::new(192, 168, 1, 20), 5001), udp(PUBLIC, 5000)]);

    // Every other socket is reported, with its reason, and has no rule.
    assert_eq!(plan.skipped.len(), 6, "{:#?}", plan.skipped);
    let why = |port: u16| plan.skipped.iter().find(|s| s.contains(&format!(":{port}:"))).cloned().unwrap_or_default();
    assert!(why(5002).contains("utun4") && why(5002).contains("not a physical interface"), "{}", why(5002));
    assert!(why(5003).contains("tunnel's own address"), "{}", why(5003));
    assert!(why(5004).contains("en9"), "{}", why(5004));
    assert!(why(5005).contains("not bound"), "{}", why(5005));
    assert!(why(5006).contains("no interface has"), "{}", why(5006));
    assert!(why(0).contains("no port"), "{}", why(0));

    // No other tunnel, loopback or down link is named anywhere; ours only
    // as where to steer to.
    for never in ["utun4", "ppp0", "lo0", "en9", "on utun7"] {
        assert!(!plan.text.contains(never), "{never}");
    }
    assert!(plan.rules.iter().all(|r| r.contains(ROUTE)));
}

#[test]
fn many_sockets_are_capped_and_reported() {
    let scope = sockets(&(1..=MAX_SOCKET_RULES as u16 + 3).map(|port| udp(PUBLIC, port)).collect::<Vec<_>>());
    let plan = plan("utun7", GATEWAY, &lan(), &scope);
    assert_eq!(plan.rules.len(), MAX_SOCKET_RULES);
    assert_eq!(plan.skipped, vec![format!("3 more sockets: the limit of {MAX_SOCKET_RULES} socket rules is reached")]);
}

/// `pfctl -n` only parses: it loads nothing and needs no root.
#[cfg(target_os = "macos")]
#[test]
fn pfctl_accepts_the_generated_text() {
    if !Path::new(PFCTL).exists() {
        return;
    }
    let scope = StrictScope {
        sockets: vec![udp(PUBLIC, 49980), tcp(PUBLIC, 49981), udp(Ipv4Addr::new(192, 168, 1, 20), 5353)],
        targets: vec![
            target(false, true, &[([20, 222, 121, 0], 24), ([52, 112, 0, 0], 14)], &[(3478, 3481), (50000, 50059)]),
            target(true, true, &[], &[(443, 443), (8443, 8443)]),
        ],
    };
    let plan = plan("utun7", GATEWAY, &multi(), &scope);
    assert!(plan.table.is_some() && plan.rules.len() > 10);
    let dir = temp_dir("strict-syntax");
    let (mut file, path) = sys::create_temp(&dir, "strict-rules.conf").unwrap();
    std::io::Write::write_all(&mut file, plan.text.as_bytes()).unwrap();
    drop(file);
    let check = |file: &Path| {
        std::process::Command::new(PFCTL)
            .args(["-n", "-vv", "-a", ANCHOR, "-o", "none", "-f"])
            .arg(file)
            .output()
            .unwrap()
    };
    let output = check(&path);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let parsed = String::from_utf8_lossy(&output.stdout).into_owned();
    // pf reads the table, and every rule as written, in the written order:
    // what Ferry writes is already pf's own spelling, which is what a
    // listing of the anchor is compared with.
    assert!(parsed.contains("table <ferry_local> const { 10.0.0.0/8 "), "{parsed}");
    assert_eq!(normal_rules(&parsed), plan.rules);
    assert!(parsed.contains(" port 3478:3481 ") && parsed.contains(" port = 443 "));

    // The check does notice a mistake.
    std::fs::write(&path, plan.text.replace("route-to", "routeto")).unwrap();
    assert!(!check(&path).status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Reading what pfctl prints
// ---------------------------------------------------------------------------

#[test]
fn status_parsing() {
    assert_eq!(parse_enabled("Status: Enabled for 0 days 00:12:34           Debug: Urgent\n"), Some(true));
    assert_eq!(
        parse_enabled("No ALTQ support in kernel\nStatus: Disabled                              Debug: Urgent\n"),
        Some(false)
    );
    assert_eq!(parse_enabled("pfctl: /dev/pf: Permission denied\n"), None);
    assert_eq!(parse_enabled(""), None);

    // A dry run and a listing of the same rules come to the same thing.
    let dry = "table <ferry_local> const { 10.0.0.0/8 255.255.255.255 }\n\
        @0 pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from 203.0.113.7 port = 49980 to ! <ferry_local:2> keep state\n\
        \x20 [ Owner : nil          Priority : 0     ]\n\
        @1 pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from any to 20.222.121.0/24 port 3478:3481 keep state\n\
        \x20 [ Owner : nil          Priority : 0     ]\n";
    let listed = "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from 203.0.113.7 port = 49980 to ! <ferry_local> keep state\n\
        pass out  quick on en0 route-to (utun7 198.18.0.1) inet proto udp from any to 20.222.121.0/24 port 3478:3481 keep state\n";
    assert_eq!(normal_rules(dry), normal_rules(listed));
    assert_eq!(normal_rules(dry).len(), 2);
    assert!(normal_rules(dry)[0].ends_with("to ! <ferry_local> keep state"));
    assert!(normal_rules("").is_empty());
    assert!(normal_rules("No ALTQ support in kernel\npfctl: Use of -f option\n").is_empty());

    assert_eq!(parse_table("   10.0.0.0/8\n   255.255.255.255\n   10.0.0.0/8\n"), vec![
        net(10, 0, 0, 0, 8),
        net(255, 255, 255, 255, 32)
    ]);
    assert!(parse_table("pfctl: Table does not exist.\n").is_empty());
}

#[test]
fn token_parsing() {
    let fresh = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 15307889221735170211\n";
    assert_eq!(parse_token(fresh).as_deref(), Some("15307889221735170211"));
    let already = "pfctl: pf already enabled\nToken : 42\n";
    assert_eq!(parse_token(already).as_deref(), Some("42"));
    assert_eq!(parse_token("Token: 7\n").as_deref(), Some("7"));
    assert_eq!(parse_token("  Token :   7  \r\n").as_deref(), Some("7"));
    assert_eq!(parse_token("pf enabled\n"), None);
    assert_eq!(parse_token("pfctl: /dev/pf: Permission denied\n"), None);
    // Never something that could be read as an option or a second argument.
    assert_eq!(parse_token("Token : -d\n"), None);
    assert_eq!(parse_token("Token : 12 34\n"), None);
    assert_eq!(parse_token("Token : 123456789012345678901\n"), None);
    assert_eq!(parse_token("Token : \n"), None);
}

#[test]
fn apple_anchor_detection() {
    assert!(has_apple_anchor(STOCK_MAIN));
    assert!(has_apple_anchor("block drop in all\n  anchor \"com.apple/*\" all\n"));
    // Only the scrub anchor: filter rules under com.apple are not evaluated.
    assert!(!has_apple_anchor("scrub-anchor \"com.apple/*\" all fragment reassemble\n"));
    assert!(!has_apple_anchor("nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n"));
    // Somebody replaced the main ruleset.
    assert!(!has_apple_anchor("block drop all\npass out quick on en0 all flags S/SA keep state\n"));
    assert!(!has_apple_anchor("anchor \"com.example/*\" all\nanchor \"com.apple.other\" all\n"));
    assert!(!has_apple_anchor(""));
}

#[test]
fn this_machines_interfaces_can_be_listed() {
    let addrs = interface_addresses();
    assert!(addrs.iter().any(|a| a.addr.is_loopback() && a.flags & libc::IFF_LOOPBACK as u32 != 0));
    let nets = connected_subnets(&addrs, "utun7");
    assert!(nets.iter().all(|n| (8..=31).contains(&n.prefix) && !n.addr.is_loopback()));
    assert!(!physical_addresses(&addrs, "utun7").iter().any(Ipv4Addr::is_loopback));
}

// ---------------------------------------------------------------------------
// Loading, and what pf really holds
// ---------------------------------------------------------------------------

#[test]
fn an_empty_scope_touches_nothing() {
    assert!(!crate::TunOptions::default().strict);
    assert!(crate::TunOptions::default().strict_scope.is_empty());

    let dir = temp_dir("strict-empty");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    let status = strict.start(&StrictScope::default()).unwrap();
    // Read only: is the anchor referenced, and did a crashed run leave rules?
    assert_eq!(pf.take_log(), vec!["pfctl -sr", LIST]);
    assert!(!dir.join(STRICT_FILE).exists());
    assert!(!pf.enabled() && pf.tokens().is_empty() && pf.rules().is_empty());
    assert_eq!((status.requested, status.rules), (true, 0));
    assert!(status.sockets.is_empty() && status.targets.is_empty());
    // The monitor has nothing to do either.
    assert_eq!(strict.check(), Check::Fine);
    assert!(pf.take_log().is_empty());
    // Sockets that cannot be steered come to no rule: still nothing.
    strict.set_scope(&sockets(&[udp(GATEWAY, 5000)])).unwrap();
    assert!(pf.take_log().is_empty());
    // Nothing steered: nothing to undo.
    assert!(!strict.clear().into_result().unwrap());
    assert_eq!(pf.take_log(), vec![LIST]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn loading_checks_with_pf_and_records() {
    let dir = temp_dir("strict-load");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    let status = strict.start(&call()).unwrap();
    assert_eq!(pf.take_log(), [vec!["pfctl -sr".to_string(), LIST.to_string()], load_log(true, true)].concat());
    assert_eq!(pf.rules(), plan("utun7", GATEWAY, &lan(), &call()).rules);
    assert!(pf.table().is_some());
    assert_eq!(
        status,
        StrictStatus {
            requested: true,
            in_effect: true,
            rules: 1,
            sockets: call().sockets,
            targets: Vec::new(),
            skipped: Vec::new(),
            error: None,
        }
    );
    assert_eq!(
        saved(&dir),
        StrictState {
            anchor: ANCHOR.to_string(),
            device: "utun7".to_string(),
            token: Some(pf.tokens()[0].clone()),
            boot: BOOT.to_string(),
            flows: Vec::new(),
            flows_lost: false,
        }
    );
    // The rule file is gone; only the record is left.
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    // Asking pf again finds the same, and only reads.
    assert!(strict.status().in_effect);
    assert_eq!(pf.take_log(), vec!["pfctl -s info", LIST, "pfctl -sr", SHOW_TABLE]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn status_tells_what_pf_really_holds() {
    let dir = temp_dir("strict-status");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    let good_rules = pf.rules();
    pf.take_log();
    let not_in_effect = |needle: &str| {
        let status = strict.status();
        assert!(!status.in_effect, "{needle}: {status:?}");
        let error = status.error.clone().unwrap_or_default();
        assert!(error.contains(needle), "{needle} not in {error}");
        // Asking changes nothing.
        let log = pf.take_log();
        assert!(log.iter().all(|l| !l.contains(" -f ") && !l.contains("-F") && !l.contains("-E")), "{log:?}");
        status
    };
    let put_back = || {
        assert!(matches!(strict.check(), Check::Repaired(_)));
        assert!(strict.status().in_effect);
        pf.take_log();
    };

    // Somebody flushed the anchor.
    pf.flush_by_somebody();
    assert_eq!(not_in_effect("is empty").rules, 0);
    put_back();

    // Somebody loaded other rules into it.
    pf.state.lock().unwrap().rules[0] = format!("pass out quick on en0 {ROUTE} inet proto udp all keep state");
    let status = not_in_effect("does not hold the rules that were loaded");
    assert!(status.error.unwrap().contains("inet proto udp all keep state"));
    put_back();
    pf.state.lock().unwrap().rules.push(good_rules[0].clone());
    not_in_effect("2 listed, 1 expected");
    put_back();

    // The table is gone or different.
    pf.state.lock().unwrap().table = Some(vec!["0.0.0.0/0".to_string()]);
    not_in_effect("table <ferry_local>");
    put_back();

    // Somebody switched pf off.
    pf.disable_by_somebody();
    not_in_effect("pf is disabled");
    put_back();

    // Somebody replaced the main ruleset: the anchor is not looked at.
    pf.state.lock().unwrap().main = "block drop all\n".to_string();
    not_in_effect("anchor \"com.apple/*\"");
    pf.state.lock().unwrap().main = STOCK_MAIN.to_string();
    assert!(strict.status().in_effect);

    // pf cannot be asked at all.
    pf.fail("pfctl -s info");
    not_in_effect("pf could not be asked");
    pf.mend();
    assert!(strict.status().in_effect);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_monitor_puts_back_what_is_missing() {
    let dir = temp_dir("strict-repair");
    let pf = FakePf::new();
    let addrs = Arc::new(Mutex::new(lan()));
    let source = addrs.clone();
    let strict = strict_with(&pf, &dir, move || source.lock().unwrap().clone());
    strict.start(&call()).unwrap();
    let rules = pf.rules();
    pf.take_log();

    // All is well: the monitor only reads.
    assert_eq!(strict.check(), Check::Fine);
    assert_eq!(pf.take_log(), vec!["pfctl -s info", LIST, "pfctl -sr", SHOW_TABLE]);

    // The anchor was flushed (by somebody, or by a pf reload at wake-up).
    pf.flush_by_somebody();
    let Check::Repaired(why) = strict.check() else { panic!("not repaired") };
    assert!(why.contains("is empty"), "{why}");
    assert_eq!(pf.rules(), rules);
    let look = ["pfctl -s info", LIST, "pfctl -sr"].map(String::from).to_vec();
    assert_eq!(pf.take_log(), [look, load_log(false, true)].concat());

    // pf was switched off: switched on again with a new reference, and the
    // record follows.
    let old = pf.tokens()[0].clone();
    pf.disable_by_somebody();
    let Check::Repaired(why) = strict.check() else { panic!("not repaired") };
    assert_eq!(why, "pf is disabled");
    assert!(pf.enabled());
    assert_eq!(pf.tokens().len(), 1);
    assert_ne!(pf.tokens()[0], old);
    assert_eq!(saved(&dir).token.as_deref(), Some(pf.tokens()[0].as_str()));
    assert!(!pf.take_log().iter().any(|l| l.contains(" -f ")), "only switched on, not reloaded");

    // Both at once.
    pf.disable_by_somebody();
    pf.flush_by_somebody();
    assert!(matches!(strict.check(), Check::Repaired(_)));
    assert!(pf.enabled() && pf.rules() == rules);

    // Other rules in the anchor.
    pf.state.lock().unwrap().rules = vec!["pass out quick all".to_string()];
    assert!(matches!(strict.check(), Check::Repaired(_)));
    assert_eq!(pf.rules(), rules);
    pf.take_log();

    // The network changed: another link with a public network comes up, so
    // the table of local destinations changes and the rules follow.
    addrs.lock().unwrap().push(ifaddr("en5", UP, [100, 72, 3, 9], [255, 255, 252, 0]));
    assert_eq!(strict.check(), Check::Updated);
    assert_eq!(pf.take_log(), load_log(false, true));
    assert!(pf.table().unwrap().contains(&"100.72.0.0/22".to_string()));
    assert_eq!(strict.check(), Check::Fine);
    // en0 gets another address: the socket's is gone with it, nothing is
    // left to steer, and the anchor is emptied.
    addrs.lock().unwrap()[1] = ifaddr("en0", UP, [198, 51, 100, 23], [255, 255, 254, 0]);
    pf.take_log();
    assert_eq!(strict.check(), Check::Updated);
    assert_eq!(pf.take_log(), vec![FLUSH, "pfctl -s info", LIST]);
    assert!(pf.rules().is_empty());
    assert_eq!(strict.status().skipped.len(), 1);

    // What cannot be put back is reported, once as news.
    addrs.lock().unwrap()[1] = ifaddr("en0", UP, PUBLIC.octets(), [255, 255, 255, 0]);
    assert_eq!(strict.check(), Check::Updated);
    pf.take_log();
    pf.state.lock().unwrap().main = "block drop all\n".to_string();
    let first = strict.check();
    assert!(matches!(&first, Check::Failing { news: true, why } if why.contains("com.apple/*")), "{first:?}");
    assert!(matches!(strict.check(), Check::Failing { news: false, .. }));
    assert!(!pf.take_log().iter().any(|l| l.contains(" -f ") || l.contains("-F")), "nothing is reloaded for it");
    pf.state.lock().unwrap().main = STOCK_MAIN.to_string();
    assert_eq!(strict.check(), Check::Fine);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn setting_the_scope_reloads_only_when_the_rules_change() {
    let dir = temp_dir("strict-scope");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    let token = pf.tokens()[0].clone();
    pf.take_log();

    // The same scope, also in another order and with repeats: no pfctl.
    assert!(strict.set_scope(&call()).unwrap().in_effect);
    let again = sockets(&[udp(PUBLIC, 49980), udp(PUBLIC, 49980)]);
    strict.set_scope(&again).unwrap();
    assert!(pf.take_log().is_empty());

    // A new socket: loaded and checked, pf not enabled a second time.
    let more = sockets(&[udp(PUBLIC, 50000), udp(PUBLIC, 49980)]);
    let status = strict.set_scope(&more).unwrap();
    assert_eq!(pf.take_log(), load_log(false, true));
    assert_eq!((status.in_effect, status.rules, status.sockets.len()), (true, 2, 2));
    assert_eq!(pf.rules().len(), 2);
    assert_eq!(pf.tokens(), vec![token.clone()]);

    // The last socket closes: the anchor is emptied, nothing else. pf keeps
    // our reference and the record stays, for the flows steered so far.
    let status = strict.set_scope(&StrictScope::default()).unwrap();
    assert_eq!(pf.take_log(), vec![FLUSH, "pfctl -s info", LIST]);
    assert!(status.in_effect && status.rules == 0 && status.sockets.is_empty());
    assert!(pf.rules().is_empty() && pf.table().is_none());
    assert_eq!(pf.tokens(), vec![token.clone()]);
    assert!(dir.join(STRICT_FILE).exists());
    // Empty again: nothing to do.
    strict.set_scope(&StrictScope::default()).unwrap();
    assert!(pf.take_log().is_empty());

    // Something to steer again: loaded, without enabling.
    strict.set_scope(&call()).unwrap();
    assert_eq!(pf.take_log(), load_log(false, true));
    assert_eq!(pf.tokens(), vec![token]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_enable_is_an_error_and_never_shown_as_in_effect() {
    let dir = temp_dir("strict-enable");
    // At the start.
    let pf = FakePf::new();
    pf.fail("pfctl -E");
    let strict = strict_on(&pf, &dir);
    let err = strict.start(&call()).unwrap_err();
    assert!(err.to_string().contains("pfctl -E failed"), "{err}");
    assert!(pf.rules().is_empty(), "the rules came out again");
    assert!(!dir.join(STRICT_FILE).exists());
    let status = strict.status();
    assert!(status.requested && !status.in_effect && status.error.is_some(), "{status:?}");
    assert!(strict.set_scope(&call()).is_err(), "it stays stopped");

    // On a later change of scope.
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&StrictScope::default()).unwrap();
    pf.fail("pfctl -E");
    let err = strict.set_scope(&call()).unwrap_err();
    assert!(err.to_string().contains("pfctl -E failed"), "{err}");
    let status = strict.status();
    assert!(!status.in_effect, "{status:?}");
    assert!(status.error.unwrap().contains("pfctl -E failed"));
    assert!(pf.rules().is_empty());
    assert!(!dir.join(STRICT_FILE).exists());
    assert!(pf.take_log().iter().any(|l| l == FLUSH), "taken out");
    // The same text is not tried again at once...
    assert!(strict.set_scope(&call()).is_err());
    assert!(pf.take_log().is_empty());
    // ...but after a while, and then it works.
    pf.mend();
    let mut strict = strict;
    strict.retry_after = Duration::ZERO;
    assert!(strict.set_scope(&call()).unwrap().in_effect);
    assert_eq!(pf.rules().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_that_do_not_arrive_are_an_error() {
    let dir = temp_dir("strict-verify");
    // pfctl says yes, but the anchor stays empty.
    let pf = FakePf::new();
    pf.state.lock().unwrap().swallow_next_load = true;
    let strict = strict_on(&pf, &dir);
    let err = strict.start(&call()).unwrap_err();
    assert!(err.to_string().contains("not in effect") && err.to_string().contains("is empty"), "{err}");
    assert!(!strict.status().in_effect);
    assert!(pf.tokens().is_empty() && !dir.join(STRICT_FILE).exists(), "everything came out again");

    // The load itself fails: pf is not switched on.
    let pf = FakePf::new();
    pf.fail(LOAD);
    assert!(strict_on(&pf, &dir).start(&call()).is_err());
    assert!(!pf.take_log().iter().any(|l| l == "pfctl -E"));
    assert!(!dir.join(STRICT_FILE).exists());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "no rule file is left either");

    // After a load that worked, a later one fails: the anchor is emptied
    // (rules for sockets that are gone must not linger), not shown as in
    // effect, and an empty scope afterwards is fine again.
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    pf.fail(LOAD);
    assert!(strict.set_scope(&sockets(&[udp(PUBLIC, 1)])).is_err());
    assert!(pf.rules().is_empty());
    assert!(!strict.status().in_effect);
    pf.mend();
    pf.take_log();
    let status = strict.set_scope(&StrictScope::default()).unwrap();
    assert!(status.in_effect && status.error.is_none(), "{status:?}");
    assert_eq!(pf.take_log(), vec![FLUSH, "pfctl -s info", LIST]);

    // A main ruleset that does not look at the anchor is refused before
    // anything is loaded.
    let pf = FakePf::new();
    pf.state.lock().unwrap().main = "block drop all\n".to_string();
    let err = strict_on(&pf, &dir).start(&call()).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert_eq!(pf.take_log(), vec!["pfctl -sr"]);

    // A device name that could not stand in a rule.
    let pf = FakePf::new();
    let odd = Strict::with(pf.clone(), &dir, "utun7 all\npass", GATEWAY, BOOT.to_string(), Box::new(lan));
    assert_eq!(odd.start(&call()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert!(pf.take_log().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Steered flows and cleaning up
// ---------------------------------------------------------------------------

#[test]
fn clearing_kills_only_the_steered_flows() {
    let dir = temp_dir("strict-kill");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    let token = pf.tokens()[0].clone();
    let (one, eight) = (Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8));
    // What the stack reports: steered flows from en0's address...
    strict.foreign_source(PUBLIC, one);
    strict.foreign_source(PUBLIC, eight);
    strict.foreign_source(PUBLIC, one);
    // ...and packets from addresses that are no physical interface's (the
    // tunnel's own, somebody else's), which were not steered.
    strict.foreign_source(GATEWAY, one);
    strict.foreign_source(Ipv4Addr::new(100, 101, 102, 103), one);
    strict.record_flows();
    assert_eq!(saved(&dir).flows, vec![(PUBLIC, one), (PUBLIC, eight)]);
    assert!(!saved(&dir).flows_lost);
    assert!(!pf.take_log().iter().any(|l| l.contains("-k")), "loading kills nothing");

    assert!(strict.clear().into_result().unwrap());
    assert_eq!(
        pf.take_log(),
        vec![
            LIST.to_string(),
            FLUSH.to_string(),
            "pfctl -k 203.0.113.7 -k 1.1.1.1".to_string(),
            "pfctl -k 203.0.113.7 -k 8.8.8.8".to_string(),
            format!("pfctl -X {token}"),
        ]
    );
    assert!(pf.rules().is_empty() && pf.table().is_none() && pf.tokens().is_empty());
    assert!(!dir.join(STRICT_FILE).exists());
    // Nothing left to clear, and nothing more is loaded.
    assert!(!strict.clear().into_result().unwrap());
    assert_eq!(pf.take_log(), vec![LIST]);
    assert!(strict.set_scope(&call()).is_err());
    assert_eq!(strict.check(), Check::Fine);
    assert!(pf.take_log().is_empty());

    // A kill that fails does not stop the rest, but it is not a success
    // either (P5-11: this used to say "removed" and delete the record).
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    strict.foreign_source(PUBLIC, one);
    strict.foreign_source(PUBLIC, eight);
    pf.fail("pfctl -k 203.0.113.7 -k 1.1.1.1");
    let outcome = strict.clear();
    assert!(matches!(&outcome, Cleanup::Partial { left, .. } if *left == Leftover { flows: vec![(PUBLIC, one)], ..Leftover::default() }), "{outcome:?}");
    let log = pf.take_log();
    assert!(log.contains(&"pfctl -k 203.0.113.7 -k 8.8.8.8".to_string()), "{log:?}");
    assert!(log.last().unwrap().starts_with("pfctl -X "));
    assert!(pf.tokens().is_empty());
    assert_eq!(saved(&dir).flows, vec![(PUBLIC, one)]);
    assert_eq!(saved(&dir).token, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_steered_flows_kept_are_bounded() {
    let dir = temp_dir("strict-flows");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    let to = |n: usize| Ipv4Addr::from(0x0808_0000 + n as u32);
    for n in 0..MAX_FLOWS {
        strict.foreign_source(PUBLIC, to(n));
    }
    // The first is heard from again, so the second is now the oldest.
    strict.foreign_source(PUBLIC, to(0));
    strict.foreign_source(PUBLIC, to(MAX_FLOWS));
    strict.record_flows();
    let record = saved(&dir);
    assert_eq!(record.flows.len(), MAX_FLOWS);
    assert!(record.flows_lost);
    assert!(record.flows.contains(&(PUBLIC, to(0))) && record.flows.contains(&(PUBLIC, to(MAX_FLOWS))));
    assert!(!record.flows.contains(&(PUBLIC, to(1))));

    pf.take_log();
    strict.clear().into_result().unwrap();
    let kills = pf.take_log().into_iter().filter(|l| l.starts_with("pfctl -k ")).count();
    assert_eq!(kills, MAX_FLOWS);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn after_a_crash_the_next_start_or_strict_clear_removes_the_rules() {
    let dir = temp_dir("strict-crash");
    let pf = FakePf::new();
    // A run that never shut down, with one steered flow on record.
    let crashed = strict_on(&pf, &dir);
    crashed.start(&call()).unwrap();
    crashed.foreign_source(PUBLIC, Ipv4Addr::new(1, 1, 1, 1));
    crashed.record_flows();
    let old_token = pf.tokens()[0].clone();
    drop(crashed);
    assert!(strict_active_with(&dir));

    // `recover` is about routes and DNS; the rules stay.
    let other = crate::sys::tests::runner_with_wifi();
    sys::recover_with(&*other, &dir).unwrap();
    assert!(dir.join(STRICT_FILE).exists() && !pf.rules().is_empty());

    // The next run, with another device, takes them out first: the anchor,
    // the recorded flow, the old reference. Then its own go in.
    pf.take_log();
    let next = Strict::with(pf.clone(), &dir, "utun9", GATEWAY, BOOT.to_string(), Box::new(lan));
    next.start(&call()).unwrap();
    let log = pf.take_log();
    assert_eq!(
        log[..5],
        [
            "pfctl -sr".to_string(),
            LIST.to_string(),
            FLUSH.to_string(),
            "pfctl -k 203.0.113.7 -k 1.1.1.1".to_string(),
            format!("pfctl -X {old_token}"),
        ]
    );
    assert!(pf.rules().iter().all(|r| r.contains("route-to (utun9 ") && !r.contains("utun7")));
    assert_eq!(pf.tokens().len(), 1);
    assert_eq!(saved(&dir).device, "utun9");
    assert!(saved(&dir).flows.is_empty(), "the old flows are dealt with");
    drop(next);

    // Without a live tunnel, `strict_clear` does the same.
    pf.take_log();
    assert!(clear_with(&*pf, &dir, BOOT, &[]).into_result().unwrap());
    assert_eq!(pf.take_log()[..2], [LIST, FLUSH]);
    assert!(pf.rules().is_empty() && pf.tokens().is_empty());
    assert!(!dir.join(STRICT_FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

fn strict_active_with(dir: &Path) -> bool {
    matches!(live_record(dir, BOOT, false), Ok(Some(_)))
}

#[test]
fn clearing_without_a_live_record() {
    let dir = temp_dir("strict-clear");
    let pf = FakePf::new();
    // Nothing there at all.
    assert!(!clear_with(&*pf, &dir, BOOT, &[]).into_result().unwrap());
    assert_eq!(pf.take_log(), vec![LIST]);

    // Rules are loaded but the record was lost: they are removed anyway.
    strict_on(&pf, &dir).start(&call()).unwrap();
    std::fs::remove_file(dir.join(STRICT_FILE)).unwrap();
    pf.take_log();
    assert!(clear_with(&*pf, &dir, BOOT, &[]).into_result().unwrap());
    assert_eq!(pf.take_log(), vec![LIST, FLUSH]);
    assert!(pf.rules().is_empty());

    // A record from before a restart of the machine: pf is empty again,
    // and the old token (which may be somebody else's by now) is not
    // released.
    let pf = FakePf::new();
    Strict::with(pf.clone(), &dir, "utun7", GATEWAY, "the-boot-before".to_string(), Box::new(lan))
        .start(&call())
        .unwrap();
    pf.flush_by_somebody();
    pf.take_log();
    assert!(!clear_with(&*pf, &dir, BOOT, &[]).into_result().unwrap());
    assert_eq!(pf.take_log(), vec![LIST]);
    assert_eq!(pf.tokens().len(), 1);
    assert!(!dir.join(STRICT_FILE).exists(), "the stale record is tidied away");

    // Not root, with a live record: an error, and the record stays.
    let pf = FakePf::new();
    strict_on(&pf, &dir).start(&call()).unwrap();
    pf.fail("pfctl");
    assert!(matches!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Failed { left, .. } if left.rules && left.token.is_some()));
    assert!(dir.join(STRICT_FILE).exists());
    // Without a record, failure to inspect the anchor still needs a retry.
    std::fs::remove_file(dir.join(STRICT_FILE)).unwrap();
    assert!(matches!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Failed { left, .. } if left.rules));

    // A token pf no longer knows (somebody ran `pfctl -d`) does not stand
    // in the way.
    let pf = FakePf::new();
    strict_on(&pf, &dir).start(&call()).unwrap();
    pf.disable_by_somebody();
    let outcome = clear_with(&*pf, &dir, BOOT, &[]);
    assert!(matches!(&outcome, Cleanup::Done { already_gone } if already_gone.len() == 1), "{outcome:?}");
    assert!(!dir.join(STRICT_FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Over a whole life, with every repair and cleanup on the way, no command
/// reaches outside Ferry's anchor.
#[test]
fn nothing_is_ever_done_outside_the_anchor() {
    let dir = temp_dir("strict-commands");
    let pf = FakePf::new();
    let addrs = Arc::new(Mutex::new(multi()));
    let source = addrs.clone();
    let strict = strict_with(&pf, &dir, move || source.lock().unwrap().clone());
    let scope = StrictScope {
        sockets: vec![udp(PUBLIC, 49980), tcp(Ipv4Addr::new(192, 168, 1, 20), 50001)],
        targets: vec![target(false, true, &[([20, 222, 121, 0], 24)], &[(3478, 3481)])],
    };
    strict.start(&scope).unwrap();
    strict.foreign_source(PUBLIC, Ipv4Addr::new(20, 222, 121, 9));
    strict.foreign_source(Ipv4Addr::new(192, 168, 64, 1), Ipv4Addr::new(20, 222, 121, 9));
    strict.record_flows();
    pf.flush_by_somebody();
    strict.check();
    pf.disable_by_somebody();
    strict.check();
    addrs.lock().unwrap().retain(|a| a.name != "en7");
    strict.check();
    strict.set_scope(&StrictScope::default()).unwrap();
    strict.set_scope(&scope).unwrap();
    strict.status();
    strict.clear().into_result().unwrap();
    strict_on(&pf, &dir).start(&call()).unwrap();
    clear_with(&*pf, &dir, BOOT, &[]).into_result().unwrap();

    let log = pf.take_log();
    assert!(log.iter().any(|l| l.starts_with("pfctl -k ")), "the test reaches the kills");
    for line in &log {
        let words: Vec<&str> = line.split(' ').skip(1).collect();
        let anchored = |at: usize| words.get(at..at + 2) == Some(&["-a", ANCHOR][..]);
        let fine = match words.as_slice() {
            // Reading.
            ["-sr"] | ["-s", "info"] => true,
            // A dry run, which loads nothing.
            ["-n", "-vv", ..] => anchored(2),
            // Loading, flushing and listing: our anchor, always.
            ["-a", ..] => {
                anchored(0)
                    && matches!(
                        words[2..],
                        ["-sr"] | ["-F", "all"] | ["-o", "none", "-f", "<file>"] | ["-t", TABLE, "-T", "show"]
                    )
            }
            // Our reference.
            ["-E"] => true,
            ["-X", token] => is_token(token),
            // States by a pair of hosts, never by one address alone.
            ["-k", source, "-k", destination] => {
                source.parse::<Ipv4Addr>().is_ok() && destination.parse::<Ipv4Addr>().is_ok()
            }
            _ => false,
        };
        assert!(fine, "{line}");
        assert!(!words.contains(&"-d") && !words.contains(&"-e"), "{line}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

#[test]
fn state_file_round_trip() {
    let dir = temp_dir("strict-state");
    let path = dir.join(STRICT_FILE);
    let state = StrictState {
        anchor: ANCHOR.to_string(),
        device: "utun7".to_string(),
        token: Some("15307889221735170211".to_string()),
        boot: BOOT.to_string(),
        flows: vec![(PUBLIC, Ipv4Addr::new(1, 1, 1, 1))],
        flows_lost: true,
    };
    sys::write_state(&path, &state).unwrap();
    assert_eq!(sys::read_state::<StrictState>(&path).unwrap(), Some(state.clone()));
    assert_eq!(live_record(&dir, BOOT, false).unwrap(), Some(state.clone()));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary file is left");

    // After a restart of the machine the record says nothing any more.
    assert_eq!(live_record(&dir, "another-boot", false).unwrap(), None);
    assert!(path.exists(), "looking does not remove it");
    // A boot that cannot be identified: the record is taken at its word.
    assert!(live_record(&dir, "", false).unwrap().is_some());

    // A record of the earlier design (no flows): still read, so that its
    // rules are removed.
    std::fs::write(&path, format!(r#"{{"anchor":"{ANCHOR}","device":"utun4"}}"#)).unwrap();
    let old = live_record(&dir, BOOT, false).unwrap().unwrap();
    assert_eq!((old.device.as_str(), old.token, old.flows.len()), ("utun4", None, 0));

    // Records that must not be acted on: another anchor, a token that is
    // not a number, not JSON, a link to a good record.
    for forged in [
        r#"{"anchor":"com.apple/250.ApplicationFirewall","device":"utun4"}"#.to_string(),
        format!(r#"{{"anchor":"{ANCHOR}","device":"utun4","token":"-d"}}"#),
        "{not json".to_string(),
    ] {
        std::fs::write(&path, &forged).unwrap();
        assert_eq!(live_record(&dir, BOOT, false).unwrap(), None, "{forged}");
        assert!(path.exists());
        assert_eq!(live_record(&dir, BOOT, true).unwrap(), None);
        assert!(!path.exists(), "discarded: {forged}");
    }
    let elsewhere = dir.join("elsewhere.json");
    sys::write_state(&elsewhere, &state).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert_eq!(live_record(&dir, BOOT, false).unwrap(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_public_queries_read_the_record() {
    let dir = temp_dir("strict-public");
    assert!(!strict_active(&dir));
    let state = StrictState {
        anchor: ANCHOR.to_string(),
        device: "utun7".to_string(),
        token: None,
        boot: boot_session(),
        flows: Vec::new(),
        flows_lost: false,
    };
    sys::write_state(&dir.join(STRICT_FILE), &state).unwrap();
    assert!(strict_active(&dir));
    assert!(dir.join(STRICT_FILE).exists(), "asking changes nothing");
    if cfg!(target_os = "macos") {
        assert!(!boot_session().is_empty());
        sys::write_state(&dir.join(STRICT_FILE), &StrictState { boot: "the-boot-before".into(), ..state }).unwrap();
        assert!(!strict_active(&dir));
    }
    // Asking pf whether the anchor holds rules: an error when pf cannot be
    // asked, otherwise what the anchor lists.
    let pf = FakePf::new();
    assert!(!loaded_with(&*pf).unwrap());
    strict_on(&pf, &dir).start(&call()).unwrap();
    assert!(loaded_with(&*pf).unwrap());
    pf.fail("pfctl -s info");
    assert!(loaded_with(&*pf).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// P5-11: a removal that does not finish
// ---------------------------------------------------------------------------

/// A run with two steered flows on record, and its token.
fn steered(pf: &Arc<FakePf>, dir: &Path) -> (Strict, String) {
    let strict = strict_on(pf, dir);
    strict.start(&call()).unwrap();
    strict.foreign_source(PUBLIC, Ipv4Addr::new(1, 1, 1, 1));
    strict.foreign_source(PUBLIC, Ipv4Addr::new(8, 8, 8, 8));
    strict.record_flows();
    let token = pf.tokens()[0].clone();
    pf.take_log();
    (strict, token)
}

const KILL_ONE: &str = "pfctl -k 203.0.113.7 -k 1.1.1.1";
const KILL_EIGHT: &str = "pfctl -k 203.0.113.7 -k 8.8.8.8";

#[test]
fn each_step_that_fails_is_reported_kept_on_record_and_finished_by_the_next_attempt() {
    let (one, eight) = (Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8));
    for how in [Failure::Simulated, Failure::Denied, Failure::TimedOut, Failure::NotRun] {
        // The anchor cannot be emptied: nothing else is touched.
        let dir = temp_dir("strict-fail-flush");
        let pf = FakePf::new();
        let (strict, token) = steered(&pf, &dir);
        pf.fail_as(FLUSH, how);
        let outcome = strict.clear();
        let Cleanup::Failed { left, why } = &outcome else { panic!("{how:?}: {outcome:?}") };
        assert_eq!(*left, Leftover { rules: true, token: Some(token.clone()), flows: vec![(PUBLIC, one), (PUBLIC, eight)], record: false });
        assert!(why.contains("emptying the anchor"), "{why}");
        assert_eq!(pf.take_log(), vec![LIST, FLUSH], "{how:?}");
        assert!(!pf.rules().is_empty() && pf.tokens() == vec![token.clone()]);
        assert_eq!(saved(&dir).token.as_ref(), Some(&token));
        assert_eq!(saved(&dir).flows.len(), 2);
        assert!(outcome.clone().into_result().is_err());
        pf.mend();
        assert_eq!(strict.clear(), Cleanup::Done { already_gone: vec![] });
        assert_eq!(pf.take_log(), vec![LIST, FLUSH, KILL_ONE, KILL_EIGHT, &format!("pfctl -X {token}")]);
        assert!(pf.rules().is_empty() && pf.tokens().is_empty() && !dir.join(STRICT_FILE).exists());
        assert_eq!(strict.clear(), Cleanup::Nothing);
        let _ = std::fs::remove_dir_all(&dir);

        // One kill fails: the rest goes on; only that pair is left, and the
        // retry kills only that pair and releases nothing twice.
        let dir = temp_dir("strict-fail-kill");
        let pf = FakePf::new();
        let (strict, token) = steered(&pf, &dir);
        pf.fail_as(KILL_ONE, how);
        let outcome = strict.clear();
        let Cleanup::Partial { left, why } = &outcome else { panic!("{how:?}: {outcome:?}") };
        assert_eq!(*left, Leftover { flows: vec![(PUBLIC, one)], ..Leftover::default() });
        assert!(why.contains("killing the states from 203.0.113.7 to 1.1.1.1"), "{why}");
        assert_eq!(pf.take_log(), vec![LIST, FLUSH, KILL_ONE, KILL_EIGHT, &format!("pfctl -X {token}")]);
        assert!(pf.tokens().is_empty());
        assert_eq!((saved(&dir).flows, saved(&dir).token), (vec![(PUBLIC, one)], None));
        pf.mend();
        // Through the same handle (its own list of flows must not bring the
        // killed pair back) and then, had it gone, through `strict_clear`.
        assert_eq!(strict.clear(), Cleanup::Done { already_gone: vec![] });
        assert_eq!(pf.take_log(), vec![LIST, FLUSH, KILL_ONE]);
        assert!(!dir.join(STRICT_FILE).exists());
        assert_eq!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Nothing);
        let _ = std::fs::remove_dir_all(&dir);

        // The reference cannot be released (pf still has it).
        let dir = temp_dir("strict-fail-release");
        let pf = FakePf::new();
        let (_strict, token) = steered(&pf, &dir);
        let release = format!("pfctl -X {token}");
        pf.fail_as(&release, how);
        let outcome = clear_with(&*pf, &dir, BOOT, &[]);
        let Cleanup::Partial { left, why } = &outcome else { panic!("{how:?}: {outcome:?}") };
        assert_eq!(*left, Leftover { token: Some(token.clone()), ..Leftover::default() });
        assert!(why.contains("releasing the pf enable reference"), "{why}");
        assert_eq!(pf.tokens(), vec![token.clone()]);
        assert_eq!((saved(&dir).flows.len(), saved(&dir).token.as_ref()), (0, Some(&token)));
        // pf was asked whether the reference is gone, and it is not.
        assert_eq!(pf.take_log()[4..], [release.clone(), "pfctl -s info".to_string()]);
        pf.mend();
        assert_eq!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Done { already_gone: vec![] });
        assert_eq!(pf.take_log(), vec![LIST, FLUSH, &release], "no kill a second time");
        assert!(pf.tokens().is_empty() && !dir.join(STRICT_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_record_that_cannot_be_removed_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("strict-fail-record");
    let pf = FakePf::new();
    let (_strict, token) = steered(&pf, &dir);
    // The directory cannot be written: the record can be read, not
    // updated or removed.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let outcome = clear_with(&*pf, &dir, BOOT, &[]);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let Cleanup::Partial { left, why } = &outcome else { panic!("{outcome:?}") };
    assert_eq!(*left, Leftover { record: true, ..Leftover::default() });
    assert!(why.contains("pf is clean"), "{why}");
    assert!(pf.rules().is_empty() && pf.tokens().is_empty());
    // The retry finishes. The record could not be brought up to date, so
    // it still lists the flows and the reference: the kills run again
    // (nothing is left to kill), the reference counts as gone.
    pf.take_log();
    let outcome = clear_with(&*pf, &dir, BOOT, &[]);
    assert_eq!(outcome, Cleanup::Done { already_gone: vec![format!("the pf enable reference {token}")] });
    assert!(!dir.join(STRICT_FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_reference_pf_no_longer_holds_counts_as_gone_and_a_failure_does_not() {
    let gone = |prepare: &dyn Fn(&FakePf, &str)| {
        let dir = temp_dir("strict-token");
        let pf = FakePf::new();
        let (_strict, token) = steered(&pf, &dir);
        prepare(&pf, &token);
        let outcome = clear_with(&*pf, &dir, BOOT, &[]);
        let record = dir.join(STRICT_FILE).exists();
        let _ = std::fs::remove_dir_all(&dir);
        (outcome, record)
    };
    let released = Cleanup::Done { already_gone: vec![format!("the pf enable reference {}", 15307889221735170211u64)] };
    // Somebody ran `pfctl -d`: pf is off, every reference gone.
    assert_eq!(gone(&|pf, _| pf.disable_by_somebody()), (released.clone(), false));
    // ...and then switched pf on again: on, but not by our reference.
    assert_eq!(
        gone(&|pf, _| {
            pf.disable_by_somebody();
            pf.enable_by_somebody();
        }),
        (released.clone(), false)
    );
    // pfctl's own words for an unknown reference, whatever pf's state.
    assert_eq!(gone(&|pf, token| pf.fail_as(&format!("pfctl -X {token}"), Failure::UnknownToken)), (released.clone(), false));
    // Words that are not known, while pf is off: off means no reference.
    assert_eq!(
        gone(&|pf, token| {
            pf.disable_by_somebody();
            pf.fail_as(&format!("pfctl -X {token}"), Failure::Denied);
        }),
        (released, false)
    );
    // A failure, with pf on: not gone.
    let (outcome, record) = gone(&|pf, token| pf.fail_as(&format!("pfctl -X {token}"), Failure::Denied));
    assert!(matches!(outcome, Cleanup::Partial { left, .. } if left.token.is_some()) && record);
    // A failure, and pf cannot be asked: not gone either.
    let (outcome, record) = gone(&|pf, token| {
        pf.fail_as(&format!("pfctl -X {token}"), Failure::TimedOut);
        pf.fail_as("pfctl -s info", Failure::TimedOut);
    });
    assert!(matches!(outcome, Cleanup::Partial { left, .. } if left.token.is_some()) && record);
}

#[test]
fn a_record_with_pf_already_clean_and_rules_without_a_record() {
    // The record is there, pf holds nothing of it any more (anchor flushed
    // and pf switched off by somebody): done, the record goes.
    let dir = temp_dir("strict-clean");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    let token = pf.tokens()[0].clone();
    pf.flush_by_somebody();
    pf.disable_by_somebody();
    pf.take_log();
    let outcome = clear_with(&*pf, &dir, BOOT, &[]);
    assert_eq!(outcome, Cleanup::Done { already_gone: vec![format!("the pf enable reference {token}")] });
    assert_eq!(pf.take_log(), vec![LIST, FLUSH, &format!("pfctl -X {token}")]);
    assert!(!dir.join(STRICT_FILE).exists());
    assert_eq!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Nothing);

    // Rules in the anchor and no record (it was lost): the record says
    // nothing is there, pf says otherwise. Removing finds them all the same.
    let pf = FakePf::new();
    strict_on(&pf, &dir).start(&call()).unwrap();
    std::fs::remove_file(dir.join(STRICT_FILE)).unwrap();
    assert!(!strict_active_with(&dir));
    assert!(loaded_with(&*pf).unwrap());
    // If emptying the anchor fails then, a record is written so that the
    // next attempt (and the status) knows.
    pf.fail_as(FLUSH, Failure::Denied);
    assert!(matches!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Failed { left, .. } if left.rules && left.token.is_none()));
    assert!(strict_active_with(&dir));
    pf.mend();
    assert_eq!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Done { already_gone: vec![] });
    assert!(!loaded_with(&*pf).unwrap() && !strict_active_with(&dir));
    // The reference of the run whose record was lost is not known, so it
    // is not released: pf stays on until the machine restarts.
    assert_eq!(pf.tokens().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_crash_between_the_steps_leaves_a_record_of_what_is_left() {
    let dir = temp_dir("strict-crash-steps");
    let pf = FakePf::new();
    let (_strict, token) = steered(&pf, &dir);
    pf.watch(&dir);
    assert_eq!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Done { already_gone: vec![] });
    let seen = pf.watched();
    let at = |line: &str| seen.iter().find(|(l, _)| l == line).unwrap().1.clone();
    let both = vec![(PUBLIC, Ipv4Addr::new(1, 1, 1, 1)), (PUBLIC, Ipv4Addr::new(8, 8, 8, 8))];
    // Up to and during the kills the record is as it was.
    for line in [LIST, FLUSH, KILL_ONE, KILL_EIGHT] {
        let record = at(line).unwrap();
        assert_eq!((record.flows, record.token), (both.clone(), Some(token.clone())), "{line}");
    }
    // At the release the kills are off the record.
    let release = format!("pfctl -X {token}");
    let before_release = at(&release).unwrap();
    assert_eq!((before_release.flows.clone(), before_release.token.clone()), (vec![], Some(token.clone())));

    // A crash at that moment, and the next attempt: no kill again.
    sys::write_state(&dir.join(STRICT_FILE), &before_release).unwrap();
    pf.take_log();
    // (pf has released it by now in this replay, so it counts as gone.)
    assert!(clear_with(&*pf, &dir, BOOT, &[]).is_complete());
    assert_eq!(pf.take_log(), vec![LIST, FLUSH, release.as_str()]);

    // A crash after the release and before the record went: nothing to
    // release again.
    sys::write_state(&dir.join(STRICT_FILE), &StrictState { token: None, ..before_release }).unwrap();
    assert_eq!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Done { already_gone: vec![] });
    assert_eq!(pf.take_log(), vec![LIST, FLUSH]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_start_does_not_overwrite_what_an_earlier_removal_left() {
    let dir = temp_dir("strict-start-left");
    let pf = FakePf::new();
    let (crashed, token) = steered(&pf, &dir);
    drop(crashed);
    let release = format!("pfctl -X {token}");
    pf.fail_as(&release, Failure::Denied);
    let next = strict_on(&pf, &dir);
    let e = next.start(&call()).unwrap_err();
    assert!(e.to_string().contains("could not be removed") && e.to_string().contains(&release[6..]), "{e}");
    assert_eq!(saved(&dir).token.as_ref(), Some(&token), "the record still names the old reference");
    assert_eq!(pf.tokens(), vec![token.clone()], "and nothing new was enabled");
    pf.mend();
    let next = strict_on(&pf, &dir);
    next.start(&call()).unwrap();
    assert_eq!(pf.tokens().len(), 1);
    assert_ne!(pf.tokens()[0], token);

    // The same when the leftover appears while a run has loaded nothing
    // yet: its first load finishes the removal before writing its record.
    let pf = FakePf::new();
    let mut strict = strict_on(&pf, &dir);
    let _ = std::fs::remove_file(dir.join(STRICT_FILE));
    strict.retry_after = Duration::ZERO;
    strict.start(&StrictScope::default()).unwrap();
    let stale = StrictState {
        anchor: ANCHOR.to_string(),
        device: "utun3".to_string(),
        token: Some("42".to_string()),
        boot: BOOT.to_string(),
        flows: Vec::new(),
        flows_lost: false,
    };
    pf.state.lock().unwrap().tokens.push("42".to_string());
    sys::write_state(&dir.join(STRICT_FILE), &stale).unwrap();
    pf.fail_as("pfctl -X 42", Failure::Denied);
    assert!(strict.set_scope(&call()).is_err());
    assert_eq!(saved(&dir), stale);
    assert!(pf.rules().is_empty());
    pf.mend();
    strict.set_scope(&call()).unwrap();
    assert!(!pf.tokens().contains(&"42".to_string()));
    assert_eq!(saved(&dir).device, "utun7");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clearing_while_the_scope_is_being_set() {
    let dir = temp_dir("strict-race");
    let pf = FakePf::new();
    let strict = Arc::new(strict_on(&pf, &dir));
    strict.start(&call()).unwrap();
    let setter = {
        let strict = strict.clone();
        std::thread::spawn(move || {
            let (other, call) = (sockets(&[udp(PUBLIC, 49981)]), call());
            let mut refused = 0;
            for n in 0..200 {
                if strict.set_scope(if n % 2 == 0 { &other } else { &call }).is_err() {
                    refused += 1;
                }
            }
            refused
        })
    };
    std::thread::sleep(Duration::from_millis(2));
    let outcome = strict.clear();
    let refused = setter.join().unwrap();
    assert!(outcome.is_complete(), "{outcome:?}");
    // Whatever ran before the removal, nothing is in pf after it, and
    // nothing gets in later.
    assert!(pf.rules().is_empty() && pf.tokens().is_empty() && !dir.join(STRICT_FILE).exists());
    assert!(refused > 0 || strict.set_scope(&call()).is_err());
    assert!(strict.set_scope(&call()).is_err());
    assert!(pf.rules().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn what_is_left_is_said_with_the_commands_that_remove_it() {
    let left = Leftover {
        rules: true,
        token: Some("15307889221735170211".to_string()),
        flows: vec![(PUBLIC, Ipv4Addr::new(1, 1, 1, 1))],
        record: true,
    };
    assert_eq!(
        left.commands(),
        vec![
            "sudo /sbin/pfctl -a com.apple/250.Ferry -F all",
            "sudo /sbin/pfctl -k 203.0.113.7 -k 1.1.1.1",
            "sudo /sbin/pfctl -X 15307889221735170211",
        ]
    );
    let text = Cleanup::Partial { left, why: "releasing failed".into() }.to_string();
    assert!(text.contains("partly") && text.contains("releasing failed") && text.contains("sudo /sbin/pfctl -X "), "{text}");
    assert_eq!(Cleanup::Nothing.into_result().unwrap(), false);
    assert_eq!(Cleanup::Done { already_gone: vec![] }.into_result().unwrap(), true);
}

#[test]
fn missing_record_and_failed_inspection_are_not_a_clean_firewall() {
    let dir = temp_dir("missing-inspection");
    let pf = FakePf::new();
    let strict = strict_on(&pf, &dir);
    strict.start(&call()).unwrap();
    std::fs::remove_file(dir.join(STRICT_FILE)).unwrap();
    pf.fail_as(LIST, Failure::TimedOut);
    assert!(matches!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Failed { left, .. } if left.rules));
    assert!(!pf.rules().is_empty());
    pf.mend();
    assert!(matches!(clear_with(&*pf, &dir, BOOT, &[]), Cleanup::Done { .. }));
    assert!(pf.rules().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}
