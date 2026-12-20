//! Strict mode's scope as the user sets it, and as the core hands it to the
//! tunnel.
//!
//! Strict mode (`ferry-tun`'s `strict` module) steers into the tunnel only
//! what its scope names: sockets of selected programs and static
//! destinations. The user names programs (`strictApps`) and destinations
//! (`strictTargets`); pf matches packets, not programs, so the programs are
//! turned into their sockets here, by reading the kernel's socket tables
//! (`process::sockets_where`) every second while TUN runs with strict mode
//! on. A socket counts when its owner (or the program it was opened for)
//! matches a selected program and it is bound to a specific IPv4 address
//! that is not loopback and not the tunnel's own network: those are the
//! sockets that leave by a physical interface past the tunnel's routes.
//! Ferry's own sockets are never put in the scope.
//!
//! Everything here is plain data and runs in every build; the conversion to
//! `ferry_tun` types is behind the `full` feature.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use ferry_common::Network;
use serde::{Deserialize, Serialize};

use crate::process::OwnedSocket;

/// The most programs the user may select.
pub const MAX_APPS: usize = 64;
/// The most targets the user may list.
pub const MAX_TARGETS: usize = 64;
/// The most rules the targets may come to on one interface; the same limit
/// `ferry-tun` enforces, checked here first so the user gets a clear message.
pub const MAX_TARGET_RULES: usize = 256;

/// How often the socket tables are read while strict mode has programs to
/// follow. A scan costs about 0.2 ms with a couple of hundred sockets (see
/// the `socket_scan_cost` bench in `process.rs`), so there is no reason to
/// look less often.
pub const SCAN_EVERY: Duration = Duration::from_secs(1);
/// How often pf is asked whether the rules are really in effect (runs
/// pfctl). The status shown in between is the last answer.
pub const STATUS_EVERY: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------- settings

/// One static target as the user writes it (settings and API).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetSetting {
    /// `tcp`, `udp` or `both`.
    pub proto: String,
    /// IPv4 networks (`20.0.0.0/8`) or addresses; empty means any.
    pub networks: Vec<String>,
    /// Ports (`3478`) or inclusive ranges (`50000-60000`); empty means any.
    pub ports: Vec<String>,
}

impl Default for TargetSetting {
    fn default() -> Self {
        TargetSetting { proto: "both".into(), networks: Vec::new(), ports: Vec::new() }
    }
}

/// A target, parsed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    pub tcp: bool,
    pub udp: bool,
    pub networks: Vec<(Ipv4Addr, u8)>,
    pub ports: Vec<(u16, u16)>,
}

impl Target {
    /// How many pf rules it makes on one interface.
    fn rules(&self) -> usize {
        (self.tcp as usize + self.udp as usize) * self.networks.len().max(1) * self.ports.len().max(1)
    }
}

fn parse_network(text: &str) -> Result<(Ipv4Addr, u8), String> {
    let (addr, prefix) = match text.split_once('/') {
        Some((addr, prefix)) => {
            let prefix: u8 = prefix.trim().parse().map_err(|_| format!("「{text}」的前缀长度不是 0 到 32 的数"))?;
            (addr.trim(), prefix)
        }
        None => (text, 32),
    };
    if prefix > 32 {
        return Err(format!("「{text}」的前缀长度不是 0 到 32 的数"));
    }
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            Ok((Ipv4Addr::from(u32::from(ip) & mask), prefix))
        }
        Ok(IpAddr::V6(_)) => Err(format!("「{text}」是 IPv6 地址；严格模式只处理 IPv4")),
        Err(_) => Err(format!("「{text}」不是 IPv4 地址或网段（例如 20.0.0.0/8）")),
    }
}

fn parse_port(text: &str) -> Result<u16, String> {
    match text.trim().parse::<u16>() {
        Ok(port) if port > 0 => Ok(port),
        _ => Err(format!("「{text}」不是 1 到 65535 之间的端口")),
    }
}

fn parse_ports(text: &str) -> Result<(u16, u16), String> {
    let (low, high) = match text.split_once('-') {
        Some((low, high)) => (parse_port(low)?, parse_port(high)?),
        None => {
            let port = parse_port(text)?;
            (port, port)
        }
    };
    if low > high {
        return Err(format!("端口范围「{text}」前面的数比后面的大"));
    }
    Ok((low, high))
}

/// Parses one target. A target has to narrow something: one with neither a
/// network nor a port would steer everything, and is refused (so is one
/// whose only networks are wider than /8, which is "everything" in pieces).
pub fn parse_target(setting: &TargetSetting) -> Result<Target, String> {
    let (tcp, udp) = match setting.proto.trim().to_ascii_lowercase().as_str() {
        "tcp" => (true, false),
        "udp" => (false, true),
        "both" | "" => (true, true),
        other => return Err(format!("协议「{other}」只能是 tcp、udp 或 both")),
    };
    let networks = setting
        .networks
        .iter()
        .map(|n| n.trim())
        .filter(|n| !n.is_empty())
        .map(parse_network)
        .collect::<Result<Vec<_>, _>>()?;
    let ports = setting
        .ports
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(parse_ports)
        .collect::<Result<Vec<_>, _>>()?;
    let any_network = networks.is_empty() || networks.iter().any(|(_, prefix)| *prefix == 0);
    let any_port = ports.is_empty() || ports.iter().any(|range| *range == (1, u16::MAX));
    if any_network && any_port {
        return Err("既没有限定网段也没有限定端口，会把所有流量都导入虚拟网卡，不能使用".to_string());
    }
    if any_port {
        if let Some((addr, prefix)) = networks.iter().find(|(_, prefix)| *prefix < 8) {
            return Err(format!("网段 {addr}/{prefix} 太大，不限端口时至少要 /8"));
        }
    }
    Ok(Target { tcp, udp, networks, ports })
}

/// Checks the user's targets and returns them tidied up (blank entries
/// dropped, spaces trimmed, protocol in lower case) together with their
/// parsed form. The message names the target that is wrong.
pub fn check_targets(targets: &[TargetSetting]) -> Result<(Vec<TargetSetting>, Vec<Target>), String> {
    if targets.len() > MAX_TARGETS {
        return Err(format!("目标最多 {MAX_TARGETS} 个"));
    }
    let mut tidy = Vec::new();
    let mut parsed = Vec::new();
    for (i, setting) in targets.iter().enumerate() {
        let target = parse_target(setting).map_err(|why| format!("第 {} 个目标：{why}", i + 1))?;
        let clean = |list: &[String]| list.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        let proto = match (target.tcp, target.udp) {
            (true, false) => "tcp",
            (false, true) => "udp",
            _ => "both",
        };
        tidy.push(TargetSetting { proto: proto.into(), networks: clean(&setting.networks), ports: clean(&setting.ports) });
        parsed.push(target);
    }
    let rules: usize = parsed.iter().map(Target::rules).sum();
    if rules > MAX_TARGET_RULES {
        return Err(format!("这些目标合起来要 {rules} 条防火墙规则，最多 {MAX_TARGET_RULES} 条；请合并网段或端口"));
    }
    Ok((tidy, parsed))
}

/// Checks the user's program list: names as the connections list shows
/// them, or full paths. Blank entries are dropped, and an entry that differs
/// from an earlier one only in case is a duplicate.
pub fn check_apps(apps: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for app in apps {
        let app = app.trim();
        if app.is_empty() || out.iter().any(|have| have.eq_ignore_ascii_case(app)) {
            continue;
        }
        if app.contains('/') && !app.starts_with('/') {
            return Err(format!("「{app}」：完整路径要以 / 开头；只写程序名时不要带 /"));
        }
        out.push(app.to_string());
    }
    if out.len() > MAX_APPS {
        return Err(format!("程序最多 {MAX_APPS} 个"));
    }
    Ok(out)
}

/// Whether a program is one of `apps`: by file name, compared like
/// `PROCESS-NAME` (whole name, ignoring case), or by full path when the
/// entry is one (starts with `/`; compared exactly, like `PROCESS-PATH`).
pub fn app_matches(apps: &[String], name: &str, path: &str) -> Option<usize> {
    apps.iter().position(|app| {
        if app.starts_with('/') {
            !path.is_empty() && app == path
        } else {
            !name.is_empty() && app.eq_ignore_ascii_case(name)
        }
    })
}

// ---------------------------------------------------------------- scope

/// A transport protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }

    fn of(network: Network) -> Proto {
        match network {
            Network::Tcp => Proto::Tcp,
            Network::Udp => Proto::Udp,
        }
    }
}

/// What strict mode is to steer, with the program behind each socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// Sorted, each once.
    pub sockets: Vec<(Proto, SocketAddrV4)>,
    pub targets: Vec<Target>,
    /// The selected program each socket belongs to, for the status.
    pub owners: BTreeMap<(Proto, SocketAddrV4), String>,
    pub shared: usize,
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty() && self.targets.is_empty()
    }
}

/// The address of a socket that could be steered: a specific IPv4 address
/// (an IPv4-mapped one counts) that is not the wildcard, loopback,
/// multicast or broadcast, nor inside the tunnel's own network (those
/// sockets are in the tunnel already), with a port.
pub fn steerable(local: SocketAddr, tunnel: Option<(Ipv4Addr, u8)>) -> Option<SocketAddrV4> {
    let IpAddr::V4(ip) = local.ip().to_canonical() else {
        return None;
    };
    if local.port() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
        return None;
    }
    if let Some((network, prefix)) = tunnel {
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) };
        if u32::from(ip) & mask == u32::from(network) & mask {
            return None;
        }
    }
    Some(SocketAddrV4::new(ip, local.port()))
}

/// Builds the scope from the socket tables: the sockets of the selected
/// programs (by the owner, or by the program the socket was opened for)
/// whose address is [`steerable`], never one of `own_pid`, plus the
/// targets.
pub fn build_scope(
    apps: &[String],
    targets: &[Target],
    sockets: &[OwnedSocket],
    tunnel: Option<(Ipv4Addr, u8)>,
    own_pid: u32,
) -> Scope {
    let mut owners = BTreeMap::new();
    let mut selected_owners = std::collections::BTreeSet::new();
    let mut excluded = Vec::new();
    if !apps.is_empty() {
        for socket in sockets {
            let Some(local) = steerable(socket.local, tunnel) else { continue };
            let key = (Proto::of(socket.network), local);
            // A duplicate row may lack the path. A matching observation
            // for that exact sender and delegation still identifies it.
            let sender = (key, socket.pid, socket.origin.as_ref());
            // PF only sees the endpoint. If ANY socket with the same key
            // belongs to us or to an unselected program, leave it alone.
            if socket.pid == own_pid {
                excluded.push(sender);
                continue;
            }
            let program = if app_matches(apps, &socket.name, &socket.path).is_some() {
                socket.name.clone()
            } else if let Some((name, _)) = socket.origin.as_ref().filter(|(n, p)| app_matches(apps, n, p).is_some()) {
                if socket.name.is_empty() { name.clone() } else { format!("{name}（经 {}）", socket.name) }
            } else {
                excluded.push(sender);
                continue;
            };
            selected_owners.insert(sender);
            owners.entry(key).or_insert(program);
        }
    }
    let selected = owners.len();
    for sender in excluded {
        if !selected_owners.contains(&sender) {
            owners.remove(&sender.0);
        }
    }
    let shared = selected - owners.len();
    let mut targets = targets.to_vec();
    targets.sort();
    targets.dedup();
    Scope { sockets: owners.keys().copied().collect(), targets, owners, shared }
}

/// How old a reading of the socket tables, made for a connection's lookup,
/// may be and still serve a scan. A socket opened since is picked up by the
/// next scan, as it would be if it had opened just after this one.
const SCAN_REUSE: Duration = Duration::from_millis(500);

/// Reads the socket tables for the programs in `apps`. Blocking; about
/// 0.2 ms with a couple of hundred sockets, nothing when a lookup read them
/// within the last [`SCAN_REUSE`].
pub fn scan(apps: &[String], targets: &[Target], tunnel: Option<(Ipv4Addr, u8)>) -> Scope {
    if apps.is_empty() {
        return build_scope(apps, targets, &[], tunnel, std::process::id());
    }
    let now = std::time::Instant::now();
    let since = now.checked_sub(SCAN_REUSE).unwrap_or(now);
    let sockets = crate::process::sockets_where_since(|_, local| steerable(local, tunnel).is_some(), since);
    build_scope(apps, targets, &sockets, tunnel, std::process::id())
}

/// The tunnel's network from the fake-address range (`198.18.0.1/16`).
pub fn tunnel_network(range: &str) -> Option<(Ipv4Addr, u8)> {
    parse_network(range).ok()
}

// ---------------------------------------------------------------- status

/// One steered socket, for the status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SocketView {
    pub program: String,
    pub proto: String,
    pub local: String,
}

/// What strict mode is really doing, as shown under `tun.strict` in
/// `/ferry/status`. `in_effect` comes from pf, never from the switch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StrictView {
    /// The switch: strict mode is asked for.
    pub enabled: bool,
    /// pf holds and acts on exactly the rules the scope calls for (as of
    /// the last look). False whenever TUN is not running with strict mode.
    pub in_effect: bool,
    /// Steering rules pf listed at the last look.
    pub rules: usize,
    /// The sockets the rules name, with their programs.
    pub sockets: Vec<SocketView>,
    /// The targets the rules name, in normal form.
    pub targets: Vec<String>,
    /// Entries that could not be turned into rules, with the reason.
    pub skipped: Vec<String>,
    /// Why it is not in effect.
    pub error: Option<String>,
    /// Programs selected and targets listed (from the settings).
    pub apps: usize,
    pub target_count: usize,
    /// Rules of a run that did not end properly are still loaded while no
    /// tunnel runs (read from the record, not from pf).
    pub leftover: bool,
    /// Why strict mode switched itself off, if it did.
    pub switched_off: Option<String>,
    /// Removing strict mode's pf rules did not finish: which step failed,
    /// what is still in pf, and the commands that remove it by hand. Tried
    /// again on [`CleanupRetry`]'s schedule while no tunnel runs.
    pub cleanup: Option<String>,
    /// Seconds since pf was last asked; absent before the first look.
    pub checked_ago: Option<u64>,
}

/// When to read the socket tables and when to ask pf, kept apart from the
/// loop that does it so that it can be tested without waiting.
#[derive(Debug, Default)]
pub struct Cadence {
    last_status: Option<Instant>,
    /// The scope last handed to the tunnel.
    pushed: Option<Scope>,
    /// What was last logged about the state, so that it is said once.
    pub logged: String,
    /// When to try again to remove rules whose removal did not finish.
    /// Outlives [`Cadence::reset`]: that is when it is needed.
    pub cleanup: CleanupRetry,
}

/// The first retry of a removal of strict mode's pf rules that did not
/// finish comes this long after the failure...
pub const CLEANUP_RETRY_FIRST: Duration = Duration::from_secs(10);
/// ...each one after that twice as long after the last, up to this.
pub const CLEANUP_RETRY_MAX: Duration = Duration::from_secs(300);

/// The schedule for trying again to remove strict mode's pf rules.
#[derive(Debug, Default)]
pub struct CleanupRetry {
    next: Option<Instant>,
    wait: Duration,
}

impl CleanupRetry {
    /// Whether to try now. The first call after a failure only sets the
    /// clock: the failure was itself an attempt.
    pub fn due(&mut self, now: Instant) -> bool {
        match self.next {
            None => {
                self.wait = CLEANUP_RETRY_FIRST;
                self.next = Some(now + self.wait);
                false
            }
            Some(at) => now >= at,
        }
    }

    /// The attempt failed again: the next one comes later.
    pub fn failed(&mut self, now: Instant) {
        self.wait = (self.wait * 2).clamp(CLEANUP_RETRY_FIRST, CLEANUP_RETRY_MAX);
        self.next = Some(now + self.wait);
    }

    /// Nothing is left to remove.
    pub fn reset(&mut self) {
        *self = CleanupRetry::default();
    }
}

impl Cadence {
    /// Strict mode is not running (TUN off or strict off): forget what was
    /// pushed, so that the next run starts afresh.
    pub fn reset(&mut self) {
        *self = Cadence { cleanup: std::mem::take(&mut self.cleanup), ..Cadence::default() };
    }

    /// Whether the socket tables need reading at all: only with programs
    /// to follow.
    pub fn needs_scan(apps: &[String]) -> bool {
        !apps.is_empty()
    }

    /// Whether `scope` has to be handed to the tunnel. A scope that names
    /// something is handed over on every tick: that is cheap when it is
    /// unchanged (a look at the interface list) and retries a load that
    /// failed. An empty one only when it differs from the last, which takes
    /// out the rules of the last non-empty one.
    pub fn should_push(&self, scope: &Scope) -> bool {
        !scope.is_empty() || self.pushed.as_ref() != Some(scope)
    }

    pub fn pushed(&mut self, scope: Scope) {
        self.pushed = Some(scope);
    }

    /// The scope last handed over: which programs own the sockets.
    pub fn last(&self) -> Option<&Scope> {
        self.pushed.as_ref()
    }

    /// Whether pf is due to be asked again.
    pub fn status_due(&self, now: Instant) -> bool {
        self.last_status.is_none_or(|at| now.duration_since(at) >= STATUS_EVERY)
    }

    pub fn status_taken(&mut self, now: Instant) {
        self.last_status = Some(now);
    }

    pub fn status_age(&self, now: Instant) -> Option<u64> {
        self.last_status.map(|at| now.duration_since(at).as_secs())
    }
}

#[cfg(feature = "full")]
pub use tun::cleanup_reason;

#[cfg(feature = "full")]
mod tun {
    use super::*;
    use ferry_tun::{Cleanup, SteerProto, SteerSocket, SteerTarget, StrictScope, StrictStatus};

    impl Scope {
        pub fn to_tun(&self) -> StrictScope {
            StrictScope {
                sockets: self
                    .sockets
                    .iter()
                    .map(|(proto, local)| SteerSocket {
                        proto: match proto {
                            Proto::Tcp => SteerProto::Tcp,
                            Proto::Udp => SteerProto::Udp,
                        },
                        local: *local,
                    })
                    .collect(),
                targets: self
                    .targets
                    .iter()
                    .map(|t| SteerTarget { tcp: t.tcp, udp: t.udp, networks: t.networks.clone(), ports: t.ports.clone() })
                    .collect(),
            }
        }
    }

    /// What the user is told when removing strict mode's pf rules did not
    /// finish; `None` when nothing is left.
    pub fn cleanup_reason(outcome: &Cleanup) -> Option<String> {
        let (left, why, partly) = match outcome {
            Cleanup::Partial { left, why } => (left, why, true),
            Cleanup::Failed { left, why } => (left, why, false),
            Cleanup::Nothing | Cleanup::Done { .. } => return None,
        };
        let mut parts = Vec::new();
        if left.rules {
            parts.push("Ferry 锚点里的导流规则".to_string());
        }
        if let Some(token) = &left.token {
            parts.push(format!("Ferry 开启 pf 用的引用（token {token}）"));
        }
        if !left.flows.is_empty() {
            parts.push(format!("{} 对主机之间被导入隧道的连接状态", left.flows.len()));
        }
        if left.record {
            parts.push("恢复记录文件（pf 里已经清理干净）".to_string());
        }
        let mut commands = left.commands();
        if commands.len() > 6 {
            let more = commands.len() - 5;
            commands.truncate(5);
            commands.push(format!("……（另有 {more} 条）"));
        }
        let by_hand = if commands.is_empty() {
            String::new()
        } else {
            format!("；也可以在终端里手动执行：{}", commands.join("；"))
        };
        Some(format!(
            "严格模式的防火墙规则{}：{why}。还没清掉的：{}。Ferry 会定时重试{by_hand}；重启电脑也会清除",
            if partly { "只清理了一部分" } else { "没能清理" },
            parts.join("、"),
        ))
    }

    impl StrictView {
        /// Takes in what pf says, naming each socket's program from the
        /// scope it was made from.
        pub fn absorb(&mut self, status: &StrictStatus, scope: Option<&Scope>) {
            self.in_effect = status.in_effect;
            self.rules = status.rules;
            self.sockets = status
                .sockets
                .iter()
                .map(|s| {
                    let proto = match s.proto {
                        SteerProto::Tcp => Proto::Tcp,
                        SteerProto::Udp => Proto::Udp,
                    };
                    SocketView {
                        program: scope
                            .and_then(|scope| scope.owners.get(&(proto, s.local)))
                            .cloned()
                            .unwrap_or_default(),
                        proto: proto.name().to_string(),
                        local: s.local.to_string(),
                    }
                })
                .collect();
            self.targets = status.targets.iter().map(|t| t.to_string()).collect();
            self.skipped = status.skipped.clone();
            if let Some(n) = scope.map(|s| s.shared).filter(|&n| n > 0) {
                self.skipped.push(format!("{n} 个端口由多个程序共享，无法单独接管，已跳过应用规则"));
            }
            self.error = status.error.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(proto: &str, networks: &[&str], ports: &[&str]) -> TargetSetting {
        TargetSetting {
            proto: proto.into(),
            networks: networks.iter().map(|s| s.to_string()).collect(),
            ports: ports.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn socket(network: Network, local: &str, pid: u32, name: &str, path: &str) -> OwnedSocket {
        OwnedSocket { network, local: local.parse().unwrap(), pid, name: name.into(), path: path.into(), origin: None }
    }

    fn apps(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn targets_are_parsed_and_must_narrow_something() {
        let t = parse_target(&target("udp", &["20.222.121.7/24", "52.1.2.3"], &["3478", "50000-60000"])).unwrap();
        assert_eq!((t.tcp, t.udp), (false, true));
        assert_eq!(t.networks, [("20.222.121.0".parse().unwrap(), 24), ("52.1.2.3".parse().unwrap(), 32)], "masked");
        assert_eq!(t.ports, [(3478, 3478), (50000, 60000)]);
        let t = parse_target(&target("BOTH", &[], &["443"])).unwrap();
        assert_eq!((t.tcp, t.udp, t.networks.len()), (true, true, 0));
        assert!(parse_target(&target("tcp", &["10.0.0.0/8"], &[])).is_ok(), "a network alone narrows");

        let refused = |t: TargetSetting, needle: &str| {
            let why = parse_target(&t).unwrap_err();
            assert!(why.contains(needle), "{t:?}: {why}");
        };
        refused(target("udp", &[], &[]), "既没有限定网段也没有限定端口");
        refused(target("udp", &[" "], &[""]), "既没有限定网段也没有限定端口");
        refused(target("udp", &["0.0.0.0/0"], &[]), "既没有限定网段也没有限定端口");
        refused(target("tcp", &[], &["1-65535"]), "既没有限定网段也没有限定端口");
        refused(target("tcp", &["0.0.0.0/0"], &["1-65535"]), "既没有限定网段也没有限定端口");
        refused(target("udp", &["4.0.0.0/6"], &[]), "太大");
        assert!(parse_target(&target("udp", &["4.0.0.0/6"], &["53"])).is_ok(), "with a port it narrows");
        refused(target("icmp", &["1.2.3.4"], &[]), "只能是 tcp、udp 或 both");
        refused(target("udp", &["2001:db8::/32"], &[]), "IPv6");
        refused(target("udp", &["1.2.3.4/33"], &[]), "前缀");
        refused(target("udp", &["example.com"], &[]), "不是 IPv4");
        refused(target("udp", &[], &["0"]), "端口");
        refused(target("udp", &[], &["70000"]), "端口");
        refused(target("udp", &[], &["9-3"]), "比后面的大");
    }

    #[test]
    fn target_lists_are_checked_as_a_whole() {
        let (tidy, parsed) = check_targets(&[target(" UDP ", &[" 1.2.3.0/24 ", ""], &["3478"])]).unwrap();
        assert_eq!(tidy, [target("udp", &["1.2.3.0/24"], &["3478"])]);
        assert_eq!(parsed.len(), 1);
        let why = check_targets(&[target("udp", &["1.2.3.0/24"], &[]), target("tcp", &[], &[])]).unwrap_err();
        assert!(why.starts_with("第 2 个目标") && why.contains("不能使用"), "{why}");
        let wide: Vec<String> = (0..20).map(|i| format!("{i}.0.0.0/8")).collect();
        let ports: Vec<String> = (1..=10).map(|p| p.to_string()).collect();
        let why = check_targets(&[TargetSetting { proto: "both".into(), networks: wide, ports }]).unwrap_err();
        assert!(why.contains("400 条") && why.contains("最多 256"), "{why}");
        assert!(check_targets(&[]).unwrap().0.is_empty());
    }

    #[test]
    fn apps_are_tidied_and_checked() {
        assert_eq!(check_apps(&apps(&[" Safari ", "", "safari", "/Applications/Zoom.app/Contents/MacOS/zoom.us"])).unwrap(), apps(&["Safari", "/Applications/Zoom.app/Contents/MacOS/zoom.us"]));
        assert!(check_apps(&apps(&["MacOS/zoom"])).unwrap_err().contains("以 / 开头"));
        let many: Vec<String> = (0..=MAX_APPS).map(|i| format!("app{i}")).collect();
        assert!(check_apps(&many).is_err());
    }

    #[test]
    fn programs_match_by_name_ignoring_case_or_by_exact_path() {
        let list = apps(&["Google Chrome Helper", "/Applications/Zoom.app/Contents/MacOS/zoom.us"]);
        assert_eq!(app_matches(&list, "google chrome helper", "/x/Google Chrome Helper"), Some(0));
        assert_eq!(app_matches(&list, "Google Chrome", ""), None, "whole name only");
        assert_eq!(app_matches(&list, "Google Chrome Helper (GPU)", ""), None);
        assert_eq!(app_matches(&list, "zoom.us", "/Applications/Zoom.app/Contents/MacOS/zoom.us"), Some(1));
        assert_eq!(app_matches(&list, "zoom.us", "/tmp/zoom.us"), None, "a path entry matches the path only");
        assert_eq!(app_matches(&list, "", ""), None);
    }

    #[test]
    fn p54_never_steer_a_shared_endpoint_for_an_unselected_owner() {
        let a = socket(Network::Udp, "192.0.2.10:5001", 7, "Skydive", "");
        for (pid, name) in [(9, "other"), (42, "Skydive"), (10, "")] {
            let b = socket(Network::Udp, "192.0.2.10:5001", pid, name, "");
            for pair in [[a.clone(), b.clone()], [b, a.clone()]] {
                let scope = build_scope(&apps(&["Skydive"]), &[], &pair, None, 42);
                assert!(scope.sockets.is_empty(), "shared with {pid}");
                assert_eq!(scope.shared, 1);
            }
        }
        let unique = build_scope(&apps(&["Skydive"]), &[], &[a], None, 42);
        assert_eq!(unique.sockets.len(), 1);
    }

    #[test]
    fn the_scope_holds_the_specific_ipv4_sockets_of_selected_programs() {
        let me = 4242;
        let tunnel = tunnel_network("198.18.0.1/16");
        assert_eq!(tunnel, Some(("198.18.0.0".parse().unwrap(), 16)));
        let mut helper = socket(Network::Udp, "192.168.1.20:50001", 30, "com.apple.WebKit.Networking", "/S/WebKit");
        helper.origin = Some(("Safari".into(), "/Applications/Safari.app/Contents/MacOS/Safari".into()));
        let sockets = vec![
            socket(Network::Udp, "192.168.1.20:49980", 10, "zoom.us", "/Applications/zoom.us.app/Contents/MacOS/zoom.us"),
            socket(Network::Udp, "192.168.1.20:49980", 10, "zoom.us", ""), // seen twice: once in the scope
            socket(Network::Tcp, "192.168.1.20:52000", 10, "ZOOM.US", ""),
            socket(Network::Udp, "0.0.0.0:5353", 10, "zoom.us", ""),       // wildcard: the tunnel's routes apply
            socket(Network::Udp, "127.0.0.1:6000", 10, "zoom.us", ""),     // loopback
            socket(Network::Udp, "[::1]:6001", 10, "zoom.us", ""),         // IPv6
            socket(Network::Udp, "[2001:db8::5]:6002", 10, "zoom.us", ""), // IPv6
            socket(Network::Tcp, "198.18.0.1:6003", 10, "zoom.us", ""),    // already in the tunnel
            socket(Network::Udp, "[::ffff:10.0.0.5]:6004", 10, "zoom.us", ""), // mapped IPv4 counts
            socket(Network::Udp, "192.168.1.20:7000", 11, "Telegram", ""), // not selected
            socket(Network::Udp, "192.168.1.20:7001", me, "zoom.us", ""),   // Ferry itself, whatever its name
            socket(Network::Udp, "192.168.1.20:7002", 12, "", ""),          // owner unknown
            helper,
        ];
        let scope = build_scope(&apps(&["Zoom.US", "Safari"]), &[], &sockets, tunnel, me);
        let expect: Vec<(Proto, SocketAddrV4)> = vec![
            (Proto::Tcp, "192.168.1.20:52000".parse().unwrap()),
            (Proto::Udp, "10.0.0.5:6004".parse().unwrap()),
            (Proto::Udp, "192.168.1.20:49980".parse().unwrap()),
            (Proto::Udp, "192.168.1.20:50001".parse().unwrap()),
        ];
        assert_eq!(scope.sockets, expect);
        assert_eq!(scope.owners[&(Proto::Udp, "192.168.1.20:49980".parse().unwrap())], "zoom.us");
        assert_eq!(scope.owners[&(Proto::Tcp, "192.168.1.20:52000".parse().unwrap())], "ZOOM.US");
        assert_eq!(scope.owners[&(Proto::Udp, "192.168.1.20:50001".parse().unwrap())], "Safari（经 com.apple.WebKit.Networking）");

        // By path.
        let scope = build_scope(&apps(&["/Applications/zoom.us.app/Contents/MacOS/zoom.us"]), &[], &sockets, tunnel, me);
        assert_eq!(scope.sockets, [(Proto::Udp, "192.168.1.20:49980".parse().unwrap())]);

        // No programs: no sockets, whatever the tables hold; targets pass through.
        let (_, targets) = check_targets(&[target("udp", &["20.0.0.0/8"], &["3478"])]).unwrap();
        let scope = build_scope(&[], &targets, &sockets, tunnel, me);
        assert!(scope.sockets.is_empty());
        assert_eq!(scope.targets, targets);
        assert!(!scope.is_empty());
        assert!(build_scope(&[], &[], &sockets, tunnel, me).is_empty());
    }

    #[test]
    fn steerable_addresses() {
        let t = tunnel_network("198.18.0.1/16");
        let s = |a: &str| steerable(a.parse().unwrap(), t);
        assert!(s("192.168.1.2:5000").is_some());
        assert!(s("192.168.1.2:0").is_none());
        assert!(s("0.0.0.0:5000").is_none());
        assert!(s("127.0.0.1:5000").is_none());
        assert!(s("224.0.0.251:5353").is_none());
        assert!(s("198.18.3.4:5000").is_none());
        assert!(s("198.19.3.4:5000").is_some(), "outside the /16");
        assert!(s("[fe80::1]:5000").is_none());
    }

    #[test]
    fn the_cadence_pushes_scopes_and_spaces_out_the_pf_status() {
        let mut cadence = Cadence::default();
        let empty = Scope::default();
        assert!(cadence.should_push(&empty), "the first empty scope goes over once");
        cadence.pushed(empty.clone());
        assert!(!cadence.should_push(&empty), "and not again");
        let (_, targets) = check_targets(&[target("udp", &[], &["3478"])]).unwrap();
        let some = build_scope(&[], &targets, &[], None, 1);
        assert!(cadence.should_push(&some));
        cadence.pushed(some.clone());
        assert!(cadence.should_push(&some), "a scope naming something goes over every tick (retries, interface changes)");
        assert!(cadence.should_push(&empty), "dropping everything is pushed");
        assert!(!Cadence::needs_scan(&[]) && Cadence::needs_scan(&apps(&["x"])));

        let t0 = Instant::now();
        assert!(cadence.status_due(t0));
        cadence.status_taken(t0);
        assert!(!cadence.status_due(t0 + Duration::from_secs(1)));
        assert!(!cadence.status_due(t0 + STATUS_EVERY - Duration::from_millis(1)));
        assert!(cadence.status_due(t0 + STATUS_EVERY));
        assert_eq!(cadence.status_age(t0 + Duration::from_secs(3)), Some(3));
        cadence.reset();
        assert!(cadence.status_due(t0) && cadence.last().is_none());
    }

    #[test]
    fn a_removal_that_did_not_finish_is_retried_ever_less_often() {
        let mut cadence = Cadence::default();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        // The failure was an attempt: the first look only starts the clock.
        assert!(!cadence.cleanup.due(t0));
        assert!(!cadence.cleanup.due(t0 + s(9)));
        cadence.reset();
        assert!(cadence.cleanup.due(t0 + s(10)), "the schedule outlives a reset of the cadence");
        let mut at = t0 + s(10);
        let mut waits = Vec::new();
        for _ in 0..7 {
            cadence.cleanup.failed(at);
            let next = (1..=400).map(|n| at + s(n)).find(|t| cadence.cleanup.due(*t)).unwrap();
            waits.push(next.duration_since(at).as_secs());
            at = next;
        }
        assert_eq!(waits, [20, 40, 80, 160, 300, 300, 300]);
        cadence.cleanup.reset();
        assert!(!cadence.cleanup.due(at), "after a success the next failure starts afresh");
    }

    #[cfg(feature = "full")]
    #[test]
    fn the_reason_names_the_step_what_is_left_and_the_commands() {
        use ferry_tun::{Cleanup, Leftover};
        assert_eq!(cleanup_reason(&Cleanup::Nothing), None);
        assert_eq!(cleanup_reason(&Cleanup::Done { already_gone: vec!["x".into()] }), None);
        let left = Leftover {
            token: Some("15307889221735170211".into()),
            flows: vec![(Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(1, 1, 1, 1))],
            ..Leftover::default()
        };
        let why = "releasing the pf enable reference 15307889221735170211 failed: pfctl: /dev/pf: Permission denied";
        let reason = cleanup_reason(&Cleanup::Partial { left, why: why.into() }).unwrap();
        for part in ["只清理了一部分", why, "token 15307889221735170211", "1 对主机", "sudo /sbin/pfctl -k 203.0.113.7 -k 1.1.1.1", "sudo /sbin/pfctl -X 15307889221735170211", "定时重试"] {
            assert!(reason.contains(part), "{part}: {reason}");
        }
        assert!(!reason.contains(" -d") && !reason.contains("-F states"), "{reason}");
        let many = Leftover {
            rules: true,
            flows: (0..20).map(|n| (Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(1, 1, 1, n))).collect(),
            ..Leftover::default()
        };
        let reason = cleanup_reason(&Cleanup::Failed { left: many, why: "emptying the anchor failed".into() }).unwrap();
        assert!(reason.contains("没能清理") && reason.contains("-a com.apple/250.Ferry -F all") && reason.contains("另有 16 条"), "{reason}");
    }
}
