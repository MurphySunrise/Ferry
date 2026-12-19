//! Strict mode: pf rules that put traffic back into the tunnel when it
//! would go round it.
//!
//! The routes that point the machine at the TUN device do not catch
//! everything. A program that binds its socket to the physical interface's
//! own address (WebRTC does, for every ICE candidate) is sent straight out of
//! that interface by macOS, past those routes. Strict mode loads a pf ruleset
//! that steers such packets into the TUN device with `route-to`, whatever
//! socket or port they come from, and leaves alone what has to stay direct:
//! inbound connections and their replies, local networks, and Ferry itself
//! (see [`rules`]). IPv6, which the tunnel does not carry, is refused on
//! those interfaces so that programs fall back to IPv4. Only the physical
//! interfaces are watched: what leaves through another tunnel (a company
//! VPN, Tailscale) is not touched.
//!
//! What it touches, and what it never does:
//!
//! * The rules are loaded into an anchor of their own, [`ANCHOR`]. The main
//!   ruleset is never replaced or edited; the stock one evaluates
//!   `anchor "com.apple/*"`, which is what brings the anchor into play. If
//!   that reference is missing, strict mode refuses to start instead.
//! * Taking the rules out for good also kills the pf states that begin at
//!   the physical interfaces' own addresses (see [`clear_with`]): a state
//!   made by a `route-to` rule goes on steering after the rule is gone.
//!   The state table as a whole is never flushed.
//! * pf is switched on with `pfctl -E`, which hands out a reference token;
//!   clearing releases that token with `pfctl -X`. pf is never switched off
//!   with `pfctl -d`, because other software may rely on it being on.
//! * Nothing is ever written under `/etc`. Rules and the enabled state of pf
//!   live in kernel memory only, so a restart of the machine always returns
//!   it to normal, whatever happened to Ferry. The only things on disk are a
//!   small record in the state directory ([`STRICT_FILE`]) and, for the
//!   moment of loading, a temporary rule file next to it.
//!
//! A crash leaves the rules loaded: [`crate::recover`] does not touch them,
//! and they go away only with [`crate::TunHandle::shutdown`] or
//! [`strict_clear`]. They then name a TUN device that no longer exists. What
//! pf does with a packet it is told to route to a missing interface could not
//! be tried when this was written (it needs root): most likely the packet is
//! dropped, which would keep that traffic from going direct until Ferry is
//! back, but nothing here relies on that and no outcome is promised. Should
//! another program be given the same device name in the meantime, the packets
//! would go to it. When Ferry starts again it loads the anchor anew, which
//! replaces the old rules in one step.

use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::sys::{self, CommandRunner, Peek, SystemRunner};

/// The record of loaded rules, in the state directory. Separate from the
/// TUN state file because it has to outlive `recover`.
pub(crate) const STRICT_FILE: &str = "strict-state.json";

const PFCTL: &str = "/sbin/pfctl";

/// Where the rules go. The stock main ruleset evaluates every anchor under
/// `com.apple/`, in the order of their names.
///
/// The name must not begin with one of the anchor names the kernel treats as
/// Apple's own (`com.apple/250.ApplicationFirewall`, `com.apple/200.AirDrop`,
/// `com.apple.internet-sharing`): rules in those do not make the system's
/// user-space network stack hand its connections back to the kernel, where
/// pf can see them.
pub(crate) const ANCHOR: &str = "com.apple/250.Ferry";

/// The anchor reference the main ruleset must hold for [`ANCHOR`] to count.
const MAIN_ANCHOR: &str = "com.apple/*";

/// An IPv4 network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Net4 {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Net4 {
    /// The network of `prefix` bits that holds `addr`.
    pub(crate) const fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        let mask = match prefix {
            0 => 0,
            p => u32::MAX << (32 - p as u32),
        };
        Self { addr: Ipv4Addr::from_bits(addr.to_bits() & mask), prefix }
    }

    fn contains(&self, other: &Net4) -> bool {
        self.prefix <= other.prefix && Net4::new(other.addr, self.prefix).addr == self.addr
    }
}

impl fmt::Display for Net4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Destinations that are local wherever the machine is: private ranges,
/// link-local and multicast. (Broadcast is added in the rule text.)
const LOCAL_RANGES: [Net4; 5] = [
    Net4::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Net4::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Net4::new(Ipv4Addr::new(192, 168, 0, 0), 16),
    Net4::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    Net4::new(Ipv4Addr::new(224, 0, 0, 0), 4),
];

/// One IPv4 address of an interface, as `getifaddrs` reports it.
#[derive(Clone, Debug)]
pub(crate) struct IfAddr {
    pub name: String,
    pub flags: u32,
    pub addr: Ipv4Addr,
    pub mask: Ipv4Addr,
}

/// The directly connected IPv4 networks among `addrs` that the rules have to
/// name: those of interfaces that are up and are neither loopback nor
/// point-to-point (the TUN device itself, other tunnels), and that are not
/// inside [`LOCAL_RANGES`] already. The default interface may well have a
/// public address; its network is local all the same.
///
/// Networks wider than /8 are left out: no real link is that large, and a
/// bogus netmask must not exempt half the Internet from the tunnel.
pub(crate) fn connected_subnets(addrs: &[IfAddr], tun: &str) -> Vec<Net4> {
    let mut nets: Vec<Net4> = Vec::new();
    for a in addrs.iter().filter(|a| is_physical(a, tun)) {
        let mask = a.mask.to_bits();
        let prefix = mask.leading_ones() as u8;
        // A mask with holes, a single host, or something implausibly wide.
        if mask.count_ones() != prefix as u32 || !(8..=31).contains(&prefix) {
            continue;
        }
        let net = Net4::new(a.addr, prefix);
        if !LOCAL_RANGES.iter().any(|range| range.contains(&net)) {
            nets.push(net);
        }
    }
    nets.sort();
    nets.dedup();
    let all = nets.clone();
    nets.retain(|net| !all.iter().any(|other| other != net && other.contains(net)));
    nets
}

/// Whether an address sits on what strict mode calls a physical interface:
/// one that is up and is neither loopback, nor point-to-point (every utun,
/// ours and other programs', and ppp and ipsec links), nor `tun` by name.
fn is_physical(a: &IfAddr, tun: &str) -> bool {
    let other = (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as u32;
    a.name != tun && a.flags & libc::IFF_UP as u32 != 0 && a.flags & other == 0
}

/// The interfaces to steer on: the physical ones (see [`is_physical`]) that
/// have an IPv4 address, such as `en0` or a bridge. Sorted, each once.
pub(crate) fn physical_interfaces(addrs: &[IfAddr], tun: &str) -> Vec<String> {
    let mut names: Vec<String> = addrs
        .iter()
        .filter(|a| is_physical(a, tun) && is_interface_name(&a.name))
        .map(|a| a.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The IPv4 addresses of the physical interfaces (see [`is_physical`]): the
/// source addresses a steered packet can have. Sorted, each once.
pub(crate) fn physical_addresses(addrs: &[IfAddr], tun: &str) -> Vec<Ipv4Addr> {
    let mut found: Vec<Ipv4Addr> =
        addrs.iter().filter(|a| is_physical(a, tun) && !a.addr.is_unspecified()).map(|a| a.addr).collect();
    found.sort();
    found.dedup();
    found
}

/// Every IPv4 address of every interface of this machine.
fn interface_addresses() -> Vec<IfAddr> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` fills `list` with a linked list that stays valid
    // until `freeifaddrs`; every pointer is checked for null before use, and
    // an AF_INET entry's address and netmask are `sockaddr_in`s.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            tracing::warn!("could not list the network interfaces: {}", io::Error::last_os_error());
            return out;
        }
        let mut cursor = list;
        while !cursor.is_null() {
            let ifa = &*cursor;
            cursor = ifa.ifa_next;
            if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
                continue;
            }
            if (*ifa.ifa_addr).sa_family as libc::c_int != libc::AF_INET {
                continue;
            }
            let addr = std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in);
            let mask = std::ptr::read_unaligned(ifa.ifa_netmask as *const libc::sockaddr_in);
            out.push(IfAddr {
                name: std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned(),
                flags: ifa.ifa_flags,
                addr: Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
                mask: Ipv4Addr::from(u32::from_be(mask.sin_addr.s_addr)),
            });
        }
        libc::freeifaddrs(list);
    }
    out
}

/// Whether `name` can stand in a pf rule as an interface name.
fn is_interface_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The ruleset for [`ANCHOR`], as the text `pfctl -f` reads. `tun` is the TUN
/// device and `gateway` the next hop on it (the device's own address, which
/// is also its peer: see `sys::configure_device`); `local_nets` are the
/// directly connected networks to leave alone besides the ranges that are
/// always local (see [`connected_subnets`]); `physical` are the interfaces
/// to steer on (see [`physical_interfaces`]). Without any of those there is
/// nothing to steer, and no steering rule is written at all: never one that
/// would apply to every interface.
///
/// Every rule is `quick`: the first one that matches decides, and nothing
/// after the anchor is asked. No rule depends on a port or on one socket.
pub(crate) fn rules(tun: &str, gateway: Ipv4Addr, local_nets: &[Net4], physical: &[String]) -> String {
    let mut local: Vec<String> = local_nets.iter().map(Net4::to_string).collect();
    local.extend(LOCAL_RANGES.iter().map(Net4::to_string));
    local.push(Ipv4Addr::BROADCAST.to_string());
    let local = local.join(", ");
    let mut text = format!(
        "\
# Ferry strict mode. Made by Ferry when TUN mode starts and loaded into the
# pf anchor \"{ANCHOR}\"; kept in memory only.
# To remove it by hand: sudo pfctl -a '{ANCHOR}' -F all

# 1. Everything inbound. This machine also runs servers: the state made here
#    is what sends their replies back the way the connection came, instead
#    of into the tunnel with rule 5.
pass in quick all flags any keep state

# 2. Loopback, and the tunnel: what enters {tun} is Ferry's to route. pf
#    looks at a packet again after rule 5 has moved it to {tun}; this is the
#    rule that lets it through there.
pass out quick on lo0 all flags any keep state
pass out quick on {tun} all flags any keep state

# 3. Local destinations, on any interface: the networks this machine is
#    directly connected to (as they were when these rules were made), the
#    private and link-local ranges, multicast and broadcast.
pass out quick inet from any to {{ {local} }} flags any keep state
pass out quick inet6 from any to {{ fe80::/10, ff00::/8 }} flags any keep state
#    DHCP, whose server may sit outside those ranges.
pass out quick inet proto udp from any port 68 to any port 67 keep state

# 4. Ferry itself, which runs as root: its connections to proxy servers and
#    whatever it routes DIRECT. Steered, they would loop back into its own
#    tunnel. pf tells sockets apart by owner only, so this leaves every
#    root-owned TCP and UDP socket alone.
pass out quick proto {{ tcp, udp }} all user 0 flags any keep state
"
    );
    if physical.is_empty() {
        text.push_str(
            "\
\n# 5, 6. No physical interface has an IPv4 address at the moment, so there is
#    nothing to steer and nothing to refuse.
",
        );
        return text;
    }
    let on = physical.join(", ");
    text.push_str(&format!(
        "\
\n# 5. What is left and leaves through a physical interface goes past the
#    tunnel (a socket bound to that interface's address does this). Send it
#    into {tun} instead, whatever port or socket it comes from. For TCP only
#    the packet that opens a connection matches, so connections older than
#    these rules carry on as they are instead of breaking. Other tunnels (a
#    VPN's utun) are not named here: their traffic is theirs.
pass out quick on {{ {on} }} route-to ({tun} {gateway}) inet proto udp all keep state
pass out quick on {{ {on} }} route-to ({tun} {gateway}) inet proto tcp all flags S/SA keep state

# 6. The tunnel does not carry IPv6. On the same interfaces, refuse what is
#    not local (TCP with a reset, UDP with an ICMP unreachable) so that
#    programs fall back to IPv4 at once. ICMP, of either family, is left
#    alone.
block return out quick on {{ {on} }} inet6 proto {{ tcp, udp }} all
"
    ));
    text
}

/// The enable reference in what `pfctl -E` prints, e.g.
/// `Token : 15307889221735170211`.
pub(crate) fn parse_token(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let token = line.trim().strip_prefix("Token")?.trim_start().strip_prefix(':')?.trim();
        is_token(token).then(|| token.to_string())
    })
}

/// A token is a 64-bit number in decimal; nothing else is ever handed to
/// `pfctl -X`.
fn is_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Whether the main ruleset (`pfctl -sr` output) evaluates the filter rules
/// of the anchors under `com.apple/`. Only the plain `anchor` line counts:
/// `scrub-anchor`, `nat-anchor` and the like bring in other kinds of rules.
pub(crate) fn has_apple_anchor(main_rules: &str) -> bool {
    main_rules.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("anchor") && words.next().map(|w| w.trim_matches('"')) == Some(MAIN_ANCHOR)
    })
}

/// What strict mode has loaded into pf; enough to take it out again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StrictState {
    /// The anchor the rules were loaded into. For whoever reads the file, and
    /// to tell records of another version apart: the code only ever acts on
    /// [`ANCHOR`].
    pub anchor: String,
    /// The TUN device the rules pass.
    pub device: String,
    /// The pf enable reference to release when the rules are removed.
    #[serde(default)]
    pub token: Option<String>,
    /// `kern.bootsessionuuid` at the time of loading. pf forgets everything
    /// at a restart of the machine, so a record from an earlier boot says
    /// nothing about now. Empty when unknown.
    #[serde(default)]
    pub boot: String,
}

impl StrictState {
    fn is_well_formed(&self) -> bool {
        self.anchor == ANCHOR && self.token.as_deref().is_none_or(is_token)
    }

    /// Whether the record was written since the machine last started (or
    /// that cannot be told, in which case it is taken at its word).
    fn is_from_boot(&self, boot: &str) -> bool {
        self.boot.is_empty() || boot.is_empty() || self.boot == boot
    }
}

/// Identifies the current boot of the machine; empty if it cannot be read.
#[cfg(target_os = "macos")]
fn boot_session() -> String {
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: the name is NUL-terminated, and `buf`/`len` describe a live
    // buffer that the kernel fills with at most `len` bytes.
    let ok = unsafe {
        libc::sysctlbyname(c"kern.bootsessionuuid".as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0)
            == 0
    };
    if !ok {
        return String::new();
    }
    String::from_utf8_lossy(&buf[..len.min(buf.len())]).trim_end_matches('\0').trim().to_string()
}

#[cfg(not(target_os = "macos"))]
fn boot_session() -> String {
    String::new()
}

/// The record in `state_dir` that describes rules loaded since this boot.
/// With `discard`, a file that is no such record is removed. The file is
/// private to the user that wrote it (root, when TUN mode ran): for anybody
/// else this is an error.
fn live_record(state_dir: &Path, boot: &str, discard: bool) -> io::Result<Option<StrictState>> {
    let path = state_dir.join(STRICT_FILE);
    let why = match sys::peek_state::<StrictState>(&path)? {
        Peek::Missing => return Ok(None),
        Peek::Found(state) if state.is_well_formed() && state.is_from_boot(boot) => return Ok(Some(state)),
        // The ordinary fate of a record: pf has forgotten the rules since.
        Peek::Found(state) if state.is_well_formed() => None,
        Peek::Found(_) => Some("it is not a strict mode record".to_string()),
        Peek::Rejected(why) => Some(why),
    };
    if discard {
        if let Some(why) = why {
            tracing::warn!("ignoring state file {}: {why}", path.display());
        }
        let _ = std::fs::remove_file(&path);
    }
    Ok(None)
}

/// Removes the strict rules for good, kills the states they made, releases
/// the pf reference and deletes the record. Returns whether there was
/// anything to remove: a record from this boot, or rules in the anchor (the
/// record may have been lost). `addrs` are the machine's interface addresses
/// as they are now.
///
/// On an error the record stays, so the attempt can be repeated.
pub(crate) fn clear_with(
    runner: &dyn CommandRunner,
    state_dir: &Path,
    boot: &str,
    addrs: &[IfAddr],
) -> io::Result<bool> {
    let record = live_record(state_dir, boot, false)?;
    // Fails without root; then the record alone decides.
    let has_rules = runner.run(PFCTL, &["-a", ANCHOR, "-sr"]).is_ok_and(|rules| !rules.trim().is_empty());
    if record.is_none() && !has_rules {
        // At most a stale or unusable file is left; tidy it away.
        let _ = live_record(state_dir, boot, true);
        return Ok(false);
    }
    // Rules and tables of this anchor only; everybody else's rules are not
    // touched, and neither are the states.
    runner.run(PFCTL, &["-a", ANCHOR, "-F", "all"])?;

    // A state made by a route-to rule carries the route-to with it. A
    // program that keeps sending on its bound socket (a WebRTC call) keeps
    // that state alive, and its packets would go on being sent to the TUN
    // device, which may be gone by now, for as long as it talks. So the
    // states have to go as well, and at once.
    //
    // pfctl here cannot kill states by rule or anchor, and `-F states` would
    // empty the whole table, other software's states included. Every steered
    // flow has a physical interface's own address as its source (that is
    // what being bound to it means), so the states that begin at those
    // addresses are killed instead, one `-k` per address. This also takes
    // states of flows that were merely passed (rules 3 and 4) and of other
    // rulesets; with no state a packet is judged by the rules again, which
    // passes it unless the main ruleset blocks by default. In that case
    // other rules' established connections from these addresses have to
    // reconnect.
    let tun = record.as_ref().map_or("", |r| r.device.as_str());
    for addr in physical_addresses(addrs, tun) {
        if let Err(e) = runner.run(PFCTL, &["-k", &addr.to_string()]) {
            tracing::debug!("states from {addr} not killed: {e}");
        }
    }

    if let Some(token) = record.and_then(|r| r.token) {
        // Fails if pf was switched off by somebody in the meantime, which
        // took the reference with it.
        if let Err(e) = runner.run(PFCTL, &["-X", &token]) {
            tracing::debug!("pf enable reference not released: {e}");
        }
    }
    match std::fs::remove_file(state_dir.join(STRICT_FILE)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(true),
    }
}

/// Removes the strict mode rules a run of Ferry left in pf (after a crash,
/// or a handle that was dropped instead of shut down), and returns whether
/// there was anything to remove. Until this is called, or TUN mode is started
/// again with a working tunnel, those rules keep pointing traffic at a TUN
/// device that is gone.
///
/// Flows that were being steered return to the direct path at once: besides
/// Ferry's own anchor and its own pf enable reference, this removes the pf
/// states that begin at the physical interfaces' IPv4 addresses, because
/// the states of steered flows would otherwise keep steering them. Other
/// rules and other states are not touched.
///
/// Needs root, like [`crate::start`]: without it, a record that exists is
/// an error, and rules whose record was lost go unnoticed.
pub fn strict_clear(state_dir: &Path) -> io::Result<bool> {
    clear_with(&SystemRunner, state_dir, &boot_session(), &interface_addresses())
}

/// Whether the record in `state_dir` says that strict mode rules are loaded.
/// Only the record is read; pf is not asked. A record written before the
/// machine was last restarted does not count, because pf starts empty.
///
/// The record is private to the user that started TUN mode (root). Asked by
/// anybody else, this cannot read it and returns false.
pub fn strict_active(state_dir: &Path) -> bool {
    matches!(live_record(state_dir, &boot_session(), false), Ok(Some(_)))
}

/// Strict mode for one running TUN.
pub(crate) struct Strict {
    runner: Arc<dyn CommandRunner>,
    state_dir: PathBuf,
    device: String,
    /// The next hop on the device for steered packets.
    gateway: Ipv4Addr,
    boot: String,
    addresses: Box<dyn Fn() -> Vec<IfAddr> + Send + Sync>,
    /// The rule text now in the anchor; `None` while nothing is loaded.
    loaded: Mutex<Option<String>>,
}

impl Strict {
    /// `gateway` is the device's address (a utun is point-to-point, and
    /// Ferry gives it the same address at both ends).
    pub fn new(runner: Arc<dyn CommandRunner>, state_dir: &Path, device: &str, gateway: Ipv4Addr) -> Self {
        Self::with(runner, state_dir, device, gateway, boot_session(), Box::new(interface_addresses))
    }

    fn with(
        runner: Arc<dyn CommandRunner>,
        state_dir: &Path,
        device: &str,
        gateway: Ipv4Addr,
        boot: String,
        addresses: Box<dyn Fn() -> Vec<IfAddr> + Send + Sync>,
    ) -> Self {
        Self {
            runner,
            state_dir: state_dir.to_path_buf(),
            device: device.to_string(),
            gateway,
            boot,
            addresses,
            loaded: Mutex::new(None),
        }
    }

    fn rules_now(&self) -> String {
        let addrs = (self.addresses)();
        rules(
            &self.device,
            self.gateway,
            &connected_subnets(&addrs, &self.device),
            &physical_interfaces(&addrs, &self.device),
        )
    }

    /// Loads the rules and makes sure pf is on. Call once the device and its
    /// routes are up.
    ///
    /// If rules of an earlier run are still loaded (it crashed), they are
    /// replaced in one step; should that fail, they stay as they were, for
    /// the caller to decide about ([`strict_clear`]). Otherwise a failure
    /// leaves nothing behind.
    pub fn apply(&self) -> io::Result<()> {
        let mut loaded = self.loaded.lock().unwrap();
        let previous = live_record(&self.state_dir, &self.boot, true)?;
        let result = self.apply_over(previous.as_ref(), &mut loaded);
        if result.is_err() && previous.is_none() {
            if let Err(e) = clear_with(&*self.runner, &self.state_dir, &self.boot, &(self.addresses)()) {
                tracing::warn!("could not take the strict mode rules out again: {e}");
            }
            *loaded = None;
        }
        result
    }

    fn apply_over(&self, previous: Option<&StrictState>, loaded: &mut Option<String>) -> io::Result<()> {
        if !is_interface_name(&self.device) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{:?} is not a usable interface name", self.device),
            ));
        }
        let main = self.runner.run(PFCTL, &["-sr"])?;
        if !has_apple_anchor(&main) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "the main pf ruleset has no `anchor \"{MAIN_ANCHOR}\"` line, so rules in {ANCHOR} would never \
                     be looked at; Ferry does not rewrite the main ruleset (the stock one can be put back with \
                     `sudo pfctl -f /etc/pf.conf`)"
                ),
            ));
        }

        // On record before the first change, like everything else here.
        let path = self.state_dir.join(STRICT_FILE);
        let held = previous.and_then(|p| p.token.clone());
        let mut state = StrictState {
            anchor: ANCHOR.to_string(),
            device: self.device.clone(),
            token: held.clone(),
            boot: self.boot.clone(),
        };
        sys::write_state(&path, &state)?;

        let text = self.rules_now();
        self.load(&text)?;
        *loaded = Some(text);

        // A reference of our own, taken before the old one is given back so
        // that pf is never off in between. The token is on standard error.
        let enabled = self.runner.run_with_stderr(PFCTL, &["-E"])?;
        match parse_token(&enabled) {
            Some(token) => {
                state.token = Some(token.clone());
                if let Err(e) = sys::write_state(&path, &state) {
                    let _ = self.runner.run(PFCTL, &["-X", &token]);
                    return Err(e);
                }
                if let Some(old) = held.filter(|old| *old != token) {
                    let _ = self.runner.run(PFCTL, &["-X", &old]);
                }
            }
            None => tracing::warn!(
                "pfctl -E reported no token; pf is on, but will stay on until the machine restarts"
            ),
        }
        Ok(())
    }

    /// Puts `text` into the anchor, replacing what was there, and checks
    /// that it arrived. States are left as they are: the flows they belong
    /// to are still to be steered.
    fn load(&self, text: &str) -> io::Result<()> {
        use std::io::Write;

        let (mut file, tmp) = sys::create_temp(&self.state_dir, "strict-rules.conf")?;
        let written = file.write_all(text.as_bytes());
        drop(file);
        let result = written.and_then(|()| {
            let file = tmp.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "the state directory's path is not valid UTF-8")
            })?;
            // Without the optimizer the anchor holds the rules exactly as
            // written, in the written order.
            self.runner.run_with_stderr(PFCTL, &["-a", ANCHOR, "-o", "none", "-f", file]).map(drop)
        });
        let _ = std::fs::remove_file(&tmp);
        result?;
        let listed = self.runner.run(PFCTL, &["-a", ANCHOR, "-sr"])?;
        if listed.trim().is_empty() {
            return Err(io::Error::other(format!("pfctl took the rules, but the anchor {ANCHOR} is empty")));
        }
        Ok(())
    }

    /// Loads the rules again if the directly connected networks or the
    /// physical interfaces are no longer the ones the loaded rules name (the
    /// machine moved to another network, a cable was plugged in). Returns
    /// whether it did.
    pub fn refresh(&self) -> io::Result<bool> {
        let mut loaded = self.loaded.lock().unwrap();
        let Some(current) = loaded.as_ref() else {
            return Ok(false);
        };
        let text = self.rules_now();
        if text == *current {
            return Ok(false);
        }
        self.load(&text)?;
        *loaded = Some(text);
        Ok(true)
    }

    /// Removes the rules; see [`clear_with`].
    pub fn clear(&self) -> io::Result<bool> {
        let mut loaded = self.loaded.lock().unwrap();
        let removed = clear_with(&*self.runner, &self.state_dir, &self.boot, &(self.addresses)())?;
        *loaded = None;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::sys::tests::temp_dir;

    const BOOT: &str = "11111111-2222-3333-4444-555555555555";
    const STOCK_MAIN: &str = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
    const UP: u32 = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

    fn ifaddr(name: &str, flags: u32, addr: [u8; 4], mask: [u8; 4]) -> IfAddr {
        IfAddr { name: name.to_string(), flags, addr: Ipv4Addr::from(addr), mask: Ipv4Addr::from(mask) }
    }

    fn net(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Net4 {
        Net4::new(Ipv4Addr::new(a, b, c, d), prefix)
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// A stand-in for pf: one main ruleset, our anchor, and enable tokens.
    struct FakePf {
        log: Mutex<Vec<String>>,
        main: Mutex<String>,
        anchor: Mutex<String>,
        tokens: Mutex<Vec<String>>,
        next_token: AtomicU64,
        /// Commands starting with one of these fail.
        failing: Mutex<Vec<String>>,
    }

    impl FakePf {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                log: Mutex::new(Vec::new()),
                main: Mutex::new(STOCK_MAIN.to_string()),
                anchor: Mutex::new(String::new()),
                tokens: Mutex::new(Vec::new()),
                next_token: AtomicU64::new(15307889221735170211),
                failing: Mutex::new(Vec::new()),
            })
        }
        fn fail(&self, prefix: &str) {
            self.failing.lock().unwrap().push(prefix.to_string());
        }
        fn mend(&self) {
            self.failing.lock().unwrap().clear();
        }
        fn take_log(&self) -> Vec<String> {
            std::mem::take(&mut *self.log.lock().unwrap())
        }
        fn anchor(&self) -> String {
            self.anchor.lock().unwrap().clone()
        }
        fn tokens(&self) -> Vec<String> {
            self.tokens.lock().unwrap().clone()
        }

        /// Returns (standard output, standard error).
        fn exec(&self, program: &str, args: &[&str]) -> io::Result<(String, String)> {
            assert_eq!(program, PFCTL);
            // The rule file's name is different every time.
            let shown: Vec<&str> = args.iter().map(|a| if a.contains("strict-rules") { "<file>" } else { *a }).collect();
            let line = format!("pfctl {}", shown.join(" "));
            self.log.lock().unwrap().push(line.clone());
            if self.failing.lock().unwrap().iter().any(|p| line.starts_with(p.as_str())) {
                return Err(io::Error::other(format!("{line} failed: simulated")));
            }
            let quiet = (String::new(), String::new());
            Ok(match args {
                ["-sr"] => (self.main.lock().unwrap().clone(), String::new()),
                ["-a", ANCHOR, "-sr"] => (self.anchor(), String::new()),
                ["-a", ANCHOR, "-o", "none", "-f", file] => {
                    use std::os::unix::fs::PermissionsExt;
                    let meta = std::fs::symlink_metadata(file)?;
                    assert!(meta.file_type().is_file());
                    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
                    *self.anchor.lock().unwrap() = std::fs::read_to_string(file)?;
                    (String::new(), "pfctl: Use of -f option, could result in flushing of rules\n".to_string())
                }
                ["-a", ANCHOR, "-F", "all"] => {
                    self.anchor.lock().unwrap().clear();
                    (String::new(), "rules cleared\nnat cleared\n".to_string())
                }
                ["-E"] => {
                    let token = self.next_token.fetch_add(1, Ordering::Relaxed).to_string();
                    self.tokens.lock().unwrap().push(token.clone());
                    (String::new(), format!("No ALTQ support in kernel\npf enabled\nToken : {token}\n"))
                }
                // "killed N states" goes to standard error.
                ["-k", addr] => {
                    addr.parse::<Ipv4Addr>().expect("-k is given one IPv4 address");
                    (String::new(), "killed 2 states from 1 sources and 0 destinations\n".to_string())
                }
                ["-X", token] => {
                    let mut tokens = self.tokens.lock().unwrap();
                    let Some(at) = tokens.iter().position(|t| t == token) else {
                        return Err(io::Error::other("pfctl: DIOCSTOPREF: Invalid argument"));
                    };
                    tokens.remove(at);
                    quiet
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

    fn lan() -> Vec<IfAddr> {
        vec![
            ifaddr("lo0", UP | libc::IFF_LOOPBACK as u32, [127, 0, 0, 1], [255, 0, 0, 0]),
            ifaddr("en0", UP, [203, 0, 113, 57], [255, 255, 255, 0]),
            ifaddr("utun7", UP | libc::IFF_POINTOPOINT as u32, [198, 18, 0, 1], [255, 255, 0, 0]),
        ]
    }

    fn strict_on(pf: &Arc<FakePf>, dir: &Path, device: &str, boot: &str) -> Strict {
        Strict::with(pf.clone(), dir, device, GATEWAY, boot.to_string(), Box::new(lan))
    }

    fn saved(dir: &Path) -> StrictState {
        serde_json::from_slice(&std::fs::read(dir.join(STRICT_FILE)).unwrap()).unwrap()
    }

    /// The lines of `text` that are rules, without the comments.
    fn rule_lines(text: &str) -> Vec<&str> {
        text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
    }

    #[test]
    fn rule_text() {
        let text = rules("utun7", GATEWAY, &[net(203, 0, 113, 0, 24)], &names(&["en0", "en7"]));
        assert_eq!(
            rule_lines(&text),
            vec![
                "pass in quick all flags any keep state",
                "pass out quick on lo0 all flags any keep state",
                "pass out quick on utun7 all flags any keep state",
                "pass out quick inet from any to { 203.0.113.0/24, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, \
                 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } flags any keep state",
                "pass out quick inet6 from any to { fe80::/10, ff00::/8 } flags any keep state",
                "pass out quick inet proto udp from any port 68 to any port 67 keep state",
                "pass out quick proto { tcp, udp } all user 0 flags any keep state",
                "pass out quick on { en0, en7 } route-to (utun7 198.18.0.1) inet proto udp all keep state",
                "pass out quick on { en0, en7 } route-to (utun7 198.18.0.1) inet proto tcp all flags S/SA keep state",
                "block return out quick on { en0, en7 } inet6 proto { tcp, udp } all",
            ]
        );
        // Every rule is quick, and every group of rules is explained.
        assert!(rule_lines(&text).iter().all(|l| l.contains(" quick ")));
        for n in 1..=6 {
            assert!(text.contains(&format!("\n# {n}. ")), "group {n} is explained");
        }

        // Device, next hop and interface are the caller's; nothing but the
        // fixed ranges is local when the machine has no other network.
        let other = rules("utun3", Ipv4Addr::new(10, 255, 0, 1), &[], &names(&["bridge100"]));
        let lines = rule_lines(&other);
        assert!(lines.contains(&"pass out quick on utun3 all flags any keep state"));
        assert!(lines
            .contains(&"pass out quick on { bridge100 } route-to (utun3 10.255.0.1) inet proto udp all keep state"));
        assert!(lines.contains(
            &"pass out quick on { bridge100 } route-to (utun3 10.255.0.1) inet proto tcp all flags S/SA keep state"
        ));
        assert!(lines.contains(&"block return out quick on { bridge100 } inet6 proto { tcp, udp } all"));
        assert!(other.contains("to { 10.0.0.0/8, 172.16.0.0/12,"));
        assert!(!lines.iter().any(|l| l.contains("utun7") || l.contains("198.18.0.1") || l.contains("en0")));
    }

    #[test]
    fn steering_comes_after_every_exemption_and_is_not_tied_to_a_port() {
        let text = rules("utun7", GATEWAY, &[net(203, 0, 113, 0, 24)], &names(&["en0"]));
        let lines = rule_lines(&text);
        let steer: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].contains("route-to")).collect();
        assert_eq!(steer.len(), 2);
        // Inbound, loopback, the tunnel, local networks and root are all
        // decided before anything is steered.
        let before = &lines[..steer[0]];
        assert_eq!(before[0], "pass in quick all flags any keep state");
        for needle in ["on lo0", "on utun7", "203.0.113.0/24", "fe80::/10", "port 68", "user 0"] {
            assert!(before.iter().any(|l| l.contains(needle)), "{needle} comes before the steering");
        }
        assert!(before.iter().all(|l| l.starts_with("pass ") && !l.contains("route-to")));
        // Whatever socket the packet comes from: no port, no address.
        for &i in &steer {
            assert!(lines[i].contains(" all ") && !lines[i].contains("port") && !lines[i].contains("from"));
        }
        // No IPv4 traffic is blocked; the only block is IPv6 TCP and UDP.
        let blocks: Vec<&&str> = lines.iter().filter(|l| l.starts_with("block")).collect();
        assert_eq!(blocks, [&"block return out quick on { en0 } inet6 proto { tcp, udp } all"]);
        assert_eq!(lines.last(), Some(blocks[0]));
        assert!(!lines.iter().any(|l| l.contains("icmp")), "ICMP is left alone");
    }

    #[test]
    fn steering_and_the_ipv6_block_always_name_their_interfaces() {
        // Without a physical interface nothing is steered or refused at all:
        // never a rule that would hold for every interface.
        let none = rules("utun7", GATEWAY, &[], &[]);
        let lines = rule_lines(&none);
        assert!(!lines.iter().any(|l| l.contains("route-to") || l.starts_with("block")), "{lines:?}");
        assert_eq!(lines.len(), 7);
        assert_eq!(lines.last(), Some(&"pass out quick proto { tcp, udp } all user 0 flags any keep state"));
        assert!(none.contains("# 5, 6. No physical interface"));

        for physical in [names(&["en0"]), names(&["bridge100", "en0", "en7"])] {
            let text = rules("utun7", GATEWAY, &[], &physical);
            let on = format!(" quick on {{ {} }} ", physical.join(", "));
            let scoped: Vec<&str> =
                rule_lines(&text).into_iter().filter(|l| l.contains("route-to") || l.starts_with("block")).collect();
            assert_eq!(scoped.len(), 3);
            assert!(scoped.iter().all(|l| l.contains(&on)), "{scoped:?}");
        }
    }

    #[test]
    fn other_tunnels_are_never_steered() {
        let p2p = UP | libc::IFF_POINTOPOINT as u32;
        let addrs = [
            ifaddr("lo0", UP | libc::IFF_LOOPBACK as u32, [127, 0, 0, 1], [255, 0, 0, 0]),
            ifaddr("en0", UP, [192, 168, 1, 20], [255, 255, 255, 0]),
            ifaddr("en0", UP, [192, 168, 1, 21], [255, 255, 255, 0]),
            ifaddr("bridge100", UP, [192, 168, 64, 1], [255, 255, 255, 0]),
            // Ferry's own device.
            ifaddr("utun7", p2p, [198, 18, 0, 1], [255, 255, 0, 0]),
            // Tailscale, a company VPN, a PPP link.
            ifaddr("utun4", p2p, [100, 101, 102, 103], [255, 255, 255, 255]),
            ifaddr("ipsec0", p2p, [10, 8, 0, 6], [255, 255, 255, 0]),
            ifaddr("ppp0", p2p, [203, 0, 113, 9], [255, 255, 255, 255]),
            // Down, and a name that could not stand in a rule.
            ifaddr("en9", 0, [192, 168, 9, 2], [255, 255, 255, 0]),
            ifaddr("en1 all\npass out", UP, [192, 168, 5, 2], [255, 255, 255, 0]),
        ];
        let physical = physical_interfaces(&addrs, "utun7");
        assert_eq!(physical, names(&["bridge100", "en0"]));
        // Our device is left out by name even if its flags say nothing.
        assert!(physical_interfaces(&[ifaddr("utun7", UP, [198, 18, 0, 1], [255, 255, 0, 0])], "utun7").is_empty());
        assert!(physical_interfaces(&[], "utun7").is_empty());

        let text = rules("utun7", GATEWAY, &connected_subnets(&addrs, "utun7"), &physical);
        let lines = rule_lines(&text);
        let scoped: Vec<&&str> = lines.iter().filter(|l| l.contains("route-to") || l.starts_with("block")).collect();
        assert_eq!(scoped.len(), 3);
        for line in scoped {
            assert!(line.contains(" on { bridge100, en0 } "), "{line}");
            for other in ["utun4", "ipsec0", "ppp0", "lo0", "en9", "en1"] {
                assert!(!line.contains(other), "{other} in: {line}");
            }
        }
        // The other tunnels appear nowhere in the ruleset, and ours only as
        // the device to pass on and to steer into.
        assert!(!["utun4", "ipsec0", "ppp0"].iter().any(|name| text.contains(name)));
        assert_eq!(lines.iter().filter(|l| l.contains("on utun7")).count(), 1);
        assert_eq!(lines.iter().filter(|l| l.contains("(utun7 198.18.0.1)")).count(), 2);
    }

    /// `pfctl -n` only parses, and does so without root.
    #[cfg(target_os = "macos")]
    #[test]
    fn pfctl_accepts_the_rule_text() {
        if !Path::new(PFCTL).exists() {
            return;
        }
        let dir = temp_dir("strict-syntax");
        let (mut file, path) = sys::create_temp(&dir, "strict-rules.conf").unwrap();
        let text =
            rules("utun7", GATEWAY, &[net(203, 0, 113, 0, 24), net(100, 64, 0, 0, 10)], &names(&["bridge100", "en0"]));
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
        drop(file);
        let check = |file: &Path| {
            std::process::Command::new(PFCTL)
                .args(["-n", "-vv", "-a", ANCHOR, "-o", "none", "-f"])
                .arg(file)
                .output()
                .unwrap()
        };
        let output = check(&path);
        let parsed = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        // What pf understood, in its own words and in the written order.
        let understood: Vec<&str> =
            parsed.lines().filter(|l| l.starts_with('@')).map(|l| l.split_once(' ').unwrap().1).collect();
        assert_eq!(
            understood,
            vec![
                "pass in quick all flags any keep state",
                "pass out quick on lo0 all flags any keep state",
                "pass out quick on utun7 all flags any keep state",
                "pass out quick inet from any to 203.0.113.0/24 flags any keep state",
                "pass out quick inet from any to 100.64.0.0/10 flags any keep state",
                "pass out quick inet from any to 10.0.0.0/8 flags any keep state",
                "pass out quick inet from any to 172.16.0.0/12 flags any keep state",
                "pass out quick inet from any to 192.168.0.0/16 flags any keep state",
                "pass out quick inet from any to 169.254.0.0/16 flags any keep state",
                "pass out quick inet from any to 224.0.0.0/4 flags any keep state",
                "pass out quick inet from any to 255.255.255.255 flags any keep state",
                "pass out quick inet6 from any to fe80::/10 flags any keep state",
                "pass out quick inet6 from any to ff00::/8 flags any keep state",
                "pass out quick inet proto udp from any port = 68 to any port = 67 keep state",
                "pass out quick proto tcp all user = 0 flags any keep state",
                "pass out quick proto udp all user = 0 keep state",
                "pass out quick on bridge100 route-to (utun7 198.18.0.1) inet proto udp all keep state",
                "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp all keep state",
                "pass out quick on bridge100 route-to (utun7 198.18.0.1) inet proto tcp all flags S/SA keep state",
                "pass out quick on en0 route-to (utun7 198.18.0.1) inet proto tcp all flags S/SA keep state",
                "block return out quick on bridge100 inet6 proto tcp all",
                "block return out quick on bridge100 inet6 proto udp all",
                "block return out quick on en0 inet6 proto tcp all",
                "block return out quick on en0 inet6 proto udp all",
            ]
        );
        // So is the ruleset of a machine with no physical interface.
        std::fs::write(&path, rules("utun7", GATEWAY, &[], &[])).unwrap();
        assert!(check(&path).status.success());

        // The check does notice a mistake.
        std::fs::write(&path, text.replace("user 0", "usr 0")).unwrap();
        assert!(!check(&path).status.success());
        let _ = std::fs::remove_dir_all(&dir);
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
    fn subnet_computation() {
        let p2p = UP | libc::IFF_POINTOPOINT as u32;
        let addrs = [
            ifaddr("lo0", UP | libc::IFF_LOOPBACK as u32, [127, 0, 0, 1], [255, 0, 0, 0]),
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
            ifaddr("utun7", p2p, [198, 18, 0, 1], [255, 255, 0, 0]),
            ifaddr("utun3", p2p, [100, 100, 1, 2], [255, 255, 255, 255]),
            // Down.
            ifaddr("en9", 0, [198, 51, 100, 4], [255, 255, 255, 0]),
            // Netmasks that must never widen the rules: everything, a mask
            // with holes, a host.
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
        assert!(net(10, 0, 0, 0, 8).contains(&net(10, 9, 8, 0, 24)));
        assert!(!net(10, 9, 8, 0, 24).contains(&net(10, 0, 0, 0, 8)));
        assert!(!net(172, 16, 0, 0, 12).contains(&net(172, 32, 0, 0, 16)));
    }

    #[test]
    fn this_machines_interfaces_can_be_listed() {
        let addrs = interface_addresses();
        assert!(addrs.iter().any(|a| a.addr.is_loopback() && a.flags & libc::IFF_LOOPBACK as u32 != 0));
        // Whatever is found makes a ruleset pfctl-shaped enough to hold no
        // surprises: only networks, and never the loopback one.
        let nets = connected_subnets(&addrs, "utun7");
        assert!(nets.iter().all(|n| (8..=31).contains(&n.prefix) && !n.addr.is_loopback()));
    }

    #[test]
    fn state_file_round_trip() {
        let dir = temp_dir("strict-state");
        let path = dir.join(STRICT_FILE);
        let state = StrictState {
            anchor: ANCHOR.to_string(),
            device: "utun7".to_string(),
            token: Some("15307889221735170211".to_string()),
            boot: BOOT.to_string(),
        };
        sys::write_state(&path, &state).unwrap();
        assert_eq!(sys::read_state::<StrictState>(&path).unwrap(), Some(state.clone()));
        assert_eq!(live_record(&dir, BOOT, false).unwrap(), Some(state.clone()));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // Only the record is in the directory: no temporary file is left.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // After a restart of the machine the record says nothing any more.
        assert_eq!(live_record(&dir, "another-boot", false).unwrap(), None);
        assert!(path.exists(), "looking does not remove it");
        // A boot that cannot be identified: the record is taken at its word.
        assert!(live_record(&dir, "", false).unwrap().is_some());

        // A record without the optional fields (and one without a token).
        std::fs::write(&path, format!(r#"{{"anchor":"{ANCHOR}","device":"utun4"}}"#)).unwrap();
        let old = live_record(&dir, BOOT, false).unwrap().unwrap();
        assert_eq!((old.device.as_str(), old.token, old.boot.as_str()), ("utun4", None, ""));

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
    fn apply_loads_the_anchor_and_enables_pf() {
        let dir = temp_dir("strict-apply");
        let pf = FakePf::new();
        let strict = strict_on(&pf, &dir, "utun7", BOOT);
        strict.apply().unwrap();
        assert_eq!(
            pf.take_log(),
            vec![
                "pfctl -sr",
                "pfctl -a com.apple/250.Ferry -o none -f <file>",
                "pfctl -a com.apple/250.Ferry -sr",
                "pfctl -E",
            ]
        );
        // What pf got is the generated text, with this machine's network.
        assert_eq!(pf.anchor(), rules("utun7", GATEWAY, &[net(203, 0, 113, 0, 24)], &names(&["en0"])));
        assert_eq!(pf.tokens(), vec!["15307889221735170211"]);
        assert_eq!(
            saved(&dir),
            StrictState {
                anchor: ANCHOR.to_string(),
                device: "utun7".to_string(),
                token: Some("15307889221735170211".to_string()),
                boot: BOOT.to_string(),
            }
        );
        // The rule file is gone; only the record is left.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        assert!(strict.clear().unwrap());
        assert_eq!(
            pf.take_log(),
            vec![
                "pfctl -a com.apple/250.Ferry -sr",
                "pfctl -a com.apple/250.Ferry -F all",
                "pfctl -k 203.0.113.57",
                "pfctl -X 15307889221735170211",
            ]
        );
        assert!(pf.anchor().is_empty());
        assert!(pf.tokens().is_empty(), "the reference is released");
        assert!(!dir.join(STRICT_FILE).exists());
        // Nothing is left to clear.
        assert!(!strict.clear().unwrap());
        assert_eq!(pf.take_log(), vec!["pfctl -a com.apple/250.Ferry -sr"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pf_is_never_disabled_and_the_main_ruleset_never_loaded() {
        let dir = temp_dir("strict-commands");
        let pf = FakePf::new();
        let strict = strict_on(&pf, &dir, "utun7", BOOT);
        strict.apply().unwrap();
        strict.refresh().unwrap();
        strict.clear().unwrap();
        clear_with(&*pf, &dir, BOOT, &lan()).unwrap();
        for line in pf.take_log() {
            let words: Vec<&str> = line.split(' ').collect();
            assert!(!words.contains(&"-d"), "{line}");
            // States are killed by address, never flushed wholesale.
            assert!(!line.contains("-F states") && !line.contains("-F State"), "{line}");
            // Loading and flushing always name the anchor.
            if words.contains(&"-f") || words.contains(&"-F") {
                assert_eq!(words[1..3], ["-a", ANCHOR], "{line}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_main_ruleset_without_the_apple_anchor_is_refused() {
        let dir = temp_dir("strict-no-anchor");
        let pf = FakePf::new();
        *pf.main.lock().unwrap() = "block drop all\n".to_string();
        let err = strict_on(&pf, &dir, "utun7", BOOT).apply().unwrap_err();
        assert!(err.to_string().contains("anchor \"com.apple/*\""), "{err}");
        let log = pf.take_log();
        assert!(!log.iter().any(|l| l.contains(" -f ") || l.contains("-E")), "{log:?}");
        assert!(pf.anchor().is_empty());
        assert!(!dir.join(STRICT_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_apply_leaves_nothing_behind() {
        // pfctl cannot be used at all (not root).
        let dir = temp_dir("strict-fail-first");
        let pf = FakePf::new();
        pf.fail("pfctl");
        let err = strict_on(&pf, &dir, "utun7", BOOT).apply().unwrap_err();
        assert!(err.to_string().contains("pfctl -sr failed"), "{err}");
        assert!(!dir.join(STRICT_FILE).exists());

        // The rules do not load.
        let pf = FakePf::new();
        pf.fail("pfctl -a com.apple/250.Ferry -o none -f");
        assert!(strict_on(&pf, &dir, "utun7", BOOT).apply().is_err());
        assert!(!dir.join(STRICT_FILE).exists());
        assert!(pf.tokens().is_empty());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "no rule file is left either");

        // The rules load but pf cannot be switched on: they come out again.
        let pf = FakePf::new();
        pf.fail("pfctl -E");
        let strict = strict_on(&pf, &dir, "utun7", BOOT);
        assert!(strict.apply().is_err());
        assert!(pf.anchor().is_empty());
        assert!(!dir.join(STRICT_FILE).exists());
        // And a later refresh does not load them behind the caller's back.
        pf.mend();
        assert!(!strict.refresh().unwrap());
        assert!(pf.anchor().is_empty());

        // A device name that could not stand in a rule.
        let pf = FakePf::new();
        let err = strict_on(&pf, &dir, "utun7 all\npass out", BOOT).apply().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(pf.anchor().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_survive_a_crash_and_the_next_start_replaces_them() {
        let dir = temp_dir("strict-crash");
        let pf = FakePf::new();
        // A run that never shut down.
        strict_on(&pf, &dir, "utun7", BOOT).apply().unwrap();
        let first_token = pf.tokens()[0].clone();
        assert!(matches!(live_record(&dir, BOOT, false), Ok(Some(_))));
        assert!(pf.anchor().contains("on utun7"));

        // `recover` is about routes and DNS; the rules stay.
        let other = crate::sys::tests::runner_with_wifi();
        sys::recover_with(&*other, &dir).unwrap();
        assert!(dir.join(STRICT_FILE).exists());
        assert!(pf.anchor().contains("on utun7"));

        // The next run gets another device. The anchor is loaded over (never
        // flushed in between), and the old reference is released only after
        // the new one is held.
        pf.take_log();
        let again = strict_on(&pf, &dir, "utun9", BOOT);
        again.apply().unwrap();
        let log = pf.take_log();
        assert!(!log.iter().any(|l| l.contains("-F") || l.contains("-k")), "{log:?}");
        let enable = log.iter().position(|l| l == "pfctl -E").unwrap();
        let release = log.iter().position(|l| *l == format!("pfctl -X {first_token}")).unwrap();
        assert!(enable < release);
        assert!(pf.anchor().contains("on utun9") && !pf.anchor().contains("utun7"));
        assert_eq!(pf.tokens().len(), 1);
        assert_eq!(saved(&dir).token.as_deref(), Some(pf.tokens()[0].as_str()));
        assert_eq!(saved(&dir).device, "utun9");

        // If that start fails instead, the old rules and their record stay.
        let dir2 = temp_dir("strict-crash-then-fail");
        let pf = FakePf::new();
        strict_on(&pf, &dir2, "utun7", BOOT).apply().unwrap();
        let before = saved(&dir2);
        pf.fail("pfctl -a com.apple/250.Ferry -o none -f");
        assert!(strict_on(&pf, &dir2, "utun9", BOOT).apply().is_err());
        assert!(pf.anchor().contains("on utun7"));
        assert_eq!(saved(&dir2).token, before.token);
        assert_eq!(pf.tokens().len(), 1);
        // Until the caller says otherwise.
        pf.mend();
        assert!(clear_with(&*pf, &dir2, BOOT, &lan()).unwrap());
        assert!(pf.anchor().is_empty() && pf.tokens().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn clearing_without_a_live_record() {
        let dir = temp_dir("strict-clear");
        let pf = FakePf::new();
        // Nothing there at all.
        assert!(!clear_with(&*pf, &dir, BOOT, &lan()).unwrap());
        assert_eq!(pf.take_log(), vec!["pfctl -a com.apple/250.Ferry -sr"]);

        // Rules are loaded but the record was lost: they are removed anyway.
        strict_on(&pf, &dir, "utun7", BOOT).apply().unwrap();
        std::fs::remove_file(dir.join(STRICT_FILE)).unwrap();
        pf.take_log();
        assert!(clear_with(&*pf, &dir, BOOT, &lan()).unwrap());
        assert_eq!(
            pf.take_log(),
            vec!["pfctl -a com.apple/250.Ferry -sr", "pfctl -a com.apple/250.Ferry -F all", "pfctl -k 203.0.113.57"]
        );
        assert!(pf.anchor().is_empty());

        // A record from before a restart of the machine: pf is empty again,
        // and the old token (which may be somebody else's by now) is not
        // released.
        let pf = FakePf::new();
        strict_on(&pf, &dir, "utun7", "the-boot-before").apply().unwrap();
        pf.anchor.lock().unwrap().clear();
        pf.take_log();
        assert!(!clear_with(&*pf, &dir, BOOT, &lan()).unwrap());
        assert_eq!(pf.take_log(), vec!["pfctl -a com.apple/250.Ferry -sr"]);
        assert_eq!(pf.tokens().len(), 1);
        assert!(!dir.join(STRICT_FILE).exists(), "the stale record is tidied away");

        // Not root, with a live record: an error, and the record stays.
        let pf = FakePf::new();
        strict_on(&pf, &dir, "utun7", BOOT).apply().unwrap();
        pf.fail("pfctl");
        assert!(clear_with(&*pf, &dir, BOOT, &lan()).is_err());
        assert!(dir.join(STRICT_FILE).exists());
        // Not root, nothing on record: nothing to do, and no error.
        std::fs::remove_file(dir.join(STRICT_FILE)).unwrap();
        assert!(!clear_with(&*pf, &dir, BOOT, &lan()).unwrap());

        // A token pf no longer knows (somebody ran `pfctl -d`) does not
        // stand in the way.
        let pf = FakePf::new();
        strict_on(&pf, &dir, "utun7", BOOT).apply().unwrap();
        pf.tokens.lock().unwrap().clear();
        assert!(clear_with(&*pf, &dir, BOOT, &lan()).unwrap());
        assert!(!dir.join(STRICT_FILE).exists());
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
        };
        sys::write_state(&dir.join(STRICT_FILE), &state).unwrap();
        assert!(strict_active(&dir));
        assert!(dir.join(STRICT_FILE).exists(), "asking changes nothing");
        if cfg!(target_os = "macos") {
            assert!(!boot_session().is_empty());
            sys::write_state(&dir.join(STRICT_FILE), &StrictState { boot: "the-boot-before".into(), ..state }).unwrap();
            assert!(!strict_active(&dir));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_follow_the_connected_networks() {
        let dir = temp_dir("strict-refresh");
        let pf = FakePf::new();
        let addrs = Arc::new(Mutex::new(lan()));
        let source = addrs.clone();
        let strict =
            Strict::with(pf.clone(), &dir, "utun7", GATEWAY, BOOT.to_string(), Box::new(move || source.lock().unwrap().clone()));
        // Nothing is loaded before `apply`.
        assert!(!strict.refresh().unwrap());
        assert!(pf.take_log().is_empty());
        strict.apply().unwrap();
        pf.take_log();

        // Same networks: no command is run.
        assert!(!strict.refresh().unwrap());
        assert!(pf.take_log().is_empty());

        // The machine moves to another public network.
        addrs.lock().unwrap()[1] = ifaddr("en0", UP, [198, 51, 100, 23], [255, 255, 254, 0]);
        assert!(strict.refresh().unwrap());
        assert_eq!(
            pf.take_log(),
            vec!["pfctl -a com.apple/250.Ferry -o none -f <file>", "pfctl -a com.apple/250.Ferry -sr"]
        );
        assert!(pf.anchor().contains("198.51.100.0/23") && !pf.anchor().contains("203.0.113.0/24"));
        assert_eq!(pf.tokens().len(), 1, "pf is not enabled a second time");

        // A second physical interface comes up. Its network is private, so
        // the local destinations stay the same; the steering must name it.
        assert!(pf.anchor().contains(" on { en0 } route-to "));
        addrs.lock().unwrap().push(ifaddr("en7", UP, [192, 168, 7, 20], [255, 255, 255, 0]));
        assert!(strict.refresh().unwrap());
        assert!(pf.anchor().contains(" on { en0, en7 } route-to (utun7 198.18.0.1) inet proto udp "));
        assert!(pf.anchor().contains("block return out quick on { en0, en7 } inet6 "));
        // Another program's tunnel coming up changes nothing.
        addrs.lock().unwrap().push(ifaddr("utun4", UP | libc::IFF_POINTOPOINT as u32, [100, 101, 1, 2], [255, 255, 255, 255]));
        pf.take_log();
        assert!(!strict.refresh().unwrap());
        assert!(pf.take_log().is_empty());

        // A reload that fails is tried again at the next check.
        addrs.lock().unwrap().remove(1);
        pf.fail("pfctl -a com.apple/250.Ferry -o none -f");
        assert!(strict.refresh().is_err());
        pf.mend();
        assert!(strict.refresh().unwrap());
        assert!(!pf.anchor().contains("198.51.100.0/23"));
        assert!(pf.anchor().contains(" on { en7 } route-to "));

        // The last physical interface goes: nothing is steered any more.
        addrs.lock().unwrap().retain(|a| a.name != "en7");
        pf.take_log();
        assert!(strict.refresh().unwrap());
        assert!(!pf.anchor().contains("route-to") && !pf.anchor().contains("block"));
        assert!(pf.anchor().contains("pass in quick all"));
        // No reload along the way killed a state: those flows are still to
        // be steered. And with no physical address left, neither does the
        // clear that follows.
        assert!(!pf.take_log().iter().any(|l| l.contains("-k")));

        let saved_token = pf.tokens()[0].clone();
        strict.clear().unwrap();
        assert_eq!(
            pf.take_log(),
            vec![
                "pfctl -a com.apple/250.Ferry -sr".to_string(),
                "pfctl -a com.apple/250.Ferry -F all".to_string(),
                format!("pfctl -X {}", saved_token),
            ]
        );
        assert!(!strict.refresh().unwrap());
        assert!(pf.anchor().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_kills_the_states_of_steered_flows() {
        let dir = temp_dir("strict-kill");
        let pf = FakePf::new();
        let addrs = || {
            let p2p = UP | libc::IFF_POINTOPOINT as u32;
            vec![
                ifaddr("lo0", UP | libc::IFF_LOOPBACK as u32, [127, 0, 0, 1], [255, 0, 0, 0]),
                ifaddr("en0", UP, [192, 168, 1, 20], [255, 255, 255, 0]),
                ifaddr("en0", UP, [203, 0, 113, 57], [255, 255, 255, 0]),
                ifaddr("bridge100", UP, [192, 168, 64, 1], [255, 255, 255, 0]),
                // Listed twice, as an alias would be.
                ifaddr("bridge100", UP, [192, 168, 64, 1], [255, 255, 255, 0]),
                // Ferry's own device, another program's tunnel, a PPP link.
                ifaddr("utun7", p2p, [198, 18, 0, 1], [255, 255, 0, 0]),
                ifaddr("utun4", p2p, [100, 101, 102, 103], [255, 255, 255, 255]),
                ifaddr("ppp0", p2p, [198, 51, 100, 9], [255, 255, 255, 255]),
                // Down, and not configured.
                ifaddr("en9", 0, [192, 168, 9, 2], [255, 255, 255, 0]),
                ifaddr("en5", UP, [0, 0, 0, 0], [0, 0, 0, 0]),
            ]
        };
        assert_eq!(
            physical_addresses(&addrs(), "utun7"),
            [Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(192, 168, 64, 1), Ipv4Addr::new(203, 0, 113, 57)]
        );
        // Our device is left out by name even if its flags say nothing.
        assert!(physical_addresses(&[ifaddr("utun7", UP, [198, 18, 0, 1], [255, 255, 0, 0])], "utun7").is_empty());

        let strict = Strict::with(pf.clone(), &dir, "utun7", GATEWAY, BOOT.to_string(), Box::new(addrs));
        strict.apply().unwrap();
        let token = pf.tokens()[0].clone();
        assert!(!pf.take_log().iter().any(|l| l.contains("-k")), "loading kills nothing");

        assert!(strict.clear().unwrap());
        let log = pf.take_log();
        // After the flush, before pf may be switched off with the last
        // reference; one address at a time, and only the physical ones.
        assert_eq!(
            log,
            vec![
                "pfctl -a com.apple/250.Ferry -sr".to_string(),
                "pfctl -a com.apple/250.Ferry -F all".to_string(),
                "pfctl -k 192.168.1.20".to_string(),
                "pfctl -k 192.168.64.1".to_string(),
                "pfctl -k 203.0.113.57".to_string(),
                format!("pfctl -X {token}"),
            ]
        );
        for never in ["127.0.0.1", "198.18.0.1", "100.101.102.103", "198.51.100.9", "192.168.9.2", "0.0.0.0"] {
            assert!(!log.iter().any(|l| l.ends_with(never)), "{never} must not be killed: {log:?}");
        }

        // `strict_clear` after a crash goes the same way, with the device
        // name taken from the record.
        strict.apply().unwrap();
        pf.take_log();
        assert!(clear_with(&*pf, &dir, BOOT, &addrs()).unwrap());
        let kills: Vec<String> = pf.take_log().into_iter().filter(|l| l.contains("-k")).collect();
        assert_eq!(kills, ["pfctl -k 192.168.1.20", "pfctl -k 192.168.64.1", "pfctl -k 203.0.113.57"]);

        // A kill that fails does not fail the clear, and the rest still runs.
        strict.apply().unwrap();
        pf.fail("pfctl -k 192.168.64.1");
        pf.take_log();
        assert!(strict.clear().unwrap());
        let log = pf.take_log();
        assert!(log.contains(&"pfctl -k 203.0.113.57".to_string()));
        assert!(log.last().unwrap().starts_with("pfctl -X "));
        assert!(pf.anchor().is_empty() && pf.tokens().is_empty());
        assert!(!dir.join(STRICT_FILE).exists());

        // Nothing to remove: nothing is killed either.
        pf.mend();
        assert!(!strict.clear().unwrap());
        assert_eq!(pf.take_log(), vec!["pfctl -a com.apple/250.Ferry -sr"]);

        // A first start that fails after the rules went in takes them out
        // again, states included.
        pf.fail("pfctl -E");
        assert!(strict.apply().is_err());
        assert!(pf.take_log().contains(&"pfctl -k 192.168.1.20".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
