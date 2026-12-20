//! Strict mode: pf rules that put selected traffic back into the tunnel when
//! it would go round it.
//!
//! The routes that point the machine at the TUN device do not catch
//! everything. A program that binds its socket to the physical interface's
//! own address (WebRTC does, for every ICE candidate) is sent straight out of
//! that interface by macOS, past those routes. A pf `route-to` rule that
//! points at the TUN device carries such a flow through the tunnel, in both
//! directions. Strict mode loads such rules, and only for what its scope
//! names.
//!
//! # Scope
//!
//! The caller says what is steered ([`StrictScope`]); with an empty scope
//! nothing is, and pf is not touched at all. There are two kinds of entry.
//!
//! * **Sockets of selected programs** ([`SteerSocket`]). pf cannot tell
//!   programs apart (see *Limits* below), so the caller, which can look
//!   sockets up by program, hands over the sockets of the programs the user
//!   chose that are bound to a physical interface's IPv4 address, and keeps
//!   that list up to date. Each socket becomes one rule that names its exact
//!   source address and port, on the interface that owns the address:
//!
//!   ```text
//!   pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from 203.0.113.7 port = 49980 to ! <ferry_local> keep state
//!   ```
//!
//!   A source port that changes is simply another socket in the next list:
//!   nobody has to type a port anywhere.
//! * **Static targets** ([`SteerTarget`]): a protocol, destination networks
//!   and destination ports, steered whatever program sends to them, on every
//!   physical interface:
//!
//!   ```text
//!   pass out quick on en0 route-to (utun7 198.18.0.1) inet proto udp from any to 20.222.121.0/24 port = 3478 keep state
//!   ```
//!
//!   A target has to name a destination network or a port. One that names
//!   neither would steer everything, and is refused.
//!
//! The anchor holds these steering rules and nothing else: no rule passes
//! inbound traffic, loopback, the tunnel or local networks, none matches on
//! the owner of a socket, none blocks anything. What no steering rule matches
//! is not decided here at all and goes on to whatever other rules the machine
//! has. `<ferry_local>` is a table in the same anchor with the destinations
//! that stay direct even for a steered socket: the networks the machine is
//! directly connected to, the private and link-local ranges, multicast and
//! broadcast. A target without networks excludes them too.
//!
//! For TCP only the packet that opens a connection matches (`flags S/SA`),
//! so a connection that is older than its rule carries on as it is instead of
//! breaking.
//!
//! # Ferry's own traffic
//!
//! A rule that would steer Ferry's own connections would loop them back into
//! its own tunnel. The rules for sockets do not: each names the address and
//! port of a socket that belongs to another program, and while that socket
//! is open no socket of Ferry can have the same ones, so no exemption is
//! needed. (The rules before this design exempted every socket owned by root
//! instead; nothing here matches on `user` any more.) The one exception is
//! the moment after a selected program closes its socket and before the
//! caller's next scope drops the rule (see *Limits*): should Ferry happen to
//! be given that very port in between, that one connection meets the guard
//! described next.
//!
//! Static targets are not tied to a program. If Ferry itself connects to
//! such a target without a proxy in between (a DIRECT rule, or a proxy server
//! whose own address and port fall inside the target), that connection is
//! steered into the tunnel too. `ferry-core` recognises its own connections
//! when they arrive through the TUN and drops them, so there is no loop, but
//! there is no connection either: a static target should only name
//! destinations that are reached through a proxy.
//!
//! # What it touches, and what it never does
//!
//! * The rules are loaded into an anchor of their own, [`ANCHOR`]. The main
//!   ruleset is never replaced or edited; the stock one evaluates
//!   `anchor "com.apple/*"`, which is what brings the anchor into play. If
//!   that reference is missing, strict mode refuses to start instead.
//! * Other anchors, their rules and their tables are never read or written.
//! * pf is switched on with `pfctl -E`, which hands out a reference token;
//!   clearing releases that token with `pfctl -X`. pf is never switched off
//!   with `pfctl -d`, because other software may rely on it being on. All of
//!   this waits for the first rule: while the scope is empty, pf is neither
//!   loaded nor enabled.
//! * The state table is never flushed, and states are never killed by a
//!   whole interface address. See *Cleaning up*.
//! * Nothing is ever written under `/etc`. Rules and the enabled state of pf
//!   live in kernel memory only, so a restart of the machine always returns
//!   it to normal, whatever happened to Ferry. The only things on disk are a
//!   small record in the state directory ([`STRICT_FILE`]) and, for the
//!   moment of loading, a temporary rule file next to it.
//!
//! # Whether it is really in effect
//!
//! The record on disk only says what to clean up. Whether the rules work is
//! asked of pf itself ([`Strict::status`]): pf must be enabled, the main
//! ruleset must still evaluate `com.apple/*`, the anchor must list exactly
//! the rules that were loaded (compared in pfctl's own spelling, taken from a
//! dry run of the same text with `pfctl -n`), and the table must hold the
//! addresses it was given. This is checked after every load, and a load that
//! does not pass is an error: it is taken out again and reported, never
//! shown as on.
//!
//! The monitor in `lib.rs` asks again whenever the network changes and every
//! thirty seconds (which also covers waking from sleep), and puts back what
//! is missing: an anchor somebody flushed, rules that differ, pf switched
//! off. It cannot put back the main ruleset's reference to `com.apple/*`;
//! that is reported and left alone.
//!
//! # Cleaning up
//!
//! Removing strict mode flushes [`ANCHOR`] (its rules and its table:
//! `pfctl -a <anchor> -F all` empties only the named anchor; the states,
//! statistics and the rest that `-F all` also covers are flushed only when
//! no anchor is named, which is never done here) and releases the pf
//! reference. A state made by a `route-to` rule goes on
//! steering after the rule is gone, so the states of steered flows have to
//! go as well. Every steered packet arrives at the TUN device with a
//! physical interface's address as its source (routed traffic has the
//! device's own), which is how the stack recognises them: it reports the
//! (source address, destination address) pair of each such flow, the last
//! [`MAX_FLOWS`] are kept in the record, and clearing runs
//! `pfctl -k <source> -k <destination>` for each. Nothing wider is killed.
//!
//! pfctl here cannot kill by rule, anchor, port or protocol, so a pair of
//! hosts is as narrow as it gets: should another connection run between the
//! same two addresses that some other ruleset keeps a state for, that state
//! is removed with the steered one and its packets are judged by the rules
//! again. If more than [`MAX_FLOWS`] pairs were steered, the oldest are no
//! longer known; their states expire by themselves once their programs stop
//! sending.
//!
//! Removal is done step by step (anchor, states, reference, record), and
//! what it came to is a [`Cleanup`], not a yes or no. What a step could not
//! remove stays in the record, so that the next attempt does only what is
//! left; see [`clear_with`] for which pfctl answers count as "already gone".
//!
//! A crash leaves rules and record in place, pointing at a TUN device that
//! is gone. What pf does with a packet it is told to route to a missing
//! interface could not be tried when this was written (it needs root): most
//! likely the packet is dropped. The next [`Strict::start`] removes what the
//! crashed run left (rules, recorded states, reference) before it does
//! anything else, and [`strict_clear`] does the same without starting.
//!
//! # Limits
//!
//! pf matches packets, not programs. It can match the user or group that
//! owns a socket, which is how the earlier rules exempted Ferry and why they
//! exempted every root process with it, but never the process. "By program"
//! is therefore done from outside: the caller reads the kernel's socket
//! table at intervals and passes the sockets of the chosen programs. That
//! leaves gaps, and they are not papered over by steering more:
//!
//! * Between a socket's first packet and the caller's next look there is no
//!   rule for it. A UDP socket's first packets go direct, with the physical
//!   interface's address; the flow moves into the tunnel when the rule
//!   arrives. A TCP connection opened in that window stays direct for its
//!   whole life, because only an opening packet matches.
//! * Likewise a rule outlives its socket until the caller's next look. A
//!   different program that binds the same address and port in between is
//!   steered until then.
//! * A rule that goes leaves its states behind. A socket taken out of the
//!   scope while it is still talking (the user deselects its program) keeps
//!   the flows it has in the tunnel until they fall quiet long enough for
//!   pf to expire their states, or until strict mode is removed. Killing
//!   them earlier would take the narrowest kill pfctl has, a pair of hosts,
//!   and with it flows that are still in the scope.
//! * Only IPv4 is steered. The tunnel does not carry IPv6, and IPv6 is no
//!   longer refused on the physical interfaces: a selected program that
//!   uses IPv6 goes direct.
//!
//! The native ways to capture by program are NetworkExtension's
//! `NETransparentProxyProvider` and `NEAppProxyProvider`, which hand a
//! provider every flow together with the program that opened it. They need
//! an Apple Developer ID and the network-extension entitlement in a
//! provisioning profile, which an ad-hoc signed application cannot have, so
//! they are not available to Ferry as it is built now. Socket-filter kernel
//! extensions could do it as well and are deprecated; loading one needs the
//! user to lower the machine's security settings. A rule on a dedicated
//! group (`group <gid>`, with the programs started under that group) is
//! possible in pf, but it needs the programs to be launched specially and
//! has not been tried.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::stack::FlowObserver;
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

/// The table, inside [`ANCHOR`], of destinations that stay direct.
const TABLE: &str = "ferry_local";

/// How many (source, destination) pairs of steered flows are remembered for
/// the cleanup. Each costs one `pfctl -k` when strict mode is removed.
pub(crate) const MAX_FLOWS: usize = 256;

/// The most rules written for sockets. Further sockets are left out and
/// reported.
const MAX_SOCKET_RULES: usize = 512;

/// The most rules the static targets of one scope may come to on one
/// interface (protocols times networks times port ranges). A scope beyond
/// that is refused.
const MAX_TARGET_RULES: usize = 256;

/// After a load that failed, the same text is not tried again for this
/// long, so that a caller that sets the scope every second does not run
/// pfctl every second for nothing.
const RETRY_AFTER: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// The scope and the status, as the caller sees them
// ---------------------------------------------------------------------------

/// A transport protocol strict mode can steer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SteerProto {
    Tcp,
    Udp,
}

impl SteerProto {
    fn name(self) -> &'static str {
        match self {
            SteerProto::Tcp => "tcp",
            SteerProto::Udp => "udp",
        }
    }

    /// TCP rules match the opening packet only.
    fn flags(self) -> &'static str {
        match self {
            SteerProto::Tcp => " flags S/SA",
            SteerProto::Udp => "",
        }
    }
}

impl fmt::Display for SteerProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One socket of a selected program: its protocol and the local address and
/// port it is bound to. The address has to be a physical interface's own
/// IPv4 address for the socket to be steered; anything else is reported in
/// [`StrictStatus::skipped`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SteerSocket {
    pub proto: SteerProto,
    pub local: SocketAddrV4,
}

impl fmt::Display for SteerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} socket {}", self.proto, self.local)
    }
}

/// A destination selector that is steered whatever program sends to it, on
/// every physical interface.
///
/// It must narrow something: a target with no network and no port (or with
/// only networks wider than /8 and no port) is refused. Ferry's own direct
/// connections to a target are steered as well and then dropped by
/// `ferry-core`, so name only destinations that are reached through a proxy.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SteerTarget {
    pub tcp: bool,
    pub udp: bool,
    /// IPv4 networks as (address, prefix length); empty means any
    /// destination that is not local (see the module documentation).
    pub networks: Vec<(Ipv4Addr, u8)>,
    /// Inclusive port ranges; empty means any port.
    pub ports: Vec<(u16, u16)>,
}

impl fmt::Display for SteerTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocols = match (self.tcp, self.udp) {
            (true, true) => "tcp+udp",
            (true, false) => "tcp",
            (false, true) => "udp",
            (false, false) => "no protocol",
        };
        write!(f, "{protocols} to ")?;
        if self.networks.is_empty() {
            f.write_str("any")?;
        }
        for (i, (addr, prefix)) in self.networks.iter().enumerate() {
            write!(f, "{}{addr}/{prefix}", if i == 0 { "" } else { "," })?;
        }
        for (i, (low, high)) in self.ports.iter().enumerate() {
            f.write_str(if i == 0 { " port " } else { "," })?;
            match low == high {
                true => write!(f, "{low}")?,
                false => write!(f, "{low}-{high}")?,
            }
        }
        Ok(())
    }
}

/// What strict mode steers. Empty means nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrictScope {
    /// The sockets of the selected programs, as they are now.
    #[serde(default)]
    pub sockets: Vec<SteerSocket>,
    /// Destinations steered for every program.
    #[serde(default)]
    pub targets: Vec<SteerTarget>,
}

impl StrictScope {
    /// Whether the scope names nothing at all.
    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty() && self.targets.is_empty()
    }
}

/// What is really in pf, as far as it can be told. This is what a user
/// interface should show; a switch that is on says nothing about it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrictStatus {
    /// Strict mode was asked for on this tunnel.
    pub requested: bool,
    /// pf holds exactly what the scope calls for and acts on it: pf is
    /// enabled, the main ruleset evaluates Ferry's anchor, and the anchor
    /// lists the rules that were loaded. Checked against pf, not against
    /// the record. With nothing to steer this is true when the anchor is
    /// empty, whether pf is enabled or not.
    pub in_effect: bool,
    /// Number of steering rules pf listed in the anchor at the last look.
    pub rules: usize,
    /// The sockets the rules name: the scope of the effect. They are
    /// steered only while `in_effect` is true.
    pub sockets: Vec<SteerSocket>,
    /// The targets the rules name, in normal form (networks masked and
    /// merged, port ranges merged); steered only while `in_effect` is true.
    pub targets: Vec<SteerTarget>,
    /// Entries of the scope that could not be turned into rules, with the
    /// reason (for example a socket whose address belongs to no physical
    /// interface). They are not steered.
    pub skipped: Vec<String>,
    /// Why it is not in effect, if it is not.
    pub error: Option<String>,
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// A target in normal form: networks masked, sorted and without those inside
/// another; port ranges sorted and merged. "Any destination" and "any port"
/// are empty lists. Refuses a target that would not narrow anything.
fn normal_target(target: &SteerTarget) -> Result<SteerTarget, String> {
    if !target.tcp && !target.udp {
        return Err("it names neither TCP nor UDP".to_string());
    }
    let mut nets = Vec::new();
    let mut any = false;
    for &(addr, prefix) in &target.networks {
        if prefix > 32 {
            return Err(format!("{addr}/{prefix} is not an IPv4 network"));
        }
        any |= prefix == 0;
        nets.push(Net4::new(addr, prefix));
    }
    if any {
        nets.clear();
    }
    nets.sort();
    nets.dedup();
    let all = nets.clone();
    nets.retain(|net| !all.iter().any(|other| other != net && other.contains(net)));

    let mut ranges = target.ports.clone();
    if let Some((low, high)) = ranges.iter().find(|(low, high)| *low == 0 || low > high) {
        return Err(format!("{low}-{high} is not a port range"));
    }
    ranges.sort();
    let mut ports: Vec<(u16, u16)> = Vec::new();
    for (low, high) in ranges {
        match ports.last_mut() {
            Some(last) if u32::from(low) <= u32::from(last.1) + 1 => last.1 = last.1.max(high),
            _ => ports.push((low, high)),
        }
    }
    if ports == [(1, u16::MAX)] {
        ports.clear();
    }

    if ports.is_empty() {
        if nets.is_empty() {
            return Err("it names neither a destination network nor a port, and would steer everything".to_string());
        }
        // No real destination is that large; this is "everything" in pieces.
        if let Some(wide) = nets.iter().find(|net| net.prefix < 8) {
            return Err(format!("{wide} without a port is too wide to count as a destination"));
        }
    }
    Ok(SteerTarget {
        tcp: target.tcp,
        udp: target.udp,
        networks: nets.iter().map(|net| (net.addr, net.prefix)).collect(),
        ports,
    })
}

/// How many rules a target in normal form makes on one interface.
fn target_rules(target: &SteerTarget) -> usize {
    (target.tcp as usize + target.udp as usize) * target.networks.len().max(1) * target.ports.len().max(1)
}

/// The scope in normal form: sockets sorted and each once, targets as
/// [`normal_target`] makes them. An unusable target is an error here, so
/// that a caller's mistake is reported instead of silently not steering.
fn normal_scope(scope: &StrictScope) -> io::Result<StrictScope> {
    let mut sockets = scope.sockets.clone();
    sockets.sort();
    sockets.dedup();
    let mut targets = Vec::new();
    for target in &scope.targets {
        targets.push(normal_target(target).map_err(|why| invalid(format!("strict mode target `{target}`: {why}")))?);
    }
    targets.sort();
    targets.dedup();
    let rules: usize = targets.iter().map(target_rules).sum();
    if rules > MAX_TARGET_RULES {
        return Err(invalid(format!(
            "the strict mode targets come to {rules} rules per interface; the limit is {MAX_TARGET_RULES}"
        )));
    }
    Ok(StrictScope { sockets, targets })
}

// ---------------------------------------------------------------------------
// Networks and interfaces
// ---------------------------------------------------------------------------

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

    /// Reads `a.b.c.d/n`, or `a.b.c.d` for a single host, as pfctl prints
    /// the entries of a table.
    fn parse(s: &str) -> Option<Self> {
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok().filter(|p| *p <= 32)?),
            None => (s, 32),
        };
        Some(Self::new(addr.parse().ok()?, prefix))
    }
}

/// As pfctl spells it: a single host without `/32`.
impl fmt::Display for Net4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.prefix {
            32 => write!(f, "{}", self.addr),
            prefix => write!(f, "{}/{prefix}", self.addr),
        }
    }
}

/// Destinations that are local wherever the machine is: private ranges,
/// link-local, multicast and broadcast.
const LOCAL_RANGES: [Net4; 6] = [
    Net4::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Net4::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Net4::new(Ipv4Addr::new(192, 168, 0, 0), 16),
    Net4::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    Net4::new(Ipv4Addr::new(224, 0, 0, 0), 4),
    Net4::new(Ipv4Addr::BROADCAST, 32),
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

/// What goes into the table of destinations that stay direct: the connected
/// networks (see [`connected_subnets`]) and the ranges that are always
/// local. Sorted, each once.
pub(crate) fn local_table(addrs: &[IfAddr], tun: &str) -> Vec<Net4> {
    let mut nets = connected_subnets(addrs, tun);
    nets.extend(LOCAL_RANGES);
    nets.sort();
    nets.dedup();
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

/// The physical interfaces that own a socket's local address, which are the
/// ones its packets leave through; or why the socket cannot be steered.
fn socket_interfaces(addrs: &[IfAddr], tun: &str, socket: &SteerSocket) -> Result<Vec<String>, String> {
    let ip = *socket.local.ip();
    if ip.is_unspecified() {
        return Err("it is not bound to an address, so it follows the routes into the tunnel already".to_string());
    }
    if socket.local.port() == 0 {
        return Err("it has no port yet".to_string());
    }
    let owners: Vec<&IfAddr> = addrs.iter().filter(|a| a.addr == ip).collect();
    let mut names: Vec<String> = owners
        .iter()
        .filter(|a| is_physical(a, tun) && is_interface_name(&a.name))
        .map(|a| a.name.clone())
        .collect();
    names.sort();
    names.dedup();
    match (names.is_empty(), owners.first()) {
        (false, _) => Ok(names),
        (true, None) => Err(format!("no interface has the address {ip}")),
        (true, Some(owner)) if owner.name == tun => {
            Err(format!("{ip} is the tunnel's own address; what leaves from it is in the tunnel already"))
        }
        (true, Some(owner)) => Err(format!(
            "{ip} belongs to {}, which is not a physical interface that is up (loopback, another tunnel, or down)",
            // The name comes from the system; show it without anything odd.
            owner.name.chars().filter(char::is_ascii_alphanumeric).collect::<String>()
        )),
    }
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

// ---------------------------------------------------------------------------
// From a scope to rule text
// ---------------------------------------------------------------------------

/// What a scope comes to on this machine as it is now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The text `pfctl -f` reads: a comment, the table if a rule uses it,
    /// and [`Plan::rules`], one to a line.
    pub text: String,
    /// The steering rules, each spelled the way pfctl lists it.
    pub rules: Vec<String>,
    /// The sockets that got a rule.
    pub sockets: Vec<SteerSocket>,
    /// The targets that got rules, in normal form.
    pub targets: Vec<SteerTarget>,
    /// What got none, and why.
    pub skipped: Vec<String>,
    /// The contents of the table, if a rule uses it. Sorted.
    pub table: Option<Vec<Net4>>,
}

/// The rules for `scope`. `tun` is the TUN device and `gateway` the next hop
/// on it (the device's own address, which is also its peer: see
/// `sys::configure_device`); `addrs` are the machine's interface addresses.
///
/// Every rule names one physical interface and either one socket or one
/// destination selector: there is never a rule for every interface, nor one
/// for everything on an interface. Sockets and targets are written in sorted
/// order, each once, so the same scope on the same network always gives the
/// same text.
pub(crate) fn plan(tun: &str, gateway: Ipv4Addr, addrs: &[IfAddr], scope: &StrictScope) -> Plan {
    let mut plan = Plan::default();
    let route = format!("route-to ({tun} {gateway})");
    let mut local = false;
    // Two targets can come to the same rule (one for TCP and UDP to a
    // network, another for TCP alone to the same network); it is written
    // once, where it first comes up.
    let mut written: HashSet<String> = HashSet::new();

    let mut sockets = scope.sockets.clone();
    sockets.sort();
    sockets.dedup();
    let mut beyond = 0;
    for socket in sockets {
        let names = match socket_interfaces(addrs, tun, &socket) {
            Ok(names) => names,
            Err(why) => {
                plan.skipped.push(format!("{socket}: {why}"));
                continue;
            }
        };
        if plan.rules.len() + names.len() > MAX_SOCKET_RULES {
            beyond += 1;
            continue;
        }
        for name in names {
            plan.rules.push(format!(
                "pass out quick on {name} {route} inet proto {proto} from {ip} port = {port} to ! <{TABLE}>{flags} \
                 keep state",
                proto = socket.proto,
                ip = socket.local.ip(),
                port = socket.local.port(),
                flags = socket.proto.flags(),
            ));
        }
        local = true;
        plan.sockets.push(socket);
    }
    if beyond > 0 {
        plan.skipped.push(format!("{beyond} more sockets: the limit of {MAX_SOCKET_RULES} socket rules is reached"));
    }

    let physical = physical_interfaces(addrs, tun);
    let mut targets = Vec::new();
    for target in &scope.targets {
        match normal_target(target) {
            Ok(target) => targets.push(target),
            Err(why) => plan.skipped.push(format!("target `{target}`: {why}")),
        }
    }
    targets.sort();
    targets.dedup();
    let mut budget = MAX_TARGET_RULES;
    for target in targets {
        if physical.is_empty() {
            plan.skipped.push(format!("target `{target}`: no physical interface has an IPv4 address"));
            continue;
        }
        let Some(left) = budget.checked_sub(target_rules(&target)) else {
            plan.skipped.push(format!("target `{target}`: the limit of {MAX_TARGET_RULES} target rules is reached"));
            continue;
        };
        budget = left;
        let mut protocols = Vec::new();
        if target.tcp {
            protocols.push(SteerProto::Tcp);
        }
        if target.udp {
            protocols.push(SteerProto::Udp);
        }
        let destinations: Vec<String> = match target.networks.is_empty() {
            true => {
                local = true;
                vec![format!("! <{TABLE}>")]
            }
            false => target.networks.iter().map(|(addr, prefix)| Net4::new(*addr, *prefix).to_string()).collect(),
        };
        let ports: Vec<String> = match target.ports.is_empty() {
            true => vec![String::new()],
            false => target
                .ports
                .iter()
                .map(|(low, high)| if low == high { format!(" port = {low}") } else { format!(" port {low}:{high}") })
                .collect(),
        };
        for name in &physical {
            for proto in &protocols {
                for destination in &destinations {
                    for port in &ports {
                        let rule = format!(
                            "pass out quick on {name} {route} inet proto {proto} from any to {destination}{port}{flags} \
                             keep state",
                            flags = proto.flags(),
                        );
                        if written.insert(rule.clone()) {
                            plan.rules.push(rule);
                        }
                    }
                }
            }
        }
        plan.targets.push(target);
    }

    plan.text = format!(
        "\
# Ferry strict mode. Made by Ferry and loaded into the pf anchor
# \"{ANCHOR}\"; kept in memory only. Every rule steers one socket of a
# selected program, or one destination the user named, into {tun}.
# To remove it by hand: sudo pfctl -a '{ANCHOR}' -F all
"
    );
    if local && !plan.rules.is_empty() {
        let table = local_table(addrs, tun);
        let entries: Vec<String> = table.iter().map(Net4::to_string).collect();
        plan.text.push_str(&format!("table <{TABLE}> const {{ {} }}\n", entries.join(", ")));
        plan.table = Some(table);
    }
    for rule in &plan.rules {
        plan.text.push_str(rule);
        plan.text.push('\n');
    }
    plan
}

// ---------------------------------------------------------------------------
// Reading what pfctl prints
// ---------------------------------------------------------------------------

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

/// Whether pf is enabled, from what `pfctl -s info` prints (its first line
/// is `Status: Enabled for 0 days 00:12:34 ...` or `Status: Disabled ...`).
/// `None` if no such line is found.
pub(crate) fn parse_enabled(info: &str) -> Option<bool> {
    info.lines().find_map(|line| match line.trim().strip_prefix("Status:")?.split_whitespace().next()? {
        "Enabled" => Some(true),
        "Disabled" => Some(false),
        _ => None,
    })
}

/// The rules in what pfctl prints, each on one line with single spaces, so
/// that a listing (`pfctl -a <anchor> -sr`) can be compared with a dry run
/// (`pfctl -n -vv -f`). The dry run numbers its rules (`@0 pass ...`),
/// follows each with a bracketed line, prints the table definition and
/// counts the table's addresses inside the reference (`<name:0>`); a listing
/// has none of that.
pub(crate) fn normal_rules(output: &str) -> Vec<String> {
    const NOT_RULES: [&str; 6] = ["[", "#", "table ", "pfctl:", "No ALTQ", "ALTQ "];
    output
        .lines()
        .filter_map(|line| {
            let mut line = line.trim();
            if let Some((number, rule)) = line.strip_prefix('@').and_then(|rest| rest.split_once(' ')) {
                if number.bytes().all(|b| b.is_ascii_digit()) {
                    line = rule;
                }
            }
            if line.is_empty() || NOT_RULES.iter().any(|prefix| line.starts_with(prefix)) {
                return None;
            }
            Some(normal_rule(line))
        })
        .collect()
}

fn normal_rule(line: &str) -> String {
    let spaced = line.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::with_capacity(spaced.len());
    let mut rest = spaced.as_str();
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>') else { break };
        let name = &rest[open + 1..open + close];
        out.push_str(&rest[..=open]);
        out.push_str(name.split(':').next().unwrap_or(name));
        out.push('>');
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out
}

/// The addresses `pfctl -t <table> -T show` prints, one to a line. Sorted,
/// each once.
pub(crate) fn parse_table(output: &str) -> Vec<Net4> {
    let mut nets: Vec<Net4> = output.lines().filter_map(|line| Net4::parse(line.trim())).collect();
    nets.sort();
    nets.dedup();
    nets
}

/// One way in which pf does not hold, or does not act on, what was loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// pf could not be asked at all (not root, or pfctl failed).
    Unknown(String),
    Disabled,
    /// The main ruleset does not evaluate `com.apple/*`.
    NotReferenced,
    /// The anchor lists no rules where some were loaded.
    Missing,
    /// The anchor lists other rules than the ones loaded; `first` is the
    /// first line that differs, as pf has it.
    Differs { expected: usize, found: usize, first: String },
    /// The table is gone or holds other addresses.
    Table,
}

impl Fault {
    /// Whether loading the rules again, or enabling pf again, puts it right.
    fn can_be_repaired(&self) -> bool {
        !matches!(self, Fault::Unknown(_) | Fault::NotReferenced)
    }

    fn needs_reload(&self) -> bool {
        matches!(self, Fault::Missing | Fault::Differs { .. } | Fault::Table)
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Unknown(why) => write!(f, "pf could not be asked: {why}"),
            Fault::Disabled => f.write_str("pf is disabled"),
            Fault::NotReferenced => write!(
                f,
                "the main pf ruleset has no `anchor \"{MAIN_ANCHOR}\"` line, so the rules in {ANCHOR} are not looked at"
            ),
            Fault::Missing => write!(f, "the anchor {ANCHOR} is empty"),
            Fault::Differs { expected, found, first } => write!(
                f,
                "the anchor {ANCHOR} does not hold the rules that were loaded ({found} listed, {expected} expected; \
                 first difference: `{first}`)"
            ),
            Fault::Table => write!(f, "the table <{TABLE}> in {ANCHOR} is missing or holds other addresses"),
        }
    }
}

fn describe(faults: &[Fault]) -> Option<String> {
    (!faults.is_empty()).then(|| faults.iter().map(Fault::to_string).collect::<Vec<_>>().join("; "))
}

// ---------------------------------------------------------------------------
// The record, and taking everything out again
// ---------------------------------------------------------------------------

/// What strict mode has put into pf; enough to take it out again. It says
/// nothing about whether the rules are in effect: pf is asked for that.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StrictState {
    /// The anchor the rules were loaded into. For whoever reads the file, and
    /// to tell records of another version apart: the code only ever acts on
    /// [`ANCHOR`].
    pub anchor: String,
    /// The TUN device the rules steer into.
    pub device: String,
    /// The pf enable reference to release when the rules are removed.
    #[serde(default)]
    pub token: Option<String>,
    /// `kern.bootsessionuuid` at the time of loading. pf forgets everything
    /// at a restart of the machine, so a record from an earlier boot says
    /// nothing about now. Empty when unknown.
    #[serde(default)]
    pub boot: String,
    /// (source address, destination address) of flows that were steered:
    /// the states to kill when the rules are removed. At most [`MAX_FLOWS`].
    #[serde(default)]
    pub flows: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// More flows were steered than `flows` could hold.
    #[serde(default)]
    pub flows_lost: bool,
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

/// What is still in pf (or on disk) after a removal that did not finish.
/// The record in the state directory lists the same, so that the next
/// attempt does only what is left.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Leftover {
    /// The anchor may still hold rules: emptying it failed.
    pub rules: bool,
    /// Ferry's pf enable reference, not released yet.
    pub token: Option<String>,
    /// (source, destination) of steered flows whose states were not killed.
    pub flows: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// The record itself could not be read, updated or removed.
    pub record: bool,
}

impl Leftover {
    fn of(state: &StrictState, rules: bool) -> Self {
        Self { rules, token: state.token.clone(), flows: state.flows.clone(), record: false }
    }

    /// The commands that take out by hand what is left, as text for the
    /// user (they need root). Only Ferry's anchor, its own reference and the
    /// recorded host pairs are named.
    pub fn commands(&self) -> Vec<String> {
        let mut commands = Vec::new();
        if self.rules {
            commands.push(format!("sudo {PFCTL} -a {ANCHOR} -F all"));
        }
        for (source, destination) in &self.flows {
            commands.push(format!("sudo {PFCTL} -k {source} -k {destination}"));
        }
        if let Some(token) = &self.token {
            commands.push(format!("sudo {PFCTL} -X {token}"));
        }
        commands
    }
}

impl fmt::Display for Leftover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if self.rules {
            parts.push(format!("the rules in {ANCHOR}"));
        }
        if let Some(token) = &self.token {
            parts.push(format!("the pf enable reference {token}"));
        }
        if !self.flows.is_empty() {
            parts.push(format!("the states of {} steered flows", self.flows.len()));
        }
        if self.record {
            parts.push(format!("the record {STRICT_FILE}"));
        }
        f.write_str(&parts.join(", "))
    }
}

/// What removing strict mode from pf came to; see [`strict_clear`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cleanup {
    /// There was nothing to remove: no record from this boot, no rules in
    /// the anchor.
    Nothing,
    /// Everything is gone. `already_gone` names what pf had dropped before
    /// it was asked to (a reference released by somebody's `pfctl -d`).
    Done { already_gone: Vec<String> },
    /// Some of it is gone; `left` is not, and the record says so.
    Partial { left: Leftover, why: String },
    /// Nothing was removed; the record stays.
    Failed { left: Leftover, why: String },
}

impl Cleanup {
    /// Nothing of strict mode is left in pf: there was nothing, or all of
    /// it was removed.
    pub fn is_complete(&self) -> bool {
        matches!(self, Cleanup::Nothing | Cleanup::Done { .. })
    }

    /// What is left, if the removal did not finish.
    pub fn left(&self) -> Option<&Leftover> {
        match self {
            Cleanup::Partial { left, .. } | Cleanup::Failed { left, .. } => Some(left),
            _ => None,
        }
    }

    /// `Ok(whether anything was removed)` if nothing is left, otherwise an
    /// error that says what is.
    pub fn into_result(self) -> io::Result<bool> {
        match self {
            Cleanup::Nothing => Ok(false),
            Cleanup::Done { .. } => Ok(true),
            unfinished => Err(io::Error::other(unfinished.to_string())),
        }
    }
}

impl fmt::Display for Cleanup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (left, why, what) = match self {
            Cleanup::Nothing => return f.write_str("there were no strict mode rules to remove"),
            Cleanup::Done { already_gone } if already_gone.is_empty() => {
                return f.write_str("the strict mode rules were removed")
            }
            Cleanup::Done { already_gone } => {
                return write!(f, "the strict mode rules were removed ({} was gone already)", already_gone.join(", "))
            }
            Cleanup::Partial { left, why } => (left, why, "only partly removed"),
            Cleanup::Failed { left, why } => (left, why, "not removed"),
        };
        write!(f, "the strict mode rules were {what}: {why}; still left: {left}")?;
        let commands = left.commands();
        if !commands.is_empty() {
            write!(f, "; to remove it by hand: {}", commands.join("; "))?;
        }
        Ok(())
    }
}

/// Whether `-X <token>` failed because pf no longer holds the reference
/// (somebody ran `pfctl -d`, which drops every reference), rather than
/// because pfctl could not do its work. pfctl's own words for an unknown
/// reference count, and so does pf being off: a disabled pf holds no
/// reference of ours. Anything else, an answer that cannot be had included,
/// is a failure.
fn reference_gone(runner: &dyn CommandRunner, error: &io::Error) -> bool {
    let text = error.to_string();
    let unknown = ["DIOCSTOPREF: Invalid argument", "DIOCSTOPREF: No such file or directory", "pf not enabled"];
    if unknown.iter().any(|words| text.contains(words)) {
        return true;
    }
    runner.run(PFCTL, &["-s", "info"]).is_ok_and(|info| parse_enabled(&info) == Some(false))
}

/// Removes the strict rules for good, kills the states of the flows they
/// steered, releases the pf reference and deletes the record, in that
/// order. `flows` are steered flows the caller knows of besides the ones in
/// the record.
///
/// Each step that fails leaves what it was to remove on record, and the
/// steps after it still run, except after the anchor could not be emptied:
/// then nothing else is touched (the rules would only make new states, and
/// pf should stay referenced while they are there). What has been done is
/// written to the record as it goes (after the kills, after the release), so
/// that a later attempt, also after a crash in between, neither kills
/// states again nor releases a reference twice.
pub(crate) fn clear_with(
    runner: &dyn CommandRunner,
    state_dir: &Path,
    boot: &str,
    flows: &[(Ipv4Addr, Ipv4Addr)],
) -> Cleanup {
    let path = state_dir.join(STRICT_FILE);
    let record = match live_record(state_dir, boot, false) {
        Ok(record) => record,
        Err(e) => {
            return Cleanup::Failed {
                left: Leftover { rules: true, record: true, ..Leftover::default() },
                why: format!("the record {} could not be read: {e}", path.display()),
            };
        }
    };
    let has_rules = match anchor_rules(runner) {
        Ok(rules) => !rules.is_empty(),
        Err(_) if record.is_some() => true, // the record is enough to attempt cleanup
        Err(e) => return Cleanup::Failed {
            left: Leftover { rules: true, ..Leftover::default() },
            why: format!("could not verify whether {ANCHOR} is empty: {e}"),
        },
    };
    if record.is_none() && !has_rules {
        // At most a stale or unusable file is left; tidy it away.
        let _ = live_record(state_dir, boot, true);
        return Cleanup::Nothing;
    }
    let on_record = record.is_some();
    let mut state = record.unwrap_or_else(|| StrictState {
        anchor: ANCHOR.to_string(),
        boot: boot.to_string(),
        ..StrictState::default()
    });
    let mut pairs: BTreeSet<(Ipv4Addr, Ipv4Addr)> = state.flows.iter().copied().collect();
    pairs.extend(flows.iter().copied());
    if pairs.len() > 2 * MAX_FLOWS {
        state.flows_lost = true;
    }
    state.flows = pairs.into_iter().take(2 * MAX_FLOWS).collect();
    if state.flows_lost {
        tracing::warn!(
            "more than {MAX_FLOWS} flows were steered; the states of the oldest are not known and expire by themselves"
        );
    }
    let save = |state: &StrictState| sys::write_state(&path, state);

    // Rules and table of this anchor only; everybody else's rules are not
    // touched, and neither are the states.
    if let Err(e) = runner.run(PFCTL, &["-a", ANCHOR, "-F", "all"]) {
        let mut left = Leftover::of(&state, true);
        let mut why = format!("emptying the anchor failed: {e}");
        // The record has to list what the caller knew besides it.
        if (!on_record || !flows.is_empty()) && save(&state).is_err() {
            left.record = true;
            why.push_str("; the record could not be written either");
        }
        return Cleanup::Failed { left, why };
    }
    let mut errors = Vec::new();

    // A state made by a route-to rule carries the route-to with it. A
    // program that keeps sending on its socket (a WebRTC call) keeps that
    // state alive, and its packets would go on being sent to the TUN device,
    // which may be gone by now, for as long as it talks. So the states of
    // the steered flows have to go as well, and at once.
    //
    // pfctl here cannot kill states by rule, anchor, protocol or port, and
    // `-F states` would empty the whole table, other software's states
    // included. A pair of hosts is the narrowest it can do, so each steered
    // flow's (source, destination) is killed, and nothing else: never
    // everything from an interface's address. Should some other ruleset
    // keep a state for another connection between the same two hosts, it
    // goes too; its packets are then judged by the rules again, which lets
    // them through unless that ruleset only passes opening packets, in which
    // case that one connection has to be made again. A pair whose states are
    // gone already is no error: pfctl kills nothing and says so.
    if !state.flows.is_empty() {
        let mut failed = Vec::new();
        let mut first = None;
        for (source, destination) in std::mem::take(&mut state.flows) {
            if let Err(e) = runner.run(PFCTL, &["-k", &source.to_string(), "-k", &destination.to_string()]) {
                first.get_or_insert_with(|| format!("killing the states from {source} to {destination} failed: {e}"));
                failed.push((source, destination));
            }
        }
        if let Some(first) = first {
            errors.push(match failed.len() {
                1 => first,
                n => format!("{first} (and {} more pairs)", n - 1),
            });
        }
        state.flows = failed;
        if on_record {
            let _ = save(&state);
        }
    }

    let mut already_gone = Vec::new();
    if let Some(token) = state.token.clone() {
        match runner.run(PFCTL, &["-X", &token]) {
            Ok(_) => state.token = None,
            Err(e) if reference_gone(runner, &e) => {
                already_gone.push(format!("the pf enable reference {token}"));
                state.token = None;
            }
            Err(e) => errors.push(format!("releasing the pf enable reference {token} failed: {e}")),
        }
        if on_record && state.token.is_none() {
            let _ = save(&state);
        }
    }

    if errors.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Cleanup::Partial {
                left: Leftover { record: true, ..Leftover::default() },
                why: format!("pf is clean, but the record {} could not be removed: {e}", path.display()),
            },
            _ => Cleanup::Done { already_gone },
        };
    }
    let mut left = Leftover::of(&state, false);
    if let Err(e) = save(&state) {
        left.record = true;
        errors.push(format!("the record could not be updated: {e}"));
    }
    Cleanup::Partial { left, why: errors.join("; ") }
}

/// Removes the strict mode rules a run of Ferry left in pf (after a crash,
/// or a handle that was dropped instead of shut down), and says what that
/// came to. pf itself is asked whether the anchor holds rules, so rules
/// whose record was lost are found too. Until this is called, or TUN mode
/// is started again with strict mode, those rules keep pointing the traffic
/// they name at a TUN device that is gone.
///
/// Only Ferry's own things are removed: its anchor (rules and table), its
/// own pf enable reference, and the pf states of the flows it steered, each
/// by its source and destination address as the record lists them. Other
/// rules and other states are not touched, and pf is not switched off.
///
/// What could not be removed stays on record, and calling this again does
/// the rest (see [`Cleanup`]). Needs root, like [`crate::start`]: without
/// it, inability to inspect the anchor is reported as [`Cleanup::Failed`].
pub fn strict_clear(state_dir: &Path) -> Cleanup {
    clear_with(&SystemRunner, state_dir, &boot_session(), &[])
}

/// Whether the record in `state_dir` says that strict mode rules were
/// loaded and not removed since. Only the record is read; pf is not asked,
/// so this says what there is to clean up, not what is in effect: for that
/// see [`crate::TunHandle::strict_status`] and [`strict_loaded`]. A record
/// written before the machine was last restarted does not count, because pf
/// starts empty.
///
/// The record is private to the user that started TUN mode (root). Asked by
/// anybody else, this cannot read it and returns false.
pub fn strict_active(state_dir: &Path) -> bool {
    matches!(live_record(state_dir, &boot_session(), false), Ok(Some(_)))
}

/// Whether pf holds rules in Ferry's anchor right now, with or without a
/// running tunnel. pf is asked, not the record. Needs root; without it this
/// is an error.
pub fn strict_loaded() -> io::Result<bool> {
    loaded_with(&SystemRunner)
}

pub(crate) fn loaded_with(runner: &dyn CommandRunner) -> io::Result<bool> {
    // Tells "pf cannot be asked" apart from "there is no such anchor", for
    // which listing its rules may fail as well.
    runner.run(PFCTL, &["-s", "info"])?;
    anchor_rules(runner).map(|rules| !rules.is_empty())
}

fn anchor_rules(runner: &dyn CommandRunner) -> io::Result<Vec<String>> {
    match runner.run(PFCTL, &["-a", ANCHOR, "-sr"]) {
        Ok(rules) => Ok(normal_rules(&rules)),
        // macOS pfctl reports a nonexistent (empty) anchor this way.
        // Never interpret a timeout, permission error or missing executable as empty.
        Err(e) if e.to_string().lines().any(|line| line.trim_end().ends_with("DIOCGETRULES: Invalid argument")) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Strict mode for one running TUN
// ---------------------------------------------------------------------------

/// What this run last put into the anchor.
struct Loaded {
    text: String,
    /// The rules as pfctl spells them, from the dry run of `text`.
    expected: Vec<String>,
    /// What the table holds, if the rules use it.
    table: Option<Vec<Net4>>,
}

/// A load that did not work, so as not to repeat it at once.
struct Failed {
    text: String,
    at: Instant,
    why: String,
}

#[derive(Default)]
struct Inner {
    /// The scope as it was last set, in normal form.
    scope: StrictScope,
    /// What the scope came to when the interfaces were last looked at.
    plan: Plan,
    /// `None` while this run has no rules in the anchor.
    loaded: Option<Loaded>,
    /// This run has written its record and touched pf.
    engaged: bool,
    /// This run has switched pf on (`pfctl -E`).
    enabled: bool,
    token: Option<String>,
    /// Why the rules are not in effect, as of the last look at pf.
    fault: Option<String>,
    /// How many rules the anchor listed at the last look.
    listed: usize,
    failed: Option<Failed>,
    /// The fault the monitor last logged, so it is logged once.
    reported: Option<String>,
    /// Cleared, or never started: nothing is loaded any more.
    closed: bool,
}

/// The steered flows seen by the stack.
#[derive(Default)]
struct Flows {
    /// The physical interfaces' addresses: the sources steered packets have.
    physical: Vec<Ipv4Addr>,
    /// (source, destination) and when the pair was last seen, by `clock`.
    seen: HashMap<(Ipv4Addr, Ipv4Addr), u64>,
    clock: u64,
    /// `seen` holds pairs the record does not.
    dirty: bool,
    lost: bool,
}

impl Flows {
    fn pairs(&self) -> Vec<(Ipv4Addr, Ipv4Addr)> {
        let mut pairs: Vec<_> = self.seen.keys().copied().collect();
        pairs.sort();
        pairs
    }
}

/// What the monitor's look at pf came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// Nothing to do.
    Fine,
    /// The interfaces, the connected networks or the scope's outcome
    /// changed, and the rules were loaded anew.
    Updated,
    /// pf did not hold what was loaded (the reason), and now does again.
    Repaired(String),
    /// Not in effect and not repaired. `news` is false if the same reason
    /// was returned the last time.
    Failing { why: String, news: bool },
}

pub(crate) struct Strict {
    runner: Arc<dyn CommandRunner>,
    state_dir: PathBuf,
    device: String,
    /// The next hop on the device for steered packets.
    gateway: Ipv4Addr,
    boot: String,
    addresses: Box<dyn Fn() -> Vec<IfAddr> + Send + Sync>,
    retry_after: Duration,
    inner: Mutex<Inner>,
    /// Never held while pfctl runs: the stack reports flows under it.
    flows: Mutex<Flows>,
    /// Signalled when a flow was seen that the record does not list yet.
    flows_changed: Notify,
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
            retry_after: RETRY_AFTER,
            inner: Mutex::new(Inner::default()),
            flows: Mutex::new(Flows::default()),
            flows_changed: Notify::new(),
        }
    }

    /// Begins strict mode with `scope`. Call once the device and its routes
    /// are up.
    ///
    /// This checks that the main ruleset evaluates Ferry's anchor (so that a
    /// later change of scope cannot fail for that reason) and removes
    /// whatever an earlier run left behind. Nothing else is done while the
    /// scope comes to no rule: pf is loaded and enabled when there is first
    /// something to steer, here or in [`Strict::set_scope`].
    ///
    /// On an error nothing of this run is left in pf, and this `Strict`
    /// stays inert.
    pub fn start(&self, scope: &StrictScope) -> io::Result<StrictStatus> {
        let mut inner = self.inner.lock().unwrap();
        let result = self.start_locked(&mut inner, scope);
        if result.is_err() {
            inner.closed = true;
        }
        result
    }

    fn start_locked(&self, inner: &mut Inner, scope: &StrictScope) -> io::Result<StrictStatus> {
        if !is_interface_name(&self.device) {
            return Err(invalid(format!("{:?} is not a usable interface name", self.device)));
        }
        let scope = normal_scope(scope)?;
        // Read only. Fails when not root.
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
        // A run that crashed left rules for a device that is gone, states
        // that steer into it, and a pf reference. All of it goes before
        // anything new is loaded.
        // Should some of it stay, nothing new is loaded: the new record
        // would take the place of the one that says what is left.
        match clear_with(&*self.runner, &self.state_dir, &self.boot, &[]) {
            Cleanup::Nothing => {}
            Cleanup::Done { .. } => tracing::info!("removed the strict mode rules of an earlier run"),
            unfinished => {
                return Err(io::Error::other(format!("what an earlier run left in pf could not be removed: {unfinished}")))
            }
        }
        inner.scope = scope;
        self.sync(inner)?;
        Ok(self.report(inner))
    }

    /// Replaces the scope. pfctl runs only if the rules come out different
    /// from the ones loaded; otherwise this costs a look at the interface
    /// list and the status returned is the one from the last look at pf.
    ///
    /// An unusable target is an error and changes nothing. So is a load
    /// that fails or does not pass the check against pf: it is taken out
    /// again, and [`Strict::status`] then says why nothing is in effect.
    pub fn set_scope(&self, scope: &StrictScope) -> io::Result<StrictStatus> {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return Err(io::Error::other("strict mode is no longer running on this tunnel"));
        }
        inner.scope = normal_scope(scope)?;
        self.sync(&mut inner)?;
        Ok(self.report(&inner))
    }

    /// Asks pf what is loaded and compares it with what the scope calls for
    /// now. Changes nothing.
    pub fn status(&self) -> StrictStatus {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return StrictStatus {
                requested: true,
                error: Some("strict mode is no longer running on this tunnel".to_string()),
                ..StrictStatus::default()
            };
        }
        self.replan(&mut inner);
        let faults = self.look(&mut inner);
        let wanted = !inner.plan.rules.is_empty();
        let pending = match &inner.loaded {
            None if wanted => Some(match &inner.failed {
                Some(failed) => failed.why.clone(),
                None => "the rules for this scope are not loaded yet".to_string(),
            }),
            Some(loaded) if loaded.text != inner.plan.text => {
                Some("the rules in pf were made for an earlier scope or network; they are about to be replaced".to_string())
            }
            _ => None,
        };
        inner.fault = pending.or_else(|| describe(&faults));
        self.report(&inner)
    }

    /// The monitor's turn: brings the rules up to date with the interfaces,
    /// then asks pf whether it still holds them and acts on them, and puts
    /// back what is missing.
    pub fn check(&self) -> Check {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return Check::Fine;
        }
        let outcome = self.check_locked(&mut inner);
        match &outcome {
            Check::Failing { why, .. } => {
                let news = inner.reported.as_deref() != Some(why.as_str());
                inner.reported = Some(why.clone());
                Check::Failing { why: why.clone(), news }
            }
            _ => {
                inner.reported = None;
                outcome
            }
        }
    }

    fn check_locked(&self, inner: &mut Inner) -> Check {
        match self.sync(inner) {
            Ok(true) => return Check::Updated,
            Ok(false) => {}
            Err(e) => return Check::Failing { why: e.to_string(), news: true },
        }
        if !inner.engaged {
            // This run has put nothing into pf: there is nothing to look at.
            return Check::Fine;
        }
        let faults = self.look(inner);
        inner.fault = describe(&faults);
        let Some(why) = inner.fault.clone() else {
            return Check::Fine;
        };
        if !faults.iter().all(Fault::can_be_repaired) {
            return Check::Failing { why, news: true };
        }
        let repaired = match (faults.iter().any(Fault::needs_reload), inner.loaded.is_some()) {
            (true, true) => self.try_load(inner),
            // Nothing is to be steered, yet the anchor holds rules.
            (true, false) => self.unload(inner),
            // Only switched off.
            (false, _) => self.settle(inner),
        };
        match repaired {
            Ok(()) => Check::Repaired(why),
            Err(e) => Check::Failing { why: format!("{why}; putting it back failed: {e}"), news: true },
        }
    }

    /// Removes the rules; see [`clear_with`]. Afterwards this `Strict` loads
    /// nothing any more. Calling it again after a removal that did not
    /// finish does what is left.
    pub fn clear(&self) -> Cleanup {
        let mut inner = self.inner.lock().unwrap();
        inner.closed = true;
        let flows = self.flows.lock().unwrap().pairs();
        let outcome = clear_with(&*self.runner, &self.state_dir, &self.boot, &flows);
        // The flows whose states are gone must not be killed again by the
        // next attempt; those that are not are in the record as well.
        let left = outcome.left().map(|left| left.flows.clone()).unwrap_or_default();
        self.flows.lock().unwrap().seen = left.into_iter().map(|pair| (pair, 0)).collect();
        *inner = Inner { closed: true, ..Inner::default() };
        outcome
    }

    /// Writes the steered flows into the record if there are new ones. Does
    /// file I/O; the monitor calls it, not the stack.
    pub fn record_flows(&self) {
        let inner = self.inner.lock().unwrap();
        if inner.closed || !inner.engaged || !self.flows.lock().unwrap().dirty {
            return;
        }
        if let Err(e) = self.write_record(&inner) {
            tracing::debug!("could not record the steered flows: {e}");
        }
    }

    /// Resolves when a steered flow was seen that is not in the record yet.
    pub async fn flow_seen(&self) {
        self.flows_changed.notified().await;
    }

    // -- the pieces ---------------------------------------------------------

    fn report(&self, inner: &Inner) -> StrictStatus {
        StrictStatus {
            requested: true,
            in_effect: inner.fault.is_none(),
            rules: inner.listed,
            sockets: inner.plan.sockets.clone(),
            targets: inner.plan.targets.clone(),
            skipped: inner.plan.skipped.clone(),
            error: inner.fault.clone(),
        }
    }

    /// Works out what the scope comes to with the interfaces as they are.
    fn replan(&self, inner: &mut Inner) {
        let addrs = (self.addresses)();
        inner.plan = plan(&self.device, self.gateway, &addrs, &inner.scope);
        self.flows.lock().unwrap().physical = physical_addresses(&addrs, &self.device);
    }

    /// Makes pf hold the rules the scope calls for now. Returns whether
    /// anything had to be loaded or removed.
    fn sync(&self, inner: &mut Inner) -> io::Result<bool> {
        self.replan(inner);
        let wanted = !inner.plan.rules.is_empty();
        match &inner.loaded {
            None if !wanted => {
                // A load that failed earlier is moot now that nothing is to
                // be steered; its error must not linger in the status.
                if inner.failed.take().is_none() {
                    return Ok(false);
                }
                if !inner.engaged {
                    // That failure took out everything this run had put in.
                    inner.fault = None;
                    return Ok(false);
                }
                // The failure emptied the anchor, or tried to: make sure.
                self.unload(inner)?;
                return Ok(true);
            }
            Some(loaded) if wanted && loaded.text == inner.plan.text => return Ok(false),
            _ => {}
        }
        if !wanted {
            // The last socket closed, or the last physical interface went.
            // The anchor is emptied; pf stays referenced and the record
            // stays, for the flows that were steered until now.
            self.unload(inner).inspect_err(|e| inner.fault = Some(e.to_string()))?;
            return Ok(true);
        }
        if let Some(failed) = &inner.failed {
            if failed.text == inner.plan.text && failed.at.elapsed() < self.retry_after {
                return Err(io::Error::other(failed.why.clone()));
            }
        }
        self.try_load(inner).map(|()| true)
    }

    /// Loads the planned rules. If that fails, nothing of it stays: this
    /// run's first load is undone completely, and after a later one the
    /// anchor is emptied (the reference and the record stay), because rules
    /// for sockets that have since closed must not linger. The failure is
    /// remembered and reported.
    fn try_load(&self, inner: &mut Inner) -> io::Result<()> {
        let first = !inner.engaged;
        let Err(e) = self.load(inner) else {
            inner.failed = None;
            return Ok(());
        };
        if first {
            let flows = self.flows.lock().unwrap().pairs();
            let undo = clear_with(&*self.runner, &self.state_dir, &self.boot, &flows);
            if !undo.is_complete() {
                // The record stays and says what is left; the next load
                // finishes the removal first (see `load_file`).
                tracing::warn!("could not take the strict mode rules out again: {undo}");
            }
            (inner.engaged, inner.enabled, inner.token) = (false, false, None);
        } else if let Err(undo) = self.runner.run(PFCTL, &["-a", ANCHOR, "-F", "all"]) {
            tracing::warn!("could not empty the strict mode anchor: {undo}");
        }
        inner.loaded = None;
        inner.listed = 0;
        inner.fault = Some(e.to_string());
        inner.failed = Some(Failed { text: inner.plan.text.clone(), at: Instant::now(), why: e.to_string() });
        Err(e)
    }

    /// Puts the planned text into the anchor, replacing what was there,
    /// makes sure pf is on, and checks with pf that it all arrived. States
    /// are left as they are: the flows they belong to are still to be
    /// steered.
    fn load(&self, inner: &mut Inner) -> io::Result<()> {
        use std::io::Write;

        let text = inner.plan.text.clone();
        let (mut file, tmp) = sys::create_temp(&self.state_dir, "strict-rules.conf")?;
        let written = file.write_all(text.as_bytes());
        drop(file);
        let loaded = written.and_then(|()| self.load_file(inner, &tmp));
        let _ = std::fs::remove_file(&tmp);
        let expected = loaded?;
        inner.loaded = Some(Loaded { text, expected, table: inner.plan.table.clone() });
        if !inner.enabled {
            self.enable(inner)?;
        }
        self.settle(inner)
    }

    fn load_file(&self, inner: &mut Inner, tmp: &Path) -> io::Result<Vec<String>> {
        let file = tmp
            .to_str()
            .ok_or_else(|| invalid("the state directory's path is not valid UTF-8".to_string()))?;
        // A dry run first: it loads nothing, refuses text pf cannot read
        // before anything is changed, and prints the rules the way a
        // listing of the anchor will, which is what they are compared with.
        // Without the optimizer the anchor holds the rules exactly as
        // written, in the written order.
        let parsed = self.runner.run(PFCTL, &["-n", "-vv", "-a", ANCHOR, "-o", "none", "-f", file])?;
        let expected = normal_rules(&parsed);
        if expected.len() != inner.plan.rules.len() {
            return Err(io::Error::other(format!(
                "pfctl read {} rules in a text of {}; nothing was loaded",
                expected.len(),
                inner.plan.rules.len()
            )));
        }
        // On record before the first change, like everything else here. A
        // record that is there already is what an earlier removal could not
        // finish: that goes first, or it would be overwritten.
        if !inner.engaged {
            if live_record(&self.state_dir, &self.boot, false)?.is_some() {
                let earlier = clear_with(&*self.runner, &self.state_dir, &self.boot, &[]);
                if !earlier.is_complete() {
                    return Err(io::Error::other(format!("nothing was loaded: {earlier}")));
                }
            }
            self.write_record(inner)?;
            inner.engaged = true;
        }
        self.runner.run_with_stderr(PFCTL, &["-a", ANCHOR, "-o", "none", "-f", file])?;
        Ok(expected)
    }

    /// Empties the anchor because nothing is to be steered at the moment.
    fn unload(&self, inner: &mut Inner) -> io::Result<()> {
        self.runner.run(PFCTL, &["-a", ANCHOR, "-F", "all"])?;
        inner.loaded = None;
        inner.failed = None;
        self.verify(inner)
    }

    /// Takes a pf enable reference of our own. If one is held already (pf
    /// was switched off under it), the new one is taken before the old one
    /// is given back.
    fn enable(&self, inner: &mut Inner) -> io::Result<()> {
        // The token is on standard error.
        let output = self.runner.run_with_stderr(PFCTL, &["-E"])?;
        inner.enabled = true;
        let Some(token) = parse_token(&output) else {
            tracing::warn!("pfctl -E reported no token; pf is on, but will stay on until the machine restarts");
            return Ok(());
        };
        let old = inner.token.replace(token.clone());
        if let Err(e) = self.write_record(inner) {
            let _ = self.runner.run(PFCTL, &["-X", &token]);
            inner.token = old;
            return Err(e);
        }
        if let Some(old) = old.filter(|old| *old != token) {
            let _ = self.runner.run(PFCTL, &["-X", &old]);
        }
        Ok(())
    }

    /// Asks pf whether what was loaded is in effect, switches pf back on if
    /// that is all that is amiss, and makes anything else an error.
    fn settle(&self, inner: &mut Inner) -> io::Result<()> {
        let mut faults = self.look(inner);
        if faults.contains(&Fault::Disabled) {
            // Somebody switched pf off after this run had switched it on.
            self.enable(inner)?;
            faults = self.look(inner);
        }
        self.conclude(inner, &faults)
    }

    /// Asks pf, and makes anything amiss an error.
    fn verify(&self, inner: &mut Inner) -> io::Result<()> {
        let faults = self.look(inner);
        self.conclude(inner, &faults)
    }

    fn conclude(&self, inner: &mut Inner, faults: &[Fault]) -> io::Result<()> {
        inner.fault = describe(faults);
        match &inner.fault {
            None => Ok(()),
            Some(why) => Err(io::Error::other(format!("the strict mode rules are not in effect: {why}"))),
        }
    }

    /// Asks pf what it holds and compares that with what this run loaded.
    /// Only reads. With nothing loaded, the anchor has to be empty and
    /// nothing else matters.
    fn look(&self, inner: &mut Inner) -> Vec<Fault> {
        inner.listed = 0;
        let info = match self.runner.run(PFCTL, &["-s", "info"]) {
            Ok(info) => info,
            Err(e) => return vec![Fault::Unknown(e.to_string())],
        };
        let listed = match anchor_rules(&*self.runner) {
            Ok(listed) => listed,
            Err(e) => return vec![Fault::Unknown(e.to_string())],
        };
        inner.listed = listed.len();
        let Some(loaded) = &inner.loaded else {
            return match listed.first() {
                None => Vec::new(),
                Some(first) => vec![Fault::Differs { expected: 0, found: listed.len(), first: first.clone() }],
            };
        };

        let mut faults = Vec::new();
        match parse_enabled(&info) {
            Some(true) => {}
            Some(false) => faults.push(Fault::Disabled),
            None => faults.push(Fault::Unknown("`pfctl -s info` did not say whether pf is enabled".to_string())),
        }
        match self.runner.run(PFCTL, &["-sr"]) {
            Ok(main) if has_apple_anchor(&main) => {}
            Ok(_) => faults.push(Fault::NotReferenced),
            Err(e) => faults.push(Fault::Unknown(e.to_string())),
        }
        if listed.is_empty() {
            faults.push(Fault::Missing);
        } else if listed != loaded.expected {
            let at = listed.iter().zip(&loaded.expected).position(|(found, expected)| found != expected);
            let first = match at {
                Some(at) => listed[at].clone(),
                // One is the beginning of the other.
                None => listed.get(loaded.expected.len()).unwrap_or_else(|| &loaded.expected[listed.len()]).clone(),
            };
            faults.push(Fault::Differs { expected: loaded.expected.len(), found: listed.len(), first });
        } else if let Some(table) = &loaded.table {
            let shown = self.runner.run(PFCTL, &["-a", ANCHOR, "-t", TABLE, "-T", "show"]);
            if !shown.is_ok_and(|shown| parse_table(&shown) == *table) {
                faults.push(Fault::Table);
            }
        }
        faults
    }

    /// Writes the record: what to take out of pf again, including the
    /// steered flows seen so far.
    fn write_record(&self, inner: &Inner) -> io::Result<()> {
        let (flows, flows_lost) = {
            let mut flows = self.flows.lock().unwrap();
            flows.dirty = false;
            (flows.pairs(), flows.lost)
        };
        let state = StrictState {
            anchor: ANCHOR.to_string(),
            device: self.device.clone(),
            token: inner.token.clone(),
            boot: self.boot.clone(),
            flows,
            flows_lost,
        };
        sys::write_state(&self.state_dir.join(STRICT_FILE), &state).inspect_err(|_| {
            // Not written after all: the next attempt has to include them.
            self.flows.lock().unwrap().dirty = true;
        })
    }
}

/// The stack reports every flow that reaches the device with a source
/// address other than the device's own. Those whose source is a physical
/// interface's address were steered here by a `route-to` state: nothing else
/// brings such a packet into the tunnel. Their address pairs are what the
/// cleanup kills states by.
impl FlowObserver for Strict {
    fn foreign_source(&self, source: Ipv4Addr, destination: Ipv4Addr) {
        let mut flows = self.flows.lock().unwrap();
        if !flows.physical.contains(&source) {
            return;
        }
        flows.clock += 1;
        let now = flows.clock;
        if let Some(seen) = flows.seen.get_mut(&(source, destination)) {
            *seen = now;
            return;
        }
        if flows.seen.len() >= MAX_FLOWS {
            // The pair that has been quiet the longest makes room.
            if let Some(oldest) = flows.seen.iter().min_by_key(|(_, seen)| **seen).map(|(pair, _)| *pair) {
                flows.seen.remove(&oldest);
                flows.lost = true;
            }
        }
        flows.seen.insert((source, destination), now);
        flows.dirty = true;
        drop(flows);
        self.flows_changed.notify_one();
    }
}

#[cfg(test)]
#[path = "strict_tests.rs"]
mod tests;
