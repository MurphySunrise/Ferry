use std::net::{IpAddr, SocketAddr};

use crate::Target;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InboundKind {
    Http,
    Socks5,
    Tun,
}

impl InboundKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            InboundKind::Http => "HTTP",
            InboundKind::Socks5 => "Socks5",
            InboundKind::Tun => "Tun",
        }
    }
}

/// How far finding the program behind a connection got.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ProcessState {
    /// Nothing in the kernel's socket tables matches the connection's
    /// source (the socket is gone, or the source is not on this machine).
    #[default]
    Unknown,
    /// Found; `Session::process` names it.
    Ok,
    /// Several sockets fit (a port shared with `SO_REUSEPORT`, or a wildcard
    /// and a specific binding) and they belong to different programs. Each
    /// candidate as "name (pid)". Program rules match none of them.
    Ambiguous(Vec<String>),
    /// The socket belongs to another user's process, which this core may not
    /// look at fully without root. `Session::process` may still hold the
    /// kernel's short name for it; its path is unknown.
    Denied,
    /// Not looked up: no rule needed it and there were too many connections
    /// to do it for display.
    Skipped,
}

impl ProcessState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProcessState::Unknown => "unknown",
            ProcessState::Ok => "ok",
            ProcessState::Ambiguous(_) => "ambiguous",
            ProcessState::Denied => "denied",
            ProcessState::Skipped => "skipped",
        }
    }
}

/// Everything known about one inbound connection (or UDP association) at the
/// moment it enters the dispatcher.
#[derive(Clone, Debug)]
pub struct Session {
    pub network: Network,
    pub inbound: InboundKind,
    /// The local application's address.
    pub source: SocketAddr,
    /// Destination as the inbound saw it. TUN reports raw IPs here; the
    /// dispatcher swaps a fake IP back to its domain before matching rules.
    pub target: Target,
    /// Destination IP once known (after fake-IP reversal or rule-time DNS).
    pub resolved_ip: Option<IpAddr>,
    /// File name of the local program that opened the connection, when known.
    pub process: Option<String>,
    /// Full path of that program.
    pub process_path: Option<String>,
    /// Its process id, when the program was found (also when only its
    /// short name could be read).
    pub process_pid: Option<u32>,
    /// Name and path of a second program with a claim on the connection: the
    /// one that created the socket, or the application a system helper opened
    /// it for. Program rules match either.
    pub process_origin: Option<(String, String)>,
    /// Host name read from the connection's first bytes (TLS server name or
    /// HTTP Host) when the destination arrived as a bare IP. Used for rule
    /// matching and display only; the connection still goes to `target`.
    pub sniffed_host: Option<String>,
    /// Whether `process` could be found, and if not, why.
    pub process_state: ProcessState,
    /// The address the application's socket is connected to, when the
    /// inbound knows it: its own address for the mixed port and listeners.
    /// With the source it pins the application's socket down exactly.
    pub inbound_addr: Option<SocketAddr>,
    /// For a SOCKS5 UDP association: the application's end of the TCP
    /// control connection, a second way to find the program.
    pub control_source: Option<SocketAddr>,
    /// The named listener (profile `listeners:`) the connection came in on.
    pub inbound_name: Option<String>,
    /// The proxy or group that listener sends everything to, bypassing the
    /// rules (Clash's `proxy` on a listener).
    pub special_proxy: Option<String>,
    /// The destination address exactly as the application's packets named
    /// it, for TUN: a fake IP stays a fake IP here after `target` has been
    /// turned back into its domain. `None` for the mixed port and
    /// listeners, whose `target` is already what the application asked for.
    pub addressed: Option<SocketAddr>,
    /// For TUN: whether the connection was carried into the tunnel by
    /// strict mode's firewall rule (its source is a physical interface's
    /// address) rather than by the routes (its source is the tunnel's own
    /// address). `None` when it cannot be told.
    pub steered: Option<bool>,
}

/// How a connection was taken over, as far as Ferry can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takeover {
    /// The mixed port. Whether the application was sent there by the system
    /// proxy setting or configured by hand cannot be told apart.
    MixedPort,
    /// A named listener of the profile.
    Listener,
    /// TUN, by the routes that point the machine at the tunnel.
    Tun,
    /// TUN, by strict mode's firewall rule (a socket bound to a physical
    /// interface's address, which the routes do not catch).
    TunStrict,
    /// TUN, without knowing which of the two.
    TunUnknown,
}

impl Takeover {
    pub fn as_str(&self) -> &'static str {
        match self {
            Takeover::MixedPort => "mixed",
            Takeover::Listener => "listener",
            Takeover::Tun => "tun",
            Takeover::TunStrict => "tun-strict",
            Takeover::TunUnknown => "tun-unknown",
        }
    }
}

impl Session {
    pub fn new(network: Network, inbound: InboundKind, source: SocketAddr, target: Target) -> Self {
        Self {
            network,
            inbound,
            source,
            target,
            resolved_ip: None,
            process: None,
            process_path: None,
            process_pid: None,
            process_origin: None,
            sniffed_host: None,
            process_state: ProcessState::Unknown,
            inbound_addr: None,
            control_source: None,
            inbound_name: None,
            special_proxy: None,
            addressed: None,
            steered: None,
        }
    }

    /// How this connection reached Ferry.
    pub fn takeover(&self) -> Takeover {
        match (self.inbound, self.steered) {
            (InboundKind::Tun, Some(true)) => Takeover::TunStrict,
            (InboundKind::Tun, Some(false)) => Takeover::Tun,
            (InboundKind::Tun, None) => Takeover::TunUnknown,
            _ if self.inbound_name.is_some() => Takeover::Listener,
            _ => Takeover::MixedPort,
        }
    }
}
