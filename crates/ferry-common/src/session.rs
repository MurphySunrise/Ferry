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
    /// Name and path of a second program with a claim on the connection: the
    /// one that created the socket, or the application a system helper opened
    /// it for. Program rules match either.
    pub process_origin: Option<(String, String)>,
    /// Host name read from the connection's first bytes (TLS server name or
    /// HTTP Host) when the destination arrived as a bare IP. Used for rule
    /// matching and display only; the connection still goes to `target`.
    pub sniffed_host: Option<String>,
}

impl Session {
    pub fn new(network: Network, inbound: InboundKind, source: SocketAddr, target: Target) -> Self {
        Self { network, inbound, source, target, resolved_ip: None, process: None, process_path: None, process_origin: None, sniffed_host: None }
    }
}
