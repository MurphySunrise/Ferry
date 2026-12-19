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
    /// Name of the local process that opened the connection, when known.
    pub process: Option<String>,
}

impl Session {
    pub fn new(network: Network, inbound: InboundKind, source: SocketAddr, target: Target) -> Self {
        Self { network, inbound, source, target, resolved_ip: None, process: None }
    }
}
