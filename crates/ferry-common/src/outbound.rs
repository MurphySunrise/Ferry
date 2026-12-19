use std::io;

use async_trait::async_trait;

use crate::{BoxStream, Target};

/// A packet-oriented channel through an outbound. One datagram socket can talk
/// to many targets; every packet carries its own address.
#[async_trait]
pub trait OutboundDatagram: Send + Sync {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()>;
    /// Returns the payload length and the remote address the packet came from.
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)>;
}

pub type BoxDatagram = Box<dyn OutboundDatagram>;

/// One way out: direct, reject, a proxy node, or a group that picks a node.
#[async_trait]
pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;

    /// Clash-style type name shown in the API: `Direct`, `Reject`,
    /// `Shadowsocks`, `Trojan`, `Vmess`, `Vless`, `Selector`, `URLTest`...
    fn kind(&self) -> &'static str;

    fn supports_udp(&self) -> bool {
        false
    }

    /// Opens a stream to `target` through this outbound. The returned stream is
    /// ready for application data: all protocol handshakes that must precede
    /// payload are either done or will be sent together with the first write.
    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream>;

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{} does not support UDP", self.name()),
        ))
    }
}
