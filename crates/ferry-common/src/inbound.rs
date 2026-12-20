use std::io;

use async_trait::async_trait;
use bytes::Bytes;

use crate::{BoxStream, Session, Target};

/// All UDP packets sent from one local socket (one source ip:port), as seen by
/// an inbound. The dispatcher reads outgoing packets with [`recv`] and writes
/// replies with [`send`].
///
/// [`recv`]: UdpAssociation::recv
/// [`send`]: UdpAssociation::send
#[async_trait]
pub trait UdpAssociation: Send + Sync {
    /// Next packet from the local application and the destination it was
    /// addressed to. Returns an error once the association is closed or idle
    /// for too long; the dispatcher then drops the association.
    async fn recv(&self) -> io::Result<(Bytes, Target)>;

    /// Delivers a reply to the local application. `from` is the address the
    /// application must see as the packet's source, which is the address it
    /// originally sent to (for TUN that may be a fake IP).
    async fn send(&self, data: &[u8], from: &Target) -> io::Result<()>;

    /// The application's address the last packet returned by `recv` came
    /// from, when that can change during the association (a SOCKS5 client
    /// may send from a new socket). `None` when it is fixed, as with TUN,
    /// whose associations are one source address each.
    fn source(&self) -> Option<std::net::SocketAddr> {
        None
    }
}

/// Implemented by the dispatcher; called by every inbound.
#[async_trait]
pub trait InboundHandler: Send + Sync + 'static {
    /// Cancels even incomplete handshakes on final shutdown, not on rebind.
    async fn stopped(&self) {
        std::future::pending().await
    }

    /// Handles one TCP connection until it closes.
    async fn handle_tcp(&self, stream: BoxStream, session: Session);

    /// Handles one UDP association until it closes. `session.target` is the
    /// destination of the first packet.
    async fn handle_udp(&self, assoc: Box<dyn UdpAssociation>, session: Session);
}
