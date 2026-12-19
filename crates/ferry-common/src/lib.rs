//! Types and traits shared by every Ferry crate.
//!
//! Data flow: an inbound (mixed port, TUN) produces a [`Session`] plus a stream
//! or UDP association and hands it to an [`InboundHandler`] (the dispatcher in
//! `ferry-core`). The dispatcher picks an [`Outbound`] by rule and relays.

pub mod addr;
pub mod config;
pub mod inbound;
pub mod net;
pub mod outbound;
pub mod session;

pub use addr::{Host, Target};
pub use config::ProxyConfig;
pub use inbound::{InboundHandler, UdpAssociation};
pub use net::{with_pinned_ip, DialNote, Dialer, Resolver, SystemResolver};
pub use outbound::{BoxDatagram, Outbound, OutboundDatagram};
pub use session::{InboundKind, Network, ProcessState, Session, Takeover};

use tokio::io::{AsyncRead, AsyncWrite};

/// Any bidirectional byte stream (TCP, TLS, WebSocket, a netstack socket...).
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;
