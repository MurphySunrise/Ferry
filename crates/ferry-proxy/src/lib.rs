//! Outbound protocols: everything that can carry a connection out of Ferry.
//!
//! [`build`] turns one entry of a profile's `proxies:` list into an
//! [`Outbound`]. [`Direct`] and [`Reject`] are the two built-ins.
//!
//! Streams returned by `connect_tcp` send their protocol header together with
//! the first write (or on their own after a short wait, for protocols where
//! the server speaks first), and buffer writes: flush after writing, as
//! `tokio::io::copy` and `copy_bidirectional` do.

use std::io;
use std::sync::Arc;

use ferry_common::{Dialer, Outbound, ProxyConfig};

mod anytls;
mod crypto;
mod direct;
mod framed;
mod ss;
mod tls;
mod transport;
mod trojan;
mod udp;
mod upstream;
mod vless;
mod vmess;
mod ws;

#[cfg(test)]
mod anytls_pool_tests;
#[cfg(test)]
mod loopback_tests;
#[cfg(test)]
mod sing_box_tests;

pub use anytls::{anytls_session_stats, AnyTlsSessionStats};
pub use direct::{Direct, Reject};

/// Builds a node from one `proxies:` entry.
///
/// A missing or malformed field gives `io::ErrorKind::InvalidInput` with a
/// message naming the node and the field. A protocol, cipher, transport or
/// option that is not implemented gives `io::ErrorKind::Unsupported`; callers
/// log it and skip the node.
pub fn build(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    match cfg.kind.trim().to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => ss::build(cfg, dialer),
        "trojan" => trojan::build(cfg, dialer),
        "vless" => vless::build(cfg, dialer),
        "vmess" => vmess::build(cfg, dialer),
        "http" => upstream::build_http(cfg, dialer),
        "socks5" | "socks" => upstream::build_socks5(cfg, dialer),
        "anytls" => anytls::build(cfg, dialer),
        "direct" => Ok(Arc::new(Direct::named(cfg.name.clone(), dialer))),
        other => Err(transport::unsupported(cfg, format!("protocol `{other}` is not supported yet"))),
    }
}
