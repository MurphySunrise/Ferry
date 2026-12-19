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
mod interop_tests;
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

/// Whether [`build`] knows the protocol `kind` at all (a node of it may still
/// ask for an option that is not supported).
pub fn supports(kind: &str) -> bool {
    known_keys(kind).is_some()
}

/// The keys of a `proxies:` entry that [`build`] reads for protocol `kind`,
/// besides the shared `name`, `type`, `server`, `port` and `udp`; `None` for
/// a protocol it does not know. Keep in step with each protocol's `Options`
/// (and `transport::StreamOpts`): the compatibility check reports every
/// other key as not taking effect.
pub fn known_keys(kind: &str) -> Option<&'static [&'static str]> {
    // Each with the shared transport keys (`transport::StreamOpts`).
    const TROJAN: &[&str] = &[
        "password", "ss-opts", "tls", "servername", "sni", "skip-cert-verify", "alpn", "network", "ws-opts", "ws-path",
        "ws-headers", "reality-opts",
    ];
    const VLESS: &[&str] = &[
        "uuid", "flow", "tls", "servername", "sni", "skip-cert-verify", "alpn", "network", "ws-opts", "ws-path",
        "ws-headers", "reality-opts",
    ];
    const VMESS: &[&str] = &[
        "uuid", "alterId", "alter-id", "alterid", "cipher", "tls", "servername", "sni", "skip-cert-verify", "alpn",
        "network", "ws-opts", "ws-path", "ws-headers", "reality-opts",
    ];
    Some(match kind.trim().to_ascii_lowercase().as_str() {
        // `plugin-opts` goes with `plugin`, which is refused as unsupported.
        "ss" | "shadowsocks" => &["cipher", "password", "plugin", "plugin-opts"],
        "trojan" => TROJAN,
        "vless" => VLESS,
        "vmess" => VMESS,
        "http" | "socks5" | "socks" => &["username", "password", "tls", "sni", "skip-cert-verify"],
        "anytls" => &[
            "password",
            "sni",
            "skip-cert-verify",
            "alpn",
            "fingerprint",
            "client-fingerprint",
            "ech-opts",
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
            "disable-reuse",
            "ferry-max-sessions",
        ],
        "direct" => &[],
        _ => return None,
    })
}

#[cfg(test)]
mod known_keys_tests {
    use super::*;

    #[test]
    fn every_protocol_build_knows_has_a_key_list() {
        for kind in ["ss", "shadowsocks", "trojan", "vless", "vmess", "http", "socks5", "socks", "anytls", "direct", "VMess"] {
            assert!(supports(kind), "{kind}");
        }
        for kind in ["hysteria2", "tuic", "wireguard", "ssr", "snell", ""] {
            assert!(!supports(kind), "{kind}");
            let cfg: ProxyConfig =
                serde_json::from_str(&format!(r#"{{"name":"n","type":"{kind}","server":"s","port":1}}"#)).unwrap();
            assert_eq!(build(&cfg, Dialer::system()).err().unwrap().kind(), io::ErrorKind::Unsupported, "{kind}");
        }
    }
}
