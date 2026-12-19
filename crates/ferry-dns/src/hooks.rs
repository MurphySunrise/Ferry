//! What this crate asks of its caller: data and routing it cannot see.
//!
//! The rule engine, the GeoIP database and the domain sets live in
//! `ferry-core`. Each of them reaches this crate through one small trait, and
//! every hook is optional: [`DnsConfig::validate`](crate::DnsConfig::validate)
//! says what a configuration loses without it.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use ferry_common::{BoxDatagram, BoxStream, Target};

/// One DNS server, as handed to the [`UpstreamDialer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// The server's address. Always an IP: a server given by name has
    /// already been resolved, through `default-nameserver` and nothing else,
    /// so the dialer never needs DNS to reach a DNS server.
    pub addr: SocketAddr,
    /// The server's name as configured, when it was not an IP literal, for
    /// rules that match on domains.
    pub host: Option<String>,
    /// The proxy or group the entry asked for with a `#name` suffix
    /// (`https://dns.example/dns-query#Proxy`). `None`: follow the rules.
    pub via: Option<String>,
}

impl UpstreamTarget {
    /// The address in the form outbounds take.
    pub fn target(&self) -> Target {
        Target::from(self.addr)
    }
}

/// Carries DNS traffic to upstream servers the way the routing rules say
/// (`respect-rules`), or through the proxy an entry names (`#name`).
///
/// Implementations must not call back into [`Dns::resolve`](crate::Dns::resolve)
/// for the proxy server they pick: use
/// [`Dns::resolve_proxy_server`](crate::Dns::resolve_proxy_server), which
/// never goes through this trait. (A call that does loop is caught and
/// refused with an error; see `Dns::resolve`.)
#[async_trait]
pub trait UpstreamDialer: Send + Sync {
    /// A TCP stream to a DNS server, routed as the rules say.
    async fn tcp(&self, server: &UpstreamTarget) -> io::Result<BoxStream>;
    /// A datagram tunnel through which DNS over UDP can be sent to `server`,
    /// or `None` to say "send it directly".
    async fn udp(&self, server: &UpstreamTarget) -> io::Result<Option<BoxDatagram>>;
}

/// Named sets of domains: `geosite:xxx` and `rule-set:name` keys.
pub trait DomainSets: Send + Sync {
    /// Whether `domain` (lower-case, no trailing dot) is in the geosite
    /// category `code`. `None`: there is no such category.
    fn geosite(&self, code: &str, domain: &str) -> Option<bool>;
    /// Whether `domain` is in the rule set `name`. `None`: there is no such
    /// rule set, or it holds no domain rules.
    fn rule_set(&self, name: &str, domain: &str) -> Option<bool>;
}

/// Country lookup for `fallback-filter.geoip`.
pub trait GeoIp: Send + Sync {
    /// The ISO country code of `ip` (any letter case), or `None` when the
    /// database does not know the address. An unknown address does not make
    /// `fallback-filter.geoip` reject an answer (as in mihomo's MMDB mode).
    fn country(&self, ip: IpAddr) -> Option<String>;
}

/// The hooks a [`Dns`](crate::Dns) is built with. All optional.
#[derive(Clone, Default)]
pub struct DnsHooks {
    pub dialer: Option<Arc<dyn UpstreamDialer>>,
    pub domain_sets: Option<Arc<dyn DomainSets>>,
    pub geoip: Option<Arc<dyn GeoIp>>,
}

impl fmt::Debug for DnsHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsHooks")
            .field("dialer", &self.dialer.is_some())
            .field("domain_sets", &self.domain_sets.is_some())
            .field("geoip", &self.geoip.is_some())
            .finish()
    }
}
