//! Ferry's DNS layer.
//!
//! Two jobs:
//! - [`Dns::resolve`]: real lookups through the configured upstreams, used for
//!   direct connections, proxy server hostnames and IP-based rules.
//! - [`Dns::handle_query`]: answers the queries local applications send while
//!   TUN mode is on. Ordinary names get a fake address from a private range;
//!   the dispatcher later turns that address back into the name with
//!   [`Dns::fake_to_domain`], so the name (not an IP) decides the route.

pub mod fakeip;
pub mod message;
mod upstream;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use lru::LruCache;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use fakeip::{DomainFilter, FakeIpPool};
use message::{
    Query, Question, CLASS_IN, RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA,
    TYPE_HTTPS, TYPE_SVCB,
};
use upstream::Upstream;

const FAKE_TTL: u32 = 1;
const CACHE_ENTRIES: usize = 4096;
const MIN_TTL: u32 = 10;
const MAX_TTL: u32 = 3600;
/// How long an answer without records (NXDOMAIN, empty NOERROR) is cached.
const NEGATIVE_TTL: u32 = 30;
const FALLBACK_NAMESERVERS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];
/// Queries from applications that may be waiting for an upstream at once.
/// Each one holds a socket per upstream for up to a few seconds, so without
/// a limit a burst of them (or a program sending them on purpose) uses up
/// the process's file descriptors, and every other connection fails.
const FORWARD_LIMIT: usize = 64;

#[derive(Clone, Debug)]
pub struct DnsConfig {
    /// Upstreams: `223.5.5.5`, `udp://1.1.1.1:53`, `tcp://...`,
    /// `https://dns.alidns.com/dns-query`, `tls://dns.alidns.com`.
    /// Unknown schemes are skipped with a warning.
    pub nameservers: Vec<String>,
    /// Plain-IP servers used only to resolve the hostnames of DoH/DoT upstreams.
    pub default_nameservers: Vec<String>,
    /// Range fake addresses come from, e.g. `198.18.0.1/16`.
    pub fake_ip_range: String,
    /// Domains that get real answers: `*.lan`, `+.local`, exact names.
    pub fake_ip_filter: Vec<String>,
    /// When false, AAAA queries get an empty NOERROR answer.
    pub ipv6: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            nameservers: FALLBACK_NAMESERVERS.iter().map(|s| s.to_string()).collect(),
            default_nameservers: Vec::new(),
            fake_ip_range: "198.18.0.1/16".to_string(),
            fake_ip_filter: default_fake_ip_filter(),
            ipv6: false,
        }
    }
}

/// Names that break when given a fake address: local networks, connectivity
/// probes, time servers, and peer-to-peer rendezvous servers whose protocols
/// carry the address itself.
pub fn default_fake_ip_filter() -> Vec<String> {
    [
        "*.lan",
        "+.local",
        "+.localdomain",
        "+.home.arpa",
        "localhost.ptlogin2.qq.com",
        // Captive portal and connectivity checks.
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
        // Time.
        "time.*.com",
        "time.*.gov",
        "time.*.edu.cn",
        "time.*.apple.com",
        "time1.*.com",
        "time2.*.com",
        "ntp.*.com",
        "ntp1.*.com",
        "ntp2.*.com",
        "+.pool.ntp.org",
        "+.ntp.org.cn",
        "time1.cloud.tencent.com",
        // STUN.
        "stun.*.*",
        "stun.*.*.*",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

struct CacheEntry {
    expires: Instant,
    response: Arc<[u8]>,
}

pub struct Dns {
    upstreams: Vec<Arc<Upstream>>,
    bootstrap: Vec<Arc<Upstream>>,
    pool: FakeIpPool,
    filter: DomainFilter,
    ipv6: bool,
    cache: Mutex<LruCache<Question, CacheEntry>>,
    forward_slots: tokio::sync::Semaphore,
}

impl Dns {
    pub fn new(cfg: DnsConfig) -> io::Result<Arc<Dns>> {
        let mut tls = None;
        let specs: Vec<String> = if cfg.nameservers.is_empty() {
            FALLBACK_NAMESERVERS.iter().map(|s| s.to_string()).collect()
        } else {
            cfg.nameservers.clone()
        };
        let upstreams: Vec<Arc<Upstream>> =
            specs.iter().filter_map(|s| Upstream::parse(s, &mut tls)).map(Arc::new).collect();
        if upstreams.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("none of the configured nameservers is usable: {}", specs.join(", ")),
            ));
        }

        // Servers that can be reached without a lookup of their own.
        let mut bootstrap: Vec<Arc<Upstream>> = cfg
            .default_nameservers
            .iter()
            .filter_map(|s| Upstream::parse(s, &mut tls))
            .filter(|u| u.is_bootstrap())
            .map(Arc::new)
            .collect();
        if bootstrap.is_empty() {
            bootstrap = upstreams.iter().filter(|u| u.is_bootstrap()).cloned().collect();
        }
        if bootstrap.is_empty() {
            bootstrap = FALLBACK_NAMESERVERS
                .iter()
                .filter_map(|s| Upstream::parse(s, &mut tls))
                .map(Arc::new)
                .collect();
        }

        Ok(Arc::new(Dns {
            upstreams,
            bootstrap,
            pool: FakeIpPool::new(&cfg.fake_ip_range)?,
            filter: DomainFilter::new(&cfg.fake_ip_filter),
            ipv6: cfg.ipv6,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(CACHE_ENTRIES).unwrap())),
            forward_slots: tokio::sync::Semaphore::new(FORWARD_LIMIT),
        }))
    }

    /// Real addresses for `host`, IPv4 first. Cached by TTL; all upstreams are
    /// asked at once and the first real answer wins.
    pub async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let name = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = name.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if name == "localhost" {
            return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
        let a = self.lookup(Question { name: name.clone(), qtype: TYPE_A, qclass: CLASS_IN });
        let mut addrs = if self.ipv6 {
            let aaaa = self.lookup(Question { name: name.clone(), qtype: TYPE_AAAA, qclass: CLASS_IN });
            let (a, aaaa) = tokio::join!(a, aaaa);
            match (a, aaaa) {
                (Ok(a), Ok(aaaa)) => [addrs_of(&a), addrs_of(&aaaa)].concat(),
                (Ok(one), Err(_)) | (Err(_), Ok(one)) => addrs_of(&one),
                (Err(e), Err(_)) => return Err(e),
            }
        } else {
            addrs_of(&a.await?)
        };
        // Never hand a fake address back as if it were real (an upstream that
        // is itself behind a fake-IP resolver could do that).
        addrs.retain(|ip| !self.is_fake_ip(*ip));
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("no address found for {name}")));
        }
        Ok(addrs)
    }

    /// Whether `ip` is an address this pool hands out for domains.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                self.pool.contains(ip) && ip != self.pool.gateway() && ip != self.pool.dns_address()
            }
            IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some_and(|v4| self.is_fake_ip(IpAddr::V4(v4))),
        }
    }

    /// The domain a fake address was issued for, if it is still in the pool.
    pub fn fake_to_domain(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(ip) => self.pool.domain_of(ip),
            IpAddr::V6(ip) => self.pool.domain_of(ip.to_ipv4_mapped()?),
        }
    }

    /// The TUN device's own address inside the fake range (first host).
    pub fn fake_gateway(&self) -> Ipv4Addr {
        self.pool.gateway()
    }

    /// The address inside the fake range reserved for the system DNS setting.
    pub fn fake_dns_address(&self) -> Ipv4Addr {
        self.pool.dns_address()
    }

    /// Answers one raw DNS query the way the TUN DNS hijack needs. `None`
    /// means the packet is not a query and should be dropped.
    ///
    /// - A: a fake address with TTL 1, unless the name is in the fake-IP
    ///   filter or has no dot, in which case the real answer.
    /// - AAAA, HTTPS, SVCB for a name that gets fake addresses: an empty
    ///   NOERROR answer, so applications stay on the fake IPv4 address.
    /// - AAAA for a filtered name: the real answer if `ipv6` is on, otherwise
    ///   empty.
    /// - Everything else: forwarded upstream.
    pub async fn handle_query(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let query = message::parse_query(packet)?;
        if query.opcode() != 0 {
            return Some(message::build_response(packet, &query, RCODE_NOTIMP, &[], 0));
        }
        let q = &query.question;
        if q.qclass == CLASS_IN {
            let real = !q.name.contains('.') || self.filter.matches(&q.name);
            match q.qtype {
                TYPE_A if !real => {
                    let ip = self.pool.assign(&q.name);
                    return Some(message::build_response(packet, &query, RCODE_NOERROR, &[ip.into()], FAKE_TTL));
                }
                TYPE_AAAA if !real || !self.ipv6 => {
                    return Some(message::build_response(packet, &query, RCODE_NOERROR, &[], 0));
                }
                TYPE_HTTPS | TYPE_SVCB if !real => {
                    return Some(message::build_response(packet, &query, RCODE_NOERROR, &[], 0));
                }
                _ => {}
            }
        }
        // What is in the cache costs nothing; anything else needs a free slot.
        // With none free the client is told at once, and asks again.
        let answer = match self.cached(q) {
            Some(resp) => Ok(resp),
            None => match self.forward_slots.try_acquire() {
                Ok(_slot) => self.lookup(q.clone()).await,
                Err(_) => Err(io::Error::other("too many queries are waiting for an upstream")),
            },
        };
        match answer {
            Ok(resp) => Some(reply_from(&resp, packet, &query)),
            Err(e) => {
                tracing::debug!(name = %q.name, qtype = q.qtype, "DNS forward failed: {e}");
                Some(message::build_response(packet, &query, RCODE_SERVFAIL, &[], 0))
            }
        }
    }

    /// Plain UDP DNS server speaking [`handle_query`](Self::handle_query).
    pub async fn serve_udp(self: Arc<Self>, addr: SocketAddr) -> io::Result<JoinHandle<()>> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        Ok(tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, from) = match socket.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("DNS server receive failed: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let packet = buf[..n].to_vec();
                let dns = self.clone();
                let socket = socket.clone();
                tokio::spawn(async move {
                    if let Some(resp) = dns.handle_query(&packet).await {
                        let _ = socket.send_to(&resp, from).await;
                    }
                });
            }
        }))
    }

    /// The cached response for a question, if there is a fresh one.
    fn cached(&self, q: &Question) -> Option<Arc<[u8]>> {
        let mut cache = self.cache.lock().unwrap();
        let entry = cache.get(q)?;
        (entry.expires > Instant::now()).then(|| entry.response.clone())
    }

    /// The raw upstream response for a question, from the cache when fresh.
    /// The transaction id in the returned bytes is arbitrary.
    async fn lookup(&self, q: Question) -> io::Result<Arc<[u8]>> {
        if let Some(response) = self.cached(&q) {
            return Ok(response);
        }
        let query = message::build_query(rand::random(), &q)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid name: {}", q.name)))?;
        let raw = upstream::race(self.upstreams.iter().map(|u| u.exchange(&query, &self.bootstrap))).await?;
        let parsed = message::parse_response(&raw)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed DNS response"))?;
        let response: Arc<[u8]> = Arc::from(raw);
        if parsed.rcode == RCODE_NOERROR || parsed.rcode == RCODE_NXDOMAIN {
            let ttl = parsed.min_ttl.unwrap_or(NEGATIVE_TTL).clamp(MIN_TTL, MAX_TTL);
            let entry =
                CacheEntry { expires: Instant::now() + Duration::from_secs(ttl as u64), response: response.clone() };
            self.cache.lock().unwrap().put(q, entry);
        }
        Ok(response)
    }
}

fn addrs_of(response: &[u8]) -> Vec<IpAddr> {
    message::parse_response(response).map(|r| r.addrs).unwrap_or_default()
}

/// Turns an upstream (possibly cached) response into the reply for a client:
/// the client's transaction id, and the client's own spelling of the question
/// (resolvers that randomise letter case check that it comes back unchanged).
fn reply_from(upstream: &[u8], client_packet: &[u8], query: &Query) -> Vec<u8> {
    let mut out = upstream.to_vec();
    message::set_id(&mut out, query.id);
    if let Some(parsed) = message::parse_response(&out) {
        let end = query.question_end;
        // Same length means every compression pointer in the answer is still valid.
        if parsed.question_end == end && out.len() >= end && client_packet.len() >= end {
            out[12..end].copy_from_slice(&client_packet[12..end]);
        }
    }
    out
}

#[async_trait]
impl ferry_common::Resolver for Dns {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        Dns::resolve(self, host).await
    }
}

#[cfg(test)]
mod tests;
