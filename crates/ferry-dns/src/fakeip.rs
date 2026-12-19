//! Fake-IP pool and the domain filter that decides which names get real
//! answers instead.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use lru::LruCache;

/// Hands out addresses from a private range, one per domain, and remembers
/// the mapping in both directions.
///
/// Three addresses are never handed out besides the network and broadcast
/// addresses: the first host (the TUN device itself) and the second host (the
/// address the system DNS setting is pointed at while TUN mode is on).
pub struct FakeIpPool {
    network: u32,
    mask: u32,
    first: u32,
    last: u32,
    inner: Mutex<Inner>,
}

struct Inner {
    /// Least recently used first. Unbounded; `assign` keeps it within the range.
    by_domain: LruCache<Arc<str>, u32>,
    by_ip: HashMap<u32, Arc<str>>,
}

/// How many addresses after a domain's own are tried before a mapping is
/// recycled instead.
const MAX_PROBES: u32 = 64;

/// FNV-1a. Must give the same result in every run and every build, which the
/// standard library's hashers do not promise.
fn stable_hash(domain: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in domain.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^ (hash >> 32)
}

impl FakeIpPool {
    /// `cidr` looks like `198.18.0.1/16`; the host part is ignored.
    pub fn new(cidr: &str) -> io::Result<Self> {
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("invalid fake-ip range: {cidr}"));
        let (addr, prefix) = cidr.trim().split_once('/').ok_or_else(bad)?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| bad())?;
        let prefix: u32 = prefix.parse().map_err(|_| bad())?;
        // A /29 still leaves three usable addresses; anything smaller is useless.
        if !(8..=29).contains(&prefix) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("fake-ip range {cidr} must be between /8 and /29"),
            ));
        }
        let mask = u32::MAX << (32 - prefix);
        let network = u32::from(addr) & mask;
        let broadcast = network | !mask;
        let first = network + 3;
        let last = broadcast - 1;
        Ok(Self {
            network,
            mask,
            first,
            last,
            inner: Mutex::new(Inner { by_domain: LruCache::unbounded(), by_ip: HashMap::new() }),
        })
    }

    /// The TUN device's own address (first host).
    pub fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network + 1)
    }

    /// The address reserved for the system DNS setting (second host).
    pub fn dns_address(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network + 2)
    }

    pub fn capacity(&self) -> usize {
        (self.last - self.first + 1) as usize
    }

    /// Whether `ip` lies anywhere inside the range.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask == self.network
    }

    /// The address for `domain`, allocating one if needed.
    ///
    /// The address is derived from the name itself (the first free one at or
    /// after its hash), not handed out in order of arrival. Applications keep
    /// fake addresses longer than the answer's TTL allows, and the pool
    /// starts empty after every restart: with a counter, the address one
    /// name had before the restart would go to whichever name happens to be
    /// asked for first afterwards, and a connection to the stale address
    /// would be sent to the wrong site. This way the same name gets the same
    /// address again, and a stale address maps to nothing unless another
    /// name happens to hash to the same place.
    ///
    /// When the addresses near the hash (or all of them) are taken, the least
    /// recently used mapping is dropped and its address reused.
    pub fn assign(&self, domain: &str) -> Ipv4Addr {
        let mut inner = self.inner.lock().unwrap();
        if let Some(ip) = inner.by_domain.get(domain) {
            return Ipv4Addr::from(*ip);
        }
        let capacity = self.last - self.first + 1;
        let start = (stable_hash(domain) % capacity as u64) as u32;
        let free = (inner.by_ip.len() < capacity as usize)
            .then(|| {
                (0..MAX_PROBES.min(capacity))
                    .map(|i| self.first + (start + i) % capacity)
                    .find(|candidate| !inner.by_ip.contains_key(candidate))
            })
            .flatten();
        let ip = match free {
            Some(ip) => ip,
            None => {
                let (old, ip) = inner.by_domain.pop_lru().expect("no free address means there are mappings");
                tracing::debug!(domain = %old, "no free fake-ip address, recycling the oldest mapping");
                ip
            }
        };
        let key: Arc<str> = Arc::from(domain);
        inner.by_ip.insert(ip, key.clone());
        inner.by_domain.put(key, ip);
        Ipv4Addr::from(ip)
    }

    /// The domain a fake address stands for. Looking a mapping up counts as a
    /// use, so addresses with live connections are the last to be recycled.
    pub fn domain_of(&self, ip: Ipv4Addr) -> Option<String> {
        let mut inner = self.inner.lock().unwrap();
        let domain = inner.by_ip.get(&u32::from(ip))?.clone();
        inner.by_domain.promote(&*domain);
        Some(domain.to_string())
    }
}

/// Clash-style domain patterns:
/// - `example.com`: exactly that name
/// - `+.example.com`: the name and every subdomain
/// - `.example.com`: every subdomain, not the name itself
/// - `*.example.com`, `time.*.com`: each `*` stands for exactly one label
#[derive(Default)]
pub struct DomainFilter {
    exact: HashSet<String>,
    /// Matches the name itself and all subdomains.
    suffix: HashSet<String>,
    /// Matches subdomains only.
    sub_only: HashSet<String>,
    wildcard: Vec<Vec<String>>,
}

impl DomainFilter {
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Self {
        let mut f = Self::default();
        for p in patterns {
            let p = p.as_ref().trim().trim_end_matches('.').to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if let Some(rest) = p.strip_prefix("+.") {
                f.suffix.insert(rest.to_string());
            } else if let Some(rest) = p.strip_prefix('.') {
                f.sub_only.insert(rest.to_string());
            } else if p.contains('*') {
                f.wildcard.push(p.split('.').map(str::to_string).collect());
            } else {
                f.exact.insert(p);
            }
        }
        f
    }

    /// `domain` must be lower-case without a trailing dot.
    pub fn matches(&self, domain: &str) -> bool {
        if self.exact.contains(domain) || self.suffix.contains(domain) {
            return true;
        }
        if !self.suffix.is_empty() || !self.sub_only.is_empty() {
            let mut rest = domain;
            while let Some((_, parent)) = rest.split_once('.') {
                if self.suffix.contains(parent) || self.sub_only.contains(parent) {
                    return true;
                }
                rest = parent;
            }
        }
        if self.wildcard.is_empty() {
            return false;
        }
        let labels: Vec<&str> = domain.split('.').collect();
        self.wildcard.iter().any(|pattern| {
            pattern.len() == labels.len()
                && pattern.iter().zip(&labels).all(|(p, l)| p == "*" || p == l)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_layout() {
        let pool = FakeIpPool::new("198.18.0.1/16").unwrap();
        assert_eq!(pool.gateway(), Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(pool.dns_address(), Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(pool.capacity(), 65536 - 4);
        assert!(pool.contains(Ipv4Addr::new(198, 18, 255, 255)));
        assert!(!pool.contains(Ipv4Addr::new(198, 19, 0, 1)));
        // Never the network, the gateway, the DNS address or the broadcast address.
        for i in 0..2000 {
            let ip = u32::from(pool.assign(&format!("host{i}.example")));
            assert!((u32::from(Ipv4Addr::new(198, 18, 0, 3))..=u32::from(Ipv4Addr::new(198, 18, 255, 254))).contains(&ip));
        }
        assert!(FakeIpPool::new("198.18.0.1").is_err());
        assert!(FakeIpPool::new("198.18.0.1/31").is_err());
        assert!(FakeIpPool::new("nonsense/16").is_err());
    }

    #[test]
    fn same_domain_keeps_its_address() {
        let pool = FakeIpPool::new("10.0.0.0/24").unwrap();
        let a = pool.assign("a.example");
        let b = pool.assign("b.example");
        assert_ne!(a, b);
        assert_eq!(pool.assign("a.example"), a);
        assert_eq!(pool.domain_of(a).as_deref(), Some("a.example"));
        assert_eq!(pool.domain_of(b).as_deref(), Some("b.example"));
        assert_eq!(pool.domain_of(Ipv4Addr::new(10, 0, 0, 200)), None);
    }

    #[test]
    fn recycles_least_recently_used() {
        // /29: hosts .3 to .6, four addresses.
        let pool = FakeIpPool::new("10.0.0.0/29").unwrap();
        assert_eq!(pool.capacity(), 4);
        let ips: Vec<_> = (0..4).map(|i| pool.assign(&format!("d{i}.example"))).collect();
        let mut sorted = ips.clone();
        sorted.sort();
        assert_eq!(sorted, (3..=6).map(|last| Ipv4Addr::new(10, 0, 0, last)).collect::<Vec<_>>());
        // Touch d0 by name and d1 by address, so d2 is now the oldest.
        pool.assign("d0.example");
        pool.domain_of(ips[1]);
        let reused = pool.assign("new.example");
        assert_eq!(reused, ips[2]);
        assert_eq!(pool.domain_of(reused).as_deref(), Some("new.example"));
        // d2 lost its address and gets the next oldest one (d3's).
        assert_eq!(pool.assign("d2.example"), ips[3]);
        assert_eq!(pool.domain_of(ips[0]).as_deref(), Some("d0.example"));
        assert_eq!(pool.domain_of(ips[1]).as_deref(), Some("d1.example"));
    }

    #[test]
    fn a_restart_does_not_hand_an_address_to_another_domain() {
        let before = FakeIpPool::new("198.18.0.1/16").unwrap();
        let names: Vec<String> = (0..500).map(|i| format!("site{i}.example")).collect();
        let issued: Vec<Ipv4Addr> = names.iter().map(|n| before.assign(n)).collect();

        // The core restarts. Applications still hold the old addresses, and
        // the names come back in a different order, mixed with new ones.
        let after = FakeIpPool::new("198.18.0.1/16").unwrap();
        for i in 0..500 {
            after.assign(&format!("other{i}.example"));
        }
        // A stale address is unknown to the new pool, except for the few
        // whose slot one of the new names hashes to as well. (Handing
        // addresses out in order gave every one of them to another name.)
        let moved = issued.iter().filter(|old| after.domain_of(**old).is_some()).count();
        assert!(moved <= 10, "{moved} of 500 stale addresses now belong to another name");
        // And a name that is asked for again gets the address it had.
        let same = names.iter().zip(&issued).filter(|(name, old)| after.assign(name) == **old).count();
        assert!(same >= 490, "only {same} of 500 names kept their address");
    }

    #[test]
    fn a_crowded_neighbourhood_recycles_instead_of_scanning() {
        let pool = FakeIpPool::new("10.0.0.0/16").unwrap();
        // More names than the range holds: every one still gets an address,
        // and the two directions stay consistent.
        for i in 0..(pool.capacity() + 5000) {
            let name = format!("n{i}.example");
            let ip = pool.assign(&name);
            assert_eq!(pool.domain_of(ip).as_deref(), Some(name.as_str()));
        }
        let inner = pool.inner.lock().unwrap();
        assert_eq!(inner.by_domain.len(), inner.by_ip.len());
        assert!(inner.by_ip.len() <= pool.capacity());
    }

    #[test]
    fn filter_patterns() {
        let f = DomainFilter::new(&["*.lan", "+.local", ".sub.example", "exact.example", "time.*.com", "Stun.*.*"]);
        assert!(f.matches("router.lan"));
        assert!(!f.matches("lan"));
        assert!(!f.matches("a.b.lan"));
        assert!(f.matches("local"));
        assert!(f.matches("a.b.local"));
        assert!(f.matches("x.sub.example"));
        assert!(f.matches("y.x.sub.example"));
        assert!(!f.matches("sub.example"));
        assert!(f.matches("exact.example"));
        assert!(!f.matches("not.exact.example"));
        assert!(f.matches("time.apple.com"));
        assert!(!f.matches("time.a.b.com"));
        assert!(f.matches("stun.l.google"));
        assert!(!f.matches("example.org"));
        assert!(!DomainFilter::new::<&str>(&[]).matches("anything.example"));
    }
}
