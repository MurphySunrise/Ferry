//! Fake-IP pool and the domain filter that decides which names get real
//! answers instead.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use lru::LruCache;

/// How many addresses after a domain's own are tried before a mapping is
/// recycled instead.
const MAX_PROBES: u64 = 64;

/// Bound retained mappings independently of the size of either address range.
const MAX_MAPPINGS: usize = 65_536;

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

/// The mapping both pools share: domain to slot number and back. A slot is
/// an offset into the pool's usable addresses.
struct Slots {
    /// Slots that exist (usable addresses in the range).
    capacity: u64,
    /// Mappings kept at once; never more than `capacity`.
    max_entries: usize,
    inner: Mutex<Inner>,
}

struct Inner {
    /// Least recently used first. Unbounded; `assign` keeps it within bounds.
    by_domain: LruCache<Arc<str>, u64>,
    by_ip: HashMap<u64, Arc<str>>,
}

impl Slots {
    fn new(capacity: u64, max_entries: usize) -> Self {
        let max_entries = (max_entries as u64).min(capacity) as usize;
        Self { capacity, max_entries, inner: Mutex::new(Inner { by_domain: LruCache::unbounded(), by_ip: HashMap::new() }) }
    }

    /// The slot for `domain`, allocating one if needed.
    ///
    /// The slot is derived from the name itself (the first free one at or
    /// after its hash), not handed out in order of arrival. Applications keep
    /// fake addresses longer than the answer's TTL allows, and the pool
    /// starts empty after every restart: with a counter, the address one
    /// name had before the restart would go to whichever name happens to be
    /// asked for first afterwards, and a connection to the stale address
    /// would be sent to the wrong site. This way the same name gets the same
    /// address again, and a stale address maps to nothing unless another
    /// name happens to hash to the same place.
    ///
    /// When the pool is full, or the slots near the hash are all taken, the
    /// least recently used mapping is dropped to make room.
    fn assign(&self, domain: &str) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        if let Some(slot) = inner.by_domain.get(domain) {
            return *slot;
        }
        let mut freed = None;
        if inner.by_ip.len() >= self.max_entries {
            freed = Self::recycle(&mut inner);
        }
        let start = stable_hash(domain) % self.capacity;
        let near = (0..MAX_PROBES.min(self.capacity))
            .map(|i| ((start as u128 + i as u128) % self.capacity as u128) as u64)
            .find(|candidate| !inner.by_ip.contains_key(candidate));
        let slot = match near.or(freed) {
            Some(slot) => slot,
            None => Self::recycle(&mut inner).expect("a crowded neighbourhood means there are mappings"),
        };
        let key: Arc<str> = Arc::from(domain);
        inner.by_ip.insert(slot, key.clone());
        inner.by_domain.put(key, slot);
        slot
    }

    /// Drops the least recently used mapping and returns its slot.
    fn recycle(inner: &mut Inner) -> Option<u64> {
        let (old, slot) = inner.by_domain.pop_lru()?;
        inner.by_ip.remove(&slot);
        tracing::debug!(domain = %old, "fake-ip pool is crowded, recycling the oldest mapping");
        Some(slot)
    }

    /// The domain a slot stands for. Looking a mapping up counts as a use, so
    /// addresses with live connections are the last to be recycled.
    fn domain_of(&self, slot: u64) -> Option<String> {
        let mut inner = self.inner.lock().unwrap();
        let domain = inner.by_ip.get(&slot)?.clone();
        inner.by_domain.promote(&*domain);
        Some(domain.to_string())
    }

    fn len(&self) -> usize {
        self.inner.lock().unwrap().by_ip.len()
    }
}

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
    slots: Slots,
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
        let capacity = (last - first + 1) as u64;
        Ok(Self { network, mask, first, last, slots: Slots::new(capacity, MAX_MAPPINGS) })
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

    /// Mappings currently held.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `ip` lies anywhere inside the range.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask == self.network
    }

    /// The first and last address of the whole range.
    pub fn bounds(&self) -> (Ipv4Addr, Ipv4Addr) {
        (Ipv4Addr::from(self.network), Ipv4Addr::from(self.network | !self.mask))
    }

    /// The address for `domain`, allocating one if needed. The same name gets
    /// the same address in every run (see `Slots::assign` for why).
    pub fn assign(&self, domain: &str) -> Ipv4Addr {
        Ipv4Addr::from(self.first + self.slots.assign(domain) as u32)
    }

    /// The domain a fake address stands for. Looking a mapping up counts as a
    /// use, so addresses with live connections are the last to be recycled.
    pub fn domain_of(&self, ip: Ipv4Addr) -> Option<String> {
        let ip = u32::from(ip);
        if !(self.first..=self.last).contains(&ip) {
            return None;
        }
        self.slots.domain_of((ip - self.first) as u64)
    }
}

/// The IPv6 counterpart of [`FakeIpPool`]: the same name-derived, stable
/// mapping in a range such as `fdfe:dcba:9876::/64`.
///
/// The layout mirrors the IPv4 pool: the first host (`::1` of the range) is
/// the TUN device, the second is the DNS address, and names get the addresses
/// after those. A /64 has far more addresses than there will ever be names,
/// so two names practically never want the same one; what bounds the pool is
/// the number of mappings it keeps (65 536), the least recently used going
/// first.
pub struct FakeIpPool6 {
    network: u128,
    mask: u128,
    prefix: u8,
    first: u128,
    slots: Slots,
}

impl FakeIpPool6 {
    /// `cidr` looks like `fdfe:dcba:9876::1/64`; the host part is ignored.
    pub fn new(cidr: &str) -> io::Result<Self> {
        let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid IPv6 fake-ip range {cidr}: {why}"));
        let (addr, prefix) = cidr.trim().split_once('/').ok_or_else(|| bad("expected address/prefix"))?;
        let addr: Ipv6Addr = addr.parse().map_err(|_| bad("not an IPv6 address"))?;
        let prefix: u8 = prefix.parse().map_err(|_| bad("not a prefix length"))?;
        if !(16..=124).contains(&prefix) {
            return Err(bad("the prefix must be between /16 and /124"));
        }
        let mask = u128::MAX << (128 - prefix as u32);
        let network = u128::from(addr) & mask;
        // ::/8 holds the unspecified and loopback addresses and the forms that
        // carry an IPv4 address inside; ff00::/8 is multicast.
        let top = (network >> 120) as u8;
        if top == 0 || top == 0xff {
            return Err(bad("the range must be ordinary unicast space, such as fdfe:dcba:9876::/64"));
        }
        let size = 1u128 << (128 - prefix as u32);
        let capacity = (size - 3).min(u64::MAX as u128) as u64;
        Ok(Self { network, mask, prefix, first: network + 3, slots: Slots::new(capacity, MAX_MAPPINGS) })
    }

    /// The TUN device's own IPv6 address (first host).
    pub fn gateway(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.network + 1)
    }

    /// The IPv6 address reserved for the system DNS setting (second host).
    pub fn dns_address(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.network + 2)
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }

    /// The network address of the range.
    pub fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.network)
    }

    /// Mappings kept at most.
    pub fn capacity(&self) -> usize {
        self.slots.max_entries
    }

    /// Mappings currently held.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `ip` lies anywhere inside the range.
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        u128::from(ip) & self.mask == self.network
    }

    /// The address for `domain`, allocating one if needed. The same name gets
    /// the same address in every run.
    pub fn assign(&self, domain: &str) -> Ipv6Addr {
        Ipv6Addr::from(self.first + self.slots.assign(domain) as u128)
    }

    /// The domain a fake address stands for.
    pub fn domain_of(&self, ip: Ipv6Addr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        let offset = u128::from(ip).checked_sub(self.first)?;
        self.slots.domain_of(u64::try_from(offset).ok()?)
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
        let inner = pool.slots.inner.lock().unwrap();
        assert_eq!(inner.by_domain.len(), inner.by_ip.len());
        assert!(inner.by_ip.len() <= pool.capacity());
    }

    #[test]
    fn v6_range_layout() {
        let pool = FakeIpPool6::new("fdfe:dcba:9876::1/64").unwrap();
        assert_eq!(pool.gateway(), "fdfe:dcba:9876::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(pool.dns_address(), "fdfe:dcba:9876::2".parse::<Ipv6Addr>().unwrap());
        assert_eq!((pool.network(), pool.prefix_len()), ("fdfe:dcba:9876::".parse().unwrap(), 64));
        assert!(pool.contains("fdfe:dcba:9876:0:ffff::1".parse().unwrap()));
        assert!(!pool.contains("fdfe:dcba:9877::1".parse().unwrap()));
        let lowest: Ipv6Addr = "fdfe:dcba:9876::3".parse().unwrap();
        for i in 0..2000 {
            let name = format!("host{i}.example");
            let ip = pool.assign(&name);
            assert!(pool.contains(ip) && ip >= lowest, "{ip}");
            assert_eq!(pool.domain_of(ip).as_deref(), Some(name.as_str()));
            assert_eq!(pool.assign(&name), ip);
        }
        assert_eq!(pool.len(), 2000);
        // The reserved addresses and addresses outside the range map to nothing.
        assert_eq!(pool.domain_of(pool.gateway()), None);
        assert_eq!(pool.domain_of(pool.dns_address()), None);
        assert_eq!(pool.domain_of(pool.network()), None);
        assert_eq!(pool.domain_of("2001:db8::1".parse().unwrap()), None);

        for bad in ["fdfe:dcba:9876::1", "fdfe::/8", "fdfe::/127", "198.18.0.1/16", "::ffff:198.18.0.0/112", "::1/64", "ff02::/64"] {
            assert!(FakeIpPool6::new(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn v6_names_keep_their_address_across_a_restart() {
        let before = FakeIpPool6::new("fdfe:dcba:9876::/64").unwrap();
        let names: Vec<String> = (0..500).map(|i| format!("site{i}.example")).collect();
        let issued: Vec<Ipv6Addr> = names.iter().map(|n| before.assign(n)).collect();

        let after = FakeIpPool6::new("fdfe:dcba:9876::/64").unwrap();
        for i in 0..500 {
            after.assign(&format!("other{i}.example"));
        }
        // In a /64 no stale address lands on another name, and every name
        // that is asked for again gets the address it had.
        assert!(issued.iter().all(|old| after.domain_of(*old).is_none()));
        assert!(names.iter().zip(&issued).all(|(name, old)| after.assign(name) == *old));
    }

    #[test]
    fn v6_pool_is_bounded_by_its_mappings() {
        // A small range behaves like the IPv4 pool: /124 leaves 13 addresses.
        let small = FakeIpPool6::new("fd00::/124").unwrap();
        assert_eq!(small.capacity(), 13);
        for i in 0..100 {
            let name = format!("n{i}.example");
            let ip = small.assign(&name);
            assert_eq!(small.domain_of(ip).as_deref(), Some(name.as_str()));
        }
        assert_eq!(small.len(), 13);

        // A large one stops at the mapping limit, dropping the oldest names.
        let pool = FakeIpPool6::new("fdfe:dcba:9876::/64").unwrap();
        let first = pool.assign("first.example");
        for i in 0..MAX_MAPPINGS {
            pool.assign(&format!("n{i}.example"));
        }
        assert_eq!(pool.len(), MAX_MAPPINGS);
        assert_eq!(pool.domain_of(first), None, "the oldest mapping went first");
        let inner = pool.slots.inner.lock().unwrap();
        assert_eq!(inner.by_domain.len(), inner.by_ip.len());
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

#[test]
fn audit_large_v4_range_is_sparse_and_bounded() {
    let pool = FakeIpPool::new("10.0.0.1/8").unwrap();
    assert!(pool.capacity() > MAX_MAPPINGS);
    assert_eq!(pool.slots.max_entries, MAX_MAPPINGS);
}
