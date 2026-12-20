//! The answer cache: whole upstream responses kept by question until their
//! TTL runs out.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;

use crate::config::CacheConfig;
use crate::message::{Question, Response, RCODE_NOERROR};

/// Counters of one resolver's cache. All counts are since the start, or since
/// the configuration was last reloaded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Answers held now, expired ones not yet removed included.
    pub entries: usize,
    /// Answers held at most.
    pub capacity: usize,
    /// Questions answered from a fresh entry.
    pub hits: u64,
    /// Questions answered from an expired entry while it was refreshed
    /// (only with `serve_stale`).
    pub stale_hits: u64,
    /// Questions the cache had no usable entry for.
    pub misses: u64,
    /// Answers stored, negative ones included.
    pub insertions: u64,
    /// Stored answers that said "no such name" or "no such record".
    pub negative_insertions: u64,
    /// Entries pushed out by newer ones because the cache was full.
    pub evictions: u64,
    /// Entries found expired and removed.
    pub expired: u64,
    /// Questions that joined an identical question already on its way
    /// upstream instead of being sent again.
    pub coalesced: u64,
    /// Questions sent upstream.
    pub upstream_queries: u64,
    /// Times the cache was emptied: the network changed, or a domain set
    /// the policies ask was loaded or updated.
    pub flushes: u64,
}

struct Entry {
    expires: Instant,
    /// Until when the entry may be served stale; equals `expires` when
    /// serving stale is off.
    stale_until: Instant,
    response: Arc<[u8]>,
}

/// What the cache has for a question.
pub(crate) enum Lookup {
    /// A live answer, and the whole seconds it has left (at least 1).
    Fresh { response: Arc<[u8]>, remaining: u32 },
    /// An expired answer that may still be served while it is refreshed.
    Stale { response: Arc<[u8]> },
    Miss,
}

pub(crate) struct Cache {
    map: LruCache<Question, Entry>,
    cfg: CacheConfig,
    stats: CacheStats,
}

impl Cache {
    pub fn new(cfg: &CacheConfig) -> Self {
        // Bound initial allocation even for an out-of-range subscription.
        let size = NonZeroUsize::new(cfg.size.clamp(1, 65_536)).unwrap();
        let mut cfg = cfg.clone();
        // Keep the limits in order whatever was configured.
        cfg.max_ttl = cfg.max_ttl.max(1);
        cfg.min_ttl = cfg.min_ttl.clamp(1, cfg.max_ttl);
        cfg.max_negative_ttl = cfg.max_negative_ttl.max(1);
        Self { map: LruCache::new(size), cfg, stats: CacheStats { capacity: size.get(), ..CacheStats::default() } }
    }

    fn remaining(expires: Instant, now: Instant) -> u32 {
        let left = expires.saturating_duration_since(now);
        // Round up: an entry with half a second left is still good for "1".
        (left.as_secs() + u64::from(left.subsec_nanos() > 0)).clamp(1, u32::MAX as u64) as u32
    }

    /// Looks `q` up and counts the outcome.
    pub fn get(&mut self, q: &Question, now: Instant) -> Lookup {
        let Some(entry) = self.map.get(q) else {
            self.stats.misses += 1;
            return Lookup::Miss;
        };
        if entry.expires > now {
            self.stats.hits += 1;
            return Lookup::Fresh { response: entry.response.clone(), remaining: Self::remaining(entry.expires, now) };
        }
        if entry.stale_until > now {
            self.stats.stale_hits += 1;
            return Lookup::Stale { response: entry.response.clone() };
        }
        self.map.pop(q);
        self.stats.expired += 1;
        self.stats.misses += 1;
        Lookup::Miss
    }

    /// A live answer for `q`, without counting anything. For the second look
    /// taken just before a question is sent upstream.
    pub fn peek_fresh(&mut self, q: &Question, now: Instant) -> Option<(Arc<[u8]>, u32)> {
        let entry = self.map.peek(q)?;
        (entry.expires > now).then(|| (entry.response.clone(), Self::remaining(entry.expires, now)))
    }

    /// How long `parsed` may be kept, in seconds.
    ///
    /// - An answer with records: the smallest TTL among them, kept between
    ///   `min_ttl` and `max_ttl`.
    /// - NXDOMAIN, or NOERROR without records (NODATA): what the SOA record
    ///   in the authority section says (RFC 2308), at most
    ///   `max_negative_ttl`; `negative_ttl` when there is no SOA record.
    pub fn lifetime(&self, parsed: &Response) -> (u32, bool) {
        let cfg = &self.cfg;
        match parsed.min_ttl {
            Some(ttl) if parsed.rcode == RCODE_NOERROR => (ttl.clamp(cfg.min_ttl, cfg.max_ttl), false),
            _ => {
                let floor = cfg.min_ttl.min(cfg.max_negative_ttl);
                (parsed.negative_ttl.unwrap_or(cfg.negative_ttl).clamp(floor, cfg.max_negative_ttl), true)
            }
        }
    }

    /// Stores a NOERROR or NXDOMAIN response.
    pub fn put(&mut self, q: Question, response: Arc<[u8]>, parsed: &Response, now: Instant) {
        let (ttl, negative) = self.lifetime(parsed);
        let expires = now + Duration::from_secs(ttl as u64);
        let stale_until = expires + Duration::from_secs(self.cfg.serve_stale as u64);
        self.stats.insertions += 1;
        self.stats.negative_insertions += u64::from(negative);
        if let Some((old, _)) = self.map.push(q.clone(), Entry { expires, stale_until, response }) {
            // `push` hands back either the entry it replaced (same key) or
            // the one it had to drop to make room.
            if old != q {
                self.stats.evictions += 1;
            }
        }
    }

    /// Empties the cache (the network changed, or the domain sets did).
    pub fn prune_expired(&mut self, now: Instant) {
        // Expiration order differs from LRU order. Preserve live and
        // deliberately stale entries without changing their recency.
        let expired: Vec<_> = self.map.iter()
            .filter(|(_, entry)| entry.stale_until <= now)
            .map(|(question, _)| question.clone())
            .collect();
        for question in expired {
            self.map.pop(&question);
            self.stats.expired += 1;
        }
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.stats.flushes += 1;
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats { entries: self.map.len(), ..self.stats }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{self, CLASS_IN, RCODE_NXDOMAIN, TYPE_A};

    fn question(name: &str) -> Question {
        Question { name: name.into(), qtype: TYPE_A, qclass: CLASS_IN }
    }

    /// A stored answer for `name` with the given TTL.
    fn answer(name: &str, ttl: u32) -> (Arc<[u8]>, Response) {
        let query = message::build_query(1, &question(name)).unwrap();
        let parsed = message::parse_query(&query).unwrap();
        let raw = message::build_response(&query, &parsed, RCODE_NOERROR, &["1.2.3.4".parse().unwrap()], ttl);
        let response = message::parse_response(&raw).unwrap();
        (Arc::from(raw), response)
    }

    fn negative(name: &str, rcode: u8, soa: Option<(u32, u32)>) -> (Arc<[u8]>, Response) {
        let query = message::build_query(1, &question(name)).unwrap();
        let raw = match soa {
            Some((ttl, minimum)) => message::tests::negative_response(&query, rcode, ttl, minimum),
            None => message::build_response(&query, &message::parse_query(&query).unwrap(), rcode, &[], 0),
        };
        let response = message::parse_response(&raw).unwrap();
        (Arc::from(raw), response)
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn ttl_is_honoured_within_floor_and_ceiling() {
        let mut cache = Cache::new(&CacheConfig::default());
        let t0 = Instant::now();
        for (name, ttl) in [("normal.example", 120), ("short.example", 2), ("long.example", 86_400)] {
            let (raw, parsed) = answer(name, ttl);
            cache.put(question(name), raw, &parsed, t0);
        }
        let left = |cache: &mut Cache, name: &str, at: Instant| match cache.get(&question(name), at) {
            Lookup::Fresh { remaining, .. } => Some(remaining),
            _ => None,
        };
        assert_eq!(left(&mut cache, "normal.example", t0), Some(120));
        assert_eq!(left(&mut cache, "normal.example", t0 + secs(100)), Some(20));
        assert_eq!(left(&mut cache, "normal.example", t0 + Duration::from_millis(119_500)), Some(1));
        assert_eq!(left(&mut cache, "normal.example", t0 + secs(120)), None);
        // A two-second TTL is held for the floor, a day-long one for the ceiling.
        assert_eq!(left(&mut cache, "short.example", t0 + secs(9)), Some(1));
        assert_eq!(left(&mut cache, "short.example", t0 + secs(10)), None);
        assert_eq!(left(&mut cache, "long.example", t0 + secs(3599)), Some(1));
        assert_eq!(left(&mut cache, "long.example", t0 + secs(3600)), None);

        let stats = cache.stats();
        assert_eq!((stats.insertions, stats.negative_insertions, stats.expired, stats.entries), (3, 0, 3, 0));
        assert_eq!((stats.hits, stats.misses), (5, 3));
    }

    #[test]
    fn negative_answers_follow_the_soa_record() {
        let cache = Cache::new(&CacheConfig::default());
        // The SOA value, within the ceiling for negative answers.
        assert_eq!(cache.lifetime(&negative("a.example", RCODE_NXDOMAIN, Some((900, 60))).1), (60, true));
        assert_eq!(cache.lifetime(&negative("a.example", RCODE_NXDOMAIN, Some((86_400, 86_400))).1), (300, true));
        assert_eq!(cache.lifetime(&negative("a.example", RCODE_NXDOMAIN, Some((900, 0))).1), (10, true));
        // NODATA is treated the same way.
        assert_eq!(cache.lifetime(&negative("a.example", RCODE_NOERROR, Some((20, 3600))).1), (20, true));
        // No SOA record: the default.
        assert_eq!(cache.lifetime(&negative("a.example", RCODE_NXDOMAIN, None).1), (30, true));
        assert_eq!(cache.lifetime(&negative("a.example", RCODE_NOERROR, None).1), (30, true));
        assert_eq!(cache.lifetime(&answer("a.example", 77).1), (77, false));
    }

    #[test]
    fn the_least_recently_used_entry_is_evicted_when_full() {
        let mut cache = Cache::new(&CacheConfig { size: 3, ..CacheConfig::default() });
        let t0 = Instant::now();
        for name in ["a.example", "b.example", "c.example"] {
            let (raw, parsed) = answer(name, 60);
            cache.put(question(name), raw, &parsed, t0);
        }
        // Use `a`, so `b` is the oldest; storing `a` again evicts nothing.
        assert!(matches!(cache.get(&question("a.example"), t0), Lookup::Fresh { .. }));
        let (raw, parsed) = answer("a.example", 60);
        cache.put(question("a.example"), raw, &parsed, t0);
        assert_eq!(cache.stats().evictions, 0);
        let (raw, parsed) = answer("d.example", 60);
        cache.put(question("d.example"), raw, &parsed, t0);
        assert!(matches!(cache.get(&question("b.example"), t0), Lookup::Miss));
        for name in ["a.example", "c.example", "d.example"] {
            assert!(matches!(cache.get(&question(name), t0), Lookup::Fresh { .. }), "{name}");
        }
        let stats = cache.stats();
        assert_eq!((stats.entries, stats.capacity, stats.evictions), (3, 3, 1));
        // A size of zero still holds one answer instead of panicking.
        assert_eq!(Cache::new(&CacheConfig { size: 0, ..CacheConfig::default() }).stats().capacity, 1);
    }

    #[test]
    fn audit_expiry_keeps_stale_window_without_new_queries() {
        let mut cache = Cache::new(&CacheConfig { min_ttl: 1, serve_stale: 5, ..Default::default() });
        let now = Instant::now();
        let (bytes, parsed) = answer("short.test", 1);
        cache.put(question("short.test"), bytes, &parsed, now);
        cache.prune_expired(now + secs(2));
        assert_eq!(cache.map.len(), 1);
        cache.prune_expired(now + secs(6));
        assert_eq!(cache.map.len(), 0);
        assert_eq!(cache.stats().expired, 1);
    }

    #[test]
    fn stale_answers_are_offered_only_when_asked_for() {
        let t0 = Instant::now();
        let (raw, parsed) = answer("a.example", 60);
        let mut plain = Cache::new(&CacheConfig::default());
        plain.put(question("a.example"), raw.clone(), &parsed, t0);
        assert!(matches!(plain.get(&question("a.example"), t0 + secs(61)), Lookup::Miss));

        let mut stale = Cache::new(&CacheConfig { serve_stale: 30, ..CacheConfig::default() });
        stale.put(question("a.example"), raw, &parsed, t0);
        assert!(matches!(stale.get(&question("a.example"), t0 + secs(59)), Lookup::Fresh { .. }));
        assert!(matches!(stale.get(&question("a.example"), t0 + secs(61)), Lookup::Stale { .. }));
        assert!(stale.peek_fresh(&question("a.example"), t0 + secs(61)).is_none());
        assert!(matches!(stale.get(&question("a.example"), t0 + secs(91)), Lookup::Miss));
        assert_eq!(stale.stats().stale_hits, 1);

        stale.clear();
        assert_eq!((stale.stats().entries, stale.stats().flushes), (0, 1));
    }
}

#[test]
fn audit_external_cache_size_has_a_hard_limit() {
    let cfg = CacheConfig { size: usize::MAX, ..Default::default() };
    assert_eq!(Cache::new(&cfg).stats().capacity, 65_536);
}
