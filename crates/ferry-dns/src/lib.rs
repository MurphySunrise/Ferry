//! Ferry's DNS layer.
//!
//! Two jobs:
//! - [`Dns::resolve`]: real lookups through the configured upstreams, used for
//!   direct connections and IP-based rules; [`Dns::resolve_proxy_server`] does
//!   the same for the proxy servers' own host names.
//! - [`Dns::handle_query`]: answers the queries local applications send while
//!   TUN mode is on. Ordinary names get a fake address from a private range;
//!   the dispatcher later turns that address back into the name with
//!   [`Dns::fake_to_domain`], so the name (not an IP) decides the route.
//!
//! # Where a question can go
//!
//! A question leaves the machine only towards a server the configuration
//! names, and only by the route the configuration names for that server:
//!
//! 1. A `nameserver-policy` entry matching the name: that entry's servers and
//!    no others. Entries are tried in configuration order, neighbouring
//!    domain keys as one group in which the most specific pattern wins (as in
//!    mihomo; see `policy::PolicyTable`). An entry whose servers are all
//!    unusable makes the name fail; it is not sent elsewhere. An entry whose
//!    `geosite:` / `rule-set:` key cannot be evaluated (no such set, data
//!    not loaded) may or may not claim the name: unless every possibility
//!    leads to the same servers, the name fails too, with the reason, and
//!    is sent nowhere (`on-policy-unavailable: reject`, the default; see
//!    [`OnPolicyUnavailable`] for the two other choices).
//! 2. Otherwise `nameserver`. For A/AAAA questions with `fallback` set: names
//!    matching `fallback-filter.domain` / `.geosite` go to `fallback` only
//!    (and names that may be in a `.geosite` category that cannot be asked);
//!    all others go to `nameserver` and `fallback` at the same time, and
//!    `fallback-filter` decides whose answer is used.
//! 3. A proxy server's name ([`Dns::resolve_proxy_server`]), when
//!    `proxy-server-nameserver` is set: those servers (or the matching
//!    `proxy-server-nameserver-policy` entry), always directly. Without it,
//!    as 1 and 2.
//! 4. The host name of a DoH/DoT/TCP server given by name: `default-nameserver`,
//!    always directly. Without one, the servers given by IP and reached
//!    directly in `nameserver`, then in `proxy-server-nameserver`; without
//!    those, the built-in servers 223.5.5.5 and 119.29.29.29. That last case
//!    is the one route the configuration does not name; [`DnsConfig::validate`]
//!    warns about it (`bootstrap-builtin`). So does an empty `nameserver`
//!    list, which means the same built-in servers (`builtin-nameservers`).
//!
//! Servers under 1 and 2 are reached directly, unless `respect-rules` is on
//! or the entry ends in `#name` / `#RULES` (`#DIRECT` forces direct): then
//! through the [`UpstreamDialer`] and never directly instead; a dialer that
//! answers `udp()` with `None` has decided that the rules say DIRECT, and the
//! query is then sent directly. "Directly" always means a socket from
//! `ferry_common::net`, bound to the physical interface while TUN mode is on.
//! The operating system's resolver is never asked (`system` entries are
//! refused), and no host name is ever looked up any other way.
//!
//! What is sent is a query of Ferry's own making: one question, a random id,
//! no EDNS record. Nothing of the application's packet (its id, its EDNS
//! options such as client subnet) is passed on.
//!
//! Nothing is sent anywhere for: names that get a fake address (A, and AAAA
//! / HTTPS / SVCB as the IPv6 policy says); AAAA under the IPv6 policy
//! `disabled`; `localhost`; `.local`, `.onion` and `.invalid` names and
//! reverse lookups of private address space, unless a `nameserver-policy`
//! entry names a server for them; reverse lookups of the fake ranges;
//! questions outside class IN or with an opcode other than QUERY.
//!
//! Names without a dot (`printer`) and names in `fake-ip-filter` get real
//! answers and are therefore sent upstream, as 1 and 2 say.

mod cache;
pub mod config;
pub mod fakeip;
pub mod hooks;
pub mod message;
mod policy;
mod special;
mod upstream;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

pub use cache::CacheStats;
pub use config::{
    default_fake_ip_filter, CacheConfig, DnsConfig, DnsProblem, DnsReport, FakeIpFilterMode, FallbackFilterConfig,
    Ipv6Policy, OnPolicyUnavailable, PolicyEntry, RawDnsConfig, RawFallbackFilter,
};
pub use hooks::{DnsHooks, DomainSets, GeoIp, UpstreamDialer, UpstreamTarget};

use cache::{Cache, Lookup};
use config::{GroupPlan, PolicyPlan, ServerPlan};
use fakeip::{DomainFilter, FakeIpPool, FakeIpPool6};
use message::{
    Query, Question, CLASS_IN, RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA,
    TYPE_HTTPS, TYPE_PTR, TYPE_SVCB,
};
use policy::{any_holds, split_key, FallbackFilter, KeyPart, PolicyTable, SetKey, Verdict};
use upstream::{Net, TlsConfigs, Upstream};

const FAKE_TTL: u32 = 1;
/// TTL of answers made up on the spot for `localhost`.
const LOCAL_TTL: u32 = 60;
/// TTL given to an expired answer served while it is being refreshed.
const STALE_TTL: u32 = 5;
/// Queries from applications that may be waiting for an upstream at once.
/// Each one holds a socket per upstream for up to a few seconds, so without
/// a limit a burst of them (or a program sending them on purpose) uses up
/// the process's file descriptors, and every other connection fails.
const FORWARD_LIMIT: usize = 64;
/// How many lookups may be nested inside one another (a lookup whose
/// upstream needs a lookup, and so on). The deepest honest case is two: a
/// name, then the proxy server its nameserver is reached through.
const MAX_DEPTH: usize = 4;

/// Which of the two resolvers a question belongs to. They share nothing:
/// not the servers, not the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ResolverId {
    Main,
    ProxyServer,
}

type Link = (ResolverId, Question);

tokio::task_local! {
    /// The questions whose lookups the current task is running inside of,
    /// outermost first. This is what finds resolution loops.
    static CHAIN: Arc<Vec<Link>>;
}

/// A finished lookup, in a form every waiter can have a copy of.
type Shared = Result<Arc<[u8]>, (io::ErrorKind, String)>;

/// A question on its way upstream that identical questions wait on.
struct Flight {
    token: u64,
    done: watch::Receiver<Option<Shared>>,
}

struct Group {
    name: String,
    servers: Vec<Arc<Upstream>>,
}

impl Group {
    /// Whether a question sent to `self` reaches exactly the servers one
    /// sent to `other` would. (The same entry reached the same way is one
    /// `Upstream`, whatever list it stands in.)
    fn same_servers(&self, other: &Group) -> bool {
        let within = |a: &Group, b: &Group| a.servers.iter().all(|s| b.servers.iter().any(|t| Arc::ptr_eq(s, t)));
        within(self, other) && within(other, self)
    }
}

/// Where a question goes, as far as the policy says.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// The servers of this policy entry.
    Entry(usize),
    /// No entry claims the name: `nameserver` (and `fallback`).
    Default,
    /// Nowhere: the policy cannot be evaluated.
    Refused {
        /// For the caller and the log.
        why: String,
        /// The set that could not be asked, as written (`rule-set:name`).
        set: String,
    },
}

/// A [`Route`], and whether it holds whatever the sets that could not be
/// asked turn out to say. An answer fetched by a route that is only assumed
/// is not cached.
struct Routed {
    to: Route,
    certain: bool,
}

/// One resolver: its servers, its policy, its cache.
struct ResolverSet {
    main: Arc<Group>,
    fallback: Option<Arc<Group>>,
    filter: FallbackFilter,
    policy: PolicyTable,
    /// The policy entries' servers, by entry number.
    policy_groups: Vec<Arc<Group>>,
    /// The option the policy was read from, for messages.
    policy_option: &'static str,
    cache: Mutex<Cache>,
    inflight: Mutex<HashMap<Question, Flight>>,
    coalesced: AtomicU64,
    upstream_queries: AtomicU64,
}

impl ResolverSet {
    fn stats(&self) -> CacheStats {
        CacheStats {
            coalesced: self.coalesced.load(Ordering::Relaxed),
            upstream_queries: self.upstream_queries.load(Ordering::Relaxed),
            ..self.cache.lock().unwrap().stats()
        }
    }

    /// Where `name` goes by this resolver's policy.
    ///
    /// When sets that cannot be asked stand before whatever claims the name,
    /// the name has several possible destinations: the entries of those
    /// sets, and where it goes if none of them holds it. If all of them are
    /// the same servers, there is nothing to decide. Otherwise `choice`
    /// (`on-policy-unavailable`) decides.
    fn route(&self, name: &str, sets: Option<&dyn DomainSets>, choice: OnPolicyUnavailable) -> Routed {
        let unknown = match self.policy.lookup(name, sets) {
            Verdict::Entry(entry) => return Routed { to: Route::Entry(entry), certain: true },
            Verdict::NoEntry => return Routed { to: Route::Default, certain: true },
            Verdict::Unknown(unknown) => unknown,
        };
        let otherwise = || unknown.otherwise.map_or(Route::Default, Route::Entry);
        // With fallback servers the default route is more than `nameserver`.
        let target = match unknown.otherwise {
            Some(entry) => Some(&self.policy_groups[entry]),
            None => self.fallback.is_none().then_some(&self.main),
        };
        if target.is_some_and(|t| unknown.entries.iter().all(|e| self.policy_groups[*e].same_servers(t))) {
            return Routed { to: otherwise(), certain: true };
        }
        let to = match choice {
            OnPolicyUnavailable::Reject => {
                let set = unknown.first.describe();
                Route::Refused {
                    why: format!(
                        "{name}: {} cannot be evaluated, {set} is not available (no such set, or its data is not loaded); the name may belong to it, so it is not sent to any server (on-policy-unavailable: reject)",
                        self.policy_option
                    ),
                    set,
                }
            }
            OnPolicyUnavailable::Policy => Route::Entry(unknown.entries[0]),
            OnPolicyUnavailable::Skip => otherwise(),
        };
        Routed { to, certain: false }
    }
}

/// Which names get fake addresses.
struct FakeFilter {
    mode: FakeIpFilterMode,
    domains: DomainFilter,
    sets: Vec<SetKey>,
}

impl FakeFilter {
    fn new(patterns: &[String], mode: FakeIpFilterMode) -> Self {
        let mut domains = Vec::new();
        let mut sets = Vec::new();
        for pattern in patterns {
            let lower = pattern.trim().to_ascii_lowercase();
            if lower.starts_with("geosite:") || lower.starts_with("rule-set:") {
                for part in split_key(pattern) {
                    if let KeyPart::Set(key) = part {
                        sets.push(key);
                    }
                }
            } else {
                domains.push(pattern.clone());
            }
        }
        Self { mode, domains: DomainFilter::new(&domains), sets }
    }

    /// Whether `name` gets a fake address rather than the real answer.
    ///
    /// When a set of the filter cannot be asked, a name no other entry lists
    /// may or may not be listed. A fake address sends nothing to any server,
    /// so that is what such a name gets: in blacklist mode always (it is
    /// what an unlisted name gets), in whitelist mode unless
    /// `on-policy-unavailable` is `skip`.
    fn gets_fake(&self, name: &str, sets: Option<&dyn DomainSets>, choice: OnPolicyUnavailable) -> bool {
        // A name without a dot is a host on the local network.
        if !name.contains('.') {
            return false;
        }
        let listed = if self.domains.matches(name) { Some(true) } else { any_holds(&self.sets, sets, name) };
        match (self.mode, listed) {
            (FakeIpFilterMode::Blacklist, listed) => listed != Some(true),
            (FakeIpFilterMode::Whitelist, Some(listed)) => listed,
            (FakeIpFilterMode::Whitelist, None) => choice != OnPolicyUnavailable::Skip,
        }
    }
}

/// Everything that follows from one configuration. Replaced as a whole by
/// [`Dns::reload`]; the fake-IP pools are not part of it.
struct Engine {
    main: ResolverSet,
    /// `proxy-server-nameserver`, when set.
    proxy: Option<ResolverSet>,
    bootstrap: Vec<Arc<Upstream>>,
    /// Every server, once, for dropping what they learned on the old network.
    upstreams: Vec<Arc<Upstream>>,
    hooks: DnsHooks,
    fake: FakeFilter,
    ipv6: Ipv6Policy,
    prefer_ipv6: bool,
    dual_stack_grace: Duration,
    report: DnsReport,
    /// `on-policy-unavailable`.
    on_unavailable: OnPolicyUnavailable,
    /// The `geosite:` / `rule-set:` keys that decide where a question goes
    /// (both policies and `fallback-filter.geosite`), each once. Empty for a
    /// configuration without such keys, which then pays nothing for them.
    route_sets: Vec<SetKey>,
    /// [`DomainSets::revision`] as of the answers in the caches.
    sets_revision: AtomicU64,
    /// Questions not sent anywhere because a policy could not be evaluated.
    withheld: AtomicU64,
    /// The last such question's reason, and the sets already warned about.
    withheld_last: Mutex<Option<String>>,
    withheld_warned: Mutex<Vec<String>>,
}

impl Engine {
    fn set(&self, id: ResolverId) -> &ResolverSet {
        match (id, &self.proxy) {
            (ResolverId::ProxyServer, Some(proxy)) => proxy,
            _ => &self.main,
        }
    }

    fn sets(&self) -> impl Iterator<Item = &ResolverSet> {
        std::iter::once(&self.main).chain(self.proxy.as_ref())
    }

    /// The domain sets' revision now; 0 when no key of the configuration
    /// asks them (nothing can then change where a question goes).
    fn sets_now(&self) -> u64 {
        if self.route_sets.is_empty() {
            return 0;
        }
        self.hooks.domain_sets.as_deref().map_or(0, DomainSets::revision)
    }

    /// Drops what was learned under other set contents, if the sets changed
    /// since: the cached answers (they may have come from servers the name
    /// no longer belongs to) and the table of questions on their way (their
    /// answers reach whoever already waits, are not cached, and new
    /// questions do not join them). Called before every look into a cache;
    /// one comparison when nothing changed.
    fn follow_sets(&self) {
        let now = self.sets_now();
        if self.sets_revision.load(Ordering::Acquire) == now {
            return;
        }
        for set in self.sets() {
            // Same order as everywhere else: the flight table, then the cache.
            let mut inflight = set.inflight.lock().unwrap();
            inflight.clear();
            set.cache.lock().unwrap().clear();
        }
        self.sets_revision.store(now, Ordering::Release);
        tracing::debug!(revision = now, "the domain sets changed: cached DNS answers dropped, policies are evaluated afresh");
    }

    /// Where `name` goes in resolver `set`.
    fn route(&self, set: &ResolverSet, name: &str) -> Routed {
        set.route(name, self.hooks.domain_sets.as_deref(), self.on_unavailable)
    }

    /// Whether a policy entry may name servers for `name`: it does, or it
    /// cannot be told. Only "no entry, for certain" lets a local-only name
    /// be answered without asking; "cannot tell" goes on to the lookup,
    /// which then follows `on-policy-unavailable`.
    fn named(&self, set: &ResolverSet, name: &str) -> bool {
        self.route(set, name).to != Route::Default
    }

    /// Counts a question that was not sent, and says so once per set.
    fn note_withheld(&self, why: &str, set: &str) {
        self.withheld.fetch_add(1, Ordering::Relaxed);
        *self.withheld_last.lock().unwrap() = Some(why.to_string());
        let mut warned = self.withheld_warned.lock().unwrap();
        if !warned.iter().any(|known| known == set) {
            tracing::warn!("DNS query withheld: {why} (said once for {set}; the DNS diagnostics count the rest)");
            warned.push(set.to_string());
        }
    }

    fn build(cfg: &DnsConfig, hooks: DnsHooks) -> io::Result<Engine> {
        let plan = config::plan(cfg, &hooks);
        if !plan.report.is_usable() {
            let reasons: Vec<&str> = plan.report.blocking.iter().map(|p| p.message.as_str()).collect();
            return Err(io::Error::new(io::ErrorKind::InvalidInput, reasons.join("; ")));
        }
        for warning in &plan.report.warnings {
            tracing::warn!(code = warning.code, "DNS configuration: {}", warning.message);
        }

        // The same entry reached the same way is one server, however many
        // lists it appears in: its connections and its resolved address are
        // shared.
        let mut tls: Option<TlsConfigs> = None;
        let mut known: HashMap<(String, bool), Arc<Upstream>> = HashMap::new();
        let mut make = |spec: &upstream::Spec, routed: bool| -> Option<Arc<Upstream>> {
            let key = (spec.label.clone(), routed);
            if let Some(found) = known.get(&key) {
                return Some(found.clone());
            }
            match Upstream::build(spec, routed, &mut tls) {
                Ok(mut upstream) => {
                    upstream.block_ipv6 = plan.ipv6 == Ipv6Policy::Block;
                    let upstream = Arc::new(upstream);
                    known.insert(key, upstream.clone());
                    Some(upstream)
                }
                Err(e) => {
                    tracing::warn!(nameserver = %spec.label, "skipping nameserver, TLS setup failed: {e}");
                    None
                }
            }
        };
        let mut group = |plan: &GroupPlan| -> Arc<Group> {
            let servers = plan.servers.iter().filter_map(|s: &ServerPlan| make(&s.spec, s.routed)).collect();
            Arc::new(Group { name: plan.name.clone(), servers })
        };
        let mut resolver = |main: &GroupPlan,
                            fallback: Option<&GroupPlan>,
                            policies: &[PolicyPlan],
                            policy_option: &'static str|
         -> ResolverSet {
            let mut policy = PolicyTable::default();
            let mut policy_groups = Vec::with_capacity(policies.len());
            for (entry, plan) in policies.iter().enumerate() {
                for part in &plan.parts {
                    policy.insert(part, entry);
                }
                policy_groups.push(group(&plan.group));
            }
            ResolverSet {
                main: group(main),
                fallback: fallback.map(&mut group),
                filter: FallbackFilter::new(&cfg.fallback_filter),
                policy,
                policy_groups,
                policy_option,
                cache: Mutex::new(Cache::new(&cfg.cache)),
                inflight: Mutex::new(HashMap::new()),
                coalesced: AtomicU64::new(0),
                upstream_queries: AtomicU64::new(0),
            }
        };

        let main = resolver(&plan.main, plan.fallback.as_ref(), &plan.policy, "nameserver-policy");
        if main.main.servers.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "none of the configured nameservers could be set up"));
        }
        let proxy = match &plan.proxy {
            Some((servers, policies)) => {
                let set = resolver(servers, None, policies, "proxy-server-nameserver-policy");
                if set.main.servers.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "none of the proxy-server-nameserver entries could be set up",
                    ));
                }
                Some(set)
            }
            None => None,
        };
        let bootstrap: Vec<Arc<Upstream>> = plan.bootstrap.iter().filter_map(|spec| make(spec, false)).collect();
        let upstreams = known.into_values().collect();

        let mut route_sets: Vec<SetKey> = Vec::new();
        let policies = std::iter::once(&main).chain(proxy.as_ref()).flat_map(|set| set.policy.set_keys());
        // Without fallback servers the filter decides nothing.
        let filter = main.filter.set_keys().filter(|_| main.fallback.is_some());
        for key in policies.chain(filter) {
            if !route_sets.contains(key) {
                route_sets.push(key.clone());
            }
        }
        let sets_revision = match route_sets.is_empty() {
            true => 0,
            false => hooks.domain_sets.as_deref().map_or(0, DomainSets::revision),
        };

        Ok(Engine {
            main,
            proxy,
            bootstrap,
            upstreams,
            on_unavailable: cfg.on_policy_unavailable,
            route_sets,
            sets_revision: AtomicU64::new(sets_revision),
            withheld: AtomicU64::new(0),
            withheld_last: Mutex::new(None),
            withheld_warned: Mutex::new(Vec::new()),
            fake: FakeFilter::new(&cfg.fake_ip_filter, cfg.fake_ip_filter_mode),
            ipv6: plan.ipv6,
            prefer_ipv6: cfg.prefer_ipv6,
            dual_stack_grace: Duration::from_millis(cfg.dual_stack_grace_ms),
            report: plan.report,
            hooks,
        })
    }
}

/// Counters for diagnostics; see [`Dns::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsStats {
    /// The ordinary resolver (`nameserver`, policy, fallback).
    pub main: CacheStats,
    /// The proxy-server resolver; `None` when `proxy-server-nameserver` is
    /// not set and the ordinary resolver answers for proxy servers too.
    pub proxy_server: Option<CacheStats>,
    /// Names that currently hold a fake IPv4 address.
    pub fake_ipv4: usize,
    /// Names that currently hold a fake IPv6 address.
    pub fake_ipv6: usize,
    /// Times [`Dns::on_network_change`] was called.
    pub network_changes: u64,
    /// Questions that were not sent to any server because a policy could
    /// not be evaluated (`on-policy-unavailable: reject`), since the
    /// configuration was last reloaded.
    pub withheld: u64,
}

pub struct Dns {
    me: Weak<Dns>,
    engine: RwLock<Arc<Engine>>,
    pool: FakeIpPool,
    /// Set at most once: the first configuration that names an IPv6 range.
    pool6: OnceLock<FakeIpPool6>,
    forward_slots: Arc<Semaphore>,
    /// Bumped on every network change; an answer fetched under an older
    /// number is not cached.
    generation: AtomicU64,
    tokens: AtomicU64,
    /// Milliseconds added to the clock. Only tests move it.
    skew_ms: AtomicU64,
}

/// What a local answer consists of.
enum Local {
    Addrs(Vec<IpAddr>),
    Empty,
    NxDomain,
    Ptr(String),
}

/// A response and, when it came from the cache, the seconds it has left.
struct Answer {
    response: Arc<[u8]>,
    remaining: Option<u32>,
}

enum Joined {
    Cached(Answer),
    Wait(watch::Receiver<Option<Shared>>),
}

/// Takes a flight out of the table when its task ends, however it ends.
struct FlightGuard {
    engine: Arc<Engine>,
    id: ResolverId,
    question: Question,
    token: u64,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut inflight = self.engine.set(self.id).inflight.lock().unwrap();
        // After a network change the table may hold a newer flight for the
        // same question; that one is not ours to remove.
        if inflight.get(&self.question).is_some_and(|f| f.token == self.token) {
            inflight.remove(&self.question);
        }
    }
}

fn normalise(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl Dns {
    /// Builds the DNS layer without hooks. Fails when
    /// [`DnsConfig::validate`] finds a blocking problem.
    pub fn new(cfg: DnsConfig) -> io::Result<Arc<Dns>> {
        Self::with_hooks(cfg, DnsHooks::default())
    }

    /// Builds the DNS layer. Fails when [`DnsConfig::validate`] finds a
    /// blocking problem; the warnings are logged and kept for
    /// [`report`](Self::report).
    pub fn with_hooks(cfg: DnsConfig, hooks: DnsHooks) -> io::Result<Arc<Dns>> {
        let engine = Engine::build(&cfg, hooks)?;
        let pool = FakeIpPool::new(&cfg.fake_ip_range)?;
        let pool6 = OnceLock::new();
        if let Some(range) = cfg.fake_ip_range6.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
            let _ = pool6.set(FakeIpPool6::new(range)?);
        }
        Ok(Arc::new_cyclic(|me| Dns {
            me: me.clone(),
            engine: RwLock::new(Arc::new(engine)),
            pool,
            pool6,
            forward_slots: Arc::new(Semaphore::new(FORWARD_LIMIT)),
            generation: AtomicU64::new(0),
            tokens: AtomicU64::new(0),
            skew_ms: AtomicU64::new(0),
        }))
    }

    /// Switches to a new configuration: it is checked and built first, and
    /// only then put in place, in one step. On error nothing changes.
    ///
    /// The fake-IP pools stay as they are, mappings included, because
    /// applications keep using the fake addresses they were given. A
    /// different `fake_ip_range` (or `fake_ip_range6`, once one is in use) is
    /// therefore not applied; the returned report says so
    /// (`fake-ip-range-kept`). The answer caches start empty.
    pub fn reload(&self, cfg: DnsConfig, hooks: DnsHooks) -> io::Result<DnsReport> {
        let mut engine = Engine::build(&cfg, hooks)?;
        if FakeIpPool::new(&cfg.fake_ip_range)?.bounds() != self.pool.bounds() {
            let (lo, hi) = self.pool.bounds();
            engine.report.warn(
                "fake-ip-range-kept",
                format!("fake-ip-range {} is not applied while running; {lo} - {hi} stays in use until the next start", cfg.fake_ip_range),
            );
        }
        if let Some(range) = cfg.fake_ip_range6.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
            let wanted = FakeIpPool6::new(range)?;
            let (network, prefix) = (wanted.network(), wanted.prefix_len());
            let current = self.pool6.get_or_init(|| wanted);
            if (current.network(), current.prefix_len()) != (network, prefix) {
                engine.report.warn(
                    "fake-ip-range-kept",
                    format!("fake-ip-range6 {range} is not applied while running; {}/{} stays in use until the next start", current.network(), current.prefix_len()),
                );
            }
        }
        let report = engine.report.clone();
        *self.engine.write().unwrap() = Arc::new(engine);
        Ok(report)
    }

    /// What [`DnsConfig::validate`] found in the configuration in force.
    pub fn report(&self) -> DnsReport {
        self.engine().report.clone()
    }

    fn engine(&self) -> Arc<Engine> {
        self.engine.read().unwrap().clone()
    }

    fn now(&self) -> Instant {
        Instant::now() + Duration::from_millis(self.skew_ms.load(Ordering::Relaxed))
    }

    /// The IPv6 policy in force.
    pub fn ipv6_policy(&self) -> Ipv6Policy {
        self.engine().ipv6
    }

    /// Real addresses for `host`. Cached by TTL; all servers of the group
    /// the name belongs to are asked at once and the first real answer wins.
    ///
    /// Address families: with the IPv6 policy `Disabled` only A is asked.
    /// Otherwise A and AAAA are asked at the same time, and the preferred
    /// family (IPv4 unless `prefer_ipv6` is set) decides when the result is
    /// returned:
    /// - the preferred family has addresses from the cache: at once, with
    ///   the other family's addresses added only if they are already there;
    /// - the preferred family has addresses just fetched: after the other
    ///   family answered, or after `dual_stack_grace_ms`, whichever comes
    ///   first (RFC 8305's "resolution delay": the two answers usually
    ///   arrive a few milliseconds apart, and a caller that tests every
    ///   address of a server needs both);
    /// - only the other family has addresses: after the preferred one
    ///   answered, or after `dual_stack_grace_ms`, whichever comes first;
    /// - one family failed or is empty: when the other one is done.
    ///
    /// The preferred family comes first in the result. A lookup whose answer
    /// was not waited for still finishes and fills the cache, so the next
    /// call usually gets both. A family that never answers costs the grace
    /// once per fetch of the other family, not on every call.
    ///
    /// A lookup that would need itself to finish (a nameserver reached
    /// through a proxy whose own name is resolved through that nameserver)
    /// fails at once with an error naming the loop.
    pub async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.resolve_in(ResolverId::Main, host).await
    }

    /// Real addresses for a proxy server's own host name.
    ///
    /// With `proxy-server-nameserver` set, only those servers (and
    /// `proxy-server-nameserver-policy`) are asked, always directly: finding
    /// a proxy server never depends on a tunnel. Without it this is
    /// [`resolve`](Self::resolve).
    pub async fn resolve_proxy_server(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.resolve_in(ResolverId::ProxyServer, host).await
    }

    /// [`resolve_proxy_server`](Self::resolve_proxy_server) together with
    /// how long the answer stays valid: the smallest TTL left among the
    /// answers that gave addresses. `None` for names answered locally (IP
    /// literals, localhost).
    pub async fn resolve_proxy_server_with_ttl(&self, host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
        self.resolve_in_with_ttl(ResolverId::ProxyServer, host).await
    }

    /// [`resolve`](Self::resolve) together with the answer's TTL, as
    /// [`resolve_proxy_server_with_ttl`](Self::resolve_proxy_server_with_ttl).
    pub async fn resolve_with_ttl(&self, host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
        self.resolve_in_with_ttl(ResolverId::Main, host).await
    }

    /// A [`ferry_common::Resolver`] that calls
    /// [`resolve_proxy_server`](Self::resolve_proxy_server): the resolver to
    /// build the proxy nodes' `Dialer` with.
    pub fn proxy_server_resolver(self: &Arc<Self>) -> Arc<dyn ferry_common::Resolver> {
        Arc::new(ProxyServerResolver(self.clone()))
    }

    async fn resolve_in(&self, id: ResolverId, host: &str) -> io::Result<Vec<IpAddr>> {
        Ok(self.resolve_in_with_ttl(id, host).await?.0)
    }

    async fn resolve_in_with_ttl(&self, id: ResolverId, host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
        let name = normalise(host);
        if let Ok(ip) = name.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return Ok((vec![ip], None));
        }
        if special::is_localhost(&name) {
            return Ok((vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], None));
        }
        let engine = self.engine();
        if special::never_forwarded(&name) && !engine.named(engine.set(id), &name) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{name} is a local-only name and no nameserver-policy entry names a server for it"),
            ));
        }
        let question = |qtype| Question { name: name.clone(), qtype, qclass: CLASS_IN };
        // The smallest TTL among the answers that gave addresses; u32::MAX
        // while there is none.
        let ttl = std::sync::atomic::AtomicU32::new(u32::MAX);
        // Never hand a fake address back as if it were real (an upstream that
        // is itself behind a fake-IP resolver could do that).
        // Whether the preferred family's answer came from the cache.
        let preferred_cached = std::sync::atomic::AtomicBool::new(false);
        let real = |answer: io::Result<Answer>| -> io::Result<Vec<IpAddr>> {
            let answer = answer?;
            let parsed = message::parse_response(&answer.response);
            let mut addrs = parsed.as_ref().map(|r| r.addrs.clone()).unwrap_or_default();
            addrs.retain(|ip| !self.is_fake_ip(*ip));
            if !addrs.is_empty() {
                // A cached answer knows what is left of its TTL.
                if let Some(left) = answer.remaining.or_else(|| parsed.and_then(|r| r.min_ttl)) {
                    ttl.fetch_min(left, Ordering::Relaxed);
                }
            }
            Ok(addrs)
        };

        type Addrs = io::Result<Vec<IpAddr>>;
        // (preferred family, the other one)
        let (first, second): (Addrs, Addrs) = if !engine.ipv6.answers_aaaa() {
            (real(self.lookup(&engine, id, question(TYPE_A), false).await), Ok(Vec::new()))
        } else {
            let (preferred, other) = if engine.prefer_ipv6 { (TYPE_AAAA, TYPE_A) } else { (TYPE_A, TYPE_AAAA) };
            // Both lookups run in tasks of their own; a lookup dropped here
            // still finishes and fills the cache.
            let preferred = self.lookup(&engine, id, question(preferred), false);
            let other = self.lookup(&engine, id, question(other), false);
            tokio::pin!(preferred, other);
            let mut first: Option<Addrs> = None;
            let mut second: Option<Addrs> = None;
            let usable = |r: &Option<Addrs>| matches!(r, Some(Ok(addrs)) if !addrs.is_empty());
            while first.is_none() || second.is_none() {
                tokio::select! {
                    biased;
                    answer = &mut preferred, if first.is_none() => {
                        let cached = answer.as_ref().is_ok_and(|a| a.remaining.is_some());
                        preferred_cached.store(cached, Ordering::Relaxed);
                        first = Some(real(answer));
                    }
                    answer = &mut other, if second.is_none() => second = Some(real(answer)),
                }
                if usable(&first) {
                    // The preferred family is in. The other one is added if
                    // it is there too; when the preferred answer was just
                    // fetched, the other one (asked at the same moment) gets
                    // the grace to catch up. A cached preferred answer does
                    // not wait: an AAAA that never comes must not slow every
                    // lookup down.
                    if second.is_none() {
                        if preferred_cached.load(Ordering::Relaxed) {
                            if let Some(answer) = futures_util::FutureExt::now_or_never(&mut other) {
                                second = Some(real(answer));
                            }
                        } else if let Ok(answer) = tokio::time::timeout(engine.dual_stack_grace, &mut other).await {
                            second = Some(real(answer));
                        }
                    }
                    break;
                }
                if usable(&second) && first.is_none() {
                    // Only the other family so far: the preferred one gets a
                    // short grace, then the answer goes out without it.
                    if let Ok(answer) = tokio::time::timeout(engine.dual_stack_grace, &mut preferred).await {
                        first = Some(real(answer));
                    }
                    break;
                }
            }
            (first.unwrap_or_else(|| Ok(Vec::new())), second.unwrap_or_else(|| Ok(Vec::new())))
        };

        let mut failure = None;
        let mut family = |result: Addrs| -> Vec<IpAddr> {
            result.unwrap_or_else(|e| {
                failure.get_or_insert(e);
                Vec::new()
            })
        };
        let addrs = [family(first), family(second)].concat();
        if addrs.is_empty() {
            // A lookup that failed says more than "nothing found".
            return Err(failure
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no address found for {name}"))));
        }
        let ttl = match ttl.load(Ordering::Relaxed) {
            u32::MAX => None,
            secs => Some(Duration::from_secs(u64::from(secs))),
        };
        Ok((addrs, ttl))
    }

    /// Whether `ip` is an address one of the pools hands out for domains.
    /// Covers both families; an IPv4-mapped IPv6 address counts as its IPv4
    /// self.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                self.pool.contains(ip) && ip != self.pool.gateway() && ip != self.pool.dns_address()
            }
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(v4) => self.is_fake_ip(IpAddr::V4(v4)),
                None => self
                    .pool6
                    .get()
                    .is_some_and(|pool| pool.contains(ip) && ip != pool.gateway() && ip != pool.dns_address()),
            },
        }
    }

    /// The domain a fake address was issued for, if it is still in its pool.
    pub fn fake_to_domain(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(ip) => self.pool.domain_of(ip),
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(v4) => self.pool.domain_of(v4),
                None => self.pool6.get()?.domain_of(ip),
            },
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

    /// The IPv6 fake range in use, as network address and prefix length.
    /// `None` when no IPv6 range is configured.
    pub fn fake_range6(&self) -> Option<(Ipv6Addr, u8)> {
        self.pool6.get().map(|pool| (pool.network(), pool.prefix_len()))
    }

    /// The TUN device's own address inside the IPv6 fake range (first host).
    pub fn fake_gateway6(&self) -> Option<Ipv6Addr> {
        self.pool6.get().map(FakeIpPool6::gateway)
    }

    /// The address inside the IPv6 fake range reserved for the system DNS
    /// setting.
    pub fn fake_dns_address6(&self) -> Option<Ipv6Addr> {
        self.pool6.get().map(FakeIpPool6::dns_address)
    }

    /// Whether `ip` lies anywhere in a fake range, reserved addresses included.
    fn in_fake_range(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => self.pool.contains(ip),
            IpAddr::V6(ip) => self.pool6.get().is_some_and(|pool| pool.contains(ip)),
        }
    }

    /// The answer to a question that never goes to a server, if `q` is one.
    fn local_answer(&self, engine: &Engine, q: &Question) -> Option<Local> {
        let name = q.name.as_str();
        if special::is_localhost(name) {
            return Some(match q.qtype {
                TYPE_A => Local::Addrs(vec![Ipv4Addr::LOCALHOST.into()]),
                TYPE_AAAA if engine.ipv6.answers_aaaa() => Local::Addrs(vec![Ipv6Addr::LOCALHOST.into()]),
                _ => Local::Empty,
            });
        }
        // A nameserver-policy entry for the name is the configuration saying
        // where it goes. (An entry that may be for the name, behind a set
        // that cannot be asked, is not "no entry": the lookup decides.)
        let named = || engine.named(&engine.main, name);
        if let Some(arpa) = special::parse_arpa(name) {
            if self.in_fake_range(arpa.lo) && self.in_fake_range(arpa.hi) {
                // Only Ferry knows what a fake address stands for.
                let domain = if arpa.full { self.fake_to_domain(arpa.lo) } else { None };
                return Some(match domain {
                    Some(domain) if q.qtype == TYPE_PTR => Local::Ptr(domain),
                    Some(_) => Local::Empty,
                    None => Local::NxDomain,
                });
            }
            if special::arpa_is_local(&arpa) && !named() {
                return Some(Local::NxDomain);
            }
            return None;
        }
        if special::never_forwarded(name) && !named() {
            return Some(Local::NxDomain);
        }
        None
    }

    /// Answers one raw DNS query the way the TUN DNS hijack needs. `None`
    /// means the packet is not a query and should be dropped.
    ///
    /// Answered here, without asking any server:
    /// - Anything outside class IN: "not implemented".
    /// - `localhost` and names under it: the loopback address.
    /// - `.local`, `.onion`, `.invalid` names and reverse lookups of private
    ///   address space: "no such name", unless a `nameserver-policy` entry
    ///   matches the name (then it goes to that entry's servers).
    /// - Reverse lookups of the fake ranges: the domain the address stands
    ///   for, or "no such name".
    /// - A, for a name that gets fake addresses (not in the fake-IP filter,
    ///   and with a dot): a fake address with TTL 1.
    /// - AAAA, by IPv6 policy. `Disabled`: empty. `Proxy`: for a name that
    ///   gets fake addresses, a fake IPv6 address when an IPv6 fake range is
    ///   configured and an empty answer otherwise; for other names the real
    ///   answer. `Direct`: the real answer for every name.
    /// - HTTPS and SVCB for a name that gets fake addresses: empty, so the
    ///   address hints in those records do not lead around the fake address.
    ///
    /// Everything else is asked upstream (only the question is passed on,
    /// in a query of Ferry's own making), through the cache.
    pub async fn handle_query(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let query = message::parse_query(packet)?;
        let empty = |rcode: u8| Some(message::build_response(packet, &query, rcode, &[], 0));
        if query.opcode() != 0 {
            return empty(RCODE_NOTIMP);
        }
        let q = &query.question;
        if q.qclass != CLASS_IN {
            return empty(RCODE_NOTIMP);
        }
        let engine = self.engine();
        match self.local_answer(&engine, q) {
            Some(Local::Addrs(addrs)) => {
                return Some(message::build_response(packet, &query, RCODE_NOERROR, &addrs, LOCAL_TTL))
            }
            Some(Local::Empty) => return empty(RCODE_NOERROR),
            Some(Local::NxDomain) => return empty(RCODE_NXDOMAIN),
            Some(Local::Ptr(domain)) => {
                return message::build_ptr_response(packet, &query, &domain, FAKE_TTL).or_else(|| empty(RCODE_NXDOMAIN))
            }
            None => {}
        }

        let fake = engine.fake.gets_fake(&q.name, engine.hooks.domain_sets.as_deref(), engine.on_unavailable);
        match q.qtype {
            TYPE_A if fake => {
                let ip = self.pool.assign(&q.name);
                return Some(message::build_response(packet, &query, RCODE_NOERROR, &[ip.into()], FAKE_TTL));
            }
            TYPE_AAAA => match engine.ipv6 {
                Ipv6Policy::Disabled | Ipv6Policy::Block => return empty(RCODE_NOERROR),
                Ipv6Policy::Proxy if fake => {
                    return match self.pool6.get() {
                        Some(pool) => {
                            let ip = pool.assign(&q.name);
                            Some(message::build_response(packet, &query, RCODE_NOERROR, &[ip.into()], FAKE_TTL))
                        }
                        None => empty(RCODE_NOERROR),
                    };
                }
                Ipv6Policy::Proxy | Ipv6Policy::Direct => {}
            },
            TYPE_HTTPS | TYPE_SVCB if fake => return empty(RCODE_NOERROR),
            _ => {}
        }

        // What is in the cache, or already on its way, costs nothing; anything
        // else needs a free slot. With none free the client is told at once,
        // and asks again.
        match self.lookup(&engine, ResolverId::Main, q.clone(), true).await {
            Ok(answer) => {
                let mut reply = reply_from(&answer.response, packet, &query);
                if let Some(remaining) = answer.remaining {
                    message::cap_ttls(&mut reply, remaining);
                }
                Some(reply)
            }
            Err(e) => {
                tracing::debug!(name = %q.name, qtype = q.qtype, "DNS forward failed: {e}");
                empty(RCODE_SERVFAIL)
            }
        }
    }

    /// Plain UDP DNS server speaking [`handle_query`](Self::handle_query).
    pub async fn serve_udp(self: Arc<Self>, addr: SocketAddr) -> io::Result<JoinHandle<()>> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        Ok(tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            // Keep duplicate waiters bounded too. Dropping the listener
            // cancels its replies and releases every clone of the socket.
            let mut replies = tokio::task::JoinSet::new();
            loop {
                while replies.try_join_next().is_some() {}
                if replies.len() >= 4 * FORWARD_LIMIT {
                    replies.join_next().await;
                    continue;
                }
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
                replies.spawn(async move {
                    if let Some(resp) = dns.handle_query(&packet).await {
                        let _ = socket.send_to(&resp, from).await;
                    }
                });
            }
        }))
    }

    /// Call when the machine's network changed: another Wi-Fi, a cable
    /// plugged in, a VPN up or down, waking from sleep.
    ///
    /// Dropped, because the new network may see the world differently (other
    /// resolvers, a captive portal, split-horizon names, another CDN region):
    /// - every cached answer, of both resolvers;
    /// - the addresses the DoH/DoT servers' names resolved to, and their idle
    ///   connections (which belong to the old network's route);
    /// - the table of questions on their way. Their lookups finish and answer
    ///   whoever is already waiting, but the answers are not cached and new
    ///   questions do not join them.
    ///
    /// Kept: the fake-IP mappings. Applications hold fake addresses for as
    /// long as they like, and a fake address stands for a name, not for
    /// anything the network said; forgetting the mapping would break every
    /// connection made to an address handed out before the change.
    pub fn on_network_change(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let engine = self.engine();
        for set in engine.sets() {
            // Same order as everywhere else: the flight table, then the cache.
            let mut inflight = set.inflight.lock().unwrap();
            inflight.clear();
            set.cache.lock().unwrap().clear();
        }
        for upstream in &engine.upstreams {
            upstream.reset();
        }
    }

    /// Return unused answers and idle upstream connections even when
    /// no further question arrives. Fake-IP leases are deliberately kept.
    pub fn prune_expired(&self) {
        let engine = self.engine();
        let now = std::time::Instant::now();
        for set in engine.sets() {
            set.cache.lock().unwrap().prune_expired(now);
        }
        for upstream in &engine.upstreams {
            upstream.prune_idle();
        }
    }

    /// Cache and pool counters.
    pub fn stats(&self) -> DnsStats {
        let engine = self.engine();
        DnsStats {
            main: engine.main.stats(),
            proxy_server: engine.proxy.as_ref().map(ResolverSet::stats),
            fake_ipv4: self.pool.len(),
            fake_ipv6: self.pool6.get().map_or(0, FakeIpPool6::len),
            network_changes: self.generation.load(Ordering::SeqCst),
            withheld: engine.withheld.load(Ordering::Relaxed),
        }
    }

    /// The `geosite:` / `rule-set:` keys of the configuration in force that
    /// cannot be evaluated right now (no such set, or its data is not
    /// loaded): those of both policies, of `fallback-filter.geosite` (with
    /// fallback servers) and of `fake-ip-filter`, each once. Asked afresh on
    /// every call, so a rule set that finished loading is gone from the list.
    pub fn unavailable_sets(&self) -> Vec<String> {
        let engine = self.engine();
        let sets = engine.hooks.domain_sets.as_deref();
        let mut out: Vec<String> = Vec::new();
        for key in engine.route_sets.iter().chain(&engine.fake.sets) {
            if key.contains(sets, "probe.invalid").is_none() && !out.contains(&key.describe()) {
                out.push(key.describe());
            }
        }
        out
    }

    /// Why the last question that was withheld was not sent (see
    /// [`DnsStats::withheld`]); `None` when there was none since the
    /// configuration was last reloaded.
    pub fn last_withheld(&self) -> Option<String> {
        self.engine().withheld_last.lock().unwrap().clone()
    }

    /// `on-policy-unavailable` of the configuration in force.
    pub fn on_policy_unavailable(&self) -> OnPolicyUnavailable {
        self.engine().on_unavailable
    }

    /// The raw upstream response for a question, from the cache when fresh.
    /// The transaction id in the returned bytes is arbitrary.
    ///
    /// Identical questions that arrive while one is on its way wait for that
    /// one instead of being sent again. `limited` questions (those from
    /// applications) need a free forward slot to start a new upstream
    /// exchange; joining one, or a cache hit, needs none.
    async fn lookup(&self, engine: &Arc<Engine>, id: ResolverId, q: Question, limited: bool) -> io::Result<Answer> {
        let set = engine.set(id);
        // An answer cached while the sets said otherwise may have come from
        // servers the name does not belong to any more.
        engine.follow_sets();
        let hit = set.cache.lock().unwrap().get(&q, self.now());
        match hit {
            Lookup::Fresh { response, remaining } => return Ok(Answer { response, remaining: Some(remaining) }),
            Lookup::Stale { response } => {
                // Refresh behind the scenes. If that cannot start (no free
                // slot), the next question tries again.
                let _ = self.flight(engine, id, &q, limited);
                return Ok(Answer { response, remaining: Some(STALE_TTL) });
            }
            Lookup::Miss => {}
        }
        let mut done = match self.flight(engine, id, &q, limited)? {
            Joined::Cached(answer) => return Ok(answer),
            Joined::Wait(done) => done,
        };
        let outcome = done
            .wait_for(|outcome| outcome.is_some())
            .await
            .map_err(|_| io::Error::other("the DNS lookup ended without an answer"))?
            .clone();
        match outcome {
            Some(Ok(response)) => Ok(Answer { response, remaining: None }),
            Some(Err((kind, message))) => Err(io::Error::new(kind, message)),
            None => Err(io::Error::other("the DNS lookup ended without an answer")),
        }
    }

    /// Joins the flight for `q`, or starts one.
    fn flight(&self, engine: &Arc<Engine>, id: ResolverId, q: &Question, limited: bool) -> io::Result<Joined> {
        // Loop detection comes before joining: a lookup must not wait for a
        // flight that is itself waiting for this lookup.
        let chain = CHAIN.try_with(|chain| chain.clone()).unwrap_or_default();
        if chain.iter().any(|(known_id, known)| *known_id == id && known == q) {
            return Err(io::Error::other(format!("DNS resolution loop: {}", describe_chain(&chain, id, q))));
        }
        if chain.len() >= MAX_DEPTH {
            return Err(io::Error::other(format!(
                "DNS resolution nested too deeply: {}",
                describe_chain(&chain, id, q)
            )));
        }

        let set = engine.set(id);
        let mut inflight = set.inflight.lock().unwrap();
        if let Some(flight) = inflight.get(q) {
            set.coalesced.fetch_add(1, Ordering::Relaxed);
            return Ok(Joined::Wait(flight.done.clone()));
        }
        // A flight stores its answer before it leaves the table, so one that
        // finished since the caller looked has its answer in the cache now.
        if let Some((response, remaining)) = set.cache.lock().unwrap().peek_fresh(q, self.now()) {
            return Ok(Joined::Cached(Answer { response, remaining: Some(remaining) }));
        }
        let permit: Option<OwnedSemaphorePermit> = match limited {
            true => Some(
                self.forward_slots
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| io::Error::other("too many queries are waiting for an upstream"))?,
            ),
            false => None,
        };
        let dns = self.me.upgrade().ok_or_else(|| io::Error::other("the DNS layer is shutting down"))?;
        let token = self.tokens.fetch_add(1, Ordering::Relaxed);
        let (tx, done) = watch::channel(None);
        inflight.insert(q.clone(), Flight { token, done: done.clone() });
        drop(inflight);

        let mut next = (*chain).clone();
        next.push((id, q.clone()));
        let generation = self.generation.load(Ordering::SeqCst);
        let guard = FlightGuard { engine: engine.clone(), id, question: q.clone(), token };
        tokio::spawn(CHAIN.scope(Arc::new(next), async move {
            let outcome = dns.fetch(&guard.engine, guard.id, &guard.question, generation).await;
            // Out of the table first (the answer, if cacheable, is already in
            // the cache), then tell the waiters.
            drop(guard);
            let _ = tx.send(Some(outcome.map_err(|e| (e.kind(), e.to_string()))));
            drop(permit);
        }));
        Ok(Joined::Wait(done))
    }

    /// Asks upstream and stores what comes back.
    async fn fetch(&self, engine: &Engine, id: ResolverId, q: &Question, generation: u64) -> io::Result<Arc<[u8]>> {
        let set = engine.set(id);
        let query = message::build_query(rand::random(), q)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid name: {}", q.name)))?;
        // The revision first, then the route: an answer is only cached if
        // the sets still are what the route was decided from.
        let revision = engine.sets_now();
        let routed = engine.route(set, &q.name);
        if let Route::Refused { why, set } = &routed.to {
            engine.note_withheld(why, set);
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, why.clone()));
        }
        set.upstream_queries.fetch_add(1, Ordering::Relaxed);
        let (raw, certain) = self.exchange(engine, set, q, &query, routed).await?;
        let parsed = message::parse_response(&raw)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed DNS response"))?;
        let response: Arc<[u8]> = Arc::from(raw);
        let cacheable = parsed.rcode == RCODE_NOERROR || parsed.rcode == RCODE_NXDOMAIN;
        // An answer that was asked for on the previous network is delivered
        // but not remembered. Neither is one whose servers were picked on an
        // assumption about a set that could not be asked, nor one fetched
        // while the sets changed: the next question is routed afresh.
        if cacheable && certain && self.generation.load(Ordering::SeqCst) == generation {
            let mut cache = set.cache.lock().unwrap();
            if engine.sets_now() == revision {
                cache.put(q.clone(), response.clone(), &parsed, self.now());
            }
        }
        Ok(response)
    }

    /// Asks the servers `routed` names for a question. Returns the answer
    /// and whether the choice of servers is certain (see [`Routed`]).
    async fn exchange(
        &self,
        engine: &Engine,
        set: &ResolverSet,
        q: &Question,
        query: &[u8],
        routed: Routed,
    ) -> io::Result<(Vec<u8>, bool)> {
        let certain = routed.certain;
        match routed.to {
            Route::Entry(entry) => return Ok((ask(engine, &set.policy_groups[entry], query).await?, certain)),
            Route::Refused { why, .. } => return Err(io::Error::new(io::ErrorKind::PermissionDenied, why)),
            Route::Default => {}
        }
        let wants_address = q.qclass == CLASS_IN && matches!(q.qtype, TYPE_A | TYPE_AAAA);
        let Some(fallback) = set.fallback.as_ref().filter(|_| wants_address) else {
            return Ok((ask(engine, &set.main, query).await?, certain));
        };
        // A name that may be in a category that cannot be asked goes to the
        // fallback servers only, like one that is in it: they are asked in
        // either case, the main servers only for names outside the category.
        let only_fallback = set.filter.only_fallback(&q.name, engine.hooks.domain_sets.as_deref());
        let certain = certain && only_fallback.is_some();
        if only_fallback.unwrap_or(engine.on_unavailable != OnPolicyUnavailable::Skip) {
            return Ok((ask(engine, fallback, query).await?, certain));
        }
        // Both at once, as mihomo does: when the main answer turns out to be
        // unusable, the fallback answer is already on its way. (The fallback
        // servers therefore see every such question; they are servers the
        // configuration names for it.)
        let main = ask(engine, &set.main, query);
        let other = ask(engine, fallback, query);
        tokio::pin!(main, other);
        let mut other_done = None;
        let main = loop {
            tokio::select! {
                biased;
                answer = &mut main => break answer,
                answer = &mut other, if other_done.is_none() => other_done = Some(answer),
            }
        };
        if let Ok(response) = &main {
            let addrs = addrs_of(response);
            let geoip = engine.hooks.geoip.as_deref();
            if !addrs.is_empty() && !addrs.iter().any(|ip| set.filter.suspicious(*ip, geoip)) {
                return main.map(|response| (response, certain));
            }
        }
        match other_done {
            Some(answer) => answer,
            None => other.await,
        }
        .map(|response| (response, certain))
    }

    #[cfg(test)]
    fn cached(&self, q: &Question) -> Option<Arc<[u8]>> {
        self.engine().main.cache.lock().unwrap().peek_fresh(q, self.now()).map(|(response, _)| response)
    }

    /// Moves this instance's clock forward.
    #[cfg(test)]
    fn advance_clock(&self, by: Duration) {
        self.skew_ms.fetch_add(by.as_millis() as u64, Ordering::Relaxed);
    }
}

/// Asks every server of `group` at once; the first real answer wins.
async fn ask(engine: &Engine, group: &Group, query: &[u8]) -> io::Result<Vec<u8>> {
    if group.servers.is_empty() {
        // Not sent anywhere else: these are the servers the configuration
        // names for this question.
        return Err(io::Error::other(format!("{}: none of its servers can be used", group.name)));
    }
    let net = Net { bootstrap: &engine.bootstrap, dialer: engine.hooks.dialer.as_ref() };
    upstream::race(group.servers.iter().map(|server| server.exchange(query, net))).await
}

fn describe_chain(chain: &[Link], id: ResolverId, q: &Question) -> String {
    let link = |(id, q): (&ResolverId, &Question)| {
        let kind = match q.qtype {
            TYPE_A => "A".to_string(),
            TYPE_AAAA => "AAAA".to_string(),
            other => format!("type {other}"),
        };
        match id {
            ResolverId::Main => format!("{} ({kind})", q.name),
            ResolverId::ProxyServer => format!("{} ({kind}, proxy server)", q.name),
        }
    };
    let mut parts: Vec<String> = chain.iter().map(|(id, q)| link((id, q))).collect();
    parts.push(link((&id, q)));
    parts.join(" needs ")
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

    async fn resolve_with_ttl(&self, host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
        Dns::resolve_with_ttl(self, host).await
    }
}

/// Resolves proxy servers' host names; see [`Dns::proxy_server_resolver`].
pub struct ProxyServerResolver(Arc<Dns>);

#[async_trait]
impl ferry_common::Resolver for ProxyServerResolver {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.0.resolve_proxy_server(host).await
    }

    async fn resolve_with_ttl(&self, host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
        self.0.resolve_proxy_server_with_ttl(host).await
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_ext;
