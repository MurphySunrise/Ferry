//! What the dialer has learned about the addresses of each host name.
//!
//! A proxy server's name often resolves to several addresses. For each one
//! the book keeps a short record: smoothed test delay and its jitter, a
//! decaying success ratio from tests and from real connections, consecutive
//! failures, the last few test results, and how long DNS said the address is
//! valid. From that it ranks the addresses and picks the one new connections
//! go to first, with hysteresis so that two addresses of similar quality do
//! not take turns.
//!
//! Everything here is plain data with the clock passed in, so the policy can
//! be tested without sockets or waiting.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Test results kept per address, newest last.
pub const HISTORY_LEN: usize = 10;
/// Addresses remembered per host.
const MAX_ADDRESSES: usize = 16;
/// Hosts remembered per dialer; the least recently used goes first.
const MAX_HOSTS: usize = 256;

// --- scoring
/// Weight of a new delay sample in the smoothed delay (EWMA).
const LATENCY_GAIN: f64 = 0.4;
/// Weight of a new deviation in the smoothed jitter.
const JITTER_GAIN: f64 = 0.25;
/// Older test outcomes count this much less with each new one (about the last
/// four tests matter).
const TEST_DECAY: f64 = 0.75;
/// Same for connection outcomes, which come far more often.
const CONNECT_DECAY: f64 = 0.9;
/// A connection outcome counts half as much as a test outcome: a connection
/// that opened says nothing about the proxy protocol behind it.
const CONNECT_WEIGHT: f64 = 0.5;
/// Prior for the success ratio, worth one observation: a single failure does
/// not make an address worthless, a single success does not make it perfect.
const PRIOR_SUCCESS: f64 = 0.9;
/// What an expected failure costs, in ms, on top of the slowdown.
const FAILURE_PENALTY_MS: f64 = 500.0;
const MIN_SUCCESS: f64 = 0.05;

// --- switching
/// A challenger must score at most this fraction of the current address ...
pub const SWITCH_RATIO: f64 = 0.85;
/// ... and be better by at least this many ms ...
pub const SWITCH_MIN_GAIN_MS: f64 = 15.0;
/// ... in this many evaluations in a row before it takes over.
pub const SWITCH_ROUNDS: u8 = 2;

// --- time
/// How long a chosen order is trusted without being confirmed.
pub const PREFERENCE_TTL: Duration = Duration::from_secs(30 * 60);
/// Validity of an address when the resolver gives no TTL.
pub const DEFAULT_ADDRESS_TTL: Duration = Duration::from_secs(5 * 60);
const MIN_ADDRESS_TTL: Duration = Duration::from_secs(1);
const MAX_ADDRESS_TTL: Duration = Duration::from_secs(24 * 3600);
/// While DNS fails, addresses whose TTL ran out less than this long ago are
/// still tried: an address that worked is a better bet than no connection.
pub const DNS_DOWN_GRACE: Duration = Duration::from_secs(30 * 60);
/// Every address of a host is tested at most this often by routine tests;
/// in between only the address in use is, unless it fails.
pub const FULL_SWEEP_EVERY: Duration = Duration::from_secs(10 * 60);

/// One test of one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// Unix seconds.
    pub at: u64,
    /// Milliseconds; 0 means the test failed.
    pub delay: u16,
}

/// The parts an address's rank is computed from.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Score {
    /// Smoothed delay of successful tests, ms; `None` until one succeeded.
    pub latency: Option<f64>,
    /// Smoothed deviation of the test delay, ms.
    pub jitter: f64,
    /// Estimated chance that an attempt works, 0 to 1, from recent tests and
    /// connections; `None` with nothing to go on.
    pub success: Option<f64>,
    /// The rank: expected cost of using the address, in ms. Lower is
    /// better. `None` until a test succeeded.
    pub value: Option<f64>,
}

/// Why the address in use is the one it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChoiceKind {
    /// Nothing singled out (never tested or connected, or the network
    /// changed): addresses are tried in the order DNS gave them.
    None,
    /// The best score in the latest evaluation.
    Best,
    /// Another address scored better, but not by enough to switch.
    Kept,
    /// Another address is clearly better and is being watched; it takes
    /// over if it stays so for [`SWITCH_ROUNDS`] evaluations.
    Holding,
    /// Switched: another address was clearly better for long enough.
    Switched,
    /// The previous address failed (a test or a connection).
    FailedOver,
    /// Not tested yet: the first address to answer a connection.
    FirstToAnswer,
    /// Set from outside with [`Dialer::prefer`](super::Dialer::prefer).
    Given,
    /// Loaded from the previous run and not evaluated since.
    Restored,
}

impl ChoiceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChoiceKind::None => "none",
            ChoiceKind::Best => "best",
            ChoiceKind::Kept => "kept",
            ChoiceKind::Holding => "holding",
            ChoiceKind::Switched => "switched",
            ChoiceKind::FailedOver => "failover",
            ChoiceKind::FirstToAnswer => "first-to-answer",
            ChoiceKind::Given => "given",
            ChoiceKind::Restored => "restored",
        }
    }

    fn parse(s: &str) -> ChoiceKind {
        match s {
            "best" => ChoiceKind::Best,
            "kept" => ChoiceKind::Kept,
            "holding" => ChoiceKind::Holding,
            "switched" => ChoiceKind::Switched,
            "failover" => ChoiceKind::FailedOver,
            "first-to-answer" => ChoiceKind::FirstToAnswer,
            "given" => ChoiceKind::Given,
            _ => ChoiceKind::None,
        }
    }
}

/// One address as the book sees it, for display.
#[derive(Clone, Debug, PartialEq)]
pub struct AddressReport {
    pub ip: IpAddr,
    pub score: Score,
    /// Test results, oldest first.
    pub history: Vec<Sample>,
    /// Tests failed in a row.
    pub test_failures: u32,
    /// Connections failed in a row.
    pub connect_failures: u32,
    /// Smoothed time to open a TCP connection, ms.
    pub connect_ms: Option<f64>,
    /// The network changed since this was measured.
    pub stale: bool,
    /// How much longer DNS vouches for the address; `None` once it ran out.
    pub valid_for: Option<Duration>,
    /// Whether it is known to work: its last test succeeded and its last
    /// connection did not fail.
    pub working: bool,
}

/// Everything the book knows about one host.
#[derive(Clone, Debug, PartialEq)]
pub struct HostReport {
    /// The address new connections go to first.
    pub chosen: Option<IpAddr>,
    pub choice: ChoiceKind,
    /// The address in use before the latest switch.
    pub previous: Option<IpAddr>,
    /// An address that scored clearly better, and in how many evaluations
    /// in a row.
    pub challenger: Option<(IpAddr, u8)>,
    /// The address in use first, then the others best first.
    pub addresses: Vec<AddressReport>,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Clone, Debug)]
struct AddrState {
    ip: IpAddr,
    /// Until when DNS vouches for the address.
    valid_until: Instant,
    latency: Option<f64>,
    jitter: f64,
    test_ok: f64,
    test_total: f64,
    connect_ok: f64,
    connect_total: f64,
    connect_ms: Option<f64>,
    test_failures: u32,
    connect_failures: u32,
    stale: bool,
    history: VecDeque<Sample>,
}

impl AddrState {
    fn new(ip: IpAddr, valid_until: Instant) -> AddrState {
        AddrState {
            ip,
            valid_until,
            latency: None,
            jitter: 0.0,
            test_ok: 0.0,
            test_total: 0.0,
            connect_ok: 0.0,
            connect_total: 0.0,
            connect_ms: None,
            test_failures: 0,
            connect_failures: 0,
            stale: false,
            history: VecDeque::new(),
        }
    }

    /// The first measurement after a network change: what was learned on
    /// the other network counts for half, and the delay starts afresh.
    fn unstale(&mut self) -> bool {
        if !self.stale {
            return false;
        }
        self.stale = false;
        self.test_ok /= 2.0;
        self.test_total /= 2.0;
        self.connect_ok /= 2.0;
        self.connect_total /= 2.0;
        true
    }

    fn record_test(&mut self, delay: Option<u16>, at: u64) {
        // After a network change or a long outage the old delay says
        // nothing about the new one.
        let restart = self.unstale() || self.test_failures >= 3;
        self.test_ok *= TEST_DECAY;
        self.test_total = self.test_total * TEST_DECAY + 1.0;
        match delay {
            Some(d) => {
                let d = f64::from(d.max(1));
                self.test_ok += 1.0;
                match self.latency {
                    Some(l) if !restart => {
                        self.jitter += JITTER_GAIN * ((d - l).abs() - self.jitter);
                        self.latency = Some(l + LATENCY_GAIN * (d - l));
                    }
                    _ => {
                        self.latency = Some(d);
                        self.jitter = 0.0;
                    }
                }
                self.test_failures = 0;
                // The whole way through worked, so connecting does too.
                self.connect_failures = 0;
            }
            None => self.test_failures += 1,
        }
        if self.history.len() >= HISTORY_LEN {
            self.history.pop_front();
        }
        self.history.push_back(Sample { at, delay: delay.map_or(0, |d| d.max(1)) });
    }

    fn record_connect(&mut self, ok: bool, elapsed: Option<Duration>) {
        self.unstale();
        self.connect_ok *= CONNECT_DECAY;
        self.connect_total = self.connect_total * CONNECT_DECAY + 1.0;
        if ok {
            self.connect_ok += 1.0;
            self.connect_failures = 0;
            if let Some(elapsed) = elapsed {
                let ms = elapsed.as_secs_f64() * 1000.0;
                self.connect_ms = Some(match self.connect_ms {
                    Some(old) => old + LATENCY_GAIN * (ms - old),
                    None => ms,
                });
            }
        } else {
            self.connect_failures += 1;
        }
    }

    fn success(&self) -> Option<f64> {
        let ok = self.test_ok + CONNECT_WEIGHT * self.connect_ok;
        let total = self.test_total + CONNECT_WEIGHT * self.connect_total;
        (total > 0.0).then(|| (ok + PRIOR_SUCCESS) / (total + 1.0))
    }

    fn score(&self) -> Score {
        let success = self.success();
        let value = self.latency.map(|latency| {
            let s = success.unwrap_or(PRIOR_SUCCESS).max(MIN_SUCCESS);
            // Each attempt costs the delay plus its usual spread; failures
            // mean more attempts and a penalty for each.
            (latency + self.jitter) / s + (1.0 - s) * FAILURE_PENALTY_MS
        });
        Score { latency: self.latency, jitter: self.jitter, success, value }
    }

    fn working(&self) -> bool {
        self.latency.is_some() && self.test_failures == 0 && self.connect_failures == 0
    }

    /// Sort key: working ones by score, then untried ones (those that at
    /// least connected first), then failing ones by score.
    fn rank(&self) -> (u8, f64) {
        if self.working() {
            (0, self.score().value.unwrap_or(f64::MAX))
        } else if self.test_failures == 0 && self.connect_failures == 0 {
            (1, if self.connect_ok > 0.0 { 0.0 } else { 1.0 })
        } else {
            (2, self.score().value.unwrap_or(f64::MAX))
        }
    }

    fn alive(&self, now: Instant) -> bool {
        now < self.valid_until
    }

    fn report(&self, now: Instant) -> AddressReport {
        AddressReport {
            ip: self.ip,
            score: self.score(),
            history: self.history.iter().copied().collect(),
            test_failures: self.test_failures,
            connect_failures: self.connect_failures,
            connect_ms: self.connect_ms,
            stale: self.stale,
            valid_for: self.valid_until.checked_duration_since(now).filter(|d| !d.is_zero()),
            working: self.working(),
        }
    }
}

fn by_rank(a: &AddrState, b: &AddrState) -> std::cmp::Ordering {
    let (ka, kb) = (a.rank(), b.rank());
    ka.0.cmp(&kb.0).then(ka.1.partial_cmp(&kb.1).unwrap_or(std::cmp::Ordering::Equal))
}

#[derive(Clone, Debug)]
struct HostState {
    /// Best first. Trusted while `order_at` is younger than
    /// [`PREFERENCE_TTL`].
    order: Vec<IpAddr>,
    order_at: Option<Instant>,
    choice: ChoiceKind,
    previous: Option<IpAddr>,
    challenger: Option<(IpAddr, u8)>,
    /// In the order of the latest DNS answer, then older ones.
    addrs: Vec<AddrState>,
    touched: Instant,
    last_sweep: Option<Instant>,
}

impl HostState {
    fn new(now: Instant) -> HostState {
        HostState {
            order: Vec::new(),
            order_at: None,
            choice: ChoiceKind::None,
            previous: None,
            challenger: None,
            addrs: Vec::new(),
            touched: now,
            last_sweep: None,
        }
    }

    fn fresh_order(&self, now: Instant) -> &[IpAddr] {
        match self.order_at {
            Some(at) if now.saturating_duration_since(at) < PREFERENCE_TTL => &self.order,
            _ => &[],
        }
    }

    fn addr(&self, ip: IpAddr) -> Option<&AddrState> {
        self.addrs.iter().find(|a| a.ip == ip)
    }

    fn addr_mut(&mut self, ip: IpAddr, now: Instant) -> &mut AddrState {
        if let Some(i) = self.addrs.iter().position(|a| a.ip == ip) {
            return &mut self.addrs[i];
        }
        if self.addrs.len() >= MAX_ADDRESSES {
            // Make room: the one DNS stopped vouching for longest ago, never
            // one in the order.
            let victim = self
                .addrs
                .iter()
                .enumerate()
                .filter(|(_, a)| !self.order.contains(&a.ip))
                .min_by_key(|(_, a)| a.valid_until)
                .map(|(i, _)| i);
            if let Some(i) = victim {
                self.addrs.remove(i);
            }
        }
        self.addrs.push(AddrState::new(ip, now + DEFAULT_ADDRESS_TTL));
        self.addrs.last_mut().expect("just pushed")
    }

    fn clear_choice(&mut self) {
        self.order.clear();
        self.order_at = None;
        self.choice = ChoiceKind::None;
        self.previous = None;
        self.challenger = None;
    }

    /// Takes in a DNS answer: its addresses are vouched for for `ttl`, and
    /// addresses that are in neither this answer nor an earlier one still
    /// within its TTL are forgotten.
    fn observe(&mut self, answer: &[IpAddr], ttl: Duration, now: Instant) {
        let until = now + ttl.clamp(MIN_ADDRESS_TTL, MAX_ADDRESS_TTL);
        for ip in answer {
            self.addr_mut(*ip, now).valid_until = until;
        }
        self.addrs.retain(|a| answer.contains(&a.ip) || a.alive(now));
        let known: Vec<IpAddr> = self.addrs.iter().map(|a| a.ip).collect();
        self.order.retain(|ip| known.contains(ip));
        if self.order.is_empty() && self.order_at.is_some() {
            self.clear_choice();
        }
        // The latest answer's order first: it breaks ties between
        // addresses nothing is known about.
        self.addrs.sort_by_key(|a| answer.iter().position(|ip| *ip == a.ip).unwrap_or(usize::MAX));
    }

    /// Picks the address to use from what is known now; IPv6 addresses
    /// only if `ipv6`.
    fn decide(&mut self, now: Instant, ipv6: bool) {
        // (ip, working, score), best first.
        let ranked: Vec<(IpAddr, bool, f64)> = {
            let mut alive: Vec<&AddrState> =
                self.addrs.iter().filter(|a| a.alive(now) && (ipv6 || a.ip.is_ipv4())).collect();
            alive.sort_by(|a, b| by_rank(a, b));
            alive.iter().map(|a| (a.ip, a.working(), a.score().value.unwrap_or(f64::MAX))).collect()
        };
        let Some(&(best, best_working, best_score)) = ranked.first() else { return };
        let current = self
            .fresh_order(now)
            .first()
            .and_then(|ip| ranked.iter().find(|(known, _, _)| known == ip))
            .copied();
        let mut challenger = None;

        let (chosen, choice, previous) = if !best_working {
            // Nothing is known to work: keep what was chosen, if anything,
            // and try the rest in rank order.
            match current {
                Some((cur, _, _)) => (cur, self.choice, self.previous),
                None => {
                    self.order = ranked.iter().map(|(ip, _, _)| *ip).collect();
                    self.order_at = Some(now);
                    return;
                }
            }
        } else {
            match current {
                None => (best, ChoiceKind::Best, None),
                Some((cur, _, _)) if cur == best => {
                    // A switch stays explained until something else happens.
                    let choice = match self.choice {
                        ChoiceKind::Switched | ChoiceKind::FailedOver => self.choice,
                        _ => ChoiceKind::Best,
                    };
                    (cur, choice, self.previous)
                }
                Some((cur, false, _)) => (best, ChoiceKind::FailedOver, Some(cur)),
                Some((cur, true, cur_score)) => {
                    let clearly = best_score <= cur_score * SWITCH_RATIO && cur_score - best_score >= SWITCH_MIN_GAIN_MS;
                    if clearly {
                        let rounds = match self.challenger {
                            Some((ip, n)) if ip == best => n.saturating_add(1),
                            _ => 1,
                        };
                        if rounds >= SWITCH_ROUNDS {
                            (best, ChoiceKind::Switched, Some(cur))
                        } else {
                            challenger = Some((best, rounds));
                            (cur, ChoiceKind::Holding, self.previous)
                        }
                    } else {
                        (cur, ChoiceKind::Kept, self.previous)
                    }
                }
            }
        };
        let mut order = vec![chosen];
        order.extend(ranked.iter().map(|(ip, _, _)| *ip).filter(|ip| *ip != chosen));
        self.order = order;
        self.order_at = Some(now);
        self.choice = choice;
        self.previous = previous;
        self.challenger = challenger;
    }

    fn report(&self, now: Instant) -> HostReport {
        let order = self.fresh_order(now);
        let chosen = order.first().copied();
        let mut addrs: Vec<&AddrState> = self.addrs.iter().collect();
        addrs.sort_by(|a, b| by_rank(a, b));
        if let Some(ip) = chosen {
            if let Some(i) = addrs.iter().position(|a| a.ip == ip) {
                let first = addrs.remove(i);
                addrs.insert(0, first);
            }
        }
        HostReport {
            chosen,
            choice: if chosen.is_some() { self.choice } else { ChoiceKind::None },
            previous: self.previous,
            challenger: self.challenger,
            addresses: addrs.iter().map(|a| a.report(now)).collect(),
        }
    }
}

/// Puts the families of `ips` in turns, starting with the family of the
/// first, as RFC 8305 (section 4) recommends for connection attempts.
pub(crate) fn interleave(ips: &[IpAddr]) -> Vec<IpAddr> {
    let Some(first) = ips.first() else { return Vec::new() };
    let (mut lead, mut other): (VecDeque<IpAddr>, VecDeque<IpAddr>) =
        ips.iter().partition(|ip| ip.is_ipv4() == first.is_ipv4());
    let mut out = Vec::with_capacity(ips.len());
    loop {
        match (lead.pop_front(), other.pop_front()) {
            (None, None) => return out,
            (a, b) => out.extend(a.into_iter().chain(b)),
        }
    }
}

/// The per-host records of one dialer.
pub(crate) struct Book {
    hosts: HashMap<String, HostState>,
    /// Whether IPv6 addresses may be chosen.
    ipv6: bool,
}

impl Default for Book {
    fn default() -> Book {
        Book { hosts: HashMap::new(), ipv6: true }
    }
}

impl Book {
    /// Allows or forbids IPv6 addresses. Forbidding drops them from every
    /// choice (their measurements stay); a choice that was IPv6 is gone.
    pub fn set_ipv6(&mut self, enabled: bool) {
        if self.ipv6 == enabled {
            return;
        }
        self.ipv6 = enabled;
        if enabled {
            return;
        }
        for state in self.hosts.values_mut() {
            let was_v6 = state.order.first().is_some_and(IpAddr::is_ipv6);
            state.order.retain(IpAddr::is_ipv4);
            if was_v6 || state.order.is_empty() {
                state.clear_choice();
            }
            if state.challenger.is_some_and(|(ip, _)| ip.is_ipv6()) {
                state.challenger = None;
            }
        }
    }

    fn entry(&mut self, host: &str, now: Instant) -> &mut HostState {
        if !self.hosts.contains_key(host) && self.hosts.len() >= MAX_HOSTS {
            if let Some(oldest) = self.hosts.iter().min_by_key(|(_, h)| h.touched).map(|(k, _)| k.clone()) {
                self.hosts.remove(&oldest);
            }
        }
        let state = self.hosts.entry(host.to_string()).or_insert_with(|| HostState::new(now));
        state.touched = now;
        state
    }

    /// Takes in a DNS answer. A host with one address is only followed if
    /// it is known already (it had more before); one with several starts a
    /// record, so that its addresses' TTLs are known from the first answer.
    pub fn observe(&mut self, host: &str, answer: &[IpAddr], ttl: Duration, now: Instant) {
        if answer.len() > 1 || self.hosts.contains_key(host) {
            self.entry(host, now).observe(answer, ttl, now);
        }
    }

    /// The addresses to try for `host`, best first: the chosen order (only
    /// addresses DNS still vouches for), then the rest of the answer with
    /// the families taking turns, then other addresses still within their
    /// TTL.
    pub fn candidates(&mut self, host: &str, answer: &[IpAddr], now: Instant) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::with_capacity(answer.len());
        let state = self.hosts.get_mut(host);
        if let Some(state) = &state {
            for ip in state.fresh_order(now) {
                if state.addr(*ip).is_some_and(|a| a.alive(now)) && !out.contains(ip) {
                    out.push(*ip);
                }
            }
        }
        for ip in interleave(answer) {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        if let Some(state) = state {
            state.touched = now;
            for a in &state.addrs {
                if !a.stale && a.alive(now) && !out.contains(&a.ip) {
                    out.push(a.ip);
                }
            }
        }
        out
    }

    /// The addresses to try when DNS fails: what was chosen and what DNS
    /// vouched for until recently, best first.
    pub fn fallback(&mut self, host: &str, now: Instant) -> Vec<IpAddr> {
        let Some(state) = self.hosts.get_mut(host) else { return Vec::new() };
        state.touched = now;
        let recent = |a: &AddrState| !a.stale && now < a.valid_until + DNS_DOWN_GRACE;
        let mut out: Vec<IpAddr> =
            state.order.iter().copied().filter(|ip| state.addr(*ip).is_some_and(recent)).collect();
        let mut rest: Vec<&AddrState> = state.addrs.iter().filter(|a| recent(a) && !out.contains(&a.ip)).collect();
        rest.sort_by(|a, b| by_rank(a, b));
        out.extend(rest.iter().map(|a| a.ip));
        out
    }

    /// Records the outcome of one connection attempt to `host` (several
    /// addresses may have been tried). `winner` is the address it ended on;
    /// `tried` lists every attempt that finished, `all` the addresses it
    /// could have used, `ttl` how long DNS vouched for them.
    pub fn connected(
        &mut self,
        host: &str,
        tried: &[(IpAddr, bool, Duration)],
        winner: Option<IpAddr>,
        all: &[IpAddr],
        ttl: Duration,
        now: Instant,
    ) {
        let known = self.hosts.contains_key(host);
        // Nothing to remember about a host with one address that is not
        // tracked already, or when nothing was learned.
        if !known && (all.len() < 2 || winner.is_none()) {
            return;
        }
        let state = self.entry(host, now);
        if !known {
            state.observe(all, ttl, now);
        }
        for (ip, ok, elapsed) in tried {
            state.addr_mut(*ip, now).record_connect(*ok, ok.then_some(*elapsed));
        }
        let Some(winner) = winner else { return };
        let current = state.fresh_order(now).first().copied();
        match current {
            None => {
                let mut order = vec![winner];
                order.extend(all.iter().copied().filter(|ip| *ip != winner));
                state.order = order;
                state.order_at = Some(now);
                state.choice = ChoiceKind::FirstToAnswer;
                state.previous = None;
                state.challenger = None;
            }
            Some(cur) if cur != winner && tried.iter().any(|(ip, ok, _)| *ip == cur && !ok) => {
                // The address in use refused or timed out: move on now
                // rather than at the next test.
                state.order.retain(|ip| *ip != winner && *ip != cur);
                state.order.insert(0, winner);
                state.order.push(cur);
                state.order_at = Some(now);
                state.choice = ChoiceKind::FailedOver;
                state.previous = Some(cur);
                state.challenger = None;
            }
            // Only slow this once, or the winner was the one in use.
            _ => {}
        }
    }

    /// Which of `ips` a routine test should cover: all of them now and then,
    /// otherwise only the address in use while it works.
    pub fn tests_due(&self, host: &str, ips: &[IpAddr], now: Instant) -> Vec<IpAddr> {
        let Some(state) = self.hosts.get(host) else { return ips.to_vec() };
        let Some(&chosen) = state.fresh_order(now).first() else { return ips.to_vec() };
        let swept_recently = state.last_sweep.is_some_and(|t| now.saturating_duration_since(t) < FULL_SWEEP_EVERY);
        let all_known = ips.iter().all(|ip| state.addr(*ip).is_some_and(|a| !a.history.is_empty() && !a.stale));
        let chosen_ok = state.addr(chosen).is_some_and(AddrState::working);
        if swept_recently && all_known && chosen_ok && ips.contains(&chosen) {
            vec![chosen]
        } else {
            ips.to_vec()
        }
    }

    /// Records test results and re-evaluates the choice. `sweep` says that
    /// every address was tested.
    pub fn record_tests(&mut self, host: &str, results: &[(IpAddr, Option<u16>)], sweep: bool, now: Instant) {
        let at = unix_now();
        let state = self.entry(host, now);
        for (ip, delay) in results {
            state.addr_mut(*ip, now).record_test(*delay, at);
        }
        if sweep {
            state.last_sweep = Some(now);
        }
        let ipv6 = self.ipv6;
        self.entry(host, now).decide(now, ipv6);
    }

    /// Sets the order explicitly; empty forgets it.
    pub fn prefer(&mut self, host: &str, order: &[IpAddr], now: Instant) {
        let state = self.entry(host, now);
        if order.is_empty() {
            state.clear_choice();
            return;
        }
        for ip in order {
            state.addr_mut(*ip, now);
        }
        let mut deduped: Vec<IpAddr> = Vec::with_capacity(order.len());
        for ip in order {
            if !deduped.contains(ip) {
                deduped.push(*ip);
            }
        }
        state.order = deduped;
        state.order_at = Some(now);
        state.choice = ChoiceKind::Given;
        state.challenger = None;
    }

    /// The chosen order for `host` while it is fresh, only addresses DNS
    /// still vouches for.
    pub fn preference(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let state = self.hosts.get(host)?;
        let order: Vec<IpAddr> =
            state.fresh_order(now).iter().copied().filter(|ip| state.addr(*ip).is_some_and(|a| a.alive(now))).collect();
        (!order.is_empty()).then_some(order)
    }

    pub fn preferences(&self, now: Instant) -> Vec<(String, Vec<IpAddr>)> {
        let mut all: Vec<(String, Vec<IpAddr>)> =
            self.hosts.keys().filter_map(|host| Some((host.clone(), self.preference(host, now)?))).collect();
        all.sort();
        all
    }

    pub fn report(&self, host: &str, now: Instant) -> Option<HostReport> {
        self.hosts.get(host).map(|state| state.report(now))
    }

    /// The machine's network changed: every choice is dropped, what was
    /// measured stays but is marked stale, and the next test covers every
    /// address.
    pub fn network_changed(&mut self) {
        for state in self.hosts.values_mut() {
            state.clear_choice();
            state.last_sweep = None;
            for a in &mut state.addrs {
                a.stale = true;
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    // ------------------------------------------------------------ saving

    /// The book as saved in `addresses.json`: hosts that were tested or
    /// have a choice, most recently used first, bounded.
    pub fn save(&self, now: Instant) -> SavedBook {
        let wall = unix_now();
        let to_wall = |t: Instant| -> u64 {
            match t.checked_duration_since(now) {
                Some(ahead) => wall + ahead.as_secs(),
                None => wall.saturating_sub(now.saturating_duration_since(t).as_secs()),
            }
        };
        let mut hosts: Vec<(&String, &HostState)> = self
            .hosts
            .iter()
            .filter(|(_, s)| !s.fresh_order(now).is_empty() || s.addrs.iter().any(|a| !a.history.is_empty()))
            .collect();
        hosts.sort_by_key(|(_, s)| std::cmp::Reverse(s.touched));
        let hosts = hosts
            .into_iter()
            .take(MAX_HOSTS)
            .map(|(host, s)| {
                let fresh = !s.fresh_order(now).is_empty();
                let saved = SavedHost {
                    order: if fresh { s.order.clone() } else { Vec::new() },
                    order_at: if fresh { s.order_at.map(to_wall) } else { None },
                    choice: if fresh { Some(s.choice.as_str().to_string()) } else { None },
                    addresses: s
                        .addrs
                        .iter()
                        .map(|a| SavedAddress {
                            ip: a.ip,
                            valid_until: to_wall(a.valid_until),
                            latency: a.latency,
                            jitter: a.jitter,
                            test_ok: a.test_ok,
                            test_total: a.test_total,
                            connect_ok: a.connect_ok,
                            connect_total: a.connect_total,
                            connect_ms: a.connect_ms,
                            test_failures: a.test_failures,
                            connect_failures: a.connect_failures,
                            stale: a.stale,
                            history: a.history.iter().map(|s| (s.at, s.delay)).collect(),
                        })
                        .collect(),
                };
                (host.clone(), saved)
            })
            .collect();
        SavedBook { version: SAVED_VERSION, saved_at: wall, hosts }
    }

    /// Loads `addresses.json`, either format. Returns how many hosts were
    /// taken in. A restored choice keeps whatever is left of its half hour.
    pub fn restore(&mut self, bytes: &[u8], now: Instant) -> Result<usize, serde_json::Error> {
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        let wall = unix_now();
        let from_wall = |t: u64| -> Instant {
            if t >= wall {
                now + Duration::from_secs(t - wall)
            } else {
                now.checked_sub(Duration::from_secs(wall - t)).unwrap_or(now)
            }
        };
        let mut count = 0;
        if value.get("version").is_some() {
            let saved: SavedBook = serde_json::from_value(value)?;
            for (host, h) in saved.hosts.into_iter().take(MAX_HOSTS) {
                let state = self.entry(&host, now);
                for a in h.addresses.into_iter().take(MAX_ADDRESSES) {
                    let mut history: VecDeque<Sample> =
                        a.history.into_iter().map(|(at, delay)| Sample { at, delay }).collect();
                    while history.len() > HISTORY_LEN {
                        history.pop_front();
                    }
                    let finite = |x: f64| if x.is_finite() && x >= 0.0 { x } else { 0.0 };
                    let addr = state.addr_mut(a.ip, now);
                    *addr = AddrState {
                        ip: a.ip,
                        // An address that ran out while Ferry was not
                        // running counts as just run out: it is still
                        // tried while DNS fails, within the grace.
                        valid_until: from_wall(a.valid_until).max(now),
                        latency: a.latency.filter(|l| l.is_finite() && *l > 0.0),
                        jitter: finite(a.jitter),
                        test_ok: finite(a.test_ok),
                        test_total: finite(a.test_total),
                        connect_ok: finite(a.connect_ok),
                        connect_total: finite(a.connect_total),
                        connect_ms: a.connect_ms.filter(|l| l.is_finite() && *l >= 0.0),
                        test_failures: a.test_failures,
                        connect_failures: a.connect_failures,
                        stale: a.stale,
                        history,
                    };
                }
                let known: Vec<IpAddr> = state.addrs.iter().map(|a| a.ip).collect();
                let order: Vec<IpAddr> = h.order.into_iter().filter(|ip| known.contains(ip)).collect();
                if let (false, Some(at)) = (order.is_empty(), h.order_at) {
                    state.order = order;
                    state.order_at = Some(from_wall(at.min(wall)));
                    state.choice = h.choice.as_deref().map_or(ChoiceKind::Restored, ChoiceKind::parse);
                    if state.choice == ChoiceKind::None {
                        state.choice = ChoiceKind::Restored;
                    }
                }
                count += 1;
            }
        } else {
            // Before 2026-12-19: host -> addresses, best first. Trusted like
            // a fresh choice, as it was then.
            let old: BTreeMap<String, Vec<String>> = serde_json::from_value(value)?;
            for (host, ips) in old.into_iter().take(MAX_HOSTS) {
                let order: Vec<IpAddr> = ips.iter().filter_map(|ip| ip.parse().ok()).take(MAX_ADDRESSES).collect();
                if order.is_empty() {
                    continue;
                }
                self.prefer(&host, &order, now);
                if let Some(state) = self.hosts.get_mut(&host) {
                    state.choice = ChoiceKind::Restored;
                }
                count += 1;
            }
        }
        Ok(count)
    }
}

pub(crate) const SAVED_VERSION: u32 = 2;

/// `addresses.json`, version 2.
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedBook {
    pub version: u32,
    /// Unix seconds.
    pub saved_at: u64,
    pub hosts: BTreeMap<String, SavedHost>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedHost {
    /// The chosen order, best first; empty when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<IpAddr>,
    /// When the order was decided, unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<String>,
    #[serde(default)]
    pub addresses: Vec<SavedAddress>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedAddress {
    pub ip: IpAddr,
    /// Until when DNS vouched for it, unix seconds.
    #[serde(default)]
    pub valid_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<f64>,
    #[serde(default)]
    pub jitter: f64,
    #[serde(default)]
    pub test_ok: f64,
    #[serde(default)]
    pub test_total: f64,
    #[serde(default)]
    pub connect_ok: f64,
    #[serde(default)]
    pub connect_total: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<f64>,
    #[serde(default)]
    pub test_failures: u32,
    #[serde(default)]
    pub connect_failures: u32,
    #[serde(default)]
    pub stale: bool,
    /// `[unix seconds, delay ms]`, oldest first; delay 0 is a failed test.
    #[serde(default)]
    pub history: Vec<(u64, u16)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Feeds `delays` to a fresh address and returns its score.
    fn scored(delays: &[Option<u16>]) -> Score {
        let mut a = AddrState::new(ip("192.0.2.1"), Instant::now() + DEFAULT_ADDRESS_TTL);
        for d in delays {
            a.record_test(*d, 0);
        }
        a.score()
    }

    #[test]
    fn scores_weigh_delay_loss_and_jitter() {
        // Steady 100 ms beats 80 ms that fails every third test.
        let steady = scored(&[Some(100); 6]);
        let lossy = scored(&[Some(80), Some(80), None, Some(80), Some(80), None]);
        assert!(steady.value.unwrap() < lossy.value.unwrap(), "{steady:?} vs {lossy:?}");
        assert!(lossy.success.unwrap() < 0.8 && steady.success.unwrap() > 0.95);

        // Same mean, one jumpy: the steady one wins.
        let jumpy = scored(&[Some(40), Some(160), Some(40), Some(160), Some(40), Some(160)]);
        let calm = scored(&[Some(100); 6]);
        assert!(jumpy.jitter > 30.0 && calm.jitter == 0.0);
        assert!(calm.value.unwrap() < jumpy.value.unwrap());

        // Recent results count more than old ones: an address that used to
        // fail and now works scores better than one that did the opposite.
        let recovered = scored(&[None, None, Some(100), Some(100), Some(100), Some(100)]);
        let failing = scored(&[Some(100), Some(100), Some(100), Some(100), None, None]);
        assert!(recovered.success.unwrap() > failing.success.unwrap());

        // The smoothed delay follows a lasting change but not one outlier.
        let spike = scored(&[Some(100), Some(100), Some(100), Some(400), Some(100)]);
        assert!(spike.latency.unwrap() < 200.0, "{spike:?}");
        let moved = scored(&[Some(100), Some(300), Some(300), Some(300), Some(300), Some(300)]);
        assert!(moved.latency.unwrap() > 250.0, "{moved:?}");

        // Never tested: no value at all, and a failure alone gives none either.
        assert_eq!(scored(&[]).value, None);
        assert_eq!(scored(&[None]).value, None);
    }

    fn book_with(host: &str, ips: &[IpAddr], now: Instant) -> Book {
        let mut book = Book::default();
        let state = book.entry(host, now);
        state.observe(ips, Duration::from_secs(600), now);
        book
    }

    fn round(book: &mut Book, results: &[(IpAddr, Option<u16>)], now: Instant) -> (IpAddr, ChoiceKind) {
        book.record_tests("h", results, true, now);
        let report = book.report("h", now).unwrap();
        (report.chosen.unwrap(), report.choice)
    }

    #[test]
    fn switches_only_for_a_clear_and_lasting_gain() {
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let now = Instant::now();
        let mut book = book_with("h", &[a, b], now);
        assert_eq!(round(&mut book, &[(a, Some(100)), (b, Some(101))], now), (a, ChoiceKind::Best));

        // b a little better, again and again: within the margin, no switch.
        for _ in 0..6 {
            assert_eq!(round(&mut book, &[(a, Some(100)), (b, Some(90))], now).0, a);
        }
        let report = book.report("h", now).unwrap();
        assert_eq!(report.choice, ChoiceKind::Kept);
        assert_eq!(report.addresses[1].ip, b);
        assert!(report.addresses[1].score.value < report.addresses[0].score.value, "b does score better");

        // b clearly better once: watched, not taken.
        let (chosen, kind) = round(&mut book, &[(a, Some(100)), (b, Some(10))], now);
        let report = book.report("h", now).unwrap();
        assert_eq!((chosen, kind, report.challenger), (a, ChoiceKind::Holding, Some((b, 1))));
        // ... and it was a one-off: the watch ends.
        round(&mut book, &[(a, Some(100)), (b, Some(150))], now);
        assert_eq!(book.report("h", now).unwrap().challenger, None);

        // b clearly better from now on: taken once the smoothed figures show
        // it for SWITCH_ROUNDS evaluations in a row, not at the first one.
        let mut rounds = 0;
        let mut kinds = Vec::new();
        while book.report("h", now).unwrap().chosen == Some(a) {
            rounds += 1;
            assert!(rounds <= 6, "never switched: {kinds:?}");
            kinds.push(round(&mut book, &[(a, Some(100)), (b, Some(10))], now).1);
        }
        assert!(rounds >= SWITCH_ROUNDS as usize, "{kinds:?}");
        assert_eq!(kinds[kinds.len() - 2], ChoiceKind::Holding, "{kinds:?}");
        assert_eq!(*kinds.last().unwrap(), ChoiceKind::Switched);
        let report = book.report("h", now).unwrap();
        assert_eq!((report.chosen, report.previous), (Some(b), Some(a)));
        assert_eq!(book.preference("h", now).unwrap(), [b, a]);
        // And it stays explained as a switch while b remains the best.
        assert_eq!(round(&mut book, &[(a, Some(100)), (b, Some(10))], now).1, ChoiceKind::Switched);
    }

    #[test]
    fn a_failing_choice_is_left_at_once() {
        let (a, b, c) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("2001:db8::3"));
        let now = Instant::now();
        let mut book = book_with("h", &[a, b, c], now);
        round(&mut book, &[(a, Some(50)), (b, Some(200)), (c, None)], now);
        assert_eq!(book.preference("h", now).unwrap(), [a, b, c], "the failing one last");
        let (chosen, kind) = round(&mut book, &[(a, None), (b, Some(200)), (c, None)], now);
        assert_eq!((chosen, kind), (b, ChoiceKind::FailedOver));
        // Nothing works: the choice stays, nothing flaps.
        let (chosen, _) = round(&mut book, &[(a, None), (b, None), (c, None)], now);
        assert_eq!(chosen, b);
    }

    #[test]
    fn a_connection_failure_moves_to_the_address_that_answered() {
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        let mut book = Book::default();
        let ms = Duration::from_millis(5);
        // Not tracked, one address: nothing remembered.
        book.connected("one", &[(a, true, ms)], Some(a), &[a], ttl, now);
        book.observe("one", &[a], ttl, now);
        assert_eq!(book.len(), 0);
        // Several addresses: followed from the first answer, with its TTL.
        book.observe("two", &[a, b], ttl, now);
        let report = book.report("two", now).unwrap();
        assert_eq!((report.chosen, report.addresses[0].valid_for), (None, Some(ttl)));
        assert_eq!(book.preference("two", now), None);
        // First connection: the first to answer becomes the choice.
        book.connected("h", &[(b, true, ms)], Some(b), &[a, b], ttl, now);
        let report = book.report("h", now).unwrap();
        assert_eq!((report.chosen, report.choice), (Some(b), ChoiceKind::FirstToAnswer));
        // b slow this once, a answered first: no switch.
        book.connected("h", &[(a, true, ms)], Some(a), &[a, b], ttl, now);
        assert_eq!(book.preference("h", now).unwrap()[0], b);
        // b refused: a takes over at once.
        book.connected("h", &[(b, false, ms), (a, true, ms)], Some(a), &[a, b], ttl, now);
        let report = book.report("h", now).unwrap();
        assert_eq!((report.chosen, report.choice, report.previous), (Some(a), ChoiceKind::FailedOver, Some(b)));
        assert_eq!(report.addresses[1].connect_failures, 1);
    }

    #[test]
    fn addresses_live_by_their_ttl() {
        let (a, b, c) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"));
        let t0 = Instant::now();
        let mut book = Book::default();
        book.prefer("h", &[b, a], t0);
        book.observe("h", &[a, b], Duration::from_secs(60), t0);
        assert_eq!(book.candidates("h", &[a, b], t0), [b, a]);

        // b is no longer in the answer but its TTL has not run out.
        let t1 = t0 + Duration::from_secs(30);
        book.observe("h", &[a, c], Duration::from_secs(60), t1);
        assert_eq!(book.candidates("h", &[a, c], t1), [b, a, c]);

        // Its TTL ran out and the answer still leaves it out: gone.
        let t2 = t0 + Duration::from_secs(61);
        book.observe("h", &[a, c], Duration::from_secs(60), t2);
        assert_eq!(book.candidates("h", &[a, c], t2), [a, c]);
        assert!(book.report("h", t2).unwrap().addresses.iter().all(|r| r.ip != b));
        assert_eq!(book.preference("h", t2).unwrap(), [a], "the choice loses it too");

        // DNS down: what DNS vouched for until recently is still tried ...
        let t3 = t2 + Duration::from_secs(120);
        assert_eq!(book.fallback("h", t3), [a, c]);
        // ... but not forever.
        assert!(book.fallback("h", t3 + DNS_DOWN_GRACE).is_empty());
    }

    #[test]
    fn a_network_change_clears_choices_and_marks_history_stale() {
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let now = Instant::now();
        let mut book = book_with("h", &[a, b], now);
        round(&mut book, &[(a, Some(300)), (b, Some(100))], now);
        assert_eq!(book.tests_due("h", &[a, b], now), [b], "swept just now: only the one in use");

        book.network_changed();
        assert!(book.fallback("h", now).is_empty());
        assert_eq!(book.candidates("h", &[a], now), [a]);
        assert_eq!(book.preference("h", now), None);
        let report = book.report("h", now).unwrap();
        assert_eq!(report.choice, ChoiceKind::None);
        assert!(report.addresses.iter().all(|a| a.stale && a.history.len() == 1), "history kept");
        assert_eq!(book.tests_due("h", &[a, b], now), [a, b], "everything is tested again");

        // The first result on the new network replaces the old delay.
        let (chosen, _) = round(&mut book, &[(a, Some(40)), (b, Some(90))], now);
        assert_eq!(chosen, a);
        let report = book.report("h", now).unwrap();
        assert_eq!(report.addresses[0].score.latency, Some(40.0));
        assert!(!report.addresses[0].stale);
    }

    #[test]
    fn routine_tests_cover_everything_only_now_and_then() {
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let t0 = Instant::now();
        let mut book = Book::default();
        assert_eq!(book.tests_due("h", &[a, b], t0), [a, b], "unknown host");
        book.record_tests("h", &[(a, Some(50)), (b, Some(80))], true, t0);
        assert_eq!(book.tests_due("h", &[a, b], t0), [a]);
        // A new address in the answer is tested at once.
        let c = ip("192.0.2.3");
        assert_eq!(book.tests_due("h", &[a, b, c], t0), [a, b, c]);
        // The one in use failed: the other takes over at once; the failed
        // one is looked at again with the next sweep.
        book.record_tests("h", &[(a, None)], false, t0);
        assert_eq!(book.report("h", t0).unwrap().chosen, Some(b));
        assert_eq!(book.tests_due("h", &[a, b], t0), [b]);
        assert_eq!(book.tests_due("h", &[a, b], t0 + FULL_SWEEP_EVERY), [a, b]);
        book.record_tests("h", &[(a, Some(50)), (b, Some(80))], true, t0);
        // And after a while anyway.
        assert_eq!(book.tests_due("h", &[a, b], t0 + FULL_SWEEP_EVERY), [a, b]);
    }

    #[test]
    fn ipv6_off_drops_ipv6_choices_and_keeps_them_out() {
        let (v4, v6) = (ip("192.0.2.1"), ip("2001:db8::1"));
        let now = Instant::now();
        let mut book = book_with("h", &[v6, v4], now);
        round(&mut book, &[(v6, Some(10)), (v4, Some(100))], now);
        assert_eq!(book.preference("h", now).unwrap(), [v6, v4]);
        book.set_ipv6(false);
        let report = book.report("h", now).unwrap();
        assert_eq!((report.chosen, report.choice), (None, ChoiceKind::None), "not a failover from v6");
        book.record_tests("h", &[(v4, Some(100))], true, now);
        let report = book.report("h", now).unwrap();
        assert_eq!((report.chosen, report.choice), (Some(v4), ChoiceKind::Best));
        assert_eq!(book.preference("h", now).unwrap(), [v4], "v6 is not even a fallback");
        book.set_ipv6(true);
        book.record_tests("h", &[(v6, Some(10)), (v4, Some(100))], true, now);
        assert_eq!(book.preference("h", now).unwrap()[0], v4, "back on: v6 competes again, with hysteresis");
    }

    #[test]
    fn families_take_turns() {
        let v = |s: &[&str]| s.iter().map(|x| ip(x)).collect::<Vec<_>>();
        assert_eq!(
            interleave(&v(&["192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1", "2001:db8::2"])),
            v(&["192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::2", "192.0.2.3"])
        );
        assert_eq!(interleave(&v(&["2001:db8::1", "192.0.2.1"])), v(&["2001:db8::1", "192.0.2.1"]));
        assert!(interleave(&[]).is_empty());
    }

    #[test]
    fn saves_and_restores_both_formats() {
        let (a, b) = (ip("192.0.2.1"), ip("2001:db8::2"));
        let now = Instant::now();
        let mut book = book_with("h", &[a, b], now);
        round(&mut book, &[(a, Some(80)), (b, None)], now);
        round(&mut book, &[(a, Some(90)), (b, Some(300))], now);
        let saved = serde_json::to_vec(&book.save(now)).unwrap();

        let mut again = Book::default();
        assert_eq!(again.restore(&saved, now).unwrap(), 1);
        let (before, after) = (book.report("h", now).unwrap(), again.report("h", now).unwrap());
        assert_eq!(after.chosen, Some(a));
        assert_eq!(after.choice, before.choice);
        for (x, y) in before.addresses.iter().zip(&after.addresses) {
            assert_eq!((x.ip, &x.history, x.test_failures), (y.ip, &y.history, y.test_failures));
            let close = |p: Option<f64>, q: Option<f64>| match (p, q) {
                (Some(p), Some(q)) => (p - q).abs() < 1e-9,
                (None, None) => true,
                _ => false,
            };
            assert!(close(x.score.value, y.score.value), "{x:?} {y:?}");
        }

        // The format before version 2.
        let old = br#"{"node.example": ["2001:db8::2", "192.0.2.1", "junk"]}"#;
        let mut migrated = Book::default();
        assert_eq!(migrated.restore(old, now).unwrap(), 1);
        let report = migrated.report("node.example", now).unwrap();
        assert_eq!((report.chosen, report.choice), (Some(b), ChoiceKind::Restored));
        assert_eq!(migrated.preference("node.example", now).unwrap(), [b, a]);

        // A choice saved long ago is not trusted; the measurements are kept.
        let mut stale: serde_json::Value = serde_json::from_slice(&saved).unwrap();
        stale["hosts"]["h"]["orderAt"] = serde_json::json!(1);
        let mut late = Book::default();
        late.restore(&serde_json::to_vec(&stale).unwrap(), now).unwrap();
        assert_eq!(late.preference("h", now), None);
        assert_eq!(late.report("h", now).unwrap().addresses.len(), 2);

        assert!(Book::default().restore(b"not json", now).is_err());
    }

    #[test]
    fn the_book_stays_bounded() {
        let now = Instant::now();
        let mut book = Book::default();
        for i in 0..(MAX_HOSTS + 40) {
            let host = format!("h{i}");
            book.record_tests(&host, &[(ip("192.0.2.1"), Some(10))], true, now + Duration::from_millis(i as u64));
        }
        assert_eq!(book.len(), MAX_HOSTS);
        assert!(book.report("h0", now).is_none(), "the least recently used went first");
        let state = book.entry("many", now);
        for i in 0..40u8 {
            state.addr_mut(IpAddr::from([192, 0, 2, i]), now);
        }
        assert!(state.addrs.len() <= MAX_ADDRESSES);
        let report = book.report(&format!("h{}", MAX_HOSTS + 39), now).unwrap();
        assert!(report.addresses[0].history.len() <= HISTORY_LEN);
    }
}
