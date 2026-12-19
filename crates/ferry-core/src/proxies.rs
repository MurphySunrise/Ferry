//! Nodes, proxy groups and latency tests.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use std::net::IpAddr;

use ferry_common::net::{ChoiceKind, HostReport};
use ferry_common::{with_pinned_ip, Dialer, Outbound, Target};
use parking_lot::Mutex;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const DEFAULT_TEST_URL: &str = "http://www.gstatic.com/generate_204";
const HISTORY: usize = 10;

#[derive(Clone, Copy, Debug)]
pub struct DelayRecord {
    pub time: OffsetDateTime,
    /// Milliseconds; 0 means the test failed.
    pub delay: u16,
}

/// The server of a proxy node that is addressed by host name, together with
/// the dialer the node connects through. A name can stand for several
/// addresses; testing the node tests each of them.
pub struct Endpoint {
    pub server: String,
    pub dialer: Dialer,
}

/// At most this many addresses of one server are tested.
const MAX_ADDRESSES: usize = 8;
/// Test connections in flight at once, across every node and group: a group
/// test of a hundred nodes with several addresses each must not open
/// hundreds of connections in one go.
const TEST_SLOTS: usize = 24;
/// Addresses of one node tested at once.
const ADDRESS_TESTS_PER_NODE: usize = 4;

fn test_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(TEST_SLOTS))
}

/// A test that waited too long for a free slot: not run, so not a result.
fn not_run() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "测速排队太久，这次没有测")
}

pub struct Node {
    pub name: String,
    pub outbound: Arc<dyn Outbound>,
    history: Mutex<VecDeque<DelayRecord>>,
    endpoint: Option<Endpoint>,
}

async fn bounded(timeout: Duration, test: impl std::future::Future<Output = io::Result<u16>>) -> io::Result<u16> {
    match tokio::time::timeout(timeout, test).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "测速超时")),
    }
}

/// Runs one test connection once a slot is free. The time spent waiting
/// for the slot does not count against `timeout`; a slot that does not come
/// within a few timeouts gives [`not_run`].
async fn limited(timeout: Duration, test: impl std::future::Future<Output = io::Result<u16>>) -> io::Result<u16> {
    let permit = match tokio::time::timeout(timeout * 3, test_slots().acquire()).await {
        Ok(Ok(permit)) => permit,
        _ => return Err(not_run()),
    };
    let result = bounded(timeout, test).await;
    drop(permit);
    result
}

impl Node {
    pub fn new(outbound: Arc<dyn Outbound>) -> Arc<Node> {
        Self::build(outbound, None)
    }

    /// A proxy node whose server is the host name `server`.
    pub fn with_endpoint(outbound: Arc<dyn Outbound>, server: &str, dialer: Dialer) -> Arc<Node> {
        Self::build(outbound, Some(Endpoint { server: server.to_ascii_lowercase(), dialer }))
    }

    fn build(outbound: Arc<dyn Outbound>, endpoint: Option<Endpoint>) -> Arc<Node> {
        Arc::new(Node { name: outbound.name().to_string(), outbound, history: Mutex::new(VecDeque::new()), endpoint })
    }

    pub fn server(&self) -> Option<&str> {
        self.endpoint.as_ref().map(|e| e.server.as_str())
    }

    /// What the dialer knows about the addresses of this node's server: the
    /// one in use and why, and each address's measurements. `None` for a
    /// server given as an IP address, or one nothing is known about yet.
    pub fn address_report(&self) -> Option<HostReport> {
        let endpoint = self.endpoint.as_ref()?;
        endpoint.dialer.address_report(&endpoint.server)
    }

    /// The server address new connections currently go to first, if one has
    /// been singled out by a test or by the first connection.
    pub fn chosen_address(&self) -> Option<IpAddr> {
        let endpoint = self.endpoint.as_ref()?;
        endpoint.dialer.preference(&endpoint.server)?.first().copied()
    }

    /// The server's addresses when there is more than one to choose from.
    async fn candidate_addresses(&self) -> Option<Vec<IpAddr>> {
        let endpoint = self.endpoint.as_ref()?;
        let lookup = endpoint.dialer.lookup(&endpoint.server);
        let ips = tokio::time::timeout(Duration::from_secs(3), lookup).await.ok()?.ok()?;
        (ips.len() > 1).then(|| ips.into_iter().take(MAX_ADDRESSES).collect())
    }

    /// Runs the URL test through each of `ips`, a few at a time.
    async fn test_addresses(
        &self,
        ips: &[IpAddr],
        url: &str,
        timeout: Duration,
        expected: Option<&crate::rules::PortSet>,
    ) -> Vec<(IpAddr, io::Result<u16>)> {
        use futures_util::stream::{self, StreamExt};
        let outbound = self.outbound.as_ref();
        stream::iter(ips.iter().copied())
            .map(|ip| async move {
                (ip, limited(timeout, with_pinned_ip(ip, url_test_expecting(outbound, url, expected))).await)
            })
            .buffer_unordered(ADDRESS_TESTS_PER_NODE)
            .collect()
            .await
    }

    /// Tests the server's addresses and hands the results to the dialer,
    /// which picks the address new connections use (see
    /// `ferry_common::net::quality`). A routine test covers every address
    /// only now and then; in between, only the one in use, and the others
    /// at once if it fails. The node's delay is that of the address in use.
    async fn test_each_address(
        &self,
        ips: Vec<IpAddr>,
        url: &str,
        timeout: Duration,
        expected: Option<&crate::rules::PortSet>,
    ) -> io::Result<u16> {
        let endpoint = self.endpoint.as_ref().expect("candidates imply an endpoint");
        let (dialer, host) = (&endpoint.dialer, endpoint.server.as_str());
        let due = dialer.tests_due(host, &ips);
        let mut results = self.test_addresses(&due, url, timeout, expected).await;
        let mut sweep = due.len() == ips.len();
        if !sweep && !results.iter().any(|(_, r)| r.is_ok()) {
            // The address in use failed: look at the others now, not at the
            // next round.
            let rest: Vec<IpAddr> = ips.iter().copied().filter(|ip| !due.contains(ip)).collect();
            results.extend(self.test_addresses(&rest, url, timeout, expected).await);
            sweep = true;
        }

        let samples: Vec<(IpAddr, Option<u16>)> = results
            .iter()
            .filter(|(_, r)| !matches!(r, Err(e) if e.kind() == io::ErrorKind::WouldBlock))
            .map(|(ip, r)| (*ip, r.as_ref().ok().copied()))
            .collect();
        if !samples.is_empty() {
            dialer.record_tests(host, &samples, sweep);
        }
        let delay_of = |ip: IpAddr| samples.iter().find(|(known, _)| *known == ip).and_then(|(_, d)| *d);
        if let Some(delay) = dialer.preference(host).and_then(|order| order.first().copied()).and_then(delay_of) {
            return Ok(delay);
        }
        if let Some(delay) = samples.iter().filter_map(|(_, d)| *d).min() {
            return Ok(delay);
        }
        if samples.is_empty() {
            return Err(not_run());
        }
        // Report a real error rather than a timeout when there is one.
        let mut errors = results.into_iter().filter_map(|(_, r)| r.err()).filter(|e| e.kind() != io::ErrorKind::WouldBlock);
        let first = errors.next();
        Err(errors
            .chain(first)
            .find(|e| e.kind() != io::ErrorKind::TimedOut)
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "测速超时")))
    }

    pub fn history(&self) -> Vec<DelayRecord> {
        self.history.lock().iter().copied().collect()
    }

    /// Takes over the test results of the node of the same name in the
    /// configuration this one replaces, when it is the same server: a
    /// reload (a provider update, say) must not make every automatic group
    /// start over as if nothing had been tested. (What is known about the
    /// server's addresses lives in the dialer, which outlives reloads.)
    pub fn inherit(&self, old: &Node) {
        if self.outbound.kind() != old.outbound.kind() || self.server() != old.server() {
            return;
        }
        *self.history.lock() = old.history.lock().clone();
    }

    /// The latest result if it is younger than `max_age`.
    pub fn recent(&self, max_age: Duration) -> Option<u16> {
        let last = *self.history.lock().back()?;
        (OffsetDateTime::now_utc() - last.time < max_age).then_some(last.delay)
    }

    /// Latest delay in ms: `None` if never tested, `Some(0)` if the last test failed.
    pub fn last_delay(&self) -> Option<u16> {
        self.history.lock().back().map(|r| r.delay)
    }

    pub(crate) fn record(&self, delay: u16) {
        let mut h = self.history.lock();
        if h.len() >= HISTORY {
            h.pop_front();
        }
        h.push_back(DelayRecord { time: OffsetDateTime::now_utc(), delay });
    }

    /// Measures one HTTP round trip through this node and stores the result.
    /// When the node's server name has several addresses, they are tested
    /// separately (see `test_each_address`).
    pub async fn test(&self, url: &str, timeout: Duration) -> io::Result<u16> {
        self.test_expecting(url, timeout, None).await
    }

    /// [`test`] that also requires the answer's status code to be in
    /// `expected` (a provider's `expected-status`).
    ///
    /// [`test`]: Node::test
    pub async fn test_expecting(
        &self,
        url: &str,
        timeout: Duration,
        expected: Option<&crate::rules::PortSet>,
    ) -> io::Result<u16> {
        let result = match self.candidate_addresses().await {
            Some(ips) => self.test_each_address(ips, url, timeout, expected).await,
            None => limited(timeout, url_test_expecting(self.outbound.as_ref(), url, expected)).await,
        };
        // A test that never ran says nothing about the node.
        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
            self.record(*result.as_ref().unwrap_or(&0));
        }
        result
    }
}

/// Why the address in use is the one it is, for the user.
pub fn describe_choice(report: &HostReport) -> String {
    let parts = |ip: IpAddr| -> String {
        let Some(a) = report.addresses.iter().find(|a| a.ip == ip) else { return String::new() };
        let mut out = Vec::new();
        if let Some(latency) = a.score.latency {
            out.push(format!("平均 {latency:.0} ms"));
            out.push(format!("抖动 {:.0} ms", a.score.jitter));
        }
        if let Some(success) = a.score.success {
            out.push(format!("成功率 {:.0}%", success * 100.0));
        }
        if out.is_empty() {
            String::new()
        } else {
            format!("（{}）", out.join("，"))
        }
    };
    let stale = report.addresses.iter().any(|a| a.stale);
    let Some(chosen) = report.chosen else {
        return if stale {
            "网络变化后清空了选择，暂按 DNS 返回的顺序尝试，等下次测速重新评估".to_string()
        } else {
            "还没有测速或连接，按 DNS 返回的顺序尝试".to_string()
        };
    };
    let ratio = ((1.0 - ferry_common::net::quality::SWITCH_RATIO) * 100.0).round();
    let gain = ferry_common::net::quality::SWITCH_MIN_GAIN_MS;
    let rounds = ferry_common::net::quality::SWITCH_ROUNDS;
    let best_other =
        report.addresses.iter().filter(|a| a.ip != chosen && a.working).find(|a| a.score.value.is_some()).map(|a| a.ip);
    match report.choice {
        ChoiceKind::None => "还没有测速或连接，按 DNS 返回的顺序尝试".to_string(),
        ChoiceKind::Best => format!("综合评分最好{}", parts(chosen)),
        ChoiceKind::Kept => match best_other {
            Some(other) => format!(
                "{other} 评分略好，但没有好出 {ratio}% 且 {gain:.0} ms 以上，不切换；当前{}",
                parts(chosen)
            ),
            None => format!("综合评分最好{}", parts(chosen)),
        },
        ChoiceKind::Holding => match report.challenger {
            Some((other, n)) => format!(
                "{other} 已连续 {n} 次测速明显更好，再保持 {} 次才切换；当前{}",
                rounds.saturating_sub(n),
                parts(chosen)
            ),
            None => format!("综合评分最好{}", parts(chosen)),
        },
        ChoiceKind::Switched => match report.previous {
            Some(prev) => format!("连续 {rounds} 次测速明显好于 {prev}，已切换过来{}", parts(chosen)),
            None => format!("综合评分最好{}", parts(chosen)),
        },
        ChoiceKind::FailedOver => match report.previous {
            Some(prev) => format!("{prev} 测速或连接失败，已改用这个能用的地址{}", parts(chosen)),
            None => format!("之前的地址失败，已改用这个能用的地址{}", parts(chosen)),
        },
        ChoiceKind::FirstToAnswer => "还没有测速；这是连接时最先连通的地址".to_string(),
        ChoiceKind::Given => format!("按测速结果指定{}", parts(chosen)),
        ChoiceKind::Restored => "上次运行时选定的地址，还没有重新测速".to_string(),
    }
}

/// The Ferry extension fields of a node's JSON about its server's
/// addresses: `address` (in use), `addressChoice`, `addressReason`, and
/// `addresses` (each with its measurements and test history, the one in
/// use first).
pub fn address_fields(node: &Node) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::json;
    let mut out = serde_json::Map::new();
    let report = node.address_report().unwrap_or(HostReport {
        chosen: None,
        choice: ChoiceKind::None,
        previous: None,
        challenger: None,
        addresses: Vec::new(),
    });
    let time = |at: u64| -> serde_json::Value {
        OffsetDateTime::from_unix_timestamp(at as i64)
            .ok()
            .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
            .map_or(serde_json::Value::Null, serde_json::Value::String)
    };
    let round1 = |x: f64| (x * 10.0).round() / 10.0;
    let addresses: Vec<serde_json::Value> = report
        .addresses
        .iter()
        .map(|a| {
            json!({
                "ip": a.ip.to_string(),
                "family": if a.ip.is_ipv4() { 4 } else { 6 },
                "inUse": Some(a.ip) == report.chosen,
                // Latest test: ms, 0 = failed, null = never tested.
                "delay": a.history.last().map(|s| s.delay),
                "lastTest": a.history.last().map_or(serde_json::Value::Null, |s| time(s.at)),
                "avgDelay": a.score.latency.map(round1),
                "jitter": a.score.latency.map(|_| round1(a.score.jitter)),
                "successRate": a.score.success.map(|s| (s * 1000.0).round() / 1000.0),
                "score": a.score.value.map(round1),
                "working": a.working,
                "testFailures": a.test_failures,
                "connectFailures": a.connect_failures,
                "connectMs": a.connect_ms.map(round1),
                "stale": a.stale,
                "ttl": a.valid_for.map(|d| d.as_secs()),
                "history": a.history.iter().map(|s| json!({ "time": time(s.at), "delay": s.delay })).collect::<Vec<_>>(),
            })
        })
        .collect();
    out.insert("address".into(), json!(report.chosen.map(|ip| ip.to_string())));
    out.insert("addressChoice".into(), json!(report.choice.as_str()));
    out.insert("addressReason".into(), json!(describe_choice(&report)));
    out.insert("addresses".into(), serde_json::Value::Array(addresses));
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    Selector,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupKind {
    pub fn parse(s: &str) -> Option<GroupKind> {
        Some(match s.to_ascii_lowercase().as_str() {
            "select" | "selector" => GroupKind::Selector,
            "url-test" | "urltest" => GroupKind::UrlTest,
            "fallback" => GroupKind::Fallback,
            "load-balance" | "loadbalance" => GroupKind::LoadBalance,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            GroupKind::Selector => "Selector",
            GroupKind::UrlTest => "URLTest",
            GroupKind::Fallback => "Fallback",
            GroupKind::LoadBalance => "LoadBalance",
        }
    }

    pub fn is_automatic(&self) -> bool {
        !matches!(self, GroupKind::Selector)
    }
}

/// What a group does when it has nothing usable to send a connection through:
/// no member at all, or (for the automatic kinds) every member known dead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OnFailure {
    /// Refuse the connection. The default: nothing leaves unproxied unless
    /// the user said it may.
    Reject = 0,
    /// The user's explicit permission to connect directly instead.
    Direct = 1,
}

impl OnFailure {
    pub fn parse(s: &str) -> Option<OnFailure> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "reject" => OnFailure::Reject,
            "direct" => OnFailure::Direct,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            OnFailure::Reject => "reject",
            OnFailure::Direct => "direct",
        }
    }
}

/// Who chose a group's failure policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PolicySource {
    Default = 0,
    /// The profile's `on-failure` key.
    Profile = 1,
    /// The user's own setting, which wins over the profile.
    User = 2,
}

impl PolicySource {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicySource::Default => "default",
            PolicySource::Profile => "profile",
            PolicySource::User => "user",
        }
    }
}

pub struct Group {
    pub name: String,
    pub kind: GroupKind,
    /// The members that can be routed through.
    pub members: Vec<String>,
    /// Members the profile lists that cannot be used (unsupported protocol,
    /// a name that does not exist, a reference back to this group), each
    /// with the reason. They are shown, never routed through.
    pub unavailable: Vec<(String, String)>,
    pub url: String,
    pub interval: u64,
    pub tolerance: u16,
    selected: Mutex<String>,
    round_robin: AtomicUsize,
    on_failure: AtomicU8,
    policy_source: AtomicU8,
}

impl Group {
    pub fn new(name: &str, kind: GroupKind, members: Vec<String>) -> Group {
        let first = members.first().cloned().unwrap_or_default();
        Group {
            name: name.to_string(),
            kind,
            members,
            unavailable: Vec::new(),
            url: DEFAULT_TEST_URL.to_string(),
            interval: 300,
            tolerance: 50,
            selected: Mutex::new(first),
            round_robin: AtomicUsize::new(0),
            on_failure: AtomicU8::new(OnFailure::Reject as u8),
            policy_source: AtomicU8::new(PolicySource::Default as u8),
        }
    }

    /// The member shown as current.
    pub fn now(&self) -> String {
        self.selected.lock().clone()
    }

    /// Sets the current member. Fails if `member` is not in the group.
    pub fn select(&self, member: &str) -> bool {
        if !self.members.iter().any(|m| m == member) {
            return false;
        }
        *self.selected.lock() = member.to_string();
        true
    }

    /// Puts an automatic group back on the member it was on before a
    /// reload, if that is still a member.
    pub fn restore_now(&self, member: &str) -> bool {
        if !self.members.iter().any(|m| m == member) {
            return false;
        }
        *self.selected.lock() = member.to_string();
        true
    }

    /// Leaves a selector on a member that cannot be used, so that it refuses
    /// until the user picks another. For the loader, when the member the
    /// profile lists first is unusable and the only thing left to slide to
    /// would be DIRECT: going direct has to be somebody's choice.
    pub fn hold_on_unusable(&self, member: &str) {
        *self.selected.lock() = member.to_string();
    }

    pub fn on_failure(&self) -> OnFailure {
        match self.on_failure.load(Ordering::Relaxed) {
            1 => OnFailure::Direct,
            _ => OnFailure::Reject,
        }
    }

    pub fn policy_source(&self) -> PolicySource {
        match self.policy_source.load(Ordering::Relaxed) {
            1 => PolicySource::Profile,
            2 => PolicySource::User,
            _ => PolicySource::Default,
        }
    }

    /// Takes effect for the next connection; no reload needed.
    pub fn set_on_failure(&self, policy: OnFailure, source: PolicySource) {
        self.on_failure.store(policy as u8, Ordering::Relaxed);
        self.policy_source.store(source as u8, Ordering::Relaxed);
    }
}

/// Why a policy name leads nowhere right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// Nothing by that name exists.
    Missing,
    /// The profile declares it, but it could not be built.
    Unavailable,
    /// A group with no member that can be routed through.
    Empty,
    /// An automatic group whose usable members all failed their last test.
    AllDead,
    /// A group whose current member leads nowhere.
    Member,
    /// Groups nested too deep (a reference cycle the loader did not remove).
    Loop,
}

impl FailureKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureKind::Missing => "missing",
            FailureKind::Unavailable => "unavailable",
            FailureKind::Empty => "empty",
            FailureKind::AllDead => "all-dead",
            FailureKind::Member => "member-failed",
            FailureKind::Loop => "loop",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub kind: FailureKind,
    /// The policy at which it went wrong.
    pub at: String,
    /// For the user: what is wrong, in one phrase.
    pub reason: String,
}

/// Where a policy name leads.
pub struct Resolved {
    pub node: Arc<Node>,
    /// As Clash reports it: the node first, then each enclosing group outward.
    pub chain: Vec<String>,
    /// Set when the node is DIRECT only because a group's failure policy
    /// allows it: what failed.
    pub fallback: Option<Failure>,
}

/// What a group does with a connection right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupStatus {
    /// `ok`, or the [`FailureKind`] name.
    pub state: &'static str,
    pub reason: Option<String>,
    /// The node the connection leaves through, or `REJECT` when it is refused.
    pub exit: String,
    /// The exit is DIRECT by a failure policy, not by selection.
    pub by_policy: bool,
    /// The member in use.
    pub now: String,
}

/// Groups may nest; this bounds how deep a lookup follows them.
const MAX_DEPTH: usize = 16;

/// Every outbound of the active profile, by name.
#[derive(Default)]
pub struct Registry {
    nodes: HashMap<String, Arc<Node>>,
    groups: HashMap<String, Arc<Group>>,
    /// Nodes and groups the profile declares that could not be built, with
    /// the reason. A name in here is known but never routed through: what
    /// points at it is refused.
    unavailable: HashMap<String, String>,
    /// Node names in profile order (built-ins first).
    pub node_order: Vec<String>,
    /// Names of the unusable nodes and groups, in profile order.
    pub unavailable_order: Vec<String>,
    /// Group names in profile order, without GLOBAL.
    pub group_order: Vec<String>,
    /// The profile's proxy providers, in the order they were loaded.
    pub providers: Vec<Arc<crate::providers::ProviderEntry>>,
    /// Names that refuse with a reason without being a node or a group (the
    /// stand-in for a rule whose data is not loaded yet).
    refusals: HashMap<String, String>,
}

pub const GLOBAL: &str = "GLOBAL";

impl Registry {
    pub fn add_node(&mut self, outbound: Arc<dyn Outbound>) -> bool {
        let name = outbound.name().to_string();
        if self.declares(&name) {
            return false;
        }
        self.node_order.push(name.clone());
        self.nodes.insert(name, Node::new(outbound));
        true
    }

    /// Records a node or group of the profile that cannot be used, and why.
    pub fn add_unavailable(&mut self, name: &str, reason: &str) -> bool {
        if self.declares(name) {
            return false;
        }
        self.unavailable_order.push(name.to_string());
        self.unavailable.insert(name.to_string(), reason.to_string());
        true
    }

    /// Makes `name` a policy that refuses every connection with `reason`.
    pub fn add_refusal(&mut self, name: &str, reason: &str) {
        self.refusals.insert(name.to_string(), reason.to_string());
    }

    pub fn provider(&self, name: &str) -> Option<&Arc<crate::providers::ProviderEntry>> {
        self.providers.iter().find(|p| p.name == name)
    }

    /// Whether a connection sent to `name` may end on DIRECT: it is DIRECT,
    /// or a group with a way to DIRECT through its members or by its
    /// failure policy as it is set now.
    pub fn may_go_direct(&self, name: &str) -> bool {
        let mut seen = std::collections::HashSet::new();
        let mut stack = vec![name.to_string()];
        while let Some(n) = stack.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            if self.nodes.get(&n).is_some_and(|node| node.outbound.kind() == "Direct") {
                return true;
            }
            if let Some(group) = self.groups.get(&n) {
                if group.on_failure() == OnFailure::Direct {
                    return true;
                }
                stack.extend(group.members.iter().cloned());
            }
        }
        false
    }

    /// Adds a proxy node together with its server host name, so that a test
    /// can try each address the name resolves to. An IP literal has nothing to
    /// choose from and is added as a plain node.
    pub fn add_proxy_node(&mut self, outbound: Arc<dyn Outbound>, server: &str, dialer: &Dialer) -> bool {
        let name = outbound.name().to_string();
        if self.declares(&name) {
            return false;
        }
        let literal = server.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok();
        let node = if server.is_empty() || literal {
            Node::new(outbound)
        } else {
            Node::with_endpoint(outbound, server, dialer.clone())
        };
        self.node_order.push(name.clone());
        self.nodes.insert(name, node);
        true
    }

    pub fn add_group(&mut self, group: Group) -> bool {
        if self.declares(&group.name) {
            return false;
        }
        if group.name != GLOBAL {
            self.group_order.push(group.name.clone());
        }
        self.groups.insert(group.name.clone(), Arc::new(group));
        true
    }

    /// Whether `name` is a node or group that can be routed through.
    pub fn contains(&self, name: &str) -> bool {
        self.nodes.contains_key(name) || self.groups.contains_key(name)
    }

    /// Whether the name is taken, by something usable or not.
    pub fn declares(&self, name: &str) -> bool {
        self.contains(name) || self.unavailable.contains_key(name)
    }

    /// Why the profile's node or group `name` cannot be used, if that is so.
    pub fn unavailable(&self, name: &str) -> Option<&str> {
        self.unavailable.get(name).map(String::as_str)
    }

    /// Why a rule naming `target` can never be carried out, whatever the
    /// groups select: the target does not exist or could not be built.
    pub fn target_problem(&self, target: &str) -> Option<String> {
        if self.contains(target) {
            return None;
        }
        Some(match self.unavailable.get(target) {
            Some(why) => format!("{target} 不可用：{why}"),
            None => format!("策略 {target} 不存在"),
        })
    }

    pub fn node(&self, name: &str) -> Option<&Arc<Node>> {
        self.nodes.get(name)
    }

    pub fn group(&self, name: &str) -> Option<&Arc<Group>> {
        self.groups.get(name)
    }

    pub fn groups(&self) -> impl Iterator<Item = &Arc<Group>> {
        self.groups.values()
    }

    /// Follows group selections from `name` down to a node, or says why
    /// there is none. Nothing in here ever substitutes DIRECT on its own:
    /// the only way to DIRECT is a member, a rule or a failure policy that
    /// the user or the profile wrote.
    pub fn route(&self, name: &str) -> Result<Resolved, Failure> {
        self.walk(name, 0)
    }

    /// [`route`] for callers that only want the node and its chain.
    ///
    /// [`route`]: Registry::route
    pub fn resolve(&self, name: &str) -> Option<(Arc<Node>, Vec<String>)> {
        self.route(name).ok().map(|r| (r.node, r.chain))
    }

    fn walk(&self, name: &str, depth: usize) -> Result<Resolved, Failure> {
        if let Some(node) = self.nodes.get(name) {
            return Ok(Resolved { node: node.clone(), chain: vec![name.to_string()], fallback: None });
        }
        let Some(group) = self.groups.get(name) else {
            if let Some(why) = self.refusals.get(name) {
                return Err(Failure { kind: FailureKind::Unavailable, at: name.to_string(), reason: why.clone() });
            }
            let (kind, reason) = match self.unavailable.get(name) {
                Some(why) => (FailureKind::Unavailable, format!("{name} 不可用：{why}")),
                None => (FailureKind::Missing, format!("策略 {name} 不存在")),
            };
            return Err(Failure { kind, at: name.to_string(), reason });
        };
        if depth >= MAX_DEPTH {
            return Err(Failure {
                kind: FailureKind::Loop,
                at: name.to_string(),
                reason: format!("代理组 {name} 嵌套太深或互相引用"),
            });
        }
        match self.choose(group, depth) {
            Ok(mut resolved) => {
                resolved.chain.push(group.name.clone());
                Ok(resolved)
            }
            Err(failure) => match (group.on_failure(), self.nodes.get("DIRECT")) {
                (OnFailure::Direct, Some(direct)) => Ok(Resolved {
                    node: direct.clone(),
                    chain: vec!["DIRECT".to_string(), group.name.clone()],
                    fallback: Some(failure),
                }),
                _ => Err(failure),
            },
        }
    }

    /// The member of `group` a connection goes through now, resolved down to
    /// its node. A selector follows its selection. The automatic kinds take
    /// the first member, in their own order, that leads to a node not known
    /// to be dead; a member that leads nowhere is passed over.
    fn choose(&self, group: &Group, depth: usize) -> Result<Resolved, Failure> {
        if group.kind == GroupKind::Selector {
            if group.members.is_empty() {
                return Err(self.empty(group));
            }
            let member = group.now();
            return self.walk(&member, depth + 1).map_err(|inner| Failure {
                kind: FailureKind::Member,
                at: group.name.clone(),
                reason: format!("代理组 {} 当前选中的 {} 走不通（{}）", group.name, member, inner.reason),
            });
        }

        let n = group.members.len();
        let order: Vec<&String> = match group.kind {
            GroupKind::UrlTest => {
                let current = group.now();
                let first = group.members.iter().find(|m| **m == current);
                first.into_iter().chain(group.members.iter().filter(|m| **m != current)).collect()
            }
            GroupKind::LoadBalance if n > 0 => {
                let start = group.round_robin.fetch_add(1, Ordering::Relaxed);
                (0..n).map(|i| &group.members[(start + i) % n]).collect()
            }
            _ => group.members.iter().collect(),
        };
        let mut dead = 0usize;
        for member in order {
            match self.walk(member, depth + 1) {
                Ok(resolved) if resolved.node.last_delay() != Some(0) => return Ok(resolved),
                Ok(_) => dead += 1,
                Err(_) => {}
            }
        }
        if dead == 0 {
            return Err(self.empty(group));
        }
        Err(Failure {
            kind: FailureKind::AllDead,
            at: group.name.clone(),
            reason: format!("代理组 {} 的 {} 个可用成员测速全部失败", group.name, dead),
        })
    }

    fn empty(&self, group: &Group) -> Failure {
        let reason = if !group.members.is_empty() {
            format!("代理组 {} 的成员都走不通", group.name)
        } else if let Some((name, why)) = group.unavailable.first() {
            let more = match group.unavailable.len() {
                1 => String::new(),
                n => format!(" 等 {n} 个"),
            };
            format!("代理组 {} 没有可用成员：{name}{more}不可用（{why}）", group.name)
        } else {
            format!("代理组 {} 没有成员", group.name)
        };
        Failure { kind: FailureKind::Empty, at: group.name.clone(), reason }
    }

    /// What the group `name` does with a connection right now.
    pub fn group_status(&self, name: &str) -> Option<GroupStatus> {
        let group = self.groups.get(name)?;
        Some(match self.route(name) {
            Ok(resolved) => {
                let exit = resolved.node.name.clone();
                match resolved.fallback {
                    None => {
                        let now = resolved.chain.iter().rev().nth(1).cloned().unwrap_or_else(|| group.now());
                        GroupStatus { state: "ok", reason: None, exit, by_policy: false, now }
                    }
                    Some(failure) => {
                        // The policy that applied may be an inner group's.
                        let state = if failure.at == name { failure.kind.as_str() } else { FailureKind::Member.as_str() };
                        let reason = format!("{}；按代理组 {} 的失败策略改为直连", failure.reason, failure.at);
                        GroupStatus { state, reason: Some(reason), exit, by_policy: true, now: group.now() }
                    }
                }
            }
            Err(failure) => GroupStatus {
                state: failure.kind.as_str(),
                reason: Some(failure.reason),
                exit: "REJECT".to_string(),
                by_policy: false,
                now: group.now(),
            },
        })
    }

    /// The groups that traffic entering at `roots` can currently reach. A
    /// selector leads only to its chosen member; an automatic group may pick
    /// any member, so all of them count.
    pub fn groups_in_use<'a>(&self, roots: impl IntoIterator<Item = &'a str>) -> std::collections::HashSet<String> {
        let mut seen = std::collections::HashSet::new();
        let mut stack: Vec<String> = roots.into_iter().map(str::to_string).collect();
        while let Some(name) = stack.pop() {
            let Some(group) = self.groups.get(&name) else { continue };
            if !seen.insert(name) {
                continue;
            }
            match group.kind {
                GroupKind::Selector => stack.push(group.now()),
                _ => stack.extend(group.members.iter().cloned()),
            }
        }
        seen
    }

    /// Latest delay of whatever `name` currently leads to.
    fn delay_of(&self, name: &str) -> Option<u16> {
        self.route(name).ok().and_then(|r| r.node.last_delay())
    }

    /// Re-evaluates the current member of an automatic group from the latest
    /// test results. URL-test keeps its choice unless another member is faster
    /// by more than the tolerance, which stops it flapping between close nodes.
    pub fn refresh_selection(&self, group: &Group) {
        match group.kind {
            GroupKind::Selector => {}
            GroupKind::UrlTest => {
                let best = group
                    .members
                    .iter()
                    .filter_map(|m| self.delay_of(m).filter(|d| *d > 0).map(|d| (d, m)))
                    .min_by_key(|(d, _)| *d);
                let Some((best_delay, best_name)) = best else { return };
                let current = group.now();
                let keep = match self.delay_of(&current) {
                    Some(d) if d > 0 => d <= best_delay.saturating_add(group.tolerance),
                    _ => false,
                };
                if !keep {
                    *group.selected.lock() = best_name.clone();
                }
            }
            GroupKind::Fallback | GroupKind::LoadBalance => {
                // The member last on the chain is the one the group picked.
                if let Ok(resolved) = self.choose(group, 0) {
                    if let Some(member) = resolved.chain.last() {
                        *group.selected.lock() = member.clone();
                    }
                }
            }
        }
    }

    /// Whether an automatic group is refusing because every usable member
    /// failed its last test. Such a group is worth testing again soon.
    pub fn all_dead(&self, group: &Group) -> bool {
        group.kind.is_automatic() && matches!(self.choose(group, 0), Err(f) if f.kind == FailureKind::AllDead)
    }

    /// Tests the node `name` leads to.
    pub async fn test(&self, name: &str, url: &str, timeout: Duration) -> io::Result<u16> {
        let resolved = self.route(name).map_err(|failure| {
            let kind = match failure.kind {
                FailureKind::Missing => io::ErrorKind::NotFound,
                _ => io::ErrorKind::Other,
            };
            io::Error::new(kind, failure.reason)
        })?;
        resolved.node.test(url, timeout).await
    }

    /// Tests every member of a group, a limited number at a time, then updates
    /// the group's selection. Returns the delays of the members that answered.
    pub async fn test_group(&self, group: &Group, url: &str, timeout: Duration) -> HashMap<String, u16> {
        use futures_util::stream::{self, StreamExt};
        let results: Vec<(String, io::Result<u16>)> = stream::iter(group.members.iter().cloned())
            .map(|member| async move {
                // Groups overlap heavily; reuse a result that is only seconds old.
                let recent = self.route(&member).ok().and_then(|r| r.node.recent(Duration::from_secs(10)));
                let r = match recent {
                    Some(0) => Err(io::Error::new(io::ErrorKind::TimedOut, "刚测过，未通")),
                    Some(delay) => Ok(delay),
                    None => self.test(&member, url, timeout).await,
                };
                (member, r)
            })
            .buffer_unordered(12)
            .collect()
            .await;
        self.refresh_selection(group);
        results.into_iter().filter_map(|(m, r)| r.ok().map(|d| (m, d))).collect()
    }
}

// ---------------------------------------------------------------- URL test

pub(crate) fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

struct TestUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> io::Result<TestUrl> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("测速地址无效：{url}"));
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(bad());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.contains(']') => (h, p.parse().map_err(|_| bad())?),
        _ => (authority, if https { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(bad());
    }
    Ok(TestUrl { https, host: host.to_string(), port, path: path.to_string() })
}

/// Opens a connection to the URL's host through `outbound`, sends one GET and
/// waits for the status line. Returns the elapsed time in ms (at least 1).
pub async fn url_test(outbound: &dyn Outbound, url: &str) -> io::Result<u16> {
    url_test_expecting(outbound, url, None).await
}

/// [`url_test`] that also checks the status code against `expected`.
pub async fn url_test_expecting(
    outbound: &dyn Outbound,
    url: &str,
    expected: Option<&crate::rules::PortSet>,
) -> io::Result<u16> {
    let u = parse_url(url)?;
    let started = Instant::now();
    let stream = outbound.connect_tcp(&Target::from_host_port(&u.host, u.port)).await?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ferry\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        u.path, u.host
    );
    if u.https {
        let name = rustls_pki_types::ServerName::try_from(u.host.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "测速地址的主机名无效"))?;
        let mut tls = tokio_rustls::TlsConnector::from(tls_config()).connect(name, stream).await?;
        exchange(&mut tls, &request, expected).await?;
    } else {
        let mut stream = stream;
        exchange(&mut stream, &request, expected).await?;
    }
    Ok(started.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16)
}

async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    request: &str,
    expected: Option<&crate::rules::PortSet>,
) -> io::Result<()> {
    s.write_all(request.as_bytes()).await?;
    s.flush().await?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head).await?;
    if !head.starts_with(b"HTTP/1.") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "测速目标返回的不是 HTTP 响应"));
    }
    let Some(expected) = expected else { return Ok(()) };
    let status = std::str::from_utf8(&head[9..12]).ok().and_then(|s| s.parse::<u16>().ok());
    match status {
        Some(code) if expected.contains(code) => Ok(()),
        Some(code) => Err(io::Error::new(io::ErrorKind::InvalidData, format!("测速目标返回 {code}，不是期望的状态码"))),
        None => Err(io::Error::new(io::ErrorKind::InvalidData, "测速目标的状态行无法识别")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ferry_common::BoxStream;

    struct Fake(&'static str);

    #[async_trait]
    impl Outbound for Fake {
        fn name(&self) -> &str {
            self.0
        }
        fn kind(&self) -> &'static str {
            "Fake"
        }
        async fn connect_tcp(&self, _: &Target) -> io::Result<BoxStream> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    fn registry() -> Registry {
        let mut r = Registry::default();
        for n in ["a", "b", "c"] {
            assert!(r.add_node(Arc::new(Fake(n))));
        }
        assert!(!r.add_node(Arc::new(Fake("a"))));
        r.add_group(Group::new("AUTO", GroupKind::UrlTest, vec!["a".into(), "b".into(), "c".into()]));
        r.add_group(Group::new("FB", GroupKind::Fallback, vec!["a".into(), "b".into()]));
        r.add_group(Group::new("PROXY", GroupKind::Selector, vec!["AUTO".into(), "FB".into(), "c".into()]));
        r
    }

    #[test]
    fn resolves_chains_through_nested_groups() {
        let r = registry();
        let (node, chain) = r.resolve("PROXY").unwrap();
        assert_eq!(node.name, "a");
        assert_eq!(chain, ["a", "AUTO", "PROXY"]);
        assert!(r.group("PROXY").unwrap().select("c"));
        assert!(!r.group("PROXY").unwrap().select("nope"));
        assert_eq!(r.resolve("PROXY").unwrap().1, ["c", "PROXY"]);
        assert!(r.resolve("missing").is_none());
    }

    #[test]
    fn url_test_group_respects_tolerance_and_fallback_skips_dead_nodes() {
        let r = registry();
        let auto = r.group("AUTO").unwrap().clone();
        r.node("a").unwrap().record(120);
        r.node("b").unwrap().record(100);
        r.node("c").unwrap().record(300);
        r.refresh_selection(&auto);
        assert_eq!(auto.now(), "a", "20 ms faster is inside the 50 ms tolerance");
        r.node("b").unwrap().record(40);
        r.refresh_selection(&auto);
        assert_eq!(auto.now(), "b");
        r.node("b").unwrap().record(0);
        r.refresh_selection(&auto);
        assert_eq!(auto.now(), "a");

        r.node("b").unwrap().record(80);
        r.node("a").unwrap().record(0);
        assert_eq!(r.resolve("FB").unwrap().0.name, "b", "fallback skips the dead first member");
        r.node("b").unwrap().record(0);
        // Changed with fail-closed: every member known dead is a failure of
        // the group, decided by its policy, not a blind pick of the first.
        let failure = r.route("FB").err().unwrap();
        assert_eq!((failure.kind, failure.at.as_str()), (FailureKind::AllDead, "FB"));
        assert!(r.all_dead(r.group("FB").unwrap()));
        // One member answering again is enough.
        r.node("b").unwrap().record(90);
        assert_eq!(r.resolve("FB").unwrap().0.name, "b");
        assert!(!r.all_dead(r.group("FB").unwrap()));
    }

    /// DIRECT and REJECT stand-ins plus proxy nodes a, b, c.
    fn with_builtins() -> Registry {
        let mut r = Registry::default();
        for n in ["DIRECT", "REJECT", "a", "b", "c"] {
            assert!(r.add_node(Arc::new(Fake(n))));
        }
        r
    }

    fn exit_of(r: &Registry, name: &str) -> String {
        match r.route(name) {
            Ok(resolved) => resolved.node.name.clone(),
            Err(failure) => format!("refused: {}", failure.kind.as_str()),
        }
    }

    #[test]
    fn a_group_with_nothing_usable_refuses_and_says_why() {
        let mut r = with_builtins();
        r.add_unavailable("hy2", "hysteria2 协议暂不支持");
        assert!(!r.add_unavailable("hy2", "again"), "the name is taken");
        assert!(!r.add_node(Arc::new(Fake("hy2"))), "also for a usable node of the same name");
        assert!(r.declares("hy2") && !r.contains("hy2"));

        let mut only_unusable = Group::new("ONLY-HY2", GroupKind::Selector, vec![]);
        only_unusable.unavailable = vec![("hy2".into(), "hysteria2 协议暂不支持".into())];
        r.add_group(only_unusable);
        for (name, kind) in [
            ("S", GroupKind::Selector),
            ("U", GroupKind::UrlTest),
            ("F", GroupKind::Fallback),
            ("L", GroupKind::LoadBalance),
        ] {
            r.add_group(Group::new(name, kind, vec![]));
        }
        for name in ["S", "U", "F", "L", "ONLY-HY2"] {
            assert_eq!(exit_of(&r, name), "refused: empty", "{name}");
            let status = r.group_status(name).unwrap();
            assert_eq!((status.state, status.exit.as_str(), status.by_policy), ("empty", "REJECT", false), "{name}");
            assert!(status.reason.is_some());
        }
        assert!(r.group_status("ONLY-HY2").unwrap().reason.unwrap().contains("hysteria2 协议暂不支持"));

        // What is not a usable policy at all.
        assert_eq!(exit_of(&r, "hy2"), "refused: unavailable");
        assert_eq!(exit_of(&r, "nowhere"), "refused: missing");
        assert!(r.target_problem("hy2").unwrap().contains("hysteria2"));
        assert!(r.target_problem("nowhere").unwrap().contains("不存在"));
        assert_eq!(r.target_problem("a"), None);
        assert_eq!(r.target_problem("S"), None, "an empty group exists; it is its state that refuses");

        // A group that only holds failing groups is as empty as they are,
        // and a selector pointing at one fails with it.
        r.add_group(Group::new("OUTER-AUTO", GroupKind::Fallback, vec!["U".into(), "F".into()]));
        r.add_group(Group::new("OUTER-SEL", GroupKind::Selector, vec!["U".into(), "a".into()]));
        assert_eq!(exit_of(&r, "OUTER-AUTO"), "refused: empty");
        assert_eq!(exit_of(&r, "OUTER-SEL"), "refused: member-failed");
        let status = r.group_status("OUTER-SEL").unwrap();
        assert_eq!((status.state, status.now.as_str()), ("member-failed", "U"));
        // An automatic group passes over a failing member when another works.
        r.add_group(Group::new("MIXED", GroupKind::Fallback, vec!["U".into(), "b".into()]));
        assert_eq!(exit_of(&r, "MIXED"), "b");
    }

    #[test]
    fn automatic_groups_never_pick_direct_unless_it_is_a_member() {
        for kind in [GroupKind::UrlTest, GroupKind::Fallback, GroupKind::LoadBalance] {
            let mut r = with_builtins();
            r.add_group(Group::new("AUTO", kind, vec!["a".into(), "b".into()]));
            r.add_group(Group::new("WITH-DIRECT", kind, vec!["a".into(), "DIRECT".into()]));
            assert!(["a", "b"].contains(&exit_of(&r, "AUTO").as_str()), "{kind:?}: untested members are usable");
            r.node("a").unwrap().record(0);
            assert_eq!(exit_of(&r, "AUTO"), "b", "{kind:?}");
            r.node("b").unwrap().record(0);
            // All known dead: refused, whatever the kind. Never DIRECT.
            for _ in 0..4 {
                assert_eq!(exit_of(&r, "AUTO"), "refused: all-dead", "{kind:?}");
            }
            let status = r.group_status("AUTO").unwrap();
            assert_eq!((status.state, status.exit.as_str()), ("all-dead", "REJECT"), "{kind:?}");
            // DIRECT written as a member is a member like any other.
            assert_eq!(exit_of(&r, "WITH-DIRECT"), "DIRECT", "{kind:?}");
            let status = r.group_status("WITH-DIRECT").unwrap();
            assert_eq!((status.state, status.exit.as_str(), status.by_policy), ("ok", "DIRECT", false), "{kind:?}");
            // ... and when it is dead too, the group is all-dead, not direct.
            r.node("DIRECT").unwrap().record(0);
            assert_eq!(exit_of(&r, "WITH-DIRECT"), "refused: all-dead", "{kind:?}");
        }
    }

    #[test]
    fn the_failure_policy_decides_between_refusing_and_going_direct() {
        let mut r = with_builtins();
        r.add_group(Group::new("EMPTY", GroupKind::Selector, vec![]));
        r.add_group(Group::new("AUTO", GroupKind::UrlTest, vec!["a".into(), "b".into()]));
        r.add_group(Group::new("PROXY", GroupKind::Selector, vec!["AUTO".into(), "c".into()]));
        let (empty, auto, proxy) =
            (r.group("EMPTY").unwrap().clone(), r.group("AUTO").unwrap().clone(), r.group("PROXY").unwrap().clone());
        assert_eq!((empty.on_failure(), empty.policy_source()), (OnFailure::Reject, PolicySource::Default));

        empty.set_on_failure(OnFailure::Direct, PolicySource::User);
        let resolved = r.route("EMPTY").ok().unwrap();
        assert_eq!((resolved.node.name.as_str(), resolved.chain.clone()), ("DIRECT", vec!["DIRECT".to_string(), "EMPTY".to_string()]));
        assert_eq!(resolved.fallback.as_ref().unwrap().kind, FailureKind::Empty);
        let status = r.group_status("EMPTY").unwrap();
        assert_eq!((status.state, status.exit.as_str(), status.by_policy), ("empty", "DIRECT", true));
        assert!(status.reason.unwrap().contains("失败策略"));

        // The policy does nothing while the group works.
        auto.set_on_failure(OnFailure::Direct, PolicySource::Profile);
        assert_eq!(exit_of(&r, "PROXY"), "a");
        assert_eq!(r.group_status("AUTO").unwrap().state, "ok");
        // All dead: the group's own policy applies, and the enclosing
        // selector reports that it is direct only by that policy.
        r.node("a").unwrap().record(0);
        r.node("b").unwrap().record(0);
        let resolved = r.route("PROXY").ok().unwrap();
        assert_eq!(resolved.chain, ["DIRECT", "AUTO", "PROXY"]);
        let status = r.group_status("PROXY").unwrap();
        assert_eq!((status.state, status.exit.as_str(), status.by_policy), ("member-failed", "DIRECT", true));
        assert_eq!(r.group_status("AUTO").unwrap().state, "all-dead");
        // Back to reject: refused again, at once.
        auto.set_on_failure(OnFailure::Reject, PolicySource::User);
        assert_eq!(exit_of(&r, "PROXY"), "refused: member-failed");
        // The outer group may have its own permission.
        proxy.set_on_failure(OnFailure::Direct, PolicySource::User);
        assert_eq!(r.route("PROXY").ok().unwrap().chain, ["DIRECT", "PROXY"]);

        assert_eq!(OnFailure::parse(" Direct "), Some(OnFailure::Direct));
        assert_eq!(OnFailure::parse("reject"), Some(OnFailure::Reject));
        assert_eq!(OnFailure::parse("pass"), None);
    }

    #[test]
    fn groups_that_refer_to_each_other_end_in_a_refusal_not_a_hang() {
        // The loader removes such circles; this is the backstop behind it.
        let mut r = with_builtins();
        r.add_group(Group::new("A", GroupKind::Selector, vec!["B".into()]));
        r.add_group(Group::new("B", GroupKind::Selector, vec!["A".into()]));
        assert!(exit_of(&r, "A").starts_with("refused"));
        assert_eq!(r.group_status("A").unwrap().exit, "REJECT");
    }

    struct Fixed(Vec<IpAddr>);

    #[async_trait]
    impl ferry_common::Resolver for Fixed {
        async fn resolve(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    /// Stands in for a proxy protocol: whatever the target, it connects to its
    /// server by name through the dialer, as the real protocols do.
    struct ViaServer {
        dialer: Dialer,
        port: u16,
    }

    #[async_trait]
    impl Outbound for ViaServer {
        fn name(&self) -> &str {
            "via"
        }
        fn kind(&self) -> &'static str {
            "Fake"
        }
        async fn connect_tcp(&self, _: &Target) -> io::Result<BoxStream> {
            Ok(Box::new(self.dialer.tcp(&Target::domain("multi.test", self.port)).await?))
        }
    }

    /// Answers connections with a 204 after `delay`; when `drop_every` is
    /// set, every n-th connection (counting from 1) is closed unanswered.
    fn serve_lossy(listener: tokio::net::TcpListener, delay: Duration, drop_every: Option<usize>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut n = 0usize;
            while let Ok((mut stream, _)) = listener.accept().await {
                n += 1;
                let drop_it = drop_every.is_some_and(|every| n % every == 0);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    if drop_it {
                        return;
                    }
                    tokio::time::sleep(delay).await;
                    let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                });
            }
        })
    }

    fn serve(listener: tokio::net::TcpListener, delay: Duration) -> tokio::task::JoinHandle<()> {
        serve_lossy(listener, delay, None)
    }

    fn ips(report: &HostReport) -> Vec<IpAddr> {
        report.addresses.iter().map(|a| a.ip).collect()
    }

    /// Three entry addresses of one name: 127.0.0.1 fast, ::1 slower, and
    /// 127.0.0.2, where nothing answers at all (on macOS only 127.0.0.1 is
    /// configured on lo0, so a connection there hangs without leaving the
    /// machine).
    #[tokio::test]
    async fn testing_a_node_tries_every_server_address_and_prefers_the_best() {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await.unwrap();
        let (ip4, ip6, dead): (IpAddr, IpAddr, IpAddr) =
            ("127.0.0.1".parse().unwrap(), "::1".parse().unwrap(), "127.0.0.2".parse().unwrap());
        // The resolver lists the dead one first and the slow one second.
        let dialer = Dialer::new(Arc::new(Fixed(vec![dead, ip6, ip4])));
        let fast = serve(v4, Duration::ZERO);
        let _slow = serve(v6, Duration::from_millis(150));

        let node = Node::with_endpoint(Arc::new(ViaServer { dialer: dialer.clone(), port }), "Multi.Test", dialer.clone());
        assert_eq!(node.server(), Some("multi.test"));
        assert_eq!(node.chosen_address(), None);

        let timeout = Duration::from_millis(1500);
        let delay = node.test("http://example.test/", timeout).await.unwrap();
        let report = node.address_report().unwrap();
        assert_eq!(ips(&report), [ip4, ip6, dead], "in use first, then by score, the dead one last");
        let (a4, a6, ad) = (&report.addresses[0], &report.addresses[1], &report.addresses[2]);
        assert!(a4.working && a6.working && !ad.working);
        assert!(a6.history[0].delay >= 150 && ad.history[0].delay == 0, "{report:?}");
        assert_eq!(delay, a4.history[0].delay, "the node reports the address in use");
        assert_eq!((report.chosen, report.choice), (Some(ip4), ChoiceKind::Best));
        assert_eq!(node.chosen_address(), Some(ip4));
        assert_eq!(node.last_delay(), Some(delay));

        // What the API shows.
        let fields = address_fields(&node);
        assert_eq!(fields["address"], "127.0.0.1");
        assert_eq!(fields["addressChoice"], "best");
        assert!(fields["addressReason"].as_str().unwrap().contains("综合评分最好"), "{fields:?}");
        let rows = fields["addresses"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0]["inUse"].as_bool(), rows[0]["family"].as_u64()), (Some(true), Some(4)));
        assert_eq!(rows[1]["family"], 6);
        assert_eq!((rows[2]["delay"].as_u64(), rows[2]["working"].as_bool()), (Some(0), Some(false)));
        assert_eq!(rows[2]["history"].as_array().unwrap().len(), 1);
        assert!(rows[0]["avgDelay"].is_number() && rows[0]["successRate"].is_number() && rows[0]["ttl"].is_number());

        // The next routine test only looks at the address in use.
        node.test("http://example.test/", timeout).await.unwrap();
        let report = node.address_report().unwrap();
        assert_eq!(report.addresses.iter().map(|a| a.history.len()).collect::<Vec<_>>(), [2, 1, 1]);

        // The fast address goes away: the failed test looks at the others
        // at once and the node moves to the slow one.
        fast.abort();
        let _ = fast.await;
        let delay = node.test("http://example.test/", timeout).await.unwrap();
        let report = node.address_report().unwrap();
        assert_eq!((report.chosen, report.choice, report.previous), (Some(ip6), ChoiceKind::FailedOver, Some(ip4)));
        assert_eq!(delay, report.addresses[0].history.last().unwrap().delay);
        assert!(address_fields(&node)["addressReason"].as_str().unwrap().contains("127.0.0.1 测速或连接失败"));
        // Real connections now go to ::1 first.
        assert_eq!(dialer.resolve(&Target::domain("multi.test", port)).await.unwrap()[0].ip(), ip6);
    }

    /// An address that is fast but loses every second connection gives way
    /// to a slower one that always answers, and the choice then holds.
    #[tokio::test]
    async fn a_lossy_address_loses_to_a_reliable_one() {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await.unwrap();
        let (ip4, ip6): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "::1".parse().unwrap());
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip4, ip6])));
        let _lossy = serve_lossy(v4, Duration::ZERO, Some(2));
        let _steady = serve(v6, Duration::from_millis(40));
        let node = Node::with_endpoint(Arc::new(ViaServer { dialer: dialer.clone(), port }), "multi.test", dialer.clone());

        let timeout = Duration::from_secs(2);
        for _ in 0..5 {
            assert!(node.test("http://example.test/", timeout).await.is_ok(), "the node itself always works");
        }
        let report = node.address_report().unwrap();
        assert_eq!(report.chosen, Some(ip6), "{report:?}");
        let lossy = report.addresses.iter().find(|a| a.ip == ip4).unwrap();
        assert!(lossy.score.success.unwrap() < 0.9 && !lossy.working, "{lossy:?}");
        assert!(node.history().iter().all(|r| r.delay > 0));
    }

    /// Stands in for a protocol without touching the network: counts the
    /// test connections in flight (per pinned address) and answers each
    /// with a 204 after a moment.
    struct Counting {
        dialer: Dialer,
        now: Arc<std::sync::atomic::AtomicUsize>,
        peak: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl Outbound for Counting {
        fn name(&self) -> &str {
            "counting"
        }
        fn kind(&self) -> &'static str {
            "Fake"
        }
        async fn connect_tcp(&self, _: &Target) -> io::Result<BoxStream> {
            use std::sync::atomic::Ordering::SeqCst;
            assert!(ferry_common::net::pinned_ip().is_some(), "every per-address test runs pinned");
            let _ = self.dialer.resolve(&Target::domain("many.test", 1)).await?;
            let in_flight = self.now.fetch_add(1, SeqCst) + 1;
            self.peak.fetch_max(in_flight, SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.now.fetch_sub(1, SeqCst);
            let (client, mut server) = tokio::io::duplex(256);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf).await;
                let _ = server.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
            });
            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn address_tests_are_limited_per_node_and_overall() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let addresses: Vec<IpAddr> = (1..=8).map(|i| IpAddr::from([192, 0, 2, i])).collect();
        let dialer = Dialer::new(Arc::new(Fixed(addresses.clone())));

        // One node with eight addresses: at most four at a time.
        let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let outbound = Arc::new(Counting { dialer: dialer.clone(), now: now.clone(), peak: peak.clone() });
        let node = Node::with_endpoint(outbound, "many.test", dialer.clone());
        node.test("http://example.test/", Duration::from_secs(3)).await.unwrap();
        assert!(peak.load(SeqCst) <= ADDRESS_TESTS_PER_NODE, "peak {}", peak.load(SeqCst));
        assert_eq!(node.address_report().unwrap().addresses.len(), 8);

        // Thirty such nodes at once (each its own host): never more than the
        // global number of slots.
        let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let nodes: Vec<Arc<Node>> = (0..30)
            .map(|i| {
                let dialer = Dialer::new(Arc::new(Fixed(addresses.clone())));
                let outbound = Arc::new(Counting { dialer: dialer.clone(), now: now.clone(), peak: peak.clone() });
                Node::with_endpoint(outbound, &format!("n{i}.test"), dialer)
            })
            .collect();
        let results =
            futures_util::future::join_all(nodes.iter().map(|n| n.test("http://example.test/", Duration::from_secs(3)))).await;
        assert!(results.iter().all(|r| r.is_ok()));
        let peak = peak.load(SeqCst);
        assert!(peak <= TEST_SLOTS && peak >= 2, "peak {peak}");
    }

    #[tokio::test]
    async fn a_single_address_server_is_tested_the_plain_way() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dialer = Dialer::new(Arc::new(Fixed(vec!["127.0.0.1".parse().unwrap()])));
        let _server = serve(listener, Duration::ZERO);
        let node = Node::with_endpoint(Arc::new(ViaServer { dialer: dialer.clone(), port }), "multi.test", dialer);
        assert!(node.test("http://example.test/", Duration::from_secs(3)).await.unwrap() > 0);
        assert!(node.address_report().is_none());
        assert_eq!(address_fields(&node)["addresses"], serde_json::json!([]));

        let mut r = Registry::default();
        let d = Dialer::system();
        assert!(r.add_proxy_node(Arc::new(Fake("literal")), "203.0.113.7", &d));
        assert!(r.add_proxy_node(Arc::new(Fake("named")), "node.example.com", &d));
        assert!(!r.add_proxy_node(Arc::new(Fake("named")), "other.example.com", &d));
        assert_eq!(r.node("literal").unwrap().server(), None);
        assert_eq!(r.node("named").unwrap().server(), Some("node.example.com"));
    }

    /// Reads one TLS ClientHello from `stream` and returns its server name.
    async fn client_hello_sni(stream: &mut tokio::net::TcpStream) -> Option<String> {
        let mut head = [0u8; 5];
        stream.read_exact(&mut head).await.ok()?;
        if head[0] != 22 {
            return None;
        }
        let mut body = vec![0u8; u16::from_be_bytes([head[3], head[4]]) as usize];
        stream.read_exact(&mut body).await.ok()?;
        // handshake type, 3-byte length, version, random
        let mut p = 4 + 2 + 32;
        let skip = |p: &mut usize, len_bytes: usize, b: &[u8]| -> Option<()> {
            let len = match len_bytes {
                1 => *b.get(*p)? as usize,
                _ => u16::from_be_bytes([*b.get(*p)?, *b.get(*p + 1)?]) as usize,
            };
            *p += len_bytes + len;
            Some(())
        };
        skip(&mut p, 1, &body)?; // session id
        skip(&mut p, 2, &body)?; // cipher suites
        skip(&mut p, 1, &body)?; // compression
        let end = p + 2 + u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
        p += 2;
        while p + 4 <= end.min(body.len()) {
            let kind = u16::from_be_bytes([body[p], body[p + 1]]);
            let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            if kind == 0 {
                // list length (2), name type (1), name length (2), name
                let n = u16::from_be_bytes([*body.get(p + 7)?, *body.get(p + 8)?]) as usize;
                return String::from_utf8(body.get(p + 9..p + 9 + n)?.to_vec()).ok();
            }
            p += 4 + len;
        }
        Some(String::new())
    }

    /// 10.8: whichever address a connection or a per-address test is sent
    /// to, every TLS-based protocol keeps presenting (and so verifying) the
    /// server's host name, never the address.
    #[cfg(feature = "full")]
    #[tokio::test]
    async fn tls_protocols_present_the_host_name_whatever_address_is_used() {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await.unwrap();
        let seen = Arc::new(Mutex::new(Vec::<(IpAddr, Option<String>)>::new()));
        for listener in [v4, v6] {
            let seen = seen.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let local = stream.local_addr().unwrap().ip();
                    let sni = client_hello_sni(&mut stream).await;
                    seen.lock().push((local, sni));
                }
            });
        }
        let (ip4, ip6): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "::1".parse().unwrap());
        let protocols = [
            r#"{"name":"t","type":"trojan","server":"sni.test","port":0,"password":"p"}"#,
            r#"{"name":"v","type":"vless","server":"sni.test","port":0,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":true}"#,
            r#"{"name":"m","type":"vmess","server":"sni.test","port":0,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","alterId":0,"cipher":"auto","tls":true,"network":"ws"}"#,
            r#"{"name":"a","type":"anytls","server":"sni.test","port":0,"password":"p"}"#,
            r#"{"name":"h","type":"http","server":"sni.test","port":0,"tls":true}"#,
            r#"{"name":"s","type":"socks5","server":"sni.test","port":0,"tls":true}"#,
        ];
        for json in protocols {
            let mut cfg: ferry_common::ProxyConfig = serde_json::from_str(json).unwrap();
            cfg.port = port;
            let dialer = Dialer::new(Arc::new(Fixed(vec![ip4, ip6])));
            let outbound = ferry_proxy::build(&cfg, dialer.clone()).unwrap_or_else(|e| panic!("{}: {e}", cfg.kind));
            let target = Target::domain("example.test", 80);
            for pin in [Some(ip6), Some(ip4), None] {
                seen.lock().clear();
                let attempt = outbound.connect_tcp(&target);
                let _ = match pin {
                    Some(ip) => tokio::time::timeout(Duration::from_secs(3), with_pinned_ip(ip, attempt)).await,
                    None => tokio::time::timeout(Duration::from_secs(3), attempt).await,
                };
                let got = seen.lock().clone();
                assert!(!got.is_empty(), "{}: no TLS connection arrived", cfg.kind);
                for (local, sni) in got {
                    if let Some(ip) = pin {
                        assert_eq!(local, ip, "{}: the pinned address is the one dialed", cfg.kind);
                    }
                    assert_eq!(sni.as_deref(), Some("sni.test"), "{} via {local}", cfg.kind);
                }
            }
        }
    }

    #[test]
    fn finds_the_groups_traffic_can_reach() {
        let mut r = registry(); // PROXY (selector: AUTO) -> AUTO (url-test), FB (fallback)
        r.add_group(Group::new("NESTED", GroupKind::Fallback, vec!["FB".into(), "a".into()]));
        r.add_group(Group::new("UNUSED", GroupKind::UrlTest, vec!["a".into()]));
        let names = |roots: &[&str]| {
            let mut v: Vec<String> = r.groups_in_use(roots.iter().copied()).into_iter().collect();
            v.sort();
            v
        };
        assert_eq!(names(&["PROXY", "a", "missing"]), ["AUTO", "PROXY"]);
        r.group("PROXY").unwrap().select("FB");
        assert_eq!(names(&["PROXY"]), ["FB", "PROXY"]);
        assert_eq!(names(&["NESTED"]), ["FB", "NESTED"], "automatic groups reach all their members");
        assert!(names(&[]).is_empty());
    }

    #[test]
    fn parses_test_urls() {
        let u = parse_url("https://cp.cloudflare.com/generate_204").unwrap();
        assert!(u.https && u.host == "cp.cloudflare.com" && u.port == 443 && u.path == "/generate_204");
        let u = parse_url("http://example.com:8080").unwrap();
        assert!(!u.https && u.port == 8080 && u.path == "/");
        assert!(parse_url("ftp://x").is_err());
    }
}
