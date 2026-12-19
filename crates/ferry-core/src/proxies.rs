//! Nodes, proxy groups and latency tests.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use std::net::IpAddr;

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

/// Result of testing a node through one address of its server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressResult {
    pub ip: IpAddr,
    /// Milliseconds; 0 means this address did not work.
    pub delay: u16,
}

/// At most this many addresses of one server are tested.
const MAX_ADDRESSES: usize = 8;

pub struct Node {
    pub name: String,
    pub outbound: Arc<dyn Outbound>,
    history: Mutex<VecDeque<DelayRecord>>,
    endpoint: Option<Endpoint>,
    /// Latest per-address results, best first. Empty for single-address servers.
    addresses: Mutex<Vec<AddressResult>>,
}

async fn bounded(timeout: Duration, test: impl std::future::Future<Output = io::Result<u16>>) -> io::Result<u16> {
    match tokio::time::timeout(timeout, test).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "测速超时")),
    }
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
        Arc::new(Node {
            name: outbound.name().to_string(),
            outbound,
            history: Mutex::new(VecDeque::new()),
            endpoint,
            addresses: Mutex::new(Vec::new()),
        })
    }

    pub fn server(&self) -> Option<&str> {
        self.endpoint.as_ref().map(|e| e.server.as_str())
    }

    /// Per-address results of the latest test, best first.
    pub fn addresses(&self) -> Vec<AddressResult> {
        self.addresses.lock().clone()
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

    /// Runs the URL test through every address at once, records the results
    /// and makes the fastest working address the one new connections use.
    async fn test_each_address(&self, ips: Vec<IpAddr>, url: &str, timeout: Duration) -> io::Result<u16> {
        let endpoint = self.endpoint.as_ref().expect("candidates imply an endpoint");
        let outbound = self.outbound.as_ref();
        let results = futures_util::future::join_all(ips.iter().map(|&ip| async move {
            (ip, bounded(timeout, with_pinned_ip(ip, url_test(outbound, url))).await)
        }))
        .await;

        let mut table: Vec<AddressResult> = results
            .iter()
            .map(|(ip, r)| AddressResult { ip: *ip, delay: *r.as_ref().unwrap_or(&0) })
            .collect();
        table.sort_by_key(|a| if a.delay == 0 { u16::MAX } else { a.delay });
        let working: Vec<IpAddr> = table.iter().filter(|a| a.delay > 0).map(|a| a.ip).collect();
        let best = table.first().map(|a| a.delay).unwrap_or(0);
        *self.addresses.lock() = table;

        if best > 0 {
            endpoint.dialer.prefer(&endpoint.server, working);
            return Ok(best);
        }
        // Report a real error rather than a timeout when there is one.
        let mut errors = results.into_iter().filter_map(|(_, r)| r.err());
        let first = errors.next();
        Err(errors
            .chain(first)
            .find(|e| e.kind() != io::ErrorKind::TimedOut)
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "测速超时")))
    }

    pub fn history(&self) -> Vec<DelayRecord> {
        self.history.lock().iter().copied().collect()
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

    fn record(&self, delay: u16) {
        let mut h = self.history.lock();
        if h.len() >= HISTORY {
            h.pop_front();
        }
        h.push_back(DelayRecord { time: OffsetDateTime::now_utc(), delay });
    }

    /// Measures one HTTP round trip through this node and stores the result.
    /// When the node's server name has several addresses, each one is tested
    /// and the node's delay is that of the best.
    pub async fn test(&self, url: &str, timeout: Duration) -> io::Result<u16> {
        let result = match self.candidate_addresses().await {
            Some(ips) => self.test_each_address(ips, url, timeout).await,
            None => {
                self.addresses.lock().clear();
                bounded(timeout, url_test(self.outbound.as_ref(), url)).await
            }
        };
        self.record(*result.as_ref().unwrap_or(&0));
        result
    }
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

pub struct Group {
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<String>,
    pub url: String,
    pub interval: u64,
    pub tolerance: u16,
    selected: Mutex<String>,
    round_robin: AtomicUsize,
}

impl Group {
    pub fn new(name: &str, kind: GroupKind, members: Vec<String>) -> Group {
        let first = members.first().cloned().unwrap_or_default();
        Group {
            name: name.to_string(),
            kind,
            members,
            url: DEFAULT_TEST_URL.to_string(),
            interval: 300,
            tolerance: 50,
            selected: Mutex::new(first),
            round_robin: AtomicUsize::new(0),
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
}

/// Every outbound of the active profile, by name.
#[derive(Default)]
pub struct Registry {
    nodes: HashMap<String, Arc<Node>>,
    groups: HashMap<String, Arc<Group>>,
    /// Node names in profile order (built-ins first).
    pub node_order: Vec<String>,
    /// Group names in profile order, without GLOBAL.
    pub group_order: Vec<String>,
}

pub const GLOBAL: &str = "GLOBAL";

impl Registry {
    pub fn add_node(&mut self, outbound: Arc<dyn Outbound>) -> bool {
        let name = outbound.name().to_string();
        if self.contains(&name) {
            return false;
        }
        self.node_order.push(name.clone());
        self.nodes.insert(name, Node::new(outbound));
        true
    }

    /// Adds a proxy node together with its server host name, so that a test
    /// can try each address the name resolves to. An IP literal has nothing to
    /// choose from and is added as a plain node.
    pub fn add_proxy_node(&mut self, outbound: Arc<dyn Outbound>, server: &str, dialer: &Dialer) -> bool {
        let name = outbound.name().to_string();
        if self.contains(&name) {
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
        if self.contains(&group.name) {
            return false;
        }
        if group.name != GLOBAL {
            self.group_order.push(group.name.clone());
        }
        self.groups.insert(group.name.clone(), Arc::new(group));
        true
    }

    pub fn contains(&self, name: &str) -> bool {
        self.nodes.contains_key(name) || self.groups.contains_key(name)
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

    /// Follows group selections from `name` down to a node. Returns the node
    /// and the chain as Clash reports it: the node first, then each enclosing
    /// group outward.
    pub fn resolve(&self, name: &str) -> Option<(Arc<Node>, Vec<String>)> {
        let mut chain = Vec::new();
        let mut current = name.to_string();
        for _ in 0..16 {
            if let Some(node) = self.nodes.get(&current) {
                chain.push(current);
                chain.reverse();
                return Some((node.clone(), chain));
            }
            let group = self.groups.get(&current)?;
            chain.push(current);
            current = self.pick(group);
        }
        None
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
        self.resolve(name).and_then(|(node, _)| node.last_delay())
    }

    fn alive(&self, name: &str) -> bool {
        !matches!(self.delay_of(name), Some(0))
    }

    fn pick(&self, group: &Group) -> String {
        match group.kind {
            GroupKind::Selector | GroupKind::UrlTest => group.now(),
            GroupKind::Fallback => group
                .members
                .iter()
                .find(|m| self.alive(m))
                .or(group.members.first())
                .cloned()
                .unwrap_or_default(),
            GroupKind::LoadBalance => {
                let n = group.members.len().max(1);
                let start = group.round_robin.fetch_add(1, Ordering::Relaxed);
                (0..n)
                    .map(|i| &group.members[(start + i) % n])
                    .find(|m| self.alive(m))
                    .or(group.members.first())
                    .cloned()
                    .unwrap_or_default()
            }
        }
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
                *group.selected.lock() = self.pick(group);
            }
        }
    }

    /// Tests the node `name` leads to.
    pub async fn test(&self, name: &str, url: &str, timeout: Duration) -> io::Result<u16> {
        let (node, _) = self
            .resolve(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("没有名为 {name} 的代理")))?;
        node.test(url, timeout).await
    }

    /// Tests every member of a group, a limited number at a time, then updates
    /// the group's selection. Returns the delays of the members that answered.
    pub async fn test_group(&self, group: &Group, url: &str, timeout: Duration) -> HashMap<String, u16> {
        use futures_util::stream::{self, StreamExt};
        let results: Vec<(String, io::Result<u16>)> = stream::iter(group.members.iter().cloned())
            .map(|member| async move {
                // Groups overlap heavily; reuse a result that is only seconds old.
                let recent = self.resolve(&member).and_then(|(node, _)| node.recent(Duration::from_secs(10)));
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
        exchange(&mut tls, &request).await?;
    } else {
        let mut stream = stream;
        exchange(&mut stream, &request).await?;
    }
    Ok(started.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16)
}

async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: &mut S, request: &str) -> io::Result<()> {
    s.write_all(request.as_bytes()).await?;
    s.flush().await?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head).await?;
    if head.starts_with(b"HTTP/1.") {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, "测速目标返回的不是 HTTP 响应"))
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
        assert_eq!(r.resolve("FB").unwrap().0.name, "a", "with every member dead it falls back to the first");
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

    /// Answers every connection with a 204 after `delay`.
    fn serve(listener: tokio::net::TcpListener, delay: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(delay).await;
                    let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                });
            }
        })
    }

    #[tokio::test]
    async fn testing_a_node_tries_every_server_address_and_prefers_the_best() {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await.unwrap();
        let (ip4, ip6): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "::1".parse().unwrap());
        // The resolver lists the slow address first.
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip6, ip4])));
        let fast = serve(v4, Duration::ZERO);
        let _slow = serve(v6, Duration::from_millis(150));

        let node = Node::with_endpoint(Arc::new(ViaServer { dialer: dialer.clone(), port }), "Multi.Test", dialer.clone());
        assert_eq!(node.server(), Some("multi.test"));
        assert_eq!(node.chosen_address(), None);

        let delay = node.test("http://example.test/", Duration::from_secs(3)).await.unwrap();
        let table = node.addresses();
        assert_eq!(table.iter().map(|a| a.ip).collect::<Vec<_>>(), [ip4, ip6], "fastest first");
        assert!(table[0].delay > 0 && table[1].delay >= 150, "{table:?}");
        assert_eq!(delay, table[0].delay, "the node reports its best address");
        assert_eq!(node.chosen_address(), Some(ip4));
        assert_eq!(node.last_delay(), Some(delay));

        // The fast address goes away: the next test moves to the other one.
        fast.abort();
        let _ = fast.await;
        let delay = node.test("http://example.test/", Duration::from_secs(3)).await.unwrap();
        let table = node.addresses();
        assert_eq!(table, [AddressResult { ip: ip6, delay }, AddressResult { ip: ip4, delay: 0 }]);
        assert_eq!(node.chosen_address(), Some(ip6));
        assert_eq!(dialer.preference("multi.test").unwrap(), [ip6], "dead addresses are not kept as fallbacks");
    }

    #[tokio::test]
    async fn a_single_address_server_is_tested_the_plain_way() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dialer = Dialer::new(Arc::new(Fixed(vec!["127.0.0.1".parse().unwrap()])));
        let _server = serve(listener, Duration::ZERO);
        let node = Node::with_endpoint(Arc::new(ViaServer { dialer: dialer.clone(), port }), "multi.test", dialer);
        assert!(node.test("http://example.test/", Duration::from_secs(3)).await.unwrap() > 0);
        assert!(node.addresses().is_empty());

        let mut r = Registry::default();
        let d = Dialer::system();
        assert!(r.add_proxy_node(Arc::new(Fake("literal")), "203.0.113.7", &d));
        assert!(r.add_proxy_node(Arc::new(Fake("named")), "node.example.com", &d));
        assert!(!r.add_proxy_node(Arc::new(Fake("named")), "other.example.com", &d));
        assert_eq!(r.node("literal").unwrap().server(), None);
        assert_eq!(r.node("named").unwrap().server(), Some("node.example.com"));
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
