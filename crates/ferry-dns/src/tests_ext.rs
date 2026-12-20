//! Tests of section 7 (DNS and IPv6) against recording fake upstreams on the
//! loopback interface. Every name is made up; nothing leaves the machine.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ferry_common::{BoxDatagram, BoxStream, OutboundDatagram, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::message::{self, Question, CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA, TYPE_PTR};
use super::*;

const TYPE_TXT: u16 = 16;

mod policy_unknown;

// ---- Fake upstreams -------------------------------------------------------

#[derive(Clone, Debug)]
enum Reply {
    /// NOERROR with the addresses of the asked family, and this TTL.
    Addrs(Vec<IpAddr>, u32),
    /// NXDOMAIN, with an SOA record (its TTL, its MINIMUM) or without.
    Nx(Option<(u32, u32)>),
    /// NOERROR without records, with an SOA record or without.
    NoData(Option<(u32, u32)>),
}

/// What a fake server says to a question, and after how many milliseconds.
type Zone = Arc<dyn Fn(&Question) -> (Reply, u64) + Send + Sync>;

#[derive(Clone, Debug)]
struct Seen {
    name: String,
    qtype: u16,
    tcp: bool,
    raw: Vec<u8>,
}

/// A DNS server on 127.0.0.1 answering over UDP and TCP on the same port,
/// recording every question it gets.
struct Fake {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Fake {
    fn udp(&self) -> String {
        format!("udp://{}", self.addr)
    }
    fn tcp(&self) -> String {
        format!("tcp://{}", self.addr)
    }
    fn port(&self) -> u16 {
        self.addr.port()
    }
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    /// Names asked, in order, every type.
    fn names(&self) -> Vec<String> {
        self.seen().into_iter().map(|s| s.name).collect()
    }
    fn asked(&self, name: &str, qtype: u16) -> usize {
        self.seen().iter().filter(|s| s.name == name && s.qtype == qtype).count()
    }
    fn total(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

fn respond(packet: &[u8], reply: &Reply) -> Option<Vec<u8>> {
    let q = message::parse_query(packet)?;
    Some(match reply {
        Reply::Addrs(addrs, ttl) => message::build_response(packet, &q, RCODE_NOERROR, addrs, *ttl),
        Reply::Nx(Some((ttl, min))) => message::tests::negative_response(packet, RCODE_NXDOMAIN, *ttl, *min),
        Reply::Nx(None) => message::build_response(packet, &q, RCODE_NXDOMAIN, &[], 0),
        Reply::NoData(Some((ttl, min))) => message::tests::negative_response(packet, RCODE_NOERROR, *ttl, *min),
        Reply::NoData(None) => message::build_response(packet, &q, RCODE_NOERROR, &[], 0),
    })
}

async fn fake(zone: impl Fn(&Question) -> (Reply, u64) + Send + Sync + 'static) -> Fake {
    let zone: Zone = Arc::new(zone);
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, Arc::new(udp));
        }
    };
    let addr = tcp.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();

    let record = |seen: &Arc<Mutex<Vec<Seen>>>, packet: &[u8], tcp: bool| -> Option<Question> {
        let q = message::parse_query(packet)?.question;
        seen.lock().unwrap().push(Seen { name: q.name.clone(), qtype: q.qtype, tcp, raw: packet.to_vec() });
        Some(q)
    };
    {
        let (zone, seen, udp) = (zone.clone(), seen.clone(), udp.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let packet = buf[..n].to_vec();
                let Some(q) = record(&seen, &packet, false) else { continue };
                let (reply, delay) = zone(&q);
                let udp = udp.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    if let Some(resp) = respond(&packet, &reply) {
                        let _ = udp.send_to(&resp, from).await;
                    }
                });
            }
        });
    }
    {
        let (zone, seen) = (zone.clone(), seen.clone());
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = tcp.accept().await {
                let (zone, seen) = (zone.clone(), seen.clone());
                tokio::spawn(async move {
                    while let Ok(len) = conn.read_u16().await {
                        let mut packet = vec![0u8; len as usize];
                        if conn.read_exact(&mut packet).await.is_err() {
                            return;
                        }
                        let Some(q) = record(&seen, &packet, true) else { return };
                        let (reply, delay) = zone(&q);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        let Some(resp) = respond(&packet, &reply) else { return };
                        let _ = conn.write_u16(resp.len() as u16).await;
                        let _ = conn.write_all(&resp).await;
                    }
                });
            }
        });
    }
    Fake { addr, seen }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A server that answers every name with `v4` (and 2001:db8::<last octet>).
async fn answering(v4: &str) -> Fake {
    let v4 = ip(v4);
    let IpAddr::V4(octets) = v4 else { unreachable!() };
    let v6 = ip(&format!("2001:db8::{}", octets.octets()[3]));
    fake(move |_| (Reply::Addrs(vec![v4, v6], 300), 0)).await
}

fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    message::build_query(id, &Question { name: name.into(), qtype, qclass: CLASS_IN }).unwrap()
}

async fn ask(dns: &Dns, name: &str, qtype: u16) -> message::Response {
    let resp = dns.handle_query(&query(0x5151, name, qtype)).await.unwrap();
    message::parse_response(&resp).unwrap()
}

fn base() -> DnsConfig {
    DnsConfig { fake_ip_filter: vec!["+.real.test".into()], ..DnsConfig::default() }
}

// ---- Hooks ------------------------------------------------------------------

struct Sets;

impl DomainSets for Sets {
    fn geosite(&self, code: &str, domain: &str) -> Option<bool> {
        match code {
            "cn" => Some(domain.ends_with(".cn")),
            "gfw" => Some(domain == "gfw.test" || domain.ends_with(".gfw.test")),
            _ => None,
        }
    }
    fn rule_set(&self, name: &str, domain: &str) -> Option<bool> {
        (name == "Mine").then(|| domain.ends_with(".mine.test"))
    }
}

struct Countries;

impl GeoIp for Countries {
    fn country(&self, ip: IpAddr) -> Option<String> {
        match ip.to_string().as_str() {
            "1.1.1.1" => Some("cn".into()),
            "8.8.8.8" => Some("US".into()),
            _ => None,
        }
    }
}

/// What the test dialer does before it connects.
#[derive(Clone)]
enum Before {
    Nothing,
    /// Looks the proxy up with `Dns::resolve` (wrong: may loop).
    ResolveMain(&'static str),
    /// Looks the proxy up with `Dns::resolve_proxy_server` (right).
    ResolveProxyServer(&'static str),
    /// Looks up a new name every time (an unbounded chain).
    FreshName,
}

struct Dialer {
    dns: OnceLock<Weak<Dns>>,
    before: Before,
    /// Hand out a datagram tunnel for UDP servers; otherwise "send directly".
    tunnel: bool,
    calls: Mutex<Vec<(&'static str, UpstreamTarget)>>,
    fresh: AtomicUsize,
}

impl Dialer {
    fn new(before: Before, tunnel: bool) -> Arc<Dialer> {
        Arc::new(Dialer { dns: OnceLock::new(), before, tunnel, calls: Mutex::default(), fresh: AtomicUsize::new(0) })
    }

    fn calls(&self) -> Vec<(&'static str, UpstreamTarget)> {
        self.calls.lock().unwrap().clone()
    }

    async fn prepare(&self) -> io::Result<()> {
        let dns = self.dns.get().and_then(Weak::upgrade).ok_or_else(|| io::Error::other("no dns"))?;
        let (name, result) = match &self.before {
            Before::Nothing => return Ok(()),
            Before::ResolveMain(name) => (name.to_string(), dns.resolve(name).await),
            Before::ResolveProxyServer(name) => (name.to_string(), dns.resolve_proxy_server(name).await),
            Before::FreshName => {
                let name = format!("hop{}.test", self.fresh.fetch_add(1, Ordering::SeqCst));
                let result = dns.resolve(&name).await;
                (name, result)
            }
        };
        result.map(|_| ()).map_err(|e| io::Error::other(format!("cannot find proxy {name}: {e}")))
    }
}

struct Tunnel {
    socket: UdpSocket,
    to: SocketAddr,
}

#[async_trait]
impl OutboundDatagram for Tunnel {
    async fn send_to(&self, data: &[u8], _target: &Target) -> io::Result<()> {
        self.socket.send_to(data, self.to).await.map(|_| ())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        let (n, from) = self.socket.recv_from(buf).await?;
        Ok((n, Target::from(from)))
    }
}

#[async_trait]
impl UpstreamDialer for Dialer {
    async fn tcp(&self, server: &UpstreamTarget) -> io::Result<BoxStream> {
        self.calls.lock().unwrap().push(("tcp", server.clone()));
        self.prepare().await?;
        Ok(Box::new(TcpStream::connect(server.addr).await?))
    }
    async fn udp(&self, server: &UpstreamTarget) -> io::Result<Option<BoxDatagram>> {
        self.calls.lock().unwrap().push(("udp", server.clone()));
        self.prepare().await?;
        if !self.tunnel {
            return Ok(None);
        }
        Ok(Some(Box::new(Tunnel { socket: UdpSocket::bind("127.0.0.1:0").await?, to: server.addr })))
    }
}

fn with_dialer(cfg: DnsConfig, dialer: &Arc<Dialer>, sets: bool) -> Arc<Dns> {
    let hooks = DnsHooks {
        dialer: Some(dialer.clone()),
        domain_sets: sets.then(|| Arc::new(Sets) as Arc<dyn DomainSets>),
        geoip: None,
    };
    let dns = Dns::with_hooks(cfg, hooks).unwrap();
    dialer.dns.set(Arc::downgrade(&dns)).ok().unwrap();
    dns
}

fn sets_hooks() -> DnsHooks {
    DnsHooks { domain_sets: Some(Arc::new(Sets)), ..DnsHooks::default() }
}

// ---- 7.1 nameserver-policy ---------------------------------------------------

#[tokio::test]
async fn policy_sends_each_name_to_its_entry_only() {
    let (main, a, b, c) = (answering("10.0.0.1").await, answering("10.0.0.2").await, answering("10.0.0.3").await, answering("10.0.0.4").await);
    let cfg = DnsConfig {
        nameservers: vec![main.udp()],
        nameserver_policy: vec![
            PolicyEntry::new("+.special.cn", &[&a.udp()]),
            PolicyEntry::new("www.special.cn, exact.test", &[&b.udp()]),
            PolicyEntry::new("geosite:cn", &[&c.udp()]),
            PolicyEntry::new("+.late.cn", &[&a.udp()]),
            PolicyEntry::new("RULE-SET:Mine", &[&b.tcp()]),
        ],
        ..base()
    };
    assert!(cfg.validate(&sets_hooks()).warnings.is_empty(), "{:?}", cfg.validate(&sets_hooks()));
    let dns = Dns::with_hooks(cfg, sets_hooks()).unwrap();
    let expect = [
        ("x.special.cn", "10.0.0.2"),
        ("www.special.cn", "10.0.0.3"), // more specific, same group
        ("exact.test", "10.0.0.3"),     // second element of a comma list
        ("foo.cn", "10.0.0.4"),
        ("www.late.cn", "10.0.0.4"), // geosite:cn is written first
        ("q.mine.test", "10.0.0.3"),
        ("other.test", "10.0.0.1"),
    ];
    for (name, want) in expect {
        assert_eq!(dns.resolve(name).await.unwrap(), vec![ip(want)], "{name}");
    }
    assert_eq!(main.names(), vec!["other.test"]);
    assert_eq!(a.names(), vec!["x.special.cn"]);
    let mut b_names = b.names();
    b_names.sort();
    assert_eq!(b_names, vec!["exact.test", "q.mine.test", "www.special.cn"]);
    assert!(b.seen().iter().any(|s| s.name == "q.mine.test" && s.tcp));
    assert_eq!(c.names(), vec!["foo.cn", "www.late.cn"]);

    // Questions from applications follow the same table.
    assert_eq!(ask(&dns, "y.special.cn", TYPE_TXT).await.rcode, RCODE_NOERROR);
    assert_eq!(a.names(), vec!["x.special.cn", "y.special.cn"]);
    assert_eq!(main.total(), 1);

    // Without the domain-set hook the set keys cannot be asked (and say so).
    // This used to assert that bar.cn then goes to `nameserver`: "cannot be
    // asked" counted as "not in the set", which sent a name the entry was
    // written for to the ordinary servers (P5 item 05). Now the name is not
    // sent anywhere unless `on-policy-unavailable: skip` asks for the old
    // behaviour, which is then exactly what it was.
    let cfg = DnsConfig {
        nameservers: vec![main.udp()],
        nameserver_policy: vec![PolicyEntry::new("geosite:cn", &[&c.udp()])],
        ..base()
    };
    assert!(cfg.validate(&DnsHooks::default()).has("domain-set-unsupported"));
    let dns = Dns::new(cfg.clone()).unwrap();
    assert!(dns.resolve("bar.cn").await.is_err());
    assert_eq!(main.names(), vec!["other.test"]);
    let dns = Dns::new(DnsConfig { on_policy_unavailable: OnPolicyUnavailable::Skip, ..cfg }).unwrap();
    dns.resolve("bar.cn").await.unwrap();
    assert_eq!(main.names(), vec!["other.test", "bar.cn"]);
    assert_eq!(c.names(), vec!["foo.cn", "www.late.cn"], "the entry's server saw nothing of it");
}

#[tokio::test]
async fn a_policy_entry_without_usable_servers_fails_closed() {
    let main = answering("10.0.0.1").await;
    let cfg = DnsConfig {
        nameservers: vec![main.udp()],
        nameserver_policy: vec![PolicyEntry::new("+.corp.test", &["dhcp://en0", "system"])],
        ..base()
    };
    let report = cfg.validate(&DnsHooks::default());
    assert!(report.has("policy-no-usable-server") && report.has("nameserver-unsupported"));
    let dns = Dns::new(cfg).unwrap();
    assert!(dns.resolve("www.corp.test").await.is_err());
    assert_eq!(ask(&dns, "www.corp.real.test", TYPE_A).await.rcode, RCODE_NOERROR);
    assert_eq!(ask(&dns, "mail.corp.test", TYPE_TXT).await.rcode, RCODE_SERVFAIL);
    // Sent nowhere else.
    assert_eq!(main.names(), vec!["www.corp.real.test"]);
}

// ---- 7.2 / 7.3 proxy-server-nameserver (and its policy) --------------------

#[tokio::test]
async fn proxy_server_names_use_their_own_servers() {
    let (main, psn, psn_policy) = (answering("10.0.0.1").await, answering("10.0.0.2").await, answering("10.0.0.3").await);
    let cfg = DnsConfig {
        nameservers: vec![main.udp()],
        proxy_server_nameservers: vec![psn.udp()],
        proxy_server_nameserver_policy: vec![PolicyEntry::new("+.special.test", &[&psn_policy.tcp()])],
        ..base()
    };
    let dns = Dns::new(cfg).unwrap();
    assert_eq!(dns.resolve_proxy_server("node.test").await.unwrap(), vec![ip("10.0.0.2")]);
    assert_eq!(dns.resolve_proxy_server("a.special.test").await.unwrap(), vec![ip("10.0.0.3")]);
    assert_eq!(dns.resolve("node.test").await.unwrap(), vec![ip("10.0.0.1")]);
    // The resolver to build the proxy nodes' dialer with.
    let resolver = dns.proxy_server_resolver();
    assert_eq!(resolver.resolve("other-node.test").await.unwrap(), vec![ip("10.0.0.2")]);

    assert_eq!(main.names(), vec!["node.test"]);
    assert_eq!(psn.names(), vec!["node.test", "other-node.test"]);
    assert_eq!(psn_policy.names(), vec!["a.special.test"]);
    // Two resolvers, two caches.
    let stats = dns.stats();
    assert_eq!(stats.main.upstream_queries, 1);
    assert_eq!(stats.proxy_server.unwrap().upstream_queries, 3);

    // Not set: the ordinary resolver answers for proxy servers too.
    let dns = Dns::new(DnsConfig { nameservers: vec![main.udp()], ..base() }).unwrap();
    assert_eq!(dns.resolve_proxy_server("node2.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(main.names(), vec!["node.test", "node2.test"]);
    assert!(dns.stats().proxy_server.is_none());
}

// ---- 7.4 respect-rules -------------------------------------------------------

#[tokio::test]
async fn respect_rules_sends_queries_through_the_dialer() {
    let (m1, m2, psn, direct) = (answering("10.0.0.1").await, answering("10.0.0.2").await, answering("10.0.0.3").await, answering("10.0.0.4").await);
    let dialer = Dialer::new(Before::Nothing, true);
    let cfg = DnsConfig {
        respect_rules: true,
        nameservers: vec![m1.udp()],
        proxy_server_nameservers: vec![psn.udp()],
        nameserver_policy: vec![
            PolicyEntry::new("+.tcp.test", &[&m2.tcp()]),
            PolicyEntry::new("+.direct.test", &[&format!("{}#DIRECT", direct.udp())]),
            PolicyEntry::new("+.node.test", &[&format!("{}#Node A", direct.tcp())]),
        ],
        ..base()
    };
    assert!(cfg.validate(&DnsHooks { dialer: Some(dialer.clone()), ..DnsHooks::default() }).is_usable());
    let dns = with_dialer(cfg, &dialer, false);

    dns.resolve("www.test").await.unwrap();
    dns.resolve("x.tcp.test").await.unwrap();
    assert_eq!((m1.names(), m2.names()), (vec!["www.test".to_string()], vec!["x.tcp.test".to_string()]));
    assert!(m1.seen()[0].tcp == false && m2.seen()[0].tcp);
    let mut calls: Vec<(&str, SocketAddr, Option<String>)> =
        dialer.calls().into_iter().map(|(kind, t)| (kind, t.addr, t.via)).collect();
    calls.sort();
    assert_eq!(calls, vec![("tcp", m2.addr, None), ("udp", m1.addr, None)]);

    // Proxy servers' names never go through the dialer.
    dns.resolve_proxy_server("node1.test").await.unwrap();
    assert_eq!(psn.names(), vec!["node1.test"]);
    assert_eq!(dialer.calls().len(), 2);

    // `#DIRECT` skips the dialer; `#name` goes through it, naming the proxy.
    dns.resolve("a.direct.test").await.unwrap();
    assert_eq!(dialer.calls().len(), 2);
    dns.resolve("b.node.test").await.unwrap();
    let last = dialer.calls().pop().unwrap();
    assert_eq!((last.0, last.1.addr, last.1.via.as_deref(), last.1.host), ("tcp", direct.addr, Some("Node A"), None));
    assert_eq!(direct.names(), vec!["a.direct.test", "b.node.test"]);

    // A dialer that says "send it directly" for UDP.
    let plain = Dialer::new(Before::Nothing, false);
    let m3 = answering("10.0.0.5").await;
    let dns = with_dialer(
        DnsConfig { respect_rules: true, nameservers: vec![m3.udp()], proxy_server_nameservers: vec![psn.udp()], ..base() },
        &plain,
        false,
    );
    assert_eq!(dns.resolve("www.test").await.unwrap(), vec![ip("10.0.0.5")]);
    assert_eq!((plain.calls().len(), m3.names()), (1, vec!["www.test".to_string()]));
}

#[test]
fn respect_rules_needs_proxy_server_nameserver_and_a_dialer() {
    let cfg = DnsConfig { respect_rules: true, nameservers: vec!["udp://127.0.0.1:9".into()], ..base() };
    let report = cfg.validate(&DnsHooks::default());
    assert!(report.blocking.iter().any(|p| p.code == "respect-rules-needs-proxy-server-nameserver"));
    assert!(report.blocking.iter().any(|p| p.code == "respect-rules-needs-dialer"));
    let err = Dns::new(cfg).err().unwrap();
    assert!(err.to_string().contains("proxy-server-nameserver must be set"), "{err}");

    // A `#name` entry without a dialer is skipped, never sent directly.
    let cfg = DnsConfig { nameservers: vec!["udp://127.0.0.1:9#Node".into()], ..base() };
    let report = cfg.validate(&DnsHooks::default());
    assert!(report.has("nameserver-needs-dialer") && report.has("no-usable-nameserver"));
    assert!(Dns::new(cfg).is_err());
}

// ---- 7.5 fallback / fallback-filter -----------------------------------------

#[tokio::test]
async fn fallback_filter_follows_mihomo() {
    let main = fake(|q| {
        let reply = match q.name.as_str() {
            "cn.test" => Reply::Addrs(vec![ip("1.1.1.1")], 300),
            "us.test" => Reply::Addrs(vec![ip("8.8.8.8")], 300),
            "mixed.test" => Reply::Addrs(vec![ip("1.1.1.1"), ip("8.8.8.8")], 300),
            "unknown.test" => Reply::Addrs(vec![ip("9.9.9.9")], 300),
            "bogon.test" => Reply::Addrs(vec![ip("250.0.0.1")], 300),
            "private.test" => Reply::Addrs(vec![ip("10.0.0.1")], 300),
            "empty.test" => Reply::NoData(None),
            _ => Reply::Nx(None),
        };
        (reply, 0)
    })
    .await;
    let fallback = answering("4.4.4.4").await;
    let pol = answering("5.5.5.5").await;
    let cfg = DnsConfig {
        nameservers: vec![main.udp()],
        fallback: vec![fallback.udp()],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".into(),
            ipcidr: vec!["240.0.0.0/4".into()],
            domain: vec!["+.blocked.test".into()],
            geosite: vec!["gfw".into()],
        },
        nameserver_policy: vec![PolicyEntry::new("+.pol.test", &[&pol.udp()])],
        ..base()
    };
    let hooks = DnsHooks { geoip: Some(Arc::new(Countries)), domain_sets: Some(Arc::new(Sets)), dialer: None };
    assert!(cfg.validate(&hooks).warnings.is_empty(), "{:?}", cfg.validate(&hooks));
    let dns = Dns::with_hooks(cfg.clone(), hooks).unwrap();
    let expect = [
        ("cn.test", vec!["1.1.1.1"]),       // the wanted country: main stands
        ("us.test", vec!["4.4.4.4"]),       // another country: fallback
        ("mixed.test", vec!["4.4.4.4"]),    // one suspicious address is enough
        ("unknown.test", vec!["9.9.9.9"]),  // unknown to the database: main stands
        ("bogon.test", vec!["4.4.4.4"]),    // ipcidr
        ("private.test", vec!["10.0.0.1"]), // private space is never suspicious
        ("empty.test", vec!["4.4.4.4"]),    // no addresses: fallback
        ("nx.test", vec!["4.4.4.4"]),       // NXDOMAIN: fallback
        ("x.blocked.test", vec!["4.4.4.4"]),
        ("gfw.test", vec!["4.4.4.4"]),
        ("x.pol.test", vec!["5.5.5.5"]),
    ];
    for (name, want) in expect {
        let want: Vec<IpAddr> = want.iter().map(|s| ip(s)).collect();
        assert_eq!(dns.resolve(name).await.unwrap(), want, "{name}");
    }
    let main_names = main.names();
    for only_fallback in ["x.blocked.test", "gfw.test", "x.pol.test"] {
        assert!(!main_names.iter().any(|n| n == only_fallback), "{only_fallback} reached the main servers");
    }
    for name in ["x.blocked.test", "gfw.test", "us.test"] {
        assert_eq!(fallback.asked(name, TYPE_A), 1, "{name}");
    }
    assert_eq!(fallback.asked("x.pol.test", TYPE_A), 0, "a policy entry takes the name away from fallback");
    assert_eq!(pol.names(), vec!["x.pol.test"]);

    // Only address questions use the fallback servers.
    assert_eq!(ask(&dns, "us.test", TYPE_TXT).await.rcode, RCODE_NOERROR);
    assert_eq!(fallback.asked("us.test", TYPE_TXT), 0);
    assert_eq!(main.asked("us.test", TYPE_TXT), 1);

    // Without a GeoIP database no address can be placed: the fallback
    // servers decide everything that is not private.
    let report = cfg.validate(&DnsHooks { domain_sets: Some(Arc::new(Sets)), ..DnsHooks::default() });
    assert!(report.has("fallback-geoip-unavailable"));
    let dns = Dns::with_hooks(cfg, sets_hooks()).unwrap();
    assert_eq!(dns.resolve("cn.test").await.unwrap(), vec![ip("4.4.4.4")]);
    assert_eq!(dns.resolve("private.test").await.unwrap(), vec![ip("10.0.0.1")]);
}

// ---- 7.6 IPv6 fake-IP --------------------------------------------------------

#[tokio::test]
async fn ipv6_fake_addresses_are_stable_reversible_and_survive() {
    let up = answering("10.0.0.1").await;
    let cfg = DnsConfig {
        nameservers: vec![up.udp()],
        ipv6_policy: Some(Ipv6Policy::Proxy),
        fake_ip_range6: Some("fdfe:dcba:9876::1/64".into()),
        ..base()
    };
    let dns = Dns::new(cfg.clone()).unwrap();
    assert_eq!(dns.fake_range6(), Some(("fdfe:dcba:9876::".parse().unwrap(), 64)));
    assert_eq!(dns.fake_gateway6(), Some("fdfe:dcba:9876::1".parse().unwrap()));
    assert_eq!(dns.fake_dns_address6(), Some("fdfe:dcba:9876::2".parse().unwrap()));

    let r = ask(&dns, "WWW.Example.test", TYPE_AAAA).await;
    assert_eq!((r.rcode, r.min_ttl, r.addrs.len()), (RCODE_NOERROR, Some(1), 1));
    let fake6 = r.addrs[0];
    assert!(fake6.is_ipv6() && dns.is_fake_ip(fake6));
    assert_eq!(dns.fake_to_domain(fake6).as_deref(), Some("www.example.test"));
    assert_eq!(ask(&dns, "www.example.test", TYPE_AAAA).await.addrs, vec![fake6]);
    assert!(!dns.is_fake_ip(dns.fake_gateway6().unwrap().into()));
    // The IPv4 side still works next to it.
    let fake4 = ask(&dns, "www.example.test", TYPE_A).await.addrs[0];
    assert!(fake4.is_ipv4() && dns.is_fake_ip(fake4));

    // Reverse lookup of the fake address, answered locally.
    let IpAddr::V6(v6) = fake6 else { unreachable!() };
    let nibbles: String = v6.octets().iter().rev().map(|b| format!("{:x}.{:x}.", b & 0xf, b >> 4)).collect();
    let ptr_name = format!("{nibbles}ip6.arpa");
    let resp = dns.handle_query(&query(9, &ptr_name, TYPE_PTR)).await.unwrap();
    let parsed = message::parse_response(&resp).unwrap();
    assert_eq!(parsed.rcode, RCODE_NOERROR);
    let rdata_at = parsed.question_end + 12;
    assert_eq!(message::read_name(&resp, rdata_at).unwrap().0, "www.example.test");

    // A network change and a reload keep the mapping.
    dns.on_network_change();
    dns.reload(cfg.clone(), DnsHooks::default()).unwrap();
    assert_eq!(dns.fake_to_domain(fake6).as_deref(), Some("www.example.test"));
    assert_eq!(ask(&dns, "www.example.test", TYPE_AAAA).await.addrs, vec![fake6]);
    // A restart gives the same name the same address.
    let restarted = Dns::new(cfg).unwrap();
    ask(&restarted, "other.example.test", TYPE_AAAA).await;
    assert_eq!(ask(&restarted, "www.example.test", TYPE_AAAA).await.addrs, vec![fake6]);
    assert_eq!(dns.stats().fake_ipv6, 1);

    assert_eq!(up.total(), 0, "fake answers need no upstream");
}

// ---- 7.8 dual stack -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_stack_waits_at_most_the_grace_for_a_slow_family() {
    // (A delay, AAAA delay) in ms per name.
    let up = fake(|q| {
        let (a, aaaa) = match q.name.as_str() {
            "slow6.test" => (0, 900),
            "slow4.test" => (900, 0),
            "close.test" => (40, 0),
            _ => (0, 0),
        };
        let delay = if q.qtype == TYPE_A { a } else { aaaa };
        (Reply::Addrs(vec![ip("10.0.0.1"), ip("2001:db8::1")], 300), delay)
    })
    .await;
    let cfg = |prefer_ipv6| DnsConfig {
        nameservers: vec![up.udp()],
        ipv6_policy: Some(Ipv6Policy::Direct),
        prefer_ipv6,
        dual_stack_grace_ms: 300,
        ..base()
    };
    let v4 = Dns::new(cfg(false)).unwrap();
    let timed = |dns: Arc<Dns>, name: &'static str| async move {
        let started = Instant::now();
        let addrs = dns.resolve(name).await.unwrap();
        (addrs, started.elapsed())
    };

    // Preferred family first: the other one gets the grace, no more.
    let (addrs, took) = timed(v4.clone(), "slow6.test").await;
    assert_eq!(addrs, vec![ip("10.0.0.1")]);
    assert!(took >= Duration::from_millis(290) && took < Duration::from_millis(800), "{took:?}");
    // Only the other family: it waits the grace, then goes without IPv4.
    let (addrs, took) = timed(v4.clone(), "slow4.test").await;
    assert_eq!(addrs, vec![ip("2001:db8::1")]);
    assert!(took >= Duration::from_millis(290) && took < Duration::from_millis(800), "{took:?}");
    // The preferred family arrives within the grace: both, preferred first.
    let (addrs, _) = timed(v4.clone(), "close.test").await;
    assert_eq!(addrs, vec![ip("10.0.0.1"), ip("2001:db8::1")]);

    // Preferring IPv6 turns this round.
    let v6 = Dns::new(cfg(true)).unwrap();
    let (addrs, took) = timed(v6.clone(), "slow4.test").await;
    assert_eq!(addrs, vec![ip("2001:db8::1")]);
    assert!(took >= Duration::from_millis(290) && took < Duration::from_millis(800), "{took:?}");
    let (addrs, _) = timed(v6.clone(), "plain.test").await;
    assert_eq!(addrs[0], ip("2001:db8::1"));

    // Once both are cached, both come back, preferred first.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(timed(v4.clone(), "slow6.test").await.0, vec![ip("10.0.0.1"), ip("2001:db8::1")]);
    assert_eq!(timed(v6.clone(), "slow4.test").await.0, vec![ip("2001:db8::1"), ip("10.0.0.1")]);
}

/// The first lookup of a name gets both families when they arrive close
/// together. It used to return as soon as A was in and keep AAAA only if it
/// had arrived first; an AAAA answer a millisecond behind was left out until
/// the next lookup, so the first test of a proxy server's addresses missed
/// its IPv6 ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_lookup_waits_briefly_for_the_other_family() {
    let up = fake(|q| {
        let aaaa = match q.name.as_str() {
            "behind.test" => 15,
            "silent6.test" => 5_000,
            _ => 0,
        };
        let delay = if q.qtype == TYPE_A { 0 } else { aaaa };
        (Reply::Addrs(vec![ip("10.0.0.1"), ip("2001:db8::1")], 300), delay)
    })
    .await;
    let dns = Dns::new(DnsConfig {
        nameservers: vec![up.udp()],
        ipv6_policy: Some(Ipv6Policy::Direct),
        dual_stack_grace_ms: 200,
        ..base()
    })
    .unwrap();
    let both = vec![ip("10.0.0.1"), ip("2001:db8::1")];
    assert_eq!(dns.resolve("together.test").await.unwrap(), both);
    assert_eq!(dns.resolve("behind.test").await.unwrap(), both, "AAAA 15 ms behind A is still taken");
    assert_eq!(dns.resolve_proxy_server("behind2.test").await.unwrap(), both);

    // An AAAA answer that does not come costs the grace once: the lookup
    // goes out with A, and the next one (A now cached) does not wait again.
    let started = Instant::now();
    assert_eq!(dns.resolve("silent6.test").await.unwrap(), vec![ip("10.0.0.1")]);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(190) && took < Duration::from_millis(1500), "{took:?}");
    let started = Instant::now();
    assert_eq!(dns.resolve("silent6.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert!(started.elapsed() < Duration::from_millis(100), "{:?}", started.elapsed());
}

// ---- 7.9 leak prevention -----------------------------------------------------------

#[tokio::test]
async fn local_names_are_answered_without_asking_anyone() {
    let up = answering("10.0.0.1").await;
    let dns = Dns::new(DnsConfig { nameservers: vec![up.udp()], ipv6: true, ..base() }).unwrap();

    assert_eq!(ask(&dns, "localhost", TYPE_A).await.addrs, vec![ip("127.0.0.1")]);
    assert_eq!(ask(&dns, "app.localhost", TYPE_AAAA).await.addrs, vec![ip("::1")]);
    for name in ["printer.local", "secret.onion", "x.invalid", "1.1.168.192.in-addr.arpa", "b._dns-sd._udp.0.1.168.192.in-addr.arpa", "1.0.0.10.in-addr.arpa"] {
        for qtype in [TYPE_A, TYPE_PTR, TYPE_TXT] {
            assert_eq!(ask(&dns, name, qtype).await.rcode, RCODE_NXDOMAIN, "{name} {qtype}");
        }
    }
    for name in ["printer.local", "secret.onion"] {
        assert_eq!(dns.resolve(name).await.unwrap_err().kind(), io::ErrorKind::NotFound);
    }
    // Reverse lookups of the fake range.
    let fake = ask(&dns, "www.example.test", TYPE_A).await.addrs[0];
    let IpAddr::V4(v4) = fake else { unreachable!() };
    let [a, b, c, d] = v4.octets();
    let resp = dns.handle_query(&query(3, &format!("{d}.{c}.{b}.{a}.in-addr.arpa"), TYPE_PTR)).await.unwrap();
    let parsed = message::parse_response(&resp).unwrap();
    assert_eq!(message::read_name(&resp, parsed.question_end + 12).unwrap().0, "www.example.test");
    assert_eq!(ask(&dns, "250.255.18.198.in-addr.arpa", TYPE_PTR).await.rcode, RCODE_NXDOMAIN);
    // Questions outside class IN.
    let mut chaos = query(4, "version.bind", TYPE_TXT);
    let n = chaos.len();
    chaos[n - 2..].copy_from_slice(&3u16.to_be_bytes());
    let resp = dns.handle_query(&chaos).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().rcode, message::RCODE_NOTIMP);
    assert_eq!(up.total(), 0, "{:?}", up.names());

    // A public reverse lookup is a normal question.
    assert_eq!(ask(&dns, "8.8.8.8.in-addr.arpa", TYPE_PTR).await.rcode, RCODE_NOERROR);
    assert_eq!(up.names(), vec!["8.8.8.8.in-addr.arpa"]);

    // A nameserver-policy entry is the configuration naming a server.
    let lan = answering("192.168.1.9").await;
    let dns = Dns::new(DnsConfig {
        nameservers: vec![up.udp()],
        nameserver_policy: vec![PolicyEntry::new("+.local,+.168.192.in-addr.arpa", &[&lan.udp()])],
        ..base()
    })
    .unwrap();
    assert_eq!(dns.resolve("printer.local").await.unwrap(), vec![ip("192.168.1.9")]);
    assert_eq!(ask(&dns, "9.1.168.192.in-addr.arpa", TYPE_PTR).await.rcode, RCODE_NOERROR);
    assert_eq!(lan.names(), vec!["printer.local", "9.1.168.192.in-addr.arpa"]);
    assert_eq!(up.total(), 1);
}

#[tokio::test]
async fn hijacked_queries_are_not_forwarded_verbatim() {
    let up = answering("10.0.0.1").await;
    let dns = Dns::new(DnsConfig { nameservers: vec![up.udp()], ..base() }).unwrap();
    // A client query with an EDNS record carrying a client-subnet option.
    let mut packet = query(0x1234, "host.real.test", TYPE_A);
    packet[10..12].copy_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 11]);
    packet.extend_from_slice(&[0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2]);
    let resp = dns.handle_query(&packet).await.unwrap();
    let parsed = message::parse_response(&resp).unwrap();
    assert_eq!((parsed.id, parsed.addrs.clone()), (0x1234, vec![ip("10.0.0.1")]));

    let seen = up.seen();
    assert_eq!(seen.len(), 1);
    let raw = &seen[0].raw;
    assert_eq!(&raw[10..12], &[0, 0], "no additional records upstream");
    assert!(!raw.windows(3).any(|w| w == [192, 0, 2]), "the client subnet stays here");
    assert_eq!(raw.len(), query(0, "host.real.test", TYPE_A).len());
}

#[test]
fn the_system_resolver_is_never_used() {
    let cfg = DnsConfig { nameservers: vec!["system".into(), "system://".into()], ..base() };
    let report = cfg.validate(&DnsHooks::default());
    assert!(report.has("nameserver-unsupported") && report.has("no-usable-nameserver"));
    assert!(Dns::new(cfg).is_err());
}

// ---- 7.10 loops ---------------------------------------------------------------------

#[tokio::test]
async fn server_names_are_resolved_by_the_bootstrap_servers_only() {
    let boot = fake(|q| match q.name.as_str() {
        "ns1.test" | "ns2.test" => (Reply::Addrs(vec![ip("127.0.0.1")], 300), 0),
        // Slower than the servers, so their answers win the race.
        _ => (Reply::Nx(None), 300),
    })
    .await;
    let ns1 = answering("10.0.0.1").await;
    let other = answering("10.0.0.2").await;

    // A server by name, found through default-nameserver.
    let cfg = DnsConfig {
        nameservers: vec![format!("tcp://ns1.test:{}", ns1.port())],
        default_nameservers: vec![boot.udp()],
        ..base()
    };
    let dns = Dns::new(cfg).unwrap();
    assert_eq!(dns.resolve("www.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(boot.names(), vec!["ns1.test"]);
    assert_eq!(ns1.names(), vec!["www.test"]);

    // A policy entry that would send the server's own name to the server:
    // reported, and the server's address still comes from the bootstrap.
    let cfg = DnsConfig {
        nameservers: vec![other.udp()],
        default_nameservers: vec![boot.udp()],
        nameserver_policy: vec![PolicyEntry::new("+.test", &[&format!("tcp://ns2.test:{}", ns1.port())])],
        ..base()
    };
    assert!(cfg.validate(&DnsHooks::default()).has("server-names-itself"));
    let dns = Dns::new(cfg).unwrap();
    let started = Instant::now();
    assert_eq!(dns.resolve("mail.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(boot.names(), vec!["ns1.test", "ns2.test"]);
    assert_eq!(ns1.names(), vec!["www.test", "mail.test"]);
    assert_eq!(other.total(), 0);

    // No default-nameserver: the servers given by IP stand in; the server
    // by name is never asked about itself.
    let cfg = DnsConfig { nameservers: vec![format!("tcp://ns1.test:{}", ns1.port()), boot.udp()], ..base() };
    assert!(!cfg.validate(&DnsHooks::default()).has("bootstrap-builtin"));
    let dns = Dns::new(cfg).unwrap();
    assert_eq!(dns.resolve("x.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(ns1.asked("x.test", TYPE_A), 1);
    assert_eq!(ns1.asked("ns1.test", TYPE_A), 0);
    assert_eq!(boot.asked("ns1.test", TYPE_A), 2);

    // An unreachable bootstrap fails the lookup quickly instead of looping.
    let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let dns = Dns::new(DnsConfig {
        nameservers: vec![format!("tcp://ns1.test:{}", ns1.port())],
        default_nameservers: vec![format!("udp://{dead}")],
        ..base()
    })
    .unwrap();
    let started = Instant::now();
    let err = dns.resolve("y.test").await.unwrap_err();
    assert!(err.to_string().contains("cannot resolve nameserver ns1.test"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn a_proxy_resolved_through_itself_is_a_loop() {
    let (main, psn) = (answering("10.0.0.1").await, answering("10.0.0.2").await);
    let cfg = || DnsConfig {
        respect_rules: true,
        nameservers: vec![main.udp()],
        proxy_server_nameservers: vec![psn.udp()],
        ..base()
    };

    // Wrong: the dialer finds its proxy with `resolve`, which needs the
    // dialer again.
    let dialer = Dialer::new(Before::ResolveMain("proxy.test"), true);
    let dns = with_dialer(cfg(), &dialer, false);
    let started = Instant::now();
    let err = dns.resolve("www.test").await.unwrap_err();
    assert!(started.elapsed() < Duration::from_millis(500), "{:?}", started.elapsed());
    let text = err.to_string();
    assert!(text.contains("DNS resolution loop") && text.contains("proxy.test (A) needs proxy.test (A)"), "{text}");
    assert_eq!(main.total(), 0);

    // An ever longer chain is cut off as well.
    let dialer = Dialer::new(Before::FreshName, true);
    let dns = with_dialer(cfg(), &dialer, false);
    let started = Instant::now();
    let err = dns.resolve("www.test").await.unwrap_err();
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(err.to_string().contains("nested too deeply"), "{err}");
    assert!(dialer.fresh.load(Ordering::SeqCst) <= MAX_DEPTH);
    assert_eq!(main.total(), 0);

    // Right: the proxy's name comes from proxy-server-nameserver, directly.
    let dialer = Dialer::new(Before::ResolveProxyServer("proxy.test"), true);
    let dns = with_dialer(cfg(), &dialer, false);
    assert_eq!(dns.resolve("www.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(psn.names(), vec!["proxy.test"]);
    assert_eq!(main.names(), vec!["www.test"]);

}

// ---- 7.11 cache -------------------------------------------------------------------------

#[tokio::test]
async fn cache_honours_ttl_floor_ceiling_and_soa() {
    let up = fake(|q| {
        let reply = match q.name.as_str() {
            "t60.real.test" => Reply::Addrs(vec![ip("10.0.0.1")], 60),
            "t2.test" => Reply::Addrs(vec![ip("10.0.0.2")], 2),
            "day.test" => Reply::Addrs(vec![ip("10.0.0.3")], 86_400),
            "nx.test" => Reply::Nx(Some((900, 60))),
            "nxbare.test" => Reply::Nx(None),
            "nodata.test" => Reply::NoData(Some((20, 3600))),
            _ => Reply::Addrs(vec![ip("10.0.0.9")], 300),
        };
        (reply, 0)
    })
    .await;
    let dns = Dns::new(DnsConfig { nameservers: vec![up.udp()], ..base() }).unwrap();
    let a = |name: &str| up.asked(name, TYPE_A);

    // The TTL handed to the client counts down with the cache.
    assert_eq!(ask(&dns, "t60.real.test", TYPE_A).await.min_ttl, Some(60));
    dns.advance_clock(Duration::from_secs(20));
    assert_eq!(ask(&dns, "t60.real.test", TYPE_A).await.min_ttl, Some(40));
    assert_eq!(a("t60.real.test"), 1);
    dns.advance_clock(Duration::from_secs(41));
    assert_eq!(ask(&dns, "t60.real.test", TYPE_A).await.min_ttl, Some(60));
    assert_eq!(a("t60.real.test"), 2, "expired, asked again");

    async fn all(dns: &Dns) {
        for name in ["t2.test", "day.test", "nx.test", "nxbare.test", "nodata.test"] {
            let _ = dns.resolve(name).await;
        }
    }
    all(&dns).await;
    let counts = || ["t2.test", "day.test", "nx.test", "nxbare.test", "nodata.test"].map(a);
    // 9 s: everything still cached (floor of 10 s for the 2-second TTL).
    dns.advance_clock(Duration::from_secs(9));
    all(&dns).await;
    assert_eq!(counts(), [1, 1, 1, 1, 1]);
    // 21 s: the floor and the SOA-given 20 s of NODATA are over.
    dns.advance_clock(Duration::from_secs(12));
    all(&dns).await;
    assert_eq!(counts(), [2, 1, 1, 1, 2]);
    // 31 s (10 s after the re-asks): the default negative TTL (30 s) is over.
    dns.advance_clock(Duration::from_secs(10));
    all(&dns).await;
    assert_eq!(counts(), [3, 1, 1, 2, 2]);
    // 61 s: the SOA's MINIMUM (60 s) for the NXDOMAIN is over.
    dns.advance_clock(Duration::from_secs(30));
    all(&dns).await;
    assert_eq!(counts()[2], 2);
    // An hour later the day-long TTL has hit the ceiling.
    dns.advance_clock(Duration::from_secs(3600));
    all(&dns).await;
    assert_eq!(counts()[1], 2);

    let stats = dns.stats().main;
    assert!(stats.negative_insertions >= 5, "{stats:?}");
    assert!(stats.hits > 0 && stats.expired > 0, "{stats:?}");
    assert_eq!(stats.upstream_queries as usize, up.total());
}

#[tokio::test]
async fn cache_is_bounded() {
    let up = answering("10.0.0.1").await;
    let dns = Dns::new(DnsConfig {
        nameservers: vec![up.udp()],
        cache: CacheConfig { size: 2, ..CacheConfig::default() },
        ..base()
    })
    .unwrap();
    for name in ["a.test", "b.test", "c.test"] {
        dns.resolve(name).await.unwrap();
    }
    let stats = dns.stats().main;
    assert_eq!((stats.entries, stats.capacity, stats.evictions), (2, 2, 1));
    dns.resolve("a.test").await.unwrap();
    assert_eq!(up.asked("a.test", TYPE_A), 2, "the oldest entry was evicted");
    dns.resolve("c.test").await.unwrap();
    assert_eq!(up.asked("c.test", TYPE_A), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identical_questions_in_flight_are_sent_once() {
    let up = fake(|_| (Reply::Addrs(vec![ip("10.0.0.1")], 300), 200)).await;
    let dns = Dns::new(DnsConfig { nameservers: vec![up.udp()], ..base() }).unwrap();
    let n: u16 = 25;
    let mut tasks: Vec<tokio::task::JoinHandle<io::Result<Vec<IpAddr>>>> = Vec::new();
    for _ in 0..n {
        let dns = dns.clone();
        tasks.push(tokio::spawn(async move { dns.resolve("same.test").await }));
    }
    for i in 0..n {
        let dns = dns.clone();
        tasks.push(tokio::spawn(async move {
            let resp = dns.handle_query(&query(i, "same.real.test", TYPE_A)).await.unwrap();
            let parsed = message::parse_response(&resp).unwrap();
            assert_eq!(parsed.id, i);
            Ok(parsed.addrs)
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap().unwrap(), vec![ip("10.0.0.1")]);
    }
    assert_eq!(up.asked("same.test", TYPE_A), 1);
    assert_eq!(up.asked("same.real.test", TYPE_A), 1);
    let stats = dns.stats().main;
    assert_eq!(stats.upstream_queries, 2);
    assert_eq!(stats.coalesced, 2 * (n as u64 - 1), "{stats:?}");
}

// ---- 7.12 network change ------------------------------------------------------------

#[tokio::test]
async fn network_change_drops_answers_but_keeps_fake_addresses() {
    let boot = fake(|_| (Reply::Addrs(vec![ip("127.0.0.1")], 300), 0)).await;
    let ns = fake(|q| {
        let delay = if q.name == "slow.test" { 300 } else { 0 };
        (Reply::Addrs(vec![ip("10.0.0.1")], 300), delay)
    })
    .await;
    let psn = answering("10.0.0.2").await;
    let dns = Dns::new(DnsConfig {
        nameservers: vec![format!("tcp://ns.test:{}", ns.port())],
        default_nameservers: vec![boot.udp()],
        proxy_server_nameservers: vec![psn.udp()],
        ..base()
    })
    .unwrap();

    dns.resolve("www.test").await.unwrap();
    dns.resolve_proxy_server("node.test").await.unwrap();
    let fake = ask(&dns, "app.example.test", TYPE_A).await.addrs[0];
    dns.resolve("www.test").await.unwrap();
    assert_eq!((ns.asked("www.test", TYPE_A), boot.total()), (1, 1));

    // A question on its way when the network changes.
    let slow = {
        let dns = dns.clone();
        tokio::spawn(async move { dns.resolve("slow.test").await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;

    dns.on_network_change();
    let stats = dns.stats();
    assert_eq!((stats.network_changes, stats.main.entries, stats.main.flushes), (1, 0, 1));
    assert_eq!(stats.proxy_server.unwrap().entries, 0);

    // The answer arrives, is delivered, and is not remembered.
    assert_eq!(slow.await.unwrap().unwrap(), vec![ip("10.0.0.1")]);
    dns.resolve("slow.test").await.unwrap();
    assert_eq!(ns.asked("slow.test", TYPE_A), 2);

    // Asked again: the answers, and the server's own address.
    dns.resolve("www.test").await.unwrap();
    dns.resolve_proxy_server("node.test").await.unwrap();
    assert_eq!(ns.asked("www.test", TYPE_A), 2);
    assert_eq!(psn.asked("node.test", TYPE_A), 2);
    assert_eq!(boot.asked("ns.test", TYPE_A), 2);

    // The fake address still stands for its name, and is handed out again.
    assert_eq!(dns.fake_to_domain(fake).as_deref(), Some("app.example.test"));
    assert_eq!(ask(&dns, "app.example.test", TYPE_A).await.addrs, vec![fake]);
    assert_eq!(dns.stats().fake_ipv4, 1);
}

// ---- 7.13 IPv6 policy ------------------------------------------------------------------

#[tokio::test]
async fn ipv6_policy_proxy_direct_disabled() {
    let up = answering("10.0.0.1").await;
    let make = |policy: Option<Ipv6Policy>, ipv6: bool| {
        Dns::new(DnsConfig { nameservers: vec![up.udp()], ipv6_policy: policy, ipv6, ..base() }).unwrap()
    };

    // Disabled: no AAAA anywhere, and nobody is asked for one.
    let dns = make(Some(Ipv6Policy::Disabled), true);
    assert_eq!(dns.ipv6_policy(), Ipv6Policy::Disabled);
    for name in ["www.example.test", "nas.real.test"] {
        let r = ask(&dns, name, TYPE_AAAA).await;
        assert_eq!((r.rcode, r.addrs.len()), (RCODE_NOERROR, 0), "{name}");
    }
    assert_eq!(ask(&dns, "localhost", TYPE_AAAA).await.addrs.len(), 0);
    assert_eq!(dns.resolve("v4only.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(up.seen().iter().filter(|s| s.qtype == TYPE_AAAA).count(), 0);
    assert_eq!(up.names(), vec!["v4only.test"]);

    // Proxy without an IPv6 fake range: names with fake addresses get no
    // AAAA (so applications stay on the fake IPv4 address); others the real one.
    let dns = make(None, true);
    assert_eq!(dns.ipv6_policy(), Ipv6Policy::Proxy);
    assert!(ask(&dns, "www.example.test", TYPE_AAAA).await.addrs.is_empty());
    assert_eq!(ask(&dns, "nas.real.test", TYPE_AAAA).await.addrs, vec![ip("2001:db8::1")]);
    assert_eq!(up.asked("www.example.test", TYPE_AAAA), 0);

    // Direct: the real AAAA for every name, also those with fake IPv4.
    let dns = make(Some(Ipv6Policy::Direct), false);
    assert_eq!(ask(&dns, "www.example.test", TYPE_AAAA).await.addrs, vec![ip("2001:db8::1")]);
    assert!(dns.is_fake_ip(ask(&dns, "www.example.test", TYPE_A).await.addrs[0]));
    assert_eq!(up.asked("www.example.test", TYPE_AAAA), 1);
    let both = dns.resolve("dual.test").await.unwrap();
    assert_eq!(both[0], ip("10.0.0.1"));

    // The old boolean still maps as before.
    assert_eq!(make(None, false).ipv6_policy(), Ipv6Policy::Disabled);
}

// ---- Configuration ------------------------------------------------------------------------

#[test]
fn validate_reports_what_does_not_take_effect() {
    let none = DnsHooks::default();
    let check = |cfg: DnsConfig, hooks: &DnsHooks, blocking: &[&str], warnings: &[&str]| {
        let report = cfg.validate(hooks);
        for code in blocking {
            assert!(report.blocking.iter().any(|p| p.code == *code), "{code} not blocking in {report:#?}");
        }
        for code in warnings {
            assert!(report.warnings.iter().any(|p| p.code == *code), "{code} not a warning in {report:#?}");
        }
        assert_eq!(Dns::with_hooks(cfg, hooks.clone()).is_ok(), report.is_usable());
        report
    };
    let lit = |s: &str| vec![s.to_string()];

    let r = check(base(), &none, &[], &[]);
    assert!(r.blocking.is_empty() && r.warnings.is_empty(), "{r:#?}");
    check(DnsConfig { nameservers: vec![], ..base() }, &none, &[], &["builtin-nameservers"]);
    check(DnsConfig { nameservers: lit("198.18.0.53"), ..base() }, &none, &["nameserver-in-fake-ip-range", "no-usable-nameserver"], &[]);
    check(DnsConfig { fake_ip_range: "127.0.0.0/16".into(), ..base() }, &none, &["fake-ip-range-reserved"], &[]);
    check(DnsConfig { fake_ip_range: "10.0.0.0/16".into(), ..base() }, &none, &[], &["fake-ip-range-overlaps-local"]);
    check(DnsConfig { fake_ip_range: "bogus".into(), ..base() }, &none, &["fake-ip-range-invalid"], &[]);
    check(DnsConfig { fake_ip_range6: Some("fdfe::/64".into()), ..base() }, &none, &[], &["fake-ip-range6-unused"]);
    check(
        DnsConfig { fake_ip_range6: Some("2001:db8::/64".into()), ipv6_policy: Some(Ipv6Policy::Proxy), ..base() },
        &none,
        &[],
        &["fake-ip-range6-not-local"],
    );
    check(DnsConfig { fake_ip_range6: Some("::1/64".into()), ..base() }, &none, &["fake-ip-range6-invalid"], &[]);
    check(DnsConfig { nameservers: lit("tls://dot.test"), ..base() }, &none, &[], &["bootstrap-builtin"]);
    check(
        DnsConfig { nameservers: lit("tls://dot.test"), default_nameservers: lit("tls://boot.test"), ..base() },
        &none,
        &[],
        &["default-nameserver-not-ip", "bootstrap-builtin"],
    );
    check(DnsConfig { nameservers: lit("1.2.3.4#h3=true&ecs=1.2.3.0/24"), ..base() }, &none, &[], &["nameserver-option-ignored"]);
    check(DnsConfig { fallback: lit("8.8.8.8"), ..base() }, &none, &[], &["fallback-geoip-unavailable"]);
    check(DnsConfig { fallback: lit("quic://x.test"), ..base() }, &none, &[], &["fallback-unusable", "nameserver-unsupported"]);
    check(
        DnsConfig {
            fallback_filter: FallbackFilterConfig { ipcidr: lit("240.0.0.0/4"), ..FallbackFilterConfig::default() },
            ..base()
        },
        &none,
        &[],
        &["fallback-filter-unused"],
    );
    check(
        DnsConfig {
            fallback: lit("8.8.8.8"),
            fallback_filter: FallbackFilterConfig { geoip: false, ipcidr: lit("not-a-range"), ..FallbackFilterConfig::default() },
            ..base()
        },
        &none,
        &[],
        &["fallback-filter-ipcidr-invalid"],
    );
    check(
        DnsConfig { nameserver_policy: vec![PolicyEntry::new("geosite:nope", &["1.1.1.1"])], ..base() },
        &sets_hooks(),
        &[],
        &["domain-set-missing"],
    );
    check(
        DnsConfig { nameserver_policy: vec![PolicyEntry::new(" , ", &["1.1.1.1"])], ..base() },
        &none,
        &[],
        &["policy-key-empty"],
    );
    check(
        DnsConfig { fake_ip_filter: lit("rule-set:Mine"), ..base() },
        &none,
        &[],
        &["domain-set-unsupported"],
    );
    check(
        DnsConfig { proxy_server_nameserver_policy: vec![PolicyEntry::new("+.a.test", &["1.1.1.1"])], ..base() },
        &none,
        &[],
        &["proxy-server-policy-unused"],
    );
    check(
        DnsConfig { proxy_server_nameservers: lit("1.1.1.1#Node"), ..base() },
        &none,
        &["proxy-server-nameserver-unusable"],
        &["nameserver-must-be-direct"],
    );
    let dialer: Arc<dyn UpstreamDialer> = Dialer::new(Before::Nothing, false);
    let with = DnsHooks { dialer: Some(dialer), ..DnsHooks::default() };
    check(DnsConfig { respect_rules: true, ..base() }, &with, &["respect-rules-needs-proxy-server-nameserver"], &[]);
    let r = check(DnsConfig { respect_rules: true, proxy_server_nameservers: lit("1.1.1.1"), ..base() }, &with, &[], &[]);
    assert!(r.is_usable());
    // Validation and building never touch the network: none of these names exist.
}

#[test]
fn the_dns_section_reads_with_mihomo_key_names() {
    let yaml = r#"
enable: true
ipv6: true
ipv6-policy: Direct
enhanced-mode: redir-host
listen: 0.0.0.0:1053
respect-rules: true
fake-ip-range: 198.18.0.1/16
fake-ip-range6: fdfe:dcba:9876::1/64
fake-ip-filter-mode: blacklist
fake-ip-filter: ["+.corp.test", "geosite:private"]
default-nameserver: [223.5.5.5, 119.29.29.29]
nameserver: [https://doh.test/dns-query, 1.2.3.4]
fallback: tls://dot.test
fallback-filter:
  geoip: false
  ipcidr: [240.0.0.0/4]
  domain: ["+.blocked.test"]
  geosite: gfw
nameserver-policy:
  "geosite:cn,private": [114.114.114.114]
  "+.corp.test": 10.0.0.53
  "rule-set:Mine": [1.1.1.1, 8.8.8.8]
proxy-server-nameserver: [223.6.6.6]
proxy-server-nameserver-policy:
  "+.node.test": 9.9.9.9
cache-algorithm: arc
"#;
    let raw: RawDnsConfig = serde_yaml_ng::from_str(yaml).unwrap();
    let (cfg, notes) = raw.to_config();
    assert_eq!(cfg.nameservers, vec!["https://doh.test/dns-query", "1.2.3.4"]);
    assert_eq!(cfg.default_nameservers, vec!["223.5.5.5", "119.29.29.29"]);
    assert_eq!(cfg.fallback, vec!["tls://dot.test"]);
    assert_eq!(cfg.fallback_filter.geoip, false);
    assert_eq!(cfg.fallback_filter.geoip_code, "CN");
    assert_eq!(cfg.fallback_filter.geosite, vec!["gfw"]);
    assert_eq!(cfg.effective_ipv6_policy(), Ipv6Policy::Direct);
    assert_eq!(cfg.fake_ip_range6.as_deref(), Some("fdfe:dcba:9876::1/64"));
    assert!(cfg.fake_ip_filter.contains(&"+.corp.test".to_string()) && cfg.fake_ip_filter.contains(&"*.lan".to_string()));
    assert!(cfg.respect_rules);
    let keys: Vec<&str> = cfg.nameserver_policy.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, vec!["geosite:cn,private", "+.corp.test", "rule-set:Mine"], "order kept");
    assert_eq!(cfg.nameserver_policy[1].servers, vec!["10.0.0.53"]);
    assert_eq!(cfg.nameserver_policy[2].servers, vec!["1.1.1.1", "8.8.8.8"]);
    assert_eq!(cfg.proxy_server_nameservers, vec!["223.6.6.6"]);
    assert_eq!(cfg.proxy_server_nameserver_policy[0].servers, vec!["9.9.9.9"]);
    let codes: Vec<&str> = notes.iter().map(|n| n.code).collect();
    assert!(codes.contains(&"enhanced-mode-ignored") && codes.contains(&"listen-ignored"), "{codes:?}");
    assert!(notes.iter().any(|n| n.code == "unknown-key" && n.message.contains("cache-algorithm")));

    // Whitelist mode replaces the default filter; a missing section is the default.
    let raw: RawDnsConfig = serde_yaml_ng::from_str("fake-ip-filter-mode: whitelist\nfake-ip-filter: +.only.test\n").unwrap();
    let (cfg, _) = raw.to_config();
    assert_eq!((cfg.fake_ip_filter_mode, cfg.fake_ip_filter), (FakeIpFilterMode::Whitelist, vec!["+.only.test".to_string()]));
    let (cfg, notes) = RawDnsConfig::default().to_config();
    assert_eq!(cfg.nameservers, DnsConfig::default().nameservers);
    assert!(notes.iter().any(|n| n.code == "builtin-nameservers"));
    assert!(serde_yaml_ng::from_str::<RawDnsConfig>("ipv6-policy: sometimes").is_err());
}

#[tokio::test]
async fn whitelist_mode_fakes_only_listed_names() {
    let up = answering("10.0.0.1").await;
    let dns = Dns::with_hooks(
        DnsConfig {
            nameservers: vec![up.udp()],
            fake_ip_filter_mode: FakeIpFilterMode::Whitelist,
            fake_ip_filter: vec!["+.proxied.test".into(), "geosite:gfw".into()],
            ..DnsConfig::default()
        },
        sets_hooks(),
    )
    .unwrap();
    assert!(dns.is_fake_ip(ask(&dns, "a.proxied.test", TYPE_A).await.addrs[0]));
    assert!(dns.is_fake_ip(ask(&dns, "gfw.test", TYPE_A).await.addrs[0]));
    assert_eq!(ask(&dns, "other.test", TYPE_A).await.addrs, vec![ip("10.0.0.1")]);
    assert_eq!(up.names(), vec!["other.test"]);
}
