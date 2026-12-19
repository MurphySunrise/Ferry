use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::message::{self, Query, Question, CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA};
use super::*;

const TYPE_TXT: u16 = 16;

/// What the fake upstream says for a question: rcode and addresses.
fn zone(q: &Query) -> (u8, Vec<IpAddr>) {
    let name = q.question.name.as_str();
    match (name, q.question.qtype) {
        ("missing.example", _) => (RCODE_NXDOMAIN, vec![]),
        (_, TYPE_A) => (RCODE_NOERROR, vec!["93.184.216.34".parse().unwrap(), "93.184.216.35".parse().unwrap()]),
        (_, TYPE_AAAA) => (RCODE_NOERROR, vec!["2001:db8::1".parse().unwrap()]),
        _ => (RCODE_NOERROR, vec![]),
    }
}

struct TestUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

async fn spawn_upstream() -> TestUpstream {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let Some(q) = message::parse_query(&buf[..n]) else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            let (rcode, addrs) = zone(&q);
            let resp = message::build_response(&buf[..n], &q, rcode, &addrs, 300);
            let _ = socket.send_to(&resp, from).await;
        }
    });
    TestUpstream { addr, hits }
}

fn dns_with(upstream: SocketAddr, ipv6: bool) -> Arc<Dns> {
    Dns::new(DnsConfig {
        nameservers: vec![format!("udp://{upstream}")],
        fake_ip_filter: vec!["*.lan".into(), "+.real.example".into()],
        ipv6,
        ..DnsConfig::default()
    })
    .unwrap()
}

fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    message::build_query(id, &Question { name: name.into(), qtype, qclass: CLASS_IN }).unwrap()
}

#[tokio::test]
async fn resolve_asks_upstream_once_then_uses_cache() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, false);
    let first = dns.resolve("Www.Example.COM.").await.unwrap();
    assert_eq!(first, vec!["93.184.216.34".parse::<IpAddr>().unwrap(), "93.184.216.35".parse().unwrap()]);
    assert_eq!(dns.resolve("www.example.com").await.unwrap(), first);
    assert_eq!(up.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn resolve_with_ttl_reports_what_is_left_of_the_ttl() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, false);
    // The fake upstream answers with a TTL of 300 s.
    let (addrs, ttl) = dns.resolve_with_ttl("ttl.example").await.unwrap();
    assert_eq!(addrs.len(), 2);
    assert_eq!(ttl, Some(Duration::from_secs(300)));
    // From the cache: what is left, never more.
    let (_, ttl) = dns.resolve_with_ttl("ttl.example").await.unwrap();
    assert!(ttl.is_some_and(|t| t <= Duration::from_secs(300) && t >= Duration::from_secs(298)), "{ttl:?}");
    // Through the trait the proxy dialer uses.
    let resolver = dns.proxy_server_resolver();
    let (_, ttl) = resolver.resolve_with_ttl("ttl.example").await.unwrap();
    assert!(ttl.is_some());
    // Answered locally: no TTL.
    assert_eq!(dns.resolve_with_ttl("10.1.2.3").await.unwrap().1, None);
    assert_eq!(dns.resolve_with_ttl("localhost").await.unwrap().1, None);
}

#[tokio::test]
async fn resolve_shortcuts_and_errors() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, false);
    assert_eq!(dns.resolve("10.1.2.3").await.unwrap(), vec!["10.1.2.3".parse::<IpAddr>().unwrap()]);
    assert_eq!(dns.resolve("[::1]").await.unwrap(), vec!["::1".parse::<IpAddr>().unwrap()]);
    assert_eq!(dns.resolve("localhost").await.unwrap(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    assert_eq!(up.hits.load(Ordering::SeqCst), 0);
    let err = dns.resolve("missing.example").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[tokio::test]
async fn resolve_with_ipv6_returns_v4_first() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, true);
    // The preferred family (IPv4) comes back at once; IPv6 only if it is
    // already there as well.
    let addrs = dns.resolve("dual.example").await.unwrap();
    assert!(addrs.len() >= 2 && addrs[0].is_ipv4() && addrs[1].is_ipv4());
    // Both lookups were sent and both answers end up in the cache.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(up.hits.load(Ordering::SeqCst), 2);
    let addrs = dns.resolve("dual.example").await.unwrap();
    assert_eq!(addrs.len(), 3);
    assert!(addrs[0].is_ipv4() && addrs[1].is_ipv4() && addrs[2].is_ipv6());
    assert_eq!(up.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_query_gets_a_stable_fake_address() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, false);
    let packet = query(0xbeef, "WwW.Example.com", TYPE_A);
    let resp = dns.handle_query(&packet).await.unwrap();
    let parsed = message::parse_response(&resp).unwrap();
    assert_eq!(parsed.id, 0xbeef);
    assert_eq!(parsed.rcode, RCODE_NOERROR);
    assert_eq!(parsed.min_ttl, Some(1));
    assert_eq!(parsed.addrs.len(), 1);
    let fake = parsed.addrs[0];
    // The question comes back exactly as the client spelled it.
    assert_eq!(&resp[12..packet.len()], &packet[12..]);
    assert!(dns.is_fake_ip(fake));
    assert_eq!(dns.fake_to_domain(fake).as_deref(), Some("www.example.com"));

    // Asking again, in another spelling, gives the same address.
    let again = dns.handle_query(&query(1, "www.EXAMPLE.com", TYPE_A)).await.unwrap();
    assert_eq!(message::parse_response(&again).unwrap().addrs, vec![fake]);
    // Nothing went upstream.
    assert_eq!(up.hits.load(Ordering::SeqCst), 0);

    assert!(!dns.is_fake_ip("198.18.0.1".parse().unwrap()));
    assert!(!dns.is_fake_ip("198.18.0.2".parse().unwrap()));
    assert!(!dns.is_fake_ip("8.8.8.8".parse().unwrap()));
    assert!(dns.is_fake_ip("::ffff:198.18.0.3".parse().unwrap()));
    assert_eq!(dns.fake_to_domain("198.18.200.200".parse().unwrap()), None);
    assert_eq!(dns.fake_gateway(), Ipv4Addr::new(198, 18, 0, 1));
    assert_eq!(dns.fake_dns_address(), Ipv4Addr::new(198, 18, 0, 2));
}

#[tokio::test]
async fn filtered_and_dotless_names_get_real_answers() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, false);
    for (i, name) in ["Router.LAN", "a.b.real.example", "printer"].into_iter().enumerate() {
        let packet = query(100 + i as u16, name, TYPE_A);
        let resp = dns.handle_query(&packet).await.unwrap();
        let parsed = message::parse_response(&resp).unwrap();
        assert_eq!(parsed.id, 100 + i as u16);
        assert_eq!(parsed.addrs[0], "93.184.216.34".parse::<IpAddr>().unwrap(), "{name}");
        assert!(!dns.is_fake_ip(parsed.addrs[0]));
        assert_eq!(&resp[12..packet.len()], &packet[12..], "question spelling for {name}");
    }
    assert_eq!(up.hits.load(Ordering::SeqCst), 3);
    // Cached: a new id is patched in, no new upstream query.
    let resp = dns.handle_query(&query(7, "router.lan", TYPE_A)).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().id, 7);
    assert_eq!(up.hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn aaaa_and_https_are_suppressed_for_fake_names() {
    let up = spawn_upstream().await;
    for ipv6 in [false, true] {
        let dns = dns_with(up.addr, ipv6);
        for qtype in [TYPE_AAAA, message::TYPE_HTTPS, message::TYPE_SVCB] {
            let resp = dns.handle_query(&query(3, "www.example.com", qtype)).await.unwrap();
            let parsed = message::parse_response(&resp).unwrap();
            assert_eq!(parsed.rcode, RCODE_NOERROR);
            assert!(parsed.addrs.is_empty());
        }
    }
    assert_eq!(up.hits.load(Ordering::SeqCst), 0);

    // A filtered name: AAAA is real only when ipv6 is on.
    let dns = dns_with(up.addr, false);
    let resp = dns.handle_query(&query(4, "nas.lan", TYPE_AAAA)).await.unwrap();
    assert!(message::parse_response(&resp).unwrap().addrs.is_empty());
    assert_eq!(up.hits.load(Ordering::SeqCst), 0);
    let dns = dns_with(up.addr, true);
    let resp = dns.handle_query(&query(5, "nas.lan", TYPE_AAAA)).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().addrs, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
    assert_eq!(up.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn other_types_are_forwarded_and_junk_is_dropped() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, false);
    let resp = dns.handle_query(&query(9, "www.example.com", TYPE_TXT)).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().rcode, RCODE_NOERROR);
    assert_eq!(up.hits.load(Ordering::SeqCst), 1);

    // NXDOMAIN passes through.
    let resp = dns.handle_query(&query(10, "missing.example", TYPE_TXT)).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().rcode, RCODE_NXDOMAIN);

    // A response packet is not a query.
    assert!(dns.handle_query(&resp).await.is_none());
    assert!(dns.handle_query(&[1, 2, 3]).await.is_none());

    // Opcode 2 (STATUS) is not implemented.
    let mut status = query(11, "www.example.com", TYPE_A);
    status[2] |= 2 << 3;
    let resp = dns.handle_query(&status).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().rcode, message::RCODE_NOTIMP);
}

#[tokio::test]
async fn dead_upstream_gives_servfail() {
    // Bind then drop to get a port nothing listens on.
    let addr = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let dns = dns_with(addr, false);
    let resp = dns.handle_query(&query(1, "nas.lan", TYPE_A)).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().rcode, message::RCODE_SERVFAIL);
    assert!(dns.resolve("www.example.com").await.is_err());
    // Fake answers do not need the upstream.
    let resp = dns.handle_query(&query(2, "www.example.com", TYPE_A)).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().addrs.len(), 1);
}

#[tokio::test]
async fn truncated_udp_answer_is_retried_over_tcp() {
    // One port, both protocols: UDP always says "truncated", TCP has the answer.
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, udp);
        }
    };
    let addr = tcp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            let q = message::parse_query(&buf[..n]).unwrap();
            let mut resp = message::build_response(&buf[..n], &q, RCODE_NOERROR, &[], 0);
            resp[2] |= 0x02; // TC
            let _ = udp.send_to(&resp, from).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = tcp.accept().await {
            let len = conn.read_u16().await.unwrap() as usize;
            let mut packet = vec![0u8; len];
            conn.read_exact(&mut packet).await.unwrap();
            let q = message::parse_query(&packet).unwrap();
            let resp = message::build_response(&packet, &q, RCODE_NOERROR, &["10.9.8.7".parse().unwrap()], 60);
            conn.write_u16(resp.len() as u16).await.unwrap();
            conn.write_all(&resp).await.unwrap();
        }
    });
    let dns = dns_with(addr, false);
    assert_eq!(dns.resolve("big.example").await.unwrap(), vec!["10.9.8.7".parse::<IpAddr>().unwrap()]);

    // The same server asked over tcp:// directly.
    let dns = Dns::new(DnsConfig { nameservers: vec![format!("tcp://{addr}")], ..DnsConfig::default() }).unwrap();
    assert_eq!(dns.resolve("big.example").await.unwrap(), vec!["10.9.8.7".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn udp_server_answers_queries() {
    let up = spawn_upstream().await;
    let dns = dns_with(up.addr, false);
    let listen = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let server = dns.clone().serve_udp(listen).await.unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&query(0x4242, "www.example.com", TYPE_A), listen).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await.unwrap().unwrap();
    let parsed = message::parse_response(&buf[..n]).unwrap();
    assert_eq!(parsed.id, 0x4242);
    assert!(dns.is_fake_ip(parsed.addrs[0]));
    server.abort();
}

#[test]
fn config_validation() {
    assert!(Dns::new(DnsConfig::default()).is_ok());
    // Nothing usable.
    let err = Dns::new(DnsConfig { nameservers: vec!["dhcp://en0".into()], ..DnsConfig::default() });
    assert!(err.is_err());
    // An empty list falls back to the built-in servers.
    assert!(Dns::new(DnsConfig { nameservers: vec![], ..DnsConfig::default() }).is_ok());
    assert!(Dns::new(DnsConfig { fake_ip_range: "bogus".into(), ..DnsConfig::default() }).is_err());
    // Unusable entries are skipped, usable ones kept.
    let dns = Dns::new(DnsConfig {
        nameservers: vec!["quic://dns.example".into(), "https://dns.alidns.com/dns-query".into()],
        ..DnsConfig::default()
    })
    .unwrap();
    assert_eq!(dns.engine().main.main.servers.len(), 1);
    // The DoH host needs a plain server to be found; the built-in ones step in.
    assert_eq!(dns.engine().bootstrap.len(), 2);
}

#[test]
fn default_filter_covers_local_and_time_names() {
    let f = DomainFilter::new(&default_fake_ip_filter());
    for name in ["router.lan", "mac.local", "captive.apple.com", "time.apple.com", "0.pool.ntp.org", "stun.l.google.com"]
    {
        assert!(f.matches(name), "{name} should get a real answer");
    }
    for name in ["www.google.com", "apple.com", "github.com"] {
        assert!(!f.matches(name), "{name} should get a fake address");
    }
}

/// Talks to real public resolvers; run by hand:
/// `cargo test -p ferry-dns -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn real_resolvers() {
    for ns in ["223.5.5.5", "tcp://223.5.5.5", "https://dns.alidns.com/dns-query", "https://223.5.5.5/dns-query", "tls://dns.alidns.com"] {
        let dns = Dns::new(DnsConfig { nameservers: vec![ns.into()], ..DnsConfig::default() }).unwrap();
        let started = Instant::now();
        let first = dns.resolve("www.apple.com").await;
        let cold = started.elapsed();
        let started = Instant::now();
        let second = dns.resolve("www.baidu.com").await;
        println!("{ns}: {first:?} in {cold:?}; second lookup {second:?} in {:?}", started.elapsed());
        assert!(first.is_ok_and(|a| !a.is_empty()), "{ns} failed");
        assert!(second.is_ok_and(|a| !a.is_empty()), "{ns} failed on the second lookup");
    }
}

/// An answer that carries the right id but is about some other name.
fn answer_about_another_name(query: &[u8]) -> Vec<u8> {
    let id = u16::from_be_bytes([query[0], query[1]]);
    let other = self::query(id, "something.else.example", TYPE_A);
    let parsed = message::parse_query(&other).unwrap();
    message::build_response(&other, &parsed, RCODE_NOERROR, &["6.6.6.6".parse().unwrap()], 3600)
}

#[tokio::test]
async fn an_answer_about_another_name_is_not_taken_for_the_one_asked() {
    // Over UDP the stray answer is passed over and the real one, which
    // arrives a moment later, is used.
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&answer_about_another_name(&buf[..n]), from).await;
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let q = message::parse_query(&buf[..n]).unwrap();
            let real = message::build_response(&buf[..n], &q, RCODE_NOERROR, &["93.184.216.34".parse().unwrap()], 60);
            let _ = udp.send_to(&real, from).await;
        }
    });
    let dns = dns_with(udp_addr, false);
    assert_eq!(dns.resolve("bank.example").await.unwrap(), vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);

    // Over a stream there is only one answer; a wrong one is an error, and
    // nothing is cached under the name that was asked for.
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = tcp.accept().await {
            let len = conn.read_u16().await.unwrap() as usize;
            let mut packet = vec![0u8; len];
            conn.read_exact(&mut packet).await.unwrap();
            let resp = answer_about_another_name(&packet);
            conn.write_u16(resp.len() as u16).await.unwrap();
            conn.write_all(&resp).await.unwrap();
        }
    });
    let dns = Dns::new(DnsConfig { nameservers: vec![format!("tcp://{tcp_addr}")], ..DnsConfig::default() }).unwrap();
    let err = dns.resolve("bank.example").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let question = Question { name: "bank.example".into(), qtype: TYPE_A, qclass: CLASS_IN };
    assert!(dns.cached(&question).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_waiting_for_an_upstream_are_limited() {
    // An upstream that receives and never answers.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = dns_with(silent.local_addr().unwrap(), false);
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while silent.recv_from(&mut buf).await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let burst = 400;
    let mut tasks = Vec::new();
    for i in 0..burst {
        let dns = dns.clone();
        tasks.push(tokio::spawn(async move {
            dns.handle_query(&query(i as u16, &format!("n{i}.example.com"), TYPE_TXT)).await
        }));
    }
    // Well before the first retransmission (one second).
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(asked.load(Ordering::SeqCst), FORWARD_LIMIT, "one socket per query that got a slot");
    let mut refused = 0;
    for task in tasks {
        if task.is_finished() {
            let resp = task.await.unwrap().unwrap();
            assert_eq!(message::parse_response(&resp).unwrap().rcode, RCODE_SERVFAIL);
            refused += 1;
        } else {
            task.abort();
        }
    }
    assert_eq!(refused, burst - FORWARD_LIMIT, "the rest are answered at once");

    // Names that get fake addresses never needed a slot.
    let resp = dns.handle_query(&query(7, "www.example.com", TYPE_A)).await.unwrap();
    assert_eq!(message::parse_response(&resp).unwrap().addrs.len(), 1);
}
