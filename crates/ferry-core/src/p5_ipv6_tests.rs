//! P5 item 06: what each IPv6 policy really does, in a whole core. The
//! destinations are servers on `::1`; made-up profiles; no TUN device (what
//! TUN delivers is handed to the router as TUN would), nothing on the
//! machine is changed.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;

use ferry_common::{InboundHandler, InboundKind, Network, Session, Target};
use ferry_dns::message::{self, Question, CLASS_IN, TYPE_A, TYPE_AAAA};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::testing::*;
use super::*;
use crate::features::Phase;

/// A server on `::1` that greets each connection and counts them: a hit is
/// an IPv6 connection that Ferry made.
async fn probe6() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = stream.write_all(b"HIT").await;
            });
        }
    });
    (port, hits)
}

/// A UDP sink on `::1` that counts and echoes.
async fn sink6() -> (u16, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("[::1]:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    (port, hits)
}

/// A DNS server on loopback that answers every A question with 127.0.0.1
/// and every AAAA question with ::1.
async fn dual_stack_dns() -> String {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let Some(query) = message::parse_query(&buf[..n]) else { continue };
            let ip: IpAddr = if query.question.qtype == TYPE_AAAA { Ipv6Addr::LOCALHOST.into() } else { "127.0.0.1".parse().unwrap() };
            let reply = message::build_response(&buf[..n], &query, message::RCODE_NOERROR, &[ip], 60);
            let _ = socket.send_to(&reply, from).await;
        }
    });
    addr.to_string()
}

/// HTTP CONNECT to `[::1]:target` through the mixed port: what the probe
/// said, or how it ended.
async fn connect6(core: &Core, target: u16) -> String {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", core.mixed_port())).await else { return "no proxy".into() };
    let req = format!("CONNECT [::1]:{target} HTTP/1.1\r\nHost: [::1]:{target}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    match text.split_once("\r\n\r\n") {
        Some((head, body)) if head.contains(" 200 ") => body.to_string(),
        _ => format!("refused: {}", text.lines().next().unwrap_or_default()),
    }
}

/// SOCKS5 UDP ASSOCIATE through the mixed port, one datagram to
/// `[::1]:target`: whether an answer came back within a second.
async fn udp6(core: &Core, target: u16) -> bool {
    let mut s = TcpStream::connect(("127.0.0.1", core.mixed_port())).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.unwrap();
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut r = [0u8; 10];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r[1], 0);
    let relay = SocketAddr::new("127.0.0.1".parse().unwrap(), u16::from_be_bytes([r[8], r[9]]));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0, 4];
    packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    packet.extend_from_slice(&target.to_be_bytes());
    packet.extend_from_slice(b"ping");
    udp.send_to(&packet, relay).await.unwrap();
    let mut back = [0u8; 64];
    matches!(tokio::time::timeout(Duration::from_secs(1), udp.recv_from(&mut back)).await, Ok(Ok(_)))
}

/// A connection as TUN would hand it over, to `[::1]:port`.
async fn from_tun(core: &Arc<Core>, port: u16) -> bool {
    let (mut app, core_side) = tokio::io::duplex(4096);
    let target = Target::from(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port));
    let session = Session::new(Network::Tcp, InboundKind::Tun, "[fdfe:dcba:9876::1]:40000".parse().unwrap(), target);
    let dispatcher = core.dispatcher.clone();
    let task = tokio::spawn(async move { dispatcher.handle_tcp(Box::new(core_side), session).await });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut out)).await;
    drop(app);
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    out == b"HIT"
}

async fn answers(core: &Core, name: &str, qtype: u16) -> Vec<IpAddr> {
    let packet = message::build_query(7, &Question { name: name.into(), qtype, qclass: CLASS_IN }).unwrap();
    let reply = core.dns.handle_query(&packet).await.unwrap();
    message::parse_response(&reply).unwrap().addrs
}

async fn switch_to(core: &Arc<Core>, name: &str, yaml: String) {
    let meta = core.import_profile(Some(name.into()), None, Some(yaml)).await.unwrap();
    core.activate_profile(&meta.id).await.unwrap();
}

/// The reproduction and its fix side by side. Under the policy that used to
/// be called `disabled`, AAAA answers are empty and that is all: an IPv6
/// address literal is connected to. Under `block` it is not, by any entry.
#[tokio::test]
async fn suppressing_aaaa_does_not_stop_ipv6_and_block_does() {
    let ((p6, tcp_hits), (s6, udp_hits)) = (probe6().await, sink6().await);
    let hits = || (tcp_hits.load(Ordering::SeqCst), udp_hits.load(Ordering::SeqCst));
    let dns = dual_stack_dns().await;
    let dir = TempDir::new("p5-ipv6");
    let core = start(&dir, json!({})).await;
    // `top`: top-level lines; `policy`: the value of `dns.ipv6-policy`.
    let profile = |top: &str, policy: Option<&str>| {
        let policy = policy.map(|p| format!("  ipv6-policy: {p}\n")).unwrap_or_default();
        format!("{top}dns:\n  nameserver: ['{dns}']\n{policy}rules:\n  - MATCH,DIRECT\n")
    };

    // Every way of writing the AAAA-only policy: the old name, the new
    // name, mihomo's top-level `ipv6: false`, and saying nothing.
    for (name, top, policy) in [
        ("old-name", "", Some("disabled")),
        ("new-name", "", Some("suppress-aaaa")),
        ("top-level", "ipv6: false\n", None),
        ("default", "", None),
    ] {
        switch_to(&core, name, profile(top, policy)).await;
        assert_eq!(core.dns.ipv6_policy(), ferry_dns::Ipv6Policy::Disabled, "{name}");
        assert_eq!(core.tun_ipv6_mode(), ferry_tun::Ipv6Mode::Untouched, "{name}: TUN would add no IPv6 route");
        assert!(!core.dispatcher.ipv6_block(), "{name}");
        // The API calls it by what it does; the old field keeps its old word.
        let view = core.dns_view();
        assert_eq!((view["ipv6Policy"].as_str(), view["ipv6"]["mode"].as_str()), (Some("disabled"), Some("suppress-aaaa")), "{name}");
        assert_eq!((view["ipv6"]["aaaaSuppressed"].as_bool(), view["ipv6"]["tun"].as_str()), (Some(true), Some("untouched")));
        // And the state is "off" with the caveat spelled out, never "IPv6 disabled".
        let state = core.features().ipv6.unwrap();
        assert_eq!((state.configured, state.state), (false, Phase::Off), "{name}");
        let detail = state.detail.unwrap();
        assert!(detail.contains("只是不应答 AAAA") && detail.contains("绕过 Ferry"), "{detail}");
    }
    assert!(answers(&core, "six.test", TYPE_AAAA).await.is_empty(), "AAAA is suppressed");
    assert_eq!(answers(&core, "six.test", TYPE_A).await.len(), 1);
    // …and an IPv6 literal goes out all the same: TCP and UDP through the
    // mixed port, and what TUN would deliver if anything routed it there.
    let before = hits();
    assert_eq!(connect6(&core, p6).await, "HIT");
    assert!(udp6(&core, s6).await);
    assert!(from_tun(&core, p6).await);
    assert_eq!(hits(), (before.0 + 2, before.1 + 1), "suppress-aaaa does not stop IPv6 literals");

    // block: the same requests are refused before anything is dialled.
    switch_to(&core, "block", profile("", Some("block"))).await;
    assert_eq!(core.dns.ipv6_policy(), ferry_dns::Ipv6Policy::Block);
    assert_eq!(core.tun_ipv6_mode(), ferry_tun::Ipv6Mode::Block, "TUN takes IPv6 in and refuses it");
    assert!(core.dispatcher.ipv6_block());
    assert!(answers(&core, "six.test", TYPE_AAAA).await.is_empty(), "AAAA is suppressed under block too");
    assert_eq!(answers(&core, "six.test", TYPE_A).await.len(), 1);
    // Ferry's own lookups (for a direct connection to a name) get IPv4 only.
    let own = core.dns.resolve("own.test").await.unwrap();
    assert!(!own.is_empty() && own.iter().all(IpAddr::is_ipv4), "{own:?}");
    let before = hits();
    let started = Instant::now();
    assert!(connect6(&core, p6).await != "HIT");
    assert!(!from_tun(&core, p6).await);
    assert!(started.elapsed() < Duration::from_secs(2), "refused at once, not after a timeout");
    assert!(!udp6(&core, s6).await);
    for mode in [crate::dispatcher::Mode::Direct, crate::dispatcher::Mode::Global] {
        core.set_mode(mode);
        assert!(connect6(&core, p6).await != "HIT", "{mode:?}");
    }
    core.set_mode(crate::dispatcher::Mode::Rule);
    assert_eq!(hits(), before, "nothing IPv6 was dialled under block");
    // The refusal is in the connection list with its reason.
    let ended = core.stats.recent();
    assert!(ended.iter().any(|c| c.rule == "IPv6" && c.rule_payload == "block"), "{:?}", ended.iter().map(|c| &c.rule).collect::<Vec<_>>());
    // IPv4 still works.
    let probe4 = Probe::new().await;
    assert!(reach(&core, probe4.port).await);

    // The API and the state: block is configured; without TUN it is only
    // partly in force, and says so.
    let view = core.dns_view();
    assert_eq!((view["ipv6Policy"].as_str(), view["ipv6"]["mode"].as_str()), (Some("block"), Some("block")));
    assert_eq!((view["ipv6"]["tun"].as_str(), view["ipv6"]["destinations"].as_str()), (Some("block"), Some("refused")));
    let state = core.features().ipv6.unwrap();
    assert_eq!((state.configured, state.state), (true, Phase::Degraded), "{state:?}");
    assert!(state.reason.as_deref().unwrap().contains("TUN"), "{state:?}");

    // Back to a policy that answers AAAA: the block is lifted with it.
    switch_to(&core, "direct", profile("", Some("direct"))).await;
    assert!(!core.dispatcher.ipv6_block());
    assert_eq!(core.tun_ipv6_mode(), ferry_tun::Ipv6Mode::Capture);
    assert_eq!(connect6(&core, p6).await, "HIT");
    core.shutdown().await;
}

#[tokio::test]
async fn audit_ipv6_block_includes_proxy_servers_and_pins() {
    let dir = TempDir::new("audit-v6");
    let core = start(&dir, json!({})).await;
    let profile = |p: &str| format!("dns:\n  ipv6-policy: {p}\nrules: ['MATCH,REJECT']\n");
    switch_to(&core, "deny", profile("block")).await;
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let literal = Target::from(SocketAddr::new(ip, 443));
    let target = Target::domain("node.invalid", 443);
    for dialer in [&core.dialer, &core.direct_dialer] {
        assert!(dialer.resolve(&literal).await.is_err());
        assert!(dialer.lookup("[::1]").await.is_err());
        assert!(ferry_common::net::with_pinned_ip(ip, dialer.resolve(&target)).await.is_err());
    }
    switch_to(&core, "suppress", profile("suppress-aaaa")).await;
    assert!(core.dialer.resolve(&literal).await.is_ok());
    core.shutdown().await;
}

#[tokio::test]
async fn audit_ipv6_block_keeps_dns_off_v6_upstream() {
    let dir = TempDir::new("audit-v6-dns");
    let core = start(&dir, json!({})).await;
    let socket = UdpSocket::bind("[::1]:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let profile = format!("dns:\n  enhanced-mode: redir-host\n  nameserver: ['{addr}']\n  ipv6-policy: block\nrules: ['MATCH,REJECT']\n");
    switch_to(&core, "deny", profile).await;
    let mut packet = [0; 512];
    let attempt = core.dns.resolve("only-v4.test");
    tokio::select! {
        result = socket.recv_from(&mut packet) => panic!("unexpected upstream packet: {result:?}"),
        reply = attempt => assert!(reply.is_err()),
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("query did not finish"),
    }
    assert!(socket.try_recv_from(&mut packet).is_err());
    core.shutdown().await;
}
