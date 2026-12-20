//! The DNS layer as the core wires it: made-up profiles, fake DNS servers
//! and a recording SOCKS5 proxy on loopback, made-up names. No real
//! resolver is asked; nothing on the machine is changed.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;

use ferry_common::{InboundHandler, InboundKind, Network, Session, Target};
use ferry_dns::message::{self, Question, CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::testing::*;
use super::*;

#[path = "dns_policy_tests.rs"]
mod policy_unavailable;

// ---------------------------------------------------------------- fakes

/// One question a fake server got: name, type, over TCP.
type Seen = (String, u16, bool);

/// A DNS server on loopback (UDP and TCP on one port) that answers from a
/// function and records every question.
struct FakeDns {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl FakeDns {
    async fn new(answer: impl Fn(&str) -> Option<IpAddr> + Send + Sync + 'static) -> FakeDns {
        let answer = Arc::new(answer);
        let (tcp, udp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                break (tcp, Arc::new(udp));
            }
        };
        let port = tcp.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let reply = {
            let (answer, seen) = (answer.clone(), seen.clone());
            move |packet: &[u8], tcp: bool| -> Option<Vec<u8>> {
                let q = message::parse_query(packet)?;
                seen.lock().push((q.question.name.clone(), q.question.qtype, tcp));
                Some(match answer(&q.question.name) {
                    Some(ip) => message::build_response(packet, &q, RCODE_NOERROR, &[ip], 300),
                    None => message::build_response(packet, &q, RCODE_NXDOMAIN, &[], 0),
                })
            }
        };
        let reply = Arc::new(reply);
        {
            let reply = reply.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1500];
                while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                    if let Some(resp) = reply(&buf[..n], false) {
                        let _ = udp.send_to(&resp, from).await;
                    }
                }
            });
        }
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = tcp.accept().await {
                let reply = reply.clone();
                tokio::spawn(async move {
                    while let Ok(len) = conn.read_u16().await {
                        let mut packet = vec![0u8; len as usize];
                        if conn.read_exact(&mut packet).await.is_err() {
                            return;
                        }
                        let Some(resp) = reply(&packet, true) else { return };
                        let _ = conn.write_u16(resp.len() as u16).await;
                        let _ = conn.write_all(&resp).await;
                    }
                });
            }
        });
        FakeDns { port, seen }
    }

    /// Answers every name with `ip`.
    async fn answering(ip: &str) -> FakeDns {
        let ip: IpAddr = ip.parse().unwrap();
        FakeDns::new(move |_| Some(ip)).await
    }

    fn udp(&self) -> String {
        format!("udp://127.0.0.1:{}", self.port)
    }

    fn tcp(&self) -> String {
        format!("tcp://127.0.0.1:{}", self.port)
    }

    fn names(&self) -> Vec<String> {
        self.seen.lock().iter().map(|(name, ..)| name.clone()).collect()
    }

    fn asked(&self, name: &str) -> bool {
        self.seen.lock().iter().any(|(n, ..)| n == name)
    }
}

/// A SOCKS5 proxy on loopback that records where it was asked to connect
/// and relays to there (IP targets only).
struct Socks {
    port: u16,
    targets: Arc<Mutex<Vec<String>>>,
}

impl Socks {
    async fn new() -> Socks {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let targets: Arc<Mutex<Vec<String>>> = Arc::default();
        let record = targets.clone();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let record = record.clone();
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    conn.read_exact(&mut head).await.ok()?;
                    let mut methods = vec![0u8; head[1] as usize];
                    conn.read_exact(&mut methods).await.ok()?;
                    conn.write_all(&[5, 0]).await.ok()?;
                    let mut req = [0u8; 4];
                    conn.read_exact(&mut req).await.ok()?;
                    let ip: IpAddr = match req[3] {
                        1 => {
                            let mut a = [0u8; 4];
                            conn.read_exact(&mut a).await.ok()?;
                            a.into()
                        }
                        4 => {
                            let mut a = [0u8; 16];
                            conn.read_exact(&mut a).await.ok()?;
                            a.into()
                        }
                        _ => return None,
                    };
                    let port = conn.read_u16().await.ok()?;
                    let to = SocketAddr::new(ip, port);
                    record.lock().push(to.to_string());
                    let mut remote = TcpStream::connect(to).await.ok()?;
                    conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    let _ = tokio::io::copy_bidirectional(&mut conn, &mut remote).await;
                    Some(())
                });
            }
        });
        Socks { port, targets }
    }

    fn targets(&self) -> Vec<String> {
        self.targets.lock().clone()
    }
}

/// A loopback server on IPv6 `::1` that greets each connection.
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

/// Opens a connection through the core as `inbound` would hand it over.
async fn reach_as(core: &Arc<Core>, inbound: InboundKind, source: &str, target: Target) -> bool {
    let (mut app, core_side) = tokio::io::duplex(4096);
    let session = Session::new(Network::Tcp, inbound, source.parse().unwrap(), target);
    let dispatcher = core.dispatcher.clone();
    let task = tokio::spawn(async move { dispatcher.handle_tcp(Box::new(core_side), session).await });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut out)).await;
    drop(app);
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    out == b"HIT"
}

/// Asks the TUN-side DNS handler and returns the addresses in the answer.
async fn hijacked(core: &Core, name: &str, qtype: u16) -> Vec<IpAddr> {
    let packet = message::build_query(7, &Question { name: name.into(), qtype, qclass: CLASS_IN }).unwrap();
    let reply = core.dns.handle_query(&packet).await.unwrap();
    message::parse_response(&reply).unwrap().addrs
}

/// A `Country.mmdb` (MaxMind DB format 2.0, IPv4 tree, 24-bit records)
/// mapping `a.0.0.0/8` to a country code for each `(a, code)`.
fn mmdb(entries: &[(u8, &str)]) -> Vec<u8> {
    #[derive(Clone, Copy)]
    enum Rec {
        Node(usize),
        Empty,
        Data(usize),
    }
    let mut nodes: Vec<[Rec; 2]> = vec![[Rec::Empty, Rec::Empty]];
    let mut data = Vec::new();
    let string = |out: &mut Vec<u8>, s: &str| {
        out.push(0x40 | s.len() as u8);
        out.extend_from_slice(s.as_bytes());
    };
    for (octet, code) in entries {
        let offset = data.len();
        data.push(0xe1);
        string(&mut data, "country");
        data.push(0xe1);
        string(&mut data, "iso_code");
        string(&mut data, code);
        let mut node = 0;
        for bit in 0..8 {
            let b = ((octet >> (7 - bit)) & 1) as usize;
            if bit == 7 {
                nodes[node][b] = Rec::Data(offset);
            } else {
                node = match nodes[node][b] {
                    Rec::Node(n) => n,
                    _ => {
                        nodes.push([Rec::Empty, Rec::Empty]);
                        let n = nodes.len() - 1;
                        nodes[node][b] = Rec::Node(n);
                        n
                    }
                };
            }
        }
    }
    let count = nodes.len();
    let mut out = Vec::new();
    for node in &nodes {
        for rec in node {
            let value = match *rec {
                Rec::Node(n) => n,
                Rec::Empty => count,
                Rec::Data(offset) => count + 16 + offset,
            } as u32;
            out.extend_from_slice(&value.to_be_bytes()[1..]);
        }
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    out.push(0xe9);
    string(&mut out, "binary_format_major_version");
    out.extend_from_slice(&[0xa1, 2]);
    string(&mut out, "binary_format_minor_version");
    out.push(0xa0);
    string(&mut out, "build_epoch");
    out.extend_from_slice(&[0x01, 0x02, 0x01]);
    string(&mut out, "database_type");
    string(&mut out, "Test");
    string(&mut out, "description");
    out.push(0xe0);
    string(&mut out, "ip_version");
    out.extend_from_slice(&[0xa1, 4]);
    string(&mut out, "languages");
    out.extend_from_slice(&[0x00, 0x04]);
    string(&mut out, "node_count");
    out.push(0xc4);
    out.extend_from_slice(&(count as u32).to_be_bytes());
    string(&mut out, "record_size");
    out.extend_from_slice(&[0xa1, 24]);
    out
}

fn addrs(list: &[&str]) -> Vec<IpAddr> {
    list.iter().map(|s| s.parse().unwrap()).collect()
}

// ---------------------------------------------------------------- tests

#[test]
fn the_ipv6_policy_defaults_to_what_ferry_did_before() {
    let plan_of = |yaml: &str| crate::dns::plan(Some(&Profile::parse(yaml).unwrap())).unwrap();
    // Nothing said about IPv6: disabled, no fake IPv6 range, as before.
    let p = plan_of("rules: [MATCH,DIRECT]\n");
    assert_eq!((p.ipv6(), p.cfg.fake_ip_range6.as_deref()), (ferry_dns::Ipv6Policy::Disabled, None));
    let p = plan_of("dns: {nameserver: [223.5.5.5]}\n");
    assert_eq!((p.ipv6(), p.cfg.fake_ip_range6.as_deref()), (ferry_dns::Ipv6Policy::Disabled, None));
    // mihomo's top-level `ipv6` defaults to true and does not turn AAAA on by itself.
    let p = plan_of("ipv6: true\ndns: {nameserver: [223.5.5.5]}\n");
    assert_eq!(p.ipv6(), ferry_dns::Ipv6Policy::Disabled);
    // dns.ipv6: proxy, with the TUN device's default IPv6 network.
    let p = plan_of("dns: {ipv6: true}\n");
    assert_eq!((p.ipv6(), p.cfg.fake_ip_range6.as_deref()), (ferry_dns::Ipv6Policy::Proxy, Some(ferry_tun::DEFAULT_ADDRESS6)));
    let p = plan_of("dns: {ipv6: true, fake-ip-range6: 'fd00:1::/64'}\n");
    assert_eq!(p.cfg.fake_ip_range6.as_deref(), Some("fd00:1::/64"));
    // Top-level ipv6: false wins over dns.ipv6; ipv6-policy wins over both.
    let p = plan_of("ipv6: false\ndns: {ipv6: true, fake-ip-range6: 'fd00:1::/64'}\n");
    assert_eq!((p.ipv6(), p.cfg.fake_ip_range6.as_deref()), (ferry_dns::Ipv6Policy::Disabled, None));
    assert!(p.notes.iter().any(|n| n.code == "fake-ip-range6-unused"));
    let p = plan_of("ipv6: false\ndns: {ipv6-policy: direct}\n");
    assert_eq!((p.ipv6(), p.cfg.fake_ip_range6.as_deref()), (ferry_dns::Ipv6Policy::Direct, None));
    // The sets the section names are collected for the loader.
    let p = plan_of(
        "dns:\n  nameserver-policy: {'geosite:CN,private': 1.1.1.1, 'rule-set:Local': 2.2.2.2}\n  fallback-filter: {geosite: [gfw]}\n",
    );
    assert_eq!(p.geosite, ["cn", "gfw", "private"]);
    assert_eq!(p.rule_sets, ["Local"]);
    // An unreadable section refuses the profile instead of using defaults.
    assert!(crate::dns::plan(Some(&Profile::parse("dns: {ipv6-policy: sometimes}\n").unwrap())).is_err());
}

#[tokio::test]
async fn nameserver_policy_sends_names_to_their_entry_by_domain_geosite_and_rule_set() {
    let main = FakeDns::answering("192.0.2.1").await;
    let (a, b, c) = (
        FakeDns::answering("192.0.2.10").await,
        FakeDns::answering("192.0.2.20").await,
        FakeDns::answering("192.0.2.30").await,
    );
    let dir = TempDir::new("dns-policy");
    std::fs::write(
        dir.0.join(crate::geosite::FILE),
        crate::geosite::encode::file(&[("testsite", &[(2, "geo.test", &[])]), ("other", &[(2, "nope.test", &[])])]),
    )
    .unwrap();
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "dns:\n  default-nameserver: ['{main}']\n  nameserver: ['{main}']\n  nameserver-policy:\n    '+.corp.test': '{a}'\n    'geosite:testsite': '{b}'\n    'rule-set:local': '{c}'\n\
         rule-providers:\n  local: {{type: inline, behavior: domain, payload: ['+.inset.test']}}\nrules:\n  - MATCH,DIRECT\n",
        main = main.udp(),
        a = a.udp(),
        b = b.udp(),
        c = c.udp()
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();

    assert_eq!(core.dns.resolve("x.corp.test").await.unwrap(), addrs(&["192.0.2.10"]));
    assert_eq!(core.dns.resolve("www.geo.test").await.unwrap(), addrs(&["192.0.2.20"]));
    assert_eq!(core.dns.resolve("a.inset.test").await.unwrap(), addrs(&["192.0.2.30"]));
    assert_eq!(core.dns.resolve("plain.test").await.unwrap(), addrs(&["192.0.2.1"]));
    assert_eq!(a.names(), ["x.corp.test"]);
    assert_eq!(b.names(), ["www.geo.test"]);
    assert_eq!(c.names(), ["a.inset.test"]);
    assert_eq!(main.names(), ["plain.test"], "each name went to its entry only");
    // IPv6 is disabled by default: only A was asked.
    assert!(main.seen.lock().iter().all(|(_, qtype, _)| *qtype == TYPE_A));
    assert!(core.dns_warnings().is_empty(), "{:?}", core.dns_warnings());
    core.shutdown().await;
}

#[tokio::test]
async fn proxy_server_names_use_proxy_server_nameserver_and_respect_rules_fails_closed() {
    let (probe, socks) = (Probe::new().await, Socks::new().await);
    let main = FakeDns::answering("127.0.0.1").await;
    let ps = FakeDns::new(|name| (name == "proxy.test").then(|| "127.0.0.1".parse().unwrap())).await;
    let dir = TempDir::new("dns-respect");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxies:\n  - {{name: NODE, type: socks5, server: proxy.test, port: {sp}}}\n\
         dns:\n  respect-rules: true\n  nameserver: ['{main}']\n  proxy-server-nameserver: ['{ps}']\n\
         rules:\n  - DST-PORT,{mp},NODE\n  - DST-PORT,{pp},NODE\n  - MATCH,DIRECT\n",
        sp = socks.port,
        main = main.tcp(),
        ps = ps.udp(),
        mp = main.port,
        pp = probe.port,
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();

    // A connection through the node: its server's name came from
    // proxy-server-nameserver.
    assert!(reach(&core, probe.port).await);
    assert!(ps.asked("proxy.test"));
    assert!(!main.asked("proxy.test"), "the node's own name never goes to nameserver");

    // A lookup: the rules send the nameserver's traffic through the node.
    assert_eq!(core.dns.resolve("a.test").await.unwrap(), addrs(&["127.0.0.1"]));
    assert!(socks.targets().contains(&format!("127.0.0.1:{}", main.port)), "{:?}", socks.targets());
    assert!(main.seen.lock().iter().any(|(n, _, tcp)| n == "a.test" && *tcp));
    assert_eq!(ps.names().iter().filter(|n| *n != "proxy.test").count(), 0, "proxy-server-nameserver only for proxy servers");

    // The user's rule rejects the nameserver: the query fails, and nothing
    // reaches the server by any other way.
    core.set_custom_rules(vec![format!("DST-PORT,{},REJECT", main.port)]).await.unwrap();
    let before = main.seen.lock().len();
    let err = core.dns.resolve("b.test").await.unwrap_err();
    assert!(err.to_string().contains("被拒绝"), "{err}");
    assert_eq!(main.seen.lock().len(), before);
    assert!(!main.asked("b.test"));

    // A `#name` that names nothing usable fails closed too.
    let yaml = format!(
        "dns:\n  nameserver: ['{}#GHOST']\nrules:\n  - MATCH,DIRECT\n",
        main.tcp()
    );
    core.import_profile(Some("ghost".into()), None, Some(yaml)).await.unwrap();
    let id = core.profiles.list().into_iter().find(|p| p.name == "ghost").unwrap().id;
    core.activate_profile(&id).await.unwrap();
    assert!(core.dns.resolve("c.test").await.is_err());
    assert!(!main.asked("c.test"));
    core.shutdown().await;
}

#[tokio::test]
async fn a_rule_that_says_direct_sends_udp_queries_directly() {
    let main = FakeDns::answering("192.0.2.7").await;
    let ps = FakeDns::answering("127.0.0.1").await;
    let dir = TempDir::new("dns-direct");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "dns:\n  respect-rules: true\n  nameserver: ['{}']\n  proxy-server-nameserver: ['{}']\nrules:\n  - MATCH,DIRECT\n",
        main.udp(),
        ps.udp()
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    assert_eq!(core.dns.resolve("d.test").await.unwrap(), addrs(&["192.0.2.7"]));
    assert!(main.seen.lock().iter().any(|(n, _, tcp)| n == "d.test" && !*tcp));
    // With the core blocked nothing goes anywhere, not even DIRECT.
    core.block("测试".into());
    core.network_changed("测试");
    assert!(core.dns.resolve("e.test").await.is_err());
    assert!(!main.asked("e.test"));
    core.shutdown().await;
}

#[tokio::test]
async fn fallback_filter_uses_the_country_database() {
    let main = FakeDns::new(|name| match name {
        "home.test" => Some("1.1.1.1".parse().unwrap()),
        _ => Some("2.2.2.2".parse().unwrap()),
    })
    .await;
    let fallback = FakeDns::answering("9.9.9.9").await;
    let dir = TempDir::new("dns-fallback");
    std::fs::write(dir.0.join("Country.mmdb"), mmdb(&[(1, "CN"), (2, "US")])).unwrap();
    let db = crate::geoip::GeoIp::open(&dir.0.join("Country.mmdb")).unwrap();
    assert_eq!(db.country("1.2.3.4".parse().unwrap()).as_deref(), Some("CN"));
    assert_eq!(db.country("3.2.3.4".parse().unwrap()), None);
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "dns:\n  nameserver: ['{}']\n  fallback: ['{}']\n  fallback-filter: {{geoip: true, geoip-code: CN}}\nrules:\n  - MATCH,DIRECT\n",
        main.udp(),
        fallback.udp()
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    // In CN: the main answer stands. Elsewhere: the fallback answer.
    assert_eq!(core.dns.resolve("home.test").await.unwrap(), addrs(&["1.1.1.1"]));
    assert_eq!(core.dns.resolve("away.test").await.unwrap(), addrs(&["9.9.9.9"]));
    assert!(core.dns_state.lock().findings.iter().all(|p| p.code != "fallback-geoip-unavailable"), "{:?}", core.dns_warnings());
    core.shutdown().await;
}

#[tokio::test]
async fn blocking_dns_findings_refuse_a_profile_and_warnings_do_not() {
    let (a, b) = (Probe::new().await, Probe::new().await);
    let main = FakeDns::answering("192.0.2.1").await;
    let dir = TempDir::new("dns-blocking");
    let core = start(&dir, json!({})).await;
    let good = format!("dns:\n  nameserver: ['{}']\nrules:\n  - DST-PORT,{},DIRECT\n  - MATCH,REJECT\n", main.udp(), a.port);
    let meta = core.import_profile(None, None, Some(good)).await.unwrap();
    let running = core.dispatcher.runtime.load_full();

    for (what, dns) in [
        ("respect-rules without proxy-server-nameserver", "  respect-rules: true\n  nameserver: [1.1.1.1]\n"),
        ("no usable nameserver", "  nameserver: ['dhcp://en0', 'system']\n"),
        ("a nameserver inside the fake range", "  nameserver: [198.18.0.53]\n"),
        ("an unreadable section", "  ipv6-policy: sometimes\n"),
    ] {
        let yaml = format!("dns:\n{dns}rules:\n  - DST-PORT,{},DIRECT\n  - MATCH,DIRECT\n", b.port);
        let err = core.import_profile(Some(what.into()), None, Some(yaml)).await.err().unwrap_or_else(|| panic!("{what}"));
        assert!(err.message().contains("DNS"), "{what}: {}", err.message());
        assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "{what}");
        assert_eq!(core.active_profile().as_deref(), Some(meta.id.as_str()));
    }
    assert_eq!(core.profiles.list().len(), 1, "nothing refused was stored");
    assert!(!reach(&core, b.port).await && b.hits() == 0);

    // Warnings: the profile loads, and the load report says what does not
    // take effect.
    let yaml = format!(
        "dns:\n  enhanced-mode: redir-host\n  nameserver: ['{}', 'quic://dns.example']\n  nameserver-policy: {{'rule-set:nope': 1.1.1.1}}\nrules:\n  - DST-PORT,{},DIRECT\n  - MATCH,REJECT\n",
        main.udp(),
        b.port
    );
    let warned = core.import_profile(Some("warned".into()), None, Some(yaml)).await.unwrap();
    core.activate_profile(&warned.id).await.unwrap();
    assert!(reach(&core, b.port).await);
    let warnings = core.dns_warnings();
    let codes: Vec<&str> = core.dns_state.lock().findings.iter().map(|p| p.code).collect();
    assert_eq!(codes, ["enhanced-mode-ignored", "nameserver-unsupported", "domain-set-missing"], "{warnings:?}");
    assert_eq!(warnings.len(), 3);
    assert!(warnings.iter().all(|w| w.starts_with("DNS：")));
    core.shutdown().await;
}

#[tokio::test]
async fn a_reload_and_a_flush_keep_fake_addresses() {
    let main = FakeDns::answering("192.0.2.1").await;
    let dir = TempDir::new("dns-reload");
    let core = start(&dir, json!({})).await;
    let profile = |tag: &str| format!("dns:\n  nameserver: ['{}']\nrules:\n  - DOMAIN,{tag}.test,DIRECT\n  - MATCH,DIRECT\n", main.udp());
    core.import_profile(None, None, Some(profile("one"))).await.unwrap();
    let fake = hijacked(&core, "keep.test", TYPE_A).await;
    assert_eq!(fake.len(), 1);
    assert!(core.dns.is_fake_ip(fake[0]));
    // A real answer is cached, then dropped by a flush.
    core.dns.resolve("cached.test").await.unwrap();
    assert!(core.dns.stats().main.entries > 0);

    let other = core.import_profile(Some("two".into()), None, Some(profile("two"))).await.unwrap();
    core.activate_profile(&other.id).await.unwrap();
    assert_eq!(core.dns.fake_to_domain(fake[0]).as_deref(), Some("keep.test"), "reload keeps the mapping");
    assert_eq!(hijacked(&core, "keep.test", TYPE_A).await, fake, "and hands out the same address");

    core.dns.resolve("cached.test").await.unwrap();
    let before = core.dns.stats();
    core.network_changed("测试");
    let after = core.dns.stats();
    assert_eq!(after.main.entries, 0);
    assert_eq!(after.network_changes, before.network_changes + 1);
    assert_eq!(core.dns.fake_to_domain(fake[0]).as_deref(), Some("keep.test"), "a flush keeps it too");
    core.shutdown().await;
}

#[test]
fn network_changes_are_noticed_by_address_and_by_sleep() {
    use crate::dns::ChangeDetector;
    let fp = |entries: &[(&str, &str)]| -> crate::dns::Fingerprint {
        entries.iter().map(|(n, ip)| (n.to_string(), ip.parse().unwrap())).collect()
    };
    let t0 = Instant::now();
    let w0 = std::time::SystemTime::now();
    let mut d = ChangeDetector::default();
    let wifi = fp(&[("en0", "192.168.1.5")]);
    assert_eq!(d.observe(wifi.clone(), t0, w0), None, "the first look is not a change");
    assert_eq!(d.observe(wifi.clone(), t0 + Duration::from_secs(5), w0 + Duration::from_secs(5)), None);
    let other = fp(&[("en0", "10.0.0.9")]);
    assert!(d.observe(other.clone(), t0 + Duration::from_secs(10), w0 + Duration::from_secs(10)).is_some());
    // Slept: the wall clock ran an hour while the monotonic one ran 5 s.
    assert!(d.observe(other.clone(), t0 + Duration::from_secs(15), w0 + Duration::from_secs(3615)).is_some());
    assert_eq!(d.observe(other, t0 + Duration::from_secs(20), w0 + Duration::from_secs(3620)), None);
    // The real interfaces can be read.
    let _ = crate::dns::fingerprint();
}

#[tokio::test]
async fn ipv6_follows_the_policy_through_dns_tun_and_routing() {
    let (probe, (p6, hits6)) = (Probe::new().await, probe6().await);
    let main = FakeDns::answering("127.0.0.1").await;
    let dir = TempDir::new("dns-ipv6");
    let core = start(&dir, json!({})).await;
    let tun_source = "[fdfe:dcba:9876::1]:40000";
    let v6 = |port| Target::from(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port));

    // Default: disabled, as before. No IPv6 capture, AAAA empty.
    core.import_profile(None, None, Some(format!("dns:\n  nameserver: ['{}']\nrules:\n  - MATCH,REJECT\n", main.udp())))
        .await
        .unwrap();
    assert_eq!(core.tun_ipv6_mode(), ferry_tun::Ipv6Mode::Untouched);
    assert!(hijacked(&core, "six.test", TYPE_AAAA).await.is_empty());

    // proxy: fake IPv6 addresses from the TUN device's network; a TUN
    // connection to one is routed by the name, like IPv4.
    let yaml = format!(
        "dns:\n  ipv6: true\n  nameserver: ['{}']\nrules:\n  - DOMAIN,six.test,DIRECT\n  - MATCH,REJECT\n",
        main.udp()
    );
    let proxy = core.import_profile(Some("proxy".into()), None, Some(yaml)).await.unwrap();
    core.activate_profile(&proxy.id).await.unwrap();
    assert_eq!(core.tun_ipv6_mode(), ferry_tun::Ipv6Mode::Capture);
    assert_eq!(core.dns.fake_range6().map(|(net, p)| format!("{net}/{p}")).as_deref(), Some(ferry_tun::DEFAULT_ADDRESS6));
    let fake6 = hijacked(&core, "six.test", TYPE_AAAA).await;
    assert_eq!(fake6.len(), 1);
    let IpAddr::V6(fake6) = fake6[0] else { panic!() };
    assert_eq!(core.dns.fake_to_domain(fake6.into()).as_deref(), Some("six.test"));
    let to_fake = Target::from(SocketAddr::new(fake6.into(), probe.port));
    assert!(reach_as(&core, InboundKind::Tun, tun_source, to_fake).await, "fake IPv6 → six.test → DIRECT → 127.0.0.1");
    // A real IPv6 address follows the rules too: here MATCH,REJECT.
    assert!(!reach_as(&core, InboundKind::Tun, tun_source, v6(p6)).await);
    assert_eq!(hits6.load(Ordering::SeqCst), 0);

    // direct: real AAAA answers, and TUN's IPv6 connections go out directly
    // whatever the rules say; the mixed port still follows the rules.
    let yaml = format!("dns:\n  ipv6-policy: direct\n  nameserver: ['{}']\nrules:\n  - MATCH,REJECT\n", main.udp());
    let direct = core.import_profile(Some("direct".into()), None, Some(yaml)).await.unwrap();
    core.activate_profile(&direct.id).await.unwrap();
    assert_eq!(core.tun_ipv6_mode(), ferry_tun::Ipv6Mode::Capture);
    assert!(reach_as(&core, InboundKind::Tun, tun_source, v6(p6)).await);
    assert_eq!(hits6.load(Ordering::SeqCst), 1);
    assert!(!reach_as(&core, InboundKind::Http, "127.0.0.1:40000", v6(p6)).await, "the mixed port follows the rules");
    assert_eq!(hits6.load(Ordering::SeqCst), 1);

    // Back to disabled: TUN's real IPv6 connections follow the rules again.
    core.activate_profile(&core.profiles.list().into_iter().find(|p| p.name != "proxy" && p.name != "direct").unwrap().id)
        .await
        .unwrap();
    assert_eq!(core.tun_ipv6_mode(), ferry_tun::Ipv6Mode::Untouched);
    assert!(!reach_as(&core, InboundKind::Tun, tun_source, v6(p6)).await);
    core.shutdown().await;
}

#[tokio::test]
async fn the_api_reports_dns_and_flushes_it_and_connections_carry_the_ip_version() {
    let main = FakeDns::answering("192.0.2.1").await;
    let dir = TempDir::new("dns-api");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "dns:\n  nameserver: ['{}']\n  enhanced-mode: redir-host\n  nameserver-policy: {{'+.corp.test': '{}'}}\nrules:\n  - MATCH,DIRECT\n",
        main.udp(),
        main.udp()
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    core.dns.resolve("cached.test").await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = crate::api::serve(core.clone(), listener);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let call = |method: reqwest::Method, path: &str| {
        client.request(method, format!("{base}{path}")).bearer_auth(&core.secret).send()
    };

    let view: serde_json::Value = call(reqwest::Method::GET, "/ferry/dns").await.unwrap().bytes().await.map(|b| serde_json::from_slice(&b).unwrap()).unwrap();
    assert_eq!(view["config"]["nameserver"][0], main.udp());
    assert_eq!(view["config"]["nameserverPolicy"][0]["key"], "+.corp.test");
    assert_eq!(view["ipv6Policy"], "disabled");
    assert_eq!(view["fakeIpRange"], "198.18.0.1/16");
    assert!(view["stats"]["main"]["entries"].as_u64().unwrap() > 0);
    assert!(view["findings"].as_array().unwrap().iter().any(|f| f["code"] == "enhanced-mode-ignored"));
    let changes = view["stats"]["networkChanges"].as_u64().unwrap();

    let flushed: serde_json::Value = call(reqwest::Method::POST, "/ferry/dns/flush").await.unwrap().bytes().await.map(|b| serde_json::from_slice(&b).unwrap()).unwrap();
    assert_eq!(flushed["stats"]["main"]["entries"], 0);
    assert_eq!(flushed["stats"]["networkChanges"].as_u64().unwrap(), changes + 1);

    // The load report carries the DNS warnings.
    let status: serde_json::Value = call(reqwest::Method::GET, "/ferry/status").await.unwrap().bytes().await.map(|b| serde_json::from_slice(&b).unwrap()).unwrap();
    let warnings = status["config"]["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w| w.as_str().unwrap().contains("enhanced-mode")), "{warnings:?}");

    // IPv4 / IPv6 in the connection list.
    let track = |source: &str, target: Target, inbound| {
        core.stats.track(Session::new(Network::Tcp, inbound, source.parse().unwrap(), target), vec!["DIRECT".into()], "Match".into(), String::new())
    };
    let _a = track("127.0.0.1:1000", Target::from_host_port("192.0.2.9", 443), InboundKind::Http);
    let _b = track("[fdfe:dcba:9876::1]:1001", Target::domain("six.test", 443), InboundKind::Tun);
    let _c = track("127.0.0.1:1002", Target::from(SocketAddr::new("2001:db8::1".parse().unwrap(), 443)), InboundKind::Socks5);
    let _d = track("127.0.0.1:1003", Target::domain("name.test", 443), InboundKind::Http);
    let list: serde_json::Value = call(reqwest::Method::GET, "/connections").await.unwrap().bytes().await.map(|b| serde_json::from_slice(&b).unwrap()).unwrap();
    let version = |port: &str| {
        list["connections"].as_array().unwrap().iter().find(|c| c["metadata"]["sourcePort"] == port).unwrap()["metadata"]["ipVersion"]
            .clone()
    };
    assert_eq!(version("1000"), "IPv4");
    assert_eq!(version("1001"), "IPv6");
    assert_eq!(version("1002"), "IPv6");
    assert_eq!(version("1003"), "");
    let six = list["connections"].as_array().unwrap().iter().find(|c| c["metadata"]["sourcePort"] == "1001").unwrap();
    assert_eq!(six["metadata"]["sourceIP"], "fdfe:dcba:9876::1");
    server.abort();
    core.shutdown().await;
}
