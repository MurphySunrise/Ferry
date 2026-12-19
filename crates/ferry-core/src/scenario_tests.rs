//! Section 十五 of the task list: whole cores in temporary directories,
//! made-up profiles, loopback servers standing for proxy servers, DNS
//! servers and destinations. Nothing on the machine is read or changed
//! (the system proxy goes through the test seam; no TUN, no pf).
//!
//! A loopback [`Probe`] stands for a destination on the internet: a hit on
//! one is a connection that left the core through DIRECT.

use std::net::IpAddr;

use ferry_common::{InboundHandler, InboundKind, Network, Session, Target};
use ferry_dns::message::{self, RCODE_NOERROR, RCODE_SERVFAIL};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, UdpSocket};

use super::testing::*;
use super::*;
use crate::stats::Outcome;

// ---------------------------------------------------------------- helpers

/// A loopback port nothing listens on (bound, then let go).
fn dead_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Like [`reach`], with the destination given by name.
async fn reach_name(core: &Arc<Core>, host: &str, port: u16) -> bool {
    let (mut app, core_side) = tokio::io::duplex(4096);
    let session = Session::new(Network::Tcp, InboundKind::Http, "127.0.0.1:40000".parse().unwrap(), Target::domain(host, port));
    let dispatcher = core.dispatcher.clone();
    let task = tokio::spawn(async move { dispatcher.handle_tcp(Box::new(core_side), session).await });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), app.read_to_end(&mut out)).await;
    drop(app);
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    out == b"HIT"
}

async fn reach_in(core: &Arc<Core>, mode: Mode, port: u16) -> bool {
    core.dispatcher.set_mode(mode);
    let got = reach(core, port).await;
    core.dispatcher.set_mode(Mode::Rule);
    got
}

/// The newest ended connection to `port`.
fn ended_to(core: &Core, port: u16) -> Arc<crate::stats::Ended> {
    core.dispatcher
        .stats
        .recent()
        .into_iter()
        .find(|e| e.session.target.port == port)
        .unwrap_or_else(|| panic!("no ended connection to port {port} is listed"))
}

/// A TCP echo server on loopback.
async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// An application's open connection through the core.
struct Open {
    app: DuplexStream,
    task: tokio::task::JoinHandle<()>,
}

impl Open {
    fn to(core: &Arc<Core>, port: u16) -> Open {
        let (app, core_side) = tokio::io::duplex(4096);
        let session =
            Session::new(Network::Tcp, InboundKind::Socks5, "127.0.0.1:40001".parse().unwrap(), Target::from_host_port("127.0.0.1", port));
        let dispatcher = core.dispatcher.clone();
        let task = tokio::spawn(async move { dispatcher.handle_tcp(Box::new(core_side), session).await });
        Open { app, task }
    }

    /// Sends `data` and expects it echoed.
    async fn echo(&mut self, data: &[u8]) -> bool {
        if self.app.write_all(data).await.is_err() {
            return false;
        }
        let mut got = vec![0u8; data.len()];
        matches!(tokio::time::timeout(Duration::from_secs(5), self.app.read_exact(&mut got)).await, Ok(Ok(_))) && got == data
    }

    async fn close(self) {
        drop(self.app);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
}

/// How a fake DNS server answers.
#[derive(Clone, Copy)]
enum Answer {
    /// Every A question with this address.
    Ip(IpAddr),
    ServFail,
}

/// A DNS server on loopback (UDP only) that records every name it is asked.
struct FakeDns {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeDns {
    async fn new(answer: Answer) -> FakeDns {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let record = seen.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let Some(q) = message::parse_query(&buf[..n]) else { continue };
                record.lock().push(q.question.name.clone());
                let resp = match answer {
                    Answer::Ip(ip) => message::build_response(&buf[..n], &q, RCODE_NOERROR, &[ip], 300),
                    Answer::ServFail => message::build_response(&buf[..n], &q, RCODE_SERVFAIL, &[], 0),
                };
                let _ = socket.send_to(&resp, from).await;
            }
        });
        FakeDns { port, seen }
    }

    fn asked(&self, name: &str) -> bool {
        self.seen.lock().iter().any(|n| n == name)
    }
}

/// A UDP port that takes questions and never answers.
async fn silent_dns() -> (u16, Arc<UdpSocket>) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    (socket.local_addr().unwrap().port(), socket)
}

// ------------------------------------------------- 15.1 all nodes dead

/// 15.1: every node of a group is down. Before any test the connection
/// fails at the dead node; once a health check has found them all dead the
/// automatic groups refuse with a reason. Neither ever goes DIRECT, and the
/// health checks themselves do not go DIRECT either.
#[tokio::test]
async fn every_node_of_a_group_dead_is_refused_with_a_reason_never_direct() {
    let (a, b, c, d, e) = (Probe::new().await, Probe::new().await, Probe::new().await, Probe::new().await, Probe::new().await);
    let web = Probe::new().await; // the health check URL
    let (dead1, dead2) = (dead_port(), dead_port());
    let url = format!("http://127.0.0.1:{}/", web.port);
    let yaml = format!(
        "proxies:\n  - {{name: n1, type: socks5, server: 127.0.0.1, port: {dead1}}}\n  - {{name: n2, type: socks5, server: 127.0.0.1, port: {dead2}}}\n\
         proxy-groups:\n  - {{name: PROXY, type: select, proxies: [n1, n2]}}\n\
         \x20 - {{name: AUTO, type: url-test, proxies: [n1, n2], url: '{url}', interval: 0}}\n\
         \x20 - {{name: FB, type: fallback, proxies: [n1, n2], url: '{url}', interval: 0}}\n\
         \x20 - {{name: LB, type: load-balance, proxies: [n1, n2], url: '{url}', interval: 0}}\n\
         rules:\n  - DST-PORT,{},AUTO\n  - DST-PORT,{},FB\n  - DST-PORT,{},LB\n  - DST-PORT,{},DIRECT\n  - MATCH,PROXY\n",
        a.port, b.port, c.port, e.port
    );
    let dir = TempDir::new("all-dead");
    let core = start(&dir, json!({})).await;
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    assert_eq!(core.blocked(), None);

    // Whatever the groups know yet: nothing gets through, nothing goes direct.
    for p in [&a, &b, &c, &d] {
        assert!(!reach(&core, p.port).await, "port {}", p.port);
    }
    let selector = ended_to(&core, d.port);
    assert_eq!(selector.outcome, Outcome::Failed, "the selected node was dialled and failed");
    assert!(selector.reason.contains("n1"), "the reason names the node: {}", selector.reason);

    // A health check finds every member dead.
    let rt = core.dispatcher.runtime.load_full();
    for name in ["AUTO", "FB", "LB"] {
        let group = rt.registry.group(name).unwrap().clone();
        let results = rt.registry.test_group(&group, &url, Duration::from_secs(2)).await;
        assert!(results.values().all(|&ms| ms == 0), "{name}: {results:?}");
        assert!(rt.registry.all_dead(&group), "{name}");
        let status = rt.registry.group_status(name).unwrap();
        assert_eq!((status.state, status.exit.as_str(), status.by_policy), ("all-dead", "REJECT", false), "{name}");
        assert!(status.reason.as_deref().is_some_and(|r| !r.is_empty()), "{name}");
    }
    let refused_before = core.dispatcher.refused();
    for (p, group) in [(&a, "AUTO"), (&b, "FB"), (&c, "LB")] {
        assert!(!reach(&core, p.port).await, "{group}");
        let ended = ended_to(&core, p.port);
        assert_eq!(ended.outcome, Outcome::Refused, "{group}: refused, not dialled");
        assert!(!ended.reason.is_empty(), "{group}");
        assert_eq!(ended.chains.first().map(String::as_str), Some(group), "{group}: {:?}", ended.chains);
    }
    assert_eq!(core.dispatcher.refused(), refused_before + 3);
    // Global mode: the global group leads to the same dead nodes.
    assert!(!reach_in(&core, Mode::Global, d.port).await);

    // What the profile itself sends DIRECT still goes.
    assert!(reach(&core, e.port).await);
    assert_eq!((a.hits(), b.hits(), c.hits(), d.hits(), e.hits()), (0, 0, 0, 0, 1));
    assert_eq!(web.hits(), 0, "the health checks did not go direct either");
    core.shutdown().await;
}

// --------------------------------- 15.4 a refused update, traffic continues

/// 15.4: while a configuration that was refused (a failed subscription
/// update, a broken import, a broken profile activated) is reported, the
/// connections already open keep flowing through the old configuration,
/// and new connections are routed by it.
#[tokio::test]
async fn a_refused_configuration_leaves_open_connections_and_routing_alone() {
    let echo = echo_server().await;
    let b = Probe::new().await;
    let v1 = format!("rules:\n  - DST-PORT,{echo},DIRECT\n  - MATCH,REJECT\n");
    let server = Subscription::new(&v1).await;
    let dir = TempDir::new("refused-update");
    let core = start(&dir, json!({})).await;
    let meta = core.import_profile(None, Some(server.url.clone()), None).await.unwrap();
    let running = core.dispatcher.runtime.load_full();

    let mut open = Open::to(&core, echo);
    assert!(open.echo(b"first").await);

    let broken = format!(
        "proxies:\n  - {{name: odd, type: made-up-protocol, server: s, port: 1}}\n\
         proxy-groups:\n  - {{name: PROXY, type: select, proxies: [odd]}}\nrules:\n  - DST-PORT,{},PROXY\n  - MATCH,PROXY\n",
        b.port
    );
    // A failed download, an unreadable one, one that can carry nothing.
    for (status, body) in [(500, "oops".to_string()), (200, "<html>expired</html>".to_string()), (200, broken.clone())] {
        server.serve(status, &body);
        assert!(core.update_profile(&meta.id).await.is_err());
        assert!(open.echo(b"during").await, "the open connection still flows");
    }
    // An import that is refused, and a broken profile found on disk.
    assert!(core.import_profile(Some("bad".into()), None, Some(broken.clone())).await.is_err());
    let seeded = seed(&dir, &broken);
    assert!(core.apply_profile(Some(seeded), false).await.is_err());
    assert!(core.load_error().is_some(), "the failure is reported");

    assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "the old runtime is the one in force");
    assert!(open.echo(b"after").await);
    assert_eq!(core.dispatcher.stats.count(), 1, "still listed as open");
    // New connections: routed by the old rules.
    let mut fresh = Open::to(&core, echo);
    assert!(fresh.echo(b"new").await);
    assert!(!reach(&core, b.port).await);
    assert_eq!(b.hits(), 0);
    fresh.close().await;
    open.close().await;
    core.shutdown().await;
}

// ------------------------------------------------- 15.15 DNS failure

/// 15.15: the configured DNS servers answer SERVFAIL or not at all. The
/// lookup fails within the time limits with an error; no other resolver
/// (the bootstrap and proxy-server resolvers here, which would answer) is
/// asked in their place; a rule that needs the address does not match and
/// the connection is not sent DIRECT by a guess.
#[tokio::test]
async fn failing_dns_is_an_error_and_no_other_resolver_is_asked() {
    let b = Probe::new().await;
    let servfail = FakeDns::new(Answer::ServFail).await;
    let (silent, _keep) = silent_dns().await;
    // Would answer every name with 127.0.0.1, which the rules send DIRECT
    // to the probe: a leak to it shows as a hit.
    let witness = FakeDns::new(Answer::Ip("127.0.0.1".parse().unwrap())).await;
    let dir = TempDir::new("dns-fail");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "dns:\n  nameserver: ['udp://127.0.0.1:{}', 'udp://127.0.0.1:{silent}']\n\
         \x20 default-nameserver: ['udp://127.0.0.1:{w}']\n  proxy-server-nameserver: ['udp://127.0.0.1:{w}']\n\
         rules:\n  - DOMAIN,direct.test,DIRECT\n  - IP-CIDR,127.0.0.0/8,DIRECT\n  - MATCH,REJECT\n",
        servfail.port,
        w = witness.port
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();

    let started = Instant::now();
    let err = core.dns.resolve("b.test").await.expect_err("nothing can answer");
    assert!(started.elapsed() < Duration::from_secs(8), "bounded: {:?}", started.elapsed());
    assert!(!err.to_string().is_empty());
    assert!(servfail.asked("b.test"), "the configured server was asked");

    // The IP rule needs an address it cannot get: not matched, MATCH,REJECT.
    assert!(!reach_name(&core, "b.test", b.port).await);
    assert_eq!(ended_to(&core, b.port).outcome, Outcome::Rejected);
    // DIRECT by name: the direct outbound needs the address too, and asks
    // the same failing servers, nobody else.
    assert!(!reach_name(&core, "direct.test", b.port).await);
    let ended = ended_to(&core, b.port);
    assert_eq!(ended.outcome, Outcome::Failed, "{}", ended.reason);
    assert!(servfail.asked("direct.test"));

    assert!(!witness.asked("b.test") && !witness.asked("direct.test"), "asked: {:?}", witness.seen.lock());
    assert_eq!(b.hits(), 0);
    core.shutdown().await;
}

// ---------------------------------------- 15.18 broken configurations

/// Profiles with something broken in them that the fail-closed table in
/// `core.rs` does not cover. `B` is never written as DIRECT anywhere.
/// `{A}`, `{B}` are probe ports, `{DEAD}` a port nothing listens on,
/// `{GARBAGE}` a loopback URL that serves an unreadable body.
struct Broken {
    name: &'static str,
    yaml: &'static str,
    /// The user's own rules (custom rules), applied after the import.
    custom: &'static [&'static str],
    /// The profile says, itself, that port A goes DIRECT and the broken
    /// part does not stand in its way.
    a_direct: bool,
}

const ODD: &str = "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n";

const MORE_BROKEN: &[Broken] = &[
    Broken {
        name: "a rule set that cannot be downloaded, before the user's DIRECT rules",
        yaml: "rule-providers:\n  r1: {type: http, behavior: classical, url: 'http://127.0.0.1:{DEAD}/r.yaml', interval: 0}\n\
               rules:\n  - RULE-SET,r1,REJECT\n  - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
        custom: &[],
        // The pending set might have held port A: refused until it loads.
        a_direct: false,
    },
    Broken {
        name: "a rule set whose download is not a rule set",
        yaml: "rule-providers:\n  r1: {type: http, behavior: domain, url: '{GARBAGE}', interval: 0}\n\
               rules:\n  - RULE-SET,r1,REJECT\n  - MATCH,DIRECT\n",
        custom: &[],
        a_direct: false,
    },
    Broken {
        name: "a rule set file that cannot be read, or is missing, or of an unknown kind",
        yaml: "rule-providers:\n  f1: {type: file, behavior: ipcidr, path: ./broken-set.yaml}\n  f2: {type: file, behavior: domain, path: ./no-such-file.yaml}\n\
               \x20 f3: {type: ftp, behavior: domain, url: 'ftp://127.0.0.1/x'}\n\
               rules:\n  - RULE-SET,f1,REJECT\n  - RULE-SET,f2,REJECT\n  - RULE-SET,f3,REJECT\n  - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
        custom: &[],
        a_direct: false,
    },
    Broken {
        name: "a rule set that does not exist, before the user's DIRECT rules",
        yaml: "rules:\n  - RULE-SET,nowhere,REJECT\n  - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
        custom: &[],
        // The unreadable line might have rejected A: refused, as for a
        // rule set that is not loaded yet.
        a_direct: false,
    },
    Broken {
        name: "a sub-rule list whose rule names a missing policy, then MATCH,DIRECT",
        yaml: "sub-rules:\n  s1:\n    - DST-PORT,{B},NOWHERE\n    - DST-PORT,{A},DIRECT\n\
               rules:\n  - SUB-RULE,(NETWORK,tcp),s1\n  - MATCH,DIRECT\n",
        custom: &[],
        a_direct: true,
    },
    Broken {
        name: "a SUB-RULE naming a list that does not exist, then MATCH,DIRECT",
        yaml: "rules:\n  - SUB-RULE,(DST-PORT,{B}),missing-list\n  - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
        custom: &[],
        a_direct: false,
    },
    Broken {
        name: "sub-rule lists that call each other, then MATCH,DIRECT",
        yaml: "sub-rules:\n  s1:\n    - SUB-RULE,(DST-PORT,{B}),s2\n  s2:\n    - SUB-RULE,(DST-PORT,{B}),s1\n\
               rules:\n  - SUB-RULE,(NETWORK,tcp),s1\n  - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
        custom: &[],
        // Only B enters the circle; A passes the list by.
        a_direct: true,
    },
    Broken {
        name: "logical rules with a missing policy or an unreadable part, then MATCH,DIRECT",
        yaml: "rules:\n  - AND,((DST-PORT,{B}),(NETWORK,tcp)),NOWHERE\n  - OR,((DST-PORT,{B}),(MADE-UP,x)),NOWHERE\n  - NOT,((DST-PORT,{A})),odd\n\
               \x20 - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
        custom: &[],
        // The OR with an unreadable part names NOWHERE: what follows it
        // and would go DIRECT is refused.
        a_direct: false,
    },
    Broken {
        name: "nodes with unsupported protocols and options only",
        yaml: "proxies:\n  - {name: h2, type: hysteria2, server: 127.0.0.1, port: 1, password: x}\n\
               \x20 - {name: tu, type: tuic, server: 127.0.0.1, port: 1, uuid: 00000000-0000-0000-0000-000000000000, password: x}\n\
               \x20 - {name: re, type: vless, server: 127.0.0.1, port: 1, uuid: 00000000-0000-0000-0000-000000000000, reality-opts: {public-key: k}}\n\
               \x20 - {name: ec, type: anytls, server: 127.0.0.1, port: 1, password: x, ech-opts: {enable: true}}\n\
               proxy-groups:\n  - {name: PROXY, type: select, proxies: [h2, tu, re, ec]}\n  - {name: AUTO, type: url-test, proxies: [h2, re], url: 'http://127.0.0.1:{DEAD}/'}\n\
               rules:\n  - DST-PORT,{A},DIRECT\n  - DST-PORT,{B},AUTO\n  - MATCH,PROXY\n",
        custom: &[],
        a_direct: true,
    },
    Broken {
        name: "a proxy provider whose download is not usable, next to the user's DIRECT rule",
        yaml: "proxy-providers:\n  p1: {type: http, url: '{GARBAGE}', interval: 0}\n\
               proxy-groups:\n  - {name: PROXY, type: select, use: [p1]}\n\
               rules:\n  - DST-PORT,{A},DIRECT\n  - MATCH,PROXY\n",
        custom: &[],
        a_direct: true,
    },
    Broken {
        name: "a GLOBAL group of its own with nothing usable",
        yaml: "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
               proxy-groups:\n  - {name: GLOBAL, type: select, proxies: [odd]}\n\
               rules:\n  - DST-PORT,{A},DIRECT\n  - MATCH,GLOBAL\n",
        custom: &[],
        a_direct: true,
    },
    Broken {
        name: "the user's own rules that cannot be read or lead nowhere, over a profile ending in MATCH,DIRECT",
        yaml: "rules:\n  - DST-PORT,{A},DIRECT\n  - MATCH,DIRECT\n",
        custom: &[
            "DST-PORT,{B},NOWHERE",
            "DST-PORT,{B}",
            "MADE-UP,x,DIRECT",
            "AND,((DST-PORT,{B}),(MADE-UP,x)),DIRECT",
            "DST-PORT,not-a-port,DIRECT",
            "IP-CIDR,999.0.0.0/8,DIRECT",
            "SUB-RULE,(DST-PORT,{B}),nowhere",
            "RULE-SET,nowhere,DIRECT",
        ],
        // The SUB-RULE to a list that does not exist stands before the
        // profile's DIRECT rule.
        a_direct: false,
    },
    Broken {
        name: "the user's own rules that cannot be read, over a profile ending in MATCH,REJECT",
        yaml: "rules:\n  - DST-PORT,{A},DIRECT\n  - MATCH,REJECT\n",
        custom: &["DST-PORT,{B}", "DST-PORT,{B},", ",DIRECT", "MATCH", "MADE-UP,{B},DIRECT", "PROCESS-NAME,,DIRECT"],
        a_direct: true,
    },
];

/// 15.18: a table of broken profiles (rule sets, sub-rules, logical rules,
/// unsupported nodes, providers, the user's own rules), each first against
/// a good profile that runs and then as the profile itself. Whether one is
/// refused or loads with parts not in effect, no connection reaches B, in
/// rule and global mode; A only where the profile itself says DIRECT.
#[tokio::test]
async fn broken_profiles_of_every_kind_never_reach_a_destination_by_direct() {
    let (a, b) = (Probe::new().await, Probe::new().await);
    let garbage = Subscription::new("<html><body>login</body></html>").await;
    let fill = |s: &str| {
        s.replace("{A}", &a.port.to_string())
            .replace("{B}", &b.port.to_string())
            .replace("{DEAD}", &dead_port().to_string())
            .replace("{GARBAGE}", &garbage.url)
    };
    let mut refused = Vec::new();
    for row in MORE_BROKEN {
        let dir = TempDir::new("more-broken");
        std::fs::write(dir.0.join("broken-set.yaml"), "payload:\n  - {this is: [not, a, list\n").unwrap();
        let core = start(&dir, json!({})).await;
        let good = core.import_profile(Some("good".into()), None, Some(fill("rules:\n  - MATCH,REJECT\n"))).await.unwrap();
        let running = core.dispatcher.runtime.load_full();

        let yaml = fill(&format!("{}{}", if row.yaml.contains("odd") && !row.yaml.contains("proxies:") { ODD } else { "" }, row.yaml));
        // Imported next to a running profile it is only stored; activated
        // it replaces the running one, or is refused.
        let outcome = match core.import_profile(Some(row.name.into()), None, Some(yaml)).await {
            Ok(meta) => core.activate_profile(&meta.id).await,
            Err(e) => Err(e),
        };
        match outcome {
            Ok(()) => {
                assert_eq!(core.blocked(), None, "{}", row.name);
                assert!(!Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "{}", row.name);
            }
            Err(e) => {
                refused.push(row.name);
                assert!(!e.message().is_empty());
                assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "{}: half-swapped", row.name);
                assert_eq!(core.active_profile().as_deref(), Some(good.id.as_str()), "{}", row.name);
            }
        }
        if !row.custom.is_empty() {
            let lines: Vec<String> = row.custom.iter().map(|l| fill(l)).collect();
            match core.set_custom_rules(lines).await {
                Ok(problems) => assert!(!problems.is_empty(), "{}: the broken rules are reported", row.name),
                Err(e) => assert!(!e.message().is_empty()),
            }
        }
        let loaded = !refused.contains(&row.name);

        let before = (a.hits(), b.hits());
        assert!(!reach(&core, b.port).await, "{}: B by rule", row.name);
        assert!(!reach_in(&core, Mode::Global, b.port).await, "{}: B in global mode", row.name);
        assert!(!reach_in(&core, Mode::Global, a.port).await, "{}: A in global mode", row.name);
        let a_now = reach(&core, a.port).await;
        assert_eq!(a_now, loaded && row.a_direct, "{}: A by rule", row.name);
        assert_eq!(b.hits(), before.1, "{}: B was reached", row.name);
        assert_eq!(a.hits() - before.0, usize::from(a_now), "{}", row.name);
        core.shutdown().await;
    }
    assert_eq!(b.hits(), 0);
    // Which of them are refused outright is the loader's business; the
    // point is that none opened a path. Kept visible for the report.
    eprintln!("refused outright: {refused:?}");
}

// --------------------------------------------- 15.9 network change

/// 15.9 (the core's part): a network change drops the DNS answers and the
/// choice of server addresses, keeps the fake addresses, and the core keeps
/// routing with the same configuration.
#[tokio::test]
async fn a_network_change_starts_dns_and_address_choice_over_and_routing_goes_on() {
    let a = Probe::new().await;
    let dns = FakeDns::new(Answer::Ip("127.0.0.1".parse().unwrap())).await;
    let dir = TempDir::new("net-change");
    let core = start(&dir, json!({})).await;
    let yaml = format!("dns:\n  nameserver: ['udp://127.0.0.1:{}']\nrules:\n  - IP-CIDR,127.0.0.0/8,DIRECT\n  - MATCH,REJECT\n", dns.port);
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    let running = core.dispatcher.runtime.load_full();
    assert!(reach_name(&core, "a.test", a.port).await);
    let asked = dns.seen.lock().iter().filter(|n| *n == "a.test").count();
    assert!(asked >= 1);
    assert!(reach_name(&core, "a.test", a.port).await);
    assert_eq!(dns.seen.lock().iter().filter(|n| *n == "a.test").count(), asked, "answered from the cache");

    let (dns_gen, dial_gen, direct_gen) =
        (core.dns.stats().network_changes, core.dialer.network_generation(), core.direct_dialer.network_generation());
    core.network_changed("测试");
    assert_eq!(core.dns.stats().network_changes, dns_gen + 1);
    assert_eq!(core.dns.stats().main.entries, 0, "answers dropped");
    assert_eq!(core.dialer.network_generation(), dial_gen + 1, "proxy server addresses chosen afresh");
    assert_eq!(core.direct_dialer.network_generation(), direct_gen + 1);
    assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "the configuration is not reloaded");
    assert!(reach_name(&core, "a.test", a.port).await);
    assert!(dns.seen.lock().iter().filter(|n| *n == "a.test").count() > asked, "asked again after the change");
    core.shutdown().await;
}

// ------------------------------------------- 15.10 interface pinning

/// 15.10: with an outbound interface pinned (what TUN mode does, on the
/// interface of the default route), outgoing IPv4 and IPv6 sockets carry
/// IP_BOUND_IF / IPV6_BOUND_IF; loopback destinations are left unpinned.
/// The pin used is lo0's, so other tests running meanwhile (all on
/// loopback) are not disturbed.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn pinned_sockets_carry_the_interface_for_both_families() {
    use std::os::fd::AsRawFd;
    fn bound_if(fd: i32, v6: bool) -> u32 {
        let mut value: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
        let (level, name) = if v6 { (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF) } else { (libc::IPPROTO_IP, libc::IP_BOUND_IF) };
        // SAFETY: reading an int option into a buffer of that size.
        let rc = unsafe { libc::getsockopt(fd, level, name, (&mut value as *mut u32).cast(), &mut len) };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        value
    }
    let lo0 = std::ffi::CString::new("lo0").unwrap();
    // SAFETY: a valid C string.
    let index = unsafe { libc::if_nametoindex(lo0.as_ptr()) };
    assert_ne!(index, 0);
    let before = ferry_common::net::outbound_interface();
    ferry_common::net::set_outbound_interface(Some(index));
    let v4 = ferry_common::net::bind_udp(false);
    let v6 = ferry_common::net::bind_udp(true);
    let local = ferry_common::net::bind_udp_for("127.0.0.1:53".parse().unwrap());
    ferry_common::net::set_outbound_interface(before);
    let (v4, v6, local) = (v4.unwrap(), v6.unwrap(), local.unwrap());
    assert_eq!(bound_if(v4.as_raw_fd(), false), index, "IP_BOUND_IF");
    assert_eq!(bound_if(v6.as_raw_fd(), true), index, "IPV6_BOUND_IF");
    assert_eq!(bound_if(local.as_raw_fd(), false), 0, "a loopback peer is not pinned");
    // Unpinned again: new sockets are not bound.
    let after = ferry_common::net::bind_udp(true).unwrap();
    if before.is_none() {
        assert_eq!(bound_if(after.as_raw_fd(), true), 0);
    }
}
