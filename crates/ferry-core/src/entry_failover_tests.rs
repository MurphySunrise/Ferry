//! 15.20: a server name with several entry addresses, one of which fails and
//! later comes back, end to end: a real Trojan node (this crate's protocol
//! code) talks TLS to a real sing-box through per-address forwarders, so an
//! address can be taken down, slowed or brought back without touching the
//! system. The addresses are the loopback ones macOS has without any change:
//! 127.0.0.1 and ::1, which answer, and 127.0.0.2, where a connection hangs
//! (lo0 carries only 127.0.0.1). A scripted resolver stands for DNS.
//!
//! ```text
//! FERRY_SING_BOX=~/bin/sing-box cargo test -p ferry-core entry_failover -- --ignored
//! ```
//!
//! sing-box listens on a loopback port in 18080–18099 only.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ferry_common::net::ChoiceKind;
use ferry_common::{Dialer, Outbound, Resolver, Target};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::proxies::Node;

const HOST: &str = "entry.test";
const PASSWORD: &str = "correct horse battery staple";
const STEP: Duration = Duration::from_secs(10);

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// ---- sing-box ----

/// One sing-box with a Trojan inbound whose certificate is for `HOST`.
/// Dropping it kills that process and removes its directory.
struct SingBox {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl SingBox {
    async fn start() -> Self {
        let binary: PathBuf = match std::env::var_os("FERRY_SING_BOX") {
            Some(path) => path.into(),
            None => PathBuf::from(std::env::var_os("HOME").expect("HOME is not set")).join("bin/sing-box"),
        };
        let dir = std::env::temp_dir().join(format!("ferry-entry-failover-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // sing-box makes the self-signed certificate itself.
        let pair = Command::new(&binary).args(["generate", "tls-keypair", HOST]).output().expect("cannot run sing-box");
        let pair = String::from_utf8(pair.stdout).unwrap();
        let split = pair.find("-----BEGIN CERTIFICATE-----").expect("no certificate in the output");
        std::fs::write(dir.join("key.pem"), &pair[..split]).unwrap();
        std::fs::write(dir.join("cert.pem"), &pair[split..]).unwrap();
        for port in 18080..18100u16 {
            if TcpListener::bind(("127.0.0.1", port)).await.is_err() {
                continue;
            }
            let config = json!({
                "log": { "level": "debug", "timestamp": true },
                "inbounds": [{
                    "type": "trojan", "tag": "trojan-in", "listen": "127.0.0.1", "listen_port": port,
                    "users": [{ "name": "ferry", "password": PASSWORD }],
                    "tls": { "enabled": true, "certificate_path": dir.join("cert.pem"), "key_path": dir.join("key.pem") },
                }],
                "outbounds": [{ "type": "direct", "tag": "direct" }],
            });
            std::fs::write(dir.join("config.json"), serde_json::to_vec_pretty(&config).unwrap()).unwrap();
            let log = std::fs::File::create(dir.join("sing-box.log")).unwrap();
            let mut child = Command::new(&binary)
                .args(["run", "-c"])
                .arg(dir.join("config.json"))
                .arg("-D")
                .arg(&dir)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap_or_else(|e| panic!("cannot start {}: {e}", binary.display()));
            let started = Instant::now();
            while started.elapsed() < STEP {
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    return Self { child, dir, port };
                }
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("sing-box did not start on any port in 18080–18099");
    }
}

impl Drop for SingBox {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            let log = std::fs::read_to_string(self.dir.join("sing-box.log")).unwrap_or_default();
            eprintln!("---- sing-box log ----\n{log}");
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---- Entry addresses ----

/// The server name of a TLS ClientHello at the start of `head`, if complete.
fn client_hello_sni(head: &[u8]) -> Option<Option<String>> {
    if head.len() < 5 {
        return None;
    }
    if head[0] != 22 {
        return Some(None);
    }
    let len = u16::from_be_bytes([head[3], head[4]]) as usize;
    let body = head.get(5..5 + len)?;
    // handshake type and length, version, random
    let start = 4 + 2 + 32;
    let skip = |p: &mut usize, width: usize| -> Option<()> {
        let n = match width {
            1 => *body.get(*p)? as usize,
            _ => u16::from_be_bytes([*body.get(*p)?, *body.get(*p + 1)?]) as usize,
        };
        *p += width + n;
        Some(())
    };
    let parse = || -> Option<String> {
        let mut p = start;
        skip(&mut p, 1)?; // session id
        skip(&mut p, 2)?; // cipher suites
        skip(&mut p, 1)?; // compression methods
        let end = p + 2 + u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
        p += 2;
        while p + 4 <= end.min(body.len()) {
            let kind = u16::from_be_bytes([body[p], body[p + 1]]);
            let n = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            if kind == 0 {
                let name_len = u16::from_be_bytes([*body.get(p + 7)?, *body.get(p + 8)?]) as usize;
                return String::from_utf8(body.get(p + 9..p + 9 + name_len)?.to_vec()).ok();
            }
            p += 4 + n;
        }
        None
    };
    Some(parse())
}

/// One entry address of the server: a listener on `ip` and the shared port
/// that forwards to sing-box. It notes the TLS server name of every
/// connection, can hold each new connection back for a while (a slower
/// path), and can be taken down (refusing) and brought back.
struct Entry {
    ip: IpAddr,
    port: u16,
    upstream: u16,
    delay: Arc<Mutex<Duration>>,
    accepted: Arc<AtomicUsize>,
    names: Arc<Mutex<Vec<Option<String>>>>,
    up: Arc<AtomicBool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Entry {
    fn new(ip: IpAddr, port: u16, upstream: u16) -> Self {
        Self {
            ip,
            port,
            upstream,
            delay: Arc::default(),
            accepted: Arc::default(),
            names: Arc::default(),
            up: Arc::default(),
            task: Mutex::new(None),
        }
    }

    async fn bring_up(&self) {
        let listener = TcpListener::bind((self.ip, self.port)).await.unwrap();
        let (delay, accepted, names, upstream) = (self.delay.clone(), self.accepted.clone(), self.names.clone(), self.upstream);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((mut client, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let (delay, names) = (*delay.lock().unwrap(), names.clone());
                connections.spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut head = Vec::new();
                    let mut buf = [0u8; 4096];
                    let sni = loop {
                        if let Some(sni) = client_hello_sni(&head) {
                            break sni;
                        }
                        match client.read(&mut buf).await {
                            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    };
                    names.lock().unwrap().push(sni);
                    let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)).await else { return };
                    if server.write_all(&head).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                });
            }
            // Dropping the set closes every connection still open.
            drop(connections);
        });
        *self.task.lock().unwrap() = Some(task);
        self.up.store(true, Ordering::SeqCst);
    }

    /// Stops listening and closes its connections: the address now refuses.
    async fn take_down(&self) {
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        self.up.store(false, Ordering::SeqCst);
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// DNS for `HOST`, as the test says, with a TTL; counts the questions.
struct ScriptedDns {
    answer: Mutex<(Vec<IpAddr>, Duration)>,
    asked: AtomicUsize,
}

#[async_trait]
impl Resolver for ScriptedDns {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        Ok(self.resolve_with_ttl(host).await?.0)
    }

    async fn resolve_with_ttl(&self, host: &str) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
        assert_eq!(host, HOST, "only the server's name is ever resolved here");
        self.asked.fetch_add(1, Ordering::SeqCst);
        let (ips, ttl) = self.answer.lock().unwrap().clone();
        Ok((ips, Some(ttl)))
    }
}

/// Answers every connection with a 204, for the URL tests.
async fn http_204() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}/generate_204", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
            });
        }
    });
    url
}

async fn tcp_echo() -> Target {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr.into()
}

/// A connection through the node: 64 KiB out and back, compared. Returns how
/// long opening the connection and the first answer took.
async fn exchange(out: &Arc<dyn Outbound>, echo: &Target) -> Duration {
    let started = Instant::now();
    let work = async {
        let mut stream = out.connect_tcp(echo).await.unwrap();
        let data: Vec<u8> = (0..65_536usize).map(|i| (i * 7 + i / 256) as u8).collect();
        stream.write_all(&data).await.unwrap();
        stream.flush().await.unwrap();
        let mut back = vec![0u8; data.len()];
        stream.read_exact(&mut back).await.unwrap();
        assert!(back == data, "the echo differs");
    };
    tokio::time::timeout(STEP, work).await.expect("the exchange timed out");
    started.elapsed()
}

/// A free port on both 127.0.0.1 and ::1.
async fn port_on_both() -> u16 {
    loop {
        let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        if TcpListener::bind(("::1", port)).await.is_ok() {
            return port;
        }
    }
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn entry_failover_against_sing_box() {
    let sing_box = SingBox::start().await;
    let (v4, v6, silent) = (ip("127.0.0.1"), ip("::1"), ip("127.0.0.2"));
    let port = port_on_both().await;
    let entry4 = Entry::new(v4, port, sing_box.port);
    let entry6 = Entry::new(v6, port, sing_box.port);
    entry4.bring_up().await;
    entry6.bring_up().await;
    // The silent address first, as a stale DNS record might list it. A TTL
    // longer than a round of tests (the silent address takes the whole
    // test timeout), short enough to watch it run out.
    const TTL: Duration = Duration::from_secs(3);
    let dns = Arc::new(ScriptedDns { answer: Mutex::new((vec![silent, v6, v4], TTL)), asked: 0.into() });
    let dialer = Dialer::new(dns.clone());
    let cfg: ferry_common::ProxyConfig = serde_json::from_value(json!({
        "name": "entry", "type": "trojan", "server": HOST, "port": port, "password": PASSWORD,
        "skip-cert-verify": true, "udp": true,
    }))
    .unwrap();
    let out = ferry_proxy::build(&cfg, dialer.clone()).unwrap();
    let node = Node::with_endpoint(out.clone(), HOST, dialer.clone());
    let (echo, url) = (tcp_echo().await, http_204().await);
    let test_timeout = Duration::from_millis(1500);
    let report = || node.address_report().expect("the dialer knows the server");

    // 1. The first connection: the silent address gets company after the
    //    attempt delay (250 ms), ::1 answers, and is remembered.
    let took = exchange(&out, &echo).await;
    eprintln!("first connection, silent address first: {took:?}");
    assert!(took >= ferry_common::net::ATTEMPT_DELAY && took < Duration::from_secs(2), "{took:?}");
    let r = report();
    assert_eq!((r.chosen, r.choice), (Some(v6), ChoiceKind::FirstToAnswer), "{r:?}");
    let took = exchange(&out, &echo).await;
    eprintln!("second connection, chosen address first: {took:?}");
    assert!(took < ferry_common::net::ATTEMPT_DELAY, "the chosen address goes first now: {took:?}");

    // 2. An evaluation tests every address: 127.0.0.1 is the fastest (::1
    //    is held back 120 ms per connection), the silent one fails. ::1 is
    //    in use and works, so 127.0.0.1 has to be clearly better twice in a
    //    row before it takes over (hysteresis); the second evaluation tests
    //    only the address in use.
    *entry6.delay.lock().unwrap() = Duration::from_millis(120);
    let before4 = entry4.accepted();
    node.test(&url, test_timeout).await.unwrap();
    assert_eq!(entry4.accepted(), before4 + 1, "the sweep tested 127.0.0.1");
    let r = report();
    assert_eq!((r.chosen, r.choice, r.challenger), (Some(v6), ChoiceKind::Holding, Some((v4, 1))), "{r:?}");
    let silent_row = r.addresses.iter().find(|a| a.ip == silent).unwrap();
    assert!(!silent_row.working && silent_row.test_failures == 1, "{silent_row:?}");
    node.test(&url, test_timeout).await.unwrap();
    assert_eq!(entry4.accepted(), before4 + 1, "a routine test covers only the address in use");
    let r = report();
    assert_eq!((r.chosen, r.choice, r.previous), (Some(v4), ChoiceKind::Switched, Some(v6)), "{r:?}");
    let before = entry4.accepted();
    exchange(&out, &echo).await;
    assert_eq!(entry4.accepted(), before + 1, "connections follow the choice");

    // 3. The address in use goes down (refuses): connections move to the
    //    next address at once, well within the attempt delay, and the
    //    choice follows (failed over), without waiting for a test.
    entry4.take_down().await;
    let took = exchange(&out, &echo).await;
    eprintln!("connection after the address in use went down: {took:?}");
    assert!(took < ferry_common::net::ATTEMPT_DELAY + Duration::from_millis(200), "{took:?}");
    let r = report();
    assert_eq!((r.chosen, r.choice, r.previous), (Some(v6), ChoiceKind::FailedOver, Some(v4)), "{r:?}");
    let down = r.addresses.iter().find(|a| a.ip == v4).unwrap();
    assert!(!down.working && down.connect_failures >= 1, "its score dropped: {down:?}");
    // The next evaluation keeps it.
    node.test(&url, test_timeout).await.unwrap();
    let r = report();
    assert_eq!(r.chosen, Some(v6), "{r:?}");
    let in_use = entry6.accepted();
    exchange(&out, &echo).await;
    assert_eq!(entry6.accepted(), in_use + 1);

    // 4. 127.0.0.1 comes back, faster than ::1. Routine evaluations test
    //    only the address in use while it works, so nothing moves back yet.
    entry4.bring_up().await;
    let before4 = entry4.accepted();
    for _ in 0..2 {
        node.test(&url, test_timeout).await.unwrap();
        assert_eq!(report().chosen, Some(v6));
    }
    assert_eq!(entry4.accepted(), before4, "no test traffic to addresses not due for one");

    // The comeback is seen when every address is tested again. That happens
    // every ten minutes, after a network change, or when DNS lists an address
    // the dialer has no record of; the last is used here: DNS stops listing
    // 127.0.0.1 and, once its TTL has run out, lists it again.
    *dns.answer.lock().unwrap() = (vec![silent, v6], TTL);
    let asked = dns.asked.load(Ordering::SeqCst);
    exchange(&out, &echo).await;
    assert!(dns.asked.load(Ordering::SeqCst) > asked, "a connection asks DNS");
    assert!(report().addresses.iter().any(|a| a.ip == v4), "still within its TTL");
    tokio::time::sleep(TTL + Duration::from_millis(100)).await;
    exchange(&out, &echo).await;
    let r = report();
    assert!(r.addresses.iter().all(|a| a.ip != v4), "an address DNS dropped is gone after its TTL: {r:?}");
    *dns.answer.lock().unwrap() = (vec![silent, v6, v4], TTL);
    // Clearly better, but only once: held, not switched (hysteresis).
    node.test(&url, test_timeout).await.unwrap();
    let r = report();
    assert_eq!((r.chosen, r.choice), (Some(v6), ChoiceKind::Holding), "{r:?}");
    assert_eq!(r.challenger.map(|(ip, _)| ip), Some(v4));
    // Still so at the next evaluation: now it switches.
    node.test(&url, test_timeout).await.unwrap();
    let r = report();
    assert_eq!((r.chosen, r.choice, r.previous), (Some(v4), ChoiceKind::Switched, Some(v6)), "{r:?}");
    let before4 = entry4.accepted();
    exchange(&out, &echo).await;
    assert_eq!(entry4.accepted(), before4 + 1);

    // 5. Every TLS connection, whichever address it went to, presented the
    //    server's name, never an address.
    let names: Vec<Option<String>> =
        entry4.names.lock().unwrap().iter().chain(entry6.names.lock().unwrap().iter()).cloned().collect();
    assert!(names.len() >= 10, "{names:?}");
    assert!(names.iter().all(|n| n.as_deref() == Some(HOST)), "{names:?}");
    assert!(entry4.accepted() > 0 && entry6.accepted() > 0);

    // UDP goes to the address in use as well (Trojan UDP rides TLS).
    let before4 = entry4.accepted();
    let socket = out.connect_udp().await.unwrap();
    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target: Target = udp_echo.local_addr().unwrap().into();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], from).await;
        }
    });
    socket.send_to(b"over udp", &udp_target).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"over udp");
    assert_eq!(entry4.accepted(), before4 + 1);

    entry4.take_down().await;
    entry6.take_down().await;
    drop(sing_box);
}
