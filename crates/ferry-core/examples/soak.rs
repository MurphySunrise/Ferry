//! Load and soak harness for a running core, all on loopback (section 十五,
//! 15.17). Starts its own echo servers and a minimal SOCKS5 "proxy server",
//! then drives the core's mixed port as SOCKS5 clients and samples the
//! core's memory and descriptors.
//!
//! The core must run with a profile like
//!
//! ```yaml
//! proxies:
//!   - {name: up, type: socks5, server: 127.0.0.1, port: 17993}
//! proxy-groups:
//!   - {name: PROXY, type: select, proxies: [up]}
//! rules:
//!   - DST-PORT,17994,PROXY
//!   - MATCH,DIRECT
//! ```
//!
//! Ports: 17991 TCP echo (reached DIRECT), 17992 UDP echo, 17993 SOCKS5
//! server, 17994 TCP echo (reached through the node).
//!
//! `cargo run --release -p ferry-core --example soak -- conc <mixed port> <core pid> <connections> <seconds>`
//! `cargo run --release -p ferry-core --example soak -- soak <mixed port> <core pid> <seconds>`

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const DIRECT_ECHO: u16 = 17991;
const UDP_ECHO: u16 = 17992;
const UPSTREAM: u16 = 17993;
const PROXIED_ECHO: u16 = 17994;

#[derive(Default)]
struct Counters {
    opened: AtomicU64,
    open_failed: AtomicU64,
    echoes: AtomicU64,
    echo_errors: AtomicU64,
    data_errors: AtomicU64,
    short_ok: AtomicU64,
    short_err: AtomicU64,
    burst_ok: AtomicU64,
    burst_err: AtomicU64,
    udp_ok: AtomicU64,
    udp_lost: AtomicU64,
    bytes: AtomicU64,
}

/// A small xorshift generator for payloads.
struct Rng(u64);
impl Rng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
    }
}

// Distinguish a completed SOCKS handshake from a connection that
// reached the fake upstream and the echo server.
static ACCEPT_DIRECT: AtomicU64 = AtomicU64::new(0);
static ACCEPT_PROXY: AtomicU64 = AtomicU64::new(0);
static ACCEPT_UPSTREAM: AtomicU64 = AtomicU64::new(0);
static UPSTREAM_ERRORS: AtomicU64 = AtomicU64::new(0);

async fn tcp_echo(port: u16) {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("echo port");
    loop {
        let Ok((mut s, _)) = listener.accept().await else { continue };
        let accepted = if port == DIRECT_ECHO { &ACCEPT_DIRECT } else { &ACCEPT_PROXY };
        accepted.fetch_add(1, Relaxed);
        tokio::spawn(async move {
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
    }
}

async fn udp_echo(port: u16) {
    let socket = UdpSocket::bind(("127.0.0.1", port)).await.expect("udp echo port");
    let mut buf = vec![0u8; 65536];
    loop {
        if let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    }
}

/// A SOCKS5 server (no authentication, CONNECT to IPv4 or a name) that
/// stands for a proxy node.
async fn upstream(port: u16) {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("upstream port");
    loop {
        let Ok((mut s, _)) = listener.accept().await else { continue };
        ACCEPT_UPSTREAM.fetch_add(1, Relaxed);
        tokio::spawn(async move {
            let mut head = [0u8; 2];
            s.read_exact(&mut head).await.ok()?;
            let mut methods = vec![0u8; head[1] as usize];
            s.read_exact(&mut methods).await.ok()?;
            s.write_all(&[5, 0]).await.ok()?;
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.ok()?;
            let host = match req[3] {
                1 => {
                    let mut ip = [0u8; 4];
                    s.read_exact(&mut ip).await.ok()?;
                    Ipv4Addr::from(ip).to_string()
                }
                3 => {
                    let len = s.read_u8().await.ok()?;
                    let mut name = vec![0u8; len as usize];
                    s.read_exact(&mut name).await.ok()?;
                    String::from_utf8(name).ok()?
                }
                _ => return None,
            };
            let port = s.read_u16().await.ok()?;
            let mut out = match TcpStream::connect((host.as_str(), port)).await {
                Ok(s) => s,
                Err(e) => {
                    if UPSTREAM_ERRORS.fetch_add(1, Relaxed) == 0 {
                        eprintln!("mock upstream connect: {e}");
                    }
                    return None;
                }
            };
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
            let _ = tokio::io::copy_bidirectional(&mut s, &mut out).await;
            Some(())
        });
    }
}

/// A CONNECT through the core's mixed port.
async fn socks_connect(mixed: u16, port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(("127.0.0.1", mixed)).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::other(format!("socks reply {}", reply[1])));
    }
    Ok(s)
}

async fn echo_once(s: &mut TcpStream, rng: &mut Rng, size: usize, c: &Counters) -> bool {
    let mut out = vec![0u8; size];
    rng.fill(&mut out);
    let mut back = vec![0u8; size];
    let ok = tokio::time::timeout(Duration::from_secs(10), async {
        s.write_all(&out).await?;
        s.read_exact(&mut back).await?;
        Ok::<_, std::io::Error>(())
    })
    .await;
    match ok {
        Ok(Ok(())) if back == out => {
            c.echoes.fetch_add(1, Relaxed);
            c.bytes.fetch_add(2 * size as u64, Relaxed);
            true
        }
        Ok(Ok(())) => {
            c.data_errors.fetch_add(1, Relaxed);
            false
        }
        _ => {
            c.echo_errors.fetch_add(1, Relaxed);
            false
        }
    }
}

/// A SOCKS5 UDP association through the core: the control connection and
/// the socket the datagrams go from.
async fn udp_assoc(mixed: u16) -> std::io::Result<(TcpStream, UdpSocket, SocketAddr)> {
    let mut s = TcpStream::connect(("127.0.0.1", mixed)).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::other("udp associate refused"));
    }
    let mut relay = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    if relay.ip().is_unspecified() {
        relay.set_ip(Ipv4Addr::LOCALHOST.into());
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    Ok((s, socket, relay))
}

async fn udp_round(socket: &UdpSocket, relay: SocketAddr, rng: &mut Rng, c: &Counters) {
    let mut payload = vec![0u8; 200];
    rng.fill(&mut payload);
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&UDP_ECHO.to_be_bytes());
    packet.extend_from_slice(&payload);
    if socket.send_to(&packet, relay).await.is_err() {
        c.udp_lost.fetch_add(1, Relaxed);
        return;
    }
    let mut buf = [0u8; 2048];
    match tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf)).await {
        Ok(Ok(n)) if n == packet.len() && buf[10..n] == payload[..] => {
            c.udp_ok.fetch_add(1, Relaxed);
        }
        _ => {
            c.udp_lost.fetch_add(1, Relaxed);
        }
    }
}

/// Resident and peak figures of the core as `ps` reports them, in MB, plus
/// open descriptors from `lsof`, and CPU time.
fn sample(pid: u32) -> (f64, u64, String) {
    let ps = std::process::Command::new("/bin/ps").args(["-o", "rss=,time=", "-p", &pid.to_string()]).output();
    let (rss, time) = match ps {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            let mut parts = text.split_whitespace();
            let rss = parts.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) / 1024.0;
            (rss, parts.next().unwrap_or("?").to_string())
        }
        Err(_) => (0.0, "?".into()),
    };
    let fds = std::process::Command::new("/usr/sbin/lsof")
        .args(["-nP", "-p", &pid.to_string()])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().count().saturating_sub(1) as u64)
        .unwrap_or(0);
    (rss, fds, time)
}

/// The physical footprint (what Activity Monitor shows), from `footprint`.
fn footprint(pid: u32) -> Option<f64> {
    let out = std::process::Command::new("/usr/bin/footprint").args(["-p", &pid.to_string()]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.contains("Footprint:"))?;
    let mut words = line.split_whitespace().skip_while(|w| *w != "Footprint:").skip(1);
    let value: f64 = words.next()?.parse().ok()?;
    Some(match words.next()? {
        "KB" => value / 1024.0,
        "MB" => value,
        "GB" => value * 1024.0,
        _ => value / (1024.0 * 1024.0),
    })
}

fn report(label: &str, pid: u32, c: &Counters, started: Instant) {
    let (rss, fds, cpu) = sample(pid);
    let fp = footprint(pid).map(|f| format!("{f:.1}")).unwrap_or_else(|| "?".into());
    println!(
        "[{label} {:>6.0}s] rss {rss:.1} MB footprint {fp} MB fds {fds} cpu {cpu} | open {} fail {} echo {} err {} data-err {} | short {}/{} burst {}/{} | udp {}/{} lost",
        started.elapsed().as_secs_f64(),
        c.opened.load(Relaxed),
        c.open_failed.load(Relaxed),
        c.echoes.load(Relaxed),
        c.echo_errors.load(Relaxed),
        c.data_errors.load(Relaxed),
        c.short_ok.load(Relaxed),
        c.short_err.load(Relaxed),
        c.burst_ok.load(Relaxed),
        c.burst_err.load(Relaxed),
        c.udp_ok.load(Relaxed),
        c.udp_lost.load(Relaxed),
    );
}

/// `n` connections held open for `secs`, each echoing every ~5 s; 20% go
/// through the node. Plus 50 UDP associations.
async fn concurrent(mixed: u16, pid: u32, n: usize, secs: u64) {
    let c = Arc::new(Counters::default());
    let started = Instant::now();
    report("before", pid, &c, started);
    let mut conns = Vec::with_capacity(n);
    let mut opening = Vec::new();
    for i in 0..n {
        let port = if i % 5 == 0 { PROXIED_ECHO } else { DIRECT_ECHO };
        opening.push(tokio::spawn(async move { socks_connect(mixed, port).await }));
    }
    for t in opening {
        match t.await.unwrap() {
            Ok(s) => conns.push(s),
            Err(_) => {
                c.open_failed.fetch_add(1, Relaxed);
            }
        }
    }
    c.opened.store(conns.len() as u64, Relaxed);
    println!("opened {}/{} in {:.2} s", conns.len(), n, started.elapsed().as_secs_f64());
    report("opened", pid, &c, started);
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut tasks = Vec::new();
    for (i, mut s) in conns.into_iter().enumerate() {
        let c = c.clone();
        tasks.push(tokio::spawn(async move {
            let mut rng = Rng(0x9e3779b97f4a7c15 ^ i as u64);
            tokio::time::sleep(Duration::from_millis((i as u64 * 7) % 5000)).await;
            while Instant::now() < deadline {
                if !echo_once(&mut s, &mut rng, 512, &c).await {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }));
    }
    for i in 0..50u64 {
        let c = c.clone();
        tasks.push(tokio::spawn(async move {
            let Ok((_ctl, socket, relay)) = udp_assoc(mixed).await else {
                c.udp_lost.fetch_add(1, Relaxed);
                return;
            };
            let mut rng = Rng(0x1234 ^ i);
            while Instant::now() < deadline {
                udp_round(&socket, relay, &mut rng, &c).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }));
    }
    let mut peak = 0.0f64;
    let mut peak_fds = 0;
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(10)).await;
        let (rss, fds, _) = sample(pid);
        peak = peak.max(rss);
        peak_fds = peak_fds.max(fds);
        report("hold", pid, &c, started);
    }
    for t in tasks {
        let _ = t.await;
    }
    println!("accepted: direct echo {}, proxy {}, proxied echo {}, upstream dial failures {}",
        ACCEPT_DIRECT.load(Relaxed), ACCEPT_UPSTREAM.load(Relaxed),
        ACCEPT_PROXY.load(Relaxed), UPSTREAM_ERRORS.load(Relaxed));
    println!("peak rss {peak:.1} MB, peak fds {peak_fds}");
    report("closed", pid, &c, started);
    tokio::time::sleep(Duration::from_secs(10)).await;
    report("closed+10s", pid, &c, started);
}

/// Long and short connections, bursts and UDP for `secs`.
async fn soak(mixed: u16, pid: u32, secs: u64) {
    let c = Arc::new(Counters::default());
    let started = Instant::now();
    let deadline = started + Duration::from_secs(secs);
    report("start", pid, &c, started);
    // 200 long connections, each echoing once a second.
    for i in 0..200u64 {
        let c = c.clone();
        tokio::spawn(async move {
            let port = if i % 5 == 0 { PROXIED_ECHO } else { DIRECT_ECHO };
            let mut rng = Rng(0xabcdef ^ i);
            while Instant::now() < deadline {
                let Ok(mut s) = socks_connect(mixed, port).await else {
                    c.open_failed.fetch_add(1, Relaxed);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                c.opened.fetch_add(1, Relaxed);
                while Instant::now() < deadline && echo_once(&mut s, &mut rng, 1024, &c).await {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        });
    }
    // 20 short connections a second.
    {
        let c = c.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            let mut i = 0u64;
            while Instant::now() < deadline {
                tick.tick().await;
                i += 1;
                let c = c.clone();
                tokio::spawn(async move {
                    let port = if i % 5 == 0 { PROXIED_ECHO } else { DIRECT_ECHO };
                    let mut rng = Rng(0x5555 ^ i);
                    let ok = match socks_connect(mixed, port).await {
                        Ok(mut s) => echo_once(&mut s, &mut rng, 4096, &c).await,
                        Err(_) => false,
                    };
                    if ok { &c.short_ok } else { &c.short_err }.fetch_add(1, Relaxed);
                });
            }
        });
    }
    // 500 at once every 2 minutes.
    {
        let c = c.clone();
        tokio::spawn(async move {
            let mut round = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(120)).await;
                if Instant::now() >= deadline {
                    return;
                }
                round += 1;
                let mut tasks = Vec::new();
                for i in 0..500u64 {
                    let c = c.clone();
                    tasks.push(tokio::spawn(async move {
                        let mut rng = Rng(round << 20 ^ i);
                        let ok = match socks_connect(mixed, DIRECT_ECHO).await {
                            Ok(mut s) => echo_once(&mut s, &mut rng, 2048, &c).await,
                            Err(_) => false,
                        };
                        if ok { &c.burst_ok } else { &c.burst_err }.fetch_add(1, Relaxed);
                    }));
                }
                for t in tasks {
                    let _ = t.await;
                }
            }
        });
    }
    // 20 long UDP associations, and a new short one every second.
    for i in 0..20u64 {
        let c = c.clone();
        tokio::spawn(async move {
            let Ok((_ctl, socket, relay)) = udp_assoc(mixed).await else {
                c.udp_lost.fetch_add(1, Relaxed);
                return;
            };
            let mut rng = Rng(0x7777 ^ i);
            while Instant::now() < deadline {
                udp_round(&socket, relay, &mut rng, &c).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    {
        let c = c.clone();
        tokio::spawn(async move {
            let mut i = 0u64;
            while Instant::now() < deadline {
                i += 1;
                let c = c.clone();
                tokio::spawn(async move {
                    if let Ok((_ctl, socket, relay)) = udp_assoc(mixed).await {
                        let mut rng = Rng(0x9999 ^ i);
                        for _ in 0..3 {
                            udp_round(&socket, relay, &mut rng, &c).await;
                        }
                    } else {
                        c.udp_lost.fetch_add(1, Relaxed);
                    }
                });
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
    let mut samples: Vec<(f64, f64)> = Vec::new();
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let t = started.elapsed().as_secs_f64();
        if let Some(fp) = footprint(pid) {
            samples.push((t, fp));
        }
        report("soak", pid, &c, started);
    }
    tokio::time::sleep(Duration::from_secs(15)).await;
    report("end", pid, &c, started);
    // Least-squares trend of the footprint, ignoring the first 2 minutes.
    let tail: Vec<(f64, f64)> = samples.iter().copied().filter(|(t, _)| *t >= 120.0).collect();
    if tail.len() >= 3 {
        let n = tail.len() as f64;
        let (sx, sy) = tail.iter().fold((0.0, 0.0), |(a, b), (x, y)| (a + x, b + y));
        let (mx, my) = (sx / n, sy / n);
        let (num, den) = tail.iter().fold((0.0, 0.0), |(a, b), (x, y)| (a + (x - mx) * (y - my), b + (x - mx) * (x - mx)));
        let min = tail.iter().map(|s| s.1).fold(f64::MAX, f64::min);
        let max = tail.iter().map(|s| s.1).fold(0.0, f64::max);
        println!(
            "footprint after 2 min: {} samples, min {min:.1} MB, max {max:.1} MB, first {:.1}, last {:.1}, trend {:+.2} MB/hour",
            tail.len(),
            tail[0].1,
            tail[tail.len() - 1].1,
            num / den * 3600.0
        );
    }
    println!("bytes echoed: {}", c.bytes.load(Relaxed));
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| -> u64 { args.get(i).and_then(|s| s.parse().ok()).expect("see the usage in the source") };
    // A burst of clients sharing the same scheduler with their fake
    // servers can starve accept() and overflow the loopback listen queue.
    // Keep the burst unchanged and give the servers their own workers.
    let servers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3).enable_all().build().expect("echo runtime");
    servers.spawn(tcp_echo(DIRECT_ECHO));
    servers.spawn(tcp_echo(PROXIED_ECHO));
    servers.spawn(udp_echo(UDP_ECHO));
    servers.spawn(upstream(UPSTREAM));
    tokio::time::sleep(Duration::from_millis(200)).await;
    match args.first().map(String::as_str) {
        Some("conc") => concurrent(arg(1) as u16, arg(2) as u32, arg(3) as usize, arg(4)).await,
        Some("soak") => soak(arg(1) as u16, arg(2) as u32, arg(3)).await,
        _ => eprintln!("usage: soak conc <mixed port> <core pid> <connections> <seconds> | soak soak <mixed port> <core pid> <seconds>"),
    }
    servers.shutdown_background();
}
