//! Root-only smoke test for TUN mode.
//!
//! Starts the TUN with a handler that sends everything straight out through
//! the physical interface (no proxy, no rules), so the whole capture path can
//! be checked on a real machine: utun device, routes, DNS takeover, fake-IP
//! answers, the userspace stack, and the clean-up on exit.
//!
//! Build as yourself, run as root (running cargo itself under sudo would
//! leave root-owned files in the build directory):
//!
//!     cargo build -p ferry-tun --example tun_smoke
//!     sudo ~/Library/Caches/ferry-target/debug/examples/tun_smoke
//!
//! Press Ctrl-C to stop; routes and DNS are restored. If the program was
//! killed and the network looks broken, run it once with `--recover`.
//!
//! With `--ipv6` IPv6 is captured too (`::/1` and `8000::/1` through the
//! device, fake IPv6 addresses from `fdfe:dcba:9876::/64`).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use ferry_common::{net, BoxStream, Host, InboundHandler, Session, Target, UdpAssociation};
use ferry_dns::{Dns, DnsConfig, Ipv6Policy};
use ferry_tun::{Ipv6Mode, TunOptions, DEFAULT_ADDRESS6};

struct Direct {
    dns: Arc<Dns>,
    tcp: AtomicU64,
    udp: AtomicU64,
}

impl Direct {
    /// What the dispatcher will do in the real core: a fake address stands
    /// for a domain; resolve that domain for real.
    async fn real_addr(&self, target: &Target) -> io::Result<(SocketAddr, String)> {
        let ip = match &target.host {
            Host::Ip(ip) => *ip,
            Host::Domain(d) => self.dns.resolve(d).await?[0],
        };
        if !self.dns.is_fake_ip(ip) {
            return Ok((SocketAddr::new(ip, target.port), ip.to_string()));
        }
        let domain = self
            .dns
            .fake_to_domain(ip)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("stale fake address {ip}")))?;
        let real: IpAddr = self.dns.resolve(&domain).await?[0];
        Ok((SocketAddr::new(real, target.port), domain))
    }
}

#[async_trait]
impl InboundHandler for Direct {
    async fn handle_tcp(&self, mut stream: BoxStream, session: Session) {
        let n = self.tcp.fetch_add(1, Ordering::Relaxed) + 1;
        let result = async {
            let (addr, name) = self.real_addr(&session.target).await?;
            println!("tcp #{n}  {} -> {name}:{} ({addr})", session.source, session.target.port);
            let mut out = net::connect_tcp(addr).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut out).await
        }
        .await;
        match result {
            Ok((up, down)) => println!("tcp #{n}  closed, {up} bytes up, {down} bytes down"),
            Err(e) => println!("tcp #{n}  {} failed: {e}", session.target),
        }
    }

    async fn handle_udp(&self, assoc: Box<dyn UdpAssociation>, session: Session) {
        let n = self.udp.fetch_add(1, Ordering::Relaxed) + 1;
        println!("udp #{n}  {} -> {} (first packet)", session.source, session.target);
        let Ok(socket) = net::bind_udp(false) else { return };
        // Without IPv6 on the physical interface this fails; IPv6 is then dropped.
        let socket6 = net::bind_udp(true).ok();
        // Real remote address -> the address the application sent to.
        let mut seen: HashMap<SocketAddr, Target> = HashMap::new();
        let mut buf = vec![0u8; 65535];
        let mut buf6 = vec![0u8; 65535];
        loop {
            tokio::select! {
                packet = assoc.recv() => {
                    let Ok((data, dst)) = packet else { break };
                    let Ok((addr, _)) = self.real_addr(&dst).await else { continue };
                    seen.insert(addr, dst);
                    match (&socket6, addr.is_ipv4()) {
                        (_, true) => { let _ = socket.send_to(&data, addr).await; }
                        (Some(socket6), false) => { let _ = socket6.send_to(&data, addr).await; }
                        (None, false) => {}
                    }
                }
                reply = socket.recv_from(&mut buf) => {
                    let Ok((len, from)) = reply else { break };
                    let shown = seen.get(&from).cloned().unwrap_or_else(|| Target::from(from));
                    let _ = assoc.send(&buf[..len], &shown).await;
                }
                reply = async { socket6.as_ref().unwrap().recv_from(&mut buf6).await }, if socket6.is_some() => {
                    let Ok((len, from)) = reply else { break };
                    let shown = seen.get(&from).cloned().unwrap_or_else(|| Target::from(from));
                    let _ = assoc.send(&buf6[..len], &shown).await;
                }
            }
        }
        println!("udp #{n}  {} ended", session.source);
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let ipv6 = std::env::args().any(|a| a == "--ipv6");
    let opts = TunOptions { ipv6: if ipv6 { Ipv6Mode::Capture } else { Ipv6Mode::Untouched }, ..TunOptions::default() };
    if std::env::args().any(|a| a == "--recover") {
        match ferry_tun::recover(&opts.state_dir) {
            Ok(()) => println!("Nothing left to undo: routes and DNS are as they were."),
            Err(e) => println!("Recovery failed: {e}\nRun this with sudo."),
        }
        return;
    }

    let dns = Dns::new(DnsConfig {
        fake_ip_range: opts.address.clone(),
        ipv6_policy: Some(if ipv6 { Ipv6Policy::Proxy } else { Ipv6Policy::Disabled }),
        fake_ip_range6: ipv6.then(|| DEFAULT_ADDRESS6.to_string()),
        ..DnsConfig::default()
    })
    .expect("default DNS configuration is valid");
    let handler = Arc::new(Direct { dns: dns.clone(), tcp: AtomicU64::new(0), udp: AtomicU64::new(0) });

    let handle = match ferry_tun::start(opts, handler, dns).await {
        Ok(h) => h,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            println!("{e}\n\nRun the built program with sudo:\n    sudo {}", std::env::args().next().unwrap_or_default());
            std::process::exit(1);
        }
        Err(e) => {
            println!("TUN could not start: {e}");
            std::process::exit(1);
        }
    };

    match handle.ipv6_address() {
        Some(address6) => println!(
            "TUN is up on {} ({address6}). All IPv4 and IPv6 traffic of this Mac now passes through it.",
            handle.device_name()
        ),
        None => println!("TUN is up on {}. All IPv4 traffic of this Mac now passes through it.", handle.device_name()),
    }
    println!();
    println!("Try, in another terminal:");
    println!("    curl -sI https://www.apple.com | head -1      (expect an HTTP status line)");
    println!("    dig +short www.apple.com                      (expect an address in 198.18.x.x)");
    println!("    ping -c 2 1.1.1.1                             (answered locally, well under 1 ms)");
    if ipv6 {
        println!("    dig +short AAAA www.apple.com                 (expect an address in fdfe:dcba:9876::/64)");
        println!("    curl -6 -sI https://www.apple.com | head -1   (IPv6 through the tunnel)");
        println!("    ping6 -c 2 2606:4700:4700::1111               (answered locally)");
        println!("    ifconfig {} inet6; netstat -rn -f inet6 | grep {}", handle.device_name(), handle.device_name());
    }
    println!("and open a few pages in a browser. Each connection is listed below.");
    println!();
    println!("Press Ctrl-C to stop. Routes and DNS are restored on exit.");
    println!();

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
        _ = hangup.recv() => {}
    }

    println!("\nStopping...");
    match handle.shutdown().await {
        Ok(()) => println!("Routes and DNS restored."),
        Err(e) => println!("Clean-up reported an error: {e}\nRun again with --recover."),
    }
}
