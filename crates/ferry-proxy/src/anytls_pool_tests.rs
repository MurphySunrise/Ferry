//! Session reuse in the AnyTLS client, against the stand-in server of
//! `loopback_tests` behind a harness that counts, and can cut, the TLS
//! connections it accepts. The same behaviour against a real sing-box is in
//! `sing_box_tests`.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use ferry_common::{BoxStream, Dialer, Outbound, Target};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;

use crate::anytls::{build_with, PoolConfig};
use crate::loopback_tests::anytls_server::Server;
use crate::loopback_tests::{check_tcp, check_udp, ip_target, tcp_banner, tcp_echo, udp_echo, STEP};
use crate::{anytls_session_stats, AnyTlsSessionStats};

const PASSWORD: &str = "pool-pass";

// ---- The harness ----

/// A TCP connection the harness can cut at any moment, whoever else holds it.
struct Cuttable(Arc<Mutex<Option<TcpStream>>>);

fn cut() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "cut by the test")
}

impl AsyncRead for Cuttable {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.0.lock().unwrap().as_mut() {
            Some(tcp) => Pin::new(tcp).poll_read(cx, buf),
            None => Poll::Ready(Err(cut())),
        }
    }
}

impl AsyncWrite for Cuttable {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.0.lock().unwrap().as_mut() {
            Some(tcp) => Pin::new(tcp).poll_write(cx, buf),
            None => Poll::Ready(Err(cut())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0.lock().unwrap().as_mut() {
            Some(tcp) => Pin::new(tcp).poll_flush(cx),
            None => Poll::Ready(Err(cut())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0.lock().unwrap().as_mut() {
            Some(tcp) => Pin::new(tcp).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// Decrements a counter when dropped, also when its task is aborted.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An AnyTLS server on a fixed loopback port that can go down and come back.
struct Harness {
    addr: SocketAddr,
    server: Server,
    acceptor: TlsAcceptor,
    /// SHA-256 of the server's certificate.
    cert_sha256: [u8; 32],
    /// TLS connections accepted, ever.
    accepted: Arc<AtomicUsize>,
    /// Connections whose session the server is still serving.
    live: Arc<AtomicUsize>,
    /// Weak, so that a connection the server lets go of really closes.
    conns: Arc<Mutex<Vec<std::sync::Weak<Mutex<Option<TcpStream>>>>>>,
    listener: Mutex<Option<AbortHandle>>,
}

impl Harness {
    async fn start(server: Server) -> Arc<Self> {
        let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".to_owned()]).unwrap();
        let cert_sha256 = crate::crypto::sha256(cert.cert.der());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Arc::new(Self {
            addr: listener.local_addr().unwrap(),
            server,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            cert_sha256,
            accepted: Arc::default(),
            live: Arc::default(),
            conns: Arc::default(),
            listener: Mutex::new(None),
        });
        this.listen_on(listener);
        this
    }

    fn listen_on(self: &Arc<Self>, listener: TcpListener) {
        let this = self.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                this.accepted.fetch_add(1, Ordering::SeqCst);
                this.live.fetch_add(1, Ordering::SeqCst);
                let live = Live(this.live.clone());
                let tcp = Arc::new(Mutex::new(Some(tcp)));
                {
                    let mut conns = this.conns.lock().unwrap();
                    conns.retain(|conn| conn.strong_count() > 0);
                    conns.push(Arc::downgrade(&tcp));
                }
                let (acceptor, server) = (this.acceptor.clone(), this.server.clone());
                tokio::spawn(async move {
                    let _live = live;
                    if let Ok(tls) = acceptor.accept(Cuttable(tcp)).await {
                        let _ = server.serve(Box::new(tls) as BoxStream).await;
                    }
                });
            }
        });
        *self.listener.lock().unwrap() = Some(task.abort_handle());
    }

    /// Back on the same port.
    async fn resume(self: &Arc<Self>) {
        let listener = TcpListener::bind(self.addr).await.unwrap();
        self.listen_on(listener);
    }

    /// Cuts every connection: the server process is gone.
    fn cut_all(&self) {
        for conn in self.conns.lock().unwrap().drain(..) {
            if let Some(conn) = conn.upgrade() {
                conn.lock().unwrap().take();
            }
        }
    }

    /// Stops listening and cuts every connection.
    fn stop(&self) {
        if let Some(listener) = self.listener.lock().unwrap().take() {
            listener.abort();
        }
        self.cut_all();
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Fast settings for tests: checks every 100 ms, idle for 300 ms is too long.
fn quick(config: &mut PoolConfig) {
    config.check_interval = Duration::from_millis(100);
    config.idle_timeout = Duration::from_millis(300);
    config.heart_grace = Duration::from_millis(500);
}

fn anytls(name: &str, harness: &Harness, extra: serde_json::Value, tune: impl FnOnce(&mut PoolConfig)) -> Arc<dyn Outbound> {
    let mut config = json!({
        "name": name, "type": "anytls", "server": "127.0.0.1", "port": harness.addr.port(),
        "password": PASSWORD, "sni": "proxy.test", "skip-cert-verify": true, "udp": true,
    });
    config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    build_with(&serde_json::from_value(config).unwrap(), Dialer::system(), tune).unwrap()
}

/// The figures of the live (not retired) node called `name`.
fn stats(name: &str) -> AnyTlsSessionStats {
    anytls_session_stats()
        .into_iter()
        .find(|s| s.node == name && !s.retired)
        .unwrap_or_else(|| panic!("no AnyTLS node {name}"))
}

/// Waits until `check` holds; fails with `what` after a while.
async fn until(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..500 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting until {what}");
}

/// One small echo exchange on its own stream.
async fn echo_once(out: &Arc<dyn Outbound>, echo: &Target, data: &[u8]) -> io::Result<()> {
    let work = async {
        let mut stream = out.connect_tcp(echo).await?;
        stream.write_all(data).await?;
        stream.flush().await?;
        let mut back = vec![0u8; data.len()];
        stream.read_exact(&mut back).await?;
        assert_eq!(back, data);
        Ok(())
    };
    tokio::time::timeout(STEP, work).await.expect("echo timed out")
}

// ---- Reuse ----

#[tokio::test]
async fn sequential_streams_share_one_session() {
    let name = "pool-sequential";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({}), |_| {});
    let echo = ip_target(tcp_echo().await);
    let banner = ip_target(tcp_banner().await);
    for round in 0..5 {
        check_tcp(&out, &echo).await;
        until("the session is back in the pool", || stats(name).sessions_idle == 1).await;
        assert_eq!(harness.accepted(), 1, "round {round}");
    }
    // A server-first destination and UDP ride on it too.
    crate::loopback_tests::check_banner(&out, &banner).await;
    until("the session is back in the pool", || stats(name).sessions_idle == 1).await;
    check_udp(&out, &[ip_target(udp_echo().await)]).await;
    until("the session is back in the pool", || stats(name).sessions_idle == 1).await;
    assert_eq!(harness.accepted(), 1);

    let s = stats(name);
    assert_eq!((s.sessions_created, s.streams_opened, s.sessions_reused), (1, 7, 6), "{s:?}");
    assert_eq!((s.sessions_open, s.sessions_idle), (1, 1));
    let seen = harness.server.seen.lock().unwrap();
    // One settings frame, and streams 1 to 7 on it.
    assert_eq!(seen.settings.len(), 1);
    assert_eq!(seen.syn_positions, (0..7).map(|i| (0, i)).collect::<Vec<_>>());
}

#[tokio::test]
async fn concurrent_streams_get_a_session_each_and_the_pool_keeps_them() {
    let name = "pool-concurrent";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({}), |_| {});
    let echo = ip_target(tcp_echo().await);

    // Five at once: five sessions, none waiting for another.
    let mut streams = Vec::new();
    for i in 0..5u8 {
        let mut stream = out.connect_tcp(&echo).await.unwrap();
        stream.write_all(&[i; 10]).await.unwrap();
        streams.push(stream);
    }
    for (i, stream) in streams.iter_mut().enumerate() {
        let mut back = [0u8; 10];
        tokio::time::timeout(STEP, stream.read_exact(&mut back)).await.unwrap().unwrap();
        assert_eq!(back, [i as u8; 10]);
    }
    assert_eq!(harness.accepted(), 5);
    drop(streams);
    until("all five are idle", || stats(name).sessions_idle == 5).await;

    // Five at once again: all from the pool.
    let work = (0..5u8).map(|i| {
        let (out, echo) = (out.clone(), echo.clone());
        tokio::spawn(async move { echo_once(&out, &echo, &[i; 100]).await })
    });
    for task in work.collect::<Vec<_>>() {
        task.await.unwrap().unwrap();
    }
    assert_eq!(harness.accepted(), 5);
    let s = stats(name);
    assert_eq!((s.sessions_created, s.sessions_reused, s.streams_opened), (5, 5, 10), "{s:?}");
}

#[tokio::test]
async fn the_most_recently_used_session_is_taken_first() {
    let name = "pool-mru";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({}), |_| {});
    let echo = ip_target(tcp_echo().await);
    let a = out.connect_tcp(&echo).await.unwrap();
    let b = out.connect_tcp(&echo).await.unwrap();
    drop(a);
    until("one idle", || stats(name).sessions_idle == 1).await;
    drop(b);
    until("two idle", || stats(name).sessions_idle == 2).await;
    // b's session (the second connection) went back last, so it is next.
    echo_once(&out, &echo, b"which").await.unwrap();
    until("both idle again", || stats(name).sessions_idle == 2).await;
    let seen = harness.server.seen.lock().unwrap();
    // The third stream went to the second session, as its second stream.
    assert_eq!(seen.syn_positions, [(0, 0), (1, 0), (1, 1)]);
}

#[tokio::test]
async fn idle_sessions_beyond_the_minimum_are_closed() {
    let name = "pool-reap";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({ "min-idle-session": 2 }), quick);
    let echo = ip_target(tcp_echo().await);
    let streams: Vec<_> = futures_util::future::join_all((0..5).map(|_| out.connect_tcp(&echo))).await;
    drop(streams);
    until("five idle", || stats(name).sessions_idle == 5).await;
    assert_eq!(harness.live(), 5);

    // After the timeout, two stay and three are closed, and the server sees
    // those three connections end.
    until("three reaped", || stats(name).reaped_idle == 3).await;
    until("the server saw them go", || harness.live() == 2).await;
    // The two that stay are kept for good, not just for one more round.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let s = stats(name);
    assert_eq!((s.sessions_idle, s.sessions_open, s.reaped_idle), (2, 2, 3), "{s:?}");
    assert_eq!(harness.live(), 2);
    // They were sent heart requests meanwhile, and are still good.
    assert!(harness.server.seen.lock().unwrap().heart_requests >= 2);
    echo_once(&out, &echo, b"kept").await.unwrap();
    assert_eq!(harness.accepted(), 5);

    // Without a minimum, all of them go.
    let name = "pool-reap-all";
    let out = anytls(name, &harness, json!({}), quick);
    echo_once(&out, &echo, b"once").await.unwrap();
    until("the session is idle", || stats(name).sessions_idle == 1).await;
    until("and then gone", || stats(name).sessions_open == 0).await;
    assert_eq!(stats(name).reaped_idle, 1);
}

#[tokio::test]
async fn configured_timings_follow_the_reference_client() {
    let parse = |extra: serde_json::Value| {
        let mut config = json!({ "name": "t", "type": "anytls", "server": "127.0.0.1", "port": 1, "password": "p" });
        config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let mut seen = None;
        build_with(&serde_json::from_value(config).unwrap(), Dialer::system(), |c| seen = Some(*c)).unwrap();
        seen.unwrap()
    };
    let default = parse(json!({}));
    assert!(default.reuse);
    assert_eq!((default.check_interval, default.idle_timeout), (Duration::from_secs(30), Duration::from_secs(30)));
    assert_eq!((default.min_idle, default.max_sessions), (0, 1024));
    let set = parse(json!({
        "idle-session-check-interval": 60, "idle-session-timeout": "120", "min-idle-session": 3,
        "ferry-max-sessions": 16,
    }));
    assert_eq!((set.check_interval, set.idle_timeout), (Duration::from_secs(60), Duration::from_secs(120)));
    assert_eq!((set.min_idle, set.max_sessions), (3, 16));
    // 5 seconds or less is taken as the default, as anytls-go does.
    let short = parse(json!({ "idle-session-check-interval": 5, "idle-session-timeout": 1 }));
    assert_eq!((short.check_interval, short.idle_timeout), (Duration::from_secs(30), Duration::from_secs(30)));
    assert!(!parse(json!({ "disable-reuse": true })).reuse);
}

#[tokio::test]
async fn with_reuse_disabled_every_stream_has_its_own_session() {
    let name = "pool-no-reuse";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({ "disable-reuse": true }), |_| {});
    let echo = ip_target(tcp_echo().await);
    for _ in 0..3 {
        echo_once(&out, &echo, b"x").await.unwrap();
    }
    until("each session closed", || harness.live() == 0).await;
    assert_eq!(harness.accepted(), 3);
    assert_eq!(stats(name).sessions_reused, 0);
}

// ---- Health ----

#[tokio::test]
async fn a_session_the_server_closed_is_not_reused() {
    let name = "pool-closed-by-server";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({}), |_| {});
    let echo = ip_target(tcp_echo().await);
    echo_once(&out, &echo, b"one").await.unwrap();
    until("idle", || stats(name).sessions_idle == 1).await;

    // The server drops the connection. Once the client has seen that (well
    // before any timer would look at the pool), the session is not handed
    // out: the next stream gets a new one and nothing is retried.
    harness.cut_all();
    until("the client saw the session end", || stats(name).sessions_open == 0).await;
    let before = stats(name);
    assert_eq!(before.sessions_idle, 1, "still in the pool, unchecked: {before:?}");
    echo_once(&out, &echo, b"two").await.unwrap();
    let after = stats(name);
    assert_eq!(after.discarded_dead, before.discarded_dead + 1, "{after:?}");
    assert_eq!((after.streams_retried, after.sessions_reused), (0, 0), "{after:?}");
    assert_eq!(harness.accepted(), 2);
}

#[tokio::test]
async fn a_session_that_stops_answering_heart_requests_is_closed() {
    let name = "pool-heart";
    // The server hangs after each session's first stream, connection open.
    let harness = Harness::start(Server { freeze_after_fin: true, ..Server::new(PASSWORD) }).await;
    let out = anytls(name, &harness, json!({}), |c| {
        quick(c);
        c.idle_timeout = Duration::from_secs(60);
    });
    let echo = ip_target(tcp_echo().await);
    echo_once(&out, &echo, b"one").await.unwrap();
    until("idle", || stats(name).sessions_idle == 1).await;
    // A heart request goes out, nothing comes back, and the session is closed.
    until("found dead", || stats(name).discarded_dead == 1).await;
    assert_eq!(stats(name).sessions_open, 0);
    assert_eq!(stats(name).reaped_idle, 0);
    echo_once(&out, &echo, b"two").await.unwrap();
    assert_eq!(harness.accepted(), 2);
}

#[tokio::test]
async fn a_healthy_idle_session_answers_heart_requests_and_stays() {
    let name = "pool-heart-ok";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({ "min-idle-session": 1 }), quick);
    let echo = ip_target(tcp_echo().await);
    echo_once(&out, &echo, b"one").await.unwrap();
    // Heart requests go out every round, are answered, and the session stays.
    until("idle", || stats(name).sessions_idle == 1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let s = stats(name);
    assert_eq!((s.sessions_idle, s.discarded_dead), (1, 0), "{s:?}");
    assert!(harness.server.seen.lock().unwrap().heart_requests >= 5);
    echo_once(&out, &echo, b"two").await.unwrap();
    assert_eq!(harness.accepted(), 1);
}

#[tokio::test]
async fn a_stream_moves_to_a_new_session_if_the_reused_one_dies_before_data() {
    let name = "pool-retry";
    let server = Server::new(PASSWORD);
    // The server closes the session on the first SYN that is not a session's first.
    server.drop_reused_syns.store(1, Ordering::SeqCst);
    let harness = Harness::start(server).await;
    let out = anytls(name, &harness, json!({}), |_| {});
    let (echo, banner) = (ip_target(tcp_echo().await), ip_target(tcp_banner().await));
    echo_once(&out, &echo, b"warm").await.unwrap();
    until("idle", || stats(name).sessions_idle == 1).await;

    // A server-first destination: the application only reads, so nothing of
    // its own was sent when the session died. The stream moves, the banner
    // arrives once.
    crate::loopback_tests::check_banner(&out, &banner).await;
    let s = stats(name);
    assert_eq!((s.streams_retried, s.sessions_created), (1, 2), "{s:?}");
    assert_eq!(harness.accepted(), 2);
}

#[tokio::test]
async fn data_already_sent_is_never_sent_again() {
    let name = "pool-no-replay";
    let harness = Harness::start(Server { die_on_reused_data: true, ..Server::new(PASSWORD) }).await;
    let out = anytls(name, &harness, json!({}), |_| {});
    // A destination that counts connections and bytes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = ip_target(listener.local_addr().unwrap());
    let (connections, bytes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (c, b) = (connections.clone(), bytes.clone());
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            let b = b.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    b.fetch_add(n, Ordering::SeqCst);
                    let _ = tcp.write_all(&buf[..n]).await;
                }
            });
        }
    });
    echo_once(&out, &sink, b"warm").await.unwrap();
    until("idle", || stats(name).sessions_idle == 1).await;
    let before = (connections.load(Ordering::SeqCst), bytes.load(Ordering::SeqCst));

    // The request goes out on the reused session, which then dies: the
    // stream fails, and the request is not sent a second time.
    let error = tokio::time::timeout(STEP, echo_once(&out, &sink, b"request"))
        .await
        .expect("the stream hung instead of failing")
        .expect_err("the stream ended as if all was well");
    assert!(matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset), "{error}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after = (connections.load(Ordering::SeqCst), bytes.load(Ordering::SeqCst));
    assert!(after.0 - before.0 <= 1, "{before:?} {after:?}");
    assert_eq!(after.1, before.1, "the request reached the destination");
    let s = stats(name);
    assert_eq!((s.streams_retried, s.sessions_created), (0, 1), "{s:?}");
    assert_eq!(harness.accepted(), 1);
}

// ---- Limits and isolation ----

#[tokio::test]
async fn a_burst_never_opens_more_sessions_than_the_limit() {
    let name = "pool-burst";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({ "ferry-max-sessions": 3 }), |_| {});
    let echo = ip_target(tcp_echo().await);
    let peak = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let peak = peak.clone();
        tokio::spawn(async move {
            loop {
                peak.fetch_max(stats(name).sessions_open, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    let tasks: Vec<_> = (0..20u8)
        .map(|i| {
            let (out, echo) = (out.clone(), echo.clone());
            tokio::spawn(async move {
                let mut stream = out.connect_tcp(&echo).await?;
                stream.write_all(&[i; 1000]).await?;
                let mut back = [0u8; 1000];
                stream.read_exact(&mut back).await?;
                assert_eq!(back, [i; 1000]);
                // Hold on to it a little, so the others have to wait.
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok::<_, io::Error>(())
            })
        })
        .collect();
    for task in tasks {
        tokio::time::timeout(STEP, task).await.unwrap().unwrap().unwrap();
    }
    sampler.abort();
    assert!(harness.accepted() <= 3, "{}", harness.accepted());
    assert!(peak.load(Ordering::SeqCst) <= 3);
    assert_eq!(stats(name).streams_opened, 20);

    // At the limit with all sessions busy and none freeing up, opening gives
    // up after a while instead of opening a fourth.
    let name = "pool-full";
    let out = anytls(name, &harness, json!({ "ferry-max-sessions": 1 }), |c| c.acquire_wait = Duration::from_millis(200));
    let _busy = out.connect_tcp(&echo).await.unwrap();
    let error = out.connect_tcp(&echo).await.err().expect("a second session was opened");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert_eq!(stats(name).sessions_open, 1);
}

/// Sends without end to whoever connects.
async fn firehose() -> Target {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = ip_target(listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let chunk = vec![7u8; 64 * 1024];
                while tcp.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    target
}

#[tokio::test]
async fn a_stream_nobody_reads_holds_up_no_other_stream() {
    let name = "pool-slow";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({}), |_| {});
    let (echo, udp) = (ip_target(tcp_echo().await), ip_target(udp_echo().await));
    // Two streams flooded with data nobody reads.
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let mut stream = out.connect_tcp(&firehose().await).await.unwrap();
        stream.write_all(b"go").await.unwrap();
        stalled.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Meanwhile everything else goes through at full speed.
    for _ in 0..3 {
        check_tcp(&out, &echo).await;
    }
    check_udp(&out, &[udp]).await;
    // The stalled ones still work once read, and what they buffered stayed
    // bounded meanwhile (the server is held back, not the client's memory).
    let mut buf = vec![0u8; 1 << 20];
    for stream in &mut stalled {
        tokio::time::timeout(STEP, stream.read_exact(&mut buf)).await.unwrap().unwrap();
        assert!(buf.iter().all(|b| *b == 7));
    }
}

// ---- Lifecycle ----

#[tokio::test]
async fn replacing_the_node_closes_its_sessions() {
    let name = "pool-reload";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({ "min-idle-session": 5 }), |_| {});
    let echo = ip_target(tcp_echo().await);
    let streams: Vec<_> = futures_util::future::join_all((0..3).map(|_| out.connect_tcp(&echo))).await;
    drop(streams);
    until("three idle", || stats(name).sessions_idle == 3).await;
    // One stream still running when the profile is replaced.
    let mut running = out.connect_tcp(&echo).await.unwrap();
    drop(out);

    // The idle sessions close at once; the running stream goes on...
    until("idle sessions closed", || harness.live() == 1).await;
    let retired: Vec<_> = anytls_session_stats().into_iter().filter(|s| s.node == name).collect();
    assert!(retired.iter().all(|s| s.retired && s.sessions_idle == 0), "{retired:?}");
    running.write_all(b"still here").await.unwrap();
    let mut back = [0u8; 10];
    tokio::time::timeout(STEP, running.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back, b"still here");
    // ...and its session closes with it instead of going back to a pool.
    drop(running);
    until("all closed", || harness.live() == 0).await;
    until("the node is gone", || anytls_session_stats().iter().all(|s| s.node != name)).await;
}

#[tokio::test]
async fn sessions_recover_when_the_server_comes_back() {
    let name = "pool-restart";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let out = anytls(name, &harness, json!({ "min-idle-session": 3 }), quick);
    let echo = ip_target(tcp_echo().await);
    let streams: Vec<_> = futures_util::future::join_all((0..3).map(|_| out.connect_tcp(&echo))).await;
    drop(streams);
    until("three idle", || stats(name).sessions_idle == 3).await;

    // The server goes down: the pooled sessions are found dead and dropped,
    // and opening a stream fails at once, without retrying in a loop.
    harness.stop();
    until("dead sessions dropped", || stats(name).sessions_open == 0).await;
    let before = stats(name);
    for _ in 0..5 {
        let started = tokio::time::Instant::now();
        assert!(out.connect_tcp(&echo).await.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let down = stats(name);
    assert_eq!(down.sessions_created, before.sessions_created, "{down:?}");
    assert_eq!((down.sessions_open, down.sessions_idle), (0, 0), "{down:?}");

    // Back again: new sessions, reused as usual.
    harness.resume().await;
    for _ in 0..3 {
        echo_once(&out, &echo, b"back").await.unwrap();
        until("idle", || stats(name).sessions_idle == 1).await;
    }
    let up = stats(name);
    assert_eq!(up.sessions_created, down.sessions_created + 1, "{up:?}");
    assert_eq!(harness.accepted(), 4);
}

#[tokio::test]
async fn nothing_is_left_running_after_the_node_is_dropped() {
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let (echo, udp) = (ip_target(tcp_echo().await), udp_echo().await);
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    {
        let out = anytls("pool-leak", &harness, json!({ "min-idle-session": 4 }), quick);
        for _ in 0..3 {
            check_tcp(&out, &echo).await;
        }
        let streams: Vec<_> = futures_util::future::join_all((0..4).map(|_| out.connect_tcp(&echo))).await;
        check_udp(&out, &[ip_target(udp), crate::loopback_tests::domain_target(udp)]).await;
        drop(streams);
        until("idle", || stats("pool-leak").sessions_idle >= 4).await;
        assert!(harness.live() >= 4);
    }
    // Every connection closed (seen from the server), every task ended.
    until("the server saw every connection close", || harness.live() == 0).await;
    until("every task ended", || metrics.num_alive_tasks() == baseline).await;
    assert!(anytls_session_stats().iter().all(|s| s.node != "pool-leak"));
}

// ---- TLS options ----

#[tokio::test]
async fn a_pinned_certificate_replaces_the_usual_verification() {
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let echo = ip_target(tcp_echo().await);
    let pin = crate::crypto::hex(&harness.cert_sha256);
    let with = |name: &str, extra: serde_json::Value| {
        let mut config = json!({
            "name": name, "type": "anytls", "server": "127.0.0.1", "port": harness.addr.port(),
            "password": PASSWORD, "sni": "proxy.test",
        });
        config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        crate::build(&serde_json::from_value(config).unwrap(), Dialer::system()).unwrap()
    };
    // A self-signed certificate fails the standard check...
    assert!(echo_once(&with("pin-none", json!({})), &echo, b"x").await.is_err());
    // ...and passes when it is the pinned one, with or without colons.
    echo_once(&with("pin-ok", json!({ "fingerprint": pin })), &echo, b"x").await.unwrap();
    let colons: Vec<String> = pin.as_bytes().chunks(2).map(|p| String::from_utf8_lossy(p).to_uppercase()).collect();
    echo_once(&with("pin-colons", json!({ "fingerprint": colons.join(":") })), &echo, b"x").await.unwrap();
    // A different pin fails, also with `skip-cert-verify`: the pin wins.
    let wrong = "00".repeat(32);
    assert!(echo_once(&with("pin-wrong", json!({ "fingerprint": wrong })), &echo, b"x").await.is_err());
    let skip_and_wrong = with("pin-wrong-skip", json!({ "fingerprint": wrong, "skip-cert-verify": true }));
    assert!(echo_once(&skip_and_wrong, &echo, b"x").await.is_err());
    // A browser name in `fingerprint` is a mistake, said so.
    let config = json!({
        "name": "pin-browser", "type": "anytls", "server": "127.0.0.1", "port": 1, "password": "p", "fingerprint": "chrome",
    });
    let error = crate::build(&serde_json::from_value(config).unwrap(), Dialer::system()).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("client-fingerprint"), "{error}");
}

#[tokio::test]
async fn ech_is_refused_and_client_fingerprint_is_accepted() {
    let build = |extra: serde_json::Value| {
        let mut config = json!({ "name": "ech", "type": "anytls", "server": "127.0.0.1", "port": 1, "password": "p" });
        config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        crate::build(&serde_json::from_value(config).unwrap(), Dialer::system())
    };
    let error = build(json!({ "ech-opts": { "enable": true } })).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(build(json!({ "ech-opts": { "enable": false } })).is_ok());
    assert!(build(json!({ "client-fingerprint": "chrome" })).is_ok());
}

/// Answers every name with 127.0.0.1 and counts the questions.
struct CountingResolver(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl ferry_common::Resolver for CountingResolver {
    async fn resolve(&self, _host: &str) -> io::Result<Vec<std::net::IpAddr>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![[127, 0, 0, 1].into()])
    }
}

#[tokio::test]
async fn new_sessions_resolve_the_server_in_the_callers_task_and_a_retry_not_at_all() {
    let name = "pool-resolve";
    let server = Server::new(PASSWORD);
    server.drop_reused_syns.store(1, Ordering::SeqCst);
    let harness = Harness::start(server).await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let dialer = Dialer::new(Arc::new(CountingResolver(lookups.clone())));
    let config = json!({
        "name": name, "type": "anytls", "server": "pool.test", "port": harness.addr.port(),
        "password": PASSWORD, "sni": "proxy.test", "skip-cert-verify": true,
    });
    let out = build_with(&serde_json::from_value(config).unwrap(), dialer, |_| {}).unwrap();
    let (echo, banner) = (ip_target(tcp_echo().await), ip_target(tcp_banner().await));

    // Pinned to an address nobody listens on: the dial happens under the
    // caller's task-local pin (so it fails), and nothing is pooled.
    let pinned = ferry_common::with_pinned_ip(std::net::Ipv6Addr::LOCALHOST.into(), out.connect_tcp(&echo));
    assert!(tokio::time::timeout(STEP, pinned).await.unwrap().is_err());
    assert_eq!(lookups.load(Ordering::SeqCst), 0, "a pinned dial asks no resolver");

    echo_once(&out, &echo, b"warm").await.unwrap();
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    until("idle", || stats(name).sessions_idle == 1).await;
    // Reused: no lookup. The server kills that session at the SYN, and the
    // stream moves to a new session dialled to the same address, from the
    // session's task, without a lookup there either.
    crate::loopback_tests::check_banner(&out, &banner).await;
    assert_eq!(stats(name).streams_retried, 1);
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    assert_eq!(harness.accepted(), 2);
}

fn one_slot(name: &str, harness: &Harness, dialer: Dialer) -> Arc<dyn Outbound> {
    let config = json!({
        "name": name, "type": "anytls", "server": "pool.test", "port": harness.addr.port(),
        "password": PASSWORD, "sni": "proxy.test", "skip-cert-verify": true, "ferry-max-sessions": 1
    });
    build_with(&serde_json::from_value(config).unwrap(), dialer, |c| c.acquire_wait = Duration::from_millis(400)).unwrap()
}

#[tokio::test]
async fn network_change_retires_idle_sessions_and_preserves_active_streams() {
    let name = "pool-generation";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let dialer = Dialer::new(Arc::new(CountingResolver(Arc::default())));
    let out = one_slot(name, &harness, dialer.clone());
    let echo = ip_target(tcp_echo().await);
    echo_once(&out, &echo, b"warm").await.unwrap();
    until("idle", || stats(name).sessions_idle == 1).await;
    dialer.on_network_change();
    let mut stream = out.connect_tcp(&echo).await.unwrap();
    stream.write_all(b"x").await.unwrap();
    let mut byte = [0];
    stream.read_exact(&mut byte).await.unwrap();
    assert_eq!(harness.accepted(), 2);
    dialer.on_network_change();
    stream.write_all(b"y").await.unwrap();
    stream.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, [b'y']);
    drop(stream);
    until("previous network session closed", || stats(name).sessions_open == 0).await;
    echo_once(&out, &echo, b"new").await.unwrap();
    assert_eq!(harness.accepted(), 3);
}

#[tokio::test]
async fn a_pinned_probe_replaces_idle_capacity_but_never_evicts_a_busy_stream() {
    let name = "pool-single-probe";
    let harness = Harness::start(Server::new(PASSWORD)).await;
    let dialer = Dialer::new(Arc::new(CountingResolver(Arc::default())));
    let out = one_slot(name, &harness, dialer);
    let echo = ip_target(tcp_echo().await);
    echo_once(&out, &echo, b"warm").await.unwrap();
    until("idle", || stats(name).sessions_idle == 1).await;
    let ip = harness.addr.ip();
    ferry_common::with_pinned_ip(ip, echo_once(&out, &echo, b"probe")).await.unwrap();
    assert_eq!(harness.accepted(), 2, "probe used a new physical connection");
    until("probe gone", || stats(name).sessions_open == 0).await;
    let _busy = out.connect_tcp(&echo).await.unwrap();
    let probe = ferry_common::with_pinned_ip(ip, out.connect_tcp(&echo));
    let error = tokio::time::timeout(Duration::from_millis(250), probe).await.unwrap().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(stats(name).sessions_open, 1);
}
