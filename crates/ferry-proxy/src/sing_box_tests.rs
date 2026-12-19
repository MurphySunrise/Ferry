//! Interoperability checks against a real sing-box, an implementation that
//! shares no code with this crate.
//!
//! They are ignored by default because they need the binary: each test starts
//! its own sing-box on loopback ports nobody else uses, with a configuration
//! written to a fresh temporary directory, and stops that one process again.
//!
//! ```text
//! cargo test -p ferry-proxy sing_box -- --ignored
//! ```
//!
//! The binary is `$FERRY_SING_BOX`, or `~/bin/sing-box`. AnyTLS needs
//! sing-box 1.12 or later. sing-box only ever listens on loopback ports
//! 18000–18079, which are set aside for these tests.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ferry_common::{BoxStream, Outbound, Target};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::loopback_tests::{check_banner, check_tcp, check_udp, ip_target, node, pattern, read_error};
use crate::loopback_tests::{request_then_fin, tcp_banner, tcp_echo, tcp_slow_responder, udp_echo, STEP};

/// A name only the test sing-box can resolve; it stands for 127.0.0.1.
pub(crate) const ECHO_NAME: &str = "echo.ferry.test";
/// Another such name, also for 127.0.0.1.
pub(crate) const OTHER_NAME: &str = "other.ferry.test";

pub(crate) fn named(addr: SocketAddr) -> Target {
    Target::domain(ECHO_NAME, addr.port())
}

pub(crate) fn binary() -> PathBuf {
    match std::env::var_os("FERRY_SING_BOX") {
        Some(path) => path.into(),
        None => PathBuf::from(std::env::var_os("HOME").expect("HOME is not set")).join("bin/sing-box"),
    }
}

/// A loopback port that was free a moment ago.
pub(crate) async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

/// A port in 18000–18079, the range set aside for test servers in child
/// processes, that was free for TCP and UDP a moment ago.
pub(crate) async fn reserved_port() -> u16 {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..80 {
        let port = 18000 + (NEXT.fetch_add(1, Ordering::SeqCst) % 80) as u16;
        if TcpListener::bind(("127.0.0.1", port)).await.is_ok() && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free port in 18000–18079");
}

/// One sing-box process that belongs to one test. Dropping it kills that
/// process (and no other) and removes its directory.
pub(crate) struct SingBox {
    child: Child,
    dir: PathBuf,
}

impl SingBox {
    /// Starts sing-box with the inbounds `prepare` returns and a `direct`
    /// outbound, and waits until every inbound accepts connections.
    /// `prepare` gets the process's directory, for files it has to write,
    /// and as many free ports as asked for, which are returned as well.
    pub(crate) async fn start<const N: usize>(prepare: impl Fn(&PathBuf, [u16; N]) -> Vec<Value>) -> (Self, [u16; N]) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        for _ in 0..5 {
            let dir = std::env::temp_dir().join(format!(
                "ferry-sing-box-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut ports = [0u16; N];
            for port in &mut ports {
                *port = reserved_port().await;
            }
            let config = json!({
                "log": { "level": "trace", "timestamp": true },
                "inbounds": prepare(&dir, ports),
                "outbounds": [{ "type": "direct", "tag": "direct" }],
                // Names are answered from this table, never from the network.
                "dns": { "servers": [{ "type": "hosts", "tag": "hosts", "predefined": { ECHO_NAME: ["127.0.0.1"], OTHER_NAME: ["127.0.0.1"] } }] },
                "route": { "default_domain_resolver": "hosts" },
            });
            let config_path = dir.join("config.json");
            std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
            let log = std::fs::File::create(dir.join("sing-box.log")).unwrap();
            let child = Command::new(binary())
                .arg("run")
                .arg("-c")
                .arg(&config_path)
                .arg("-D")
                .arg(&dir)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap_or_else(|e| panic!("cannot start {}: {e}", binary().display()));
            let mut this = Self { child, dir };
            let ready = async {
                for port in ports {
                    while TcpStream::connect(("127.0.0.1", port)).await.is_err() {
                        if !matches!(this.child.try_wait(), Ok(None)) {
                            return false;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
                true
            };
            match tokio::time::timeout(STEP, ready).await {
                Ok(true) => return (this, ports),
                // Another test took one of the ports in the meantime.
                Ok(false) if this.log().contains("address already in use") => continue,
                _ => panic!("sing-box did not start (exit status {:?}):\n{}", this.child.try_wait(), this.log()),
            }
        }
        panic!("no free ports for sing-box after five attempts");
    }

    pub(crate) fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("sing-box.log")).unwrap_or_default()
    }

    /// Waits until the log has a line containing `needle`.
    pub(crate) async fn logged(&self, needle: &str) -> bool {
        for _ in 0..100 {
            if self.log().contains(needle) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
}

impl Drop for SingBox {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("---- sing-box log ----\n{}", self.log());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---- SOCKS5 UDP ASSOCIATE ----

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_socks5_udp_associate() {
    let (echo, udp_target) = (tcp_echo().await, udp_echo().await);
    let (sing_box, [plain, auth, mixed]) = SingBox::start(|_, [plain, auth, mixed]| {
        vec![
            json!({ "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": plain }),
            json!({
                "type": "socks", "tag": "socks-auth", "listen": "127.0.0.1", "listen_port": auth,
                "users": [{ "username": "user", "password": "pass" }],
            }),
            json!({ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixed }),
        ]
    })
    .await;
    let config = |port: u16, password: Option<&str>| {
        let mut config = json!({ "name": "s", "type": "socks5", "server": "127.0.0.1", "port": port, "udp": true });
        if let Some(password) = password {
            config["username"] = json!("user");
            config["password"] = json!(password);
        }
        node(config)
    };
    for (port, password) in [(plain, None), (auth, Some("pass")), (mixed, None)] {
        let out = config(port, password);
        check_tcp(&out, &ip_target(echo)).await;
        check_udp(&out, &[ip_target(udp_target)]).await;
        // A destination given by name goes out as a name and sing-box
        // resolves it. sing-box only does that for the packet that opens the
        // association and drops later packets to a name, whoever the client
        // is; so each name has an association of its own.
        check_udp(&out, &[named(udp_target)]).await;
        let other = udp_echo().await;
        let other_name = |a: SocketAddr| Target::domain(OTHER_NAME, a.port());
        crate::interop_tests::udp_names_and_addresses_mixed(&out, udp_target, other, [named, other_name], true).await;

        // Datagram boundaries and sizes survive, small to large.
        let socket = out.connect_udp().await.unwrap();
        let mut buf = vec![0u8; 65536];
        for len in [1usize, 2, 1200, 1472, 9000] {
            let packet = pattern(len);
            socket.send_to(&packet, &ip_target(udp_target)).await.unwrap();
            let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("no reply").unwrap();
            assert!(buf[..n] == packet[..], "{len}-byte packet through port {port}");
            assert_eq!(from, ip_target(udp_target));
        }
    }
    let denied = config(auth, Some("nope")).connect_udp().await;
    assert_eq!(denied.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
    assert!(sing_box.logged("inbound packet connection").await, "{}", sing_box.log());
}

// ---- AnyTLS ----

const ANYTLS_PASSWORD: &str = "correct horse battery staple";

/// An `anytls` inbound with a self-signed certificate for `proxy.test`.
/// An empty `padding_scheme` leaves sing-box with its default.
fn anytls_inbound(dir: &PathBuf, port: u16, padding_scheme: &[&str]) -> Value {
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".to_owned()]).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    json!({
        "type": "anytls", "tag": "anytls-in", "listen": "127.0.0.1", "listen_port": port,
        "users": [{ "name": "ferry", "password": ANYTLS_PASSWORD }],
        "padding_scheme": padding_scheme,
        "tls": { "enabled": true, "certificate_path": cert_path, "key_path": key_path },
    })
}

async fn anytls_sing_box(padding_scheme: &[&str]) -> (SingBox, u16) {
    let (sing_box, [port]) = SingBox::start(|dir, [port]| vec![anytls_inbound(dir, port, padding_scheme)]).await;
    (sing_box, port)
}

fn anytls_node(port: u16, password: &str) -> Arc<dyn Outbound> {
    node(json!({
        "name": "at", "type": "anytls", "server": "127.0.0.1", "port": port, "password": password,
        "sni": "proxy.test", "skip-cert-verify": true, "udp": true,
        "client-fingerprint": "chrome", "idle-session-check-interval": 30, "idle-session-timeout": 30,
        "min-idle-session": 0,
    }))
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_tcp() {
    let (echo, banner) = (tcp_echo().await, tcp_banner().await);
    let (sing_box, port) = anytls_sing_box(&[]).await;
    let out = anytls_node(port, ANYTLS_PASSWORD);
    assert_eq!(out.kind(), "AnyTLS");
    check_tcp(&out, &ip_target(echo)).await;
    check_tcp(&out, &named(echo)).await;
    check_banner(&out, &ip_target(banner)).await;
    assert!(sing_box.logged("[ferry] inbound connection to echo.ferry.test").await, "{}", sing_box.log());

    // 3 MB out and 3 MB back at the same time, written in one piece.
    let work = async {
        let stream = out.connect_tcp(&ip_target(echo)).await.unwrap();
        let data = pattern(3_000_000);
        let (mut reader, mut writer) = tokio::io::split(stream);
        let to_send = data.clone();
        let upload = tokio::spawn(async move {
            writer.write_all(&to_send).await.unwrap();
            writer.flush().await.unwrap();
            writer
        });
        let mut back = vec![0u8; data.len()];
        reader.read_exact(&mut back).await.unwrap();
        assert!(back == data, "echoed data differs");
        upload.await.unwrap();
    };
    tokio::time::timeout(STEP, work).await.expect("large transfer timed out");

    // The answer still arrives after the sending side is shut down.
    const ANSWER: usize = 200_000;
    let slow = ip_target(tcp_slow_responder(ANSWER).await);
    assert_eq!(request_then_fin(&out, &slow).await, ANSWER);

    // What was written just before the stream was dropped arrives in full.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = ip_target(listener.local_addr().unwrap());
    let received = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        all.len()
    });
    let mut stream = out.connect_tcp(&sink).await.unwrap();
    stream.write_all(&pattern(300_000)).await.unwrap();
    drop(stream);
    assert_eq!(tokio::time::timeout(STEP, received).await.expect("the upload never finished").unwrap(), 300_000);

    // A wrong password is an error on the stream, not a hang.
    let error = read_error(&anytls_node(port, "wrong"), &ip_target(echo)).await;
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
    assert!(error.to_string().contains("password"), "{error}");
    assert!(sing_box.logged("unknown user password").await, "{}", sing_box.log());

    // So is a destination sing-box cannot reach, with sing-box's reason.
    let closed = Target::from_host_port("127.0.0.1", free_port().await);
    let error = read_error(&out, &closed).await;
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
    assert!(error.to_string().contains("connection refused"), "{error}");
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_udp() {
    let (udp_target, udp_other) = (udp_echo().await, udp_echo().await);
    let (sing_box, port) = anytls_sing_box(&[]).await;
    let out = anytls_node(port, ANYTLS_PASSWORD);

    // Two addresses and a name through one socket, three rounds each.
    check_udp(&out, &[ip_target(udp_target), ip_target(udp_other), named(udp_target)]).await;
    // The addresses shared one stream; the name had its own, where sing-box
    // resolves it.
    assert!(sing_box.logged(&format!("inbound UoT connection to {udp_target}")).await, "{}", sing_box.log());
    assert!(sing_box.logged(&format!("inbound UoT connect connection to {}", named(udp_target))).await);
    assert_eq!(sing_box.log().matches("inbound UoT").count(), 2, "{}", sing_box.log());

    // A name first, then addresses.
    check_udp(&out, &[named(udp_other), ip_target(udp_target)]).await;

    // Both address families through one socket, in either order. On the
    // stream of the first family, sing-box would close the stream on a
    // packet to the other ("non-IPv4 address"); the client keeps them apart.
    if let Ok(echo6) = tokio::net::UdpSocket::bind("[::1]:0").await {
        let udp6 = ip_target(echo6.local_addr().unwrap());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = echo6.recv_from(&mut buf).await {
                let _ = echo6.send_to(&buf[..n], from).await;
            }
        });
        check_udp(&out, &[ip_target(udp_target), udp6.clone()]).await;
        check_udp(&out, &[udp6, ip_target(udp_target)]).await;
        assert!(!sing_box.log().contains("packet upload closed: write"), "{}", sing_box.log());
    }

    // Datagram boundaries: sent back to back, received one by one.
    let socket = out.connect_udp().await.unwrap();
    let sizes = [0usize, 1, 2, 1200, 1472, 9000, 3, 9216, 17];
    for len in sizes {
        socket.send_to(&pattern(len), &ip_target(udp_target)).await.unwrap();
    }
    let mut buf = vec![0u8; 65_536];
    let mut got = Vec::new();
    for _ in sizes {
        let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("a packet is missing").unwrap();
        assert_eq!(from, ip_target(udp_target));
        assert!(buf[..n] == pattern(n)[..]);
        got.push(n);
    }
    assert_eq!(got, sizes);

    // A wrong password fails the opening of the socket.
    let error = anytls_node(port, "wrong").connect_udp().await.err().expect("UDP opened with a wrong password");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");

    assert!(!sing_box.log().contains("dropped packet"), "{}", sing_box.log());

    // The server goes away under a socket in use: receiving fails.
    drop(sing_box);
    let ended = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("recv_from kept waiting");
    assert!(ended.is_err());
    assert!(socket.send_to(b"late", &ip_target(udp_target)).await.is_err());
}

/// The raw protocol, frame by frame, without the client in this crate: what
/// sing-box does, as opposed to what the client expects it to do.
struct Raw {
    tls: BoxStream,
    buf: BytesMut,
}

impl Raw {
    async fn tls(port: u16) -> BoxStream {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let tls = crate::tls::TlsClient::new("proxy.test", true, &[]).unwrap();
        tls.connect(Box::new(tcp)).await.unwrap()
    }

    /// Authenticates, sends the settings and opens stream 1 to `to`.
    async fn open(port: u16, password: &str, padding_md5: &str, to: &Target) -> Self {
        use crate::anytls::*;
        let mut tls = Self::tls(port).await;
        let mut first = BytesMut::new();
        first.extend_from_slice(&auth_block(&crate::crypto::sha256(password.as_bytes()), 30));
        put_frame(CMD_SETTINGS, 0, settings(padding_md5).as_bytes(), &mut first);
        put_frame(CMD_SYN, 1, &[], &mut first);
        let mut address = BytesMut::new();
        to.write_socks(&mut address);
        put_frame(CMD_PSH, 1, &address, &mut first);
        tls.write_all(&first).await.unwrap();
        tls.flush().await.unwrap();
        Self { tls, buf: BytesMut::new() }
    }

    async fn send(&mut self, cmd: u8, stream: u32, data: &[u8]) {
        let mut out = BytesMut::new();
        crate::anytls::put_frame(cmd, stream, data, &mut out);
        self.tls.write_all(&out).await.unwrap();
        self.tls.flush().await.unwrap();
    }

    /// The next frame; `None` when sing-box closed the connection or sent
    /// nothing for half a second.
    async fn next(&mut self) -> Option<(u8, u32, Bytes)> {
        loop {
            if let Some(frame) = crate::anytls::take_frame(&mut self.buf) {
                return Some((frame.cmd, frame.stream, frame.data));
            }
            match tokio::time::timeout(Duration::from_millis(500), self.tls.read_buf(&mut self.buf)).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => return None,
            }
        }
    }

    /// Every frame until sing-box goes quiet, as (command, stream, data).
    async fn drain(&mut self) -> Vec<(u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        while let Some((cmd, stream, data)) = self.next().await {
            frames.push((cmd, stream, data.to_vec()));
        }
        frames
    }

    /// True if sing-box has closed the connection.
    async fn closed(&mut self) -> bool {
        let mut byte = [0u8; 1];
        matches!(tokio::time::timeout(Duration::from_millis(500), self.tls.read(&mut byte)).await, Ok(Ok(0)) | Ok(Err(_)))
    }
}

fn default_md5() -> String {
    crate::crypto::hex(&crate::crypto::md5(&[crate::anytls::DEFAULT_PADDING_SCHEME.as_bytes()]))
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_protocol_facts() {
    use crate::anytls::*;
    let (echo, slow) = (ip_target(tcp_echo().await), ip_target(tcp_slow_responder(200_000).await));
    let (_sing_box, port) = anytls_sing_box(&[]).await;
    let md5 = default_md5();
    let frame = |cmd: u8, stream: u32, data: &[u8]| (cmd, stream, data.to_vec());

    // A session: sing-box answers the settings with its version, the SYN
    // with an empty SYNACK once it has connected, a heart request with a
    // heart response, and sends no padding scheme to a client that reports
    // the digest of the built-in one.
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &md5, &echo).await;
    raw.send(CMD_HEART_REQUEST, 0, &[]).await;
    raw.send(CMD_PSH, 1, b"hello").await;
    let mut frames = raw.drain().await;
    frames.sort();
    assert_eq!(
        frames,
        [frame(CMD_PSH, 1, b"hello"), frame(CMD_SYNACK, 1, &[]), frame(CMD_HEART_RESPONSE, 0, &[]), frame(CMD_SERVER_SETTINGS, 0, b"v=2")]
    );
    // After FIN the session takes another stream: sessions could be reused.
    let mut address = BytesMut::new();
    echo.write_socks(&mut address);
    raw.send(CMD_FIN, 1, &[]).await;
    raw.send(CMD_SYN, 3, &[]).await;
    raw.send(CMD_PSH, 3, &address).await;
    raw.send(CMD_PSH, 3, b"again").await;
    assert_eq!(raw.drain().await, [frame(CMD_SYNACK, 3, &[]), frame(CMD_PSH, 3, b"again")]);

    // Any other digest gets the scheme, which is the built-in text, byte for byte.
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, "00000000000000000000000000000000", &echo).await;
    let frames = raw.drain().await;
    assert_eq!(frames[0], frame(CMD_UPDATE_PADDING_SCHEME, 0, DEFAULT_PADDING_SCHEME.as_bytes()));
    assert_eq!(frames[1..], [frame(CMD_SERVER_SETTINGS, 0, b"v=2"), frame(CMD_SYNACK, 1, &[])]);

    // FIN is not a half-close: the answer to a request followed by FIN is
    // lost entirely. Without the FIN it arrives, followed by sing-box's FIN.
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &md5, &slow).await;
    raw.send(CMD_PSH, 1, b"request").await;
    raw.send(CMD_FIN, 1, &[]).await;
    let answer: usize = raw.drain().await.iter().filter(|f| f.0 == CMD_PSH).map(|f| f.2.len()).sum();
    assert_eq!(answer, 0, "sing-box kept sending after our FIN");
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &md5, &slow).await;
    raw.send(CMD_PSH, 1, b"request").await;
    let frames = raw.drain().await;
    assert_eq!(frames.iter().filter(|f| f.0 == CMD_PSH).map(|f| f.2.len()).sum::<usize>(), 200_000);
    assert_eq!(frames.last(), Some(&frame(CMD_FIN, 1, &[])));

    // A destination that refuses: SYNACK with the reason, then FIN.
    let refusing = Target::from_host_port("127.0.0.1", free_port().await);
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &md5, &refusing).await;
    let frames = raw.drain().await;
    assert_eq!((frames[1].0, frames[1].1), (CMD_SYNACK, 1));
    assert!(String::from_utf8_lossy(&frames[1].2).contains("connection refused"), "{frames:?}");
    assert_eq!(frames[2], frame(CMD_FIN, 1, &[]));

    // A wrong password: the connection is closed without a single frame.
    let mut raw = Raw::open(port, "wrong", &md5, &echo).await;
    assert_eq!(raw.next().await, None);
    assert!(raw.closed().await);

    // A stream before the settings: an alert, and the connection is closed.
    let mut tls = Raw::tls(port).await;
    let mut first = BytesMut::new();
    first.extend_from_slice(&auth_block(&crate::crypto::sha256(ANYTLS_PASSWORD.as_bytes()), 0));
    put_frame(CMD_SYN, 1, &[], &mut first);
    put_frame(CMD_PSH, 1, &address, &mut first);
    tls.write_all(&first).await.unwrap();
    let mut raw = Raw { tls, buf: BytesMut::new() };
    let frames = raw.drain().await;
    assert_eq!(frames.len(), 1);
    assert_eq!((frames[0].0, String::from_utf8_lossy(&frames[0].2).as_ref()), (CMD_ALERT, "client did not send its settings"));
    assert!(raw.closed().await);
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_uot_facts() {
    use crate::anytls::*;
    let (udp_target, udp_other) = (udp_echo().await, udp_echo().await);
    let (sing_box, port) = anytls_sing_box(&[]).await;
    let (md5, magic) = (default_md5(), Target::domain(UOT_MAGIC, 0));
    let psh = |data: &[u8]| (CMD_PSH, 1u32, data.to_vec());
    let packet = |to: &Target, data: &[u8]| {
        let mut out = BytesMut::new();
        uot_put_packet(to, data, &mut out);
        out
    };

    // Opening the stream is answered with the server settings alone; the
    // SYNACK waits for the UoT request.
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &md5, &magic).await;
    assert_eq!(raw.drain().await, [(CMD_SERVER_SETTINGS, 0, b"v=2".to_vec())]);

    // Not "connect": every packet names its destination, with type 0 for
    // IPv4, and the replies come back the same way. One stream, two
    // destinations. A packet to a name is dropped once the stream was opened
    // for an address.
    let mut payload = BytesMut::new();
    uot_request(false, &ip_target(udp_target), &mut payload);
    assert_eq!(payload[..2], [0, 1], "the request is the flag, then a SOCKS5 address");
    payload.extend_from_slice(&packet(&ip_target(udp_target), b"one"));
    payload.extend_from_slice(&packet(&ip_target(udp_other), b"two"));
    payload.extend_from_slice(&packet(&named(udp_target), b"three"));
    raw.send(CMD_PSH, 1, &payload).await;
    let mut frames = raw.drain().await;
    assert_eq!(frames.remove(0), (CMD_SYNACK, 1, Vec::new()));
    frames.sort();
    let mut expected = [psh(&packet(&ip_target(udp_target), b"one")), psh(&packet(&ip_target(udp_other), b"two"))];
    expected.sort();
    assert_eq!(frames, expected);
    assert!(sing_box.logged("dropped packet to non-IP destination echo.ferry.test").await, "{}", sing_box.log());

    // The same with the packet's address in SOCKS5 form (type 1 for IPv4):
    // sing-box reads something else from it, and nothing comes back.
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &md5, &magic).await;
    let mut payload = BytesMut::new();
    uot_request(false, &ip_target(udp_target), &mut payload);
    ip_target(udp_target).write_socks(&mut payload);
    payload.extend_from_slice(&[0, 5]);
    payload.extend_from_slice(b"seven");
    raw.send(CMD_PSH, 1, &payload).await;
    assert!(raw.drain().await.iter().all(|f| f.0 != CMD_PSH));

    // "Connect": the request names the destination, here by name, and the
    // packets are a length and the payload in both directions.
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &md5, &magic).await;
    let mut payload = BytesMut::new();
    uot_request(true, &named(udp_target), &mut payload);
    payload.extend_from_slice(&[0, 3]);
    payload.extend_from_slice(b"six");
    raw.send(CMD_PSH, 1, &payload).await;
    let frames = raw.drain().await;
    assert_eq!(frames[1..], [(CMD_SYNACK, 1, Vec::new()), psh(&[0, 3, b's', b'i', b'x'])]);
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_padding_scheme_from_the_server() {
    use crate::anytls::*;
    const SCHEME: [&str; 4] = ["stop=4", "0=17-17", "1=80-120", "2=300-400,c,300-400,c,300-400"];
    let (echo, udp_target) = (ip_target(tcp_echo().await), ip_target(udp_echo().await));
    let (_sing_box, port) = anytls_sing_box(&SCHEME).await;
    let text = SCHEME.join("\n");

    // sing-box sends its scheme as the configured lines joined by newlines,
    // and stops sending it to a client that reports that text's digest.
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &default_md5(), &echo).await;
    assert_eq!(raw.next().await, Some((CMD_UPDATE_PADDING_SCHEME, 0, Bytes::from(text.clone()))));
    let digest = crate::crypto::hex(&crate::crypto::md5(&[text.as_bytes()]));
    let mut raw = Raw::open(port, ANYTLS_PASSWORD, &digest, &echo).await;
    assert_eq!(raw.next().await.map(|f| f.0), Some(CMD_SERVER_SETTINGS));

    // The client's first session is sent the scheme in the middle and goes
    // on; the following ones start with it.
    let out = anytls_node(port, ANYTLS_PASSWORD);
    for _ in 0..3 {
        check_tcp(&out, &echo).await;
    }
    check_udp(&out, std::slice::from_ref(&udp_target)).await;
}

// ---- AnyTLS session reuse ----

/// Forwards loopback connections to a sing-box, counting them. The port
/// stays while the sing-box behind it is replaced. It can also cut every
/// connection open now (both sides closed), or make them go silent (bytes
/// read from either side and thrown away, as on a path that went dead).
struct CountingProxy {
    port: u16,
    upstream: Arc<std::sync::Mutex<u16>>,
    /// Connections accepted, ever: the TLS connections the client opened.
    accepted: Arc<AtomicUsize>,
    /// Connections open now.
    live: Arc<AtomicUsize>,
    /// The forwarding task of each connection and its "silent" switch.
    open: Arc<std::sync::Mutex<Vec<(tokio::task::AbortHandle, Arc<AtomicBool>)>>>,
}

struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Copies one direction; while `silent`, drops what it reads.
async fn forward(mut from: tokio::net::tcp::OwnedReadHalf, mut to: tokio::net::tcp::OwnedWriteHalf, silent: Arc<AtomicBool>) {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        match from.read(&mut buf).await {
            Ok(n) if n > 0 => {
                if !silent.load(Ordering::SeqCst) && to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            _ => {
                let _ = to.shutdown().await;
                return;
            }
        }
    }
}

impl CountingProxy {
    async fn start(upstream: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Self {
            port: listener.local_addr().unwrap().port(),
            upstream: Arc::new(std::sync::Mutex::new(upstream)),
            accepted: Arc::default(),
            live: Arc::default(),
            open: Arc::default(),
        };
        let (upstream, accepted, live, open) =
            (this.upstream.clone(), this.accepted.clone(), this.live.clone(), this.open.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                live.fetch_add(1, Ordering::SeqCst);
                let guard = Live(live.clone());
                let port = *upstream.lock().unwrap();
                let silent = Arc::new(AtomicBool::new(false));
                let quiet = silent.clone();
                let task = tokio::spawn(async move {
                    let _guard = guard;
                    if let Ok(server) = TcpStream::connect(("127.0.0.1", port)).await {
                        let ((client_r, client_w), (server_r, server_w)) = (client.into_split(), server.into_split());
                        tokio::join!(forward(client_r, server_w, quiet.clone()), forward(server_r, client_w, quiet));
                    }
                });
                let mut open = open.lock().unwrap();
                open.retain(|(task, _)| !task.is_finished());
                open.push((task.abort_handle(), silent));
            }
        });
        this
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Closes both sides of every connection open now.
    fn cut(&self) {
        for (task, _) in self.open.lock().unwrap().drain(..) {
            task.abort();
        }
    }

    /// Every connection open now carries nothing more, either way, but
    /// stays open. Later connections are not affected.
    fn silence(&self) {
        for (_, silent) in self.open.lock().unwrap().iter() {
            silent.store(true, Ordering::SeqCst);
        }
    }
}

fn pooled_node(name: &str, port: u16, extra: Value, tune: impl FnOnce(&mut crate::anytls::PoolConfig)) -> Arc<dyn Outbound> {
    let mut config = json!({
        "name": name, "type": "anytls", "server": "127.0.0.1", "port": port, "password": ANYTLS_PASSWORD,
        "sni": "proxy.test", "skip-cert-verify": true, "udp": true,
    });
    config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    crate::anytls::build_with(&serde_json::from_value(config).unwrap(), ferry_common::Dialer::system(), tune).unwrap()
}

fn pool_stats(name: &str) -> crate::AnyTlsSessionStats {
    crate::anytls_session_stats().into_iter().find(|s| s.node == name && !s.retired).unwrap()
}

async fn until(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..500 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting until {what}");
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_sessions_are_reused() {
    let (echo, banner, udp_target) = (tcp_echo().await, tcp_banner().await, udp_echo().await);
    let (sing_box, port) = anytls_sing_box(&[]).await;
    let proxy = CountingProxy::start(port).await;
    let name = "sb-reuse";
    let out = pooled_node(name, proxy.port, json!({}), |_| {});
    let idle = |n: usize| move || pool_stats(name).sessions_idle == n;

    // One after another: one TLS connection for all of them, sing-box
    // taking a new stream on it after each FIN.
    for _ in 0..5 {
        check_tcp(&out, &ip_target(echo)).await;
        until("the session is idle", idle(1)).await;
    }
    check_tcp(&out, &named(echo)).await;
    until("the session is idle", idle(1)).await;
    check_banner(&out, &ip_target(banner)).await;
    until("the session is idle", idle(1)).await;
    // The answer after the sending side is shut down, and the tail of an
    // upload just before the stream is dropped, on a reused session.
    const ANSWER: usize = 200_000;
    assert_eq!(request_then_fin(&out, &ip_target(tcp_slow_responder(ANSWER).await)).await, ANSWER);
    until("the session is idle", idle(1)).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = ip_target(listener.local_addr().unwrap());
    let received = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        all.len()
    });
    let mut stream = out.connect_tcp(&sink).await.unwrap();
    stream.write_all(&pattern(300_000)).await.unwrap();
    drop(stream);
    assert_eq!(tokio::time::timeout(STEP, received).await.expect("the upload never finished").unwrap(), 300_000);
    until("the session is idle", idle(1)).await;
    // UDP over the same session.
    check_udp(&out, &[ip_target(udp_target)]).await;
    until("the session is idle", idle(1)).await;
    assert_eq!(proxy.accepted(), 1, "{:?}", pool_stats(name));
    let s = pool_stats(name);
    assert_eq!((s.sessions_created, s.sessions_reused), (1, s.streams_opened - 1), "{s:?}");
    assert_eq!(s.streams_opened, 10, "{s:?}");
    assert!(sing_box.logged(&format!("inbound UoT connection to {udp_target}")).await, "{}", sing_box.log());
    // A name as well: it needs a stream of its own beside the shared one,
    // so a second session, while both are busy at once.
    check_udp(&out, &[ip_target(udp_target), named(udp_target)]).await;
    until("both idle", || pool_stats(name).sessions_idle == 2).await;
    assert_eq!(proxy.accepted(), 2);
    assert!(sing_box.logged(&format!("inbound UoT connect connection to {}", named(udp_target))).await);
    // A destination sing-box cannot reach fails that stream only; the
    // session stays and is used again.
    let closed = Target::from_host_port("127.0.0.1", free_port().await);
    let error = read_error(&out, &closed).await;
    assert!(error.to_string().contains("connection refused"), "{error}");
    until("the sessions are idle", idle(2)).await;
    check_tcp(&out, &ip_target(echo)).await;
    assert_eq!(proxy.accepted(), 2);
    until("the sessions are idle", idle(2)).await;

    // Side by side: one session each, then all of them reused.
    let echo_target = ip_target(echo);
    let streams: Vec<_> = futures_util::future::join_all((0..4).map(|_| out.connect_tcp(&echo_target))).await;
    drop(streams);
    until("four idle", idle(4)).await;
    assert_eq!(proxy.accepted(), 4);
    let work = (0..4).map(|_| {
        let out = out.clone();
        tokio::spawn(async move { check_tcp(&out, &ip_target(echo)).await })
    });
    for task in work.collect::<Vec<_>>() {
        task.await.unwrap();
    }
    assert_eq!(proxy.accepted(), 4);

    // Dropping the node closes them all.
    drop(out);
    until("every connection closed", || proxy.live() == 0).await;
    // No errors on sing-box's side, other than the readiness probe of
    // `SingBox::start` (a bare TCP connect) and the refused destination.
    let log = sing_box.log();
    let level = |line: &str| line.split_whitespace().nth(3).map(|l| l.replace(|c: char| !c.is_ascii_uppercase(), ""));
    let unexpected: Vec<&str> = log
        .lines()
        .filter(|l| matches!(level(l).as_deref(), Some("ERROR" | "FATAL" | "WARN")))
        .filter(|l| !l.contains("TLS handshake: EOF") && !l.contains("connection refused"))
        .collect();
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_idle_sessions_are_reaped_and_kept_alive() {
    let echo = ip_target(tcp_echo().await);
    let (_sing_box, port) = anytls_sing_box(&[]).await;
    let proxy = CountingProxy::start(port).await;
    let name = "sb-reap";
    let out = pooled_node(name, proxy.port, json!({ "min-idle-session": 1 }), |c| {
        c.check_interval = Duration::from_millis(200);
        c.idle_timeout = Duration::from_millis(400);
        c.heart_grace = Duration::from_millis(500);
    });
    let streams: Vec<_> = futures_util::future::join_all((0..3).map(|_| out.connect_tcp(&echo))).await;
    drop(streams);
    until("three idle", || pool_stats(name).sessions_idle == 3).await;
    until("two reaped", || pool_stats(name).reaped_idle == 2).await;
    until("sing-box's side closed too", || proxy.live() == 1).await;
    // The one kept answers sing-box's heart requests... and ours: it is
    // not found dead over several rounds.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let s = pool_stats(name);
    assert_eq!((s.sessions_idle, s.sessions_open, s.discarded_dead), (1, 1, 0), "{s:?}");
    check_tcp(&out, &echo).await;
    assert_eq!(proxy.accepted(), 3);
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_sessions_recover_after_a_restart() {
    let (echo, udp_target) = (ip_target(tcp_echo().await), ip_target(udp_echo().await));
    let (sing_box, port) = anytls_sing_box(&[]).await;
    let proxy = CountingProxy::start(port).await;
    let name = "sb-restart";
    let out = pooled_node(name, proxy.port, json!({ "min-idle-session": 3 }), |_| {});
    let streams: Vec<_> = futures_util::future::join_all((0..3).map(|_| out.connect_tcp(&echo))).await;
    drop(streams);
    until("three idle", || pool_stats(name).sessions_idle == 3).await;

    // sing-box goes away: the pooled sessions see their connections end.
    drop(sing_box);
    until("the sessions ended", || pool_stats(name).sessions_open == 0).await;
    let down = pool_stats(name);
    // Opening fails at once while it is down, one attempt per request.
    for _ in 0..3 {
        let started = tokio::time::Instant::now();
        assert!(tokio::time::timeout(STEP, out.connect_tcp(&echo)).await.unwrap().is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(proxy.accepted(), 3 + 3, "no attempts beyond the requests");
    let still = pool_stats(name);
    assert_eq!(still.sessions_created, down.sessions_created, "{still:?}");
    assert_eq!(still.discarded_dead, 3, "{still:?}");

    // A new sing-box (behind the same address): new sessions work and are reused.
    let (_sing_box, port) = anytls_sing_box(&[]).await;
    *proxy.upstream.lock().unwrap() = port;
    for _ in 0..3 {
        check_tcp(&out, &echo).await;
        until("idle", || pool_stats(name).sessions_idle == 1).await;
    }
    check_udp(&out, std::slice::from_ref(&udp_target)).await;
    assert_eq!(proxy.accepted(), 3 + 3 + 1);
}

/// A destination that echoes and keeps every byte each connection brought,
/// to tell whether anything arrived twice.
#[derive(Clone, Default)]
struct Recorder(Arc<std::sync::Mutex<Vec<Arc<std::sync::Mutex<Vec<u8>>>>>>);

impl Recorder {
    async fn start() -> (Target, Self) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = ip_target(listener.local_addr().unwrap());
        let this = Self::default();
        let connections = this.0.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let got = Arc::new(std::sync::Mutex::new(Vec::new()));
                connections.lock().unwrap().push(got.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    while let Ok(n) = tcp.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        got.lock().unwrap().extend_from_slice(&buf[..n]);
                        if tcp.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (target, this)
    }

    fn connections(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// What connection `i` brought.
    fn got(&self, i: usize) -> Vec<u8> {
        self.0.lock().unwrap()[i].lock().unwrap().clone()
    }
}

/// A stream that uploads `pattern` slowly (16 KiB every 5 ms) while reading
/// the echo. Returns what came back and how reading ended.
fn upload_slowly(out: &Arc<dyn Outbound>, target: &Target) -> tokio::task::JoinHandle<(Vec<u8>, io::Result<()>)> {
    let (out, target) = (out.clone(), target.clone());
    tokio::spawn(async move {
        let stream = out.connect_tcp(&target).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let writing = tokio::spawn(async move {
            for piece in pattern(8 << 20).chunks(16 * 1024) {
                if writer.write_all(piece).await.is_err() || writer.flush().await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let mut back = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        let ended = loop {
            match reader.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(n) => back.extend_from_slice(&buf[..n]),
                Err(e) => break Err(e),
            }
        };
        writing.abort();
        (back, ended)
    })
}

/// Waits for streams started with [`upload_slowly`] to end after their
/// server went away: each must fail (a clean end would pass the loss off as
/// a complete answer) and have got back only a beginning of what it sent.
async fn every_stream_failed(streams: Vec<tokio::task::JoinHandle<(Vec<u8>, io::Result<()>)>>) {
    for stream in streams {
        let (back, ended) = tokio::time::timeout(STEP, stream).await.expect("a stream hung after its server went away").unwrap();
        assert!(ended.is_err(), "the stream ended cleanly after {} bytes", back.len());
        assert!(back.len() < 8 << 20 && back[..] == pattern(back.len())[..], "the echo is not a beginning of the upload");
    }
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_server_killed_with_streams_in_flight() {
    let (target, recorder) = Recorder::start().await;
    let udp_target = ip_target(udp_echo().await);
    let (sing_box, port) = anytls_sing_box(&[]).await;
    let proxy = CountingProxy::start(port).await;
    let name = "sb-killed";
    let out = pooled_node(name, proxy.port, json!({}), |_| {});

    // Three uploads under way and a UDP socket in use.
    let streams: Vec<_> = (0..3).map(|_| upload_slowly(&out, &target)).collect();
    let socket = out.connect_udp().await.unwrap();
    socket.send_to(b"ping", &udp_target).await.unwrap();
    let mut buf = vec![0u8; 2048];
    tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.unwrap().unwrap();
    until("every upload is under way", || {
        recorder.connections() == 3 && (0..3).all(|i| recorder.got(i).len() >= 64 * 1024)
    })
    .await;

    // sing-box is killed: every stream fails within moments, nothing is
    // resent, and the UDP socket reports the end.
    drop(sing_box);
    every_stream_failed(streams).await;
    assert!(tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("recv_from kept waiting").is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(recorder.connections(), 3, "a stream was opened again");
    for i in 0..3 {
        let got = recorder.got(i);
        assert!(got[..] == pattern(got.len())[..], "connection {i}: data arrived twice or out of order");
    }
    let s = pool_stats(name);
    assert_eq!((s.streams_retried, s.sessions_open), (0, 0), "{s:?}");

    // A new sing-box behind the same address: new connections work.
    let (_sing_box, port) = anytls_sing_box(&[]).await;
    *proxy.upstream.lock().unwrap() = port;
    let mut stream = out.connect_tcp(&target).await.unwrap();
    stream.write_all(b"after the restart").await.unwrap();
    stream.flush().await.unwrap();
    let mut back = [0u8; 17];
    tokio::time::timeout(STEP, stream.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back, b"after the restart");
    assert_eq!((recorder.connections(), recorder.got(3)), (4, b"after the restart".to_vec()));
    check_udp(&out, std::slice::from_ref(&udp_target)).await;
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn sing_box_anytls_sessions_whose_tls_was_cut() {
    let (target, recorder) = Recorder::start().await;
    let echo = ip_target(tcp_echo().await);
    let (sing_box, port) = anytls_sing_box(&[]).await;
    let proxy = CountingProxy::start(port).await;
    let name = "sb-cut";
    let out = pooled_node(name, proxy.port, json!({}), |c| {
        c.check_interval = Duration::from_millis(200);
        c.heart_grace = Duration::from_millis(500);
    });
    let stats = || pool_stats(name);

    // Idle sessions whose connections are cut: noticed and dropped; the
    // next stream gets a new session.
    let streams: Vec<_> = futures_util::future::join_all((0..2).map(|_| out.connect_tcp(&echo))).await;
    drop(streams);
    until("two idle", || stats().sessions_idle == 2).await;
    proxy.cut();
    until("the cut sessions are gone", || stats().sessions_open == 0).await;
    check_tcp(&out, &echo).await;
    assert_eq!(proxy.accepted(), 3);
    until("idle", || stats().sessions_idle == 1).await;

    // An idle session whose connection goes silent: its heart request goes
    // unanswered, it is closed, and never handed out.
    let dead_before = stats().discarded_dead;
    proxy.silence();
    until("the silent session is found dead", || stats().discarded_dead > dead_before && stats().sessions_open == 0).await;
    check_tcp(&out, &echo).await;
    assert_eq!(proxy.accepted(), 4);
    until("idle", || stats().sessions_idle == 1).await;

    // A stream put on a reused session that is cut before the application
    // wrote anything: it moves to a new session and works; sing-box reached
    // the destination twice, but only one connection carried data. (Had the
    // application written before the end of the connection was seen, the
    // stream would fail instead: what was written may have arrived.)
    let mut stream = out.connect_tcp(&target).await.unwrap();
    until("sing-box reached the destination", || recorder.connections() == 1).await;
    proxy.cut();
    until("the stream moved to a new session", || stats().streams_retried == 1).await;
    stream.write_all(b"after the cut").await.unwrap();
    stream.flush().await.unwrap();
    let mut back = [0u8; 13];
    tokio::time::timeout(STEP, stream.read_exact(&mut back)).await.expect("the moved stream hung").unwrap();
    assert_eq!(&back, b"after the cut");
    drop(stream);
    assert_eq!(stats().streams_retried, 1, "{:?}", stats());
    assert_eq!((recorder.connections(), recorder.got(0), recorder.got(1)), (2, Vec::new(), b"after the cut".to_vec()));
    assert_eq!(proxy.accepted(), 5);
    until("idle", || stats().sessions_idle == 1).await;

    // Cut in the middle of an upload: the stream fails rather than moving,
    // and nothing reaches the destination twice.
    let stream = upload_slowly(&out, &target);
    until("the upload is under way", || recorder.connections() == 3 && recorder.got(2).len() >= 64 * 1024).await;
    proxy.cut();
    every_stream_failed(vec![stream]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(recorder.connections(), 3, "the upload was started again");
    let got = recorder.got(2);
    assert!(got[..] == pattern(got.len())[..]);
    assert_eq!(stats().streams_retried, 1);

    // And then new streams work again.
    check_tcp(&out, &echo).await;
    assert!(!sing_box.log().contains("panic"), "{}", sing_box.log());
}
