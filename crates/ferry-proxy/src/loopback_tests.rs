//! End-to-end tests over loopback: each one starts a target (echo) server and a
//! proxy server, builds a node with [`crate::build`] from Clash-style config,
//! and pushes TCP and UDP traffic through it.
//!
//! The Shadowsocks server is shadowsocks-rust's own library and the WebSocket
//! and TLS servers are tungstenite and rustls, so those paths are checked
//! against independent implementations. The Trojan, VLESS, VMess, AnyTLS and
//! SOCKS5 servers are written here from the same reading of the specs as the
//! clients, so those tests show self-consistency only. Every protocol is also
//! checked against independent servers (sing-box, and shadowsocks-rust's
//! `ssserver` binary) in `interop_tests` and `sing_box_tests`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use ferry_common::{BoxStream, Dialer, Outbound, Target};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;

const BANNER: &[u8] = b"220 server speaks first\r\n";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
pub(crate) const STEP: Duration = Duration::from_secs(10);

// ---- Targets ----

/// Echoes every byte back.
pub(crate) async fn tcp_echo() -> SocketAddr {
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
    addr
}

/// Sends a banner as soon as a client connects, like SMTP or SSH.
pub(crate) async fn tcp_banner() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(BANNER).await;
                let mut sink = [0u8; 64];
                while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
            });
        }
    });
    addr
}

pub(crate) async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

// ---- Client-side checks ----

pub(crate) fn node(config: Value) -> Arc<dyn Outbound> {
    crate::build(&serde_json::from_value(config).unwrap(), Dialer::system()).unwrap()
}

pub(crate) fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

/// A small exchange, then 1 MiB pushed through while reading it back, then a
/// clean shutdown.
pub(crate) async fn check_tcp(out: &Arc<dyn Outbound>, target: &Target) {
    let work = async {
        let mut stream = out.connect_tcp(target).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut small = [0u8; 5];
        stream.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"hello");

        let data = pattern(1 << 20);
        let (mut reader, mut writer) = tokio::io::split(stream);
        let to_send = data.clone();
        let upload = tokio::spawn(async move {
            // Uneven write sizes, to cross chunk boundaries in different places.
            for piece in to_send.chunks(70_001) {
                writer.write_all(piece).await.unwrap();
            }
            writer.flush().await.unwrap();
            writer
        });
        let mut back = vec![0u8; data.len()];
        reader.read_exact(&mut back).await.unwrap();
        assert!(back == data, "echoed data differs");
        let mut writer = upload.await.unwrap();
        writer.shutdown().await.unwrap();
    };
    tokio::time::timeout(STEP, work).await.expect("TCP check timed out");
}

/// Reads without ever writing: the protocol header has to go out on its own.
pub(crate) async fn check_banner(out: &Arc<dyn Outbound>, target: &Target) {
    let work = async {
        let mut stream = out.connect_tcp(target).await.unwrap();
        let mut banner = vec![0u8; BANNER.len()];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(banner, BANNER);
    };
    tokio::time::timeout(STEP, work).await.expect("banner check timed out");
}

pub(crate) async fn check_udp(out: &Arc<dyn Outbound>, targets: &[Target]) {
    assert!(out.supports_udp());
    let work = async {
        let socket = out.connect_udp().await.unwrap();
        let mut buf = vec![0u8; 65536];
        for round in 0..3usize {
            for (i, target) in targets.iter().enumerate() {
                let packet = pattern(1 + round * 600 + i);
                socket.send_to(&packet, target).await.unwrap();
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], &packet[..], "round {round} target {target}");
                assert_eq!(from.port, target.port);
            }
        }
    };
    tokio::time::timeout(STEP, work).await.expect("UDP check timed out");
}

pub(crate) fn ip_target(addr: SocketAddr) -> Target {
    addr.into()
}

/// The same address written as a domain, to exercise domain encoding.
pub(crate) fn domain_target(addr: SocketAddr) -> Target {
    Target::domain("localhost", addr.port())
}

// ---- Server-side scaffolding ----

/// The IPv4 address of `host:port`. The targets listen on 127.0.0.1 only, and
/// "localhost" may resolve to ::1 first.
///
/// Made-up names under `.test` all stand for 127.0.0.1, as several names a
/// DNS server answers with the same address would.
async fn v4(host_port: &str) -> SocketAddr {
    if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.ends_with(".test") {
            return SocketAddr::from(([127, 0, 0, 1], port.parse().unwrap()));
        }
    }
    tokio::net::lookup_host(host_port).await.unwrap().find(SocketAddr::is_ipv4).unwrap()
}

async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut reader: R, mut writer: W) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
    }
}

/// Connects to `target` and copies both ways until both sides are done.
///
/// Deliberately not `tokio::io::copy_bidirectional`: when a write is pending,
/// tokio's copy tops its buffer up and retries with a longer slice, and
/// shadowsocks-rust's server stream then reports the longer length as written
/// although it encrypted only the original bytes, which drops data.
async fn relay_tcp<S: AsyncRead + AsyncWrite + Unpin>(client: S, target: &str) -> io::Result<()> {
    let upstream = TcpStream::connect(target).await?;
    let (client_reader, client_writer) = tokio::io::split(client);
    let (upstream_reader, upstream_writer) = upstream.into_split();
    let (up, down) = tokio::join!(pump(client_reader, upstream_writer), pump(upstream_reader, client_writer));
    up.and(down)
}

fn tls_acceptor() -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".to_owned()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

/// Unwraps tungstenite's message stream into a plain byte stream.
async fn ws_accept(stream: BoxStream, expect_path: &'static str) -> BoxStream {
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    let check = move |request: &Request, response: Response| {
        assert_eq!(request.uri().path(), expect_path);
        assert_eq!(request.headers().get("host").unwrap(), "cdn.test");
        Ok(response)
    };
    let ws = tokio_tungstenite::accept_hdr_async(stream, check).await.unwrap();
    let (mut sink, mut source) = ws.split();
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let (mut reader, mut writer) = tokio::io::split(theirs);
    tokio::spawn(async move {
        while let Some(Ok(message)) = source.next().await {
            match message {
                Message::Binary(data) => {
                    if writer.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = writer.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut pinged = false;
        loop {
            match reader.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    if !pinged {
                        // A ping in the middle of the data must not disturb the client.
                        pinged = true;
                        let _ = sink.send(Message::Ping(b"ferry".to_vec().into())).await;
                    }
                    if sink.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        let _ = sink.close().await;
    });
    Box::new(ours)
}

#[derive(Clone, Copy)]
struct Layers {
    tls: bool,
    ws: Option<&'static str>,
}

const PLAIN: Layers = Layers { tls: false, ws: None };
const TLS: Layers = Layers { tls: true, ws: None };
const WS: Layers = Layers { tls: false, ws: Some("/tunnel") };
const WS_TLS: Layers = Layers { tls: true, ws: Some("/tunnel") };

/// Listens on loopback, peels the transport layers off each connection and
/// hands the inner byte stream to `handler`.
async fn serve<H, F>(layers: Layers, handler: H) -> SocketAddr
where
    H: Fn(BoxStream) -> F + Send + Sync + Clone + 'static,
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls_acceptor();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, handler) = (acceptor.clone(), handler.clone());
            tokio::spawn(async move {
                let mut stream: BoxStream = Box::new(tcp);
                if layers.tls {
                    stream = match acceptor.accept(stream).await {
                        Ok(tls) => Box::new(tls),
                        Err(_) => return,
                    };
                }
                if let Some(path) = layers.ws {
                    stream = ws_accept(stream, path).await;
                }
                let _ = handler(stream).await;
            });
        }
    });
    addr
}

fn with_layers(mut config: Value, layers: Layers, tls_key: bool) -> Value {
    let map = config.as_object_mut().unwrap();
    if layers.tls {
        if tls_key {
            map.insert("tls".into(), json!(true));
        }
        map.insert("skip-cert-verify".into(), json!(true));
    }
    if let Some(path) = layers.ws {
        map.insert("network".into(), json!("ws"));
        map.insert("ws-opts".into(), json!({ "path": path, "headers": { "Host": "cdn.test" } }));
    }
    config
}

// ---- Shadowsocks, against shadowsocks-rust ----

mod reference_ss {
    use super::*;
    use shadowsocks::config::{ServerConfig, ServerType};
    use shadowsocks::context::Context;
    use shadowsocks::relay::socks5::Address;
    use shadowsocks::{ProxyListener, ProxySocket};

    fn target_string(address: &Address) -> String {
        match address {
            Address::SocketAddress(addr) => addr.to_string(),
            Address::DomainNameAddress(host, port) => format!("{host}:{port}"),
        }
    }

    /// Starts shadowsocks-rust's server side on loopback, TCP and UDP on the same port.
    pub async fn start(method: &str, password: &str) -> SocketAddr {
        let context = Context::new_shared(ServerType::Server);
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        // The UDP socket needs the port the TCP listener got; if another test
        // holds that UDP port, pick again.
        let (listener, socket, addr) = loop {
            let mut config = ServerConfig::new(any, password, method.parse().unwrap()).unwrap();
            let listener = ProxyListener::bind(context.clone(), &config).await.unwrap();
            let addr = listener.local_addr().unwrap();
            config.set_addr(addr);
            if let Ok(socket) = ProxySocket::bind(context.clone(), &config).await {
                break (listener, socket, addr);
            }
        };

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let target = stream.handshake().await?;
                    relay_tcp(stream, &target_string(&target)).await
                });
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, peer, target, _)) = socket.recv_from(&mut buf).await {
                let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                upstream.send_to(&buf[..n], v4(&target_string(&target)).await).await.unwrap();
                let mut reply = vec![0u8; 65536];
                let (m, _) = upstream.recv_from(&mut reply).await.unwrap();
                socket.send_to(peer, &target, &reply[..m]).await.unwrap();
            }
        });
        addr
    }
}

async fn shadowsocks_case(method: &str, password: &str, udp: bool) {
    let (echo, banner, udp_target) = (tcp_echo().await, tcp_banner().await, udp_echo().await);
    let server = reference_ss::start(method, password).await;
    let out = node(json!({
        "name": "ss", "type": "ss", "server": "127.0.0.1", "port": server.port(),
        "cipher": method, "password": password, "udp": true,
    }));
    assert_eq!(out.kind(), "Shadowsocks");
    check_tcp(&out, &ip_target(echo)).await;
    check_tcp(&out, &domain_target(echo)).await;
    check_banner(&out, &ip_target(banner)).await;
    assert_eq!(out.supports_udp(), udp);
    if udp {
        check_udp(&out, &[ip_target(udp_target), domain_target(udp_target)]).await;
    }
}

#[tokio::test]
async fn shadowsocks_classic_interoperates_with_shadowsocks_rust() {
    for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        shadowsocks_case(method, "correct horse battery staple", true).await;
    }
}

#[tokio::test]
async fn shadowsocks_2022_interoperates_with_shadowsocks_rust() {
    // Base64 of 16 and 32 bytes.
    let key16 = "MDEyMzQ1Njc4OWFiY2RlZg==";
    let key32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    shadowsocks_case("2022-blake3-aes-128-gcm", key16, false).await;
    shadowsocks_case("2022-blake3-aes-256-gcm", key32, false).await;
    shadowsocks_case("2022-blake3-chacha20-poly1305", key32, false).await;
}

#[tokio::test]
async fn shadowsocks_wrong_password_fails_cleanly() {
    let echo = tcp_echo().await;
    let server = reference_ss::start("aes-128-gcm", "right").await;
    let out = node(json!({
        "name": "ss", "type": "ss", "server": "127.0.0.1", "port": server.port(),
        "cipher": "aes-128-gcm", "password": "wrong",
    }));
    let mut stream = out.connect_tcp(&ip_target(echo)).await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 5];
    // The server never answers a request it cannot authenticate.
    let read = tokio::time::timeout(Duration::from_millis(500), stream.read_exact(&mut buf)).await;
    assert!(!matches!(read, Ok(Ok(_))));
}

// ---- Trojan ----

async fn trojan_handler(mut stream: BoxStream, password: &'static str) -> io::Result<()> {
    let mut auth = [0u8; 58];
    stream.read_exact(&mut auth).await?;
    use sha2::Digest;
    let expected = crate::crypto::hex(&sha2::Sha224::digest(password.as_bytes()));
    assert_eq!(&auth[..56], expected.as_bytes());
    assert_eq!(&auth[56..], b"\r\n");
    let cmd = stream.read_u8().await?;
    let target = Target::read_socks(&mut stream).await?;
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    assert_eq!(&crlf, b"\r\n");
    if cmd == 1 {
        return relay_tcp(stream, &target.to_string()).await;
    }
    assert_eq!(cmd, 3);
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    loop {
        let to = Target::read_socks(&mut stream).await?;
        let len = stream.read_u16().await? as usize;
        stream.read_exact(&mut crlf).await?;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        socket.send_to(&payload, v4(&to.to_string()).await).await?;
        let mut reply = vec![0u8; 65536];
        let (n, from) = socket.recv_from(&mut reply).await?;
        let mut frame = BytesMut::new();
        Target::from(from).write_socks(&mut frame);
        frame.extend_from_slice(&(n as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(&reply[..n]);
        stream.write_all(&frame).await?;
        stream.flush().await?;
    }
}

#[tokio::test]
async fn trojan_over_tls_and_websocket() {
    let (echo, banner, udp_target) = (tcp_echo().await, tcp_banner().await, udp_echo().await);
    for layers in [TLS, WS_TLS] {
        let server = serve(layers, |s| trojan_handler(s, "trojan-pass")).await;
        let out = node(with_layers(
            json!({
                "name": "tj", "type": "trojan", "server": "127.0.0.1", "port": server.port(),
                "password": "trojan-pass", "sni": "proxy.test", "udp": true,
            }),
            layers,
            false,
        ));
        assert_eq!(out.kind(), "Trojan");
        check_tcp(&out, &ip_target(echo)).await;
        check_tcp(&out, &domain_target(echo)).await;
        check_banner(&out, &ip_target(banner)).await;
        check_udp(&out, &[ip_target(udp_target), domain_target(udp_target)]).await;
    }
}

#[tokio::test]
async fn tls_certificate_is_verified_unless_skipped() {
    let echo = tcp_echo().await;
    let server = serve(TLS, |s| trojan_handler(s, "p")).await;
    let config = |skip: bool| {
        json!({
            "name": "tj", "type": "trojan", "server": "127.0.0.1", "port": server.port(),
            "password": "p", "sni": "proxy.test", "skip-cert-verify": skip,
        })
    };
    // The test certificate is self-signed, so verification must refuse it.
    let error = match node(config(false)).connect_tcp(&ip_target(echo)).await {
        Ok(_) => panic!("self-signed certificate was accepted"),
        Err(e) => e,
    };
    assert!(error.to_string().to_lowercase().contains("certificate"), "{error}");
    check_tcp(&node(config(true)), &ip_target(echo)).await;
}

// ---- VLESS ----

async fn vless_handler(mut stream: BoxStream) -> io::Result<()> {
    let mut head = [0u8; 18];
    stream.read_exact(&mut head).await?;
    assert_eq!(head[0], 0);
    assert_eq!(&head[1..17], &crate::crypto::parse_uuid(UUID).unwrap());
    assert_eq!(head[17], 0);
    let cmd = stream.read_u8().await?;
    let port = stream.read_u16().await?;
    let host = match stream.read_u8().await? {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        2 => {
            let len = stream.read_u8().await? as usize;
            let mut name = vec![0u8; len];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).unwrap()
        }
        other => panic!("address type {other} not used in tests"),
    };
    // Response header with two bytes of addons, to check they are skipped.
    stream.write_all(&[0, 2, 0xaa, 0xbb]).await?;
    stream.flush().await?;
    if cmd == 1 {
        return relay_tcp(stream, &format!("{host}:{port}")).await;
    }
    assert_eq!(cmd, 2);
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    loop {
        let len = stream.read_u16().await? as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        socket.send_to(&payload, v4(&format!("{host}:{port}")).await).await?;
        let mut reply = vec![0u8; 65536];
        let (n, _) = socket.recv_from(&mut reply).await?;
        let mut frame = BytesMut::new();
        frame.extend_from_slice(&(n as u16).to_be_bytes());
        frame.extend_from_slice(&reply[..n]);
        stream.write_all(&frame).await?;
        stream.flush().await?;
    }
}

#[tokio::test]
async fn vless_over_every_transport() {
    let (echo, banner, udp_target) = (tcp_echo().await, tcp_banner().await, udp_echo().await);
    for layers in [PLAIN, TLS, WS, WS_TLS] {
        let server = serve(layers, vless_handler).await;
        let out = node(with_layers(
            json!({
                "name": "vl", "type": "vless", "server": "127.0.0.1", "port": server.port(),
                "uuid": UUID, "servername": "proxy.test", "udp": true,
            }),
            layers,
            true,
        ));
        assert_eq!(out.kind(), "Vless");
        check_tcp(&out, &ip_target(echo)).await;
        check_tcp(&out, &domain_target(echo)).await;
        check_banner(&out, &ip_target(banner)).await;
        check_udp(&out, &[ip_target(udp_target), domain_target(udp_target)]).await;
    }
}

// ---- VMess ----

#[tokio::test]
async fn vmess_every_cipher_and_transport() {
    let (echo, banner, udp_target) = (tcp_echo().await, tcp_banner().await, udp_echo().await);
    for (cipher, layers) in [
        ("auto", PLAIN),
        ("aes-128-gcm", WS_TLS),
        ("chacha20-poly1305", TLS),
        ("chacha20-poly1305", WS),
        ("none", TLS),
    ] {
        let server = serve(layers, |s| crate::vmess::tests::serve(s, UUID)).await;
        let out = node(with_layers(
            json!({
                "name": "vm", "type": "vmess", "server": "127.0.0.1", "port": server.port(),
                "uuid": UUID, "alterId": 0, "cipher": cipher, "servername": "proxy.test", "udp": true,
            }),
            layers,
            true,
        ));
        assert_eq!(out.kind(), "Vmess");
        check_tcp(&out, &ip_target(echo)).await;
        check_tcp(&out, &domain_target(echo)).await;
        check_banner(&out, &ip_target(banner)).await;
        check_udp(&out, &[ip_target(udp_target), domain_target(udp_target)]).await;
    }
}

// ---- HTTP and SOCKS5 upstreams ----

async fn http_proxy_handler(mut stream: BoxStream) -> io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    let head = String::from_utf8(head).unwrap();
    let target = head.strip_prefix("CONNECT ").unwrap().split(' ').next().unwrap().to_owned();
    // "user:pass" in Basic form.
    if !head.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n") {
        stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await?;
        return stream.shutdown().await;
    }
    stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
    relay_tcp(stream, &target).await
}

#[tokio::test]
async fn http_upstream_with_and_without_tls() {
    let (echo, banner) = (tcp_echo().await, tcp_banner().await);
    for layers in [PLAIN, TLS] {
        let server = serve(layers, http_proxy_handler).await;
        let config = |password: &str| {
            json!({
                "name": "h", "type": "http", "server": "127.0.0.1", "port": server.port(),
                "username": "user", "password": password,
                "tls": layers.tls, "sni": "proxy.test", "skip-cert-verify": true,
            })
        };
        let out = node(config("pass"));
        assert_eq!(out.kind(), "Http");
        assert!(!out.supports_udp());
        check_tcp(&out, &ip_target(echo)).await;
        check_tcp(&out, &domain_target(echo)).await;
        check_banner(&out, &ip_target(banner)).await;
        let denied = node(config("nope")).connect_tcp(&ip_target(echo)).await;
        assert_eq!(denied.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
    }
}

/// Reads a one-byte length followed by that many bytes.
async fn read_field(stream: &mut BoxStream) -> io::Result<Vec<u8>> {
    let len = stream.read_u8().await? as usize;
    let mut value = vec![0u8; len];
    stream.read_exact(&mut value).await?;
    Ok(value)
}

async fn socks5_handler(mut stream: BoxStream) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    assert!(methods.contains(&2));
    stream.write_all(&[5, 2]).await?;
    assert_eq!(stream.read_u8().await?, 1);
    let user = read_field(&mut stream).await?;
    let pass = read_field(&mut stream).await?;
    if (user.as_slice(), pass.as_slice()) != (b"user", b"pass") {
        stream.write_all(&[1, 1]).await?;
        return stream.shutdown().await;
    }
    stream.write_all(&[1, 0]).await?;
    let mut request = [0u8; 3];
    stream.read_exact(&mut request).await?;
    assert_eq!(request, [5, 1, 0]);
    let target = Target::read_socks(&mut stream).await?;
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    relay_tcp(stream, &target.to_string()).await
}

#[tokio::test]
async fn socks5_upstream_with_authentication() {
    let (echo, banner) = (tcp_echo().await, tcp_banner().await);
    let server = serve(PLAIN, socks5_handler).await;
    let config = |password: &str| {
        json!({
            "name": "s", "type": "socks5", "server": "127.0.0.1", "port": server.port(),
            "username": "user", "password": password,
        })
    };
    let out = node(config("pass"));
    assert_eq!(out.kind(), "Socks5");
    check_tcp(&out, &ip_target(echo)).await;
    check_tcp(&out, &domain_target(echo)).await;
    check_banner(&out, &ip_target(banner)).await;
    let denied = node(config("nope")).connect_tcp(&ip_target(echo)).await;
    assert_eq!(denied.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
}

// ---- SOCKS5 UDP ASSOCIATE ----

/// What the test SOCKS5 server saw, for the test to check.
#[derive(Default)]
struct SocksUdpSeen {
    /// Address type of the destination of every datagram that arrived.
    address_types: Vec<u8>,
    /// Control connections that have ended.
    controls_closed: usize,
}

#[derive(Clone)]
struct SocksUdpServer {
    /// Demand the username/password login (user / pass).
    auth: bool,
    /// Name the relay as 0.0.0.0 instead of 127.0.0.1.
    unspecified_relay: bool,
    seen: Arc<std::sync::Mutex<SocksUdpSeen>>,
}

impl SocksUdpServer {
    fn new(auth: bool, unspecified_relay: bool) -> Self {
        Self { auth, unspecified_relay, seen: Arc::default() }
    }

    /// A SOCKS5 server that only does UDP ASSOCIATE. Around every reply it
    /// relays it also sends two packets the client has to ignore: a fragment,
    /// and a well-formed packet from a socket that is not the relay. A
    /// datagram whose payload is `close` makes it drop the control connection.
    async fn handle(self, mut stream: BoxStream) -> io::Result<()> {
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(greeting[0], 5);
        let mut methods = vec![0u8; greeting[1] as usize];
        stream.read_exact(&mut methods).await?;
        if self.auth {
            assert!(methods.contains(&2));
            stream.write_all(&[5, 2]).await?;
            assert_eq!(stream.read_u8().await?, 1);
            let user = read_field(&mut stream).await?;
            let pass = read_field(&mut stream).await?;
            if (user.as_slice(), pass.as_slice()) != (b"user", b"pass") {
                stream.write_all(&[1, 1]).await?;
                return stream.shutdown().await;
            }
            stream.write_all(&[1, 0]).await?;
        } else {
            assert!(methods.contains(&0));
            stream.write_all(&[5, 0]).await?;
        }
        let mut request = [0u8; 3];
        stream.read_exact(&mut request).await?;
        assert_eq!(request, [5, 3, 0], "UDP ASSOCIATE expected");
        assert_eq!(Target::read_socks(&mut stream).await?, Target::from_host_port("0.0.0.0", 0));

        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream = UdpSocket::bind("127.0.0.1:0").await?;
        let stranger = UdpSocket::bind("127.0.0.1:0").await?;
        let ip = if self.unspecified_relay { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
        let mut reply = vec![5, 0, 0, 1];
        reply.extend_from_slice(&ip);
        reply.extend_from_slice(&relay.local_addr()?.port().to_be_bytes());
        stream.write_all(&reply).await?;
        stream.flush().await?;

        let mut client = None;
        let (mut inbound, mut outbound, mut control) = (vec![0u8; 65536], vec![0u8; 65536], [0u8; 16]);
        loop {
            tokio::select! {
                received = relay.recv_from(&mut inbound) => {
                    let (n, from) = received?;
                    client = Some(from);
                    assert_eq!(&inbound[..3], &[0, 0, 0], "RSV and FRAG must be zero");
                    let (target, used) = Target::parse_socks(&inbound[3..n]).unwrap();
                    self.seen.lock().unwrap().address_types.push(inbound[3]);
                    let payload = &inbound[3 + used..n];
                    if payload == b"close" {
                        break;
                    }
                    upstream.send_to(payload, v4(&target.to_string()).await).await?;
                }
                received = upstream.recv_from(&mut outbound) => {
                    let (n, from) = received?;
                    let client = client.unwrap();
                    let mut header = BytesMut::new();
                    header.extend_from_slice(&[0, 0, 0]);
                    Target::from(from).write_socks(&mut header);
                    let mut fragment = header.clone();
                    fragment[2] = 1;
                    fragment.extend_from_slice(b"a fragment");
                    relay.send_to(&fragment, client).await?;
                    let mut forged = header.clone();
                    forged.extend_from_slice(b"not from the relay");
                    stranger.send_to(&forged, client).await?;
                    header.extend_from_slice(&outbound[..n]);
                    relay.send_to(&header, client).await?;
                }
                read = stream.read(&mut control) => {
                    if !matches!(read, Ok(n) if n > 0) {
                        break;
                    }
                }
            }
        }
        self.seen.lock().unwrap().controls_closed += 1;
        Ok(())
    }
}

fn socks5_udp_node(port: u16, login: Option<(&str, &str)>) -> Arc<dyn Outbound> {
    let mut config = json!({ "name": "s", "type": "socks5", "server": "127.0.0.1", "port": port, "udp": true });
    if let Some((user, pass)) = login {
        config["username"] = json!(user);
        config["password"] = json!(pass);
    }
    node(config)
}

#[tokio::test]
async fn socks5_udp_associate_with_and_without_authentication() {
    let udp_target = udp_echo().await;
    for auth in [false, true] {
        let socks = SocksUdpServer::new(auth, false);
        let server = serve(PLAIN, {
            let socks = socks.clone();
            move |s| socks.clone().handle(s)
        })
        .await;
        let out = socks5_udp_node(server.port(), auth.then_some(("user", "pass")));
        // IPv4 and domain destinations on one association; the server's
        // fragment and its packet from another address never surface.
        check_udp(&out, &[ip_target(udp_target), domain_target(udp_target)]).await;
        // A domain goes out as a domain (type 3), not resolved locally.
        assert_eq!(socks.seen.lock().unwrap().address_types, [1, 3, 1, 3, 1, 3], "auth {auth}");

        // Dropping the socket closes the control connection, which is what
        // tells the server the association is over.
        let closed = async {
            while socks.seen.lock().unwrap().controls_closed == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(STEP, closed).await.expect("the control connection stayed open");
    }
}

#[tokio::test]
async fn socks5_udp_wrong_password_is_refused() {
    let socks = SocksUdpServer::new(true, false);
    let server = serve(PLAIN, move |s| socks.clone().handle(s)).await;
    let denied = socks5_udp_node(server.port(), Some(("user", "nope"))).connect_udp().await;
    assert_eq!(denied.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
}

#[tokio::test]
async fn socks5_udp_relay_named_as_all_zeros_means_the_server_itself() {
    let udp_target = udp_echo().await;
    let socks = SocksUdpServer::new(false, true);
    let server = serve(PLAIN, move |s| socks.clone().handle(s)).await;
    let out = socks5_udp_node(server.port(), None);
    check_udp(&out, &[ip_target(udp_target)]).await;
    // The same through a server reached by name, pinned to one address as
    // the per-address test does.
    let by_name = node(json!({ "name": "s", "type": "socks5", "server": "proxy.test", "port": server.port(), "udp": true }));
    ferry_common::with_pinned_ip("127.0.0.1".parse().unwrap(), check_udp(&by_name, &[ip_target(udp_target)])).await;
}

#[tokio::test]
async fn socks5_udp_ends_when_the_control_connection_closes() {
    let udp_target = udp_echo().await;
    let socks = SocksUdpServer::new(false, false);
    let server = serve(PLAIN, move |s| socks.clone().handle(s)).await;
    let socket = socks5_udp_node(server.port(), None).connect_udp().await.unwrap();
    let to = ip_target(udp_target);
    let mut buf = [0u8; 64];
    socket.send_to(b"ping", &to).await.unwrap();
    let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("no reply").unwrap();
    assert_eq!((&buf[..n], from), (&b"ping"[..], to.clone()));

    // The server hangs up while a receive is waiting: the receive fails, so
    // the dispatcher replaces the socket, and sending fails from then on.
    socket.send_to(b"close", &to).await.unwrap();
    let ended = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("recv_from kept waiting");
    assert_eq!(ended.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionAborted));
    assert!(socket.send_to(b"ping", &to).await.is_err());
    let again = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("recv_from kept waiting");
    assert!(again.is_err());
}

#[tokio::test]
async fn socks5_udp_is_offered_only_when_the_node_asks_for_it() {
    let out = node(json!({ "name": "s", "type": "socks5", "server": "127.0.0.1", "port": 9 }));
    assert!(!out.supports_udp());
    assert_eq!(out.connect_udp().await.err().map(|e| e.kind()), Some(io::ErrorKind::Unsupported));
    assert!(node(json!({ "name": "s", "type": "socks5", "server": "127.0.0.1", "port": 9, "udp": true })).supports_udp());
}

// ---- AnyTLS ----

/// A stand-in AnyTLS server, written here from the same reading of the
/// protocol as the client: these tests show self-consistency and the
/// client's handling of situations a real server is hard to bring into. The
/// checks against a real server are in `sing_box_tests`.
pub(crate) mod anytls_server {
    use super::*;
    use crate::anytls::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tokio::io::{DuplexStream, WriteHalf};
    use tokio::sync::Notify;

    #[derive(Default)]
    pub struct Seen {
        /// The settings text of every session.
        pub settings: Vec<String>,
        /// Length of the padding in every authentication block.
        pub auth_padding: Vec<usize>,
        pub heart_responses: usize,
        /// Every UoT request: the "connect" flag and the destination.
        pub uot_requests: Vec<(bool, Target)>,
        /// Packets to a name on a stream that is not in the "connect" form;
        /// sing-box drops those.
        pub names_on_the_shared_stream: usize,
        /// Packets to the other address family than the stream was opened
        /// for; sing-box closes the stream on those.
        pub wrong_family_on_the_shared_stream: usize,
        pub sessions_ended: usize,
        /// Every SYN: the session (numbered by its settings frame) and how
        /// many streams that session had carried before.
        pub syn_positions: Vec<(usize, usize)>,
        /// Heart requests from the client.
        pub heart_requests: usize,
    }

    #[derive(Clone, Default)]
    pub struct Server {
        pub password: &'static str,
        /// Sent to clients whose own scheme is another one.
        pub scheme: Option<&'static str>,
        /// Answer every SYN with this failure.
        pub refuse: Option<&'static str>,
        /// Answer the settings with this alert and hang up.
        pub alert: Option<&'static str>,
        /// Protocol version 1: no server settings, no SYNACK.
        pub v1: bool,
        /// Drop the connection after relaying this many UDP replies.
        pub die_after_replies: Option<usize>,
        /// Close a UoT stream whose request has not come after this long.
        pub uot_patience: Option<Duration>,
        /// Close the session on this many SYNs that are not a session's first.
        pub drop_reused_syns: Arc<std::sync::atomic::AtomicUsize>,
        /// Close the session as soon as data (past the destination) comes on
        /// a stream that is not the session's first.
        pub die_on_reused_data: bool,
        /// After a session's first stream ends, stop reading and answering
        /// (but keep the connection open), like a server that hangs.
        pub freeze_after_fin: bool,
        pub seen: Arc<Mutex<Seen>>,
    }

    type Writer = Arc<tokio::sync::Mutex<WriteHalf<BoxStream>>>;

    async fn send(writer: &Writer, cmd: u8, stream: u32, data: &[u8]) -> io::Result<()> {
        let mut out = BytesMut::new();
        for part in data.chunks(60_000) {
            put_frame(cmd, stream, part, &mut out);
        }
        if data.is_empty() {
            put_frame(cmd, stream, &[], &mut out);
        }
        let mut writer = writer.lock().await;
        writer.write_all(&out).await?;
        writer.flush().await
    }

    impl Server {
        pub fn new(password: &'static str) -> Self {
            Self { password, ..Self::default() }
        }

        pub async fn serve(self, mut tls: BoxStream) -> io::Result<()> {
            let mut hash = [0u8; 32];
            tls.read_exact(&mut hash).await?;
            let mut padding = vec![0u8; tls.read_u16().await? as usize];
            tls.read_exact(&mut padding).await?;
            self.seen.lock().unwrap().auth_padding.push(padding.len());
            if hash != crate::crypto::sha256(self.password.as_bytes()) {
                // Like sing-box without a fallback: hang up without a word.
                return Ok(());
            }
            let result = self.session(tls).await;
            self.seen.lock().unwrap().sessions_ended += 1;
            result
        }

        async fn session(&self, tls: BoxStream) -> io::Result<()> {
            // Where the data of the session's stream goes.
            let mut to_stream = None;
            let result = self.frames(tls, &mut to_stream).await;
            // The end of the session is the end of its stream.
            if let Some(mut stream) = to_stream {
                let _ = stream.shutdown().await;
            }
            result
        }

        async fn frames(&self, tls: BoxStream, to_stream: &mut Option<WriteHalf<DuplexStream>>) -> io::Result<()> {
            let (mut reader, writer) = tokio::io::split(tls);
            let writer: Writer = Arc::new(tokio::sync::Mutex::new(writer));
            let kill = Arc::new(Notify::new());
            let mut buf = BytesMut::new();
            let mut settled = false;
            let mut streams = 0usize;
            let mut session_no = usize::MAX;
            let mut stream_psh = 0usize;
            // Whether the client has sent FIN for the stream being carried.
            let mut closed = Arc::new(AtomicBool::new(false));
            loop {
                let Some(frame) = take_frame(&mut buf) else {
                    tokio::select! {
                        read = reader.read_buf(&mut buf) => if read? == 0 {
                            return Ok(());
                        },
                        _ = kill.notified() => return Ok(()),
                    }
                    continue;
                };
                match frame.cmd {
                    CMD_SETTINGS => {
                        let text = String::from_utf8(frame.data.to_vec()).unwrap();
                        let theirs = text.lines().find_map(|l| l.strip_prefix("padding-md5=")).unwrap().to_owned();
                        {
                            let mut seen = self.seen.lock().unwrap();
                            session_no = seen.settings.len();
                            seen.settings.push(text);
                        }
                        settled = true;
                        if let Some(alert) = self.alert {
                            send(&writer, CMD_ALERT, 0, alert.as_bytes()).await?;
                            // Closing with the client's frames unread would
                            // reset the connection, and a reset can overtake
                            // the alert. Read until the client hangs up.
                            let mut sink = [0u8; 1024];
                            while matches!(reader.read(&mut sink).await, Ok(n) if n > 0) {}
                            return Ok(());
                        }
                        if !self.v1 {
                            send(&writer, CMD_SERVER_SETTINGS, 0, b"v=2").await?;
                            send(&writer, CMD_HEART_REQUEST, 0, &[]).await?;
                        }
                        if let Some(scheme) = self.scheme {
                            if theirs != crate::crypto::hex(&crate::crypto::md5(&[scheme.as_bytes()])) {
                                send(&writer, CMD_UPDATE_PADDING_SCHEME, 0, scheme.as_bytes()).await?;
                            }
                        }
                    }
                    CMD_SYN => {
                        assert!(settled, "SYN before the settings");
                        self.seen.lock().unwrap().syn_positions.push((session_no, streams));
                        streams += 1;
                        stream_psh = 0;
                        if streams > 1 && self.drop_reused_syns.load(Ordering::SeqCst) > 0 {
                            self.drop_reused_syns.fetch_sub(1, Ordering::SeqCst);
                            // Gone with the request unread, as a server that
                            // restarts at the wrong moment.
                            let _ = writer.lock().await.shutdown().await;
                            return Ok(());
                        }
                        if let Some(reason) = self.refuse {
                            send(&writer, CMD_SYNACK, frame.stream, reason.as_bytes()).await?;
                            send(&writer, CMD_FIN, frame.stream, &[]).await?;
                            continue;
                        }
                        closed = Arc::new(AtomicBool::new(false));
                        let (ours, theirs) = tokio::io::duplex(256 * 1024);
                        let (mut from_stream, into_stream) = tokio::io::split(ours);
                        *to_stream = Some(into_stream);
                        tokio::spawn(self.clone().stream(theirs, frame.stream, writer.clone(), kill.clone()));
                        // What the stream's handler writes goes back as PSH
                        // frames, and its end as FIN; nothing goes back once
                        // the client has sent FIN, as with sing-box.
                        let (writer, id, closed) = (writer.clone(), frame.stream, closed.clone());
                        tokio::spawn(async move {
                            let mut chunk = vec![0u8; 100_000];
                            loop {
                                let read = from_stream.read(&mut chunk).await;
                                if closed.load(Ordering::SeqCst) {
                                    return Ok(());
                                }
                                match read {
                                    Ok(n) if n > 0 => send(&writer, CMD_PSH, id, &chunk[..n]).await?,
                                    _ => return send(&writer, CMD_FIN, id, &[]).await,
                                }
                            }
                        });
                    }
                    CMD_PSH => {
                        stream_psh += 1;
                        if self.die_on_reused_data && streams > 1 && stream_psh > 1 {
                            let _ = writer.lock().await.shutdown().await;
                            return Ok(());
                        }
                        if let Some(stream) = to_stream.as_mut() {
                            stream.write_all(&frame.data).await?;
                        }
                    }
                    // A FIN ends the stream in both directions.
                    CMD_FIN => {
                        closed.store(true, Ordering::SeqCst);
                        if let Some(mut stream) = to_stream.take() {
                            let _ = stream.shutdown().await;
                        }
                        if self.freeze_after_fin {
                            std::future::pending::<()>().await;
                        }
                    }
                    CMD_HEART_RESPONSE => self.seen.lock().unwrap().heart_responses += 1,
                    CMD_HEART_REQUEST => {
                        self.seen.lock().unwrap().heart_requests += 1;
                        send(&writer, CMD_HEART_RESPONSE, frame.stream, &[]).await?;
                    }
                    CMD_WASTE => assert!(frame.data.iter().all(|b| *b == 0)),
                    other => panic!("command {other} from a client"),
                }
            }
        }

        async fn stream(self, mut stream: DuplexStream, id: u32, writer: Writer, kill: Arc<Notify>) -> io::Result<()> {
            let target = Target::read_socks(&mut stream).await?;
            if !self.v1 {
                send(&writer, CMD_SYNACK, id, &[]).await?;
            }
            if target != Target::domain(UOT_MAGIC, 0) {
                return relay_tcp(stream, &target.to_string()).await;
            }

            let patience = self.uot_patience.unwrap_or(Duration::from_secs(3600));
            let Ok(connect) = tokio::time::timeout(patience, stream.read_u8()).await else {
                return Ok(());
            };
            let connect = connect? == 1;
            let destination = Target::read_socks(&mut stream).await?;
            self.seen.lock().unwrap().uot_requests.push((connect, destination.clone()));
            // Like sing-box's direct outbound, the socket is of the family
            // of the destination in the request.
            let v6 = destination.socket_addr().is_some_and(|a| a.is_ipv6());
            let socket = UdpSocket::bind(if v6 { "[::1]:0" } else { "127.0.0.1:0" }).await?;
            let (mut inbound, mut reply) = (BytesMut::new(), vec![0u8; 65536]);
            let mut replies = 0;
            loop {
                // Every whole packet the client has sent so far.
                loop {
                    let packet = if !connect {
                        uot_take_packet(&mut inbound)?
                    } else if inbound.len() >= 2 && inbound.len() >= 2 + u16::from_be_bytes([inbound[0], inbound[1]]) as usize {
                        let len = u16::from_be_bytes([inbound[0], inbound[1]]) as usize;
                        let _ = inbound.split_to(2);
                        Some((destination.clone(), inbound.split_to(len).freeze()))
                    } else {
                        None
                    };
                    let Some((to, payload)) = packet else {
                        break;
                    };
                    let to = match to.socket_addr() {
                        Some(addr) if addr.is_ipv6() != v6 => {
                            self.seen.lock().unwrap().wrong_family_on_the_shared_stream += 1;
                            return Ok(());
                        }
                        Some(addr) => addr,
                        None if !connect => {
                            self.seen.lock().unwrap().names_on_the_shared_stream += 1;
                            continue;
                        }
                        None => v4(&to.to_string()).await,
                    };
                    // A packet the socket will not take is lost, no more.
                    let _ = socket.send_to(&payload, to).await;
                }
                tokio::select! {
                    read = stream.read_buf(&mut inbound) => if read? == 0 {
                        return Ok(());
                    },
                    received = socket.recv_from(&mut reply) => {
                        let (n, from) = received?;
                        let mut out = BytesMut::new();
                        if connect {
                            out.extend_from_slice(&(n as u16).to_be_bytes());
                            out.extend_from_slice(&reply[..n]);
                        } else {
                            uot_put_packet(&from.into(), &reply[..n], &mut out);
                        }
                        stream.write_all(&out).await?;
                        replies += 1;
                        if self.die_after_replies == Some(replies) {
                            // Let the reply reach the client, then cut the connection.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            kill.notify_one();
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

use anytls_server::Server as AnyTlsServer;

async fn anytls_serve(server: &AnyTlsServer) -> SocketAddr {
    let server = server.clone();
    serve(TLS, move |s| server.clone().serve(s)).await
}

fn anytls_node(port: u16, password: &str) -> Arc<dyn Outbound> {
    node(json!({
        "name": "at", "type": "anytls", "server": "127.0.0.1", "port": port, "password": password,
        "sni": "proxy.test", "skip-cert-verify": true, "udp": true,
        // Accepted from Clash configs (client-fingerprint is not acted on).
        "client-fingerprint": "chrome", "idle-session-check-interval": 30, "idle-session-timeout": 30,
        "min-idle-session": 2, "alpn": ["h2", "http/1.1"],
    }))
}

/// Reads until the stream ends and returns the error it ends with.
pub(crate) async fn read_error(out: &Arc<dyn Outbound>, target: &Target) -> io::Error {
    let work = async {
        let mut stream = out.connect_tcp(target).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).await.expect_err("the stream ended as if all was well")
    };
    tokio::time::timeout(STEP, work).await.expect("the stream hung instead of failing")
}

#[tokio::test]
async fn anytls_tcp_and_udp() {
    let (echo, banner, udp_target, udp_other) = (tcp_echo().await, tcp_banner().await, udp_echo().await, udp_echo().await);
    for v1 in [false, true] {
        let server = AnyTlsServer { v1, ..AnyTlsServer::new("anytls-pass") };
        let port = anytls_serve(&server).await.port();
        let out = anytls_node(port, "anytls-pass");
        assert_eq!(out.kind(), "AnyTLS");
        check_tcp(&out, &ip_target(echo)).await;
        check_tcp(&out, &domain_target(echo)).await;
        check_banner(&out, &ip_target(banner)).await;
        if v1 {
            // Opening UDP waits a second for a greeting such a server never sends.
            continue;
        }
        // Two addresses and a name through one socket.
        check_udp(&out, &[ip_target(udp_target), ip_target(udp_other), domain_target(udp_target)]).await;

        let seen = server.seen.lock().unwrap();
        // Every session opened with the built-in scheme: its digest, and 30
        // bytes of padding behind the password.
        assert!(seen.settings.iter().all(|s| s.starts_with("v=2\nclient=ferry/")), "{:?}", seen.settings);
        assert!(seen.settings.iter().all(|s| s.ends_with("padding-md5=75cff2ad89aadf5e257059ee571ebe11")));
        assert!(seen.auth_padding.iter().all(|n| *n == 30), "{:?}", seen.auth_padding);
        // A heart request is answered, on every session.
        assert_eq!(seen.heart_responses, seen.settings.len());
        // Addresses share one stream that names each packet's destination;
        // the name got a stream of its own, in the connect form.
        assert_eq!(
            seen.uot_requests,
            [(false, ip_target(udp_target)), (true, domain_target(udp_target))],
        );
        assert_eq!(seen.names_on_the_shared_stream, 0);
        assert_eq!(seen.wrong_family_on_the_shared_stream, 0);
    }
}

#[tokio::test]
async fn anytls_large_transfer_and_answer_after_shutdown() {
    let server = AnyTlsServer::new("anytls-pass");
    let port = anytls_serve(&server).await.port();
    let out = anytls_node(port, "anytls-pass");

    // 3 MB out and back, written in one piece: more than two frames' worth
    // per write, far more than the queue holds.
    let echo = ip_target(tcp_echo().await);
    let work = async {
        let stream = out.connect_tcp(&echo).await.unwrap();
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

    // Shutting the write side down must not cost the answer.
    const ANSWER: usize = 200_000;
    let target = ip_target(tcp_slow_responder(ANSWER).await);
    assert_eq!(request_then_fin(&out, &target).await, ANSWER);

    // What was written just before the stream was dropped still arrives.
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
}

#[tokio::test]
async fn anytls_failures_are_reported() {
    let echo = ip_target(tcp_echo().await);

    // Wrong password: the server hangs up without a word.
    let server = AnyTlsServer::new("right");
    let port = anytls_serve(&server).await.port();
    let wrong = anytls_node(port, "wrong");
    let error = read_error(&wrong, &echo).await;
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
    assert!(error.to_string().contains("password"), "{error}");
    let error = tokio::time::timeout(STEP, wrong.connect_udp()).await.unwrap().err().expect("UDP opened with a wrong password");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");

    // The server cannot reach the destination and says why.
    let server = AnyTlsServer { refuse: Some("dial tcp: connection refused"), ..AnyTlsServer::new("p") };
    let out = anytls_node(anytls_serve(&server).await.port(), "p");
    let error = read_error(&out, &echo).await;
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
    assert!(error.to_string().contains("dial tcp: connection refused"), "{error}");

    // The server ends the session with an alert.
    let server = AnyTlsServer { alert: Some("please update your client"), ..AnyTlsServer::new("p") };
    let out = anytls_node(anytls_serve(&server).await.port(), "p");
    let error = read_error(&out, &echo).await;
    assert!(error.to_string().contains("please update your client"), "{error}");
    let error = tokio::time::timeout(STEP, out.connect_udp()).await.unwrap().err().expect("UDP opened despite the alert");
    assert!(error.to_string().contains("please update your client"), "{error}");

    // Nobody listens: the connect itself fails.
    let nobody = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let out = anytls_node(nobody, "p");
    assert!(out.connect_tcp(&echo).await.is_err());
    assert!(out.connect_udp().await.is_err());

    // UDP is offered only when the node asks for it.
    let quiet = node(json!({ "name": "at", "type": "anytls", "server": "127.0.0.1", "port": nobody, "password": "p" }));
    assert!(!quiet.supports_udp());
    assert_eq!(quiet.connect_udp().await.err().map(|e| e.kind()), Some(io::ErrorKind::Unsupported));
}

#[tokio::test]
async fn anytls_udp_ends_when_its_stream_does() {
    let udp_target = ip_target(udp_echo().await);
    let server = AnyTlsServer { die_after_replies: Some(2), ..AnyTlsServer::new("p") };
    let out = anytls_node(anytls_serve(&server).await.port(), "p");
    let socket = out.connect_udp().await.unwrap();
    let mut buf = [0u8; 64];
    for packet in [&b"one"[..], b"two"] {
        socket.send_to(packet, &udp_target).await.unwrap();
        let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("no reply").unwrap();
        assert_eq!((&buf[..n], &from), (packet, &udp_target));
    }
    // The server cuts the connection while a receive is waiting: it fails,
    // so the dispatcher opens a new socket, and so does sending from then on.
    let ended = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("recv_from kept waiting");
    assert!(ended.is_err());
    assert!(socket.send_to(b"three", &udp_target).await.is_err());
    assert!(tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("recv_from kept waiting").is_err());

    // A new socket from the same node works again.
    let socket = out.connect_udp().await.unwrap();
    socket.send_to(b"again", &udp_target).await.unwrap();
    let (n, _) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("no reply").unwrap();
    assert_eq!(&buf[..n], b"again");
}

#[tokio::test]
async fn anytls_udp_to_both_address_families_through_one_socket() {
    // Not every machine has an IPv6 loopback.
    let Ok(echo6) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let udp6 = ip_target(echo6.local_addr().unwrap());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = echo6.recv_from(&mut buf).await {
            let _ = echo6.send_to(&buf[..n], from).await;
        }
    });
    let udp4 = ip_target(udp_echo().await);
    for order in [[udp4.clone(), udp6.clone()], [udp6, udp4]] {
        let server = AnyTlsServer::new("p");
        let out = anytls_node(anytls_serve(&server).await.port(), "p");
        check_udp(&out, &order).await;
        let seen = server.seen.lock().unwrap();
        // The shared stream stays with the family of its first packet; the
        // other family goes on a stream of its own, so the server never has
        // to send from a socket of the wrong kind.
        assert_eq!(seen.uot_requests, [(false, order[0].clone()), (true, order[1].clone())]);
        assert_eq!(seen.wrong_family_on_the_shared_stream, 0);
    }
}

#[tokio::test]
async fn anytls_udp_outlives_a_shared_stream_it_never_used() {
    let udp_target = udp_echo().await;
    // The server closes a UoT stream that stays without a request.
    let server = AnyTlsServer { uot_patience: Some(Duration::from_millis(100)), ..AnyTlsServer::new("p") };
    let out = anytls_node(anytls_serve(&server).await.port(), "p");
    let socket = out.connect_udp().await.unwrap();
    let by_name = domain_target(udp_target);
    let mut buf = [0u8; 64];
    for round in 0..3 {
        // Only a name is used, which has its own stream.
        socket.send_to(b"ping", &by_name).await.unwrap();
        let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf))
            .await
            .expect("no reply")
            .unwrap_or_else(|e| panic!("round {round}: the socket ended with the unused stream: {e}"));
        assert_eq!((&buf[..n], &from), (&b"ping"[..], &by_name));
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    // An address needs the stream that is gone: say so, and the dispatcher
    // opens a new socket.
    assert!(socket.send_to(b"ping", &ip_target(udp_target)).await.is_err());
}

#[tokio::test]
async fn anytls_udp_keeps_datagram_boundaries() {
    let udp_target = ip_target(udp_echo().await);
    let server = AnyTlsServer::new("p");
    let out = anytls_node(anytls_serve(&server).await.port(), "p");
    let socket = out.connect_udp().await.unwrap();
    // Sent back to back, so several arrive in one read. 9216 bytes is the
    // most macOS lets a UDP socket send, which is what the echo is behind.
    let sizes = [0usize, 1, 2, 1200, 1472, 9000, 3, 9216, 17];
    for len in sizes {
        socket.send_to(&pattern(len), &udp_target).await.unwrap();
    }
    let mut buf = vec![0u8; 65_536];
    let mut got = Vec::new();
    for _ in sizes {
        let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("a packet is missing").unwrap();
        assert_eq!(from, udp_target);
        assert!(buf[..n] == pattern(n)[..]);
        got.push(n);
    }
    // Loopback keeps the order.
    assert_eq!(got, sizes);
    let too_large = socket.send_to(&vec![0u8; 65_536], &udp_target).await.unwrap_err();
    assert_eq!(too_large.kind(), io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn anytls_adopts_the_padding_scheme_the_server_sends() {
    const SCHEME: &str = "stop=3\n0=11-11\n1=64-64\n2=200-300,c,200-300";
    let echo = ip_target(tcp_echo().await);
    let server = AnyTlsServer { scheme: Some(SCHEME), ..AnyTlsServer::new("p") };
    let out = anytls_node(anytls_serve(&server).await.port(), "p");
    // The first session starts with the built-in scheme and is sent the
    // server's in the middle; it goes on, and is reused. A second session,
    // needed while the first is busy, starts with the server's scheme.
    check_tcp(&out, &echo).await;
    let busy = out.connect_tcp(&echo).await.unwrap();
    check_tcp(&out, &echo).await;
    drop(busy);
    check_udp(&out, &[ip_target(udp_echo().await)]).await;
    let seen = server.seen.lock().unwrap();
    let digest = crate::crypto::hex(&crate::crypto::md5(&[SCHEME.as_bytes()]));
    // (A session goes back to the pool a moment after its stream is dropped,
    // so the UDP socket may or may not have found one idle.)
    assert!(seen.settings.len() >= 2, "{:?}", seen.settings);
    assert!(seen.settings[0].ends_with("padding-md5=75cff2ad89aadf5e257059ee571ebe11"));
    assert!(seen.settings[1..].iter().all(|s| s.ends_with(&format!("padding-md5={digest}"))), "{:?}", seen.settings);
    assert_eq!(seen.auth_padding[0], 30);
    assert!(seen.auth_padding[1..].iter().all(|n| *n == 11), "{:?}", seen.auth_padding);
}

/// Forwards one connection to `server` and notes the plaintext length of
/// every TLS 1.3 application-data record the client sends, which is what
/// someone watching the connection can see of the padding.
async fn tls_record_meter(server: SocketAddr) -> (SocketAddr, Arc<std::sync::Mutex<Vec<usize>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let lengths = Arc::new(std::sync::Mutex::new(Vec::new()));
    let noted = lengths.clone();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let upstream = TcpStream::connect(server).await.unwrap();
        let (mut client_reader, client_writer) = client.into_split();
        let (upstream_reader, mut upstream_writer) = upstream.into_split();
        tokio::spawn(pump(upstream_reader, client_writer));
        let mut header = [0u8; 5];
        while client_reader.read_exact(&mut header).await.is_ok() {
            let mut body = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            if client_reader.read_exact(&mut body).await.is_err() {
                break;
            }
            if header[0] == 23 {
                // Less the content type byte and the AEAD tag.
                noted.lock().unwrap().push(body.len() - 17);
            }
            upstream_writer.write_all(&header).await.unwrap();
            upstream_writer.write_all(&body).await.unwrap();
        }
    });
    (addr, lengths)
}

#[tokio::test]
async fn anytls_padding_shapes_the_tls_records_on_the_wire() {
    let echo = ip_target(tcp_echo().await);
    // Version 1, so that no heart request comes in: the answer to one is a
    // write like any other and would take a place in the scheme.
    let server = AnyTlsServer { v1: true, ..AnyTlsServer::new("p") };
    let (meter, lengths) = tls_record_meter(anytls_serve(&server).await).await;
    let out = anytls_node(meter.port(), "p");

    let mut stream = out.connect_tcp(&echo).await.unwrap();
    // The application's writes are numbers 2 to 9 of the session.
    let writes = [2000usize, 10, 10, 10, 10, 10, 10, 10];
    for len in writes {
        stream.write_all(&pattern(len)).await.unwrap();
        let mut back = vec![0u8; len];
        tokio::time::timeout(STEP, stream.read_exact(&mut back)).await.expect("no echo").unwrap();
        assert!(back == pattern(len));
    }
    let lengths = lengths.lock().unwrap().clone();
    let mut records = lengths.iter().copied();
    let mut next = || records.next().expect("fewer records than the scheme calls for");

    // The handshake's Finished message, then the session.
    assert!(next() < 100);
    // 0=30-30: the password hash, a length and 30 bytes of padding.
    assert_eq!(next(), 32 + 2 + 30);
    // 1=100-400: settings, SYN and the destination, 95 bytes, filled up to
    // the size drawn. A waste frame needs 7 bytes of header and one of data,
    // so a size of 100 to 102 has no room for one and the 95 bytes go alone.
    let first = next();
    assert!(first == 95 || (103..400).contains(&first), "{lengths:?}");
    // 2=400-500,c,500-1000,c,...: 2007 bytes of frame over three to five
    // records, the last one filled up to its size.
    let mut carried = next();
    assert!((400..500).contains(&carried), "{lengths:?}");
    let mut pieces = 1;
    while carried < 2007 {
        let record = next();
        assert!((493..1000).contains(&record), "{lengths:?}");
        carried += record;
        pieces += 1;
    }
    assert!((3..=5).contains(&pieces), "{lengths:?}");
    // 3=9-9,500-1000: nine bytes, then the rest of the 17-byte frame in a
    // record of 500 to 1000.
    assert_eq!(next(), 9, "{lengths:?}");
    assert!((500..1000).contains(&next()), "{lengths:?}");
    // 4 to 7: one record of 500 to 1000 each.
    for _ in 4..8 {
        assert!((500..1000).contains(&next()), "{lengths:?}");
    }
    // stop=8: from write 8 on, a 10-byte write is a 17-byte record.
    assert_eq!(next(), 17, "{lengths:?}");
    assert_eq!(next(), 17, "{lengths:?}");
    assert_eq!(records.next(), None, "{lengths:?}");
}

/// The per-address test pins the dialer for one connection attempt. The pin
/// must reach the dial made for AnyTLS (TCP and UDP) and for the SOCKS5
/// control connection, and leave no trace.
#[tokio::test]
async fn address_pinning_reaches_anytls_and_socks5_udp() {
    use ferry_common::{with_pinned_ip, Resolver};
    use std::net::IpAddr;

    struct Fixed(Vec<IpAddr>);
    #[async_trait::async_trait]
    impl Resolver for Fixed {
        async fn resolve(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }
    let (ip4, ip6): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "::1".parse().unwrap());
    let (echo, udp_target) = (ip_target(tcp_echo().await), ip_target(udp_echo().await));

    // Both servers listen on the IPv4 loopback only; the name has both families.
    let anytls = anytls_serve(&AnyTlsServer::new("p")).await.port();
    let socks = SocksUdpServer::new(false, true);
    let socks = serve(PLAIN, move |s| socks.clone().handle(s)).await.port();
    for (kind, port, extra) in [
        ("anytls", anytls, json!({ "password": "p", "skip-cert-verify": true, "sni": "proxy.test" })),
        ("socks5", socks, json!({})),
    ] {
        let dialer = Dialer::new(Arc::new(Fixed(vec![ip6, ip4])));
        let mut config = json!({ "name": "n", "type": kind, "server": "multi.test", "port": port, "udp": true });
        config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let out = crate::build(&serde_json::from_value(config).unwrap(), dialer.clone()).unwrap();

        let refused = tokio::time::timeout(Duration::from_secs(2), with_pinned_ip(ip6, out.connect_tcp(&echo))).await;
        assert!(matches!(refused, Ok(Err(_))), "{kind}: TCP pinned to an address with no listener must fail");
        let refused = tokio::time::timeout(Duration::from_secs(2), with_pinned_ip(ip6, out.connect_udp())).await;
        assert!(matches!(refused, Ok(Err(_))), "{kind}: UDP pinned to an address with no listener must fail");
        assert!(dialer.preference("multi.test").is_none(), "{kind}: a pinned attempt leaves no trace");

        if kind == "anytls" {
            with_pinned_ip(ip4, check_tcp(&out, &echo)).await;
        }
        with_pinned_ip(ip4, check_udp(&out, std::slice::from_ref(&udp_target))).await;
        assert!(dialer.preference("multi.test").is_none(), "{kind}: a pinned attempt leaves no trace");

        // Unpinned, the first connection races both addresses and keeps the winner.
        check_udp(&out, std::slice::from_ref(&udp_target)).await;
        assert_eq!(dialer.preference("multi.test").unwrap()[0], ip4, "{kind}");
    }
}

// ---- Built-ins and dispatch ----

#[tokio::test]
async fn direct_and_reject() {
    let (echo, udp_target) = (tcp_echo().await, udp_echo().await);
    let direct: Arc<dyn Outbound> = Arc::new(crate::Direct::new(Dialer::system()));
    assert_eq!((direct.name(), direct.kind()), ("DIRECT", "Direct"));
    check_tcp(&direct, &ip_target(echo)).await;
    check_tcp(&direct, &domain_target(echo)).await;

    // A reply to a packet sent to a domain is reported under that domain.
    let socket = direct.connect_udp().await.unwrap();
    let by_name = domain_target(udp_target);
    socket.send_to(b"ping", &by_name).await.unwrap();
    let mut buf = [0u8; 16];
    let (n, from) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!((&buf[..n], &from), (&b"ping"[..], &by_name));
    socket.send_to(b"pong", &ip_target(udp_target)).await.unwrap();
    let (n, _) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"pong");

    let reject = crate::Reject::new();
    assert_eq!((reject.name(), reject.kind()), ("REJECT", "Reject"));
    let refused = reject.connect_tcp(&ip_target(echo)).await;
    assert_eq!(refused.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
    assert!(reject.connect_udp().await.is_err());
}

#[test]
fn build_dispatch_and_errors() {
    let kind_of = |config: Value| {
        crate::build(&serde_json::from_value(config).unwrap(), Dialer::system()).err().map(|e| e.kind())
    };
    let base = |kind: &str| json!({ "name": "n", "type": kind, "server": "example.com", "port": 443 });
    let with = |kind: &str, extra: Value| {
        let mut config = base(kind);
        config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        config
    };
    assert_eq!(kind_of(with("trojan", json!({ "password": "p" }))), None);
    assert_eq!(kind_of(with("vless", json!({ "uuid": UUID, "tls": true }))), None);
    assert_eq!(kind_of(base("direct")), None);
    assert_eq!(kind_of(base("http")), None);
    assert_eq!(kind_of(base("socks5")), None);
    assert_eq!(kind_of(with("anytls", json!({ "password": "p" }))), None);
    assert_eq!(kind_of(with("AnyTLS", json!({ "password": "p", "alpn": "h2", "skip-cert-verify": "true" }))), None);

    let unsupported = Some(io::ErrorKind::Unsupported);
    assert_eq!(kind_of(base("hysteria2")), unsupported);
    assert_eq!(kind_of(base("tuic")), unsupported);
    assert_eq!(kind_of(with("vless", json!({ "uuid": UUID, "flow": "xtls-rprx-vision" }))), unsupported);
    assert_eq!(
        kind_of(with("vless", json!({ "uuid": UUID, "reality-opts": { "public-key": "k" } }))),
        unsupported
    );
    assert_eq!(kind_of(with("trojan", json!({ "password": "p", "network": "grpc" }))), unsupported);
    assert_eq!(kind_of(with("vmess", json!({ "uuid": UUID, "network": "h2" }))), unsupported);

    let invalid = Some(io::ErrorKind::InvalidInput);
    assert_eq!(kind_of(base("trojan")), invalid);
    assert_eq!(kind_of(base("vless")), invalid);
    assert_eq!(kind_of(base("anytls")), invalid);
    assert_eq!(kind_of(json!({ "name": "n", "type": "anytls", "password": "p", "port": 1 })), invalid);
    assert_eq!(kind_of(with("anytls", json!({ "password": "p", "sni": "not a name" }))), invalid);
    assert_eq!(kind_of(json!({ "name": "n", "type": "trojan", "password": "p", "port": 1 })), invalid);
    assert_eq!(kind_of(json!({ "name": "n", "type": "trojan", "password": "p", "server": "s" })), invalid);

    // The message names the node and the field.
    let error = crate::build(&serde_json::from_value(base("trojan")).unwrap(), Dialer::system()).err().unwrap();
    assert!(error.to_string().contains("\"n\"") && error.to_string().contains("password"), "{error}");

    // UDP is offered only when the node asks for it.
    let udp = |on: bool| {
        crate::build(
            &serde_json::from_value(with("trojan", json!({ "password": "p", "udp": on }))).unwrap(),
            Dialer::system(),
        )
        .unwrap()
        .supports_udp()
    };
    assert!(udp(true) && !udp(false));
}

// ---- Regressions ----

/// Answers the first request byte with `total` bytes spread over about 0.4 s,
/// then closes. It does not wait for the client to finish sending.
pub(crate) async fn tcp_slow_responder(total: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 4096];
                if !matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {
                    return;
                }
                let piece = vec![0x42u8; total / 20];
                for _ in 0..20 {
                    if stream.write_all(&piece).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

/// What `printf request | nc host port` does: send, close the sending side,
/// read the answer to the end. Returns how many bytes of answer arrived.
pub(crate) async fn request_then_fin(out: &Arc<dyn Outbound>, target: &Target) -> usize {
    let work = async {
        let mut stream = out.connect_tcp(target).await.unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        answer.len()
    };
    tokio::time::timeout(STEP, work).await.expect("request-then-FIN timed out")
}

#[tokio::test]
async fn closing_the_sending_side_does_not_cut_off_the_answer() {
    const ANSWER: usize = 200_000;
    let target = ip_target(tcp_slow_responder(ANSWER).await);
    for layers in [PLAIN, TLS, WS, WS_TLS] {
        let server = serve(layers, vless_handler).await;
        let out = node(with_layers(
            json!({
                "name": "vl", "type": "vless", "server": "127.0.0.1", "port": server.port(),
                "uuid": UUID, "servername": "proxy.test",
            }),
            layers,
            true,
        ));
        assert_eq!(request_then_fin(&out, &target).await, ANSWER, "vless, tls {} ws {:?}", layers.tls, layers.ws);
    }
    let server = serve(WS_TLS, |s| trojan_handler(s, "trojan-pass")).await;
    let out = node(with_layers(
        json!({
            "name": "tj", "type": "trojan", "server": "127.0.0.1", "port": server.port(),
            "password": "trojan-pass", "sni": "proxy.test",
        }),
        WS_TLS,
        false,
    ));
    assert_eq!(request_then_fin(&out, &target).await, ANSWER, "trojan over ws");
    let server = serve(WS, |s| crate::vmess::tests::serve(s, UUID)).await;
    let out = node(with_layers(
        json!({
            "name": "vm", "type": "vmess", "server": "127.0.0.1", "port": server.port(),
            "uuid": UUID, "alterId": 0,
        }),
        WS,
        true,
    ));
    assert_eq!(request_then_fin(&out, &target).await, ANSWER, "vmess over ws");
}

/// Serves one Trojan UDP packet on `stream`, then closes it.
async fn trojan_one_packet(mut stream: BoxStream) -> io::Result<()> {
    let mut head = [0u8; 59];
    stream.read_exact(&mut head).await?;
    assert_eq!(head[58], 3);
    Target::read_socks(&mut stream).await?;
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    let to = Target::read_socks(&mut stream).await?;
    let len = stream.read_u16().await? as usize;
    stream.read_exact(&mut crlf).await?;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    let mut frame = BytesMut::new();
    to.write_socks(&mut frame);
    frame.extend_from_slice(&(len as u16).to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    stream.shutdown().await
}

fn trojan_udp_node(port: u16) -> Arc<dyn Outbound> {
    node(json!({
        "name": "tj", "type": "trojan", "server": "127.0.0.1", "port": port,
        "password": "p", "sni": "proxy.test", "skip-cert-verify": true, "udp": true,
    }))
}

#[tokio::test]
async fn trojan_udp_opens_a_new_stream_when_the_old_one_ends() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let server = serve(TLS, move |stream| {
        count.fetch_add(1, Ordering::SeqCst);
        trojan_one_packet(stream)
    })
    .await;
    let socket = trojan_udp_node(server.port()).connect_udp().await.unwrap();
    let to = Target::from_host_port("192.0.2.1", 53);
    let mut buf = [0u8; 64];
    for round in 1..=3usize {
        let packet = format!("packet {round}");
        socket.send_to(packet.as_bytes(), &to).await.unwrap();
        let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("no reply").unwrap();
        assert_eq!((&buf[..n], &from), (packet.as_bytes(), &to), "round {round}");
        assert_eq!(accepted.load(Ordering::SeqCst), round);
        // Let the client see that the server closed the stream.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn trojan_udp_reports_a_server_that_went_away() {
    // Serves a single connection, then stops listening.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tls_acceptor();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        drop(listener);
        let tls = acceptor.accept(tcp).await.unwrap();
        let _ = trojan_one_packet(Box::new(tls)).await;
    });
    let socket = trojan_udp_node(port).connect_udp().await.unwrap();
    let to = Target::from_host_port("192.0.2.1", 53);
    let mut buf = [0u8; 64];
    socket.send_to(b"one", &to).await.unwrap();
    let (n, _) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("no reply").unwrap();
    assert_eq!(&buf[..n], b"one");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The packet that finds the stream gone starts a new one; when that
    // cannot be opened, the packet after it is told.
    socket.send_to(b"two", &to).await.unwrap();
    let work = async {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Err(e) = socket.send_to(b"three", &to).await {
                return e;
            }
        }
    };
    let error = tokio::time::timeout(STEP, work).await.expect("the dead tunnel was never reported");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
}

#[tokio::test]
async fn a_domain_longer_than_255_bytes_is_refused_not_truncated() {
    let long = Target::domain(format!("{}.example.com", "a".repeat(250)), 443);
    let base = |kind: &str| json!({ "name": "n", "type": kind, "server": "127.0.0.1", "port": 9, "udp": true });
    let with = |kind: &str, extra: Value| {
        let mut config = base(kind);
        config.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        config
    };
    for config in [
        with("ss", json!({ "cipher": "aes-128-gcm", "password": "p" })),
        with("ss", json!({ "cipher": "2022-blake3-aes-128-gcm", "password": "MDEyMzQ1Njc4OWFiY2RlZg==" })),
        with("trojan", json!({ "password": "p" })),
        with("vless", json!({ "uuid": UUID })),
        with("vmess", json!({ "uuid": UUID })),
        base("socks5"),
        with("anytls", json!({ "password": "p" })),
    ] {
        let out = node(config);
        // Refused before anything is dialled (nothing listens on port 9).
        let error = out.connect_tcp(&long).await.err().expect("connected to a truncated name");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{}: {error}", out.kind());
    }
    let ss = node(with("ss", json!({ "cipher": "aes-128-gcm", "password": "p" })));
    let error = ss.connect_udp().await.unwrap().send_to(b"x", &long).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

// ---- P5 item 09: who a UDP reply comes from ----

/// Sends to two names that resolve to the same address and to that address
/// itself, all on one port, through one socket, and checks that each reply
/// is reported as coming from exactly the destination it answers (the
/// payload tells which), whatever address the server reports.
pub(crate) async fn check_udp_reply_sources(out: &Arc<dyn Outbound>, echo: SocketAddr) {
    let targets = [
        Target::domain("a.test", echo.port()),
        Target::domain("b.test", echo.port()),
        ip_target(echo),
    ];
    let work = async {
        let socket = out.connect_udp().await.unwrap();
        let mut buf = vec![0u8; 65536];
        for round in 0..3u8 {
            for (i, target) in targets.iter().enumerate() {
                socket.send_to(&[i as u8, round], target).await.unwrap();
            }
            for _ in 0..targets.len() {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(n, 2);
                assert_eq!(buf[1], round);
                let sent_to = &targets[buf[0] as usize];
                assert_eq!(&from, sent_to, "{}: the reply to {sent_to} came from {from}", out.kind());
            }
        }
    };
    tokio::time::timeout(STEP, work).await.expect("UDP reply check timed out");
}

/// A resolver for the DIRECT case: `.test` names are 127.0.0.1.
struct TestNames;

#[async_trait::async_trait]
impl ferry_common::Resolver for TestNames {
    async fn resolve(&self, host: &str) -> io::Result<Vec<std::net::IpAddr>> {
        match host.ends_with(".test") {
            true => Ok(vec![[127, 0, 0, 1].into()]),
            false => Err(io::ErrorKind::NotFound.into()),
        }
    }
}

#[tokio::test]
async fn udp_replies_come_from_the_destination_they_answer_on_every_protocol() {
    let echo = udp_echo().await;
    let mut nodes: Vec<Arc<dyn Outbound>> = Vec::new();
    nodes.push(Arc::new(crate::Direct::new(Dialer::new(Arc::new(TestNames)))));
    let ss = reference_ss::start("aes-128-gcm", "pw").await;
    nodes.push(node(json!({
        "name": "ss", "type": "ss", "server": "127.0.0.1", "port": ss.port(), "cipher": "aes-128-gcm",
        "password": "pw", "udp": true,
    })));
    let trojan = serve(TLS, |s| trojan_handler(s, "trojan-pass")).await;
    nodes.push(node(with_layers(
        json!({
            "name": "tj", "type": "trojan", "server": "127.0.0.1", "port": trojan.port(),
            "password": "trojan-pass", "sni": "proxy.test", "udp": true,
        }),
        TLS,
        false,
    )));
    let socks = SocksUdpServer::new(false, false);
    let socks_server = serve(PLAIN, move |s| socks.clone().handle(s)).await;
    nodes.push(socks5_udp_node(socks_server.port(), None));
    let vless = serve(PLAIN, vless_handler).await;
    nodes.push(node(json!({
        "name": "vl", "type": "vless", "server": "127.0.0.1", "port": vless.port(), "uuid": UUID, "udp": true,
    })));
    let vmess = serve(PLAIN, |s| crate::vmess::tests::serve(s, UUID)).await;
    nodes.push(node(json!({
        "name": "vm", "type": "vmess", "server": "127.0.0.1", "port": vmess.port(), "uuid": UUID, "alterId": 0,
        "cipher": "auto", "udp": true,
    })));
    let anytls = AnyTlsServer::new("p");
    nodes.push(anytls_node(anytls_serve(&anytls).await.port(), "p"));
    for out in &nodes {
        check_udp_reply_sources(out, echo).await;
    }
}
