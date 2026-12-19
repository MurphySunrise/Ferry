//! End-to-end tests over loopback: each one starts a target (echo) server and a
//! proxy server, builds a node with [`crate::build`] from Clash-style config,
//! and pushes TCP and UDP traffic through it.
//!
//! The Shadowsocks server is shadowsocks-rust's own library and the WebSocket
//! and TLS servers are tungstenite and rustls, so those paths are checked
//! against independent implementations. The Trojan, VLESS and VMess servers
//! are written here from the same reading of the specs as the clients, so
//! those tests show self-consistency only.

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
const STEP: Duration = Duration::from_secs(10);

// ---- Targets ----

/// Echoes every byte back.
async fn tcp_echo() -> SocketAddr {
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
async fn tcp_banner() -> SocketAddr {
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

async fn udp_echo() -> SocketAddr {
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

fn node(config: Value) -> Arc<dyn Outbound> {
    crate::build(&serde_json::from_value(config).unwrap(), Dialer::system()).unwrap()
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

/// A small exchange, then 1 MiB pushed through while reading it back, then a
/// clean shutdown.
async fn check_tcp(out: &Arc<dyn Outbound>, target: &Target) {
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
async fn check_banner(out: &Arc<dyn Outbound>, target: &Target) {
    let work = async {
        let mut stream = out.connect_tcp(target).await.unwrap();
        let mut banner = vec![0u8; BANNER.len()];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(banner, BANNER);
    };
    tokio::time::timeout(STEP, work).await.expect("banner check timed out");
}

async fn check_udp(out: &Arc<dyn Outbound>, targets: &[Target]) {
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

fn ip_target(addr: SocketAddr) -> Target {
    addr.into()
}

/// The same address written as a domain, to exercise domain encoding.
fn domain_target(addr: SocketAddr) -> Target {
    Target::domain("localhost", addr.port())
}

// ---- Server-side scaffolding ----

/// The IPv4 address of `host:port`. The targets listen on 127.0.0.1 only, and
/// "localhost" may resolve to ::1 first.
async fn v4(host_port: &str) -> SocketAddr {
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
async fn tcp_slow_responder(total: usize) -> SocketAddr {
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
async fn request_then_fin(out: &Arc<dyn Outbound>, target: &Target) -> usize {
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
