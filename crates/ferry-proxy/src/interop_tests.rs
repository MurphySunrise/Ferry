//! Every outbound protocol, TCP and UDP, against servers that share no code
//! with this crate: sing-box for all of them, and shadowsocks-rust's
//! `ssserver` binary for Shadowsocks. Each server is a child process of the
//! test with a configuration of its own in a fresh temporary directory, on
//! loopback ports 18000–18079 (see `sing_box_tests`), and is stopped again.
//!
//! ```text
//! FERRY_SING_BOX=~/bin/sing-box FERRY_SSSERVER=/path/to/ssserver \
//!     cargo test -p ferry-proxy interop -- --ignored
//! ```
//!
//! Every exchange checks content: TCP echoes 1 MiB both ways at once and
//! reads a banner the server side speaks first; UDP sends to two addresses
//! and a name through one socket and datagrams of 1 to 9000 bytes, each
//! compared with what came back and where from.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use ferry_common::{Outbound, Target};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::loopback_tests::{check_banner, check_tcp, check_udp, domain_target, ip_target, node, pattern};
use crate::loopback_tests::{tcp_banner, tcp_echo, udp_echo, STEP};
use crate::sing_box_tests::{named, reserved_port, SingBox};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const PASSWORD: &str = "correct horse battery staple";
/// Base64 of 16 and of 32 bytes, for the 2022 ciphers.
const KEY16: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const KEY32: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// Where the traffic goes once it leaves the server under test.
struct Targets {
    echo: SocketAddr,
    banner: SocketAddr,
    udp: SocketAddr,
    udp_other: SocketAddr,
}

async fn targets() -> Targets {
    Targets { echo: tcp_echo().await, banner: tcp_banner().await, udp: udp_echo().await, udp_other: udp_echo().await }
}

/// TCP: 1 MiB echoed both ways at once to an address and to a name the
/// server resolves (`name`), and a banner read without writing first.
async fn tcp_both_ways(out: &Arc<dyn Outbound>, t: &Targets, name: &Target) {
    check_tcp(out, &ip_target(t.echo)).await;
    check_tcp(out, name).await;
    check_banner(out, &ip_target(t.banner)).await;
}

/// UDP: two addresses through one socket, a name through another, and
/// datagrams from 1 to 9000 bytes one after another, each echoed intact
/// from the address it was sent to.
async fn udp_both_ways(out: &Arc<dyn Outbound>, t: &Targets, name: &Target) {
    assert!(out.supports_udp());
    check_udp(out, &[ip_target(t.udp), ip_target(t.udp_other)]).await;
    check_udp(out, std::slice::from_ref(name)).await;
    let socket = out.connect_udp().await.unwrap();
    let mut buf = vec![0u8; 65_536];
    for len in [1usize, 2, 1200, 1472, 9000] {
        let packet = pattern(len);
        socket.send_to(&packet, &ip_target(t.udp)).await.unwrap();
        let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf)).await.expect("no reply").unwrap();
        assert!(buf[..n] == packet[..], "{len}-byte datagram came back different ({n} bytes)");
        assert_eq!(from, ip_target(t.udp));
    }
}

/// Names and addresses through one socket, in turns, each name used more
/// than once. sing-box drops a packet to a name unless it is the first
/// packet of its association, so this works only with names kept apart
/// (`udp::NamesApart`). `names` writes a destination as a name the server
/// resolves; `exact`: replies must come from exactly what was sent to
/// (sing-box answers in the name, ssserver in the address).
pub(crate) async fn udp_names_and_addresses_mixed(
    out: &Arc<dyn Outbound>,
    udp: SocketAddr,
    udp_other: SocketAddr,
    names: [fn(SocketAddr) -> Target; 2],
    exact: bool,
) {
    let socket = out.connect_udp().await.unwrap();
    let order = [
        ip_target(udp),
        names[0](udp_other),
        names[1](udp),
        ip_target(udp_other),
        names[0](udp),
        names[1](udp_other),
    ];
    let mut buf = vec![0u8; 65_536];
    for round in 0..2 {
        for (i, target) in order.iter().enumerate() {
            let packet = pattern(100 + round * 10 + i);
            socket.send_to(&packet, target).await.unwrap();
            let (n, from) = tokio::time::timeout(STEP, socket.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("no reply from {target} (round {round})"))
                .unwrap();
            assert!(buf[..n] == packet[..], "to {target}");
            assert_eq!(from.port, target.port, "to {target}");
            if exact {
                assert_eq!(&from, target);
            }
        }
    }
}

/// A second name the test sing-box resolves to 127.0.0.1.
fn other_name(addr: SocketAddr) -> Target {
    Target::domain(crate::sing_box_tests::OTHER_NAME, addr.port())
}

/// A node with a wrong credential gets nothing back (sing-box closes the
/// connection, or keeps reading without answering, as it does for probes).
async fn no_answer(out: &Arc<dyn Outbound>, t: &Targets) {
    let attempt = async {
        let mut stream = out.connect_tcp(&ip_target(t.echo)).await?;
        stream.write_all(b"hello").await?;
        stream.flush().await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.map(|_| buf)
    };
    match tokio::time::timeout(Duration::from_secs(2), attempt).await {
        Ok(Ok(echoed)) => panic!("{} answered with a wrong credential: {echoed:?}", out.name()),
        Ok(Err(_)) | Err(_) => {}
    }
}

/// The server side of TLS and WebSocket, as sing-box writes them.
#[derive(Clone, Copy, Debug)]
struct Layers {
    tls: bool,
    ws: bool,
}

const PLAIN: Layers = Layers { tls: false, ws: false };
const TLS: Layers = Layers { tls: true, ws: false };
const WS: Layers = Layers { tls: false, ws: true };
const WS_TLS: Layers = Layers { tls: true, ws: true };

/// Writes a self-signed certificate for `proxy.test` into `dir` and returns
/// sing-box's `tls` block for it.
fn tls_block(dir: &PathBuf) -> Value {
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".to_owned()]).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    json!({ "enabled": true, "server_name": "proxy.test", "certificate_path": cert_path, "key_path": key_path })
}

fn inbound(mut base: Value, layers: Layers, tls: &Value) -> Value {
    let map = base.as_object_mut().unwrap();
    if layers.tls {
        map.insert("tls".into(), tls.clone());
    }
    if layers.ws {
        map.insert("transport".into(), json!({ "type": "ws", "path": "/tunnel" }));
    }
    base
}

/// The same layers on a Clash-style node. `tls_key`: the protocol has a
/// `tls` switch (Trojan always uses TLS).
fn client(mut config: Value, layers: Layers, tls_key: bool) -> Value {
    let map = config.as_object_mut().unwrap();
    if layers.tls {
        if tls_key {
            map.insert("tls".into(), json!(true));
        }
        map.insert("skip-cert-verify".into(), json!(true));
    }
    if layers.ws {
        map.insert("network".into(), json!("ws"));
        map.insert("ws-opts".into(), json!({ "path": "/tunnel", "headers": { "Host": "cdn.test" } }));
    }
    config
}

// ---- Shadowsocks ----

const SS_METHODS: [(&str, &str); 6] = [
    ("aes-128-gcm", PASSWORD),
    ("aes-256-gcm", PASSWORD),
    ("chacha20-ietf-poly1305", PASSWORD),
    ("2022-blake3-aes-128-gcm", KEY16),
    ("2022-blake3-aes-256-gcm", KEY32),
    ("2022-blake3-chacha20-poly1305", KEY32),
];

fn ss_node(port: u16, method: &str, password: &str) -> Arc<dyn Outbound> {
    node(json!({
        "name": format!("ss-{method}"), "type": "ss", "server": "127.0.0.1", "port": port,
        "cipher": method, "password": password, "udp": true,
    }))
}

/// TCP for every cipher; UDP for the classic ones. Ferry does not implement
/// the 2022 edition's UDP packet format, and says so rather than sending
/// something the server cannot read.
/// `names_differ`: the server resolves `other_name` too (sing-box).
async fn shadowsocks_case(
    port: u16,
    method: &str,
    password: &str,
    t: &Targets,
    name: fn(SocketAddr) -> Target,
    names_differ: bool,
) {
    let out = ss_node(port, method, password);
    tcp_both_ways(&out, t, &name(t.echo)).await;
    if method.starts_with("2022-") {
        assert!(!out.supports_udp(), "{method}");
        assert_eq!(out.connect_udp().await.err().map(|e| e.kind()), Some(io::ErrorKind::Unsupported));
    } else {
        udp_both_ways(&out, t, &name(t.udp)).await;
        if names_differ {
            udp_names_and_addresses_mixed(&out, t.udp, t.udp_other, [name, other_name], true).await;
        } else {
            udp_names_and_addresses_mixed(&out, t.udp, t.udp_other, [name, name], false).await;
        }
    }
    // A 2022 key must stay a valid key of the right length: change one byte.
    let wrong = if method.starts_with("2022-") { password.replacen('M', "N", 1) } else { "wrong".to_owned() };
    no_answer(&ss_node(port, method, &wrong), t).await;
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn interop_sing_box_shadowsocks() {
    let t = targets().await;
    let (sing_box, ports) = SingBox::start(|_, ports: [u16; 6]| {
        SS_METHODS
            .iter()
            .zip(ports)
            .enumerate()
            .map(|(i, ((method, password), port))| {
                json!({
                    "type": "shadowsocks", "tag": format!("ss-in-{i}"), "listen": "127.0.0.1", "listen_port": port,
                    "method": method, "password": password,
                })
            })
            .collect()
    })
    .await;
    for ((method, password), port) in SS_METHODS.iter().zip(ports) {
        shadowsocks_case(port, method, password, &t, named, true).await;
    }
    assert!(sing_box.logged("inbound packet connection to").await, "{}", sing_box.log());
}

/// The `ssserver` binary of shadowsocks-rust, `$FERRY_SSSERVER`.
struct SsServer {
    child: Child,
    port: u16,
}

impl SsServer {
    async fn start(method: &str, password: &str) -> Self {
        let binary = std::env::var_os("FERRY_SSSERVER").expect("set FERRY_SSSERVER to an ssserver binary");
        for _ in 0..5 {
            let port = reserved_port().await;
            let mut child = Command::new(&binary)
                .args(["-s", &format!("127.0.0.1:{port}"), "-m", method, "-k", password, "-U"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap_or_else(|e| panic!("cannot start {binary:?}: {e}"));
            let ready = async {
                while TcpStream::connect(("127.0.0.1", port)).await.is_err() {
                    if !matches!(child.try_wait(), Ok(None)) {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                true
            };
            if tokio::time::timeout(STEP, ready).await == Ok(true) {
                return Self { child, port };
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("ssserver did not start");
    }
}

impl Drop for SsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
#[ignore = "needs shadowsocks-rust's ssserver binary"]
async fn interop_ssserver_shadowsocks() {
    let t = targets().await;
    for (method, password) in SS_METHODS {
        let server = SsServer::start(method, password).await;
        // ssserver resolves names with the system resolver.
        shadowsocks_case(server.port, method, password, &t, domain_target, false).await;
    }
}

// ---- Trojan, VLESS, VMess ----

/// Checks that sing-box took the connections as the user `ferry`, TCP and UDP.
async fn served_as_user(sing_box: &SingBox) {
    assert!(sing_box.logged("[ferry] inbound connection to").await, "{}", sing_box.log());
    assert!(sing_box.logged("[ferry] inbound packet connection to").await, "{}", sing_box.log());
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn interop_sing_box_trojan() {
    let t = targets().await;
    const CASES: [Layers; 2] = [TLS, WS_TLS];
    let (sing_box, ports) = SingBox::start(|dir, ports: [u16; 2]| {
        let tls = tls_block(dir);
        CASES
            .iter()
            .zip(ports)
            .map(|(layers, port)| {
                let base = json!({
                    "type": "trojan", "tag": format!("trojan-{port}"), "listen": "127.0.0.1", "listen_port": port,
                    "users": [{ "name": "ferry", "password": PASSWORD }],
                });
                inbound(base, *layers, &tls)
            })
            .collect()
    })
    .await;
    for (layers, port) in CASES.iter().zip(ports) {
        let config = |password: &str| {
            client(
                json!({
                    "name": format!("trojan {layers:?}"), "type": "trojan", "server": "127.0.0.1", "port": port,
                    "password": password, "sni": "proxy.test", "udp": true,
                }),
                *layers,
                false,
            )
        };
        let out = node(config(PASSWORD));
        tcp_both_ways(&out, &t, &named(t.echo)).await;
        udp_both_ways(&out, &t, &named(t.udp)).await;
        udp_names_and_addresses_mixed(&out, t.udp, t.udp_other, [named, other_name], true).await;
        no_answer(&node(config("wrong")), &t).await;
    }
    served_as_user(&sing_box).await;
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn interop_sing_box_vless() {
    let t = targets().await;
    const CASES: [Layers; 4] = [PLAIN, TLS, WS, WS_TLS];
    let (sing_box, ports) = SingBox::start(|dir, ports: [u16; 4]| {
        let tls = tls_block(dir);
        CASES
            .iter()
            .zip(ports)
            .map(|(layers, port)| {
                let base = json!({
                    "type": "vless", "tag": format!("vless-{port}"), "listen": "127.0.0.1", "listen_port": port,
                    "users": [{ "name": "ferry", "uuid": UUID }],
                });
                inbound(base, *layers, &tls)
            })
            .collect()
    })
    .await;
    for (layers, port) in CASES.iter().zip(ports) {
        let config = |uuid: &str| {
            client(
                json!({
                    "name": format!("vless {layers:?}"), "type": "vless", "server": "127.0.0.1", "port": port,
                    "uuid": uuid, "servername": "proxy.test", "udp": true,
                }),
                *layers,
                true,
            )
        };
        let out = node(config(UUID));
        tcp_both_ways(&out, &t, &named(t.echo)).await;
        udp_both_ways(&out, &t, &named(t.udp)).await;
        udp_names_and_addresses_mixed(&out, t.udp, t.udp_other, [named, other_name], true).await;
        no_answer(&node(config("00000000-0000-4000-8000-000000000000")), &t).await;
    }
    served_as_user(&sing_box).await;
}

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn interop_sing_box_vmess() {
    let t = targets().await;
    const CASES: [(&str, Layers); 5] = [
        ("auto", PLAIN),
        ("aes-128-gcm", WS_TLS),
        ("chacha20-poly1305", TLS),
        ("chacha20-poly1305", WS),
        ("none", TLS),
    ];
    let (sing_box, ports) = SingBox::start(|dir, ports: [u16; 5]| {
        let tls = tls_block(dir);
        CASES
            .iter()
            .zip(ports)
            .map(|((_, layers), port)| {
                let base = json!({
                    "type": "vmess", "tag": format!("vmess-{port}"), "listen": "127.0.0.1", "listen_port": port,
                    "users": [{ "name": "ferry", "uuid": UUID, "alterId": 0 }],
                });
                inbound(base, *layers, &tls)
            })
            .collect()
    })
    .await;
    for ((cipher, layers), port) in CASES.iter().zip(ports) {
        let config = |uuid: &str| {
            client(
                json!({
                    "name": format!("vmess {cipher} {layers:?}"), "type": "vmess", "server": "127.0.0.1",
                    "port": port, "uuid": uuid, "alterId": 0, "cipher": cipher, "servername": "proxy.test", "udp": true,
                }),
                *layers,
                true,
            )
        };
        let out = node(config(UUID));
        tcp_both_ways(&out, &t, &named(t.echo)).await;
        udp_both_ways(&out, &t, &named(t.udp)).await;
        udp_names_and_addresses_mixed(&out, t.udp, t.udp_other, [named, other_name], true).await;
        no_answer(&node(config("00000000-0000-4000-8000-000000000000")), &t).await;
    }
    served_as_user(&sing_box).await;
}

// ---- HTTP (TCP only) ----

#[tokio::test]
#[ignore = "needs the sing-box binary"]
async fn interop_sing_box_http() {
    let t = targets().await;
    // Plain and over TLS, each with and without a login.
    const CASES: [(Layers, bool); 4] = [(PLAIN, false), (PLAIN, true), (TLS, false), (TLS, true)];
    let (sing_box, ports) = SingBox::start(|dir, ports: [u16; 4]| {
        let tls = tls_block(dir);
        CASES
            .iter()
            .zip(ports)
            .map(|((layers, login), port)| {
                let mut base = json!({ "type": "http", "tag": format!("http-{port}"), "listen": "127.0.0.1", "listen_port": port });
                if *login {
                    base["users"] = json!([{ "username": "user", "password": "pass" }]);
                }
                inbound(base, *layers, &tls)
            })
            .collect()
    })
    .await;
    for ((layers, login), port) in CASES.iter().zip(ports) {
        let config = |password: Option<&str>| {
            let mut config = json!({
                "name": format!("http {layers:?} login={login}"), "type": "http", "server": "127.0.0.1", "port": port,
                "sni": "proxy.test",
            });
            if let Some(password) = password {
                config["username"] = json!("user");
                config["password"] = json!(password);
            }
            client(config, *layers, true)
        };
        let out = node(config(login.then_some("pass")));
        tcp_both_ways(&out, &t, &named(t.echo)).await;
        assert!(!out.supports_udp());
        if *login {
            // A refused login is an error when connecting, not a hang.
            for password in [None, Some("wrong")] {
                let attempt = async {
                    let mut stream = node(config(password)).connect_tcp(&ip_target(t.echo)).await?;
                    stream.write_all(b"hello").await?;
                    stream.flush().await?;
                    stream.read_exact(&mut [0u8; 5]).await.map(|_| ())
                };
                let refused = tokio::time::timeout(STEP, attempt).await;
                assert!(matches!(refused, Ok(Err(_))), "{layers:?} with {password:?}: {refused:?}");
            }
        }
    }
    assert!(sing_box.logged("inbound connection to echo.ferry.test").await, "{}", sing_box.log());
}

