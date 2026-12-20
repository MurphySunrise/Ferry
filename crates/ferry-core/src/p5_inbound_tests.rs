//! P5 item 12: changing the mixed port (or allow-LAN) is one transaction.
//! The new listener is bound while the old one still serves; the settings,
//! the listener and the system proxy change together or not at all, and
//! the system proxy never points at a port nobody listens on. Real cores
//! in temporary directories, loopback only; the system proxy is the
//! recording seam (`Core::sys`), never the machine's settings.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use serde_json::json;

use super::testing::*;
use super::*;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn take(core: &Core) -> Vec<SysCall> {
    core.system_proxy_calls.lock().drain(..).collect()
}

/// The port and allow-LAN setting in `settings.json` as it is on disk.
fn saved(dir: &TempDir) -> (u16, bool) {
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.0.join("settings.json")).unwrap()).unwrap();
    (doc["mixedPort"].as_u64().unwrap() as u16, doc["allowLan"].as_bool().unwrap_or(false))
}

/// A loopback server that echoes what it gets, standing for a destination.
async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = conn.read(&mut buf).await {
                    if n == 0 || conn.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Opens an HTTP CONNECT tunnel through the mixed port at `port` to the
/// loopback `target`; `None` when nothing answers there or it is not Ferry.
async fn tunnel(port: u16, target: u16) -> Option<TcpStream> {
    let mut conn = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(("127.0.0.1", port))).await.ok()?.ok()?;
    let request = format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n");
    conn.write_all(request.as_bytes()).await.ok()?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut byte)).await.ok()?.ok()?;
        if n == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200").then_some(conn)
}

/// Whether a connection through the mixed port at `port` gets through.
async fn serves(port: u16, target: u16) -> bool {
    let Some(mut conn) = tunnel(port, target).await else { return false };
    round_trip(&mut conn, b"ping").await
}

async fn round_trip(conn: &mut TcpStream, data: &[u8]) -> bool {
    if conn.write_all(data).await.is_err() {
        return false;
    }
    let mut back = vec![0u8; data.len()];
    matches!(tokio::time::timeout(Duration::from_secs(2), conn.read_exact(&mut back)).await, Ok(Ok(_))) && back == data
}

/// Port taken by another program (a listener this test holds): refused,
/// and nothing moves: not the listener, not the saved settings, not the
/// system proxy.
#[tokio::test]
async fn a_port_in_use_is_refused_and_the_old_port_keeps_serving() {
    let dir = TempDir::new("p5-12-busy");
    let core = start(&dir, json!({ "sysProxy": true })).await;
    let target = echo().await;
    let old = core.mixed_port();
    assert!(serves(old, target).await);
    take(&core);

    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = other.local_addr().unwrap().port();
    let err = core.set_inbound(Some(busy), None).await.err().expect("a port in use is refused");
    assert!(err.message().contains(&busy.to_string()), "{}", err.message());
    assert_eq!(core.mixed_port(), old, "the setting in memory");
    assert_eq!(saved(&dir).0, old, "the setting on disk");
    assert_eq!(core.listener_error(), None, "the old listener still runs");
    assert!(serves(old, target).await, "and still serves");
    assert!(core.sysproxy_on());
    assert_eq!(take(&core), [], "the system proxy was not touched");
    drop(other);
    core.shutdown().await;
}

/// The new listener came up and the system proxy could not be moved to
/// it: back to the old port, which serves again, with the system proxy
/// pointing at it.
#[tokio::test]
async fn a_failed_system_proxy_move_goes_back_to_the_old_port() {
    let dir = TempDir::new("p5-12-sys");
    let core = start(&dir, json!({ "sysProxy": true })).await;
    let target = echo().await;
    let old = core.mixed_port();
    take(&core);
    // A tunnel opened before the change.
    let mut before = tunnel(old, target).await.unwrap();

    let new = free_port();
    script_sysproxy(&dir, |s| s.take_over.push_back(Err(anyhow::anyhow!("-setwebproxy 失败"))));
    let err = core.set_inbound(Some(new), None).await.err().expect("the move failed");
    assert!(err.message().contains("-setwebproxy"), "{}", err.message());
    assert_eq!(take(&core), [SysCall::TakeOver { port: new, force: false }, SysCall::TakeOver { port: old, force: false }]);
    assert!(core.sysproxy_on(), "pointing at the old port again");
    assert_eq!((core.mixed_port(), saved(&dir).0), (old, old));
    assert_eq!(core.listener_error(), None);
    assert!(serves(old, target).await, "the old port serves");
    assert!(!serves(new, target).await, "the new one is closed again");
    assert!(round_trip(&mut before, b"still there").await, "a tunnel from before is not cut");

    // The way back failing too: the system proxy is off, never left on a
    // port that does not listen.
    script_sysproxy(&dir, |s| {
        s.take_over.push_back(Err(anyhow::anyhow!("-setwebproxy 失败")));
        s.take_over.push_back(Err(anyhow::anyhow!("-setwebproxy 又失败")));
    });
    let err = core.set_inbound(Some(new), None).await.err().unwrap();
    assert!(err.message().contains("没有指向 Ferry"), "{}", err.message());
    assert!(!core.sysproxy_on());
    assert_eq!((core.mixed_port(), saved(&dir).0), (old, old));
    assert!(serves(old, target).await);
    core.shutdown().await;
}

/// A successful change: the new port serves, the old one is closed, the
/// system proxy follows; a tunnel opened through the old port goes on.
#[tokio::test]
async fn a_port_change_moves_everything_and_keeps_open_tunnels() {
    let dir = TempDir::new("p5-12-ok");
    let core = start(&dir, json!({ "sysProxy": true })).await;
    let target = echo().await;
    let old = core.mixed_port();
    take(&core);
    let mut before = tunnel(old, target).await.unwrap();

    let new = free_port();
    core.set_inbound(Some(new), None).await.unwrap();
    assert_eq!(take(&core), [SysCall::TakeOver { port: new, force: false }]);
    assert_eq!((core.mixed_port(), saved(&dir).0), (new, new));
    assert!(serves(new, target).await);
    assert!(!serves(old, target).await, "the old port is closed");
    assert!(round_trip(&mut before, b"after the move").await, "an open tunnel goes on");
    core.shutdown().await;
}

/// Two changes at once: they run one after the other, and what is left is
/// one of the two, the same in the listener, the file and the system proxy.
#[tokio::test]
async fn two_port_changes_at_once_end_in_one_of_them() {
    let dir = TempDir::new("p5-12-race");
    let core = start(&dir, json!({ "sysProxy": true })).await;
    let target = echo().await;
    for round in 0..5 {
        take(&core);
        let (a, b) = (free_port(), free_port());
        let (ra, rb) = tokio::join!(core.set_inbound(Some(a), None), core.set_inbound(Some(b), None));
        assert!(ra.is_ok() && rb.is_ok(), "round {round}: {:?} {:?}", ra.err().map(|e| e.message().to_string()), rb.err().map(|e| e.message().to_string()));
        let port = core.mixed_port();
        assert!(port == a || port == b, "round {round}");
        assert_eq!(saved(&dir).0, port, "round {round}: the file");
        let last = take(&core).into_iter().filter_map(|c| match c {
            SysCall::TakeOver { port, .. } => Some(port),
            _ => None,
        });
        assert_eq!(last.last(), Some(port), "round {round}: the system proxy");
        assert!(serves(port, target).await, "round {round}");
        let loser = if port == a { b } else { a };
        assert!(!serves(loser, target).await, "round {round}: the other port is not left open");
    }
    core.shutdown().await;
}

/// A bind that fails for another reason than a busy port (injected:
/// permission denied), and saving the settings failing after the new
/// listener is up and the system proxy moved: both undone.
#[tokio::test]
async fn a_bind_or_save_failure_changes_nothing() {
    let dir = TempDir::new("p5-12-bind");
    let core = start(&dir, json!({ "sysProxy": true })).await;
    let target = echo().await;
    let old = core.mixed_port();
    take(&core);

    let new = free_port();
    script_sysproxy(&dir, |s| s.mixed_bind.push_back(std::io::ErrorKind::PermissionDenied));
    let err = core.set_inbound(Some(new), None).await.err().expect("the bind failed");
    assert!(err.message().contains("注入的监听失败"), "{}", err.message());
    assert_eq!((core.mixed_port(), saved(&dir).0, core.listener_error()), (old, old, None));
    assert_eq!(take(&core), [], "the system proxy was not touched");
    assert!(serves(old, target).await && !serves(new, target).await);

    // settings.json cannot be replaced: a directory with something in it
    // stands in its place.
    let file = dir.0.join("settings.json");
    let bytes = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(file.join("x"), "x").unwrap();
    let err = core.set_inbound(Some(new), None).await.err().expect("the save failed");
    assert!(err.message().contains("设置没能保存") && err.message().contains("系统代理仍指向它"), "{}", err.message());
    assert_eq!(take(&core), [SysCall::TakeOver { port: new, force: false }, SysCall::TakeOver { port: old, force: false }]);
    assert_eq!(core.mixed_port(), old);
    assert!(core.sysproxy_on());
    assert!(serves(old, target).await && !serves(new, target).await);
    std::fs::remove_dir_all(&file).unwrap();
    std::fs::write(&file, bytes).unwrap();
    assert_eq!(saved(&dir).0, old);
    core.shutdown().await;
}

/// Allow-LAN binds the same port on another address: the same rules. No
/// test here binds 0.0.0.0 (that would open a port to the network): the
/// new address is refused before any bind, by an injected failure or by
/// another program on the port.
#[tokio::test]
async fn an_allow_lan_change_is_the_same_transaction() {
    let dir = TempDir::new("p5-12-lan");
    let core = start(&dir, json!({ "sysProxy": true })).await;
    let target = echo().await;
    let old = core.mixed_port();
    take(&core);

    // The same port on 0.0.0.0 does not overlap with the old listener on
    // the system's terms: the injected failure is what stops it.
    script_sysproxy(&dir, |s| s.mixed_bind.push_back(std::io::ErrorKind::AddrNotAvailable));
    let err = core.set_inbound(None, Some(true)).await.err().expect("refused");
    assert!(err.message().contains("注入的监听失败"), "{}", err.message());
    assert!(!core.settings().allow_lan && !saved(&dir).1);
    assert!(serves(old, target).await);

    // The system refusing the overlap: the old listener is stopped first,
    // the new address fails as well, the old one is bound again.
    script_sysproxy(&dir, |s| s.mixed_bind.extend([std::io::ErrorKind::AddrInUse; 12]));
    let err = core.set_inbound(None, Some(true)).await.err().expect("refused");
    assert!(err.message().contains("0.0.0.0"), "{}", err.message());
    assert!(!core.settings().allow_lan && !saved(&dir).1 && core.listener_error().is_none());
    assert!(serves(old, target).await, "the old address listens again");
    assert_eq!(take(&core), [], "the system proxy was not touched");

    // Another program on 127.0.0.1 of the port asked for with allow-LAN:
    // binding 0.0.0.0 might go through, and the system proxy would point
    // at that program. Refused before binding.
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = other.local_addr().unwrap().port();
    let err = core.set_inbound(Some(busy), Some(true)).await.err().expect("refused");
    assert!(err.message().contains("占用"), "{}", err.message());
    assert_eq!((core.mixed_port(), core.settings().allow_lan, saved(&dir)), (old, false, (old, false)));
    assert!(serves(old, target).await);
    assert_eq!(take(&core), []);
    drop(other);
    core.shutdown().await;
}
