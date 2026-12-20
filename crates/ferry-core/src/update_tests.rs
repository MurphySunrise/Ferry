//! P5 item 02: an update of a subscription that nobody confirmed (the
//! automatic update, the body-less update call) goes through the same check
//! as an update in the GUI. With made-up profiles, a subscription server and
//! a SOCKS5 node on loopback, and the real core in a temporary directory.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicUsize;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::testing::*;
use super::*;

/// A SOCKS5 proxy on loopback standing for a node: it counts the
/// connections it carried and relays them.
struct Node {
    port: u16,
    carried: Arc<AtomicUsize>,
}

impl Node {
    async fn new() -> Node {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let carried = Arc::new(AtomicUsize::new(0));
        let counter = carried.clone();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    conn.read_exact(&mut head).await.ok()?;
                    let mut methods = vec![0u8; head[1] as usize];
                    conn.read_exact(&mut methods).await.ok()?;
                    conn.write_all(&[5, 0]).await.ok()?;
                    let mut req = [0u8; 4];
                    conn.read_exact(&mut req).await.ok()?;
                    if req[3] != 1 {
                        return None;
                    }
                    let mut a = [0u8; 4];
                    conn.read_exact(&mut a).await.ok()?;
                    let to = SocketAddr::new(IpAddr::from(a), conn.read_u16().await.ok()?);
                    counter.fetch_add(1, Ordering::SeqCst);
                    let mut remote = TcpStream::connect(to).await.ok()?;
                    conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    let _ = tokio::io::copy_bidirectional(&mut conn, &mut remote).await;
                    Some(())
                });
            }
        });
        Node { port, carried }
    }
}

/// Where a connection through the core to the destination left: through
/// the node, directly, or not at all.
async fn exit(core: &Arc<Core>, node: &Node, destination: &Probe) -> &'static str {
    let (carried, hits) = (node.carried.load(Ordering::SeqCst), destination.hits());
    let through = reach(core, destination.port).await;
    let by_node = node.carried.load(Ordering::SeqCst) > carried;
    match (through, by_node, destination.hits() > hits) {
        (true, true, _) => "node",
        (true, false, _) => "direct",
        (false, _, true) => "direct, cut short",
        (false, _, false) => "refused",
    }
}

/// The core's HTTP API on a loopback port, the way the GUI reaches it.
struct Api {
    base: String,
    secret: String,
    task: tokio::task::JoinHandle<()>,
}

impl Api {
    async fn of(core: &Arc<Core>) -> Api {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = crate::api::router(core.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Api { base, secret: core.secret.clone(), task }
    }

    /// The status code and the JSON body (null when there is none).
    async fn call(&self, method: &str, path: &str, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut request = client.request(method.parse().unwrap(), format!("{}{path}", self.base)).bearer_auth(&self.secret);
        if let Some(body) = body {
            request = request.header("content-type", "application/json").body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, serde_json::from_slice(&response.bytes().await.unwrap()).unwrap_or_default())
    }

    async fn get(&self, path: &str) -> serde_json::Value {
        let (status, body) = self.call("GET", path, None).await;
        assert_eq!(status, 200, "GET {path}: {body}");
        body
    }

    /// The entry of profile `id` in `GET /ferry/profiles`.
    async fn profile(&self, id: &str) -> serde_json::Value {
        let list = self.get("/ferry/profiles").await;
        list.as_array().unwrap().iter().find(|p| p["id"] == id).cloned().expect("the profile is listed")
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Version 1: everything goes through the node, except one port that the
/// profile sends direct itself (so that a version without a usable node can
/// still carry something and is not refused outright).
fn v1(node: &Node, own_direct: &Probe) -> String {
    format!(
        "proxies:\n  - {{name: n1, type: socks5, server: 127.0.0.1, port: {}}}\n\
         proxy-groups:\n  - {{name: PROXY, type: select, proxies: [n1]}}\n\
         rules:\n  - DST-PORT,{},DIRECT\n  - MATCH,PROXY\n",
        node.port, own_direct.port
    )
}

const UNUSABLE: &str = "{name: n1, type: made-up-protocol, server: 127.0.0.1, port: 9}";

/// The node turned into something Ferry cannot use, and the group told to
/// go direct when it has nothing: everything would leave directly.
fn goes_direct_by_policy(node: &Node, own_direct: &Probe) -> String {
    let usable = format!("{{name: n1, type: socks5, server: 127.0.0.1, port: {}}}", node.port);
    v1(node, own_direct).replace(&usable, UNUSABLE).replace("proxies: [n1]}", "proxies: [n1], on-failure: direct}")
}

/// The catch-all rule turned to DIRECT: everything would leave directly.
/// The compatibility report has only an `info` line for this.
fn goes_direct_by_rule(node: &Node, own_direct: &Probe) -> String {
    v1(node, own_direct).replace("MATCH,PROXY", "MATCH,DIRECT")
}

/// The node turned into something Ferry cannot use: everything that went
/// through it would be refused.
fn node_unusable(node: &Node, own_direct: &Probe) -> String {
    let usable = format!("{{name: n1, type: socks5, server: 127.0.0.1, port: {}}}", node.port);
    v1(node, own_direct).replace(&usable, UNUSABLE)
}

/// One pass of the automatic update task, at a time when everything is due.
async fn automatic_update(core: &Arc<Core>) {
    let later = time::OffsetDateTime::now_utc() + time::Duration::days(40);
    auto_update_pass(core, &mut HashMap::new(), later).await;
}

/// Stops the core and starts it again on the same data directory.
async fn restart(core: Arc<Core>, dir: &TempDir) -> Arc<Core> {
    core.shutdown().await;
    drop(core);
    let settings = serde_json::from_slice(&std::fs::read(dir.0.join("settings.json")).unwrap()).unwrap();
    start(dir, settings).await
}

/// The review's finding. Each of these versions was applied by the
/// automatic update before the fix and changed where the same connection
/// left (recorded in docs/P5/02): now none is applied, the file and the
/// running configuration stay, and the update waits with its reasons.
#[tokio::test]
async fn an_automatic_update_with_new_risks_is_held_and_the_exit_stays() {
    let (node, destination, own) = (Node::new().await, Probe::new().await, Probe::new().await);
    let first = v1(&node, &own);
    // With each: the kind of finding that must be among the reasons.
    for (what, v2, severity, category) in [
        ("on-failure: direct", goes_direct_by_policy(&node, &own), "warning", "direct"),
        ("MATCH,DIRECT", goes_direct_by_rule(&node, &own), "info", "direct"),
        ("node unusable", node_unusable(&node, &own), "warning", "protocols"),
    ] {
        let server = Subscription::new(&first).await;
        let dir = TempDir::new("auto-update");
        let core = start(&dir, serde_json::json!({})).await;
        let meta = core.import_profile(None, Some(server.url.clone()), None).await.unwrap();
        let path = core.profiles.path(&meta.id);
        let running = core.dispatcher.runtime.load_full();
        assert_eq!(exit(&core, &node, &destination).await, "node", "{what}: before");

        server.serve(200, &v2);
        automatic_update(&core).await;

        assert_eq!(exit(&core, &node, &destination).await, "node", "{what}: the exit after the automatic update");
        assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "{what}: runtime replaced");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first, "{what}: stored file changed");
        let now = core.profiles.get(&meta.id).unwrap();
        assert_eq!(now.updated_at, meta.updated_at, "{what}: the profile does not claim to be updated");
        let held = now.held.unwrap_or_else(|| panic!("{what}: the update is held"));
        assert!(held.reasons.iter().any(|r| r["severity"] == severity && r["category"] == category), "{what}: {:?}", held.reasons);
        assert!(held.reasons.iter().all(|r| r["new"] == true && r["risk"] == true), "{what}: {:?}", held.reasons);
        assert!(core.load_error().is_none(), "{what}: held is not a failed load");
        core.shutdown().await;
    }
}

/// The whole course, through the automatic update task and the HTTP API:
/// version 2 brings a risk and is held (visible through the API, also after
/// a restart) while connections keep leaving through the node; accepting it
/// applies it; what was accepted does not hold a later update again;
/// harmless changes are applied without asking.
#[tokio::test]
async fn a_held_update_is_shown_applied_on_request_and_what_was_accepted_does_not_ask_again() {
    let (node, destination, own) = (Node::new().await, Probe::new().await, Probe::new().await);
    let first = v1(&node, &own);
    let server = Subscription::new(&first).await;
    let dir = TempDir::new("held-update");
    let core = start(&dir, serde_json::json!({})).await;
    let id = core.import_profile(None, Some(server.url.clone()), None).await.unwrap().id;
    let path = core.profiles.path(&id);
    assert_eq!(exit(&core, &node, &destination).await, "node");

    // Version 2: everything would go direct by the catch-all rule.
    let second = goes_direct_by_rule(&node, &own);
    server.serve(200, &second);
    automatic_update(&core).await;
    assert_eq!(exit(&core, &node, &destination).await, "node", "version 2 is not applied");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), first);

    // The held update through the API: the profile list, the status, and
    // the report of the held content.
    let api = Api::of(&core).await;
    let listed = api.profile(&id).await;
    assert!(listed["held"]["at"].is_string(), "{listed}");
    let reason = &listed["held"]["reasons"][0];
    assert_eq!((reason["category"].as_str(), reason["severity"].as_str()), (Some("direct"), Some("info")), "{reason}");
    assert!(reason["message"].as_str().unwrap().contains("MATCH,DIRECT"));
    assert!(listed.get("accepted").is_none() && listed.get("dismissed").is_none(), "bookkeeping stays inside");
    let status = api.get("/ferry/status").await;
    let waiting = &status["config"]["heldUpdates"];
    assert_eq!(waiting.as_array().unwrap().len(), 1, "{waiting}");
    assert_eq!((waiting[0]["profile"].as_str(), waiting[0]["risks"].as_u64()), (Some(id.as_str()), Some(1)));
    assert_eq!(status["config"]["held"], serde_json::json!({ "sysProxy": false, "tun": false }), "the old field is as it was");
    let shown = api.get(&format!("/ferry/profiles/{id}/held")).await;
    assert_eq!(shown["report"]["newRisks"], serde_json::json!(1), "{shown}");
    let risky: Vec<&serde_json::Value> =
        shown["report"]["findings"].as_array().unwrap().iter().filter(|f| f["risk"] == true).collect();
    assert_eq!(risky.len(), 1);
    assert!(risky[0]["new"] == true && risky[0]["message"].as_str().unwrap().contains("MATCH,DIRECT"));
    drop(api);

    // It is not downloaded again until the subscription is due again, and
    // it is still there, unapplied, after a restart.
    let at = core.profiles.get(&id).unwrap().held.unwrap().at;
    auto_update_pass(&core, &mut HashMap::new(), time::OffsetDateTime::now_utc() + time::Duration::hours(2)).await;
    assert_eq!(core.profiles.get(&id).unwrap().held.unwrap().at, at, "not due: left alone");
    let core = restart(core, &dir).await;
    assert_eq!(core.active_profile().as_deref(), Some(id.as_str()));
    assert_eq!(exit(&core, &node, &destination).await, "node", "after a restart the stored version runs");
    let api = Api::of(&core).await;
    assert!(api.profile(&id).await["held"]["reasons"][0]["message"].as_str().unwrap().contains("MATCH,DIRECT"));

    // Accepting it applies exactly what was held.
    let held_path = format!("/ferry/profiles/{id}/held");
    let shown = api.get(&held_path).await;
    let (code, applied) = api.call("POST", &held_path, Some(serde_json::json!({"stage": shown["stage"]}))).await;
    assert_eq!(code, 200, "{applied}");
    assert!(applied.get("held").is_none() && applied["report"]["findings"].is_array(), "{applied}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), second);
    assert_eq!(exit(&core, &node, &destination).await, "direct", "the user's word: version 2 is in force");
    assert!(api.profile(&id).await.get("held").is_none());
    assert!(api.get("/ferry/status").await["config"]["heldUpdates"].as_array().unwrap().is_empty());
    assert_eq!(api.call("POST", &format!("/ferry/profiles/{id}/held"), None).await.0, 409, "nothing is held any more");
    assert_eq!(api.call("GET", &format!("/ferry/profiles/{id}/held"), None).await.0, 409);
    assert_eq!(api.call("GET", "/ferry/profiles/nope/held", None).await.0, 404);
    drop(api);

    // Version 3 has the accepted finding and nothing else new (a rule was
    // added above the catch-all, which moves it down): applied unasked.
    let third = second.replace("  - MATCH,DIRECT", "  - DOMAIN,example.test,PROXY\n  - MATCH,DIRECT");
    server.serve(200, &third);
    automatic_update(&core).await;
    assert_eq!(std::fs::read_to_string(&path).unwrap(), third, "version 3 is applied");
    assert!(core.profiles.get(&id).unwrap().held.is_none());
    assert_eq!(exit(&core, &node, &destination).await, "direct");

    // The subscription goes back to version 1 (nothing to ask), the core
    // restarts, and the accepted finding comes back in a version 4: what the
    // user accepted for this profile is remembered, not only compared with
    // the version before.
    server.serve(200, &first);
    automatic_update(&core).await;
    assert_eq!(exit(&core, &node, &destination).await, "node", "back on version 1");
    let core = restart(core, &dir).await;
    assert_eq!(core.profiles.get(&id).unwrap().accepted.len(), 1, "what was accepted survives the restart");
    server.serve(200, &third);
    automatic_update(&core).await;
    assert_eq!(std::fs::read_to_string(&path).unwrap(), third, "accepted before: applied without asking");
    assert_eq!(exit(&core, &node, &destination).await, "direct");

    // A different risk is not covered by that: held again.
    let other_risk = goes_direct_by_policy(&node, &own);
    server.serve(200, &other_risk);
    automatic_update(&core).await;
    assert_eq!(std::fs::read_to_string(&path).unwrap(), third);
    assert!(core.profiles.get(&id).unwrap().held.is_some(), "a new kind of risk asks again");

    // A later version without the risk replaces what was held, unasked;
    // what it changes is harmless: a setting Ferry does not know (an
    // `info` finding that is new) and one more rule.
    let harmless = format!("some-setting-ferry-does-not-know: 1\n{}", third.replace("  - MATCH,DIRECT", "  - DOMAIN,example.org,PROXY\n  - MATCH,DIRECT"));
    server.serve(200, &harmless);
    let checked = core.check_profile(CheckRequest { id: Some(id.clone()), update: true, ..Default::default() }).await.unwrap();
    assert!(checked.report.findings.iter().any(|f| f.new && !f.risky()), "it does bring a new finding: {:?}", checked.report.findings);
    assert!(!checked.report.has_new_problems());
    automatic_update(&core).await;
    assert_eq!(std::fs::read_to_string(&path).unwrap(), harmless, "harmless changes are applied silently");
    let now = core.profiles.get(&id).unwrap();
    assert!(now.held.is_none() && !core.profiles.path(&id).with_extension("held.yaml").exists(), "the held update is over");
    assert_eq!(exit(&core, &node, &destination).await, "direct");
    core.shutdown().await;
}

/// The update call without a body (nobody saw a report) goes through the
/// same check: 409 and held. The GUI's way (check, then update with the
/// token) asks without `accept` and applies with it. A discarded update is
/// not held again by the automatic update while the content stays the same.
#[tokio::test]
async fn every_way_to_update_goes_through_the_same_check() {
    let (node, destination, own) = (Node::new().await, Probe::new().await, Probe::new().await);
    let first = v1(&node, &own);
    let server = Subscription::new(&first).await;
    let dir = TempDir::new("update-ways");
    let core = start(&dir, serde_json::json!({})).await;
    let api = Api::of(&core).await;
    // Imported the way the desktop app carries old subscriptions over: name,
    // URL and content, no check token.
    let (code, imported) =
        api.call("POST", "/ferry/profiles", Some(serde_json::json!({ "name": "old", "url": server.url, "content": first }))).await;
    assert_eq!(code, 200, "{imported}");
    let id = imported["id"].as_str().unwrap().to_string();
    let path = core.profiles.path(&id);
    let update = format!("/ferry/profiles/{id}/update");
    let held = format!("/ferry/profiles/{id}/held");
    assert_eq!(exit(&core, &node, &destination).await, "node");

    // No change, and a harmless change: the plain call applies them.
    assert_eq!(api.call("POST", &update, None).await.0, 200);
    let harmless = first.replace("  - MATCH,PROXY", "  - DOMAIN,example.test,PROXY\n  - MATCH,PROXY");
    server.serve(200, &harmless);
    let (code, body) = api.call("POST", &update, None).await;
    assert_eq!((code, body["report"]["newRisks"].as_u64()), (200, Some(0)), "{body}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), harmless);

    // A risky version: the plain call answers 409, holds it and says so.
    let risky = goes_direct_by_policy(&node, &own);
    server.serve(200, &risky);
    let (code, body) = api.call("POST", &update, None).await;
    assert_eq!(code, 409, "{body}");
    assert!(body["message"].as_str().unwrap().contains("暂存"), "{body}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), harmless);
    assert_eq!(exit(&core, &node, &destination).await, "node");
    assert!(api.profile(&id).await["held"]["reasons"].as_array().is_some_and(|r| !r.is_empty()));

    // Discarded: gone, the version in use stays, and the automatic update
    // leaves the same content alone...
    let fingerprint = api.profile(&id).await["held"]["fingerprint"].clone();
    let (code, body) = api.call("DELETE", &held, Some(serde_json::json!({"fingerprint": fingerprint}))).await;
    assert_eq!(code, 200, "{body}");
    assert!(body.get("held").is_none());
    assert_eq!(api.call("DELETE", &held, None).await.0, 409);
    automatic_update(&core).await;
    let now = core.profiles.get(&id).unwrap();
    assert!(now.held.is_none() && now.checked_at.is_some(), "discarded content is not held again");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), harmless);
    assert_eq!(exit(&core, &node, &destination).await, "node");
    // ... but not a different version with a risk,
    let risky_again = risky.replace("  - MATCH,PROXY", "  - DOMAIN,example.org,PROXY\n  - MATCH,PROXY");
    assert_ne!(risky_again, risky);
    server.serve(200, &risky_again);
    automatic_update(&core).await;
    assert!(core.profiles.get(&id).unwrap().held.is_some());
    let fingerprint = api.profile(&id).await["held"]["fingerprint"].clone();
    assert_eq!(api.call("DELETE", &held, Some(serde_json::json!({"fingerprint": fingerprint}))).await.0, 200);
    // ... and the user asking for the update by hand sees it again.
    assert_eq!(api.call("POST", &update, None).await.0, 409);
    assert!(core.profiles.get(&id).unwrap().held.is_some());

    // The GUI's way: check, then update with the token.
    let (code, checked) = api.call("POST", "/ferry/profiles/check", Some(serde_json::json!({ "id": id, "update": true }))).await;
    assert_eq!(code, 200);
    let stage = checked["stage"].as_str().unwrap().to_string();
    assert!(checked["report"]["newRisks"].as_u64().unwrap() > 0, "{checked}");
    let (code, _) = api.call("POST", &update, Some(serde_json::json!({ "stage": stage }))).await;
    assert_eq!(code, 409, "without accept the GUI is asked to confirm");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), harmless);
    let (code, body) = api.call("POST", &update, Some(serde_json::json!({ "stage": stage, "accept": true }))).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), risky_again);
    assert_eq!(exit(&core, &node, &destination).await, "direct", "confirmed by the user");
    let now = core.profiles.get(&id).unwrap();
    assert!(now.held.is_none(), "an update the user confirmed ends the held one");
    assert!(!now.accepted.is_empty());

    // A download that fails, and one that cannot be used, leave everything
    // as it is, a held update included.
    server.serve(200, &goes_direct_by_rule(&node, &own));
    automatic_update(&core).await;
    let waiting = core.profiles.get(&id).unwrap().held.expect("held");
    for (status, body) in [(500, "oops"), (200, "<html>expired</html>")] {
        server.serve(status, body);
        automatic_update(&core).await;
        assert_eq!(api.call("POST", &update, None).await.0 / 100, if status == 500 { 5 } else { 4 });
        assert_eq!(core.profiles.get(&id).unwrap().held.as_ref(), Some(&waiting));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), risky_again);
    }
    core.shutdown().await;
}

/// An update that cannot be held (the store cannot be written) is an error
/// and changes nothing; it is never applied instead.
#[cfg(unix)]
#[tokio::test]
async fn an_update_that_cannot_be_held_is_not_applied_either() {
    use std::os::unix::fs::PermissionsExt;
    let (node, destination, own) = (Node::new().await, Probe::new().await, Probe::new().await);
    let first = v1(&node, &own);
    let server = Subscription::new(&first).await;
    let dir = TempDir::new("hold-fails");
    let core = start(&dir, serde_json::json!({})).await;
    let id = core.import_profile(None, Some(server.url.clone()), None).await.unwrap().id;
    server.serve(200, &goes_direct_by_rule(&node, &own));

    let profiles = dir.0.join("profiles");
    std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o500)).unwrap();
    let result = core.update_unconfirmed(&id, true).await;
    std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(result, Err(CoreError::Internal(_))), "{result:?}");
    assert_eq!(std::fs::read_to_string(core.profiles.path(&id)).unwrap(), first);
    assert!(core.profiles.get(&id).unwrap().held.is_none());
    assert_eq!(exit(&core, &node, &destination).await, "node");
    // The store as a fresh start reads it says the same.
    let reopened = ProfileStore::open(&profiles).unwrap();
    assert!(reopened.get(&id).unwrap().held.is_none());
    core.shutdown().await;
}

#[tokio::test]
async fn approving_or_discarding_an_old_report_cannot_change_its_replacement() {
    let (node, dest, own) = (Node::new().await, Probe::new().await, Probe::new().await);
    let first = v1(&node, &own);
    let server = Subscription::new(&first).await;
    let dir = TempDir::new("stale-approval");
    let core = start(&dir, serde_json::json!({})).await;
    let id = core.import_profile(None, Some(server.url.clone()), None).await.unwrap().id;
    let api = Api::of(&core).await;
    let path = format!("/ferry/profiles/{id}/held");
    server.serve(200, &node_unusable(&node, &own));
    automatic_update(&core).await;
    let shown = api.get(&path).await;
    let next = goes_direct_by_rule(&node, &own);
    server.serve(200, &next);
    automatic_update(&core).await;
    let approve = serde_json::json!({"stage": shown["stage"]});
    let drop_old = serde_json::json!({"fingerprint": shown["held"]["fingerprint"]});
    assert_eq!(api.call("POST", &path, Some(approve)).await.0, 409);
    assert_eq!(api.call("DELETE", &path, Some(drop_old)).await.0, 409);
    assert_eq!(api.call("POST", &path, None).await.0, 409);
    assert_eq!(core.profiles.held_content(&id).unwrap(), next);
    assert_eq!(core.profiles.read(&id).unwrap(), first);
    assert_eq!(exit(&core, &node, &dest).await, "node");
    let stage = api.get(&path).await["stage"].clone();
    let approve = serde_json::json!({"stage": stage});
    assert_eq!(api.call("POST", &path, Some(approve.clone())).await.0, 200);
    assert_eq!(api.call("POST", &path, Some(approve)).await.0, 409);
    assert_eq!(exit(&core, &node, &dest).await, "direct");
    core.shutdown().await;
}

#[tokio::test]
async fn automatic_updates_cannot_remove_local_restrictions_silently() {
    let (node, dest, own) = (Node::new().await, Probe::new().await, Probe::new().await);
    let v = v1(&node, &own);
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let listener = |proxy: &str| format!("listeners:\n  - {{name: work, type: http, port: {}, proxy: {proxy}}}\n{v}", port);
    let mut changes = vec![
        ("all nodes removed", v.clone(), "rules: ['MATCH,DIRECT']".to_string()),
        ("remove binding", listener("REJECT"), listener("REJECT").replace(", proxy: REJECT", "")),
        ("logical catch-all", v.clone(), v.replace("MATCH,PROXY", "OR,((NETWORK,TCP),(NETWORK,UDP)),DIRECT\n  - MATCH,PROXY")),
        ("remove protected rule", v.replace("MATCH,PROXY", "DST-PORT,3478,PROXY\n  - MATCH,DIRECT"), goes_direct_by_rule(&node, &own)),
    ];
    #[cfg(feature = "full")]
    changes.push(("disable block", format!("dns:\n  ipv6-policy: block\n{v}"), format!("dns:\n  ipv6-policy: direct\n{v}")));
    for (label, old, next) in changes {
        let dir = TempDir::new("downgrade");
        let core = start(&dir, serde_json::json!({})).await;
        let server = Subscription::new(&old).await;
        let id = core.import_profile(None, Some(server.url.clone()), None).await.unwrap().id;
        server.serve(200, &next);
        let checked = core.check_profile(CheckRequest { id: Some(id.clone()), update: true, ..Default::default() }).await.unwrap();
        assert!(checked.report.has_new_problems(), "{label}");
        automatic_update(&core).await;
        assert_eq!(core.profiles.read(&id).unwrap(), old, "{label}");
        assert_eq!(core.profiles.held_content(&id).unwrap(), next, "{label}");
        if !old.contains("MATCH,DIRECT") {
            assert_eq!(exit(&core, &node, &dest).await, "node", "{label}");
        }
        core.shutdown().await;
    }
}
