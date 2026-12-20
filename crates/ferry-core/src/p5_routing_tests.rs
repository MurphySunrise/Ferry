//! P5 items 01 and 03: where a connection actually leaves the core when a
//! rule cannot be read or its data is missing, and when a group's saved or
//! default member is not usable. Whole cores in temporary directories,
//! made-up profiles, loopback servers only: a [`Probe`] stands for a
//! destination, a [`Socks`] for a proxy node. A probe hit that no node saw
//! left through DIRECT.

use std::sync::atomic::AtomicUsize;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::testing::*;
use super::*;
use crate::proxies::OnFailure;

// ---------------------------------------------------------------- helpers

/// A loopback SOCKS5 server (no authentication, CONNECT only) standing for
/// a proxy node. It counts the connections it is asked to carry.
struct Socks {
    port: u16,
    hits: Arc<AtomicUsize>,
}

impl Socks {
    async fn new() -> Socks {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = Socks::serve(stream).await;
                });
            }
        });
        Socks { port, hits }
    }

    async fn serve(mut client: TcpStream) -> std::io::Result<()> {
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        client.read_exact(&mut methods).await?;
        client.write_all(&[5, 0]).await?;
        let mut request = [0u8; 4];
        client.read_exact(&mut request).await?;
        let host = match request[3] {
            1 => {
                let mut ip = [0u8; 4];
                client.read_exact(&mut ip).await?;
                std::net::Ipv4Addr::from(ip).to_string()
            }
            3 => {
                let len = client.read_u8().await? as usize;
                let mut name = vec![0u8; len];
                client.read_exact(&mut name).await?;
                String::from_utf8_lossy(&name).into_owned()
            }
            _ => return Err(std::io::Error::other("address type not served")),
        };
        let port = client.read_u16().await?;
        let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        Ok(())
    }

    fn node(&self, name: &str) -> String {
        format!("{{name: \"{name}\", type: socks5, server: 127.0.0.1, port: {}}}", self.port)
    }
}

/// How a new connection to `probe` leaves the core right now: `DIRECT`,
/// the name of the node that carried it, or `REJECT` when it did not get
/// through at all.
async fn exit(core: &Arc<Core>, probe: &Probe, nodes: &[(&str, &Socks)]) -> String {
    let before: Vec<usize> = nodes.iter().map(|(_, s)| s.hits.load(Ordering::SeqCst)).collect();
    let hits = probe.hits();
    if !reach(core, probe.port).await {
        assert_eq!(probe.hits(), hits, "nothing arrived, yet the probe was reached");
        return "REJECT".into();
    }
    for ((name, node), before) in nodes.iter().zip(before) {
        if node.hits.load(Ordering::SeqCst) > before {
            return name.to_string();
        }
    }
    "DIRECT".into()
}

/// Collects every mismatch, so that one run shows all of them.
#[derive(Default)]
struct Check(Vec<String>);

impl Check {
    fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, got: T, want: T) {
        if got != want {
            self.0.push(format!("{what}: got {got:?}, want {want:?}"));
        }
    }

    fn done(self) {
        assert!(self.0.is_empty(), "\n  {}\n", self.0.join("\n  "));
    }
}

fn dead_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// What the proxies page is told about a group: (state, now, exit,
/// the member that was asked for and is not in use, exit by failure policy).
fn shown(core: &Core, name: &str) -> (&'static str, String, String, Option<String>, bool) {
    let status = core.dispatcher.runtime.load().registry.group_status(name).unwrap_or_else(|| panic!("no group {name}"));
    (status.state, status.now, status.exit, status.wanted.map(|(name, _)| name), status.by_policy)
}

fn row(state: &'static str, now: &str, exit: &str, wanted: Option<&str>, by_policy: bool) -> (&'static str, String, String, Option<String>, bool) {
    (state, now.to_string(), exit.to_string(), wanted.map(str::to_string), by_policy)
}

fn group(core: &Core, name: &str) -> Arc<crate::proxies::Group> {
    core.dispatcher.runtime.load().registry.group(name).unwrap_or_else(|| panic!("no group {name}")).clone()
}

// ------------------------------------------- 01: an unusable rule set

/// The reviewer's profile, word for word: `PROXY` is on REJECT, the rule
/// set its rule names does not exist, and `MATCH,DIRECT` follows.
#[tokio::test]
async fn p5_01_a_missing_rule_set_does_not_send_what_the_group_would_refuse_direct() {
    let probe = Probe::new().await;
    let dir = TempDir::new("p5-01-missing");
    let core = start(&dir, json!({})).await;
    let yaml = "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [REJECT, DIRECT]\n\
                rules:\n  - RULE-SET,missing,PROXY\n  - MATCH,DIRECT\n";
    core.import_profile(None, None, Some(yaml.into())).await.unwrap();
    assert_eq!(core.blocked(), None);
    let mut c = Check::default();
    c.eq("PROXY on REJECT (as loaded)", exit(&core, &probe, &[]).await, "REJECT".into());
    // The user puts the group on DIRECT: whether or not the rule would
    // have matched, the connection goes direct, by the user's own choice.
    core.select("PROXY", "DIRECT").unwrap();
    c.eq("PROXY switched to DIRECT", exit(&core, &probe, &[]).await, "DIRECT".into());
    // And back: nothing computed when the profile was loaded is left over.
    core.select("PROXY", "REJECT").unwrap();
    c.eq("PROXY switched back to REJECT", exit(&core, &probe, &[]).await, "REJECT".into());
    core.shutdown().await;
    c.done();
}

/// Every way a rule set can be unusable, in front of `MATCH,DIRECT`, with
/// the group on REJECT and then on DIRECT.
#[tokio::test]
async fn p5_01_every_kind_of_unusable_rule_set_follows_the_groups_current_exit() {
    let probe = Probe::new().await;
    let garbage = Subscription::new("<html><body>login</body></html>").await;
    let dead = dead_port();
    let providers: &[(&str, String)] = &[
        ("not declared", String::new()),
        ("download failed", format!("rule-providers:\n  r1: {{type: http, behavior: domain, url: 'http://127.0.0.1:{dead}/r.yaml', interval: 0}}\n")),
        ("downloaded content unreadable", format!("rule-providers:\n  r1: {{type: http, behavior: domain, url: '{}', interval: 0}}\n", garbage.url)),
        ("file not there yet", "rule-providers:\n  r1: {type: file, behavior: domain, path: not-there.yaml}\n".into()),
        ("file unreadable", "rule-providers:\n  r1: {type: file, behavior: domain, path: broken-set.yaml}\n".into()),
    ];
    let mut c = Check::default();
    for (what, section) in providers {
        let dir = TempDir::new("p5-01-kinds");
        std::fs::write(dir.0.join("broken-set.yaml"), "payload:\n  - {this is: [not, a, list\n").unwrap();
        let core = start(&dir, json!({})).await;
        let yaml = format!(
            "{section}proxy-groups:\n  - {{name: PROXY, type: select, proxies: [REJECT, DIRECT]}}\n\
             rules:\n  - RULE-SET,r1,PROXY\n  - MATCH,DIRECT\n"
        );
        core.import_profile(None, None, Some(yaml)).await.unwrap();
        c.eq(&format!("{what}: PROXY on REJECT"), exit(&core, &probe, &[]).await, "REJECT".into());
        core.select("PROXY", "DIRECT").unwrap();
        c.eq(&format!("{what}: PROXY on DIRECT"), exit(&core, &probe, &[]).await, "DIRECT".into());
        core.select("PROXY", "REJECT").unwrap();
        c.eq(&format!("{what}: PROXY back on REJECT"), exit(&core, &probe, &[]).await, "REJECT".into());
        core.shutdown().await;
    }
    c.done();
}

/// A failure policy is the user's permission to go direct, and it is read
/// when the connection is decided: changing it over the API changes what
/// the unreadable rule in front of `MATCH,DIRECT` stands for.
#[tokio::test]
async fn p5_01_the_failure_policy_counts_as_it_is_set_now() {
    let probe = Probe::new().await;
    let node = Socks::new().await;
    let mut c = Check::default();

    // An empty group (its only node is of a kind that does not exist).
    let dir = TempDir::new("p5-01-policy");
    let core = start(&dir, json!({})).await;
    let yaml = "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n\
                proxy-groups:\n  - {name: PROXY, type: select, proxies: [odd], on-failure: direct}\n\
                rules:\n  - RULE-SET,missing,PROXY\n  - MATCH,DIRECT\n";
    core.import_profile(None, None, Some(yaml.into())).await.unwrap();
    c.eq("empty group, on-failure direct (profile)", exit(&core, &probe, &[]).await, "DIRECT".into());
    core.set_group_failure("PROXY", OnFailure::Reject).await.unwrap();
    c.eq("empty group, policy set to reject", exit(&core, &probe, &[]).await, "REJECT".into());
    core.set_group_failure("PROXY", OnFailure::Direct).await.unwrap();
    c.eq("empty group, policy set to direct again", exit(&core, &probe, &[]).await, "DIRECT".into());
    core.shutdown().await;

    // A group with a failure policy of direct that is not failing: what the
    // rule would have sent to it goes through its node, so it must not go
    // direct by the later rule.
    let dir = TempDir::new("p5-01-policy-unused");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxies:\n  - {}\n\
         proxy-groups:\n  - {{name: PROXY, type: select, proxies: [n1], on-failure: direct}}\n\
         rules:\n  - RULE-SET,missing,PROXY\n  - MATCH,DIRECT\n",
        node.node("n1")
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    c.eq("working group whose policy is direct", exit(&core, &probe, &[("n1", &node)]).await, "REJECT".into());
    core.shutdown().await;
    c.done();
}

/// Nested groups: what counts is where the chain of selections ends now.
#[tokio::test]
async fn p5_01_nested_groups_are_followed_to_their_current_exit() {
    let probe = Probe::new().await;
    let dir = TempDir::new("p5-01-nested");
    let core = start(&dir, json!({})).await;
    let yaml = "proxy-groups:\n  - {name: OUTER, type: select, proxies: [MIDDLE, DIRECT]}\n\
                \x20 - {name: MIDDLE, type: select, proxies: [INNER, DIRECT]}\n\
                \x20 - {name: INNER, type: select, proxies: [REJECT, DIRECT]}\n\
                rules:\n  - RULE-SET,missing,OUTER\n  - MATCH,DIRECT\n";
    core.import_profile(None, None, Some(yaml.into())).await.unwrap();
    let mut c = Check::default();
    c.eq("OUTER → MIDDLE → INNER → REJECT", exit(&core, &probe, &[]).await, "REJECT".into());
    core.select("INNER", "DIRECT").unwrap();
    c.eq("INNER switched to DIRECT", exit(&core, &probe, &[]).await, "DIRECT".into());
    core.select("INNER", "REJECT").unwrap();
    c.eq("INNER back on REJECT", exit(&core, &probe, &[]).await, "REJECT".into());
    core.select("MIDDLE", "DIRECT").unwrap();
    c.eq("MIDDLE switched to DIRECT", exit(&core, &probe, &[]).await, "DIRECT".into());
    core.select("MIDDLE", "INNER").unwrap();
    core.select("OUTER", "DIRECT").unwrap();
    c.eq("OUTER switched to DIRECT", exit(&core, &probe, &[]).await, "DIRECT".into());
    core.shutdown().await;
    c.done();
}

/// Automatic groups: the member in use changes with the test results, and
/// so does what an unreadable rule that names the group stands for.
#[tokio::test]
async fn p5_01_automatic_groups_count_by_the_member_they_use_now() {
    let probe = Probe::new().await;
    let node = Socks::new().await;
    let url = format!("http://127.0.0.1:{}/", dead_port());
    let mut c = Check::default();
    for kind in ["fallback", "url-test", "load-balance"] {
        let dir = TempDir::new("p5-01-auto");
        let core = start(&dir, json!({})).await;
        let yaml = format!(
            "proxies:\n  - {}\n\
             proxy-groups:\n  - {{name: AUTO, type: {kind}, proxies: [n1, DIRECT], url: '{url}', interval: 0}}\n\
             rules:\n  - RULE-SET,missing,AUTO\n  - MATCH,DIRECT\n",
            node.node("n1")
        );
        core.import_profile(None, None, Some(yaml)).await.unwrap();
        let rt = core.dispatcher.runtime.load_full();
        let n1 = rt.registry.node("n1").unwrap().clone();
        let auto = rt.registry.group("AUTO").unwrap().clone();
        // The node is usable: the rule would have sent the connection
        // through it (a load-balancing group: through it or direct).
        n1.record(40);
        rt.registry.refresh_selection(&auto);
        c.eq(&format!("{kind}: n1 alive"), exit(&core, &probe, &[("n1", &node)]).await, "REJECT".into());
        // The node failed its test: the group is on DIRECT, its own member.
        n1.record(0);
        rt.registry.refresh_selection(&auto);
        c.eq(&format!("{kind}: n1 dead, the group uses DIRECT"), exit(&core, &probe, &[("n1", &node)]).await, "DIRECT".into());
        n1.record(40);
        rt.registry.refresh_selection(&auto);
        c.eq(&format!("{kind}: n1 alive again"), exit(&core, &probe, &[("n1", &node)]).await, "REJECT".into());
        core.shutdown().await;
    }
    c.done();
}

/// The rule that decides names a group: only where that group sends the
/// connection now matters. A group that merely lists DIRECT is not refused
/// while it is on a proxy.
#[tokio::test]
async fn p5_01_a_group_that_only_lists_direct_is_not_refused_while_it_is_on_a_proxy() {
    let probe = Probe::new().await;
    let node = Socks::new().await;
    let dir = TempDir::new("p5-01-decides");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxies:\n  - {}\n\
         proxy-groups:\n  - {{name: G, type: select, proxies: [n1, DIRECT]}}\n\
         \x20 - {{name: BLOCK, type: select, proxies: [REJECT, DIRECT]}}\n\
         rules:\n  - RULE-SET,missing,BLOCK\n  - MATCH,G\n",
        node.node("n1")
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    let mut c = Check::default();
    c.eq("G on n1", exit(&core, &probe, &[("n1", &node)]).await, "n1".into());
    core.select("G", "DIRECT").unwrap();
    c.eq("G on DIRECT, BLOCK on REJECT", exit(&core, &probe, &[("n1", &node)]).await, "REJECT".into());
    core.select("BLOCK", "DIRECT").unwrap();
    c.eq("G on DIRECT, BLOCK on DIRECT", exit(&core, &probe, &[("n1", &node)]).await, "DIRECT".into());
    core.select("G", "n1").unwrap();
    c.eq("G back on n1", exit(&core, &probe, &[("n1", &node)]).await, "n1".into());

    // The unreadable rule names a policy with no way to DIRECT at all. The
    // deciding group lists DIRECT but is on its proxy: carried, not refused
    // for what the group could do if it were switched.
    let yaml = format!(
        "proxies:\n  - {}\n\
         proxy-groups:\n  - {{name: G, type: select, proxies: [n1, DIRECT]}}\n\
         rules:\n  - RULE-SET,missing,REJECT\n  - MATCH,G\n",
        node.node("n1")
    );
    let meta = core.import_profile(None, None, Some(yaml)).await.unwrap();
    core.activate_profile(&meta.id).await.unwrap();
    c.eq("past a rule that names REJECT, G on n1", exit(&core, &probe, &[("n1", &node)]).await, "n1".into());
    core.select("G", "DIRECT").unwrap();
    c.eq("past a rule that names REJECT, G on DIRECT", exit(&core, &probe, &[("n1", &node)]).await, "REJECT".into());
    core.shutdown().await;
    c.done();
}

/// DIRECT where the user wrote it stays DIRECT.
#[tokio::test]
async fn p5_01_direct_written_by_the_user_stays_direct() {
    let (a, b) = (Probe::new().await, Probe::new().await);
    let dir = TempDir::new("p5-01-explicit");
    let core = start(&dir, json!({})).await;
    let mut c = Check::default();
    // A rule before the unreadable one, and an unreadable one that names
    // DIRECT itself.
    let yaml = format!(
        "proxy-groups:\n  - {{name: PROXY, type: select, proxies: [REJECT, DIRECT]}}\n\
         rules:\n  - DST-PORT,{},DIRECT\n  - RULE-SET,missing,PROXY\n  - MATCH,DIRECT\n",
        a.port
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    c.eq("a DIRECT rule before the unreadable one", exit(&core, &a, &[]).await, "DIRECT".into());
    c.eq("after the unreadable one", exit(&core, &b, &[]).await, "REJECT".into());
    let yaml = "rules:\n  - RULE-SET,missing,DIRECT\n  - MATCH,DIRECT\n";
    let meta = core.import_profile(None, None, Some(yaml.into())).await.unwrap();
    core.activate_profile(&meta.id).await.unwrap();
    c.eq("the unreadable rule names DIRECT", exit(&core, &b, &[]).await, "DIRECT".into());
    core.shutdown().await;
    c.done();
}

// --------------------------- 03: saved selections and nested groups

fn provider_body(nodes: &[(&str, &Socks)]) -> String {
    let list: Vec<String> = nodes.iter().map(|(name, s)| format!("  - {}", s.node(name))).collect();
    format!("proxies:\n{}\n", list.join("\n"))
}

/// Reproduction one: the saved node goes away with a provider update, the
/// group lands on its first member, a nested group that is on DIRECT.
#[tokio::test]
async fn p5_03_a_saved_node_that_went_away_does_not_end_on_direct_through_a_nested_group() {
    let probe = Probe::new().await;
    let (s1, s2) = (Socks::new().await, Socks::new().await);
    let nodes = [("n1", &s1), ("n2", &s2)];
    let server = Subscription::new(&provider_body(&nodes)).await;
    let dir = TempDir::new("p5-03-nested");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxy-providers:\n  p: {{type: http, url: \"{}\", interval: 0}}\n\
         proxy-groups:\n  - {{name: G, type: select, proxies: [BACKUP], use: [p], on-failure: reject}}\n\
         \x20 - {{name: BACKUP, type: select, proxies: [DEEPER, n-fixed]}}\n\
         \x20 - {{name: DEEPER, type: select, proxies: [DIRECT]}}\n\
         proxies:\n  - {}\n\
         rules:\n  - MATCH,G\n",
        server.url,
        s2.node("n-fixed")
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    assert_eq!(group(&core, "G").members, ["BACKUP", "n1", "n2"]);
    let mut c = Check::default();
    core.select("G", "n1").unwrap();
    c.eq("the saved node", exit(&core, &probe, &nodes).await, "n1".into());

    // The provider drops n1.
    server.serve(200, &provider_body(&[("n2", &s2)]));
    crate::providers::update_now(&core, "p").await.unwrap();
    assert_eq!(group(&core, "G").members, ["BACKUP", "n2"]);
    c.eq("n1 gone, on-failure reject", exit(&core, &probe, &nodes).await, "REJECT".into());
    c.eq("n1 gone: shown as waiting for a choice", shown(&core, "G"), row("needs-choice", "BACKUP", "REJECT", Some("n1"), false));
    c.eq("n1 gone: BACKUP itself is as the profile wrote it", shown(&core, "BACKUP"), row("ok", "DEEPER", "DIRECT", None, false));

    // The same after a restart, from the saved selection.
    let settings = core.settings();
    core.shutdown().await;
    drop(core);
    let core = start(&dir, json!({ "activeProfile": settings.active_profile, "selected": settings.selected })).await;
    assert_eq!(core.blocked(), None);
    c.eq("n1 gone, after a restart", exit(&core, &probe, &nodes).await, "REJECT".into());
    c.eq("after a restart: shown", shown(&core, "G"), row("needs-choice", "BACKUP", "REJECT", Some("n1"), false));

    // Going direct is the user's to allow, and to choose.
    core.set_group_failure("G", OnFailure::Direct).await.unwrap();
    c.eq("n1 gone, on-failure direct (user)", exit(&core, &probe, &nodes).await, "DIRECT".into());
    c.eq("on-failure direct: shown as direct by policy", shown(&core, "G"), row("needs-choice", "BACKUP", "DIRECT", Some("n1"), true));
    core.set_group_failure("G", OnFailure::Reject).await.unwrap();
    c.eq("n1 gone, on-failure reject again", exit(&core, &probe, &nodes).await, "REJECT".into());
    core.select("G", "BACKUP").unwrap();
    c.eq("the user picks BACKUP, which is on DIRECT", exit(&core, &probe, &nodes).await, "DIRECT".into());
    c.eq("the user picked: shown", shown(&core, "G"), row("ok", "BACKUP", "DIRECT", None, false));
    core.select("G", "n2").unwrap();
    c.eq("the user picks n2", exit(&core, &probe, &nodes).await, "n2".into());
    core.shutdown().await;
    c.done();
}

/// Reproduction two: the saved node is still a node of the profile, but
/// the group's filter no longer lets it in.
#[tokio::test]
async fn p5_03_a_saved_node_the_filter_excludes_is_not_used_through_the_registry() {
    let probe = Probe::new().await;
    let (hk, us) = (Socks::new().await, Socks::new().await);
    let nodes = [("HK 1", &hk), ("US 1", &us)];
    let mut c = Check::default();
    for (what, group_line) in [
        ("filter", "{name: G, type: select, proxies: [DIRECT], use: [p], filter: HK}"),
        ("exclude-filter", "{name: G, type: select, proxies: [DIRECT], use: [p], exclude-filter: US}"),
        ("include-all with a filter", "{name: G, type: select, proxies: [DIRECT], include-all: true, filter: HK}"),
    ] {
        let dir = TempDir::new("p5-03-filter");
        let yaml = format!(
            "proxy-providers:\n  p:\n    type: inline\n    payload:\n      - {}\n      - {}\n\
             proxy-groups:\n  - {group_line}\n\
             \x20 - {{name: OTHER, type: select, proxies: [US 1]}}\n\
             rules:\n  - MATCH,G\n",
            hk.node("HK 1"),
            us.node("US 1")
        );
        let id = seed(&dir, &yaml);
        let core = start(&dir, json!({ "activeProfile": id, "selected": { id.clone(): { "G": "US 1" } } })).await;
        assert_eq!(core.blocked(), None, "{what}");
        assert_eq!(group(&core, "G").members, ["DIRECT", "HK 1"], "{what}");
        c.eq(&format!("{what}: saved US 1, no longer a member"), exit(&core, &probe, &nodes).await, "REJECT".into());
        c.eq(&format!("{what}: shown"), shown(&core, "G"), row("needs-choice", "US 1", "REJECT", Some("US 1"), false));
        c.eq(&format!("{what}: the node itself still works where it is a member"), shown(&core, "OTHER"), row("ok", "US 1", "US 1", None, false));
        core.select("G", "HK 1").unwrap();
        c.eq(&format!("{what}: the user picks HK 1"), exit(&core, &probe, &nodes).await, "HK 1".into());
        core.shutdown().await;
    }
    c.done();
}

/// A filter that is not a regular expression must not let every node in.
#[tokio::test]
async fn p5_03_a_filter_that_cannot_be_read_does_not_widen_the_group() {
    let probe = Probe::new().await;
    let (hk, us) = (Socks::new().await, Socks::new().await);
    let nodes = [("HK 1", &hk), ("US 1", &us)];
    let mut c = Check::default();
    for (what, keys, members) in [
        // What the user meant: only US nodes / everything but HK nodes.
        ("filter", "filter: 'US('", vec![]),
        ("exclude-filter", "exclude-filter: 'HK['", vec![]),
        ("one of two filters", "filter: 'US(`US'", vec!["US 1"]),
    ] {
        let dir = TempDir::new("p5-03-regex");
        let core = start(&dir, json!({})).await;
        let yaml = format!(
            "proxy-providers:\n  p:\n    type: inline\n    payload:\n      - {}\n      - {}\n\
             proxy-groups:\n  - {{name: G, type: select, use: [p], {keys}}}\n\
             rules:\n  - MATCH,G\n",
            hk.node("HK 1"),
            us.node("US 1")
        );
        core.import_profile(None, None, Some(yaml)).await.unwrap();
        c.eq(&format!("{what}: members"), group(&core, "G").members.clone(), members.iter().map(|m| m.to_string()).collect());
        let want = members.first().copied().unwrap_or("REJECT");
        c.eq(&format!("{what}: exit"), exit(&core, &probe, &nodes).await, want.to_string());
        core.shutdown().await;
    }
    // The same for a provider's own filter.
    let dir = TempDir::new("p5-03-regex-provider");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxy-providers:\n  p:\n    type: inline\n    exclude-filter: 'HK['\n    payload:\n      - {}\n      - {}\n\
         proxy-groups:\n  - {{name: G, type: select, use: [p]}}\n\
         rules:\n  - MATCH,G\n",
        hk.node("HK 1"),
        us.node("US 1")
    );
    match core.import_profile(None, None, Some(yaml)).await {
        Ok(_) => {
            c.eq("provider exclude-filter: members", group(&core, "G").members.clone(), Vec::<String>::new());
            c.eq("provider exclude-filter: exit", exit(&core, &probe, &nodes).await, "REJECT".into());
        }
        // Refused as a whole (nothing in it can carry a connection) is as good.
        Err(e) => assert!(!e.message().is_empty()),
    }
    core.shutdown().await;
    c.done();
}

/// Provider updates while a selection is saved: the node goes away, comes
/// back under another name, comes back under its own.
#[tokio::test]
async fn p5_03_provider_updates_keep_the_group_inside_its_members() {
    let probe = Probe::new().await;
    let (s1, s2, s3) = (Socks::new().await, Socks::new().await, Socks::new().await);
    let nodes = [("n1", &s1), ("n2", &s2), ("n3", &s3), ("n2 renamed", &s2)];
    let server = Subscription::new(&provider_body(&[("n1", &s1), ("n2", &s2)])).await;
    let dir = TempDir::new("p5-03-updates");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxy-providers:\n  p: {{type: http, url: \"{}\", interval: 0}}\n\
         proxy-groups:\n  - {{name: G, type: select, use: [p]}}\n\
         \x20 - {{name: TOP, type: select, proxies: [G, DIRECT]}}\n\
         rules:\n  - MATCH,TOP\n",
        server.url
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    let mut c = Check::default();
    core.select("G", "n2").unwrap();
    c.eq("saved n2", exit(&core, &probe, &nodes).await, "n2".into());

    // Renamed by the provider: the saved name is gone. The group's first
    // member is a proxy node, so it carries on there, and says so.
    server.serve(200, &provider_body(&[("n1", &s1), ("n2 renamed", &s2), ("n3", &s3)]));
    crate::providers::update_now(&core, "p").await.unwrap();
    c.eq("n2 renamed: falls back to the first member", exit(&core, &probe, &nodes).await, "n1".into());
    c.eq("n2 renamed: shown as standing in", shown(&core, "G"), row("ok", "n1", "n1", Some("n2"), false));
    c.eq("n2 renamed: the group above is not disturbed", shown(&core, "TOP"), row("ok", "G", "n1", None, false));

    // The saved name is back: the saved choice applies again.
    server.serve(200, &provider_body(&[("n1", &s1), ("n2", &s2), ("n3", &s3)]));
    crate::providers::update_now(&core, "p").await.unwrap();
    c.eq("n2 back", exit(&core, &probe, &nodes).await, "n2".into());
    c.eq("n2 back: shown", shown(&core, "G"), row("ok", "n2", "n2", None, false));

    // Every node the group had is replaced: nothing of the old registry is used.
    server.serve(200, &provider_body(&[("n3", &s3)]));
    crate::providers::update_now(&core, "p").await.unwrap();
    c.eq("only n3 left: members", group(&core, "G").members.clone(), vec!["n3".to_string()]);
    c.eq("only n3 left", exit(&core, &probe, &nodes).await, "n3".into());
    core.shutdown().await;
    c.done();
}

/// Groups that contain each other: the reference that was cut to break the
/// circle is not followed through the registry either.
#[tokio::test]
async fn p5_03_a_circle_between_groups_is_not_entered_through_the_first_member() {
    let probe = Probe::new().await;
    let node = Socks::new().await;
    let dir = TempDir::new("p5-03-circle");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxies:\n  - {}\n\
         proxy-groups:\n  - {{name: A, type: select, proxies: [B, DIRECT]}}\n\
         \x20 - {{name: B, type: select, proxies: [C, n1]}}\n\
         \x20 - {{name: C, type: select, proxies: [A, DIRECT]}}\n\
         rules:\n  - DST-PORT,{},C\n  - MATCH,A\n",
        node.node("n1"),
        dead_port()
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    let rt = core.dispatcher.runtime.load_full();
    let members = |name: &str| rt.registry.group(name).unwrap().members.clone();
    let mut c = Check::default();
    c.eq("the circle is cut once", (members("A"), members("B"), members("C")), (vec!["B".into(), "DIRECT".into()], vec!["C".into(), "n1".into()], vec!["DIRECT".to_string()]));
    // C lost its first member (A) and has only DIRECT left: nobody chose
    // that, so C refuses, and so does everything that ends there.
    c.eq("A → B → C, whose first member was cut", exit(&core, &probe, &[("n1", &node)]).await, "REJECT".into());
    core.select("B", "n1").unwrap();
    c.eq("B switched to n1", exit(&core, &probe, &[("n1", &node)]).await, "n1".into());
    core.select("B", "C").unwrap();
    core.select("C", "DIRECT").unwrap();
    c.eq("the user puts C on DIRECT", exit(&core, &probe, &[("n1", &node)]).await, "DIRECT".into());
    core.shutdown().await;
    c.done();
}
