//! P5 item 05, through the core's own glue: a `nameserver-policy` whose rule
//! set is not loaded or does not exist must not send names to the ordinary
//! servers. Made-up profiles, loopback DNS servers that record what they are
//! asked, a loopback HTTP server for the rule set.

use ferry_dns::DomainSets;

use super::*;

async fn get(core: &Arc<Core>, path: &str) -> serde_json::Value {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = crate::api::serve(core.clone(), listener);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let body = client.get(format!("{base}{path}")).bearer_auth(&core.secret).send().await.unwrap().bytes().await.unwrap();
    server.abort();
    serde_json::from_slice(&body).unwrap()
}

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The reviewer's case with a rule set that is still being downloaded, for
/// each choice of `on-policy-unavailable`: which server sees a name of the
/// set before it loads, and that after the load (in place, no reload) every
/// name goes where the policy says, whatever was answered before.
#[tokio::test]
async fn a_rule_set_that_has_not_loaded_keeps_its_names_from_the_ordinary_servers() {
    for choice in ["", "reject", "policy", "skip"] {
        let (ordinary, dedicated) = (FakeDns::answering("192.0.2.1").await, FakeDns::answering("192.0.2.2").await);
        let list = Subscription::new("not yet").await;
        list.serve(500, "not yet");
        let dir = TempDir::new("dns-unloaded-set");
        let core = start(&dir, json!({})).await;
        let key = if choice.is_empty() { String::new() } else { format!("  on-policy-unavailable: {choice}\n") };
        let yaml = format!(
            "dns:\n  nameserver: ['{ordinary}']\n{key}  nameserver-policy:\n    'rule-set:slow': '{dedicated}'\n\
             rule-providers:\n  slow: {{type: http, behavior: domain, url: '{url}', interval: 86400}}\nrules:\n  - MATCH,DIRECT\n",
            ordinary = ordinary.udp(),
            dedicated = dedicated.tcp(),
            url = list.url,
        );
        core.import_profile(None, None, Some(yaml)).await.unwrap();
        let codes: Vec<&str> = core.dns_state.lock().findings.iter().map(|p| p.code).collect();
        assert_eq!(codes, ["domain-set-pending"], "{choice}: the key itself is known, the set is pending");
        assert_eq!(core.dns.unavailable_sets(), ["rule-set:slow"], "{choice}");

        let inside = core.dns.resolve("a.inset.test").await;
        let outside = core.dns.resolve("plain.test").await;
        match choice {
            "policy" => {
                assert_eq!(inside.unwrap(), addrs(&["192.0.2.2"]));
                assert_eq!(outside.unwrap(), addrs(&["192.0.2.2"]), "may be in the set: taken to be");
                assert!(ordinary.names().is_empty(), "{choice}: {:?}", ordinary.names());
            }
            "skip" => {
                // What Ferry did before: the ordinary server sees the name.
                assert_eq!(inside.unwrap(), addrs(&["192.0.2.1"]));
                assert_eq!(outside.unwrap(), addrs(&["192.0.2.1"]));
                assert_eq!(ordinary.names(), ["a.inset.test", "plain.test"]);
                assert!(dedicated.names().is_empty());
            }
            _ => {
                let err = inside.unwrap_err();
                assert!(err.to_string().contains("rule-set:slow"), "{choice}: {err}");
                assert!(outside.is_err(), "{choice}");
                assert!(
                    ordinary.names().is_empty() && dedicated.names().is_empty(),
                    "{choice}: ordinary {:?}, dedicated {:?}",
                    ordinary.names(),
                    dedicated.names()
                );
                let view = get(&core, "/ferry/dns").await;
                assert_eq!(view["policy"]["onUnavailable"], "reject");
                assert_eq!(view["policy"]["unavailableSets"], json!(["rule-set:slow"]));
                assert_eq!(view["policy"]["withheld"], 2);
                assert!(view["policy"]["lastWithheld"].as_str().unwrap().contains("plain.test"), "{view}");
                assert_eq!(view["config"]["onPolicyUnavailable"], "reject");
                let state = core.features().dns.unwrap();
                assert_eq!(state.state, crate::features::Phase::Degraded);
                assert!(state.reason.unwrap_or_default().contains("rule-set:slow"));
            }
        }

        // The download succeeds on a retry; the set is filled in place.
        let (ordinary_before, dedicated_before) = (ordinary.names().len(), dedicated.names().len());
        list.serve(200, "payload:\n  - '+.inset.test'\n");
        until("the rule set to load", || core.dns.unavailable_sets().is_empty()).await;
        assert_eq!(core.dns.resolve("a.inset.test").await.unwrap(), addrs(&["192.0.2.2"]), "{choice}");
        assert_eq!(core.dns.resolve("plain.test").await.unwrap(), addrs(&["192.0.2.1"]), "{choice}");
        assert_eq!(ordinary.names()[ordinary_before..], ["plain.test"], "{choice}");
        assert_eq!(dedicated.names()[dedicated_before..], ["a.inset.test"], "{choice}");
        assert!(dedicated.seen.lock().iter().all(|(_, _, tcp)| *tcp), "{choice}");
        // The note about the pending set is gone, and with it the degraded state.
        assert!(core.dns_warnings().is_empty(), "{choice}: {:?}", core.dns_warnings());
        let view = get(&core, "/ferry/dns").await;
        assert_eq!(view["policy"]["unavailableSets"], json!([]), "{choice}");
        assert_eq!(view["findings"], json!([]), "{choice}");
        assert_eq!(core.features().dns.unwrap().state, crate::features::Phase::Effective, "{choice}");
        core.shutdown().await;
    }
}

/// A set that does not exist (a rule provider the profile does not have, a
/// GEOSITE category the data does not have) never becomes available: its
/// policy fails closed for good, and the finding says so.
#[tokio::test]
async fn a_set_that_does_not_exist_fails_closed_and_says_so() {
    let (ordinary, dedicated) = (FakeDns::answering("192.0.2.1").await, FakeDns::answering("192.0.2.2").await);
    let dir = TempDir::new("dns-missing-set");
    std::fs::write(dir.0.join(crate::geosite::FILE), crate::geosite::encode::file(&[("testsite", &[(2, "geo.test", &[])])])).unwrap();
    let core = start(&dir, json!({})).await;
    for key in ["rule-set:nope", "geosite:nosuch"] {
        let yaml = format!(
            "dns:\n  nameserver: ['{}']\n  nameserver-policy:\n    '+.first.test': '{}'\n    '{key}': '{}'\nrules:\n  - MATCH,DIRECT\n",
            ordinary.udp(),
            ordinary.udp(),
            dedicated.udp()
        );
        let meta = core.import_profile(Some(key.into()), None, Some(yaml)).await.unwrap();
        core.activate_profile(&meta.id).await.unwrap();
        let codes: Vec<&str> = core.dns_state.lock().findings.iter().map(|p| p.code).collect();
        assert_eq!(codes, ["domain-set-missing"], "{key}");
        assert!(core.dns_warnings()[0].contains("on-policy-unavailable"), "{:?}", core.dns_warnings());
        let before = ordinary.names().len();
        assert!(core.dns.resolve("x.corp.test").await.is_err(), "{key}");
        // A key written before the set is not affected.
        assert_eq!(core.dns.resolve("x.first.test").await.unwrap(), addrs(&["192.0.2.1"]), "{key}");
        assert_eq!(ordinary.names()[before..], ["x.first.test"], "{key}");
        assert!(dedicated.names().is_empty(), "{key}");
        assert_eq!(core.dns.unavailable_sets(), [key]);
    }
    core.shutdown().await;
}

/// The hooks the core hands to the DNS layer: three answers, and a revision
/// that moves when a rule set is (re)loaded.
#[test]
fn the_cores_sets_say_cannot_tell_for_what_is_not_there() {
    let profile = Profile::parse(
        "dns:\n  nameserver: [192.0.2.1]\n  nameserver-policy:\n    'rule-set:names': 192.0.2.2\n    'rule-set:ranges': 192.0.2.3\n    'geosite:testsite': 192.0.2.4\n",
    )
    .unwrap();
    let plan = crate::dns::plan(Some(&profile)).unwrap();
    let names = Arc::new(crate::rules::RuleSet::new("names", "domain"));
    let ranges = Arc::new(crate::rules::RuleSet::new("ranges", "ipcidr"));
    let unrelated = Arc::new(crate::rules::RuleSet::new("unrelated", "domain"));
    let rule_sets: HashMap<String, Arc<crate::rules::RuleSet>> =
        [("names", &names), ("ranges", &ranges), ("unrelated", &unrelated)].into_iter().map(|(n, s)| (n.to_string(), s.clone())).collect();
    let sets = crate::dns::Sets::new(&plan, &rule_sets, &HashMap::new());

    // Not loaded, not there: cannot tell.
    assert_eq!(sets.rule_set("names", "a.inset.test"), None);
    assert_eq!(sets.rule_set("ranges", "a.inset.test"), None);
    assert_eq!(sets.rule_set("nope", "a.inset.test"), None);
    assert_eq!(sets.geosite("testsite", "geo.test"), None, "no GEOSITE data");
    assert_eq!(sets.revision(), 0);
    let pending: Vec<String> = crate::dns::pending_notes(&plan, &rule_sets, true).into_iter().map(|p| p.message).collect();
    assert_eq!(pending.len(), 3, "{pending:?}");
    assert!(pending.iter().all(|m| m.contains("on-policy-unavailable: reject")), "{pending:?}");

    // Loaded: yes or no, and the revision says that something changed.
    crate::loader::fill_from_bytes(&names, b"payload:\n  - '+.inset.test'\n", None, None).unwrap();
    assert_eq!(sets.rule_set("names", "a.inset.test"), Some(true));
    assert_eq!(sets.rule_set("names", "plain.test"), Some(false));
    assert_eq!(sets.revision(), 1);
    crate::loader::fill_from_bytes(&ranges, b"payload:\n  - 10.0.0.0/8\n", None, None).unwrap();
    assert_eq!(sets.rule_set("ranges", "a.inset.test"), Some(false), "address ranges hold no name, for certain");
    assert_eq!(sets.revision(), 2);
    // An update of the content moves it again; a set the DNS section does
    // not name does not.
    crate::loader::fill_from_bytes(&names, b"payload:\n  - '+.other.test'\n", None, None).unwrap();
    assert_eq!(sets.rule_set("names", "a.inset.test"), Some(false));
    assert_eq!(sets.revision(), 3);
    crate::loader::fill_from_bytes(&unrelated, b"payload:\n  - '+.x.test'\n", None, None).unwrap();
    assert_eq!(sets.revision(), 3);
}

/// `respect-rules` (checked, not changed here): DNS traffic is routed by the
/// same rule engine as any connection, so a rule set that is not loaded in
/// front of a rule that says DIRECT refuses the query instead of sending it
/// directly.
#[tokio::test]
async fn respect_rules_does_not_send_a_query_directly_past_a_rule_set_that_is_not_loaded() {
    let socks = Socks::new().await;
    let main = FakeDns::answering("192.0.2.1").await;
    let ps = FakeDns::answering("127.0.0.1").await;
    let list = Subscription::new("not yet").await;
    list.serve(500, "not yet");
    let dir = TempDir::new("dns-respect-pending");
    let core = start(&dir, json!({})).await;
    let yaml = format!(
        "proxies:\n  - {{name: NODE, type: socks5, server: 127.0.0.1, port: {sp}}}\n\
         dns:\n  respect-rules: true\n  nameserver: ['{main}']\n  proxy-server-nameserver: ['{ps}']\n\
         rule-providers:\n  slow: {{type: http, behavior: classical, url: '{url}', interval: 86400}}\n\
         rules:\n  - RULE-SET,slow,NODE\n  - MATCH,DIRECT\n",
        sp = socks.port,
        main = main.tcp(),
        ps = ps.udp(),
        url = list.url,
    );
    core.import_profile(None, None, Some(yaml)).await.unwrap();
    let err = core.dns.resolve("a.test").await.unwrap_err();
    assert!(err.to_string().contains("被拒绝"), "{err}");
    assert!(main.names().is_empty(), "the nameserver was asked directly: {:?}", main.names());
    assert!(socks.targets().is_empty());

    // The rule set loads and holds the nameserver's port: through the node.
    list.serve(200, &format!("payload:\n  - DST-PORT,{}\n", main.port));
    let mut answered = None;
    for _ in 0..200 {
        if let Ok(found) = core.dns.resolve("b.test").await {
            answered = Some(found);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(answered, Some(addrs(&["192.0.2.1"])), "the query never went through after the rule set loaded");
    assert!(socks.targets().contains(&format!("127.0.0.1:{}", main.port)), "{:?}", socks.targets());
    assert!(main.seen.lock().iter().all(|(name, ..)| name == "b.test"), "{:?}", main.names());
    core.shutdown().await;
}
