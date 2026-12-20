use super::*;
use crate::loader::{self, LoadContext, Loaded};
use ferry_common::Dialer;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ferry-prov-{tag}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Load<'a> {
    dir: &'a Path,
    selected: HashMap<String, String>,
    fetched: Option<&'a Fetched>,
    previous: Option<&'a Registry>,
}

impl<'a> Load<'a> {
    fn new(dir: &'a Path) -> Self {
        Load { dir, selected: HashMap::new(), fetched: None, previous: None }
    }

    fn run(&self, yaml: &str) -> Loaded {
        let profile = Profile::parse(yaml).unwrap();
        let none = HashMap::new();
        loader::load(
            &profile,
            &LoadContext {
                dir: self.dir,
                dialer: Dialer::system(), direct_dialer: None, dns_geosite: &[],
                geoip: None,
                selected: &self.selected,
                extra_rules: &[],
                on_failure: &none,
                fetched: self.fetched,
                previous: self.previous,
            },
        )
    }
}

fn ss(name: &str, port: u16) -> String {
    format!("{{name: \"{name}\", type: ss, server: 127.0.0.1, port: {port}, cipher: aes-128-gcm, password: p}}")
}

const NAMES: &str = r#"
proxies:
  - {name: hk-1, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: p}
proxy-providers:
  inline-a:
    type: inline
    filter: "HK|JP"
    override: {additional-prefix: "A-", udp: true}
    payload:
      - {name: HK, type: ss, server: 127.0.0.1, port: 2, cipher: aes-128-gcm, password: p}
      - {name: JP, type: made-up-protocol, server: s, port: 3}
      - {name: US, type: ss, server: 127.0.0.1, port: 4, cipher: aes-128-gcm, password: p}
  inline-b:
    type: inline
    payload:
      - {name: hk-1, type: ss, server: 127.0.0.1, port: 5, cipher: aes-128-gcm, password: p}
      - {name: PROXY, type: ss, server: 127.0.0.1, port: 6, cipher: aes-128-gcm, password: p}
      - {name: dup, type: ss, server: 127.0.0.1, port: 7, cipher: aes-128-gcm, password: p}
      - {name: dup, type: ss, server: 127.0.0.1, port: 8, cipher: aes-128-gcm, password: p}
      - {name: sock, type: socks5, server: 127.0.0.1, port: 9}
      - {name: broken, type: ss, server: 127.0.0.1, port: [1]}
      - not-a-map
  empty: {type: inline, payload: []}
  outside: {type: file, path: ../outside.yaml}
proxy-groups:
  - {name: PROXY, type: select, use: [inline-a, inline-b, nowhere], proxies: [hk-1]}
  - {name: ONLY-B, type: url-test, use: [inline-b], filter: "dup|sock", exclude-type: "socks5"}
  - {name: ALL, type: select, include-all-providers: true, exclude-filter: "dup"}
  - {name: EMPTY, type: fallback, use: [empty]}
rules:
  - MATCH,PROXY
"#;

#[test]
fn provider_nodes_get_names_of_their_own_and_join_groups_through_filters() {
    let dir = temp_dir("names");
    let loaded = Load::new(&dir).run(NAMES);
    let reg = &loaded.runtime.registry;
    let names: Vec<(&str, Vec<&str>)> =
        reg.providers.iter().map(|p| (p.name.as_str(), p.nodes.iter().map(String::as_str).collect())).collect();
    // Providers in name order; names taken by the profile, a group or an
    // earlier node get the provider's name, then a number.
    assert_eq!(
        names,
        [
            ("empty", vec![]),
            ("inline-a", vec!["A-HK", "A-JP"]),
            ("inline-b", vec!["hk-1 (inline-b)", "PROXY (inline-b)", "dup", "dup (inline-b)", "sock", "broken"]),
            ("outside", vec![]),
        ]
    );
    assert!(reg.unavailable("A-JP").unwrap().contains("made-up-protocol"), "unsupported: listed, never direct");
    assert!(reg.unavailable("broken").unwrap().contains("无法解析"));
    assert!(reg.provider("outside").unwrap().load_error.as_ref().unwrap().contains("数据目录之外"));
    assert!(loaded.warnings.iter().any(|w| w.contains("改名")), "{:?}", loaded.warnings);
    assert!(loaded.warnings.iter().any(|w| w.contains("没有名字或格式不对")));
    assert_eq!(reg.provider("inline-a").unwrap().source, "inline");

    let proxy = reg.group("PROXY").unwrap();
    let unusable: Vec<&str> = proxy.unavailable.iter().map(|(n, _)| n.as_str()).collect();
    assert!(unusable.contains(&"A-JP") && unusable.contains(&"nowhere") && unusable.contains(&"broken"), "{unusable:?}");
    let empty = reg.group("EMPTY").unwrap();
    assert!(empty.members.is_empty());
    assert_eq!(empty.unavailable[0].0, "节点集 empty");
    assert_eq!(reg.group_status("EMPTY").unwrap().state, "empty");

    #[cfg(feature = "full")]
    {
        assert_eq!(
            proxy.members,
            ["hk-1", "A-HK", "hk-1 (inline-b)", "PROXY (inline-b)", "dup", "dup (inline-b)", "sock"],
            "listed members first, then each provider's"
        );
        assert_eq!(reg.group("ONLY-B").unwrap().members, ["dup", "dup (inline-b)"], "filter and exclude-type");
        assert_eq!(reg.group("ALL").unwrap().members, ["A-HK", "hk-1 (inline-b)", "PROXY (inline-b)", "sock"]);
        assert_eq!(reg.provider("inline-b").unwrap().usable, 5);
        assert!(reg.group(crate::proxies::GLOBAL).unwrap().members.contains(&"dup (inline-b)".to_string()));
        assert!(loaded.blocking.is_none());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn http_providers_load_from_what_was_downloaded_else_the_cache_else_nothing() {
    let dir = temp_dir("http");
    let url = "http://127.0.0.1:1/p.yaml";
    let yaml = format!(
        "proxy-providers:\n  p: {{type: http, url: \"{url}\", interval: 3600}}\n\
         proxy-groups:\n  - {{name: G, type: select, use: [p]}}\nrules:\n  - MATCH,G\n"
    );
    let path = cache_path(&dir, "p", url);
    assert!(path.starts_with(dir.join("providers")));
    assert_ne!(path, cache_path(&dir, "p", "http://other.test/p.yaml"), "the URL is part of the cache name");
    assert_ne!(cache_path(&dir, "a/b", url), cache_path(&dir, "a_b", url), "unsafe names are hashed apart");

    // Nothing cached, first download failed: no nodes, and nothing else
    // can carry a connection, so the profile is blocking.
    let failed = Fetched { bodies: HashMap::new(), errors: [(path.clone(), "连接被拒绝".to_string())].into_iter().collect() };
    let mut load = Load::new(&dir);
    load.fetched = Some(&failed);
    let loaded = load.run(&yaml);
    let p = &loaded.runtime.registry.providers[0];
    assert_eq!((p.source, p.nodes.len()), ("none", 0));
    assert!(p.load_error.as_ref().unwrap().contains("首次下载失败"));
    let why = loaded.blocking.unwrap();
    assert!(why.contains("节点集") && why.contains("首次下载失败"), "{why}");

    // Downloaded for this load: used, and to be cached once running.
    let body = format!("proxies:\n  - {}\n  - {}\n", ss("n1", 1), ss("n2", 2));
    let fetched = Fetched { bodies: [(path.clone(), body.clone().into_bytes())].into_iter().collect(), errors: HashMap::new() };
    load.fetched = Some(&fetched);
    let loaded = load.run(&yaml);
    let p = &loaded.runtime.registry.providers[0];
    assert_eq!((p.source, p.nodes.clone()), ("download", vec!["n1".to_string(), "n2".to_string()]));
    assert_eq!(loaded.cache_writes, [(path.clone(), body.clone().into_bytes())]);
    assert!(!path.exists(), "not written by the loader");
    #[cfg(feature = "full")]
    assert!(loaded.blocking.is_none());

    // From the cache, as after a restart.
    persist(&loaded.cache_writes);
    let loaded = Load::new(&dir).run(&yaml);
    let p = &loaded.runtime.registry.providers[0];
    assert_eq!((p.source, p.nodes.len()), ("cache", 2));
    assert_eq!(p.content_hash, Some(stable_hash(body.as_bytes())));
    assert!(loaded.cache_writes.is_empty());

    // A download that cannot be used does not replace the cache.
    let bad = Fetched { bodies: [(path.clone(), b"<html>login</html>".to_vec())].into_iter().collect(), errors: HashMap::new() };
    load.fetched = Some(&bad);
    let loaded = load.run(&yaml);
    let p = &loaded.runtime.registry.providers[0];
    assert_eq!((p.source, p.nodes.len()), ("cache", 2));
    assert!(p.load_error.as_ref().unwrap().contains("网页"));
    assert!(loaded.cache_writes.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn provider_content_is_clash_yaml_and_link_lists_are_refused_clearly() {
    assert_eq!(parse_content(b"proxies:\n  - {name: a, type: ss}\n").unwrap().len(), 1);
    assert_eq!(parse_content("\u{feff}proxies: []\n".as_bytes()).unwrap().len(), 0);
    assert!(parse_content(b"").unwrap().is_empty());
    for (body, says) in [
        (&b"ss://YWVzLTEyOC1nY206cA@1.2.3.4:8388#hk\nvmess://eyJ2IjoyfQ==\n"[..], "分享链接"),
        (&b"c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0dGemMzZHZjbVJBWlhoaGJYQnNaUzVqYjIwNk9ETTRPQT09I2hr"[..], "分享链接"),
        (&b"<html>expired</html>"[..], "网页"),
        (&b"rules:\n  - MATCH,DIRECT\n"[..], "proxies"),
        (&b"proxies: 3\n"[..], "不是列表"),
        (&b"{{{"[..], "YAML"),
    ] {
        let e = parse_content(body).unwrap_err();
        assert!(e.contains(says), "{e}");
    }
    assert_eq!(unique_name("a", "p", |_| false), "a");
    assert_eq!(unique_name("a", "p", |n| n == "a"), "a (p)");
    assert_eq!(unique_name("a", "p", |n| n == "a" || n == "a (p)" || n == "a (p) 2"), "a (p) 3");
}

#[test]
fn health_checks_are_read_from_the_provider() {
    let dir = temp_dir("hc");
    let loaded = Load::new(&dir).run(
        "proxy-providers:\n  p:\n    type: inline\n    payload: []\n    health-check: {enable: true, url: 'http://x.test/', interval: 2, expected-status: '200/204', timeout: 1500}\n  \
         q:\n    type: inline\n    payload: []\n    health-check: {enable: true, expected-status: 'abc'}\n  \
         r: {type: inline, payload: [], health-check: {enable: false, url: 'http://x.test/'}}\nrules:\n  - MATCH,DIRECT\n",
    );
    let reg = &loaded.runtime.registry;
    let p = reg.provider("p").unwrap().health.clone().unwrap();
    assert_eq!((p.url.as_str(), p.interval.as_secs(), p.timeout.as_millis(), p.lazy), ("http://x.test/", 10, 1500, true));
    let expected = p.expected.unwrap();
    assert!(expected.contains(204) && expected.contains(200) && !expected.contains(201));
    let q = reg.provider("q").unwrap().health.clone().unwrap();
    assert!(q.expected.is_none() && q.url == crate::proxies::DEFAULT_TEST_URL);
    assert!(loaded.warnings.iter().any(|w| w.contains("expected-status")));
    assert!(reg.provider("r").unwrap().health.is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What carries over when the same profile is built again (a provider
/// update), and the saved choices that win over it.
#[cfg(feature = "full")]
#[test]
fn a_rebuild_keeps_choices_test_results_and_saved_selections() {
    let dir = temp_dir("carry");
    let yaml = |nodes: &[&str]| {
        let list: Vec<String> = nodes.iter().enumerate().map(|(i, n)| format!("      - {}", ss(n, i as u16 + 1))).collect();
        format!(
            "proxy-providers:\n  p:\n    type: inline\n    payload:\n{}\n\
             proxy-groups:\n  - {{name: SEL, type: select, use: [p]}}\n  - {{name: AUTO, type: url-test, use: [p]}}\n  \
             - {{name: SAVED, type: select, proxies: [DIRECT], use: [p]}}\n  - {{name: KEEP, type: select, use: [p]}}\nrules:\n  - MATCH,SEL\n",
            list.join("\n")
        )
    };
    let v1 = Load::new(&dir).run(&yaml(&["a", "b", "c"]));
    let reg1 = &v1.runtime.registry;
    reg1.group("SEL").unwrap().select("b");
    reg1.node("c").unwrap().record(42);
    reg1.group("AUTO").unwrap().restore_now("c");
    let status = reg1.provider("p").unwrap().status.clone();
    status.lock().last_error = Some("earlier".into());

    let mut load = Load::new(&dir);
    load.previous = Some(reg1);
    load.selected = [("SAVED".to_string(), "c".to_string()), ("KEEP".to_string(), "a".to_string())].into_iter().collect();
    let v2 = load.run(&yaml(&["c", "a", "b", "d"]));
    let reg2 = &v2.runtime.registry;
    assert_eq!(reg2.group("SEL").unwrap().now(), "b", "an unsaved choice survives the rebuild");
    assert_eq!(reg2.group("AUTO").unwrap().now(), "c", "so does an automatic group's");
    assert_eq!(reg2.node("c").unwrap().last_delay(), Some(42), "and the test results");
    assert_eq!(reg2.group("SAVED").unwrap().now(), "c", "a saved choice wins");
    assert!(Arc::ptr_eq(&reg2.provider("p").unwrap().status, &status), "the provider's history goes on");
    assert_eq!(reg2.group("SAVED").unwrap().members, ["DIRECT", "c", "a", "b", "d"]);

    // The update removed the saved node: the group must not fall back on
    // its first member when that is DIRECT. It stays on the missing node.
    let v3 = load.run(&yaml(&["a", "b"]));
    let reg3 = &v3.runtime.registry;
    let saved = reg3.group("SAVED").unwrap();
    assert_eq!(saved.now(), "c");
    // (P5 item 03 reworded the reason, which also covers a node that a
    // filter keeps out, and gave the state a name of its own: the group
    // waits for a choice. It used to read `member-failed`.)
    assert!(saved.unavailable.iter().any(|(n, why)| n == "c" && why.contains("不是这个组的成员")));
    let status = reg3.group_status("SAVED").unwrap();
    assert_eq!((status.state, status.exit.as_str()), ("needs-choice", "REJECT"));
    assert_eq!(status.wanted.map(|(name, _)| name).as_deref(), Some("c"));
    // Where the first member is a proxy, it starts there, standing in for
    // the saved choice (here still a member, so nothing to stand in for).
    assert_eq!(reg3.group("KEEP").unwrap().now(), "a");
    assert_eq!(reg3.group_status("KEEP").unwrap().wanted, None);
    // Without a previous configuration (another profile), nothing carries.
    let fresh = Load::new(&dir).run(&yaml(&["a", "b", "c"]));
    assert_eq!(fresh.runtime.registry.group("SEL").unwrap().now(), "a");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Expected-status: a node whose test URL answers 200 is dead to a provider
/// that expects 204.
#[tokio::test]
async fn health_checks_test_the_providers_nodes_against_the_expected_status() {
    use async_trait::async_trait;
    use ferry_common::{BoxStream, Outbound, Target};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct ToPort(&'static str, u16);
    #[async_trait]
    impl Outbound for ToPort {
        fn name(&self) -> &str {
            self.0
        }
        fn kind(&self) -> &'static str {
            "Fake"
        }
        async fn connect_tcp(&self, _: &Target) -> std::io::Result<BoxStream> {
            Ok(Box::new(tokio::net::TcpStream::connect(("127.0.0.1", self.1)).await?))
        }
    }
    async fn answering(status: &'static str) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes()).await;
                });
            }
        });
        port
    }
    let (p204, p200) = (answering("204 No Content").await, answering("200 OK").await);
    let mut registry = Registry::default();
    registry.add_node(Arc::new(ToPort("gives-204", p204)));
    registry.add_node(Arc::new(ToPort("gives-200", p200)));
    registry.add_group(crate::proxies::Group::new("AUTO", GroupKind::UrlTest, vec!["gives-200".into(), "gives-204".into()]));
    let entry = test_entry("inline", 0, None, vec!["gives-204".into(), "gives-200".into()]);
    let runtime =
        Runtime { registry, rules: Default::default(), custom_rules: 0, state: crate::dispatcher::RuntimeState::Profile };
    let hc = |expected: Option<&str>| HealthCheck {
        url: "http://test.invalid/gen".into(),
        interval: Duration::from_secs(60),
        timeout: Duration::from_secs(2),
        lazy: false,
        expected: expected.and_then(PortSet::parse),
        expected_text: expected.map(str::to_string),
    };
    let ok = health_check(&runtime, &entry, &hc(None)).await;
    assert_eq!(ok.len(), 2, "any HTTP answer will do without expected-status");
    let ok = health_check(&runtime, &entry, &hc(Some("204"))).await;
    assert_eq!(ok.keys().collect::<Vec<_>>(), ["gives-204"]);
    assert_eq!(runtime.registry.node("gives-200").unwrap().last_delay(), Some(0));
    assert_eq!(runtime.registry.group("AUTO").unwrap().now(), "gives-204", "the automatic group moved");
    assert!(entry.status.lock().last_health.is_some());
    let ok = health_check(&runtime, &entry, &hc(Some("200-299"))).await;
    assert_eq!(ok.len(), 2);
}

fn test_entry(kind: &str, interval: u64, loaded: Option<SystemTime>, nodes: Vec<String>) -> ProviderEntry {
    ProviderEntry {
        name: "p".into(),
        kind: kind.into(),
        url: (kind == "http").then(|| "http://x.test/p".into()),
        path: None,
        interval,
        health: None,
        usable: nodes.len(),
        nodes,
        source: if loaded.is_some() { "cache" } else { "none" },
        loaded_at: loaded,
        content_hash: None,
        load_error: None,
        config: serde_json::from_value(json!({ "type": kind })).unwrap(),
        status: Default::default(),
    }
}

#[test]
fn updates_come_due_on_the_interval_and_retry_with_a_growing_pause() {
    let now = SystemTime::now();
    let hour = Duration::from_secs(3600);
    assert_eq!(next_update(&test_entry("inline", 60, None, vec![]), now), None);
    assert_eq!(next_update(&test_entry("http", 3600, Some(now - hour * 2), vec![]), now), Some(now - hour));
    assert_eq!(next_update(&test_entry("http", 0, Some(now), vec![]), now), None, "no interval: no timed updates");
    let never = test_entry("http", 0, None, vec![]);
    assert_eq!(next_update(&never, now), Some(now), "never downloaded: now");
    note(&never, &Err("down".into()));
    note(&never, &Err("down".into()));
    let at = never.status.lock().last_attempt.unwrap();
    assert_eq!(next_update(&never, now), Some(at + Duration::from_secs(MIN_INTERVAL << 2)));
    note(&never, &Ok(()));
    assert_eq!(never.status.lock().failures, 0);
    assert_eq!(next_update(&never, now), None, "has content now, and no interval");
}

/// End to end in one core: a profile whose nodes come from a provider
/// served on loopback. Provider nodes of type `direct` stand in for proxies
/// here, so that a connection through them can be seen arriving.
#[cfg(feature = "full")]
mod with_a_core {
    use super::*;
    use crate::core::testing::*;

    fn provider_body(nodes: &[&str]) -> String {
        let list: Vec<String> = nodes.iter().map(|n| format!("  - {{name: \"{n}\", type: direct}}")).collect();
        format!("proxies:\n{}\n", list.join("\n"))
    }

    fn profile(url: &str, port: u16, interval: u64) -> String {
        format!(
            "proxy-providers:\n  p: {{type: http, url: \"{url}\", interval: {interval}}}\n\
             proxy-groups:\n  - {{name: PROXY, type: select, use: [p]}}\n\
             rules:\n  - DST-PORT,{port},PROXY\n  - MATCH,REJECT\n"
        )
    }

    #[tokio::test]
    async fn audit_manual_refresh_cannot_steal_busy_provider() {
        let dir = TempDir::new("audit-busy");
        let server = Subscription::new(&provider_body(&["n1"])).await;
        let core = start(&dir, json!({})).await;
        core.import_profile(None, None, Some(profile(&server.url, 443, 0))).await.unwrap();
        let rt = core.dispatcher.runtime.load_full();
        let entry = rt.registry.provider("p").unwrap();
        entry.status.lock().updating = true;
        assert!(matches!(update_now(&core, "p").await, Err(CoreError::Conflict(_))));
        assert!(entry.status.lock().updating);
        core.shutdown().await;
    }

    #[tokio::test]
    async fn audit_cancelled_refresh_releases_status() {
        let dir = TempDir::new("audit-cancel");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/p", listener.local_addr().unwrap());
        crate::fsutil::write_private(&cache_path(&dir.0, "p", &url), provider_body(&["n1"]).as_bytes()).unwrap();
        let core = start(&dir, json!({})).await;
        core.import_profile(None, None, Some(profile(&url, 443, 0))).await.unwrap();
        let rt = core.dispatcher.runtime.load_full();
        let entry = rt.registry.provider("p").unwrap();
        let owner = core.clone();
        let task = tokio::spawn(async move { update_now(&owner, "p").await });
        let _socket = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await.unwrap().unwrap();
        assert!(entry.status.lock().updating);
        task.abort();
        let _ = task.await;
        assert!(!entry.status.lock().updating);
        core.shutdown().await;
    }

    fn nodes_of(core: &Core) -> Vec<String> {
        core.dispatcher.runtime.load().registry.group("PROXY").map(|g| g.members.clone()).unwrap_or_default()
    }

    async fn until(what: impl Fn() -> bool) -> bool {
        for _ in 0..300 {
            if what() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_provider_refresh_cannot_turn_a_proxy_into_a_direct_route() {
        let original = "proxies:\n  - {name: kept, type: socks5, server: 127.0.0.1, port: 8000}\n";
        let server = Subscription::new(original).await;
        let dir = TempDir::new("provider-direct");
        let core = start(&dir, json!({})).await;
        core.import_profile(None, None, Some(profile(&server.url, 8080, 0))).await.unwrap();
        let before = core.dispatcher.runtime.load_full();
        let cache = cache_path(&dir.0, "p", &server.url);
        for body in [provider_body(&["kept"]), format!("{original}  - {{name: extra, type: direct}}\n")] {
            server.serve(200, &body);
            let err = update_now(&core, "p").await.unwrap_err();
            assert!(err.message().contains("直连"), "{}", err.message());
            assert!(Arc::ptr_eq(&before, &core.dispatcher.runtime.load_full()));
            assert_eq!(std::fs::read_to_string(&cache).unwrap(), original);
        }
        server.serve(200, original);
        assert_eq!(update_now(&core, "p").await.unwrap(), "内容没有变化");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777, 0o600);
        core.shutdown().await;
    }

    #[tokio::test]
    async fn providers_download_update_fail_safely_and_come_back_from_the_cache() {
        let probe = Probe::new().await;
        let server = Subscription::new(&provider_body(&["n1", "n2"])).await;
        let dir = TempDir::new("providers");
        let core = start(&dir, json!({})).await;

        // Imported: the provider is downloaded before the profile goes in.
        let meta = core.import_profile(None, None, Some(profile(&server.url, probe.port, 0))).await.unwrap();
        assert_eq!(nodes_of(&core), ["n1", "n2"]);
        let cache = cache_path(&dir.0, "p", &server.url);
        assert_eq!(std::fs::read_to_string(&cache).unwrap(), provider_body(&["n1", "n2"]), "cached once running");
        assert!(reach(&core, probe.port).await, "through the provider's node");
        core.select("PROXY", "n2").unwrap();

        // An update with new content: swapped in whole, selection kept.
        server.serve(200, &provider_body(&["n0", "n2", "n3"]));
        let before = core.dispatcher.runtime.load_full();
        assert_eq!(update_now(&core, "p").await.unwrap(), "已更新，3 个节点可用");
        assert!(!Arc::ptr_eq(&before, &core.dispatcher.runtime.load_full()));
        assert_eq!(nodes_of(&core), ["n0", "n2", "n3"], "the group's members follow the provider");
        assert_eq!(core.dispatcher.runtime.load().registry.group("PROXY").unwrap().now(), "n2");
        assert_eq!(std::fs::read_to_string(&cache).unwrap(), provider_body(&["n0", "n2", "n3"]));
        // The same content again: nothing rebuilt.
        let running = core.dispatcher.runtime.load_full();
        assert_eq!(update_now(&core, "p").await.unwrap(), "内容没有变化");
        assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()));

        // Failed updates keep everything: runtime, cache, selection.
        for (status, body, says) in [
            (500, "oops", "500"),
            (200, "<html>expired</html>", "网页"),
            (200, "proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n", "用不了"),
            (200, "proxies: []\n", "没有节点"),
            (200, "ss://YWVzOnA@1.2.3.4:1#a\n", "分享链接"),
        ] {
            server.serve(status, body);
            let err = update_now(&core, "p").await.unwrap_err();
            assert!(err.message().contains(says), "{says}: {}", err.message());
            assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()), "{says}");
            assert_eq!(std::fs::read_to_string(&cache).unwrap(), provider_body(&["n0", "n2", "n3"]), "{says}");
            let rt = core.dispatcher.runtime.load();
            let entry = rt.registry.provider("p").unwrap();
            assert!(entry.status.lock().last_error.as_ref().unwrap().contains("继续使用原来的节点"));
        }
        assert!(reach(&core, probe.port).await, "still carried by the kept nodes");
        assert!(matches!(update_now(&core, "nope").await, Err(CoreError::NotFound(_))));

        // A restart with the server down: the cache is used.
        let selected = core.settings().selected;
        core.shutdown().await;
        drop(core);
        server.serve(500, "down");
        let core = start(&dir, json!({ "activeProfile": meta.id, "selected": selected })).await;
        assert_eq!(core.blocked(), None);
        assert_eq!(nodes_of(&core), ["n0", "n2", "n3"]);
        let rt = core.dispatcher.runtime.load_full();
        assert_eq!(rt.registry.provider("p").unwrap().source, "cache");
        assert_eq!(rt.registry.group("PROXY").unwrap().now(), "n2", "the saved selection");
        drop(rt);
        assert!(reach(&core, probe.port).await);
        core.shutdown().await;
    }

    #[tokio::test]
    async fn an_interval_update_refreshes_the_members_by_itself() {
        let probe = Probe::new().await;
        let server = Subscription::new(&provider_body(&["a"])).await;
        let dir = TempDir::new("interval");
        let core = start(&dir, json!({})).await;
        core.import_profile(None, None, Some(profile(&server.url, probe.port, 1))).await.unwrap();
        assert_eq!(nodes_of(&core), ["a"]);
        server.serve(200, &provider_body(&["a", "b"]));
        assert!(until(|| nodes_of(&core) == ["a", "b"]).await, "updated on its interval: {:?}", nodes_of(&core));
        // A failing server on the next rounds changes nothing.
        server.serve(503, "busy");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(nodes_of(&core), ["a", "b"]);
        let rt = core.dispatcher.runtime.load_full();
        assert!(rt.registry.provider("p").unwrap().status.lock().last_error.is_some());
        drop(rt);
        core.shutdown().await;
    }

    #[tokio::test]
    async fn a_profile_whose_providers_give_nothing_usable_is_refused() {
        let (a, b) = (Probe::new().await, Probe::new().await);
        let server = Subscription::new("proxies:\n  - {name: odd, type: made-up-protocol, server: s, port: 1}\n").await;
        let dir = TempDir::new("prov-block");
        let core = start(&dir, json!({})).await;
        let good = core
            .import_profile(None, None, Some(format!("rules:\n  - DST-PORT,{},DIRECT\n  - MATCH,REJECT\n", a.port)))
            .await
            .unwrap();
        let running = core.dispatcher.runtime.load_full();
        // Only unsupported nodes: refused, nothing stored, nothing replaced.
        let err = core.import_profile(None, None, Some(profile(&server.url, b.port, 0))).await.unwrap_err();
        assert!(err.message().contains("节点集"), "{}", err.message());
        assert_eq!(core.profiles.list().len(), 1);
        assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()));
        assert!(!cache_path(&dir.0, "p", &server.url).exists(), "a refused load leaves no cache behind");
        // The same with the provider's server down.
        server.serve(500, "down");
        assert!(core.import_profile(None, None, Some(profile(&server.url, b.port, 0))).await.is_err());
        // Usable content: imported, not activated (another profile runs),
        // and so not cached either.
        server.serve(200, &provider_body(&["ok"]));
        let other = core.import_profile(None, None, Some(profile(&server.url, b.port, 0))).await.unwrap();
        assert!(Arc::ptr_eq(&running, &core.dispatcher.runtime.load_full()));
        assert_eq!(core.active_profile().as_deref(), Some(good.id.as_str()));
        // Activated with the server down and no cache: refused, the good
        // profile stays. With the server back: activated.
        server.serve(500, "down");
        assert!(core.activate_profile(&other.id).await.is_err());
        assert_eq!(core.active_profile().as_deref(), Some(good.id.as_str()));
        server.serve(200, &provider_body(&["ok"]));
        core.activate_profile(&other.id).await.unwrap();
        assert!(reach(&core, b.port).await);
        assert_eq!(a.hits(), 0);
        core.shutdown().await;
    }
}
