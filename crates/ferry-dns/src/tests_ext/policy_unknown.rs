//! P5 item 05: a policy that cannot be evaluated (a rule set that is not
//! loaded or does not exist, GEOSITE data that is missing) must not send the
//! name to servers it may not belong to.
//!
//! Every test asks real (loopback) servers that record the names they were
//! asked, so "which server saw the name" is what is checked.

use std::sync::atomic::{AtomicBool, AtomicU64};

use super::*;

/// Domain sets whose data arrives later: until [`load`](Self::load) neither
/// the rule set `Corp` nor the GEOSITE category `corp` can be asked. They
/// hold `*.corp.test` and whatever [`add`](Self::add) puts in.
#[derive(Default)]
struct Loading {
    loaded: AtomicBool,
    revision: AtomicU64,
    extra: Mutex<Vec<String>>,
    /// A hook that does not say when it changed (`revision` stays 0).
    silent: bool,
}

impl Loading {
    fn new() -> Arc<Loading> {
        Arc::new(Loading::default())
    }
    fn loaded() -> Arc<Loading> {
        let sets = Loading::new();
        sets.load();
        sets
    }
    /// The data arrived. Content first, then the revision, as the trait asks.
    fn load(&self) {
        self.loaded.store(true, Ordering::SeqCst);
        self.revision.fetch_add(1, Ordering::SeqCst);
    }
    /// An update of loaded data: `domain` is in the sets from now on.
    fn add(&self, domain: &str) {
        self.extra.lock().unwrap().push(domain.into());
        self.revision.fetch_add(1, Ordering::SeqCst);
    }
    fn holds(&self, domain: &str) -> Option<bool> {
        self.loaded
            .load(Ordering::SeqCst)
            .then(|| domain.ends_with(".corp.test") || self.extra.lock().unwrap().iter().any(|d| d == domain))
    }
}

impl DomainSets for Loading {
    fn geosite(&self, code: &str, domain: &str) -> Option<bool> {
        (code == "corp").then(|| self.holds(domain)).flatten()
    }
    fn rule_set(&self, name: &str, domain: &str) -> Option<bool> {
        (name == "Corp").then(|| self.holds(domain)).flatten()
    }
    fn revision(&self) -> u64 {
        if self.silent {
            return 0;
        }
        self.revision.load(Ordering::SeqCst)
    }
}

fn hooks(sets: &Arc<Loading>) -> DnsHooks {
    DnsHooks { domain_sets: Some(sets.clone()), ..DnsHooks::default() }
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// The reviewer's case: `nameserver-policy` names a set that is not loaded
/// (or does not exist); a name that may be in it must not reach
/// `nameserver`. Before the fix the ordinary server was asked both names.
#[tokio::test]
async fn a_name_that_may_belong_to_an_unloaded_set_is_not_sent_to_the_ordinary_servers() {
    for key in ["rule-set:Corp", "geosite:corp", "rule-set:Ghost"] {
        let (ordinary, dedicated) = (answering("10.0.0.1").await, answering("10.0.0.2").await);
        let cfg = DnsConfig {
            nameservers: vec![ordinary.udp()],
            nameserver_policy: vec![PolicyEntry::new(key, &[&dedicated.udp()])],
            ..base()
        };
        let sets = Loading::new();
        let report = cfg.validate(&hooks(&sets));
        assert!(report.has("domain-set-missing"), "{key}: {report:?}");
        assert!(report.warnings.iter().any(|w| w.message.contains("on-policy-unavailable: reject")), "{key}: {report:?}");

        let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
        let resolved = dns.resolve("db.corp.test").await;
        // An application's question, of a type that is always forwarded.
        let hijacked = ask(&dns, "txt.corp.test", TYPE_TXT).await.rcode;
        assert!(
            ordinary.names().is_empty(),
            "{key}: the ordinary server was asked {:?} (dedicated: {:?}); resolve gave {resolved:?}, the application got rcode {hijacked}",
            ordinary.names(),
            dedicated.names()
        );
        let err = resolved.expect_err(key);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{key}");
        assert!(err.to_string().contains(key) && err.to_string().contains("db.corp.test"), "{key}: {err}");
        assert_eq!(hijacked, RCODE_SERVFAIL, "{key}");
        assert!(dedicated.names().is_empty(), "{key}: nothing is sent while the default (reject) is in force");

        // Visible: which set, how many questions, the last reason.
        assert_eq!(dns.unavailable_sets(), names(&[key]), "{key}");
        assert_eq!(dns.stats().withheld, 2, "{key}: A for resolve (IPv6 is off), TXT from the application");
        assert!(dns.last_withheld().is_some_and(|why| why.contains("txt.corp.test") && why.contains(key)));
        assert_eq!(dns.stats().main.upstream_queries, 0, "{key}");
        assert_eq!(dns.stats().main.insertions, 0, "{key}: a refusal is not cached");

        // The data arrives: names of the set go to the dedicated server,
        // other names to the ordinary one. (A set that does not exist stays
        // unavailable.)
        sets.load();
        if key == "rule-set:Ghost" {
            assert!(dns.resolve("db.corp.test").await.is_err());
            assert_eq!(dns.unavailable_sets(), names(&[key]));
            assert!(ordinary.names().is_empty() && dedicated.names().is_empty());
            continue;
        }
        assert!(dns.unavailable_sets().is_empty(), "{key}");
        assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.2")], "{key}");
        assert_eq!(dns.resolve("other.test").await.unwrap(), vec![ip("10.0.0.1")], "{key}");
        assert_eq!(ask(&dns, "txt.corp.test", TYPE_TXT).await.rcode, RCODE_NOERROR, "{key}");
        assert_eq!(ordinary.names(), names(&["other.test"]), "{key}");
        assert_eq!(dedicated.names(), names(&["db.corp.test", "txt.corp.test"]), "{key}");
        assert_eq!(dns.stats().withheld, 2, "{key}: nothing more was withheld");
    }
}

/// Without the domain-set hook no set can be asked at all: the same.
#[tokio::test]
async fn without_the_domain_set_hook_a_set_key_is_unavailable_not_empty() {
    let (ordinary, dedicated) = (answering("10.0.0.1").await, answering("10.0.0.2").await);
    let cfg = DnsConfig {
        nameservers: vec![ordinary.udp()],
        nameserver_policy: vec![PolicyEntry::new("geosite:cn", &[&dedicated.udp()])],
        ..base()
    };
    assert!(cfg.validate(&DnsHooks::default()).has("domain-set-unsupported"));
    let dns = Dns::new(cfg).unwrap();
    assert!(dns.resolve("bar.cn").await.is_err());
    assert!(ordinary.names().is_empty() && dedicated.names().is_empty());
    assert_eq!(dns.unavailable_sets(), names(&["geosite:cn"]));
}

/// `on-policy-unavailable`: the three choices, by which server saw the name.
#[tokio::test]
async fn on_policy_unavailable_decides_where_a_name_goes_while_a_set_cannot_be_asked() {
    use OnPolicyUnavailable::*;
    for (choice, ordinary_sees, dedicated_sees) in [(Reject, false, false), (Policy, false, true), (Skip, true, false)] {
        let (ordinary, dedicated) = (answering("10.0.0.1").await, answering("10.0.0.2").await);
        let cfg = DnsConfig {
            nameservers: vec![ordinary.udp()],
            nameserver_policy: vec![PolicyEntry::new("rule-set:Corp", &[&dedicated.udp()])],
            on_policy_unavailable: choice,
            ..base()
        };
        // A hook that does not report changes: what was fetched on an
        // assumption must not be in the cache in the first place.
        let sets = Arc::new(Loading { silent: true, ..Loading::default() });
        let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
        assert_eq!(dns.on_policy_unavailable(), choice);
        let resolved = dns.resolve("db.corp.test").await;
        let _ = dns.resolve("plain.test").await;
        assert_eq!(resolved.is_ok(), choice != Reject, "{choice:?}: {resolved:?}");
        for name in ["db.corp.test", "plain.test"] {
            assert_eq!(ordinary.asked(name, TYPE_A) > 0, ordinary_sees, "{choice:?}: {name} at the ordinary server");
            assert_eq!(dedicated.asked(name, TYPE_A) > 0, dedicated_sees, "{choice:?}: {name} at the dedicated server");
        }
        assert_eq!(dns.stats().withheld, if choice == Reject { 2 } else { 0 }, "{choice:?}");
        assert_eq!(dns.stats().main.insertions, 0, "{choice:?}: an answer fetched on an assumption is not cached");

        // The set loads. Whatever was answered before, each name now goes
        // where the policy says, and only there.
        let (ordinary_before, dedicated_before) = (ordinary.total(), dedicated.total());
        sets.loaded.store(true, Ordering::SeqCst);
        assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.2")], "{choice:?}");
        assert_eq!(dns.resolve("plain.test").await.unwrap(), vec![ip("10.0.0.1")], "{choice:?}");
        assert_eq!(ordinary.names()[ordinary_before..], names(&["plain.test"]), "{choice:?}");
        assert_eq!(dedicated.names()[dedicated_before..], names(&["db.corp.test"]), "{choice:?}");
        assert_eq!(dns.stats().main.insertions, 2, "{choice:?}: certain routes are cached again");
    }
}

/// What does not depend on the unavailable set stays certain: names an
/// earlier key claims, and names that reach the same servers either way.
/// Domain, `+.suffix`, `geosite:` and `rule-set:` keys, UDP and TCP servers.
#[tokio::test]
async fn only_names_the_unavailable_set_could_change_are_withheld() {
    let (ordinary, a, b, c) =
        (answering("10.0.0.1").await, answering("10.0.0.2").await, answering("10.0.0.3").await, answering("10.0.0.4").await);
    let cfg = DnsConfig {
        nameservers: vec![ordinary.udp()],
        nameserver_policy: vec![
            PolicyEntry::new("exact.early.test", &[&a.udp()]), // 0: before the sets
            PolicyEntry::new("+.early.test", &[&a.tcp()]),     // 1: same group of keys
            PolicyEntry::new("geosite:cn", &[&b.tcp()]),       // 2: available
            PolicyEntry::new("rule-set:Corp", &[&c.udp()]),    // 3: not loaded
            PolicyEntry::new("+.late.test", &[&a.udp()]),      // 4: after it, other servers
            PolicyEntry::new("+.same.test", &[&c.udp()]),      // 5: after it, the same servers
        ],
        ..base()
    };
    struct Both(Arc<Loading>);
    impl DomainSets for Both {
        fn geosite(&self, code: &str, domain: &str) -> Option<bool> {
            Sets.geosite(code, domain)
        }
        fn rule_set(&self, name: &str, domain: &str) -> Option<bool> {
            self.0.rule_set(name, domain)
        }
        fn revision(&self) -> u64 {
            self.0.revision()
        }
    }
    let sets = Loading::new();
    let dns = Dns::with_hooks(cfg, DnsHooks { domain_sets: Some(Arc::new(Both(sets.clone()))), ..DnsHooks::default() }).unwrap();
    assert_eq!(dns.unavailable_sets(), names(&["rule-set:Corp"]));

    // Certain, the set notwithstanding.
    assert_eq!(dns.resolve("exact.early.test").await.unwrap(), vec![ip("10.0.0.2")]);
    assert_eq!(dns.resolve("x.early.test").await.unwrap(), vec![ip("10.0.0.2")]);
    assert_eq!(dns.resolve("www.site.cn").await.unwrap(), vec![ip("10.0.0.3")]);
    assert_eq!(dns.resolve("x.same.test").await.unwrap(), vec![ip("10.0.0.4")], "entry 3 or entry 5: the same servers");
    assert!(a.seen().iter().any(|s| s.name == "exact.early.test" && !s.tcp));
    assert!(a.seen().iter().any(|s| s.name == "x.early.test" && s.tcp));
    assert!(b.seen().iter().all(|s| s.tcp) && b.names() == names(&["www.site.cn"]));
    assert_eq!(c.names(), names(&["x.same.test"]));
    assert_eq!(dns.stats().withheld, 0);
    assert_eq!(dns.stats().main.insertions, 4, "certain answers are cached");

    // Not certain: may be in Corp (servers c), else entry 4 (servers a) or
    // no entry (the ordinary server).
    let before = (ordinary.total(), a.total(), b.total(), c.total());
    assert!(dns.resolve("x.late.test").await.is_err());
    assert!(dns.resolve("plain.test").await.is_err());
    assert_eq!(ask(&dns, "txt.plain.test", TYPE_TXT).await.rcode, RCODE_SERVFAIL, "every type, not only addresses");
    assert_eq!((ordinary.total(), a.total(), b.total(), c.total()), before, "nothing was sent anywhere");
    assert_eq!(dns.stats().withheld, 3);

    // Loaded: each name to its entry.
    sets.load();
    assert_eq!(dns.resolve("x.late.test").await.unwrap(), vec![ip("10.0.0.2")]);
    assert_eq!(dns.resolve("plain.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.4")]);
    assert_eq!(ordinary.names(), names(&["plain.test"]));
    assert_eq!(c.names(), names(&["x.same.test", "db.corp.test"]));
}

/// A policy entry whose servers are `nameserver` itself: the name reaches
/// the same servers whether the set holds it or not, so nothing is withheld
/// (and a profile like `geosite:cn -> the domestic server` with the same
/// server as `nameserver` keeps working while the data is missing).
#[tokio::test]
async fn an_entry_with_the_servers_of_nameserver_withholds_nothing() {
    let (ordinary, fallback) = (answering("10.0.0.1").await, answering("10.0.0.9").await);
    let cfg = DnsConfig {
        nameservers: vec![ordinary.udp()],
        nameserver_policy: vec![PolicyEntry::new("geosite:corp", &[&ordinary.udp()])],
        ..base()
    };
    let sets = Loading::new();
    let dns = Dns::with_hooks(cfg.clone(), hooks(&sets)).unwrap();
    assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(dns.stats().withheld, 0);
    assert_eq!(dns.stats().main.insertions, 1);

    // With fallback servers "no entry" means more than `nameserver` (the
    // fallback servers see the name as well): not the same any more.
    let cfg = DnsConfig { fallback: vec![fallback.udp()], fallback_filter: FallbackFilterConfig { geoip: false, ..Default::default() }, ..cfg };
    let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
    assert!(dns.resolve("db.corp.test").await.is_err());
    assert_eq!(fallback.total(), 0);
    assert_eq!(ordinary.total(), 1, "only the question before");
}

/// An answer fetched from one group of servers is not served once the sets
/// send the name to another group. Before the fix the ordinary server's
/// cached answer was served.
#[tokio::test]
async fn an_updated_set_drops_the_answers_cached_under_the_old_content() {
    let (ordinary, dedicated) = (answering("10.0.0.1").await, answering("10.0.0.2").await);
    let cfg = DnsConfig {
        nameservers: vec![ordinary.udp()],
        nameserver_policy: vec![PolicyEntry::new("rule-set:Corp", &[&dedicated.tcp()])],
        ..base()
    };
    let sets = Loading::loaded();
    let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
    assert_eq!(dns.resolve("moved.test").await.unwrap(), vec![ip("10.0.0.1")]);
    assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.2")]);
    assert_eq!((ordinary.names(), dedicated.names()), (names(&["moved.test"]), names(&["db.corp.test"])));
    assert_eq!(dns.stats().main.entries, 2);

    // The rule set is updated: it now holds moved.test too.
    sets.add("moved.test");
    assert_eq!(
        dns.resolve("moved.test").await.unwrap(),
        vec![ip("10.0.0.2")],
        "the ordinary server's cached answer was served for a name that now belongs to the dedicated one"
    );
    assert_eq!(ordinary.names(), names(&["moved.test"]), "asked once, before the update");
    assert_eq!(dedicated.names(), names(&["db.corp.test", "moved.test"]));
    assert!(dedicated.seen().iter().all(|s| s.tcp));
    // The whole cache went (which names an update moves is not known here);
    // it fills again, and the application's questions follow the same table.
    assert_eq!(dns.stats().main.entries, 1);
    assert_eq!(ask(&dns, "moved.test", TYPE_TXT).await.rcode, RCODE_NOERROR);
    assert_eq!(ordinary.total(), 1);
}

/// A configuration reload and a network change start from an empty cache
/// too (both were so before; kept here as the other two ways a name can
/// change servers).
#[tokio::test]
async fn a_reload_with_another_policy_does_not_serve_the_old_servers_answers() {
    let (ordinary, dedicated) = (answering("10.0.0.1").await, answering("10.0.0.2").await);
    let plain = DnsConfig { nameservers: vec![ordinary.udp()], ..base() };
    let dns = Dns::with_hooks(plain.clone(), DnsHooks::default()).unwrap();
    assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.1")]);
    let with_policy = DnsConfig { nameserver_policy: vec![PolicyEntry::new("+.corp.test", &[&dedicated.udp()])], ..plain };
    dns.reload(with_policy, DnsHooks::default()).unwrap();
    assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.2")]);
    assert_eq!((ordinary.total(), dedicated.total()), (1, 1));
}

/// `proxy-server-nameserver-policy` is a policy like the other.
#[tokio::test]
async fn proxy_server_names_follow_the_same_rule() {
    let (main, ps, dedicated) = (answering("10.0.0.1").await, answering("10.0.0.5").await, answering("10.0.0.6").await);
    let cfg = DnsConfig {
        nameservers: vec![main.udp()],
        proxy_server_nameservers: vec![ps.udp()],
        proxy_server_nameserver_policy: vec![PolicyEntry::new("rule-set:Corp", &[&dedicated.tcp()])],
        ..base()
    };
    let sets = Loading::new();
    let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
    let err = dns.resolve_proxy_server("node.corp.test").await.unwrap_err();
    assert!(err.to_string().contains("proxy-server-nameserver-policy"), "{err}");
    assert_eq!((main.total(), ps.total(), dedicated.total()), (0, 0, 0));
    // The ordinary resolver has no policy of its own here and is not affected.
    assert_eq!(dns.resolve("node.corp.test").await.unwrap(), vec![ip("10.0.0.1")]);

    sets.load();
    assert_eq!(dns.resolve_proxy_server("node.corp.test").await.unwrap(), vec![ip("10.0.0.6")]);
    assert_eq!(dns.resolve_proxy_server("node.other.test").await.unwrap(), vec![ip("10.0.0.5")]);
    assert_eq!(ps.names(), names(&["node.other.test"]));
    assert_eq!(dedicated.names(), names(&["node.corp.test"]));
    assert_eq!(main.names(), names(&["node.corp.test"]));
}

/// `fallback-filter.geosite` with a category that cannot be asked: the name
/// goes to the fallback servers only (they are asked in either case), not to
/// the main servers as well. Before the fix the main server saw every name.
#[tokio::test]
async fn a_fallback_filter_category_that_cannot_be_asked_keeps_names_from_the_main_servers() {
    use OnPolicyUnavailable::*;
    for choice in [Reject, Policy, Skip] {
        let (main, fallback) = (answering("10.0.0.1").await, answering("10.0.0.9").await);
        let cfg = DnsConfig {
            nameservers: vec![main.udp()],
            fallback: vec![fallback.tcp()],
            fallback_filter: FallbackFilterConfig { geoip: false, geosite: vec!["corp".into()], ..Default::default() },
            on_policy_unavailable: choice,
            ..base()
        };
        let sets = Loading::new();
        let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
        assert_eq!(dns.unavailable_sets(), names(&["geosite:corp"]));
        let got = dns.resolve("db.corp.test").await.unwrap();
        if choice == Skip {
            // What Ferry did before: both are asked, the main answer stands.
            assert_eq!(got, vec![ip("10.0.0.1")]);
            assert_eq!(main.names(), names(&["db.corp.test"]));
        } else {
            assert_eq!(got, vec![ip("10.0.0.9")], "{choice:?}");
            assert!(main.names().is_empty(), "{choice:?}: the main server was asked {:?}", main.names());
        }
        assert_eq!(fallback.names(), names(&["db.corp.test"]), "{choice:?}");
        assert_eq!(dns.stats().withheld, 0, "{choice:?}: nothing needs to fail");
        assert_eq!(dns.stats().main.insertions, 0, "{choice:?}: not cached while the category cannot be asked");

        // Loaded: a name outside the category is asked of both again, a name
        // inside of the fallback servers only.
        sets.load();
        let before = main.total();
        assert_eq!(dns.resolve("plain.test").await.unwrap(), vec![ip("10.0.0.1")], "{choice:?}");
        assert_eq!(dns.resolve("db.corp.test").await.unwrap(), vec![ip("10.0.0.9")], "{choice:?}");
        assert_eq!(main.names()[before..], names(&["plain.test"]), "{choice:?}");
    }
}

/// `fallback-filter.geoip` without a GeoIP database (checked, not changed):
/// both groups are asked whatever the database says (that is the filter's
/// design, the database only picks whose answer is used), and without a
/// database the fallback servers' answer is the one used.
#[tokio::test]
async fn a_missing_geoip_database_lets_the_fallback_servers_decide() {
    let (main, fallback) = (answering("8.8.8.8").await, answering("10.0.0.9").await);
    let cfg = DnsConfig { nameservers: vec![main.udp()], fallback: vec![fallback.udp()], ..base() };
    assert!(cfg.validate(&DnsHooks::default()).has("fallback-geoip-unavailable"));
    let dns = Dns::new(cfg).unwrap();
    assert_eq!(dns.resolve("a.test").await.unwrap(), vec![ip("10.0.0.9")]);
    assert_eq!((main.names(), fallback.names()), (names(&["a.test"]), names(&["a.test"])));
}

/// `fake-ip-filter` with a set that cannot be asked. A fake address sends
/// nothing anywhere, so a name that may be listed gets one, in both modes.
/// The mapping stays when the set loads and the name turns out unlisted.
#[tokio::test]
async fn a_fake_ip_filter_set_that_cannot_be_asked_sends_nothing() {
    for mode in [FakeIpFilterMode::Whitelist, FakeIpFilterMode::Blacklist] {
        let up = answering("10.0.0.1").await;
        let cfg = DnsConfig {
            nameservers: vec![up.udp()],
            fake_ip_filter: vec!["rule-set:Corp".into(), "+.listed.test".into()],
            fake_ip_filter_mode: mode,
            ..DnsConfig::default()
        };
        let sets = Loading::new();
        let dns = Dns::with_hooks(cfg.clone(), hooks(&sets)).unwrap();
        let whitelist = mode == FakeIpFilterMode::Whitelist;
        let fake_of = |r: &message::Response| r.addrs.first().copied().filter(|ip| dns.is_fake_ip(*ip));

        let (corp, other) = (ask(&dns, "db.corp.test", TYPE_A).await, ask(&dns, "other.test", TYPE_A).await);
        let (corp_fake, other_fake) = (fake_of(&corp).expect("fake"), fake_of(&other).expect("fake"));
        // A name a pattern lists is certain either way.
        assert_eq!(fake_of(&ask(&dns, "x.listed.test", TYPE_A).await).is_some(), whitelist, "{mode:?}");
        assert_eq!(up.names(), if whitelist { names(&[]) } else { names(&["x.listed.test"]) }, "{mode:?}");

        sets.load();
        let (corp, other) = (ask(&dns, "db.corp.test", TYPE_A).await, ask(&dns, "other.test", TYPE_A).await);
        // Whitelist: listed names get fake addresses. Blacklist: the others.
        assert_eq!(fake_of(&corp), whitelist.then_some(corp_fake), "{mode:?}: the same fake address as before");
        assert_eq!(fake_of(&other), (!whitelist).then_some(other_fake), "{mode:?}");
        // Whichever name now gets real answers: the fake address handed out
        // before still stands for it.
        assert_eq!(dns.fake_to_domain(corp_fake).as_deref(), Some("db.corp.test"), "{mode:?}");
        assert_eq!(dns.fake_to_domain(other_fake).as_deref(), Some("other.test"), "{mode:?}");

        // `skip` in whitelist mode: the set counts as empty, as before.
        if whitelist {
            let dns = Dns::with_hooks(DnsConfig { on_policy_unavailable: OnPolicyUnavailable::Skip, ..cfg }, hooks(&Loading::new())).unwrap();
            assert_eq!(ask(&dns, "db.corp.test", TYPE_A).await.addrs, vec![ip("10.0.0.1")]);
        }
    }
}

/// A local-only name (`.local`) is answered "no such name" without asking
/// only when no policy entry is for it, for certain.
#[tokio::test]
async fn a_local_only_name_behind_an_unavailable_set_is_not_answered_as_if_no_entry_named_it() {
    let (ordinary, dedicated) = (answering("10.0.0.1").await, answering("10.0.0.2").await);
    let cfg = DnsConfig {
        nameservers: vec![ordinary.udp()],
        nameserver_policy: vec![PolicyEntry::new("rule-set:Corp", &[&dedicated.udp()])],
        fake_ip_filter: vec!["+.local".into()],
        ..DnsConfig::default()
    };
    let sets = Loading::new();
    let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
    assert_eq!(ask(&dns, "printer.local", TYPE_A).await.rcode, RCODE_SERVFAIL);
    assert_eq!(dns.resolve("printer.local").await.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    sets.load();
    assert_eq!(ask(&dns, "printer.local", TYPE_A).await.rcode, RCODE_NXDOMAIN, "certainly no entry: answered locally");
    assert_eq!(dns.resolve("printer.local").await.unwrap_err().kind(), io::ErrorKind::NotFound);
    assert_eq!((ordinary.total(), dedicated.total()), (0, 0));
}

/// Questions from many tasks while the set goes from unavailable to loaded,
/// over UDP and TCP servers: no question reaches the wrong server, and none
/// hangs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_questions_during_the_transition_never_reach_the_wrong_server() {
    for tcp in [false, true] {
        // Slow enough that questions are on their way when the set loads.
        let slow = |v4: &'static str| fake(move |_| (Reply::Addrs(vec![ip(v4)], 300), 15));
        let (ordinary, dedicated) = (slow("10.0.0.1").await, slow("10.0.0.2").await);
        let server = |f: &Fake| if tcp { f.tcp() } else { f.udp() };
        let cfg = DnsConfig {
            nameservers: vec![server(&ordinary)],
            nameserver_policy: vec![PolicyEntry::new("rule-set:Corp", &[&server(&dedicated)])],
            cache: CacheConfig { min_ttl: 1, ..CacheConfig::default() },
            ..base()
        };
        let sets = Loading::new();
        let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let mut tasks = Vec::new();
        for worker in 0..16usize {
            let (dns, stop) = (dns.clone(), stop.clone());
            tasks.push(tokio::spawn(async move {
                // (answers from the dedicated server, from the ordinary one, refusals)
                let mut counts = (0usize, 0usize, 0usize);
                let mut round = 0usize;
                while !stop.load(Ordering::SeqCst) {
                    round += 1;
                    // A few names asked again and again (cache, coalescing),
                    // and fresh ones every round.
                    let inside = worker % 2 == 0;
                    let name = match (inside, round % 3) {
                        (true, 0) => "hot.corp.test".to_string(),
                        (true, _) => format!("w{worker}r{round}.corp.test"),
                        (false, 0) => "hot.plain.test".to_string(),
                        (false, _) => format!("w{worker}r{round}.plain.test"),
                    };
                    let outcome = tokio::time::timeout(Duration::from_secs(5), dns.resolve(&name))
                        .await
                        .unwrap_or_else(|_| panic!("{name}: the lookup hung"));
                    match outcome {
                        Ok(addrs) if inside => {
                            assert_eq!(addrs, vec![ip("10.0.0.2")], "{name}: a name of the set got another server's answer");
                            counts.0 += 1;
                        }
                        Ok(addrs) => {
                            assert_eq!(addrs, vec![ip("10.0.0.1")], "{name}: a name outside the set got the dedicated server's answer");
                            counts.1 += 1;
                        }
                        Err(e) => {
                            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{name}: {e}");
                            counts.2 += 1;
                        }
                    }
                    // A cache hit and a refusal return without waiting for
                    // anything; let the other tasks (and the timers) run.
                    tokio::task::yield_now().await;
                }
                counts
            }));
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!((ordinary.total(), dedicated.total()), (0, 0), "tcp={tcp}: nothing is sent before the set is loaded");
        let withheld_before = dns.stats().withheld;
        assert!(withheld_before > 0, "tcp={tcp}");
        sets.load();
        tokio::time::sleep(Duration::from_millis(400)).await;
        stop.store(true, Ordering::SeqCst);
        let mut total = (0, 0, 0);
        for task in tasks {
            let counts = tokio::time::timeout(Duration::from_secs(10), task).await.expect("a worker hung").unwrap();
            total = (total.0 + counts.0, total.1 + counts.1, total.2 + counts.2);
        }
        assert!(total.0 > 0 && total.1 > 0 && total.2 > 0, "tcp={tcp}: {total:?}");
        // Which server saw which name.
        let wrong_at_ordinary: Vec<String> = ordinary.names().into_iter().filter(|n| n.ends_with(".corp.test")).collect();
        let wrong_at_dedicated: Vec<String> = dedicated.names().into_iter().filter(|n| !n.ends_with(".corp.test")).collect();
        assert!(wrong_at_ordinary.is_empty(), "tcp={tcp}: the ordinary server was asked {wrong_at_ordinary:?}");
        assert!(wrong_at_dedicated.is_empty(), "tcp={tcp}: the dedicated server was asked {wrong_at_dedicated:?}");
        assert!(ordinary.total() > 0 && dedicated.total() > 0, "tcp={tcp}");
        assert!(ordinary.seen().iter().chain(dedicated.seen().iter()).all(|s| s.tcp == tcp), "tcp={tcp}");
        // After the load nothing is withheld any more.
        let settled = dns.stats().withheld;
        assert!(dns.resolve("late.corp.test").await.is_ok() && dns.resolve("late.plain.test").await.is_ok());
        assert_eq!(dns.stats().withheld, settled, "tcp={tcp}");
    }
}

/// The same under `skip` and `policy`, where questions are sent before the
/// set loads: an answer fetched then must not be served afterwards for a
/// name that now belongs to other servers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_fetched_on_an_assumption_do_not_outlive_the_transition() {
    use OnPolicyUnavailable::*;
    for choice in [Skip, Policy] {
        let slow = |v4: &'static str| fake(move |_| (Reply::Addrs(vec![ip(v4)], 300), 15));
        let (ordinary, dedicated) = (slow("10.0.0.1").await, slow("10.0.0.2").await);
        let cfg = DnsConfig {
            nameservers: vec![ordinary.udp()],
            nameserver_policy: vec![PolicyEntry::new("rule-set:Corp", &[&dedicated.tcp()])],
            on_policy_unavailable: choice,
            ..base()
        };
        let sets = Loading::new();
        let dns = Dns::with_hooks(cfg, hooks(&sets)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut tasks = Vec::new();
        for worker in 0..8usize {
            let (dns, stop) = (dns.clone(), stop.clone());
            tasks.push(tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    let name = if worker % 2 == 0 { "hot.corp.test" } else { "hot.plain.test" };
                    tokio::time::timeout(Duration::from_secs(5), dns.resolve(name)).await.expect("the lookup hung").unwrap();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        sets.load();
        // Questions on their way when the set loaded are answered; give them
        // time to end, then every answer must come from the right server.
        tokio::time::sleep(Duration::from_millis(120)).await;
        stop.store(true, Ordering::SeqCst);
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(10), task).await.expect("a worker hung").unwrap();
        }
        let (ordinary_before, dedicated_before) = (ordinary.total(), dedicated.total());
        for _ in 0..3 {
            assert_eq!(dns.resolve("hot.corp.test").await.unwrap(), vec![ip("10.0.0.2")], "{choice:?}");
            assert_eq!(dns.resolve("hot.plain.test").await.unwrap(), vec![ip("10.0.0.1")], "{choice:?}");
        }
        assert!(ordinary.names()[ordinary_before..].iter().all(|n| n == "hot.plain.test"), "{choice:?}");
        assert!(dedicated.names()[dedicated_before..].iter().all(|n| n == "hot.corp.test"), "{choice:?}");
    }
}

/// The key as written in a profile.
#[test]
fn on_policy_unavailable_is_read_from_the_dns_section() {
    let read = |yaml: &str| serde_yaml_ng::from_str::<RawDnsConfig>(yaml).unwrap().to_config();
    let (cfg, notes) = read("nameserver: [1.2.3.4]\n");
    assert_eq!(cfg.on_policy_unavailable, OnPolicyUnavailable::Reject, "the default sends nothing");
    assert!(notes.is_empty(), "{notes:?}");
    for (written, want) in [
        ("reject", OnPolicyUnavailable::Reject),
        ("Policy", OnPolicyUnavailable::Policy),
        (" skip ", OnPolicyUnavailable::Skip),
    ] {
        let (cfg, notes) = read(&format!("nameserver: [1.2.3.4]\non-policy-unavailable: '{written}'\n"));
        assert_eq!(cfg.on_policy_unavailable, want, "{written}");
        assert!(notes.is_empty(), "{written}: a known key, a known value: {notes:?}");
        assert_eq!(want.as_str().parse::<OnPolicyUnavailable>(), Ok(want));
    }
    // A value Ferry does not know: said, and the safe choice is used.
    let (cfg, notes) = read("nameserver: [1.2.3.4]\non-policy-unavailable: direct\n");
    assert_eq!(cfg.on_policy_unavailable, OnPolicyUnavailable::Reject);
    assert_eq!(notes.iter().map(|n| n.code).collect::<Vec<_>>(), ["on-policy-unavailable-unknown"]);
    // The findings say what the choice means.
    for choice in [OnPolicyUnavailable::Reject, OnPolicyUnavailable::Policy, OnPolicyUnavailable::Skip] {
        let cfg = DnsConfig {
            nameservers: vec!["1.2.3.4".into()],
            nameserver_policy: vec![PolicyEntry::new("rule-set:Ghost", &["1.2.3.5"])],
            on_policy_unavailable: choice,
            ..base()
        };
        let report = cfg.validate(&hooks(&Loading::new()));
        let finding = report.warnings.iter().find(|w| w.code == "domain-set-missing").expect("finding");
        assert!(finding.message.contains("rule-set:Ghost cannot be evaluated"), "{}", finding.message);
        assert!(finding.message.contains(&format!("on-policy-unavailable: {}", choice.as_str())), "{}", finding.message);
    }
}
