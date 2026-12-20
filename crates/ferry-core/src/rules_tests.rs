use super::*;

fn engine(lines: &[&str]) -> RuleEngine {
    let lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    let (e, report) = RuleEngine::build(&lines, &HashMap::new(), None, |_| true);
    assert!(report.skipped.is_empty() && report.refusing.is_empty(), "{report:?}");
    e
}

fn input<'a>(domain: Option<&'a str>, ip: Option<&str>, port: u16) -> MatchInput<'a> {
    MatchInput {
        domain,
        ip: ip.map(|s| s.parse().unwrap()),
        ip_lazy: false,
        src: "127.0.0.1:50000".parse().unwrap(),
        dst_port: port,
        network: Network::Tcp,
        process: None,
        process_path: None,
        process_origin: None,
        process_hidden: false,
    }
}

fn target(e: &RuleEngine, i: &MatchInput<'_>) -> String {
    e.find(i).map(|n| e.rule(n).target.to_string()).unwrap_or_else(|| "-".into())
}

/// Independent reference: every rule in order, each kind matched by plain
/// string and network operations, no index.
fn linear(e: &RuleEngine, i: &MatchInput<'_>) -> Option<usize> {
    e.linear(i)
}

#[test]
fn routes_by_program() {
    let e = engine(&[
        "PROCESS-PATH,/Applications/Exact.app/Contents/MacOS/Exact,PATH",
        "PROCESS-NAME,Skydive,NAME",
        "PROCESS-NAME-REGEX,(?i)^codex,NAME-RE",
        "PROCESS-PATH-REGEX,^/opt/tools/,PATH-RE",
        "DOMAIN-SUFFIX,example.com,DOMAIN",
        "MATCH,FINAL",
    ]);
    assert!(e.uses_process());
    let by = |name: Option<&str>, path: Option<&str>, domain: Option<&str>| {
        let mut i = input(domain, Some("203.0.113.9"), 443);
        i.process = name;
        i.process_path = path;
        e.rule(e.find(&i).unwrap()).target.to_string()
    };
    assert_eq!(by(Some("Skydive"), Some("/Users/a/.codex/skydive/Skydive.app/Contents/MacOS/Skydive"), None), "NAME");
    assert_eq!(by(Some("skydive"), None, None), "NAME", "case does not matter for names");
    assert_eq!(by(Some("Skydive Helper"), None, None), "FINAL", "the whole name must match");
    assert_eq!(by(Some("Exact"), Some("/Applications/Exact.app/Contents/MacOS/Exact"), None), "PATH");
    assert_eq!(by(Some("Exact"), Some("/tmp/Exact"), None), "FINAL");
    assert_eq!(by(Some("Codex (Aperitif)"), None, None), "NAME-RE");
    assert_eq!(by(Some("x"), Some("/opt/tools/bin/x"), None), "PATH-RE");
    assert_eq!(by(Some("Skydive"), None, Some("www.example.com")), "NAME");
    assert_eq!(by(None, None, Some("www.example.com")), "DOMAIN");
    assert_eq!(by(None, None, None), "FINAL");

    let mut i = input(None, Some("203.0.113.9"), 443);
    i.process = Some("com.apple.WebKit.Networking");
    i.process_origin = Some(("Skydive", "/Users/a/.codex/skydive/Skydive.app/Contents/MacOS/Skydive"));
    assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "NAME");
    i.process_origin = Some(("x", "/opt/tools/bin/x"));
    assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "PATH-RE");
    i.process_origin = None;
    assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "FINAL");

    assert!(!engine(&["DOMAIN,a.test,X", "MATCH,Y"]).uses_process());
    let (_, report) = RuleEngine::build(
        &["PROCESS-NAME,,X".to_string(), "PROCESS-NAME-REGEX,(,X".to_string(), "PROCESS-NAME-WILDCARD,,X".to_string()],
        &HashMap::new(),
        None,
        |_| true,
    );
    assert_eq!(report.skipped.len(), 3, "{report:?}");
}

#[test]
fn process_wildcards() {
    let e = engine(&[
        "PROCESS-NAME-WILDCARD,Sky*,NAME",
        "PROCESS-NAME-WILDCARD,?url,ONE",
        "PROCESS-PATH-WILDCARD,/Applications/*.app/Contents/MacOS/*,APPS",
        "PROCESS-PATH-WILDCARD,/opt/??/bin/tool,TWO",
        "MATCH,FINAL",
    ]);
    assert!(e.uses_process());
    let by = |name: &str, path: &str| {
        let mut i = input(None, Some("203.0.113.9"), 443);
        i.process = Some(name);
        i.process_path = Some(path);
        target(&e, &i)
    };
    assert_eq!(by("Skydive", "/x/Skydive"), "NAME");
    assert_eq!(by("skydive helper", "/x"), "NAME", "names ignore case; * spans spaces");
    assert_eq!(by("Sk", "/x"), "FINAL");
    assert_eq!(by("curl", "/usr/bin/curl"), "ONE");
    assert_eq!(by("xcurl", "/usr/bin/xcurl"), "FINAL", "? is exactly one character");
    assert_eq!(by("Safari", "/Applications/Safari.app/Contents/MacOS/Safari"), "APPS");
    assert_eq!(by("Safari", "/applications/Safari.app/Contents/MacOS/Safari"), "FINAL", "paths keep their case");
    assert_eq!(by("tool", "/opt/ab/bin/tool"), "TWO");
    assert_eq!(by("tool", "/opt/abc/bin/tool"), "FINAL");
    // The helper working for an app counts too.
    let mut i = input(None, Some("203.0.113.9"), 443);
    i.process = Some("nsurlsessiond");
    i.process_origin = Some(("Skype", "/Applications/Skype.app/Contents/MacOS/Skype"));
    assert_eq!(target(&e, &i), "NAME");

    for (p, t, want) in [("*", "", true), ("a*b*c", "aXXbYc", true), ("a*b*c", "acb", false), ("*.txt", "a.txt.gz", false), ("**x", "x", true)] {
        assert_eq!(Wildcard::new(p).matches(t), want, "{p} {t}");
    }
}

#[test]
fn first_match_wins_across_indexes() {
    let e = engine(&[
        "DOMAIN,api.example.com,A",
        "DOMAIN-KEYWORD,track,B",
        "DOMAIN-SUFFIX,example.com,C",
        "IP-CIDR,10.0.0.0/8,D,no-resolve",
        "DST-PORT,22/8000-8100,E",
        "IP-CIDR,10.1.0.0/16,F",
        "DOMAIN-SUFFIX,com,G",
        "MATCH,H",
    ]);
    let cases = [
        (Some("api.example.com"), None, 443, "A"),
        (Some("track.example.com"), None, 443, "B"),
        (Some("www.example.com"), None, 443, "C"),
        (Some("example.com"), None, 443, "C"),
        (Some("notexample.com"), None, 443, "G"),
        (None, Some("10.1.2.3"), 443, "D"),
        (None, Some("192.168.1.1"), 8050, "E"),
        (Some("foo.org"), None, 22, "E"),
        (Some("foo.org"), None, 443, "H"),
        (None, Some("::ffff:10.1.2.3"), 443, "D"),
    ];
    for (domain, ip, port, want) in cases {
        let i = input(domain, ip, port);
        let got = e.find(&i).unwrap();
        assert_eq!(&*e.rule(got).target, want, "{domain:?} {ip:?} {port}");
        assert_eq!(Some(got), linear(&e, &i), "differs from linear scan: {domain:?} {ip:?}");
    }
}

#[test]
fn keyword_automaton_matches_like_substring_search() {
    let e = engine(&[
        "DOMAIN-KEYWORD,google,A",
        "DOMAIN-KEYWORD,oogle,B",
        "DOMAIN-KEYWORD,GooGle,C",
        "DOMAIN-SUFFIX,example.com,D",
        "DOMAIN-KEYWORD,ample,E",
        "DOMAIN-KEYWORD,le.c,F",
        "MATCH,Z",
    ]);
    for domain in ["www.google.com", "oogle.net", "example.com", "sample.org", "apple.cn", "none.test", "x.ample.example.com"] {
        let i = input(Some(domain), None, 443);
        assert_eq!(e.find(&i), linear(&e, &i), "{domain}");
    }
    let target = |d| e.rule(e.find(&input(Some(d), None, 443)).unwrap()).target.to_string();
    assert_eq!(target("www.google.com"), "A");
    assert_eq!(target("oogle.net"), "B", "a longer keyword must not hide a shorter overlapping one");
    assert_eq!(target("sample.org"), "E");
    assert_eq!(target("apple.cn"), "F", "keywords may span a dot");
}

#[test]
fn lazy_resolution_follows_clash_semantics() {
    let e = engine(&[
        "IP-CIDR,1.1.1.0/24,EARLY,no-resolve",
        "DOMAIN-SUFFIX,direct.test,DOMAIN",
        "IP-CIDR,1.1.0.0/16,LATE",
        "MATCH,FINAL",
    ]);
    let hit = e.find(&input(Some("a.direct.test"), None, 443));
    assert_eq!(&*e.rule(hit.unwrap()).target, "DOMAIN");
    assert!(!e.wants_ip(hit));
    let hit = e.find(&input(Some("other.test"), None, 443));
    assert_eq!(&*e.rule(hit.unwrap()).target, "FINAL");
    assert!(e.wants_ip(hit));
    let mut i = input(Some("other.test"), Some("1.1.1.1"), 443);
    i.ip_lazy = true;
    assert_eq!(&*e.rule(e.find(&i).unwrap()).target, "LATE");
    assert_eq!(&*e.rule(e.find(&input(None, Some("1.1.1.1"), 443)).unwrap()).target, "EARLY");
}

#[test]
fn rule_sets_and_skips() {
    let ads = Arc::new(RuleSet::new("ads", "domain"));
    ads.load_lines(["+.ads.test", "exact.test", ".sub.test", "*.one.test", "# comment"].into_iter(), None);
    let lan = Arc::new(RuleSet::new("lan", "classical"));
    lan.load_lines(
        ["IP-CIDR,192.168.0.0/16,no-resolve", "DOMAIN-SUFFIX,lan", "DST-PORT,5353", "AND,((NETWORK,udp),(DST-PORT,9))"]
            .into_iter(),
        None,
    );
    assert_eq!(ads.entries(), 4);
    assert!(ads.ready() && lan.ready());
    let sets: HashMap<String, Arc<RuleSet>> = [("ads".to_string(), ads), ("lan".to_string(), lan)].into_iter().collect();
    let lines: Vec<String> = [
        "RULE-SET,ads,REJECT",
        "RULE-SET,lan,DIRECT",
        "RULE-SET,missing,DIRECT",
        "GEOSITE,cn,DIRECT",
        "AND,((DOMAIN,a.com),(MADE-UP,x)),REJECT",
        "DOMAIN,x.test,NOPE",
        "MATCH,PROXY",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (e, report) = RuleEngine::build(&lines, &sets, None, |t| t != "NOPE");
    // Without a GEOSITE source the rule cannot be read; nor can a logical
    // rule with a condition that cannot.
    assert_eq!(report.skipped.len(), 3, "{report:?}");
    assert_eq!(report.refusing, [("DOMAIN,x.test,NOPE".to_string(), "NOPE".to_string())]);
    let t = |d: Option<&str>, ip: Option<&str>, port| target(&e, &input(d, ip, port));
    assert_eq!(t(Some("x.test"), None, 80), "NOPE");
    assert_eq!(t(Some("x.ads.test"), None, 80), "REJECT");
    assert_eq!(t(Some("ads.test"), None, 80), "REJECT");
    assert_eq!(t(Some("sub.test"), None, 80), "PROXY");
    assert_eq!(t(Some("a.sub.test"), None, 80), "REJECT");
    assert_eq!(t(Some("a.one.test"), None, 80), "REJECT");
    assert_eq!(t(Some("a.b.one.test"), None, 80), "PROXY", "*. is one label, as in mihomo");
    assert_eq!(t(Some("one.test"), None, 80), "PROXY");
    assert_eq!(t(Some("printer.lan"), None, 80), "DIRECT");
    assert_eq!(t(None, Some("192.168.3.4"), 80), "DIRECT");
    assert_eq!(t(Some("foo.test"), None, 5353), "DIRECT");
    assert_eq!(t(Some("foo.test"), None, 80), "PROXY");
    let mut udp = input(Some("foo.test"), None, 9);
    udp.network = Network::Udp;
    assert_eq!(target(&e, &udp), "DIRECT", "a logical entry inside a classical set");
}

#[test]
fn domain_set_wildcards() {
    let mut set = DomainSet::default();
    for p in ["www.*.example.com", "+.*.wild.test", ".deep.test", "'Quoted.Test'"] {
        set.insert_pattern(p);
    }
    for (d, want) in [
        ("www.a.example.com", true),
        ("www.a.b.example.com", false),
        ("x.wild.test", true),
        ("a.b.x.wild.test", true),
        ("wild.test", false),
        ("a.deep.test", true),
        ("deep.test", false),
        ("quoted.test", true),
    ] {
        assert_eq!(set.contains(d), want, "{d}");
    }
    let mut mrs = DomainSet::default();
    for k in ["+.sub.test", "sub.test", "*.one.test", "exact.test"] {
        mrs.insert_mrs_key(k);
    }
    for (d, want) in [("a.b.sub.test", true), ("sub.test", true), ("x.one.test", true), ("one.test", false), ("exact.test", true), ("a.exact.test", false)] {
        assert_eq!(mrs.contains(d), want, "{d}");
    }
}

#[test]
fn mrs_sets_load_into_rule_sets() {
    let (content, count) = crate::mrs::parse(&crate::mrs::encode::domain(&["+.ads.test", "ads.test", "*.one.test"]), "domain").unwrap();
    let ads = Arc::new(RuleSet::new("ads", "domain"));
    assert!(!ads.ready());
    assert_eq!(ads.contains_domain("ads.test"), None, "not loaded: no answer");
    ads.load_mrs(content, count);
    assert_eq!((ads.entries(), ads.contains_domain("x.ads.test")), (3, Some(true)));
    let v4 = |s: &str| ip_key(s.parse().unwrap());
    let (content, count) =
        crate::mrs::parse(&crate::mrs::encode::ipcidr(&[(v4("10.0.0.0"), v4("10.0.255.255")), (v4("10.1.0.0"), v4("10.1.0.9"))]), "ipcidr")
            .unwrap();
    let nets = Arc::new(RuleSet::new("nets", "ipcidr"));
    nets.load_mrs(content, count);
    let sets: HashMap<String, Arc<RuleSet>> = [("ads".into(), ads), ("nets".into(), nets)].into_iter().collect();
    let lines: Vec<String> = ["RULE-SET,ads,REJECT", "RULE-SET,nets,LAN,no-resolve", "MATCH,PROXY"].iter().map(|s| s.to_string()).collect();
    let (e, _) = RuleEngine::build(&lines, &sets, None, |_| true);
    let t = |d: Option<&str>, ip: Option<&str>| target(&e, &input(d, ip, 443));
    assert_eq!(t(Some("a.ads.test"), None), "REJECT");
    assert_eq!(t(Some("ads.test"), None), "REJECT");
    assert_eq!(t(Some("b.one.test"), None), "REJECT");
    assert_eq!(t(None, Some("10.0.200.1")), "LAN");
    assert_eq!(t(None, Some("10.1.0.9")), "LAN");
    assert_eq!(t(None, Some("10.1.0.10")), "PROXY");
    assert_eq!(t(None, Some("::ffff:10.0.0.1")), "LAN");
    assert_eq!(t(None, Some("::1")), "PROXY");
}

fn sets_with(pending: &[&str], loaded: &[(&str, &str, &[&str])]) -> HashMap<String, Arc<RuleSet>> {
    let mut sets = HashMap::new();
    for name in pending {
        sets.insert(name.to_string(), Arc::new(RuleSet::new(name, "domain")));
    }
    for (name, behavior, lines) in loaded {
        let set = Arc::new(RuleSet::new(name, behavior));
        set.load_lines(lines.iter().copied(), None);
        sets.insert(name.to_string(), set);
    }
    sets
}

fn build(lines: &[&str], sets: &HashMap<String, Arc<RuleSet>>, subs: &[(&str, &[&str])]) -> RuleEngine {
    let lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    let sub_rules: BTreeMap<String, Vec<String>> =
        subs.iter().map(|(n, l)| (n.to_string(), l.iter().map(|s| s.to_string()).collect())).collect();
    let site = crate::geosite::load(
        &crate::geosite::encode::file(&[("CN", &[(2, "cn", &[]), (3, "baidu.com", &[])]), ("ADS", &[(0, "adserver", &[])])]),
        &["cn".into(), "ads".into()],
    )
    .unwrap();
    let geosite = move |code: &str| -> Result<Option<Arc<GeoSiteSet>>, String> {
        match code.to_ascii_lowercase().as_str() {
            "pending" => Ok(None),
            c => site.get(c).cloned().map(Some).ok_or_else(|| format!("没有 {c}")),
        }
    };
    let inputs = Inputs { sets, geoip: None, geosite: &geosite, sub_rules: &sub_rules };
    let (e, report) = RuleEngine::build_with(&lines, &inputs, |_| true);
    assert!(report.skipped.is_empty(), "{report:?}");
    e
}

#[test]
fn logical_rules_parse_and_match() {
    let sets = sets_with(&[], &[("ads", "domain", &["+.ads.test"])]);
    let e = build(
        &[
            "AND,((DOMAIN,a.com),(NETWORK,UDP)),A-UDP",
            "OR,((DOMAIN-SUFFIX,b.com),(DST-PORT,8443)),B-OR",
            "NOT,((DOMAIN-SUFFIX,c.com)),NOT-C",
            "MATCH,FINAL",
        ],
        &sets,
        &[],
    );
    let mut udp = input(Some("a.com"), None, 53);
    udp.network = Network::Udp;
    assert_eq!(target(&e, &udp), "A-UDP");
    assert_eq!(target(&e, &input(Some("x.b.com"), None, 443)), "B-OR");
    assert_eq!(target(&e, &input(Some("x.org"), None, 8443)), "B-OR");
    assert_eq!(target(&e, &input(Some("a.com"), None, 443)), "NOT-C", "TCP to a.com is not c.com");
    assert_eq!(target(&e, &input(Some("www.c.com"), None, 443)), "FINAL");

    // Nesting, rule sets, GEOSITE, regexes with commas inside the
    // parentheses, and the policy after it all.
    let e = build(
        &[
            "AND,((OR,((RULE-SET,ads),(GEOSITE,ads))),(NOT,((DST-PORT,80)))),ADS",
            "OR,((AND,((DOMAIN-REGEX,^v(1|2)\\.x\\.test$),(NETWORK,tcp))),(GEOSITE,cn)),NESTED",
            "NOT,((OR,((NETWORK,tcp),(NETWORK,udp)))),NEVER",
            "MATCH,FINAL",
        ],
        &sets,
        &[],
    );
    assert_eq!(target(&e, &input(Some("x.ads.test"), None, 443)), "ADS");
    assert_eq!(target(&e, &input(Some("my-adserver.net"), None, 443)), "ADS");
    assert_eq!(target(&e, &input(Some("x.ads.test"), None, 80)), "FINAL");
    assert_eq!(target(&e, &input(Some("v2.x.test"), None, 80)), "NESTED");
    assert_eq!(target(&e, &input(Some("v3.x.test"), None, 80)), "FINAL");
    assert_eq!(target(&e, &input(Some("www.baidu.com"), None, 80)), "FINAL", "Full is the name only");
    assert_eq!(target(&e, &input(Some("baidu.com"), None, 80)), "NESTED");
    assert_eq!(target(&e, &input(Some("a.b.cn"), None, 80)), "NESTED");

    // What cannot be parsed is reported, nothing else.
    let bad = [
        "AND,(DOMAIN,a.com),X",
        "AND,((DOMAIN,a.com),X",
        "NOT,((DOMAIN,a),(DOMAIN,b)),X",
        "AND,(),X",
        "OR,((MATCH)),X",
        "AND,((DOMAIN,a.com),(NETWORK,icmp)),X",
        "AND,((DOMAIN,a.com)),",
        "SUB-RULE,(DOMAIN,a.com),missing-list",
        "SUB-RULE,DOMAIN,a.com,x",
    ];
    let lines: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
    let (e, report) = RuleEngine::build(&lines, &HashMap::new(), None, |_| true);
    assert_eq!(report.skipped.len(), bad.len(), "{report:#?}");
    assert!(e.rules().is_empty());
    let deep = format!("{}DOMAIN,a.com{},X", "NOT,((".repeat(40), "))".repeat(40));
    let (_, report) = RuleEngine::build(&[deep], &HashMap::new(), None, |_| true);
    assert!(report.skipped[0].contains("太深"), "{report:?}");
}

#[test]
fn logical_rules_respect_no_resolve_and_ask_for_the_ip() {
    let e = build(
        &[
            "AND,((IP-CIDR,1.1.1.0/24,no-resolve),(DST-PORT,443)),EARLY",
            "DOMAIN-SUFFIX,direct.test,DOMAIN",
            "OR,((DOMAIN,both.test),(IP-CIDR,9.9.9.0/24)),LATE",
            "NOT,((IP-CIDR,10.0.0.0/8)),PUBLIC",
            "MATCH,FINAL",
        ],
        &HashMap::new(),
        &[],
    );
    // Decided by a domain before anything needs the IP: no lookup.
    let hit = e.find(&input(Some("a.direct.test"), None, 443));
    assert_eq!(&*e.rule(hit.unwrap()).target, "DOMAIN");
    assert!(!e.wants_ip(hit));
    // The OR's domain condition decides without the IP.
    let hit = e.find(&input(Some("both.test"), None, 443));
    assert_eq!(&*e.rule(hit.unwrap()).target, "LATE");
    assert!(!e.wants_ip(hit));
    // A NOT of an IP condition must not be decided from a missing IP: the
    // first pass passes it over and asks for the IP.
    let first = e.find(&input(Some("other.test"), None, 443));
    assert_eq!(&*e.rule(first.unwrap()).target, "FINAL");
    assert!(e.wants_ip(first));
    let resolved = |ip: &str| {
        let mut i = input(Some("other.test"), Some(ip), 443);
        i.ip_lazy = true;
        let got = e.find(&i);
        assert_eq!(got, linear(&e, &i));
        e.rule(got.unwrap()).target.to_string()
    };
    assert_eq!(resolved("10.1.2.3"), "FINAL");
    assert_eq!(resolved("203.0.113.1"), "PUBLIC");
    assert_eq!(resolved("9.9.9.9"), "LATE");
    // The no-resolve condition before the first resolving rule stays blind
    // to a looked-up IP, but sees an IP the connection was made to.
    assert_eq!(resolved("1.1.1.1"), "PUBLIC");
    assert_eq!(target(&e, &input(None, Some("1.1.1.1"), 443)), "EARLY");
    // `no-resolve` after the whole rule covers every condition in it.
    let e = build(&["NOT,((IP-CIDR,10.0.0.0/8)),PUBLIC,no-resolve", "MATCH,FINAL"], &HashMap::new(), &[]);
    let hit = e.find(&input(Some("x.test"), None, 443));
    assert_eq!(&*e.rule(hit.unwrap()).target, "PUBLIC", "no IP and not asking for one: NOT(false)");
    assert!(!e.wants_ip(hit));
}

#[test]
fn sub_rules_decide_inside_and_fall_through_when_nothing_matches() {
    let e = build(
        &[
            "SUB-RULE,(NETWORK,udp),udp-rules",
            "SUB-RULE,(AND,((DOMAIN-SUFFIX,x.test),(DST-PORT,443))),web",
            "DOMAIN-SUFFIX,x.test,X",
            "MATCH,FINAL",
        ],
        &HashMap::new(),
        &[
            ("udp-rules", &["DST-PORT,53,DNS", "SUB-RULE,(DST-PORT,443),quic", "DOMAIN-SUFFIX,game.test,GAME"]),
            ("quic", &["DOMAIN,blocked.test,REJECT"]),
            ("web", &["DOMAIN,api.x.test,API", "IP-CIDR,10.0.0.0/8,INNER"]),
        ],
    );
    let udp = |d: &str, port| {
        let mut i = input(Some(d), None, port);
        i.network = Network::Udp;
        target(&e, &i)
    };
    assert_eq!(udp("any.test", 53), "DNS");
    assert_eq!(udp("blocked.test", 443), "REJECT", "a SUB-RULE inside a sub-rule list");
    assert_eq!(udp("other.test", 443), "FINAL", "nothing in quic or udp-rules: on to the main list");
    assert_eq!(udp("a.game.test", 9999), "GAME");
    assert_eq!(target(&e, &input(Some("api.x.test"), None, 443)), "API");
    assert_eq!(target(&e, &input(Some("api.x.test"), None, 80)), "X");
    // The sub-rule's rules are reported where they are.
    let hit = e.find(&input(Some("api.x.test"), None, 443)).unwrap();
    assert!(hit >= e.rules().len(), "a rule of a sub-rule list");
    assert_eq!(e.sub_rules(&e.rules()[1]).len(), 2);
    assert!(e.rules()[0].is_sub_rule());
    // An IP rule inside a list asks for the IP only when the list is
    // reached and decides nothing before it.
    let first = e.find(&input(Some("www.x.test"), None, 443));
    assert_eq!(&*e.rule(first.unwrap()).target, "X");
    assert!(e.wants_ip(first), "INNER, inside web, comes before X and needs the IP");
    let mut i = input(Some("www.x.test"), Some("10.9.9.9"), 443);
    i.ip_lazy = true;
    assert_eq!(target(&e, &i), "INNER");
    let first = e.find(&input(Some("api.x.test"), None, 443));
    assert!(!e.wants_ip(first), "API is decided before INNER");

    // A list that leads back to itself is refused, and only that line.
    let lines: Vec<String> = ["SUB-RULE,(NETWORK,tcp),a", "MATCH,FINAL"].iter().map(|s| s.to_string()).collect();
    let subs: BTreeMap<String, Vec<String>> = [
        ("a".to_string(), vec!["SUB-RULE,(DST-PORT,1),b".to_string(), "DST-PORT,2,TWO".to_string()]),
        ("b".to_string(), vec!["SUB-RULE,(DST-PORT,1),a".to_string(), "DST-PORT,1,ONE".to_string()]),
    ]
    .into_iter()
    .collect();
    let none = HashMap::new();
    let inputs = Inputs { sets: &none, geoip: None, geosite: &no_geosite, sub_rules: &subs };
    let (e, report) = RuleEngine::build_with(&lines, &inputs, |_| true);
    assert_eq!(report.skipped.len(), 1, "{report:?}");
    assert!(report.skipped[0].contains("引用了自己"), "{report:?}");
    assert_eq!(target(&e, &input(None, Some("1.2.3.4"), 1)), "ONE");
    assert_eq!(target(&e, &input(None, Some("1.2.3.4"), 2)), "TWO");
    assert_eq!(target(&e, &input(None, Some("1.2.3.4"), 3)), "FINAL");
}

#[test]
fn a_pending_rule_set_does_not_let_traffic_fall_to_direct() {
    let sets = sets_with(&["proxy-list", "cn-list", "ads"], &[]);
    let e = build(
        &[
            "RULE-SET,ads,REJECT",
            "RULE-SET,proxy-list,PROXY",
            "DOMAIN-SUFFIX,known.test,PROXY",
            "RULE-SET,cn-list,DIRECT",
            "GEOSITE,pending,PROXY",
            "DOMAIN-SUFFIX,home.test,DIRECT",
            "MATCH,DIRECT",
        ],
        &sets,
        &[],
    );
    let held = |d: &str| {
        let i = input(Some(d), None, 443);
        let got = e.find(&i);
        assert_eq!(got, linear(&e, &i), "{d}");
        let rule = e.rule(got.unwrap());
        (rule.target.to_string(), format!("{},{}", rule.kind, rule.payload))
    };
    // Would fall to a DIRECT rule past a pending set that leads elsewhere:
    // refused, naming the first such set.
    assert_eq!(held("a.home.test"), (HOLD_TARGET.to_string(), "RULE-SET,ads".to_string()));
    assert_eq!(held("x.test").0, HOLD_TARGET);
    // Decided before reaching the DIRECT rules: unaffected.
    assert_eq!(held("a.known.test").0, "PROXY");
    // Once the sets are loaded, everything is decided normally, at once.
    sets["ads"].load_lines(["+.ads.test"].into_iter(), None);
    sets["proxy-list"].load_lines(["+.p.test"].into_iter(), None);
    assert_eq!(held("x.ads.test").0, "REJECT");
    assert_eq!(held("a.p.test").0, "PROXY");
    // The GEOSITE database is still missing, and leads to a proxy.
    assert_eq!(held("a.home.test"), (HOLD_TARGET.to_string(), "GEOSITE,pending".to_string()));

    // A pending set that would only have sent the connection to DIRECT
    // changes nothing.
    let e = build(&["RULE-SET,cn-list,DIRECT", "MATCH,PROXY"], &sets, &[]);
    assert_eq!(target(&e, &input(Some("a.test"), None, 443)), "PROXY");
    let e = build(&["RULE-SET,cn-list,DIRECT", "MATCH,DIRECT"], &sets, &[]);
    assert_eq!(target(&e, &input(Some("a.test"), None, 443)), "DIRECT");
    // The rule that decides names a group. What counts is where that group
    // sends the connection when it is routed, which the router tells
    // (P5 item 01: this used to be worked out once, when the profile was
    // loaded, from whether the group could ever end on DIRECT).
    let e = build(&["RULE-SET,proxy-list,PROXY", "RULE-SET,cn-list,PROXY", "MATCH,GROUP"], &sets, &[]);
    let i = input(Some("a.test"), None, 443);
    let settled = |direct: &[&str]| e.rule(e.lookup(&i).settled(&|policy| direct.contains(&policy)).unwrap()).target.to_string();
    assert_eq!(settled(&["DIRECT"]), "GROUP", "the group is on a proxy");
    assert_eq!(settled(&["DIRECT", "GROUP"]), HOLD_TARGET, "the group is on DIRECT, PROXY is not");
    assert_eq!(settled(&["DIRECT", "GROUP", "PROXY"]), "GROUP", "both are on DIRECT: nothing to lose");
    // Inside logical rules and sub-rule lists, by the same three-valued logic.
    let e = build(
        &[
            "AND,((RULE-SET,cn-list),(NETWORK,tcp)),PROXY",
            "OR,((RULE-SET,cn-list),(NETWORK,udp)),PROXY2",
            "SUB-RULE,(NETWORK,tcp),s",
            "MATCH,DIRECT",
        ],
        &sets,
        &[("s", &["RULE-SET,cn-list,REJECT"])],
    );
    let mut udp = input(Some("a.test"), None, 443);
    udp.network = Network::Udp;
    assert_eq!(target(&e, &udp), "PROXY2", "AND is false on UDP whatever the set; OR true");
    let tcp = input(Some("a.test"), None, 443);
    assert_eq!(target(&e, &tcp), HOLD_TARGET);
    assert_eq!(e.find(&tcp), linear(&e, &tcp));
    let e = build(&["SUB-RULE,(NETWORK,tcp),s", "MATCH,DIRECT"], &sets, &[("s", &["RULE-SET,cn-list,REJECT"])]);
    let got = e.find(&tcp).unwrap();
    assert_eq!(&*e.rule(got).target, HOLD_TARGET, "pending inside the list");
    assert!(e.wants_geosite() == false && build(&["GEOSITE,pending,X"], &sets, &[]).wants_geosite());
}

#[test]
fn gated_logical_rules_match_like_a_scan() {
    // Gates only narrow which rules are evaluated; the answer must be the
    // linear one for every input.
    let sets = sets_with(&["pend"], &[("set", "domain", &["+.s.test"])]);
    let lines = [
        "AND,((DOMAIN-SUFFIX,g1.test),(NETWORK,udp)),G1",
        "OR,((DOMAIN,exact.test),(DOMAIN-KEYWORD,kw)),G2",
        "AND,((DOMAIN-KEYWORD,mix),(OR,((DST-PORT,80),(RULE-SET,set)))),G3",
        "SUB-RULE,(DOMAIN-SUFFIX,sub.test),list",
        "OR,((DOMAIN,u.test),(DST-PORT,7)),UNGATED",
        "AND,((RULE-SET,pend),(DOMAIN-SUFFIX,p.test)),PENDING",
        "DOMAIN-SUFFIX,test,T",
        "IP-CIDR,10.0.0.0/8,NET",
        "MATCH,DIRECT",
    ];
    let e = build(&lines, &sets, &[("list", &["DST-PORT,443,SUB443"])]);
    assert_eq!(e.slow.len(), 2, "only the ungated OR and MATCH are scanned");
    let domains = [
        "g1.test", "a.g1.test", "exact.test", "akwb.org", "mix.s.test", "mix.org", "x.sub.test", "u.test", "p.test",
        "a.p.test", "other.org", "zz.test",
    ];
    for d in domains {
        for port in [7, 80, 443, 9] {
            for net in [Network::Tcp, Network::Udp] {
                for ip in [None, Some("10.1.1.1")] {
                    let mut i = input(Some(d), ip, port);
                    i.network = net;
                    assert_eq!(e.find(&i), linear(&e, &i), "{d} {port} {net:?} {ip:?}");
                }
            }
        }
    }
    let mut i = input(Some("a.g1.test"), None, 1);
    i.network = Network::Udp;
    assert_eq!(target(&e, &i), "G1");
    assert_eq!(target(&e, &input(Some("x.kw.org"), None, 1)), "G2");
    assert_eq!(target(&e, &input(Some("mix.s.test"), None, 1)), "G3");
    assert_eq!(target(&e, &input(Some("x.sub.test"), None, 443)), "SUB443");
    assert_eq!(target(&e, &input(Some("a.p.test"), None, 1)), "T", "pending, but T is not DIRECT");
    assert_eq!(target(&e, &input(Some("other.org"), None, 1)), "DIRECT", "the pending AND is false off its gate");
}

#[test]
fn indexed_lookup_matches_linear_scan_on_many_rules() {
    let mut lines = Vec::new();
    for i in 0..3000u32 {
        lines.push(match i % 7 {
            0 => format!("DOMAIN-SUFFIX,s{}.test,T{i}", i % 700),
            1 => format!("DOMAIN,h{}.s{}.test,T{i}", i % 13, i % 300),
            2 => format!("IP-CIDR,10.{}.{}.0/24,T{i},no-resolve", i % 200, i % 7),
            3 => format!("DOMAIN-KEYWORD,kw{}x,T{i}", i % 97),
            4 => format!("AND,((DOMAIN-SUFFIX,s{}.test),(DST-PORT,{})),T{i}", i % 500, 440 + i % 5),
            5 => format!("OR,((DOMAIN-KEYWORD,kw{}x),(IP-CIDR,10.{}.0.0/16,no-resolve)),T{i}", i % 50, i % 90),
            _ => format!("IP-CIDR,10.{}.0.0/16,T{i}", i % 150),
        });
    }
    lines.push("MATCH,END".into());
    let (e, report) = RuleEngine::build(&lines, &HashMap::new(), None, |_| true);
    assert!(report.skipped.is_empty());
    for n in 0..2000u32 {
        let domain = format!("h{}.s{}.test", n % 17, n % 900);
        let kw = format!("a.kw{}x.org", n % 120);
        let ip = format!("10.{}.{}.9", n % 256, n % 9);
        for i in [input(Some(&domain), None, 440 + (n % 6) as u16), input(Some(&kw), None, 443), input(None, Some(&ip), 443)] {
            assert_eq!(e.find(&i), linear(&e, &i));
        }
    }
}

/// Not a correctness test: prints how long one lookup takes with a large
/// rule list, against the plain scan. Run with
/// `cargo test --release -p ferry-core --no-default-features --lib -- --ignored --nocapture bench`.
#[test]
#[ignore]
fn bench_lookup_against_linear_scan() {
    let mut lines = Vec::new();
    for i in 0..30_000u32 {
        lines.push(match i % 10 {
            0..=5 => format!("DOMAIN-SUFFIX,site{i}.example,T"),
            6 | 7 => format!("DOMAIN,www.host{i}.example,T"),
            8 => format!("IP-CIDR,{}.{}.{}.0/24,T,no-resolve", 11 + i % 200, i % 250, i % 199),
            _ => format!("DOMAIN-KEYWORD,kw{i}zz,T"),
        });
    }
    lines.push("MATCH,END".into());
    let (e, _) = RuleEngine::build(&lines, &HashMap::new(), None, |_| true);
    let queries: Vec<String> = (0..2000u32).map(|n| format!("cdn{n}.unlisted{}.example", n % 37)).collect();
    let time = |f: &dyn Fn(&MatchInput<'_>) -> Option<usize>| {
        let start = std::time::Instant::now();
        let mut hits = 0usize;
        for q in &queries {
            hits += f(&input(Some(q), None, 443)).unwrap();
        }
        (start.elapsed().as_nanos() as f64 / queries.len() as f64, hits)
    };
    let (indexed, a) = time(&|i| e.find(i));
    let (scan, b) = time(&|i| linear(&e, i));
    assert_eq!(a, b);
    println!("30001 rules, domain that only matches MATCH: indexed {indexed:.0} ns, linear scan {scan:.0} ns per lookup");
}

/// The same with logical rules and SUB-RULEs mixed in: 1000 AND rules
/// gated by a domain, 200 OR rules of domains, 100 SUB-RULEs, and 20 rules
/// the gates cannot narrow (scanned on every lookup).
#[test]
#[ignore]
fn bench_lookup_with_logical_rules() {
    let mut lines = Vec::new();
    for i in 0..30_000u32 {
        lines.push(match i % 10 {
            0..=5 => format!("DOMAIN-SUFFIX,site{i}.example,T"),
            6 | 7 => format!("DOMAIN,www.host{i}.example,T"),
            8 => format!("IP-CIDR,{}.{}.{}.0/24,T,no-resolve", 11 + i % 200, i % 250, i % 199),
            _ => format!("DOMAIN-KEYWORD,kw{i}zz,T"),
        });
        if i % 30 == 0 {
            lines.push(format!("AND,((DOMAIN-SUFFIX,and{i}.example),(NETWORK,udp)),T"));
        }
        if i % 150 == 0 {
            lines.push(format!("OR,((DOMAIN,or{i}.example),(DOMAIN-KEYWORD,orkw{i})),T"));
        }
        if i % 300 == 0 {
            lines.push(format!("SUB-RULE,(DOMAIN-SUFFIX,sub{i}.example),s"));
        }
        if i % 1500 == 0 {
            lines.push(format!("AND,((NETWORK,udp),(DST-PORT,{})),T", 10_000 + i));
        }
    }
    lines.push("MATCH,END".into());
    let subs: BTreeMap<String, Vec<String>> = [("s".to_string(), vec!["DST-PORT,443,S".to_string()])].into_iter().collect();
    let none = HashMap::new();
    let inputs = Inputs { sets: &none, geoip: None, geosite: &no_geosite, sub_rules: &subs };
    let (e, report) = RuleEngine::build_with(&lines, &inputs, |_| true);
    assert!(report.skipped.is_empty());
    let queries: Vec<String> = (0..2000u32).map(|n| format!("cdn{n}.unlisted{}.example", n % 37)).collect();
    let time = |f: &dyn Fn(&MatchInput<'_>) -> Option<usize>| {
        let start = std::time::Instant::now();
        let mut hits = 0usize;
        for q in &queries {
            hits += f(&input(Some(q), None, 443)).unwrap();
        }
        (start.elapsed().as_nanos() as f64 / queries.len() as f64, hits)
    };
    let (indexed, a) = time(&|i| e.find(i));
    let (scan, b) = time(&|i| linear(&e, i));
    assert_eq!(a, b);
    println!(
        "{} rules ({} logical/SUB-RULE, {} scanned every time), domain that only matches MATCH: indexed {indexed:.0} ns, linear scan {scan:.0} ns per lookup",
        e.rules().len(),
        lines.iter().filter(|l| l.starts_with("AND") || l.starts_with("OR") || l.starts_with("SUB")).count(),
        e.slow.len()
    );
}

/// Not a correctness test: the cost of the refusal in front of a DIRECT
/// decision (P5 item 01), which is now worked out per connection. 30000
/// indexed rules, 20 rule sets that are not loaded (naming 5 policies),
/// then `MATCH,DIRECT`. Run with the other benchmarks (see above).
#[test]
#[ignore]
fn bench_lookup_past_pending_rule_sets() {
    let mut lines = Vec::new();
    let names: Vec<String> = (0..20).map(|n| format!("set{n}")).collect();
    for i in 0..30_000u32 {
        lines.push(match i % 10 {
            0..=5 => format!("DOMAIN-SUFFIX,site{i}.example,T"),
            6 | 7 => format!("DOMAIN,www.host{i}.example,T"),
            8 => format!("IP-CIDR,{}.{}.{}.0/24,T,no-resolve", 11 + i % 200, i % 250, i % 199),
            _ => format!("DOMAIN-KEYWORD,kw{i}zz,T"),
        });
        if i % 1500 == 0 {
            lines.push(format!("RULE-SET,set{},G{}", i / 1500, (i / 1500) % 5));
        }
    }
    lines.push("MATCH,DIRECT".into());
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let sets = sets_with(&refs, &[]);
    let (e, report) = RuleEngine::build(&lines, &sets, None, |_| true);
    assert!(report.skipped.is_empty());
    let queries: Vec<String> = (0..2000u32).map(|n| format!("cdn{n}.unlisted{}.example", n % 37)).collect();
    let time = |f: &dyn Fn(&MatchInput<'_>) -> usize| {
        let start = std::time::Instant::now();
        let mut hits = 0usize;
        for _ in 0..20 {
            for q in &queries {
                hits += f(&input(Some(q), None, 443));
            }
        }
        (start.elapsed().as_nanos() as f64 / (20 * queries.len()) as f64, hits)
    };
    let (decide, _) = time(&|i| e.lookup(i).rule().unwrap());
    let (held, a) = time(&|i| e.lookup(i).settled(&|p| p == "DIRECT").unwrap());
    let (asked, b) = time(&|i| e.lookup(i).settled(&|p| p == "DIRECT" || p.starts_with('G')).unwrap());
    assert_ne!(a, b);
    println!(
        "30021 rules, 20 rule sets pending, MATCH,DIRECT: decision only {decide:.0} ns; with the refusal worked out {held:.0} ns (first pending policy is not direct), {asked:.0} ns (all 5 policies asked, all direct)"
    );
}

/// P5 item 07: a program that is there but cannot be named (the system
/// would not say, or several programs share the port) leaves program
/// conditions pending: a connection that would fall through to DIRECT is
/// refused when a program rule before it names a policy that does not go
/// DIRECT. With no program behind the connection at all (a machine on the
/// LAN, a socket that is gone) it falls through as before.
#[test]
fn a_program_that_cannot_be_named_does_not_fall_through_to_direct() {
    let e = engine(&["PROCESS-NAME,Safari,PROXY", "PROCESS-PATH,/usr/bin/curl,DIRECT", "DST-PORT,25,MAIL", "MATCH,DIRECT"]);
    let decide = |e: &RuleEngine, name: Option<&'static str>, hidden: bool, port: u16| {
        let mut i = input(Some("a.test"), Some("203.0.113.1"), port);
        i.process = name;
        i.process_hidden = hidden;
        assert_eq!(e.find(&i), linear(e, &i));
        target(e, &i)
    };
    assert_eq!(decide(&e, None, false, 443), "DIRECT", "nothing behind it");
    assert_eq!(decide(&e, None, true, 443), PROGRAM_HOLD_TARGET, "may be Safari's");
    assert_eq!(decide(&e, None, true, 25), "MAIL", "a later rule that is not DIRECT decides");
    // The short name of another user's process decides PROCESS-NAME; the
    // path rule it leaves open names DIRECT, which refuses nothing.
    assert_eq!(decide(&e, Some("Safari"), true, 443), "PROXY");
    assert_eq!(decide(&e, Some("curl"), true, 443), "DIRECT");
    // A program rule that itself names DIRECT refuses nothing either.
    let e = engine(&["PROCESS-NAME,Safari,DIRECT", "MATCH,DIRECT"]);
    assert_eq!(decide(&e, None, true, 443), "DIRECT");
    // Inside logic: AND with a false part stays false; NOT stays pending.
    let e = engine(&["AND,((PROCESS-NAME,Safari),(DST-PORT,80)),PROXY", "NOT,((PROCESS-NAME,Safari)),OTHER", "MATCH,DIRECT"]);
    assert_eq!(decide(&e, None, true, 443), PROGRAM_HOLD_TARGET, "NOT of an open question is open");
    let e = engine(&["AND,((PROCESS-NAME,Safari),(DST-PORT,80)),PROXY", "MATCH,DIRECT"]);
    assert_eq!(decide(&e, None, true, 443), "DIRECT", "the port already says no");
    assert_eq!(decide(&e, None, true, 80), PROGRAM_HOLD_TARGET);
}

#[test]
fn unknown_programs_never_match_a_program_condition_either_way() {
    let e = build(
        &[
            "NOT,((PROCESS-NAME,Safari)),NOT-SAFARI",
            "NOT,((PROCESS-PATH-WILDCARD,/Applications/*)),NOT-APPS",
            "AND,((PROCESS-NAME-WILDCARD,curl*),(DST-PORT,80)),CURL-80",
            "OR,((PROCESS-NAME,Mail),(DST-PORT,25)),MAIL-OR-25",
            "AND,((NOT,((PROCESS-NAME,Mail))),(DST-PORT,143)),NOT-MAIL-143",
            "OR,((DST-PORT,9),(NOT,((PROCESS-PATH,/x)))),NINE-OR-NOT-X",
            "AND,((DST-PORT,7),(NOT,((PROCESS-NAME,Mail)))),FALSE-WINS",
            "MATCH,FINAL",
        ],
        &HashMap::new(),
        &[],
    );
    // (name, path) as the router passes them: both for an identified
    // program, the name only for another user's process, nothing when the
    // program is unknown, ambiguous or was not looked up.
    let who = [
        ("known Safari", Some("Safari"), Some("/Applications/Safari.app/Contents/MacOS/Safari")),
        ("known curl", Some("curl"), Some("/usr/bin/curl")),
        ("name only", Some("curl"), None),
        ("unknown", None, None),
    ];
    let cases: &[(u16, [&str; 4])] = &[
        // port: [known Safari, known curl, name only, unknown]
        // Safari is not "not Safari" nor "not under /Applications"; its
        // known path is not /x, so the OR with NOT(PROCESS-PATH,/x) is true.
        (443, ["NINE-OR-NOT-X", "NOT-SAFARI", "NOT-SAFARI", "FINAL"]),
        (80, ["NINE-OR-NOT-X", "NOT-SAFARI", "NOT-SAFARI", "FINAL"]),
        (25, ["MAIL-OR-25", "NOT-SAFARI", "NOT-SAFARI", "MAIL-OR-25"]),
        (143, ["NOT-MAIL-143", "NOT-SAFARI", "NOT-SAFARI", "FINAL"]),
        (9, ["NINE-OR-NOT-X", "NOT-SAFARI", "NOT-SAFARI", "NINE-OR-NOT-X"]),
        (7, ["NINE-OR-NOT-X", "NOT-SAFARI", "NOT-SAFARI", "FINAL"]),
    ];
    for (port, wants) in cases {
        for ((label, name, path), want) in who.iter().zip(wants) {
            let mut i = input(Some("a.test"), Some("203.0.113.1"), *port);
            i.process = *name;
            i.process_path = *path;
            assert_eq!(target(&e, &i), *want, "{label} port {port}");
            assert_eq!(e.find(&i), linear(&e, &i));
        }
    }
    // Without the NOT rules in front, the rest show their own logic.
    let e = build(
        &[
            "AND,((PROCESS-NAME-WILDCARD,curl*),(DST-PORT,80)),CURL-80",
            "NOT,((PROCESS-PATH,/usr/bin/curl)),NOT-CURL-PATH",
            "AND,((NOT,((PROCESS-NAME,Mail))),(DST-PORT,143)),NOT-MAIL-143",
            "MATCH,FINAL",
        ],
        &HashMap::new(),
        &[],
    );
    let t = |name: Option<&str>, path: Option<&str>, port| {
        let mut i = input(Some("a.test"), None, port);
        i.process = name;
        i.process_path = path;
        target(&e, &i)
    };
    assert_eq!(t(Some("curl"), Some("/usr/bin/curl"), 80), "CURL-80");
    assert_eq!(t(Some("curl"), None, 80), "CURL-80", "the name is known");
    assert_eq!(t(Some("curl"), None, 143), "NOT-MAIL-143", "the path rule is undecided, the name one is not");
    assert_eq!(t(Some("curl"), Some("/usr/bin/curl"), 143), "NOT-MAIL-143");
    assert_eq!(t(Some("wget"), Some("/usr/bin/wget"), 143), "NOT-CURL-PATH");
    assert_eq!(t(None, None, 143), "FINAL", "NOT of an unknown program is not a match");
    assert_eq!(t(None, None, 80), "FINAL");
}

/// 15.18 (a bug found by the scenario tests): an unreadable line was left
/// out without a trace, so what it might have sent to a proxy fell through
/// to a later DIRECT rule (`RULE-SET,missing,PROXY` then `MATCH,DIRECT`
/// sent everything direct). Now such a line is pending for good: only
/// connections that would end on DIRECT past it are refused.
#[test]
fn an_unreadable_line_does_not_let_traffic_fall_to_direct() {
    let build_lossy = |lines: &[&str], subs: &[(&str, &[&str])]| {
        let lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
        let sub_rules: BTreeMap<String, Vec<String>> =
            subs.iter().map(|(n, l)| (n.to_string(), l.iter().map(|s| s.to_string()).collect())).collect();
        let none = HashMap::new();
        let inputs = Inputs { sets: &none, geoip: None, geosite: &no_geosite, sub_rules: &sub_rules };
        let (e, report) = RuleEngine::build_with(&lines, &inputs, |_| true);
        assert!(!report.skipped.is_empty(), "the lines are still reported as not in effect");
        e
    };
    let at = |port| input(Some("a.test"), None, port);
    let e = build_lossy(
        &[
            "DST-PORT,1,PROXY",
            "RULE-SET,missing,PROXY",
            "DST-PORT,2,DIRECT",
            "DST-PORT,3,PROXY",
            "MATCH,DIRECT",
        ],
        &[],
    );
    assert_eq!(target(&e, &at(1)), "PROXY", "decided before the unreadable line");
    assert_eq!(target(&e, &at(2)), UNREADABLE_TARGET, "would have fallen to DIRECT past it");
    assert_eq!(target(&e, &at(3)), "PROXY", "a proxy rule after it is not affected");
    assert_eq!(target(&e, &at(9)), UNREADABLE_TARGET);
    let held = e.rule(e.find(&at(9)).unwrap());
    assert_eq!((&*held.kind, held.payload.as_str()), ("RULE-SET", "missing"), "the refusal names the line");
    assert_eq!(e.rules().len(), 4, "the line is still not one of the rules");
    for port in [1, 2, 3, 9] {
        assert_eq!(e.find(&at(port)), linear(&e, &at(port)), "{port}");
    }

    // A line that names DIRECT could only have sent it direct: nothing
    // changes. A line that names a group counts by where the group sends
    // a connection now, as the router tells: only while the group is on
    // DIRECT does the line stand for DIRECT (P5 item 01: a group that
    // merely could end on DIRECT used to count as DIRECT for good).
    let e = build_lossy(&["MADE-UP,x,DIRECT", "MATCH,DIRECT"], &[]);
    assert_eq!(target(&e, &at(9)), "DIRECT");
    let e = build_lossy(&["MADE-UP,x,GROUP", "MATCH,DIRECT"], &[]);
    assert_eq!(target(&e, &at(9)), UNREADABLE_TARGET);
    let settled = |direct: &[&str]| e.rule(e.lookup(&at(9)).settled(&|policy| direct.contains(&policy)).unwrap()).target.to_string();
    assert_eq!(settled(&["DIRECT"]), UNREADABLE_TARGET, "the group is on a proxy or on REJECT");
    assert_eq!(settled(&["DIRECT", "GROUP"]), "DIRECT", "the group is on DIRECT");
    // A line without a policy says nothing: left out as before.
    let e = build_lossy(&["DST-PORT,9", "MATCH,DIRECT"], &[]);
    assert_eq!(target(&e, &at(9)), "DIRECT");
    // A SUB-RULE to a list that does not exist, an unknown type, a bad
    // payload, inside a logical rule: all the same.
    for bad in ["SUB-RULE,(DST-PORT,9),nowhere", "IP-ASN,13335,PROXY", "DST-PORT,x-y,PROXY", "OR,((DST-PORT,9),(MADE-UP,x)),PROXY"] {
        let e = build_lossy(&[bad, "MATCH,DIRECT"], &[]);
        assert_eq!(target(&e, &at(9)), UNREADABLE_TARGET, "{bad}");
    }

    // Inside a sub-rule list (a circle between lists included): pending
    // when the list is entered, and only then.
    let e = build_lossy(
        &["SUB-RULE,(DST-PORT,9),s", "MATCH,DIRECT"],
        &[("s", &["MADE-UP,x,PROXY", "DST-PORT,9,DIRECT"]), ("c1", &["SUB-RULE,(DST-PORT,9),c2"]), ("c2", &["SUB-RULE,(DST-PORT,9),c1"])],
    );
    assert_eq!(target(&e, &at(9)), UNREADABLE_TARGET, "the list's own DIRECT rule comes after the unreadable line");
    assert_eq!(target(&e, &at(8)), "DIRECT", "the list is not entered");
    let e = build_lossy(&["SUB-RULE,(DST-PORT,9),c1", "MATCH,DIRECT"], &[("c1", &["SUB-RULE,(DST-PORT,9),c2"]), ("c2", &["SUB-RULE,(DST-PORT,9),c1"])]);
    assert_eq!(target(&e, &at(9)), UNREADABLE_TARGET);
    assert_eq!(target(&e, &at(8)), "DIRECT");
    for port in [8, 9] {
        assert_eq!(e.find(&at(port)), linear(&e, &at(port)), "{port}");
    }
}

/// P5 item 01: the refusal in front of a DIRECT decision is worked out per
/// connection from what the policies do at that moment, which the caller
/// tells. Nothing is remembered between two lookups, the caller is asked
/// once per policy, and not at all when nothing was in doubt.
#[test]
fn what_a_pending_rule_stands_for_is_asked_when_the_connection_is_decided() {
    use std::cell::RefCell;
    let sets = sets_with(&["s1", "s2"], &[]);
    let e = build(
        &[
            "DST-PORT,1,DIRECT",
            "RULE-SET,s1,A",
            "RULE-SET,s2,B",
            "AND,((RULE-SET,s1),(DST-PORT,2)),A",
            "SUB-RULE,(RULE-SET,s2),list",
            "DST-PORT,3,C",
            "MATCH,DIRECT",
        ],
        &sets,
        &[("list", &["DST-PORT,2,B", "DST-PORT,4,D"])],
    );
    let asked = RefCell::new(Vec::<String>::new());
    let run = |port: u16, direct: &[&str]| {
        asked.borrow_mut().clear();
        let i = input(Some("a.test"), None, port);
        let probe = |policy: &str| {
            asked.borrow_mut().push(policy.to_string());
            direct.contains(&policy)
        };
        let (fast, slow) = (e.lookup(&i), e.lookup_linear(&i));
        assert_eq!((fast.rule(), &fast.pending), (slow.rule(), &slow.pending), "port {port}");
        let rule = fast.rule().unwrap();
        // The router's part: only a connection that leaves by DIRECT asks.
        let leaves_direct = direct.contains(&&*e.rule(rule).target);
        let held = if leaves_direct { fast.hold(&probe) } else { None };
        e.rule(held.unwrap_or(rule)).target.to_string()
    };
    // Decided before anything pending: nobody is asked.
    assert_eq!(run(1, &["DIRECT"]), "DIRECT");
    assert!(asked.borrow().is_empty());
    // Decided by a rule that does not leave by DIRECT: nobody is asked.
    assert_eq!(run(3, &["DIRECT"]), "C");
    assert!(asked.borrow().is_empty());
    // Falls to MATCH,DIRECT past s1 → A, which is not on DIRECT: held, and
    // the first answer is enough.
    assert_eq!(run(9, &["DIRECT"]), HOLD_TARGET);
    assert_eq!(*asked.borrow(), ["A"]);
    // A is on DIRECT now, B is not: held by the second rule.
    assert_eq!(run(9, &["DIRECT", "A"]), HOLD_TARGET);
    assert_eq!(*asked.borrow(), ["A", "B"]);
    // A and B on DIRECT: the pending SUB-RULE could still have sent it to D.
    assert_eq!(run(9, &["DIRECT", "A", "B"]), HOLD_TARGET);
    assert_eq!(*asked.borrow(), ["A", "B", "D"], "each policy once, although A and B are named twice");
    // Everything a pending rule names is on DIRECT: nothing to lose.
    assert_eq!(run(9, &["DIRECT", "A", "B", "D"]), "DIRECT");
    assert_eq!(*asked.borrow(), ["A", "B", "D"]);
    // The same connection again after B moved off DIRECT: held again.
    assert_eq!(run(9, &["DIRECT", "A", "D"]), HOLD_TARGET);
    // A deciding rule that names a group which is on DIRECT is treated
    // like DIRECT; while it is on a proxy, nobody is asked.
    assert_eq!(run(3, &["DIRECT", "C"]), HOLD_TARGET);
    assert_eq!(run(3, &["DIRECT", "C", "A", "B", "D"]), "C");
    // Loaded sets are no longer in doubt.
    sets["s1"].load_lines(["+.other.test"].into_iter(), None);
    sets["s2"].load_lines(["+.other.test"].into_iter(), None);
    assert_eq!(run(9, &["DIRECT"]), "DIRECT");
    assert!(asked.borrow().is_empty());
}

#[test]
fn classical_sets_keep_unknown_programs_pending_and_use_domain_patterns_for_dns() {
    let set = Arc::new(RuleSet::new("work", "classical"));
    set.load_lines(
        ["PROCESS-NAME,Demo", "DOMAIN-KEYWORD,private", "DOMAIN-REGEX,^docs[.]test$", "DOMAIN-WILDCARD,*.office.test"].into_iter(),
        None,
    );
    let sets = HashMap::from([("work".to_string(), set.clone())]);
    let (e, _) = RuleEngine::build(&["RULE-SET,work,PROXY".into(), "MATCH,DIRECT".into()], &sets, None, |_| true);
    let mut i = input(None, Some("192.0.2.1"), 3478);
    i.network = Network::Udp;
    i.process_hidden = true;
    assert_eq!(target(&e, &i), HOLD_TARGET);
    i.process_hidden = false;
    i.process = Some("Demo");
    assert_eq!(target(&e, &i), "PROXY");
    i.process = Some("Other");
    assert_eq!(target(&e, &i), "DIRECT");
    for name in ["a.private.test", "docs.test", "a.office.test"] {
        assert_eq!(set.contains_domain(name), Some(true), "{name}");
    }
    assert_eq!(set.contains_domain("public.test"), Some(false));
    set.load_lines(["NOT,((PROCESS-NAME,Demo))"].into_iter(), None);
    assert_eq!(set.contains_domain("a.private.test"), Some(false));
}
