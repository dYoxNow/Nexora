use nexora::{
    audit::{perimeter::*, rules::*},
    catalog::{RESULTS, date},
    domain::*,
    sources::feed::{Mapping, prepare},
    storage::exchange::Resolution,
    system::online::{CF_HOST, CF_V4},
};
use std::collections::BTreeSet;
fn new() -> Project {
    Project::new("A", "Test", "O&M")
}
fn as_of() -> Time {
    date(VERIFIED).unwrap() + 60_000
}
fn add(p: &mut Project, section: &str, domain: &str, data: Fields) -> Id {
    let mut r = Record::new(section, domain, data);
    r.approved = true;
    r.at = as_of() - 1;
    let id = r.id;
    p.reg().records.insert(r.id, r);
    id
}
#[test]
fn public_addresses() {
    for n in [
        "10.0.0.0/8",
        "172.20.2.1",
        "127.0.0.8",
        "169.254.2.1",
        "192.168.10.1",
        "100.127.255.253",
        "224.0.0.1",
        "0.0.0.0/0",
        "192.0.2.1",
        "::ffff:8.8.8.8",
        "fc00::7",
        "fe80::1",
        "2001:db8::1",
        "3fff::1",
        "::/0",
        "2000::/3",
        "9.255.255.1-11.0.0.1",
        "1.1.1.1/24",
        "8.8.8.8-8.8.8.1",
    ] {
        assert!(check_range(n).is_err(), "{n}");
    }
    for n in [
        "1.1.1.1",
        "1.1.1.0/24",
        "2606:4700:4700::1111",
        "1.0.0.1-1.0.0.10",
    ] {
        assert!(check_range(n).is_ok(), "{n}");
    }
    for n in [
        "192.168.11.3",
        "aa:bb:cc:dd:ee:ff",
        "10.0.0.1:8080",
        "host.local",
        "site.test",
        "a.example.net",
        "host.lan",
        "user@co.com",
        "xn--.com",
        "https://xyz.com/test",
    ] {
        assert!(!valid_host(n), "{n}");
    }
    assert!(valid_host(CF_HOST));
    let mut p = new();
    let entity = add(
        &mut p,
        "entity",
        "A",
        fields([("name", "Test 192.168.0.2")]),
    );
    for (kind, addr, confirm) in [
        ("shared", "1.1.1.1", "yes"),
        ("nat", "1.1.1.1", "yes"),
        ("wan", "8.8.8.8", "yes"),
        ("assigned", "192.168.1.0/24", "yes"),
        ("assigned", "1.1.1.1", "no"),
        ("own-domain", CF_HOST, "yes"),
        ("assigned", "2606:4700:4700::1111", "yes"),
    ] {
        let id = add(
            &mut p,
            "public",
            "A",
            fields([
                ("entity", &entity.to_string()),
                ("type", kind),
                ("address", addr),
                ("continuous", "yes"),
                ("confirmation", confirm),
                ("administrator", "Ops"),
                ("valid_from", "2026-04-04"),
                ("source_ref", "test 192.168.1.1"),
            ]),
        );
        p.reg().records.get_mut(&id).unwrap().refs.insert(entity);
    }
    let (table, rejected) = public_list(&p.data, as_of());
    assert_eq!(table.rows.len(), 2);
    assert_eq!(rejected.len(), 5);
    let raw = serde_json::to_string(&table).unwrap();
    assert!(!raw.contains("192.168") && !raw.contains("Ops") && !raw.contains("1.1.1.1"));
}
fn adapter(guid: &str, index: u32) -> Adapter {
    Adapter {
        guid: guid.into(),
        name: guid.into(),
        index,
        status: 1,
        kind: if guid == "WLAN" { "Wi-Fi" } else { "Ethernet" }.into(),
        ips: vec!["192.0.2.5/24".into(), "2001:db8::5/64".into()],
        ncsi: Some(if guid == "WLAN" { 3 } else { 2 }),
        ..Default::default()
    }
}
fn check(state: CheckState) -> Check {
    Check {
        guid: "WLAN".into(),
        ip: CF_V4.parse().unwrap(),
        at: as_of(),
        host: CF_HOST.into(),
        verified_interface: true,
        state,
        code: 200,
    }
}
#[test]
fn scoped_internet() {
    let mut p = new();
    let local = Local {
        start: as_of() - 1,
        end: as_of() + 1,
        cards: vec![adapter("WLAN", 1), adapter("LAN", 2), adapter("VPN", 3)],
        routes: vec![Route {
            guid: "LAN".into(),
            prefix: "0.0.0.0/0".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    for (guid, zone, scope, family, allowed) in [
        ("LAN", "OT", "laptop", "IPv4", "blocked"),
        ("LAN", "OT", "router", "IPv4", "central-vpn"),
        ("LAN", "OT", "PLC", "IPv4", "blocked"),
        ("VPN", "MGMT", "laptop", "IPv4", "private-vpn"),
        ("WLAN", "IT", "laptop", "IPv4", "direct"),
        ("WLAN", "IT", "laptop", "IPv6", "services"),
    ] {
        add(
            &mut p,
            "wan",
            "A",
            fields([
                ("guid", guid),
                ("zone", zone),
                ("scope", scope),
                ("family_ip", family),
                ("allowed", allowed),
            ]),
        );
    }
    let out = internet(&p, &local, &[check(CheckState::Matched)]);
    assert_eq!(out.len(), 8);
    let matched = out
        .iter()
        .filter(|r| r.get("result") == "TARGET_ONLY")
        .collect::<Vec<_>>();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].get("guid"), "WLAN");
    assert_eq!(matched[0].get("family_ip"), "IPv4");
    assert!(
        out.iter()
            .any(|r| r.get("scope") == "router" && r.get("allowed") == policy_label("central-vpn"))
    );
    for item in [
        check(CheckState::Redirect),
        check(CheckState::ContentMismatch),
        check(CheckState::Timeout),
        check(CheckState::TlsError),
        check(CheckState::Unavailable),
        check(CheckState::Unexpected(401)),
        Check {
            verified_interface: false,
            ..check(CheckState::Matched)
        },
        Check {
            at: 0,
            ..check(CheckState::Matched)
        },
    ] {
        assert!(
            internet(&p, &local, &[item])
                .iter()
                .all(|r| r.get("result") == "UNKNOWN")
        );
    }
    assert!(
        internet(&p, &local, &[])
            .iter()
            .all(|r| r.get("result") == "UNKNOWN")
    );
}
#[test]
fn requirements_provenance_and_time() {
    let mut p = new();
    let at = as_of();
    let ids = RULES
        .iter()
        .map(|r| r.code.clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), RULES.len());
    assert!(RULES.len() >= 63);
    assert!(
        RULES
            .iter()
            .all(|r| r.valid(at) && !r.applicability.is_empty() && !r.retest.is_empty())
    );
    let result = assess(&p, at, true);
    assert_eq!(result.len(), RULES.len());
    assert!(result.iter().all(|r| RESULTS.contains(&r.get("result"))
        && r.get("result") != "PASS"
        && r.get("result") != "NOT_APPLICABLE"));
    let a = add(&mut p, "entity", "A", fields([("name", "A")]));
    let b = add(&mut p, "entity", "B", fields([("name", "B")]));
    let eid = add(
        &mut p,
        "evidence",
        "A",
        fields([
            ("rule", "K.16"),
            ("entity", &a.to_string()),
            ("result", "PASS"),
            ("reason", "reviewed"),
            ("owner", "O&M"),
            ("approver", "Reviewer"),
            ("valid_from", "2026-04-05"),
            ("valid_to", "2027-01-02"),
            ("verified", VERIFIED),
            ("evidence", "Private 192.168.1.10"),
        ]),
    );
    let find = |p: &Project, t: Time, id: Id| {
        assess(p, t, true)
            .into_iter()
            .find(|r| r.get("entity") == id.to_string() && r.get("id") == "K.16")
            .unwrap()
    };
    assert_eq!(find(&p, at, a).get("result"), "MANUAL_REVIEW");
    add(
        &mut p,
        "jurisdiction",
        "A",
        fields([
            ("entity", &a.to_string()),
            ("service", "PV"),
            ("sector", "energia"),
            ("basis", "decyzja"),
            ("scope", "obiekt"),
            ("qualification", "important"),
            ("exclusions", "brak"),
            ("transition", "rozpatrzono"),
            ("owner", "KSC"),
            ("approver", "Zarząd"),
            ("evidence", "Q.1"),
            ("eligibility", "2026-04-03"),
            ("verified", VERIFIED),
        ]),
    );
    let r = find(&p, at, a);
    assert_eq!(r.get("result"), "PASS");
    assert!(r.refs.contains(&eid));
    assert!(!r.get("reason").contains("192.168"));
    assert_eq!(find(&p, at + 86400000, a).get("result"), "MANUAL_REVIEW");
    assert_eq!(find(&p, at, b).get("result"), "MANUAL_REVIEW");
    p.reg().records.get_mut(&eid).unwrap().approved = false;
    assert_ne!(find(&p, at, a).get("result"), "PASS");
}
#[test]
fn partial_router_and_no_config() {
    let mut p = new();
    let a = Asset::new("X", "Router", "router");
    let id = a.id;
    p.edit_asset(a).unwrap();
    let at = as_of();
    add(
        &mut p,
        "evidence",
        "X",
        fields([
            ("rule", "R.01"),
            ("result", "PASS"),
            ("reason", "test"),
            ("evidence", "example"),
            ("valid_from", "2026-11-01"),
            ("valid_to", "2027-01-01"),
            ("verified", VERIFIED),
            ("owner", "IT"),
            ("approver", "IT"),
        ]),
    );
    let eid = p.data.rows("evidence").next().unwrap().id;
    p.reg().records.get_mut(&eid).unwrap().asset = Some(id);
    let r = assess(&p, at, true);
    assert!(
        r.iter()
            .filter(|r| r.get("group") == "router")
            .all(|r| r.get("result") != "PASS" && r.get("reason").contains("IT"))
    );
    let m = Mapping {
        asset: Some(id),
        observed: at - 100,
        ..Mapping::new("routeros", "X")
    };
    let i = prepare(
        &p,
        "x.rsc",
        include_bytes!("../fixtures/config.rsc"),
        &m,
        || false,
    )
    .unwrap();
    let p = i.apply(&p, Resolution::Keep).unwrap();
    let r = assess(&p, at, true);
    let find = |s: &str| r.iter().find(|r| r.get("id") == s).unwrap();
    assert_ne!(find("R.01").get("result"), "PASS");
    assert!(!find("R.01").get("excerpt").contains("chain=forward"));
    assert!(find("R.16").get("excerpt").contains("chain=forward"));
    assert!(!find("R.16").get("excerpt").contains("chain=input"));
}
#[test]
fn approved_standards_only() {
    let mut p = new();
    let at = as_of();
    let mut a = Asset::new("A", "R", "router");
    let id = a.id;
    a.data.insert("zone".into(), "OT".into());
    p.edit_asset(a).unwrap();
    let sid = add(
        &mut p,
        "standard",
        "A",
        fields([
            ("name", "Z"),
            ("field", "zone"),
            ("comparison", "equals"),
            ("expected", "OT"),
            ("owner", "IT"),
            ("version", "1"),
            ("evidence", "p"),
        ]),
    );
    let result = |p: &Project| {
        assess(p, at, true)
            .into_iter()
            .find(|r| r.get("group") == "standard")
            .unwrap()
            .get("result")
            .to_string()
    };
    assert_eq!(result(&p), "UNKNOWN");
    p.reg()
        .assets
        .get_mut(&id)
        .unwrap()
        .approved
        .insert("zone".into());
    assert_eq!(result(&p), "PASS");
    p.reg()
        .records
        .get_mut(&sid)
        .unwrap()
        .data
        .insert("expected".into(), "IT".into());
    assert_eq!(result(&p), "FAIL");
}

#[test]
fn task_and_previous_check_are_not_evidence() {
    let mut p = new();
    let at = as_of();
    let task = add(&mut p, "task", "X", fields([("name", "collect evidence")]));
    let eid = add(
        &mut p,
        "evidence",
        "X",
        fields([
            ("rule", "G.01"),
            ("result", "PASS"),
            ("reason", "reviewed"),
            ("owner", "O&M"),
            ("approver", "Reviewer"),
            ("valid_from", "2026-04-05"),
            ("valid_to", "2027-01-02"),
            ("verified", VERIFIED),
            ("evidence", "    "),
        ]),
    );
    let finding = |p: &Project| {
        assess(p, at, true)
            .into_iter()
            .find(|r| r.get("id") == "G.01")
            .unwrap()
    };
    p.reg().records.get_mut(&eid).unwrap().refs.insert(task);
    assert_ne!(finding(&p).get("result"), "PASS");
    let doc = add(
        &mut p,
        "document",
        "X",
        fields([("name", "Record"), ("reference", "Document 9/2026")]),
    );
    p.reg().records.get_mut(&eid).unwrap().refs.insert(doc);
    assert_eq!(finding(&p).get("result"), "PASS");
    p.reg()
        .records
        .get_mut(&doc)
        .unwrap()
        .data
        .insert("withdrawn".into(), VERIFIED.into());
    assert_ne!(finding(&p).get("result"), "PASS");
    let first = add(
        &mut p,
        "check",
        "X",
        fields([
            ("name", "Inspection"),
            ("evidence", "A1 evidence"),
            ("criterion", "Complete"),
            ("action", "Review"),
            ("discrepancy", "Escalate"),
        ]),
    );
    let next = nexora::audit::templates::recheck(&mut p, first, "Round 2").unwrap();
    let mut copy = p.data.records[&next].clone();
    copy.approved = true;
    copy.refs.insert(first);
    copy.refs.insert(task);
    copy.refs.insert(doc);
    assert!(p.edit_record(copy.clone()).is_err());
    copy.data.insert("evidence".into(), "B2 evidence".into());
    assert!(p.edit_record(copy).is_ok());
}
#[test]
fn unassigned_configuration_cannot_attach_to_a_generic_router() {
    let p = new();
    let at = as_of();
    let m = Mapping {
        observed: at - 100,
        ..Mapping::new("routeros", "X")
    };
    let i = prepare(
        &p,
        "x.rsc",
        include_bytes!("../fixtures/config.rsc"),
        &m,
        || false,
    )
    .unwrap();
    let p = i.apply(&p, Resolution::Keep).unwrap();
    assert!(p.data.rows("config").any(|r| r.asset.is_none()));
    for f in assess(&p, at, true)
        .iter()
        .filter(|r| r.get("group") == "router")
    {
        assert_eq!(f.get("result"), "UNKNOWN");
        assert!(f.get("excerpt").is_empty());
    }
}

#[test]
fn single_target_does_not_confirm_multiple_zones_or_competing_samples() {
    let mut p = new();
    let mut local = Local {
        start: as_of() - 1,
        end: as_of() + 1,
        cards: vec![adapter("WLAN", 1)],
        ..Default::default()
    };
    let add_policy = |p: &mut Project, zone: &str| {
        add(
            p,
            "wan",
            "A",
            fields([
                ("guid", "WLAN"),
                ("scope", "laptop"),
                ("zone", zone),
                ("family_ip", "IPv4"),
                ("allowed", "direct"),
            ]),
        )
    };
    add_policy(&mut p, "IT");
    let later = add_policy(&mut p, "Future");
    p.reg().records.get_mut(&later).unwrap().at = as_of() + 10;
    let ok = check(CheckState::Matched);
    let response = internet(&p, &local, std::slice::from_ref(&ok));
    assert_eq!(
        response
            .iter()
            .filter(|r| r.get("result") == "TARGET_ONLY")
            .count(),
        1
    );
    assert!(!response.iter().any(|r| r.get("zone") == "Future"));
    add_policy(&mut p, "OT");
    let response = internet(&p, &local, std::slice::from_ref(&ok));
    let found = response
        .iter()
        .filter(|r| r.get("result") == "TARGET_ONLY")
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1);
    assert!(found[0].get("zone").is_empty());
    assert!(found[0].get("allowed").contains("Brak"));
    assert_eq!(
        response
            .iter()
            .filter(|r| matches!(r.get("zone"), "IT" | "OT") && r.get("result") == "UNKNOWN")
            .count(),
        2
    );
    for other in [check(CheckState::Timeout), ok.clone()] {
        let response = internet(&p, &local, &[ok.clone(), other]);
        assert!(response.iter().all(|r| r.get("result") == "UNKNOWN"));
    }
    for bad in ["", "???/24", "127.0.0.1/8", "0.0.0.0/0", "239.1.1.2/32"] {
        local.cards[0].ips = vec![bad.into()];
        assert!(
            internet(&p, &local, std::slice::from_ref(&ok))
                .iter()
                .all(|r| r.get("result") == "UNKNOWN")
        );
    }
}

#[test]
fn scope_and_revision_do_not_inherit_other_decisions() {
    let at = as_of();
    let mut p = new();
    let mut requirement = RULES.iter().find(|r| r.code == "G.01").unwrap().data();
    requirement.insert("id".into(), "QA.01".into());
    requirement.insert("version".into(), "2".into());
    let control = add(&mut p, "requirement", "SPV-A", requirement.clone());
    let proof = add(
        &mut p,
        "evidence",
        "SPV-A",
        fields([
            ("rule", "QA.01"),
            ("result", "PASS"),
            ("reason", "reviewed"),
            ("owner", "IT"),
            ("approver", "Reviewer"),
            ("valid_from", "2026-04-04"),
            ("valid_to", "2027-01-02"),
            ("verified", VERIFIED),
            ("evidence", "DEMO"),
        ]),
    );
    let state = |p: &Project| {
        assess(p, at, true)
            .into_iter()
            .find(|f| f.refs.contains(&control))
            .unwrap()
    };
    let set = |p: &mut Project, id: Id, k: &str, v: &str| {
        p.reg()
            .records
            .get_mut(&id)
            .unwrap()
            .data
            .insert(k.into(), v.into());
    };
    assert_eq!(state(&p).get("result"), "UNKNOWN");
    set(&mut p, proof, "rule_version", "1");
    assert_eq!(state(&p).get("result"), "UNKNOWN");
    set(&mut p, proof, "rule_version", "2");
    assert_eq!(state(&p).get("result"), "PASS");
    p.reg().records.get_mut(&proof).unwrap().domain = "SPV-B".into();
    assert_eq!(state(&p).get("result"), "UNKNOWN");
    p.reg().records.get_mut(&proof).unwrap().domain = "SPV-A".into();
    let exception = add(
        &mut p,
        "exception",
        "SPV-A",
        fields([
            ("rule", "QA.01"),
            ("approver", "Reviewer"),
            ("reason", "review"),
            ("compensating", "DEMO"),
            ("valid_to", "2026-12-30"),
        ]),
    );
    assert_eq!(state(&p).get("result"), "PARTIAL");
    p.reg().records.get_mut(&exception).unwrap().at = at + 1;
    assert_eq!(state(&p).get("result"), "PASS");
    let other = add(&mut p, "requirement", "SPV-B", requirement);
    assert_eq!(state(&p).get("result"), "MANUAL_REVIEW");
    set(&mut p, other, "id", "G.01");
    assert_eq!(state(&p).get("result"), "PASS");
    let official = assess(&p, at, true)
        .into_iter()
        .find(|f| f.get("group") == "guidance" && f.get("id") == "G.01")
        .unwrap();
    assert_eq!(official.get("result"), "MANUAL_REVIEW");
    set(&mut p, control, "entity", "invalid");
    assert_eq!(state(&p).get("result"), "MANUAL_REVIEW");
}

#[test]
fn config_order_matches_the_supplied_file_and_index_preserves_all_routers() {
    let mut p = new();
    let at = as_of();
    let mut devices = vec![];
    for i in 0..500 {
        let name = format!("DEMO {i:03}");
        let a = Asset::new("QA", &name, "router");
        let asset = a.id;
        devices.push(asset);
        p.reg().assets.insert(asset, a);
        let source = Source::new(p.id, "QA", &name, "tabela", name.as_bytes());
        let sid = source.id;
        p.reg().sources.insert(sid, source);
        for n in (1..=20).rev() {
            let mut r = Record::new(
                "config",
                "QA",
                fields([
                    ("category", "firewall"),
                    ("vendor", "TEST"),
                    ("scope", "router-in"),
                    ("line", &n.to_string()),
                    ("excerpt", &format!("{name} / {n:02}")),
                ]),
            );
            r.asset = Some(asset);
            r.source = Some(sid);
            r.at = at - 100;
            p.reg().records.insert(r.id, r);
        }
    }
    let started = std::time::Instant::now();
    let result = assess(&p, at, true);
    println!(
        "500 routers, 10 000 statements, {} findings in {:?}",
        result.len(),
        started.elapsed()
    );
    assert_eq!(result.len(), 9000 + 40 + 5);
    let mut seen = BTreeSet::new();
    for r in result.iter().filter(|r| r.get("id") == "R.01") {
        let id = r.asset.unwrap();
        assert!(seen.insert(id));
        let name = p.data.assets[&id].name();
        assert_eq!(r.get("excerpt").lines().count(), 6);
        for (i, s) in r.get("excerpt").lines().enumerate() {
            assert!(s.ends_with(&format!("{name} / {:02}", i + 1)));
        }
        assert_eq!(r.get("result"), "MANUAL_REVIEW");
    }
    assert_eq!(seen, devices.into_iter().collect());
}
