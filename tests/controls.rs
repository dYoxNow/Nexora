//! Acceptance data for the offline EXE run. This test only prepares the inputs.
//! No target, user data or network socket is needed.
use nexora::{
    audit::rules::VERIFIED,
    catalog,
    domain::*,
    storage::{self, Key, Purpose},
};
use std::path::PathBuf;

fn at() -> Time {
    catalog::date(VERIFIED).unwrap() + 6 * 3_600_000
}
fn put(
    p: &mut Project,
    section: &str,
    domain: &str,
    data: Fields,
    asset: Option<Id>,
    refs: &[Id],
) -> Id {
    let mut r = Record::new(section, domain, data);
    r.at = at() - 90_000;
    r.approved = true;
    r.asset = asset;
    r.refs.extend(refs);
    let id = r.id;
    catalog::validate_record(&r).unwrap();
    p.edit_record(r).unwrap();
    id
}
fn policy(
    p: &mut Project,
    guid: &str,
    family: &str,
    zone: &str,
    scope: &str,
    permission: &str,
) -> Id {
    put(
        p,
        "wan",
        "DEMO",
        fields([
            ("guid", guid),
            ("zone", zone),
            ("family_ip", family),
            ("scope", scope),
            ("allowed", permission),
            ("required", permission),
            ("exit", permission),
            ("evidence", "DEMO • przyjęta polityka"),
            ("owner", "IT"),
        ]),
        None,
        &[],
    )
}

fn sample() -> Local {
    let mut v = Local {
        start: at() - 60_000,
        end: at(),
        recorder: "Wyłącznie dane syntetyczne DEMO".into(),
        ..Default::default()
    };
    for (guid, name, kind, ip, index, ncsi) in [
        ("wifi", "Biuro DEMO", "Wi-Fi", "192.0.2.6/24", 11, 3),
        (
            "lan",
            "LAN lokalny DEMO",
            "Ethernet",
            "10.70.10.24/24",
            12,
            2,
        ),
        (
            "central",
            "Centrala DEMO",
            "VPN / Tunnel",
            "198.51.100.40/24",
            13,
            3,
        ),
        (
            "private",
            "Serwis DEMO",
            "VPN / Tunnel",
            "203.0.113.4/24",
            14,
            2,
        ),
    ] {
        let mut a = Adapter {
            guid: guid.into(),
            name: name.into(),
            kind: kind.into(),
            index,
            luid: index as u64,
            status: 1,
            ips: vec![ip.into()],
            addresses_ok: true,
            ncsi: Some(ncsi),
            at: v.start,
            ..Default::default()
        };
        if guid == "wifi" {
            a.ips.push("2001:db8::14/64".into());
        }
        if guid != "private" {
            v.routes.push(Route {
                guid: guid.into(),
                prefix: "0.0.0.0/0".into(),
                next_hop: "0.0.0.0".into(),
                at: v.start,
                ..Default::default()
            });
        }
        v.states.insert(guid.into(), "Dane syntetyczne".into());
        v.cards.push(a);
    }
    v.sockets.push(Socket {
        guid: "central".into(),
        ip: "198.51.100.40".into(),
        port: 65411,
        state: "Established".into(),
        proto: "TCP".into(),
        remote: Some("1.1.1.1".into()),
        remote_port: Some(443),
        at: v.start,
    });
    v
}

fn fixture() -> Project {
    let mut p = Project::new("Kontrola decyzji DEMO", "Punkt DEMO", "Zespół testów DEMO");
    p.demo = true;
    for d in ["SPV-A", "SPV-B"] {
        let company = put(
            &mut p,
            "entity",
            d,
            fields([("name", d), ("evidence", "DEMO")]),
            None,
            &[],
        );
        let mut router = Asset::new(d, &format!("Router {d}"), "router");
        router.data.extend(fields([
            ("ip", "10.70.10.1"),
            ("owner", "Dział IT"),
            ("vendor", "MikroTik"),
        ]));
        let device = router.id;
        p.edit_asset(router).unwrap();
        for (ty, addr, confirmation) in [
            ("shared", "100.64.71.4", "yes"),
            ("nat", "1.1.1.1", "yes"),
            ("wan", "1.1.1.1", "yes"),
            ("assigned", "192.168.10.0/24", "yes"),
            ("assigned", "1.1.1.1", "no"),
            ("cloud", "one.one.one.one", "yes"),
        ] {
            put(
                &mut p,
                "public",
                d,
                fields([
                    ("entity", &company.to_string()),
                    ("type", ty),
                    ("address", addr),
                    ("continuous", "yes"),
                    ("confirmation", confirmation),
                    ("administrator", "Zespół DEMO"),
                    ("valid_from", "2026-04-04"),
                    ("source_ref", "Rejestr DEMO"),
                ]),
                None,
                &[company],
            );
        }
        for rule in ["K.16", "R.01"] {
            let ksc = rule.starts_with('K');
            let entity = if ksc {
                company.to_string()
            } else {
                String::new()
            };
            put(
                &mut p,
                "evidence",
                d,
                fields([
                    ("rule", rule),
                    ("entity", &entity),
                    ("result", "PASS"),
                    ("reason", "Test DEMO"),
                    ("owner", "IT"),
                    ("approver", "Recenzent DEMO"),
                    ("valid_from", "2026-04-04"),
                    ("valid_to", "2027-01-02"),
                    ("verified", VERIFIED),
                    ("evidence", "DEMO • identyfikator 192.168.10.101"),
                ]),
                (!ksc).then_some(device),
                if ksc {
                    std::slice::from_ref(&company)
                } else {
                    &[]
                },
            );
        }
        if d == "SPV-A" {
            put(
                &mut p,
                "jurisdiction",
                d,
                fields([
                    ("entity", &company.to_string()),
                    ("service", "PV"),
                    ("sector", "energia"),
                    ("basis", "ocena testowa DEMO"),
                    ("scope", "obiekt"),
                    ("qualification", "important"),
                    ("exclusions", "brak"),
                    ("transition", "rozpatrzono"),
                    ("owner", "Zespół DEMO"),
                    ("approver", "Zarząd DEMO"),
                    ("evidence", "DEMO Q.1"),
                    ("eligibility", "2026-04-03"),
                    ("verified", VERIFIED),
                ]),
                None,
                &[company],
            );
        }
    }
    for (guid, family, zone, scope, required) in [
        ("wifi", "IPv4", "IT", "laptop", "direct"),
        ("wifi", "IPv6", "IT", "laptop", "services"),
        ("wifi", "IPv4", "IT", "router", "proxy"),
        ("wifi", "IPv4", "OT", "PLC", "blocked"),
        ("lan", "IPv4", "OT", "laptop", "blocked"),
        ("central", "IPv4", "SCADA", "laptop", "central-vpn"),
        ("private", "IPv4", "OT", "laptop", "private-vpn"),
    ] {
        policy(&mut p, guid, family, zone, scope, required);
    }
    let late = policy(&mut p, "wifi", "IPv4", "FUTURE", "laptop", "blocked");
    p.reg().records.get_mut(&late).unwrap().at = at() + 100;
    p.snapshot(Profile::Full, sample(), at());
    let mut lost = sample();
    lost.incomplete = true;
    lost.lost.push("wifi".into());
    lost.states.insert("wifi".into(), "przerwano".into());
    p.snapshot(Profile::Full, lost, at());
    p.snapshot(
        Profile::Full,
        Local {
            start: at() - 1,
            end: at(),
            ..Default::default()
        },
        at(),
    );
    policy(&mut p, "wifi", "IPv4", "OT", "laptop", "blocked");
    p.snapshot(Profile::Full, sample(), at());
    storage::validate(&p, true).unwrap();
    p
}

#[test]
fn profiles_for_offline_verification() {
    let p = fixture();
    assert!(p.demo && p.snapshots.len() == 4 && p.data.assets.len() == 2);
    if let Some(output) = std::env::var_os("OT_VALIDATION") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        storage::save(
            &output.join("Input-DEMO.nexora"),
            &p,
            &Key::default(),
            None,
            Purpose::Project,
        )
        .unwrap();
        std::fs::write(
            output.join("edge.rsc"),
            include_bytes!("../fixtures/config.rsc"),
        )
        .unwrap();
        std::fs::write(
            output.join("replies.json"),
            include_bytes!("../validation/controls.json"),
        )
        .unwrap();
    }
}

/// A stored case for manual, local-only handover. All assignments are hypothetical.
/// Public examples exercise syntax, never a claim of ownership or a network target.
fn registry() -> Project {
    let mut p = Project::new(
        "Przegląd wykazu DEMO",
        "Lokalizacja 192.168.10.13 DEMO",
        "Recenzent 192.168.10.77 DEMO",
    );
    p.demo = true;
    p.id = stable(Id::NAMESPACE_DNS, "registration.example.invalid");
    let entities = ["ALFA DEMO", "BETA DEMO"].map(|v| {
        put(
            &mut p,
            "entity",
            v,
            fields([("name", v), ("owner", "Nie eksportować 192.168.5.4")]),
            None,
            &[],
        )
    });
    let cases = [
        (0, "assigned", "1.1.1.0/24", "allow"),
        (0, "assigned", "1.0.0.1-1.0.0.10", "allow"),
        (0, "own-domain", "ONE.ONE.ONE.ONE", "allow"),
        (0, "own-domain", "one.one.one.one", "copy"),
        (1, "assigned", "2606:4700:4700:0:0:0:0:1111", "allow"),
        (1, "assigned", "10.3.4.0/24", "local"),
        (0, "assigned", "100.65.14.77", "shared"),
        (0, "assigned", "192.0.2.0/24", "documentation"),
        (0, "own-domain", "gateway.lan", "local"),
        (1, "own-domain", "eap.arpa", "special"),
        (1, "own-domain", "ipv4only.arpa", "special"),
        (1, "own-domain", "aa.bb.cc.dd.ee.ff", "mac"),
        (1, "own-domain", "aabb.ccdd.eeff", "mac"),
        (1, "assigned", "2606:4700:4700::1001", "no-source"),
        (0, "own-domain", "invalid.example.com", "reserved"),
        (1, "assigned", "1.0.0.14", "no-approval"),
        (1, "assigned", "1.0.0.15", "temporary"),
        (1, "assigned", "1.0.0.16", "no-confirmation"),
        (1, "assigned", "1.0.0.17", "no-admin"),
        (1, "assigned", "1.0.0.18", "inactive"),
        (1, "assigned", "1.0.0.19", "future-record"),
        (1, "assigned", "1.0.0.20", "late"),
        (1, "assigned", "1.0.0.21", "no-link"),
        (1, "assigned", "1.0.0.22", "no-entity"),
        (1, "nat", "1.0.0.23", "egress"),
        (1, "shared", "1.0.0.24", "carrier"),
        (0, "wan", "1.0.0.25", "uplink"),
        (0, "cloud", "www.cloudflare.com", "vendor"),
        (1, "assigned", "10.0.0.1-11.0.0.2", "overlap"),
        (0, "assigned", "2606:4700:4700::1111/64", "host-prefix"),
        (0, "own-domain", "02:00:00:00:01:02", "mac"),
        (0, "own-domain", "https://example.invalid/path", "url"),
        (0, "assigned", "::ffff:10.1.2.3", "mapped"),
    ];
    for (n, (idx, kind, value, case)) in cases.into_iter().enumerate() {
        let entity = entities[idx];
        let uid = put(
            &mut p,
            "public",
            if idx == 0 { "ALFA DEMO" } else { "BETA DEMO" },
            fields([
                ("entity", &entity.to_string()),
                ("type", kind),
                ("address", value),
                ("continuous", "yes"),
                ("confirmation", "yes"),
                ("administrator", "Zespół 10.77.0.15 DEMO"),
                ("source_ref", "Karta pomocnicza 02:ff:ee:cc:aa:88"),
                ("valid_from", "2026-04-04"),
                ("valid_to", "2026-12-16"),
                ("comment", &format!("Kontrola DEMO {n} {case}")),
            ]),
            None,
            &[entity],
        );
        let r = p.reg().records.get_mut(&uid).unwrap();
        let change = match case {
            "no-approval" => {
                r.approved = false;
                None
            }
            "no-link" => {
                r.refs.clear();
                None
            }
            "no-entity" => Some(("entity", "")),
            "temporary" => Some(("continuous", "no")),
            "no-confirmation" => Some(("confirmation", "no")),
            "no-admin" => Some(("administrator", "")),
            "no-source" => Some(("source_ref", "")),
            "inactive" => Some(("valid_to", "2026-12-15")),
            "late" => Some(("valid_from", "2026-12-17")),
            "future-record" => {
                r.at = at() + 1;
                None
            }
            _ => None,
        };
        if let Some((k, v)) = change {
            r.data.insert(k.into(), v.into());
        }
    }
    p.snapshot(Profile::Full, sample(), at());
    storage::validate(&p, true).unwrap();
    p
}

#[test]
fn public_handover_inputs() {
    let p = registry();
    assert_eq!(p.data.rows("public").count(), 33);
    if let Some(path) = std::env::var_os("OT_VALIDATION") {
        let path = PathBuf::from(path);
        std::fs::create_dir_all(&path).unwrap();
        storage::save(
            &path.join("Public-DEMO.nexora"),
            &p,
            &Key::default(),
            None,
            Purpose::Project,
        )
        .unwrap();
    }
}

#[test]
fn public_handover_preserves_only_the_confirmed_current_resources() {
    use nexora::audit::perimeter::{check_range, public_list, valid_host};
    let p = registry();
    let (table, rejected) = public_list(&p.data, at());
    assert_eq!(table.rows.len(), 4, "unexpected rows {:?}", table.rows);
    assert_eq!(rejected.len(), 28);
    let mut reasons = std::collections::BTreeSet::new();
    for (_, reason) in &rejected {
        assert_ne!(reason.reason(true), reason.reason(false));
        assert!(reason.reason(true).is_ascii());
        reasons.insert(reason.reason(true));
    }
    assert_eq!(reasons.len(), 9);
    assert_eq!(table.rows.iter().filter(|v| v[1] == "Domena").count(), 1);
    for row in table.rows.iter().filter(|v| v[1] != "Domena") {
        assert_eq!(check_range(&row[2]).unwrap().1, row[2]);
    }
    assert!(valid_host("aa.bb.de"));
    assert!(!valid_host("api.service.arpa"));
    for mac in [
        "aa.bb.cc.dd.ee.ff.site.pl",
        "host-aabb-ccdd-eeff.site.pl",
        "aabbccddeeff.site.pl",
    ] {
        assert!(!valid_host(mac));
    }
    let entity = p
        .data
        .rows("entity")
        .find(|e| e.get("name") == "ALFA DEMO")
        .unwrap()
        .id;
    let mut future = p.clone();
    future.reg().records.get_mut(&entity).unwrap().at = at() + 1;
    assert_eq!(public_list(&future.data, at()).0.rows.len(), 1);
    let mut missing = p.clone();
    missing
        .reg()
        .records
        .get_mut(&entity)
        .unwrap()
        .data
        .remove("name");
    assert_eq!(public_list(&missing.data, at()).0.rows.len(), 1);
    let mut address = p.clone();
    for row in address
        .reg()
        .records
        .values_mut()
        .filter(|v| v.get("type") == "own-domain")
    {
        row.data
            .insert("address".into(), "api-192-168-5-42.siec.pl".into());
    }
    assert_eq!(public_list(&address.data, at()).0.rows.len(), 3);
    let (late, _) = public_list(&p.data, at() + 86_400_000);
    assert!(late.rows.is_empty());
}
