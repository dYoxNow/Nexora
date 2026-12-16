//! All event times are deterministic. No network, hardware or OS recordings.
use super::*;
use nexora::storage::{self, Key, Purpose};
use std::sync::Arc;

const T: i64 = 1_797_400_800_000;
const MINUTE: i64 = 60_000;
const TITLES: [&str; 10] = [
    "Stabilny cykl",
    "Wzrost i przerwa",
    "Odrzucenie lokalne",
    "Krótkie okno",
    "Inne porty",
    "Odwrotny kierunek",
    "Braki rejestracji",
    "Pierwsza próbka",
    "Zmiana prędkości",
    "Próg bez przekroczenia",
];

fn adapter(i: usize) -> Adapter {
    Adapter {
        guid: format!("G{i:02}"),
        name: format!("{} DEMO", TITLES[i - 1]),
        description: "Próba reguł eksploatacyjnych DEMO".into(),
        physical: true,
        status: 1,
        kind: "Ethernet".into(),
        compartment: 1,
        speed: 1_000_000_000,
        tx_speed: 1_000_000_000,
        addresses_ok: true,
        index: i as u32,
        luid: i as u64,
        ips: vec![format!("192.0.2.{i}/24")],
        ..Default::default()
    }
}
fn local_sample(start: i64, previous: bool) -> Local {
    let mut m = Local {
        start,
        end: start + MINUTE,
        recorder: "Okno obserwacji DEMO".into(),
        ..Default::default()
    };
    for i in 1..=TITLES.len() {
        if previous && i == 8 {
            continue;
        }
        let mut a = adapter(i);
        if i == 9 && previous {
            a.speed /= 10;
        }
        let key = a.guid.clone();
        let short = i == 4 && !previous;
        let mut rates = vec![];
        for j in 1..=if short { 10 } else { 60 } {
            let group = match (i, previous) {
                (2 | 7 | 8, false) => 8,
                (10, false) => 2,
                _ => 1,
            };
            let mut r = Rate {
                ms: j * 1000,
                span: 1000,
                packets: 16,
                nonunicast: group,
                rx: 16000.,
                tx: 8000.,
                ..Default::default()
            };
            if j == 30 && !previous {
                if i == 3 {
                    r.drops = 3;
                }
                if i == 9 {
                    r.event = "speed changed".into();
                    r.rx = 0.;
                    r.tx = 0.;
                    r.packets = 0;
                    r.nonunicast = 0;
                }
            }
            rates.push(r);
        }
        m.rates.insert(key.clone(), rates);
        m.states.insert(
            key,
            if i == 5 {
                "tylko liczniki"
            } else {
                "obserwacja metadanych"
            }
            .into(),
        );
        m.cards.push(a);
    }
    m
}
fn add(
    p: &mut Project,
    section: &str,
    domain: &str,
    data: Fields,
    at: Time,
    source: Option<Id>,
) -> Id {
    let mut r = Record::new(section, domain, data);
    r.author = "Recenzent DEMO".into();
    r.approved = section == "standard";
    r.at = at;
    r.modified = at;
    r.source = source;
    r.id = stable(
        p.id,
        &format!("{domain}/{section}/{at}/{}", p.data.records.len()),
    );
    let id = r.id;
    p.reg().records.insert(r.id, r);
    id
}
fn observation(p: &mut Project, i: usize, start: i64, previous: bool) {
    let a = adapter(i);
    let d = a.net();
    let tag = if i == 1 { "" } else { "10" };
    let mut endpoints = fields([
        ("from", "SCADA"),
        ("to", "Logger"),
        ("port_a", "47200"),
        ("port_b", "502"),
        ("protocol", "TCP"),
        ("vlan", tag),
        ("vrf", "A"),
        ("l2_domain", "L2.1"),
    ]);
    if !previous && i != 8 {
        let mut standard = endpoints.clone();
        if i == 6 {
            standard.extend(fields([("from", "Logger"), ("to", "SCADA")]));
        }
        standard.extend(fields([
            ("name", "Cykl SCADA DEMO"),
            ("version", "2"),
            ("field", "cycle_ms"),
            ("expected", "1000"),
        ]));
        add(p, "standard", &d, standard, start - 1, None);
    }
    if i == 5 {
        return;
    }
    let short = !previous && i == 4;
    let incomplete = !previous && i == 7;
    let duration = if short { 10000 } else { 60000 };
    let mut source = Source::new(
        p.id,
        &d,
        "Dane syntetyczne DEMO",
        "PktMon",
        format!("DEMO/{i}/{start}").as_bytes(),
    );
    source.complete = !incomplete;
    source.observed = start + duration;
    source.imported = source.observed;
    source.count = if short { 40 } else { 500 };
    let id = Some(source.id);
    p.reg().sources.insert(source.id, source);
    let meta = fields([
        ("name", &a.name),
        ("interface_id", "1/0"),
        ("window", &format!("{start}-{i}")),
        ("guid", &a.guid),
        ("vlan", tag),
        ("first", &start.to_string()),
    ]);
    let mut capture = meta.clone();
    let resets = match (i, previous) {
        (10, true) => "5",
        (2 | 7 | 8 | 10, false) => "10",
        _ => "1",
    };
    let lldp = if !previous && i == 2 { "1" } else { "0" };
    let broadcast = if !previous && matches!(i, 2 | 7 | 8) {
        "250"
    } else {
        "10"
    };
    capture.extend(fields([
        ("duration_ms", &duration.to_string()),
        ("count", if short { "40" } else { "500" }),
        ("last", &(start + duration).to_string()),
        ("link_type", "1"),
        ("snaplen", "96"),
        ("rst", resets),
        ("repeat", "0"),
        ("broadcast", broadcast),
        ("multicast", "0"),
        ("recorder_drops", if incomplete { "7" } else { "0" }),
        ("lldp", lldp),
    ]));
    add(p, "capture", &d, capture, start + duration, id);
    if i == 2 && !previous {
        let mut station = meta.clone();
        station.extend(fields([
            ("station", "Szafa testowa DEMO"),
            ("to", "SW-02"),
            ("port_b", "1/0/7"),
        ]));
        add(p, "lldp", &d, station, start + 23000, id);
    }
    let missing = !previous && matches!(i, 2 | 6 | 7 | 8);
    let (p95, gap) = match (i, previous) {
        (2 | 7 | 8, false) => ("1800", "4000"),
        (10, false) => ("1500", "3000"),
        _ => ("1100", "1200"),
    };
    endpoints.extend(meta);
    if previous && i == 6 {
        endpoints.insert("port_a".into(), "49999".into());
    }
    endpoints.extend(fields([
        ("count", if short { "4" } else { "50" }),
        ("intervals", if short { "3" } else { "49" }),
        ("median_ms", "1000"),
        ("p95_ms", p95),
        ("gap_ms", gap),
        (
            "gap_end",
            &(start + if short { 3000 } else { 30000 }).to_string(),
        ),
        (
            "reverse",
            if missing {
                "0"
            } else if short {
                "2"
            } else {
                "12"
            },
        ),
    ]));
    add(
        p,
        "flow",
        &d,
        endpoints,
        start + if short { 3500 } else { 51000 },
        id,
    );
}
fn identities(p: &mut Project) {
    for (delta, section, mac, vrf, l2) in [
        (1000, "arp", "01", "A", "L2.1"),
        (1200, "arp", "02", "A", "L2.1"),
        (1300, "arp", "03", "B", "L2.1"),
        (1400, "arp", "04", "A", "L2.2"),
        (6000, "dhcp", "05", "A", "L2.1"),
        (9000, "arp", "05", "A", "L2.1"),
    ] {
        add(
            p,
            section,
            "Zakres DEMO",
            fields([
                ("ip", "198.51.100.5"),
                ("mac", &format!("02:00:00:00:00:{mac}")),
                ("vlan", "10"),
                ("vrf", vrf),
                ("l2_domain", l2),
                ("interface_id", "TAP DEMO"),
            ]),
            T + delta,
            None,
        );
    }
}
fn exercise() -> Project {
    let mut p = Project::new(
        "Wnioski eksploatacyjne DEMO",
        "Punkt DEMO",
        "Recenzent DEMO",
    );
    p.demo = true;
    p.id = stable(Id::NAMESPACE_DNS, "observations.example.invalid");
    for previous in [true, false] {
        let t = if previous { T - 120000 } else { T };
        p.data = Arc::new(Register::default());
        let local = local_sample(t, previous);
        for i in 1..=10 {
            if !previous || i != 8 {
                observation(&mut p, i, t, previous);
            }
        }
        if !previous {
            identities(&mut p);
        }
        p.snapshot(Profile::Full, local, t + MINUTE);
        let snap = Arc::make_mut(p.snapshots.last_mut().unwrap());
        snap.at = t + MINUTE;
        snap.id = stable(p.id, &format!("snapshot/{t}"));
    }
    p
}

#[test]
fn executable_observation_corpus() {
    let p = exercise();
    storage::validate(&p, true).unwrap();
    let local = p.latest().unwrap().local.clone();
    let observations = derive(&p, &local, T + MINUTE);
    let at = |i: usize, rule: &str, origin: &str| {
        let d = adapter(i).net();
        observations
            .iter()
            .filter(|r| r.domain == d && r.get("id") == rule && r.get("origin") == origin)
            .collect::<Vec<_>>()
    };
    let packet = "Metadane z powiązaniem karty";
    for (i, key, status) in [
        (1, "OM.CYCLE", "OBSERVED"),
        (1, "OM.LLDP", "OUTSIDE"),
        (2, "OM.CYCLE", "REVIEW"),
        (2, "OM.GROUP", "REVIEW"),
        (2, "OM.LLDP", "OBSERVED"),
        (2, "OM.RESET", "REVIEW"),
        (2, "OM.REPLY", "REVIEW"),
        (3, "OM.CYCLE", "REVIEW"),
        (4, "OM.CYCLE", "SHORT"),
        (6, "OM.CYCLE", "OBSERVED"),
        (6, "OM.REPLY", "OUTSIDE"),
        (7, "OM.CYCLE", "SHORT"),
        (7, "OM.GROUP", "SHORT"),
        (7, "OM.RESET", "SHORT"),
        (7, "OM.REPLY", "OUTSIDE"),
        (8, "OM.CYCLE", "OBSERVED"),
        (8, "OM.REPLY", "OUTSIDE"),
        (8, "OM.RESET", "OBSERVED"),
        (10, "OM.CYCLE", "OBSERVED"),
        (10, "OM.RESET", "OBSERVED"),
    ] {
        let found = at(i, key, packet);
        assert_eq!(found.len(), 1, "{i} {key}");
        assert_eq!(found[0].get("state"), status, "{i} {key}");
    }
    for (i, key, status) in [
        (2, "OM.GROUP", "REVIEW"),
        (3, "OM.LINK", "REVIEW"),
        (5, "OM.CYCLE", "OUTSIDE"),
        (8, "OM.GROUP", "OBSERVED"),
        (9, "OM.LINK", "REVIEW"),
        (9, "OM.GROUP", "SHORT"),
        (10, "OM.LINK", "OBSERVED"),
    ] {
        assert_eq!(at(i, key, "Windows")[0].get("state"), status, "{i} {key}");
    }
    assert!(
        at(3, "OM.CYCLE", packet)[0]
            .get("significance")
            .contains("lokalnym")
    );
    assert_eq!(
        at(2, "OM.REPLY", packet)[0].get("baseline_snapshot"),
        p.snapshots[0].id.to_string()
    );
    assert_eq!(
        observations
            .iter()
            .filter(|r| r.get("id") == "OM.BIND")
            .count(),
        2
    );
    assert!(
        observations.iter().all(|r| !r.get("window").is_empty()
            && r.refs.iter().all(|id| p.data.records.contains_key(id)))
    );
    if let Some(path) = std::env::var_os("OT_VALIDATION") {
        let path = std::path::PathBuf::from(path);
        std::fs::create_dir_all(&path).unwrap();
        storage::save(
            &path.join("Operations-DEMO.nexora"),
            &p,
            &Key::default(),
            None,
            Purpose::Project,
        )
        .unwrap();
    }
}

#[test]
fn label_identifies_the_actual_adapter_and_partial_source_blocks_trends() {
    let mut p = exercise();
    let local = p.latest().unwrap().local.clone();
    let d = adapter(2).net();
    let run = |p: &Project| {
        derive(p, &local, T + MINUTE)
            .into_iter()
            .filter(|r| r.domain == d && r.get("origin").contains("Metadane"))
            .collect::<Vec<_>>()
    };
    let v = run(&p);
    for r in &v {
        assert!(
            r.get("window").contains(&adapter(2).name),
            "{} {}",
            r.get("id"),
            r.get("window")
        );
    }
    let id = p
        .data
        .rows("flow")
        .find(|r| r.domain == d)
        .unwrap()
        .source
        .unwrap();
    p.reg().sources.get_mut(&id).unwrap().complete = false;
    for r in run(&p) {
        let expected = match r.get("id") {
            "OM.REPLY" => "OUTSIDE",
            "OM.LLDP" => "OBSERVED",
            _ => "SHORT",
        };
        assert_eq!(r.get("state"), expected, "{}", r.get("id"));
        assert!(r.get("baseline_snapshot").is_empty());
    }
}

#[test]
fn a_new_standard_cannot_be_applied_before_its_first_valid_day() {
    let mut p = exercise();
    let local = p.latest().unwrap().local.clone();
    let d = adapter(2).net();
    let at = T + 86_400_000;
    let s = p.data.rows("standard").find(|r| r.domain == d).unwrap().id;
    let standard = p.reg().records.get_mut(&s).unwrap();
    standard.data.insert("valid_from".into(), day(at));
    let v = derive(&p, &local, at);
    let r = v
        .iter()
        .find(|r| r.get("id") == "OM.CYCLE" && r.domain == d && r.source.is_some())
        .unwrap();
    assert_eq!(r.get("state"), "OBSERVED");
    assert!(!r.refs.contains(&s));
}

#[test]
fn a_flow_from_a_different_observation_window_does_not_inherit_quality() {
    let mut p = exercise();
    let local = p.latest().unwrap().local.clone();
    let d = adapter(2).net();
    let id = p.data.rows("flow").find(|r| r.domain == d).unwrap().id;
    let f = p.reg().records.get_mut(&id).unwrap();
    f.data.insert("window".into(), "No such window".into());
    let v = derive(&p, &local, T + MINUTE);
    let r = v
        .iter()
        .find(|r| r.get("id") == "OM.CYCLE" && r.domain == d && r.source.is_some())
        .unwrap();
    assert_eq!(r.get("state"), "SHORT");
    assert!(r.get("baseline_snapshot").is_empty());
}
