use nexora::{audit::operations::derive, domain::*};
fn project() -> Project {
    Project::new("OM", "A", "Operator")
}
fn rec(p: &mut Project, section: &str, domain: &str, data: Fields, at: Time) -> Id {
    let mut r = Record::new(section, domain, data);
    r.approved = true;
    r.at = at;
    let id = r.id;
    p.reg().records.insert(r.id, r);
    id
}
fn card() -> Adapter {
    Adapter {
        guid: "G".into(),
        name: "IF".into(),
        status: 1,
        ..Default::default()
    }
}
fn local(t: i64, n: u64) -> Local {
    let mut l = Local {
        start: t,
        end: t + 60000,
        cards: vec![card()],
        ..Default::default()
    };
    l.rates.insert(
        "G".into(),
        vec![Rate {
            ms: 60000,
            span: 60000,
            packets: 1000,
            nonunicast: n,
            ..Default::default()
        }],
    );
    l
}
fn result<'a>(v: &'a [Record], k: &str) -> &'a Record {
    v.iter().find(|r| r.get("id") == k).unwrap()
}
#[test]
fn no_visibility_does_not_confirm_failure() {
    let mut p = project();
    let t = now();
    let l = local(t, 1);
    let domain = card().net();
    rec(
        &mut p,
        "standard",
        "remote",
        fields([
            ("expected", "1000"),
            ("from", "A"),
            ("to", "B"),
            ("field", "cycle_ms"),
        ]),
        t,
    );
    let v = derive(&p, &l, t + 60000);
    assert_eq!(
        v.iter()
            .filter(|r| r.get("id") == "OM.CYCLE" && r.get("state") == "OUTSIDE")
            .count(),
        2
    );
    assert!(v.iter().all(|r| {
        r.get("result") != "FAIL"
            && r.get("result") != "PASS"
            && [
                "name",
                "window",
                "difference",
                "significance",
                "limitations",
                "recommendation",
                "count",
            ]
            .iter()
            .all(|k| !r.get(k).is_empty())
    }));
    assert!(v.iter().any(|r| r.domain == domain));
}
#[test]
fn group_rate_limits() {
    let mut p = project();
    let t = now();
    let l = local(t, 500);
    let v = derive(&p, &l, t + 60000);
    assert_eq!(result(&v, "OM.GROUP").get("state"), "OBSERVED");
    p.snapshot(Profile::Quick, local(t - 120000, 20), t - 60000);
    for (n, ms, state) in [
        (500, 60000, "REVIEW"),
        (22, 60000, "OBSERVED"),
        (110, 60000, "OBSERVED"),
        (500, 1000, "SHORT"),
    ] {
        let mut l = local(t, n);
        l.rates.get_mut("G").unwrap()[0].span = ms;
        let v = derive(&p, &l, t + 60000);
        assert_eq!(result(&v, "OM.GROUP").get("state"), state);
    }
    let mut l = local(t, 500);
    l.cards[0].guid = "OTHER".into();
    l.rates.insert("OTHER".into(), l.rates["G"].clone());
    assert_ne!(
        result(&derive(&p, &l, t + 60000), "OM.GROUP").get("state"),
        "REVIEW"
    );
}
#[test]
fn cycle_both_directions_and_local_interruption() {
    let t = now();
    let d = card().net();
    let mut p = project();
    let f = rec(
        &mut p,
        "flow",
        &d,
        fields([
            ("from", "A"),
            ("to", "B"),
            ("guid", "G"),
            ("port_b", "1"),
            ("protocol", "TCP"),
            ("count", "14"),
            ("intervals", "13"),
            ("median_ms", "1000"),
            ("p95_ms", "1250"),
            ("gap_ms", "2200"),
            ("first", &t.to_string()),
            ("gap_end", &(t + 8000).to_string()),
            ("reverse", "0"),
        ]),
        t + 15_000,
    );
    let s = rec(
        &mut p,
        "standard",
        &d,
        fields([
            ("from", "B"),
            ("to", "A"),
            ("field", "cycle_ms"),
            ("expected", "1000"),
            ("port_b", "1"),
            ("protocol", "TCP"),
        ]),
        t,
    );
    let mut l = local(t, 20);
    let run = |p: &Project, l: &Local| derive(p, l, t + 60_000);
    let v = run(&p, &l);
    assert!(result(&v, "OM.CYCLE").get("significance").contains("Brak"));
    assert_eq!(result(&v, "OM.REPLY").get("state"), "OUTSIDE");
    p.reg()
        .records
        .get_mut(&s)
        .unwrap()
        .data
        .extend(fields([("from", "A"), ("to", "B")]));
    assert_eq!(result(&run(&p, &l), "OM.CYCLE").get("state"), "OBSERVED");
    p.reg()
        .records
        .get_mut(&f)
        .unwrap()
        .data
        .insert("p95_ms".into(), "1800".into());
    assert_eq!(result(&run(&p, &l), "OM.CYCLE").get("state"), "REVIEW");
    l.rates.get_mut("G").unwrap().push(Rate {
        ms: 7200,
        span: 1000,
        drops: 1,
        ..Default::default()
    });
    let v = run(&p, &l);
    assert!(
        result(&v, "OM.CYCLE")
            .get("significance")
            .contains("lokalnym")
    );
    assert_eq!(result(&v, "OM.LINK").get("state"), "REVIEW");
    p.reg()
        .records
        .get_mut(&f)
        .unwrap()
        .data
        .extend(fields([("intervals", "3"), ("reverse", "6")]));
    let v = run(&p, &l);
    assert_eq!(result(&v, "OM.CYCLE").get("state"), "SHORT");
    assert!(v.iter().all(|r| r.get("id") != "OM.REPLY"));
}
#[test]
fn binding_scopes() {
    let mut p = project();
    for (d, t, m) in [("A", 1, "01"), ("B", 2, "02"), ("A", 3, "01")] {
        rec(
            &mut p,
            "arp",
            d,
            fields([
                ("ip", "192.0.2.1"),
                ("vlan", "3"),
                ("mac", &format!("02:00:00:00:00:{m}")),
            ]),
            t,
        );
    }
    assert!(derive(&p, &Local::default(), 6000).is_empty());
    rec(
        &mut p,
        "arp",
        "A",
        fields([
            ("ip", "192.0.2.1"),
            ("vlan", "3"),
            ("mac", "02:00:00:00:00:03"),
        ]),
        10,
    );
    rec(
        &mut p,
        "dhcp",
        "A",
        fields([
            ("ip", "192.0.2.1"),
            ("vlan", "3"),
            ("mac", "02:00:00:00:00:04"),
        ]),
        2000,
    );
    rec(
        &mut p,
        "arp",
        "A",
        fields([
            ("ip", "192.0.2.1"),
            ("vlan", "3"),
            ("mac", "02:00:00:00:00:04"),
        ]),
        4500,
    );
    let v = derive(&p, &Local::default(), 6000);
    assert_eq!(v.len(), 2);
    assert!(v[0].get("significance").contains("Sprzeczne"));
    assert!(v[1].get("significance").contains("DHCP"));
}
#[test]
fn reset_and_lldp_thresholds() {
    let mut p = project();
    let data = fields([
        ("name", "TAP1"),
        ("link_type", "1"),
        ("first", "1"),
        ("count", "500"),
        ("duration_ms", "60000"),
        ("rst", "1"),
    ]);
    rec(&mut p, "capture", "A", data.clone(), 60_000);
    let v = derive(&p, &Local::default(), 130_000);
    assert_eq!(result(&v, "OM.LLDP").get("state"), "OUTSIDE");
    assert_eq!(result(&v, "OM.RESET").get("state"), "OBSERVED");
    let id = rec(&mut p, "capture", "A", data, 130_000);
    let r = p.reg().records.get_mut(&id).unwrap();
    r.data
        .extend(fields([("first", "70000"), ("rst", "10"), ("lldp", "1")]));
    let v = derive(&p, &Local::default(), 130_000);
    assert_eq!(result(&v, "OM.RESET").get("state"), "REVIEW");
    assert_eq!(result(&v, "OM.LLDP").get("state"), "OBSERVED");
    p.reg()
        .records
        .get_mut(&id)
        .unwrap()
        .data
        .extend(fields([("short", "20")]));
    let v = derive(&p, &Local::default(), 130_000);
    assert_ne!(result(&v, "OM.RESET").get("state"), "REVIEW");
}

#[test]
fn leases_cannot_jump_vrf_or_l2_domains() {
    let mut p = project();
    for (t, section, vrf, l2, mac) in [
        (1000, "arp", "1", "north", "01"),
        (2000, "dhcp", "2", "north", "02"),
        (3000, "dhcp", "1", "south", "02"),
        (5000, "arp", "1", "north", "02"),
        (6000, "arp", "1", "south", "03"),
    ] {
        rec(
            &mut p,
            section,
            "D",
            fields([
                ("vrf", vrf),
                ("l2_domain", l2),
                ("vlan", "7"),
                ("ip", "192.0.2.1"),
                ("mac", &format!("02:00:00:00:00:{mac}")),
            ]),
            t,
        );
    }
    let changes = derive(&p, &Local::default(), 6000);
    assert_eq!(changes.len(), 1);
    assert!(!changes[0].get("significance").contains("DHCP"));
    let lease = rec(
        &mut p,
        "dhcp",
        "D",
        fields([
            ("vrf", "1"),
            ("l2_domain", "north"),
            ("vlan", "7"),
            ("ip", "192.0.2.1"),
            ("mac", "02:00:00:00:00:02"),
        ]),
        4000,
    );
    let v = derive(&p, &Local::default(), 6000);
    assert_eq!(v.len(), 1);
    assert!(v[0].get("significance").contains("DHCP"));
    assert!(v[0].refs.contains(&lease));
}

#[test]
fn incomplete_flow_or_future_baseline_cannot_confirm_a_threshold() {
    let mut p = project();
    let f = rec(
        &mut p,
        "flow",
        "D",
        fields([
            ("from", "A"),
            ("to", "B"),
            ("port_b", "502"),
            ("protocol", "TCP"),
            ("count", "20"),
            ("intervals", "19"),
            ("first", "1000"),
            ("median_ms", "1000"),
            ("p95_ms", "2000"),
            ("gap_ms", "4000"),
            ("gap_end", "10000"),
            ("vlan", "7"),
            ("vrf", "one"),
        ]),
        24000,
    );
    let s = rec(
        &mut p,
        "standard",
        "D",
        fields([
            ("field", "cycle_ms"),
            ("expected", "1000"),
            ("from", "A"),
            ("to", "B"),
            ("port_b", "502"),
            ("protocol", "TCP"),
            ("vlan", "7"),
            ("vrf", "one"),
        ]),
        24100,
    );
    let run = |p: &Project| derive(p, &Local::default(), 24000);
    assert_eq!(result(&run(&p), "OM.CYCLE").get("state"), "OBSERVED");
    p.reg().records.get_mut(&s).unwrap().at = 1200;
    assert_eq!(result(&run(&p), "OM.CYCLE").get("state"), "REVIEW");
    for (key, value) in [("vrf", "two"), ("vlan", "8")] {
        let mut copy = p.clone();
        copy.reg()
            .records
            .get_mut(&s)
            .unwrap()
            .data
            .insert(key.into(), value.into());
        assert_eq!(result(&run(&copy), "OM.CYCLE").get("state"), "OBSERVED");
    }
    for (key, value) in [
        ("first", ""),
        ("first", "25000"),
        ("gap_ms", ""),
        ("p95_ms", "NaN"),
        ("count", "3"),
        ("median_ms", "3000"),
    ] {
        let mut copy = p.clone();
        copy.reg()
            .records
            .get_mut(&f)
            .unwrap()
            .data
            .insert(key.into(), value.into());
        assert_eq!(
            result(&run(&copy), "OM.CYCLE").get("state"),
            "SHORT",
            "{key}"
        );
    }
}

#[test]
fn previous_counter_sample_is_selected_by_interface_and_time() {
    let mut p = project();
    let t = now();
    p.snapshot(Profile::Quick, local(t - 150000, 15), t - 90000);
    let mut other = local(t - 80000, 25);
    other.cards[0].guid = "VPN".into();
    p.snapshot(Profile::Quick, other, t - 20000);
    assert_eq!(
        result(&derive(&p, &local(t, 500), t + 60000), "OM.GROUP").get("state"),
        "REVIEW"
    );
    let mut changed = local(t, 500);
    changed.cards[0].speed = 100;
    assert_eq!(
        result(&derive(&p, &changed, t + 60000), "OM.GROUP").get("state"),
        "OBSERVED"
    );
}

#[test]
fn no_station_outside_the_packet_observation_or_from_other_source() {
    let mut p = project();
    let c = rec(
        &mut p,
        "capture",
        "D",
        fields([
            ("first", "2000"),
            ("last", "62000"),
            ("duration_ms", "60000"),
            ("count", "500"),
            ("link_type", "1"),
            ("interface_id", "2/0"),
            ("name", "TAP"),
            ("lldp", "1"),
            ("window", "alpha"),
        ]),
        62000,
    );
    for (at, w, name) in [
        (1000, "alpha", "BEFORE"),
        (10000, "beta", "OTHER"),
        (63000, "alpha", "AFTER"),
    ] {
        rec(
            &mut p,
            "lldp",
            "D",
            fields([("window", w), ("interface_id", "2/0"), ("station", name)]),
            at,
        );
    }
    let l = Local::default();
    let v = derive(&p, &l, 71000);
    assert_eq!(result(&v, "OM.LLDP").refs, Ids::from([c]));
    let station = rec(
        &mut p,
        "lldp",
        "D",
        fields([
            ("window", "alpha"),
            ("interface_id", "2/0"),
            ("station", "VISIBLE"),
            ("to", "Switch"),
            ("port_b", "1/0/7"),
        ]),
        51000,
    );
    let v = derive(&p, &l, 71000);
    let found = result(&v, "OM.LLDP");
    assert_eq!(found.refs, Ids::from([c, station]));
    assert!(found.get("difference").contains("VISIBLE"));
    p.reg()
        .records
        .get_mut(&c)
        .unwrap()
        .data
        .insert("lldp".into(), "0".into());
    let v = derive(&p, &l, 71000);
    assert_eq!(result(&v, "OM.LLDP").get("state"), "OUTSIDE");
    assert_eq!(result(&v, "OM.LLDP").refs, Ids::from([c]));
}

#[path = "support/observations.rs"]
mod corpus;
