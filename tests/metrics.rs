use nexora::{audit::metrics::*, domain::*, topology::*};
fn sample() -> Register {
    let mut reg = Register::default();
    let mut r = Record::new(
        "coverage",
        "OT",
        fields([
            ("expected_assets", "10"),
            ("expected_links", "1"),
            ("expected_risks", "2"),
            ("freshness_days", "30"),
            ("owner", "A"),
            ("approver", "B"),
            ("scope", "Operator"),
            ("evidence", "Z-11"),
            ("valid_from", "2026-01-01"),
            ("valid_to", "2028-12-31"),
        ]),
    );
    r.approved = true;
    reg.records.insert(r.id, r);
    reg
}
#[test]
fn no_known_population_and_boundary() {
    let mut reg = Register::default();
    assert!(
        measures(&reg, &Topology::default(), now())
            .iter()
            .all(|m| m.value.is_none())
    );
    for i in 0..10 {
        let r = Record::new(
            "finding",
            "zone",
            fields([
                ("group", "standard"),
                (
                    "result",
                    if i < 5 {
                        "PASS"
                    } else if i == 5 {
                        "FAIL"
                    } else {
                        "UNKNOWN"
                    },
                ),
            ]),
        );
        reg.records.insert(r.id, r);
    }
    let m = measures(&reg, &Topology::default(), now());
    assert_eq!(m[0].assessed, 6);
    assert_eq!(m[0].total, Some(10));
    assert!(m[0].value.is_none());
    reg.records
        .values_mut()
        .find(|r| r.get("result") == "UNKNOWN")
        .unwrap()
        .data
        .insert("result".into(), "PARTIAL".into());
    let m = measures(&reg, &Topology::default(), now());
    assert_eq!(m[0].value, Some(70));
    assert_eq!(m[3].value, Some(50));
    assert_eq!(m[3].missing, 3);
    assert_eq!(m[4].value, None);
}
#[test]
fn risk_needs_owner_and_reliable_coverage() {
    let mut reg = sample();
    for (i, p) in [5, 2].into_iter().enumerate() {
        let mut r = Record::new(
            "risk",
            "OT",
            fields([
                ("probability", &p.to_string()),
                ("impact", "4"),
                ("evidence", "test"),
                ("owner", "O&M"),
            ]),
        );
        r.approved = i == 1;
        reg.records.insert(r.id, r);
    }
    assert_eq!(risk_cells(&reg)[4][3], 1);
    assert_eq!(measures(&reg, &Topology::default(), now())[6].value, None);
    reg.records.values_mut().for_each(|r| r.approved = true);
    assert_eq!(
        measures(&reg, &Topology::default(), now())[6].value,
        Some(20)
    );
    assert_eq!(risk_level(20, false), "Krytyczne");
    let extra = sample().records.into_values().next().unwrap();
    reg.records.insert(extra.id, extra);
    assert!(measures(&reg, &Topology::default(), now())[6].inconsistent)
}
#[test]
fn inventory_missing_duplicate_and_freshness() {
    let mut reg = sample();
    for i in 0..10 {
        let today = day(now());
        let mut a = Asset::new("OT", "Bez IP", "serial_node");
        a.data.extend(fields([
            ("asset_id", &format!("0{i}")),
            ("owner", "O"),
            ("location", "S"),
            ("reviewed", if i < 8 { &today } else { "2025-01-01" }),
        ]));
        if i < 9 {
            a.approved = a.data.keys().cloned().collect()
        }
        reg.assets.insert(a.id, a);
    }
    let m = measures(&reg, &Topology::default(), now());
    assert_eq!(m[2].value, Some(90));
    assert_eq!(m[1].value, Some(80));
    let mut a = reg
        .assets
        .values()
        .find(|a| !a.approved.is_empty())
        .unwrap()
        .clone();
    a.id = Id::new_v4();
    reg.assets.insert(a.id, a);
    assert_eq!(measures(&reg, &Topology::default(), now())[2].value, None);
    let gap = gaps(&reg, now(), false).into_iter().next().unwrap();
    assert!(!gap.request.is_empty());
    assert_eq!(gap.task(&reg).asset, gap.asset);
}
