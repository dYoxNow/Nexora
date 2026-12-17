use nexora::{domain::*, topology::*};
const T: i64 = 1_780_000_000_000;
const MAC: &str = "00:11:22:33:44:55";
fn add(r: &mut Register, k: &str, f: Fields) -> Id {
    let id = stable(Id::nil(), &format!("row/{k}/{}", r.records.len()));
    let record = Record {
        id,
        section: k.into(),
        domain: "farm".into(),
        at: T,
        modified: T,
        data: f,
        author: "Operator".into(),
        ..Default::default()
    };
    r.records.insert(id, record);
    id
}
fn adj(r: &mut Register, a: &str, p: &str, b: &str, q: &str) {
    for (x, y, i, j) in [(a, b, p, q), (b, a, q, p)] {
        add(
            r,
            "lldp",
            fields([
                ("from", x),
                ("to", y),
                ("port_a", i),
                ("port_b", j),
                ("ttl", "120"),
            ]),
        );
    }
}
fn fdb(r: &mut Register, dev: &str, p: &str, m: &str) -> Id {
    add(
        r,
        "fdb",
        fields([
            ("device", dev),
            ("port", p),
            ("mac", m),
            ("state", "learned"),
            ("vlan", "10"),
        ]),
    )
}
fn outside(base: Id) -> Source {
    let mut evidence = Source::new(base, "outside", "DEMO", "DEMO", b"offline");
    evidence.observed = T;
    evidence.imported = T;
    for n in [24, 25] {
        evidence.hosts.push(Host {
            id: stable(base, &format!("demo/{n}")),
            at: T,
            status: if n == 24 { "up" } else { "down" }.into(),
            addresses: vec![("ipv4".into(), format!("192.0.2.{n}"))],
            ..Default::default()
        })
    }
    evidence.count = 2;
    evidence
}
fn graph(r: &Register) -> Topology {
    let g = derive(Id::nil(), r, &Local::default(), T);
    assert!(g.clean());
    g
}
#[test]
fn chain_finds_final_observation_without_cables() {
    let mut r = Register::default();
    adj(&mut r, "A", "1", "B", "8");
    adj(&mut r, "B", "2", "C", "8");
    for (d, p) in [("A", "1"), ("B", "2"), ("C", "7")] {
        fdb(&mut r, d, p, MAC);
    }
    let g = graph(&r);
    assert_eq!(g.links.iter().filter(|l| l.kind == "FDB path").count(), 2);
    let f: Vec<_> = g.links.iter().filter(|l| l.kind == "FDB").collect();
    assert_eq!(f.len(), 1);
    assert_eq!(g.name(f[0].a), "C");
    assert_eq!(f[0].port_a, "7");
    assert_eq!(
        g.links
            .iter()
            .filter(|l| l.confidence == Strength::Strong && l.kind == "LLDP")
            .count(),
        2
    );
    assert!(g.links.iter().all(|l| !l.is_cable()));
    assert_eq!(g.projection(View::Physical, "").links.len(), 0);
}
#[test]
fn unidentified_segments_and_one_mac() {
    for scenario in ["unmanaged", "ap", "vm", "phone", "single"] {
        let mut r = Register::default();
        fdb(&mut r, "B", "7", MAC);
        if scenario != "single" {
            fdb(&mut r, "B", "7", "00:11:22:33:44:66");
        }
        let g = graph(&r);
        assert_eq!(
            g.nodes.values().filter(|n| n.role == "segment").count(),
            usize::from(scenario != "single")
        );
        assert!(g.nodes.values().all(|n| n.role != "switch"));
        assert!(!g.links.is_empty());
        assert!(
            g.links
                .iter()
                .all(|l| l.confidence == Strength::Unknown && l.explanation.contains("B/7"))
        );
    }
}
#[test]
fn shared_fdb_bridge_and_port_subtypes() {
    let mut r = Register::default();
    for v in ["10", "20"] {
        add(
            &mut r,
            "vlan",
            fields([("device", "A"), ("fdb_id", "90"), ("vlan", v)]),
        );
    }
    add(
        &mut r,
        "if_mib",
        fields([
            ("device", "A"),
            ("if_name", "Gi0/3"),
            ("if_index", "7000"),
            ("lldp_port", "99"),
        ]),
    );
    add(
        &mut r,
        "bridge",
        fields([("device", "A"), ("if_index", "7000"), ("bridge_port", "4")]),
    );
    add(
        &mut r,
        "fdb",
        fields([
            ("device", "A"),
            ("bridge_port", "4"),
            ("mac", MAC),
            ("state", "dynamic"),
            ("fdb_id", "90"),
        ]),
    );
    let g = graph(&r);
    let f = &g.links[0];
    assert_eq!(f.port_a, "Gi0/3");
    assert_eq!(f.details["vlans"], "10, 20");
    for s in ["local", "invalid", "static"] {
        let id = fdb(&mut r, "C", "1", MAC);
        r.records
            .get_mut(&id)
            .unwrap()
            .data
            .insert("state".into(), s.into());
    }
    assert_eq!(graph(&r).links.len(), 1);
}
#[test]
fn parallel_links_lag_stp_and_conflicts() {
    let mut r = Register::default();
    for p in ["1", "2", "3"] {
        adj(&mut r, "A", p, "B", p);
        let id = add(
            &mut r,
            "cable",
            fields([
                ("from", "A"),
                ("port_a", p),
                ("to", "B"),
                ("port_b", p),
                ("checked_on", &day(T)),
                ("checked_by", "Operator"),
                ("evidence", "Oznaczenia sprawdzone"),
            ]),
        );
        r.records.get_mut(&id).unwrap().approved = true;
    }
    add(
        &mut r,
        "lag",
        fields([("from", "A"), ("to", "B"), ("members", "1,2")]),
    );
    add(
        &mut r,
        "stp",
        fields([
            ("device", "A"),
            ("instance", "MST0"),
            ("port", "3"),
            ("state", "blocking"),
        ]),
    );
    let g = graph(&r);
    assert_eq!(g.links.iter().filter(|l| l.is_cable()).count(), 3);
    assert_eq!(g.links.iter().filter(|l| l.kind == "lag").count(), 1);
    assert!(
        g.links
            .iter()
            .any(|l| l.details.values().any(|v| v.contains("blocking")))
    );
    adj(&mut r, "A", "3", "C", "7");
    assert!(graph(&r).count(Strength::Conflict) >= 2);
}
#[test]
fn expired_one_sided_and_migration() {
    let mut r = Register::default();
    adj(&mut r, "A", "1", "B", "2");
    let g = derive(Id::nil(), &r, &Local::default(), T + 121_000);
    assert!(g.count(Strength::Unknown) > 0);
    assert_eq!(g.count(Strength::Strong), 0);
    r.records.pop_first();
    assert_eq!(graph(&r).count(Strength::Probable), 1);
    let id = fdb(&mut r, "B", "3", MAC);
    r.records.get_mut(&id).unwrap().at = T - 301_000;
    fdb(&mut r, "B", "4", MAC);
    let g = graph(&r);
    assert!(g.links.iter().any(|l| l.port_a == "4"));
    assert!(!g.links.iter().any(|l| l.port_a == "3"));
    assert!(!g.links.iter().any(Link::is_cable));
}
#[test]
fn router_duplicate_domains_and_no_switch_evidence() {
    let mut r = Register::default();
    for d in ["East", "West"] {
        let a = Asset::new(d, "same", "PLC");
        r.assets.insert(a.id, a);
    }
    let mut local = Local::default();
    for name in ["vpn", "lan"] {
        let guid = stable(Id::nil(), name).to_string();
        local.cards.push(Adapter {
            guid: guid.clone(),
            name: name.into(),
            ips: vec!["10.0.0.7/24".into()],
            ..Default::default()
        });
        local.neighbors.push(Neighbor {
            guid: guid.clone(),
            ip: "10.0.0.1".into(),
            mac: MAC.into(),
            state: "Reachable".into(),
            ..Default::default()
        });
        local.routes.push(Route {
            guid,
            prefix: "172.16.0.0/16".into(),
            next_hop: "10.0.0.1".into(),
            ..Default::default()
        });
    }
    let xml = outside(Id::nil());
    r.attach_xml(xml);
    let g = derive(Id::nil(), &r, &local, T);
    assert_eq!(g.nodes.values().filter(|n| n.name == "same").count(), 2);
    assert_eq!(g.nodes.values().filter(|n| n.name == "10.0.0.1").count(), 2);
    assert!(
        g.nodes
            .values()
            .filter(|n| n.name.starts_with("172."))
            .all(|n| !n.detail.contains(MAC))
    );
    assert!(
        !g.links
            .iter()
            .any(|l| l.is_cable() || l.kind.contains("LLDP"))
    );
    let id = *g.nodes.keys().next().unwrap();
    for layout in Layout::ALL {
        let pos = positions(&g, layout, &[(id, [1., 2.])].into());
        assert_eq!(pos.len(), g.nodes.len());
        assert_eq!(pos[&id], [1., 2.]);
        let idx = SpatialIndex::build(&g, &pos);
        assert!(idx.query([0., 0.], [3., 4.]).contains(&id));
    }
}

#[test]
fn presentation_groups_are_scoped_lossless_and_have_no_evidential_effect() {
    use presentation::*;
    let mut reg = Register::default();
    let p = Id::new_v4();
    for n in 0..10000 {
        let mut a = Asset::new(
            if n % 2 == 0 { "East" } else { "West" },
            &format!("U{n:05}"),
            "meter",
        );
        a.data.insert("site".into(), "PV".into());
        a.data.insert("station".into(), format!("S{}", n / 100));
        reg.assets.insert(a.id, a);
    }
    let mut source = graph(&reg).projection(View::Physical, "");
    let mut ids = source.nodes.keys().copied().collect::<Vec<_>>();
    ids.sort_by_key(|id| source.name(*id));
    for n in 0..ids.len() - 2 {
        let domain = source.nodes[&ids[n]].domain.clone();
        source.links.push(Link {
            id: stable(p, &n.to_string()),
            a: ids[n],
            b: ids[n + 2],
            kind: "cable".into(),
            domain,
            layer: View::Physical,
            confidence: Strength::Unknown,
            ..Default::default()
        });
    }
    let original = source.clone();
    let display = aggregate(p, &source, &reg, GroupBy::Station, &Ids::new(), false);
    assert_eq!(display.members.len(), 200);
    assert_eq!(display.graph.nodes.len(), 200);
    assert_eq!(display.members.values().map(Vec::len).sum::<usize>(), 10000);
    for (group, children) in &display.members {
        assert!(
            children
                .iter()
                .all(|id| source.nodes[id].domain == display.graph.nodes[group].domain)
        );
    }
    let mut refs: Vec<_> = display
        .inside
        .values()
        .chain(display.bundles.values())
        .flatten()
        .copied()
        .collect();
    refs.sort();
    assert_eq!(refs, (0..9998).collect::<Vec<_>>());
    assert!(display.graph.links.iter().all(|l| !l.is_cable()));
    let expanded = aggregate(
        p,
        &source,
        &reg,
        GroupBy::Station,
        &display.members.keys().copied().collect(),
        true,
    );
    assert_eq!(source, original);
    assert_eq!(expanded.graph.nodes, source.nodes);
    assert_eq!(expanded.graph.links.len(), source.links.len());
    for mode in Layout::ALL {
        let pin = ([2.0_f32, -55.], ids[0]);
        let pos = positions(&expanded.graph, mode, &[(pin.1, pin.0)].into());
        assert_eq!(pos[&pin.1], pin.0);
        assert_eq!(pos.len(), ids.len());
        assert!(pos.values().flatten().all(|v| v.is_finite()));
        let index = SpatialIndex::build(&expanded.graph, &pos);
        assert!(index.query([-30., -60.], [50., 10.]).contains(&pin.1));
    }
}
#[test]
fn offsets_keep_three_parallel_records_in_opposite_directions() {
    let a = Id::new_v4();
    let b = Id::new_v4();
    let mut g = Topology::default();
    for (x, y) in [(a, b), (b, a), (b, a)] {
        g.links.push(Link {
            id: Id::new_v4(),
            a: x,
            b: y,
            directed: true,
            ..Default::default()
        })
    }
    let v = presentation::Parallel::build(&g);
    assert_eq!(v.offsets.len(), 3);
    let offsets = std::collections::BTreeSet::from([
        v.offsets[0] as i32,
        -v.offsets[1] as i32,
        -v.offsets[2] as i32,
    ]);
    assert_eq!(offsets.len(), 3);
}

fn set(r: &mut Register, id: Id, key: &str, value: &str) {
    r.records
        .get_mut(&id)
        .unwrap()
        .data
        .insert(key.into(), value.into());
}
fn learned_pair() -> Register {
    let mut r = Register::default();
    adj(&mut r, "A", "1", "B", "8");
    fdb(&mut r, "A", "1", MAC);
    fdb(&mut r, "B", "7", MAC);
    r
}
fn has_path(r: &Register) -> bool {
    graph(r).links.iter().any(|l| l.kind == "FDB path")
}
#[test]
fn filters_same_vlan_across_l2_domains_and_windows() {
    let mut r = learned_pair();
    assert!(has_path(&r));
    let id = r.rows("fdb").find(|e| e.get("device") == "A").unwrap().id;
    set(&mut r, id, "l2_domain", "West");
    assert!(
        !has_path(&r),
        "a VLAN number can repeat in separate broadcast domains"
    );
    let other = r.rows("fdb").find(|e| e.get("device") == "B").unwrap().id;
    set(&mut r, other, "l2_domain", "West");
    assert!(has_path(&r));
    set(&mut r, other, "vrf", "vrf1");
    assert!(!has_path(&r));
    set(&mut r, other, "vrf", "");
    for row in r.records.values_mut().filter(|e| e.section == "fdb") {
        row.data.insert("window".into(), "day2".into());
    }
    assert!(
        !has_path(&r),
        "neighbourship belongs to a different snapshot"
    );
    for row in r.records.values_mut().filter(|e| e.section == "lldp") {
        row.data.insert("window".into(), "day2".into());
    }
    assert!(has_path(&r));
}
#[test]
fn stp_and_peer_conflicts_block_deductions_but_keep_observations() {
    for (dev, port) in [("A", "1"), ("B", "8"), ("B", "7")] {
        let mut r = learned_pair();
        let stp = add(
            &mut r,
            "stp",
            fields([
                ("device", dev),
                ("port", port),
                ("instance", "MST3"),
                ("vlan", "20"),
                ("state", "discarding"),
            ]),
        );
        assert!(has_path(&r), "different VLAN is outside the STP instance");
        set(&mut r, stp, "vlan", "10");
        assert!(!has_path(&r), "port {dev}/{port} is blocked");
        assert_eq!(
            graph(&r).links.iter().filter(|l| l.kind == "FDB").count(),
            2
        );
        set(&mut r, stp, "state", "forwarding");
        assert!(has_path(&r));
    }
    let mut r = learned_pair();
    adj(&mut r, "C", "4", "B", "8");
    assert!(!has_path(&r), "peer B/8 has two mutual neighbours");
    assert!(graph(&r).count(Strength::Conflict) >= 2);
    let mut r = learned_pair();
    fdb(&mut r, "A", "2", MAC);
    assert!(!has_path(&r), "source MAC has two ports in the same scope");
    assert_eq!(graph(&r).count(Strength::Conflict), 2);
}
#[test]
fn fdb_identifiers_and_mib_bindings_are_snapshot_local() {
    let mut r = Register::default();
    let mut correct = None;
    for (win, name) in [("old", "Uplink"), ("new", "Gi0/3")] {
        let x = add(
            &mut r,
            "if_mib",
            fields([
                ("window", win),
                ("device", "A"),
                ("if_name", name),
                ("if_index", "7000"),
            ]),
        );
        if win == "new" {
            correct = Some(x)
        }
        add(
            &mut r,
            "bridge",
            fields([
                ("window", win),
                ("device", "A"),
                ("if_index", "7000"),
                ("bridge_port", "4"),
            ]),
        );
    }
    let source = add(
        &mut r,
        "fdb",
        fields([
            ("window", "new"),
            ("device", "A"),
            ("bridge_port", "4"),
            ("mac", MAC),
            ("state", "dynamic"),
            ("vlan", "10"),
        ]),
    );
    let g = graph(&r);
    let f = g.links.iter().find(|e| e.kind == "FDB").unwrap();
    assert_eq!(f.port_a, "Gi0/3");
    assert!(f.sources.contains(&correct.unwrap()));
    let map = add(
        &mut r,
        "vlan",
        fields([
            ("window", "new"),
            ("device", "A"),
            ("vlan", "10"),
            ("fdb_id", "1"),
        ]),
    );
    assert!(
        graph(&r)
            .links
            .iter()
            .find(|e| e.kind == "FDB")
            .unwrap()
            .sources
            .contains(&map)
    );
    set(&mut r, source, "fdb_id", "2");
    assert!(
        graph(&r)
            .links
            .iter()
            .any(|e| e.kind == "FDB" && e.confidence == Strength::Conflict)
    );
}
#[test]
fn stale_and_unresolved_rows_never_authorize_forwarding_or_cables() {
    let mut r = learned_pair();
    for row in r.records.values_mut().filter(|r| r.section == "lldp") {
        row.at = T - 120_000;
    }
    assert_eq!(graph(&r).count(Strength::Strong), 0, "expiry at exact TTL");
    for row in r.records.values_mut() {
        row.at = T + 1;
    }
    assert!(graph(&r).links.is_empty(), "after cutoff");
    for mac in [
        "FF:FF:FF:FF:FF:FF",
        "00:00:00:00:00:00",
        "01:00:5E:00:00:01",
    ] {
        fdb(&mut r, "S", "port", mac);
    }
    assert!(graph(&r).links.is_empty());
    let id = fdb(&mut r, "S", "port", MAC);
    set(&mut r, id, "ttl", "n/a");
    assert!(graph(&r).links.is_empty());
    for name in ["one", "two"] {
        let mut a = Asset::new("farm", name, "switch");
        a.data.insert("asset_id".into(), "same".into());
        r.assets.insert(a.id, a);
    }
    let cable = add(
        &mut r,
        "cable",
        fields([
            ("from", "same"),
            ("to", "Z"),
            ("port_a", "1"),
            ("port_b", "8"),
            ("checked_on", &day(T)),
            ("checked_by", "Technik"),
            ("evidence", "Oznaczenia w terenie"),
        ]),
    );
    r.records.get_mut(&cable).unwrap().approved = true;
    assert!(!graph(&r).links.iter().any(Link::is_cable));
}
#[test]
fn lldp_and_cdp_corroboration_keeps_a_unique_next_hop() {
    let mut r = learned_pair();
    for (x, y, i, j) in [("A", "B", "1", "8"), ("B", "A", "8", "1")] {
        add(
            &mut r,
            "cdp",
            fields([
                ("from", x),
                ("to", y),
                ("port_a", i),
                ("port_b", j),
                ("ttl", "180"),
            ]),
        );
    }
    let g = graph(&r);
    let step = g.links.iter().find(|l| l.kind == "FDB path").unwrap();
    assert_eq!(step.sources.len(), 6);
    assert_eq!(g.count(Strength::Strong), 2);
    assert!(!g.links.iter().any(Link::is_cable));
}
#[test]
fn local_lag_members_do_not_create_cables() {
    let mut r = Register::default();
    for p in ["Gi0/1", "Gi0/2"] {
        add(
            &mut r,
            "lag",
            fields([
                ("device", "A"),
                ("name", "Port-Channel 1"),
                ("member", p),
                ("state", "active"),
            ]),
        );
    }
    let g = graph(&r);
    assert_eq!(g.nodes.values().filter(|n| n.role == "lag").count(), 1);
    assert_eq!(g.links.iter().filter(|e| e.kind == "lag_member").count(), 2);
    assert!(!g.links.iter().any(Link::is_cable));
}

/// A real, portable, deterministic DEMO project for the separate executable
/// and independent graph validator. No test-only graph implementation.
#[test]
fn acceptance_project() {
    use nexora::storage::{self, Key, Purpose};
    use std::{path::PathBuf, sync::Arc};
    let mut p = Project::new("Topologia DEMO", "DEMO", "Operator DEMO");
    p.demo = true;
    p.id = stable(Id::nil(), "topology-acceptance");
    p.created = T;
    p.changed = T;
    let base = p.id;
    let mut emit = |name: &str, r: Register, local: Local| {
        p.site = name.into();
        p.data = Arc::new(r);
        p.snapshot(Profile::Full, local, T);
        let snap = Arc::make_mut(p.snapshots.last_mut().unwrap());
        snap.id = stable(base, name);
        snap.at = T;
        assert!(nexora::audit::changes::graph(snap, base).clean());
    };
    let mut r = learned_pair();
    // A/1 -> B/8, B/7 -> C/8. The same source MAC is last visible at C/4.
    adj(&mut r, "B", "7", "C", "8");
    fdb(&mut r, "C", "4", MAC);
    emit("chain", r, Local::default());
    for name in ["unmanaged", "ap", "vm", "phone", "single"] {
        let mut r = Register::default();
        fdb(&mut r, "B", "7", MAC);
        if name != "single" {
            fdb(&mut r, "B", "7", "00:11:22:33:44:66");
        }
        emit(name, r, Local::default());
    }
    let mut r = Register::default();
    add(
        &mut r,
        "if_mib",
        fields([
            ("device", "S"),
            ("if_name", "Gi0/3"),
            ("if_index", "7000"),
            ("lldp_port", "99"),
            ("if_alias", "uplink"),
        ]),
    );
    add(
        &mut r,
        "bridge",
        fields([("device", "S"), ("bridge_port", "4"), ("if_index", "7000")]),
    );
    for vlan in ["10", "20"] {
        add(
            &mut r,
            "vlan",
            fields([("device", "S"), ("vlan", vlan), ("fdb_id", "90")]),
        );
    }
    for (state, mac) in [
        ("dynamic", MAC),
        ("static", "00:11:22:33:44:70"),
        ("invalid", "00:11:22:33:44:72"),
        ("local", "00:11:22:33:44:74"),
    ] {
        add(
            &mut r,
            "fdb",
            fields([
                ("device", "S"),
                ("state", state),
                ("bridge_port", "4"),
                ("fdb_id", "90"),
                ("mac", mac),
            ]),
        );
    }
    emit("shared", r.clone(), Local::default());
    add(
        &mut r,
        "lldp",
        fields([
            ("from", "S"),
            ("port_a", "99"),
            ("port_a_type", "lldpLocPortNum"),
            ("to", "P"),
            ("port_b", "8"),
            ("ttl", "180"),
        ]),
    );
    add(
        &mut r,
        "lldp",
        fields([
            ("to", "S"),
            ("port_b", "uplink"),
            ("port_b_type", "1"),
            ("from", "P"),
            ("port_a", "8"),
            ("ttl", "180"),
        ]),
    );
    emit("mib", r, Local::default());
    let mut r = Register::default();
    for port in ["1", "2", "3"] {
        adj(&mut r, "A", port, "B", port);
        let id = add(
            &mut r,
            "cable",
            fields([
                ("from", "A"),
                ("to", "B"),
                ("port_a", port),
                ("port_b", port),
                ("checked_by", "Technik DEMO"),
                ("checked_on", &day(T)),
                ("evidence", "Zgodne etykiety, karta odbioru DEMO"),
            ]),
        );
        r.records.get_mut(&id).unwrap().approved = true;
    }
    for id in ["1", "2"] {
        add(
            &mut r,
            "lag",
            fields([
                ("device", "A"),
                ("name", "Port-Channel 1"),
                ("member", id),
                ("state", "active"),
            ]),
        );
    }
    add(
        &mut r,
        "lag",
        fields([("from", "A"), ("to", "B"), ("members", "1,2")]),
    );
    add(
        &mut r,
        "stp",
        fields([
            ("device", "A"),
            ("port", "3"),
            ("instance", "MST0"),
            ("state", "blocking"),
        ]),
    );
    emit("parallel", r.clone(), Local::default());
    adj(&mut r, "A", "3", "C", "1");
    emit("disagreement", r, Local::default());
    let mut r = Register::default();
    adj(&mut r, "A", "1", "B", "8");
    for row in r.records.values_mut() {
        row.at = T - 121_000
    }
    let id = fdb(&mut r, "B", "3", MAC);
    r.records.get_mut(&id).unwrap().at = T - 301_000;
    fdb(&mut r, "B", "4", MAC);
    emit("expired", r, Local::default());
    let mut r = learned_pair();
    fdb(&mut r, "B", "2", MAC);
    emit("movement", r, Local::default());
    let mut r = learned_pair();
    let row = r.rows("fdb").find(|e| e.get("device") == "A").unwrap().id;
    set(&mut r, row, "l2_domain", "north");
    emit("domain", r, Local::default());
    let mut r = learned_pair();
    adj(&mut r, "B", "7", "C", "8");
    adj(&mut r, "C", "7", "A", "8");
    fdb(&mut r, "C", "7", MAC);
    emit("cycle", r, Local::default());
    let mut r = learned_pair();
    let first = r.rows("lldp").next().unwrap().id;
    r.records.remove(&first);
    emit("single_neighbour", r, Local::default());
    let mut r = learned_pair();
    add(
        &mut r,
        "stp",
        fields([
            ("device", "B"),
            ("port", "8"),
            ("instance", "RSTP"),
            ("vlan", "10"),
            ("state", "blocking"),
        ]),
    );
    emit("blocked", r, Local::default());
    let mut local = Local {
        start: T - 60_000,
        end: T,
        ..Default::default()
    };
    for name in ["LAN", "VPN"] {
        let guid = stable(base, name).to_string();
        local.cards.push(Adapter {
            guid: guid.clone(),
            name: name.into(),
            ips: vec!["10.0.0.7/24".into()],
            at: T,
            ..Default::default()
        });
        local.neighbors.push(Neighbor {
            guid: guid.clone(),
            ip: "10.0.0.1".into(),
            mac: MAC.into(),
            state: "Reachable".into(),
            at: T,
            ..Default::default()
        });
        for net in ["172.16.0.0/16", "172.17.0.0/16"] {
            local.routes.push(Route {
                guid: guid.clone(),
                prefix: net.into(),
                next_hop: "10.0.0.1".into(),
                at: T,
                ..Default::default()
            });
        }
    }
    emit("next_hop", Register::default(), local.clone());
    let mut r = Register::default();
    for d in ["East", "West"] {
        let mut a = Asset::new(d, "same", "plc");
        a.id = stable(base, d);
        a.data.insert("ip".into(), "10.0.0.7".into());
        a.updated = T;
        r.assets.insert(a.id, a);
    }
    emit("repeated_prefix", r, local.clone());
    let mut r = Register::default();
    let mut xml = outside(base);
    xml.imported = T;
    r.attach_xml(xml);
    for a in r.assets.values_mut() {
        a.updated = T
    }
    emit("xml_and_cache", r, local);
    p.changed = T;
    let tmp = tempfile::tempdir().unwrap();
    let root = std::env::var_os("OT_VALIDATION")
        .map(PathBuf::from)
        .unwrap_or_else(|| tmp.path().into());
    std::fs::create_dir_all(&root).unwrap();
    let file = root.join("Topology-DEMO.nexora");
    storage::save(&file, &p, &Key::default(), None, Purpose::Project).unwrap();
    let opened = storage::load(&file, "").unwrap().project;
    assert_eq!(opened.snapshots.len(), 19);
    for (a, b) in p.snapshots.iter().zip(&opened.snapshots) {
        assert_eq!(
            nexora::audit::changes::graph(a, base),
            nexora::audit::changes::graph(b, base)
        );
    }
}

#[test]
fn ten_thousand_conflicting_observations_keep_linear_proof_sets() {
    let mut r = Register::default();
    for index in 1..=10_000 {
        fdb(&mut r, "A", &index.to_string(), MAC);
    }
    let g = graph(&r);
    assert_eq!(g.count(Strength::Conflict), 10_000);
    assert_eq!(
        g.links.iter().map(|l| l.sources.len()).sum::<usize>(),
        20_000
    );
    assert!(g.links.iter().all(|l| l.kind == "FDB" && !l.is_cable()));
}

fn clustered_graph(size: usize) -> Topology {
    let mut g = Topology::default();
    let key = |i: usize| stable(Id::nil(), &format!("cluster/{i}"));
    for i in 0..size {
        let id = key(i);
        g.nodes.insert(
            id,
            Node {
                id,
                name: format!("Unit {i:05}"),
                asset: true,
                role: if i % 20 == 0 { "switch" } else { "plc" }.to_owned(),
                domain: "DEMO".to_owned(),
                ..Default::default()
            },
        );
        if i != 0 {
            let parent = if i % 20 == 0 {
                ((i / 20 - 1) / 4) * 20
            } else {
                i - i % 20
            };
            g.links.push(Link {
                id: stable(id, "input"),
                a: key(parent),
                b: id,
                kind: "cable".into(),
                domain: "DEMO".into(),
                ..Default::default()
            });
        }
    }
    g
}
#[test]
fn compact_layout_keeps_siblings_and_has_no_card_overlaps() {
    let graph = clustered_graph(500);
    let unchanged = graph.clone();
    for layout in [
        Layout::Layered,
        Layout::Tree,
        Layout::Radial,
        Layout::Manual,
    ] {
        let points = positions(&graph, layout, &IdMap::default());
        assert_eq!(points, positions(&graph, layout, &IdMap::default()));
        assert_eq!(points.len(), 500);
        for (&a, p) in &points {
            for (&b, q) in &points {
                assert!(
                    a == b || (p[0] - q[0]).abs() >= 180. || (p[1] - q[1]).abs() >= 72.,
                    "overlap in {layout:?}: {p:?}, {q:?}"
                );
            }
        }
        let length = graph
            .links
            .iter()
            .map(|l| {
                let (a, b) = (points[&l.a], points[&l.b]);
                (a[0] - b[0]).hypot(a[1] - b[1])
            })
            .sum::<f32>()
            / (graph.links.len() as f32);
        if matches!(layout, Layout::Layered | Layout::Tree) {
            assert!(length < 850., "{layout:?}: {length}");
        }
    }
    assert_eq!(unchanged, graph);
}
#[test]
fn edge_culling_preserves_cross_view_and_curved_connections() {
    let mut g = clustered_graph(1000);
    let ids: Vec<Id> = g.nodes.keys().copied().collect();
    let mut pos = IdMap::new();
    g.links.clear();
    for (i, &id) in ids.iter().enumerate() {
        pos.insert(
            id,
            [
                (i % 50) as f32 * 300. - 7500.,
                (i / 50) as f32 * 300. - 3000.,
            ],
        );
        if i > 0 {
            g.links.push(Link {
                a: ids[i - 1],
                b: id,
                ..Default::default()
            });
        }
    }
    g.links.push(Link {
        a: ids[0],
        b: ids[999],
        ..Default::default()
    });
    let idx = SpatialIndex::build(&g, &pos);
    let mut culled = 0;
    for center in [[0., 0.], [-7300., -2950.], [6100., 1800.], [200., 82.]] {
        let min = [center[0] - 250., center[1] - 100.];
        let max = [center[0] + 250., center[1] + 100.];
        let items = idx.candidate_links(min, max).expect("narrow viewport");
        assert!(items.windows(2).all(|s| s[0] < s[1]));
        assert!(items.contains(&(g.links.len() - 1)));
        for (i, l) in g.links.iter().enumerate() {
            let (a, b) = (pos[&l.a], pos[&l.b]);
            if (0..2).all(|k| a[k].min(b[k]) - 84. <= max[k] && a[k].max(b[k]) + 84. >= min[k]) {
                assert!(items.binary_search(&i).is_ok());
            }
        }
        culled += g.links.len() - items.len();
    }
    assert!(culled > 3000);
    assert_eq!(idx.candidate_links([-1e7, -1e7], [1e7, 1e7]), None);
}
