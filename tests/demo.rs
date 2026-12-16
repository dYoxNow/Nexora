use nexora::{
    audit, demo,
    reports::archive::OpenReport,
    sources::tables,
    storage::{self, Key, Purpose},
    topology::*,
};
#[test]
fn five_mw_round_trip() {
    let p = demo::pv().unwrap();
    let r = &p.data;
    assert_eq!(r.assets.len(), 82);
    assert!(p.demo);
    assert_eq!(p.snapshots.len(), 3);
    for (key, n) in [
        ("plc", 5),
        ("logger", 5),
        ("relay", 5),
        ("analyzer", 5),
        ("inverter", 40),
        ("switch", 6),
        ("weather", 2),
        ("scada", 1),
        ("router", 1),
        ("nvr", 1),
        ("server", 1),
        ("cctv", 10),
    ] {
        assert_eq!(
            r.assets.values().filter(|a| a.value("role") == key).count(),
            n,
            "{key}"
        );
    }
    assert_eq!(
        r.assets
            .values()
            .filter(|a| a.value("ip").is_empty() && !a.value("serial_address").is_empty())
            .count(),
        40
    );
    assert_eq!(r.rows("cable").count(), 40);
    assert_eq!(r.rows("cable").filter(|r| r.approved).count(), 36);
    assert_eq!(r.rows("serial").count(), 40);
    let s = p.latest().unwrap();
    let g = audit::changes::graph(s, p.id);
    assert_eq!(g.projection(View::Serial, "").links.len(), 40);
    assert_eq!(r.rows("task").count(), 4);
    assert_eq!(r.rows("risk").count(), 3);
    let t = tables::linked(&p);
    let sheet = tables::xlsx(&t, "Rejestr DEMO", &p.author, true).unwrap();
    let first = tables::read_xlsx(&sheet, Some(&t[0].name)).unwrap();
    assert_eq!(first, t[0]);
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("Dolina.nexora");
    storage::save(&path, &p, &Key::default(), None, Purpose::Project).unwrap();
    let restored = storage::load(&path, "").unwrap().project;
    assert!(p.snapshots == restored.snapshots);
    assert!(restored.data == p.data);
    assert!(p.blobs == restored.blobs);
    assert_eq!(p.reports, restored.reports);
    assert_eq!(restored.reports.len(), 7);
    for m in &restored.reports {
        let doc = OpenReport::read(&restored, m.id).unwrap();
        assert!(doc.document().demo);
        assert!(doc.pdf.starts_with(b"%PDF-"));
    }
    assert!(p.reports.iter().any(|r| r.approved));
}
