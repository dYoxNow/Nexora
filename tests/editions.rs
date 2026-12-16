use nexora::{
    audit::rules,
    domain::*,
    reports::{self, Kind, archive::*},
    sources::tables,
    storage::{self, Key, Purpose},
};
use std::{fs, path::Path, sync::Arc};
const PRIVATE: &str = "10.38.217.91";
fn sample() -> Project {
    let mut p = Project::new("Zakład", PRIVATE, PRIVATE);
    let mut a = Asset::new(PRIVATE, "Falownik 01, ąęśćźżółń", "inverter");
    a.data.insert("ip".into(), PRIVATE.into());
    a.data
        .insert("vendor".into(), "api-key=do-not-disclose".into());
    p.edit_asset(a).unwrap();
    p.edit_record(Record::new("entity", PRIVATE, fields([("name", PRIVATE)])))
        .unwrap();
    let found = rules::assess(&p, now(), true);
    for r in found {
        p.reg().records.insert(r.id, r);
    }
    let mut local = Local {
        issues: vec![PRIVATE.into(), "C:\\Users\\user\\private".into()],
        ..Default::default()
    };
    local.cards.push(Adapter {
        name: PRIVATE.into(),
        ..Default::default()
    });
    p.snapshot(Profile::Full, local, now());
    p
}
#[test]
fn revision_roundtrip_is_immutable() {
    let mut p = sample();
    let sid = p.latest().unwrap().id;
    let first = create(&mut p, sid, Kind::Inventory, &Options::default()).unwrap();
    let id = first.meta.id;
    approve(&mut p, id).unwrap();
    assert!(approve(&mut p, id).is_err());
    p.site = "Nowy obiekt".into();
    let mut a = p.data.assets.values().next().unwrap().clone();
    a.data.insert("name".into(), "Nazwa po zmianie".into());
    p.edit_asset(a).unwrap();
    let second = create(
        &mut p,
        sid,
        Kind::Inventory,
        &Options {
            paper: Some(reports::Paper::Landscape),
            hidden: [
                "Rejestr urządzeń".to_string(),
                "Zakres i podstawa wniosków".to_string(),
            ]
            .into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(second.meta.revision, 2);
    assert_ne!(second.meta.pdf, first.meta.pdf);
    assert!(
        second
            .document()
            .sections
            .iter()
            .all(|s| s.title != "Rejestr urządzeń")
    );
    assert!(
        second
            .document()
            .sections
            .iter()
            .any(|s| s.title.starts_with("Zakres"))
    );
    assert_eq!(second.document().site, PRIVATE);
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("test.nexora");
    storage::save(&file, &p, &Key::default(), None, Purpose::Project).unwrap();
    let mut q = storage::load(&file, "").unwrap().project;
    let original = OpenReport::read(&q, id).unwrap();
    assert!(original.meta.approved);
    assert_eq!(original.edition, first.edition);
    assert_eq!(original.pdf, first.pdf);
    assert!(!original.document().html().contains("Nazwa po zmianie"));
    assert!(!original.edition.search("Falownik").is_empty());
    assert_eq!(
        original.edition.render(0, 1.0).unwrap().as_raw(),
        first.edition.render(0, 1.0).unwrap().as_raw()
    );
    let mut broken = q.clone();
    broken
        .blobs
        .insert(first.meta.model, Arc::new(vec![9, 8, 7]));
    assert!(OpenReport::read(&broken, id).is_err());
    q.reports[0].pdf = second.meta.pdf;
    assert!(OpenReport::read(&q, id).is_err());
}
#[test]
fn every_template_and_sensitive_exports() {
    let mut p = sample();
    let sid = p.latest().unwrap().id;
    for k in Kind::ALL {
        let r =
            create(&mut p, sid, k, &Options::default()).unwrap_or_else(|e| panic!("{k:?} {e:?}"));
        let reopened = OpenReport::read(&p, r.meta.id).unwrap();
        assert_eq!(r.edition, reopened.edition);
        let json = r.json().unwrap();
        let html = r.document().html().into_bytes();
        let csv = r.csv(tables::EXCEL).unwrap();
        let sheet = r.xlsx().unwrap_or_else(|e| panic!("{k:?} {e:?}"));
        let pages = serde_json::to_vec(&r.edition.pages).unwrap();
        for content in [&json, &html, &csv, &pages] {
            let text = String::from_utf8_lossy(content);
            assert!(
                !text.contains("do-not-disclose")
                    && !text.contains("Users")
                    && !text.contains("Nexora"),
                "{k:?}"
            );
            if matches!(k, Kind::Ksc | Kind::Investor) {
                assert!(!text.contains(PRIVATE), "{k:?}")
            }
        }
        if let Ok(folder) = std::env::var("OT_VALIDATION") {
            let path = Path::new(&folder).join(k.code());
            fs::create_dir_all(&path).unwrap();
            for (f, data) in [
                ("document.json", &json),
                ("document.html", &html),
                ("document.csv", &csv),
                ("document.xlsx", &sheet),
                ("document.pdf", &*r.pdf),
                ("pages.json", &pages),
            ] {
                fs::write(path.join(f), data).unwrap();
            }
        }
    }
}
#[test]
fn empty_and_large_map() {
    let mut p = Project::new("P", "S", "A");
    let sid = p.snapshot(Profile::Quick, Local::default(), now());
    for k in Kind::ALL {
        let r = create(&mut p, sid, k, &Options::default()).unwrap();
        assert!(!r.edition.pages.is_empty());
    }
    for i in 0..110 {
        let a = Asset::new("OT", &format!("Kontroler {i}"), "plc");
        p.reg().assets.insert(a.id, a);
    }
    let sid = p.snapshot(Profile::Acceptance, Local::default(), now());
    let r = create(&mut p, sid, Kind::Map, &Options::default()).unwrap();
    assert_eq!(
        r.edition
            .pages
            .iter()
            .filter(|p| p.heading == "Mapa szczegółowa")
            .count(),
        4
    );
}

#[test]
fn configuration_preserves_file_order_device_and_line_references() {
    let mut p = Project::new("Station DEMO", "Warsztat DEMO", "Opiekun DEMO");
    p.demo = true;
    let device = Asset::new("A", "Brzeg DEMO", "router");
    let id = device.id;
    p.edit_asset(device).unwrap();
    let mut mapping = nexora::sources::feed::Mapping::new("routeros", "A");
    mapping.asset = Some(id);
    mapping.observed = now() - 1000;
    let import = nexora::sources::feed::prepare(
        &p,
        "Router DEMO.rsc",
        include_bytes!("../fixtures/config.rsc"),
        &mapping,
        || false,
    )
    .unwrap();
    let input = import.records.clone();
    let expected = input.iter().map(|r| Some(r.id)).collect::<Vec<_>>();
    p = import
        .apply(&p, nexora::storage::exchange::Resolution::Keep)
        .unwrap();
    let at = now();
    p.snapshot(
        Profile::Full,
        Local {
            start: at - 60_000,
            end: at,
            ..Default::default()
        },
        at,
    );
    let snap = p.latest().unwrap().id;
    for kind in [Kind::Config, Kind::Router, Kind::Technical] {
        let issued = create(&mut p, snap, kind, &Options::default()).unwrap();
        let data = issued.document();
        let section = data
            .sections
            .iter()
            .find(|s| s.title == "Konfiguracje po redakcji")
            .unwrap();
        assert_eq!(section.refs, expected);
        for (row, r) in section.rows.iter().zip(&input) {
            let text = row.join(" ");
            assert!(text.contains("Brzeg DEMO") && text.contains("7.16.2"));
            assert!(text.contains(&format!("poz. {}", r.get("line"))));
            assert!(text.contains(r.get("excerpt")) && text.contains(&short(import.source.id)));
        }
        assert!(section.note.contains("częściowy"));
    }
}
