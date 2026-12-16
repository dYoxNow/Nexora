use nexora::{
    catalog::*,
    domain::*,
    sources::{feed::*, tables::*},
    storage::exchange::Resolution as R,
};
use std::fs;

fn complete() -> Project {
    let mut p = Project::new("A", "Test", "O&M");
    let mut a = Asset::new("A", "Pasywna 01", "passive");
    a.data.extend(fields([
        ("serial", "000001"),
        ("medium", "SM"),
        ("Inne", "'=ABC"),
    ]));
    p.edit_asset(a).unwrap();
    p
}
#[test]
fn edits_conflicts_and_restoration() {
    let mut p = complete();
    let id = *p.data.assets.keys().next().unwrap();
    let table = inventory(&p, None, None);
    let m = Mapping::new("auto", "A");
    let bytes = xlsx(&[table], "DEMO", "Autor", true).unwrap();
    let plan = prepare(&p, "Rejestr.xlsx", &bytes, &m, || false).unwrap();
    assert_eq!(plan.preview.unchanged.len(), 1);
    assert!(plan.preview.rejected.is_empty());
    let mut table = read_xlsx(&bytes, None).unwrap();
    let serial = table.keys.iter().position(|k| k == "serial").unwrap();
    table.rows[0][serial] = "0012".into();
    let edited = csv_bytes(&table, EXCEL).unwrap();
    let plan = prepare(&p, "Rejestr.csv", &edited, &m, || false).unwrap();
    assert_eq!(plan.preview.updated.len(), 1);
    let mut local = p.data.assets[&id].clone();
    local.data.insert("owner".into(), "OM".into());
    p.edit_asset(local).unwrap();
    assert!(plan.apply(&p, R::Incoming).is_err());
    let plan = prepare(&p, "Rejestr.csv", &edited, &m, || false).unwrap();
    assert_eq!(plan.preview.conflicts.len(), 1);
    let revision = plan.apply(&p, R::Revision).unwrap();
    assert_eq!(
        revision.snapshots.last().unwrap().register.assets[&id].value("serial"),
        "0012"
    );
    assert_eq!(revision.data.assets[&id].value("serial"), "000001");
    let keep = plan.apply(&p, R::Keep).unwrap();
    assert_eq!(keep.data.assets[&id].value("serial"), "000001");
    let mut updated = plan.apply(&p, R::Incoming).unwrap();
    assert_eq!(updated.data.assets[&id].value("serial"), "0012");
    let rev = updated.revision;
    let duplicate = prepare(&updated, "inna nazwa.csv", &edited, &m, || false).unwrap();
    assert!(duplicate.preview.duplicate);
    updated = duplicate.apply(&updated, R::Incoming).unwrap();
    assert_eq!(rev, updated.revision);
    let entry = updated
        .history
        .iter()
        .rposition(|s| s.target == id)
        .unwrap();
    restore_history(&mut updated, entry).unwrap();
    assert_eq!(updated.data.assets[&id].value("serial"), "000001");
    assert!(updated.data.assets[&id].value("ip").is_empty());
}
#[test]
fn no_silent_updates_or_guessed_identity() {
    let mut p = complete();
    let id = *p.data.assets.keys().next().unwrap();
    p.reg()
        .assets
        .get_mut(&id)
        .unwrap()
        .approved
        .insert("serial".into());
    let m = Mapping::new("asset", "A");
    let bytes = format!(
        "uuid;serial;name;ip\n{id};0002;Pasywna 01;192.0.2.1\n;0002;Pasywna 01;192.0.2.1\n"
    );
    let plan = prepare(&p, "Rejestr.txt", bytes.as_bytes(), &m, || false).unwrap();
    assert_eq!(plan.preview.new.len(), 1);
    assert_eq!(plan.preview.updated.len(), 1);
    let p = plan.apply(&p, R::Incoming).unwrap();
    assert_eq!(p.data.assets.len(), 2);
    let a = &p.data.assets[&id];
    assert_eq!(a.observed("serial").unwrap().value, "0002");
    assert_eq!(a.value("serial"), "000001");
    assert_eq!(a.conflicts(), vec!["serial"]);
    assert!(a.approved.contains("serial"));
    let m = Mapping::new("asset", "B");
    let plan = prepare(&p, "Rejestr.txt", bytes.as_bytes(), &m, || false).unwrap();
    assert_eq!(plan.preview.rejected.len(), 1);
    assert!(plan.apply(&p, R::Incoming).is_err());
}
#[test]
fn structured_sources() {
    let p = complete();
    let t = read_json(br#"{"rows":[{"name":"Server","ip":["192.0.2.1","2001:db8::1"]}]}"#).unwrap();
    let ip = t.keys.iter().position(|k| k == "ip").unwrap();
    assert_eq!(t.rows[0][ip], "192.0.2.1; 2001:db8::1");
    assert!(read_json(br#"[{"nested":{"ip":"192.0.2.3"}}]"#).is_err());
    let mut m = Mapping::new("bridge", "A");
    m.columns = fields([("switch", "device")]);
    let raw=br#"<table><record switch="S1"><dot1dBasePort>021</dot1dBasePort><dot1dBasePortIfIndex>54</dot1dBasePortIfIndex><note>test &amp; a</note></record></table>"#;
    let item = prepare(&p, "a.xml", raw, &m, || false).unwrap();
    assert_eq!(item.records[0].get("if_index"), "54");
    assert_eq!(item.records[0].get("device"), "S1");
    assert_eq!(item.records[0].get("note"), "test & a");
    assert!(read_xml(b"<!DOCTYPE table><table><r/></table>").is_err());
    assert!(prepare(&p, "q.xml", raw, &m, || true).is_err());
    assert!(prepare(&p, "q.xml", raw, &Mapping::new("auto", ""), || false).is_err());
}
#[test]
fn checks_roundtrip_and_approvals() {
    let mut p = complete();
    let id = *p.data.assets.keys().next().unwrap();
    let mut check = Record::new(
        "check",
        "A",
        fields([
            ("name", "Test"),
            ("action", "Potwierdź izolację"),
            ("answer", "Oczekuje"),
            ("result", "UNKNOWN"),
            ("due", "2026-12-30"),
        ]),
    );
    check.asset = Some(id);
    let rid = check.id;
    p.edit_record(check).unwrap();
    let mut table = records(&p, "check", None);
    let m = Mapping::new("check", "A");
    let step = table.keys.iter().position(|k| k == "answer").unwrap();
    table.rows[0][step] = "Sprawdzono na miejscu".into();
    for (ext, bytes) in [
        ("xlsx", xlsx(&[table.clone()], "DEMO", "X", true).unwrap()),
        ("csv", csv_bytes(&table, EXCEL).unwrap()),
    ] {
        let plan = prepare(&p, &format!("Kontrola.{ext}"), &bytes, &m, || false).unwrap();
        let result = plan.apply(&p, R::Keep).unwrap();
        let r = &result.data.records[&rid];
        assert_eq!(r.asset, Some(id));
        assert_eq!(r.get("answer"), "Sprawdzono na miejscu");
        assert_eq!(r.get("due"), "2026-12-30");
        assert!(!r.approved);
    }
}
#[test]
fn watcher_isolated() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("a.xml"),
        include_bytes!("../fixtures/report.xml"),
    )
    .unwrap();
    fs::write(dir.path().join("b.xml"), b"<host broken").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(dir.path().join("b.xml"))
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(30))
        .unwrap();
    fs::write(dir.path().join("c.txt"), b"No XML").unwrap();
    let mut p = complete();
    assert_eq!(
        watch(&mut p, dir.path(), "OT", now() + 1000, || false).unwrap(),
        (1, 1)
    );
    assert_eq!(
        watch(&mut p, dir.path(), "OT", now() + 1000, || false).unwrap(),
        (0, 1)
    );
    assert_eq!(p.data.assets.len(), 3);
    assert_eq!(p.data.sources.len(), 2);
    let plan = prepare(
        &p,
        "r.xml",
        include_bytes!("../fixtures/report.xml"),
        &Mapping::new("nmap", "CCTV"),
        || false,
    )
    .unwrap();
    assert!(!plan.preview.duplicate);
    assert!(plan.apply(&complete(), R::Incoming).is_err());
    let result = plan.apply(&p, R::Keep).unwrap();
    assert_eq!(result.data.assets.len(), 5);
}

#[test]
fn watcher_ignores_locked_files_and_defers_unfinished_reports() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.xml");
    let b = dir.path().join("b.xml");
    let c = dir.path().join("c.xml");
    fs::write(&a, include_bytes!("../fixtures/report.xml")).unwrap();
    fs::write(&b, include_bytes!("../fixtures/xml/ignored.xml")).unwrap();
    fs::write(&c, include_bytes!("../fixtures/xml/interrupted.xml")).unwrap();
    let locked = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&a)
        .unwrap();
    let mut p = Project::new("Watch", "Demo", "Test");
    let cutoff = now() + 1800;
    assert_eq!(
        watch(&mut p, dir.path(), "LAN", cutoff, || false).unwrap(),
        (1, 2)
    );
    assert_eq!(p.data.assets.len(), 1);
    drop(locked);
    fs::OpenOptions::new()
        .write(true)
        .open(&c)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(30))
        .unwrap();
    assert_eq!(
        watch(&mut p, dir.path(), "LAN", cutoff, || false).unwrap(),
        (2, 0)
    );
    assert_eq!(p.data.assets.len(), 4);
    let unchanged = p.clone();
    assert_eq!(
        watch(&mut p, dir.path(), "LAN", cutoff, || false).unwrap(),
        (0, 0)
    );
    assert_eq!(unchanged, p);
}

#[test]
fn no_quarantine_for_writers_or_fresh_xml_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("writer.xml");
    let b = dir.path().join("prefix.xml");
    let full = include_bytes!("../fixtures/report.xml");
    fs::write(&a, full).unwrap();
    fs::write(&b, &full[..103]).unwrap();
    let writing = fs::OpenOptions::new().write(true).open(&a).unwrap();
    let mut p = Project::new("Watch", "Demo", "Test");
    let before = p.clone();
    assert_eq!(
        watch(&mut p, dir.path(), "LAN", now() + 1000, || false).unwrap(),
        (0, 2)
    );
    assert_eq!(p, before);
    drop(writing);
    fs::write(&b, full).unwrap();
    assert_eq!(
        watch(&mut p, dir.path(), "LAN", now() + 1000, || false).unwrap(),
        (1, 0)
    );
    assert_eq!(p.data.assets.len(), 2);
    assert_eq!(p.data.sources.len(), 1);
}

#[test]
fn the_same_workbook_can_be_reviewed_again_without_duplicate_versions() {
    let mut p = complete();
    let id = *p.data.assets.keys().next().unwrap();
    let mut table = inventory(&p, None, None);
    let col = table.keys.iter().position(|k| k == "serial").unwrap();
    table.rows[0][col] = "000712".into();
    let csv = csv_bytes(&table, EXCEL).unwrap();
    let mapping = Mapping::new("auto", "A");
    let mut a = p.data.assets[&id].clone();
    a.approved.insert("serial".into());
    p.edit_asset(a).unwrap();
    p.snapshot(Profile::Quick, Local::default(), now());
    std::sync::Arc::make_mut(&mut p.snapshots[0]).number = 13;
    let read =
        |project: &Project| prepare(project, "przegląd.csv", &csv, &mapping, || false).unwrap();
    let proposal = read(&p);
    assert_eq!(proposal.preview.conflicts, Ids::from([id]));
    let kept = proposal.apply(&p, R::Keep).unwrap();
    let source = kept.data.sources.clone();
    let check = read(&kept);
    assert!(!check.preview.duplicate);
    assert_eq!(check.preview.conflicts, Ids::from([id]));
    assert_eq!(check.apply(&kept, R::Keep).unwrap().revision, kept.revision);
    let separate = check.apply(&kept, R::Revision).unwrap();
    assert_eq!(separate.snapshots.len(), 2);
    assert_eq!(separate.snapshots[1].number, 14);
    assert_eq!(
        separate.snapshots[1].register.assets[&id].value("serial"),
        "000712"
    );
    assert_eq!(separate.data.assets[&id].value("serial"), "000001");
    let repeated = read(&separate).apply(&separate, R::Revision).unwrap();
    assert_eq!(repeated.revision, separate.revision);
    assert_eq!(repeated.snapshots.len(), 2);
    let applied = read(&repeated).apply(&repeated, R::Incoming).unwrap();
    assert_eq!(applied.data.assets[&id].value("serial"), "000712");
    assert!(!applied.data.assets[&id].approved.contains("serial"));
    assert_eq!(applied.data.sources, source);
    let last = read(&applied);
    assert!(last.preview.duplicate);
    let mut later = last.apply(&applied, R::Revision).unwrap();
    assert_eq!(later.revision, applied.revision);
    let mut edited = later.data.assets[&id].clone();
    edited.data.insert("serial".into(), "000713".into());
    later.edit_asset(edited).unwrap();
    let v = read(&later);
    assert_eq!(v.preview.conflicts, Ids::from([id]));
    assert_eq!(v.apply(&later, R::Revision).unwrap().snapshots.len(), 3);
}

#[test]
fn reimported_checklist_conflict_is_reviewed_without_replacing_evidence() {
    let mut p = complete();
    let mut check = Record::new(
        "check",
        "A",
        fields([
            ("name", "Montaż"),
            ("action", "Porównaj z protokołem"),
            ("answer", "Oczekuje"),
            ("result", "UNKNOWN"),
        ]),
    );
    check.asset = Some(*p.data.assets.keys().next().unwrap());
    let id = check.id;
    p.edit_record(check).unwrap();
    let mut table = records(&p, "check", None);
    let col = table.keys.iter().position(|k| k == "answer").unwrap();
    table.rows[0][col] = "Do weryfikacji".into();
    let bytes = xlsx(&[table], "DEMO", "Operator", true).unwrap();
    let mut local = p.data.records[&id].clone();
    local.data.insert("action".into(), "Potwierdź numer".into());
    p.edit_record(local).unwrap();
    let load = |p: &Project| {
        prepare(
            p,
            "kontrola.xlsx",
            &bytes,
            &Mapping::new("auto", "A"),
            || false,
        )
        .unwrap()
    };
    let before = load(&p).apply(&p, R::Keep).unwrap();
    let second = load(&before);
    assert_eq!(second.preview.conflicts, Ids::from([id]));
    let after = second.apply(&before, R::Incoming).unwrap();
    assert_eq!(after.data.records[&id].get("answer"), "Do weryfikacji");
    assert_eq!(before.data.records[&id].get("answer"), "Oczekuje");
    assert_eq!(after.data.records[&id].source, Some(second.source.id));
    assert!(!after.data.records[&id].approved);
    assert!(load(&after).preview.duplicate);
}
