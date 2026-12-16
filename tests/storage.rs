use nexora::{
    domain::*,
    storage::{self, exchange::*, settings::*, *},
};
use std::fs;
use tempfile::tempdir;
const SENTINEL: &str = "tajna-testowa-farma-12345";
const PASS: &str = "example only | ąśź Łódź";
fn sample() -> Project {
    let mut p = Project::new(SENTINEL, "Łódź/Żółć • FARM", "O&M");
    let mut a = Asset::new("ot", "Licznik bez IP", "meter");
    a.data.insert("code".into(), "000321".into());
    p.edit_asset(a).unwrap();
    p
}
#[test]
fn roundtrip_incremental_backup() {
    let mut p = sample();
    let tmp = tempdir().unwrap();
    let loc = Location::new(Some(tmp.path()), &p, false).unwrap();
    loc.create().unwrap();
    assert!(loc.project.starts_with(tmp.path()));
    let file = &loc.project;
    let key = Key::default();
    let v = storage::save(file, &p, &key, None, Purpose::Project).unwrap();
    assert_eq!(v.changed, 2);
    assert_eq!(storage::load(file, "").unwrap().project, p);
    let copy = tmp.path().join("kopia.nexora");
    backup(file, &copy).unwrap();
    p.site = "Elektrownia".into();
    p.touch();
    let s = save(file, &p, &key, Some(v.revision), Purpose::Project).unwrap();
    assert_eq!(s.changed, 1);
    assert_eq!(load(file, "").unwrap().project, p);
    assert_ne!(load(&copy, "").unwrap().project.site, p.site);
    assert!(save(file, &p, &key, Some(v.revision), Purpose::Project).is_err());
    assert!(save(file, &p, &key, None, Purpose::Project).is_err());
    assert_eq!(load(file, "").unwrap().project, p);
    assert!(!file.with_extension("nexora-wal").exists());
    for _ in 0..4 {
        rotate(file, &loc.copies, p.id, 2).unwrap()
    }
    assert_eq!(fs::read_dir(&loc.copies).unwrap().count(), 2);
}
#[test]
fn protected_integrity_and_auth() {
    let mut p = sample();
    let tmp = tempdir().unwrap();
    let key = Key::create(PASS).unwrap();
    let input = tmp.path().join("dowód.txt");
    let private = "top-secret-test-marker";
    fs::write(&input, private).unwrap();
    assert!(attach(&mut p, &input, "photo", true, false).is_err());
    let id = attach(&mut p, &input, "test", true, true).unwrap();
    fs::remove_file(input).unwrap();
    let file = tmp.path().join("test.nexora");
    let v = save(&file, &p, &key, None, Purpose::Project).unwrap();
    assert!(inspect(&file).unwrap().encrypted);
    assert!(load(&file, "błędne hasło").is_err());
    assert!(read_attachment(&p, id, &file, &key, "").is_err());
    assert!(read_attachment(&p, id, &file, &key, "nie to hasło").is_err());
    assert_eq!(
        read_attachment(&p, id, &file, &key, PASS)
            .unwrap()
            .as_slice(),
        private.as_bytes()
    );
    assert_eq!(load(&file, PASS).unwrap().project, p);
    p.site = "Inna".into();
    p.touch();
    save(&file, &p, &key, Some(v.revision), Purpose::Project).unwrap();
    let dest = tmp.path().join("copy.nexora");
    backup(&file, &dest).unwrap();
    remember(tmp.path(), &p, &file, true, false).unwrap();
    for entry in fs::read_dir(tmp.path()).unwrap().flatten() {
        let data = fs::read(entry.path()).unwrap();
        for word in [SENTINEL, private, PASS, "Licznik bez IP"] {
            assert!(!data.windows(word.len()).any(|x| x == word.as_bytes()))
        }
    }
    let db = rusqlite::Connection::open(file.as_path()).unwrap();
    db.execute(
        "UPDATE item SET body=zeroblob(55) WHERE k=(SELECT min(k) FROM item)",
        [],
    )
    .unwrap();
    drop(db);
    assert!(load_key(&file, key.clone()).is_err());
    assert_eq!(load_key(&dest, key).unwrap().project, p)
}
#[test]
fn selection_conflicts_and_migration() {
    let mut p = sample();
    let mut other = p.clone();
    let mut a = p.data.assets.values().next().unwrap().clone();
    let id = a.id;
    a.data.insert("name".into(), "zmiana".into());
    other.edit_asset(a).unwrap();
    other
        .edit_asset(Asset::new("west", "kamera", "CCTV"))
        .unwrap();
    let selection = Selection {
        ids: [id].into(),
        ..Default::default()
    };
    let (part, k) = select(&other, &selection).unwrap();
    assert_eq!(k, Purpose::Selection);
    assert_eq!(part.data.assets.len(), 1);
    let kept = merge(&p, &part, Resolution::Keep).unwrap().0;
    assert_eq!(kept.data.assets[&id].name(), "Licznik bez IP");
    let new = merge(&p, &other, Resolution::Incoming).unwrap().0;
    assert_eq!(new.data.assets[&id].name(), "zmiana");
    assert_eq!(new.data.assets.len(), 2);
    assert_eq!(merge(&new, &other, Resolution::Incoming).unwrap().0, new);
    let revised = merge(&p, &other, Resolution::Revision).unwrap().0;
    assert_eq!(revised.snapshots.len(), 1);
    assert_eq!(revised.data.assets[&id].name(), "Licznik bez IP");
    let anon = select(
        &other,
        &Selection {
            anonymous: true,
            ..selection
        },
    )
    .unwrap()
    .0;
    assert!(!serde_json::to_string(&anon).unwrap().contains(SENTINEL));
    assert_ne!(anon.id, p.id);
    p.schema = 0;
    assert!(migrate(&mut p).unwrap());
    p.schema = 999;
    assert!(migrate(&mut p).is_err());
}
#[test]
fn transaction_rejects_bad_reference_and_recovers() {
    let mut p = sample();
    let dir = tempdir().unwrap();
    let f = dir.path().join("a.nexora");
    let k = Key::default();
    let v = save(&f, &p, &k, None, Purpose::Project).unwrap();
    let a = Asset::new("s", "A", "switch");
    p.edit_asset(a).unwrap();
    let rec = recovery(dir.path(), &p, &k).unwrap();
    assert_eq!(load(&rec, "").unwrap().project, p);
    let mut bad = p.clone();
    let mut r = Record::new("task", "d", Fields::new());
    r.asset = Some(Id::new_v4());
    bad.edit_record(r).unwrap();
    assert!(merge_file(&f, &k, v.revision, &p, &bad, Resolution::Incoming).is_err());
    assert_eq!(load(&f, "").unwrap().project.revision, v.revision);
    let (c, rows) = recent(dir.path(), "", 0).unwrap();
    assert_eq!(c, 1);
    assert!(rows[0].recovery);
}
#[test]
fn no_escape_and_reset_counters() {
    for x in [
        "../../bad",
        "CON",
        "NUL",
        "..",
        "A:folder",
        "COM1.ini",
        "?",
        "file/\\name",
    ] {
        let f = safe_name(x);
        assert!(!f.contains([':', '/', '\\']));
        assert!(!matches!(f.as_str(), "CON" | "NUL" | ".." | "COM1.ini"))
    }
    let s = Settings::default();
    let mut cards = Vec::new();
    for (i, k) in ["Wi-Fi", "VPN / Tunnel", "Ethernet", "Ethernet"]
        .into_iter()
        .enumerate()
    {
        cards.push(Adapter {
            guid: i.to_string(),
            physical: true,
            status: 1,
            kind: k.into(),
            ..Default::default()
        })
    }
    assert_eq!(s.selected(Id::nil(), &cards), ["2"])
}

#[test]
fn suspended_key_disables_complete_handle_tree() {
    let dir = tempdir().unwrap();
    let mut p = sample();
    let k = Key::create(PASS).unwrap();
    let cycle = k.clone();
    let f = dir.path().join("test.nexora");
    let v = save(&f, &p, &k, None, Purpose::Project).unwrap();
    write_profile(dir.path(), p.id, &f, &cycle, &LocalProfile::default()).unwrap();
    let before = fs::read(&f).unwrap();
    p.touch();
    assert!(cycle.try_lock());
    assert!(k.protected() && k.suspended() && cycle.suspended());
    assert!(read_profile(dir.path(), p.id, &f, &k).is_err());
    assert!(load_key(&f, k.clone()).is_err());
    assert!(save(&f, &p, &k, Some(v.revision), Purpose::Project).is_err());
    assert_eq!(fs::read(&f).unwrap(), before);
    assert!(cycle.unlock("pomyłka").is_err());
    assert!(k.suspended());
    k.unlock(PASS).unwrap();
    assert!(!cycle.suspended());
    save(&f, &p, &cycle, Some(v.revision), Purpose::Project).unwrap();
    assert_eq!(load_key(&f, k).unwrap().project, p);
}
#[test]
fn restricted_bits_cannot_enter_plaintext_stores_or_snapshots() {
    let root = tempdir().unwrap();
    let f = root.path().join("dane.txt");
    fs::write(&f, "CONFIDENTIAL-TEST-ONLY-123").unwrap();
    let mut p = sample();
    let id = attach(&mut p, &f, "zastrzeżony", true, true).unwrap();
    let dest = root.path().join("f.nexora");
    let k = Key::default();
    assert!(save(&dest, &p, &k, None, Purpose::Project).is_err());
    p.snapshot(Profile::Quick, Local::default(), now());
    p.reg().files.remove(&id);
    assert!(save(&dest, &p, &k, None, Purpose::Project).is_err());
    assert!(recovery(root.path(), &p, &k).is_err());
    assert!(!dest.exists());
}
#[test]
fn reject_tampered_old_row_even_on_unrelated_edit() {
    let root = tempdir().unwrap();
    for variant in ["missing", "extra", "swap", "body", "site", "domain"] {
        let path = root.path().join(format!("{variant}.nexora"));
        let mut p = sample();
        let k = Key::default();
        let v = save(&path, &p, &k, None, Purpose::Project).unwrap();
        let db = rusqlite::Connection::open(&path).unwrap();
        let sql = match variant {
            "missing" => "DELETE FROM item WHERE k=(SELECT min(k) FROM item)",
            "extra" => "INSERT INTO item SELECT 'bogus',site,domain,body FROM item LIMIT 1",
            "swap" => "UPDATE item SET k='X'||k",
            "site" => "UPDATE item SET site='X'",
            "domain" => "UPDATE item SET domain='Y'",
            _ => "UPDATE item SET body=zeroblob(length(body))",
        };
        db.execute(sql, []).unwrap();
        drop(db);
        let before = fs::read(&path).unwrap();
        p.name = "Nowa nazwa".into();
        p.touch();
        assert!(
            save(&path, &p, &k, Some(v.revision), Purpose::Project).is_err(),
            "{variant}"
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(load(&path, "").is_err(), "{variant}");
    }
}

#[test]
fn anonymized_schematic_never_promotes_conflicting_or_incomplete_wiring() {
    let mut p = nexora::demo::pv().unwrap();
    let opt = Selection {
        anonymous: true,
        ..Default::default()
    };
    let schem = select(&p, &opt).unwrap().0;
    assert_eq!(schem.data.assets.len(), 82);
    assert_eq!(schem.data.rows("design").count(), 36);
    assert!(schem.history.is_empty() && schem.snapshots.is_empty() && schem.blobs.is_empty());
    assert!(schem.data.files.is_empty() && schem.data.sources.is_empty());
    let saved = select(&p, &opt).unwrap().0;
    assert!(
        schem
            .data
            .assets
            .keys()
            .all(|id| !saved.data.assets.contains_key(id))
    );
    let cable = p.data.rows("cable").find(|r| r.approved).unwrap().clone();
    let opt = Selection {
        ids: [cable.id].into_iter().collect(),
        ..opt
    };
    assert_eq!(select(&p, &opt).unwrap().0.data.rows("design").count(), 1);
    let mut remote = cable.clone();
    remote.id = Id::new_v4();
    remote.data.insert("port_b".into(), "OTHER".into());
    p.reg().records.insert(remote.id, remote);
    assert_eq!(select(&p, &opt).unwrap().0.data.rows("design").count(), 0);
    p.reg()
        .records
        .get_mut(&cable.id)
        .unwrap()
        .data
        .remove("checked_by");
    assert_eq!(select(&p, &opt).unwrap().0.data.rows("design").count(), 0);
}

#[test]
fn no_downgrade_through_duplicate_merge_undo_selection_or_archive_aliases() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("evidence.txt");
    fs::write(&path, "Test content for authentication").unwrap();
    let mut before = sample();
    let id = attach(&mut before, &path, "First", false, true).unwrap();
    before.snapshot(Profile::Quick, Local::default(), now());
    let mut after = before.clone();
    assert_eq!(
        attach(&mut after, &path, "Protect", true, true).unwrap(),
        id
    );
    assert!(after.data.files[&id].restricted);
    assert_eq!(after.data.files[&id].description, "First");
    assert_eq!(after.data.files.len(), 1);
    let unchanged = after.clone();
    assert_eq!(
        attach(&mut after, &path, "Reopen", false, true).unwrap(),
        id
    );
    assert_eq!(unchanged, after);
    let sid = after.snapshots[0].id;
    let selected = select(
        &after,
        &Selection {
            snapshot: Some(sid),
            ..Default::default()
        },
    )
    .unwrap()
    .0;
    assert!(!selected.snapshots[0].register.files[&id].restricted);
    assert!(selected.data.files[&id].restricted);
    let mut undo = before.clone();
    assert_eq!(retain_protection(&mut undo, &after), 1);
    assert!(undo.data.files[&id].restricted);
    for policy in [Resolution::Keep, Resolution::Incoming, Resolution::Revision] {
        let combined = merge(&before, &after, policy).unwrap().0;
        assert!(combined.data.files[&id].restricted);
        let combined = merge(&after, &before, policy).unwrap().0;
        assert!(combined.data.files[&id].restricted);
    }
    let alias = Id::new_v4();
    let mut extra = before.data.files[&id].clone();
    extra.id = alias;
    before.reg().files.insert(alias, extra);
    let combined = merge(&after, &before, Resolution::Incoming).unwrap().0;
    assert!(combined.data.files[&alias].restricted);
    let mut malicious = before.clone();
    let digest = malicious.put_blob(vec![2; 31]);
    let replacement = malicious.reg().files.get_mut(&id).unwrap();
    replacement.digest = digest;
    replacement.bytes = 31;
    assert!(merge(&after, &malicious, Resolution::Incoming).is_err());
    let extra = before.put_blob(b"not referenced by any project record".to_vec());
    let combined = merge(&after, &before, Resolution::Incoming).unwrap().0;
    assert!(!combined.blobs.contains_key(&extra));
}
#[test]
fn evidence_verifier_is_bound_to_both_the_session_and_file() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("proof.pdf");
    fs::write(&src, "DEMO opaque content").unwrap();
    let mut p = sample();
    let id = attach(&mut p, &src, "Example", true, true).unwrap();
    let k = Key::create(PASS).unwrap();
    let alternate = "demo second phrase only";
    let k2 = Key::create(alternate).unwrap();
    let original = dir.path().join("first.nexora");
    let other = dir.path().join("second.nexora");
    save(&original, &p, &k, None, Purpose::Project).unwrap();
    save(&other, &p, &k2, None, Purpose::Project).unwrap();
    assert!(read_attachment(&p, id, &other, &k, alternate).is_err());
    assert!(read_attachment(&p, id, &other, &k, PASS).is_err());
    assert!(read_attachment(&p, id, &original, &k, PASS).is_ok());
    assert!(read_attachment(&p, id, &other, &k2, alternate).is_ok());
    assert!(k.try_lock());
    assert!(read_attachment(&p, id, &original, &k, PASS).is_err());
}

#[test]
fn package_duplicate_is_unchanged_but_local_edits_still_require_a_decision() {
    let incoming = sample();
    let mut local = incoming.clone();
    let mut a = local.data.assets.values().next().unwrap().clone();
    let id = a.id;
    a.data.insert("vendor".into(), "Lokalny".into());
    local.edit_asset(a).unwrap();
    let (merged, first) = merge(&local, &incoming, Resolution::Incoming).unwrap();
    assert!(first.conflicting.contains(&id));
    let (repeated, second) = merge(&merged, &incoming, Resolution::Incoming).unwrap();
    assert!(second.conflicting.is_empty() && second.same.contains(&id));
    assert_eq!(merged, repeated);
    let mut newer = merged.clone();
    let mut changed = newer.data.assets[&id].clone();
    changed.data.insert("vendor".into(), "Inny".into());
    newer.edit_asset(changed).unwrap();
    let (again, third) = merge(&newer, &incoming, Resolution::Incoming).unwrap();
    assert!(third.conflicting.contains(&id));
    assert!(again.data.assets[&id].value("vendor").is_empty());
    assert!(again.data.assets[&id].rev > newer.data.assets[&id].rev);
}

#[test]
fn same_snapshot_id_never_retargets_issued_documents() {
    use nexora::reports::{Kind, archive};
    use std::sync::Arc;
    let mut local = sample();
    let sid = local.snapshot(Profile::Quick, Local::default(), now());
    let mut incoming = local.clone();
    let first = archive::create(&mut local, sid, Kind::Inventory, &Default::default())
        .unwrap()
        .meta
        .id;
    let saved = archive::OpenReport::read(&local, first).unwrap();
    let item = Arc::make_mut(&mut incoming.snapshots[0]);
    item.author = "Drugi autor".into();
    let second = archive::create(&mut incoming, sid, Kind::Inventory, &Default::default())
        .unwrap()
        .meta
        .id;
    let theirs = archive::OpenReport::read(&incoming, second).unwrap();
    for policy in [Resolution::Revision, Resolution::Incoming] {
        let (p, _) = merge(&local, &incoming, policy).unwrap();
        assert_eq!((p.snapshots.len(), p.reports.len()), (2, 2));
        assert_eq!(p.snapshots[0], local.snapshots[0]);
        assert_eq!(p.reports[0].snapshot, sid);
        assert_ne!(p.reports[1].snapshot, sid);
        assert_eq!(p.snapshots[1].author, "Drugi autor");
        assert_eq!(p.snapshots[1].versions["import_snapshot"], sid.to_string());
        assert_eq!(archive::OpenReport::read(&p, first).unwrap().pdf, saved.pdf);
        assert_eq!(
            archive::OpenReport::read(&p, second).unwrap().pdf,
            theirs.pdf
        );
        assert_eq!(merge(&p, &incoming, policy).unwrap().0, p);
    }
    let (kept, diff) = merge(&local, &incoming, Resolution::Keep).unwrap();
    assert_eq!(kept.reports.len(), 1);
    assert!(diff.rejected.contains(&second));
    assert!(!kept.blobs.contains_key(&theirs.meta.pdf));
    Arc::make_mut(&mut local.snapshots[0]).approved = true;
    let (kept, diff) = merge(&local, &incoming, Resolution::Incoming).unwrap();
    assert_eq!(kept.snapshots, local.snapshots);
    assert!(diff.rejected.contains(&second) && diff.rejected.contains(&sid));
    assert_eq!(kept.reports, local.reports);
}
#[test]
fn conflicting_id_types_cannot_overwrite_a_project() {
    let local = sample();
    let mut payload = Project::new("Inny", "S", "A");
    let mut r = Record::new("entity", "S", fields([("name", "Test")]));
    r.id = *local.data.assets.keys().next().unwrap();
    payload.edit_record(r).unwrap();
    assert!(merge(&local, &payload, Resolution::Incoming).is_err());
}
