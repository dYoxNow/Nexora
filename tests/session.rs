use nexora::{
    domain::*,
    storage::{self, Key, session::Session, settings::*},
};
use std::{fs, path::Path, sync::Arc};
fn plan(folder: &Path) -> SavePlan {
    SavePlan {
        folder: Some(folder.join("Mój folder źródeł № 3")),
        ..Default::default()
    }
}
#[test]
fn encrypted_local_profile_separated_from_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let p = Project::new("Inwestycja poufna", "Tajny adres", "Tester");
    let profile = LocalProfile {
        allow_elevation: true,
        watch_domain: "NET-SECRET".into(),
        online: OnlinePrefs {
            check_host: "service.invalid".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let s = Session::create(
        dir,
        plan(dir),
        p,
        Key::create("moje testowe hasło A").unwrap(),
        profile,
    )
    .unwrap();
    assert!(s.file.error.is_empty() && s.file.committed.is_some());
    let f = &s.file.path;
    let a = Session::open(dir, plan(dir), f, "moje testowe hasło A", false).unwrap();
    assert!(!a.profile.allow_elevation);
    assert_eq!(a.profile.watch_domain, "NET-SECRET");
    let copy = dir.join("drugi.nexora");
    storage::backup(f, &copy).unwrap();
    let b = Session::open(dir, plan(dir), &copy, "moje testowe hasło A", false).unwrap();
    assert_eq!(a.profile.online.check_host, "service.invalid");
    assert!(b.profile.online.check_host.is_empty());
    assert!(b.profile.watch_domain.is_empty());
    assert_eq!(a.data.id, b.data.id);
    for file in fs::read_dir(dir.join("Profiles"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .chain([f.to_owned(), dir.join("projects.sqlite")])
    {
        let data = fs::read(file).unwrap();
        let s = String::from_utf8_lossy(&data);
        for term in [
            "Tajny adres",
            "NET-SECRET",
            "testowe hasło",
            "service.invalid",
            "Inwestycja poufna",
        ] {
            assert!(!s.contains(term));
        }
    }
}
#[test]
fn offline_volume_fallback_retry_and_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut s = Session::create(
        dir,
        plan(dir),
        Project::new("Test", "Stacja 1", "Autor"),
        Key::default(),
        LocalProfile::default(),
    )
    .unwrap();
    assert!(s.file.error.is_empty());
    let f = s.file.path.clone();
    let root = s.file.folders.base.clone();
    let alt = root.with_file_name("nośnik odłączony");
    fs::rename(&root, &alt).unwrap();
    Arc::make_mut(&mut s.data)
        .edit_asset(Asset::new("A", "Test 1", "plc"))
        .unwrap();
    assert!(s.file.flush(&s.data, true).is_err());
    let dest = s.file.recovery.clone().unwrap();
    let (n, list) = recent(dir, "", 0).unwrap();
    assert_eq!(n, 2);
    assert!(list[0].recovery);
    let emergency = storage::load(&dest, "").unwrap();
    assert_eq!(emergency.project, *s.data);
    assert!(s.file.pending(&s.data));
    fs::rename(&alt, &root).unwrap();
    assert_eq!(storage::load(&f, "").unwrap().project.data.assets.len(), 0);
    s.file.flush(&s.data, true).unwrap();
    assert!(s.file.error.is_empty());
    assert_eq!(storage::load(&f, "").unwrap().project.data.assets.len(), 1);
    let (n, list) = recent(dir, "", 0).unwrap();
    assert_eq!(n, 1);
    assert!(!list[0].recovery);
    let prev = fs::metadata(&f).unwrap().permissions();
    let mut readonly = prev.clone();
    readonly.set_readonly(true);
    fs::set_permissions(&f, readonly).unwrap();
    let work = Session::open(dir, plan(dir), &f, "", false).unwrap();
    fs::set_permissions(&f, prev).unwrap();
    assert_ne!(work.file.path, f);
    assert!(work.file.path.is_file());
    assert!(!work.file.warning.is_empty());
    assert_eq!(work.data, s.data);
}
#[test]
fn project_index_over_two_thousand() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Insert through the production index. Each result page loads metadata only.
    for i in 0..2011 {
        let p = Project::new(&format!("Osiedle {i:04}"), "Dolina", "Autor");
        index_open(root, &p, &root.join(format!("{i}.nexora")), false).unwrap();
    }
    let (n, items) = recent(root, "", 2000).unwrap();
    assert_eq!(n, 2011);
    assert_eq!(items.len(), 11);
    assert_eq!(recent(root, "osiedle 000", 0).unwrap().0, 10);
    assert_eq!(recent(root, "%", 0).unwrap().0, 0);
}

#[test]
fn detect_other_branch_with_same_revision_and_protect_emergency_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut branch = Project::new("Wspólny ID", "Oddział zachodni", "DEMO");
    let mut other = branch.clone();
    other.name = "Ta sama rewizja, inna treść".into();
    let mut left = Session::create(
        dir,
        plan(dir),
        branch.clone(),
        Key::default(),
        LocalProfile::default(),
    )
    .unwrap();
    let mut right = Session::create(
        dir,
        plan(dir),
        other.clone(),
        Key::default(),
        LocalProfile::default(),
    )
    .unwrap();
    assert_ne!(left.file.path, right.file.path);
    assert_eq!(branch.revision, other.revision);
    assert_eq!(branch.id, other.id);
    fs::copy(&right.file.path, &left.file.path).unwrap();
    assert!(left.file.pin_copy(&left.data).is_err());
    branch.edit_asset(Asset::new("test", "X", "meter")).unwrap();
    assert!(left.file.flush(&branch, true).is_err());
    let emer = left.file.recovery.clone().unwrap();
    assert_eq!(storage::load(&emer, "").unwrap().project, branch);
    assert!(left.file.flush(&branch, false).is_err());
    assert_eq!(left.file.recovery.as_ref(), Some(&emer));
    right.file.flush(&other, true).unwrap();
    assert_eq!(storage::load(&left.file.path, "").unwrap().project, other);
    assert!(
        recent(dir, "", 0)
            .unwrap()
            .1
            .iter()
            .any(|e| e.path == emer && e.recovery)
    );
    let repaired = Session::open(dir, plan(dir), &emer, "", true).unwrap();
    assert_eq!(*repaired.data, branch);
    assert_ne!(repaired.file.path, emer);
    assert!(
        !recent(dir, "", 0)
            .unwrap()
            .1
            .iter()
            .any(|e| e.path == emer && e.recovery)
    );
    assert!(emer.is_file());
}
#[test]
fn clean_saves_do_not_rotate_ciphers_or_create_false_conflicts() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let mut a = Session::create(
        d,
        plan(d),
        Project::new("A", "A", "A"),
        Key::create("długi opis testu").unwrap(),
        LocalProfile::default(),
    )
    .unwrap();
    let before = fs::read(&a.file.path).unwrap();
    let mut b = Session::open(d, plan(d), &a.file.path, "długi opis testu", false).unwrap();
    a.file.flush(&a.data, false).unwrap();
    assert_eq!(before, fs::read(&a.file.path).unwrap());
    Arc::make_mut(&mut b.data)
        .edit_asset(Asset::new("ot", "Licznik", "meter"))
        .unwrap();
    b.file.flush(&b.data, false).unwrap();
    assert!(a.file.flush(&a.data, false).is_err());
    assert_eq!(
        storage::load(&a.file.path, "długi opis testu")
            .unwrap()
            .project,
        *b.data
    );
}

#[test]
fn post_audit_csv_uses_the_snapshot_even_after_another_import() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut p = Project::new("Próba", "S1", "DEMO");
    let a = Asset::new("LAB", "ORIGINAL", "passive");
    p.edit_asset(a).unwrap();
    let snapshot = p.snapshot(Profile::Ot, Local::default(), now());
    p.edit_asset(Asset::new("LAB", "LATE-MARKER", "passive"))
        .unwrap();
    p.snapshot(Profile::Custom, Local::default(), now());
    let mut schedule = plan(dir);
    schedule.csv = true;
    let s = Session::create(dir, schedule, p, Key::default(), LocalProfile::default()).unwrap();
    let mut out = nexora::audit::run::Outcome {
        snapshot,
        resumed_reports: true,
        completed: true,
        ..Default::default()
    };
    let paths = s.file.post_audit(&s.data, &out).unwrap();
    assert_eq!(paths.len(), 1);
    let csv = fs::read_to_string(&paths[0]).unwrap();
    assert!(csv.contains("ORIGINAL"));
    assert!(!csv.contains("LATE-MARKER"));
    out.reports.push(Id::new_v4());
    assert!(s.file.post_audit(&s.data, &out).is_err());
    out.snapshot = Id::new_v4();
    out.reports.clear();
    assert!(s.file.post_audit(&s.data, &out).is_err());
}
