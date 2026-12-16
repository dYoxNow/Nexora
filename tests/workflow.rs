use nexora::{
    audit::{Control, Scope, changes, run, templates},
    catalog,
    domain::*,
    storage::{self, settings::LocalProfile},
    topology::{self, Layout},
};
const SECRET: &str = "10.77.66.55";
fn adapter(guid: &str, index: u32) -> Adapter {
    Adapter {
        guid: guid.into(),
        index,
        luid: index as u64,
        name: guid.into(),
        kind: "Ethernet".into(),
        physical: true,
        status: 1,
        ips: vec!["10.77.66.23/24".into()],
        ..Default::default()
    }
}
#[test]
fn checklists_are_proposals() {
    let mut p = Project::new("Test", "Site", "Tester");
    let mut n = 0;
    for (key, _, _) in templates::TYPES {
        let added = templates::add(&mut p, key, "OT", None, "Odbiór 1").unwrap();
        assert!(added >= 4);
        assert_eq!(
            templates::add(&mut p, key, "OT", None, "Odbiór 1").unwrap(),
            0
        );
        n += added;
    }
    assert_eq!(n, 41);
    for r in p.data.rows("check") {
        assert!(
            ["criterion", "discrepancy", "action", "device", "required"]
                .iter()
                .all(|key| !r.get(key).is_empty())
        );
        assert_eq!(r.get("result"), "UNKNOWN");
        assert!(r.get("evidence").is_empty() && !r.approved);
    }
    let mut first = p.data.rows("check").next().unwrap().clone();
    first.approved = true;
    assert!(catalog::validate_record(&first).is_err());
    first.data.extend(fields([
        ("result", "FAIL"),
        ("evidence", "P-11"),
        ("checked_on", &day(now())),
        ("checked_by", "O&M"),
    ]));
    catalog::validate_record(&first).unwrap();
    p.edit_record(first.clone()).unwrap();
    let task = templates::follow_up(&mut p, first.id, "Wykonawca", &day(now())).unwrap();
    assert!(p.data.records[&task].refs.contains(&first.id));
    let later = templates::recheck(&mut p, first.id, "Odbiór 2").unwrap();
    assert_ne!(first.id, later);
    assert!(p.data.records[&later].refs.contains(&first.id));
    assert!(!p.data.records[&later].approved);
    assert_eq!(templates::propose(&mut p, "OT").unwrap(), 4);
    assert!(p.data.rows("requirement").all(|r| !r.approved));
    storage::validate(&p, true).unwrap();
}
#[test]
fn snapshots_detect_change_without_inventing_removals() {
    let mut p = Project::new("Test", "Site", "Tester");
    let mut a = Asset::new("OT", "A", "plc");
    a.data.insert("firmware".into(), "B01".into());
    let id = a.id;
    p.edit_asset(a).unwrap();
    let mut svc = Record::new(
        "service_port",
        "OT",
        fields([("state", "filtered"), ("protocol", "TCP"), ("port", "1500")]),
    );
    svc.asset = Some(id);
    p.edit_record(svc.clone()).unwrap();
    let cfg = Record::new("config", "OT", fields([("excerpt", "test")]));
    p.edit_record(cfg.clone()).unwrap();
    let cable = Record::new(
        "cable",
        "OT",
        fields([
            ("from", &id.to_string()),
            ("to", "unknown-C"),
            ("port_a", "1"),
            ("port_b", "A"),
        ]),
    );
    p.edit_record(cable.clone()).unwrap();
    p.map.pins.insert(id, [100., 98.]);
    let t = now();
    run::analyze(&mut p, Local::default(), Profile::Quick, t, &[]).unwrap();
    let before = p.latest().unwrap().clone();
    let mut a = p.data.assets[&id].clone();
    a.data.insert("firmware".into(), "B02".into());
    p.edit_asset(a).unwrap();
    svc.data.insert("state".into(), "open".into());
    p.edit_record(svc).unwrap();
    p.reg().records.remove(&cfg.id);
    p.reg().records.remove(&cable.id);
    run::analyze(
        &mut p,
        Local {
            incomplete: true,
            ..Default::default()
        },
        Profile::Full,
        t + 5,
        &[],
    )
    .unwrap();
    assert_eq!(p.snapshots[0].as_ref(), &before);
    let gt = changes::graph(&before, p.id);
    let pos = topology::positions(&gt, Layout::Layered, &before.map.pins);
    assert_eq!(pos[&id], [100., 98.]);
    let diff = changes::between(p.id, &before, p.latest().unwrap());
    assert!(
        diff.iter()
            .any(|r| r.get("field") == "state" && r.get("current") == "open")
    );
    assert!(
        diff.iter()
            .any(|r| r.get("field") == "firmware" && r.get("previous") == "B01")
    );
    assert!(diff.iter().any(|r| r.get("field") == "cable"
        && r.get("current") == "Nie wykazano"
        && r.get("reason").contains("Usunięcie niepotwierdzone")));
    assert!(diff.iter().any(|r| r.get("field") == "Konfiguracje"
        && r.get("current") == "Nie wykazano"
        && r.get("reason").contains("Nie potwierdzono usunięcia")));
    assert_eq!(p.data.rows("change").count(), diff.len());
    storage::validate(&p, true).unwrap();
}
#[test]
fn frozen_selection_does_not_expand_on_new_or_recycled_indices() {
    let mut p = LocalProfile::default();
    let a = adapter("A", 1);
    let mut b = adapter("B", 2);
    b.ips.push(format!("{SECRET}/24"));
    let c = adapter("C", 3);
    let visible = [a.clone(), b.clone(), c.clone()];
    assert!(run::freeze(&p, &visible, true).is_err());
    p.selection = Some(vec![]);
    assert!(run::freeze(&p, &visible, true).is_err());
    p.selection = Some(vec!["A".into(), "B".into()]);
    p.profile = Profile::Ot;
    let scope = run::freeze(&p, &visible, true).unwrap();
    assert_eq!(scope.cards.len(), 2);
    assert_eq!(scope.duration, 120);
    let reused = adapter("D", 1);
    assert!(!scope.cards[0].key_matches(&reused.guid, reused.index, reused.luid));
    assert!(run::freeze(&p, &[reused, b], true).is_err());
    p.selection = Some(vec!["A".into()]);
    assert_eq!(run::freeze(&p, &visible, true).unwrap().cards, vec![a]);
}
#[test]
fn cancellation_partial_then_new_window() {
    let mut p = Project::new("Test", "Site", "Tester");
    let ctl = Control::default();
    let profile = LocalProfile::default();
    let mut stages = vec![];
    let result = run::execute(
        &mut p,
        &Scope::passive(vec![adapter("SYNTHETIC-NOT-PRESENT", 987654)], 60),
        &profile,
        &ctl,
        |step| {
            if step.fraction >= 0.04 {
                ctl.cancel()
            }
        },
        |p| {
            stages.push(field(&p.prefs, "audit_stage").to_owned());
            Ok(())
        },
    )
    .unwrap();
    assert!(result.cancelled);
    assert_eq!(result.reports.len(), 1);
    assert!(p.latest().unwrap().incomplete);
    assert!(stages.iter().any(|s| s == "interrupted"));
    let before = p.latest().unwrap().id;
    run::analyze(&mut p, Local::default(), Profile::Quick, now(), &[]).unwrap();
    assert_ne!(p.latest().unwrap().id, before);
}

#[test]
fn excluded_sentinel_absent_from_every_export() {
    use nexora::{
        reports::{Kind, archive},
        sources::tables,
        system,
    };
    let visible = adapter("A", 1);
    let mut excluded = adapter("B", 2);
    excluded.ips = vec![format!("{SECRET}/24")];
    let all = vec![visible.clone(), excluded.clone()];
    let mut local = Local {
        cards: vec![visible],
        start: now(),
        end: now(),
        ..Default::default()
    };
    system::select_sockets(
        &all,
        vec![
            Socket {
                ip: SECRET.into(),
                ..Default::default()
            },
            Socket {
                ip: "0.0.0.0".into(),
                remote: Some(SECRET.into()),
                ..Default::default()
            },
            Socket {
                ip: "10.77.66.23".into(),
                remote: Some(SECRET.into()),
                state: "Established".into(),
                ..Default::default()
            },
        ],
        &mut local,
    );
    assert_eq!(local.sockets.len(), 1);
    assert_eq!(local.review.len(), 1);
    let mut p = Project::new("Site", "Test", "O&M");
    let id = run::analyze(&mut p, local, Profile::Full, now(), &[]).unwrap();
    let clean =
        |bytes: &[u8]| assert!(!bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));
    for k in Kind::ALL {
        let doc = archive::create(&mut p, id, k, &Default::default()).unwrap();
        clean(&doc.json().unwrap());
        clean(&doc.pdf);
        clean(&serde_json::to_vec(&doc.edition).unwrap());
        clean(doc.document().html().as_bytes());
        clean(&doc.csv(tables::UNIVERSAL).unwrap());
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(doc.xlsx().unwrap())).unwrap();
        for x in 0..zip.len() {
            let mut f = zip.by_index(x).unwrap();
            let mut b = vec![];
            std::io::Read::read_to_end(&mut f, &mut b).unwrap();
            clean(&b)
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("scope.nexora");
    storage::save(
        &file,
        &p,
        &storage::Key::default(),
        None,
        storage::Purpose::Project,
    )
    .unwrap();
    let q = storage::load(&file, "").unwrap().project;
    clean(&serde_json::to_vec(&q).unwrap());
    clean(&std::fs::read(file).unwrap());
    assert_eq!(q.reports.len(), 18);
    let mut ambiguous = Local {
        cards: vec![all[0].clone()],
        ..Default::default()
    };
    excluded.ips = all[0].ips.clone();
    system::select_sockets(
        &[all[0].clone(), excluded],
        vec![Socket {
            ip: "10.77.66.23".into(),
            ..Default::default()
        }],
        &mut ambiguous,
    );
    assert_eq!(ambiguous.unassigned, 1);
    assert!(ambiguous.sockets.is_empty());
}

#[test]
fn historical_paths_retain_ids_in_copies() {
    let p = nexora::demo::pv().unwrap();
    let before = &p.snapshots[1];
    let after = &p.snapshots[2];
    let compared = nexora::audit::changes::between(Id::new_v4(), before, after);
    let initial = p
        .data
        .rows("change")
        .map(|r| (r.id, &r.data))
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(compared.len(), initial.len());
    assert!(compared.iter().any(|r| r.get("field") == "LLDP"));
    for r in &compared {
        assert_eq!(initial.get(&r.id), Some(&&r.data));
    }
}

#[test]
fn report_resumption_after_restart_is_bound_to_the_recorded_plan_and_snapshot() {
    use nexora::{
        reports::archive,
        storage::{Key, Purpose},
    };
    let mut p = nexora::demo::pv().unwrap();
    let input = LocalProfile {
        profile: Profile::Custom,
        custom_reports: vec!["SUM".into(), "INV".into(), "REQ".into()],
        ..Default::default()
    };
    let c = Control::default();
    let cancelled = run::training(
        &mut p,
        &input,
        &c,
        |progress| {
            if progress.stage == "Skład dokumentacji" && progress.count == 1 {
                c.cancel()
            }
        },
        |_| Ok(()),
    )
    .unwrap();
    assert!(cancelled.cancelled);
    assert!(!cancelled.completed);
    assert_eq!(cancelled.reports.len(), 1);
    assert_eq!(field(&p.prefs, "audit_stage"), "reports");
    let issued = cancelled.reports[0];
    archive::approve(&mut p, issued).unwrap();
    let copy = archive::OpenReport::read(&p, issued).unwrap();
    let original = p.latest().unwrap().clone();
    assert!(original.approved);
    assert_eq!(field(&original.versions, "report_plan"), "SUM INV REQ");
    assert_eq!(field(&p.prefs, "audit_snapshot"), original.id.to_string());
    let mut additional = Asset::new("QA", "DODANO-PO-ODCIECIU", "passive");
    additional
        .data
        .insert("asset_id".into(), "LATE-MARKER".into());
    p.edit_asset(additional).unwrap();
    let last = p.snapshot(Profile::Ot, Local::default(), now());
    assert_ne!(last, original.id);
    assert_eq!(p.data.assets.len(), original.register.assets.len() + 1);
    if let Some(output) = std::env::var_os("OT_VALIDATION") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir(&output).unwrap();
        storage::save(
            &output.join("Earlier-DEMO.nexora"),
            &p,
            &Key::default(),
            None,
            Purpose::Project,
        )
        .unwrap();
        let mut heavy = nexora::demo::pv().unwrap();
        heavy.name = "Wznowienie dokumentacji DEMO".into();
        for n in 0..1800 {
            let mut a = Asset::new("QA", &format!("DEMO • przyłącze {n:04}"), "passive");
            a.data.extend(fields([("cabinet",&format!("S{n:04}")),("asset_id",&format!("QA-{n:04}")),("site","Obiekt szkoleniowy"),("owner","Integrator DEMO"),("notes","Próba anulowania rzeczywistego etapu składu dokumentów i kontynuacji bez powtarzania pomiaru.")]));
            heavy.edit_asset(a).unwrap();
        }
        storage::save(
            &output.join("Interrupt-DEMO.nexora"),
            &heavy,
            &Key::default(),
            None,
            Purpose::Project,
        )
        .unwrap();
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("Wznowienie.nexora");
    storage::save(&path, &p, &Key::default(), None, Purpose::Project).unwrap();
    let mut q = storage::load(&path, "").unwrap().project;
    let other_profile = LocalProfile {
        profile: Profile::Ot,
        ..Default::default()
    };
    let count = q.reports.len();
    let cancelled = run::resume_reports(&mut q, &other_profile, &c, |_| {}, |_| Ok(())).unwrap();
    assert!(cancelled.cancelled);
    assert_eq!(q.reports.len(), count);
    assert_eq!(q.snapshots[3].as_ref(), &original);
    let resumed = run::resume_reports(
        &mut q,
        &other_profile,
        &Control::default(),
        |_| {},
        |_| Ok(()),
    )
    .unwrap();
    assert!(resumed.completed && !resumed.cancelled);
    assert!(resumed.resumed_reports);
    assert_eq!(resumed.snapshot, original.id);
    assert!(
        field(&q.prefs, "audit_stage").is_empty() && field(&q.prefs, "audit_snapshot").is_empty()
    );
    assert_eq!(
        q.reports
            .iter()
            .filter(|r| r.snapshot == original.id)
            .map(|r| r.kind.as_str())
            .collect::<Vec<_>>(),
        ["SUM", "INV", "REQ"]
    );
    assert_eq!(q.snapshots[3].as_ref(), &original);
    assert_eq!(q.latest().unwrap().id, last);
    let check = archive::OpenReport::read(&q, issued).unwrap();
    assert_eq!(check.pdf, copy.pdf);
    assert_eq!(check.document(), copy.document());
    storage::validate(&q, true).unwrap();
}

#[test]
fn interrupted_document_stage_before_first_report_keeps_observation() {
    let mut p = nexora::demo::pv().unwrap();
    let input = LocalProfile {
        profile: Profile::Ot,
        ..Default::default()
    };
    let c = Control::default();
    let out = run::training(
        &mut p,
        &input,
        &c,
        |_| {},
        |saved| {
            if field(&saved.prefs, "audit_stage") == "reports" {
                c.cancel()
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(out.cancelled && !out.completed);
    assert_eq!(out.reports.len(), 1);
    let source = p.latest().unwrap().clone();
    assert_eq!(field(&p.prefs, "audit_stage"), "reports");
    assert_eq!(p.reports.last().unwrap().kind, "SUM");
    let key = "audit_snapshot".to_string();
    let wrong = Id::new_v4().to_string();
    let good = p.prefs.insert(key.clone(), wrong).unwrap();
    assert!(run::resume_reports(&mut p, &input, &Control::default(), |_| {}, |_| Ok(())).is_err());
    p.prefs.insert(key, good);
    let out = run::resume_reports(&mut p, &input, &Control::default(), |_| {}, |_| Ok(())).unwrap();
    assert!(out.completed);
    assert_eq!(out.reports.len(), 4);
    assert_eq!(p.latest().unwrap(), &source);
    assert_eq!(
        p.reports.iter().filter(|r| r.snapshot == source.id).count(),
        5
    );
}

#[test]
fn cancel_before_start_and_after_freezing_the_selection() {
    let mut p = Project::new("Site", "Test", "O&M");
    let profile = LocalProfile {
        profile: Profile::Quick,
        ..Default::default()
    };
    let scope = Scope::passive(vec![adapter("selected", 1)], 60);
    let ctl = Control::default();
    ctl.cancel();
    let rev = p.revision;
    let before = run::execute(&mut p, &scope, &profile, &ctl, |_| panic!(), |_| panic!()).unwrap();
    assert!(before.cancelled && before.snapshot.is_nil());
    assert_eq!(p.revision, rev);
    assert!(p.snapshots.is_empty() && p.reports.is_empty());
    let ctl = Control::default();
    let frozen = run::execute(
        &mut p,
        &scope,
        &profile,
        &ctl,
        |_| {},
        |p| {
            if field(&p.prefs, "audit_stage") == "collect" {
                ctl.cancel();
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(frozen.cancelled && frozen.partial && !frozen.completed);
    let snapshot = p.latest().unwrap();
    assert_eq!(snapshot.id, frozen.snapshot);
    assert_eq!(snapshot.local.states["selected"], "przerwano");
    assert!(snapshot.local.rates.is_empty());
    assert!(snapshot.local.routes.is_empty());
    assert_eq!(field(&p.prefs, "audit_stage"), "interrupted");
    assert_eq!(p.reports.len(), 1);
    assert_eq!(p.reports[0].kind, "SUM");
    assert!(!p.prefs.contains_key("audit_snapshot"));
    storage::validate(&p, true).unwrap();
}

#[test]
fn report_counts_unavailable_adapter_even_before_the_initial_table_read() {
    use nexora::reports::{Kind, archive};
    let mut p = Project::new("Site", "Test", "O&M");
    let at = now();
    let local = Local {
        start: at - 125,
        end: at,
        incomplete: true,
        lost: vec!["unavailable".into()],
        issues: vec!["Utracono pomiar wybranej karty „Nazwa prywatna”.".into()],
        ..Default::default()
    };
    let id = run::analyze(&mut p, local, Profile::Full, at, &[]).unwrap();
    for kind in [Kind::Ksc, Kind::Investor, Kind::Summary, Kind::Technical] {
        let doc = archive::create(&mut p, id, kind, &Default::default()).unwrap();
        let data = String::from_utf8(doc.json().unwrap()).unwrap();
        assert!(data.contains("utraconych kart 1 z 1"));
        assert!(data.contains("wynik częściowy"));
        assert!(data.contains("wybrane karty 1"));
        assert_eq!(
            data.contains("Nazwa prywatna"),
            matches!(kind, Kind::Summary | Kind::Technical)
        );
    }
}

#[test]
fn late_cancel_does_not_invalidate_commit_or_export() {
    let mut p = nexora::demo::pv().unwrap();
    let ctl = Control::default();
    ctl.finish_window();
    let at_commit = std::cell::Cell::new(false);
    let out = run::training(
        &mut p,
        &LocalProfile::default(),
        &ctl,
        |step| {
            if step.stage == "Zapis migawki i raportów" {
                assert!(ctl.committing());
                ctl.cancel();
                assert!(!ctl.cancelled());
                at_commit.set(true);
            }
        },
        |_| Ok(()),
    )
    .unwrap();
    assert!(at_commit.get() && out.completed && !out.cancelled && ctl.committing());
    assert_eq!(out.reports.len(), 1);
    assert!(!p.prefs.contains_key("audit_stage"));
}

#[test]
fn excluded_addresses_are_matched_independent_of_zone_spelling_and_mapped_v4() {
    let a = adapter("A", 1);
    let mut b = adapter("B", 2);
    b.ips = vec![
        format!("{SECRET}/24"),
        "fe80::cafe%2/64".into(),
        "2001:db8:321::55/64".into(),
    ];
    let mut local = Local {
        cards: vec![a.clone()],
        ..Default::default()
    };
    let sessions: Vec<Socket> = [
        SECRET,
        "::ffff:10.77.66.55",
        "fe80::cafe",
        "fe80::cafe%33554432",
        "FE80:0000:0000:0000:0000:0000:0000:CAFE%2",
        "2001:db8:0321:0:0:0:0:55",
        "2001:db8:321::56",
    ]
    .iter()
    .enumerate()
    .map(|(i, ip)| Socket {
        ip: "10.77.66.23".into(),
        port: 41000 + i as u16,
        remote: Some((*ip).into()),
        remote_port: Some(443),
        state: "Established".into(),
        proto: "TCP".into(),
        ..Default::default()
    })
    .collect();
    nexora::system::select_sockets(&[a, b], sessions, &mut local);
    assert_eq!(local.sockets.len(), 7);
    assert!(
        local.sockets[..6]
            .iter()
            .all(|s| s.remote.is_none() && s.remote_port.is_none())
    );
    assert_eq!(local.sockets[6].remote.as_deref(), Some("2001:db8:321::56"));
    assert_eq!(local.sockets[6].remote_port, Some(443));
}

#[test]
fn duplicate_address_of_one_card_is_not_a_second_owner() {
    let mut a = adapter("A", 1);
    a.ips.push("10.77.66.23/24".into());
    let mut sample = Local {
        cards: vec![a.clone()],
        ..Default::default()
    };
    nexora::system::select_sockets(
        &[a],
        vec![
            Socket {
                ip: "10.77.66.23".into(),
                port: 443,
                ..Default::default()
            },
            Socket {
                guid: "EXCLUDED".into(),
                ip: "::".into(),
                port: 443,
                remote: Some(SECRET.into()),
                remote_port: Some(443),
                ..Default::default()
            },
        ],
        &mut sample,
    );
    assert_eq!(sample.sockets.len(), 1);
    assert!(sample.review[0].guid.is_empty() && sample.review[0].remote.is_none());
    assert_eq!(sample.unassigned, 0);
}

#[test]
fn separate_import_revision_cannot_retarget_the_latest_audit_or_training_input() {
    use nexora::reports::{Kind, archive};
    let mut p = nexora::demo::pv().unwrap();
    let original = p.latest().unwrap().clone();
    assert!(!original.local.cards.is_empty());
    let id = Id::new_v4();
    p.snapshots.push(std::sync::Arc::new(Snapshot {
        site: p.site.clone(),
        origin: p.id,
        id,
        number: p.next_snapshot_number(),
        at: now(),
        cutoff: now(),
        author: p.author.clone(),
        register: p.data.clone(),
        map: p.map.clone(),
        incomplete: true,
        versions: fields([("source", "import")]),
        ..Default::default()
    }));
    assert_eq!(p.latest().unwrap().id, original.id);
    let doc = archive::create(&mut p, id, Kind::Technical, &Default::default()).unwrap();
    let rendered = String::from_utf8(doc.json().unwrap()).unwrap();
    assert!(rendered.contains("Rewizja importu"));
    assert!(rendered.contains("bez nowego pomiaru"));
    let out = run::training(
        &mut p,
        &LocalProfile::default(),
        &Control::default(),
        |_| {},
        |_| Ok(()),
    )
    .unwrap();
    let latest = p.latest().unwrap();
    assert!(out.completed);
    assert_eq!(latest.number, original.number + 2);
    assert_eq!(latest.id, out.snapshot);
    assert_eq!(latest.cutoff, original.cutoff);
    assert_eq!(latest.local, original.local);
    assert_eq!(p.snapshots[3].id, id);
    storage::validate(&p, true).unwrap();
}
