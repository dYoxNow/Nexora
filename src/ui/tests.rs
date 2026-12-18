use super::*;
use crate::model::HostClass;

fn frame(app: &mut App, ctx: &egui::Context, size: egui::Vec2) -> usize {
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        },
        |ui| app.shell(ui),
    );
    output.textures_delta.clear();
    output.shapes.len()
}

#[test]
fn scan_button_precedes_centered_site_in_both_header_layouts() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.set_mode(&ctx, Mode::Dark);
    app.project.site = "Obiekt testowy".into();
    for size in [vec2(1366., 768.), vec2(1040., 640.)] {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |ui| app.shell(ui),
        );
        output.textures_delta.clear();
        let label = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == value => {
                        Some(t.galley.rect.translate(t.pos.to_vec2()))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("Brak tekstu {value}"))
        };
        let scan = label("Skanuj");
        let site = label("Obiekt testowy");
        assert!(scan.right() < site.left());
        assert!((scan.center().y - site.center().y).abs() <= 1.);
    }
}

#[test]
fn views_render_in_every_theme_and_preserve_project_isolation() -> Result<()> {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.show_sample()?;
    assert!(app.project.db.is_none());
    assert_eq!(app.rows.len(), 29);
    assert_eq!(app.delta.changed.len(), 3);
    let hosts = &app.project.reviews[0].hosts;
    assert_eq!(hosts.iter().filter(|h| h.class == HostClass::Ot).count(), 8);
    assert_eq!(
        hosts.iter().filter(|h| h.class == HostClass::Cctv).count(),
        11
    );
    for mode in [Mode::Dark, Mode::Light, Mode::Contrast] {
        app.set_mode(&ctx, mode);
        for page in [0, 1, 2, 1, 0] {
            app.page = page;
            for size in [vec2(1366., 768.), vec2(1040., 640.), vec2(1920., 1080.)] {
                assert!(frame(&mut app, &ctx, size) > 0);
            }
            if page == 1 {
                app.view = if app.view == View::L3 {
                    View::L2
                } else {
                    View::L3
                };
            }
            if page == 2 {
                app.table_state.focus(app.rows[0].h.id);
            }
        }
    }
    let d = tempfile::tempdir()?;
    let path = d.path().join("real.nexora");
    drop(Store::create(&path, "Test")?);
    app.open(path)?;
    assert!(app.rows.is_empty() && app.table_state.expanded.is_empty() && !app.project.simulated());
    Ok(())
}

#[test]
fn host_history_from_both_fixtures() -> Result<()> {
    let reviews = state::sample(&AtomicBool::new(false))?;
    let d = crate::diff::diff(&reviews[0], &reviews[1]);
    let first = |id| crate::diff::timeline(&reviews, id).remove(0).events;
    let ip = *d
        .changed
        .iter()
        .find(|(_, changes)| changes.iter().any(|d| d.field == "IP"))
        .unwrap()
        .0;
    assert!(first(ip).iter().any(|v| v.starts_with("Zmiana IP:")));
    assert_eq!(first(*d.added.first().unwrap()), ["Pojawił się"]);
    assert_eq!(first(*d.missing.first().unwrap()), ["Nie wykryto"]);
    assert!(
        d.changed
            .keys()
            .any(|id| first(*id).iter().any(|s| s == "Nowy otwarty port tcp/443"))
    );
    Ok(())
}

#[test]
fn large_review_virtualizes_and_searches_all_addresses() {
    let mut a = App::default();
    let mut s = Scan::new(1, crate::model::ScanStatus::Import);
    for n in 0..5000 {
        s.observations.push(crate::model::Observation {
            host_id: Uuid::new_v4(),
            key: crate::model::ObservationKey::Ip,
            source: crate::model::Source::Table,
            value: format!("192.0.{}.{}", n / 250, n % 250 + 1),
            at: 1,
        });
    }
    a.replace(Project {
        reviews: vec![Review::new(s, &[])],
        ..Default::default()
    });
    assert_eq!(a.rows[1].fields[1], "192.0.0.2");
    assert_eq!(a.rows.len(), 5000);
    let ctx = egui::Context::default();
    theme::configure(&ctx, Mode::Dark);
    assert!(frame(&mut a, &ctx, vec2(1366., 768.)) < 3000);
    for row in a.rows.iter().take(3) {
        a.table_state.expanded.insert(row.h.id, 300.);
    }
    for _ in 0..3 {
        frame(&mut a, &ctx, vec2(1366., 768.));
    }
    assert!((1..40).contains(&a.table_state.rendered));
    assert_eq!(a.table_state.expanded.len(), 3);
}

#[test]
fn port_lists_parse_ranges_and_reject_zero() {
    assert_eq!(
        scan::parse_ports("22, 80 443,8000-8002").unwrap(),
        [22, 80, 443, 8000, 8001, 8002]
    );
    assert_eq!(scan::parse_ports("22, 80 ,443").unwrap(), [22, 80, 443]);
    assert!(scan::parse_ports("22;abc").is_err());
    assert!(scan::parse_ports("22;80").is_err());
    assert!(scan::parse_ports("0").is_err());
    assert!(scan::parse_ports("90-80").is_err());
    assert!(scan::parse_ports("1-65535").is_err());
    assert!(scan::parse_ports("").unwrap().is_empty());
}

fn lab_card() -> Adapter {
    Adapter {
        guid: "LAB-GUID".into(),
        luid: 7,
        status: 1,
        addresses_ok: true,
        name: "Ethernet".into(),
        ips: vec!["10.20.0.9/16".into()],
        gateways: vec!["10.20.0.1".into()],
        ..Adapter::default()
    }
}

#[test]
fn large_range_only_warns_and_keeps_hard_limits() {
    let mut app = App {
        cards: vec![lab_card()],
        ..App::default()
    };
    app.range = "10.20.0.0/21".into();
    assert!(app.can_scan().is_ok(), "{:?}", app.can_scan());
    app.range = "10.20.0.0/16".into();
    assert!(app.can_scan().is_ok());
    app.range = "10.0.0.0/15".into();
    assert!(app.can_scan().unwrap_err().contains("65 536"));
    app.preset = scan::Preset::Custom;
    app.profile = Profile::PassiveOnly;
    app.range = "10.20.0.0/24".into();
    assert!(app.can_scan().is_err());
}

#[test]
fn presets_map_to_engine_profiles_and_settings_round_trip() {
    let mut app = App {
        cards: vec![lab_card()],
        ..App::default()
    };
    app.range = "10.20.1.0/24".into();
    app.preset = scan::Preset::Custom;
    app.custom = Profile::ItStandard.limits().bounded();
    app.profile = Profile::Custom(app.custom);
    app.ports = "22, 502".into();
    app.ot.modbus = true;
    app.snmp = false;
    let json = app.settings_json();
    assert!(!json.contains("public"), "community must not be stored");
    let mut other = App::default();
    other.restore_settings(&json);
    assert_eq!(other.range, "10.20.1.0/24");
    assert_eq!(other.preset, scan::Preset::Custom);
    assert_eq!(other.profile, Profile::Custom(app.custom));
    assert_eq!(other.custom.per_second, 100);
    assert_eq!(other.ports, "22, 502");
    assert!(!other.snmp);
    assert!(
        !json.contains("modbus") && !other.ot.modbus,
        "OT probes are never persisted"
    );
    other.restore_settings(r#"{"preset":"ot","tempo":"it"}"#);
    assert_eq!(
        other.profile,
        Profile::OtSafe,
        "OT preset always uses the OT limits"
    );
}

#[test]
fn export_names_get_extension_and_safe_characters() {
    use std::path::PathBuf;
    assert_eq!(state::file_name("Zakład: hala 2/3?"), "Zakład hala 2 3");
    assert_eq!(state::file_name("  ..  "), "nexora-scan");
    assert_eq!(state::file_name("com1"), "nexora-scan");
    assert_eq!(
        state::export_file_name("Review", "Hala: A/1", "2026-12-17 16:27"),
        "Review_Hala A 1_2026-12-17_1627"
    );
    assert_eq!(
        state::export_file_name("Hosts", "Obiekt", "—"),
        "Hosts_Obiekt"
    );
    let (path, changed) = state::with_extension(PathBuf::from("raport"), "pdf");
    assert_eq!(path, PathBuf::from("raport.pdf"));
    assert!(changed);
    let (path, changed) = state::with_extension(PathBuf::from("raport.PDF"), "pdf");
    assert_eq!(path, PathBuf::from("raport.PDF"));
    assert!(!changed);
    let (path, _) = state::with_extension(PathBuf::from("wersja.1.2"), "csv");
    assert_eq!(path, PathBuf::from("wersja.1.2.csv"));
}

#[test]
fn atomic_write_refuses_to_replace_unconfirmed_files() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("a.csv");
    state::write_file(&path, b"1", false)?;
    assert!(state::write_file(&path, b"2", false).is_err());
    state::write_file(&path, b"3", true)?;
    assert_eq!(std::fs::read(&path)?, b"3");
    assert_eq!(std::fs::read_dir(d.path())?.count(), 1);
    Ok(())
}

#[test]
fn terminal_progress_bar_is_fixed_width_and_clamped() {
    use super::scan::progress_bar;
    assert_eq!(progress_bar(0.5, 3, 6, 10), "[#####.....]  50%  3/6");
    assert_eq!(progress_bar(0., 0, 0, 4), "[....]   0%");
    assert_eq!(progress_bar(2., 9, 9, 4), "[####] 100%  9/9");
}

#[test]
fn terminal_wraps_long_commands_and_keeps_a_bounded_log() {
    let mut t = scan::Terminal::default();
    t.command("nexora-scan --iface Ethernet --range 10.20.0.0/24 --profile ot --rate 20/s --hosts 4 --snmp-get");
    assert!(t.contains("\\"));
    assert!(t.contains("--snmp-get"));
    for n in 0..7000 {
        t.push(scan::Tone::Quiet, n.to_string());
    }
    assert!(!t.contains("nexora-scan --iface"));
    assert!(t.contains("6999"));
}

#[test]
fn autosave_writes_site_and_settings_after_first_save() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("obiekt.nexora");
    drop(Store::create(&path, "Stara nazwa")?);
    let mut app = App::default();
    app.open(path.clone())?;
    assert!(app.autosave);
    app.project.site = "Nowa nazwa".into();
    app.range = "10.1.2.0/24".into();
    app.touch(|d| {
        d.site = true;
        d.settings = true;
    });
    app.flush()?;
    assert!(!app.dirty.any());
    let mut again = App::default();
    again.open(path)?;
    assert_eq!(again.project.site, "Nowa nazwa");
    assert_eq!(again.range, "10.1.2.0/24");
    Ok(())
}

#[test]
fn provenance_lists_each_field_once_with_all_sources() {
    use crate::model::{Observation, ObservationKey, Scan, ScanStatus, Source};
    let id = Uuid::new_v4();
    let mut scan = Scan::new(1, ScanStatus::Complete);
    for (key, source, at) in [
        (ObservationKey::Ip, Source::Table, 5),
        (ObservationKey::Mac, Source::Table, 5),
        (ObservationKey::Ip, Source::Arp, 7),
        (ObservationKey::Mac, Source::Arp, 6),
        (ObservationKey::Ip, Source::Arp, 4),
    ] {
        scan.observations.push(Observation {
            host_id: id,
            key,
            value: "x".into(),
            at,
            source,
        });
    }
    let lines = super::hosts::provenance(&scan, id);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].1.len(), 2);
    assert_eq!(lines[0].2, 7);
    assert_eq!(lines[1].2, 6);
}

#[test]
fn app_prefs_preserve_egress_but_never_ot_probes() {
    let mut app = App {
        cards: vec![lab_card()],
        ..App::default()
    };
    app.mode = Mode::Light;
    app.operator = "Serwis OT".into();
    app.wide = false;
    app.range = "10.20.1.0/24".into();
    app.preset = scan::Preset::It;
    app.profile = Profile::ItStandard;
    app.ot.s7 = true;
    app.egress = true;
    let json = app.prefs_json();
    assert!(!json.contains("s7") && json.contains("egress"));
    let mut other = App::default();
    other.restore_prefs(&json);
    assert_eq!(other.mode, Mode::Light);
    assert_eq!(other.operator, "Serwis OT");
    assert!(!other.wide);
    assert_eq!(other.range, "10.20.1.0/24");
    assert_eq!(other.preset, scan::Preset::It);
    assert_eq!(
        other.preferred_card.as_deref(),
        Some(lab_card().guid.as_str())
    );
    assert!(!other.ot.s7 && other.egress);
    assert_eq!(
        other.saved_prefs,
        other.prefs_json(),
        "no write right after load"
    );
    other.restore_prefs("nie json");
    assert_eq!(other.operator, "Serwis OT", "a broken file changes nothing");
}

#[test]
fn old_nexora_folder_moves_to_nexora_scan() {
    let d = tempfile::tempdir().unwrap();
    let (old, new) = (d.path().join("Nexora"), d.path().join("nexora-scan"));
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join("logo-raportu.png"), b"x").unwrap();
    assert_eq!(state::migrate(&old, &new), new);
    assert!(new.join("logo-raportu.png").is_file() && !old.exists());
    std::fs::create_dir(&old).unwrap();
    assert_eq!(state::migrate(&old, &new), new, "existing new folder wins");
    assert!(old.exists(), "the old folder is left alone then");
}

#[test]
fn reversed_pair_uses_chronology_and_survives_reopen() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("para.nexora");
    let reviews = state::sample(&AtomicBool::new(false))?;
    let mut db = Store::create(&path, "Test")?;
    let mut middle = Scan::new(
        reviews[0].scan.started + 3600000,
        crate::model::ScanStatus::Complete,
    );
    middle.profile = "Drugi".into();
    db.save_scan(&reviews[0].scan, &reviews[0].hosts)?;
    db.save_scan(&middle, &[])?;
    db.save_scan(&reviews[1].scan, &reviews[1].hosts)?;
    drop(db);
    let mut app = App::default();
    app.open(path.clone())?;
    app.select_pair(2, 0);
    assert!(app.reversed);
    assert_eq!((app.previous, app.current), (Some(0), 2));
    assert_eq!(app.delta, crate::diff::diff(&reviews[0], &reviews[1]));
    let r = &app.project.reviews;
    let report = Report::changes("Test", "", app.previous.map(|i| &r[i]), &r[app.current])?;
    let json = String::from_utf8(report.json()?)?;
    for review in &reviews {
        assert!(json.contains(&crate::domain::iso(review.scan.started)));
    }
    drop(app);
    let mut restored = App::default();
    restored.open(path)?;
    assert!(restored.reversed);
    assert_eq!((restored.previous, restored.current), (Some(0), 2));
    restored.select_pair(0, 2);
    assert!(!restored.reversed);
    Ok(())
}

#[test]
fn terminal_and_map_are_kept_in_the_project_file() -> Result<()> {
    let ctx = egui::Context::default();
    let d = tempfile::tempdir()?;
    let path = d.path().join("log.nexora");
    drop(Store::create(&path, "Test")?);
    let mut app = App::default();
    app.open(path.clone())?;
    app.term
        .push(scan::Tone::Good, "tcp    192.0.2.7:502  otwarty  Modbus");
    frame(&mut app, &ctx, vec2(1366., 768.));
    assert!(app.dirty.terminal);
    app.flush()?;
    // Inny projekt nie dziedziczy dziennika, a ponowne otwarcie go przywraca.
    let other = d.path().join("other.nexora");
    drop(Store::create(&other, "Inny")?);
    app.open(other)?;
    assert!(!app.term.contains("192.0.2.7:502"));
    app.open(path)?;
    assert!(app.term.contains("192.0.2.7:502  otwarty  Modbus"));
    assert!(!app.dirty.any());
    Ok(())
}
