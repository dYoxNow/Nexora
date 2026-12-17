use super::*;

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
        for page in [0, 1, 2, 3, 2, 1] {
            app.page = page;
            for size in [vec2(1366., 768.), vec2(1040., 640.), vec2(1920., 1080.)] {
                assert!(frame(&mut app, &ctx, size) > 0);
            }
            if page == 2 {
                app.view = View::L2;
            }
            if page == 3 {
                app.draft = Some(app.rows[0].h.clone());
            }
        }
    }
    let d = tempfile::tempdir()?;
    let path = d.path().join("real.nexora");
    drop(Store::create(&path, "Test")?);
    app.open(path)?;
    assert!(app.rows.is_empty() && app.draft.is_none() && !app.project.simulated());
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
}

#[test]
fn port_lists_parse_ranges_and_reject_zero() {
    assert_eq!(
        scan::parse_ports("22, 80 443;8000-8002").unwrap(),
        [22, 80, 443, 8000, 8001, 8002]
    );
    assert!(scan::parse_ports("0").is_err());
    assert!(scan::parse_ports("90-80").is_err());
    assert!(scan::parse_ports("1-65535").is_err());
    assert!(scan::parse_ports("").unwrap().is_empty());
}
