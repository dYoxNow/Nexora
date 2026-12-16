use super::*;
fn scene(ui: &mut Ui) {
    let c = colors(ui);
    let dark = ui.visuals().dark_mode;
    let (r, _) = ui.allocate_exact_size(
        vec2(
            ui.available_width(),
            (ui.available_width() * 0.49).clamp(128., 196.),
        ),
        Sense::hover(),
    );
    let p = ui.painter_at(r);
    let at = |x: f32, y: f32| {
        pos2(
            r.left() + x * r.width() / 320.,
            r.top() + y * r.height() / 164.,
        )
    };
    let poly = |v: &[(f32, f32)], ink| {
        p.add(egui::Shape::convex_polygon(
            v.iter().map(|(x, y)| at(*x, *y)).collect(),
            ink,
            Stroke::NONE,
        ));
    };
    p.rect_filled(
        r,
        12,
        if dark {
            C::from_rgb(25, 49, 85)
        } else {
            C::from_rgb(230, 241, 255)
        },
    );
    let f = if dark {
        C::from_rgb(34, 66, 100)
    } else {
        C::from_rgb(204, 227, 255)
    };
    let a = if dark {
        C::from_rgb(44, 78, 111)
    } else {
        C::from_rgb(184, 216, 251)
    };
    p.circle_filled(at(247., 47.), r.height() * 0.15, C::from_rgb(255, 195, 94));
    for (x, y, w) in [
        (40., 47., 34.),
        (65., 35., 21.),
        (268., 63., 24.),
        (193., 29., 18.),
    ] {
        p.line_segment(
            [at(x, y), at(x + w, y)],
            Stroke::new(4.0_f32, C::from_white_alpha(172)),
        );
    }
    poly(&[(0., 94.), (55., 58.), (134., 115.), (0., 138.)], f);
    poly(&[(63., 119.), (176., 47.), (263., 116.), (230., 144.)], f);
    poly(
        &[
            (141., 114.),
            (278., 71.),
            (320., 89.),
            (320., 134.),
            (180., 128.),
        ],
        a,
    );
    poly(&[(0., 103.), (77., 84.), (194., 130.), (0., 135.)], a);
    p.rect_filled(
        Rect::from_min_max(at(0., 108.), at(320., 164.)),
        egui::CornerRadius {
            nw: 0,
            ne: 0,
            sw: 12,
            se: 12,
        },
        if dark {
            C::from_rgb(24, 72, 82)
        } else {
            C::from_rgb(171, 224, 220)
        },
    );
    for (x, y, s) in [
        (173., 83., 0.77),
        (246., 92., 0.64),
        (46., 80., 1.18),
        (136., 99., 1.12),
    ] {
        let at2 = |u: f32, v: f32| at(x + (u * 69. - v * 15.) * s, y + (u * 6. + v * 29.) * s);
        for u in [0.19, 0.82] {
            let end = at2(u, 1.);
            p.line_segment(
                [end, end + vec2(0., s * 10.)],
                Stroke::new(2.40_f32, C::from_rgb(60, 102, 151)),
            );
        }
        let col = if s > 0.95 {
            C::from_rgb(25, 69, 166)
        } else {
            C::from_rgb(51, 106, 202)
        };
        p.add(egui::Shape::convex_polygon(
            vec![at2(0., 0.), at2(1., 0.), at2(1., 1.), at2(0., 1.)],
            col,
            Stroke::new(1.250_f32, C::from_rgb(245, 252, 255)),
        ));
        for i in 1..5 {
            let n = i as f32 / 5.;
            p.line_segment(
                [at2(n, 0.), at2(n, 1.)],
                Stroke::new(1.0_f32, C::from_rgb(139, 192, 253)),
            );
        }
        for i in 1..3 {
            let n = i as f32 / 3.;
            p.line_segment(
                [at2(0., n), at2(1., n)],
                Stroke::new(0.90_f32, C::from_rgb(139, 192, 253)),
            );
        }
    }
    let pts = [at(79., 66.), at(143., 32.), at(201., 65.)];
    for pair in pts.windows(2) {
        p.line_segment([pair[0], pair[1]], Stroke::new(1.60_f32, c.blue));
    }
    for v in pts {
        p.circle_filled(v, 5.6, C::WHITE);
        p.circle_filled(v, 3.8, c.blue);
    }
}
impl App {
    pub(super) fn projects(&mut self, ui: &mut Ui) {
        self.recent_read();
        let t = self.tr();
        let c = colors(ui);
        let max = 1150.;
        let pad = if ui.available_width() > 780. {
            32.
        } else {
            16.
        };
        ScrollArea::vertical()
            .id_salt("projects-main")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let w = (ui.available_width() - 2. * pad).min(max).max(180.);
                let gutter = ((ui.available_width() - w) * 0.5).max(0.);
                gap(
                    ui,
                    if ui.available_height() > 630. {
                        48.
                    } else {
                        18.
                    },
                );
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.;
                    gap(ui, gutter);
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.spacing_mut().item_spacing = vec2(10., 10.);
                        let wide = w >= 915.;
                        let heading = |app: &mut App, ui: &mut Ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 5.;
                                label(ui, t("Projekty", "Projects"), 31., true, c.ink);
                                hint(ui, t(
                                    "Wybierz dokumentację obiektu lub utwórz nowy projekt.",
                                    "Open site documentation or create a new project.",
                                ));
                            });
                            if app.session.is_some()
                                && small(ui, I::Back, t("Wróć do projektu", "Return to project")).clicked()
                            {
                                app.go(Page::Home)
                            }
                        };
                        if wide && self.session.is_none() {
                            ui.horizontal(|ui| {
                                heading(self, ui);
                                end_row(ui, |ui| self.project_buttons(ui, true));
                            });
                        } else {
                            ui.horizontal_wrapped(|ui| heading(self, ui));
                            ui.horizontal_wrapped(|ui| self.project_buttons(ui, false));
                        }
                        if self.session.is_some() {
                            ui.horizontal_wrapped(|ui| {
                                if small(ui, I::Import, t("Importuj", "Import")).clicked() {
                                    self.import_dialog(vec![])
                                }
                                if small(ui, I::Export, t("Eksportuj", "Export")).clicked() {
                                    self.project_export()
                                }
                                if !self.pref().drafts.is_empty()
                                    && small(ui, I::History, t("Szkice", "Drafts")).clicked()
                                {
                                    self.show_drafts()
                                }
                            });
                        }
                        gap(ui, 14.);
                        if self.recents.items.iter().any(|f| f.recovery) {
                            message(ui, Tone::Note, t(
                                "Dostępna kopia awaryjna. Otwórz ją jako osobną wersję, porównaj zmiany i wybierz folder.",
                                "A recovery copy is available. Open it separately, compare your changes and choose a folder.",
                            ));
                        }
                        if w > 720. {
                            let right = (w * 0.326).clamp(278., 367.);
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = 20.;
                                ui.allocate_ui_with_layout(
                                    vec2(w - right - 20., 320.),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_width(w - right - 20.);
                                        self.recent_panel(ui);
                                    },
                                );
                                ui.vertical(|ui| {
                                    ui.set_width(right);
                                    self.training(ui)
                                });
                            });
                        } else {
                            self.recent_panel(ui);
                            self.training(ui)
                        }
                        gap(ui, 9.);
                        ui.horizontal_wrapped(|ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(17., 18.), Sense::hover());
                            icon(ui.painter(), I::Shield, r.center(), 16., c.dim);
                            hint(ui, t(
                                "Dane pozostają na komputerze. Połączenia online są domyślnie wyłączone.",
                                "Your data stays on this computer. Online connections are off by default.",
                            ));
                            if link(ui, t("Ustawienia i pomoc", "Settings and help")).clicked() {
                                self.go(Page::Settings)
                            }
                        });
                        gap(ui, 24.);
                    });
                });
            });
    }
    fn project_buttons(&mut self, ui: &mut Ui, rtl: bool) {
        let t = self.tr();
        let order = if rtl { [0, 1, 2] } else { [2, 1, 0] };
        for b in order {
            match b {
                0 => {
                    if main_button(ui, I::Add, t("Nowy projekt", "New project")).clicked() {
                        self.create_dialog(false)
                    }
                }
                1 => {
                    if btn(ui, I::Folder, t("Otwórz projekt", "Open project")).clicked() {
                        self.browse_open()
                    }
                }
                _ => {
                    if btn(
                        ui,
                        I::Import,
                        t("Importuj dokumentację", "Import documentation"),
                    )
                    .clicked()
                    {
                        self.create_dialog(true)
                    }
                }
            }
        }
    }
    fn training(&mut self, ui: &mut Ui) {
        let t = self.tr();
        surface(ui, 18, |ui| {
            ui.spacing_mut().item_spacing = vec2(8., 10.);
            scene(ui);
            gap(ui, 4.);
            ui.horizontal_wrapped(|ui| {
                badge(ui, Tone::Blue, "DEMO");
                heading(ui, t("Farma PV 5 MW", "5 MW solar farm"));
            });
            wrap(
                ui,
                t(
                    "Prześledź połączenia 82 urządzeń, porównaj trzy migawki i otwórz raport odbioru.",
                    "Trace 82 assets, compare three snapshots and open the acceptance report.",
                ),
            );
            hint(
                ui,
                t(
                    "Oddzielna kopia z danymi szkoleniowymi.",
                    "A separate copy with training data.",
                ),
            );
            gap(ui, 2.);
            let start = ui
                .add_enabled_ui(self.running.is_none(), |ui| {
                    btn(ui, I::Play, t("Otwórz przykład", "Open sample"))
                })
                .inner;
            if start.clicked() {
                self.start_demo()
            }
        });
    }
    fn recent_panel(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let c = colors(ui);
        surface(ui, 18, |ui| {
            ui.spacing_mut().item_spacing = vec2(8., 10.);
            let name = t("Ostatnio otwierane", "Recent projects");
            let caption = t("Szukaj projektu", "Find project");
            let input = |app: &mut App, ui: &mut Ui| {
                let r = search(
                    ui,
                    &mut app.recents.search,
                    caption,
                    ui.available_width().min(224.),
                );
                if ui.ctx().data_mut(|m| {
                    m.remove_temp::<bool>(UiId::unique("projects-focus"))
                        .unwrap_or_default()
                }) {
                    r.request_focus()
                }
                if r.changed() {
                    app.recents.skip = 0;
                    ui.ctx().request_repaint();
                }
            };
            if ui.available_width() > 427. {
                ui.horizontal(|ui| {
                    heading(ui, name);
                    badge(ui, Tone::Neutral, &self.recents.total.to_string());
                    end_row(ui, |ui| {
                        ui.allocate_ui_with_layout(
                            vec2(220., 36.),
                            Layout::top_down(Align::Min),
                            |ui| input(self, ui),
                        );
                    });
                });
            } else {
                heading(ui, name);
                input(self, ui)
            }
            rule(ui);
            if self.recents.items.is_empty() {
                let empty = self.recents.search.trim().is_empty();
                ui.vertical_centered(|ui| {
                    gap(
                        ui,
                        if ui.available_width() > 400. {
                            38.
                        } else {
                            14.
                        },
                    );
                    let (r, _) = ui.allocate_exact_size(vec2(58., 58.), Sense::hover());
                    ui.painter().circle_filled(r.center(), 29., c.tint);
                    icon(
                        ui.painter(),
                        if empty { I::Folder } else { I::Search },
                        r.center(),
                        28.,
                        c.accent,
                    );
                    label(
                        ui,
                        if empty {
                            t("Zacznij od pierwszego obiektu", "Start with your first site")
                        } else {
                            t("Brak wyników", "No matches")
                        },
                        17.5,
                        true,
                        c.ink,
                    );
                    ui.set_max_width(ui.available_width().min(355.));
                    hint(
                        ui,
                        if empty {
                            t(
                                "Tu pojawią się ostatnie projekty i kopie odzyskiwania. Możesz również otworzyć plik .nexora.",
                                "Recent projects and recovery copies appear here. You can also open a .nexora file.",
                            )
                        } else {
                            t(
                                "Zmień zapytanie lub otwórz plik z dysku.",
                                "Change your search or open a file from disk.",
                            )
                        },
                    );
                    if empty {
                        if link(ui, t("Utwórz pierwszy projekt", "Create your first project")).clicked() {
                            self.create_dialog(false)
                        }
                    } else if link(ui, t("Wyczyść wyszukiwanie", "Clear search")).clicked() {
                        self.recents.search.clear();
                        self.recent_refresh()
                    }
                    gap(
                        ui,
                        if ui.available_width() > 400. {
                            50.
                        } else {
                            22.
                        },
                    );
                });
            } else {
                let mut opening = None;
                ScrollArea::vertical()
                    .id_salt("recent-files")
                    .min_scrolled_height(190.)
                    .max_height(380.)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.;
                        for item in &self.recents.items {
                            let display = if item.secure {
                                format!("{} · {}", t("Chroniony", "Protected"), short(item.id))
                            } else {
                                item.name.clone()
                            };
                            let res = row(ui, 63., &display, false);
                            let d = res.rect;
                            let recent = item.recovery;
                            let p = ui.painter();
                            let (ink, bg) = if recent {
                                (c.note, c.cream)
                            } else {
                                (c.accent, c.tint)
                            };
                            p.rect_filled(
                                Rect::from_center_size(
                                    d.left_center() + vec2(23., 0.),
                                    vec2(36., 36.),
                                ),
                                10,
                                bg,
                            );
                            icon(
                                p,
                                if recent {
                                    I::History
                                } else if item.secure {
                                    I::Lock
                                } else {
                                    I::Folder
                                },
                                d.left_center() + vec2(23., 0.),
                                19.,
                                ink,
                            );
                            let right = if d.width() > 390. { 115. } else { 32. };
                            text(
                                p,
                                d.min + vec2(54., 21.),
                                &display,
                                bold(15.),
                                c.ink,
                                d.width() - right - 54.,
                            );
                            let kind = if recent {
                                t("Odzyskaj kopię", "Recover copy")
                            } else if item.secure {
                                t("Zaszyfrowany", "Encrypted")
                            } else {
                                &item.site
                            };
                            text(
                                p,
                                d.min + vec2(54., 42.),
                                kind,
                                font(13.5),
                                if recent { c.note } else { c.dim },
                                d.width() - right - 54.,
                            );
                            if right > 90. {
                                text(
                                    p,
                                    d.min + vec2(d.width() - right, 21.),
                                    &day(item.modified),
                                    font(13.),
                                    c.dim,
                                    right - 29.,
                                );
                                text(
                                    p,
                                    d.min + vec2(d.width() - right, 42.),
                                    &format!("{} UTC", clock(item.modified)),
                                    font(11.5),
                                    c.dim,
                                    right - 22.,
                                )
                            }
                            icon(p, I::Right, d.right_center() - vec2(14., 0.), 16., c.dim);
                            if res.on_hover_text(item.path.display().to_string()).clicked() {
                                opening = Some((item.path.clone(), item.recovery))
                            }
                        }
                    });
                if let Some((path, restore)) = opening {
                    self.open_project(path, restore)
                }
                if self.recents.total > 50 {
                    rule(ui);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled_ui(self.recents.skip > 0, |ui| {
                                small(ui, I::Left, t("Poprzednie", "Previous"))
                            })
                            .inner
                            .clicked()
                        {
                            self.recents.skip = self.recents.skip.saturating_sub(50)
                        }
                        hint(
                            ui,
                            format!(
                                "{} – {} / {}",
                                self.recents.skip + 1,
                                self.recents.skip + self.recents.items.len(),
                                self.recents.total
                            ),
                        );
                        if ui
                            .add_enabled_ui(self.recents.skip + 50 < self.recents.total, |ui| {
                                small(ui, I::Right, t("Następne", "Next"))
                            })
                            .inner
                            .clicked()
                        {
                            self.recents.skip += 50
                        }
                    });
                }
            }
        });
    }
    pub(super) fn browse_open(&mut self) {
        if let Some(f) = self.choose_input(
            (self.tr())("Otwórz projekt", "Open project"),
            &["nexora", "nexora-part"],
            None,
        ) {
            self.open_project(f, false)
        } else if self.testing() && !self.native_picker() {
            self.alert(
                Tone::Note,
                "Brak pliku projektu w lokalnym katalogu wejściowym testu.",
            );
        }
    }
    pub(super) fn open_project(&mut self, path: PathBuf, restore: bool) {
        if let Some(q) = &self.probe
            && (!path.starts_with(&q.output) || !self.allowed_path(&path))
        {
            self.alert(Tone::Bad, "Poza obszarem testu.");
            return;
        }
        self.transition(move |app| {
            let t = app.tr();
            let f = path.clone();
            app.work(
                Job::Load,
                t("Sprawdzanie projektu", "Checking project"),
                false,
                move |_| storage::inspect(&f),
                move |a, head| {
                    if !head.encrypted {
                        a.read_project(path, Secret::default(), restore);
                        return;
                    }
                    let pass = a.passwords.field();
                    let mut first = true;
                    a.popup(Layer::new(
                        t("Projekt chroniony", "Protected project"),
                        440.,
                        move |app, ui| {
                            hint(ui, path.display().to_string());
                            let r = pass.input(ui, t("Hasło", "Password"), "", t);
                            if first {
                                r.request_focus();
                                first = false
                            }
                            let ready = !pass.is_empty() && app.running.is_none();
                            let click = ui
                                .add_enabled_ui(ready, |ui| {
                                    main_button(ui, I::Lock, t("Otwórz", "Open"))
                                })
                                .inner
                                .clicked()
                                || r.lost_focus() && ui.input(|i| i.key_pressed(K::Enter));
                            if click && ready {
                                app.read_project(path.clone(), pass.take(), restore)
                            }
                            false
                        },
                    ));
                },
            );
        })
    }
    fn read_project(&mut self, path: PathBuf, pass: Secret, restore: bool) {
        let base = self.machine.clone();
        let plan = self.prefs.plan.clone();
        let en = self.en();
        self.work(
            Job::Load,
            (self.tr())("Otwieranie projektu", "Opening project"),
            true,
            move |token| {
                let s = Session::open(&base, plan, &path, pass.expose(), restore)?;
                drop(pass);
                token.check()?;
                token.set("Powiązania i dowody", 0.7, s.data.data.assets.len());
                let index = Index::prepare(&s.data, en);
                token.check()?;
                Ok((s, index))
            },
            |app, (s, index)| app.install(s, index),
        );
    }
    fn start_demo(&mut self) {
        let t = self.tr();
        let en = self.en();
        self.transition(move |app| {
            let base = app.machine.clone();
            let mut plan = app.prefs.plan.clone();
            plan.csv = false;
            plan.pdf = false;
            plan.package = false;
            app.work(
                Job::Load,
                t("Otwieranie przykładu", "Opening sample"),
                true,
                move |token| {
                    token.set("Dokumentacja DEMO", 0.15, 0);
                    let mut p = crate::demo::pv()?;
                    token.check()?;
                    token.set("Indeksowanie DEMO", 0.72, p.data.assets.len());
                    p.id = Id::new_v4();
                    let index = Index::prepare(&p, en);
                    token.check()?;
                    let profile = LocalProfile {
                        last_domain: DEMO_DOMAIN.into(),
                        profile: Profile::Full,
                        ..Default::default()
                    };
                    let s = Session::create(&base, plan, p, Key::default(), profile)?;
                    Ok((s, index))
                },
                |app, (s, index)| app.install(s, index),
            );
        });
    }
    pub(super) fn create_dialog(&mut self, import: bool) {
        let t = self.tr();
        self.transition(move |app| {
            let (mut name, mut site, mut author) = (String::new(), String::new(), String::new());
            let pass = app.passwords.field();
            let confirmed = app.passwords.field();
            let mut secure = false;
            let mut started = false;
            let mut tried = false;
            let mut plan = app.prefs.plan.clone();
            app.alert = None;
            app.popup(Layer::new(
                if import {
                    t("Importuj dokumentację", "Import documentation")
                } else {
                    t("Nowy projekt", "New project")
                },
                490.,
                move |a, ui| {
                    if import {
                        hint(ui, t(
                            "Utwórz obiekt dla importowanych źródeł. Cały projekt możesz również otworzyć bezpośrednio.",
                            "Create a site for your imported sources. A full project can also be opened directly.",
                        ));
                        ui.horizontal_wrapped(|ui| {
                            if small(ui, I::Folder, t("Otwórz .nexora", "Open .nexora")).clicked() {
                                a.browse_open()
                            }
                            if a.session.is_some()
                                && small(ui, I::Import, t("Do bieżącego projektu", "Use current project")).clicked()
                            {
                                a.go(Page::Home);
                                a.import_dialog(vec![])
                            }
                        });
                        rule(ui);
                    }
                    let mut ok = true;
                    for (key, n, v, tip) in [
                        ("name", t("Nazwa projektu", "Project name"), &mut name, t("np. Odbiór instalacji", "e.g. Handover")),
                        ("site", t("Obiekt", "Site"), &mut site, t("Nazwa lub oznaczenie obiektu", "Site name or code")),
                        (
                            "author",
                            t("Autor dokumentacji", "Document author"),
                            &mut author,
                            t("Osoba lub zespół", "Person or team"),
                        ),
                    ] {
                        let r = input(ui, n, v, tip);
                        if !started {
                            r.request_focus();
                            started = true
                        }
                        if v.trim().is_empty()
                            || v.chars().count() > 175
                            || catalog::validate_field(key, v, a.en()).is_err()
                        {
                            ok = false;
                            if tried {
                                error(ui, t(
                                    "Podaj do 175 znaków, bez danych logowania.",
                                    "Enter up to 175 characters without credentials.",
                                ));
                            }
                        }
                    }
                    gap(ui, 3.);
                    if check(ui, &mut secure, t(
                        "Szyfruj projekt i kopie odzyskiwania",
                        "Encrypt project and recovery copies",
                    )).changed() {
                        pass.clear();
                        confirmed.clear();
                    }
                    if secure {
                        pass.input(ui, t("Hasło", "Password"), t("Od 15 znaków", "At least 15 characters"), t);
                        confirmed.input(ui, t("Powtórz hasło", "Repeat password"), "", t);
                        if !pass.confirms(&confirmed) {
                            ok = false;
                            if tried {
                                error(ui, pass.feedback(t));
                            }
                        }
                        hint(ui, t(
                            "Bez hasła odzyskanie danych będzie niemożliwe.",
                            "You cannot recover encrypted data without the password.",
                        ));
                    }
                    let dir = plan.folder.as_ref().or(a.current_folder.as_ref());
                    let summary = dir
                        .map(|d| d.join("Dokumentacja_OT").display().to_string())
                        .unwrap_or_default();
                    overline(ui, t("Folder dokumentacji", "Documentation folder"));
                    hint(ui, summary);
                    ui.horizontal_wrapped(|ui| {
                        if link(ui, t("Wybierz folder", "Choose folder")).clicked()
                            && let Some(dir) = a.storage_target()
                        {
                            plan.folder = Some(dir)
                        }
                        if !secure {
                            badge(ui, Tone::Neutral, t("Bez szyfrowania", "Unencrypted"));
                        }
                    });
                    rule(ui);
                    let mut close = false;
                    ui.horizontal_wrapped(|ui| {
                        let btn = if import {
                            t("Utwórz i importuj", "Create and import")
                        } else {
                            t("Utwórz projekt", "Create project")
                        };
                        let enter = ui.input(|i| i.key_pressed(K::Enter));
                        if (main_button(ui, I::Check, btn).clicked() || enter)
                            && a.running.is_none()
                        {
                            tried = true;
                            if ok {
                                let p = Project::new(&name, &site, &author);
                                let pwd = pass.take();
                                confirmed.clear();
                                let base = a.machine.clone();
                                let en = a.en();
                                let save = plan.clone();
                                let override_plan = (a.prefs.plan != plan).then(|| save.clone());
                                a.work(
                                    Job::Load,
                                    t("Tworzenie projektu", "Creating project"),
                                    false,
                                    move |_| {
                                        let key = if secure {
                                            Key::create(pwd.expose())?
                                        } else {
                                            Key::default()
                                        };
                                        drop(pwd);
                                        let index = Index::prepare(&p, en);
                                        let s = Session::create(
                                            &base,
                                            save,
                                            p,
                                            key,
                                            LocalProfile {
                                                plan: override_plan,
                                                ..Default::default()
                                            },
                                        )?;
                                        Ok((s, index))
                                    },
                                    move |app, (s, index)| {
                                        app.install(s, index);
                                        if import {
                                            app.import_dialog(vec![])
                                        }
                                    },
                                );
                            }
                        }
                        if flat(ui, t("Anuluj", "Cancel")).clicked() && a.running.is_none() {
                            close = true
                        }
                    });
                    close
                },
            ));
        })
    }
}
