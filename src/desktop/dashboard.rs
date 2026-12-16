use super::run::profile_title;
use super::*;
use audit::metrics::Metric;
impl App {
    pub(super) fn nav_items(&mut self, ui: &mut Ui, compact: bool) {
        let t = self.tr();
        let h = ui.available_height();
        ui.spacing_mut().item_spacing.y = 4.;
        if !compact {
            ui.horizontal(|ui| {
                gap(ui, 9.);
                overline(ui, t("OBSZAR PRACY", "WORKSPACE"));
                end_row(ui, |ui| {
                    if tiny(ui, I::Panel, t("Zwiń pasek", "Collapse sidebar")).clicked() {
                        self.nav_small = true
                    }
                });
            });
            gap(ui, 4.);
        } else if tool(ui, I::Panel, t("Rozwiń pasek", "Expand sidebar")).clicked() {
            self.nav_small = false;
            if ui.ctx().content_rect().width() < 1050. {
                self.drawer(Layer::new(t("Nawigacja", "Navigation"), 295., |app, ui| {
                    app.nav_items(ui, false);
                    false
                }))
            }
        }
        self.nav_link(ui, compact, I::Home, t("Pulpit", "Dashboard"), Page::Home);
        self.nav_link(ui, compact, I::Map, t("Mapa", "Map"), Page::Map);
        self.nav_link(
            ui,
            compact,
            I::Assets,
            t("Inwentaryzacja", "Inventory"),
            Page::Assets,
        );
        self.nav_link(ui, compact, I::Audit, t("Audyty", "Audits"), Page::Audits);
        self.nav_link(
            ui,
            compact,
            I::Report,
            t("Raporty", "Reports"),
            Page::Reports,
        );
        let room = h.min(ui.available_height()) - 159.;
        if room > 14. && h.is_finite() && room < 3500. {
            gap(ui, room)
        }
        rule(ui);
        gap(ui, 4.);
        self.nav_link(
            ui,
            compact,
            I::Source,
            t("Źródła", "Sources"),
            Page::Sources,
        );
        self.nav_link(
            ui,
            compact,
            I::Plug,
            t("Integracje", "Integrations"),
            Page::Integrations,
        );
        self.nav_link(
            ui,
            compact,
            I::Settings,
            t("Ustawienia", "Settings"),
            Page::Settings,
        );
    }
    pub(super) fn nmap_details(&mut self) {
        let t = self.tr();
        self.drawer(Layer::new("Nmap  /  XML", 460., move |app, ui| {
            let p = app.data();
            let en = app.en();
            let d = app.devices.nmap.clone();
            heading(ui, t("Program Nmap", "Nmap application"));
            ui.horizontal_wrapped(|ui| {
                badge(
                    ui,
                    if d.state == Availability::Detected {
                        Tone::Good
                    } else {
                        Tone::Neutral
                    },
                    detection(&d, en),
                );
                if !d.version.is_empty() {
                    hint(ui, &d.version);
                }
            });
            if d.state == Availability::Unverified {
                hint(ui, t(
                    "Sprawdź dostęp, nazwę oraz metadane produktu. Wskazany plik bez wystarczających danych pozostaje niezweryfikowany.",
                    "Check access, the file name and product metadata. A selection without sufficient evidence remains unverified.",
                ));
            }
            if d.stale {
                message(ui, Tone::Note, t(
                    "Wpis instalacji bez odpowiadającego mu pliku.",
                    "Registry entry without a matching file.",
                ));
            }
            hint(ui, t(
                "Stan na podstawie lokalnych metadanych. Wykrycie programu nie weryfikuje sterownika ani uprawnień.",
                "Local metadata only. Detection cannot establish driver availability or privileges.",
            ));
            if d.state != Availability::Detected
                && small(ui, I::External, t("Oficjalna instalacja dla Windows", "Official Windows installation")).clicked()
                && !app.testing()
                && let Err(e) = system::external_link("https://nmap.org/book/inst-windows.html")
            {
                app.fail(e)
            }
            ui.horizontal_wrapped(|ui| {
                if small(ui, I::Refresh, t("Sprawdź ponownie", "Check again")).clicked() {
                    app.scan_metadata()
                }
                if small(ui, I::Folder, t("Wskaż plik", "Select file")).clicked()
                    && let Some(f) = app.choose_input(t("Plik Nmap", "Nmap executable"), &["exe"], Some("nmap.exe"))
                {
                    app.session.as_mut().unwrap().profile.nmap = Some(f);
                    app.options_changed();
                    app.scan_metadata();
                }
                if app.pref().nmap.is_some() && link(ui, t("Wykryj automatycznie", "Detect automatically")).clicked() {
                    app.session.as_mut().unwrap().profile.nmap = None;
                    app.options_changed();
                    app.scan_metadata();
                }
            });
            if let Some(f) = &app.pref().nmap {
                hint(ui, f.display().to_string());
            }
            hr(ui);
            heading(ui, t("Import XML", "XML import"));
            key_value(
                ui,
                t("Folder", "Folder"),
                watch_label(app.devices.watched, en),
            );
            if let Some(dir) = &app.pref().watched {
                hint(ui, dir.display().to_string());
            }
            hint(ui, t(
                "Importer pojedynczych i wielu plików działa także bez instalacji Nmap. Przyjmowane są kompletne hosty z przerwanych raportów.",
                "Single and batch file import works without Nmap installed. Completed hosts are accepted from interrupted reports.",
            ));
            if btn(ui, I::Import, t("Importuj raporty", "Import reports")).clicked() {
                app.import_dialog(vec![])
            }
            if link(ui, t("Skonfiguruj obserwację folderu", "Configure folder watch")).clicked() {
                app.watch_setup()
            }
            hr(ui);
            heading(ui, t("Ostatnie dane XML", "Last XML data"));
            key_value(ui, t("Projekt", "Project"), &p.name);
            if let Some(src) = p.data.last_xml() {
                key_value(ui, t("Źródło", "Source"), &src.name);
                key_value(ui, t("Domena", "Domain"), &src.domain);
                key_value(ui, t("Obserwacja", "Observation"), &iso(src.observed));
                key_value(ui, t("Import", "Imported"), &iso(src.imported));
                key_value(ui, t("Hosty", "Hosts"), &src.hosts.len().to_string());
                key_value(ui, t("Wiek obserwacji", "Observation age"), &age(src.observed, t));
                badge(
                    ui,
                    if src.complete { Tone::Good } else { Tone::Note },
                    if src.complete {
                        t("Raport pełny", "Complete report")
                    } else {
                        t("Raport częściowy", "Partial report")
                    },
                );
                if link(ui, t("Otwórz źródło", "Open source")).clicked() {
                    app.inspect(src.id)
                }
            } else {
                message(ui, Tone::Neutral, t(
                    "Brak raportu XML. Na tej podstawie nie można określić liczby urządzeń.",
                    "No XML report. The number of devices cannot be inferred.",
                ));
            }
            false
        }))
    }
    pub(super) fn controls(&mut self, ui: &mut Ui, title: &str) {
        let t = self.tr();
        let c = colors(ui);
        let en = self.en();
        let p = self.data();
        let pr = self.pref().clone();
        let duration = pr.seconds.unwrap_or_else(|| pr.profile.duration());
        let active = pr.selection.as_ref().map_or(0, Vec::len);
        let total = self.devices.adapters.len();
        let missing = pr
            .selection
            .iter()
            .flatten()
            .any(|id| !self.devices.adapters.iter().any(|v| &v.guid == id));
        let reason = if self.running.is_some() {
            t("Trwa zadanie", "Task running")
        } else if p.demo && !audit::run::training_available(&p) {
            t(
                "Brak obserwacji DEMO do przeliczenia",
                "No DEMO sample to recompute",
            )
        } else if !p.demo && active == 0 {
            t("Wybierz kartę Windows", "Select a Windows adapter")
        } else if !p.demo && missing {
            t("Brak wybranej karty", "Selected adapter unavailable")
        } else {
            ""
        };
        let label_a = if p.demo {
            t("Interfejsy Windows • DEMO", "Windows interfaces • DEMO").to_owned()
        } else if en {
            format!("Windows interfaces • {active} of {total} selected")
        } else {
            format!("Interfejsy Windows • wybrano {active} z {total}")
        };
        let profile = if p.demo {
            profile_title(pr.profile, en).to_owned()
        } else if pr.observation_disabled {
            format!(
                "{}  /  {}",
                profile_title(pr.profile, en),
                t("Tablice", "Tables")
            )
        } else {
            format!("{}  /  {duration} s", profile_title(pr.profile, en))
        };
        let launch = t("Rozpocznij audyt", "Start audit");
        let right = width(ui, &label_a, bold(14.))
            + width(ui, &profile, bold(14.))
            + width(ui, launch, bold(14.))
            + 178.;
        let head = |ui: &mut Ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.;
                label(ui, title, 25., true, c.ink);
                hint(
                    ui,
                    p.latest().map_or_else(
                        || t("Brak migawki", "No snapshot").to_string(),
                        |s| {
                            format!(
                                "{} {:02}    /    {}",
                                t("Migawka", "Snapshot"),
                                s.number,
                                day(s.at)
                            )
                        },
                    ),
                );
            });
        };
        let choose = |app: &mut App, ui: &mut Ui| {
            if btn(ui, I::Router, &label_a)
                .on_hover_text(t(
                    "Sprawdź zakres i adresy kart",
                    "Review scope and addresses",
                ))
                .clicked()
            {
                app.choose_adapters()
            }
        };
        let setup = |app: &mut App, ui: &mut Ui| {
            if btn(ui, I::Filter, &profile)
                .on_hover_text(t("Zmień profil i czas", "Profile and duration"))
                .clicked()
            {
                app.profile_dialog()
            }
        };
        let start = |app: &mut App, ui: &mut Ui| {
            let r = ui
                .add_enabled_ui(reason.is_empty(), |ui| main_button(ui, I::Play, launch))
                .inner;
            if r.on_disabled_hover_text(reason).clicked() {
                app.start_audit(false)
            }
        };
        if ui.available_width() > right + width(ui, title, bold(25.)).max(204.) + 22. {
            ui.horizontal(|ui| {
                head(ui);
                end_row(ui, |ui| {
                    start(self, ui);
                    setup(self, ui);
                    choose(self, ui);
                });
            });
        } else {
            head(ui);
            ui.horizontal_wrapped(|ui| {
                choose(self, ui);
                setup(self, ui);
                start(self, ui);
            });
        }
        let hint_a = if p.demo && !reason.is_empty() {
            reason.to_string()
        } else if p.demo {
            t(
                "Dane szkoleniowe • bez odczytu tego komputera",
                "Training data • no workstation sampling",
            )
            .to_string()
        } else if !reason.is_empty() {
            reason.to_string()
        } else {
            let selected = pr.selection.as_deref().unwrap_or_default();
            let adapters = self
                .devices
                .adapters
                .iter()
                .filter(|a| selected.contains(&a.guid))
                .take(2)
                .map(|a| {
                    if let Some(b) = pr.vpn.get(&a.guid) {
                        let site = pr.vpn_sites.get(&a.guid).copied().unwrap_or_default();
                        if site > 0 {
                            format!("{} #{site} • {}", b.protocol.label(en), a.name)
                        } else {
                            format!("{} • {}", b.protocol.label(en), a.name)
                        }
                    } else if a.vpn_candidate() {
                        format!("VPN? • {}", a.name)
                    } else {
                        a.name.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let info = if pr.observation_disabled {
                t("Tylko tablice", "Tables only")
            } else {
                t("Obserwacja do 64 MiB", "Observation up to 64 MiB")
            };
            format!(
                "{}{}   •   {info}",
                clip(&adapters, 42),
                if active > 2 { "…" } else { "" }
            )
        };
        let nmap = detection(&self.devices.nmap, en);
        let watched = watch_label(self.devices.watched, en);
        let data = p
            .data
            .last_xml()
            .map(|s| format!("{}  /  {}", day(s.observed), s.hosts.len()))
            .unwrap_or_else(|| t("Brak raportu", "No report").into());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.;
            let name = format!("Nmap   {nmap}");
            if chip(ui, false, I::Source, &name).clicked() {
                self.nmap_details()
            }
            if link(ui, &format!("XML   {watched}")).clicked() {
                self.nmap_details()
            }
            let d = format!("{}   {data}", t("Dane", "Data"));
            if link(ui, &d).clicked() {
                self.nmap_details()
            }
            let tone = if !reason.is_empty() { c.note } else { c.dim };
            if ui.available_size_before_wrap().x > width(ui, &hint_a, font(12.7)) + 20. {
                end_row(ui, |ui| {
                    label(ui, &hint_a, 12.7, false, tone);
                });
            } else {
                ui.end_row();
                label(ui, &hint_a, 12.7, false, tone);
            }
        });
        if !p.demo && pr.online.check_enabled {
            let config = &pr.online;
            let summary = format!(
                "HTTPS   {}    /    {}    •    HTTP {}",
                config.check_host, config.check_addr, config.check_status
            );
            message(ui, Tone::Note, &summary);
        }
        if !field(&p.prefs, "audit_stage").is_empty() && self.running.is_none() {
            ui.horizontal_wrapped(|ui| {
                badge(ui, Tone::Note, t("Przerwany audyt", "Interrupted audit"));
                let report = field(&p.prefs, "audit_stage") == "reports";
                if report
                    && let Ok(id) = field(&p.prefs, "audit_snapshot").parse::<Id>()
                    && let Some(s) = p.snapshots.iter().find(|s| s.id == id)
                {
                    hint(
                        ui,
                        format!(
                            "{} {:02}    /    {}    /    {}",
                            t("Migawka", "Snapshot"),
                            s.number,
                            profile_title(s.profile, en),
                            day(s.cutoff)
                        ),
                    );
                }
                if small(
                    ui,
                    I::Refresh,
                    if report {
                        t("Wznów raporty", "Resume reports")
                    } else {
                        t("Wznów w nowym oknie", "Resume with new window")
                    },
                )
                .clicked()
                {
                    self.start_audit(report)
                }
            });
        }
    }
    pub(super) fn outcome_banner(&mut self, ui: &mut Ui) {
        let t = self.tr();
        if let Some(out) = self.outcome.clone() {
            let tone = if out.completed && out.failed == 0 && !out.partial {
                Tone::Good
            } else {
                Tone::Note
            };
            let historical =
                out.resumed_reports || self.data().latest().is_some_and(|s| s.id != out.snapshot);
            surface(ui, 12, |ui| {
                ui.horizontal_wrapped(|ui| {
                    badge(
                        ui,
                        tone,
                        if out.cancelled {
                            t("Anulowano", "Cancelled")
                        } else if out.completed && out.failed == 0 && !out.partial {
                            if out.resumed_reports {
                                t("Uzupełniono raporty", "Reports completed")
                            } else {
                                t("Audyt zakończony", "Audit complete")
                            }
                        } else {
                            t("Wynik częściowy", "Partial result")
                        },
                    );
                    if !out.snapshot.is_nil()
                        && small(ui, I::Audit, t("Zobacz wyniki", "View results")).clicked()
                    {
                        if historical {
                            self.snapshot_panel(out.snapshot)
                        } else {
                            self.findings(false)
                        }
                    }
                    if !out.snapshot.is_nil()
                        && small(ui, I::Check, t("Uzupełnij braki", "Review gaps")).clicked()
                    {
                        self.gap_list()
                    }
                    if let Some(&key) = out.reports.first()
                        && small(ui, I::Report, t("Otwórz raport", "Open report")).clicked()
                    {
                        self.open_report(key)
                    }
                    if tiny(ui, I::Close, t("Ukryj wynik", "Dismiss result")).clicked() {
                        self.outcome = None
                    }
                });
                if let Some(s) = self.data().snapshots.iter().find(|s| s.id == out.snapshot) {
                    hint(
                        ui,
                        format!(
                            "{} {:02}    •    {} {}    •    {} {}    •    {} {}    •    {} {}",
                            t("Migawka", "Snapshot"),
                            s.number,
                            t("Karty", "Interfaces"),
                            s.local.cards.len(),
                            t("Nowe źródła", "New sources"),
                            out.imported,
                            t("Raporty", "Reports"),
                            out.reports.len(),
                            t("Problemy", "Issues"),
                            out.failed
                        ),
                    );
                }
                if historical && !out.snapshot.is_nil() {
                    hint(
                        ui,
                        t(
                            "Wyniki i dokumenty dotyczą zapisanej migawki. Uzupełnianie braków dotyczy bieżącego rejestru.",
                            "Results and documents refer to the recorded snapshot. Review gaps in the current register.",
                        ),
                    );
                }
                if out.partial && !out.cancelled {
                    hint(
                        ui,
                        t(
                            "Ograniczony zakres obserwacji. Sprawdź okres, statusy kart i uwagi w widoku Stan sieci.",
                            "Partial observation. Check timing, interface status and notes under Network health.",
                        ),
                    );
                }
                for w in out.warnings.iter().take(3) {
                    hint(ui, w);
                }
                if out.warnings.len() > 3
                    && link(ui, t("Pokaż wszystkie uwagi", "Show all notes")).clicked()
                {
                    let notes = out.warnings;
                    self.popup(Layer::new(
                        t("Uwagi do audytu", "Audit notes"),
                        625.,
                        move |_, ui| {
                            for note in &notes {
                                wrap(ui, note);
                                hr(ui);
                            }
                            false
                        },
                    ));
                }
            });
        }
    }
    pub(super) fn home(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let idx = self.idx.clone();
        let p = self.data();
        let pad = if ui.available_width() > 900. { 24 } else { 14 };
        ScrollArea::vertical()
            .id_salt(("overview", p.id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new().inner_margin(Margin::same(pad)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing = vec2(12., 12.);
                    self.controls(ui, t("Pulpit", "Dashboard"));
                    self.outcome_banner(ui);
                    if p.latest().is_none() && !p.demo {
                        surface(ui, 19, |ui| {
                            heading(ui, t("Zakres pierwszego audytu", "First audit scope"));
                            wrap(ui, t(
                                "Sprawdź karty Windows i rozpocznij odczyt. Zobaczysz lokalne trasy, sąsiadów, gniazda i liczniki. Mapa torów wymaga dodatkowych dowodów.",
                                "Check Windows interfaces and start sampling. Local routes, neighbours, sockets and counters are in scope. Physical links require additional evidence.",
                            ));
                            ui.horizontal_wrapped(|ui| {
                                if small(ui, I::Router, t("Wybierz interfejsy", "Select interfaces")).clicked() {
                                    self.choose_adapters()
                                }
                                if small(ui, I::Import, t("Importuj dokumentację", "Import documentation")).clicked() {
                                    self.import_dialog(vec![])
                                }
                            });
                        });
                    }
                    let stats = [
                        (t("Urządzenia", "Devices"), idx.assets.len(), I::Assets),
                        (t("Nierozpoznane", "Unidentified"), idx.unresolved.len(), I::Search),
                        (t("Relacje na mapie", "Map links"), idx.overview.links.len(), I::Link),
                        (t("Rozbieżności", "Discrepancies"), idx.failed, I::Flag),
                    ];
                    let n = if ui.available_width() > 680. {
                        4
                    } else if ui.available_width() > 365. {
                        2
                    } else {
                        1
                    };
                    for chunk in stats.chunks(n) {
                        ui.columns(n, |cols| {
                            for (col, (title, value, ico)) in cols.iter_mut().zip(chunk) {
                                let c = colors(col);
                                let (r, res) = col.allocate_exact_size(
                                    vec2(col.available_width(), 89.),
                                    Sense::click(),
                                );
                                let display = if *value == 0
                                    && (p.latest().is_none()
                                        || matches!(ico, I::Assets | I::Search)
                                            && idx.assets.is_empty()
                                        || *ico == I::Flag && idx.count("finding") == 0)
                                {
                                    "—".to_string()
                                } else {
                                    value.to_string()
                                };
                                named(&res, title);
                                res.ctx.accesskit_node_builder(res.id, |node| {
                                    node.set_label(format!("{title}  /  {display}"))
                                });
                                focus(&res, c);
                                let painter = col.painter();
                                painter.rect(
                                    r,
                                    13,
                                    c.paper,
                                    Stroke::new(
                                        1.0_f32,
                                        if res.hovered() { c.strong } else { c.line },
                                    ),
                                    StrokeKind::Inside,
                                );
                                text(
                                    painter,
                                    r.min + vec2(15., 23.),
                                    title,
                                    bold(13.5),
                                    c.dim,
                                    r.width() - 24.,
                                );
                                text(
                                    painter,
                                    r.min + vec2(15., 59.),
                                    &display,
                                    bold(27.),
                                    c.ink,
                                    r.width() - 60.,
                                );
                                let center = r.right_bottom() - vec2(31., 32.);
                                painter.circle_filled(
                                    center,
                                    17.,
                                    if *ico == I::Flag && *value > 0 {
                                        c.cream
                                    } else {
                                        c.tint
                                    },
                                );
                                icon(
                                    painter,
                                    *ico,
                                    center,
                                    18.,
                                    if *ico == I::Flag && *value > 0 {
                                        c.note
                                    } else {
                                        c.accent
                                    },
                                );
                                if res
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    match ico {
                                        I::Assets => self.inventory_scope("asset", 0),
                                        I::Search => self.inventory_scope("asset", 3),
                                        I::Link => self.map_links(crate::topology::View::Overview),
                                        _ => self.findings(true),
                                    }
                                }
                            }
                        });
                    }
                    self.scope_cards(ui, &p, &idx);
                    self.recommendations(ui, &p, &idx);
                });
            });
    }
    fn scope_cards(&mut self, ui: &mut Ui, p: &Project, idx: &Index) {
        let t = self.tr();
        let en = self.en();
        let internet = p.data.rows("internet").collect::<Vec<_>>();
        let positive = internet
            .iter()
            .filter(|r| r.get("result") == "TARGET_ONLY")
            .count();
        let router = p
            .data
            .rows("finding")
            .filter(|r| r.get("group") == "router")
            .collect::<Vec<_>>();
        let manual = router
            .iter()
            .filter(|r| matches!(r.get("result"), "MANUAL_REVIEW" | "UNKNOWN"))
            .count();
        let confirmed = router.iter().filter(|r| r.get("result") == "PASS").count();
        let coverage = idx.measures.iter().find(|f| f.metric == Metric::Coverage);
        let no = t("Brak podstaw do oceny", "Insufficient evidence");
        let cards = [
            (
                I::Globe,
                "Internet",
                if positive == 0 {
                    t("Brak potwierdzenia", "Unconfirmed").into()
                } else {
                    format!("{}  {positive}", t("Cel HTTPS", "HTTPS target"))
                },
                format!(
                    "{}   /   {} {}",
                    t("Widoczność lokalna", "Local visibility"),
                    internet.len(),
                    t("zakresów", "scopes")
                ),
            ),
            (
                I::Shield,
                t("Ochrona routera", "Router security"),
                if router.is_empty() || manual == router.len() {
                    no.to_owned()
                } else {
                    format!("{confirmed} / {} PASS", router.len())
                },
                if router.is_empty() {
                    t(
                        "Wymaga konfiguracji i dowodów IT",
                        "Configuration and IT evidence required",
                    )
                    .into()
                } else {
                    format!(
                        "{}  {manual} / {}",
                        t("Do sprawdzenia", "Review"),
                        router.len()
                    )
                },
            ),
            (
                I::Audit,
                t("Pokrycie dowodami", "Evidence coverage"),
                coverage.map_or_else(|| no.into(), |m| m.display(en)),
                coverage
                    .and_then(|m| {
                        m.total
                            .map(|v| format!("{} / {v}   {}", m.assessed, t("z oceną", "reviewed")))
                    })
                    .unwrap_or_else(|| t("Brak pełnego zakresu", "Scope incomplete").into()),
            ),
        ];
        let n = if ui.available_width() > 730. { 3 } else { 1 };
        for group in cards.chunks(n) {
            ui.columns(n, |cols| {
                for (ui, (ic, name, value, detail)) in cols.iter_mut().zip(group) {
                    let c = colors(ui);
                    let (r, res) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 121.), Sense::click());
                    named(&res, name);
                    res.ctx.accesskit_node_builder(res.id, |node| {
                        node.set_label(format!("{name}  /  {value}  /  {detail}"))
                    });
                    focus(&res, c);
                    let pen = ui.painter();
                    pen.rect(
                        r,
                        13,
                        c.paper,
                        Stroke::new(1.0_f32, if res.hovered() { c.strong } else { c.line }),
                        StrokeKind::Inside,
                    );
                    icon(pen, *ic, r.min + vec2(25., 26.), 19., c.accent);
                    text(
                        pen,
                        r.min + vec2(43., 26.),
                        name,
                        bold(14.5),
                        c.ink,
                        r.width() - 76.,
                    );
                    icon(pen, I::Right, r.right_top() + vec2(-20., 26.), 16., c.dim);
                    text(
                        pen,
                        r.min + vec2(16., 62.),
                        value,
                        bold(if r.width() > 255. { 18. } else { 16. }),
                        c.ink,
                        r.width() - 29.,
                    );
                    text(
                        pen,
                        r.min + vec2(16., 92.),
                        detail,
                        font(13.5),
                        c.dim,
                        r.width() - 29.,
                    );
                    if res
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(format!("{name}\n{value}\n{detail}"))
                        .clicked()
                    {
                        match ic {
                            I::Globe => self.perimeter(true),
                            I::Shield => self.perimeter(false),
                            _ => self.metric_list(),
                        }
                    }
                }
            });
        }
    }
    fn recommendations(&mut self, ui: &mut Ui, p: &Project, idx: &Index) {
        let t = self.tr();
        let action = |app: &mut App, ui: &mut Ui| {
            surface(ui, 16, |ui| {
                ui.horizontal_wrapped(|ui| {
                    heading(ui, t("Co jeszcze zebrać?", "What is missing?"));
                    badge(ui, Tone::Note, &idx.gaps.len().to_string());
                });
                if idx.gaps.is_empty() {
                    hint(
                        ui,
                        t(
                            "Brak pozycji do wskazania. Sprawdź najpierw zakres obiektu.",
                            "No requests to display. Check the site scope first.",
                        ),
                    );
                }
                let mut displayed = BTreeSet::new();
                for gap in idx
                    .gaps
                    .iter()
                    .filter(|g| displayed.insert(&g.rule))
                    .take(2)
                {
                    let c = colors(ui);
                    let r = row(ui, 54., &gap.title, false);
                    let rect = r.rect;
                    text(
                        ui.painter(),
                        rect.min + vec2(5., 16.),
                        &gap.title,
                        bold(14.),
                        c.ink,
                        rect.width() - 20.,
                    );
                    text(
                        ui.painter(),
                        rect.min + vec2(5., 37.),
                        &format!("{}  /  {}", gap.owner, gap.request),
                        font(13.),
                        c.dim,
                        rect.width() - 20.,
                    );
                    if r.on_hover_text(&gap.request).clicked() {
                        app.inspect(gap.target)
                    }
                }
                if link(ui, t("Uzupełnij braki", "Review gaps")).clicked() {
                    app.gap_list()
                }
            });
        };
        let evidence = |app: &mut App, ui: &mut Ui| {
            surface(ui, 16, |ui| {
                heading(ui, t("Zakres danych", "Data coverage"));
                ui.horizontal_wrapped(|ui| {
                    for (id, key, n) in [
                        (0, t("Podsieci", "Subnets").to_owned(), idx.subnets.len()),
                        (1, "VLAN".into(), idx.vlans.len()),
                        (2, t("Producenci", "Vendors").into(), idx.vendors.len()),
                        (3, t("Źródła", "Sources").into(), p.data.sources.len()),
                    ] {
                        if chip(ui, false, I::Layers, &format!("{key}   {n}")).clicked() {
                            if id == 3 {
                                app.list(&key, p.data.sources.keys().copied().collect())
                            } else {
                                let values = match id {
                                    0 => &idx.subnets,
                                    1 => &idx.vlans,
                                    _ => &idx.vendors,
                                }
                                .clone();
                                app.drawer(Layer::new(key, 425., move |app, ui| {
                                    if values.is_empty() {
                                        hint(ui, t("Brak danych.", "No data."));
                                    }
                                    for s in &values {
                                        if link(ui, &clip(s, 56)).on_hover_text(s).clicked() {
                                            let filter = s.rsplit(" / ").next().unwrap_or(s);
                                            let p = app.data();
                                            let matches = p
                                                .data
                                                .assets
                                                .values()
                                                .filter(|a| match id {
                                                    2 => a.value("vendor") == s,
                                                    1 => split(a.value("vlan")).any(|v| {
                                                        format!("{} / {v}", a.domain) == *s
                                                    }),
                                                    _ => filter.parse::<ipnet::IpNet>().is_ok_and(
                                                        |net| {
                                                            s.starts_with(&format!(
                                                                "{} / ",
                                                                a.domain
                                                            )) && split(a.value("ip"))
                                                                .filter_map(|v| {
                                                                    v.split('/')
                                                                        .next()?
                                                                        .parse::<std::net::IpAddr>()
                                                                        .ok()
                                                                })
                                                                .any(|ip| net.contains(&ip))
                                                        },
                                                    ),
                                                })
                                                .map(|a| a.id)
                                                .collect();
                                            app.list(s, matches)
                                        }
                                    }
                                    false
                                }))
                            }
                        }
                    }
                });
                rule(ui);
                ui.horizontal_wrapped(|ui| {
                    if link(ui, t("Zobacz wskaźniki", "All metrics")).clicked() {
                        app.metric_list()
                    }
                    if link(
                        ui,
                        &format!("{}   {}", t("Zmiany", "Changes"), idx.count("change")),
                    )
                    .clicked()
                    {
                        app.audit_area(audits::Area::History)
                    }
                    if link(
                        ui,
                        &format!("{}   {}", t("Wnioski", "Insights"), idx.count("insight")),
                    )
                    .clicked()
                    {
                        app.insights()
                    }
                });
                hint(
                    ui,
                    format!(
                        "{}   {}",
                        t("Stan dowodów na", "Evidence time"),
                        iso(idx.reference)
                    ),
                );
            });
        };
        if ui.available_width() > 670. {
            ui.columns(2, |cols| {
                action(self, &mut cols[0]);
                evidence(self, &mut cols[1])
            })
        } else {
            action(self, ui);
            evidence(self, ui)
        }
    }
    fn metric_list(&mut self) {
        let t = self.tr();
        self.drawer(Layer::new(t("Wskaźniki", "Metrics"), 465., move |app, ui| {
            let en = app.en();
            let idx = app.idx.clone();
            hint(ui, t(
                "Poziom oceny wymaga pokrycia 70% i wiarygodnego mianownika. Każda pozycja waży tyle samo. Ryzyko to maksimum P × S.",
                "Assessment requires 70% coverage and a reliable denominator. Items carry equal weight. Risk uses the maximum P × I.",
            ));
            for m in &idx.measures {
                hr(ui);
                ui.horizontal_wrapped(|ui| {
                    heading(ui, m.metric.title(en));
                    badge(
                        ui,
                        if m.value.is_some() {
                            Tone::Blue
                        } else {
                            Tone::Neutral
                        },
                        &m.display(en),
                    );
                });
                hint(ui, m.metric.rule(en));
                key_value(
                    ui,
                    t("Licznik / mianownik", "Numerator / denominator"),
                    &format!(
                        "{}  /  {}",
                        m.numerator,
                        m.total.map_or_else(|| "—".into(), |s| s.to_string())
                    ),
                );
                key_value(
                    ui,
                    t("Ocenione / braki", "Assessed / missing"),
                    &format!("{}  /  {}", m.assessed, m.missing),
                );
                if m.inconsistent {
                    error(ui, t(
                        "Niespójny zakres. Zweryfikuj założenia.",
                        "Inconsistent scope. Review declared totals.",
                    ));
                }
                if link(ui, t("Przejdź do danych", "View data")).clicked() {
                    app.metric_source(m.metric)
                }
            }
            false
        }))
    }
    pub(super) fn gap_list(&mut self) {
        self.gap_list_with_rule("")
    }
    pub(super) fn gap_list_with_rule(&mut self, rule_code: &str) {
        let t = self.tr();
        let mut filters: [String; 4] = Default::default();
        filters[3] = rule_code.to_owned();
        self.drawer(Layer::new(
            t("Co jeszcze zebrać?", "Outstanding evidence"),
            500.,
            move |app, ui| {
                let idx = app.idx.clone();
                for (pair, keys) in [
                    (0, [t("Właściciel", "Owner"), t("Obiekt", "Site")]),
                    (
                        2,
                        [t("Usługa", "Service"), t("Przepis lub ID", "Rule or ID")],
                    ),
                ] {
                    ui.columns(2, |cols| {
                        for (i, col) in cols.iter_mut().enumerate() {
                            field_line(col, keys[i], &mut filters[i + pair]);
                        }
                    });
                }
                let query = filters.each_ref().map(|s| s.trim().to_lowercase());
                let keys = idx
                    .gaps
                    .iter()
                    .filter(|g| {
                        [&g.owner, &g.site, &g.service, &g.rule]
                            .into_iter()
                            .zip(&query)
                            .all(|(s, q)| q.is_empty() || s.to_lowercase().contains(q))
                    })
                    .collect::<Vec<_>>();
                hint(ui, format!("{}  /  {}", keys.len(), idx.gaps.len()));
                let mut n = 50;
                let page_id = ui.scope_id().with("gaps");
                if let Some(v) = ui.ctx().data(|d| d.get_temp::<usize>(page_id)) {
                    n = v;
                }
                for g in keys.iter().take(n) {
                    hr(ui);
                    label(ui, &g.title, 15., true, colors(ui).ink);
                    hint(ui, format!("{}   /   {}   /   {}", g.owner, g.site, g.rule));
                    wrap(ui, &g.request);
                    hint(ui, &g.reason);
                    ui.horizontal_wrapped(|ui| {
                        if link(ui, t("Otwórz pozycję", "Open record")).clicked() {
                            app.inspect(g.target)
                        }
                        if small(ui, I::Task, t("Utwórz zadanie", "Create task")).clicked() {
                            app.record_form(g.task(&app.data().data), true)
                        }
                    });
                }
                if keys.len() > n && link(ui, t("Pokaż więcej", "Show more")).clicked() {
                    ui.ctx().data_mut(|d| d.insert_temp(page_id, n + 50));
                }
                false
            },
        ))
    }
}
fn detection(d: &Detection, en: bool) -> &'static str {
    if !en {
        return d.label();
    }
    match d.state {
        Availability::Detected => "Detected locally",
        Availability::Missing => "Not detected",
        Availability::Unverified => "Cannot verify",
    }
}
fn watch_label(w: Option<bool>, en: bool) -> &'static str {
    let t = language(en);
    match w {
        Some(true) => t("Gotowy", "Ready"),
        None => t("Brak folderu", "No folder"),
        Some(false) => t("Błąd odczytu", "Read error"),
    }
}
fn age(at: Time, t: Lang) -> String {
    if at <= 0 || at > now() {
        t("Nieznany", "Unknown").into()
    } else {
        format!("{} d", (now() - at) / 86400000)
    }
}
