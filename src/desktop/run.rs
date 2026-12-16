use super::*;
use audit::run;
mod tunnels;
pub fn snapshot_title(s: &Snapshot, en: bool) -> &'static str {
    if s.import_revision() {
        language(en)("Rewizja importu", "Import revision")
    } else {
        profile_title(s.profile, en)
    }
}
pub fn profile_title(v: Profile, en: bool) -> &'static str {
    if !en {
        return v.title();
    }
    match v {
        Profile::Quick => "Quick",
        Profile::Full => "Full",
        Profile::Acceptance => "Acceptance",
        Profile::Ot => "OT",
        Profile::Custom => "Custom",
    }
}
pub fn progress_title(s: &str, en: bool) -> &str {
    if !en {
        return s;
    }
    match s {
        "Zamrożono zakres kart" => "Interface scope frozen",
        "Pomiar liczników Windows" => "Sampling Windows counters",
        "Porządkowanie dowodów" => "Organising evidence",
        "Analiza źródeł i zakresu" => "Reviewing scope and sources",
        "Topologia, polityki i zmiany" => "Topology, policy and changes",
        "Skład dokumentacji" => "Preparing documents",
        "Zapis migawki i raportów" => "Saving snapshot and reports",
        "Zakończono" => "Finished",
        "Dokumentacja DEMO" => "DEMO documents",
        "Indeksowanie DEMO" => "Indexing DEMO",
        "Powiązania i dowody" => "Relationships and evidence",
        _ => s,
    }
}
pub fn rate(v: f64) -> String {
    if v >= 1e9 {
        format!("{:.2} Gbit/s", v / 1e9)
    } else if v >= 1e6 {
        format!("{:.2} Mbit/s", v / 1e6)
    } else if v >= 1e3 {
        format!("{:.1} kbit/s", v / 1e3)
    } else {
        format!("{v:.0} bit/s")
    }
}
pub fn rate_event(v: &str, en: bool) -> &str {
    if en {
        return v;
    }
    match v {
        "link down" => "Łącze wyłączone",
        "link up" => "Wznowienie łącza",
        "speed" => "Zmiana prędkości",
        "reset" => "Reset liczników",
        "clock" => "Zegar",
        other => other,
    }
}
pub fn speed(v: u64) -> String {
    if v == 0 || v == u64::MAX {
        "—".into()
    } else {
        rate(v as f64)
    }
}
impl App {
    pub(super) fn busy_detail(&mut self) {
        let t = self.tr();
        if self.running.is_none() {
            if self.session.is_some() {
                self.audit_area(audits::Area::Tasks)
            }
            return;
        }
        self.popup(Layer::new(t("Postęp zadania", "Task progress"), 554., move |app, ui| {
            let Some(task) = &app.running else {
                return true;
            };
            let p = task.progress();
            let sampling = p.as_ref().is_some_and(|p| p.stage == "Pomiar liczników Windows");
            let f = p.as_ref().map_or(0., |p| p.fraction);
            let c = colors(ui);
            heading(ui, &task.name);
            ui.horizontal_wrapped(|ui| {
                if let Some(p) = &p {
                    let title = progress_title(&p.stage, app.en());
                    let label = label(ui, title, 14., true, c.dim);
                    control(&label, title);
                    badge(ui, Tone::Blue, &p.count.to_string());
                } else {
                    hint(ui, t("Przygotowywanie…", "Preparing…"));
                }
                hint(
                    ui,
                    format!("{:.0}%    /    {:.1} s", f * 100., task.started.elapsed().as_secs_f32()),
                );
            });
            ui.add(
                egui::ProgressBar::new(f)
                    .fill(c.blue)
                    .corner_radius(6)
                    .desired_height(11.),
            );
            ui.add_space(4.);
            // Retain a stable action row while the first and subsequent
            // samples arrive. Long adapter lists scroll independently.
            let background = ui
                .horizontal_wrapped(|ui| {
                    let ctl = &task.token.control;
                    if sampling && !ctl.stopped() && btn(ui, I::Stop, t("Zakończ pomiar", "Finish sampling")).clicked()
                    {
                        ctl.finish_window();
                    }
                    if ctl.committing() {
                        badge(ui, Tone::Blue, t("Końcowy zapis", "Final save"));
                    } else if task.cancellable
                        && !ctl.cancelled()
                        && danger(ui, I::Close, t("Anuluj", "Cancel")).clicked()
                    {
                        ctl.cancel();
                    }
                    if ctl.cancelled() {
                        badge(ui, Tone::Note, t("Anulowanie", "Cancelling"));
                    }
                    flat(ui, t("Pracuj w tle", "Run in background")).clicked()
                })
                .inner;
            if task.kind == Job::Audit {
                hr(ui);
                let demo = app.data().demo;
                if demo {
                    hint(ui, t(
                        "Powtórne obliczenia dla zapisanej próbki DEMO.",
                        "Re-evaluating the saved DEMO sample.",
                    ));
                } else {
                    hint(ui, t(
                        "Zakres pozostaje zamrożony. Utracona karta nie zostanie zastąpiona inną.",
                        "Scope is frozen. A lost adapter will not be replaced.",
                    ));
                    let cards = app.pref().selection.as_deref().unwrap_or_default();
                    let limit = (ui.ctx().content_rect().height() - 410.).clamp(124., 320.);
                    ScrollArea::vertical()
                        .id_salt("audit-scope")
                        .auto_shrink([false, true])
                        .max_height(limit)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            for a in app
                                .devices
                                .adapters
                                .iter()
                                .filter(|a| cards.contains(&a.guid))
                            {
                                let data = if let Some(r) =
                                    p.as_ref().and_then(|v| v.samples.get(&a.guid))
                                {
                                    if r.event.is_empty() {
                                        format!("RX {}    /    TX {}", rate(r.rx), rate(r.tx))
                                    } else {
                                        rate_event(&r.event, app.en()).to_string()
                                    }
                                } else {
                                    a.kind.clone()
                                };
                                key_value(ui, &a.name, &data);
                            }
                        });
                }
            }
            background
        }));
    }
    pub(super) fn choose_adapters(&mut self) {
        let t = self.tr();
        if self.data().demo {
            self.popup(Layer::new(t("Zakres szkoleniowy", "Training scope"), 465., move |app, ui| {
                message(ui, Tone::Blue, t(
                    "DEMO korzysta tylko z zapisanej próbki. Utwórz nowy projekt, aby wybrać karty tego komputera.",
                    "DEMO uses a stored sample only. Create a new project to select adapters on this computer.",
                ));
                if btn(ui, I::New, t("Nowy projekt", "New project")).clicked() {
                    app.create_dialog(false);
                    return true;
                }
                false
            }));
            return;
        }
        let mut selected: BTreeSet<_> = self
            .pref()
            .selection
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let mut filter = String::new();
        let mut active = false;
        let mut physical = false;
        let mut chosen_only = false;
        let mut vpn = tunnels::Draft::from_profile(self.pref());
        self.scan_metadata();
        self.popup(Layer::new(t("Interfejsy Windows", "Windows interfaces"), 760., move |app, ui| {
            let cards = app.devices.adapters.clone();
            let c = colors(ui);
            ui.horizontal_wrapped(|ui| {
                let all = chip(ui, false, I::Check, t("Wszystkie aktywne", "All active")).clicked();
                let hardware = chip(ui, false, I::Router, t("Tylko fizyczne", "Physical only")).clicked();
                if all || hardware {
                    selected = cards
                        .iter()
                        .filter(|a| if all { a.active() } else { a.physical })
                        .map(|a| a.guid.clone())
                        .collect();
                    filter.clear();
                    active = false;
                    physical = false;
                    chosen_only = false;
                    vpn.only = false;
                    vpn.empty = false;
                }
                if chip(ui, false, I::Shield, t("Aktywne VPN", "Active VPNs"))
                    .on_hover_text(t(
                        "Zastąp wybór aktywnymi kartami tuneli z adresem unicast. Sprawdź listę przed zatwierdzeniem.",
                        "Replace selection with active tunnel candidates with a unicast address. Review before applying.",
                    ))
                    .clicked()
                    && vpn.select(&cards, &mut selected)
                {
                    filter.clear();
                    active = true;
                    physical = false;
                    chosen_only = true;
                }
                if chip(ui, false, I::Close, t("Wyczyść", "Clear")).clicked() {
                    selected.clear();
                    chosen_only = false;
                    vpn.empty = false;
                }
                if small(ui, I::Refresh, t("Odśwież", "Refresh")).clicked() {
                    vpn.empty = false;
                    app.scan_metadata()
                }
            });
            ui.horizontal_wrapped(|ui| {
                search(
                    ui,
                    &mut filter,
                    t("Nazwa, typ, IP lub GUID", "Name, type, IP or GUID"),
                    ui.available_width().min(252.),
                );
                check(ui, &mut active, t("Pokaż aktywne", "Show active"));
                if check(ui, &mut physical, t("Pokaż fizyczne", "Show physical")).changed() && physical {
                    vpn.only = false;
                }
                if check(ui, &mut vpn.only, t("Tylko VPN", "VPN only")).changed() && vpn.only {
                    physical = false;
                }
                check(ui, &mut chosen_only, t("Tylko wybrane", "Selected only"));
            });
            if vpn.empty {
                message(ui, Tone::Note, t(
                    "Brak aktywnych kart tunelu z adresem unicast. Zachowano wybór. Przy VPN bez osobnej karty otwórz szczegóły karty fizycznej.",
                    "No active tunnel adapter with a unicast address. Selection unchanged. For VPNs without a dedicated interface, open the physical adapter details.",
                ));
            }
            for why in &app.devices.issues {
                message(ui, Tone::Note, why);
            }
            let q = filter.trim().to_lowercase();
            let missing: Vec<_> = selected
                .iter()
                .filter(|id| !cards.iter().any(|a| &a.guid == *id))
                .cloned()
                .collect();
            if !missing.is_empty() {
                message(ui, Tone::Note, t(
                    "Wybranej karty nie ma na liście. Sprawdź połączenie lub usuń ją z zakresu.",
                    "A selected adapter is missing. Check the connection or remove it from scope.",
                ));
                if link(ui, t("Usuń niedostępne", "Remove unavailable")).clicked() {
                    for k in &missing {
                        selected.remove(k);
                    }
                }
            }
            let h = (ui.ctx().content_rect().height() - 410.).clamp(170., 465.);
            let shown: Vec<_> = cards
                .iter()
                .filter(|a| {
                    (!active || a.active())
                        && (!physical || a.physical)
                        && (!chosen_only || selected.contains(&a.guid))
                        && (!vpn.only || vpn.marked(a))
                })
                .filter(|a| {
                    q.is_empty()
                        || format!(
                            "{} {} {} {} {} {} {}",
                            a.name,
                            a.description,
                            a.kind,
                            a.guid,
                            a.mac,
                            a.ips.join(" "),
                            vpn.keywords(a, app.en())
                        )
                        .to_lowercase()
                        .contains(&q)
                })
                .collect();
            ScrollArea::vertical()
                .id_salt("network-interfaces")
                .max_height(h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if shown.is_empty() {
                        let reason = if cards.is_empty() {
                            t(
                                "Brak listy interfejsów. Spróbuj odświeżyć dane.",
                                "No interfaces listed. Try refreshing.",
                            )
                        } else {
                            t("Brak kart spełniających filtry.", "No adapters match these filters.")
                        };
                        let r = hint(ui, reason);
                        control(&r, reason);
                        if !cards.is_empty() && link(ui, t("Usuń filtry", "Clear filters")).clicked() {
                            filter.clear();
                            active = false;
                            physical = false;
                            chosen_only = false;
                            vpn.only = false;
                            vpn.empty = false;
                        }
                    }
                    for a in &shown {
                        let mut checked = selected.contains(&a.guid);
                        ui.push_id(&a.guid, |ui| {
                            let frame = Frame::new()
                                .fill(if checked { c.tint } else { c.bg })
                                .corner_radius(10)
                                .inner_margin(Margin::symmetric(12, 9));
                            frame.show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let name = if a.name.is_empty() {
                                        &a.description
                                    } else {
                                        &a.name
                                    };
                                    if check(ui, &mut checked, name).changed() {
                                        if checked {
                                            selected.insert(a.guid.clone());
                                        } else {
                                            selected.remove(&a.guid);
                                        }
                                    }
                                    badge(
                                        ui,
                                        if a.active() {
                                            Tone::Good
                                        } else {
                                            Tone::Neutral
                                        },
                                        a.state(),
                                    );
                                    badge(ui, Tone::Neutral, &a.kind);
                                    if a.physical {
                                        badge(ui, Tone::Blue, t("Fizyczna", "Physical"));
                                    }
                                    hint(ui, speed(a.speed));
                                });
                                hint(ui, &a.description);
                                let v = if a.ips.is_empty() {
                                    "—".into()
                                } else {
                                    a.ips.join("   •   ")
                                };
                                let mac = if a.mac.is_empty() { "—" } else { &a.mac };
                                wrap(ui, format!("MAC   {mac}      IP   {v}"));
                                let direct =
                                    a.vpn_hint().is_some() || (!a.physical && vpn.marked(a));
                                if direct {
                                    vpn.options(ui, a, checked, app.en());
                                }
                                let title = if a.gateways.is_empty() {
                                    t("Brama i szczegóły karty", "Gateway and adapter details").to_string()
                                } else {
                                    format!("{}   {}", t("Bramy", "Gateways"), a.gateways.join(", "))
                                };
                                let details = egui::CollapsingHeader::new(title)
                                    .id_salt("details")
                                    .show(ui, |ui| {
                                        if !direct {
                                            vpn.options(ui, a, checked, app.en());
                                        }
                                        key_value(ui, "GUID", &a.guid);
                                        key_value(
                                            ui,
                                            "LUID / ifIndex / IPv6",
                                            &format!("{} / {} / {}", a.luid, a.index, a.v6_index),
                                        );
                                        key_value(ui, "DNS", &a.dns.join(", "));
                                        key_value(ui, "MAC", &format!("{} B", a.mac_len));
                                        key_value(
                                            ui,
                                            t("Przedział", "Compartment"),
                                            &a.compartment.to_string(),
                                        );
                                        key_value(
                                            ui,
                                            t("Dane", "Data"),
                                            if a.addresses_ok { "GetIfTable2 + GetAdaptersAddresses" } else { "GetIfTable2" },
                                        );
                                        key_value(ui, t("Odczyt", "Read"), &iso(a.at));
                                    });
                                let detail = t("Szczegóły karty", "Adapter details");
                                control_id(
                                    &details.header_response,
                                    &format!("{detail} • {}", a.name),
                                    detail,
                                );
                            });
                        });
                    }
                });
            rule(ui);
            let visible_selected = shown.iter().filter(|a| selected.contains(&a.guid)).count();
            let hidden = selected
                .len()
                .saturating_sub(visible_selected + missing.len());
            if vpn.only {
                hint(ui, t(
                    "Sprawdź zaznaczenia. Typ jest deklaracją operatora. Nexora nie nawiązuje ani nie zmienia połączeń VPN.",
                    "Review the selection. Type is supplied by the operator. Nexora does not connect or change VPNs.",
                ));
            } else {
                hint(ui, t(
                    "Filtry zmieniają widok. Zakres zapisuje się według GUID. VPN bez osobnej karty oznacz w szczegółach.",
                    "Filters affect the view. Scope is saved by GUID. For a VPN without an adapter, open adapter details.",
                ));
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled_ui(app.running.is_none(), |ui| {
                        main_button(ui, I::Check, t("Zastosuj wybór", "Apply selection"))
                    })
                    .inner
                    .clicked()
                {
                    let profile = &mut app.session.as_mut().unwrap().profile;
                    vpn.apply(&selected, profile);
                    app.options_changed();
                    return true;
                }
                if flat(ui, t("Anuluj", "Cancel")).clicked() {
                    return true;
                }
                let text = format!("{} {} / {}", t("Wybrano", "Selected"), selected.len(), cards.len());
                let count = badge(
                    ui,
                    if selected.is_empty() {
                        Tone::Note
                    } else {
                        Tone::Blue
                    },
                    &text,
                );
                control(&count, &text);
                if hidden > 0 {
                    let text = format!("{} {}", t("Wybrane poza filtrem", "Selected outside filter"), hidden);
                    let r = badge(ui, Tone::Note, &text);
                    control(&r, &text);
                }
                false
            })
            .inner
        }))
    }
    pub(super) fn profile_dialog(&mut self) {
        let t = self.tr();
        let mut pref = self.pref().clone();
        let demo = self.data().demo;
        let can_elevate = !self.testing() && !demo;
        self.popup(Layer::new(t("Profil audytu", "Audit profile"), 605., move |app, ui| {
            let en = app.en();
            ui.horizontal_wrapped(|ui| {
                for v in Profile::ALL {
                    if tab(ui, pref.profile == v, profile_title(v, en)).clicked() {
                        pref.profile = v;
                        pref.seconds = None
                    }
                }
            });
            hint(
                ui,
                match pref.profile {
                    Profile::Quick => t(
                        "Rejestr, usługi, mapa i podsumowanie.",
                        "Assets, services, map and summary.",
                    ),
                    Profile::Full => t(
                        "Polityki, ustawienia, historia, ryzyka i dokumentacja KSC.",
                        "Policies, configuration, history, risk and KSC documentation.",
                    ),
                    Profile::Acceptance => t(
                        "Projekt powykonawczy, wymagania, dowody i protokół.",
                        "As-built design, requirements, evidence and acceptance.",
                    ),
                    Profile::Ot => t(
                        "Dostępność, zależności produkcyjne i bezpieczeństwo ludzi.",
                        "Availability, production dependencies and human safety.",
                    ),
                    Profile::Custom => t(
                        "Wybierz dokumenty pełnej analizy.",
                        "Choose the documents for a full review.",
                    ),
                },
            );
            if !demo {
                hr(ui);
                let mut observe = !pref.observation_disabled;
                if check(ui, &mut observe, t("Obserwacja diagnostyczna", "Diagnostic observation")).changed() {
                    pref.observation_disabled = !observe
                }
                if observe {
                    let mut time = pref.seconds.unwrap_or(pref.profile.duration());
                    ui.horizontal_wrapped(|ui| {
                        overline(ui, t("Okno w sekundach", "Window in seconds"));
                        let r = ui.add(egui::DragValue::new(&mut time).range(1..=3600));
                        control_id(&r, t("Okno w sekundach", "Window in seconds"), "audit.seconds");
                        if r.changed() {
                            pref.seconds = Some(time)
                        }
                        if link(ui, t("Czas domyślny", "Default time")).clicked() {
                            pref.seconds = None
                        }
                        badge(ui, Tone::Neutral, "64 MiB");
                    });
                    message(ui, Tone::Blue, t(
                        "Pomiar liczników i, przy potwierdzonym zakresie, zminimalizowanych metadanych. Bez zapisu surowego ruchu. Przy braku uprawnień pozostają liczniki.",
                        "Counters and, if scope is confirmed, minimised metadata. Raw traffic is not stored. Counters remain available without elevated access.",
                    ));
                    let r = ui
                        .add_enabled_ui(can_elevate, |ui| {
                            check(ui, &mut pref.allow_elevation, t(
                                "Zezwól na pytanie o UAC dla PktMon przy następnym audycie",
                                "Allow a PktMon UAC prompt for the next audit",
                            ))
                        })
                        .inner;
                    if !can_elevate {
                        r.on_disabled_hover_text(t(
                            "Niedostępne w teście pasywnym.",
                            "Unavailable during passive validation.",
                        ));
                    }
                } else {
                    hint(ui, t(
                        "Pozostają lokalne tablice Windows i przypisane źródła.",
                        "Local Windows tables and assigned sources remain available.",
                    ));
                }
            } else {
                message(ui, Tone::Blue, t(
                    "Przeliczenie z zachowaniem czasu historycznej obserwacji DEMO.",
                    "Recompute using the original DEMO observation time.",
                ));
            }
            hr(ui);
            overline(ui, t("Raporty profilu", "Profile reports"));
            if pref.profile == Profile::Custom {
                for k in reports::Kind::ALL {
                    let mut chosen = pref.custom_reports.iter().any(|c| c == k.code());
                    if check(ui, &mut chosen, library::kind_title(k, en)).changed() {
                        pref.custom_reports.retain(|c| c != k.code());
                        if chosen {
                            pref.custom_reports.push(k.code().into())
                        }
                    }
                }
            } else {
                wrap(
                    ui,
                    run::reports_for(&pref)
                        .into_iter()
                        .map(|k| library::kind_title(k, en))
                        .collect::<Vec<_>>()
                        .join("   /   "),
                );
            }
            let valid = pref.profile != Profile::Custom || !pref.custom_reports.is_empty();
            if !valid {
                error(ui, t("Wybierz co najmniej jeden raport.", "Choose at least one report."));
            }
            hr(ui);
            if ui
                .add_enabled_ui(valid && app.running.is_none(), |ui| {
                    main_button(ui, I::Check, t("Zastosuj profil", "Apply profile"))
                })
                .inner
                .clicked()
            {
                let s = app.session.as_mut().unwrap();
                s.profile.profile = pref.profile;
                s.profile.custom_reports = pref.custom_reports.clone();
                s.profile.seconds = pref.seconds;
                s.profile.observation_disabled = pref.observation_disabled;
                s.profile.allow_elevation = pref.allow_elevation;
                app.options_changed();
                return true;
            }
            false
        }))
    }
    pub(super) fn start_audit(&mut self, resume: bool) {
        if !resume && field(&self.data().prefs, "audit_stage") == "reports" {
            let t = self.tr();
            self.confirm(
                t("Rozpocząć kolejny audyt?", "Start another audit?"),
                t(
                    "Poprzedni audyt ma nieukończoną dokumentację. Nowy pomiar zastąpi możliwość automatycznego wznowienia. Zapisane migawki i raporty pozostaną dostępne. Wybierz Anuluj, aby wrócić i dokończyć raporty.",
                    "The previous audit has unfinished documents. Starting a new audit replaces the automatic resume point. Saved snapshots and reports remain available. Cancel to return and finish those reports.",
                ),
                t("Rozpocznij nowy audyt", "Start new audit"),
                |app| app.begin_audit(false),
            );
            return;
        }
        self.begin_audit(resume);
    }
    fn begin_audit(&mut self, resume: bool) {
        let p = self.data();
        let t = self.tr();
        let demo = p.demo;
        let mut f = self.session.as_ref().unwrap().file.clone();
        let profile = self.pref().clone();
        let mut scope = None;
        if !demo && !resume {
            if self.probe.as_ref().is_some_and(|q| !q.script.passive) {
                self.alert(
                    Tone::Bad,
                    "Tryb UI bez lokalnego odczytu. Włącz odrębny test pasywny.",
                );
                return;
            }
            match run::freeze(&profile, &self.devices.adapters, self.testing()) {
                Ok(v) => scope = Some(v),
                Err(e) => {
                    self.fail(e);
                    self.choose_adapters();
                    return;
                }
            }
        }
        let en = self.en();
        if !resume {
            let local = &mut self.session.as_mut().unwrap().profile;
            local.allow_elevation = false;
            local.vpn_sites.clear();
            local.online.clear_vpn_approval();
        }
        self.outcome = None;
        let new = self.work(
            Job::Audit,
            t("Audyt obiektu", "Site audit"),
            true,
            move |work| {
                let mut p = (*p).clone();
                let progress = |p| work.tick(p);
                let save = |p: &Project| f.flush(p, true);
                let outcome = if resume {
                    run::resume_reports(&mut p, &profile, &work.control, progress, save)
                } else if demo {
                    run::training(&mut p, &profile, &work.control, progress, save)
                } else {
                    run::execute(
                        &mut p,
                        &scope.context("Brak zakresu.")?,
                        &profile,
                        &work.control,
                        progress,
                        save,
                    )
                };
                let export = outcome
                    .as_ref()
                    .ok()
                    .filter(|o| !o.cancelled && o.completed)
                    .map(|o| f.post_audit(&p, o));
                let idx = Index::prepare(&p, en);
                Ok((Arc::new(p), Arc::new(idx), f, outcome, export))
            },
            move |app, (p, index, file, out, export)| {
                if let Some(s) = &mut app.session {
                    s.data = p;
                }
                app.idx = index;
                app.written(file);
                if app
                    .dialog
                    .last()
                    .is_some_and(|d| d.title == t("Postęp zadania", "Task progress"))
                {
                    app.dialog.pop();
                }
                match out {
                    Ok(mut v) => {
                        if let Some(Err(e)) = export {
                            v.warnings.push(e.to_string());
                            v.failed += 1;
                        }
                        app.outcome = Some(v);
                        if !app.closing {
                            app.go(Page::Home)
                        }
                    }
                    Err(e) => app.fail(e),
                }
            },
        );
        if new {
            self.busy_detail()
        }
    }
}
