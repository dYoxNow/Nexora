use super::*;
use audit::rules;

impl App {
    pub(super) fn results(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        let idx = self.idx.clone();
        surface(ui, 15, |ui| {
            subtabs(
                ui,
                &mut self.audits.results,
                &[
                    t("Ustalenia", "Findings"),
                    t("Wnioski O&M", "Operations insights"),
                    t("Wskaźniki", "Metrics"),
                    t("Zewnętrzne", "Imported findings"),
                ],
            );
            match self.audits.results {
                0 => {
                    let mut stats = [0usize; 6];
                    for id in idx.ids("finding") {
                        if let Some(ix) = forms::RESULT
                            .iter()
                            .position(|v| v.0 == p.data.records[id].get("result"))
                        {
                            stats[ix] += 1
                        }
                    }
                    if idx.count("finding") > 0 {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = vec2(8., 4.);
                            let f = self.audits.filter("finding");
                            for (i, (code, pl, eng)) in forms::RESULT.iter().enumerate() {
                                let title = format!("{}   {}", state_title(code, en), stats[i]);
                                let ic = match *code {
                                    "PASS" => I::Check,
                                    "FAIL" => I::Warn,
                                    "PARTIAL" => I::Flag,
                                    _ => I::Info,
                                };
                                if chip(ui, f.status == *code, ic, &title)
                                    .on_hover_text(t(pl, eng))
                                    .clicked()
                                {
                                    f.discrepancies = false;
                                    if f.status == *code {
                                        f.status.clear()
                                    } else {
                                        f.status = code.to_string()
                                    }
                                }
                            }
                        });
                        hint(
                            ui,
                            t(
                                "Statusy opisują wynik kontroli w chwili audytu. Zaktualizowane dowody uwzględni kolejny audyt.",
                                "Results reflect the audit cutoff. New evidence is assessed in the next audit.",
                            ),
                        );
                    } else {
                        hint(
                            ui,
                            t(
                                "Ocena reguł i wymagań jest dostępna po audycie Pełnym, Odbiorowym, OT lub Własnym.",
                                "Run Full, Acceptance, OT or Custom to review controls and requirements.",
                            ),
                        );
                    }
                    self.records_panel(ui, p, "finding", "finding", "");
                    ui.horizontal_wrapped(|ui| {
                        if small(ui, I::Flag, t("Uzupełnij braki", "Review gaps")).clicked() {
                            self.gap_list()
                        }
                        if small(ui, I::Sheet, t("Katalog reguł", "Rule catalogue")).clicked() {
                            self.rule_browser("")
                        }
                        if small(ui, I::History, t("Archiwum ustaleń", "Archived findings"))
                            .clicked()
                        {
                            self.view_section("archived")
                        }
                    });
                }
                1 => {
                    hint(
                        ui,
                        t(
                            "Otwórz wniosek, aby poznać okno, liczebność, ograniczenia i następny krok. Cisza w miejscu pomiaru nie dowodzi awarii urządzenia.",
                            "Open a finding for the time window, sample count, limitations and next step. Silence at one observation point cannot establish device failure.",
                        ),
                    );
                    self.records_panel(ui, p, "insight", "insight", "");
                }
                2 => {
                    ui.horizontal_wrapped(|ui| {
                        if small(ui, I::Edit, t("Podstawa oceny", "Assessment scope")).clicked() {
                            self.inventory_scope("coverage", 0)
                        }
                        if small(ui, I::Add, t("Dodaj podstawę", "Declare scope")).clicked() {
                            self.new_record("coverage", None)
                        }
                        if small(ui, I::Flag, t("Uzupełnij braki", "Review gaps")).clicked() {
                            self.gap_list()
                        }
                    });
                    hint(
                        ui,
                        t(
                            "Wszystkie wpisy mają jednakową wagę. Wymagany jest wiarygodny mianownik i co najmniej 70% pokrycia. Ryzyko pokazuje najwyższą ocenę.",
                            "Equal weights. Results require a reliable denominator and at least 70% coverage. Risk shows the largest score.",
                        ),
                    );
                    for m in &idx.measures {
                        rule(ui);
                        ui.horizontal_wrapped(|ui| {
                            label(ui, m.metric.title(en), 16., true, colors(ui).ink);
                            badge(
                                ui,
                                if m.value.is_some() {
                                    Tone::Blue
                                } else {
                                    Tone::Neutral
                                },
                                &m.display(en),
                            );
                            if link(ui, t("Dane źródłowe", "Source data")).clicked() {
                                self.metric_source(m.metric)
                            }
                        });
                        wrap(ui, m.metric.rule(en));
                        hint(ui, m.detail(en));
                    }
                }
                _ => {
                    hint(
                        ui,
                        t(
                            "Dostarczone ustalenia pozostają odrębne od oceny własnej.",
                            "Imported findings are kept separate from local assessments.",
                        ),
                    );
                    self.records_panel(ui, p, "external_finding", "external_finding", "");
                }
            }
        });
    }
    pub(in crate::desktop) fn metric_source(&mut self, m: metrics::Metric) {
        use metrics::Metric::*;
        match m {
            Risk => self.audit_area(Area::Risk),
            Links => self.map_links(View::Physical),
            Freshness | Inventory => self.inventory_scope("asset", 0),
            Standard => {
                self.audits.policy = 4;
                self.audit_area(Assurance)
            }
            Coverage | Security => self.findings(false),
        }
    }
    pub(super) fn security(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        surface(ui, 15, |ui| {
            subtabs(
                ui,
                &mut self.audits.policy,
                &[
                    t("Ochrona routera", "Router security"),
                    "Internet",
                    t("Konfiguracje", "Configurations"),
                    "KSC",
                    t("Wzorce", "Baselines"),
                    t("Wymagania", "Requirements"),
                    t("Wyjątki", "Exceptions"),
                    t("Dowody", "Evidence"),
                ],
            );
            match self.audits.policy {
                0 => {
                    ui.horizontal_wrapped(|ui| {
                        if small(
                            ui,
                            I::Flag,
                            t("Potwierdzenia dla IT", "IT evidence requests"),
                        )
                        .clicked()
                        {
                            self.requests_for_it()
                        }
                        if small(
                            ui,
                            I::Source,
                            t("Konfiguracje routerów", "Router configurations"),
                        )
                        .clicked()
                        {
                            self.audits.policy = 2
                        }
                        if small(ui, I::Sheet, t("Reguły routera", "Router controls")).clicked() {
                            self.rule_browser("router")
                        }
                    });
                    hint(
                        ui,
                        t(
                            "Oddziel ruch do routera, z routera i tranzyt. Ustawienia opisują konfigurację. Potwierdzenie osiągalności wymaga niezależnego dowodu.",
                            "Separate traffic to, from and through a router. Reachability needs independent evidence.",
                        ),
                    );
                    self.records_panel(ui, p, "finding", "router", "router");
                }
                1 => {
                    let host = &self.pref().online;
                    let enabled = host.check_enabled && !p.demo;
                    let contact = if host.check_host.is_empty() {
                        format!(
                            "Cloudflare   /   {}    •    {}",
                            system::online::CF_HOST,
                            system::online::CF_V4
                        )
                    } else {
                        format!("{}   •   {}", host.check_host, host.check_addr)
                    };
                    ui.horizontal_wrapped(|ui| {
                        badge(
                            ui,
                            if enabled { Tone::Note } else { Tone::Neutral },
                            if enabled {
                                t("HTTPS włączony", "HTTPS enabled")
                            } else {
                                t("HTTPS wyłączony", "HTTPS off")
                            },
                        );
                        if link(ui, &contact).clicked() {
                            self.connection_tab = 0;
                            self.go(Page::Integrations)
                        }
                        if small(ui, I::Router, t("Wyjścia WAN", "WAN exits")).clicked() {
                            self.inventory_scope("wan", 0)
                        }
                        if small(ui, I::Globe, t("Ustaw punkt HTTPS", "Configure HTTPS")).clicked()
                        {
                            self.connection_tab = 0;
                            self.go(Page::Integrations)
                        }
                    });
                    hint(
                        ui,
                        t(
                            "Rozwiń wiersz, aby porównać stan zaobserwowany, dozwolony i wymagany. Sukces HTTPS dotyczy jednego celu z konkretnej karty laptopa.",
                            "Open a row to compare observed, permitted and required states. A successful HTTPS check covers one endpoint from one local interface.",
                        ),
                    );
                    self.review_filter(ui, p, "internet", "internet", "");
                    let ids = self.audits.visible("internet");
                    if ids.is_empty() {
                        self.review_rows(ui, p, "internet", "internet");
                        return;
                    }
                    let c = colors(ui);
                    let wide = ui.available_width() > 780.;
                    let h = if wide { 81. } else { 139. };
                    if wide {
                        ui.columns(4, |cols| {
                            for (col, key) in cols.iter_mut().zip([
                                t("Karta i zakres", "Interface and scope"),
                                t("Zaobserwowano", "Observed"),
                                t("Dozwolone", "Allowed"),
                                t("Wymagane", "Required"),
                            ]) {
                                overline(col, key);
                            }
                        });
                    }
                    let mut chosen = None;
                    ScrollArea::vertical()
                        .id_salt("network-facts")
                        .max_height(
                            (ui.ctx().content_rect().height() - ui.cursor().min.y - 82.).max(236.),
                        )
                        .show_rows(ui, h, ids.len(), |ui, range| {
                            for ix in range {
                                let id = ids[ix];
                                let entry = &p.data.records[&id];
                                let slice = self.audits.slices.get_mut("internet").unwrap();
                                let selected = slice.selected.contains(&id);
                                ui.horizontal(|ui| {
                                    let mut checked = selected;
                                    let mark = ui.add(egui::Checkbox::without_text(&mut checked));
                                    named(
                                        &mark,
                                        &format!("{}  /  {}", t("Zaznacz", "Select"), entry.name()),
                                    );
                                    if mark.changed() {
                                        if checked {
                                            slice.selected.insert(id);
                                        } else {
                                            slice.selected.remove(&id);
                                        }
                                    }
                                    let b = row(ui, h, entry.name(), selected);
                                    let rect = b.rect;
                                    let painter = ui.painter();
                                    let x = rect.left() + 6.;
                                    let y = rect.top();
                                    let w = rect.width() / if wide { 4. } else { 1. };
                                    let lines = [
                                        (entry.name(), entry.get("zone")),
                                        (entry.get("observed"), state_title(state(entry), en)),
                                        (entry.get("allowed"), entry.get("exit")),
                                        (entry.get("required"), entry.get("status")),
                                    ];
                                    let mut tooltip = vec![];
                                    for (i, (first, second)) in lines.into_iter().enumerate() {
                                        tooltip.push(join(&[first, second]));
                                        let top = if i == 0 {
                                            c.accent
                                        } else if i == 1 && state(entry) == "TARGET_ONLY" {
                                            c.ok
                                        } else {
                                            c.ink
                                        };
                                        if wide {
                                            text(
                                                painter,
                                                pos2(x + i as f32 * w, y + 26.),
                                                if first.is_empty() { "—" } else { first },
                                                bold(14.),
                                                top,
                                                w - 19.,
                                            );
                                            text(
                                                painter,
                                                pos2(x + i as f32 * w, y + 50.),
                                                second,
                                                font(12.5),
                                                c.dim,
                                                w - 19.,
                                            );
                                        } else {
                                            let tag = [
                                                "",
                                                t("Zaobserwowano", "Observed"),
                                                t("Dozwolone", "Allowed"),
                                                t("Wymagane", "Required"),
                                            ][i];
                                            text(
                                                painter,
                                                pos2(x, y + 20. + i as f32 * 32.),
                                                &join(&[tag, first, second]),
                                                bold(13.),
                                                top,
                                                w - 18.,
                                            );
                                        }
                                    }
                                    painter.hline(
                                        rect.x_range(),
                                        rect.bottom(),
                                        Stroke::new(1.0_f32, c.line),
                                    );
                                    if b.on_hover_text(tooltip.join("\n")).clicked() {
                                        chosen = Some(id)
                                    }
                                });
                            }
                        });
                    if let Some(id) = chosen {
                        self.inspect(id)
                    }
                }
                2 => {
                    hint(
                        ui,
                        t(
                            "Obsługiwane są rozpoznane fragmenty zanonimizowanych eksportów. Wskaż urządzenie i zweryfikuj zakres, pochodzenie oraz wersję.",
                            "Recognised statements from redacted exports only. Assign a device and confirm coverage, source and version.",
                        ),
                    );
                    ui.horizontal_wrapped(|ui| {
                        if small(
                            ui,
                            I::Import,
                            t("Wczytaj konfigurację", "Load configuration"),
                        )
                        .clicked()
                        {
                            self.import_dialog(Vec::new())
                        }
                        if small(
                            ui,
                            I::Clock,
                            t("Kopie i odtwarzanie", "Backup and recovery"),
                        )
                        .clicked()
                        {
                            self.inventory_scope("recovery", 0)
                        }
                        if small(ui, I::Live, t("Logi i alarmy", "Logs and alerts")).clicked() {
                            self.inventory_scope("monitor", 0)
                        }
                    });
                    self.records_panel(ui, p, "config", "config", "");
                }
                3 => {
                    message(
                        ui,
                        Tone::Note,
                        t(
                            "Wsparcie dokumentacji KSC. Ustal podmiot, usługę, kwalifikację, wyjątki i prawo na dzień audytu. Wynik nie jest certyfikatem ani audytem ustawowym.",
                            "KSC documentation support. Verify the entity, service, applicability, exceptions and current law. This is neither certification nor a statutory audit.",
                        ),
                    );
                    ui.horizontal_wrapped(|ui| {
                        for s in ["entity", "jurisdiction", "document", "public"] {
                            if small(ui, I::Assets, catalog::title(s, en)).clicked() {
                                self.inventory_scope(s, 0)
                            }
                        }
                        if small(ui, I::Eye, t("Podgląd wykazu", "Review public list")).clicked() {
                            self.review_public()
                        }
                        if small(ui, I::Sheet, t("Reguły KSC", "KSC controls")).clicked() {
                            self.rule_browser("ksc")
                        }
                    });
                    hint(
                        ui,
                        format!(
                            "{}   {}    /    {}",
                            t("Wersja katalogu", "Catalogue version"),
                            rules::VERSION,
                            t(
                                "Późniejsze zmiany wymagają potwierdzenia.",
                                "Later changes require confirmation."
                            )
                        ),
                    );
                    self.records_panel(ui, p, "finding", "ksc", "ksc");
                }
                4 => {
                    ui.horizontal_wrapped(|ui| {
                        if small(ui, I::Add, t("Nowy wzorzec", "New baseline")).clicked() {
                            self.new_record("standard", None)
                        }
                        if small(ui, I::Metric, t("Wyniki porównania", "Comparison results"))
                            .clicked()
                        {
                            self.audits.set(
                                "finding",
                                Filter {
                                    group: "standard".to_string(),
                                    ..Default::default()
                                },
                            );
                            self.audits.results = 0;
                            self.audit_area(Results)
                        }
                        if small(ui, I::Link, t("Dozwolona komunikacja", "Permitted traffic"))
                            .clicked()
                        {
                            self.inventory_scope("allowed", 0)
                        }
                    });
                    hint(
                        ui,
                        t(
                            "Zapisz wersję, zakres, pole, porównanie, oczekiwaną wartość i źródło decyzji właściciela. Zatwierdzenie wymaga ręcznego przeglądu.",
                            "Provide a version, scope, field, comparison, expected value and owner's evidence. Approval is manual.",
                        ),
                    );
                    self.records_panel(ui, p, "standard", "standard", "");
                }
                choice => {
                    let key = match choice {
                        5 => "requirement",
                        6 => "exception",
                        _ => "evidence",
                    };
                    ui.horizontal_wrapped(|ui| {
                        if small(ui, I::Add, t("Dodaj wpis", "Add entry")).clicked() {
                            self.new_record(key, None)
                        }
                        if choice == 5
                            && small(
                                ui,
                                I::Bookmark,
                                t("Przykładowe polityki", "Sample policies"),
                            )
                            .clicked()
                        {
                            self.org_examples()
                        }
                        if small(ui, I::Sheet, t("Katalog reguł", "Rule catalogue")).clicked() {
                            self.rule_browser("")
                        }
                    });
                    hint(
                        ui,
                        match choice {
                            5 => t(
                                "Oddziel decyzje organizacji od zapisów umownych i prawnych. Ustal wersję i okres obowiązywania.",
                                "Keep organisational policies separate from contractual and legal requirements. Set a version and validity period.",
                            ),
                            6 => t(
                                "Zapisz uzasadnienie, działania kompensacyjne, zatwierdzenie i termin wygaśnięcia.",
                                "Record the reason, compensating controls, approval and expiry.",
                            ),
                            _ => t(
                                "Powiąż dowód z regułą, podmiotem i urządzeniem. Tu widzisz deklaracje recenzentów. Wynik audytu po sprawdzeniu dat, zakresu i uzasadnienia znajdziesz w Ustaleniach.",
                                "Link evidence to a control, entity and device. This view lists reviewer declarations. See Findings for assessed results after scope, date and reason checks.",
                            ),
                        },
                    );
                    self.records_panel(ui, p, key, key, "");
                }
            }
        });
    }
}

impl App {
    fn org_examples(&mut self) {
        let t = self.tr();
        let mut domain = forms::scope_default(self);
        self.popup(Layer::new(t("Przykładowe polityki do przeglądu", "Sample policies for review"), 575., move |app, ui| {
            message(ui, Tone::Note, t(
                "Przykłady nie są aktywne. Przed zatwierdzeniem właściciel musi ustalić treść, okres i zastosowanie.",
                "These examples are inactive. The owner must determine wording, period and applicability before approval.",
            ));
            for (name, what, how) in templates::POLICY_EXAMPLES {
                label(ui, name, 14.5, true, colors(ui).ink);
                wrap(ui, what);
                hint(ui, how);
                hr(ui);
            }
            field_line(ui, t("Domena lub zakres", "Domain or scope"), &mut domain);
            if ui
                .add_enabled_ui(!domain.trim().is_empty() && app.running.is_none(), |ui| {
                    main_button(ui, I::Add, t("Dodaj propozycje", "Add proposals"))
                })
                .inner
                .clicked()
            {
                let scope = domain.trim().to_owned();
                app.edit(
                    t("Dodawanie propozycji", "Adding proposals"),
                    true,
                    move |p| {
                        catalog::validate_field("domain", &scope, false)?;
                        templates::propose(p, &scope)
                    },
                    move |app, n| {
                        app.dialog.pop();
                        app.alert(Tone::Good, format!("{}  {n}", t("Dodano", "Added")));
                    },
                );
            }
            false
        }))
    }
    fn requests_for_it(&mut self) {
        let t = self.tr();
        let en = self.en();
        let p = self.data();
        let ids = self
            .idx
            .ids("finding")
            .iter()
            .copied()
            .filter(|id| {
                let r = &p.data.records[id];
                r.get("group") == "router" && !matches!(state(r), "PASS" | "NOT_APPLICABLE")
            })
            .collect::<Vec<_>>();
        self.drawer(Layer::new(t("Potwierdzenia dla IT", "IT evidence requests"), 514., move |app, ui| {
            let p = app.data();
            if ids.is_empty() {
                message(ui, Tone::Neutral, t(
                    "Brak otwartych pozycji w wynikach routera. Sprawdź profil i zakres aktywów.",
                    "No unresolved router items in this audit. Check profile and inventory scope.",
                ));
                if btn(ui, I::Sheet, t("Reguły routera", "Router controls")).clicked() {
                    app.rule_browser("router")
                }
                return false;
            }
            hint(ui, t(
                "Poproś o zakres, datę i wersję ustawień po redakcji sekretów oraz potwierdzenie administratora.",
                "Request scope, date, redacted settings and evidence from the administrator.",
            ));
            if small(ui, I::Export, t("Eksportuj wymagania dla IT", "Export IT requests")).clicked() {
                app.export_rows("finding", ids.clone())
            }
            let mut clicked = None;
            for id in &ids {
                let Some(r) = p.data.records.get(id) else {
                    continue;
                };
                hr(ui);
                let name = join(&[r.get("id"), r.get("device"), r.name()]);
                wrap(ui, &name);
                key_value(ui, t("Wymagany dowód", "Required evidence"), r.get("required"));
                key_value(ui, t("Ponowna kontrola", "Recheck"), r.get("retest"));
                ui.horizontal_wrapped(|ui| {
                    badge(ui, inspect::tone(state(r)), state_title(state(r), en));
                    if link(ui, t("Otwórz ustalenie", "Open finding")).clicked() {
                        clicked = Some(*id)
                    }
                    if small(ui, I::Task, t("Utwórz zadanie", "Create task")).clicked() {
                        app.record_form(related(r, "task"), true)
                    }
                });
            }
            if let Some(id) = clicked {
                app.inspect(id)
            }
            false
        }))
    }
    fn rule_browser(&mut self, group: &'static str) {
        let t = self.tr();
        let en = self.en();
        let mut term = String::new();
        self.drawer(Layer::new(
            t("Katalog reguł", "Rule catalogue"),
            557.,
            move |app, ui| {
                hint(
                    ui,
                    format!(
                        "{}   /   {}  {}",
                        rules::VERSION,
                        t("Sprawdzono", "Verified"),
                        rules::VERIFIED
                    ),
                );
                search(
                    ui,
                    &mut term,
                    t("Szukaj reguły lub podstawy", "Find control or reference"),
                    ui.available_width(),
                );
                let q = term.to_lowercase();
                let p = app.data();
                let mut items = rules::RULES
                    .iter()
                    .filter(|r| group.is_empty() || group == r.group)
                    .cloned()
                    .collect::<Vec<_>>();
                if group.is_empty() {
                    items.extend(p.data.rows("requirement").map(rules::Rule::from_record));
                }
                items.retain(|rule| {
                    q.is_empty() || rule.data().values().any(|s| s.to_lowercase().contains(&q))
                });
                badge(ui, Tone::Blue, &items.len().to_string());
                for rule in &items {
                    let name = join(&[&rule.code, &rule.name]);
                    let button = row(ui, 54., &name, false);
                    let c = colors(ui);
                    let r = button.rect;
                    text(
                        ui.painter(),
                        r.min + vec2(8., 16.),
                        &name,
                        bold(14.5),
                        c.ink,
                        r.width() - 20.,
                    );
                    text(
                        ui.painter(),
                        r.min + vec2(8., 38.),
                        &join(&[&rule.category, &rule.basis]),
                        font(13.),
                        c.dim,
                        r.width() - 20.,
                    );
                    if button.on_hover_text(&name).clicked() {
                        let item = rule.clone();
                        app.drawer(Layer::new(name, 557., move |app, ui| {
                            let data = item.data();
                            label(ui, &item.name, 16., true, colors(ui).ink);
                            badge(
                                ui,
                                if item.valid(now()) {
                                    Tone::Blue
                                } else {
                                    Tone::Note
                                },
                                &item.category,
                            );
                            for k in [
                                "id",
                                "version",
                                "basis",
                                "reference",
                                "verified",
                                "valid_from",
                                "valid_to",
                                "scope",
                                "applicability",
                                "required",
                                "required_fields",
                                "test",
                                "recommendation",
                                "owner",
                                "due",
                                "retest",
                            ] {
                                key_value(ui, catalog::label(k, en), field(&data, k));
                            }
                            if small(
                                ui,
                                I::Audit,
                                t("Wyniki tej reguły", "Results for this rule"),
                            )
                            .clicked()
                            {
                                app.list(
                                    &item.name,
                                    app.data()
                                        .data
                                        .rows("finding")
                                        .filter(|r| r.get("id") == item.code)
                                        .map(|r| r.id)
                                        .collect(),
                                );
                            }
                            false
                        }))
                    }
                }
                false
            },
        ))
    }
    pub(in crate::desktop) fn audit_links(&mut self, ui: &mut Ui, r: &Record) {
        let t = self.tr();
        let en = self.en();
        match r.section.as_str() {
            "finding" | "insight" | "external_finding" | "internet" | "risk" | "change" => {
                ui.horizontal_wrapped(|ui| {
                    if small(ui, I::Task, t("Utwórz zadanie", "Create task")).clicked() {
                        self.record_form(related(r, "task"), true)
                    }
                    if r.section == "finding" && !r.get("id").is_empty() {
                        if small(ui, I::Clip, t("Dowód do oceny", "Submit evidence")).clicked() {
                            self.record_form(related(r, "evidence"), true)
                        }
                        if small(ui, I::History, t("Wyjątek", "Exception")).clicked() {
                            self.record_form(related(r, "exception"), true)
                        }
                    }
                    if r.section == "internet"
                        && small(ui, I::Add, t("Opisz wyjście WAN", "Add WAN policy")).clicked()
                    {
                        let mut raw = Record::new("wan", &r.domain, Fields::new());
                        for k in ["name", "scope", "guid", "family_ip", "zone"] {
                            raw.data.insert(k.into(), r.get(k).into());
                        }
                        raw.refs.insert(r.id);
                        self.record_form(raw, true)
                    }
                    if r.section == "change"
                        && let Ok(id) = r.get("original_id").parse::<Id>()
                        && inspect::item(&self.data(), id).is_some()
                        && small(ui, I::History, t("Bieżący wpis", "Current entry")).clicked()
                    {
                        self.inspect(id)
                    }
                });
                if r.section == "insight" {
                    if let Ok(id) = r.get("baseline_snapshot").parse::<Id>() {
                        if self.data().snapshots.iter().any(|s| s.id == id) {
                            if small(
                                ui,
                                I::History,
                                t("Migawka odniesienia", "Reference snapshot"),
                            )
                            .clicked()
                            {
                                self.snapshot_panel(id);
                            }
                        } else {
                            hint(
                                ui,
                                t(
                                    "Migawka odniesienia poza tym pakietem.",
                                    "The reference snapshot is outside this package.",
                                ),
                            );
                        }
                    }
                    for (k, key) in [
                        ("difference", t("Co zaobserwowano", "Observation")),
                        ("window", t("Na której karcie i kiedy", "Adapter and time")),
                        (
                            "significance",
                            t("Znaczenie dla eksploatacji", "Operational significance"),
                        ),
                        ("limitations", t("Co ogranicza ocenę", "Limitations")),
                        (
                            "recommendation",
                            t(
                                "Co sprawdzić w dokumentacji lub monitoringu",
                                "Next checks in records or monitoring",
                            ),
                        ),
                    ] {
                        hr(ui);
                        overline(ui, key);
                        wrap(ui, if r.get(k).is_empty() { "—" } else { r.get(k) });
                    }
                }
                if r.section == "risk"
                    && let Some((pr, im)) = metrics::risk(r)
                {
                    let score = pr * im;
                    badge(
                        ui,
                        risk_tone(score),
                        &format!(
                            "{pr} × {im}   =   {score}   /   {}",
                            metrics::risk_level(score, en)
                        ),
                    );
                }
            }
            "check" => self.check_actions(ui, r),
            "task" => self.task_actions(ui, r),
            _ => {}
        }
    }
}
fn related(r: &Record, section: &str) -> Record {
    let mut next = Record::new(
        section,
        &r.domain,
        fields([
            ("name", r.name()),
            ("owner", r.get("owner")),
            ("rule", r.get("id")),
            ("entity", r.get("entity")),
            ("scope", r.get("scope")),
        ]),
    );
    next.asset = r.asset;
    // A reference to a finding supplies context, never proof of compliance.
    if section == "task" {
        let action = if !r.get("recommendation").is_empty() {
            r.get("recommendation")
        } else if !r.get("action").is_empty() {
            r.get("action")
        } else {
            r.get("reason")
        };
        let due = if catalog::date(r.get("due")).is_some() {
            r.get("due")
        } else {
            ""
        };
        next.data.extend(fields([
            ("state", "todo"),
            ("priority", "normal"),
            ("due", due),
            ("action", action),
            ("criterion", r.get("required")),
            ("retest", r.get("retest")),
        ]));
        next.refs.insert(r.id);
    } else if section == "evidence" {
        next.data
            .insert("rule_version".into(), r.get("version").into());
        next.data.insert("result".into(), "UNKNOWN".into());
    }
    next
}
pub(super) fn risk_tone(score: u8) -> Tone {
    match score {
        1..=4 => Tone::Good,
        5..=9 => Tone::Blue,
        10..=16 => Tone::Note,
        _ => Tone::Bad,
    }
}
