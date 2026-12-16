use super::results::risk_tone;
use super::*;
use time::{Date, Month, OffsetDateTime};

impl App {
    pub(super) fn risk_view(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        surface(ui, 16, |ui| {
            ui.horizontal_wrapped(|ui| {
                if tab(
                    ui,
                    !self.audits.risk_list,
                    t("Macierz 5 × 5", "5 × 5 matrix"),
                )
                .clicked()
                {
                    self.audits.risk_list = false;
                }
                if tab(ui, self.audits.risk_list, t("Lista ryzyk", "Risk list")).clicked() {
                    self.audits.risk_list = true;
                }
                if small(ui, I::Info, t("Kryteria oceny", "Scoring criteria")).clicked() {
                    self.criteria_panel()
                }
                if small(ui, I::Add, t("Dodaj ryzyko", "Add risk")).clicked() {
                    self.new_record("risk", None)
                }
            });
            if !self.audits.risk_list {
                let cells = metrics::risk_cells(&p.data);
                let graded = cells.iter().flatten().sum::<usize>();
                let total = self.idx.count("risk");
                let pending = p.data.rows("risk").filter(|r| !r.approved).count();
                let metric = self
                    .idx
                    .measures
                    .iter()
                    .find(|m| m.metric == metrics::Metric::Risk);
                let score = metric.map(|m| m.display(en)).unwrap_or_default();
                let summary = metric.map(|m| m.detail(en)).unwrap_or_default();
                let display = |app: &mut App, ui: &mut Ui| {
                    heading(ui, t("Ryzyko obiektu", "Site risk"));
                    badge(ui, Tone::Blue, &score);
                    hint(ui, &summary);
                    hr(ui);
                    key_value(
                        ui,
                        t("Oszacowano", "Graded"),
                        &format!("{graded} / {total}"),
                    );
                    key_value(
                        ui,
                        t("Do zatwierdzenia", "Pending review"),
                        &pending.to_string(),
                    );
                    wrap(
                        ui,
                        t(
                            "Komórki pokazują wszystkie zaproponowane oceny. Wybierz pole, aby przejrzeć pozycje i ich źródła.",
                            "Cells include proposed grades. Select a cell to inspect the entries and their evidence.",
                        ),
                    );
                    if small(ui, I::Metric, t("Wszystkie wskaźniki", "All metrics")).clicked() {
                        app.audits.results = 2;
                        app.audit_area(Results)
                    }
                };
                let mut selected = None;
                let grid = |ui: &mut Ui, chosen: &mut Option<(u8, u8)>| {
                    let compact = ui.available_width() < 530.;
                    let spacing = 5.;
                    let left = if compact { 24. } else { 42. };
                    let cell_width =
                        ((ui.available_width() - left - 5. * spacing) / 5.).clamp(28., 175.);
                    let cell_h = if compact { 44. } else { 51. };
                    hint(
                        ui,
                        t(
                            "Prawdopodobieństwo ↑    /    Skutek →",
                            "Probability ↑    /    Impact →",
                        ),
                    );
                    ui.spacing_mut().item_spacing = vec2(spacing, spacing);
                    for likelihood in (1u8..=5).rev() {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(left, cell_h), Sense::hover());
                            text(
                                ui.painter(),
                                r.left_center() + vec2(4., 0.),
                                &likelihood.to_string(),
                                bold(14.5),
                                c.dim,
                                left - 6.,
                            );
                            for impact in 1u8..=5 {
                                let n = cells[usize::from(likelihood - 1)][usize::from(impact - 1)];
                                let score = likelihood * impact;
                                let (fg, bg) = pair(c, risk_tone(score));
                                let (r, b) = ui
                                    .allocate_exact_size(vec2(cell_width, cell_h), Sense::click());
                                let note = format!(
                                    "P{likelihood} × {impact}   /   {}   /   {}  {n}",
                                    metrics::risk_level(score, en),
                                    t("Pozycji", "Records")
                                );
                                named(&b, &note);
                                focus(&b, c);
                                ui.painter().rect(
                                    r,
                                    9,
                                    bg,
                                    if b.hovered() {
                                        Stroke::new(1.6_f32, fg)
                                    } else {
                                        Stroke::NONE
                                    },
                                    StrokeKind::Inside,
                                );
                                if n > 0 {
                                    let v = n.to_string();
                                    let size = bold(18.);
                                    text(
                                        ui.painter(),
                                        r.center() - vec2(width(ui, &v, size.clone()) / 2., 0.),
                                        &v,
                                        size,
                                        fg,
                                        cell_width - 4.,
                                    );
                                } else {
                                    ui.painter().circle_filled(
                                        r.center(),
                                        1.7,
                                        fg.gamma_multiply(0.65),
                                    );
                                }
                                if cell_width > 71. {
                                    text(
                                        ui.painter(),
                                        r.min + vec2(7., 11.),
                                        &score.to_string(),
                                        font(11.5),
                                        fg,
                                        20.,
                                    )
                                }
                                if b.on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(note)
                                    .clicked()
                                {
                                    *chosen = Some((likelihood, impact))
                                }
                            }
                        });
                    }
                    ui.horizontal(|ui| {
                        ui.allocate_space(vec2(left, 24.));
                        for i in 1..=5 {
                            let (r, _) =
                                ui.allocate_exact_size(vec2(cell_width, 24.), Sense::hover());
                            text(
                                ui.painter(),
                                r.center() - vec2(4., 0.),
                                &i.to_string(),
                                bold(14.),
                                c.dim,
                                20.,
                            );
                        }
                    });
                };
                if ui.available_width() > 760. {
                    let w = ui.available_width();
                    ui.horizontal_top(|ui| {
                        ui.allocate_ui_with_layout(
                            vec2(w * 0.61, 0.),
                            Layout::top_down(Align::Min),
                            |ui| grid(ui, &mut selected),
                        );
                        gap(ui, 9.);
                        ui.vertical(|ui| {
                            ui.set_width(ui.available_width());
                            display(self, ui);
                        });
                    });
                } else {
                    grid(ui, &mut selected);
                    rule(ui);
                    display(self, ui)
                }
                if selected.is_some() {
                    self.audits.set(
                        "risk",
                        Filter {
                            cell: selected,
                            ..Default::default()
                        },
                    );
                    self.audits.risk_list = true;
                }
                ui.horizontal_wrapped(|ui| {
                    for (score, range) in [(1, "1–4"), (5, "5–9"), (10, "10–16"), (17, "17–25")]
                    {
                        badge(
                            ui,
                            risk_tone(score),
                            &format!("{range}   {}", metrics::risk_level(score, en)),
                        );
                    }
                });
            } else {
                self.records_panel(ui, p, "risk", "risk", "")
            }
        })
    }
    fn criteria_panel(&mut self) {
        let t = self.tr();
        let en = self.en();
        self.drawer(Layer::new(t("Kryteria oceny", "Scoring criteria"), 476., move |_, ui| {
            wrap(ui, t(
                "Ocena to iloczyn prawdopodobieństwa i skutku. Uwzględnij ekspozycję, wpływ na sterowanie, produkcję i bezpieczeństwo ludzi.",
                "Multiply probability by impact. Consider exposure, control, production and people.",
            ));
            for (title, criteria) in [
                (t("Prawdopodobieństwo", "Probability"), metrics::PROBABILITY),
                (t("Skutek", "Impact"), metrics::IMPACT),
            ] {
                rule(ui);
                heading(ui, title);
                for (i, (pl, eng)) in criteria.iter().enumerate() {
                    wrap(ui, format!("{}     {}", i + 1, if en { eng } else { pl }));
                }
            }
            hint(ui, t(
                "Ocena obiektu wymaga zatwierdzonego zakresu i odpowiedniego pokrycia. Brak danych nie zmniejsza skutku.",
                "A site-level score needs approved scope and coverage. Missing data does not lower impact.",
            ));
            false
        }))
    }
    pub(super) fn check_view(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        surface(ui, 15, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, name) in [
                    t("Lista sprawdzeń", "Checklist"),
                    t("Szablony", "Templates"),
                ]
                .into_iter()
                .enumerate()
                {
                    if tab(ui, self.audits.checks == i, name).clicked() {
                        self.audits.checks = i
                    }
                }
                if small(ui, I::Add, t("Nowy przegląd", "New inspection")).clicked() {
                    self.template_picker("pv")
                }
                if small(ui, I::Edit, t("Pojedyncze sprawdzenie", "Single check")).clicked() {
                    self.new_record("check", None)
                }
            });
            if self.audits.checks == 0 {
                hint(
                    ui,
                    t(
                        "Gwiazdka przy wyniku oznacza brak zatwierdzenia. Otwórz czynność, aby wpisać odpowiedź, dodać dowód, przypisać zadanie lub powtórzyć sprawdzenie.",
                        "A star denotes a pending review. Open an action to enter a response, attach evidence, assign follow-up or run a recheck.",
                    ),
                );
                self.review_filter(ui, p, "check", "check", "");
                let visible = self.audits.visible("check");
                let approved = visible
                    .iter()
                    .filter(|id| p.data.records[id].approved)
                    .count();
                let passed = visible
                    .iter()
                    .filter(|id| {
                        let a = &p.data.records[id];
                        a.approved && state(a) == "PASS"
                    })
                    .count();
                ui.horizontal_wrapped(|ui| {
                    badge(
                        ui,
                        Tone::Blue,
                        &format!(
                            "{}  {approved} / {}",
                            t("Zatwierdzone", "Approved"),
                            visible.len()
                        ),
                    );
                    badge(
                        ui,
                        if passed > 0 {
                            Tone::Good
                        } else {
                            Tone::Neutral
                        },
                        &format!("PASS   {passed}"),
                    );
                    if small(ui, I::Flag, t("Brakujące dowody", "Missing evidence")).clicked() {
                        self.gap_list_with_rule("CHECK")
                    }
                });
                self.review_rows(ui, p, "check", "check");
            } else {
                hint(
                    ui,
                    t(
                        "Każdy szablon tworzy zestaw niezależnych sprawdzeń. Przeglądy i odpowiedzi pozostają w rejestrze.",
                        "Each template creates separate checks. Previous rounds and answers are retained.",
                    ),
                );
                if small(
                    ui,
                    I::Bookmark,
                    t("Własne pozycje szablonów", "Custom template items"),
                )
                .clicked()
                {
                    self.inventory_scope("template", 0)
                }
                for (key, pl, english) in templates::TYPES {
                    let n = templates::items(&p.data, key).len();
                    let count = p
                        .data
                        .rows("check")
                        .filter(|r| r.get("group") == key)
                        .count();
                    let title = if en { english } else { pl };
                    let r = row(ui, 54., title, false);
                    let c = colors(ui);
                    let rect = r.rect;
                    icon(
                        ui.painter(),
                        I::Sheet,
                        rect.left_center() + vec2(17., 0.),
                        18.,
                        c.accent,
                    );
                    text(
                        ui.painter(),
                        rect.min + vec2(37., 16.),
                        title,
                        bold(14.5),
                        c.ink,
                        rect.width() - 67.,
                    );
                    text(
                        ui.painter(),
                        rect.min + vec2(37., 37.),
                        &format!(
                            "{}  {n}   /   {}  {count}",
                            t("W szablonie", "In template"),
                            t("W rejestrze", "In register")
                        ),
                        font(13.),
                        c.dim,
                        rect.width() - 67.,
                    );
                    icon(
                        ui.painter(),
                        I::Right,
                        rect.right_center() - vec2(14., 0.),
                        16.,
                        c.dim,
                    );
                    if r.clicked() {
                        self.template_picker(key)
                    }
                }
            }
        })
    }
    fn template_picker(&mut self, initial: &str) {
        let t = self.tr();
        let en = self.en();
        let p = self.data();
        let mut group = initial.to_owned();
        let mut domain = forms::scope_default(self);
        let mut target = None;
        let mut term = String::new();
        let mut round = format!("{} {}", t("Przegląd", "Inspection"), day(now()));
        let mut inspect_items = false;
        self.popup(Layer::new(t("Nowy przegląd", "New inspection"), 604., move |app, ui| {
            ui.horizontal_wrapped(|ui| {
                for (key, pl, english) in templates::TYPES {
                    if tab(ui, key == group, t(pl, english)).clicked() {
                        group = key.to_owned()
                    }
                }
            });
            hr(ui);
            let items = templates::items(&p.data, &group);
            ui.horizontal_wrapped(|ui| {
                badge(
                    ui,
                    Tone::Blue,
                    &format!("{}  {}", t("Czynności", "Checks"), items.len()),
                );
                if link(
                    ui,
                    if inspect_items {
                        t("Ukryj czynności", "Hide checks")
                    } else {
                        t("Pokaż czynności", "Show checks")
                    },
                )
                .clicked()
                {
                    inspect_items = !inspect_items
                }
            });
            if inspect_items {
                ScrollArea::vertical()
                    .id_salt("templates")
                    .max_height(207.)
                    .show(ui, |ui| {
                        for item in &items {
                            label(
                                ui,
                                join(&[&item.id, &item.device]),
                                14.,
                                true,
                                colors(ui).ink,
                            );
                            wrap(ui, &item.action);
                            key_value(ui, t("Kryterium", "Criterion"), &item.criterion);
                            key_value(ui, t("Dowód", "Evidence"), &item.required);
                            key_value(ui, t("Gdy rozbieżne", "If discrepant"), &item.discrepancy);
                            hr(ui);
                        }
                    });
            }
            field_line(ui, t("Nazwa przeglądu", "Round name"), &mut round);
            let before = target;
            transfer::choose_asset(ui, &p, &mut target, en, &mut term);
            if before != target
                && let Some(a) = target.and_then(|id| p.data.asset(id))
            {
                domain = a.domain.clone();
            }
            if target.is_some() {
                key_value(ui, t("Domena lub zakres", "Domain or scope"), &domain);
            } else {
                field_line(ui, t("Domena lub zakres", "Domain or scope"), &mut domain);
            }
            hint(ui, t(
                "Powtórne dodanie tej samej listy w jednej rundzie pomija istniejące pozycje. Zmień nazwę, aby rozpocząć osobny przegląd.",
                "Repeated imports in the same round skip existing items. Change the round name to start another inspection.",
            ));
            let valid = !round.trim().is_empty()
                && !domain.trim().is_empty()
                && !items.is_empty()
                && app.running.is_none();
            if ui
                .add_enabled_ui(valid, |ui| main_button(ui, I::Check, t("Dodaj do sprawdzeń", "Create checks")))
                .inner
                .clicked()
            {
                let dom = domain.trim().to_owned();
                let name = round.trim().to_owned();
                let kind = group.clone();
                let filter = Filter {
                    group: kind.clone(),
                    domain: dom.clone(),
                    round: name.clone(),
                    ..Default::default()
                };
                app.edit(
                    t("Dodawanie listy", "Adding checklist"),
                    true,
                    move |p| templates::add(p, &kind, &dom, target, &name),
                    move |app, n| {
                        app.dialog.pop();
                        app.audits.checks = 0;
                        app.audits.set("check", filter);
                        if n > 0 {
                            app.alert(Tone::Good, format!("{}  {n}", t("Dodano pozycji", "Checks added")))
                        } else {
                            app.alert(Tone::Blue, t("Taka lista już istnieje.", "This checklist already exists."))
                        }
                    },
                );
            }
            false
        }));
    }
    pub(super) fn check_actions(&mut self, ui: &mut Ui, r: &Record) {
        let t = self.tr();
        let id = r.id;
        ui.horizontal_wrapped(|ui| {
            if small(ui, I::Task, t("Zleć działanie", "Assign follow-up")).clicked() {
                let mut owner = r.get("owner").to_owned();
                let mut due = r.get("due").to_owned();
                let revision = r.revision;
                self.popup(Layer::new(
                    t("Działanie po kontroli", "Follow-up task"),
                    505.,
                    move |app, ui| {
                        let p = app.data();
                        let Some(item) = p.data.records.get(&id) else {
                            return true;
                        };
                        wrap(ui, item.get("discrepancy"));
                        key_value(
                            ui,
                            t("Kryterium odbioru", "Acceptance criterion"),
                            item.get("criterion"),
                        );
                        field_line(ui, t("Odpowiedzialny", "Owner"), &mut owner);
                        forms::date_box(ui, t("Termin", "Due date"), &mut due, app.en());
                        let ok = !owner.trim().is_empty()
                            && catalog::date(&due).is_some()
                            && app.running.is_none();
                        if ui
                            .add_enabled_ui(ok, |ui| {
                                main_button(ui, I::Task, t("Utwórz zadanie", "Create task"))
                            })
                            .inner
                            .clicked()
                        {
                            let (person, date) = (owner.trim().to_owned(), due.clone());
                            app.edit(
                                t("Zapis zadania", "Creating task"),
                                true,
                                move |p| {
                                    ensure!(
                                        p.data
                                            .records
                                            .get(&id)
                                            .is_some_and(|r| r.revision == revision),
                                        "Sprawdzenie zmieniło się. Wczytaj ponownie."
                                    );
                                    templates::follow_up(p, id, &person, &date)
                                },
                                |app, id| {
                                    app.dialog.pop();
                                    app.inspect(id)
                                },
                            );
                        }
                        false
                    },
                ))
            }
            if small(ui, I::Refresh, t("Powtórz sprawdzenie", "Recheck")).clicked() {
                self.recheck(id)
            }
        });
        if !r.approved {
            badge(
                ui,
                Tone::Note,
                t("Wymaga zatwierdzenia", "Pending approval"),
            );
        }
        for k in [
            "action",
            "device",
            "criterion",
            "required",
            "answer",
            "discrepancy",
        ] {
            if !r.get(k).is_empty() {
                key_value(ui, catalog::label(k, self.en()), r.get(k));
            }
        }
    }
    fn recheck(&mut self, id: Id) {
        let t = self.tr();
        let mut name = format!("{}   {}", t("Ponowienie", "Recheck"), day(now()));
        self.popup(Layer::new(t("Powtórz sprawdzenie", "Recheck"), 496., move |app, ui| {
            hint(ui, t(
                "Nowy wpis zostanie połączony z oryginałem. Uzupełnij wynik i nowy dowód bez zmiany poprzedniej odpowiedzi.",
                "A new entry will reference the original. Enter a fresh result and new evidence.",
            ));
            field_line(ui, t("Nazwa przeglądu", "Round name"), &mut name);
            if ui
                .add_enabled_ui(!name.trim().is_empty() && app.running.is_none(), |ui| {
                    main_button(ui, I::Add, t("Dodaj sprawdzenie", "Add check"))
                })
                .inner
                .clicked()
            {
                let round = name.trim().to_owned();
                app.edit(
                    t("Ponowna kontrola", "Recheck"),
                    true,
                    move |p| templates::recheck(p, id, &round),
                    |app, key| {
                        app.dialog.pop();
                        app.edit_item(key)
                    },
                );
            }
            false
        }));
    }
}

impl App {
    pub(super) fn task_workspace(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        surface(ui, 15, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, label) in [t("Lista", "List"), "Kanban", t("Kalendarz", "Calendar")]
                    .into_iter()
                    .enumerate()
                {
                    if tab(ui, self.audits.task_view == i, label).clicked() {
                        self.audits.task_view = i
                    }
                }
                if small(ui, I::Add, t("Dodaj zadanie", "Add task")).clicked() {
                    let mut r = Record::new(
                        "task",
                        &forms::scope_default(self),
                        fields([("priority", "normal"), ("state", "todo")]),
                    );
                    let date = &self.audits.filter("task").day;
                    if !date.is_empty() {
                        r.data.insert("due".into(), date.clone());
                    }
                    self.record_form(r, true)
                }
            });
            self.review_filter(ui, p, "task", "task", "");
            let ids = self.audits.visible("task");
            let today = day(now());
            let unfinished = ids
                .iter()
                .filter(|id| state(&p.data.records[id]) != "done")
                .count();
            let late = ids
                .iter()
                .filter(|id| overdue(&p.data.records[id], &today))
                .count();
            ui.horizontal_wrapped(|ui| {
                let f = self.audits.filter("task");
                if chip(
                    ui,
                    f.open,
                    I::Task,
                    &format!("{}  {unfinished}", t("Otwarte", "Open")),
                )
                .clicked()
                {
                    f.open = !f.open
                }
                if chip(
                    ui,
                    f.late,
                    I::Clock,
                    &format!("{}  {late}", t("Po terminie", "Overdue")),
                )
                .clicked()
                {
                    f.late = !f.late
                }
                hint(ui, t("Terminy według daty UTC.", "Due dates use UTC."));
            });
            match self.audits.task_view {
                0 => self.review_rows(ui, p, "task", "task"),
                1 => self.kanban(ui, p, &ids, &today),
                _ => self.calendar(ui, p, &ids, en),
            }
        })
    }
    fn change_task(&mut self, id: Id, revision: u64, status: &str) {
        let t = self.tr();
        let target = status.to_string();
        self.edit(
            t("Aktualizacja zadania", "Updating task"),
            true,
            move |p| {
                let mut r = p
                    .data
                    .records
                    .get(&id)
                    .filter(|r| r.section == "task" && r.revision == revision)
                    .cloned()
                    .context("Zadanie zostało zmienione. Sprawdź najnowszą wersję.")?;
                ensure!(
                    forms::TASKS.iter().any(|(s, _, _)| *s == target),
                    "Nieznany stan zadania."
                );
                if r.get("state") == target {
                    return Ok(());
                }
                r.data.insert("state".into(), target);
                r.approved = false;
                catalog::validate_record(&r)?;
                p.edit_record(r)
            },
            move |app, _| {
                app.alert(
                    Tone::Good,
                    t("Status zadania został zapisany.", "Task status saved."),
                )
            },
        );
    }
    pub(super) fn task_actions(&mut self, ui: &mut Ui, r: &Record) {
        let t = self.tr();
        let en = self.en();
        overline(ui, t("Przenieś do", "Move to"));
        ui.horizontal_wrapped(|ui| {
            for &(code, a, b) in forms::TASKS {
                if tab(ui, state(r) == code, t(a, b)).clicked() && state(r) != code {
                    self.change_task(r.id, r.revision, code)
                }
            }
        });
        let p = self.data();
        if let Some(id) = r
            .refs
            .iter()
            .find(|k| p.data.records.get(k).is_some_and(|s| s.section == "check"))
            && small(ui, I::Refresh, t("Powtórz sprawdzenie", "Recheck")).clicked()
        {
            self.recheck(*id)
        }
        if state(r) == "done" {
            hint(
                ui,
                t(
                    "Zamknięcie zadania nie zatwierdza kontroli. Sprawdź kryteria i dowody.",
                    "Closing a task does not approve the control. Check its criteria and evidence.",
                ),
            );
        }
        if overdue(r, &day(now())) {
            badge(ui, Tone::Bad, t("Po terminie", "Overdue"));
        }
        if !r.get("action").is_empty() {
            wrap(ui, r.get("action"));
        }
        key_value(ui, t("Stan", "State"), state_title(state(r), en));
    }
    fn kanban(&mut self, ui: &mut Ui, p: &Project, ids: &[Id], today: &str) {
        let t = self.tr();
        let c = colors(ui);
        hint(
            ui,
            t(
                "Przeciągnij kartę do kolumny lub otwórz ją i wybierz status.",
                "Drag a card to a column or open it to select a status.",
            ),
        );
        let w = ui.available_width();
        let n = if w > 842. {
            4
        } else if w > 428. {
            2
        } else {
            1
        };
        let mut drop_at = None;
        let mut open = None;
        let mut dragged = self.audits.drag;
        let h = if n == 4 {
            (ui.ctx().content_rect().height() - ui.cursor().min.y - 110.).max(265.)
        } else {
            207.
        };
        for group in forms::TASKS.chunks(n) {
            ui.columns(n, |cols| {
                for (column, &(key, pl, english)) in cols.iter_mut().zip(group) {
                    let rows = ids
                        .iter()
                        .filter(|id| {
                            let s = state(&p.data.records[id]);
                            key == s || key == "todo" && !forms::TASKS.iter().any(|v| v.0 == s)
                        })
                        .copied()
                        .collect::<Vec<_>>();
                    let name = t(pl, english);
                    let area = Frame::new()
                        .fill(c.bg)
                        .corner_radius(12)
                        .inner_margin(Margin::same(9))
                        .show(column, |ui| {
                            ui.set_width(ui.available_width());
                            ui.set_min_height(h + 40.);
                            ui.horizontal(|ui| {
                                label(ui, name, 14., true, c.ink);
                                badge(ui, inspect::tone(key), &rows.len().to_string());
                            });
                            ScrollArea::vertical()
                                .id_salt(("board", key))
                                .max_height(h)
                                .auto_shrink([false, true])
                                .show_rows(ui, 89., rows.len(), |ui, range| {
                                    for ix in range {
                                        let id = rows[ix];
                                        let task = &p.data.records[&id];
                                        let (r, b) = ui.allocate_exact_size(
                                            vec2(ui.available_width(), 89.),
                                            Sense::click_and_drag(),
                                        );
                                        named(&b, task.name());
                                        focus(&b, c);
                                        let active =
                                            dragged.is_some_and(|(active, _)| active == id);
                                        let edge = if b.hovered() || active {
                                            c.accent
                                        } else {
                                            c.line
                                        };
                                        let pen = ui.painter();
                                        pen.rect(
                                            r,
                                            10,
                                            if active { c.tint } else { c.paper },
                                            Stroke::new(1.0_f32, edge),
                                            StrokeKind::Inside,
                                        );
                                        let late = overdue(task, today);
                                        icon(pen, I::Drag, r.min + vec2(13., 19.), 14., c.dim);
                                        text(
                                            pen,
                                            r.min + vec2(25., 19.),
                                            task.name(),
                                            bold(14.),
                                            c.ink,
                                            r.width() - 33.,
                                        );
                                        text(
                                            pen,
                                            r.min + vec2(12., 43.),
                                            task.get("owner"),
                                            font(13.),
                                            c.dim,
                                            r.width() - 22.,
                                        );
                                        let due = if task.get("due").is_empty() {
                                            t("Bez terminu", "No due date")
                                        } else {
                                            task.get("due")
                                        };
                                        let color = if late {
                                            c.bad
                                        } else if key == "done" {
                                            c.ok
                                        } else {
                                            c.dim
                                        };
                                        icon(
                                            pen,
                                            if late { I::Warn } else { I::Calendar },
                                            r.min + vec2(18., 68.),
                                            15.,
                                            color,
                                        );
                                        text(
                                            pen,
                                            r.min + vec2(33., 68.),
                                            due,
                                            bold(12.5),
                                            color,
                                            r.width() - 40.,
                                        );
                                        let b = b
                                            .on_hover_cursor(egui::CursorIcon::Grab)
                                            .on_hover_text(join(&[
                                                task.name(),
                                                task.get("action"),
                                                task.get("criterion"),
                                            ]));
                                        if b.clicked() {
                                            open = Some(id)
                                        }
                                        if b.drag_started() {
                                            dragged = Some((id, task.revision))
                                        }
                                    }
                                });
                        })
                        .response
                        .rect;
                    probe::region(|| format!("Kanban  /  {name}"), area);
                    if dragged.is_some()
                        && column
                            .input(|i| i.pointer.interact_pos().is_some_and(|pt| area.contains(pt)))
                    {
                        column.painter().rect_stroke(
                            area.shrink(1.),
                            12,
                            Stroke::new(2.0_f32, c.accent),
                            StrokeKind::Inside,
                        );
                        drop_at = Some(key);
                    }
                }
            });
        }
        if let Some((id, v)) = dragged {
            if let Some(pos) = ui.input(|i| i.pointer.interact_pos())
                && let Some(item) = p.data.records.get(&id)
            {
                let pen = ui.ctx().layer_painter(egui::LayerId::new(
                    egui::Order::Tooltip,
                    UiId::unique("drag-task"),
                ));
                let box_rect = Rect::from_min_size(pos + vec2(10., 10.), vec2(217., 38.));
                pen.rect(
                    box_rect,
                    10,
                    c.tint,
                    Stroke::new(1.0_f32, c.accent),
                    StrokeKind::Inside,
                );
                text(
                    &pen,
                    box_rect.left_center() + vec2(11., 0.),
                    item.name(),
                    bold(14.),
                    c.accent,
                    196.,
                );
            }
            if !ui.input(|i| i.pointer.any_down()) {
                if let Some(next) = drop_at
                    && ui.input(|i| i.pointer.any_released())
                    && p.data.records.get(&id).is_some_and(|r| state(r) != next)
                {
                    self.change_task(id, v, next)
                }
                dragged = None;
            }
        }
        self.audits.drag = dragged;
        if let Some(id) = open {
            self.inspect(id)
        }
    }
    fn calendar(&mut self, ui: &mut Ui, p: &Project, ids: &[Id], en: bool) {
        let t = self.tr();
        let c = colors(ui);
        let today = OffsetDateTime::now_utc().date();
        let mut month = self
            .audits
            .month
            .unwrap_or((today.year(), today.month() as u8));
        let dates = ids
            .iter()
            .filter_map(|id| catalog::date(p.data.records[id].get("due")).map(|d| (d, *id)))
            .collect::<Vec<_>>();
        ui.horizontal_wrapped(|ui| {
            if tool(ui, I::Left, t("Poprzedni miesiąc", "Previous month")).clicked() {
                if month.1 > 1 {
                    month.1 -= 1
                } else if month.0 > 1 {
                    month = (month.0 - 1, 12)
                }
            }
            label(
                ui,
                format!("{:04}   /   {:02}", month.0, month.1),
                17.,
                true,
                c.ink,
            );
            if tool(ui, I::Right, t("Następny miesiąc", "Next month")).clicked() {
                if month.1 < 12 {
                    month.1 += 1
                } else if month.0 < 9999 {
                    month = (month.0 + 1, 1)
                }
            }
            if small(ui, I::Calendar, t("Dzisiaj", "Today")).clicked() {
                month = (today.year(), today.month() as u8)
            }
            if !dates.is_empty()
                && link(ui, t("Najbliższy termin", "Nearest due date")).clicked()
                && let Some((at, _)) = dates.iter().min_by_key(|(at, _)| at.abs_diff(now()))
                && let Ok(d) = OffsetDateTime::from_unix_timestamp(*at / 1000)
            {
                month = (d.year(), d.month() as u8)
            }
            badge(
                ui,
                Tone::Neutral,
                &format!(
                    "{}  {}",
                    t("Bez terminu", "Undated"),
                    ids.len() - dates.len()
                ),
            );
        });
        self.audits.month = Some(month);
        let Ok(value) = Month::try_from(month.1) else {
            return;
        };
        let Ok(first) = Date::from_calendar_date(month.0, value, 1) else {
            return;
        };
        let start = i32::from(first.weekday().number_days_from_monday());
        let mut cells = vec![vec![]; 32];
        for (at, id) in dates {
            if let Ok(date) = OffsetDateTime::from_unix_timestamp(at / 1000)
                && date.year() == month.0
                && date.month() == value
            {
                cells[date.day() as usize].push(id);
            }
        }
        let narrow = ui.available_width() < 526.;
        let spacing = 4.;
        let w = ((ui.available_width() - spacing * 6.) / 7.).floor();
        let h = if narrow { 49. } else { 63. };
        let mut open = None;
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing = vec2(spacing, spacing);
            ui.horizontal(|ui| {
                for head in if en {
                    ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
                } else {
                    ["Pn", "Wt", "Śr", "Cz", "Pt", "So", "Nd"]
                } {
                    let (r, _) = ui.allocate_exact_size(vec2(w, 24.), Sense::hover());
                    text(
                        ui.painter(),
                        r.left_center() + vec2(6., 0.),
                        head,
                        bold(12.5),
                        c.dim,
                        w - 8.,
                    );
                }
            });
            for week in 0..6 {
                if week * 7 - start >= 31 {
                    break;
                }
                ui.horizontal(|ui| {
                    for d in 0..7 {
                        let ix = week * 7 + d - start + 1;
                        let Ok(date) = Date::from_calendar_date(month.0, value, ix as u8) else {
                            ui.allocate_space(vec2(w, h));
                            continue;
                        };
                        let values = &cells[ix as usize];
                        let key = date.to_string();
                        let (r, b) = ui.allocate_exact_size(vec2(w, h), Sense::click());
                        named(&b, &key);
                        focus(&b, c);
                        let late = date < today
                            && values
                                .iter()
                                .any(|entry| state(&p.data.records[entry]) != "done");
                        let edge = if b.hovered() || date == today {
                            c.accent
                        } else {
                            c.line
                        };
                        let bg = if values.is_empty() {
                            c.bg
                        } else if late {
                            c.rose
                        } else {
                            c.tint
                        };
                        ui.painter().rect(
                            r,
                            9,
                            bg,
                            Stroke::new(if date == today { 2.0_f32 } else { 1.0_f32 }, edge),
                            StrokeKind::Inside,
                        );
                        text(
                            ui.painter(),
                            r.min + vec2(7., 15.),
                            &ix.to_string(),
                            bold(14.),
                            c.ink,
                            w - 10.,
                        );
                        if !values.is_empty() {
                            let name = p.data.records[&values[0]].name();
                            let item = if narrow {
                                format!("×{}", values.len())
                            } else {
                                format!("{}  •  {name}", values.len())
                            };
                            text(
                                ui.painter(),
                                r.min + vec2(6., h - 16.),
                                &item,
                                bold(12.5),
                                if late { c.bad } else { c.accent },
                                w - 12.,
                            );
                        }
                        let tips = values
                            .iter()
                            .take(6)
                            .map(|id| p.data.records[id].name())
                            .collect::<Vec<_>>()
                            .join("\n");
                        if b.on_hover_text(format!("{key}\n{tips}")).clicked() {
                            open = Some(key)
                        }
                    }
                });
            }
        });
        if let Some(key) = open {
            self.audits.filter("task").day = key;
            self.audits.task_view = 0;
        }
    }
}
