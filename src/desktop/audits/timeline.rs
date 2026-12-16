use super::*;
use audit::changes;

#[derive(Default)]
pub(super) struct State {
    tab: usize,
    left: Option<Id>,
    right: Option<Id>,
    search: String,
    term: String,
    field: String,
    result: Option<Arc<Comparison>>,
    pending: bool,
    fault: String,
}
struct Comparison {
    from: Id,
    to: Id,
    rows: Vec<Record>,
    hay: Vec<String>,
    fields: Vec<String>,
}
impl Comparison {
    fn build(id: Id, from: &Snapshot, to: &Snapshot) -> Self {
        let rows = changes::between(id, from, to);
        let fields = rows
            .iter()
            .map(|r| r.get("field").to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let hay = rows
            .iter()
            .map(|r| {
                join(&[
                    r.name(),
                    &r.domain,
                    r.get("field"),
                    r.get("previous"),
                    r.get("current"),
                    r.get("reason"),
                ])
                .to_lowercase()
            })
            .collect();
        Self {
            from: from.id,
            to: to.id,
            rows,
            hay,
            fields,
        }
    }
}
fn name(s: &Snapshot, en: bool) -> String {
    format!(
        "{:02}   /   {}   /   {}",
        s.number,
        day(s.at),
        run::snapshot_title(s, en)
    )
}
fn snap_picker(ui: &mut Ui, caption: &str, which: &mut Option<Id>, p: &Project, en: bool) {
    let title = p
        .snapshots
        .iter()
        .find(|s| Some(s.id) == *which)
        .map(|s| name(s, en))
        .unwrap_or_else(|| "—".into());
    let r = egui::ComboBox::from_id_salt(caption)
        .width((ui.available_width() - 4.).clamp(127., 288.))
        .truncate()
        .selected_text(title)
        .show_ui(ui, |ui| {
            for s in p.snapshots.iter().rev() {
                let label = name(s, en);
                let r = ui.selectable_value(which, Some(s.id), &label);
                control(&r, &format!("{caption}  /  {label}"));
                r.on_hover_text(format!("{}    /   {}", s.site, iso(s.cutoff)));
            }
        })
        .response;
    control(&r, caption);
    r.on_hover_text(caption);
}
impl App {
    pub(super) fn timeline(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        surface(ui, 16, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, caption) in [
                    t("Oś czasu", "Timeline"),
                    t("Porównaj migawki", "Compare snapshots"),
                    t("Ostatnie zmiany", "Latest changes"),
                ]
                .into_iter()
                .enumerate()
                {
                    if tab(ui, self.audits.timeline.tab == i, caption).clicked() {
                        self.audits.timeline.tab = i
                    }
                }
                if small(ui, I::History, t("Historia edycji", "Edit history")).clicked() {
                    self.history_panel(None)
                }
                if small(
                    ui,
                    I::Shield,
                    t("Gwarancje i wsparcie", "Warranty and support"),
                )
                .clicked()
                {
                    self.inventory_scope("lifecycle", 0)
                }
            });
            if p.snapshots.is_empty() {
                message(
                    ui,
                    Tone::Neutral,
                    t(
                        "Uruchom pierwszy audyt, aby zachować stan obiektu. Historia ręcznych edycji jest dostępna osobno.",
                        "Run an audit to preserve a snapshot. Edit history is available separately.",
                    ),
                );
                return;
            }
            match self.audits.timeline.tab {
                0 => {
                    let st = &mut self.audits.timeline;
                    let b = search(
                        ui,
                        &mut st.search,
                        t(
                            "Szukaj daty, autora lub obiektu",
                            "Search date, author or site",
                        ),
                        ui.available_width().min(414.),
                    );
                    if self.audits.focus {
                        b.request_focus();
                        self.audits.focus = false
                    }
                    let q = st.search.to_lowercase();
                    let snaps = p
                        .snapshots
                        .iter()
                        .rev()
                        .filter(|s| {
                            q.is_empty()
                                || join(&[&s.author, &s.site, &name(s, en)])
                                    .to_lowercase()
                                    .contains(&q)
                        })
                        .collect::<Vec<_>>();
                    let max =
                        (ui.ctx().content_rect().height() - ui.cursor().min.y - 76.).max(236.);
                    let mut open = None;
                    ScrollArea::vertical()
                        .id_salt("timeline")
                        .auto_shrink([false, true])
                        .max_height(max)
                        .show_rows(ui, 92., snaps.len(), |ui, range| {
                            for ix in range {
                                let s = snaps[ix];
                                let title = name(s, en);
                                let b = row(ui, 92., &title, false);
                                let r = b.rect;
                                let pen = ui.painter();
                                let x = r.left() + 19.;
                                pen.vline(x, r.y_range().expand(6.), Stroke::new(1.5_f32, c.line));
                                let color = if s.incomplete {
                                    c.note
                                } else if s.approved {
                                    c.ok
                                } else {
                                    c.accent
                                };
                                pen.circle_filled(pos2(x, r.top() + 21.), 9., c.paper);
                                pen.circle_stroke(
                                    pos2(x, r.top() + 21.),
                                    7.,
                                    Stroke::new(2.0_f32, color),
                                );
                                pen.circle_filled(pos2(x, r.top() + 21.), 3.8, color);
                                let status = if s.incomplete {
                                    t("Częściowa", "Partial")
                                } else if s.approved {
                                    t("Zatwierdzona", "Approved")
                                } else {
                                    t("Zapisana", "Saved")
                                };
                                let x = x + 20.;
                                let available = r.right() - x - 20.;
                                text(
                                    pen,
                                    pos2(x, r.top() + 20.),
                                    &format!("{title}     •     {status}"),
                                    bold(15.),
                                    color,
                                    available,
                                );
                                text(
                                    pen,
                                    pos2(x, r.top() + 44.),
                                    &join(&[&s.site, &s.author, &iso(s.cutoff)]),
                                    font(13.5),
                                    c.ink,
                                    available,
                                );
                                let n = p.reports.iter().filter(|v| v.snapshot == s.id).count();
                                let stats = format!(
                                    "{}  {}     /     {}  {}     /     {}  {}      /      {}  {n}",
                                    t("Aktywa", "Assets"),
                                    s.register.assets.len(),
                                    t("Wpisy", "Records"),
                                    s.register.records.len(),
                                    t("Interfejsy", "Interfaces"),
                                    s.local.cards.len(),
                                    t("Raporty", "Reports")
                                );
                                text(
                                    pen,
                                    pos2(x, r.top() + 69.),
                                    &stats,
                                    font(13.),
                                    c.dim,
                                    available,
                                );
                                icon(pen, I::Right, r.right_center() - vec2(12., 0.), 16., c.dim);
                                if b.on_hover_text(format!("{title}   •   {status}\n{stats}"))
                                    .clicked()
                                {
                                    open = Some(s.id)
                                }
                            }
                        });
                    if let Some(id) = open {
                        self.snapshot_panel(id)
                    }
                }
                1 => self.compare_view(ui, p),
                _ => self.records_panel(ui, p, "change", "change", ""),
            }
        });
    }
    pub(in crate::desktop) fn snapshot_panel(&mut self, id: Id) {
        let t = self.tr();
        let en = self.en();
        let p = self.data();
        let Some(s) = p.snapshots.iter().find(|s| s.id == id).cloned() else {
            return;
        };
        self.drawer(Layer::new(name(&s, en), 488., move |app, ui| {
            let p = app.data();
            let Some(s) = p.snapshots.iter().find(|s| s.id == id) else {
                return true;
            };
            ui.horizontal_wrapped(|ui| {
                badge(
                    ui,
                    if s.incomplete { Tone::Note } else { Tone::Blue },
                    if s.incomplete {
                        t("Częściowa", "Partial")
                    } else {
                        t("Zapisana", "Saved")
                    },
                );
                if s.approved {
                    badge(ui, Tone::Good, t("Zatwierdzona", "Approved"));
                }
                hint(ui, t("Migawka historyczna • tylko odczyt", "Historical snapshot • read-only"));
            });
            if s.import_revision() {
                message(ui, Tone::Note, t(
                    "Osobna wersja rejestru. W chwili importu nie wykonano nowego pomiaru. Sprawdź dane, daty i zakres przed użyciem.",
                    "Separate register revision. No measurement was made at import time. Check scope, dates and entries before use.",
                ));
            }
            for (k, v) in [
                (t("Obiekt", "Site"), s.site.clone()),
                (t("Autor", "Author"), s.author.clone()),
                (t("Profil", "Profile"), run::snapshot_title(s, en).into()),
                (t("Odcięcie", "Cutoff"), iso(s.cutoff)),
                (t("Utworzono", "Created"), iso(s.at)),
                ("UUID", s.id.to_string()),
            ] {
                key_value(ui, k, &v);
            }
            for (k, v) in &s.versions {
                key_value(ui, catalog::label(k, en), v);
            }
            ui.horizontal_wrapped(|ui| {
                if small(ui, I::Map, t("Mapa migawki", "Snapshot map")).clicked() {
                    app.restore_map(Some(id))
                }
                if ui
                    .add_enabled_ui(!s.import_revision(), |ui| {
                        small(ui, I::Live, t("Pomiary", "Measurements"))
                    })
                    .inner
                    .on_disabled_hover_text(t(
                        "Rewizja importu nie zawiera pomiaru.",
                        "An import revision has no measurement.",
                    ))
                    .clicked()
                {
                    app.audits.network.snap = Some(id);
                    app.audits.network.guid.clear();
                    app.audits.network.tab = 0;
                    app.audit_area(Network)
                }
                if small(
                    ui,
                    I::Export,
                    if s.import_revision() {
                        t("Eksportuj rewizję", "Export revision")
                    } else {
                        t("Eksportuj audyt", "Export audit")
                    },
                )
                .clicked()
                {
                    app.export_snapshot(id)
                }
            });
            if !s.local.issues.is_empty() {
                for reason in &s.local.issues {
                    message(ui, Tone::Note, reason);
                }
            }
            hr(ui);
            heading(ui, t("Raporty", "Reports"));
            for r in p.reports.iter().filter(|r| r.snapshot == id) {
                app.item_row(ui, &p, r.id);
            }
            if !p.reports.iter().any(|r| r.snapshot == id) {
                hint(ui, t("Brak zapisanych raportów.", "No archived reports."));
            }
            hr(ui);
            heading(
                ui,
                if s.import_revision() {
                    t("Dane z chwili importu", "Data at import time")
                } else {
                    t("Dane z chwili audytu", "Data at audit time")
                },
            );
            for section in [
                "asset", "finding", "insight", "source", "check", "risk", "task", "config", "document",
            ] {
                let count = match section {
                    "asset" => s.register.assets.len(),
                    "source" => s.register.sources.len(),
                    _ => s.register.rows(section).count(),
                };
                if count != 0
                    && link(ui, &format!("{}   {count}", inspect::category(section, en))).clicked()
                {
                    app.historical_records(s.clone(), section)
                }
            }
            false
        }))
    }
    fn historical_records(&mut self, s: Arc<Snapshot>, section: &'static str) {
        let en = self.en();
        let t = self.tr();
        let r = &s.register;
        let ids = match section {
            "asset" => r.assets.keys().copied().collect(),
            "source" => r.sources.keys().copied().collect(),
            _ => r.rows(section).map(|e| e.id).collect::<Vec<_>>(),
        };
        let mut term = String::new();
        self.drawer(Layer::new(
            inspect::category(section, en),
            510.,
            move |app, ui| {
                badge(ui, Tone::Note, &name(&s, en));
                search(
                    ui,
                    &mut term,
                    t("Szukaj w migawce", "Search snapshot"),
                    ui.available_width(),
                );
                let q = term.trim().to_lowercase();
                let caption = |id: &Id| match section {
                    "asset" => s.register.assets[id].name().to_string(),
                    "source" => s.register.sources[id].name.clone(),
                    _ => outline(&s.register, &s.register.records[id], en).0,
                };
                let filtered = ids
                    .iter()
                    .filter(|id| q.is_empty() || caption(id).to_lowercase().contains(&q))
                    .collect::<Vec<_>>();
                let mut open = None;
                ScrollArea::vertical()
                    .id_salt("past")
                    .max_height((ui.ctx().content_rect().height() - 278.).max(174.))
                    .show_rows(ui, 39., filtered.len(), |ui, range| {
                        for i in range {
                            let id = *filtered[i];
                            let title = caption(&id);
                            let b = row(ui, 39., &title, false);
                            text(
                                ui.painter(),
                                b.rect.left_center() + vec2(8., 0.),
                                &title,
                                bold(13.5),
                                colors(ui).ink,
                                b.rect.width() - 16.,
                            );
                            if b.on_hover_text(title).clicked() {
                                open = Some((id, caption(&id)))
                            }
                        }
                    });
                if let Some((id, title)) = open {
                    app.historical_item(s.clone(), id, title)
                }
                false
            },
        ));
    }
    pub(in crate::desktop) fn historical_item(&mut self, s: Arc<Snapshot>, id: Id, title: String) {
        let en = self.en();
        let t = self.tr();
        self.drawer(Layer::new(title, 510., move |app, ui| {
            let r = &s.register;
            badge(ui, Tone::Note, &name(&s, en));
            key_value(ui, t("Odcięcie", "Cutoff"), &iso(s.cutoff));
            let mut refs = Ids::new();
            if let Some(a) = r.asset(id) {
                heading(ui, a.name());
                key_value(ui, t("Domena", "Domain"), &a.domain);
                for (key, value) in a.all() {
                    if !value.is_empty() {
                        key_value(ui, catalog::label(&key, en), &value);
                    }
                }
                refs.extend(&a.attachments);
                refs.extend(&a.links);
            } else if let Some(a) = r.records.get(&id) {
                heading(ui, a.name());
                key_value(ui, t("Domena", "Domain"), &a.domain);
                for (key, value) in &a.data {
                    if !value.is_empty() {
                        key_value(ui, catalog::label(key, en), value);
                    }
                }
                refs.extend(&a.refs);
                refs.extend(a.asset);
                refs.extend(a.source);
            } else if let Some(a) = r.sources.get(&id) {
                heading(ui, &a.name);
                key_value(ui, "SHA-256", &a.sha256);
                key_value(ui, t("Obserwacja", "Observation"), &iso(a.observed));
                for h in &a.issues {
                    message(ui, Tone::Note, h);
                }
            } else if let Some(a) = r.files.get(&id) {
                heading(ui, &a.name);
                key_value(ui, "SHA-256", &a.digest);
                wrap(ui, &a.description);
            } else {
                hint(
                    ui,
                    t(
                        "Brak odrębnego rekordu w tej migawce.",
                        "No separate record in this snapshot.",
                    ),
                );
            }
            key_value(ui, "UUID", &id.to_string());
            for key in refs {
                let title = if let Some(a) = r.asset(key) {
                    a.name()
                } else if let Some(rec) = r.records.get(&key) {
                    rec.name()
                } else if let Some(src) = r.sources.get(&key) {
                    &src.name
                } else if let Some(f) = r.files.get(&key) {
                    &f.name
                } else {
                    continue;
                };
                if link(ui, &clip(title, 51)).clicked() {
                    app.historical_item(s.clone(), key, title.to_owned())
                }
            }
            if inspect::item(&app.data(), id).is_some()
                && small(ui, I::Eye, t("Otwórz bieżący wpis", "Open current entry")).clicked()
            {
                app.inspect(id)
            }
            false
        }))
    }
}

impl App {
    fn compare_view(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        if p.snapshots.len() < 2 {
            message(
                ui,
                Tone::Neutral,
                t(
                    "Do porównania potrzebne są dwie migawki. Wykonaj następny audyt.",
                    "A comparison requires two snapshots. Run another audit.",
                ),
            );
            return;
        }
        let st = &mut self.audits.timeline;
        let n = p.snapshots.len();
        if st
            .left
            .is_none_or(|id| !p.snapshots.iter().any(|s| s.id == id))
        {
            st.left = Some(p.snapshots[n - 2].id)
        }
        if st
            .right
            .is_none_or(|id| !p.snapshots.iter().any(|s| s.id == id))
        {
            st.right = Some(p.snapshots[n - 1].id)
        }
        ui.horizontal_wrapped(|ui| {
            snap_picker(ui, t("Od", "From"), &mut st.left, p, en);
            if tiny(ui, I::Split, t("Zamień strony", "Swap sides")).clicked() {
                std::mem::swap(&mut st.left, &mut st.right)
            }
            snap_picker(ui, t("Do", "To"), &mut st.right, p, en);
        });
        let Some(left) = p.snapshots.iter().find(|s| Some(s.id) == st.left).cloned() else {
            return;
        };
        let Some(right) = p.snapshots.iter().find(|s| Some(s.id) == st.right).cloned() else {
            return;
        };
        if left.id == right.id {
            message(
                ui,
                Tone::Note,
                t(
                    "Wybierz dwie różne migawki.",
                    "Choose two different snapshots.",
                ),
            );
            return;
        }
        if left.cutoff > right.cutoff {
            hint(
                ui,
                t(
                    "Późniejszy stan jest po lewej.",
                    "Later snapshot is on the left.",
                ),
            );
        }
        if left.incomplete || right.incomplete {
            message(
                ui,
                Tone::Note,
                t(
                    "Co najmniej jedna próbka jest częściowa. Nieobecność w oknie nie dowodzi usunięcia.",
                    "At least one sample is incomplete. Absence does not establish removal.",
                ),
            );
        }
        if !st.fault.is_empty() {
            message(ui, Tone::Bad, &st.fault);
            if btn(ui, I::Refresh, t("Ponów", "Retry")).clicked() {
                st.fault.clear()
            }
            return;
        }
        let Some(data) = st
            .result
            .as_ref()
            .filter(|v| v.from == left.id && v.to == right.id)
            .cloned()
        else {
            ui.horizontal(|ui| {
                ui.spinner();
                hint(
                    ui,
                    t(
                        "Porównywanie rekordów i grafu…",
                        "Comparing records and topology…",
                    ),
                );
            });
            if !st.pending {
                let base = p.id;
                st.pending = true;
                self.post(
                    Lane::Read,
                    move || Ok(Arc::new(Comparison::build(base, &left, &right))),
                    |app, result| {
                        let st = &mut app.audits.timeline;
                        st.pending = false;
                        st.field.clear();
                        match result {
                            Ok(data) => st.result = Some(data),
                            Err(e) => st.fault = e.to_string(),
                        }
                    },
                );
            }
            return;
        };
        let mut write = false;
        ui.horizontal_wrapped(|ui| {
            let b = search(
                ui,
                &mut st.term,
                t("Filtruj zmiany", "Filter changes"),
                ui.available_width().min(299.),
            );
            if self.audits.focus {
                b.request_focus();
                self.audits.focus = false
            }
            choice(
                ui,
                t("Pole", "Field"),
                &mut st.field,
                &data.fields,
                |s| catalog::label(s, en).to_string(),
                145.,
            );
            write = small(ui, I::Export, t("Zapisz porównanie", "Save comparison")).clicked();
        });
        let term = st.term.trim().to_lowercase();
        let rows = data
            .rows
            .iter()
            .enumerate()
            .filter(|(ix, r)| {
                (st.field.is_empty() || st.field == r.get("field"))
                    && (term.is_empty() || data.hay[*ix].contains(&term))
            })
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        ui.horizontal_wrapped(|ui| {
            badge(
                ui,
                Tone::Blue,
                &format!(
                    "{}  {} / {}",
                    t("Zmiany", "Changes"),
                    rows.len(),
                    data.rows.len()
                ),
            );
            if link(ui, &format!("{}   {:02}", t("Mapa", "Map"), left.number)).clicked() {
                self.restore_map(Some(left.id))
            }
            if link(ui, &format!("{}   {:02}", t("Mapa", "Map"), right.number)).clicked() {
                self.restore_map(Some(right.id))
            }
        });
        if rows.is_empty() {
            hint(
                ui,
                t(
                    "Brak zmian dla wybranego zakresu.",
                    "No changes in this scope.",
                ),
            );
        }
        let mut clicked = None;
        ScrollArea::vertical()
            .id_salt(("diff", left.id, right.id))
            .auto_shrink([false, true])
            .max_height((ui.ctx().content_rect().height() - ui.cursor().min.y - 82.).max(236.))
            .show_rows(ui, 63., rows.len(), |ui, range| {
                for i in range {
                    let index = rows[i];
                    let rec = &data.rows[index];
                    let (title, sub) = outline(&right.register, rec, en);
                    let name = join(&[&title, catalog::label(rec.get("field"), en)]);
                    let b = row(ui, 63., &name, false);
                    let rect = b.rect;
                    let x = rect.left() + 9.;
                    text(
                        ui.painter(),
                        pos2(x, rect.top() + 19.),
                        &name,
                        bold(14.),
                        c.ink,
                        rect.width() - 34.,
                    );
                    text(
                        ui.painter(),
                        pos2(x, rect.top() + 42.),
                        &sub,
                        font(13.5),
                        c.dim,
                        rect.width() - 34.,
                    );
                    icon(
                        ui.painter(),
                        I::Right,
                        rect.right_center() - vec2(12., 0.),
                        16.,
                        c.dim,
                    );
                    if b.on_hover_text(&sub).clicked() {
                        clicked = Some(index)
                    }
                }
            });
        if write {
            let summary = format!(
                "{}     →     {}    /    {}  {}",
                name(&left, en),
                name(&right, en),
                t("Zmiany", "Changes"),
                rows.len()
            );
            let title = format!(
                "{}DIFF-{:02}-{:02}-{}",
                if p.demo { "DEMO-" } else { "" },
                left.number,
                right.number,
                short(Id::new_v4())
            );
            let copy = data.clone();
            let who = p.author.clone();
            let demo = p.demo;
            self.save_document(&title, "xlsx", summary, move |work| {
                work.check()?;
                let mut table = sources::tables::Table::new(
                    "Porównanie",
                    &[
                        "from_snapshot",
                        "to_snapshot",
                        "uuid",
                        "domain",
                        "name",
                        "field",
                        "previous",
                        "current",
                        "reason",
                    ],
                );
                for &i in &rows {
                    let r = &copy.rows[i];
                    let mut row = vec![
                        copy.from.to_string(),
                        copy.to.to_string(),
                        r.get("original_id").to_owned(),
                        r.domain.clone(),
                        r.name().to_owned(),
                    ];
                    row.extend(
                        ["field", "previous", "current", "reason"].map(|k| r.get(k).to_owned()),
                    );
                    table.rows.push(row)
                }
                work.check()?;
                Ok(Arc::new(sources::tables::xlsx(
                    &[table],
                    if demo {
                        "DEMO • Porównanie"
                    } else {
                        "Porównanie"
                    },
                    &who,
                    true,
                )?))
            });
        }
        if let Some(ix) = clicked {
            let rec = data.rows[ix].clone();
            let title = rec.name().to_string();
            self.drawer(Layer::new(title, 464., move |app, ui| {
                let field = catalog::label(rec.get("field"), en);
                overline(ui, field);
                for (s, key) in [(&left, "previous"), (&right, "current")] {
                    hr(ui);
                    badge(ui, Tone::Blue, &name(s, en));
                    hint(ui, iso(s.cutoff));
                    wrap(ui, rec.get(key));
                    if let Ok(id) = rec.get("original_id").parse::<Id>()
                        && (s.register.asset(id).is_some() || s.register.records.contains_key(&id))
                        && link(
                            ui,
                            &format!("{}  {:02}", t("Otwórz wersję", "Open version"), s.number),
                        )
                        .clicked()
                    {
                        app.historical_item(s.clone(), id, rec.name().to_owned())
                    }
                }
                hr(ui);
                message(ui, Tone::Neutral, rec.get("reason"));
                key_value(ui, t("Domena", "Domain"), &rec.domain);
                if let Some(id) = rec.asset
                    && app.data().data.asset(id).is_some()
                    && small(
                        ui,
                        I::Assets,
                        t("Aktualna karta aktywa", "Current asset record"),
                    )
                    .clicked()
                {
                    app.inspect(id)
                }
                false
            }))
        }
    }
}
