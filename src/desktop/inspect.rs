use super::*;
pub fn category(key: &str, en: bool) -> &str {
    let t = language(en);
    match key {
        "asset" => t("Urządzenia", "Devices"),
        "finding" => t("Ustalenia", "Findings"),
        "insight" => t("Wnioski O&M", "Operations insights"),
        "change" => t("Zmiany", "Changes"),
        "internet" => "Internet",
        "source" => t("Źródła", "Sources"),
        "attachment" => t("Załączniki", "Attachments"),
        "report" => t("Raporty", "Reports"),
        "archived" => t("Archiwum", "Archive"),
        _ => catalog::title(key, en),
    }
}
pub fn item(p: &Project, id: Id) -> Option<(&str, &str)> {
    let r = &p.data;
    if let Some(a) = r.assets.get(&id) {
        return Some(("asset", a.name()));
    }
    if let Some(a) = r.records.get(&id) {
        return Some((&a.section, a.name()));
    }
    if let Some(a) = r.sources.get(&id) {
        return Some(("source", &a.name));
    }
    if let Some(a) = r.files.get(&id) {
        return Some(("attachment", &a.name));
    }
    if let Some(a) = p.reports.iter().find(|r| r.id == id) {
        return Some(("report", &a.title));
    }
    None
}
pub fn tone(s: &str) -> Tone {
    match s {
        "PASS" | "done" | "TARGET_ONLY" | "complete" => Tone::Good,
        "FAIL" | "conflict" => Tone::Bad,
        "PARTIAL" | "MANUAL_REVIEW" | "review" => Tone::Note,
        "doing" | "active" => Tone::Blue,
        _ => Tone::Neutral,
    }
}
pub(super) fn shown_result<'a>(
    kind: &str,
    status: &'a str,
    en: bool,
) -> (Tone, std::borrow::Cow<'a, str>) {
    let t = language(en);
    if !status.is_empty() {
        let prefix = match kind {
            "evidence" => Some(t("Deklaracja", "Declared")),
            "external_finding" => Some(t("Import", "Imported")),
            _ => None,
        };
        if let Some(prefix) = prefix {
            return (Tone::Neutral, format!("{prefix} · {status}").into());
        }
    }
    (tone(status), status.into())
}
impl App {
    pub(super) fn item_row(&mut self, ui: &mut Ui, p: &Project, id: Id) -> bool {
        let Some((kind, title)) = item(p, id) else {
            return false;
        };
        let c = colors(ui);
        let en = self.en();
        let expanded = match kind {
            "flow" | "arp" | "lldp" | "finding" | "insight" | "evidence" | "exception" => {
                audits::outline(&p.data, &p.data.records[&id], en).0
            }
            "traffic_series" => format!(
                "{}  /  {}",
                catalog::label("traffic_series", en),
                p.data.records[&id].get("page")
            ),
            _ => title.to_owned(),
        };
        let title = expanded.as_str();
        let r = row(ui, 54., title, false);
        let rect = r.rect;
        let painter = ui.painter();
        let label = category(kind, en);
        let (kind_icon, detail, status) = match kind {
            "asset" => {
                let a = &p.data.assets[&id];
                (
                    I::Assets,
                    format!(
                        "{}  /  {}  /  {}",
                        catalog::role_label(a.value("role"), en),
                        a.domain,
                        a.value("ip")
                    ),
                    a.value("tag"),
                )
            }
            "source" => (
                I::Source,
                format!("{}  /  {}", label, p.data.sources[&id].kind),
                "",
            ),
            "attachment" => (I::Clip, label.to_string(), ""),
            "report" => (I::Report, label.to_string(), ""),
            _ => {
                let d = &p.data.records[&id];
                let sub = [label, d.get("id"), d.get("owner"), d.get("due")]
                    .into_iter()
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>()
                    .join("   /   ");
                (
                    if kind == "task" { I::Task } else { I::File },
                    sub,
                    if d.get("result").is_empty() {
                        d.get("state")
                    } else {
                        d.get("result")
                    },
                )
            }
        };
        let (mark, caption) = shown_result(kind, status, en);
        let status = caption.as_ref();
        let status_width = if status.is_empty() || rect.width() < 340. {
            0.
        } else {
            width(ui, status, bold(12.)).min(135.) + 16.
        };
        let left = rect.left() + 42.;
        let usable = rect.width() - status_width - 71.;
        icon(
            painter,
            kind_icon,
            rect.left_center() + vec2(18., 0.),
            18.,
            c.accent,
        );
        text(
            painter,
            pos2(left, rect.top() + 17.),
            title,
            bold(14.5),
            c.ink,
            usable,
        );
        text(
            painter,
            pos2(left, rect.top() + 37.),
            &detail,
            font(12.5),
            c.dim,
            usable,
        );
        icon(
            painter,
            I::Right,
            rect.right_center() - vec2(14., 0.),
            15.,
            c.dim,
        );
        if status_width > 0. {
            let (ink, bg) = pair(c, mark);
            let pill = Rect::from_center_size(
                rect.right_center() - vec2(27. + status_width / 2., 0.),
                vec2(status_width, 23.),
            );
            painter.rect_filled(pill, 7, bg);
            text(
                painter,
                pill.left_center() + vec2(8., 0.),
                status,
                bold(12.),
                ink,
                status_width - 14.,
            );
        }
        let clicked = r.on_hover_text(format!("{title}\n{detail}")).clicked();
        if clicked {
            self.inspect(id)
        }
        clicked
    }
    pub(super) fn list(&mut self, title: &str, ids: Vec<Id>) {
        let mut term = String::new();
        let mut matching = ids.clone();
        self.drawer(Layer::new(title, 474., move |app, ui| {
            let p = app.data();
            let t = app.tr();
            let idx = app.idx.clone();
            let resp = search(
                ui,
                &mut term,
                t("Szukaj w zestawieniu", "Search list"),
                ui.available_width(),
            );
            if resp.changed() {
                let q = term.trim().to_lowercase();
                matching = ids
                    .iter()
                    .copied()
                    .filter(|id| idx.matches(id, &q))
                    .collect();
            }
            hint(ui, format!("{}   /   {}", matching.len(), ids.len()));
            if matching.is_empty() {
                message(
                    ui,
                    Tone::Neutral,
                    t(
                        "Brak pozycji w tym zakresie. Sprawdź filtr i źródła.",
                        "No records in this scope. Check filters and sources.",
                    ),
                );
            }
            ui.spacing_mut().item_spacing.y = 2.;
            ScrollArea::vertical()
                .id_salt("records")
                .max_height((ui.ctx().content_rect().height() - 275.).max(156.))
                .show_rows(ui, 54., matching.len(), |ui, range| {
                    for ix in range {
                        app.item_row(ui, &p, matching[ix]);
                    }
                });
            false
        }))
    }
    pub(super) fn view_section(&mut self, key: &str) {
        self.list(category(key, self.en()), self.idx.ids(key).to_vec())
    }
    pub(super) fn inspect(&mut self, id: Id) {
        let p = self.data();
        if p.reports.iter().any(|r| r.id == id) {
            self.open_report(id);
            return;
        }
        let Some((kind, title)) = item(&p, id) else {
            self.alert(
                Tone::Note,
                (self.tr())(
                    "Otwórz odpowiednią migawkę historyczną.",
                    "Open the corresponding historical snapshot.",
                ),
            );
            return;
        };
        let key = kind.to_string();
        let mut topic = 0;
        self.drawer(Layer::new(
            p.data.summary_names(title),
            475.,
            move |app, ui| {
                let p = app.data();
                let r = &p.data;
                let en = app.en();
                let t = app.tr();
                ui.horizontal_wrapped(|ui| {
                    badge(ui, Tone::Blue, category(&key, en));
                    hint(ui, short(id));
                });
                if let Some((_, name)) = item(&p, id) {
                    wrap(ui, r.summary_names(name));
                }
                let mut refs = Ids::new();
                if edit::editable(&key) {
                    ui.horizontal_wrapped(|ui| {
                        if small(ui, I::Edit, t("Edytuj", "Edit")).clicked() {
                            app.edit_item(id)
                        }
                        if small(ui, I::Clip, t("Dodaj dowód", "Attach evidence")).clicked() {
                            app.import_files(vec![], Some("attachment"), Some(id))
                        }
                        if small(ui, I::History, t("Historia", "History")).clicked() {
                            app.history_panel(Some(id))
                        }
                        if tiny(ui, I::Copy, t("Kopiuj UUID", "Copy UUID")).clicked() && !app.testing() {
                            ui.ctx().copy_text(id.to_string())
                        }
                    });
                }
                if let Some(related) = app.idx.related.get(&id) {
                    refs.extend(related);
                }
                if let Some(rec) = r.records.get(&id) {
                    ui.horizontal_wrapped(|ui| {
                        if !rec.get("result").is_empty() {
                            let (mark, caption) = shown_result(&rec.section, rec.get("result"), en);
                            badge(ui, mark, &caption);
                        }
                        if rec.approved {
                            if rec.section == "evidence" {
                                badge(ui, Tone::Blue, t("Dowód zatwierdzony", "Evidence approved"));
                            } else {
                                badge(ui, Tone::Good, t("Zatwierdzone", "Approved"));
                            }
                        }
                    });
                    if rec.section == "evidence" {
                        hint(ui, t(
                            "Deklaracja recenzenta. Wynik audytu sprawdzisz w powiązanym ustaleniu.",
                            "Reviewer's declaration. Open the linked finding to see the audit result.",
                        ));
                    }
                    for key in ["entity", "from", "to", "device"] {
                        let s = rec.get(key);
                        if let Ok(other) = s.parse::<Id>()
                            && other != id
                            && item(&p, other).is_some()
                        {
                            ui.horizontal_wrapped(|ui| {
                                hint(ui, catalog::label(key, en));
                                if link(ui, r.endpoint(s)).clicked() {
                                    app.inspect(other)
                                }
                            });
                        }
                    }
                    app.audit_links(ui, rec);
                    if rec.author.trim().is_empty() {
                        key_value(ui, t("Wersja wpisu", "Record revision"), &rec.revision.to_string());
                    } else {
                        key_value(
                            ui,
                            t("Autor i wersja", "Author and revision"),
                            &format!("{}  /  {}", rec.author, rec.revision),
                        );
                    }
                    if let Some(asset) = rec.asset {
                        app.item_row(ui, &p, asset);
                        refs.remove(&asset);
                    }
                    if let Some(source) = rec.source {
                        app.item_row(ui, &p, source);
                        refs.remove(&source);
                    }
                    for k in ["reason", "observed", "required", "recommendation", "retest"] {
                        if !rec.get(k).is_empty()
                            && !(rec.section == "insight" && k == "recommendation")
                            && !(rec.section == "check" && k == "required")
                        {
                            hr(ui);
                            overline(ui, catalog::label(k, en));
                            wrap(ui, rec.get(k));
                        }
                    }
                    hr(ui);
                    key_value(ui, t("Domena", "Domain"), &rec.domain);
                    key_value(ui, t("Czas", "Time"), &iso(rec.at));
                    for (k, v) in &rec.data {
                        if matches!(
                            (rec.section.as_str(), k.as_str()),
                            ("insight", "difference" | "window" | "significance" | "limitations")
                                | (
                                    "check",
                                    "action" | "device" | "criterion" | "answer" | "discrepancy"
                                )
                                | ("task", "state")
                                | ("evidence" | "external_finding", "result")
                        ) {
                            continue;
                        }
                        if !v.is_empty()
                            && !matches!(
                                k.as_str(),
                                "reason" | "observed" | "required" | "recommendation" | "retest" | "name"
                            )
                        {
                            if rec.section == "insight" && k == "state" {
                                key_value(ui, app.idx.label(k, en), audits::state_title(v, en));
                            } else {
                                key_value(ui, app.idx.label(k, en), v);
                            }
                        }
                    }
                    refs.extend(&rec.refs);
                    refs.remove(&id);
                } else if let Some(a) = r.assets.get(&id) {
                    app.asset_panel(ui, &p, a, &mut topic);
                    if topic != 4 {
                        hr(ui);
                        key_value(ui, "UUID", &id.to_string());
                        return false;
                    }
                    refs.extend(&a.links);
                    refs.extend(&a.attachments);
                    refs.extend(a.observations.values().flatten().map(|e| e.source));
                    if refs.is_empty() {
                        message(ui, Tone::Neutral, t(
                            "Brak powiązanych wpisów. Dodaj dowód lub powiąż aktywo w edytorze.",
                            "No links yet. Attach evidence or link another entry in the editor.",
                        ));
                    }
                } else if let Some(s) = r.sources.get(&id) {
                    key_value(ui, t("Domena", "Domain"), &s.domain);
                    key_value(ui, t("Źródło", "Source"), &s.kind);
                    key_value(ui, t("Obserwacja", "Observation"), &iso(s.observed));
                    key_value(ui, t("Import", "Imported"), &iso(s.imported));
                    key_value(ui, "SHA-256", &s.sha256);
                    badge(
                        ui,
                        if s.complete { Tone::Good } else { Tone::Note },
                        if s.complete {
                            t("Pełny odczyt", "Complete read")
                        } else {
                            t("Częściowy", "Partial")
                        },
                    );
                    for note in &s.issues {
                        hint(ui, note);
                    }
                    refs.extend(s.hosts.iter().map(|h| h.id));
                    refs.remove(&id);
                } else if let Some(f) = r.files.get(&id) {
                    key_value(ui, t("Opis", "Description"), &f.description);
                    key_value(ui, "SHA-256", &f.digest);
                    key_value(ui, t("Autor", "Author"), &f.author);
                    key_value(ui, t("Czas", "Time"), &iso(f.at));
                    if storage::exchange::requires_password(&p, f) {
                        badge(ui, Tone::Note, t("Zastrzeżony", "Restricted"));
                    }
                    if !f.external.is_empty() {
                        message(ui, Tone::Note, t(
                            "Materiał zewnętrzny. Sprawdź dostęp w chronionym repozytorium.",
                            "External material. Check the protected repository.",
                        ));
                        wrap(ui, &f.external);
                    } else {
                        ui.horizontal_wrapped(|ui| {
                            if matches!(f.content_type.as_str(), "png" | "jpeg" | "jpg")
                                && small(ui, I::Photo, t("Pokaż zdjęcie", "View image")).clicked()
                            {
                                app.retrieve(id, true)
                            }
                            if small(ui, I::Export, t("Zapisz kopię dowodu", "Save evidence copy")).clicked() {
                                app.retrieve(id, false)
                            }
                        });
                    }
                }
                if !refs.is_empty() {
                    hr(ui);
                    heading(ui, t("Dowody i powiązania", "Evidence and links"));
                    let count = refs.len();
                    for key in refs.iter().take(15) {
                        app.item_row(ui, &p, *key);
                    }
                    if count > 15 && link(ui, &format!("{} ({count})", t("Pokaż wszystkie", "View all"))).clicked() {
                        app.list(t("Powiązania", "Links"), refs.into_iter().collect())
                    }
                }
                hr(ui);
                key_value(ui, "UUID", &id.to_string());
                false
            },
        ))
    }
    pub(super) fn omni(&mut self) {
        let t = self.tr();
        let mut term = String::new();
        let mut focus = true;
        let mut matches = Vec::new();
        self.popup(Layer::new(
            t("Wyszukaj w projekcie", "Search project"),
            620.,
            move |app, ui| {
                let p = app.data();
                let s = search(
                    ui,
                    &mut term,
                    t(
                        "Urządzenia, zadania, raporty i dowody",
                        "Devices, tasks, reports and evidence",
                    ),
                    ui.available_width(),
                );
                if focus {
                    s.request_focus();
                    focus = false
                }
                let q = term.trim().to_lowercase();
                if s.changed() || matches.is_empty() && q.is_empty() {
                    matches = app
                        .idx
                        .hits
                        .keys()
                        .filter(|id| app.idx.matches(id, &q))
                        .take(250)
                        .copied()
                        .collect();
                    matches.sort_by_key(|id| {
                        item(&p, *id).map_or(5, |(key, _)| match key {
                            "asset" => 0,
                            "task" | "check" => 1,
                            "report" | "document" | "attachment" => 2,
                            _ => 3,
                        })
                    });
                }
                hint(
                    ui,
                    format!(
                        "{}  {}  /  250",
                        t("Widoczne wyniki", "Visible results"),
                        matches.len()
                    ),
                );
                if s.lost_focus()
                    && ui.input(|i| i.key_pressed(K::Enter))
                    && let Some(&id) = matches.first()
                {
                    app.inspect(id);
                    return true;
                }
                let mut close = false;
                ScrollArea::vertical()
                    .id_salt("everything")
                    .max_height((ui.ctx().content_rect().height() - 275.).clamp(170., 465.))
                    .show_rows(ui, 54., matches.len(), |ui, range| {
                        for i in range {
                            if app.item_row(ui, &p, matches[i]) {
                                close = true
                            }
                        }
                    });
                if matches.is_empty() {
                    message(
                        ui,
                        Tone::Neutral,
                        t("Nie znaleziono pasujących pozycji.", "No matching records."),
                    );
                }
                close
            },
        ))
    }
}

impl App {
    fn asset_panel(&mut self, ui: &mut Ui, p: &Project, a: &Asset, topic: &mut usize) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        let id = a.id;
        let problems = a.conflicts();
        ui.horizontal_wrapped(|ui| {
            for (n, title) in [
                t("Karta", "Details"),
                t("Pochodzenie", "Provenance"),
                t("Projekt", "Design"),
                t("Usługi", "Services"),
                t("Powiązania", "Links"),
            ]
            .into_iter()
            .enumerate()
            {
                if tab(ui, *topic == n, title).clicked() {
                    *topic = n
                }
            }
        });
        hr(ui);
        match *topic {
            0 => {
                ui.horizontal_wrapped(|ui| {
                    badge(ui, Tone::Blue, forms::lifecycle(&a.lifecycle, en));
                    hint(
                        ui,
                        format!("{}  {}  /  {}", t("Wersja", "Revision"), a.rev, a.author),
                    );
                });
                key_value(ui, t("Domena", "Domain"), &a.domain);
                key_value(ui, t("Zmieniono", "Modified"), &iso(a.updated));
                if !problems.is_empty() {
                    let list = problems
                        .iter()
                        .map(|k| catalog::label(k, en))
                        .collect::<Vec<_>>()
                        .join(", ");
                    message(
                        ui,
                        Tone::Note,
                        &format!("{}  •  {}", t("Rozbieżne dane", "Conflicting values"), list),
                    );
                    if link(ui, t("Porównaj z obserwacjami", "Compare observations")).clicked() {
                        *topic = 1
                    }
                }
                if self.idx.missing.contains(&id) {
                    let missing = self
                        .idx
                        .gaps
                        .iter()
                        .filter(|g| g.asset == Some(id) && g.target == id)
                        .map(|g| g.reason.as_str())
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" • ");
                    if !missing.is_empty() {
                        message(ui, Tone::Note, &missing);
                    }
                }
                let mut shown = BTreeSet::new();
                for group in catalog::ASSET_GROUPS {
                    let keys: Vec<_> = group
                        .fields()
                        .filter(|k| !a.value(k).is_empty() && shown.insert(*k))
                        .collect();
                    if keys.is_empty() {
                        continue;
                    }
                    gap(ui, 4.);
                    label(ui, group.title(en), 15.5, true, c.ink);
                    for k in keys {
                        let val = forms::display("asset", k, a.value(k), en);
                        let status = if a.approved.contains(k) {
                            t("Zatw.", "Appr.")
                        } else if !a.data.contains_key(k) {
                            t("Obs.", "Obs.")
                        } else {
                            ""
                        };
                        let key = if status.is_empty() {
                            self.idx.label(k, en).to_string()
                        } else {
                            format!("{}  /  {status}", self.idx.label(k, en))
                        };
                        key_value(ui, &key, val);
                    }
                }
                for (k, v) in &a.all() {
                    if !v.is_empty() && !shown.contains(k.as_str()) {
                        key_value(ui, self.idx.label(k, en), v);
                    }
                }
                hr(ui);
                ui.horizontal_wrapped(|ui| {
                    for (k, caption) in [
                        ("interface", t("Interfejs", "Interface")),
                        ("access", t("Uprawnienia", "Access")),
                        ("recovery", t("Odtwarzanie", "Recovery")),
                        ("task", t("Zadanie", "Task")),
                        ("risk", t("Ryzyko", "Risk")),
                    ] {
                        if small(ui, I::Add, caption).clicked() {
                            self.new_record(k, Some(id))
                        }
                    }
                });
            }
            1 => {
                let keys: BTreeSet<_> = a
                    .data
                    .keys()
                    .chain(a.observations.keys())
                    .chain(a.design.keys())
                    .collect();
                for key in keys {
                    if a.value(key).is_empty()
                        && !a.design.contains_key(key)
                        && !a.observations.contains_key(key)
                    {
                        continue;
                    }
                    ui.horizontal_wrapped(|ui| {
                        label(ui, catalog::label(key, en), 15., true, c.ink);
                        if problems.contains(&key.as_str()) {
                            badge(ui, Tone::Note, t("Konflikt", "Conflict"));
                        }
                    });
                    if let Some(value) = a.data.get(key) {
                        key_value(
                            ui,
                            if a.approved.contains(key) {
                                t("Zatwierdzono", "Approved")
                            } else {
                                t("Wpis", "Entry")
                            },
                            value,
                        );
                    }
                    if let Some(value) = a.design.get(key) {
                        key_value(ui, t("Projektowane", "Design"), value);
                    }
                    if let Some(values) = a.observations.get(key) {
                        for e in values.iter().rev() {
                            key_value(ui, t("Obserwacja", "Observed"), &e.value);
                            hint(
                                ui,
                                format!("{}  •  {}  /  {}", e.domain, iso(e.at), e.actor),
                            );
                            key_value(ui, t("Wczytano", "Imported"), &iso(e.imported));
                            let strength = if en {
                                match e.strength {
                                    Strength::Strong => "Strong",
                                    Strength::Field => "Field verified",
                                    Strength::Unknown => "Unknown",
                                    Strength::Probable => "Probable",
                                    Strength::Conflict => "Conflict",
                                }
                            } else {
                                e.strength.label()
                            };
                            badge(ui, Tone::Neutral, strength);
                            if let Some(source) = p.data.sources.get(&e.source)
                                && link(ui, &clip(&source.name, 41)).clicked()
                            {
                                self.inspect(source.id)
                            }
                        }
                    }
                    hr(ui);
                }
            }
            2 => {
                if a.design.is_empty() {
                    message(
                        ui,
                        Tone::Neutral,
                        t(
                            "Brak wartości projektowanych. Wybierz Edytuj i Projektowane.",
                            "No design values. Choose Edit and Design.",
                        ),
                    );
                }
                for (k, v) in &a.design {
                    if v.is_empty() {
                        continue;
                    }
                    overline(ui, catalog::label(k, en));
                    key_value(ui, t("Projekt", "Design"), v);
                    key_value(ui, t("Rejestr", "Recorded"), a.value(k));
                    if v != a.value(k) {
                        badge(
                            ui,
                            Tone::Note,
                            if a.value(k).is_empty() {
                                t("Brak potwierdzenia", "Unverified")
                            } else {
                                t("Różnica", "Difference")
                            },
                        );
                    }
                    rule(ui);
                }
            }
            3 => {
                let mut any = false;
                for s in p.data.sources.values() {
                    for host in s.hosts.iter().filter(|h| h.id == a.id) {
                        any = true;
                        hint(ui, format!("{}  /  {}", iso(host.at), s.domain));
                        if link(ui, &clip(&s.name, 47)).clicked() {
                            self.inspect(s.id)
                        }
                        key_value(ui, t("Stan hosta", "Host state"), &host.status);
                        key_value(ui, t("Nazwy", "Names"), &host.names.join(", "));
                        key_value(ui, t("Systemy", "Operating systems"), &host.os.join(", "));
                        for (k, v) in &host.addresses {
                            key_value(ui, k, v);
                        }
                        hint(
                            ui,
                            t(
                                "Brak pozycji nie oznacza zamkniętego portu.",
                                "An omitted port has no inferred state.",
                            ),
                        );
                        let mut jump = None;
                        if host.ports.len() > 80
                            && link(
                                ui,
                                &format!(
                                    "{}   ({})",
                                    t("Wszystkie usługi", "All services"),
                                    host.ports.len()
                                ),
                            )
                            .clicked()
                        {
                            jump = Some(s.id)
                        }
                        for port in host.ports.iter().take(80) {
                            port_card(ui, port, en)
                        }
                        if let Some(sid) = jump {
                            let aid = a.id;
                            let mut term = String::new();
                            self.drawer(Layer::new(
                                t("Usługi XML", "XML services"),
                                484.,
                                move |app, ui| {
                                    let p = app.data();
                                    let Some(host) = p
                                        .data
                                        .sources
                                        .get(&sid)
                                        .and_then(|s| s.hosts.iter().find(|h| h.id == aid))
                                    else {
                                        return true;
                                    };
                                    search(
                                        ui,
                                        &mut term,
                                        t("Port, usługa lub stan", "Port, service or state"),
                                        ui.available_width(),
                                    );
                                    let q = term.to_lowercase();
                                    let matches: Vec<_> = host
                                        .ports
                                        .iter()
                                        .filter(|port| {
                                            q.is_empty()
                                                || format!(
                                                    "{} {} {} {} {}",
                                                    port.number,
                                                    port.service,
                                                    port.state,
                                                    port.protocol,
                                                    port.product
                                                )
                                                .to_lowercase()
                                                .contains(&q)
                                        })
                                        .collect();
                                    let limit = ui.ctx().content_rect().height() - 282.;
                                    ScrollArea::vertical()
                                        .id_salt("ports")
                                        .max_height(limit.max(150.))
                                        .show_rows(ui, 46., matches.len(), |ui, range| {
                                            for n in range {
                                                let port = matches[n];
                                                let title = format!(
                                                    "{} / {}    {}   •   {}   {}",
                                                    port.protocol,
                                                    port.number,
                                                    port.state,
                                                    port.service,
                                                    port.version
                                                );
                                                let b = row(ui, 46., &title, false);
                                                text(
                                                    ui.painter(),
                                                    b.rect.left_center() + vec2(8., 0.),
                                                    &title,
                                                    bold(13.5),
                                                    colors(ui).ink,
                                                    b.rect.width() - 16.,
                                                );
                                                if b.clicked() {
                                                    let entry = port.clone();
                                                    app.drawer(Layer::new(
                                                        title,
                                                        440.,
                                                        move |_, ui| {
                                                            port_card(ui, &entry, en);
                                                            false
                                                        },
                                                    ))
                                                }
                                            }
                                        });
                                    false
                                },
                            ))
                        }
                    }
                }
                if let Some(ids) = self.idx.related.get(&id).cloned() {
                    for other in ids {
                        if p.data
                            .records
                            .get(&other)
                            .is_some_and(|r| r.section == "service_port")
                        {
                            self.item_row(ui, p, other);
                            any = true
                        }
                    }
                }
                if !any {
                    message(
                        ui,
                        Tone::Neutral,
                        t(
                            "Nie przypisano danych usług. Brak danych nie jest potwierdzeniem zamknięcia portów.",
                            "No service information is linked. This does not confirm closed ports.",
                        ),
                    );
                }
                if small(ui, I::Add, t("Dodaj usługę", "Add service")).clicked() {
                    self.new_record("service_port", Some(id))
                }
            }
            _ => {
                if small(ui, I::Add, t("Dodaj dokument", "Add document")).clicked() {
                    self.new_record("document", Some(id))
                }
            }
        }
    }
    fn retrieve(&mut self, id: Id, preview: bool) {
        let p = self.data();
        let t = self.tr();
        let f = &p.data.files[&id];
        let restricted = storage::exchange::requires_password(&p, f);
        let session_key = self.session.as_ref().unwrap().file.key.clone();
        let path = self.session.as_ref().unwrap().file.path.clone();
        let secret = self.passwords.field();
        let name = f.name.clone();
        let ext = match f.content_type.as_str() {
            "jpg" => "jpg",
            "jpeg" => "jpeg",
            "png" => "png",
            "xlsx" => "xlsx",
            "pdf" => "pdf",
            "txt" => "txt",
            "csv" => "csv",
            "docx" => "docx",
            "odt" => "odt",
            _ => {
                self.alert(
                    Tone::Bad,
                    t("Niedozwolony typ pliku.", "Unsupported file type."),
                );
                return;
            }
        };
        let mut dest =
            self.output_path(&format!("Dowod-{}-{}", short(id), short(Id::new_v4())), ext);
        let mut confirm = false;
        self.popup(Layer::new(
            t("Dostęp do dowodu", "Evidence access"),
            490.,
            move |app, ui| {
                wrap(ui, &name);
                if restricted {
                    secret.input(
                        ui,
                        t("Ponownie podaj hasło projektu", "Re-enter project password"),
                        "",
                        t,
                    );
                }
                if !preview {
                    exports::path_ui(app, ui, &mut dest, ext);
                    check(
                        ui,
                        &mut confirm,
                        t(
                            "Zatwierdzam zapis jawnej kopii",
                            "I approve an unencrypted copy",
                        ),
                    );
                }
                let allowed = (preview || confirm)
                    && (!restricted || !secret.is_empty())
                    && app.running.is_none();
                if ui
                    .add_enabled_ui(allowed, |ui| {
                        main_button(
                            ui,
                            if preview { I::Photo } else { I::Save },
                            if preview {
                                t("Wyświetl", "Show image")
                            } else {
                                t("Zapisz dowód", "Save evidence")
                            },
                        )
                    })
                    .inner
                    .clicked()
                {
                    let dest = dest.clone();
                    let object = p.clone();
                    let file = path.clone();
                    let key = session_key.clone();
                    let pass = secret.take();
                    app.work(
                        Job::Export,
                        t("Weryfikacja dowodu", "Verifying evidence"),
                        false,
                        move |_| {
                            let bytes = storage::exchange::read_attachment(
                                &object,
                                id,
                                &file,
                                &key,
                                pass.expose(),
                            )?;
                            drop(pass);
                            if preview {
                                let fmt = if ext == "png" {
                                    image::ImageFormat::Png
                                } else {
                                    image::ImageFormat::Jpeg
                                };
                                let mut input = image::ImageReader::with_format(
                                    std::io::Cursor::new(bytes.as_slice()),
                                    fmt,
                                );
                                let mut limits = image::Limits::default();
                                limits.max_image_width = Some(12000);
                                limits.max_image_height = Some(12000);
                                limits.max_alloc = Some(112 * 1024 * 1024);
                                input.limits(limits);
                                let pixels = input.decode()?.thumbnail(1920, 1920).into_rgba8();
                                let img = egui::ColorImage::from_rgba_unmultiplied(
                                    [pixels.width() as usize, pixels.height() as usize],
                                    pixels.as_raw(),
                                );
                                Ok((Some(img), dest))
                            } else {
                                storage::atomic_bytes(&dest, &bytes, false)?;
                                Ok((None, dest))
                            }
                        },
                        move |app, (image, dest)| {
                            app.dialog.pop();
                            if let Some(image) = image {
                                let tex = app.ctx.load_texture(
                                    "evidence",
                                    image,
                                    egui::TextureOptions::LINEAR,
                                );
                                app.popup(Layer::new(
                                    t("Zdjęcie", "Photo"),
                                    916.,
                                    move |_, ui| {
                                        let max = vec2(
                                            ui.available_width(),
                                            (ui.ctx().content_rect().height() - 158.).max(156.),
                                        );
                                        ui.add(
                                            egui::Image::from_texture(&tex)
                                                .max_size(max)
                                                .maintain_aspect_ratio(true),
                                        );
                                        false
                                    },
                                ));
                            } else {
                                app.export_success(&dest)
                            }
                        },
                    );
                }
                false
            },
        ))
    }
}
pub(super) fn port_card(ui: &mut Ui, port: &Port, en: bool) {
    let t = language(en);
    hr(ui);
    ui.horizontal_wrapped(|ui| {
        label(
            ui,
            format!("{}  /  {}", port.protocol, port.number),
            14.5,
            true,
            colors(ui).ink,
        );
        badge(ui, Tone::Blue, &port.state);
        hint(ui, &port.reason);
    });
    key_value(ui, t("Usługa", "Service"), &port.service);
    key_value(ui, t("Produkt", "Product"), &port.product);
    key_value(ui, t("Wersja", "Version"), &port.version);
    key_value(ui, t("Metoda", "Method"), &port.method);
    key_value(
        ui,
        t("Pewność", "Confidence"),
        &port.confidence.map(|s| s.to_string()).unwrap_or_default(),
    );
    if !port.extra.is_empty() {
        wrap(ui, &port.extra);
    }
}
