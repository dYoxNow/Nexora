use super::*;
use reports::Section;
#[derive(Default)]
pub(super) struct State {
    open: Vec<bool>,
    term: String,
    current: String,
    pending: bool,
    filtered: Vec<Vec<usize>>,
    selected: Option<(usize, usize)>,
    map: Option<usize>,
}
impl State {
    pub(super) fn for_book(book: &OpenReport) -> Self {
        let doc = book.document();
        let map = book
            .edition
            .pages
            .iter()
            .position(|p| matches!(&*p.heading, "Mapa" | "Mapa szczegółowa"));
        Self {
            open: doc
                .sections
                .iter()
                .enumerate()
                .map(|(i, s)| i == 0 || s.rows.len() <= 3 && s.required)
                .collect(),
            map,
            ..Default::default()
        }
    }
}
fn section_header(ui: &mut Ui, open: &mut bool, s: &Section, ix: usize, n: usize) {
    let c = colors(ui);
    let b = row(ui, 48., &s.title, false);
    let r = b.rect;
    if b.clicked() {
        *open = !*open
    }
    let pen = ui.painter();
    icon(
        pen,
        if *open { I::Down } else { I::Right },
        r.left_center() + vec2(16., 0.),
        18.,
        c.accent,
    );
    text(
        pen,
        r.left_center() + vec2(36., 0.),
        &format!("{:02}", ix + 1),
        bold(12.),
        c.dim,
        26.,
    );
    let count = if n != s.rows.len() {
        format!("{n} / {}", s.rows.len())
    } else if n > 0 {
        n.to_string()
    } else {
        String::new()
    };
    let w = width(ui, &count, bold(13.)) + 17.;
    text(
        pen,
        r.left_center() + vec2(65., 0.),
        &s.title,
        bold(16.),
        c.ink,
        r.width() - 70. - w,
    );
    if !count.is_empty() {
        text(
            pen,
            r.right_center() - vec2(w, 0.),
            &count,
            bold(13.),
            c.dim,
            w - 5.,
        );
    }
    b.on_hover_text(&s.title);
}
fn paint_cells(ui: &Ui, rect: Rect, values: &[String], widths: &[f32], header: bool, linked: bool) {
    let c = colors(ui);
    let pen = ui.painter();
    let start = rect.left_center();
    if header {
        pen.rect_filled(rect, 6, c.bg);
    } else if linked {
        icon(pen, I::Link, start + vec2(15., 0.), 15., c.accent)
    }
    let mut x = 30.;
    for (i, (v, w)) in values.iter().zip(widths).enumerate() {
        let value = v.replace(['\r', '\n'], " ");
        text(
            pen,
            start + vec2(x, 0.),
            &value,
            if header || i == 0 {
                bold(13.3)
            } else {
                font(13.7)
            },
            if header { c.dim } else { c.ink },
            w - 12.,
        );
        x += w;
    }
    pen.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0_f32, c.line),
    );
}
fn table(
    ui: &mut Ui,
    s: &Section,
    indices: Option<&[usize]>,
    selected: Option<usize>,
) -> Option<usize> {
    let total = indices.map_or(s.rows.len(), <[usize]>::len);
    if total == 0 {
        return None;
    }
    let mut clicked = None;
    let available = (ui.available_width() - 50.).max(230.);
    let units = s.widths.iter().sum::<f32>().max(1.);
    let mut widths = s
        .widths
        .iter()
        .zip(&s.heads)
        .map(|(w, h)| {
            (w / units * available).max((width(ui, h, bold(13.3)) + 20.).clamp(115., 260.))
        })
        .collect::<Vec<_>>();
    let extra = available - widths.iter().sum::<f32>();
    if let Some(w) = widths.last_mut() {
        *w += extra.max(0.)
    }
    let total_width = widths.iter().sum::<f32>() + 33.;
    let h = (ui.ctx().content_rect().height() * 0.43).clamp(125., 475.);
    ScrollArea::horizontal()
        .id_salt("doc-columns")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.set_width(total_width + 14.);
            ui.spacing_mut().item_spacing.y = 0.;
            let (r, _) = ui.allocate_exact_size(vec2(total_width, 35.), Sense::hover());
            paint_cells(ui, r, &s.heads, &widths, true, false);
            ScrollArea::vertical()
                .id_salt("doc-lines")
                .auto_shrink([false, true])
                .max_height(h)
                .show_rows(ui, 41., total, |ui, range| {
                    ui.set_width(total_width);
                    for k in range {
                        let ix = indices.map_or(k, |list| list[k]);
                        let v = &s.rows[ix];
                        let key = format!(
                            "{} · {} · {}",
                            s.title,
                            ix + 1,
                            v.first().map_or("", String::as_str)
                        );
                        let b = row(ui, 41., &key, selected == Some(ix));
                        paint_cells(ui, b.rect, v, &widths, false, s.refs[ix].is_some());
                        if b.on_hover_text(clip(&v.join("   •   "), 408)).clicked() {
                            clicked = Some(ix)
                        }
                    }
                });
        });
    clicked
}
fn searchable(x: &str, q: &str) -> bool {
    x.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .contains(q)
}
impl App {
    pub(super) fn read_edition(&mut self, ui: &mut Ui, b: &Arc<OpenReport>) {
        let t = self.tr();
        let en = self.en();
        let d = b.document();
        let c = colors(ui);
        let r = &b.meta;
        let w = ui.available_width();
        let tight = w < 762.;
        Frame::new()
            .fill(c.paper)
            .inner_margin(Margin::symmetric(if tight { 9 } else { 17 }, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.;
                    if tiny(ui, I::Back, t("Lista raportów", "Report list")).clicked() {
                        self.library.close();
                        return;
                    }
                    if !tight {
                        hint(ui, number(r));
                    }
                    badge(
                        ui,
                        if r.approved {
                            Tone::Good
                        } else {
                            Tone::Neutral
                        },
                        approval(r, en),
                    );
                    if d.demo {
                        badge(ui, Tone::Note, "DEMO");
                    }
                    let x = ui.available_size_before_wrap().x;
                    if x > 278. {
                        gap(ui, x - 278.);
                    }
                    if tiny(ui, I::More, t("Szczegóły wydania", "Edition details")).clicked() {
                        self.edition_info(b.clone())
                    }
                    if small(ui, I::Export, t("Eksportuj raport", "Export report")).clicked() {
                        self.report_formats(b.clone())
                    }
                    if small(ui, I::Print, t("Drukuj", "Print"))
                        .on_hover_text("Ctrl+P")
                        .clicked()
                    {
                        self.print_report(b.clone())
                    }
                });
                if self.library.book.is_none() {
                    return;
                }
                ui.horizontal_wrapped(|ui| {
                    label(
                        ui,
                        kind_title(d.kind, en),
                        if tight { 18. } else { 21. },
                        true,
                        c.ink,
                    );
                    let x = ui.available_size_before_wrap().x;
                    if x > 295. {
                        gap(ui, x - 295.);
                    }
                    if chip(
                        ui,
                        !self.library.print,
                        I::Report,
                        t("Treść raportu", "Report content"),
                    )
                    .clicked()
                    {
                        self.library.print = false
                    }
                    if chip(
                        ui,
                        self.library.print,
                        I::Eye,
                        t("Podgląd wydruku", "Print preview"),
                    )
                    .clicked()
                    {
                        self.library.print = true
                    }
                });
            });
        if self.library.book.is_none() {
            return;
        }
        if self.library.print {
            self.paper_view(ui, b);
            return;
        }
        let mut next = None;
        let state = &mut self.library.reader;
        Frame::new()
            .fill(c.bg)
            .inner_margin(Margin::symmetric(if tight { 8 } else { 18 }, 4))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let tip = t("Szukaj w treści", "Search report");
                    let input = search(ui, &mut state.term, tip, ui.available_width().min(280.));
                    if std::mem::take(&mut self.library.focus) {
                        input.request_focus()
                    }
                    if !state.term.is_empty()
                        && tiny(ui, I::Close, t("Wyczyść wyszukiwanie", "Clear search")).clicked()
                    {
                        state.term.clear()
                    }
                    if state.pending {
                        ui.spinner();
                    }
                    if small(ui, I::Down, t("Rozwiń wszystkie", "Expand all")).clicked() {
                        state.open.fill(true)
                    }
                    if small(ui, I::Up, t("Zwiń wszystkie", "Collapse all")).clicked() {
                        state.open.fill(false)
                    }
                    if let Some(i) = state.map
                        && small(ui, I::Map, t("Mapa wydania", "Edition map")).clicked()
                    {
                        next = Some(i)
                    }
                });
            });
        let phrase = state
            .term
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if phrase.is_empty() {
            state.current.clear();
            state.filtered.clear()
        }
        let lookup = if phrase != state.current && !state.pending && self.background < 7 {
            state.pending = true;
            Some(phrase)
        } else {
            None
        };
        let searching = !state.current.is_empty();
        let mut line = None;
        let doc_id = r.id;
        let mut view = ScrollArea::vertical()
            .id_salt(("report-screen", doc_id))
            .auto_shrink([false, false]);
        if lookup.is_some() {
            view = view.vertical_scroll_offset(0.)
        }
        view.show(ui, |ui| {
            let w = ui.available_width();
            let inset = ((w - 1160.) / 2.).max(if tight { 5. } else { 17. });
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.;
                gap(ui, inset);
                ui.vertical(|ui| {
                    ui.set_width((w - 2. * inset).max(170.));
                    ui.spacing_mut().item_spacing.y = 8.;
                    ui.visuals_mut().dark_mode = false;
                    let ink = theme(false);
                    ui.spacing_mut().item_spacing.x = 10.;
                    if !searching {
                        surface(ui, if tight { 11 } else { 18 }, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                icon_at(ui, I::Building, ink.accent);
                                label(ui, &d.site, 16., true, ink.ink);
                                hint(ui, format!("{}   •   {}", day(d.date), d.author));
                                badge(ui, Tone::Neutral, &d.class);
                            });
                            if !d.organization.is_empty() {
                                hint(ui, &d.organization);
                            }
                            ui.horizontal_wrapped(|ui| {
                                for (k, v) in &d.stats {
                                    badge(ui, Tone::Blue, &format!("{k}    {v}"));
                                }
                            });
                        });
                    } else {
                        let n = state.filtered.iter().map(Vec::len).sum::<usize>();
                        surface(ui, 10, |ui| {
                            hint(
                                ui,
                                format!(
                                    "{}   {n}     •     {}",
                                    t("Wiersze", "Rows"),
                                    state.current
                                ),
                            );
                        });
                    }
                    for (i, s) in d.sections.iter().enumerate() {
                        let indices = state.filtered.get(i).map(Vec::as_slice);
                        let count = indices.map_or(s.rows.len(), <[usize]>::len);
                        if searching
                            && count == 0
                            && !searchable(&s.note, &state.current)
                            && !searchable(&s.title, &state.current)
                        {
                            continue;
                        }
                        ui.push_id(i, |ui| {
                            surface(ui, 8, |ui| {
                                let open = &mut state.open[i];
                                section_header(ui, open, s, i, count);
                                if *open {
                                    if !s.note.is_empty() {
                                        Frame::new().inner_margin(Margin::symmetric(10, 4)).show(
                                            ui,
                                            |ui| {
                                                wrap(ui, &s.note);
                                            },
                                        );
                                    }
                                    let selected =
                                        state.selected.filter(|(ix, _)| *ix == i).map(|v| v.1);
                                    if let Some(index) = table(ui, s, indices, selected) {
                                        line = Some((i, index));
                                    }
                                }
                            });
                        });
                    }
                    gap(ui, 20.);
                });
            });
        });
        if let Some((i, k)) = line {
            state.selected = line;
            self.read_line(b.clone(), i, k)
        }
        if let Some(i) = next {
            self.library.preview.go(i);
            self.library.print = true
        }
        if let Some(query) = lookup {
            let d = b.edition.clone();
            self.post(
                Lane::Read,
                move || {
                    let filtered = d
                        .document
                        .sections
                        .iter()
                        .map(|s| {
                            let all = searchable(&s.title, &query)
                                || s.heads.iter().any(|v| searchable(v, &query));
                            s.rows
                                .iter()
                                .enumerate()
                                .filter(|(_, r)| all || r.iter().any(|v| searchable(v, &query)))
                                .map(|(n, _)| n)
                                .collect::<Vec<_>>()
                        })
                        .collect::<Vec<_>>();
                    Ok((query, filtered))
                },
                move |app, result| {
                    if !app.library.active(doc_id) {
                        return;
                    }
                    let state = &mut app.library.reader;
                    state.pending = false;
                    match result {
                        Ok((q, filtered)) => {
                            state.current = q;
                            state.filtered = filtered;
                            state.open.fill(true)
                        }
                        Err(e) => app.fail(e),
                    }
                },
            )
        }
    }

    fn read_line(&mut self, book: Arc<OpenReport>, i: usize, k: usize) {
        let t = self.tr();
        let s = &book.document().sections[i];
        let title = format!("{}    /    {}", s.title, k + 1);
        let at = self
            .data()
            .snapshots
            .iter()
            .find(|r| r.id == book.meta.snapshot)
            .cloned();
        let mut keys = Vec::new();
        let mut reason = String::new();
        if let Some(snap) = &at
            && let Some(id) = s.refs[k]
            && !matches!(book.document().kind, Kind::Investor | Kind::Ksc)
        {
            let reg = &snap.register;
            let mut ids = Ids::new();
            ids.insert(id);
            if let Some(edge) = book
                .document()
                .graph
                .as_ref()
                .and_then(|g| g.links.iter().find(|e| e.id == id))
            {
                ids.extend(&edge.sources);
                ids.insert(edge.a);
                ids.insert(edge.b);
                reason = edge.explanation.clone();
            }
            for key in ids {
                let name = if let Some(a) = reg.asset(key) {
                    a.name()
                } else if let Some(r) = reg.records.get(&key) {
                    r.name()
                } else if let Some(f) = reg.files.get(&key) {
                    if f.restricted {
                        t("Dowód zastrzeżony", "Restricted evidence")
                    } else {
                        &f.name
                    }
                } else if let Some(src) = reg.sources.get(&key) {
                    &src.name
                } else {
                    continue;
                };
                keys.push((key, clip(name, 72)));
            }
        }
        self.drawer(Layer::new(title, 474., move |app, ui| {
            let s = &book.document().sections[i];
            hint(ui, number(&book.meta));
            for (h, v) in s.heads.iter().zip(&s.rows[k]) {
                key_value(ui, h, v)
            }
            if !reason.is_empty() {
                message(ui, Tone::Neutral, &reason);
            }
            if let Some(at) = &at
                && !keys.is_empty()
            {
                hr(ui);
                overline(ui, t("DOWODY Z MIGAWKI", "SNAPSHOT EVIDENCE"));
                hint(ui, iso(at.cutoff));
                for (id, name) in &keys {
                    let b = row(ui, 37., name, false);
                    let c = colors(ui);
                    icon(
                        ui.painter(),
                        I::Link,
                        b.rect.left_center() + vec2(13., 0.),
                        17.,
                        c.accent,
                    );
                    text(
                        ui.painter(),
                        b.rect.left_center() + vec2(31., 0.),
                        name,
                        bold(14.),
                        c.accent,
                        b.rect.width() - 35.,
                    );
                    if b.on_hover_text(id.to_string()).clicked() {
                        app.historical_item(at.clone(), *id, name.clone())
                    }
                }
            }
            false
        }))
    }
    fn edition_info(&mut self, book: Arc<OpenReport>) {
        let t = self.tr();
        let en = self.en();
        self.drawer(Layer::new(
            t("Szczegóły wydania", "Edition details"),
            466.,
            move |app, ui| {
                let d = book.document();
                let m = &book.meta;
                heading(ui, &m.title);
                hint(ui, number(m));
                ui.horizontal_wrapped(|ui| {
                    badge(
                        ui,
                        if m.approved {
                            Tone::Good
                        } else {
                            Tone::Neutral
                        },
                        approval(m, en),
                    );
                    badge(ui, Tone::Blue, &d.class);
                });
                if m.approved {
                    key_value(
                        ui,
                        t("Zatwierdzenie", "Approval"),
                        &format!("{}\n{}", m.approved_by, iso(m.approved_at)),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    if !m.approved && main_button(ui, I::Check, t("Zatwierdź", "Approve")).clicked()
                    {
                        app.approve_edition(&book)
                    }
                    if btn(ui, I::New, t("Nowa rewizja", "New revision")).clicked() {
                        app.new_report(Some((m.snapshot, d.kind)))
                    }
                });
                hr(ui);
                key_value(ui, t("Obiekt", "Site"), &m.site);
                key_value(ui, t("Autor", "Author"), &m.author);
                key_value(ui, t("Data migawki", "Snapshot date"), &iso(m.at));
                key_value(
                    ui,
                    t("Liczba stron", "Page count"),
                    &book.edition.pages.len().to_string(),
                );
                key_value(
                    ui,
                    t("Arkusz podstawowy", "Base sheet"),
                    sheet_name(d.sheet, en),
                );
                key_value(ui, "SHA-256   /   PDF", &m.pdf);
                key_value(ui, "SHA-256   /   JSON.z", &m.model);
                let p = app.data();
                let other = p
                    .reports
                    .iter()
                    .filter(|v| v.kind == m.kind && v.snapshot == m.snapshot && v.id != m.id)
                    .collect::<Vec<_>>();
                if !other.is_empty() {
                    hr(ui);
                    overline(ui, t("POZOSTAŁE REWIZJE", "OTHER REVISIONS"));
                    for r in other.into_iter().rev() {
                        if link(ui, &format!("{}  •  {}", number(r), approval(r, en))).clicked() {
                            app.open_report(r.id)
                        }
                    }
                }
                false
            },
        ))
    }
}
fn icon_at(ui: &mut Ui, i: I, color: C) {
    let (a, _) = ui.allocate_exact_size(vec2(19., 21.), Sense::hover());
    icon(ui.painter(), i, a.center(), 18., color)
}
