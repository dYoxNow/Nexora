//! Virtualised inventory and linked registers. A query returns just row UUIDs.
//! Selection, sort and scroll state survive opening a nested evidence panel.
use super::forms::{display, pick};
use super::*;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

const ASSET: &str = "asset";
const VIEW_PREFIX: &str = "inventory.1/";
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Query {
    pub section: String,
    pub columns: Vec<String>,
    sort: String,
    descending: bool,
    text: String,
    mode: usize,
    filters: Fields,
}
impl Default for Query {
    fn default() -> Self {
        Self::section(ASSET)
    }
}
impl Query {
    fn section(key: &str) -> Self {
        let fields = match key {
            ASSET => "name role ip vendor model zone @status @domain owner",
            "check" => "id name result answer owner due @approval @asset group",
            "task" => "name state owner due priority criterion @asset",
            "public" => "name type address entity continuous confirmation handover @approval",
            "finding" | "external_finding" => "id name result owner due reason @asset",
            "cable" | "design" | "serial" | "lldp" | "cdp" => {
                "from port_a to port_b @domain @approval"
            }
            "allowed" | "flow" => "from to protocol direction port volume count @domain",
            "risk" => "name probability impact consequence owner state due",
            "document" => "name category owner version valid_from withdrawn hold @approval",
            _ => "",
        };
        let columns = if fields.is_empty() {
            catalog::group(key)
                .into_iter()
                .flat_map(|g| g.fields())
                .take(6)
                .chain(["@domain", "@approval"])
                .map(str::to_string)
                .collect()
        } else {
            fields.split_whitespace().map(str::to_string).collect()
        };
        Self {
            section: key.into(),
            columns,
            sort: String::new(),
            descending: false,
            text: String::new(),
            mode: 0,
            filters: Fields::new(),
        }
    }
    fn valid(&self) -> bool {
        (self.section == ASSET || catalog::group(&self.section).is_some())
            && !self.columns.is_empty()
            && self.columns.len() <= 500
            && self.columns.iter().all(|k| k.len() <= 192)
            && self.text.len() <= 4096
            && self.filters.len() <= 24
    }
    fn clean(&mut self) {
        self.filters.clear();
        self.mode = 0;
        self.text.clear()
    }
    fn filtered(&self) -> bool {
        !self.text.is_empty() || self.mode != 0 || !self.filters.is_empty()
    }
    fn apply(&self, r: &Register, idx: &Index, en: bool) -> Vec<Id> {
        let q = self.text.trim().to_lowercase();
        let asset = self.section == ASSET;
        let mut ids = if asset {
            idx.assets.clone()
        } else {
            idx.ids(&self.section).to_vec()
        };
        ids.retain(|id| {
            idx.matches(id, &q)
                && match self.mode {
                    1 if asset => idx.missing.contains(id),
                    2 if asset => idx.conflicts.contains(id),
                    3 if asset => idx.unresolved.contains(id),
                    4 if asset => r.assets[id].value("ip").trim().is_empty(),
                    1 => !r.records[id].approved,
                    2 => r.records[id].approved,
                    3 => matches!(r.records[id].get("result"), "FAIL" | "PARTIAL"),
                    _ => true,
                }
                && self.filters.iter().all(|(k, f)| {
                    let val = value(r, idx, *id, k, en);
                    val.trim() == f
                })
        });
        if !self.sort.is_empty() {
            let k = self.sort.as_str();
            ids.sort_by_cached_key(|id| {
                let v = value(r, idx, *id, k, en);
                let ip = if k == "ip" {
                    split(&v)
                        .next()
                        .and_then(|s| s.split(['%', '/']).next()?.parse::<std::net::IpAddr>().ok())
                } else {
                    None
                };
                let n = if matches!(
                    k,
                    "@revision"
                        | "probability"
                        | "impact"
                        | "port"
                        | "vlan"
                        | "volume"
                        | "count"
                        | "priority"
                ) {
                    v.parse::<u64>().ok()
                } else {
                    None
                };
                (v.is_empty(), ip, n, v.to_lowercase(), *id)
            });
            if self.descending {
                ids.reverse()
            }
        }
        ids
    }
}
#[derive(Default)]
pub(super) struct State {
    pub query: Query,
    pub rows: Arc<Vec<Id>>,
    visible: Ids,
    pub selected: Ids,
    prepared: Option<(u64, bool, Query)>,
    pending: bool,
    generation: u64,
    anchor: Option<Id>,
    seek: bool,
    reset_scroll: bool,
}
impl State {
    pub(super) fn current(&self, revision: u64, en: bool) -> bool {
        self.prepared
            .as_ref()
            .is_some_and(|(rev, lang, q)| *rev == revision && *lang == en && *q == self.query)
    }
}
fn value<'a>(r: &'a Register, idx: &Index, id: Id, k: &str, en: bool) -> Cow<'a, str> {
    let t = language(en);
    if k == "@id" {
        return Cow::Owned(id.to_string());
    }
    if let Some(a) = r.asset(id) {
        Cow::Borrowed(match k {
            "@life" => forms::lifecycle(&a.lifecycle, en),
            "@domain" => &a.domain,
            "@author" => &a.author,
            "@revision" => return Cow::Owned(a.rev.to_string()),
            "@change" => return Cow::Owned(day(a.updated)),
            "@status" if idx.conflicts.contains(&id) => t("Konflikt", "Conflict"),
            "@status" if idx.missing.contains(&id) => t("Braki", "Missing"),
            "@status" if idx.unresolved.contains(&id) => t("Do ustalenia", "Unidentified"),
            "@status" if a.approved.is_empty() => t("Do oceny", "Unreviewed"),
            "@status" => t("Zatw. pola", "Fields approved"),
            _ => display(ASSET, k, a.value(k), en),
        })
    } else if let Some(d) = r.records.get(&id) {
        Cow::Borrowed(match k {
            "@asset" => d.asset.and_then(|id| r.asset(id)).map_or("", Asset::name),
            "@domain" => &d.domain,
            "@author" => &d.author,
            "@approval" => {
                if d.approved {
                    t("Tak", "Yes")
                } else {
                    t("Nie", "No")
                }
            }
            "@revision" => return Cow::Owned(d.revision.to_string()),
            "@change" => return Cow::Owned(day(d.modified)),
            "name" => d.name(),
            _ => display(&d.section, k, d.get(k), en),
        })
    } else {
        Cow::Borrowed("")
    }
}
fn column_width(k: &str) -> f32 {
    match k {
        "name" | "action" | "evidence" | "reason" => 202.,
        "model" | "ip" | "from" | "to" | "address" | "@asset" => 164.,
        "@id" => 284.,
        "role" | "owner" | "@domain" | "vendor" | "@author" | "@life" => 135.,
        "@revision" | "vlan" | "protocol" | "port" => 91.,
        "result" | "answer" => 176.,
        _ => 125.,
    }
}
fn column_choice(p: &Project, idx: &Index, section: &str, meta: bool) -> Vec<String> {
    let mut keys = if section == ASSET {
        let mut keys = catalog::field_list();
        let seen: BTreeSet<_> = keys.iter().cloned().collect();
        keys.extend(idx.asset_keys.difference(&seen).cloned());
        if meta {
            keys.extend(["@status", "@life"].map(str::to_owned))
        }
        keys
    } else {
        let mut keys: Vec<_> = catalog::group(section)
            .into_iter()
            .flat_map(|g| g.fields())
            .map(str::to_string)
            .collect();
        let mut unique: BTreeSet<_> = keys.iter().cloned().collect();
        for r in p.data.rows(section) {
            for k in r.data.keys() {
                if unique.insert(k.to_owned()) {
                    keys.push(k.to_owned())
                }
            }
        }
        if meta {
            keys.extend(["@approval", "@asset"].map(str::to_owned))
        }
        keys
    };
    if meta {
        keys.extend(["@domain", "@revision", "@author", "@change", "@id"].map(str::to_owned))
    }
    keys
}
impl App {
    pub(super) fn inventory_scope(&mut self, section: &str, mode: usize) {
        let state = &mut self.inventory;
        if section == state.query.section {
            state.query.clean()
        } else {
            state.query = Query::section(section)
        }
        state.query.mode = mode;
        state.reset_scroll = true;
        state.selected.clear();
        state.anchor = None;
        self.go(Page::Assets);
    }
    fn inventory_query(&mut self, p: &Arc<Project>) -> bool {
        let en = self.en();
        let state = &mut self.inventory;
        let target = (p.revision, en, state.query.clone());
        if state.prepared.as_ref() == Some(&target) {
            return true;
        }
        if !state.pending {
            state.pending = true;
            state.generation += 1;
            let n = state.generation;
            let q = state.query.clone();
            let register = p.data.clone();
            let idx = self.idx.clone();
            self.post(
                Lane::Read,
                move || Ok(q.apply(&register, &idx, en)),
                move |app, result| {
                    let state = &mut app.inventory;
                    if state.generation != n {
                        return;
                    }
                    state.pending = false;
                    match result {
                        Ok(ids) => {
                            if let Some((_, _, prior)) = &state.prepared
                                && prior != &target.2
                            {
                                state.reset_scroll = true
                            }
                            state.prepared = Some(target);
                            state.visible = ids.iter().copied().collect();
                            state.rows = Arc::new(ids);
                            state.selected.retain(|id| app.idx.hits.contains_key(id));
                        }
                        Err(e) => app.fail(e),
                    }
                },
            );
        }
        false
    }
    pub(super) fn inventory_view(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        let p = self.data();
        let title = t("Inwentaryzacja", "Inventory");
        let height = ui.available_height();
        let margin = if ui.available_width() > 780. { 21 } else { 12 };
        ScrollArea::vertical()
            .id_salt("inventory-panel")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let start = ui.cursor().min.y;
                Frame::new()
                    .inner_margin(Margin::same(margin))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            label(ui, title, 25., true, c.ink);
                            let section = &self.inventory.query.section;
                            let asset = section == ASSET;
                            let editable = edit::editable(section);
                            let import_as = section.clone();
                            let count = if asset {
                                self.idx.assets.len()
                            } else {
                                self.idx.count(section)
                            };
                            badge(ui, Tone::Neutral, &count.to_string());
                            if !self.pref().drafts.is_empty()
                                && chip(
                                    ui,
                                    false,
                                    I::History,
                                    &format!(
                                        "{}  {}",
                                        t("Szkice", "Drafts"),
                                        self.pref().drafts.len()
                                    ),
                                )
                                .clicked()
                            {
                                self.show_drafts()
                            }
                            let create = t(
                                if asset { "Dodaj aktywo" } else { "Dodaj wpis" },
                                if asset { "Add asset" } else { "New entry" },
                            );
                            let measure = |label: &str| {
                                (width(ui, label, bold(14.)) + 51.).ceil()
                                    + ui.spacing().item_spacing.x
                            };
                            let need = measure(t("Importuj", "Import"))
                                + measure(t("Eksportuj", "Export"))
                                + if editable { measure(create) } else { 0. };
                            let remaining = ui.available_rect_before_wrap().width();
                            if remaining > need {
                                gap(ui, remaining - need)
                            }
                            if btn(ui, I::Import, t("Importuj", "Import")).clicked() {
                                self.import_files(
                                    vec![],
                                    if editable { Some(&import_as) } else { None },
                                    None,
                                )
                            }
                            if btn(ui, I::Export, t("Eksportuj", "Export")).clicked() {
                                self.export_register(false)
                            }
                            if editable && main_button(ui, I::Add, create).clicked() {
                                if asset {
                                    self.new_asset()
                                } else {
                                    self.new_record(&import_as, None)
                                }
                            }
                        });
                        gap(ui, 3.);
                        let active = self.inventory.query.section.clone();
                        ui.horizontal_wrapped(|ui| {
                            for section in
                                [ASSET, "site", "entity", "service", "system", "public", "document"]
                            {
                                let caption = if section == ASSET {
                                    t("Aktywa", "Assets")
                                } else {
                                    inspect::category(section, en)
                                };
                                if tab(ui, active == section, caption).clicked() {
                                    self.inventory_scope(section, 0)
                                }
                            }
                            if chip(ui, false, I::Stack, t("Wszystkie rejestry", "All registers")).clicked() {
                                self.section_menu()
                            }
                        });
                        if !matches!(
                            active.as_str(),
                            "asset" | "site" | "entity" | "service" | "system" | "public" | "document"
                        ) {
                            ui.horizontal_wrapped(|ui| {
                                heading(ui, inspect::category(&active, en));
                                if !edit::editable(&active) {
                                    badge(ui, Tone::Neutral, t("Wynik wyliczony lub źródłowy", "Calculated or imported result"));
                                }
                            });
                        }
                        if active == "public" {
                            ui.horizontal_wrapped(|ui| {
                                hint(ui, t(
                                    "Art. 7 ust. 2 pkt 9–10 UKSC   /   wymagane potwierdzenie administratora.",
                                    "Article 7(2)(9–10) UKSC   /   administrator confirmation required.",
                                ));
                                if small(ui, I::Eye, t("Podgląd wykazu", "Review public list")).clicked() {
                                    self.review_public()
                                }
                            });
                        }
                        gap(ui, 3.);
                        surface(ui, 12, |ui| {
                            self.table_tools(ui, &p);
                            let ready = self.inventory_query(&p);
                            let used = ui.cursor().min.y - start;
                            let h = (height - used - f32::from(margin) - 14.).max(154.);
                            if ready {
                                self.table(ui, &p, h)
                            } else {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    hint(ui, t("Przygotowywanie widoku…", "Preparing view…"));
                                });
                                ui.set_min_height(h);
                            }
                        });
                    });
            });
    }
    fn table_tools(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        let section = self.inventory.query.section.clone();
        let asset = section == ASSET;
        let idx = self.idx.clone();
        let count = if asset {
            idx.assets.len()
        } else {
            idx.count(&section)
        };
        let width = ui.available_width();
        ui.horizontal_wrapped(|ui| {
            let w = (width - 625.).clamp(182., 344.).min(width);
            let s = search(
                ui,
                &mut self.inventory.query.text,
                t("Szukaj w rejestrze", "Search register"),
                w,
            );
            if self.inventory.seek {
                s.request_focus();
                self.inventory.seek = false
            }
            let filters = if asset {
                vec![
                    t("Wszystkie", "All"),
                    t("Braki", "Missing"),
                    t("Konflikty", "Conflicts"),
                    t("Nierozpoznane", "Unidentified"),
                    t("Bez IP", "No IP"),
                ]
            } else {
                vec![
                    t("Wszystkie", "All"),
                    t("Bez akceptacji", "Unapproved"),
                    t("Zatwierdzone", "Approved"),
                    t("Rozbieżności", "Issues"),
                ]
            };
            for (i, key) in filters.iter().enumerate() {
                if tab(ui, self.inventory.query.mode == i, key).clicked() {
                    self.inventory.query.mode = i
                }
            }
            if small(ui, I::Filter, t("Filtry", "Filters")).clicked() {
                self.inventory_filters()
            }
            if small(ui, I::Columns, t("Kolumny", "Columns")).clicked() {
                self.inventory_columns()
            }
            if small(ui, I::Bookmark, t("Widoki", "Views")).clicked() {
                self.inventory_presets()
            }
        });
        let selected = self.inventory.selected.len();
        let hidden = self
            .inventory
            .selected
            .iter()
            .filter(|id| !self.inventory.visible.contains(id))
            .count();
        ui.horizontal_wrapped(|ui| {
            hint(
                ui,
                format!(
                    "{}  {}  /  {count}",
                    t("Wyniki", "Rows"),
                    self.inventory.rows.len()
                ),
            );
            if self.inventory.query.filtered() {
                for (k, v) in &self.inventory.query.filters {
                    badge(
                        ui,
                        Tone::Blue,
                        &format!("{}  •  {}", idx.label(k, en), clip(v, 15)),
                    );
                }
                if link(ui, t("Wyczyść filtry", "Clear filters")).clicked() {
                    self.inventory.query.clean()
                }
            }
            if selected > 0 {
                badge(
                    ui,
                    Tone::Blue,
                    &format!("{}  {selected}", t("Zaznaczono", "Selected")),
                );
                if hidden > 0 {
                    badge(
                        ui,
                        Tone::Note,
                        &format!("{}  {hidden}", t("Poza filtrem", "Outside filter")),
                    );
                }
                if edit::editable(&section) {
                    if selected == 1 {
                        if small(ui, I::Edit, t("Edytuj", "Edit")).clicked()
                            && let Some(&id) = self.inventory.selected.first()
                        {
                            self.edit_item(id)
                        }
                    } else if small(ui, I::Edit, t("Edycja seryjna", "Bulk edit")).clicked() {
                        self.batch_form()
                    }
                }
                if link(ui, t("Odznacz", "Deselect")).clicked() {
                    self.inventory.selected.clear();
                    self.inventory.anchor = None
                }
            }
            if small(ui, I::Export, "CSV").clicked() {
                self.export_register(true)
            }
            if !p.history.is_empty() && link(ui, t("Historia zmian", "Change history")).clicked() {
                self.history_panel(None)
            }
            if self
                .undo
                .as_ref()
                .is_some_and(|(rev, _, _)| *rev == p.revision)
                && small(ui, I::Undo, t("Cofnij", "Undo"))
                    .on_hover_text("Ctrl + Z")
                    .clicked()
            {
                self.undo_edit()
            }
        });
    }

    fn table(&mut self, ui: &mut Ui, p: &Project, h: f32) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        let idx = self.idx.clone();
        let r = &p.data;
        let state = &mut self.inventory;
        let ids = state.rows.clone();
        if ids.is_empty() {
            hr(ui);
            gap(ui, 13.);
            let filtered = state.query.filtered();
            if filtered {
                heading(ui, t("Brak wyników", "No matches"));
                hint(
                    ui,
                    t(
                        "Zmniejsz liczbę warunków lub wyszukaj inne wyrażenie.",
                        "Remove a filter or try a different search.",
                    ),
                );
                if btn(ui, I::Refresh, t("Pokaż wszystkie", "Show all")).clicked() {
                    state.query.clean()
                }
            } else {
                heading(ui, t("Rejestr jest pusty", "No entries yet"));
                if state.query.section == ASSET {
                    hint(
                        ui,
                        t(
                            "Dodaj aktywo z dokumentacji lub zaimportuj rejestr. Adres IP jest opcjonalny.",
                            "Add an asset from documentation or import a register. The IP address is optional.",
                        ),
                    );
                } else if edit::editable(&state.query.section) {
                    hint(
                        ui,
                        t(
                            "Wybierz „Dodaj wpis” lub zaimportuj dane.",
                            "Choose New entry or import data.",
                        ),
                    );
                } else {
                    hint(
                        ui,
                        t(
                            "Powiąż dane źródłowe i uruchom audyt.",
                            "Attach source data and run an audit.",
                        ),
                    );
                }
            }
            gap(ui, 20.);
            return;
        }
        let available = (ui.available_width() - 50.).max(60.);
        let natural = state
            .query
            .columns
            .iter()
            .map(|k| column_width(k))
            .sum::<f32>();
        let sc = (available / natural.max(1.)).clamp(0.78, 1.3);
        let columns: Vec<_> = state
            .query
            .columns
            .iter()
            .map(|k| (k.clone(), (column_width(k) * sc).floor()))
            .collect();
        let w = (columns.iter().map(|(_, w)| *w).sum::<f32>() + 50.).max(ui.available_width());
        let mut open = None;
        let mut edit = None;
        let reset = std::mem::take(&mut state.reset_scroll);
        let scroll_x = ScrollArea::horizontal()
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
            .id_salt(("asset-x", &state.query.section))
            .auto_shrink([false, true])
            .max_height(h);
        scroll_x.show(ui, |ui| {
            ui.set_width(w);
            ui.spacing_mut().item_spacing = vec2(0., 0.);
            let (r_head, _) = ui.allocate_exact_size(vec2(w, 36.), Sense::hover());
            ui.painter().rect_filled(r_head, 7, c.hover);
            let mut x = r_head.left() + 40.;
            let all = !ids.is_empty()
                && state.selected.len() >= ids.len()
                && ids.iter().all(|id| state.selected.contains(id));
            if cell_toggle(
                ui,
                r_head,
                all,
                t("Zaznacz widoczne", "Select filtered rows"),
                "head",
            )
            .clicked()
            {
                if all {
                    for id in ids.iter() {
                        state.selected.remove(id);
                    }
                } else {
                    state.selected.extend(ids.iter().copied())
                }
            }
            for (k, width) in &columns {
                let rect = Rect::from_min_size(pos2(x, r_head.top()), vec2(*width, 36.));
                x += *width;
                if !ui.is_rect_visible(rect) {
                    continue;
                }
                let title = idx.label(k, en);
                let name = format!("{}  /  {title}", t("Sortuj", "Sort"));
                let res = ui.interact(rect, ui.scope_id().with(("head", k)), Sense::click());
                named(&res, &name);
                focus(&res, c);
                let active = state.query.sort == *k;
                let color = if active || res.hovered() {
                    c.accent
                } else {
                    c.dim
                };
                text(
                    ui.painter(),
                    rect.left_center() + vec2(6., 0.),
                    title,
                    bold(13.),
                    color,
                    *width - if active { 28. } else { 12. },
                );
                if active {
                    icon(
                        ui.painter(),
                        if state.query.descending {
                            I::Down
                        } else {
                            I::Up
                        },
                        rect.right_center() - vec2(15., 0.),
                        15.,
                        color,
                    )
                }
                if res
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(name)
                    .clicked()
                {
                    state.query.descending = active && !state.query.descending;
                    state.query.sort = k.clone();
                }
            }
            let mut vertical = ScrollArea::vertical()
                .id_salt(("asset-y", &state.query.section))
                .auto_shrink([false, false])
                .max_height(((h - 47.) / 42.).floor().max(2.) * 42.);
            if reset {
                vertical = vertical.vertical_scroll_offset(0.)
            }
            vertical.show_rows(ui, 42., ids.len(), |ui, range| {
                ui.set_width(w);
                for i in range {
                    let id = ids[i];
                    let selected = state.selected.contains(&id);
                    let Some((_, title)) = inspect::item(p, id) else {
                        ui.allocate_space(vec2(w, 42.));
                        continue;
                    };
                    let (line, _) = ui.allocate_exact_size(vec2(w, 42.), Sense::hover());
                    let content = Rect::from_min_max(line.min + vec2(40., 0.), line.max);
                    let response =
                        ui.interact(content, ui.scope_id().with(("row", id)), Sense::click());
                    let title = clip(title, 155);
                    let focus_name = format!("{}  /  {title}", t("Otwórz", "Open"));
                    named(&response, &focus_name);
                    focus(&response, c);
                    if selected || response.hovered() {
                        ui.painter()
                            .rect_filled(line, 6, if selected { c.tint } else { c.hover });
                    }
                    ui.painter().hline(
                        line.x_range(),
                        line.bottom() - 0.5,
                        Stroke::new(1.0_f32, c.line),
                    );
                    let check = cell_toggle(
                        ui,
                        line,
                        selected,
                        &format!("{}  /  {title}", t("Wybierz", "Select")),
                        id,
                    );
                    let mods = ui.input(|s| s.modifiers);
                    if check.clicked() || response.clicked() && (mods.command || mods.shift) {
                        if mods.shift
                            && let Some(a) = state
                                .anchor
                                .and_then(|id| ids.iter().position(|v| *v == id))
                        {
                            state
                                .selected
                                .extend(ids[a.min(i)..=a.max(i)].iter().copied());
                        } else if !state.selected.remove(&id) {
                            state.selected.insert(id);
                        }
                        state.anchor = Some(id);
                    } else if response.double_clicked() && edit::editable(&state.query.section) {
                        edit = Some(id)
                    } else if response.clicked() {
                        open = Some(id)
                    }
                    if response.has_focus()
                        && ui.input(|i| i.key_pressed(K::Space))
                        && !state.selected.remove(&id)
                    {
                        state.selected.insert(id);
                    }
                    let mut x = content.left();
                    let mut tip = None;
                    for (k, cw) in &columns {
                        let rect = Rect::from_min_size(pos2(x, line.top()), vec2(*cw, 42.));
                        x += *cw;
                        if !ui.is_rect_visible(rect) {
                            continue;
                        }
                        let v = value(r, &idx, id, k, en);
                        let left = rect.left_center() + vec2(6., 0.);
                        if v.is_empty() {
                            text(ui.painter(), left, "—", font(13.), c.dim, cw - 12.);
                            continue;
                        }
                        if k == "@status"
                            || k == "result"
                            || k == "state" && state.query.section == "task"
                        {
                            let (mark, caption) =
                                inspect::shown_result(&state.query.section, &v, en);
                            let tone = if k == "@status" {
                                if idx.conflicts.contains(&id) {
                                    Tone::Bad
                                } else if idx.missing.contains(&id) {
                                    Tone::Note
                                } else {
                                    Tone::Neutral
                                }
                            } else {
                                mark
                            };
                            let v = caption;
                            let (ink, bg) = pair(c, tone);
                            let size = (width(ui, &v, bold(12.5)) + 16.).min(cw - 10.);
                            ui.painter().rect_filled(
                                Rect::from_min_size(left - vec2(0., 12.), vec2(size, 24.)),
                                7,
                                bg,
                            );
                            text(
                                ui.painter(),
                                left + vec2(8., 0.),
                                &v,
                                bold(12.5),
                                ink,
                                size - 13.,
                            );
                        } else {
                            let nv = clip(&v, 220);
                            text(
                                ui.painter(),
                                left,
                                &nv,
                                if k == "name" { bold(14.) } else { font(13.5) },
                                if k == "name" { c.accent } else { c.ink },
                                cw - 12.,
                            );
                        }
                        if response.hovered() && ui.rect_contains_pointer(rect) {
                            tip = Some(format!("{}\n{}", idx.label(k, en), clip(&v, 700)));
                        }
                    }
                    if let Some(tip) = tip {
                        response.on_hover_text(tip);
                    }
                }
            });
        });
        if let Some(id) = edit {
            self.edit_item(id)
        } else if let Some(id) = open {
            self.inspect(id)
        }
    }
    pub(super) fn section_menu(&mut self) {
        let en = self.en();
        let t = self.tr();
        let mut term = String::new();
        let mut groups = Vec::new();
        groups.push((ASSET, t("Aktywa", "Assets")));
        groups.extend(
            catalog::SECTIONS
                .iter()
                .filter(|g| g.key != "attachment")
                .map(|g| (g.key, g.title(en))),
        );
        groups.sort_by_key(|(_, name)| name.to_lowercase());
        self.popup(Layer::new(
            t("Wszystkie rejestry", "All registers"),
            555.,
            move |app, ui| {
                let c = colors(ui);
                search(
                    ui,
                    &mut term,
                    t("Szukaj rejestru", "Find register"),
                    ui.available_width(),
                );
                let q = term.trim().to_lowercase();
                let hits: Vec<_> = groups
                    .iter()
                    .filter(|(k, s)| s.to_lowercase().contains(&q) || k.contains(&q))
                    .collect();
                let mut click = None;
                hint(
                    ui,
                    t(
                        "Każdy wpis ma własny UUID i historię zmian.",
                        "Each entry has a UUID and a revision history.",
                    ),
                );
                ScrollArea::vertical()
                    .id_salt("sections")
                    .max_height((ui.ctx().content_rect().height() - 270.).clamp(170., 483.))
                    .show_rows(ui, 36., hits.len(), |ui, range| {
                        for i in range {
                            let (k, title) = *hits[i];
                            let r = row(ui, 36., title, k == app.inventory.query.section);
                            let rect = r.rect;
                            icon(
                                ui.painter(),
                                if edit::editable(k) { I::Sheet } else { I::Eye },
                                rect.left_center() + vec2(17., 0.),
                                18.,
                                c.accent,
                            );
                            text(
                                ui.painter(),
                                rect.left_center() + vec2(38., 0.),
                                title,
                                bold(14.),
                                c.ink,
                                rect.width() - 110.,
                            );
                            let n = if k == ASSET {
                                app.idx.assets.len()
                            } else {
                                app.idx.count(k)
                            };
                            text(
                                ui.painter(),
                                rect.right_center() - vec2(60., 0.),
                                &n.to_string(),
                                bold(13.),
                                c.dim,
                                56.,
                            );
                            if r.clicked() {
                                click = Some(k)
                            }
                        }
                    });
                if let Some(k) = click {
                    app.inventory_scope(k, 0);
                    return true;
                }
                false
            },
        ))
    }
    fn inventory_filters(&mut self) {
        let t = self.tr();
        let en = self.en();
        let idx = self.idx.clone();
        let p = self.data();
        let q = &self.inventory.query;
        let section = q.section.clone();
        let mut fields = q.filters.clone();
        let aset = section == ASSET;
        let fields_all = if aset {
            vec![
                "role", "@domain", "zone", "site", "owner", "vendor", "@life", "vlan",
            ]
        } else {
            vec![
                "@domain", "owner", "@asset", "@author", "result", "state", "group", "category",
                "basis",
            ]
        };
        let mut choices = vec![];
        for k in fields_all {
            let ids = if aset {
                &idx.assets[..]
            } else {
                idx.ids(&section)
            };
            let vals = ids
                .iter()
                .map(|id| value(&p.data, &idx, *id, k, en).trim().to_string())
                .filter(|v| !v.is_empty())
                .collect::<BTreeSet<_>>();
            if !vals.is_empty() {
                choices.push((k, vals))
            }
        }
        let mut terms = Fields::new();
        self.popup(Layer::new(
            t("Filtruj rejestr", "Filter register"),
            462.,
            move |app, ui| {
                if choices.is_empty() {
                    hint(ui, t("Brak wartości w rejestrze.", "No data to filter."));
                }
                for (k, v) in &choices {
                    ui.push_id(k, |ui| {
                        overline(ui, idx.label(k, en));
                        let term = terms.entry(k.to_string()).or_default();
                        if v.len() > 150 {
                            search(
                                ui,
                                term,
                                t("Szukaj wartości", "Find value"),
                                ui.available_width(),
                            );
                        }
                        let seek = term.to_lowercase();
                        let sel = fields.entry(k.to_string()).or_default();
                        pick(
                            ui,
                            idx.label(k, en),
                            sel,
                            v.iter()
                                .filter(|s| seek.is_empty() || s.to_lowercase().contains(&seek))
                                .take(250)
                                .map(|s| (s.as_str(), s.as_str())),
                            Some(t("Dowolne", "All")),
                            ui.available_width(),
                        );
                    });
                }
                hr(ui);
                ui.horizontal_wrapped(|ui| {
                    if main_button(ui, I::Check, t("Zastosuj filtry", "Apply filters")).clicked() {
                        fields.retain(|_, v| !v.is_empty());
                        app.inventory.query.filters = fields.clone();
                        return true;
                    }
                    if flat(ui, t("Wyczyść", "Clear")).clicked() {
                        fields.clear();
                        terms.clear()
                    }
                    false
                })
                .inner
            },
        ))
    }

    fn inventory_columns(&mut self) {
        let idx = self.idx.clone();
        let mut list = self.inventory.query.columns.clone();
        let t = self.tr();
        let en = self.en();
        let section = self.inventory.query.section.clone();
        let keys = column_choice(&self.data(), &self.idx, &section, true);
        let mut term = String::new();
        self.popup(Layer::new(
            t(
                "Widoczność i kolejność kolumn",
                "Column visibility and order",
            ),
            625.,
            move |app, ui| {
                let c = colors(ui);
                let mut close = false;
                ui.horizontal_wrapped(|ui| {
                    if main_button(ui, I::Check, t("Zastosuj kolumny", "Apply columns")).clicked()
                        && !list.is_empty()
                    {
                        app.inventory.query.columns = list.clone();
                        close = true;
                    }
                    if flat(ui, t("Przywróć domyślne", "Reset defaults")).clicked() {
                        list = Query::section(&section).columns
                    }
                    if link(ui, t("Dodaj wszystkie", "Add all")).clicked() {
                        list = keys.iter().take(500).cloned().collect()
                    }
                });

                let h = ((ui.ctx().content_rect().height() - 330.) / 2.).clamp(125., 245.);
                overline(
                    ui,
                    format!(
                        "{}  •  {}",
                        t("Wybrane kolumny", "Selected columns"),
                        list.len()
                    ),
                );
                let mut op = None;
                ScrollArea::vertical()
                    .id_salt("picked")
                    .max_height(h)
                    .auto_shrink([false, true])
                    .show_rows(ui, 30., list.len(), |ui, range| {
                        for n in range {
                            ui.horizontal(|ui| {
                                let name = idx.label(&list[n], en);
                                let size = (ui.available_width() - 114.).max(80.);
                                let (r, _) =
                                    ui.allocate_exact_size(vec2(size, 30.), Sense::hover());
                                text(
                                    ui.painter(),
                                    r.left_center(),
                                    &format!("{}    {name}", n + 1),
                                    bold(14.),
                                    c.ink,
                                    size,
                                );
                                if ui
                                    .add_enabled_ui(n > 0, |ui| {
                                        tiny(
                                            ui,
                                            I::Up,
                                            &format!("{}  /  {name}", t("W górę", "Move up")),
                                        )
                                    })
                                    .inner
                                    .clicked()
                                {
                                    op = Some((n, 0))
                                }
                                if ui
                                    .add_enabled_ui(n + 1 < list.len(), |ui| {
                                        tiny(
                                            ui,
                                            I::Down,
                                            &format!("{}  /  {name}", t("W dół", "Move down")),
                                        )
                                    })
                                    .inner
                                    .clicked()
                                {
                                    op = Some((n, 1))
                                }
                                if ui
                                    .add_enabled_ui(list.len() > 1, |ui| {
                                        tiny(
                                            ui,
                                            I::Close,
                                            &format!("{}  /  {name}", t("Ukryj", "Hide")),
                                        )
                                    })
                                    .inner
                                    .clicked()
                                {
                                    op = Some((n, 2))
                                }
                            });
                        }
                    });
                if let Some((n, kind)) = op {
                    match kind {
                        0 => list.swap(n, n - 1),
                        1 => list.swap(n, n + 1),
                        _ => {
                            list.remove(n);
                        }
                    }
                }
                rule(ui);
                search(
                    ui,
                    &mut term,
                    t("Szukaj kolumny", "Search columns"),
                    ui.available_width(),
                );
                let search_term = term.trim().to_lowercase();
                let add: Vec<_> = keys
                    .iter()
                    .filter(|k| {
                        !list.contains(k)
                            && (idx.label(k, en).to_lowercase().contains(&search_term)
                                || k.to_lowercase().contains(&search_term))
                    })
                    .collect();
                if list.len() >= 500 {
                    hint(
                        ui,
                        t(
                            "Osiągnięto limit 500 widocznych kolumn.",
                            "500 visible columns reached.",
                        ),
                    );
                } else if add.is_empty() {
                    hint(
                        ui,
                        t("Brak dodatkowych kolumn.", "No more matching columns."),
                    );
                } else {
                    ScrollArea::vertical()
                        .id_salt("other")
                        .max_height(h)
                        .auto_shrink([false, true])
                        .show_rows(ui, 30., add.len(), |ui, range| {
                            for n in range {
                                let key = add[n];
                                let name = idx.label(key, en);
                                if small(ui, I::Add, name).on_hover_text(key).clicked() {
                                    list.push(key.clone())
                                }
                            }
                        });
                }
                close
            },
        ))
    }
    fn inventory_presets(&mut self) {
        let t = self.tr();
        let mut name = String::new();
        let en = self.en();
        let presets: Vec<_> = self
            .data()
            .prefs
            .iter()
            .filter_map(|(k, v)| {
                let label = k.strip_prefix(VIEW_PREFIX)?.to_owned();
                let q: Query = serde_json::from_str(v).ok()?;
                q.valid().then_some((label, q))
            })
            .collect();
        self.popup(Layer::new(t("Zapisane widoki", "Saved views"), 487., move |app, ui| {
            hint(ui, t(
                "Widok zapisuje filtry, sortowanie i kolejność kolumn w projekcie.",
                "Save filters, sorting and column order in this project.",
            ));
            for (k, q) in &presets {
                let mut del = false;
                let load = ui
                    .horizontal(|ui| {
                        let caption =
                            format!("{}   /   {}", clip(k, 30), inspect::category(&q.section, en));
                        let b = small(ui, I::Bookmark, &caption).clicked();
                        end_row(ui, |ui| {
                            del = tiny(ui, I::Trash, &format!("{}  /  {}", t("Usuń widok", "Delete view"), k))
                                .clicked()
                        });
                        b
                    })
                    .inner;
                if load {
                    app.inventory.query = q.clone();
                    app.inventory.selected.clear();
                    app.inventory.anchor = None;
                    return true;
                }
                if del {
                    let key = format!("{VIEW_PREFIX}{k}");
                    app.confirm(
                        t("Usuń widok", "Delete view"),
                        t(
                            "Usunąć zapisane ustawienia tego widoku? Dane w rejestrze pozostaną bez zmian.",
                            "Delete these settings? The register will be preserved.",
                        ),
                        t("Usuń", "Delete"),
                        move |app| {
                            app.edit(
                                t("Usuwanie widoku", "Deleting view"),
                                false,
                                move |p| {
                                    p.prefs.remove(&key);
                                    Ok(())
                                },
                                |app, _| {
                                    app.dialog.pop();
                                },
                            );
                        },
                    );
                }
            }
            hr(ui);
            field_line(ui, t("Nazwa nowego widoku", "New view name"), &mut name);
            let valid = catalog::safe_key(name.trim())
                && !catalog::secret_value(&name)
                && !catalog::secret_value(&app.inventory.query.text);
            let key = format!("{VIEW_PREFIX}{}", name.trim());
            let exists = app.data().prefs.contains_key(&key);
            if exists {
                error(ui, t("Ta nazwa jest już zajęta.", "This name is taken."));
            }
            if ui
                .add_enabled_ui(valid && !exists, |ui| {
                    main_button(ui, I::Save, t("Zapisz widok", "Save view"))
                })
                .inner
                .clicked()
            {
                let q = app.inventory.query.clone();
                app.edit(
                    t("Zapisywanie widoku", "Saving view"),
                    false,
                    move |p| {
                        ensure!(!p.prefs.contains_key(&key), "Widok już istnieje.");
                        p.prefs.insert(key, serde_json::to_string(&q)?);
                        Ok(())
                    },
                    move |app, _| {
                        app.dialog.pop();
                        app.alert(Tone::Good, t("Zapisano widok.", "View saved."))
                    },
                );
            }
            false
        }))
    }
    pub(super) fn focus_register(&mut self) {
        self.inventory.seek = true
    }
    pub(super) fn batch_form(&mut self) {
        let t = self.tr();
        let en = self.en();
        let section = self.inventory.query.section.clone();
        let p = self.data();
        let keys = column_choice(&p, &self.idx, &section, false);
        let selected = self.inventory.selected.clone();
        let n = selected.len();
        let mut key = if keys.iter().any(|k| k == "owner") {
            "owner".to_string()
        } else {
            keys.first().cloned().unwrap_or_default()
        };
        let mut val = String::new();
        let mut clear = false;
        let rev = p.revision;
        self.popup(Layer::new(t("Edycja seryjna", "Bulk edit"), 527., move |app, ui| {
            hint(ui, format!("{}   /   {n}", t("Liczba zaznaczonych wpisów", "Selected entries")));
            overline(ui, t("Wspólne pole", "Shared field"));
            if pick(
                ui,
                t("Wybierz pole", "Select field"),
                &mut key,
                keys.iter().map(|k| (k.as_str(), app.idx.label(k, en))),
                None,
                ui.available_width(),
            ) {
                val.clear();
                clear = false
            }
            ui.push_id(&key, |ui| {
                forms::value_box(ui, t("Nowa wartość", "New value"), &section, &key, &mut val, en);
            });
            if val.is_empty() {
                check(ui, &mut clear, t("Świadomie usuwam wartość", "I want to clear this field"));
            }
            let idx = &app.idx;
            let mut changed = 0;
            for id in &selected {
                if p.data
                    .asset(*id)
                    .map_or_else(|| p.data.records[id].get(&key), |a| a.value(&key))
                    != val
                {
                    changed += 1
                }
            }
            hr(ui);
            for id in selected.iter().take(5) {
                if let Some((_, name)) = inspect::item(&p, *id) {
                    key_value(
                        ui,
                        &clip(name, 50),
                        &clip(&value(&p.data, idx, *id, &key, en), 50),
                    );
                }
            }
            message(ui, Tone::Note, t(
                "Zmiany wycofają zatwierdzenie edytowanych pól lub wpisów. Poprzednie wersje pozostaną w historii.",
                "Changes remove approval for the modified fields or entries. Prior revisions stay in history.",
            ));
            let allowed = (!val.is_empty() || clear)
                && catalog::validate_field(&key, &val, en).is_ok()
                && changed > 0;
            if ui
                .add_enabled_ui(allowed, |ui| {
                    main_button(ui, I::Check, t("Sprawdź zakres", "Review selection"))
                })
                .inner
                .clicked()
            {
                let section = section.clone();
                let key = key.clone();
                let selected = selected.clone();
                let val = val.clone();
                let reason = format!(
                    "{}   /   {}   •   {}  {n}",
                    idx.label(&key, en),
                    if val.is_empty() {
                        "—".to_owned()
                    } else {
                        clip(&val, 120)
                    },
                    t("Zaznaczono", "Selected")
                );
                app.confirm(
                    t("Potwierdź zmianę", "Confirm change"),
                    &reason,
                    t("Zastosuj do zaznaczonych", "Apply to selection"),
                    move |app| {
                        app.edit(
                            t("Aktualizowanie danych", "Updating entries"),
                            false,
                            move |project| {
                                ensure!(project.revision == rev, "Rejestr zmienił się w tle. Sprawdź bieżący zakres.");
                                if section == ASSET {
                                    *project = catalog::update_set(project, &selected, &key, &val)?
                                } else {
                                    for id in selected {
                                        let mut entry = project
                                            .data
                                            .records
                                            .get(&id)
                                            .context("Brak wpisu.")?
                                            .clone();
                                        ensure!(
                                            entry.section == section && edit::editable(&section),
                                            "Wpis tylko do odczytu."
                                        );
                                        if entry.get(&key) != val {
                                            entry.approved = false;
                                            entry.data.insert(key.clone(), val.clone());
                                            catalog::validate_record(&entry)?;
                                            project.edit_record(entry)?;
                                        }
                                    }
                                }
                                Ok(())
                            },
                            move |app, _| {
                                app.dialog.pop();
                                app.alert(Tone::Good, t("Zmieniono wybrane pozycje.", "Selected entries updated."));
                            },
                        );
                    },
                );
            }
            false
        }))
    }
}
fn cell_toggle(
    ui: &mut Ui,
    r: Rect,
    selected: bool,
    label: &str,
    id: impl std::hash::Hash + std::fmt::Debug,
) -> Response {
    let c = colors(ui);
    let rect = Rect::from_center_size(r.left_center() + vec2(20., 0.), vec2(34., 34.));
    let res = ui.interact(rect, ui.scope_id().with(("select", id)), Sense::click());
    let badge = rect.shrink(8.);
    let color = if res.hovered() || selected {
        c.accent
    } else {
        c.strong
    };
    ui.painter().rect(
        badge,
        5,
        if selected { c.accent } else { c.paper },
        Stroke::new(1.25_f32, color),
        StrokeKind::Inside,
    );
    if selected {
        icon(ui.painter(), I::Check, badge.center(), 14., c.paper)
    }
    res.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::CheckBox, res.enabled(), selected, label)
    });
    control(&res, label);
    focus(&res, c);
    res.on_hover_text(label)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
}
