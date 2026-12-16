//! Audit workspace. Present current registers alongside explicitly dated,
//! read-only observations. No action in a view silently repeats an acquisition.
use super::*;
use crate::topology::View;
use audit::{metrics, templates};
mod network;
mod results;
mod timeline;
mod workflow;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Default)]
pub(super) enum Area {
    #[default]
    Results,
    Network,
    Assurance,
    Risk,
    Checks,
    Tasks,
    History,
}
use Area::*;
impl Area {
    const ORDER: [Self; 7] = [Results, Network, Assurance, Risk, Checks, Tasks, History];
    fn title(self, en: bool) -> &'static str {
        let t = language(en);
        match self {
            Results => t("Wyniki", "Results"),
            Network => t("Stan sieci", "Network health"),
            Assurance => t("Bezpieczeństwo", "Security"),
            Risk => t("Ryzyko", "Risk"),
            Checks => t("Sprawdzenia", "Checklists"),
            Tasks => t("Zadania", "Tasks"),
            History => t("Zmiany", "Changes"),
        }
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
struct Filter {
    term: String,
    status: String,
    group: String,
    owner: String,
    domain: String,
    day: String,
    round: String,
    discrepancies: bool,
    open: bool,
    late: bool,
    approved: bool,
    expanded: bool,
    cell: Option<(u8, u8)>,
}
impl Filter {
    fn matches(&self, id: &Id, r: &Record, idx: &Index, today: &str) -> bool {
        let status = state(r);
        let ok = |needle: &str, hay: &str| needle.is_empty() || needle == hay;
        ok(&self.status, status)
            && ok(&self.group, r.get("group"))
            && ok(&self.owner, r.get("owner"))
            && ok(&self.domain, &r.domain)
            && ok(&self.day, r.get("due"))
            && ok(&self.round, r.get("round"))
            && (!self.approved || r.approved)
            && (!self.open || status != "done")
            && (!self.late || overdue(r, today))
            && (!self.discrepancies || matches!(status, "FAIL" | "PARTIAL"))
            && (self.cell.is_none() || self.cell == metrics::risk(r))
            && idx.matches(id, &self.term)
    }
    fn restricted(&self) -> bool {
        *self
            != Self {
                expanded: self.expanded,
                ..Default::default()
            }
    }
}
#[derive(Default)]
struct Slice {
    filter: Filter,
    cache: Option<(u64, bool, Filter)>,
    rows: Arc<Vec<Id>>,
    selected: Ids,
    total: usize,
    groups: Vec<String>,
    owners: Vec<String>,
    states: Vec<String>,
    domains: Vec<String>,
    rounds: Vec<String>,
}
#[derive(Default)]
pub(super) struct State {
    pub area: Area,
    results: usize,
    policy: usize,
    network: network::State,
    timeline: timeline::State,
    checks: usize,
    task_view: usize,
    month: Option<(i32, u8)>,
    drag: Option<(Id, u64)>,
    risk_list: bool,
    slices: BTreeMap<&'static str, Slice>,
    focus: bool,
}
impl State {
    pub(super) fn focus(&mut self) {
        self.focus = true;
    }
    fn filter(&mut self, key: &'static str) -> &mut Filter {
        &mut self.slices.entry(key).or_default().filter
    }
    fn visible(&self, key: &str) -> Arc<Vec<Id>> {
        self.slices
            .get(key)
            .map(|s| s.rows.clone())
            .unwrap_or_default()
    }
    fn set(&mut self, key: &'static str, filter: Filter) {
        let s = self.slices.entry(key).or_default();
        s.filter = filter;
        s.selected.clear();
    }
}
fn state(r: &Record) -> &str {
    if r.get("result").is_empty() {
        r.get("state")
    } else {
        r.get("result")
    }
}
pub(super) fn state_title(s: &str, en: bool) -> &str {
    let t = language(en);
    if let Some((_, a, b)) = forms::TASKS.iter().find(|x| x.0 == s) {
        return t(a, b);
    }
    match s {
        "" => "—",
        "enabled" => t("Włączone", "Enabled"),
        "disabled" => t("Wyłączone", "Disabled"),
        "implicit" => t("Domyślne", "Implicit"),
        "unknown" => t("Nieustalone", "Unknown"),
        "declared" => t("Zadeklarowane", "Declared"),
        "TARGET_ONLY" => t("Cel HTTPS", "HTTPS target"),
        "OUTSIDE" => t("Poza zakresem", "Out of scope"),
        "REVIEW" => t("Sprawdź", "Review"),
        "LOW_SAMPLE" => t("Krótka próbka", "Short sample"),
        "SHORT" => t("Za mało danych", "Insufficient data"),
        "BASELINE" => t("Pierwszy pomiar", "First sample"),
        "OBSERVED" => t("Zaobserwowano", "Observed"),
        "MANUAL_REVIEW" => t("Ocena ręczna", "Manual review"),
        "NOT_APPLICABLE" => t("Nie dotyczy", "Not applicable"),
        _ => s,
    }
}
fn group_title(s: &str, en: bool) -> &str {
    let t = language(en);
    match s {
        "router" => t("Ochrona routera", "Router security"),
        "ksc" => "KSC",
        "standard" => t("Wzorce", "Baselines"),
        "policy" => t("Polityka", "Policy"),
        "traffic" => t("Komunikacja", "Traffic"),
        "security" => t("Bezpieczeństwo", "Security"),
        "good" => t("Praktyki", "Practices"),
        _ => templates::title(s, en),
    }
}
fn overdue(r: &Record, today: &str) -> bool {
    let date = r.get("due");
    !date.is_empty() && date < today && catalog::date(date).is_some() && state(r) != "done"
}
fn join(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|v| !v.trim().is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("   /   ")
}
fn subtabs(ui: &mut Ui, selected: &mut usize, tabs: &[&str]) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.;
        for (i, key) in tabs.iter().enumerate() {
            if tab(ui, *selected == i, key).clicked() {
                *selected = i
            }
        }
    });
}
fn choice(
    ui: &mut Ui,
    key: &str,
    current: &mut String,
    choices: &[String],
    show: impl Fn(&str) -> String,
    w: f32,
) {
    let label = if current.is_empty() {
        key.to_owned()
    } else {
        show(current)
    };
    let r = egui::ComboBox::from_id_salt(key)
        .width(w)
        .truncate()
        .selected_text(&label)
        .show_ui(ui, |ui| {
            forms::select(ui, key, current, String::new(), key);
            for value in choices {
                let display = show(value);
                let fresh = ui.selectable_value(current, value.clone(), &display);
                control(&fresh, &format!("{key}  /  {display}"));
                fresh.on_hover_text(display);
            }
        })
        .response;
    control(&r, key);
    r.on_hover_text(label);
}
impl App {
    pub(super) fn audit_area(&mut self, area: Area) {
        self.audits.area = area;
        self.go(Page::Audits)
    }
    pub(super) fn findings(&mut self, discrepancies: bool) {
        self.audits.set(
            "finding",
            Filter {
                discrepancies,
                ..Default::default()
            },
        );
        self.audits.results = 0;
        self.audit_area(Results)
    }
    pub(super) fn perimeter(&mut self, internet: bool) {
        self.audits.policy = if internet { 1 } else { 0 };
        self.audits.set(
            if internet { "internet" } else { "router" },
            Filter::default(),
        );
        self.audit_area(Assurance)
    }
    pub(super) fn insights(&mut self) {
        self.audits.results = 1;
        self.audit_area(Results)
    }
    pub(super) fn audits_view(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let en = self.en();
        let p = self.data();
        let pad = if ui.available_width() > 760. { 20 } else { 11 };
        let frame = Frame::new().inner_margin(Margin::same(pad));
        let area = self.audits.area;
        ScrollArea::vertical()
            .id_salt(("audit", p.id, area))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                frame.show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 10.;
                    self.controls(ui, t("Audyty", "Audits"));
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(4., 4.);
                        for area in Area::ORDER {
                            if tab(ui, self.audits.area == area, area.title(en)).clicked() {
                                self.audits.area = area
                            }
                        }
                        let space =
                            ui.available_size_before_wrap().x - if en { 172. } else { 205. };
                        if space > 0. {
                            gap(ui, space)
                        }
                        if small(ui, I::Import, t("Importuj", "Import")).clicked() {
                            if self.audits.area == Checks {
                                self.import_files(Vec::new(), Some("check"), None)
                            } else {
                                self.import_dialog(Vec::new())
                            }
                        }
                        if small(ui, I::Export, t("Eksportuj", "Export")).clicked() {
                            if self.audits.area == Checks && self.audits.checks == 0 {
                                self.export_current("check", "check")
                            } else if let Some(s) = p.latest() {
                                self.export_snapshot(s.id)
                            } else {
                                self.project_export()
                            }
                        }
                    });
                    let screen = self.audits.area;
                    ui.push_id(screen, |ui| match screen {
                        Results => self.results(ui, &p),
                        Network => self.network_health(ui, &p),
                        Assurance => self.security(ui, &p),
                        Risk => self.risk_view(ui, &p),
                        Checks => self.check_view(ui, &p),
                        Tasks => self.task_workspace(ui, &p),
                        History => self.timeline(ui, &p),
                    });
                });
            });
    }
    fn export_current(&mut self, section: &'static str, key: &'static str) {
        let Some(s) = self.audits.slices.get(key) else {
            self.export_rows(section, self.idx.ids(section).to_vec());
            return;
        };
        let p = self.data();
        let ids: Ids = s
            .selected
            .iter()
            .filter(|id| p.data.records.get(id).is_some_and(|r| r.section == section))
            .copied()
            .collect();
        if ids.is_empty() && s.rows.is_empty() {
            self.alert(
                Tone::Note,
                (self.tr())(
                    "Brak wyników do eksportu. Zmień filtr.",
                    "Nothing to export. Change the filter.",
                ),
            );
            return;
        }
        self.export_review(section, s.rows.clone(), ids)
    }
    fn review_filter(
        &mut self,
        ui: &mut Ui,
        p: &Project,
        section: &'static str,
        key: &'static str,
        group: &str,
    ) {
        let t = self.tr();
        let en = self.en();
        let idx = &self.idx;
        let today = day(now());
        let slice = self.audits.slices.entry(key).or_default();
        let source = idx.ids(section);
        if slice
            .cache
            .as_ref()
            .is_none_or(|(rev, _, _)| *rev != p.revision)
        {
            let rows = source
                .iter()
                .map(|id| &p.data.records[id])
                .filter(|r| group.is_empty() || r.get("group") == group);
            let collect = |k: &str| {
                let mut values = BTreeSet::new();
                for r in rows.clone() {
                    let val = match k {
                        "domain" => r.domain.as_str(),
                        "status" => state(r),
                        _ => r.get(k),
                    };
                    if !val.is_empty() {
                        values.insert(val.to_string());
                    }
                }
                values.into_iter().collect::<Vec<_>>()
            };
            slice.total = rows.clone().count();
            slice.groups = collect("group");
            slice.owners = collect("owner");
            slice.states = collect("status");
            slice.domains = collect("domain");
            slice.rounds = collect("round");
            slice.selected.retain(|id| {
                p.data.records.get(id).is_some_and(|r| {
                    r.section == section && (group.is_empty() || r.get("group") == group)
                })
            });
        }
        let f = &mut slice.filter;
        let selectable = matches!(
            section,
            "check" | "task" | "finding" | "internet" | "config" | "insight" | "risk"
        );
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(7., 6.);
            let resp = search(
                ui,
                &mut f.term,
                t("Szukaj w wynikach", "Search results"),
                (ui.available_width() * 0.32).clamp(155., 322.),
            );
            if self.audits.focus {
                resp.request_focus();
                self.audits.focus = false
            }
            if group.is_empty() && !slice.groups.is_empty() {
                choice(
                    ui,
                    t("Grupa", "Group"),
                    &mut f.group,
                    &slice.groups,
                    |s| group_title(s, en).to_owned(),
                    145.,
                );
            }
            if !slice.states.is_empty() {
                choice(
                    ui,
                    t("Status", "Status"),
                    &mut f.status,
                    &slice.states,
                    |s| state_title(s, en).to_owned(),
                    135.,
                )
            }
            if !slice.rounds.is_empty() {
                choice(
                    ui,
                    t("Przegląd", "Round"),
                    &mut f.round,
                    &slice.rounds,
                    |v| v.to_owned(),
                    148.,
                )
            }
            if chip(
                ui,
                f.expanded || f.restricted(),
                I::Filter,
                t("Filtry", "Filters"),
            )
            .clicked()
            {
                f.expanded = !f.expanded
            }
            if f.restricted() && tiny(ui, I::Close, t("Resetuj filtry", "Reset filters")).clicked()
            {
                *f = Filter::default();
            }
        });
        if f.expanded {
            ui.horizontal_wrapped(|ui| {
                if !slice.owners.is_empty() {
                    choice(
                        ui,
                        t("Odpowiedzialny", "Owner"),
                        &mut f.owner,
                        &slice.owners,
                        |v| v.to_owned(),
                        172.,
                    )
                }
                if !slice.domains.is_empty() {
                    choice(
                        ui,
                        t("Zakres", "Scope"),
                        &mut f.domain,
                        &slice.domains,
                        |v| v.to_owned(),
                        176.,
                    )
                }
                if matches!(section, "finding" | "check" | "task" | "risk") {
                    check(ui, &mut f.late, t("Po terminie", "Overdue"));
                }
                if matches!(section, "finding" | "check") {
                    check(ui, &mut f.discrepancies, "FAIL + PARTIAL");
                }
                if section == "task" {
                    check(ui, &mut f.open, t("Tylko otwarte", "Open only"));
                }
                if !catalog::computed(section) {
                    check(
                        ui,
                        &mut f.approved,
                        t("Tylko zatwierdzone", "Approved only"),
                    );
                }
            });
        }
        if slice
            .cache
            .as_ref()
            .is_none_or(|(v, lang, old)| *v != p.revision || *lang != en || old != f)
        {
            let mut query = f.clone();
            query.term = query.term.trim().to_lowercase();
            let mut rows: Vec<Id> = source
                .iter()
                .filter(|id| {
                    let r = &p.data.records[id];
                    (group.is_empty() || r.get("group") == group)
                        && query.matches(id, r, idx, &today)
                })
                .copied()
                .collect();
            if section == "finding" {
                rows.sort_by_key(|id| match state(&p.data.records[id]) {
                    "FAIL" => 0,
                    "PARTIAL" => 1,
                    "MANUAL_REVIEW" => 2,
                    "UNKNOWN" => 3,
                    "PASS" => 4,
                    _ => 5,
                })
            }
            if section == "task" {
                rows.sort_by_key(|id| {
                    let r = &p.data.records[id];
                    (state(r) == "done", r.get("due").is_empty(), r.get("due"))
                })
            }
            slice.rows = Arc::new(rows);
            slice.cache = Some((p.revision, en, f.clone()))
        }
        let mut export = false;
        let mut edit = false;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(10., 4.);
            badge(
                ui,
                Tone::Neutral,
                &format!(
                    "{}  {} / {}",
                    t("Wyniki", "Results"),
                    slice.rows.len(),
                    slice.total
                ),
            );
            if f.discrepancies && link(ui, "FAIL + PARTIAL  ×").clicked() {
                f.discrepancies = false;
            }
            if f.late && link(ui, t("Po terminie  ×", "Overdue  ×")).clicked() {
                f.late = false;
            }
            if !f.day.is_empty() && link(ui, &format!("{}  ×", f.day)).clicked() {
                f.day.clear()
            }
            if let Some((pr, im)) = f.cell
                && link(ui, &format!("P{pr} × {im}   ×")).clicked()
            {
                f.cell = None
            }
            if selectable
                && !slice.rows.is_empty()
                && link(ui, t("Zaznacz wyniki", "Select results")).clicked()
            {
                slice.selected.extend(slice.rows.iter().copied())
            }
            if !slice.selected.is_empty()
                && link(
                    ui,
                    &format!("{}  {}   ×", t("Wybrane", "Selected"), slice.selected.len()),
                )
                .clicked()
            {
                slice.selected.clear()
            }
            if !slice.rows.is_empty() || !slice.selected.is_empty() {
                export = small(
                    ui,
                    I::Export,
                    if slice.selected.is_empty() {
                        t("Eksportuj wyniki", "Export results")
                    } else {
                        t("Eksportuj wybór", "Export selected")
                    },
                )
                .clicked();
            }
            if !catalog::computed(section)
                && small(ui, I::Assets, t("Rejestr", "Register")).clicked()
            {
                edit = true
            }
        });
        if export {
            self.export_current(section, key)
        }
        if edit {
            self.inventory_scope(section, 0)
        }
    }
    fn records_panel(
        &mut self,
        ui: &mut Ui,
        p: &Project,
        section: &'static str,
        key: &'static str,
        group: &str,
    ) {
        self.review_filter(ui, p, section, key, group);
        self.review_rows(ui, p, section, key)
    }
    fn review_rows(&mut self, ui: &mut Ui, p: &Project, section: &str, key: &'static str) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        let rows = self.audits.visible(key);
        if rows.is_empty() {
            gap(ui, 4.);
            message(
                ui,
                Tone::Neutral,
                if self.idx.count(section) > 0 {
                    t(
                        "Brak pozycji w tym zakresie. Sprawdź filtr i źródła.",
                        "No matches in this scope. Check filters and sources.",
                    )
                } else if catalog::computed(section) {
                    t(
                        "Brak ustaleń. Uruchom odpowiedni profil audytu i sprawdź dostępność źródeł.",
                        "No findings yet. Choose the appropriate audit profile and check available sources.",
                    )
                } else {
                    t(
                        "Brak wpisów w tym rejestrze.",
                        "No records in this register yet.",
                    )
                },
            );
            return;
        }
        let mut inspect = None;
        let selectable = matches!(
            section,
            "check" | "task" | "finding" | "internet" | "config" | "insight" | "risk"
        );
        let today = day(now());
        let h = (ui.ctx().content_rect().height() - ui.cursor().min.y - 81.).clamp(222., 990.);
        let slice = self.audits.slices.get_mut(key).unwrap();
        let w = ui.available_width();
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing = vec2(4., 2.);
            ScrollArea::vertical()
                .id_salt(("items", key))
                .auto_shrink([false, true])
                .max_height(h)
                .show_rows(ui, 63., rows.len(), |ui, range| {
                    for n in range {
                        let id = rows[n];
                        let r = &p.data.records[&id];
                        ui.push_id(id, |ui| {
                            ui.horizontal(|ui| {
                                let selected = slice.selected.contains(&id);
                                if selectable {
                                    let mut v = selected;
                                    let toggle = ui.add(egui::Checkbox::without_text(&mut v));
                                    named(
                                        &toggle,
                                        &format!("{}  /  {}", t("Zaznacz", "Select"), r.name()),
                                    );
                                    if toggle.changed() {
                                        if v {
                                            slice.selected.insert(id);
                                        } else {
                                            slice.selected.remove(&id);
                                        }
                                    }
                                }
                                let (name, sub) = outline(&p.data, r, en);
                                let status = state(r);
                                let late = overdue(r, &today);
                                let tone = if late {
                                    Tone::Bad
                                } else if matches!(section, "evidence" | "external_finding") {
                                    Tone::Neutral
                                } else {
                                    inspect::tone(status)
                                };
                                let (fg, bg) = pair(c, tone);
                                let mark = if section == "risk" {
                                    metrics::risk(r)
                                        .map(|(a, b)| format!("{} / 25", a * b))
                                        .unwrap_or_else(|| "—".to_string())
                                } else if section == "evidence" {
                                    format!(
                                        "{} · {}",
                                        t("Deklaracja", "Declared"),
                                        state_title(status, en)
                                    )
                                } else if section == "check" && !r.approved {
                                    format!("{} *", state_title(status, en))
                                } else {
                                    state_title(status, en).to_owned()
                                };
                                let b = row(ui, 63., &name, selected);
                                let rct = b.rect;
                                let painter = ui.painter();
                                let extra = if w > 720. && !r.get("owner").is_empty() {
                                    rct.width() * 0.22
                                } else {
                                    0.
                                };
                                let pill = if status.is_empty() && section != "risk" {
                                    0.
                                } else {
                                    (width(ui, &mark, bold(12.)) + 18.).min(rct.width() * 0.33)
                                };
                                let cap = rct.width() - extra - pill - 52.;
                                text(
                                    painter,
                                    rct.min + vec2(10., 19.),
                                    &name,
                                    bold(14.5),
                                    c.ink,
                                    cap,
                                );
                                text(
                                    painter,
                                    rct.min + vec2(10., 42.),
                                    &sub,
                                    font(13.),
                                    c.dim,
                                    cap,
                                );
                                if extra > 0. {
                                    let x = rct.right() - extra - pill - 26.;
                                    text(
                                        painter,
                                        pos2(x, rct.top() + 19.),
                                        r.get("owner"),
                                        bold(13.),
                                        c.ink,
                                        extra - 16.,
                                    );
                                    text(
                                        painter,
                                        pos2(x, rct.top() + 42.),
                                        r.get("due"),
                                        font(13.),
                                        if late { c.bad } else { c.dim },
                                        extra - 16.,
                                    );
                                }
                                if pill > 0. {
                                    let area = Rect::from_center_size(
                                        rct.right_center() - vec2(26. + pill / 2., 0.),
                                        vec2(pill, 25.),
                                    );
                                    painter.rect_filled(area, 7, bg);
                                    text(
                                        painter,
                                        area.left_center() + vec2(8., 0.),
                                        &mark,
                                        bold(12.),
                                        fg,
                                        pill - 14.,
                                    );
                                }
                                icon(
                                    painter,
                                    I::Right,
                                    rct.right_center() - vec2(14., 0.),
                                    15.,
                                    c.dim,
                                );
                                painter.hline(
                                    rct.x_range(),
                                    rct.bottom() + 0.5,
                                    Stroke::new(1.0_f32, c.line),
                                );
                                if b.on_hover_text(format!("{name}\n{sub}\n{status}"))
                                    .clicked()
                                {
                                    inspect = Some(id)
                                }
                            })
                        });
                    }
                });
        });
        if let Some(id) = inspect {
            self.inspect(id)
        }
    }
}
pub(super) fn outline(reg: &Register, r: &Record, en: bool) -> (String, String) {
    let title = join(&[
        r.get("id"),
        &reg.summary_names(r.name()),
        reg.endpoint(r.get("entity")),
        if matches!(r.section.as_str(), "evidence" | "exception" | "config") {
            r.asset
                .and_then(|id| reg.assets.get(&id))
                .map_or("", |a| a.name())
        } else {
            ""
        },
    ]);
    let sub = match r.section.as_str() {
        "check" => {
            return (
                join(&[r.get("id"), r.get("action")]),
                join(&[r.get("round"), r.get("device"), r.get("criterion")]),
            );
        }
        "task" => join(&[r.get("action"), r.get("due"), r.get("owner")]),
        "insight" => join(&[r.get("window"), r.get("difference")]),
        "internet" => join(&[
            r.get("zone"),
            r.get("observed"),
            r.get("allowed"),
            r.get("required"),
        ]),
        "config" => {
            let t = language(en);
            let line = if r.get("line").is_empty() {
                String::new()
            } else {
                format!("{} {}", t("poz.", "item"), r.get("line"))
            };
            let device = r
                .asset
                .and_then(|id| reg.asset(id))
                .map_or(t("Bez przypisania", "Unassigned"), Asset::name);
            let heading = if r.get("section_name").is_empty() {
                r.name()
            } else {
                r.get("section_name")
            };
            let source = r
                .source
                .and_then(|id| reg.sources.get(&id))
                .map_or("", |s| s.name.as_str());
            return (
                join(&[device, heading, &line]),
                join(&[source, r.get("sheet"), r.get("excerpt")]),
            );
        }
        "risk" => join(&[r.get("consequence"), r.get("owner"), r.get("action")]),
        "change" => format!(
            "{}   /   {} → {}",
            catalog::label(r.get("field"), en),
            r.get("previous"),
            r.get("current")
        ),
        "flow" | "arp" | "lldp" => {
            let src = reg.endpoint(r.get("from"));
            let dst = reg.endpoint(r.get("to"));
            let endpoints = if r.section == "arp" {
                join(&[
                    r.get("type"),
                    r.get("ip"),
                    r.get("mac"),
                    r.get("action"),
                    r.get("state"),
                ])
            } else if src.is_empty() && dst.is_empty() {
                join(&[r.name(), r.get("ip"), r.get("mac")])
            } else {
                format!(
                    "{}  →  {}",
                    join(&[src, r.get("port_a")]),
                    join(&[dst, r.get("port_b")])
                )
            };
            let zone = join(&[
                &r.domain,
                r.get("zone_a"),
                r.get("zone_b"),
                r.get("vlan"),
                &iso(r.at),
            ]);
            return (
                join(&[&endpoints, r.get("protocol"), r.get("application")]),
                zone,
            );
        }
        "capture" => join(&[r.get("link_type"), r.get("interface_id"), r.get("quality")]),
        _ => join(&[
            group_title(r.get("group"), en),
            r.get("device"),
            r.get("reason"),
            r.get("scope"),
            r.get("version"),
        ]),
    };
    (title, sub)
}
