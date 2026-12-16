//! Interactive projection. Only explicit annotations and pinning mutate the file.
use super::*;
use crate::topology::{
    self, Layout as Placement, Link, Node, SpatialIndex, Topology, View,
    presentation::{self, GroupBy, Groups, Parallel},
};
use egui::Vec2;
mod canvas;
mod details;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Options {
    layer: View,
    layout: Placement,
    domain: String,
    group: GroupBy,
    expanded: Ids,
    selected: Ids,
    hide_alone: bool,
    kind: String,
    zone: String,
    confidence: Option<Strength>,
    history: Option<Id>,
}
struct Scene {
    revision: u64,
    settings: Options,
    layer: Arc<Topology>,
    display: Groups,
    internal_links: usize,
    landmarks: Vec<Id>,
    positions: IdMap<[f32; 2]>,
    spatial: SpatialIndex,
    parallel: Parallel,
    en: bool,
    marks: MapState,
    domains: BTreeSet<String>,
    kinds: BTreeSet<String>,
    zones: BTreeSet<String>,
    at: Time,
    lookup: IdMap<String>,
    link_index: Vec<String>,
}
impl Scene {
    fn build(p: &Project, idx: &Index, opt: Options, en: bool) -> Result<Self> {
        let historical = if let Some(id) = opt.history {
            Some(
                p.snapshots
                    .iter()
                    .find(|s| s.id == id)
                    .context("Migawka nie jest już dostępna.")?,
            )
        } else {
            None
        };
        let (graph, reg, map, at) = match historical {
            Some(s) => (
                Arc::new(audit::changes::graph(s, p.id)),
                s.register.as_ref(),
                s.map.clone(),
                s.cutoff,
            ),
            None => (
                idx.graph.clone(),
                p.data.as_ref(),
                p.map.clone(),
                idx.reference,
            ),
        };
        let domains = graph.nodes.values().map(|n| n.domain.clone()).collect();
        let zones = graph
            .nodes
            .values()
            .filter(|n| !n.zone.is_empty())
            .map(|n| n.zone.clone())
            .collect();
        let mut layer = graph.projection(opt.layer, &opt.domain);
        let kinds = layer.links.iter().map(|l| l.kind.clone()).collect();
        if !opt.zone.is_empty() || !opt.selected.is_empty() {
            let keep: Ids = layer
                .nodes
                .values()
                .filter(|n| {
                    (opt.zone.is_empty() || n.zone == opt.zone)
                        && (opt.selected.is_empty() || opt.selected.contains(&n.id))
                })
                .map(|n| n.id)
                .collect();
            layer.nodes.retain(|id, _| keep.contains(id));
            layer
                .links
                .retain(|l| keep.contains(&l.a) && keep.contains(&l.b));
        }
        layer.links.retain(|l| {
            (opt.kind.is_empty() || l.kind == opt.kind)
                && opt.confidence.is_none_or(|v| {
                    v == l.confidence || v == Strength::Conflict && !l.conflicts.is_empty()
                })
        });
        if opt.hide_alone || opt.confidence.is_some() || !opt.kind.is_empty() {
            let linked: Ids = layer.links.iter().flat_map(|l| [l.a, l.b]).collect();
            layer.nodes.retain(|id, _| linked.contains(id));
        }
        let mut display = presentation::aggregate(p.id, &layer, reg, opt.group, &opt.expanded, en);
        // A small isolated bus would otherwise appear as one point without
        // a single line. Explicit user groupings always take precedence.
        if opt.group == GroupBy::Auto
            && display.graph.links.is_empty()
            && !layer.links.is_empty()
            && layer.nodes.len() <= 256
        {
            display = presentation::aggregate(p.id, &layer, reg, GroupBy::None, &opt.expanded, en);
        }
        let internal_links = display.inside.values().map(Vec::len).sum();
        let positions = topology::positions(&display.graph, opt.layout, &map.pins);
        let spatial = SpatialIndex::build(&display.graph, &positions);
        let parallel = Parallel::build(&display.graph);
        let mut landmarks = spatial
            .incident
            .iter()
            .filter(|(_, l)| l.len() >= 4)
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        landmarks.sort_by_key(|id| (std::cmp::Reverse(spatial.incident[id].len()), *id));
        landmarks.truncate(80);
        let mut lookup = IdMap::new();
        for (&id, n) in &layer.nodes {
            let mut s = format!(
                "{} {} {} {} {} {} {}",
                id,
                n.name,
                n.detail,
                n.domain,
                n.zone,
                n.group,
                catalog::role_label(&n.role, en)
            );
            if let Some(a) = reg.asset(id) {
                for k in ["vendor", "model", "tag", "mac", "asset_id", "serial"] {
                    s.push(' ');
                    s.push_str(a.value(k))
                }
            }
            if let Some(note) = map.notes.get(&id) {
                s.push(' ');
                s.push_str(note)
            }
            lookup.insert(id, s.to_lowercase());
        }
        let link_index = layer
            .links
            .iter()
            .map(|l| {
                let note = map.notes.get(&l.id).map_or("", String::as_str);
                format!(
                    "{} {}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}",
                    l.id,
                    layer.name(l.a),
                    l.port_a,
                    layer.name(l.b),
                    l.port_b,
                    l.domain,
                    relation(&l.kind, en),
                    strength(l.confidence, en),
                    l.explanation,
                    l.kind,
                    view_title(l.layer, en),
                    note
                )
                .to_lowercase()
            })
            .collect();
        Ok(Self {
            revision: p.revision,
            settings: opt,
            layer: Arc::new(layer),
            display,
            internal_links,
            landmarks,
            positions,
            spatial,
            parallel,
            en,
            marks: map,
            domains,
            kinds,
            zones,
            at,
            lookup,
            link_index,
        })
    }
    fn is_current(&self, p: &Project, opt: &Options, en: bool) -> bool {
        self.revision == p.revision && &self.settings == opt && self.en == en
    }
    fn matches(&self, id: &Id, q: &str) -> bool {
        self.lookup.get(id).is_some_and(|s| matches_index(s, q))
    }
    fn node(&self, id: Id) -> Option<&Node> {
        self.display
            .graph
            .nodes
            .get(&id)
            .or_else(|| self.layer.nodes.get(&id))
    }
}
// The first field of each index row is a UUID. A short query such as
// "01" must not randomly match one of its hexadecimal bytes. A number
// following a name belongs to that name, even on a two-ended link.
fn matches_index(index: &str, query: &str) -> bool {
    let (uuid, data) = index.split_once(' ').unwrap_or(("", index));
    let mut words = query.split_whitespace().peekable();
    while let Some(word) = words.next() {
        let token = matches!(
            word,
            "lan"
                | "wan"
                | "vpn"
                | "fdb"
                | "l2"
                | "l3"
                | "lldp"
                | "ot"
                | "it"
                | "ntp"
                | "arp"
                | "dns"
                | "vlan"
        );
        if let Some(&num) = words.peek()
            && num.bytes().all(|v| v.is_ascii_digit())
            && !token
            && word.chars().last().is_some_and(char::is_alphabetic)
        {
            words.next();
            if !data.match_indices(word).any(|(i, part)| {
                let rest = &data[i + part.len()..];
                rest.starts_with(' ')
                    && rest
                        .trim_start_matches(' ')
                        .strip_prefix(num)
                        .is_some_and(|v| !v.starts_with(|c: char| c.is_ascii_digit()))
            }) {
                return false;
            }
        } else if token || word.bytes().all(|v| v.is_ascii_digit()) {
            if !data
                .split(|c: char| !c.is_alphanumeric())
                .any(|s| s == word)
            {
                return false;
            }
        } else if !(data.contains(word) || (word.len() >= 8 && uuid.contains(word))) {
            return false;
        }
    }
    true
}
#[derive(Clone, Copy, Debug)]
struct Camera {
    center: Vec2,
    scale: f32,
    rect: Rect,
}
impl Default for Camera {
    fn default() -> Self {
        Self {
            center: Vec2::ZERO,
            scale: 0.,
            rect: Rect::NOTHING,
        }
    }
}
impl Camera {
    fn fit(&mut self, rect: Rect, b: [f32; 4]) {
        let size = vec2(b[2] - b[0] + 194., b[3] - b[1] + 106.);
        self.center = vec2((b[0] + b[2]) / 2., (b[1] + b[3]) / 2.);
        self.scale = ((rect.width() - 30.) / size.x)
            .min((rect.height() - 26.) / size.y)
            .clamp(0.004, 1.3);
        self.rect = rect;
    }
    fn world(self, at: Pos2) -> Vec2 {
        self.center + (at - self.rect.center()) / self.scale.max(0.001)
    }
    fn screen(self, at: [f32; 2]) -> Pos2 {
        self.rect.center() + (Vec2::from(at) - self.center) * self.scale
    }
    fn zoom(&mut self, at: Pos2, ratio: f32) {
        let pt = self.world(at);
        self.scale = (self.scale * ratio).clamp(0.004, 3.8);
        self.center = pt - (at - self.rect.center()) / self.scale;
    }
}
#[derive(Default)]
pub(super) struct State {
    options: Options,
    scene: Option<Arc<Scene>>,
    pending: bool,
    problem: String,
    pub present: bool,
    table: bool,
    mini_off: bool,
    legend: bool,
    no_labels: bool,
    select_mode: bool,
    selection: Ids,
    search: String,
    prior_search: String,
    hits: Ids,
    hit_ix: usize,
    focus: bool,
    camera: Camera,
    fit: bool,
    move_to: Option<Id>,
    last_blank: Option<(Instant, Pos2)>,
    drag_had_selection: bool,
    drag: Option<canvas::Drag>,
    table_hits: Vec<usize>,
    table_nodes: Vec<Id>,
    table_key: Option<(u64, Options, String)>,
    chosen_edge: Option<Id>,
}
impl State {
    pub(super) fn frame_state(&self) -> Option<probe::MapFrame> {
        let s = self.scene.as_ref()?;
        if self.table || self.pending || !self.camera.rect.is_positive() {
            return None;
        }
        Some(probe::MapFrame {
            screen_center: self.camera.rect.center().into(),
            center: self.camera.center.into(),
            scale: self.camera.scale,
            original_nodes: s.layer.nodes.len(),
            displayed_nodes: s.display.graph.nodes.len(),
            displayed_links: s.display.graph.links.len(),
            panning: matches!(self.drag, Some(canvas::Drag::Pan { .. })),
        })
    }
    pub(super) fn init(&mut self, p: &Project) {
        *self = Self::default();
        self.options.layout = placement_named(&p.map.layout);
    }
    pub(super) fn focus(&mut self) {
        self.focus = true;
        self.present = false
    }
    fn projection(&mut self, v: View) {
        self.options.layer = v;
        self.options.kind.clear();
        self.chosen_edge = None;
        self.fit = true;
    }
    fn reset(&mut self) {
        self.options = Options {
            history: self.options.history,
            layer: self.options.layer,
            layout: self.options.layout,
            ..Default::default()
        };
        self.search.clear();
        self.prior_search.clear();
        self.selection.clear();
        self.hits.clear();
        self.fit = true;
    }
    fn change_group(&mut self, g: GroupBy) {
        self.options.group = g;
        self.options.expanded.clear();
        self.fit = true;
    }
    fn search(&mut self, s: &Scene, advance: bool) {
        if self.search == self.prior_search && !advance {
            return;
        }
        let q = self.search.trim().to_lowercase();
        if self.search != self.prior_search {
            self.prior_search = self.search.clone();
            self.hit_ix = 0;
            self.hits.clear();
            if !q.is_empty() {
                for id in s.layer.nodes.keys().filter(|id| s.matches(id, &q)) {
                    if let Some(&v) = s.display.parent.get(id) {
                        self.hits.insert(v);
                    }
                }
            }
        } else if advance {
            self.hit_ix = self.hit_ix.wrapping_add(1)
        }
        if !self.hits.is_empty() && (advance || self.hits.len() == 1) {
            self.move_to = self.hits.iter().nth(self.hit_ix % self.hits.len()).copied()
        }
    }
    fn selected_originals(&self, s: &Scene) -> Ids {
        let mut out = Ids::new();
        for id in &self.selection {
            if let Some(items) = s.display.members.get(id) {
                out.extend(items)
            } else if s.layer.nodes.contains_key(id) {
                out.insert(*id);
            }
        }
        out
    }
}
fn view_title(v: View, en: bool) -> &'static str {
    if !en {
        return v.title();
    }
    match v {
        View::Overview => "Overview",
        View::Physical => "Physical",
        View::L2 => "L2",
        View::L3 => "L3",
        View::Vlan => "VLAN",
        View::Zones => "Zones",
        View::Wan => "WAN / VPN",
        View::Traffic => "Traffic",
        View::Serial => "RS485 / 232",
        View::Design => "Design",
    }
}
fn placement(v: Placement, en: bool) -> &'static str {
    if !en {
        return v.title();
    }
    match v {
        Placement::Layered => "Layered",
        Placement::Tree => "Tree",
        Placement::Radial => "Radial",
        Placement::Force => "Force",
        Placement::Manual => "Manual",
    }
}
fn placement_named(s: &str) -> Placement {
    Placement::ALL
        .into_iter()
        .find(|v| v.title() == s || placement(*v, true) == s)
        .unwrap_or_default()
}
fn strength(s: Strength, en: bool) -> &'static str {
    if !en {
        return s.label();
    }
    match s {
        Strength::Field => "Field verified",
        Strength::Strong => "Strong evidence",
        Strength::Probable => "Probable",
        Strength::Unknown => "Unresolved",
        Strength::Conflict => "Conflict",
    }
}
fn band(v: Strength) -> Tone {
    match v {
        Strength::Field => Tone::Good,
        Strength::Strong => Tone::Blue,
        Strength::Probable => Tone::Note,
        Strength::Unknown => Tone::Neutral,
        Strength::Conflict => Tone::Bad,
    }
}
fn relation(s: &str, en: bool) -> &str {
    let t = language(en);
    match s {
        "cable" => t("Tor fizyczny", "Physical path"),
        "route" => t("Trasa", "Route"),
        "prefix" => t("Prefiks", "Prefix"),
        "serial" => t("Magistrala", "Serial bus"),
        "flow" => t("Przepływ", "Flow"),
        "design" => t("Projekt", "Design"),
        "segment" => t("Segment nieustalony", "Unresolved segment"),
        "zone" => t("Strefa", "Zone"),
        "group" => t("Grupa", "Group"),
        "peer" => t("Koniec TCP", "TCP peer"),
        "reference" => t("Odwołanie", "Reference"),
        "wan" => "WAN",
        "vpn" => "VPN",
        "lag" => "LAG",
        "lag_member" => t("Członek LAG", "LAG member"),
        "stack_member" => t("Członek stosu", "Stack member"),
        "mlag_member" => t("Członek MLAG", "MLAG member"),
        "mlag" => "MLAG",
        "stack" => t("Stos", "Stack"),
        "FDB path" => t("Ścieżka FDB", "FDB path"),
        _ => catalog::role_label(s, en),
    }
}
const LEVELS: [Strength; 5] = [
    Strength::Field,
    Strength::Strong,
    Strength::Probable,
    Strength::Unknown,
    Strength::Conflict,
];

impl App {
    pub(super) fn restore_map(&mut self, snapshot: Option<Id>) {
        let p = self.data();
        let state = &mut self.map;
        state.options.history = snapshot;
        let layout = snapshot
            .and_then(|id| p.snapshots.iter().find(|s| s.id == id))
            .map_or(&p.map.layout, |s| &s.map.layout);
        state.options.layout = placement_named(layout);
        state.reset();
        state.table = false;
        self.go(Page::Map)
    }
    pub(super) fn map_links(&mut self, layer: View) {
        self.map.options.history = None;
        self.map.reset();
        self.map.projection(layer);
        self.map.table = true;
        self.go(Page::Map)
    }
    fn request_map(&mut self, p: &Arc<Project>) -> Option<Arc<Scene>> {
        let en = self.en();
        let state = &mut self.map;
        if let Some(scene) = &state.scene
            && scene.is_current(p, &state.options, en)
        {
            return Some(scene.clone());
        }
        if !state.pending && state.problem.is_empty() {
            let opt = state.options.clone();
            let data = p.clone();
            let idx = self.idx.clone();
            state.pending = true;
            self.post(
                Lane::Read,
                move || Scene::build(&data, &idx, opt, en).map(Arc::new),
                move |app, res| {
                    let state = &mut app.map;
                    state.pending = false;
                    match res {
                        Ok(s) => {
                            if state
                                .scene
                                .as_ref()
                                .is_none_or(|old| old.settings != s.settings)
                            {
                                state.fit = true;
                                state.chosen_edge = None;
                            }
                            state.scene = Some(s.clone());
                            state.problem.clear();
                            state
                                .selection
                                .retain(|id| s.display.graph.nodes.contains_key(id));
                            state.table_key = None;
                            state.drag = None;
                            state.prior_search.clear();
                            state.hits.clear();
                            state.search(&s, false);
                        }
                        Err(e) => state.problem = e.to_string(),
                    }
                },
            );
        }
        None
    }
    pub(super) fn map_view(&mut self, ui: &mut Ui) {
        let p = self.data();
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        let margin = if self.map.present {
            7
        } else if ui.available_width() > 760. {
            19
        } else {
            10
        };
        let compact = ui.available_height() < 434. || ui.available_width() < 646.;
        let height = ui.available_height();
        let mut body = |ui: &mut Ui| {
            let start = ui.cursor().min.y;
            Frame::new()
                .inner_margin(Margin::same(margin))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if !self.map.present {
                        ui.horizontal_wrapped(|ui| {
                            label(ui, t("Mapa", "Map"), 25., true, c.ink);
                            if let Some(scene) = &self.map.scene {
                                badge(
                                    ui,
                                    Tone::Neutral,
                                    &format!(
                                        "{}  {}     /     {}  {}",
                                        scene.layer.nodes.len(),
                                        t("węzłów", "nodes"),
                                        scene.layer.links.len(),
                                        t("relacji", "links")
                                    ),
                                );
                            }
                            if let Some(id) = self.map.options.history {
                                if let Some(s) = p.snapshots.iter().find(|s| s.id == id) {
                                    badge(
                                        ui,
                                        Tone::Note,
                                        &format!("{}  {:02}   /   {}", t("Migawka", "Snapshot"), s.number, day(s.at)),
                                    );
                                }
                                if link(ui, t("Bieżąca mapa", "Current map")).clicked() {
                                    self.restore_map(None)
                                }
                            }
                            let needed = if en { 388. } else { 397. };
                            let space = ui.available_rect_before_wrap().width() - needed;
                            if space > 0. {
                                gap(ui, space)
                            }
                            if small(ui, I::History, t("Migawki", "Snapshots")).clicked() {
                                self.map_history()
                            }
                            if small(
                                ui,
                                I::Sheet,
                                if self.map.table {
                                    t("Diagram", "Diagram")
                                } else {
                                    t("Tabela", "Table")
                                },
                            )
                            .clicked()
                            {
                                self.map.table = !self.map.table
                            }
                            if small(ui, I::Export, t("Eksportuj", "Export")).clicked() {
                                self.map_export()
                            }
                            if tool(ui, I::Expand, t("Prezentacja", "Presentation")).clicked() {
                                self.clear_layers();
                                self.map.present = true;
                                self.map.table = false;
                                self.map.fit = true
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            for v in View::ALL {
                                if tab(ui, self.map.options.layer == v, view_title(v, en)).clicked()
                                {
                                    self.map.projection(v)
                                }
                            }
                        });
                    }
                    panel(ui, 9).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        self.map_tools(ui);
                        let scene = self.request_map(&p);
                        let h = (height - (ui.cursor().min.y - start) - f32::from(margin) - 42.)
                            .max(if compact { 234. } else { 180. });
                        if let Some(scene) = scene {
                            if scene.layer.nodes.is_empty() {
                                gap(ui, 14.);
                                heading(ui, t("Brak danych w tym widoku", "No data in this view"));
                                wrap(ui, t(
                                    "Sprawdź domenę i filtry. Dodaj udokumentowane końce połączeń lub zaimportuj źródła odpowiedniej warstwy.",
                                    "Review domains and filters. Document both endpoints or import relevant source records.",
                                ));
                                ui.horizontal_wrapped(|ui| {
                                    if small(ui, I::Refresh, t("Wyczyść filtry", "Clear filters")).clicked() {
                                        self.map.reset()
                                    }
                                    if self.map.options.history.is_none() {
                                        if small(ui, I::Import, t("Importuj", "Import")).clicked() {
                                            self.import_dialog(vec![])
                                        }
                                        if small(ui, I::Add, t("Dodaj relację", "Add link")).clicked() {
                                            self.create_link(None)
                                        }
                                    }
                                });
                                gap(ui, (h - 134.).max(8.));
                            } else if self.map.table {
                                self.link_table(ui, &scene, h)
                            } else {
                                self.map_canvas(ui, &scene, h)
                            }
                            self.map_footer(ui, &scene);
                        } else if !self.map.problem.is_empty() {
                            message(ui, Tone::Bad, &self.map.problem);
                            if btn(ui, I::Refresh, t("Ponów", "Retry")).clicked() {
                                self.map.problem.clear();
                                self.map.reset()
                            }
                        } else {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                hint(ui, t("Wyznaczanie układu…", "Preparing layout…"));
                            });
                            gap(ui, h - 30.);
                        }
                    });
                });
        };
        if compact {
            ScrollArea::vertical()
                .id_salt("network-compact")
                .auto_shrink([false, false])
                .show(ui, body);
        } else {
            body(ui)
        }
    }
    fn map_tools(&mut self, ui: &mut Ui) {
        let en = self.en();
        let t = self.tr();
        let w = ui.available_width();
        ui.horizontal_wrapped(|ui| {
            if self.map.present {
                if small(ui, I::Back, t("Zakończ prezentację", "Exit presentation")).clicked() {
                    self.map.present = false;
                    self.map.fit = true
                }
                badge(ui, Tone::Blue, view_title(self.map.options.layer, en));
                if self.map.options.history.is_some() {
                    badge(ui, Tone::Note, t("Historyczna", "Historical"));
                }
            }
            let title = if self.map.table {
                t("Szukaj relacji", "Find links")
            } else {
                t("Szukaj węzła", "Find node")
            };
            let sw =
                (w - 866. - if self.map.search.is_empty() { 0. } else { 79. }).clamp(171., 280.);
            let s = search(ui, &mut self.map.search, title, sw);
            if self.map.focus {
                s.request_focus();
                self.map.focus = false
            }
            let mut next = s.lost_focus() && ui.input(|i| i.key_pressed(K::Enter));
            if !self.map.search.is_empty() {
                if !self.map.table {
                    let n = self.map.hits.len();
                    if link(ui, &format!("{}  {n}", t("Dalej", "Next"))).clicked() {
                        next = true
                    }
                }
                if tiny(ui, I::Close, t("Wyczyść wyszukiwanie", "Clear search")).clicked() {
                    self.map.search.clear()
                }
            }
            if let Some(scene) = self.map.scene.clone() {
                self.map.search(&scene, next)
            }
            if !self.map.table && !self.map.present {
                let desc = t("Układ", "Layout");
                let r = egui::ComboBox::from_id_salt("layout")
                    .width(122.)
                    .selected_text(placement(self.map.options.layout, en))
                    .show_ui(ui, |ui| {
                        for layout in Placement::ALL {
                            forms::select(
                                ui,
                                desc,
                                &mut self.map.options.layout,
                                layout,
                                placement(layout, en),
                            );
                        }
                    })
                    .response;
                control(&r, desc);
                r.on_hover_text(desc);
                let name = t("Grupowanie", "Group by");
                let r = egui::ComboBox::from_id_salt("group")
                    .width(166.)
                    .selected_text(self.map.options.group.label(en))
                    .show_ui(ui, |ui| {
                        let mut selected = self.map.options.group;
                        for g in GroupBy::ALL {
                            forms::select(ui, name, &mut selected, g, g.label(en));
                        }
                        if selected != self.map.options.group {
                            self.map.change_group(selected)
                        }
                    })
                    .response;
                control(&r, name);
                r.on_hover_text(name);
            }
            if !self.map.present {
                let q = &self.map.options;
                let filtered = !q.domain.is_empty()
                    || q.hide_alone
                    || !q.kind.is_empty()
                    || !q.zone.is_empty()
                    || q.confidence.is_some()
                    || !q.selected.is_empty();
                if chip(ui, filtered, I::Filter, t("Filtry", "Filters")).clicked() {
                    self.map_filters()
                }
                if filtered && tiny(ui, I::Close, t("Wyczyść filtry", "Clear filters")).clicked()
                {
                    self.map.reset()
                }
                if self.map.options.history.is_none()
                    && small(ui, I::Add, t("Relacja", "Link")).clicked()
                {
                    self.create_link(None)
                }
            }
            if !self.map.table {
                if tiny(ui, I::ZoomOut, t("Pomniejsz", "Zoom out")).clicked() {
                    let center = self.map.camera.rect.center();
                    self.map.camera.zoom(center, 0.8)
                }
                let scale = if self.map.camera.scale == 0. {
                    1.
                } else {
                    self.map.camera.scale
                };
                if link(ui, &format!("{:.0}%", scale * 100.))
                    .on_hover_text("100%")
                    .clicked()
                {
                    self.map.camera.scale = 1.
                }
                if tiny(ui, I::ZoomIn, t("Powiększ", "Zoom in")).clicked() {
                    let center = self.map.camera.rect.center();
                    self.map.camera.zoom(center, 1.25)
                }
                if tiny(ui, I::Fit, t("Dopasuj", "Fit")).clicked() {
                    self.map.fit = true
                }
                if tiny(ui, I::Map, t("Minimapa", "Minimap")).clicked() {
                    self.map.mini_off = !self.map.mini_off
                }
                if chip(ui, self.map.select_mode, I::Expand, t("Zaznacz", "Select")).clicked() {
                    self.map.select_mode = !self.map.select_mode
                }
                if tiny(ui, I::Info, t("Legenda", "Legend")).clicked() {
                    self.map.legend = !self.map.legend
                }
            }
        });
        if !self.map.table
            && (if self.map.drag.is_some() {
                self.map.drag_had_selection
            } else {
                !self.map.selection.is_empty()
            })
        {
            self.selection_actions(ui);
        }
    }
    fn map_footer(&mut self, ui: &mut Ui, scene: &Arc<Scene>) {
        let t = self.tr();
        ui.horizontal_wrapped(|ui| {
            if !scene.display.members.is_empty() {
                badge(
                    ui,
                    Tone::Blue,
                    &format!("{}   {}", t("Grupy", "Groups"), scene.display.members.len()),
                );
                if scene.internal_links > 0
                    && link(
                        ui,
                        &format!(
                            "{}  {}",
                            t("Wewnątrz grup", "Inside groups"),
                            scene.internal_links
                        ),
                    )
                    .clicked()
                {
                    let mut edges = scene
                        .display
                        .inside
                        .values()
                        .flatten()
                        .copied()
                        .collect::<Vec<_>>();
                    edges.sort_unstable();
                    self.open_connections(scene.clone(), edges)
                }
            }
            if !scene.layer.warnings.is_empty()
                && link(
                    ui,
                    &format!("{}  {}", t("Uwagi", "Notices"), scene.layer.warnings.len()),
                )
                .clicked()
            {
                let s = scene.clone();
                self.drawer(Layer::new(
                    t("Uwagi do danych", "Data quality notices"),
                    471.,
                    move |_, ui| {
                        for msg in &s.layer.warnings {
                            wrap(ui, msg);
                            hr(ui);
                        }
                        false
                    },
                ));
            }
            if !scene.settings.domain.is_empty() {
                badge(ui, Tone::Neutral, &clip(&scene.settings.domain, 28));
            }
            if scene.settings.confidence.is_some() || !scene.settings.kind.is_empty() {
                badge(ui, Tone::Note, t("Aktywny filtr", "Filtered"));
            }
            if self.map.table {
                hint(
                    ui,
                    t(
                        "Otwórz wiersz, aby sprawdzić dowody.",
                        "Open a row to inspect evidence.",
                    ),
                );
            } else if !self.map.present {
                hint(
                    ui,
                    t(
                        "Kółko przybliża. Przeciągnij tło lub użyj Shift.",
                        "Scroll to zoom. Drag to pan or hold Shift to select.",
                    ),
                );
            }
            if let Some(id) = self.map.chosen_edge
                && let Some(i) = scene.layer.links.iter().position(|l| l.id == id)
                && link(ui, t("Dlaczego ten link?", "Why this link?")).clicked()
            {
                self.link_details(scene.clone(), i)
            }
            hint(ui, iso(scene.at));
        });
    }
}

#[test]
fn link_search_matches_one_numbered_endpoint() {
    let a =
        "ff039489-2503-4f2d-977a-f230d1184632 logger 01\x1fcom1\x1ffalownik 25\x1f01\x1fvlan 25";
    for q in [
        "",
        "logger 01",
        "logger  01 falownik",
        "falownik 25",
        "vlan 25",
        "ff039489",
        "com1",
    ] {
        assert!(matches_index(a, q), "{q}");
    }
    for q in [
        "03",
        "ff03",
        "falownik 01",
        "logger 0",
        "logger 25",
        "lan",
        "falownik 2",
        "25 45",
    ] {
        assert!(!matches_index(a, q), "{q}");
    }
}
