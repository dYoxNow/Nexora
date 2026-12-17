use super::*;
use crate::{
    classify::index,
    correlate::warnings,
    diff::values,
    domain::local,
    model::ObservationKey::{self, *},
    topology::offline::{confidence, relation},
};
use std::net::IpAddr;

pub(super) struct Row {
    pub h: Host,
    pub address: Option<IpAddr>,
    pub fields: [String; 10],
    pub search: String,
    export: Vec<String>,
    change: usize,
    pub tooltip: String,
}
pub(super) fn rows(r: &Review, d: &Changes) -> Vec<Row> {
    let lookup = index(&r.scan);
    let alerts = warnings(&r.scan);
    let mut result = Vec::new();
    for h in &r.hosts {
        let e = &lookup[&h.id];
        let ips = e
            .values(Ip)
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect::<BTreeSet<_>>();
        let mut ip = ips.first().map(ToString::to_string).unwrap_or_default();
        if ips.len() > 1 {
            ip.push_str(&format!(" +{}", ips.len() - 1));
        }
        let mut status = d.status(h.id).to_string();
        if d.possible.contains_key(&h.id) {
            status.push_str(" · możliwa wymiana");
        }
        let mut flags = alerts[&h.id].join(", ");
        if !flags.is_empty() {
            if !status.is_empty() {
                status.push_str(" · ");
            }
            status.push_str(&flags);
        }
        let name = if h.label.is_empty() {
            values(e, Name)
        } else {
            h.label.clone()
        };
        let ports = e
            .services
            .iter()
            .filter(|s| s.state == crate::model::PortState::Open)
            .map(|s| format!("{} {}", s.port, s.name))
            .collect::<Vec<_>>();
        let mut services = ports
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(" · ");
        if ports.len() > 2 {
            services.push_str(&format!(" +{}", ports.len() - 2));
        }
        let time = local(h.last_seen);
        let last = if time.get(..10) == local(crate::domain::now()).get(..10) {
            time.get(11..16)
        } else {
            time.get(..10)
        }
        .unwrap_or("—")
        .to_string();
        let fields = [
            status,
            ip,
            values(e, Mac),
            shown(h, e, Vendor),
            h.class.label_pl().to_owned(),
            name,
            services,
            shown(h, e, Model),
            last,
            shown(h, e, Firmware),
        ];
        let source = if h.label.is_empty() {
            e.observations
                .iter()
                .find(|o| o.key == Name)
                .map(|o| source_label(o.source).to_owned())
                .unwrap_or_default()
        } else {
            "Opis ręczny".into()
        };
        let search = format!(
            "{} {} {}",
            format_args!("{} {} {} {}", fields.join(" "), h.role, h.location, h.note),
            values(e, Ip),
            e.services
                .iter()
                .map(|s| format!("{} {} {}", s.proto, s.port, s.name))
                .collect::<Vec<_>>()
                .join(" ")
        )
        .to_lowercase();
        flags.push_str(&format!(
            "\n{} · {}\n{} · {}\n{}\n{}",
            values(e, Ip),
            fields[2],
            fields[5],
            source,
            fields[3],
            fields[0]
        ));
        let export = vec![
            local(r.scan.started),
            fields[0].clone(),
            values(e, Ip),
            fields[2].clone(),
            fields[3].clone(),
            fields[5].clone(),
            ports.join(" · "),
            shown(h, e, Model),
            shown(h, e, Firmware),
            h.role.clone(),
            h.location.clone(),
            h.note.replace(['\r', '\n'], " "),
            time,
        ];
        result.push(Row {
            export,
            h: h.clone(),
            address: ips.first().copied(),
            fields,
            change: ["Nowy", "Zmieniony", "Zniknął", "Nie sprawdzono"]
                .iter()
                .position(|v| *v == d.status(h.id))
                .unwrap_or(4),
            search,
            tooltip: flags.trim().into(),
        });
    }
    result
}

pub(super) fn source_label(s: crate::model::Source) -> &'static str {
    use crate::model::Source as S;
    match s {
        S::Windows => "tablica ARP Windows",
        S::Arp => "ARP",
        S::Icmp => "ICMP",
        S::Tcp => "TCP",
        S::Snmp => "SNMP",
        S::Lldp => "LLDP",
        S::Cdp => "CDP",
        S::Dhcp => "DHCP",
        S::Mdns => "mDNS",
        S::Ssdp => "SSDP",
        S::Netbios => "NetBIOS",
        S::Http => "HTTP",
        S::Onvif => "ONVIF",
        S::Capture => "zapis ruchu",
        S::Table => "tabela z przełącznika",
        S::LegacyXml => "import 1.x",
        S::LegacyAsset => "rejestr 1.x",
        S::Oui => "rejestr IEEE",
        #[allow(unreachable_patterns)]
        _ => "inne",
    }
}

const COLUMNS: [(&str, usize, f32); 7] = [
    ("Zmiana", 0, 145.),
    ("IP", 1, 132.),
    ("MAC", 2, 151.),
    ("Nazwa", 5, 130.),
    ("Producent", 3, 122.),
    ("Model", 7, 122.),
    ("Widziany", 8, 107.),
];

pub(super) struct TableState {
    pub widths: [f32; 7],
    pub expanded: BTreeMap<Uuid, f32>,
    focus: Option<Uuid>,
    order: usize,
    descending: bool,
    pub rendered: usize,
}
impl Default for TableState {
    fn default() -> Self {
        Self {
            widths: COLUMNS.map(|c| c.2),
            expanded: BTreeMap::new(),
            focus: None,
            order: 1,
            descending: false,
            rendered: 0,
        }
    }
}
impl TableState {
    pub fn collapse(&mut self) {
        self.expanded.clear();
        self.focus = None;
    }
    pub fn focus(&mut self, id: Uuid) {
        self.expanded.entry(id).or_insert(350.);
        self.focus = Some(id);
    }
    pub fn sort(&self, rows: &mut [Row]) {
        let field = COLUMNS[self.order].1;
        match field {
            0 => rows.sort_by_key(|r| (r.change, r.address, r.h.id)),
            1 => rows.sort_by_key(|r| (r.address, r.h.id)),
            8 => rows.sort_by_key(|r| (r.h.last_seen, r.address, r.h.id)),
            _ => rows.sort_by_cached_key(|r| (r.fields[field].to_lowercase(), r.address, r.h.id)),
        }
        if self.descending {
            rows.reverse();
        }
    }

    fn header(&mut self, ui: &mut Ui, p: Palette, widths: [f32; 7]) -> bool {
        let (rect, _) =
            ui.allocate_exact_size(vec2(widths.iter().sum(), 38.), egui::Sense::hover());
        ui.painter().rect_filled(rect, 6., p.raised);
        let mut x = rect.left();
        let mut changed = false;
        for (i, (title, _, default)) in COLUMNS.iter().enumerate() {
            let area = egui::Rect::from_min_size(
                egui::pos2(x, rect.top()),
                vec2(widths[i], rect.height()),
            );
            x += widths[i];
            let sort = ui
                .interact(
                    area.shrink2(vec2(5., 0.)),
                    ui.scope_id().with(("sort", i)),
                    egui::Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if sort.clicked() {
                self.descending = self.order == i && !self.descending;
                self.order = i;
                changed = true;
            }
            let arrow = if self.order != i {
                ""
            } else if self.descending {
                " ↓"
            } else {
                " ↑"
            };
            cell(
                ui,
                area,
                &format!("{title}{arrow}"),
                bold(13.),
                if self.order == i { p.accent2 } else { p.text },
            );
            let handle =
                egui::Rect::from_center_size(area.right_center() - vec2(2., 0.), vec2(8., 34.));
            let grip = ui
                .interact(
                    handle,
                    ui.scope_id().with(("width", i)),
                    egui::Sense::click_and_drag(),
                )
                .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
                .on_hover_text(
                    "Przeciągnij krawędź lub kliknij dwukrotnie, aby przywrócić szerokość.",
                );
            ui.painter().vline(
                handle.center().x,
                handle.shrink(5.).y_range(),
                Stroke::new(1.5, if grip.hovered() { p.accent } else { p.border }),
            );
            if grip.double_clicked() {
                self.widths[i] = *default;
            } else if grip.dragged() {
                self.widths[i] = (widths[i] + grip.drag_delta().x).clamp(60., 4096.);
            }
        }
        changed
    }
}

fn port_groups<'a>(
    services: &[&'a crate::model::Service],
) -> Vec<(&'static str, Vec<&'a crate::model::Service>)> {
    use crate::model::PortState::*;
    [
        (Open, "Otwarte"),
        (OpenOrFiltered, "Otwarte lub filtrowane"),
        (Filtered, "Filtrowane"),
        (Closed, "Zamknięte"),
    ]
    .into_iter()
    .filter_map(|(state, label)| {
        let mut list = services
            .iter()
            .copied()
            .filter(|s| s.state == state)
            .collect::<Vec<_>>();
        list.sort_by_key(|s| (s.port, &s.proto));
        (!list.is_empty()).then_some((label, list))
    })
    .collect()
}

pub(super) fn shown(h: &Host, e: &crate::classify::Evidence<'_>, key: ObservationKey) -> String {
    h.manual(key)
        .map(str::to_owned)
        .unwrap_or_else(|| values(e, key))
}

/// Jedna linia na rodzaj danych: wszystkie źródła razem i najnowszy czas.
pub(super) fn provenance(
    scan: &crate::model::Scan,
    id: Uuid,
) -> Vec<(crate::model::ObservationKey, Vec<&'static str>, i64)> {
    let mut out: Vec<(crate::model::ObservationKey, Vec<&'static str>, i64)> = Vec::new();
    for o in scan.observations.iter().filter(|o| o.host_id == id) {
        let label = source_label(o.source);
        match out.iter_mut().find(|(k, _, _)| *k == o.key) {
            Some((_, sources, at)) => {
                if !sources.contains(&label) {
                    sources.push(label);
                }
                *at = (*at).max(o.at);
            }
            None => out.push((o.key, vec![label], o.at)),
        }
    }
    out
}

/// Podsieci hosta znane z pewnego źródła, z opisem pochodzenia.
pub(super) fn located(
    e: &crate::classify::Evidence<'_>,
    r: &Review,
    cards: &[crate::domain::Adapter],
) -> Vec<(ipnet::IpNet, &'static str)> {
    let ips = e
        .values(crate::model::ObservationKey::Ip)
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect::<BTreeSet<_>>();
    let mut out = Vec::new();
    for net in e
        .values(crate::model::ObservationKey::Prefix)
        .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
    {
        if ips.iter().any(|ip| net.contains(ip)) && !out.iter().any(|(n, _)| *n == net) {
            out.push((net, "maska z urządzenia lub tablic"));
        }
    }
    if out.is_empty()
        && let Some(card) = cards.iter().find(|c| c.guid == r.scan.iface_guid)
    {
        for net in crate::scan::plan::card_prefixes(card) {
            let net = ipnet::IpNet::V4(net.trunc());
            if ips.iter().any(|ip| net.contains(ip)) {
                out.push((net, "podsieć karty skanującej"));
            }
        }
    }
    out
}

fn cell(ui: &Ui, rect: egui::Rect, text: &str, font: FontId, color: C) {
    let p = ui
        .painter()
        .with_clip_rect(rect.shrink2(vec2(4., 0.)).intersect(ui.clip_rect()));
    p.text(
        rect.left_center() + vec2(10., 0.),
        egui::Align2::LEFT_CENTER,
        text,
        font,
        color,
    );
}

impl App {
    fn visible(&self) -> Vec<usize> {
        let q = self.query.to_lowercase();
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.search.contains(q.trim()))
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    }

    pub(super) fn csv(&mut self) -> Result<()> {
        let header = [
            "Przegląd",
            "Zmiana",
            "IP",
            "MAC",
            "Producent",
            "Nazwa",
            "Usługi",
            "Model",
            "Firmware",
            "Rola",
            "Lokalizacja",
            "Notatka",
            "Ostatnio widziany",
        ]
        .map(str::to_string)
        .to_vec();
        let bytes = reports::offline::encode(
            std::iter::once(header).chain(
                self.visible()
                    .into_iter()
                    .map(|i| self.rows[i].export.clone()),
            ),
        )?;
        let name = self.export_name("Hosts");
        self.export(&name, "csv", &bytes)
    }

    /// Widok „Sieć”: lista hostów połączona z podsieciami (L3) i połączeniami przełączników (L2).
    pub(super) fn network(&mut self, ui: &mut Ui) {
        let p = self.p;
        let width = ui.available_width();
        let side = width >= 1060. && self.view == View::L2;
        let l2 = !self.map.links.is_empty();
        if !l2 {
            self.view = View::L3;
        }
        ui.horizontal(|ui| {
            ui.label(Text::new("Sieć").font(bold(24.)));
            ui.add_space(6.);
            let r = &self.project.reviews[self.current];
            ui.add(
                egui::Label::new(
                    Text::new(format!(
                        "przegląd {}  ·  {}",
                        local(r.scan.started),
                        r.scan.profile
                    ))
                    .color(p.muted),
                )
                .truncate(),
            );
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                let saved = self.can_export();
                if self.view == View::L3
                    && ui
                        .add_enabled(saved, ghost(&p, "Eksport CSV"))
                        .on_hover_text("Ctrl+E · tylko widoczne wiersze")
                        .on_disabled_hover_text("Najpierw zapisz projekt na dysku (Ctrl+S).")
                        .clicked()
                {
                    self.action(Self::csv);
                }
                if l2 {
                    let mut view = self.view;
                    theme::segmented(
                        &p,
                        ui,
                        &mut view,
                        &[(View::L3, "Lista hostów"), (View::L2, "Połączenia L2")],
                        280.,
                    );
                    self.view = view;
                }
            });
        });
        ui.add_space(10.);
        if self.view == View::L3 {
            self.filters(ui);
            ui.add_space(10.);
        }
        let area = ui.available_rect_before_wrap();
        if side {
            let sidebar = (width * 0.24).clamp(240., 320.);
            let left = egui::Rect::from_min_size(area.min, vec2(sidebar, area.height()));
            let right = egui::Rect::from_min_max(
                egui::pos2(area.left() + sidebar + 12., area.top()),
                area.max,
            );
            ui.scope_builder(egui::UiBuilder::new().max_rect(left), |ui| {
                self.relations(ui, sidebar, area.height());
            });
            ui.scope_builder(egui::UiBuilder::new().max_rect(right), |ui| {
                self.l2(ui);
            });
            ui.allocate_rect(area, egui::Sense::hover());
        } else if self.view == View::L3 {
            self.table(ui);
        } else {
            self.l2(ui);
        }
    }

    fn filters(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(8., 8.);
            let search = Frame::new()
                .fill(p.card)
                .stroke(Stroke::new(1., p.border))
                .corner_radius(17)
                .inner_margin(Margin::symmetric(14, 3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(vec2(16., 26.), egui::Sense::hover());
                        theme::paint_icon(
                            ui.painter(),
                            theme::Icon::Search,
                            rect.center(),
                            14.,
                            p.muted,
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.query)
                                .min_size(egui::vec2(0., theme::FIELD_H))
                                .frame(Frame::NONE)
                                .margin(Margin::ZERO)
                                .align(egui::Align2::LEFT_CENTER)
                                .desired_width(260.)
                                .hint_text("Szukaj: IP, MAC, nazwa, producent, port"),
                        )
                    })
                    .inner
                })
                .inner;
            if self.focus_search {
                search.request_focus();
                self.focus_search = false;
            }
        });
    }

    fn table(&mut self, ui: &mut Ui) {
        let p = self.p;
        let avail = ui.available_width() - 2.;
        let mut widths = self.table_state.widths;
        widths[6] = widths[6].max(avail - widths[..6].iter().sum::<f32>() - 12.);
        let width = widths.iter().sum::<f32>();
        let height = (ui.available_height() - 54.).max(60.);
        let mut changed = None;
        let mut save = false;
        let mut full = None;
        card(&p).inner_margin(Margin::ZERO).show(ui, |ui| {
            ui.set_width(avail);
            ui.spacing_mut().item_spacing.y = 0.;
            ScrollArea::horizontal().id_salt("hscroll").show(ui, |ui| {
                ui.set_min_width(width);
                if self.table_state.header(ui, p, widths) {
                    self.table_state.sort(&mut self.rows);
                }
                let visible = self.visible();
                let mut offsets = Vec::with_capacity(visible.len() + 1);
                offsets.push(0.);
                for &i in &visible {
                    let h = self
                        .table_state
                        .expanded
                        .get(&self.rows[i].h.id)
                        .copied()
                        .unwrap_or_default();
                    offsets.push(offsets.last().unwrap() + 38. + h);
                }
                let mut scroll = ScrollArea::vertical()
                    .id_salt("rows")
                    .max_height(height)
                    .auto_shrink([false, false]);
                if let Some(id) = self.table_state.focus.take()
                    && let Some(n) = visible.iter().position(|&i| self.rows[i].h.id == id)
                {
                    scroll = scroll.vertical_scroll_offset(offsets[n]);
                }
                self.table_state.rendered = 0;
                scroll.show_viewport(ui, |ui, view| {
                    let first = offsets
                        .partition_point(|y| *y <= view.top())
                        .saturating_sub(1);
                    let end = offsets
                        .partition_point(|y| *y < view.bottom())
                        .min(visible.len());
                    ui.set_min_height(*offsets.last().unwrap());
                    ui.add_space(offsets[first]);
                    for &i in &visible[first..end] {
                        self.table_state.rendered += 1;
                        let row = &self.rows[i];
                        let id = row.h.id;
                        let expanded = self.table_state.expanded.contains_key(&id);
                        let (rect, response) =
                            ui.allocate_exact_size(vec2(width, 38.), egui::Sense::click());
                        let response = response
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(&row.tooltip);
                        if expanded || response.hovered() {
                            ui.painter().rect_filled(
                                rect,
                                0.,
                                if expanded {
                                    p.accent.gamma_multiply(0.13)
                                } else {
                                    p.raised
                                },
                            );
                        }
                        ui.painter().hline(
                            rect.x_range(),
                            rect.bottom(),
                            Stroke::new(1., p.border),
                        );
                        let mut x = rect.left();
                        for (j, (_, field, _)) in COLUMNS.iter().copied().enumerate() {
                            let mut area = egui::Rect::from_min_size(
                                egui::pos2(x, rect.top()),
                                vec2(widths[j], 38.),
                            );
                            if j == 0 {
                                cell(
                                    ui,
                                    area,
                                    if expanded { "▾" } else { "▸" },
                                    bold(14.),
                                    p.muted,
                                );
                                area.min.x += 18.;
                            }
                            let color = if j == 0 {
                                [p.good, p.warn, p.bad, p.muted, p.text][row.change]
                            } else {
                                p.text
                            };
                            cell(
                                ui,
                                area,
                                &row.fields[field],
                                if j == 1 || j == 2 {
                                    FontId::monospace(12.)
                                } else {
                                    FontId::proportional(13.)
                                },
                                color,
                            );
                            x += widths[j];
                        }
                        if response.clicked() {
                            if expanded {
                                self.table_state.expanded.remove(&id);
                            } else {
                                self.table_state.expanded.insert(id, 350.);
                            }
                            ui.ctx().request_repaint();
                        }
                        if expanded {
                            let mut host = self.host_edits.get(&id).unwrap_or(&row.h).clone();
                            let start = ui.cursor().top();
                            ui.push_id(id, |ui| {
                                ui.spacing_mut().item_spacing.y = 5.;
                                if self.detail(ui, &mut host, width, avail, &mut save, &mut full) {
                                    changed = Some(host);
                                }
                            });
                            let measured = ui.cursor().top() - start;
                            if let Some(h) = self.table_state.expanded.get_mut(&id)
                                && (*h - measured).abs() > 0.1
                            {
                                *h = measured;
                                ui.ctx().request_repaint();
                            }
                        }
                    }
                });
            });
        });
        if let Some(h) = changed {
            self.host_edits.insert(h.id, h.clone());
            self.touch(|d| d.host = true);
            self.apply_host(&h);
        }
        if save {
            self.action(Self::save_host_edits);
        }
        if let Some(ip) = full {
            self.full_tcp = Some(ip);
            self.action(|s| {
                s.start_scan()?;
                s.page = 0;
                Ok(())
            });
        }
    }

    fn detail(
        &self,
        ui: &mut Ui,
        h: &mut Host,
        width: f32,
        avail: f32,
        save: &mut bool,
        full: &mut Option<IpAddr>,
    ) -> bool {
        let p = self.p;
        let id = h.id;
        let old = self.delta.missing.contains(&id) || self.delta.unchecked.contains(&id);
        let r = &self.project.reviews[if old {
            self.previous.unwrap_or(self.current)
        } else {
            self.current
        }];
        let ev = &crate::classify::Evidence {
            observations: r
                .scan
                .observations
                .iter()
                .filter(|o| o.host_id == id)
                .collect(),
            services: r.scan.services.iter().filter(|s| s.host_id == id).collect(),
        };
        let mut edited = false;
        Frame::new()
            .fill(p.raised.gamma_multiply(0.55))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(width - 28.);
                let mut section = |ui: &mut Ui, i: usize| {
                    ui.set_max_width(ui.available_width());
                    caption(&p, ui, ["Opis", "Porty", "Usługi"][i]);
                    match i {
                        0 => {
                            ui.add_enabled_ui(!self.project.locked(), |ui| {
                                for (title, v, hint) in [
                                    ("Nazwa", &mut h.label, values(ev, Name)),
                                    ("Rola", &mut h.role, String::new()),
                                    ("Lokalizacja", &mut h.location, String::new()),
                                    ("Firmware", &mut h.firmware, values(ev, Firmware)),
                                    ("Producent", &mut h.vendor, values(ev, Vendor)),
                                    ("Model", &mut h.model, values(ev, Model)),
                                ] {
                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            [77., theme::FIELD_H],
                                            egui::Label::new(
                                                Text::new(title).size(12.).color(p.muted),
                                            ),
                                        );
                                        edited |= ui
                                            .add(
                                                egui::TextEdit::singleline(v)
                                                    .min_size(vec2(0., theme::FIELD_H))
                                                    .margin(Margin::ZERO)
                                                    .align(egui::Align2::LEFT_CENTER)
                                                    .desired_width(ui.available_width())
                                                    .hint_text(if hint.is_empty() {
                                                        "—".to_owned()
                                                    } else {
                                                        format!("wykryto: {hint}")
                                                    }),
                                            )
                                            .changed();
                                    });
                                }
                                ui.label(Text::new("Notatka").size(12.).color(p.muted));
                                edited |= ui
                                    .add(
                                        egui::TextEdit::multiline(&mut h.note)
                                            .desired_rows(2)
                                            .desired_width(f32::INFINITY),
                                    )
                                    .changed();
                                if self.dirty.host || edited {
                                    *save |= ui.add(ghost(&p, "Zapisz opis")).clicked();
                                }
                            });
                        }
                        1 => {
                            let groups = port_groups(&ev.services);
                            if groups.is_empty() {
                                ui.label(Text::new("Brak wyników").color(p.muted));
                            }
                            ScrollArea::vertical()
                                .id_salt(("ports", id))
                                .max_height(280.)
                                .show(ui, |ui| {
                                    for (name, list) in groups {
                                        ui.label(
                                            Text::new(format!("{name} ({})", list.len()))
                                                .font(bold(13.)),
                                        );
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing = vec2(4., 4.);
                                            for s in list {
                                                theme::pill(
                                                    ui,
                                                    &format!("{}/{}", s.proto, s.port),
                                                    p.text,
                                                    p.raised,
                                                );
                                            }
                                        });
                                    }
                                });
                            if !old && let Some(ip) = ev.first(Ip).parse().ok() {
                                let minutes =
                                    65_535 * 4 / self.profile.limits().per_second.max(1) / 60;
                                if ui
                                    .add_enabled(
                                        !self.busy()
                                            && !self.project.locked()
                                            && self.profile != Profile::PassiveOnly,
                                        ghost(&p, "Pełny skan TCP"),
                                    )
                                    .on_hover_text(format!(
                                        "Porty 1–65535 tego hosta · ok. {minutes} min"
                                    ))
                                    .clicked()
                                {
                                    *full = Some(ip);
                                }
                            }
                        }
                        _ => {
                            use crate::model::PortState::*;
                            let mut services = ev
                                .services
                                .iter()
                                .copied()
                                .filter(|s| matches!(s.state, Open | OpenOrFiltered))
                                .collect::<Vec<_>>();
                            services.sort_by_key(|s| (s.name.is_empty(), s.port, &s.proto));
                            if services.is_empty() {
                                ui.label(Text::new("Brak usług").color(p.muted));
                            }
                            ScrollArea::vertical()
                                .id_salt(("services", id))
                                .max_height(320.)
                                .show(ui, |ui| {
                                    for s in services {
                                        let name = if s.name.is_empty() {
                                            "usługa nieustalona"
                                        } else {
                                            &s.name
                                        };
                                        let mut label = format!("{}/{} {name}", s.proto, s.port);
                                        if !s.banner.is_empty() && !s.name.is_empty() {
                                            label.push_str(&format!(" · {}", s.banner));
                                        }
                                        ui.add(egui::Label::new(Text::new(label).size(13.)).wrap())
                                            .on_hover_text(&s.banner);
                                    }
                                });
                        }
                    }
                };
                if avail < 940. {
                    for i in 0..3 {
                        ui.push_id(i, |ui| section(ui, i));
                        ui.add_space(6.);
                    }
                } else {
                    ui.columns(3, |cols| {
                        for (i, col) in cols.iter_mut().enumerate() {
                            section(col, i);
                        }
                    });
                }
                ui.collapsing("Historia", |ui| {
                    if let Some(prev) = self.previous {
                        ui.label(
                            Text::new(format!(
                                "Porównanie {} → {}",
                                local(self.project.reviews[prev].scan.started),
                                local(self.project.reviews[self.current].scan.started)
                            ))
                            .font(bold(13.)),
                        );
                        if let Some(fields) = self.delta.changed.get(&id) {
                            for change in fields {
                                ui.label(crate::diff::describe(change));
                            }
                        } else {
                            let status = self.delta.status(id);
                            ui.label(if status.is_empty() {
                                "bez zmian"
                            } else {
                                status
                            });
                        }
                        ui.separator();
                    }
                    for entry in
                        crate::diff::timeline_cached(&self.project.reviews, &self.history, id)
                    {
                        ui.horizontal_top(|ui| {
                            ui.label(Text::new(local(entry.at)).size(12.).color(p.muted));
                            ui.vertical(|ui| {
                                for event in entry.events {
                                    ui.label(event);
                                }
                            });
                        });
                    }
                });
                ui.collapsing("Skąd to wiemy", |ui| {
                    for key in [Vendor, Model, Firmware] {
                        if h.manual(key).is_some() {
                            ui.label(format!("{} · wpisano ręcznie", key_label(key)));
                        }
                    }
                    for (key, sources, at) in provenance(&r.scan, id) {
                        ui.label(format!(
                            "{} · {} · {}",
                            key_label(key),
                            sources.join(", "),
                            local(at)
                        ));
                    }
                    for (net, how) in located(ev, r, &self.cards) {
                        ui.label(format!("{net} · {how}"));
                    }
                    for link in self
                        .map
                        .links
                        .iter()
                        .filter(|l| l.a_host == id || l.b_host == id)
                    {
                        ui.label(format!(
                            "{} · {}",
                            relation(link),
                            confidence(link.confidence)
                        ));
                    }
                });
            });
        edited
    }
}

fn key_label(key: ObservationKey) -> &'static str {
    match key {
        Ip => "IP",
        Mac => "MAC",
        Name => "Nazwa",
        Vendor => "Producent",
        Model => "Model",
        Firmware => "Firmware",
        Serial => "Numer seryjny",
        Os => "System",
        Vlan => "VLAN",
        Gateway => "Brama",
        Prefix => "Podsieć",
        RoutedVia => "Za bramą",
        Segment => "Segment",
        Protocol => "Protokół",
        Egress => "Wyjście",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_columns_sort_in_both_directions_and_widths_persist() -> Result<()> {
        let mut a = App::default();
        a.show_sample()?;
        a.rows.truncate(2);
        let id = a.rows[0].h.id;
        for (i, row) in a.rows.iter_mut().enumerate() {
            row.change = i;
            row.address = Some(format!("192.0.2.{}", i + 9).parse()?);
            row.h.last_seen = 100 + i as i64;
            for k in [2, 3, 5, 7] {
                row.fields[k] = ["alpha", "Beta"][i].into();
            }
        }
        for order in 0..7 {
            a.table_state.order = order;
            for descending in [true, false] {
                a.table_state.descending = descending;
                a.table_state.sort(&mut a.rows);
                assert_eq!(a.rows[usize::from(descending)].h.id, id);
            }
        }
        a.table_state.widths[2] = 223.;
        let mut b = App::default();
        b.restore_prefs(&a.prefs_json());
        assert_eq!(b.table_state.widths, a.table_state.widths);
        Ok(())
    }

    #[test]
    fn groups_skip_empty_and_order_by_state_then_port() {
        use crate::model::{PortState::*, Service};
        let list = [
            (Closed, 80),
            (Open, 443),
            (Filtered, 25),
            (Open, 22),
            (OpenOrFiltered, 53),
        ]
        .map(|(state, port)| Service {
            host_id: Uuid::nil(),
            proto: "tcp".into(),
            port,
            state,
            name: String::new(),
            banner: String::new(),
            at: 1,
        });
        let groups = port_groups(&list.iter().collect::<Vec<_>>());
        assert_eq!(
            groups.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            [
                "Otwarte",
                "Otwarte lub filtrowane",
                "Filtrowane",
                "Zamknięte"
            ]
        );
        assert_eq!(
            groups[0].1.iter().map(|s| s.port).collect::<Vec<_>>(),
            [22, 443]
        );
        assert_eq!(port_groups(&[&list[0]]).len(), 1);
    }
}
