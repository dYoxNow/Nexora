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
    pub fields: [String; 9],
    pub search: String,
    export: Vec<String>,
    pub scope: String,
    pub tooltip: String,
}
pub(super) fn rows(r: &Review, d: &Changes) -> Vec<Row> {
    let lookup = index(&r.scan);
    let alerts = warnings(&r.scan);
    let mut groups = BTreeMap::new();
    for g in Map::from_review(r).groups {
        for id in g.hosts {
            groups.insert(id, g.subnet.clone());
        }
    }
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
            values(e, Vendor),
            h.class.label_pl().to_owned(),
            name,
            services,
            [values(e, Model), values(e, Firmware)].join(" "),
            last,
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
            fields.join(" "),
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
            h.class.label_pl().into(),
            fields[5].clone(),
            ports.join(" · "),
            values(e, Model),
            values(e, Firmware),
            time,
        ];
        result.push(Row {
            export,
            h: h.clone(),
            address: ips.first().copied(),
            fields,
            scope: groups[&h.id].clone(),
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

const COLUMNS: [(&str, f32, bool); 9] = [
    ("Zmiana", 104., false),
    ("IP", 138., true),
    ("MAC", 150., true),
    ("Producent", 150., false),
    ("Klasa", 92., false),
    ("Nazwa", 150., false),
    ("Usługi", 170., true),
    ("Model / firmware", 150., false),
    ("Widziany", 86., false),
];

fn columns(width: f32) -> Vec<(usize, f32)> {
    let mut cols: Vec<(usize, f32)> = (0..6).map(|i| (i, COLUMNS[i].1)).collect();
    let mut left = width - cols.iter().map(|c| c.1).sum::<f32>();
    for (i, column) in COLUMNS.iter().enumerate().skip(6) {
        if left < column.1 {
            break;
        }
        cols.push((i, column.1));
        left -= column.1;
    }
    if let Some(name) = cols.iter_mut().find(|c| c.0 == 5) {
        name.1 += left.max(0.);
    }
    cols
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
        let mut visible = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                self.class.is_none_or(|c| c == r.h.class) && r.search.contains(q.trim())
            })
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        if self.group {
            visible.sort_by_key(|i| &self.rows[*i].scope);
        }
        visible
    }

    pub(super) fn csv(&mut self) -> Result<()> {
        let header = [
            "Przegląd",
            "Zmiana",
            "IP",
            "MAC",
            "Producent",
            "Klasa",
            "Nazwa",
            "Usługi",
            "Model",
            "Firmware",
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
        self.message = state::save_file("Hosty.csv", &bytes)?;
        Ok(())
    }

    pub(super) fn hosts(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label(Text::new("Hosty").font(bold(24.)));
            ui.add_space(8.);
            let r = &self.project.reviews[self.current];
            ui.label(
                Text::new(format!("{}  ·  {}", local(r.scan.started), r.scan.profile))
                    .color(p.muted),
            );
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                if ui
                    .add(ghost(&p, "Eksport CSV"))
                    .on_hover_text("Ctrl+E · tylko widoczne wiersze")
                    .clicked()
                {
                    self.action(Self::csv);
                }
                ui.horizontal(|ui| {
                    theme::toggle(&p, ui, &mut self.group);
                    ui.label("Grupuj po podsieci");
                });
            });
        });
        ui.add_space(10.);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.y = 8.;
            let search = Frame::new()
                .fill(p.card)
                .stroke(Stroke::new(1., p.border))
                .corner_radius(18)
                .inner_margin(Margin::symmetric(14, 4))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(vec2(18., 28.), egui::Sense::hover());
                        theme::paint_icon(
                            ui.painter(),
                            theme::Icon::Search,
                            rect.center(),
                            14.,
                            p.muted,
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.query)
                                .frame(Frame::NONE)
                                .desired_width(300.)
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
            ui.add_space(8.);
            let count = |c: HostClass| self.rows.iter().filter(|r| r.h.class == c).count();
            if theme::chip(
                &p,
                ui,
                &format!("Wszystkie  {}", self.rows.len()),
                self.class.is_none(),
                None,
            )
            .clicked()
            {
                self.class = None;
            }
            for c in HostClass::ALL {
                let n = count(c);
                if theme::chip(
                    &p,
                    ui,
                    &format!("{}  {n}", c.label_pl()),
                    self.class == Some(c),
                    Some(p.class(c)),
                )
                .clicked()
                {
                    self.class = if self.class == Some(c) { None } else { Some(c) };
                }
            }
        });
        ui.add_space(12.);
        let visible = self.visible();
        let avail = ui.available_width();
        let width = avail.max(900.);
        let cols = columns(width);
        let mut entries = Vec::new();
        let mut prior = "";
        for i in visible {
            if self.group && prior != self.rows[i].scope {
                entries.push((i, true));
                prior = &self.rows[i].scope;
            }
            entries.push((i, false));
        }
        card(&p).inner_margin(Margin::same(0)).show(ui, |ui| {
            ui.set_width(avail - 2.);
            ScrollArea::horizontal().id_salt("hscroll").show(ui, |ui| {
                ui.set_min_width(width);
                let (head, _) = ui.allocate_exact_size(vec2(width, 40.), egui::Sense::hover());
                ui.painter().rect_filled(
                    head,
                    egui::CornerRadius {
                        nw: 14,
                        ne: 14,
                        sw: 0,
                        se: 0,
                    },
                    p.raised,
                );
                let mut x = head.left() + 8.;
                for &(k, w) in &cols {
                    let rect = egui::Rect::from_min_size(egui::pos2(x, head.top()), vec2(w, 40.));
                    let mut title = COLUMNS[k].0.to_uppercase();
                    if k == 1 {
                        title.push_str(if self.descending { "  ↓" } else { "  ↑" });
                        if ui
                            .interact(rect, ui.scope_id().with("sort"), egui::Sense::click())
                            .clicked()
                        {
                            self.rows.reverse();
                            self.descending = !self.descending;
                        }
                    }
                    cell(ui, rect, &title, bold(11.5), p.muted);
                    x += w;
                }
                ui.spacing_mut().item_spacing.y = 0.;
                let height = (ui.available_height() - 4.).max(200.);
                ScrollArea::vertical()
                    .id_salt("rows")
                    .max_height(height)
                    .auto_shrink([false, false])
                    .show_rows(ui, 38., entries.len(), |ui, range| {
                        for n in range {
                            let (i, group) = entries[n];
                            let row = &self.rows[i];
                            let (rect, response) =
                                ui.allocate_exact_size(vec2(width, 38.), egui::Sense::click());
                            if group {
                                ui.painter()
                                    .rect_filled(rect, 0., p.accent.gamma_multiply(0.14));
                                cell(
                                    ui,
                                    rect.translate(vec2(8., 0.)),
                                    &row.scope,
                                    FontId::monospace(13.),
                                    p.accent,
                                );
                                continue;
                            }
                            let selected = self.draft.as_ref().is_some_and(|h| h.id == row.h.id);
                            if selected {
                                ui.painter()
                                    .rect_filled(rect, 0., p.accent.gamma_multiply(0.22));
                            } else if response.hovered() {
                                ui.painter().rect_filled(rect, 0., p.raised);
                            }
                            ui.painter().hline(
                                rect.x_range(),
                                rect.bottom(),
                                Stroke::new(1., p.border.gamma_multiply(0.6)),
                            );
                            let clicked = response.clicked();
                            response
                                .on_hover_text(&row.tooltip)
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            let mut x = rect.left() + 8.;
                            for &(k, w) in &cols {
                                let c = egui::Rect::from_min_size(
                                    egui::pos2(x, rect.top()),
                                    vec2(w, 38.),
                                );
                                let text = &row.fields[k];
                                match k {
                                    0 if !text.is_empty() => {
                                        let color = match text.split(" · ").next().unwrap_or("") {
                                            "Nowy" => p.good,
                                            "Zmieniony" => p.warn,
                                            "Zniknął" => p.bad,
                                            _ => p.muted,
                                        };
                                        let label: String =
                                            text.split(" · ").next().unwrap_or("").into();
                                        let g =
                                            ui.painter().layout_no_wrap(label, bold(11.5), color);
                                        let pill = egui::Rect::from_min_size(
                                            egui::pos2(c.left() + 8., c.center().y - 11.),
                                            vec2(g.size().x + 16., 22.),
                                        );
                                        ui.painter().rect_filled(
                                            pill,
                                            11.,
                                            color.gamma_multiply(0.16),
                                        );
                                        ui.painter().galley(
                                            pill.center() - g.size() / 2.,
                                            g,
                                            color,
                                        );
                                    }
                                    4 => {
                                        let color = p.class(row.h.class);
                                        ui.painter().circle_filled(
                                            egui::pos2(c.left() + 14., c.center().y),
                                            4.5,
                                            color,
                                        );
                                        cell(
                                            ui,
                                            c.translate(vec2(12., 0.)),
                                            text,
                                            bold(13.),
                                            color,
                                        );
                                    }
                                    1 | 2 | 6 => cell(
                                        ui,
                                        c,
                                        text,
                                        FontId::monospace(12.5),
                                        if k == 6 { p.accent } else { p.text },
                                    ),
                                    3 => {
                                        let mut t = text.clone();
                                        if t.chars().count() > 22 {
                                            t = t.chars().take(21).collect::<String>() + "…";
                                        }
                                        cell(ui, c, &t, FontId::proportional(13.5), p.muted)
                                    }
                                    _ => cell(
                                        ui,
                                        c,
                                        text,
                                        FontId::proportional(13.5),
                                        if k == 5 { p.text } else { p.muted },
                                    ),
                                }
                                x += w;
                            }
                            if clicked {
                                self.draft = Some(row.h.clone());
                            }
                        }
                    });
                if entries.is_empty() {
                    ui.add_space(30.);
                    ui.vertical_centered(|ui| {
                        ui.label(Text::new("Brak hostów dla tego filtra.").color(p.muted));
                    });
                    ui.add_space(30.);
                }
            });
        });
    }

    pub(super) fn detail(&mut self, ui: &mut Ui) {
        let p = self.p;
        let Some(mut h) = self.draft.take() else {
            return;
        };
        let id = h.id;
        let mut close = false;
        let mut save = false;
        let current = &self.project.reviews[self.current];
        let (r, old) = if current.hosts.iter().any(|h| h.id == id) {
            (current, false)
        } else if let Some(i) = self.previous {
            (&self.project.reviews[i], true)
        } else {
            return;
        };
        let e = crate::classify::index(&r.scan);
        let Some(ev) = e.get(&id) else {
            return;
        };
        let title = if !h.label.is_empty() {
            h.label.clone()
        } else {
            let n = values(ev, Name);
            if n.is_empty() { values(ev, Ip) } else { n }
        };
        ui.horizontal(|ui| {
            let color = p.class(h.class);
            let (rect, _) = ui.allocate_exact_size(vec2(44., 44.), egui::Sense::hover());
            ui.painter()
                .circle_filled(rect.center(), 22., color.gamma_multiply(0.2));
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                if h.class.label_pl().chars().count() <= 4 {
                    h.class.label_pl()
                } else {
                    "?"
                },
                bold(12.5),
                color,
            );
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.;
                ui.add(egui::Label::new(Text::new(&title).font(bold(17.))).truncate());
                ui.label(
                    Text::new(format!(
                        "{}  ·  {}",
                        h.class.label_pl(),
                        if h.class_reason.is_empty() {
                            "brak dowodu klasy"
                        } else {
                            &h.class_reason
                        }
                    ))
                    .size(12.5)
                    .color(p.muted),
                );
            });
            ui.with_layout(Flow::right_to_left(Align::Min), |ui| {
                close = ui
                    .add(Button::new(Text::new("✕").size(16.).color(p.muted)).frame(false))
                    .on_hover_text("Esc")
                    .clicked();
            });
        });
        if old {
            ui.label(
                Text::new("Host nie występuje w bieżącym przeglądzie. Dane z poprzedniego.")
                    .color(p.warn),
            );
        }
        ui.add_space(8.);
        let can_full =
            !self.busy() && !self.project.locked() && self.profile != Profile::PassiveOnly;
        let minutes = 65_535 * 4 / self.profile.limits().per_second.max(1) / 60;
        let mut full = None;
        ScrollArea::vertical().id_salt(id).show(ui, |ui| {
            let section = |ui: &mut Ui, name: &str| {
                ui.add_space(10.);
                caption(&p, ui, name);
            };
            section(ui, "Identyfikacja");
            egui::Grid::new("ident")
                .num_columns(2)
                .spacing([14., 6.])
                .show(ui, |ui| {
                    for key in [Ip, Mac, Vendor, Name, Model, Firmware, Serial, Os, Vlan] {
                        let v = values(ev, key);
                        if v.is_empty() {
                            continue;
                        }
                        ui.label(Text::new(key_label(key)).color(p.muted));
                        if matches!(key, Ip | Mac | Serial) {
                            ui.label(Text::new(v).monospace());
                        } else {
                            ui.label(v);
                        }
                        ui.end_row();
                    }
                });
            section(ui, "Usługi");
            let services: Vec<_> = r.scan.services.iter().filter(|s| s.host_id == id).collect();
            if services.is_empty() {
                ui.label(Text::new("Brak danych o portach.").color(p.muted));
            }
            for s in services {
                Frame::new()
                    .fill(p.card)
                    .corner_radius(10)
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                Text::new(format!("{}/{}", s.port, s.proto))
                                    .monospace()
                                    .color(p.accent),
                            );
                            let color = match s.state {
                                crate::model::PortState::Open => p.good,
                                crate::model::PortState::Closed => p.muted,
                                _ => p.warn,
                            };
                            theme::pill(ui, s.state.label_pl(), color, color.gamma_multiply(0.15));
                        });
                        ui.label(if s.name.is_empty() {
                            "Otwarty port, usługa nieustalona"
                        } else {
                            &s.name
                        });
                        if !s.banner.is_empty() {
                            ui.label(Text::new(&s.banner).size(12.).monospace().color(p.muted));
                        }
                    });
                ui.add_space(4.);
            }
            if let Some(ip) = values(ev, Ip)
                .split(", ")
                .next()
                .and_then(|v| v.parse::<std::net::IpAddr>().ok())
                && !old
            {
                ui.add_space(4.);
                if ui
                    .add_enabled(
                        can_full,
                        theme::ghost(&p, &format!("Pełny skan TCP 1–65535 · ok. {minutes} min")),
                    )
                    .on_hover_text(
                        "Sprawdza wszystkie porty TCP tylko tego hosta, w wybranym profilu.",
                    )
                    .clicked()
                {
                    full = Some(ip);
                }
            }
            section(ui, "Położenie w sieci");
            for g in &self.map.groups {
                if g.hosts.contains(&id) {
                    ui.label(Text::new(&g.subnet).monospace());
                    for gateway in &g.gateways {
                        ui.label(
                            Text::new(format!("Brama {gateway}"))
                                .monospace()
                                .color(p.muted),
                        );
                    }
                }
            }
            for l in &self.map.links {
                if l.a_host == id || l.b_host == id {
                    ui.label(format!("{}  ·  {}", relation(l), confidence(l.confidence)));
                }
            }
            section(ui, "Skąd to wiemy");
            for o in r.scan.observations.iter().filter(|o| o.host_id == id) {
                ui.label(
                    Text::new(format!(
                        "{}  ·  {}  ·  {}",
                        key_label(o.key),
                        source_label(o.source),
                        local(o.at)
                    ))
                    .size(12.5)
                    .color(p.muted),
                );
            }
            let mut history = false;
            for (pair, d) in self.project.reviews.windows(2).zip(&self.history) {
                if d.status(id).is_empty() {
                    continue;
                }
                if !history {
                    section(ui, "Historia");
                    history = true;
                }
                ui.label(
                    Text::new(format!(
                        "{}  ·  {}",
                        local(pair[1].scan.started),
                        d.status(id)
                    ))
                    .font(bold(13.)),
                );
                if let Some(fields) = d.changed.get(&id) {
                    for v in fields {
                        ui.label(
                            Text::new(format!("{}   {} → {}", v.field, v.before, v.after))
                                .size(12.5)
                                .color(p.muted),
                        );
                    }
                }
            }
            section(ui, "Opis");
            ui.add_enabled_ui(!self.project.locked(), |ui| {
                for (title, v) in [
                    ("Nazwa własna", &mut h.label),
                    ("Rola", &mut h.role),
                    ("Lokalizacja", &mut h.location),
                ] {
                    ui.label(Text::new(title).size(12.5).color(p.muted));
                    ui.add(egui::TextEdit::singleline(v).desired_width(f32::INFINITY));
                }
                ui.label(Text::new("Notatka").size(12.5).color(p.muted));
                ui.add(
                    egui::TextEdit::multiline(&mut h.note)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.);
                save = ui.add(primary(&p, "Zapisz opis")).clicked();
            });
            ui.add_space(12.);
        });
        if save {
            self.action(|s| s.edit(h.clone()));
        }
        if !close {
            self.draft = Some(h);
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
