use super::*;
use crate::{
    classify::index,
    correlate::warnings,
    diff::values,
    model::ObservationKey::{self, *},
    topology::offline::{confidence, relation},
};
use std::net::IpAddr;

pub(super) fn known(v: &str) -> &str {
    if v.is_empty() { "—" } else { v }
}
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
        status = match status.as_str() {
            "Nowy" => "+ Nowy".into(),
            "Zmieniony" => "Δ Zmieniony".into(),
            "Zniknął" => "− Zniknął".into(),
            _ => status,
        };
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
        let icon = match h.class {
            HostClass::It => "▣",
            HostClass::Ot => "◆",
            HostClass::Cctv => "◉",
            HostClass::Network => "⇄",
            HostClass::Unknown => "?",
        };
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
        let time = iso(h.last_seen);
        let last = if time.get(..10) == iso(crate::domain::now()).get(..10) {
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
            format!("{icon} {}", h.class.label_pl()),
            name,
            services,
            [values(e, Model), values(e, Firmware)].join(" "),
            last,
        ];
        let source = if h.label.is_empty() {
            e.observations
                .iter()
                .find(|o| o.key == Name)
                .map(|o| format!("{:?}", o.source))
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
            if r.scan.is_demo() {
                "DEMO".to_owned()
            } else {
                iso(r.scan.started)
            },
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

fn columns(width: f32) -> Vec<(&'static str, f32)> {
    let mut cols = vec![
        ("Zmiana", 112.),
        ("IP", 142.),
        ("MAC", 157.),
        ("Producent", 144.),
        ("Klasa", 101.),
        ("Nazwa", 129.),
    ];
    let mut left = width - 785.;
    for (k, w) in [
        ("Usługi", 157.),
        ("Model / firmware", 137.),
        ("Widziany", 93.),
    ] {
        if left < w {
            break;
        }
        cols.push((k, w));
        left -= w;
    }
    cols[5].1 += left.max(0.);
    cols
}
fn paint_cell(ui: &Ui, rect: egui::Rect, text: &str, mono: bool, color: C, bold: bool) {
    let font = if mono {
        FontId::monospace(12.5)
    } else if bold {
        FontId::new(13.5, FontFamily::Name("Bold".into()))
    } else {
        FontId::proportional(13.5)
    };
    let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    p.text(
        rect.left_center() + vec2(6., 0.),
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
        ui.horizontal_wrapped(|ui| {
            ui.heading("Hosty");
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .desired_width(310.)
                    .hint_text("IP, MAC, nazwa, producent, port    Ctrl+F"),
            );
            if self.focus_search {
                input.request_focus();
                self.focus_search = false;
            }
            ui.checkbox(&mut self.group, "Grupuj po podsieci");
            if ui.button("Eksport CSV").clicked() {
                self.action(Self::csv);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.class, None, "Wszystkie");
            for c in HostClass::ALL {
                ui.selectable_value(&mut self.class, Some(c), c.label_pl());
            }
        });
        let visible = self.visible();
        ui.label(format!(
            "{} pozycji   ·   {}   ·   Kliknij wiersz, aby otworzyć szczegóły",
            visible.len(),
            iso(self.project.reviews[self.current].scan.started)
        ));
        let width = (ui.available_width() - 16.).max(785.);
        let cols = columns(width);
        let text = ui.visuals().text_color();
        let dark = ui.visuals().dark_mode;
        let tint = if self.mode == 2 {
            C::from_gray(232)
        } else if dark {
            C::from_rgb(25, 41, 53)
        } else {
            C::from_rgb(231, 239, 244)
        };
        let mut entries = Vec::new();
        let mut prior = "";
        for i in visible {
            if self.group && prior != self.rows[i].scope {
                entries.push((i, true));
                prior = &self.rows[i].scope;
            }
            entries.push((i, false));
        }
        ScrollArea::horizontal().show(ui, |ui| {
            ui.set_min_width(width);
            let (r, _) = ui.allocate_exact_size(vec2(width, 30.), egui::Sense::hover());
            ui.painter().rect_filled(r, 3., NAVY);
            let mut x = r.left();
            for &(label, w) in &cols {
                let cell = egui::Rect::from_min_size(egui::pos2(x, r.top()), vec2(w, 30.));
                let title = if label == "IP" {
                    if self.descending {
                        "IP  ↓"
                    } else {
                        "IP  ↑"
                    }
                } else {
                    label
                };
                paint_cell(ui, cell, title, false, C::WHITE, true);
                if label == "IP"
                    && ui
                        .interact(cell, ui.scope_id().with("sort"), egui::Sense::click())
                        .clicked()
                {
                    self.rows.reverse();
                    self.descending = !self.descending;
                    return;
                }
                x += w;
            }
            ui.spacing_mut().item_spacing.y = 0.;
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .show_rows(ui, 28., entries.len(), |ui, range| {
                    for n in range {
                        let (i, group) = entries[n];
                        let row = &self.rows[i];
                        let (rect, response) =
                            ui.allocate_exact_size(vec2(width, 28.), egui::Sense::click());
                        if group {
                            ui.painter().rect_filled(rect, 0., SEA);
                            paint_cell(ui, rect, &row.scope, true, C::WHITE, true);
                            continue;
                        }
                        if response.clicked() {
                            self.draft = Some(row.h.clone());
                        }
                        let active = response.hovered()
                            || self.draft.as_ref().is_some_and(|h| h.id == row.h.id);
                        if active || n % 2 == 1 {
                            ui.painter().rect_filled(
                                rect,
                                0.,
                                if active {
                                    ui.visuals().selection.bg_fill
                                } else {
                                    tint
                                },
                            );
                        }
                        response.on_hover_text(&row.tooltip);
                        let mut x = rect.left();
                        for (k, &(_, w)) in cols.iter().enumerate() {
                            let cell =
                                egui::Rect::from_min_size(egui::pos2(x, rect.top()), vec2(w, 28.));
                            let color = if self.mode == 2 {
                                text
                            } else if k == 4 {
                                match row.h.class {
                                    HostClass::It => {
                                        if dark {
                                            C::LIGHT_BLUE
                                        } else {
                                            C::from_rgb(28, 85, 155)
                                        }
                                    }
                                    HostClass::Ot => {
                                        if dark {
                                            AMBER
                                        } else {
                                            C::from_rgb(149, 66, 8)
                                        }
                                    }
                                    HostClass::Cctv => {
                                        if dark {
                                            C::from_rgb(216, 181, 255)
                                        } else {
                                            C::from_rgb(104, 56, 157)
                                        }
                                    }
                                    HostClass::Network => {
                                        if dark {
                                            HIGHLIGHT
                                        } else {
                                            SEA
                                        }
                                    }
                                    HostClass::Unknown => text,
                                }
                            } else if k == 0 && !dark {
                                match row.fields[0].chars().next() {
                                    Some('+') => SEA,
                                    Some('Δ') => C::from_rgb(149, 66, 8),
                                    Some('−') => C::from_rgb(165, 36, 49),
                                    _ => text,
                                }
                            } else {
                                text
                            };
                            let mut label = row.fields[k].clone();
                            if k == 3 && label.chars().count() > 24 {
                                label = label.chars().take(23).collect();
                                label.push('…');
                            }
                            paint_cell(ui, cell, &label, matches!(k, 1 | 2 | 6 | 8), color, k == 4);
                            x += w;
                        }
                    }
                });
        });
    }
    pub(super) fn detail(&mut self, ui: &mut Ui) {
        let Some(mut h) = self.draft.take() else {
            return;
        };
        let id = h.id;
        let mut close = false;
        let mut save = false;
        ui.horizontal(|ui| {
            ui.heading("Szczegóły hosta");
            close = ui.button("Zamknij").clicked();
        });
        let current = &self.project.reviews[self.current];
        let r = if current.hosts.iter().any(|h| h.id == id) {
            current
        } else if let Some(i) = self.previous {
            ui.label("Dane z poprzedniego przeglądu");
            &self.project.reviews[i]
        } else {
            return;
        };
        ScrollArea::vertical().id_salt(id).show(ui, |ui| {
            ui.strong("Identyfikacja");
            ui.label(format!("{} · {}", h.class.label_pl(), h.class_reason));
            for o in r.scan.observations.iter().filter(|o| o.host_id == id) {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(key_label(o.key));
                    if matches!(o.key, Ip | Mac | Serial) {
                        ui.monospace(&o.value);
                    } else {
                        ui.label(&o.value);
                    }
                });
            }
            ui.separator();
            ui.strong("Usługi");
            for s in r.scan.services.iter().filter(|s| s.host_id == id) {
                ui.monospace(format!("{}/{}  {}", s.proto, s.port, s.state.label_pl()));
                ui.label(if s.name.is_empty() {
                    "Usługa nieustalona"
                } else {
                    &s.name
                });
                if !s.banner.is_empty() {
                    ui.label(&s.banner);
                }
            }
            ui.separator();
            ui.strong("Położenie w sieci");
            for g in &self.map.groups {
                if g.hosts.contains(&id) {
                    ui.monospace(&g.subnet);
                    for gateway in &g.gateways {
                        ui.monospace(format!("Brama {gateway}"));
                    }
                }
            }
            for l in &self.map.links {
                if l.a_host == id || l.b_host == id {
                    ui.label(format!("{} · {}", relation(l), confidence(l.confidence)));
                }
            }
            ui.separator();
            ui.strong("Skąd to wiemy");
            for o in r.scan.observations.iter().filter(|o| o.host_id == id) {
                ui.label(format!(
                    "{} · {:?} · {}",
                    key_label(o.key),
                    o.source,
                    iso(o.at)
                ));
            }
            ui.separator();
            ui.strong("Historia");
            for (pair, d) in self.project.reviews.windows(2).zip(&self.history) {
                if !d.status(id).is_empty() {
                    ui.label(format!("{} · {}", iso(pair[1].scan.started), d.status(id)));
                    if let Some(fields) = d.changed.get(&id) {
                        for v in fields {
                            ui.label(format!("{}   {} → {}", v.field, v.before, v.after));
                        }
                    }
                }
            }
            ui.separator();
            ui.add_enabled_ui(!self.project.locked(), |ui| {
                for (title, v) in [
                    ("Nazwa własna", &mut h.label),
                    ("Rola", &mut h.role),
                    ("Lokalizacja", &mut h.location),
                ] {
                    ui.label(title);
                    ui.text_edit_singleline(v);
                }
                ui.label("Notatka");
                ui.text_edit_multiline(&mut h.note);
                save = ui.add(primary("Zapisz opis")).clicked();
            });
        });
        if save {
            self.action(|s| s.edit(h.clone()));
        }
        if !close {
            self.draft = Some(h);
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
    }
}
