use super::*;
use crate::{
    model::Confidence,
    topology::offline::{NO_L2, confidence, relation},
};

impl App {
    pub(super) fn map_panel(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.heading("Mapa");
            ui.selectable_value(&mut self.view, View::L3, "L3   Podsieci");
            ui.add_enabled_ui(!self.map.links.is_empty(), |ui| {
                ui.selectable_value(&mut self.view, View::L2, "L2   Sąsiedzi");
            });
            if self.view == View::L2 {
                ui.selectable_value(&mut self.layout, Layout::Layered, "Warstwowy");
                ui.selectable_value(&mut self.layout, Layout::Manual, "Ręczny");
                if ui.button("Przywróć układ").clicked() {
                    self.pins.clear();
                }
            }
        });
        if self.map.links.is_empty() {
            ui.label(NO_L2);
            self.view = View::L3;
        }
        let by_id = self
            .rows
            .iter()
            .map(|r| (r.h.id, r))
            .collect::<BTreeMap<_, _>>();
        if self.view == View::L3 {
            ui.label("Legenda    ▤  Podsieć      ◇  Brama      ▣  Host      ·      Grupowanie adresów bez połączeń fizycznych");
            ui.separator();
            ScrollArea::vertical().show(ui, |ui| {
                for group in &self.map.groups {
                    let gateway = group
                        .gateways
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let title = format!(
                        "▤   {}     ·     {} hostów      ◇   Brama   {}",
                        group.subnet,
                        group.hosts.len(),
                        table::known(&gateway)
                    );
                    egui::CollapsingHeader::new(Text::new(title).monospace().strong())
                        .id_salt(&group.subnet)
                        .default_open(group.hosts.len() < 100)
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let mut ids = group.hosts.iter().collect::<Vec<_>>();
                                ids.sort_by_key(|id| by_id[id].address);
                                for id in ids {
                                    let row = by_id[id];
                                    let text = format!(
                                        "▣  {}   {}",
                                        table::known(&row.fields[1]),
                                        row.fields[5].chars().take(17).collect::<String>()
                                    );
                                    if ui
                                        .add_sized(
                                            [235., 35.],
                                            Button::new(Text::new(text).monospace()),
                                        )
                                        .on_hover_text(&row.tooltip)
                                        .clicked()
                                    {
                                        self.draft = Some(row.h.clone());
                                    }
                                }
                            });
                        });
                }
            });
            return;
        }
        let probable = if ui.visuals().dark_mode {
            AMBER
        } else {
            C::from_rgb(161, 90, 8)
        };
        let strong = if ui.visuals().dark_mode {
            HIGHLIGHT
        } else {
            SEA
        };
        ui.horizontal_wrapped(|ui| {
            ui.strong("Pewność");
            ui.colored_label(strong, "━ Potwierdzone");
            ui.colored_label(probable, "┄ Prawdopodobne");
            ui.label("··· Nieustalone");
            ui.label("FDB pokazuje widoczność przez port.");
        });
        let mut points = self.map.placement(self.layout, &self.pins);
        let mut parents = Vec::new();
        for l in &self.map.links {
            parents.push(l.a_host);
            if matches!(
                l.kind,
                crate::model::LinkKind::Lldp | crate::model::LinkKind::Cdp
            ) {
                parents.push(l.b_host);
            }
        }
        parents.sort_by_key(|id| (by_id[id].address, *id));
        parents.dedup();
        let mut children = BTreeMap::<Uuid, Vec<Uuid>>::new();
        let mut placed = parents.iter().copied().collect::<BTreeSet<_>>();
        for l in &self.map.links {
            if placed.insert(l.b_host) {
                children.entry(l.a_host).or_default().push(l.b_host);
            }
        }
        for (i, parent) in parents.into_iter().enumerate() {
            let x = i as f32 * 314.;
            let mut place = |id, pos| {
                if self.layout == Layout::Layered || !self.pins.contains_key(&id) {
                    points.insert(id, pos);
                }
            };
            place(parent, [x, 0.]);
            if let Some(list) = children.get_mut(&parent) {
                list.sort_by_key(|id| by_id[id].address);
                for (n, &id) in list.iter().enumerate() {
                    place(id, [x + 70., 76. + n as f32 * 64.]);
                }
            }
        }
        let mut size = vec2(0., 0.);
        for [x, y] in points.values() {
            size = size.max(vec2(x + 196., y + 90.));
        }
        let height = (ui.available_height() * 0.64).max(170.);
        ScrollArea::both()
            .id_salt("drawing")
            .max_height(height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
                let center = |id| {
                    let [x, y] = points[&id];
                    rect.min + vec2(x + 93., y + 36.)
                };
                for link in &self.map.links {
                    let (a, b) = (center(link.a_host), center(link.b_host));
                    let (color, w) = match link.confidence {
                        Confidence::Confirmed => (strong, 2.4),
                        Confidence::Probable => (probable, 1.3),
                        Confidence::Undetermined => (ui.visuals().weak_text_color(), 1.),
                    };
                    if link.confidence == Confidence::Confirmed {
                        ui.painter().line_segment([a, b], (w, color));
                    } else {
                        ui.painter().extend(egui::Shape::dashed_line(
                            &[a, egui::pos2(a.x - 50., a.y), egui::pos2(a.x - 50., b.y), b],
                            (w, color),
                            if link.confidence == Confidence::Probable {
                                8.
                            } else {
                                2.
                            },
                            5.,
                        ));
                    }
                }
                for (&id, &[x, y]) in &points {
                    let row = by_id[&id];
                    let mid = center(id);
                    let node = egui::Rect::from_center_size(mid, vec2(178., 53.));
                    if !ui.is_rect_visible(node) {
                        continue;
                    }
                    let response =
                        ui.interact(node, ui.scope_id().with(id), egui::Sense::click_and_drag());
                    if response.clicked() {
                        self.draft = Some(row.h.clone());
                    }
                    if response.dragged() && self.layout == Layout::Manual {
                        let delta = response.drag_delta();
                        self.pins
                            .insert(id, [(x + delta.x).max(0.), (y + delta.y).max(0.)]);
                    }
                    ui.painter()
                        .rect_filled(node, 7., if response.hovered() { SEA } else { NAVY });
                    let title = if row.fields[5].is_empty() {
                        &row.fields[2]
                    } else {
                        &row.fields[5]
                    };
                    ui.painter().text(
                        mid - vec2(0., 10.),
                        egui::Align2::CENTER_CENTER,
                        title.chars().take(22).collect::<String>(),
                        FontId::proportional(14.),
                        C::WHITE,
                    );
                    ui.painter().text(
                        mid + vec2(0., 10.),
                        egui::Align2::CENTER_CENTER,
                        table::known(&row.fields[1]),
                        FontId::monospace(12.),
                        PALE,
                    );
                    response.on_hover_text(&row.tooltip);
                }
            });
        ui.separator();
        ScrollArea::vertical().id_salt("relations").show_rows(
            ui,
            25.,
            self.map.links.len(),
            |ui, range| {
                for n in range {
                    let link = &self.map.links[n];
                    ui.horizontal(|ui| {
                        for id in [link.a_host, link.b_host] {
                            let row = by_id[&id];
                            let name = if row.fields[5].is_empty() {
                                &row.fields[2]
                            } else {
                                &row.fields[5]
                            };
                            if ui.link(name).clicked() {
                                self.draft = Some(row.h.clone());
                            }
                        }
                        ui.monospace(relation(link));
                        ui.label(confidence(link.confidence));
                    });
                }
            },
        );
    }
}
