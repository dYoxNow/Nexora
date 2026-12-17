use super::*;
use crate::{
    model::Confidence,
    topology::offline::{NO_L2, NO_SNMP_L2, confidence, relation},
};

impl App {
    pub(super) fn map_panel(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label(Text::new("Mapa").font(bold(24.)));
            ui.add_space(12.);
            let mut view = self.view;
            let l2 = !self.map.links.is_empty();
            if l2 {
                theme::segmented(
                    &p,
                    ui,
                    &mut view,
                    &[(View::L3, "L3  Podsieci"), (View::L2, "L2  Połączenia")],
                    280.,
                );
            } else {
                theme::segmented(&p, ui, &mut view, &[(View::L3, "L3  Podsieci")], 140.);
            }
            self.view = view;
            if self.view == View::L2 {
                ui.add_space(8.);
                let mut layout = self.layout;
                theme::segmented(
                    &p,
                    ui,
                    &mut layout,
                    &[(Layout::Layered, "Warstwowy"), (Layout::Manual, "Ręczny")],
                    220.,
                );
                self.layout = layout;
                if ui.add(ghost(&p, "Przywróć układ")).clicked() {
                    self.pins.clear();
                }
            }
        });
        ui.add_space(6.);
        if self.map.links.is_empty() {
            let scanned = self
                .project
                .reviews
                .get(self.current)
                .is_some_and(|r| r.scan.status != crate::model::ScanStatus::Import);
            let note = if scanned { NO_SNMP_L2 } else { NO_L2 };
            ui.label(Text::new(note).color(p.muted));
            self.view = View::L3;
        }
        let by_id = self
            .rows
            .iter()
            .map(|r| (r.h.id, r))
            .collect::<BTreeMap<_, _>>();
        if self.view == View::L3 {
            ui.horizontal_wrapped(|ui| {
                for c in HostClass::ALL {
                    let (r, _) = ui.allocate_exact_size(vec2(10., 16.), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.5, p.class(c));
                    ui.label(Text::new(c.label_pl()).size(12.5).color(p.muted));
                    ui.add_space(6.);
                }
                ui.label(
                    Text::new("·  Grupowanie według podsieci, bez rysowania kabli")
                        .size(12.5)
                        .color(p.muted),
                );
            });
            ui.add_space(8.);
            ScrollArea::vertical().id_salt("l3").show(ui, |ui| {
                let width = ui.available_width();
                for group in &self.map.groups {
                    let gateway = group
                        .gateways
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    card(&p).inner_margin(Margin::same(16)).show(ui, |ui| {
                        ui.set_width(width - 34.);
                        ui.horizontal(|ui| {
                            ui.label(
                                Text::new(&group.subnet)
                                    .monospace()
                                    .font(bold(15.))
                                    .color(p.text),
                            );
                            theme::pill(
                                ui,
                                &format!("{} hostów", group.hosts.len()),
                                p.accent,
                                p.accent.gamma_multiply(0.15),
                            );
                            if !gateway.is_empty() {
                                ui.label(
                                    Text::new(format!("◇  brama {gateway}"))
                                        .monospace()
                                        .size(12.5)
                                        .color(p.muted),
                                );
                            }
                        });
                        ui.add_space(6.);
                        let mut ids = group
                            .hosts
                            .iter()
                            .filter(|id| by_id.contains_key(id))
                            .collect::<Vec<_>>();
                        ids.sort_by_key(|id| by_id[id].address);
                        let inner = ui.available_width();
                        let per = ((inner + 8.) / 208.).floor().max(1.) as usize;
                        let tile = ((inner - 8. * (per as f32 - 1.)) / per as f32).floor();
                        for chunk in ids.chunks(per) {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.;
                                for id in chunk {
                                    let row = by_id[id];
                                    let (rect, resp) = ui
                                        .allocate_exact_size(vec2(tile, 52.), egui::Sense::click());
                                    let color = p.class(row.h.class);
                                    let selected =
                                        self.draft.as_ref().is_some_and(|h| h.id == row.h.id);
                                    ui.painter().rect(
                                        rect,
                                        10.,
                                        if resp.hovered() || selected {
                                            p.raised
                                        } else {
                                            p.surface
                                        },
                                        Stroke::new(1., if selected { p.accent } else { p.border }),
                                        egui::StrokeKind::Inside,
                                    );
                                    ui.painter().rect_filled(
                                        egui::Rect::from_min_size(
                                            rect.left_top() + vec2(0., 8.),
                                            vec2(3., 36.),
                                        ),
                                        2.,
                                        color,
                                    );
                                    ui.painter().text(
                                        rect.left_top() + vec2(14., 16.),
                                        egui::Align2::LEFT_CENTER,
                                        table_known(&row.fields[1]),
                                        FontId::monospace(13.),
                                        p.text,
                                    );
                                    let name = if row.fields[5].is_empty() {
                                        row.fields[3].clone()
                                    } else {
                                        row.fields[5].clone()
                                    };
                                    ui.painter().with_clip_rect(rect.shrink(4.)).text(
                                        rect.left_top() + vec2(14., 36.),
                                        egui::Align2::LEFT_CENTER,
                                        name,
                                        FontId::proportional(12.5),
                                        p.muted,
                                    );
                                    ui.painter().text(
                                        rect.right_top() + vec2(-12., 16.),
                                        egui::Align2::RIGHT_CENTER,
                                        row.h.class.label_pl(),
                                        bold(11.),
                                        color,
                                    );
                                    let resp = resp
                                        .on_hover_text(&row.tooltip)
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                    if resp.clicked() {
                                        self.draft = Some(row.h.clone());
                                    }
                                }
                            });
                        }
                    });
                    ui.add_space(10.);
                }
            });
            return;
        }
        let probable = p.warn;
        let strong = p.good;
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
                    ui.painter().rect(
                        node,
                        10.,
                        if response.hovered() { p.raised } else { p.card },
                        Stroke::new(1.5, p.class(row.h.class)),
                        egui::StrokeKind::Inside,
                    );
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
                        p.text,
                    );
                    ui.painter().text(
                        mid + vec2(0., 10.),
                        egui::Align2::CENTER_CENTER,
                        table_known(&row.fields[1]),
                        FontId::monospace(12.),
                        p.muted,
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

fn table_known(v: &str) -> &str {
    if v.is_empty() { "—" } else { v }
}
