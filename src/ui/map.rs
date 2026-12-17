use super::*;
use crate::{
    model::Confidence,
    topology::offline::{NO_L2, NO_SNMP_L2, confidence, relation},
};

impl App {
    /// Panel boczny widoku Sieć: podsieci (L3) z bramą, liczbą hostów i rozkładem klas.
    /// Kliknięcie podsieci filtruje listę hostów.
    pub(super) fn subnets(&mut self, ui: &mut Ui, width: f32, height: f32) {
        let p = self.p;
        let classes: BTreeMap<Uuid, HostClass> =
            self.rows.iter().map(|r| (r.h.id, r.h.class)).collect();
        card(&p).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_width(width - 26.);
            ui.set_min_height(height - 26.);
            ui.horizontal(|ui| {
                theme::heading(&p, ui, "Podsieci");
                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                    ui.label(
                        Text::new(format!("{}", self.map.groups.len()))
                            .font(bold(13.))
                            .color(p.muted),
                    );
                });
            });
            ui.add_space(6.);
            let mut pick = None;
            ScrollArea::vertical()
                .id_salt("subnets")
                .auto_shrink([false, false])
                .max_height(height - 110.)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 6.;
                    let all = classes.values().copied().collect::<Vec<_>>();
                    if subnet_item(
                        &p,
                        ui,
                        "Wszystkie podsieci",
                        "",
                        &all,
                        self.subnet.is_none(),
                    )
                    .clicked()
                    {
                        pick = Some(None);
                    }
                    for g in &self.map.groups {
                        let list = g
                            .hosts
                            .iter()
                            .filter_map(|id| classes.get(id).copied())
                            .collect::<Vec<_>>();
                        let gateway = g
                            .gateways
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ");
                        let detail = if gateway.is_empty() {
                            String::new()
                        } else {
                            format!("brama {gateway}")
                        };
                        let on = self.subnet.as_ref() == Some(&g.subnet);
                        if subnet_item(&p, ui, &g.subnet, &detail, &list, on).clicked() {
                            pick = Some(if on { None } else { Some(g.subnet.clone()) });
                        }
                    }
                });
            if let Some(s) = pick {
                self.subnet = s;
            }
            ui.add_space(8.);
            let scanned = self
                .project
                .reviews
                .get(self.current)
                .is_some_and(|r| r.scan.status != crate::model::ScanStatus::Import);
            if self.map.links.is_empty() {
                ui.label(
                    Text::new(if scanned { NO_SNMP_L2 } else { NO_L2 })
                        .size(12.)
                        .color(p.muted),
                );
            } else if ui
                .add(ghost(
                    &p,
                    &format!("Połączenia L2  ·  {}", self.map.links.len()),
                ))
                .clicked()
            {
                self.view = View::L2;
            }
        });
    }

    /// Panel boczny w trybie L2: lista relacji między urządzeniami z pewnością.
    pub(super) fn relations(&mut self, ui: &mut Ui, width: f32, height: f32) {
        let p = self.p;
        let by_id = self
            .rows
            .iter()
            .map(|r| (r.h.id, r))
            .collect::<BTreeMap<_, _>>();
        let mut pick = None;
        card(&p).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_width(width - 26.);
            ui.set_min_height(height - 26.);
            theme::heading(&p, ui, "Połączenia");
            ui.label(
                Text::new("FDB pokazuje widoczność przez port, nie kabel.")
                    .size(12.)
                    .color(p.muted),
            );
            ui.add_space(6.);
            ScrollArea::vertical()
                .id_salt("relations")
                .auto_shrink([false, false])
                .show_rows(ui, 46., self.map.links.len(), |ui, range| {
                    for n in range {
                        let link = &self.map.links[n];
                        let color = match link.confidence {
                            Confidence::Confirmed => p.good,
                            Confidence::Probable => p.warn,
                            Confidence::Undetermined => p.muted,
                        };
                        ui.horizontal(|ui| {
                            let (r, _) =
                                ui.allocate_exact_size(vec2(4., 38.), egui::Sense::hover());
                            ui.painter().rect_filled(r, 2., color);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.;
                                    for (k, id) in
                                        [link.a_host, link.b_host].into_iter().enumerate()
                                    {
                                        if k == 1 {
                                            ui.label(Text::new("↔").color(p.muted));
                                        }
                                        if let Some(row) = by_id.get(&id) {
                                            let name = if row.fields[5].is_empty() {
                                                table_known(&row.fields[1])
                                            } else {
                                                &row.fields[5]
                                            };
                                            if ui.link(Text::new(name).size(13.)).clicked() {
                                                pick = Some(row.h.clone());
                                            }
                                        }
                                    }
                                });
                                ui.add(
                                    egui::Label::new(
                                        Text::new(format!(
                                            "{}  ·  {}",
                                            relation(link),
                                            confidence(link.confidence)
                                        ))
                                        .size(12.)
                                        .color(p.muted),
                                    )
                                    .truncate(),
                                );
                            });
                        });
                    }
                });
        });
        if let Some(h) = pick {
            self.draft = Some(h);
        }
    }

    /// Rysunek połączeń L2 między przełącznikami i hostami.
    pub(super) fn l2(&mut self, ui: &mut Ui) {
        let p = self.p;
        let by_id = self
            .rows
            .iter()
            .map(|r| (r.h.id, r))
            .collect::<BTreeMap<_, _>>();
        ui.horizontal_wrapped(|ui| {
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
            ui.add_space(8.);
            ui.colored_label(p.good, "━ potwierdzone");
            ui.colored_label(p.warn, "┄ prawdopodobne");
            ui.colored_label(p.muted, "··· nieustalone");
        });
        ui.add_space(8.);
        let probable = p.warn;
        let strong = p.good;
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
        let height = ui.available_height().max(200.);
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
    }
}

fn subnet_item(
    p: &Palette,
    ui: &mut Ui,
    title: &str,
    detail: &str,
    classes: &[HostClass],
    on: bool,
) -> egui::Response {
    let w = ui.available_width();
    let h = if detail.is_empty() { 46. } else { 60. };
    let (rect, response) = ui.allocate_exact_size(vec2(w, h), egui::Sense::click());
    let fill = if on {
        p.accent.gamma_multiply(0.16)
    } else if response.hovered() {
        p.raised
    } else {
        C::TRANSPARENT
    };
    ui.painter().rect(
        rect,
        10.,
        fill,
        Stroke::new(
            1.,
            if on {
                p.accent
            } else {
                p.border.gamma_multiply(0.7)
            },
        ),
        egui::StrokeKind::Inside,
    );
    let painter = ui.painter().with_clip_rect(rect.shrink(4.));
    painter.text(
        rect.left_top() + vec2(12., 15.),
        egui::Align2::LEFT_CENTER,
        title,
        if on {
            bold(13.5)
        } else {
            FontId::monospace(13.)
        },
        p.text,
    );
    painter.text(
        rect.right_top() + vec2(-12., 15.),
        egui::Align2::RIGHT_CENTER,
        classes.len().to_string(),
        bold(13.),
        if on { p.accent } else { p.muted },
    );
    if !detail.is_empty() {
        painter.text(
            rect.left_top() + vec2(12., 33.),
            egui::Align2::LEFT_CENTER,
            detail,
            FontId::monospace(11.5),
            p.muted,
        );
    }
    let bar = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 12., rect.bottom() - 12.),
        vec2(w - 24., 5.),
    );
    painter.rect_filled(bar, 2.5, p.raised);
    if !classes.is_empty() {
        let mut x = bar.left();
        for c in HostClass::ALL {
            let n = classes.iter().filter(|k| **k == c).count();
            if n == 0 {
                continue;
            }
            let seg = bar.width() * n as f32 / classes.len() as f32;
            painter.rect_filled(
                egui::Rect::from_min_size(egui::pos2(x, bar.top()), vec2(seg, bar.height())),
                2.5,
                p.class(c),
            );
            x += seg;
        }
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn table_known(v: &str) -> &str {
    if v.is_empty() { "—" } else { v }
}
