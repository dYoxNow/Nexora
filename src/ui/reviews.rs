use super::*;
use crate::{
    domain::local,
    reports::offline::{change_section, identities},
};

impl App {
    fn make_report(&mut self, changes: bool, kind: &str) -> Result<()> {
        let r = &self.project.reviews[self.current];
        let mut doc = if changes {
            let prev = self.previous.and_then(|i| self.project.reviews.get(i));
            Report::changes(&self.project.site, &self.operator, prev, r)?
        } else {
            Report::network(&self.project.site, &self.operator, r)
        };
        doc.logo = state::load_logo();
        let data = match kind {
            "csv" => doc.csv()?,
            "json" => doc.json()?,
            _ => doc.pdf()?,
        };
        let name = self.export_name(if changes { "Changes" } else { "Review" });
        self.export(&name, kind, &data)
    }

    fn history(&mut self, ui: &mut Ui) -> Option<(usize, Option<usize>)> {
        let p = self.p;
        let mut selected = None;
        theme::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(Text::new("Historia przeglądów").font(bold(16.)));
            ui.add_space(10.);
            ScrollArea::vertical()
                .id_salt("dates")
                .max_height(ui.available_height().max(200.))
                .show_rows(ui, 62., self.project.reviews.len(), |ui, range| {
                    for n in range {
                        let i = self.project.reviews.len() - n - 1;
                        let r = &self.project.reviews[i];
                        let on = i == self.current;
                        let compared = Some(i) == self.previous;
                        let fill = if on {
                            p.accent.gamma_multiply(0.18)
                        } else {
                            p.raised
                        };
                        let stroke = if on {
                            p.accent
                        } else if compared {
                            p.warn
                        } else {
                            p.border
                        };
                        let inner = Frame::new()
                            .fill(fill)
                            .stroke(Stroke::new(1., stroke))
                            .corner_radius(10)
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.;
                                        ui.label(Text::new(local(r.scan.started)).font(bold(14.)));
                                        let source = r
                                            .scan
                                            .imports
                                            .first()
                                            .map(|f| f.name.clone())
                                            .unwrap_or_else(|| r.scan.profile.clone());
                                        ui.label(
                                            Text::new(format!(
                                                "{} hostów  ·  {source}",
                                                r.hosts.len()
                                            ))
                                            .size(12.)
                                            .color(p.muted),
                                        );
                                    });
                                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                                        if on {
                                            theme::pill(ui, "bieżący", p.accent_text, p.accent);
                                        } else if i < self.current {
                                            let label = if compared {
                                                "porównywany"
                                            } else {
                                                "Porównaj"
                                            };
                                            if ui
                                                .add(
                                                    Button::new(Text::new(label).size(12.).color(
                                                        if compared { p.warn } else { p.text },
                                                    ))
                                                    .fill(p.card)
                                                    .stroke(Stroke::new(
                                                        1.,
                                                        if compared { p.warn } else { p.border },
                                                    ))
                                                    .corner_radius(8),
                                                )
                                                .clicked()
                                            {
                                                selected = Some((self.current, Some(i)));
                                            }
                                        }
                                    });
                                });
                            });
                        if inner
                            .response
                            .interact(egui::Sense::click())
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                            && selected.is_none()
                        {
                            selected = Some((i, i.checked_sub(1)));
                        }
                        ui.add_space(6.);
                    }
                });
        });
        selected
    }

    fn exports(&mut self, ui: &mut Ui) {
        let p = self.p;
        theme::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if let Some(result) = self.project.reviews.get(self.current).and_then(|r| {
                r.scan
                    .observations
                    .iter()
                    .find(|o| o.key == crate::model::ObservationKey::Egress)
            }) {
                let mut lines = result.value.split(" · ");
                ui.collapsing(
                    format!(
                        "Test wyjścia do Internetu · {}",
                        lines.next().unwrap_or_default()
                    ),
                    |ui| {
                        for line in lines {
                            ui.label(line);
                        }
                    },
                );
            }
            ui.label(Text::new("Raporty").font(bold(16.)));
            ui.add_space(8.);
            let saved = self.can_export();
            for changes in [false, true] {
                ui.add_enabled_ui(saved && (!changes || self.previous.is_some()), |ui| {
                    ui.push_id(changes, |ui| {
                        ui.horizontal(|ui| {
                            let label = if changes {
                                "Raport zmian"
                            } else {
                                "Raport sieci"
                            };
                            ui.add_sized(
                                [150., 36.],
                                egui::Label::new(Text::new(label).color(p.text)),
                            );
                            if ui.add(primary(&p, "PDF")).clicked() {
                                self.action(|s| s.make_report(changes, "pdf"));
                            }
                            for format in ["csv", "json"] {
                                if ui
                                    .add(theme::ghost(&p, &format.to_ascii_uppercase()))
                                    .clicked()
                                {
                                    self.action(|s| s.make_report(changes, format));
                                }
                            }
                        });
                    });
                });
                ui.add_space(4.);
            }
            if !saved {
                theme::caption(
                    &p,
                    ui,
                    "Eksport wymaga zapisania projektu na dysku (Ctrl+S).",
                );
            } else if self.previous.is_none() {
                theme::caption(&p, ui, "Raport zmian wymaga dwóch przeglądów.");
            }
        });
    }

    pub(super) fn reviews(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label(Text::new("Przeglądy").font(bold(26.)));
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.operator)
                        .min_size(egui::vec2(0., theme::FIELD_H))
                        .desired_width(240.)
                        .margin(Margin::symmetric(10, 8))
                        .hint_text("Wykonawca raportu"),
                );
            });
        });
        ui.add_space(14.);
        let mut selected = None;
        let side = (ui.available_width() * 0.34).clamp(260., 360.);
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(side);
                selected = self.history(ui);
            });
            ui.add_space(16.);
            let rest = ui.available_width();
            ui.vertical(|ui| {
                ui.set_width(rest);
                ScrollArea::vertical().id_salt("comparison").show(ui, |ui| {
                    ui.set_width(rest - 12.);
                    self.exports(ui);
                    ui.add_space(14.);
                    let r = &self.project.reviews[self.current];
                    let mut ids = identities(r);
                    theme::card(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(Text::new("Zmiany od poprzedniego przeglądu").font(bold(16.)));
                        ui.add_space(10.);
                        let Some(prev) = self.previous else {
                            theme::caption(&p, ui, "Brak wcześniejszego przeglądu do porównania.");
                            return;
                        };
                        for (id, name) in identities(&self.project.reviews[prev]) {
                            ids.entry(id).or_insert(name);
                        }
                        let d = &self.delta;
                        let w = (ui.available_width() - 30.) / 4.;
                        ui.horizontal(|ui| {
                            theme::stat(&p, ui, &d.added.len().to_string(), "nowe", p.good, w);
                            theme::stat(&p, ui, &d.missing.len().to_string(), "zniknęły", p.bad, w);
                            theme::stat(
                                &p,
                                ui,
                                &d.changed.len().to_string(),
                                "zmienione",
                                p.warn,
                                w,
                            );
                            theme::stat(
                                &p,
                                ui,
                                &d.unchecked.len().to_string(),
                                "nie sprawdzono",
                                p.muted,
                                w,
                            );
                        });
                        ui.add_space(10.);
                        let rows = change_section("", d, &ids).rows;
                        if rows.is_empty() {
                            ui.label(Text::new("Bez zmian").color(p.good).font(bold(14.)));
                        }
                        for row in rows {
                            let color = match row[1].as_str() {
                                "Nowy" => p.good,
                                "Zniknął" => p.bad,
                                "Zmieniony" => p.warn,
                                _ => p.muted,
                            };
                            let mut detail = row[2].clone();
                            if !row[3].is_empty() || !row[4].is_empty() {
                                detail =
                                    format!("{detail}:  {}  →  {}", known(&row[3]), known(&row[4]));
                            }
                            ui.horizontal(|ui| {
                                let pill =
                                    theme::pill(ui, &row[1], color, color.gamma_multiply(0.15));
                                ui.add_space((96. - pill.rect.width()).max(0.));
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.;
                                    ui.add(
                                        egui::Label::new(Text::new(&row[0]).color(p.text))
                                            .truncate(),
                                    );
                                    if !detail.is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                Text::new(detail).size(12.5).color(p.muted),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });
                            });
                            ui.add_space(4.);
                        }
                    });
                });
            });
        });
        if let Some((curr, prev)) = selected {
            self.current = curr;
            self.previous = prev;
            self.table_state.collapse();
            self.refresh();
        }
    }
}

fn known(v: &str) -> &str {
    if v.is_empty() { "—" } else { v }
}
