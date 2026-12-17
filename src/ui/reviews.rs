use super::*;
use crate::{
    domain::local,
    reports::offline::{change_section, identities},
};

impl App {
    fn pair(&self) -> (usize, usize) {
        let old = self.previous.unwrap_or(self.current);
        if self.reversed {
            (self.current, old)
        } else {
            (old, self.current)
        }
    }

    pub(super) fn pair_json(&self) -> Option<String> {
        let (a, b) = self.pair();
        let r = &self.project.reviews;
        self.previous?;
        Some(serde_json::json!({"a":r.get(a)?.scan.id,"b":r.get(b)?.scan.id}).to_string())
    }

    pub(super) fn store_pair(&mut self) -> Result<()> {
        if !self.project.locked()
            && let Some(data) = self.pair_json()
            && let Some(db) = self.project.db.as_mut()
        {
            db.set_meta("ui.compare", &data)?;
        }
        Ok(())
    }

    pub(super) fn restore_pair(&mut self, json: &str) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(json) else {
            return;
        };
        let find = |key: &str| {
            let id = Uuid::parse_str(value[key].as_str()?).ok()?;
            self.project.reviews.iter().position(|r| r.scan.id == id)
        };
        if let (Some(a), Some(b)) = (find("a"), find("b"))
            && a != b
        {
            self.order_pair(a, b);
        }
    }

    fn order_pair(&mut self, a: usize, b: usize) {
        let r = &self.project.reviews;
        self.reversed = (r[a].scan.started, a) > (r[b].scan.started, b);
        let (old, new) = if self.reversed { (b, a) } else { (a, b) };
        self.previous = Some(old);
        self.current = new;
    }

    pub(super) fn select_pair(&mut self, a: usize, b: usize) {
        if a == b || (a, b) == self.pair() {
            return;
        }
        self.order_pair(a, b);
        self.table_state.collapse();
        self.refresh();
        self.action(Self::store_pair);
    }

    fn comparison_fields(&mut self, ui: &mut Ui) {
        let reviews = &self.project.reviews;
        if reviews.len() < 2 {
            return;
        }
        let (mut a, mut b) = self.pair();
        let (old_a, old_b) = (a, b);
        let width = (ui.available_width() - 76.) / 2.;
        let label = |i: usize| {
            let r = &reviews[i];
            format!(
                "{} · {} · {} hostów",
                local(r.scan.started),
                r.scan.profile,
                r.hosts.len()
            )
        };
        let mut swap = false;
        ui.horizontal(|ui| {
            let combo = |ui: &mut Ui, title: &str, index: &mut usize| {
                ui.vertical(|ui| {
                    ui.set_width(width);
                    theme::caption(&self.p, ui, title);
                    egui::ComboBox::from_id_salt(title)
                        .width(width)
                        .selected_text(label(*index))
                        .show_ui(ui, |ui| {
                            for i in (0..reviews.len()).rev() {
                                ui.selectable_value(index, i, label(i));
                            }
                        });
                });
            };
            combo(ui, "Przegląd A (wcześniejszy)", &mut a);
            swap = ui
                .add(ghost(&self.p, "⇄").min_size(vec2(48., theme::BUTTON_H)))
                .on_hover_text("Zamień przeglądy")
                .clicked();
            combo(ui, "Przegląd B (późniejszy)", &mut b);
        });
        if self.reversed {
            ui.horizontal(|ui| {
                ui.colored_label(self.p.warn, "A jest późniejszy niż B");
                swap |= ui.add(ghost(&self.p, "Zamień")).clicked();
            });
        }
        if swap || a == b {
            (a, b) = (old_b, old_a);
        }
        self.select_pair(a, b);
        ui.add_space(10.);
    }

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
        self.export(&name, if kind == "csv" { "zip" } else { kind }, &data)
    }

    fn history(&mut self, ui: &mut Ui) -> Option<(usize, usize)> {
        let p = self.p;
        let mut selected = None;
        let (a, b) = self.pair();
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
                        let on = i == b;
                        let compared = i == a && !on;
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
                                            theme::pill(ui, "B", p.accent_text, p.accent);
                                        } else {
                                            let label = if compared { "A" } else { "Porównaj" };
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
                                                selected = Some((i, b));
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
                            selected = Some((if i == a { b } else { a }, i));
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
                                    .add(theme::ghost(
                                        &p,
                                        if format == "csv" { "CSV (ZIP)" } else { "JSON" },
                                    ))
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
        self.comparison_fields(ui);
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
                        ui.label(Text::new("Zmiany między przeglądami").font(bold(16.)));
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
        if let Some((a, b)) = selected {
            self.select_pair(a, b);
        }
    }
}

fn known(v: &str) -> &str {
    if v.is_empty() { "—" } else { v }
}
