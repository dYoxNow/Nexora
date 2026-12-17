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
        if changes && let Some(base) = self.project.versions.last() {
            base.append_report(&mut doc, r)?;
        }
        let data = match kind {
            "csv" => doc.csv()?,
            "json" => doc.json()?,
            _ => doc.pdf()?,
        };
        let name = self.export_name(if changes { "zmiany" } else { "przegląd sieci" });
        self.export(&name, kind, &data)
    }

    fn apply_plan(&mut self, plan: &crate::baseline::Plan) {
        self.range = plan.ranges.join(", ");
        self.profile = match plan.profile.as_str() {
            "IT standard" | "ItStandard" => Profile::ItStandard,
            "Tylko pasywnie" | "PassiveOnly" => Profile::PassiveOnly,
            _ => Profile::OtSafe,
        };
        self.preset = match self.profile {
            _ if !plan.extra_ports.is_empty() => scan::Preset::Custom,
            Profile::OtSafe => scan::Preset::Ot,
            Profile::ItStandard => scan::Preset::It,
            Profile::PassiveOnly => scan::Preset::Custom,
        };
        let f = |k: &str| plan.flags.get(k).copied().unwrap_or(false);
        self.assume_up = f("assume_up");
        self.ot = OtOptions {
            modbus: f("modbus"),
            sunspec: f("sunspec"),
            s7: f("s7"),
            mms: f("mms"),
            opc_ua: f("opc_ua"),
            iec104: f("iec104"),
            dnp3: f("dnp3"),
            enip: f("enip"),
            bacnet: f("bacnet"),
            fins: f("fins"),
            fox: f("fox"),
            knx: f("knx"),
            coap: f("coap"),
        };
        if !plan.extra_ports.is_empty() {
            self.ports = plan
                .extra_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
        }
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
            ui.label(Text::new("Raporty").font(bold(16.)));
            ui.add_space(8.);
            for changes in [false, true] {
                ui.add_enabled_ui(!changes || self.previous.is_some(), |ui| {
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
            if self.previous.is_none() {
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
                        .desired_width(240.)
                        .margin(Margin::symmetric(10, 8))
                        .hint_text("Wykonawca raportu"),
                );
            });
        });
        ui.add_space(14.);
        let mut accept = None;
        let mut new = false;
        let mut again = false;
        let mut pick = None;
        let mut selected = None;
        let can_run = !self.busy() && !self.project.locked() && self.pending.is_none();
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
                            theme::stat(&p, ui, &d.changed.len().to_string(), "zmienione", p.warn, w);
                            theme::stat(&p, ui, &d.unchecked.len().to_string(), "nie sprawdzono", p.muted, w);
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
                                detail = format!("{detail}:  {}  →  {}", known(&row[3]), known(&row[4]));
                            }
                            ui.horizontal(|ui| {
                                let pill = theme::pill(ui, &row[1], color, color.gamma_multiply(0.15));
                                ui.add_space((96. - pill.rect.width()).max(0.));
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.;
                                    ui.add(egui::Label::new(Text::new(&row[0]).color(p.text)).truncate());
                                    if !detail.is_empty() {
                                        ui.add(
                                            egui::Label::new(Text::new(detail).size(12.5).color(p.muted))
                                                .wrap(),
                                        );
                                    }
                                });
                            });
                            ui.add_space(4.);
                        }
                    });
                    ui.add_space(14.);
                    theme::card(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(Text::new("Wzorzec obiektu").font(bold(16.)));
                            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                                ui.add_enabled_ui(!self.project.locked(), |ui| {
                                    let label = if self.editing_template { "Anuluj" } else { "Zapisz jako wzorzec" };
                                    if ui.add(theme::ghost(&p, label)).clicked() {
                                        self.editing_template = !self.editing_template;
                                        self.exclude.clear();
                                    }
                                });
                            });
                        });
                        theme::caption(
                            &p,
                            ui,
                            "Wzorzec to lista oczekiwanych urządzeń. Kolejne przeglądy są z nim porównywane.",
                        );
                        ui.add_space(8.);
                        ui.add_enabled_ui(!self.project.locked(), |ui| {
                            if self.editing_template {
                                ui.label("Zostaw zaznaczone tylko oczekiwane urządzenia.");
                                for h in &r.hosts {
                                    let mut include = !self.exclude.contains(&h.id);
                                    if ui.checkbox(&mut include, &ids[&h.id]).changed() {
                                        if include {
                                            self.exclude.remove(&h.id);
                                        } else {
                                            self.exclude.insert(h.id);
                                        }
                                    }
                                }
                                new = ui.add(primary(&p, "Zapisz wybór")).clicked();
                                ui.add_space(6.);
                            }
                            ui.add(
                                egui::TextEdit::singleline(&mut self.note)
                                    .desired_width(f32::INFINITY)
                                    .margin(Margin::symmetric(10, 8))
                                    .hint_text("Notatka do zmiany wzorca (wymagana przy akceptacji odchylenia)"),
                            );
                        });
                        let Some(base) = self.project.versions.last() else {
                            return;
                        };
                        ui.add_space(10.);
                        Frame::new()
                            .fill(p.raised)
                            .corner_radius(10)
                            .inner_margin(Margin::symmetric(14, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            Text::new(format!("Wzorzec z {}", local(base.created))).font(bold(14.)),
                                        );
                                        ui.label(
                                            Text::new(format!(
                                                "{} hostów  ·  {}  ·  {}",
                                                base.hosts.len(),
                                                base.plan.profile,
                                                base.plan.ranges.join(", ")
                                            ))
                                            .size(12.)
                                            .color(p.muted),
                                        );
                                        if !base.note.is_empty() {
                                            ui.label(Text::new(&base.note).size(12.).color(p.muted));
                                        }
                                    });
                                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                                        again = ui
                                            .add_enabled(
                                                can_run,
                                                primary(&p, "Przegląd według wzorca"),
                                            )
                                            .on_hover_text(
                                                "Uruchamia skan z zakresem, profilem i sondami zapisanymi we wzorcu.",
                                            )
                                            .clicked();
                                    });
                                });
                            });
                        ui.add_space(10.);
                        for (&id, h) in &base.hosts {
                            ids.entry(id)
                                .or_insert_with(|| format!("{} {}", h.name, h.ips.join(", ")));
                        }
                        let d = &self.deviations;
                        if d.is_empty() {
                            ui.horizontal(|ui| {
                                theme::pill(ui, "Zgodne z wzorcem", p.good, p.good.gamma_multiply(0.15));
                            });
                        }
                        for id in &d.unchecked {
                            ui.horizontal(|ui| {
                                theme::pill(ui, "Nie sprawdzono", p.muted, p.muted.gamma_multiply(0.15));
                                ui.label(&ids[id]);
                            });
                        }
                        let note = !self.note.trim().is_empty() && !self.project.locked();
                        let mut deviation = |id: Uuid, field: &str, kind: &str, color: C, label: &str| {
                            ui.horizontal_wrapped(|ui| {
                                theme::pill(ui, kind, color, color.gamma_multiply(0.15));
                                if ui.link(&ids[&id]).clicked() {
                                    pick = Some(id);
                                }
                                ui.label(Text::new(label).color(p.muted));
                                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                                    if ui
                                        .add_enabled(note, theme::ghost(&p, "Akceptuj"))
                                        .on_disabled_hover_text("Wpisz notatkę. Wymagany zapis w projekcie.")
                                        .clicked()
                                    {
                                        accept = Some((id, field.to_owned()));
                                    }
                                });
                            });
                        };
                        for id in &d.added {
                            deviation(*id, "", "Nieznany", p.bad, "host spoza wzorca");
                        }
                        for id in &d.missing {
                            deviation(*id, "", "Brakuje", p.warn, "host z wzorca nie odpowiada");
                        }
                        for (id, fields) in &d.changed {
                            for v in fields {
                                deviation(
                                    *id,
                                    &v.field,
                                    "Odchylenie",
                                    p.warn,
                                    &format!("{}  {} → {}", v.field, known(&v.before), known(&v.after)),
                                );
                            }
                        }
                        if self.project.versions.len() > 1 {
                            ui.add_space(8.);
                            ui.collapsing("Poprzednie wersje wzorca", |ui| {
                                for b in self.project.versions.iter().rev().skip(1) {
                                    ui.collapsing(
                                        format!("{}  ·  {} hostów  ·  {}", local(b.created), b.hosts.len(), b.note),
                                        |ui| {
                                            for h in b.hosts.values() {
                                                ui.label(format!(
                                                    "{} · {} · {} · {}",
                                                    h.name,
                                                    h.ips.join(", "),
                                                    h.mac,
                                                    h.firmware
                                                ));
                                            }
                                        },
                                    );
                                }
                            });
                        }
                    });
                });
            });
        });
        if let Some((curr, prev)) = selected {
            self.current = curr;
            self.previous = prev;
            self.draft = None;
            self.exclude.clear();
            self.editing_template = false;
            self.refresh();
        }
        if let Some(id) = pick {
            self.draft = self.rows.iter().find(|r| r.h.id == id).map(|r| r.h.clone());
        }
        if new {
            self.action(|s| {
                let b = Baseline::from_review(
                    &s.project.reviews[s.current],
                    &s.exclude,
                    s.note.clone(),
                )?;
                s.save_version(b)?;
                s.editing_template = false;
                Ok(())
            });
        }
        if let Some((id, field)) = accept {
            self.action(|s| {
                let b = s.project.versions.last().unwrap().accept(
                    &s.project.reviews[s.current],
                    id,
                    &field,
                    s.note.clone(),
                )?;
                s.save_version(b)
            });
        }
        if again && let Some(base) = self.project.versions.last() {
            let plan = base.plan.clone();
            self.apply_plan(&plan);
            self.action(|s| {
                s.start_scan()?;
                s.template = true;
                s.page = 0;
                Ok(())
            });
        }
    }
}

fn known(v: &str) -> &str {
    if v.is_empty() { "—" } else { v }
}
