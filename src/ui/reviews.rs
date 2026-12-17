use super::*;
use crate::reports::offline::{change_section, identities};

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
        let prefix = if doc.demo { "DEMO-" } else { "" };
        self.message = state::save_file(
            &format!(
                "{prefix}{}.{kind}",
                if changes { "Zmiany" } else { "Przeglad" }
            ),
            &data,
        )?;
        Ok(())
    }

    pub(super) fn reviews(&mut self, ui: &mut Ui) {
        ui.heading("Przeglądy");
        ui.horizontal(|ui| {
            ui.label("Wykonawca");
            ui.text_edit_singleline(&mut self.operator);
            ui.label("Czas UTC");
        });
        let mut selected = None;
        ui.separator();
        ScrollArea::vertical()
            .id_salt("dates")
            .max_height(122.)
            .show_rows(ui, 30., self.project.reviews.len(), |ui, range| {
                for n in range {
                    let i = self.project.reviews.len() - n - 1;
                    let r = &self.project.reviews[i];
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(
                                i == self.current,
                                Text::new(iso(r.scan.started)).monospace(),
                            )
                            .clicked()
                        {
                            selected = Some((i, i.checked_sub(1)));
                        }
                        ui.label(format!("{} hostów   ·   {}", r.hosts.len(), r.scan.profile));
                        if i < self.current
                            && ui
                                .selectable_label(Some(i) == self.previous, "Porównaj z tym")
                                .clicked()
                        {
                            selected = Some((self.current, Some(i)));
                        }
                        if let Some(file) = r.scan.imports.first() {
                            ui.label(&file.name).on_hover_text(&file.sha256);
                        }
                    });
                }
            });
        if let Some((curr, prev)) = selected {
            self.current = curr;
            self.previous = prev;
            self.draft = None;
            self.exclude.clear();
            self.editing_template = false;
            self.refresh();
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            for changes in [false, true] {
                ui.add_enabled_ui(!changes || self.previous.is_some(), |ui| {
                    ui.push_id(changes, |ui| {
                        if ui
                            .add(primary(if changes {
                                "Raport zmian PDF"
                            } else {
                                "Raport PDF"
                            }))
                            .clicked()
                        {
                            self.action(|s| s.make_report(changes, "pdf"));
                        }
                        for format in ["csv", "json"] {
                            if ui.button(format.to_ascii_uppercase()).clicked() {
                                self.action(|s| s.make_report(changes, format));
                            }
                        }
                    });
                });
            }
        });
        if self.previous.is_none() {
            ui.label("Raport zmian wymaga dwóch przeglądów.");
        }
        let mut accept = None;
        let mut new = false;
        let mut again = false;
        let mut pick = None;
        ScrollArea::vertical().id_salt("comparison").show(ui,|ui|{
            let r=&self.project.reviews[self.current];
            let mut ids=identities(r);
            if let Some(prev)=self.previous{
                for (id,name) in identities(&self.project.reviews[prev]){ids.entry(id).or_insert(name);}
                let d=&self.delta;
                let text=format!("Nowe   {}       Zniknęły   {}       Zmienione   {}       Nie sprawdzono   {}",d.added.len(),d.missing.len(),d.changed.len(),d.unchecked.len());
                egui::CollapsingHeader::new(Text::new(text).strong()).default_open(true).show(ui,|ui|{
                    for row in change_section("",d,&ids).rows{ui.label(row.into_iter().filter(|v|!v.is_empty()).collect::<Vec<_>>().join("   ·   "));}
                });
            }
            ui.separator();ui.heading("Wzorzec obiektu");
            ui.add_enabled_ui(!self.project.locked(),|ui|{
                if ui.button("Zapisz jako wzorzec").clicked(){self.editing_template = !self.editing_template;self.exclude.clear();}
                if self.editing_template{
                    ui.label("Zostaw zaznaczone tylko oczekiwane urządzenia.");
                    for h in &r.hosts{
                        let mut include=!self.exclude.contains(&h.id);
                        if ui.checkbox(&mut include,&ids[&h.id]).changed(){if include{self.exclude.remove(&h.id);}else{self.exclude.insert(h.id);}}
                    }
                    new=ui.add(primary("Zapisz wybór")).clicked();
                }
                ui.horizontal(|ui|{
                    ui.label("Notatka do zmiany");
                    ui.add(egui::TextEdit::singleline(&mut self.note).desired_width(370.));
                });
            });
            if let Some(base)=self.project.versions.last(){
                ui.label(format!("{}   ·   {} hostów   ·   {}   ·   {}",iso(base.created),base.hosts.len(),base.plan.profile,base.plan.ranges.join(", ")));
                ui.label(&base.note);
                again=ui.add_enabled(self.job.is_none()&&!self.project.locked()&&self.pending.is_none(),primary("Przegląd według wzorca")).on_hover_text("Wybierz zapisane dane z kolejnego przeglądu. W DEMO zostanie porównany drugi zestaw.").clicked();
                ui.label("Odchylenia od wzorca");
                for (&id,h) in &base.hosts{ids.entry(id).or_insert_with(||format!("{} {}",h.name,h.ips.join(", ")));}
                let d=&self.deviations;
                if d.is_empty(){ui.strong("Zgodne z wzorcem");}
                for id in &d.unchecked{ui.label(format!("Nie sprawdzono   ·   {}",ids[id]));}
                let mut deviation=|id:Uuid,field:&str,label:&str|{
                    ui.horizontal_wrapped(|ui|{
                        if ui.link(&ids[&id]).clicked(){pick=Some(id);}
                        ui.label(label);
                        if ui.add_enabled(!self.note.trim().is_empty()&&!self.project.locked(),Button::new("Akceptuj odchylenie")).on_disabled_hover_text("Wpisz notatkę. Wymagany zapis w projekcie.").clicked(){accept=Some((id,field.to_owned()));}
                    });
                };
                for id in &d.added{deviation(*id,"","Nieznany host");}
                for id in &d.missing{deviation(*id,"","Brakujący host");}
                for (id,fields) in &d.changed{for v in fields{deviation(*id,&v.field,&format!("{}   {} → {}",v.field,v.before,v.after));}}
                ui.collapsing("Poprzednie wersje · tylko odczyt",|ui|{
                    for b in self.project.versions.iter().rev().skip(1){
                        ui.collapsing(format!("{}   ·   {} hostów   ·   {}",iso(b.created),b.hosts.len(),b.note),|ui|{
                            for h in b.hosts.values(){ui.label(format!("{} · {} · {} · {}",h.name,h.ips.join(", "),h.mac,h.firmware));}
                        });
                    }
                });
            }
        });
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
        if again {
            if self.project.simulated() {
                self.current = self.project.reviews.len() - 1;
                self.previous = self.current.checked_sub(1);
                self.refresh();
            } else {
                self.action(|s| {
                    s.import()?;
                    s.template = s.job.is_some();
                    Ok(())
                });
            }
        }
    }
}
