//! Karty przeglądu związane z audytem: Ustalenia i Plan działań (C1, D2).

use super::*;
use crate::{
    actions::{Actions, Status},
    findings::{self, Context, Decision, DecisionState, Finding, Severity},
    reports::offline::identities,
};

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum ReviewTab {
    #[default]
    Compare,
    Findings,
    Actions,
    Reports,
}

impl ReviewTab {
    pub const ALL: [(Self, &'static str); 4] = [
        (Self::Compare, "Porównanie"),
        (Self::Findings, "Ustalenia"),
        (Self::Actions, "Plan działań"),
        (Self::Reports, "Raporty"),
    ];
}

#[derive(Default)]
pub(super) struct AuditState {
    cache: Option<((Uuid, usize, usize), Vec<Finding>)>,
    pub only: Option<Severity>,
    pub resolved: bool,
    pub open: Option<String>,
    pub deciding: Option<DecisionState>,
    pub note: String,
    pub new_action: String,
}

fn color(p: &Palette, s: Severity) -> egui::Color32 {
    match s {
        Severity::Critical | Severity::High => p.bad,
        Severity::Medium => p.warn,
        Severity::Low => p.accent2,
        Severity::Info => p.muted,
    }
}

impl App {
    /// Ustalenia bieżącego przeglądu; liczone z danych, zapamiętane do zmiany przeglądu.
    pub(super) fn findings_of(&mut self, index: usize) -> Vec<Finding> {
        let Some(r) = self.project.reviews.get(index) else {
            return Vec::new();
        };
        let key = (r.scan.id, r.hosts.len(), self.project.segments.len());
        if let Some((k, list)) = &self.audit.cache
            && *k == key
        {
            return list.clone();
        }
        let ctx = Context {
            segments: &self.project.segments,
            now: crate::domain::now(),
            vulns: crate::vulns::scan(&r.scan, &r.hosts),
            ..Context::default()
        };
        let list = findings::evaluate(&r.scan, &r.hosts, &ctx);
        self.audit.cache = Some((key, list.clone()));
        list
    }

    /// Po nowym przeglądzie: dopasuj plan działań do tego, co skan znalazł teraz.
    pub(super) fn reconcile_actions(&mut self) {
        let Some(last) = self.project.reviews.len().checked_sub(1) else {
            return;
        };
        let keys: std::collections::BTreeSet<String> =
            self.findings_of(last).iter().map(Finding::key).collect();
        if self.project.actions.reconcile(&keys) > 0 {
            self.action(Self::save_actions);
        }
    }

    pub(super) fn save_actions(&mut self) -> Result<()> {
        if let Some(db) = self.project.db.as_mut() {
            db.set_meta(crate::actions::META, &self.project.actions.to_json())?;
        }
        Ok(())
    }

    pub(super) fn decide(&mut self, key: &str, state: DecisionState) -> Result<()> {
        let d = Decision::new(
            state,
            &self.audit.note,
            &self.operator,
            crate::domain::now(),
        );
        if let Some(db) = self.project.db.as_mut() {
            db.set_meta(
                &findings::decision_meta_key(key),
                &serde_json::to_string(&d)?,
            )?;
        }
        self.project.decisions.insert(key.to_owned(), d);
        self.audit.deciding = None;
        self.audit.note.clear();
        Ok(())
    }

    pub(super) fn undo_decision(&mut self, key: &str) -> Result<()> {
        if let Some(db) = self.project.db.as_mut() {
            db.delete_meta(&findings::decision_meta_key(key))?;
        }
        self.project.decisions.remove(key);
        Ok(())
    }

    pub(super) fn findings_tab(&mut self, ui: &mut Ui) {
        let p = self.p;
        let all = self.findings_of(self.current);
        let names = self
            .project
            .reviews
            .get(self.current)
            .map(identities)
            .unwrap_or_default();
        let live: Vec<&Finding> = all
            .iter()
            .filter(|f| !self.project.decisions.contains_key(&f.key()))
            .collect();
        ui.label(Text::new("Ustalenia przeglądu").font(bold(16.)));
        ui.add_space(4.);
        theme::caption(
            &p,
            ui,
            "Program podaje dowody. O zgodności z przepisami decyduje człowiek.",
        );
        ui.add_space(8.);
        let w = (ui.available_width() - 40.) / 5.;
        ui.horizontal(|ui| {
            for s in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ] {
                let n = live.iter().filter(|f| f.severity == s).count();
                theme::stat(&p, ui, &n.to_string(), s.label(), color(&p, s), w);
            }
        });
        ui.add_space(8.);
        ui.horizontal(|ui| {
            let label = self
                .audit
                .only
                .map_or("Wszystkie ważności", Severity::label);
            egui::ComboBox::from_id_salt("finding_sev")
                .selected_text(label)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.audit.only, None, "Wszystkie ważności");
                    for s in [
                        Severity::Critical,
                        Severity::High,
                        Severity::Medium,
                        Severity::Low,
                        Severity::Info,
                    ] {
                        ui.selectable_value(&mut self.audit.only, Some(s), s.label());
                    }
                });
            theme::switch_row(&p, ui, &mut self.audit.resolved, "Pokaż rozstrzygnięte");
        });
        ui.add_space(8.);
        let shown: Vec<&Finding> = all
            .iter()
            .filter(|f| {
                self.audit.only.is_none_or(|s| s == f.severity)
                    && (self.audit.resolved || !self.project.decisions.contains_key(&f.key()))
            })
            .collect();
        if shown.is_empty() {
            theme::caption(&p, ui, "Brak ustaleń do pokazania.");
            return;
        }
        let mut open = self.audit.open.clone();
        let mut decide: Option<(String, Option<DecisionState>)> = None;
        let mut plan: Option<Finding> = None;
        let mut start: Option<DecisionState> = None;
        for f in shown {
            let key = f.key();
            let decision = self.project.decisions.get(&key);
            let host = names
                .get(&f.host)
                .cloned()
                .unwrap_or_else(|| "nieznany host".into());
            let port = f
                .port
                .as_ref()
                .map_or(String::new(), |(proto, n)| format!(" · {n}/{proto}"));
            theme::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let head = ui.horizontal(|ui| {
                    theme::pill(ui, f.severity.label(), p.bg, color(&p, f.severity));
                    ui.label(Text::new(&f.title).font(bold(14.)));
                    if let Some(d) = decision {
                        let t = match d.state {
                            DecisionState::Accepted => "ryzyko zaakceptowane",
                            DecisionState::FalsePositive => "fałszywy alarm",
                        };
                        theme::pill(ui, t, p.text, p.raised);
                    }
                });
                if head.response.interact(egui::Sense::click()).clicked() {
                    open = if open.as_deref() == Some(&key) {
                        None
                    } else {
                        Some(key.clone())
                    };
                }
                theme::caption(&p, ui, &format!("{host}{port}"));
                if open.as_deref() != Some(&key) {
                    return;
                }
                ui.add_space(6.);
                ui.label(format!("Dowód: {}", f.evidence));
                ui.label(format!("Zalecenie: {}", f.recommendation));
                if !f.nis2.is_empty() {
                    let letters: Vec<String> = f
                        .nis2
                        .iter()
                        .map(|n| format!("{}) {}", n.letter(), n.label()))
                        .collect();
                    ui.colored_label(
                        p.muted,
                        format!("NIS2 art. 21 ust. 2: {}", letters.join("; ")),
                    );
                }
                if let Some(d) = decision {
                    ui.colored_label(p.muted, format!("Decyzja: {} · {}", d.by, d.note));
                }
                ui.add_space(6.);
                ui.horizontal(|ui| {
                    if decision.is_some() {
                        if ui.add(ghost(&p, "Cofnij decyzję")).clicked() {
                            decide = Some((key.clone(), None));
                        }
                    } else {
                        if ui.add(ghost(&p, "Zaakceptuj ryzyko…")).clicked() {
                            start = Some(DecisionState::Accepted);
                        }
                        if ui.add(ghost(&p, "Fałszywy alarm…")).clicked() {
                            start = Some(DecisionState::FalsePositive);
                        }
                    }
                    if ui.add(primary(&p, "Dodaj do planu działań")).clicked() {
                        plan = Some(f.clone());
                    }
                });
                if let Some(state) = self.audit.deciding
                    && decision.is_none()
                {
                    ui.add_space(6.);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.audit.note)
                            .min_size(vec2(0., theme::FIELD_H))
                            .margin(Margin::ZERO)
                            .align(egui::Align2::LEFT_CENTER)
                            .desired_width(ui.available_width())
                            .hint_text("Uzasadnienie decyzji"),
                    );
                    if ui.add(primary(&p, "Zapisz decyzję")).clicked() {
                        decide = Some((key.clone(), Some(state)));
                    }
                }
            });
            ui.add_space(6.);
        }
        if open != self.audit.open {
            self.audit.deciding = None;
            self.audit.note.clear();
            self.audit.open = open;
        }
        if let Some(s) = start {
            self.audit.deciding = Some(s);
        }
        if let Some((key, state)) = decide {
            match state {
                Some(s) => self.action(|a| a.decide(&key, s)),
                None => self.action(|a| a.undo_decision(&key)),
            }
        }
        if let Some(f) = plan {
            self.project
                .actions
                .add_from_finding(&f, crate::domain::now());
            self.action(Self::save_actions);
            self.message = "Dodano do planu działań.".into();
        }
    }

    pub(super) fn actions_tab(&mut self, ui: &mut Ui) {
        let p = self.p;
        let now = crate::domain::now();
        ui.label(Text::new("Plan działań naprawczych").font(bold(16.)));
        ui.add_space(6.);
        ui.horizontal(|ui| {
            let room = (ui.available_width() - 150.).max(100.);
            ui.add(
                egui::TextEdit::singleline(&mut self.audit.new_action)
                    .min_size(vec2(room, theme::FIELD_H))
                    .margin(Margin::ZERO)
                    .align(egui::Align2::LEFT_CENTER)
                    .hint_text("Nowe działanie"),
            );
            let ready = !self.audit.new_action.trim().is_empty();
            if ui
                .add_enabled(ready, primary(&p, "Dodaj działanie"))
                .clicked()
            {
                let title = std::mem::take(&mut self.audit.new_action);
                self.project.actions.add_manual(&title, now);
                self.action(Self::save_actions);
            }
        });
        ui.add_space(8.);
        if self.project.actions.items.is_empty() {
            theme::caption(
                &p,
                ui,
                "Brak działań. Dodaj je z karty Ustalenia albo ręcznie.",
            );
            return;
        }
        let mut changed = false;
        let mut closed: Vec<(Uuid, Status)> = Vec::new();
        let mut remove = None;
        for a in &mut self.project.actions.items {
            let overdue = Actions::is_overdue(a, now);
            theme::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(Text::new(&a.title).font(bold(13.)));
                });
                ui.horizontal_wrapped(|ui| {
                    if overdue {
                        theme::pill(ui, "po terminie", p.bg, p.bad);
                    }
                    if a.returned {
                        theme::pill(ui, "ustalenie wróciło", p.bg, p.warn);
                    }
                    if a.can_close {
                        theme::pill(ui, "można zamknąć", p.bg, p.good);
                    }
                });
                ui.horizontal(|ui| {
                    let mut status = a.status;
                    egui::ComboBox::from_id_salt(("action_status", a.id))
                        .width(170.)
                        .selected_text(status.label())
                        .show_ui(ui, |ui| {
                            for s in Status::ALL {
                                ui.selectable_value(&mut status, s, s.label());
                            }
                        });
                    if status != a.status {
                        closed.push((a.id, status));
                    }
                    for (text, hint, width) in [
                        (&mut a.owner, "Odpowiedzialny", 140.),
                        (&mut a.due, "Termin RRRR-MM-DD", 150.),
                    ] {
                        changed |= ui
                            .add(
                                egui::TextEdit::singleline(text)
                                    .min_size(vec2(width, theme::FIELD_H))
                                    .margin(Margin::ZERO)
                                    .align(egui::Align2::LEFT_CENTER)
                                    .hint_text(hint),
                            )
                            .lost_focus();
                    }
                    if ui.add(ghost(&p, "Usuń")).clicked() {
                        remove = Some(a.id);
                    }
                });
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut a.note)
                            .min_size(vec2(0., theme::FIELD_H))
                            .margin(Margin::ZERO)
                            .align(egui::Align2::LEFT_CENTER)
                            .desired_width(ui.available_width())
                            .hint_text("Notatka"),
                    )
                    .lost_focus();
            });
            ui.add_space(6.);
        }
        for (id, status) in closed {
            self.project.actions.set_status(id, status, now);
            changed = true;
        }
        if let Some(id) = remove {
            self.project.actions.items.retain(|a| a.id != id);
            changed = true;
        }
        if changed {
            self.action(Self::save_actions);
        }
    }
}
