//! Manual handover uses its own minimal projection. Project metadata is never
//! supplied to the writer. A changed project or day requires fresh review.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct Review {
    project: Id,
    revision: u64,
    at: Time,
    demo: bool,
}
impl Review {
    fn new(p: &Project, at: Time) -> Self {
        Self {
            project: p.id,
            revision: p.revision,
            at,
            demo: p.demo,
        }
    }
    fn valid_day(self, clock: Time) -> bool {
        self.demo || self.at.div_euclid(86_400_000) == clock.div_euclid(86_400_000)
    }
    fn matches(self, p: &Project, clock: Time) -> bool {
        p.id == self.project
            && p.revision == self.revision
            && p.demo == self.demo
            && self.valid_day(clock)
    }
    pub(super) fn current(self, app: &App, ui: &mut Ui) -> bool {
        let clock = now();
        if self.matches(&app.data(), clock) {
            if !self.demo {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(
                        (86_400_001 - clock.rem_euclid(86_400_000)) as u64,
                    ));
            }
            return true;
        }
        let t = app.tr();
        message(
            ui,
            Tone::Note,
            t(
                "Dane lub dzień oceny uległy zmianie. Zamknij okno i ponownie przejrzyj wykaz.",
                "The data or review date has changed. Close this window and review the list again.",
            ),
        );
        false
    }
    fn write(self, app: &mut App, data: Arc<Table>, ext: &'static str) {
        let t = app.tr();
        let base = if self.demo {
            "DEMO-Wykaz-pomocniczy"
        } else {
            "Wykaz-pomocniczy"
        };
        let name = format!("{base}-{}", short(Id::new_v4()));
        let title = if self.demo {
            t("DEMO • dane przykładowe", "DEMO • sample data")
        } else {
            t("Art. 7 UKSC", "UKSC Article 7")
        };
        let summary = format!(
            "{}  {}   /   UUID • {} • {}",
            t("Wiersze", "Rows"),
            data.rows.len(),
            t("rodzaj", "type"),
            t("przydział lub domena", "allocation or domain")
        );
        app.guarded_document(
            &name,
            ext,
            summary,
            move |_| {
                let bytes = if ext == "csv" {
                    tables::csv_bytes(&data, tables::EXCEL)?
                } else {
                    tables::xlsx(std::slice::from_ref(&data), title, "", false)?
                };
                anyhow::ensure!(
                    self.valid_day(now()),
                    "{}",
                    t(
                        "Dzień oceny uległ zmianie. Przejrzyj wykaz ponownie.",
                        "The review date has changed. Review the list again."
                    )
                );
                Ok(Arc::new(bytes))
            },
            Some(self),
        );
    }
}

struct PublicView {
    review: Review,
    table: Arc<Table>,
    rejected: Vec<(Id, audit::perimeter::Exclusion)>,
    duplicates: usize,
    accepted: bool,
    page: usize,
}
impl PublicView {
    fn calculate(p: &Project, review: Review) -> Self {
        let (table, rejected) = audit::perimeter::public_list(&p.data, review.at);
        let duplicates = p.data.rows("public").count() - table.rows.len() - rejected.len();
        Self {
            review,
            table: Arc::new(table),
            rejected,
            duplicates,
            accepted: false,
            page: 0,
        }
    }
    fn records(&self, app: &mut App, ui: &mut Ui, limit: usize) -> bool {
        let p = app.data();
        let t = app.tr();
        let n = self.table.rows.len();
        let start = limit * self.page;
        let end = (start + limit).min(n + self.rejected.len());
        for pos in start..end {
            if let Some(row) = self.table.rows.get(pos) {
                if let Ok(id) = row[0].parse::<Id>()
                    && let Some(r) = p.data.records.get(&id)
                {
                    overline(ui, r.name());
                }
                let kind = if row[1] == "Domena" {
                    t("Domena", "Domain")
                } else {
                    &row[1]
                };
                key_value(ui, kind, &row[2]);
                hint(ui, &row[0]);
            } else {
                if pos == n || pos == start {
                    overline(ui, t("Poza wykazem", "Excluded from the list"));
                }
                let (id, why) = &self.rejected[pos - n];
                if let Some(record) = p.data.records.get(id) {
                    if link(ui, &clip(record.name(), 65)).clicked() {
                        app.inspect(*id);
                        return true;
                    }
                    hint(ui, why.reason(app.en()));
                }
            }
            rule(ui);
        }
        false
    }
    fn show(&mut self, app: &mut App, ui: &mut Ui) -> bool {
        let t = app.tr();
        if !self.review.current(app, ui) {
            return flat(ui, t("Zamknij", "Close")).clicked();
        }
        if self.review.demo {
            message(
                ui,
                Tone::Note,
                t(
                    "DEMO • Przydziały są fikcyjne. Pliki służą wyłącznie do ćwiczeń.",
                    "DEMO • Allocations are fictitious. Files are for training only.",
                ),
            );
        }
        message(
            ui,
            Tone::Neutral,
            t(
                "Art. 7 ust. 2 pkt 9–10 UKSC. Organizacja sprawdza podmiot i aktualny obowiązek. Przekazanie wymaga ręcznego działania.",
                "UKSC Article 7(2)(9–10). The organisation must verify the entity and current applicability. Handover is manual.",
            ),
        );
        ui.horizontal_wrapped(|ui| {
            badge(
                ui,
                Tone::Blue,
                &format!("{}  {}", t("Do wykazu", "Included"), self.table.rows.len()),
            );
            badge(
                ui,
                Tone::Note,
                &format!("{}  {}", t("Pominięto", "Excluded"), self.rejected.len()),
            );
            if self.duplicates != 0 {
                badge(
                    ui,
                    Tone::Neutral,
                    &format!("{}  {}", t("Powtórzenia", "Duplicates"), self.duplicates),
                );
            }
            hint(ui, iso(self.review.at));
        });
        const LIMIT: usize = 50;
        let pages = (self.table.rows.len() + self.rejected.len()).div_ceil(LIMIT);
        if pages > 1 {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled_ui(self.page > 0, |ui| flat(ui, t("Poprzednia", "Previous")))
                    .inner
                    .clicked()
                {
                    self.page -= 1;
                }
                hint(ui, format!("{} / {}", self.page + 1, pages));
                if ui
                    .add_enabled_ui(self.page + 1 < pages, |ui| flat(ui, t("Następna", "Next")))
                    .inner
                    .clicked()
                {
                    self.page += 1;
                }
            });
        }
        if pages == 0 {
            hint(ui, t("Brak wpisów do oceny.", "No entries to review."));
        } else if ScrollArea::vertical()
            .id_salt(("review-public", self.page))
            .auto_shrink([false, true])
            .max_height(240.)
            .show(ui, |ui| self.records(app, ui, LIMIT))
            .inner
        {
            return true;
        }
        if !self.table.rows.is_empty() {
            check(
                ui,
                &mut self.accepted,
                t(
                    "Potwierdzam podmioty i zawartość wykazu",
                    "I reviewed the entities and listed resources",
                ),
            );
            ui.add_enabled_ui(self.accepted, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for ext in ["csv", "xlsx"] {
                        if btn(ui, I::Export, &ext.to_uppercase()).clicked() {
                            self.review.write(app, self.table.clone(), ext);
                        }
                    }
                });
            });
        }
        hint(
            ui,
            t(
                "Program zapisuje plik lokalnie. Nie wysyła wykazu do organu.",
                "Files are saved locally. No submission is made to an authority.",
            ),
        );
        false
    }
}
impl App {
    pub(in crate::desktop) fn review_public(&mut self) {
        let p = self.data();
        let t = self.tr();
        let at = if p.demo { self.idx.reference } else { now() };
        let review = Review::new(&p, at);
        self.post(
            Lane::Read,
            move || Ok(PublicView::calculate(&p, review)),
            move |app, result| {
                let mut view = match result {
                    Err(e) => {
                        app.fail(e);
                        return;
                    }
                    Ok(v) => v,
                };
                app.popup(Layer::new(
                    t("Wykaz pomocniczy KSC", "KSC public resources"),
                    662.,
                    move |app, ui| view.show(app, ui),
                ))
            },
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renewed_assessment_after_edit_or_utc_rollover() {
        let mut p = Project::new("A", "B", "C");
        let at = 86_400_000 * 32 - 1;
        let review = Review::new(&p, at);
        assert!(review.matches(&p, at));
        assert!(!review.matches(&p, at + 1));
        assert!(!review.matches(&Project::new("A", "B", "C"), at));
        p.revision += 1;
        assert!(!review.matches(&p, at));
        p.demo = true;
        let demo = Review::new(&p, at);
        assert!(demo.matches(&p, at + 1));
        p.revision += 1;
        assert!(!demo.matches(&p, at + 1));
    }
}
