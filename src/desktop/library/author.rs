use super::*;
use sources::tables;
#[derive(Clone, Copy)]
enum Format {
    Pdf,
    Html,
    Xlsx,
    Json,
    CsvPl,
    Csv,
}
impl Format {
    fn label(self) -> &'static str {
        match self {
            Self::Pdf => "PDF",
            Self::Html => "HTML offline",
            Self::Xlsx => "XLSX",
            Self::Json => "JSON",
            Self::CsvPl => "CSV · Excel PL",
            Self::Csv => "CSV · Universal",
        }
    }
    fn ext(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Html => "html",
            Self::Xlsx => "xlsx",
            Self::Json => "json",
            Self::CsvPl | Self::Csv => "csv",
        }
    }
}
impl App {
    pub(super) fn new_report(&mut self, from: Option<(Id, Kind)>) {
        let p = self.data();
        let en = self.en();
        let t = self.tr();
        let mut list = p
            .snapshots
            .iter()
            .map(|s| {
                let status = if s.incomplete {
                    t("  •  częściowa", "  •  partial")
                } else {
                    ""
                };
                (
                    s.id,
                    format!(
                        "{:03}    {}    •    {}    •    {}{status}",
                        s.number,
                        iso(s.at),
                        crate::desktop::run::snapshot_title(s, en),
                        s.site
                    ),
                    s.at,
                )
            })
            .collect::<Vec<_>>();
        list.sort_by_key(|s| std::cmp::Reverse(s.2));
        let Some(first) = list.first() else { return };
        let preferred = p.latest().map_or(first.0, |s| s.id);
        let (mut sid, mut template) = from.unwrap_or((preferred, Kind::Summary));
        self.popup(Layer::new(
            if from.is_some() {
                t("Nowa rewizja", "New revision")
            } else {
                t("Utwórz raport", "New report")
            },
            554.,
            move |app, ui| {
                let c = colors(ui);
                let scope = t("Migawka źródłowa", "Source snapshot");
                let caption = list
                    .iter()
                    .find(|r| r.0 == sid)
                    .map_or("—", |r| r.1.as_str());
                label(ui, scope, 13.4, true, c.ink);
                if from.is_none() {
                    let b = egui::ComboBox::from_id_salt(scope)
                        .width(ui.available_width())
                        .height(280.)
                        .truncate()
                        .selected_text(caption)
                        .show_ui(ui, |ui| {
                            ui.set_max_width(ui.available_width().min(500.));
                            for (id, name, _) in &list {
                                forms::select(ui, scope, &mut sid, *id, name);
                            }
                        })
                        .response;
                    control(&b, scope);
                } else {
                    wrap(ui, caption);
                }
                if p.snapshots
                    .iter()
                    .any(|s| s.id == sid && s.import_revision())
                {
                    message(ui, Tone::Note, t(
                        "Rewizja importu. Korzystasz z danych archiwalnych bez nowego pomiaru.",
                        "Import revision. These are archived entries without a new measurement.",
                    ));
                }
                let pick = t("Rodzaj raportu", "Report template");
                label(ui, pick, 13.4, true, c.ink);
                if from.is_none() {
                    let b = egui::ComboBox::from_id_salt(pick)
                        .width(ui.available_width())
                        .height(344.)
                        .truncate()
                        .selected_text(kind_title(template, en))
                        .show_ui(ui, |ui| {
                            for k in Kind::ALL {
                                forms::select(ui, pick, &mut template, k, kind_title(k, en));
                            }
                        })
                        .response;
                    control(&b, pick);
                } else {
                    wrap(ui, kind_title(template, en));
                }
                let rev = p
                    .reports
                    .iter()
                    .filter(|r| r.snapshot == sid && r.kind == template.code())
                    .map(|r| r.revision)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                let tag = format!("{}    /    R{rev:02}", template.code());
                ui.horizontal_wrapped(|ui| {
                    badge(ui, Tone::Blue, &tag);
                    if p.demo {
                        badge(ui, Tone::Note, "DEMO");
                    }
                    hint(ui, t("Język dokumentu • polski", "Report language • Polish"));
                });
                if matches!(template, Kind::Investor | Kind::Ksc) {
                    message(ui, Tone::Blue, t(
                        "Zakres ograniczony. Nazwy obiektów i autora zastąpią oznaczenia ogólne. Sprawdź treść przed udostępnieniem.",
                        "Limited scope. Generic labels replace the site and author. Review the content before sharing.",
                    ));
                }
                hint(ui, t(
                    "Zachowasz wszystkie dotychczasowe wydania. Nowe dane, logo lub zmiany w rejestrze uwzględni dopiero kolejna migawka audytu.",
                    "Previous editions are kept. New data, branding and register changes apply to the next audit snapshot.",
                ));
                gap(ui, 4.);
                if ui
                    .add_enabled_ui(app.running.is_none(), |ui| {
                        main_button(ui, I::Columns, t("Dostosuj sekcje", "Customise sections"))
                    })
                    .inner
                    .clicked()
                {
                    let p = p.clone();
                    return app.work(
                        Job::Report,
                        t("Przygotowanie treści", "Preparing content"),
                        true,
                        move |work| {
                            work.check()?;
                            let s = p.snapshots.iter().find(|s| s.id == sid).context("Brak migawki źródłowej.")?;
                            let doc = reports::build(&p, s, template, rev);
                            work.check()?;
                            Ok(Arc::new(doc))
                        },
                        move |app, d| app.arrange_report(sid, d),
                    );
                }
                false
            },
        ))
    }
    fn arrange_report(&mut self, sid: Id, d: Arc<Document>) {
        let en = self.en();
        let t = self.tr();
        let mut size = d.sheet;
        let mut with_map = d.graph.is_some();
        let mut enabled = vec![true; d.sections.len()];
        self.popup(Layer::new(
            t("Układ i zawartość", "Layout and content"),
            561.,
            move |app, ui| {
                heading(ui, kind_title(d.kind, en));
                hint(
                    ui,
                    format!("{}   •   {}   •   {}", d.filename(), day(d.date), d.site),
                );
                ui.horizontal_wrapped(|ui| {
                    for paper in [Paper::Portrait, Paper::Landscape, Paper::A3] {
                        if chip(ui, paper == size, I::File, sheet_name(paper, en)).clicked() {
                            size = paper
                        }
                    }
                });
                if d.graph.is_some() {
                    ui.add_enabled_ui(d.kind != Kind::Map, |ui| {
                        check(
                            ui,
                            &mut with_map,
                            t("Dołącz arkusze mapy A3", "Include A3 map sheets"),
                        )
                    });
                }
                hr(ui);
                let cap = t("Sekcje dokumentu", "Document sections");
                ui.horizontal_wrapped(|ui| {
                    overline(ui, cap);
                    if link(ui, t("Zaznacz wszystkie", "Select all")).clicked() {
                        enabled.fill(true)
                    }
                    if link(ui, t("Tylko wymagane", "Required only")).clicked() {
                        for (i, s) in d.sections.iter().enumerate() {
                            enabled[i] = s.required
                        }
                    }
                });
                let h = (ui.ctx().content_rect().height() - 492.).clamp(115., 420.);
                ScrollArea::vertical()
                    .id_salt("doc-sections")
                    .max_height(h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (i, s) in d.sections.iter().enumerate() {
                            ui.push_id(i, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.add_enabled_ui(!s.required, |ui| {
                                        check(ui, &mut enabled[i], &s.title)
                                    });
                                    if s.required {
                                        badge(ui, Tone::Neutral, t("Wymagana", "Required"));
                                    }
                                    if !s.rows.is_empty() {
                                        hint(ui, format!("× {}", s.rows.len()));
                                    }
                                });
                            });
                        }
                    });
                hr(ui);
                hint(
                    ui,
                    t(
                        "Zakres, ograniczenia i podstawa wniosków pozostają w każdym wydaniu.",
                        "Every edition includes scope, limitations and the basis of conclusions.",
                    ),
                );
                if ui
                    .add_enabled_ui(app.running.is_none(), |ui| {
                        main_button(ui, I::Report, t("Wygeneruj raport", "Generate report"))
                    })
                    .inner
                    .clicked()
                {
                    let hidden = d
                        .sections
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| !enabled[*i])
                        .map(|(_, s)| s.title.clone())
                        .collect();
                    let options = Options {
                        paper: Some(size),
                        hidden,
                        omit_map: !with_map,
                    };
                    let source = app.data();
                    let d = d.clone();
                    return app.work(
                        Job::Report,
                        t("Tworzenie rewizji", "Creating revision"),
                        true,
                        move |work| {
                            work.check()?;
                            work.set("Układ stron", 0.15, d.sections.len());
                            let mut doc = Arc::unwrap_or_clone(d);
                            options.apply(&mut doc);
                            let mut out = OpenReport::assemble(doc, sid)?;
                            let pages = out.edition.pages.len();
                            work.check()?;
                            work.set("Rejestracja PDF", 0.69, pages);
                            let mut p = (*source).clone();
                            out.persist(&mut p)?;
                            storage::validate(&p, false)?;
                            work.check()?;
                            work.set("Indeks", 0.88, pages);
                            let idx = Index::prepare(&p, en);
                            work.check()?;
                            Ok((Arc::new(p), Arc::new(idx), Arc::new(out)))
                        },
                        move |app, (project, idx, report)| {
                            if let Some(sess) = &mut app.session {
                                sess.data = project;
                            }
                            app.idx = idx;
                            app.undo = None;
                            app.modified();
                            app.show_report(report);
                            app.flush();
                        },
                    );
                }
                false
            },
        ))
    }
    pub(super) fn approve_edition(&mut self, book: &Arc<OpenReport>) {
        let t = self.tr();
        let r = &book.meta;
        let id = r.id;
        let message = format!(
            "{}    •    {}\n{}\n\n{}",
            number(r),
            self.data().author,
            r.title,
            t(
                "Decyzja obejmie to wydanie i migawkę źródłową. Zapiszemy autora i czas zatwierdzenia w projekcie. Zatwierdzenie wewnętrzne nie zastępuje podpisu elektronicznego.",
                "The approval covers this revision and the source snapshot. It records the author and time of the decision. Internal approval does not constitute a digital signature."
            )
        );
        self.confirm(
            t("Zatwierdzenie raportu", "Report approval"),
            &message,
            t("Zatwierdź wydanie", "Approve edition"),
            move |app| {
                app.edit(
                    t("Zatwierdzanie", "Approving"),
                    true,
                    move |p| archive::approve(p, id),
                    move |app, _| {
                        app.undo = None;
                        app.clear_layers();
                        if let Some(r) = app.data().reports.iter().find(|r| r.id == id)
                            && let Some(open) = &mut app.library.book
                            && open.meta.id == id
                        {
                            Arc::make_mut(open).meta = r.clone()
                        }
                        app.alert(
                            Tone::Good,
                            t(
                                "Zatwierdzono wydanie i migawkę.",
                                "Edition and snapshot approved.",
                            ),
                        )
                    },
                );
            },
        )
    }
    pub(super) fn save_original(&mut self, id: Id) {
        let p = self.data();
        let t = self.tr();
        self.work(
            Job::Report,
            t("Weryfikacja PDF", "Checking PDF"),
            true,
            move |work| {
                work.check()?;
                let book = OpenReport::read(&p, id)?;
                work.check()?;
                Ok(Arc::new(book))
            },
            move |app, b| app.save_edition(b, Format::Pdf),
        );
    }
    pub(super) fn report_formats(&mut self, book: Arc<OpenReport>) {
        let t = self.tr();
        self.popup(Layer::new(t("Eksport raportu", "Export report"), 452., move |app, ui| {
            let r = &book.meta;
            heading(ui, &r.title);
            hint(ui, number(r));
            wrap(ui, t(
                "PDF jest oryginałem z archiwum. Pozostałe formaty korzystają z danych tego samego wydania. Arkusz i pliki CSV zawierają dane tabelaryczne.",
                "The archive holds the original PDF. Other formats use data from the same revision. Spreadsheets and CSV files contain table data.",
            ));
            for f in [
                Format::Pdf,
                Format::Html,
                Format::Xlsx,
                Format::Json,
                Format::CsvPl,
                Format::Csv,
            ] {
                let icon = match f {
                    Format::Pdf => I::Report,
                    Format::Xlsx | Format::CsvPl | Format::Csv => I::Sheet,
                    _ => I::File,
                };
                if btn(ui, icon, f.label()).clicked() {
                    app.save_edition(book.clone(), f);
                    return true;
                }
            }
            false
        }))
    }
    fn save_edition(&mut self, book: Arc<OpenReport>, fmt: Format) {
        let d = book.document();
        let t = self.tr();
        let mut name = d.filename();
        if matches!(fmt, Format::Csv) {
            name.push_str("-UTF8")
        }
        let summary = format!(
            "{}    /    {}\n{}    •    {}    •    {}\n{}",
            d.title,
            fmt.label(),
            d.class,
            d.site,
            day(d.date),
            t(
                "Sprawdź zakres i uprawnienia odbiorcy.",
                "Review scope and recipient permissions."
            )
        );
        self.save_document(&name, fmt.ext(), summary, move |work| {
            work.check()?;
            match fmt {
                Format::Pdf => Ok(book.pdf.clone()),
                Format::Html => Ok(Arc::new(book.document().html().into_bytes())),
                Format::Xlsx => book.xlsx().map(Arc::new),
                Format::Json => book.json().map(Arc::new),
                Format::CsvPl => book.csv(tables::EXCEL).map(Arc::new),
                Format::Csv => book.csv(tables::UNIVERSAL).map(Arc::new),
            }
        })
    }
}
