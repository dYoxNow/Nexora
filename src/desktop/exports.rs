//! Two-step exports. Inspection and writing use the exact same immutable revision.
mod preview;
mod public;
use super::*;
use public::Review;
use sources::tables::{self, Delimited, Table};
use std::io::{Cursor, Write};
use std::sync::Arc;
use storage::{
    Purpose,
    exchange::{self, Counts, Selection},
};
#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Package,
    Csv,
    Xlsx,
    CsvSet,
    Linked,
}
impl Format {
    fn csv(self) -> bool {
        matches!(self, Self::Csv | Self::CsvSet)
    }
    fn single(self) -> bool {
        matches!(self, Self::Csv | Self::Xlsx)
    }
    fn suffix(self, full: bool) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Xlsx | Self::Linked => "xlsx",
            Self::Package if full => "nexora",
            Self::Package => "nexora-part",
            Self::CsvSet => "zip",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Project,
    Selected,
    Filter,
    Register,
    Site,
    Snapshot,
    Dates,
    Checks,
}
#[derive(Clone)]
struct Export {
    format: Format,
    scope: Scope,
    section: String,
    ids: Arc<Ids>,
    filtered: Arc<Vec<Id>>,
    columns: Vec<String>,
    visible: bool,
    site: String,
    begin: String,
    end: String,
    snap: Option<Id>,
    csv: Delimited,
    anonymous: bool,
    protect: bool,
}
impl Default for Export {
    fn default() -> Self {
        Self {
            format: Format::Package,
            scope: Scope::Project,
            section: "asset".into(),
            ids: Arc::default(),
            filtered: Arc::default(),
            columns: vec![],
            visible: false,
            site: String::new(),
            begin: String::new(),
            end: String::new(),
            snap: None,
            csv: tables::EXCEL,
            anonymous: false,
            protect: false,
        }
    }
}
struct Prepared {
    payload: Payload,
    sample: Vec<String>,
    titles: Vec<String>,
    counts: Counts,
    full: bool,
    table_rows: usize,
    suffix: &'static str,
    base: String,
}
enum Payload {
    Package(Arc<Project>, Purpose, Key),
    Tables(Vec<Table>, Format, Delimited, String, String),
}
fn compressed(tables: &[Table], format: Delimited, job: &Token) -> Result<Vec<u8>> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut total = 0usize;
    for (n, tab) in tables
        .iter()
        .chain(std::iter::once(&tables::dictionary(tables)))
        .enumerate()
    {
        job.check()?;
        job.set("CSV", n as f32 / (tables.len() + 1) as f32, n);
        let name = format!("{:03}-{}.csv", n + 1, settings::safe_name(&tab.name));
        zip.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        let data = tables::csv_bytes(tab, format)?;
        total = total.saturating_add(data.len());
        ensure!(
            total <= 512 * 1024 * 1024,
            "Eksport przekracza 512 MiB. Zawęź zakres."
        );
        zip.write_all(&data)?;
    }
    Ok(zip.finish()?.into_inner())
}
impl Export {
    fn selection(&self, p: &Project) -> Result<Selection> {
        let mut sel = Selection {
            anonymous: self.anonymous,
            ..Default::default()
        };
        match self.scope {
            Scope::Project | Scope::Register => {}
            Scope::Site => {
                ensure!(!self.site.is_empty(), "Wybierz obiekt.");
                sel.site = Some(self.site.clone())
            }
            Scope::Selected => {
                ensure!(!self.ids.is_empty(), "Brak wyboru.");
                sel.ids = (*self.ids).clone()
            }
            Scope::Filter => {
                ensure!(!self.filtered.is_empty(), "Filtr nie zwraca wpisów.");
                sel.ids = self.filtered.iter().copied().collect()
            }
            Scope::Snapshot => {
                ensure!(self.snap.is_some(), "Brak migawki.");
                sel.snapshot = self.snap;
            }
            Scope::Dates => {
                let start = catalog::date(&self.begin).context("Podaj początek zakresu.")?;
                let end = catalog::date(&self.end).context("Podaj koniec zakresu.")?;
                ensure!(end >= start, "Nieprawidłowa kolejność dat.");
                sel.dates = Some(start..=end + 86_399_999);
            }
            Scope::Checks => {
                sel.ids = p.data.rows("check").map(|r| r.id).collect();
                ensure!(!sel.ids.is_empty(), "Brak sprawdzeń.");
            }
        };
        if self.scope == Scope::Register && !self.format.single() {
            sel.ids = if self.section == "asset" {
                p.data.assets.keys().copied().collect()
            } else {
                p.data.rows(&self.section).map(|r| r.id).collect()
            };
            ensure!(!sel.ids.is_empty(), "Brak pozycji w rejestrze.");
        }
        Ok(sel)
    }
    fn prepare(&self, p: &Arc<Project>, key: &Key, job: &Token, pass: Secret) -> Result<Prepared> {
        job.check()?;
        job.set("Zakres", 0.05, 0);
        let sel = self.selection(p)?;
        let single = self.format.single();
        let direct = single
            && matches!(
                self.scope,
                Scope::Selected | Scope::Filter | Scope::Register | Scope::Checks
            )
            && !sel.anonymous;
        let (data, purpose) = if direct || self.scope == Scope::Project && !sel.anonymous {
            (p.clone(), Purpose::Project)
        } else {
            let (project, purpose) = exchange::select(p, &sel)?;
            (Arc::new(project), purpose)
        };
        job.check()?;
        job.set("Zależności", 0.4, data.data.assets.len());
        let mut counts = Counts::of(&data);
        let mut titles = vec![];
        let mut table_rows = 0;
        let mut sample = Vec::new();
        let full = self.scope == Scope::Project && purpose == Purpose::Project;
        let name = if self.anonymous {
            "Schemat"
        } else if data.demo {
            "DEMO"
        } else {
            "Rejestr"
        };
        let suffix = self.format.suffix(full);
        let base = format!("{name}-{}-{}", day(now()), short(Id::new_v4()));
        let selected = if direct && !sel.ids.is_empty() {
            Some(&sel.ids)
        } else {
            None
        };
        let section = if self.scope == Scope::Checks {
            "check"
        } else {
            &self.section
        };
        let payload = if self.format == Format::Package {
            let key = if key.protected() {
                key.clone()
            } else if self.protect {
                Key::create(pass.expose())?
            } else {
                Key::default()
            };
            let mut visible = counts.dependencies;
            if !sel.ids.is_empty() {
                visible = visible.saturating_add(
                    (counts.assets + counts.records + counts.files).saturating_sub(sel.ids.len()),
                );
            }
            counts.dependencies = visible;
            Payload::Package(data, purpose, key)
        } else {
            let tables = if single {
                let tab = if section == "asset" {
                    let keys: Vec<_> = self
                        .columns
                        .iter()
                        .filter(|k| !k.starts_with('@'))
                        .cloned()
                        .collect();
                    ensure!(
                        !self.visible || !keys.is_empty(),
                        "Wybierz przynajmniej jedną kolumnę z danymi."
                    );
                    tables::inventory(&data, selected, self.visible.then_some(keys.as_slice()))
                } else {
                    tables::records(&data, section, selected)
                };
                let n = tab.rows.len();
                counts = Counts {
                    sensitive: n,
                    ..Default::default()
                };
                if section == "asset" {
                    counts.assets = n;
                    counts.dependencies = data
                        .data
                        .assets
                        .values()
                        .filter(|a| selected.is_none_or(|s| s.contains(&a.id)))
                        .map(|a| a.links.len() + a.attachments.len())
                        .sum();
                } else {
                    counts.records = n;
                    counts.dependencies = data
                        .data
                        .rows(section)
                        .filter(|r| selected.is_none_or(|s| s.contains(&r.id)))
                        .map(|r| {
                            r.refs.len()
                                + usize::from(r.asset.is_some())
                                + usize::from(r.source.is_some())
                        })
                        .sum();
                }
                vec![tab]
            } else {
                counts.reports = 0;
                counts.snapshots = 0;
                counts.bytes = 0;
                tables::linked(&data)
            };
            let mut total = 0;
            for table in &tables {
                table.validate()?;
                table_rows += table.rows.len();
                total += table.rows.len() * table.keys.len();
                ensure!(
                    total <= tables::LIMIT_CELLS,
                    "Zawęź eksport do 3 milionów komórek."
                );
                titles.push(format!(
                    "{}    /    {} × {}",
                    table.name,
                    table.rows.len(),
                    table.keys.len()
                ));
            }
            if self.format.csv() {
                for table in &tables {
                    job.check()?;
                    let preview = Table {
                        name: table.name.clone(),
                        keys: table.keys.clone(),
                        rows: table.rows.iter().take(3).cloned().collect(),
                    };
                    let bytes = tables::csv_bytes(&preview, self.csv)?;
                    sample.push(clip(&String::from_utf8_lossy(&bytes), 7200));
                }
            }
            let title = if p.demo {
                "DEMO • Dokumentacja obiektu"
            } else {
                "Dokumentacja obiektu"
            };
            Payload::Tables(
                tables,
                self.format,
                self.csv,
                title.to_owned(),
                data.author.clone(),
            )
        };
        job.check()?;
        Ok(Prepared {
            payload,
            sample,
            titles,
            counts,
            full,
            table_rows,
            suffix,
            base,
        })
    }
}
impl Prepared {
    fn write(&self, path: &Path, job: &Token) -> Result<()> {
        job.check()?;
        job.set("Eksport", 0.12, 0);
        ensure!(
            !path.try_exists()?,
            "Plik już istnieje. Wybierz inną nazwę."
        );
        match &self.payload {
            Payload::Package(p, purpose, key) => {
                storage::save(path, p, key, None, *purpose)?;
                job.set("Weryfikacja", 0.88, 1);
                let restored = storage::load_key(path, key.clone())?;
                ensure!(
                    restored.project.id == p.id
                        && restored.project.revision == p.revision
                        && restored.purpose == *purpose,
                    "Nie potwierdzono poprawności pakietu."
                );
            }
            Payload::Tables(sheets, format, csv, title, author) => {
                let bytes = match format {
                    Format::Csv => tables::csv_bytes(&sheets[0], *csv)?,
                    Format::Xlsx | Format::Linked => tables::xlsx(sheets, title, author, true)?,
                    Format::CsvSet => compressed(sheets, *csv, job)?,
                    _ => bail!("Niepoprawny format tabeli."),
                };
                job.check()?;
                job.set("Zapis", 0.95, self.table_rows);
                storage::atomic_bytes(path, &bytes, false)?;
            }
        }
        Ok(())
    }
}
pub(super) fn csv_controls(ui: &mut Ui, format: &mut Delimited, en: bool) {
    let t = language(en);
    ui.horizontal_wrapped(|ui| {
        if tab(ui, *format == tables::EXCEL, "Excel PL").clicked() {
            *format = tables::EXCEL
        }
        if tab(
            ui,
            *format == tables::UNIVERSAL,
            t("Uniwersalny", "Universal"),
        )
        .clicked()
        {
            *format = tables::UNIVERSAL
        }
        let mut sep = (format.delimiter as char).to_string();
        let name = t("Separator", "Delimiter");
        forms::pick(
            ui,
            name,
            &mut sep,
            [
                (";", t("Średnik", "Semicolon")),
                (",", t("Przecinek", "Comma")),
                ("|", t("Pionowa kreska", "Vertical bar")),
                ("\t", t("Tabulator", "Tab")),
            ]
            .into_iter(),
            None,
            139.,
        );
        format.delimiter = sep.as_bytes()[0];
        check(ui, &mut format.bom, "UTF-8 BOM");
    });
    hint(
        ui,
        t(
            "CSV przechowuje tekst. W arkuszu importuj kolumny jako tekst, aby zachować zera wiodące.",
            "CSV contains text. Import columns as text to preserve leading zeroes.",
        ),
    );
}
pub(super) fn path_ui(app: &App, ui: &mut Ui, path: &mut PathBuf, ext: &str) {
    let t = app.tr();
    let c = colors(ui);
    label(
        ui,
        t("Lokalizacja pliku", "File location"),
        13.4,
        true,
        c.ink,
    );
    ui.horizontal_top(|ui| {
        let w = (ui.available_width() - 50.).max(60.);
        ui.vertical(|ui| {
            ui.set_width(w);
            wrap(ui, path.display().to_string());
        });
        if tool(
            ui,
            I::Folder,
            t("Wybierz lokalizację", "Choose destination"),
        )
        .clicked()
            && app.native_picker()
        {
            let mut dialog = app
                .dialog_start(t("Zapis dokumentacji", "Save documentation"))
                .add_filter(ext.to_uppercase(), &[ext]);
            if let Some(dir) = path.parent() {
                dialog = dialog.set_directory(dir)
            }
            if let Some(name) = path.file_name() {
                dialog = dialog.set_file_name(name.to_string_lossy());
            }
            if let Some(selected) = dialog.save_file().filter(|p| app.allowed_path(p)) {
                *path = selected.with_extension(ext)
            }
        }
    });
    let text = path.to_string_lossy().to_lowercase();
    if [
        "onedrive",
        "dropbox",
        "google drive",
        "icloud",
        "nextcloud",
        "syncthing",
    ]
    .iter()
    .any(|k| text.contains(k))
        || text.starts_with(r"\\")
    {
        message(
            ui,
            Tone::Note,
            t(
                "Folder może być współdzielony lub synchronizowany. Sprawdź uprawnienia.",
                "Potentially shared or synced folder. Review permissions.",
            ),
        );
    }
}
pub(super) fn summary(ui: &mut Ui, count: &Counts, en: bool) {
    let t = language(en);
    let fields = [
        (t("Aktywa", "Assets"), count.assets),
        (t("Wpisy", "Entries"), count.records),
        (t("Dokumenty", "Reports"), count.reports),
        (t("Załączniki", "Attachments"), count.files),
        (t("Migawki", "Snapshots"), count.snapshots),
        (t("Zależności", "Dependencies"), count.dependencies),
        (
            t("Potencjalnie wrażliwe", "Potentially sensitive"),
            count.sensitive,
        ),
        (
            t("Odnośniki zewnętrzne", "External references"),
            count.external,
        ),
    ];
    ui.horizontal_wrapped(|ui| {
        for (k, v) in fields {
            badge(
                ui,
                if v > 0 && k == fields[6].0 {
                    Tone::Note
                } else {
                    Tone::Neutral
                },
                &format!("{k}   {v}"),
            );
        }
    });
}

impl App {
    pub(super) fn project_export(&mut self) {
        self.export_dialog(Export::default())
    }
    pub(super) fn export_register(&mut self, csv: bool) {
        let state = &self.inventory;
        if !state.current(self.data().revision, self.en()) {
            self.alert(
                Tone::Neutral,
                (self.tr())(
                    "Poczekaj na odświeżenie widoku.",
                    "Wait until the view is up to date.",
                ),
            );
            return;
        }
        let req = Export {
            section: state.query.section.clone(),
            scope: if !state.selected.is_empty() {
                Scope::Selected
            } else {
                Scope::Filter
            },
            format: if csv { Format::Csv } else { Format::Xlsx },
            ids: Arc::new(state.selected.clone()),
            filtered: state.rows.clone(),
            visible: csv && state.query.section == "asset",
            columns: state.query.columns.clone(),
            ..Default::default()
        };
        self.export_dialog(req)
    }
    pub(super) fn export_rows(&mut self, section: &str, ids: Vec<Id>) {
        self.export_dialog(Export {
            scope: Scope::Filter,
            format: Format::Xlsx,
            section: section.into(),
            filtered: Arc::new(ids),
            ..Default::default()
        })
    }
    pub(super) fn export_review(&mut self, section: &str, rows: Arc<Vec<Id>>, ids: Ids) {
        let scope = if ids.is_empty() {
            Scope::Filter
        } else {
            Scope::Selected
        };
        self.export_dialog(Export {
            scope,
            format: Format::Xlsx,
            section: section.into(),
            ids: Arc::new(ids),
            filtered: rows,
            ..Default::default()
        })
    }
    pub(super) fn export_snapshot(&mut self, id: Id) {
        self.export_dialog(Export {
            scope: Scope::Snapshot,
            snap: Some(id),
            ..Default::default()
        })
    }
    fn export_dialog(&mut self, mut req: Export) {
        let en = self.en();
        let t = self.tr();
        let pass = self.passwords.field();
        let again = self.passwords.field();
        let p = self.data();
        let idx = self.idx.clone();
        let key = self.session.as_ref().unwrap().file.key.clone();
        if req.snap.is_none() {
            req.snap = p
                .latest()
                .map(|s| s.id)
                .or_else(|| p.snapshots.last().map(|s| s.id))
        }
        if req.site.is_empty() {
            req.site = idx.sites.first().cloned().unwrap_or_default()
        }
        req.begin = day(p.created);
        req.end = day(now());
        let bound = req.section.clone();
        let mut revision_mismatch = false;
        self.popup(Layer::new(t("Eksportuj dokumentację", "Export documentation"), 631., move |app, ui| {
            revision_mismatch |= app.data().revision != p.revision;
            if revision_mismatch {
                message(ui, Tone::Note, t(
                    "Dane zmieniły się w tle. Zamknij okno i powtórz wybór.",
                    "Data changed in the background. Close and reopen this dialog.",
                ));
            }
            overline(ui, t("Format docelowy", "Export format"));
            ui.horizontal_wrapped(|ui| {
                for (f, name) in [
                    (Format::Package, t("Pakiet projektu", "Portable package")),
                    (Format::Csv, "CSV"),
                    (Format::Xlsx, "XLSX"),
                    (Format::Linked, t("Powiązane XLSX", "Linked XLSX")),
                    (Format::CsvSet, t("Zestaw CSV", "CSV set")),
                ] {
                    if tab(ui, req.format == f, name).clicked() {
                        req.format = f;
                        if f.single() && req.scope == Scope::Project {
                            req.scope = Scope::Register
                        }
                        if !f.single() {
                            req.visible = false
                        }
                        if f != Format::Package {
                            req.anonymous = false
                        }
                    }
                }
            });
            let is_table = req.format.single();
            if is_table {
                overline(ui, t("Rejestr", "Register"));
                let choices = std::iter::once(("asset", t("Aktywa", "Assets"))).chain(
                    catalog::SECTIONS
                        .iter()
                        .filter(|g| g.key != "attachment")
                        .map(|g| (g.key, g.title(en))),
                );
                if forms::pick(
                    ui,
                    t("Wybierz rejestr", "Choose register"),
                    &mut req.section,
                    choices,
                    None,
                    ui.available_width(),
                ) {
                    req.scope = Scope::Register;
                    req.visible = false
                }
            }
            overline(ui, t("Zakres eksportu", "Export scope"));
            ui.horizontal_wrapped(|ui| {
                let selected = req.section == bound && !req.ids.is_empty();
                let filtered = req.section == bound && !req.filtered.is_empty();
                let list = [
                    (Scope::Project, t("Cały projekt", "Whole project"), !is_table),
                    (Scope::Register, t("Cały rejestr", "Whole register"), true),
                    (Scope::Selected, t("Zaznaczone", "Selection"), selected),
                    (Scope::Filter, t("Bieżący filtr", "Current filter"), filtered),
                    (Scope::Site, t("Obiekt", "Site"), !idx.sites.is_empty()),
                    (
                        Scope::Snapshot,
                        t("Audyt", "Audit"),
                        !p.snapshots.is_empty(),
                    ),
                    (Scope::Dates, t("Zakres dat", "Date range"), true),
                    (Scope::Checks, t("Lista sprawdzeń", "Checklist"), idx.count("check") > 0),
                ];
                for (scope, caption, enabled) in list {
                    let b = ui
                        .add_enabled_ui(enabled, |ui| tab(ui, req.scope == scope, caption))
                        .inner;
                    if b.on_disabled_hover_text(t(
                        "Brak pasujących danych lub wybierz format obejmujący cały projekt.",
                        "No matching data, or choose a project-wide export format.",
                    )).clicked() {
                        req.scope = scope;
                        if scope == Scope::Checks {
                            req.visible = false;
                            req.section = "check".into()
                        }
                    }
                }
            });
            match req.scope {
                Scope::Snapshot => {
                    let title = p
                        .snapshots
                        .iter()
                        .find(|s| Some(s.id) == req.snap)
                        .map_or_else(String::new, |s| {
                            format!(
                                "{:02}  /  {}  /  {}  /  {}",
                                s.number,
                                iso(s.at),
                                run::snapshot_title(s, en),
                                s.author
                            )
                        });
                    let b = egui::ComboBox::from_id_salt("snap")
                        .selected_text(title)
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for snap in p.snapshots.iter().rev() {
                                let name = format!(
                                    "{:02}  /  {}  /  {}  /  {}",
                                    snap.number,
                                    iso(snap.at),
                                    run::snapshot_title(snap, en),
                                    snap.author
                                );
                                forms::select(ui, "Audit", &mut req.snap, Some(snap.id), &name);
                            }
                        })
                        .response;
                    control(&b, t("Wybierz audyt", "Choose audit"));
                }
                Scope::Site => {
                    forms::pick(
                        ui,
                        t("Wybierz obiekt", "Choose site"),
                        &mut req.site,
                        idx.sites.iter().map(|s| (s.as_str(), s.as_str())),
                        None,
                        ui.available_width(),
                    );
                }
                Scope::Dates => {
                    ui.columns(2, |cols| {
                        forms::date_box(&mut cols[0], t("Od", "From"), &mut req.begin, en);
                        forms::date_box(&mut cols[1], t("Do", "To"), &mut req.end, en);
                    });
                    hint(ui, t(
                        "Włącznie, UTC. Data zmiany aktywa lub obserwacji wpisu.",
                        "Inclusive UTC dates. Asset modification or entry observation time.",
                    ));
                }
                Scope::Selected | Scope::Filter | Scope::Register => {
                    let n = match req.scope {
                        Scope::Selected => req.ids.len(),
                        Scope::Filter => req.filtered.len(),
                        _ if req.section == "asset" => idx.assets.len(),
                        _ => idx.count(&req.section),
                    };
                    hint(ui, format!("{}   /   {n}", inspect::category(&req.section, en)));
                }
                _ => {}
            }
            if req.format.csv() {
                csv_controls(ui, &mut req.csv, en)
            }
            if is_table && req.section == "asset" && !req.columns.is_empty() && bound == "asset" {
                ui.horizontal_wrapped(|ui| {
                    if tab(ui, req.visible, t("Widoczne kolumny", "Visible columns")).clicked() {
                        req.visible = true
                    }
                    if tab(ui, !req.visible, t("Wszystkie kolumny", "All columns")).clicked() {
                        req.visible = false
                    }
                    hint(ui, t(
                        "UUID i metadane zawsze w zestawie.",
                        "UUID and revision metadata always included.",
                    ));
                });
            }
            let mut valid = true;
            if req.format != Format::Package || !req.protect {
                pass.clear();
                again.clear();
            }
            if req.format == Format::Package {
                hint(ui, t(
                    "Cały projekt zapisuje się jako .nexora. Wybór z powiązanymi danymi i manifestem jako .nexora-part.",
                    "A complete project uses .nexora. A selection with dependencies and a manifest uses .nexora-part.",
                ));
                check(ui, &mut req.anonymous, t(
                    "Anonimizuj układ i usuń szczegóły",
                    "Anonymise layout and remove details",
                ));
                if req.anonymous {
                    message(ui, Tone::Note, t(
                        "Zostaną zastępcze UUID i nazwy, pozycje oraz potwierdzone tory jako schemat. Układ może nadal identyfikować obiekt. Bez źródeł, historii, załączników i raportów.",
                        "Only replacement UUIDs and names, positions and confirmed paths as a schematic. A layout may still identify a site. Sources, history, attachments and reports are omitted.",
                    ));
                }
                if key.protected() {
                    badge(ui, Tone::Good, t("Zachowaj szyfrowanie projektu", "Keep project encryption"));
                } else {
                    if check(ui, &mut req.protect, t("Zabezpiecz pakiet hasłem", "Protect package with a password")).changed() {
                        pass.clear();
                        again.clear();
                    }
                    if req.protect {
                        ui.columns(2, |cols| {
                            pass.input(
                                &mut cols[0],
                                t("Hasło pakietu", "Package password"),
                                t("Od 15 znaków", "At least 15 characters"),
                                t,
                            );
                            again.input(&mut cols[1], t("Powtórz hasło", "Repeat password"), "", t);
                        });
                        valid = pass.confirms(&again);
                        if !valid {
                            error(ui, pass.feedback(t));
                        }
                    }
                }
            } else if is_table {
                hint(ui, t(
                    "Jeden rejestr z UUID. Do przeniesienia dowodów i historii użyj pakietu.",
                    "A single register with UUIDs. Use a package to transfer evidence and history.",
                ));
            } else {
                hint(ui, t(
                    "Tabele zawierają odnośniki UUID i metadane załączników. Dołączony słownik pól.",
                    "Linked tables with UUIDs, attachment metadata and a data dictionary.",
                ));
            }
            hr(ui);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled_ui(!revision_mismatch && valid && app.running.is_none(), |ui| {
                        main_button(ui, I::Eye, t("Podgląd eksportu", "Preview export"))
                    })
                    .inner
                    .clicked()
                {
                    let req = req.clone();
                    let p = p.clone();
                    let key = key.clone();
                    let password = pass.take();
                    again.clear();
                    app.work(
                        Job::Export,
                        t("Sprawdzanie zakresu", "Reviewing scope"),
                        true,
                        move |job| req.prepare(&p, &key, &job, password),
                        |app, package| app.export_preview(package),
                    );
                }
                if app.running.is_some() {
                    ui.spinner();
                }
                flat(ui, t("Anuluj", "Cancel")).clicked()
            })
            .inner
        }))
    }
    fn export_preview(&mut self, prepared: Prepared) {
        let en = self.en();
        let t = self.tr();
        let content = Arc::new(prepared);
        let secure = matches!(&content.payload,Payload::Package(_,_,key)if key.protected());
        let mut allow = secure;
        let tag = if content.full {
            t("Cały projekt", "Whole project")
        } else {
            t("Wybór", "Selection")
        };
        let mut path = self.output_path(&content.base, content.suffix);
        let mut view = preview::Sample::default();
        self.popup(Layer::new(
            t("Podgląd eksportu", "Preview export"),
            if content.titles.is_empty() {
                621.
            } else {
                754.
            },
            move |app, ui| {
                heading(ui, format!("{}    /    .{}", tag, content.suffix));
                summary(ui, &content.counts, en);
                if let Payload::Tables(tables, format, csv, ..) = &content.payload {
                    view.show(app, ui, &content, tables, *format, *csv);
                } else if content.counts.bytes > 0 {
                    hint(
                        ui,
                        format!(
                            "{}   {:.2} MiB",
                            t("Dokumenty i pliki", "Documents and files"),
                            content.counts.bytes as f64 / 1048576.
                        ),
                    );
                }
                path_ui(app, ui, &mut path, content.suffix);
                if secure {
                    badge(ui, Tone::Good, t("Szyfrowanie aktywne", "Encrypted"));
                } else {
                    check(
                        ui,
                        &mut allow,
                        t(
                            "Zatwierdzam zapis jawnego pliku w tej lokalizacji",
                            "I approve saving an unencrypted file here",
                        ),
                    );
                }
                hr(ui);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled_ui(allow && app.running.is_none(), |ui| {
                            main_button(ui, I::Export, t("Zapisz eksport", "Save export"))
                        })
                        .inner
                        .clicked()
                    {
                        let data = content.clone();
                        let dest = path.clone();
                        app.work(
                            Job::Export,
                            t("Zapisywanie pliku", "Saving file"),
                            true,
                            move |job| {
                                data.write(&dest, &job)?;
                                Ok(dest)
                            },
                            |app, dest| {
                                app.dialog.pop();
                                app.dialog.pop();
                                app.export_success(&dest)
                            },
                        );
                    }
                    if app.running.is_some() {
                        ui.spinner();
                    }
                    flat(ui, t("Wstecz", "Back")).clicked()
                })
                .inner
            },
        ))
    }
    pub(super) fn output_path(&self, name: &str, ext: &str) -> PathBuf {
        let base = self
            .probe
            .as_ref()
            .map(|q| q.path.join("Outputs"))
            .unwrap_or_else(|| self.session.as_ref().unwrap().file.folders.reports.clone());
        base.join(format!("{}.{}", settings::safe_name(name), ext))
    }
    pub(super) fn export_success(&mut self, path: &Path) {
        let t = self.tr();
        let path = path.to_owned();
        self.popup(Layer::new(
            t("Zapisano plik", "File saved"),
            488.,
            move |app, ui| {
                message(ui, Tone::Good, &path.display().to_string());
                ui.horizontal_wrapped(|ui| {
                    if main_button(ui, I::Check, t("Gotowe", "Done")).clicked() {
                        return true;
                    }
                    if btn(ui, I::Folder, t("Otwórz folder", "Open folder")).clicked()
                        && !app.testing()
                        && let Some(dir) = path.parent()
                        && let Err(e) = system::open_folder(dir)
                    {
                        app.fail(e)
                    }
                    false
                })
                .inner
            },
        ))
    }

    pub(super) fn save_document(
        &mut self,
        base: &str,
        ext: &'static str,
        summary: String,
        make: impl Fn(&Token) -> Result<Arc<Vec<u8>>> + Send + Sync + 'static,
    ) {
        self.guarded_document(base, ext, summary, make, None)
    }
    fn guarded_document(
        &mut self,
        base: &str,
        ext: &'static str,
        summary: String,
        make: impl Fn(&Token) -> Result<Arc<Vec<u8>>> + Send + Sync + 'static,
        review: Option<Review>,
    ) {
        let t = self.tr();
        let mut path = self.output_path(base, ext);
        let make = Arc::new(make);
        let mut accepted = false;
        self.popup(Layer::new(
            t("Zapis dokumentu", "Save document"),
            518.,
            move |app, ui| {
                if let Some(review) = review
                    && !review.current(app, ui)
                {
                    return flat(ui, t("Zamknij", "Close")).clicked();
                }
                wrap(ui, &summary);
                path_ui(app, ui, &mut path, ext);
                check(
                    ui,
                    &mut accepted,
                    t(
                        "Zatwierdzam zapis jawnego pliku w tej lokalizacji",
                        "I approve saving an unencrypted file here",
                    ),
                );
                if ui
                    .add_enabled_ui(accepted && app.running.is_none(), |ui| {
                        main_button(ui, I::Save, t("Zapisz plik", "Save file"))
                    })
                    .inner
                    .clicked()
                {
                    let dest = path.clone();
                    let operation = make.clone();
                    app.work(
                        Job::Export,
                        t("Zapis dokumentu", "Saving document"),
                        true,
                        move |job| {
                            job.check()?;
                            let body = operation(&job)?;
                            job.check()?;
                            storage::atomic_bytes(&dest, &body, false)?;
                            Ok(dest)
                        },
                        |app, dest| {
                            app.dialog.pop();
                            app.export_success(&dest)
                        },
                    );
                }
                if app.running.is_some() {
                    ui.spinner();
                }
                false
            },
        ))
    }
}
