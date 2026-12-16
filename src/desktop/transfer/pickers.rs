//! Selection metadata is local to the import dialog. A change to the path,
//! worksheet, separator or input digest invalidates the relevant choices.
use super::*;
use sources::{capture::InterfaceKey, tables};
use std::sync::mpsc::{self, Receiver};

#[derive(Default)]
struct Description {
    digest: String,
    interfaces: Vec<(InterfaceKey, u64)>,
    sheets: Vec<String>,
    columns: Vec<String>,
    tab: String,
    separator: Option<u8>,
    n: usize,
    warning: String,
}
impl Description {
    fn read(file: &Path, m: Mapping, pcap: bool, token: &Token) -> Result<Self> {
        ensure!(
            !system::is_remote(file),
            "Przenieś plik do lokalnego folderu."
        );
        let input = Zeroizing::new(sources::stabilized(file)?);
        let mut me = Self {
            digest: hash(&input),
            tab: m.sheet.clone(),
            separator: m.separator,
            ..Default::default()
        };
        token.check()?;
        if pcap {
            me.interfaces = capture::Analysis::directory(&input[..], || token.control.cancelled())?;
        } else {
            let name = file_name(file);
            if feed::extension(&name) == "xlsx" {
                me.sheets = tables::sheet_names(&input)?;
            }
            token.check()?;
            match feed::raw_table(&name, &input, &m) {
                Ok(table) => {
                    me.columns = table.keys;
                    me.n = table.rows.len();
                }
                Err(e) if !me.sheets.is_empty() => me.warning = e.to_string(),
                Err(e) => return Err(e),
            }
        }
        token.check()?;
        Ok(me)
    }
}
#[derive(Default)]
pub(super) struct Choices {
    file: Option<PathBuf>,
    data: Description,
    reply: Option<Receiver<Description>>,
    slot: String,
}
impl Choices {
    pub(super) fn refresh(&mut self, req: &mut Request) {
        let file = if req.files.len() == 1 {
            req.files.first().cloned()
        } else {
            None
        };
        if self.file != file {
            self.file = file;
            self.reply = None;
            self.data = Description::default();
            req.expected.clear();
            req.mapping.interfaces.clear();
            req.force_select = false;
            self.slot.clear();
        }
        if let Some(rx) = &self.reply {
            match rx.try_recv() {
                Ok(data) => {
                    req.expected = data.digest.clone();
                    self.data = data;
                    self.reply = None;
                    if !self.data.interfaces.is_empty() {
                        req.force_select = true;
                        req.mapping
                            .interfaces
                            .retain(|v| self.data.interfaces.iter().any(|(i, _)| i == v))
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => self.reply = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
    }
    fn load(&mut self, app: &mut App, m: &Mapping, pcap: bool) {
        let Some(file) = self.file.clone() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        let mapping = m.clone();
        if app.work(
            Job::Import,
            (app.tr())("Odczyt struktury", "Reading file structure"),
            true,
            move |job| Description::read(&file, mapping, pcap, &job),
            move |_, data| {
                let _ = tx.send(data);
            },
        ) {
            self.reply = Some(rx);
        }
    }
    pub(super) fn capture(&mut self, app: &mut App, ui: &mut Ui, req: &mut Request) -> bool {
        let t = app.tr();
        let mut load = false;
        if self.file.is_none() {
            hint(
                ui,
                t(
                    "Aby wybrać interfejsy, otwórz pojedynczy zapis. Import grupowy uwzględni wszystkie punkty osobno.",
                    "Select a single capture to choose interfaces. Batch import includes every observation point separately.",
                ),
            );
            return !req.force_select;
        }
        ui.horizontal_wrapped(|ui| {
            load = ui
                .add_enabled_ui(app.running.is_none(), |ui| {
                    small(ui, I::Layers, t("Odczytaj interfejsy", "Read interfaces"))
                })
                .inner
                .clicked();
            let scoped = t(
                "Ogranicz do wskazanych interfejsów",
                "Limit to selected interfaces",
            );
            if check(ui, &mut req.force_select, scoped).changed() {
                if !req.force_select {
                    req.mapping.interfaces.clear()
                } else if self.data.interfaces.is_empty() {
                    load = true
                }
            }
        });
        if load {
            self.load(app, &req.mapping, true)
        }
        if !req.force_select {
            hint(
                ui,
                t(
                    "Wszystkie interfejsy w osobnych oknach obserwacji.",
                    "All interfaces in separate observation windows.",
                ),
            );
            return self.reply.is_none();
        }
        hint(
            ui,
            t(
                "Sekcje od 1, numery interfejsów od 0 w każdej sekcji. Wybierz co najmniej jeden punkt.",
                "Section numbers start at 1. Interface numbers restart at 0 per section. Select at least one observation point.",
            ),
        );
        let items = &mut req.mapping.interfaces;
        if self.data.interfaces.is_empty() {
            for i in items.iter() {
                hint(ui, format!("{} / {}  {}", i.section, i.interface, i.label));
            }
        } else {
            ScrollArea::vertical()
                .id_salt("pcap-selection")
                .max_height(143.)
                .show_rows(ui, 25., self.data.interfaces.len(), |ui, range| {
                    for n in range {
                        let (i, count) = &self.data.interfaces[n];
                        let label = format!(
                            "{} / {}    {}   •   DLT {}    •   {}  {}",
                            i.section,
                            i.interface,
                            clip(&i.label, 45),
                            i.link,
                            t("ramek", "frames"),
                            count
                        );
                        let mut selected = items.contains(i);
                        if check(ui, &mut selected, &label).changed() {
                            if selected {
                                items.push(i.clone());
                                items.sort_by_key(InterfaceKey::pair)
                            } else {
                                items.retain(|k| k != i)
                            }
                        }
                    }
                });
        }
        !items.is_empty() && self.reply.is_none()
    }
    pub(super) fn table(
        &mut self,
        app: &mut App,
        ui: &mut Ui,
        m: &mut Mapping,
        extra: &mut String,
        target: &mut String,
    ) {
        let Some(file) = self.file.as_deref() else {
            return;
        };
        if !matches!(
            feed::extension(&file_name(file)).as_str(),
            "xlsx" | "csv" | "tsv" | "txt" | "json" | "xml"
        ) {
            return;
        }
        let t = app.tr();
        let mut load = false;
        ui.horizontal_wrapped(|ui| {
            load = ui
                .add_enabled_ui(app.running.is_none(), |ui| {
                    small(
                        ui,
                        I::Columns,
                        t("Odczytaj arkusze i kolumny", "Read sheets and columns"),
                    )
                })
                .inner
                .clicked();
            if !self.data.sheets.is_empty() {
                let name = t("Wybierz arkusz", "Choose worksheet");
                let current = if m.sheet.is_empty() {
                    self.data.sheets[0].as_str()
                } else {
                    &m.sheet
                };
                let b = egui::ComboBox::from_id_salt(name)
                    .width(201.)
                    .truncate()
                    .selected_text(current)
                    .show_ui(ui, |ui| {
                        for s in &self.data.sheets {
                            if forms::select(ui, name, &mut m.sheet, s.clone(), s) {
                                load = true;
                            }
                        }
                    })
                    .response;
                control(&b, name);
            }
        });
        if load {
            self.slot.clear();
            self.load(app, m, false)
        }
        if self.data.tab != m.sheet || self.data.separator != m.separator {
            return;
        }
        if !self.data.warning.is_empty() {
            error(ui, &self.data.warning);
        }
        if !self.data.columns.is_empty() {
            let name = t("Wybierz kolumnę", "Choose column");
            ui.horizontal_wrapped(|ui| {
                let title = if self.slot.is_empty() {
                    name
                } else {
                    &self.slot
                };
                let b = egui::ComboBox::from_id_salt(name)
                    .width(236.)
                    .truncate()
                    .selected_text(title)
                    .show_ui(ui, |ui| {
                        for col in &self.data.columns {
                            if forms::select(ui, name, &mut self.slot, col.clone(), col) {
                                extra.clone_from(col);
                                *target = m
                                    .columns
                                    .get(col)
                                    .cloned()
                                    .unwrap_or_else(|| feed::normalize(col).to_owned());
                            }
                        }
                    })
                    .response;
                control(&b, name);
                hint(
                    ui,
                    format!(
                        "{}  {}    /    {}  {}",
                        t("Kolumn", "Columns"),
                        self.data.columns.len(),
                        t("Wierszy", "Rows"),
                        self.data.n
                    ),
                );
            });
            hint(
                ui,
                t(
                    "Puste pole docelowe pomija kolumnę. Kolumny bez własnego mapowania zachowają domyślne klucze.",
                    "An empty target skips the column. Unmapped columns keep the default keys.",
                ),
            );
        }
    }
}
