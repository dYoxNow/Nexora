//! Offline reader for software notices and the complete dependency manifest.
use super::*;
use crate::notices::Notices;

#[derive(Default)]
pub(super) struct State {
    catalog: Option<Arc<Notices>>,
    pending: Option<u64>,
    error: bool,
    query: String,
    page: usize,
    role: usize,
}
fn mode(t: Lang, key: &str) -> &'static str {
    match key {
        "linked" => t("Biblioteki", "Libraries"),
        "build" => t("Budowanie", "Build only"),
        "resource" => t("Zasoby", "Resources"),
        "native" => t("Kod natywny", "Native code"),
        _ => t("Wszystkie", "All"),
    }
}
const ROLES: [&str; 5] = ["", "linked", "native", "resource", "build"];
impl App {
    pub(super) fn licenses(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let c = colors(ui);
        surface(ui, 17, |ui| {
            ui.horizontal_wrapped(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(34., 34.), Sense::hover());
                logo(ui.painter(), r);
                heading(ui, "Nexora");
                badge(ui, Tone::Neutral, env!("CARGO_PKG_VERSION"));
                badge(ui, Tone::Blue, "Windows x64");
                if small(ui, I::Folder, t("Folder aplikacji", "Application folder")).clicked()
                    && !self.testing()
                    && let Some(path) = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(Path::to_owned))
                    && let Err(e) = system::open_folder(&path)
                {
                    self.fail(e)
                }
            });
            key_value(ui, t("Grafika", "Renderer"), &self.renderer);
            key_value(
                ui,
                t("Ustawienia komputera", "Local settings"),
                &self.machine.display().to_string(),
            );
            hint(
                ui,
                t(
                    "Nmap i Npcap są odrębnymi produktami. Odczyt metadanych i import XML nie wymagają ich dystrybucji. Obowiązują warunki właścicieli.",
                    "Nmap and Npcap are independent products. Reading metadata and importing XML do not require bundling them. Their respective terms apply.",
                ),
            );
        });
        gap(ui, 9.);
        surface(ui, 17, |ui| {
            heading(ui, t("Licencje i pochodzenie", "Licensing and origin"));
            let Some(data) = self.notices.catalog.clone() else {
                if self.notices.error {
                    message(
                        ui,
                        Tone::Bad,
                        t(
                            "Nie udało się odczytać wykazu. Sprawdź integralność pliku EXE i sumę SHA-256.",
                            "Unable to read the notices. Check the executable and its SHA-256 digest.",
                        ),
                    );
                    if small(ui, I::Refresh, t("Ponów", "Retry")).clicked() {
                        self.notices.error = false
                    }
                    return;
                }
                if self.notices.pending != Some(self.serial) {
                    self.notices.pending = Some(self.serial);
                    self.post(Lane::Read, Notices::read, |app, result| {
                        app.notices.pending = None;
                        match result {
                            Ok(book) => app.notices.catalog = Some(Arc::new(book)),
                            Err(_) => app.notices.error = true,
                        }
                    });
                }
                ui.spinner();
                return;
            };
            hint(
                ui,
                format!(
                    "{}  ·  {} {}  ·  {} {}",
                    t("Wbudowany wykaz offline", "Embedded offline catalog"),
                    data.components.len(),
                    t("składników", "components"),
                    data.texts.len(),
                    t("tekstów", "texts")
                ),
            );
            ui.horizontal_wrapped(|ui| {
                if small(ui, I::Sheet, t("Wykaz autorów", "Acknowledgements")).clicked() {
                    self.read_notice("THIRD_PARTY_NOTICES", data.notices.clone())
                }
                if small(ui, I::Database, "SBOM  /  CycloneDX").clicked() {
                    self.read_notice("SBOM  /  CycloneDX 1.6", data.display_bom.clone())
                }
                if small(ui, I::Export, t("Zapisz komplet ZIP", "Save all as ZIP")).clicked() {
                    self.zip_notices(data.clone())
                }
            });
            hr(ui);
            let w = ui.available_width();
            let state = &mut self.notices;
            if search(
                ui,
                &mut state.query,
                t("Nazwa, wersja lub licencja", "Name, version or license"),
                w.min(500.),
            )
            .changed()
            {
                state.page = 0
            }
            ui.horizontal_wrapped(|ui| {
                for (i, role) in ROLES.iter().enumerate() {
                    if tab(ui, state.role == i, mode(t, role)).clicked() {
                        state.role = i;
                        state.page = 0
                    }
                }
            });
            let q = state.query.trim().to_lowercase();
            let items: Vec<_> = data
                .components
                .iter()
                .enumerate()
                .filter(|(_, component)| {
                    (state.role == 0 || component.mode == ROLES[state.role])
                        && (q.is_empty()
                            || component.id.to_lowercase().contains(&q)
                            || component.license.to_lowercase().contains(&q))
                })
                .collect();
            const PER_PAGE: usize = 16;
            if items.is_empty() {
                message(
                    ui,
                    Tone::Neutral,
                    t(
                        "Brak wyników. Zmień filtr lub wyszukiwany tekst.",
                        "No matches. Change the filter or search term.",
                    ),
                );
                return;
            }
            let pages = items.len().div_ceil(PER_PAGE);
            if pages > 1 {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled_ui(state.page > 0, |ui| {
                            small(ui, I::Left, t("Poprzednie", "Previous"))
                        })
                        .inner
                        .clicked()
                    {
                        state.page -= 1
                    }
                    hint(
                        ui,
                        format!(
                            "{} / {}   ·   {} {}",
                            state.page + 1,
                            pages,
                            items.len(),
                            t("pozycji", "entries")
                        ),
                    );
                    if ui
                        .add_enabled_ui(state.page + 1 < pages, |ui| {
                            small(ui, I::Right, t("Następne", "Next"))
                        })
                        .inner
                        .clicked()
                    {
                        state.page += 1
                    }
                });
            }
            let mut chosen = None;
            for &(i, component) in items.iter().skip(state.page * PER_PAGE).take(PER_PAGE) {
                let title = format!("{}  ·  {}", component.name, component.version);
                let r = row(ui, 48., &title, false);
                if r.clicked() {
                    chosen = Some(i)
                }
                if ui.is_rect_visible(r.rect) {
                    let at = r.rect.left_center();
                    let width = r.rect.width();
                    text(
                        ui.painter(),
                        at + vec2(8., -10.),
                        &title,
                        bold(14.),
                        c.ink,
                        width - 46.,
                    );
                    text(
                        ui.painter(),
                        at + vec2(8., 10.),
                        &format!("{}  ·  {}", mode(t, &component.mode), component.license),
                        font(13.),
                        c.dim,
                        width - 46.,
                    );
                    icon(
                        ui.painter(),
                        I::Right,
                        r.rect.right_center() - vec2(16., 0.),
                        16.,
                        c.dim,
                    );
                }
            }
            if let Some(i) = chosen {
                self.notice_component(data, i)
            }
        });
    }
    fn zip_notices(&mut self, data: Arc<Notices>) {
        let t = self.tr();
        let name = format!(
            "Licenses-{}-{}.zip",
            env!("CARGO_PKG_VERSION"),
            data.backend
        );
        let path = if let Some(test) = &self.probe {
            Some(test.path.join("Outputs").join(name))
        } else {
            rfd::FileDialog::new()
                .set_title(t("Zapisz licencje i SBOM", "Save licenses and SBOM"))
                .add_filter("ZIP", &["zip"])
                .set_file_name(name)
                .save_file()
        };
        if let Some(path) = path {
            let path = path.with_extension("zip");
            self.work(
                Job::Export,
                t("Zapis licencji", "Saving licenses"),
                true,
                move |token| {
                    let bytes = data.archive(|| token.check())?;
                    token.check()?;
                    storage::atomic_bytes(&path, &bytes, false)?;
                    Ok(path)
                },
                |app, dest| app.export_success(&dest),
            );
        }
    }
    fn notice_component(&mut self, data: Arc<Notices>, i: usize) {
        let component = &data.components[i];
        let title = format!("{}  ·  {}", component.name, component.version);
        self.popup(Layer::new(title, 632., move |app, ui| {
            let t = app.tr();
            let c = &data.components[i];
            badge(ui, Tone::Blue, mode(t, &c.mode));
            heading(ui, &c.license);
            if !c.note.is_empty() {
                wrap(ui, &c.note);
            }
            key_value(ui, t("Źródło", "Source"), &c.source);
            key_value(ui, &format!("SHA-256 · {}", c.origin), &c.digest);
            hr(ui);
            overline(
                ui,
                t(
                    "Teksty i informacje o autorach",
                    "Notices and acknowledgements",
                ),
            );
            for part in &c.texts {
                if link(ui, &part.name).clicked() {
                    app.read_notice(&part.name, data.texts[&part.sha].clone())
                }
                if part.url != c.source {
                    hint(ui, &part.url);
                }
            }
            false
        }));
    }
    fn read_notice(&mut self, title: &str, body: Arc<str>) {
        let mut page = 0usize;
        let mut offsets = vec![0];
        while let Some(&start) = offsets.last()
            && start < body.len()
        {
            let end = body.floor_char_boundary((start + 4600).min(body.len()));
            let cut = if end < body.len() {
                body[start..end]
                    .rfind('\n')
                    .filter(|n| *n > 1600)
                    .map(|pos| start + pos + 1)
                    .unwrap_or(end)
            } else {
                end
            };
            offsets.push(cut);
        }
        let count = offsets.len() - 1;
        self.popup(Layer::new(title, 848., move |app, ui| {
            let t = app.tr();
            ui.horizontal_wrapped(|ui| {
                if count > 1 {
                    if ui
                        .add_enabled_ui(page > 0, |ui| {
                            small(ui, I::Left, t("Poprzednia część", "Previous part"))
                        })
                        .inner
                        .clicked()
                    {
                        page -= 1
                    }
                    hint(ui, format!("{} / {}", page + 1, count));
                    if ui
                        .add_enabled_ui(page + 1 < count, |ui| {
                            small(ui, I::Right, t("Następna część", "Next part"))
                        })
                        .inner
                        .clicked()
                    {
                        page += 1
                    }
                }
                if small(ui, I::Copy, t("Kopiuj całość", "Copy full text")).clicked()
                    && !app.testing()
                {
                    ui.ctx().copy_text(body.to_string());
                }
            });
            hr(ui);
            ui.add(
                egui::Label::new(
                    RichText::new(&body[offsets[page]..offsets[page + 1]])
                        .font(font(14.))
                        .color(colors(ui).ink),
                )
                .wrap()
                .selectable(true),
            );
            false
        }))
    }
}
