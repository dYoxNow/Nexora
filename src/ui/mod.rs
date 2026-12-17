//! Windows review workspace. Only saved files and explicit synthetic DEMO data enter here.
mod map;
mod reviews;
mod state;
mod table;
use crate::{
    baseline::Baseline,
    classify::Review,
    diff::{Changes, diff},
    domain::iso,
    model::{Host, HostClass, Scan},
    reports::{self, offline::Report},
    sources::offline::SECTIONS,
    store::Store,
    topology::offline::{Layout, Map, View},
};
use anyhow::{Context as _, Result, ensure};
use eframe::egui::{
    self, Button, CentralPanel, Color32 as C, FontFamily, FontId, Frame, Key, Margin, Panel,
    RichText as Text, ScrollArea, TextStyle, Ui, vec2,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;

const SEA: C = C::from_rgb(0, 115, 113);
const NAVY: C = C::from_rgb(14, 36, 55);
const PALE: C = C::from_rgb(210, 228, 237);
const HIGHLIGHT: C = C::from_rgb(94, 232, 212);
const AMBER: C = C::from_rgb(255, 209, 128);

fn configure(ctx: &egui::Context, mode: usize) {
    let mut defs = egui::FontDefinitions::empty();
    for (name, data) in [
        ("Lato", reports::REGULAR),
        ("Bold", reports::BOLD),
        (
            "JetBrains",
            include_bytes!("../../assets/JetBrainsMono-Regular.ttf").as_slice(),
        ),
        ("Unicode", reports::fallback_ttf()),
    ] {
        defs.font_data
            .insert(name.into(), Arc::new(egui::FontData::from_static(data)));
    }
    for (family, name) in [
        (FontFamily::Proportional, "Lato"),
        (FontFamily::Monospace, "JetBrains"),
        (FontFamily::Name("Bold".into()), "Bold"),
    ] {
        defs.families
            .insert(family, vec![name.into(), "Unicode".into()]);
    }
    ctx.set_fonts(defs);
    ctx.set_theme(if mode == 1 {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    });
    for side in [egui::Theme::Light, egui::Theme::Dark] {
        let dark = side == egui::Theme::Dark;
        ctx.style_mut_of(side, |s| {
            let bold = |pt| FontId::new(pt, FontFamily::Name("Bold".into()));
            s.text_styles = [
                (TextStyle::Small, FontId::proportional(12.)),
                (TextStyle::Body, FontId::proportional(13.5)),
                (TextStyle::Monospace, FontId::monospace(13.)),
                (TextStyle::Button, bold(13.5)),
                (TextStyle::Heading, bold(23.)),
            ]
            .into();
            s.spacing.item_spacing = vec2(8., 7.);
            s.spacing.button_padding = vec2(11., 6.);
            s.spacing.interact_size = vec2(30., 28.);
            s.visuals = if dark {
                egui::Visuals::dark()
            } else {
                egui::Visuals::light()
            };
            s.visuals.panel_fill = if dark {
                C::from_rgb(19, 31, 43)
            } else if mode == 2 {
                C::WHITE
            } else {
                C::from_rgb(245, 248, 250)
            };
            s.visuals.override_text_color = Some(if dark {
                C::WHITE
            } else if mode == 2 {
                C::BLACK
            } else {
                NAVY
            });
            s.visuals.selection.bg_fill = if mode == 2 {
                C::YELLOW
            } else if dark {
                C::from_rgb(22, 80, 85)
            } else {
                C::from_rgb(197, 235, 229)
            };
            if mode == 2 {
                s.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.5, C::BLACK);
            }
        });
    }
}
fn primary(label: &str) -> Button<'_> {
    Button::new(Text::new(label).color(C::WHITE).strong())
        .fill(SEA)
        .min_size(vec2(90., 32.))
}
#[derive(Default)]
struct Project {
    db: Option<Store>,
    site: String,
    path: PathBuf,
    reviews: Vec<Review>,
    versions: Vec<Baseline>,
}
type Job = (Arc<AtomicBool>, crossbeam_channel::Receiver<Result<Scan>>);
struct App {
    project: Project,
    site: String,
    message: String,
    operator: String,
    section: &'static str,
    legacy: Option<PathBuf>,
    job: Option<Job>,
    pending: Option<Review>,
    page: usize,
    current: usize,
    previous: Option<usize>,
    rows: Vec<table::Row>,
    map: Map,
    delta: Changes,
    history: Vec<Changes>,
    deviations: Changes,
    query: String,
    class: Option<HostClass>,
    descending: bool,
    group: bool,
    draft: Option<Host>,
    view: View,
    layout: Layout,
    pins: BTreeMap<Uuid, [f32; 2]>,
    note: String,
    exclude: BTreeSet<Uuid>,
    template: bool,
    editing_template: bool,
    focus_search: bool,
    mode: usize,
    collapsed: bool,
    settings: bool,
    help: bool,
}
impl Default for App {
    fn default() -> Self {
        Self {
            project: Default::default(),
            site: String::new(),
            message: String::new(),
            operator: String::new(),
            section: "arp",
            legacy: None,
            job: None,
            pending: None,
            page: 0,
            current: 0,
            previous: None,
            rows: vec![],
            map: Default::default(),
            delta: Default::default(),
            history: vec![],
            deviations: Default::default(),
            query: String::new(),
            class: None,
            descending: false,
            group: false,
            draft: None,
            view: View::L3,
            layout: Layout::Layered,
            pins: Default::default(),
            note: String::new(),
            exclude: Default::default(),
            template: false,
            editing_template: false,
            focus_search: false,
            mode: 0,
            collapsed: false,
            settings: false,
            help: false,
        }
    }
}
impl App {
    fn action(&mut self, operation: impl FnOnce(&mut Self) -> Result<()>) {
        if let Err(e) = operation(self) {
            self.message = format!("{e:#}");
        }
    }
    fn stop(&self) {
        if let Some((flag, _)) = &self.job {
            flag.store(true, Ordering::Release);
        }
    }
    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            if self.job.is_some() {
                self.stop()
            } else {
                self.draft = None;
                self.settings = false;
                self.help = false;
            }
        }
        if self.job.is_some() {
            return;
        }
        let ctrl = |k| ctx.input(|i| i.modifiers.command && i.key_pressed(k));
        for (page, key) in [Key::Num1, Key::Num2, Key::Num3, Key::Num4]
            .into_iter()
            .enumerate()
        {
            if ctrl(key) {
                self.page = page;
            }
        }
        if ctrl(Key::F) {
            self.page = 1;
            self.focus_search = true;
        }
        if ctrl(Key::E) && !self.project.reviews.is_empty() {
            self.action(Self::csv);
        }
        if ctx.input(|i| i.key_pressed(Key::F5)) && self.pending.is_none() {
            self.action(Self::import);
        }
    }
    fn file_buttons(&mut self, ui: &mut Ui) {
        ui.add_enabled_ui(self.job.is_none() && self.pending.is_none(), |ui| {
            if ui.button("Nowy").clicked() {
                self.action(|s| s.create(None));
            }
            if ui.button("Otwórz").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("Nexora", &["nexora"])
                    .pick_file()
            {
                self.action(|s| s.open(path));
            }
        });
        if self.project.db.is_some() && self.job.is_none() && ui.button("Zapisz kopię").clicked() {
            self.action(Self::copy_project);
        }
    }
    fn source_button(&mut self, ui: &mut Ui) {
        if self.job.is_some() {
            ui.spinner();
            if ui.button("Zatrzymaj   Esc").clicked() {
                self.stop();
            }
        } else {
            let text = if self.project.db.is_none() || self.project.simulated() {
                "Otwórz DEMO   F5"
            } else {
                "Importuj plik   F5"
            };
            if ui
                .add_enabled(
                    !self.project.locked() && self.pending.is_none(),
                    primary(text),
                )
                .clicked()
            {
                self.action(Self::import);
            }
        }
    }
    fn shell(&mut self, root: &mut Ui) {
        let ctx = root.ctx().clone();
        self.action(|s| s.poll(&ctx));
        self.shortcuts(&ctx);
        Panel::top("bar")
            .exact_size(62.)
            .frame(
                Frame::new()
                    .fill(NAVY)
                    .inner_margin(Margin::symmetric(16, 10)),
            )
            .show(root, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.label(Text::new("NEXORA").size(21.).strong().color(C::WHITE));
                    ui.label(
                        Text::new("2.0   /   OFFLINE")
                            .size(11.)
                            .strong()
                            .color(HIGHLIGHT),
                    );
                    ui.add_space(13.);
                    let demo = self.project.simulated();
                    let site = if self.project.site.is_empty() {
                        "Bez projektu"
                    } else {
                        &self.project.site
                    };
                    ui.vertical(|ui| {
                        ui.set_width(230.);
                        ui.add(
                            egui::Label::new(
                                Text::new(site)
                                    .color(if demo { AMBER } else { C::WHITE })
                                    .size(16.),
                            )
                            .truncate(),
                        )
                        .on_hover_text(site);
                        ui.label(
                            Text::new(if demo {
                                "Dane przykładowe · bez zapisu"
                            } else {
                                self.project
                                    .path
                                    .file_name()
                                    .and_then(|f| f.to_str())
                                    .unwrap_or("Pliki lokalne")
                            })
                            .size(11.)
                            .color(PALE),
                        );
                    });
                    if let Some(r) = self.project.reviews.get(self.current) {
                        let detail =
                            format!("{}   ·   {}", r.scan.profile, r.scan.ranges.join(", "));
                        ui.add_sized(
                            [220., 24.],
                            egui::Label::new(Text::new(&detail).color(PALE)).truncate(),
                        )
                        .on_hover_text(detail);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.page != 0 || self.project.db.is_some() {
                            if self.page != 0 && !self.project.simulated() {
                                self.source_button(ui);
                            }
                            self.file_buttons(ui);
                        }
                    });
                });
            });
        Panel::bottom("status")
            .exact_size(34.)
            .frame(
                Frame::new()
                    .fill(NAVY)
                    .inner_margin(Margin::symmetric(16, 7)),
            )
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    let r = self.project.reviews.get(self.current);
                    let state = if self.pending.is_some() {
                        "●  Błąd zapisu"
                    } else if self.project.locked() {
                        "●  Tylko odczyt"
                    } else if self.project.db.is_some() {
                        "●  Zapisano"
                    } else {
                        "●  Offline"
                    };
                    ui.label(Text::new(state).color(if self.pending.is_some() {
                        AMBER
                    } else {
                        HIGHLIGHT
                    }));
                    if let Some(r) = r {
                        ui.label(
                            Text::new(format!(
                                "   {} hostów    /    {}    /    0 pakietów/s",
                                r.hosts.len(),
                                iso(r.scan.started)
                            ))
                            .color(PALE),
                        );
                    }
                    ui.add(egui::Label::new(Text::new(&self.message).color(AMBER)).truncate())
                        .on_hover_text(&self.message);
                });
            });
        let small = self.collapsed || ctx.content_rect().width() < 1090. || self.draft.is_some();
        Panel::left("nav")
            .exact_size(if small { 61. } else { 161. })
            .resizable(false)
            .frame(Frame::new().fill(NAVY).inner_margin(9))
            .show(root, |ui| {
                if ui
                    .add(
                        Button::new(
                            Text::new(if small { "☰" } else { "☰   Nawigacja" }).color(PALE),
                        )
                        .frame(false),
                    )
                    .clicked()
                {
                    self.collapsed = !self.collapsed;
                }
                ui.add_space(23.);
                for (i, (icon, title)) in [
                    ("◎", "Skan"),
                    ("▤", "Hosty"),
                    ("◇", "Mapa"),
                    ("◷", "Przeglądy"),
                ]
                .into_iter()
                .enumerate()
                {
                    let active = i == self.page;
                    let label = if small {
                        icon.to_owned()
                    } else {
                        format!("{icon}    {title}")
                    };
                    if ui
                        .add_sized(
                            [ui.available_width(), 42.],
                            Button::new(Text::new(label).size(16.).color(if active {
                                C::WHITE
                            } else {
                                PALE
                            }))
                            .fill(if active { SEA } else { NAVY }),
                        )
                        .on_hover_text(format!("{title}   Ctrl+{}", i + 1))
                        .clicked()
                    {
                        self.page = i;
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                    for (icon, name, flag) in [
                        ("?", "Pomoc", &mut self.help),
                        ("⚙", "Ustawienia", &mut self.settings),
                    ] {
                        if ui
                            .add(
                                Button::new(Text::new(if small { icon } else { name }).color(PALE))
                                    .frame(false),
                            )
                            .on_hover_text(name)
                            .clicked()
                        {
                            *flag = true;
                        }
                    }
                });
            });
        if self.draft.is_some() {
            Panel::right("host")
                .exact_size(345.)
                .resizable(true)
                .show(root, |ui| self.detail(ui));
        }
        CentralPanel::default().frame(Frame::new().fill(ctx.global_style().visuals.panel_fill).inner_margin(18)).show(root,|ui|{
            if self.pending.is_some(){ui.colored_label(C::RED,"Nie zapisano przeglądu. Wybierz „Zapisz kopię” na innym dysku.");}
            if let Some(path)=self.legacy.clone(){
                ui.label("Projekt Nexora 1.x. Zaimportuj hosty do nowego pliku lub użyj wersji archiwalnej.");
                if ui.button("Importuj do nowego projektu").clicked(){self.action(|s|s.create(Some(path)));}
                if ui.button("Anuluj").clicked(){self.legacy=None;}
            }
            if self.page==0 {self.start(ui);}
            else if self.project.reviews.is_empty(){ui.heading("Brak przeglądów");ui.label("Otwórz projekt lub przejdź do widoku Skan, aby wczytać dane.");}
            else {match self.page{1=>self.hosts(ui),2=>self.map_panel(ui),_=>self.reviews(ui)}}
        });
        self.windows(&ctx);
    }
    fn start(&mut self, ui: &mut Ui) {
        ui.add_space(12.);
        ui.heading("Przegląd sieci");
        ui.label("Analiza plików lokalnych   ·   Bez wysyłania pakietów");
        ui.add_space(18.);
        let width = (ui.available_width() - 8.).max(230.);
        ui.columns(2, |columns| {
            let ui = &mut columns[0];
            Frame::group(ui.style())
                .inner_margin(20)
                .corner_radius(10)
                .show(ui, |ui| {
                    ui.set_min_width((width / 2. - 44.).max(140.));
                    ui.set_min_height(153.);
                    ui.strong("PROJEKT   /   .nexora");
                    ui.add_space(5.);
                    ui.label("Zacznij nowy przegląd lub wróć do historii obiektu.");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.site)
                            .hint_text("Nazwa nowego obiektu")
                            .desired_width(ui.available_width()),
                    );
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        ui.add_enabled_ui(self.job.is_none() && self.pending.is_none(), |ui| {
                            if ui.add(primary("Utwórz projekt")).clicked() {
                                self.action(|s| s.create(None));
                            }
                            if ui.button("Otwórz plik…").clicked()
                                && let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Nexora", &["nexora"])
                                    .pick_file()
                            {
                                self.action(|s| s.open(path));
                            }
                        });
                    });
                });
            let ui = &mut columns[1];
            Frame::new()
                .inner_margin(20)
                .corner_radius(10)
                .fill(NAVY)
                .show(ui, |ui| {
                    ui.set_min_width((width / 2. - 44.).max(140.));
                    ui.set_min_height(153.);
                    ui.label(
                        Text::new("DEMO   /   DANE PRZYKŁADOWE")
                            .color(HIGHLIGHT)
                            .strong(),
                    );
                    ui.add_space(5.);
                    ui.label(
                        Text::new("28 urządzeń    ·    2 przeglądy")
                            .size(21.)
                            .color(C::WHITE),
                    );
                    ui.label(
                        Text::new(
                            "Porównaj zmiany IP, firmware i usług. Dane pozostają w pamięci.",
                        )
                        .color(PALE),
                    );
                    ui.add_space(6.);
                    if ui
                        .add_enabled(
                            self.job.is_none() && self.pending.is_none(),
                            primary("Otwórz DEMO"),
                        )
                        .clicked()
                    {
                        self.action(Self::show_demo);
                    }
                });
        });
        ui.add_space(22.);
        ui.heading("Import danych");
        ui.separator();
        if self.project.db.is_none() {
            ui.label("Aby dodać plik, utwórz lub otwórz projekt.");
        } else {
            ui.label(format!(
                "Nowy przegląd zostanie zapisany w projekcie „{}”.",
                self.project.site
            ));
        }
        ui.add_space(5.);
        for (format, text) in [
            (
                "CSV  /  XLSX",
                "Adresy urządzeń i tabele przełączników. Nazwa arkusza lub kolumna section wskazuje typ danych.",
            ),
            (
                "PCAP / PCAPNG",
                "Adresy, sąsiedzi, VLAN i rozpoznane protokoły. Treść pakietów pozostaje poza projektem.",
            ),
        ] {
            ui.horizontal_wrapped(|ui| {
                ui.add_sized(
                    [138., 24.],
                    egui::Label::new(Text::new(format).monospace().strong()),
                );
                ui.label(text);
            });
        }
        ui.add_space(8.);
        ui.add_enabled_ui(self.project.db.is_some(), |ui| {
            ui.horizontal(|ui| {
                ui.label("Sekcja dla tabeli bez oznaczeń");
                egui::ComboBox::from_id_salt("section")
                    .selected_text(self.section)
                    .show_ui(ui, |ui| {
                        for name in SECTIONS {
                            ui.selectable_value(&mut self.section, name, name);
                        }
                    });
                if self.project.db.is_some() {
                    self.source_button(ui);
                }
            });
        });
        if self.job.is_some() {
            ui.add(
                egui::ProgressBar::new(0.)
                    .animate(true)
                    .text("Odczyt i sprawdzanie danych…"),
            );
        }
        if let Some(r) = self.project.reviews.get(self.current) {
            ui.add_space(18.);
            ui.heading("To stanowisko");
            ui.label(format!(
                "Karta w danych   {}     IP   {}",
                table::known(&r.scan.iface_name),
                table::known(&r.scan.local_ip)
            ));
            ui.label(format!(
                "Zakres   {}     Profil   {}",
                table::known(&r.scan.ranges.join(", ")),
                table::known(&r.scan.profile)
            ));
            ui.horizontal_wrapped(|ui| {
                for c in HostClass::ALL {
                    let count = r.hosts.iter().filter(|h| h.class == c).count();
                    ui.label(format!("{}   {count}     ", c.label_pl()));
                }
            });
        }
    }
    fn windows(&mut self, ctx: &egui::Context) {
        egui::Window::new("Ustawienia")
            .open(&mut self.settings)
            .show(ctx, |ui| {
                ui.label("Wygląd");
                ui.horizontal(|ui| {
                    for (i, name) in ["Jasny", "Ciemny", "Wysoki kontrast"]
                        .into_iter()
                        .enumerate()
                    {
                        if ui.selectable_value(&mut self.mode, i, name).changed() {
                            configure(ctx, i);
                        }
                    }
                });
                ui.label("Wykonawca raportu");
                ui.text_edit_singleline(&mut self.operator);
                ui.separator();
                ui.label(format!(
                    "Nexora {}   ·   Windows x64",
                    env!("CARGO_PKG_VERSION")
                ));
                if ui.button("Zapisz licencje i wykaz składników").clicked() {
                    self.message = crate::notices::Notices::read()
                        .and_then(|n| n.archive(|| Ok(())))
                        .and_then(|bytes| state::save_file("Nexora-licencje.zip", &bytes))
                        .unwrap_or_else(|e| e.to_string());
                }
            });
        egui::Window::new("Pomoc")
            .open(&mut self.help)
            .show(ctx, |ui| {
                ui.label("1. Utwórz projekt lub otwórz DEMO.");
                ui.label("2. Wybierz sekcję i plik z danymi. Każdy import tworzy przegląd.");
                ui.label("3. Kliknij host, by zobaczyć jego źródła i historię.");
                ui.label("4. W Przeglądach wybierz daty, wzorzec lub raport.");
                ui.separator();
                ui.label("F5   Import lub DEMO      Esc   Zatrzymaj      Ctrl+1–4   Widoki");
                ui.label("Ctrl+F   Szukaj      Ctrl+E   Eksport widocznych hostów");
            });
    }
}
impl eframe::App for App {
    fn ui(&mut self, root: &mut Ui, _: &mut eframe::Frame) {
        self.shell(root)
    }
}
pub fn run(opening: Option<PathBuf>) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1320., 740.])
            .with_min_inner_size([1000., 600.])
            .with_app_id("Nexora"),
        centered: true,
        persist_window: false,
        ..Default::default()
    };
    #[cfg(feature = "dx12")]
    let options = {
        let mut options = options;
        options.renderer = eframe::Renderer::Wgpu;
        let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle();
        setup.instance_descriptor.backends = wgpu::Backends::DX12;
        options.wgpu_options.wgpu_setup = eframe::egui_wgpu::WgpuSetup::CreateNew(setup);
        options
    };
    eframe::run_native(
        "Nexora 2.0",
        options,
        Box::new(move |cc| {
            configure(&cc.egui_ctx, 0);
            let mut app = App::default();
            if let Some(path) = opening {
                app.action(|s| s.open(path));
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_views_render_at_minimum_size_and_preserve_project_isolation() -> Result<()> {
        let ctx = egui::Context::default();
        let mut app = App::default();
        app.show_demo()?;
        assert!(app.project.db.is_none());
        assert_eq!(app.rows.len(), 29);
        assert_eq!(app.delta.changed.len(), 3);
        assert_eq!(
            app.project.reviews[0]
                .hosts
                .iter()
                .filter(|h| h.class == HostClass::Ot)
                .count(),
            8
        );
        assert_eq!(
            app.project.reviews[0]
                .hosts
                .iter()
                .filter(|h| h.class == HostClass::Cctv)
                .count(),
            11
        );
        for mode in 0..3 {
            configure(&ctx, mode);
            app.mode = mode;
            for page in [0, 1, 2, 3, 2, 1] {
                app.page = page;
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            vec2(1366., 768.),
                        )),
                        ..Default::default()
                    },
                    |ui| app.shell(ui),
                );
                output.textures_delta.clear();
                assert!(!output.shapes.is_empty());
                if page == 2 {
                    app.view = View::L2;
                }
                if page == 3 {
                    app.draft = Some(app.rows[0].h.clone());
                }
            }
        }
        let d = tempfile::tempdir()?;
        let path = d.path().join("real.nexora");
        drop(Store::create(&path, "Test")?);
        app.open(path)?;
        assert!(app.rows.is_empty() && app.draft.is_none() && !app.project.simulated());
        Ok(())
    }
    #[test]
    fn large_review_virtualizes_and_searches_all_addresses() {
        let mut a = App::default();
        let mut s = Scan::new(1, crate::model::ScanStatus::Import);
        for n in 0..5000 {
            s.observations.push(crate::model::Observation {
                host_id: Uuid::new_v4(),
                key: crate::model::ObservationKey::Ip,
                source: crate::model::Source::Table,
                value: format!("192.0.{}.{}", n / 250, n % 250 + 1),
                at: 1,
            });
        }
        a.replace(Project {
            reviews: vec![Review::new(s, &[])],
            ..Default::default()
        });
        assert_eq!(a.rows[1].fields[1], "192.0.0.2");
        assert_eq!(a.rows.len(), 5000);
        let ctx = egui::Context::default();
        configure(&ctx, 0);
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1366., 768.),
                )),
                ..Default::default()
            },
            |ui| a.shell(ui),
        );
        output.textures_delta.clear();
        assert!(output.shapes.len() < 2000);
    }
}
