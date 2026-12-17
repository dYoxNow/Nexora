mod hosts;
mod map;
mod reviews;
mod scan;
mod state;
mod theme;
use crate::{
    baseline::Baseline,
    classify::Review,
    diff::Changes,
    domain::{Adapter, local},
    model::{Host, HostClass, Scan},
    reports::{self, offline::Report},
    scan::plan::{OtOptions, Profile},
    store::Store,
    topology::offline::{Layout, Map, View},
};
use anyhow::{Context as _, Result, ensure};
use eframe::egui::{
    self, Align, Button, CentralPanel, Color32 as C, FontId, Frame, Key, Layout as Flow, Margin,
    Panel, RichText as Text, ScrollArea, Stroke, Ui, vec2,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use theme::{Mode, Palette, bold, caption, card, ghost, primary};
use uuid::Uuid;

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
    mode: Mode,
    p: Palette,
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
    rows: Vec<hosts::Row>,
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
    wide: bool,
    settings: bool,
    help: bool,
    cards: Vec<Adapter>,
    card: usize,
    range: String,
    profile: Profile,
    ot: OtOptions,
    assume_up: bool,
    confirm_large: bool,
    ports: String,
    snmp: bool,
    community: String,
    full_tcp: Option<std::net::IpAddr>,
    egress: bool,
    live: Option<scan::Live>,
    last: Option<scan::Summary>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            mode: Mode::Dark,
            p: Mode::Dark.palette(),
            project: Project::default(),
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
            map: Map::default(),
            delta: Changes::default(),
            history: vec![],
            deviations: Changes::default(),
            query: String::new(),
            class: None,
            descending: false,
            group: false,
            draft: None,
            view: View::L3,
            layout: Layout::Layered,
            pins: BTreeMap::new(),
            note: String::new(),
            exclude: BTreeSet::new(),
            template: false,
            editing_template: false,
            focus_search: false,
            wide: true,
            settings: false,
            help: false,
            cards: vec![],
            card: 0,
            range: String::new(),
            profile: Profile::OtSafe,
            ot: OtOptions::default(),
            assume_up: false,
            confirm_large: false,
            ports: String::new(),
            snmp: true,
            community: "public".into(),
            full_tcp: None,
            egress: false,
            live: None,
            last: None,
        }
    }
}

const PAGES: [(theme::Icon, &str); 4] = [
    (theme::Icon::Scan, "Skan"),
    (theme::Icon::Hosts, "Hosty"),
    (theme::Icon::Map, "Mapa"),
    (theme::Icon::Reviews, "Przeglądy"),
];

impl App {
    fn action(&mut self, operation: impl FnOnce(&mut Self) -> Result<()>) {
        if let Err(e) = operation(self) {
            self.message = format!("{e:#}");
        }
    }

    fn busy(&self) -> bool {
        self.job.is_some() || self.live.is_some()
    }

    fn set_mode(&mut self, ctx: &egui::Context, mode: Mode) {
        self.mode = mode;
        self.p = mode.palette();
        theme::configure(ctx, mode);
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            if self.busy() {
                self.stop_all();
            } else {
                self.draft = None;
                self.settings = false;
                self.help = false;
            }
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
        if ctrl(Key::S) && !self.busy() {
            self.action(Self::save_project);
        }
        if ctrl(Key::E) && !self.project.reviews.is_empty() {
            self.action(Self::csv);
        }
        if ctx.input(|i| i.key_pressed(Key::F5)) && !self.busy() {
            self.action(Self::start_scan);
        }
    }

    fn stop_all(&mut self) {
        if let Some((flag, _)) = &self.job {
            flag.store(true, Ordering::Release);
        }
        if let Some(live) = &self.live {
            live.handle.stop();
        }
    }

    fn header(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal_centered(|ui| {
            let site = if self.project.site.is_empty() {
                "Nowy obiekt"
            } else {
                &self.project.site
            };
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.;
                ui.add(egui::Label::new(Text::new(site).font(bold(18.)).color(p.text)).truncate());
                let file = self
                    .project
                    .path
                    .file_name()
                    .and_then(|f| f.to_str())
                    .map(str::to_owned);
                let (dot, text) = if self.pending.is_some() {
                    (p.bad, "Błąd zapisu".to_owned())
                } else if self.project.locked() {
                    (p.warn, "Tylko do odczytu".to_owned())
                } else if let Some(file) = file {
                    (p.good, file)
                } else if self.project.reviews.is_empty() {
                    (p.muted, "Brak pliku projektu".to_owned())
                } else {
                    (p.warn, "Niezapisane wyniki".to_owned())
                };
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(8., 14.), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 4., dot);
                    ui.label(Text::new(text).size(12.5).color(p.muted));
                });
            });
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                ui.add_enabled_ui(!self.busy() && self.pending.is_none(), |ui| {
                    let unsaved = self.project.db.is_none() && !self.project.reviews.is_empty();
                    if unsaved {
                        if ui
                            .add(primary(&p, "Zapisz projekt"))
                            .on_hover_text("Ctrl+S")
                            .clicked()
                        {
                            self.action(Self::save_project);
                        }
                    } else if self.project.db.is_some()
                        && ui.add(ghost(&p, "Zapisz kopię")).clicked()
                    {
                        self.action(Self::copy_project);
                    }
                    if ui.add(ghost(&p, "Otwórz")).clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("Nexora", &["nexora"])
                            .pick_file()
                    {
                        self.action(|s| s.open(path));
                    }
                    if ui.add(ghost(&p, "Nowy")).clicked() {
                        self.action(|s| s.create(None));
                    }
                });
                if let Some(card) = self.cards.get(self.card) {
                    let ip = crate::scan::plan::source_prefix(card)
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "brak IPv4".into());
                    let (fg, bg) = if card.active() {
                        (p.good, p.good.gamma_multiply(0.14))
                    } else {
                        (p.warn, p.warn.gamma_multiply(0.14))
                    };
                    ui.add_space(8.);
                    theme::pill(ui, &format!("{}  ·  {ip}", card.name), fg, bg)
                        .on_hover_text(&card.description);
                }
            });
        });
    }

    fn rail(&mut self, ui: &mut Ui, wide: bool) {
        let p = self.p;
        ui.add_space(6.);
        ui.horizontal(|ui| {
            let (r, resp) = ui.allocate_exact_size(vec2(48., 44.), egui::Sense::click());
            ui.painter().circle_filled(r.center(), 17., p.accent);
            ui.painter().text(
                r.center(),
                egui::Align2::CENTER_CENTER,
                "N",
                bold(18.),
                C::WHITE,
            );
            if resp
                .on_hover_text(if wide { "Zwiń menu" } else { "Rozwiń menu" })
                .clicked()
            {
                self.wide = !self.wide;
            }
            if wide {
                ui.label(Text::new("NEXORA").font(bold(17.)).color(p.text));
            }
        });
        ui.add_space(22.);
        for (i, (icon, title)) in PAGES.into_iter().enumerate() {
            if theme::icon_button(&p, ui, icon, title, i == self.page, wide)
                .on_hover_text(format!("Ctrl+{}", i + 1))
                .clicked()
            {
                self.page = i;
            }
            ui.add_space(4.);
        }
        ui.with_layout(Flow::bottom_up(Align::Min), |ui| {
            ui.add_space(6.);
            if theme::icon_button(&p, ui, theme::Icon::Help, "Pomoc", self.help, wide).clicked() {
                self.help = !self.help;
            }
            if theme::icon_button(
                &p,
                ui,
                theme::Icon::Settings,
                "Ustawienia",
                self.settings,
                wide,
            )
            .clicked()
            {
                self.settings = !self.settings;
            }
        });
    }

    fn status(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal_centered(|ui| {
            let (dot, text) = if let Some(live) = &self.live {
                (
                    p.good,
                    format!("Skanowanie  ·  {:.0} pakietów/s", live.rate),
                )
            } else if self.job.is_some() {
                (p.accent, "Odczyt pliku…".into())
            } else {
                (p.muted, "Gotowy".into())
            };
            let (r, _) = ui.allocate_exact_size(vec2(10., 14.), egui::Sense::hover());
            ui.painter().circle_filled(r.center(), 4., dot);
            ui.label(Text::new(text).size(12.5).color(p.muted));
            if let Some(r) = self.project.reviews.get(self.current) {
                ui.label(
                    Text::new(format!(
                        "   {} hostów   ·   ostatni przegląd {}",
                        r.hosts.len(),
                        local(r.scan.started)
                    ))
                    .size(12.5)
                    .color(p.muted),
                );
            }
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                if !self.message.is_empty() {
                    if ui
                        .add(Button::new(Text::new("✕").color(p.muted)).frame(false))
                        .clicked()
                    {
                        self.message.clear();
                    }
                    ui.add(
                        egui::Label::new(Text::new(&self.message).size(12.5).color(p.warn))
                            .truncate(),
                    )
                    .on_hover_text(&self.message);
                }
            });
        });
    }

    fn shell(&mut self, root: &mut Ui) {
        let ctx = root.ctx().clone();
        self.action(|s| s.poll(&ctx));
        self.poll_scan(&ctx);
        self.shortcuts(&ctx);
        if self.cards.is_empty() && self.range.is_empty() {
            self.action(Self::load_cards);
        }
        let p = self.p;
        let wide = self.wide && ctx.content_rect().width() >= 1180. && self.draft.is_none();
        Panel::left("rail")
            .exact_size(if wide { 212. } else { 72. })
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(p.rail)
                    .inner_margin(Margin::symmetric(12, 14)),
            )
            .show(root, |ui| self.rail(ui, wide));
        Panel::top("header")
            .exact_size(70.)
            .frame(
                Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1., p.border))
                    .inner_margin(Margin::symmetric(24, 12)),
            )
            .show(root, |ui| self.header(ui));
        Panel::bottom("status")
            .exact_size(32.)
            .frame(
                Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1., p.border))
                    .inner_margin(Margin::symmetric(20, 6)),
            )
            .show(root, |ui| self.status(ui));
        if self.draft.is_some() {
            Panel::right("host")
                .exact_size(380.)
                .resizable(false)
                .frame(
                    Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1., p.border))
                        .inner_margin(Margin::same(20)),
                )
                .show(root, |ui| self.detail(ui));
        }
        CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 22)))
            .show(root, |ui| {
                if self.pending.is_some() {
                    card(&p).fill(p.bad.gamma_multiply(0.15)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(Text::new("Nie zapisano przeglądu. Wybierz „Zapisz kopię” na innym dysku.").color(p.bad));
                    });
                    ui.add_space(10.);
                }
                if let Some(path) = self.legacy.clone() {
                    card(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(Text::new("Projekt z Nexora 1.x").font(bold(15.)));
                        ui.label(Text::new("Hosty można przenieść do nowego pliku. Oryginał pozostaje bez zmian.").color(p.muted));
                        ui.horizontal(|ui| {
                            if ui.add(primary(&p, "Importuj do nowego projektu")).clicked() {
                                self.action(|s| s.create(Some(path)));
                            }
                            if ui.add(ghost(&p, "Anuluj")).clicked() {
                                self.legacy = None;
                            }
                        });
                    });
                    ui.add_space(10.);
                }
                match self.page {
                    0 => self.scan_page(ui),
                    _ if self.project.reviews.is_empty() => self.empty(ui),
                    1 => self.hosts(ui),
                    2 => self.map_panel(ui),
                    _ => self.reviews(ui),
                }
            });
        self.windows(&ctx);
    }

    fn empty(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.add_space(ui.available_height() * 0.22);
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(56., 56.), egui::Sense::hover());
            theme::paint_icon(
                ui.painter(),
                theme::Icon::Scan,
                rect.center(),
                50.,
                p.accent,
            );
            ui.add_space(8.);
            ui.label(Text::new("Brak wyników").font(bold(22.)));
            ui.label(Text::new("Uruchom skan albo otwórz zapisany projekt.").color(p.muted));
            ui.add_space(10.);
            if ui.add(primary(&p, "Przejdź do skanu")).clicked() {
                self.page = 0;
            }
        });
    }

    fn windows(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let mut settings = self.settings;
        let mut mode = None;
        egui::Window::new(Text::new("Ustawienia").font(bold(17.)))
            .open(&mut settings)
            .collapsible(false)
            .resizable(false)
            .default_width(420.)
            .anchor(egui::Align2::CENTER_CENTER, vec2(0., 0.))
            .show(ctx, |ui| {
                caption(&p, ui, "Wygląd");
                let mut m = self.mode;
                if theme::segmented(
                    &p,
                    ui,
                    &mut m,
                    &[
                        (Mode::Dark, Mode::Dark.label()),
                        (Mode::Light, Mode::Light.label()),
                        (Mode::Contrast, Mode::Contrast.label()),
                    ],
                    380.,
                ) {
                    mode = Some(m);
                }
                ui.add_space(10.);
                caption(&p, ui, "Wykonawca raportów");
                ui.add(
                    egui::TextEdit::singleline(&mut self.operator)
                        .desired_width(380.)
                        .hint_text("Imię i nazwisko lub firma"),
                );
                ui.add_space(10.);
                caption(&p, ui, "Własna lista portów TCP");
                ui.add(
                    egui::TextEdit::singleline(&mut self.ports)
                        .desired_width(380.)
                        .hint_text("np. 22, 80, 443, 502, 8000-8010"),
                );
                ui.label(
                    Text::new("Puste pole oznacza listę profilu.")
                        .size(12.)
                        .color(p.muted),
                );
                ui.add_space(10.);
                ui.separator();
                ui.label(
                    Text::new(format!(
                        "Nexora {}  ·  Windows x64",
                        env!("CARGO_PKG_VERSION")
                    ))
                    .color(p.muted),
                );
                if ui.add(ghost(&p, "Zapisz licencje składników")).clicked() {
                    self.message = crate::notices::Notices::read()
                        .and_then(|n| n.archive(|| Ok(())))
                        .and_then(|bytes| state::save_file("Nexora-licencje.zip", &bytes))
                        .unwrap_or_else(|e| e.to_string());
                }
            });
        self.settings = settings;
        if let Some(m) = mode {
            self.set_mode(ctx, m);
        }
        egui::Window::new(Text::new("Pomoc").font(bold(17.)))
            .open(&mut self.help)
            .collapsible(false)
            .resizable(false)
            .default_width(460.)
            .anchor(egui::Align2::CENTER_CENTER, vec2(0., 0.))
            .show(ctx, |ui| {
                for (n, text) in [
                    "Wybierz kartę sieciową podłączoną do badanej sieci.",
                    "Sprawdź zakres i profil. „OT bezpieczny” ogranicza ruch do 20 pakietów/s.",
                    "Kliknij duży przycisk Skanuj. Esc zatrzymuje skan w ciągu sekundy.",
                    "Hosty, Mapa i Przeglądy pokazują wynik i zmiany od poprzedniej wizyty.",
                    "Zapisz projekt, aby porównać następny przegląd z tym.",
                ]
                .into_iter()
                .enumerate()
                {
                    ui.horizontal_wrapped(|ui| {
                        theme::pill(ui, &(n + 1).to_string(), p.accent_text, p.accent);
                        ui.label(text);
                    });
                }
                ui.separator();
                for (k, v) in [
                    ("F5", "Skanuj"),
                    ("Esc", "Zatrzymaj"),
                    ("Ctrl+1–4", "Widoki"),
                    ("Ctrl+F", "Szukaj hosta"),
                    ("Ctrl+S", "Zapisz projekt"),
                    ("Ctrl+E", "Eksport CSV"),
                ] {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [90., 22.],
                            egui::Label::new(Text::new(k).monospace().color(p.accent)),
                        );
                        ui.label(v);
                    });
                }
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
            .with_inner_size([1360., 820.])
            .with_min_inner_size([1040., 640.])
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
        "Nexora",
        options,
        Box::new(move |cc| {
            theme::configure(&cc.egui_ctx, Mode::Dark);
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
mod tests;
