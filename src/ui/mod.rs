mod hosts;
mod map;
mod prefs;
mod reviews;
mod scan;
mod state;
mod theme;
use crate::{
    baseline::Baseline,
    classify::Review,
    diff::Changes,
    domain::{Adapter, local},
    model::{Host, Scan},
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

#[derive(Default, Clone, Copy)]
struct Dirty {
    site: bool,
    host: bool,
    settings: bool,
}

impl Dirty {
    fn any(self) -> bool {
        self.site || self.host || self.settings
    }
}

struct App {
    mode: Mode,
    p: Palette,
    project: Project,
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
    descending: bool,
    draft: Option<Host>,
    view: View,
    layout: Layout,
    pins: BTreeMap<Uuid, [f32; 2]>,
    focus_search: bool,
    wide: bool,
    settings: bool,
    help: bool,
    cards: Vec<Adapter>,
    card: usize,
    range: String,
    /// Zakres jako dwa adresy „od–do” zamiast prefiksu z maską.
    span: bool,
    range_from: String,
    range_to: String,
    preset: scan::Preset,
    profile: Profile,
    custom: crate::scan::rate::Limits,
    listen: bool,
    ot: OtOptions,
    ot_ports: BTreeMap<String, String>,
    assume_up: bool,
    ports: String,
    snmp: bool,
    community: String,
    full_tcp: Option<std::net::IpAddr>,
    egress: bool,
    live: Option<scan::Live>,
    last: Option<scan::Summary>,
    term: scan::Terminal,
    autosave: bool,
    dirty: Dirty,
    edited: Option<std::time::Instant>,
    saved_at: Option<String>,
    last_dir: Option<PathBuf>,
    /// Karta sieciowa zapamiętana z poprzedniego uruchomienia.
    preferred_card: Option<String>,
    saved_prefs: String,
    host_edits: BTreeMap<Uuid, Host>,
    shown: Option<Uuid>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            mode: Mode::Dark,
            p: Mode::Dark.palette(),
            project: Project::default(),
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
            descending: false,
            draft: None,
            view: View::L3,
            layout: Layout::Layered,
            pins: BTreeMap::new(),
            focus_search: false,
            wide: true,
            settings: false,
            help: false,
            cards: vec![],
            card: 0,
            range: String::new(),
            span: false,
            range_from: String::new(),
            range_to: String::new(),
            preset: scan::Preset::Ot,
            profile: Profile::OtSafe,
            custom: Profile::OtSafe.limits(),
            listen: false,
            ot: OtOptions::default(),
            ot_ports: BTreeMap::new(),
            assume_up: false,
            ports: scan::port_list(Profile::OtSafe),
            snmp: true,
            community: "public".into(),
            full_tcp: None,
            egress: false,
            live: None,
            last: None,
            term: scan::Terminal::default(),
            autosave: true,
            dirty: Dirty::default(),
            edited: None,
            saved_at: None,
            last_dir: None,
            preferred_card: None,
            saved_prefs: String::new(),
            host_edits: BTreeMap::new(),
            shown: None,
        }
    }
}

const PAGES: [(theme::Icon, &str); 3] = [
    (theme::Icon::Scan, "Skan"),
    (theme::Icon::Map, "Sieć"),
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
        for (page, key) in [Key::Num1, Key::Num2, Key::Num3].into_iter().enumerate() {
            if ctrl(key) {
                self.page = page;
            }
        }
        if ctrl(Key::F) {
            self.page = 1;
            self.focus_search = true;
        }
        if ctrl(Key::S) && self.job.is_none() {
            self.action(Self::save_project);
        }
        if ctrl(Key::E) && !self.project.reviews.is_empty() && self.can_export() {
            self.action(Self::csv);
        }
        if ctx.input(|i| i.key_pressed(Key::F5)) && !self.busy() && self.can_scan().is_ok() {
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

    /// Górny pasek: edytowalna nazwa obiektu, przycisk Skanuj, postęp i akcje projektu.
    fn header(&mut self, ui: &mut Ui) {
        let p = self.p;
        let height = ui.available_height();
        ui.horizontal_centered(|ui| {
            let full = ui.available_width();
            let compact = full < 1060.;
            ui.spacing_mut().item_spacing.x = 12.;
            if self.scan_button(ui).clicked() {
                if self.live.is_some() {
                    self.stop_all();
                } else {
                    self.action(Self::start_scan);
                }
            }
            ui.spacing_mut().item_spacing.x = 10.;
            let locked = self.project.locked();
            let font = bold(18.);
            let shown = if self.project.site.is_empty() {
                "Nowy obiekt"
            } else {
                &self.project.site
            };
            let text_w = ui
                .painter()
                .layout_no_wrap(shown.to_owned(), font.clone(), p.text)
                .size()
                .x;
            let name_w = (text_w + 34.).clamp(150., if compact { 220. } else { 320. });
            let name = Frame::new()
                .corner_radius(8)
                .inner_margin(Margin::symmetric(6, 0))
                .show(ui, |ui| {
                    ui.add_enabled(
                        !locked,
                        egui::TextEdit::singleline(&mut self.project.site)
                            .id_salt("site-name")
                            .font(font)
                            .text_color(p.text)
                            .frame(Frame::NONE)
                            .char_limit(120)
                            .desired_width(name_w)
                            .min_size(egui::vec2(0., theme::FIELD_H))
                            .margin(Margin::ZERO)
                            .align(egui::Align2::LEFT_CENTER)
                            .hint_text(Text::new("Nowy obiekt").font(bold(18.)).color(p.muted)),
                    )
                })
                .inner;
            let focused = name.has_focus();
            let hovered = name.hovered();
            let line = egui::Rect::from_min_max(
                egui::pos2(name.rect.left(), name.rect.center().y + 13.),
                egui::pos2(name.rect.right(), name.rect.center().y + 14.5),
            );
            if focused || hovered {
                ui.painter()
                    .rect_filled(line, 1., if focused { p.accent } else { p.border });
            }
            let name = name.on_hover_text("Nazwa obiektu. Kliknij, aby zmienić.");
            if name.changed() {
                self.touch(|d| d.site = true);
            }
            if name.lost_focus() && self.project.site.trim().is_empty() {
                self.project.site = self
                    .project
                    .path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
            }
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                ui.set_height(height);
                self.project_actions(ui, compact);
            });
        });
    }

    fn scan_button(&mut self, ui: &mut Ui) -> egui::Response {
        let p = self.p;
        let running = self.live.is_some();
        let ready = self.can_scan();
        let enabled = running || ready.is_ok();
        let label = if running { "Zatrzymaj" } else { "Skanuj" };
        let galley = ui
            .painter()
            .layout_no_wrap(label.to_owned(), bold(14.), p.accent_text);
        let size = vec2(galley.size().x + 50., theme::BUTTON_H);
        let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
        let hovered = response.hovered() && enabled;
        let (fill, fg, stroke) = if !enabled {
            (p.raised, p.muted, p.border)
        } else if running {
            (
                if hovered {
                    p.accent.gamma_multiply(0.25)
                } else {
                    C::TRANSPARENT
                },
                p.accent,
                p.accent,
            )
        } else {
            (
                if hovered {
                    p.accent.gamma_multiply(0.85)
                } else {
                    p.accent
                },
                p.accent_text,
                p.accent,
            )
        };
        let r = rect.height() / 2.;
        ui.painter().rect(
            rect,
            r,
            fill,
            Stroke::new(1.5, stroke),
            egui::StrokeKind::Inside,
        );
        let icon = egui::pos2(rect.left() + 21., rect.center().y);
        if running {
            ui.painter()
                .rect_filled(egui::Rect::from_center_size(icon, vec2(10., 10.)), 2., fg);
        } else {
            ui.painter().add(egui::Shape::convex_polygon(
                vec![
                    icon + vec2(-4., -6.),
                    icon + vec2(7., 0.),
                    icon + vec2(-4., 6.),
                ],
                fg,
                Stroke::NONE,
            ));
        }
        let text = galley.size();
        ui.painter().galley(
            egui::pos2(rect.left() + 34., rect.center().y - text.y / 2.),
            ui.painter().layout_no_wrap(label.to_owned(), bold(14.), fg),
            fg,
        );
        let response = match (&ready, running) {
            (_, true) => response.on_hover_text("Esc zatrzymuje skan w ciągu sekundy."),
            (Ok(()), false) => response.on_hover_text("F5"),
            (Err(why), false) => response.on_hover_text(why.as_str()),
        };
        if enabled {
            response.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            response
        }
    }

    /// Ułamek i opis do paska postępu w nagłówku.
    fn progress_state(&self) -> (Option<f32>, String) {
        if let Some(l) = &self.live {
            let open: usize = l.found.iter().map(|f| f.open.len()).sum();
            return (
                Some(l.overall()),
                format!(
                    "{}  ·  {:.0}%  ·  {} hostów  ·  {} portów  ·  {} s",
                    l.phase_label(),
                    l.overall() * 100.,
                    l.found.len(),
                    open,
                    l.started.elapsed().as_secs()
                ),
            );
        }
        if self.job.is_some() {
            return (None, "Odczyt pliku…".into());
        }
        if let Some(s) = &self.last {
            return (
                Some(if s.status == crate::model::ScanStatus::Complete {
                    1.
                } else {
                    0.
                }),
                format!(
                    "{}  ·  {} hostów  ·  {} otwartych portów  ·  {} s",
                    scan::status_text(s.status),
                    s.hosts,
                    s.open,
                    s.seconds
                ),
            );
        }
        let text = match self.can_scan() {
            Ok(()) => format!(
                "Gotowy  ·  {}  ·  profil {}",
                if self.range.trim().is_empty() {
                    "brak zakresu"
                } else {
                    self.range.trim()
                },
                self.preset.label()
            ),
            Err(why) => why,
        };
        (Some(0.), text)
    }

    fn project_actions(&mut self, ui: &mut Ui, compact: bool) {
        let p = self.p;
        let idle = self.job.is_none() && self.live.is_none() && self.pending.is_none();
        let saved = self.project.db.is_some();
        ui.add_enabled_ui(idle, |ui| {
            let menu = ui.menu_button(Text::new("Projekt  ▾").color(p.text), |ui| {
                ui.set_min_width(200.);
                if ui.button("Nowy projekt…").clicked() {
                    self.action(|s| s.create(None));
                    ui.close();
                }
                if ui.button("Otwórz…").clicked() {
                    self.action(Self::open_dialog);
                    ui.close();
                }
                if ui
                    .add_enabled(saved, Button::new("Zapisz kopię…"))
                    .clicked()
                {
                    self.action(Self::copy_project);
                    ui.close();
                }
            });
            menu.response.on_hover_text("Nowy, Otwórz, Zapisz kopię");
            let dirty = self.dirty.any() && saved;
            let label = if !saved {
                "Zapisz projekt"
            } else if dirty {
                "Zapisz"
            } else {
                "Zapisano"
            };
            let button = if !saved && !self.project.reviews.is_empty() || dirty {
                primary(&p, label)
            } else {
                ghost(&p, label)
            };
            if ui
                .add_enabled(!saved || dirty, button)
                .on_hover_text("Ctrl+S")
                .clicked()
            {
                self.action(Self::save_project);
            }
            let mut on = self.autosave && saved;
            let response = ui
                .add_enabled_ui(saved && !self.project.locked(), |ui| {
                    let toggle = theme::toggle(&p, ui, &mut on);
                    ui.label(
                        Text::new(if compact { "Auto" } else { "Autozapis" })
                            .color(if saved { p.text } else { p.muted }),
                    );
                    toggle
                })
                .inner;
            let response = if saved {
                response.on_hover_text(
                    "Zmiany nazwy, opisów hostów i ustawień skanu zapisują się same 1,5 s po edycji. Wyniki skanów zapisują się zawsze od razu.",
                )
            } else {
                response.on_disabled_hover_text(
                    "Autozapis będzie dostępny po pierwszym zapisaniu projektu na dysk.",
                )
            };
            if response.changed() && saved {
                self.set_autosave(on);
            }
        });
    }

    fn rail(&mut self, ui: &mut Ui, wide: bool) {
        let p = self.p;
        ui.add_space(4.);
        ui.horizontal(|ui| {
            let (r, resp) = ui.allocate_exact_size(vec2(48., 40.), egui::Sense::click());
            let mark = egui::Rect::from_center_size(r.center(), vec2(30., 30.));
            theme::paint_mark(ui.painter(), mark, p.text, p.rail);
            if resp
                .on_hover_text(if wide { "Zwiń menu" } else { "Rozwiń menu" })
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                self.wide = !self.wide;
            }
            if wide {
                ui.add_space(-6.);
                theme::wordmark(ui, &p);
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

    /// Dolny pasek: stan pracy, karta, plik projektu, ostatni przegląd i komunikaty.
    fn status(&mut self, ui: &mut Ui) {
        let p = self.p;
        let item = |ui: &mut Ui, dot: Option<C>, text: &str, color: C| {
            if let Some(dot) = dot {
                let (r, _) = ui.allocate_exact_size(vec2(10., 16.), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 4., dot);
            }
            ui.add(egui::Label::new(Text::new(text).size(13.).color(color)).truncate())
        };
        let sep = |ui: &mut Ui| {
            let (r, _) = ui.allocate_exact_size(vec2(1., 16.), egui::Sense::hover());
            ui.painter().rect_filled(r, 0., p.border);
        };
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 10.;
            let width = ui.available_width();
            let (dot, text) = if let Some(live) = &self.live {
                (
                    p.good,
                    format!(
                        "Skanowanie  ·  {}  ·  {:.0} pakietów/s",
                        self.progress_state().1,
                        live.rate
                    ),
                )
            } else if self.job.is_some() {
                (p.accent2, "Odczyt pliku…".into())
            } else {
                (p.muted, "Gotowy".into())
            };
            item(ui, Some(dot), &text, p.text);
            if let Some(card) = self.cards.get(self.card) {
                sep(ui);
                let ip = crate::scan::plan::source_prefix(card)
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "brak IPv4".into());
                let color = if card.active() { p.good } else { p.warn };
                item(ui, Some(color), &format!("{}  ·  {ip}", card.name), p.text)
                    .on_hover_text(&card.description);
            }
            sep(ui);
            let file = self
                .project
                .path
                .file_name()
                .map(|f| f.to_string_lossy().to_string());
            let (dot, text) = if self.pending.is_some() {
                (p.bad, "Błąd zapisu".to_owned())
            } else if self.project.locked() {
                (p.warn, "Tylko do odczytu".to_owned())
            } else if let Some(file) = file {
                if self.dirty.any() {
                    (p.warn, format!("{file}  ·  niezapisane zmiany"))
                } else if let (true, Some(t)) = (self.autosave, &self.saved_at) {
                    (
                        p.good,
                        format!("{file}  ·  autozapis {}", t.get(11..16).unwrap_or(t)),
                    )
                } else {
                    (p.good, file)
                }
            } else if self.project.reviews.is_empty() {
                (p.muted, "Projekt niezapisany".to_owned())
            } else {
                (p.warn, "Wyniki niezapisane".to_owned())
            };
            item(ui, Some(dot), &text, p.text)
                .on_hover_text(self.project.path.display().to_string());
            if width > 1150.
                && let Some(r) = self.project.reviews.get(self.current)
            {
                sep(ui);
                item(
                    ui,
                    None,
                    &format!(
                        "{} hostów  ·  przegląd {}",
                        r.hosts.len(),
                        local(r.scan.started)
                    ),
                    p.muted,
                );
            }
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                if !self.message.is_empty() {
                    if ui
                        .add(Button::new(Text::new("✕").size(13.).color(p.muted)).frame(false))
                        .on_hover_text("Ukryj komunikat")
                        .clicked()
                    {
                        self.message.clear();
                    }
                    let good =
                        self.message.starts_with("Zapisano") || self.message.starts_with("Dodano");
                    ui.add(
                        egui::Label::new(Text::new(&self.message).size(13.).color(if good {
                            p.accent2
                        } else {
                            p.warn
                        }))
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
        let shown = self.draft.as_ref().map(|h| h.id);
        if shown != self.shown {
            if let Some(h) = self.shown.and_then(|id| self.host_edits.get(&id)).cloned() {
                self.apply_host(&h);
            }
            self.shown = shown;
        }
        self.autosave_tick(&ctx);
        self.save_prefs();
        let p = self.p;
        let screen = ctx.content_rect().width();
        let wide = self.wide && screen >= 1280. && self.draft.is_none();
        Panel::left("rail")
            .exact_size(if wide { 200. } else { 72. })
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(p.rail)
                    .stroke(Stroke::new(1., p.border))
                    .inner_margin(Margin::symmetric(12, 14)),
            )
            .show(root, |ui| self.rail(ui, wide));
        Panel::top("header")
            .exact_size(60.)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1., p.border))
                    .inner_margin(Margin::symmetric(18, 0)),
            )
            .show(root, |ui| self.header(ui));
        Panel::bottom("status")
            .exact_size(34.)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1., p.border))
                    .inner_margin(Margin::symmetric(16, 0)),
            )
            .show(root, |ui| self.status(ui));
        if self.draft.is_some() {
            let max = (screen * 0.42).max(360.);
            Panel::right("host")
                .resizable(true)
                .default_size(400.)
                .size_range(340.0..=max.min(640.))
                .frame(
                    Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1., p.border))
                        .inner_margin(Margin::symmetric(18, 16)),
                )
                .show(root, |ui| self.detail(ui));
        }
        CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(22, 18)))
            .show(root, |ui| {
                theme::backdrop(ui, ui.max_rect().expand2(vec2(22., 18.)), &p);
                if self.pending.is_some() {
                    card(&p).fill(p.bad.gamma_multiply(0.15)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(Text::new("Nie zapisano przeglądu. Wybierz „Projekt → Zapisz kopię” na innym dysku.").color(p.bad));
                    });
                    ui.add_space(10.);
                }
                if let Some(path) = self.legacy.clone() {
                    card(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(Text::new("Projekt z Nexora Scan 1.x").font(bold(15.)));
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
                    1 => self.network(ui),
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
            if self.busy() {
                ui.label(Text::new("Skan w toku").font(bold(22.)));
                ui.label(
                    Text::new("Wyniki pojawią się tutaj po zakończeniu. Postęp widać w terminalu.")
                        .color(p.muted),
                );
            } else {
                ui.label(Text::new("Brak wyników").font(bold(22.)));
                ui.label(Text::new("Uruchom skan albo otwórz zapisany projekt.").color(p.muted));
            }
            ui.add_space(10.);
            if ui.add(primary(&p, "Przejdź do widoku Skan")).clicked() {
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
                        .min_size(egui::vec2(0., theme::FIELD_H))
                        .desired_width(380.)
                        .hint_text("Imię i nazwisko lub firma"),
                );
                ui.add_space(10.);
                caption(&p, ui, "Logo firmy w raporcie");
                ui.horizontal(|ui| {
                    // Tylko sprawdzenie pliku: dekodowanie co klatkę byłoby zbyt kosztowne.
                    let logo = state::logo_path();
                    let text = match &logo {
                        Some(path) => format!(
                            "Ustawione · {}",
                            path.file_name().unwrap_or_default().to_string_lossy()
                        ),
                        None => "Brak · PNG albo JPEG na stronie tytułowej".into(),
                    };
                    ui.label(Text::new(text).color(p.muted));
                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                        if logo.is_some() && ui.add(ghost(&p, "Usuń")).clicked() {
                            self.action(Self::remove_logo);
                        }
                        if ui.add(ghost(&p, "Wybierz plik…")).clicked() {
                            self.action(Self::pick_logo);
                        }
                    });
                });
                ui.add_space(10.);
                ui.separator();
                ui.label(
                    Text::new(format!(
                        "Nexora Scan {}  ·  Windows x64",
                        env!("CARGO_PKG_VERSION")
                    ))
                    .color(p.muted),
                );
                if ui.add(ghost(&p, "Zapisz licencje składników")).clicked() {
                    let archive =
                        crate::notices::Notices::read().and_then(|n| n.archive(|| Ok(())));
                    self.action(|s| s.export("nexora-scan-licencje", "zip", &archive?));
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
                    "Wpisz nazwę obiektu w górnym pasku i wybierz kartę sieciową podłączoną do badanej sieci.",
                    "Sprawdź zakres i profil. Profil OT ogranicza ruch do 20 pakietów/s.",
                    "Kliknij Skanuj w górnym pasku. Terminal w widoku Skan pokazuje każdy krok, Esc zatrzymuje skan.",
                    "Widok Sieć łączy listę hostów z podsieciami i połączeniami L2. Przeglądy pokazują zmiany.",
                    "Zapisz projekt (Ctrl+S). Od tej chwili możesz włączyć autozapis.",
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
                    ("Ctrl+1–3", "Widoki"),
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
            .with_app_id("nexora-scan")
            .with_icon(Arc::new(egui::IconData {
                rgba: crate::reports::mark::rgba(64),
                width: 64,
                height: 64,
            })),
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
        "Nexora Scan",
        options,
        Box::new(move |cc| {
            let mut app = App::default();
            app.load_prefs();
            // Zapisany zakres nie jest pusty, więc karty trzeba wczytać od razu.
            app.action(App::load_cards);
            theme::configure(&cc.egui_ctx, app.mode);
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
