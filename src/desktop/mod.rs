//! Native desktop. A worker supplies immutable read models to an immediate mode UI.
mod audits;
mod dashboard;
mod edit;
mod exports;
mod forms;
mod icons;
mod index;
mod inspect;
mod integrations;
mod inventory;
mod jobs;
mod library;
mod map;
mod notices;
mod password;
mod pickers;
mod preferences;
mod probe;
mod projects;
mod run;
mod shell;
mod skin;
mod transfer;
mod workspace;
use crate::{
    audit::{self, Control, Progress},
    catalog,
    domain::*,
    reports, sources,
    storage::{
        self, Key,
        session::{File, Session},
        settings::{self, LocalProfile, SavePlan, Settings},
    },
    system,
};
use anyhow::{Context as _, Result, bail, ensure};
use eframe::egui::{
    self, Align, Color32 as C, Context, Frame, Id as UiId, Key as K, Layout, Margin, Pos2, Rect,
    Response, RichText, ScrollArea, Sense, Stroke, StrokeKind, Ui, ViewportCommand, pos2, vec2,
};
use icons::{I, icon, logo};
use index::Index;
use jobs::{Kind as Job, Lane, Pool, Running, Token};
use probe::Probe;
use skin::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

use password::Secret;
type Body = Box<dyn FnMut(&mut App, &mut Ui) -> bool>;
type Command = Box<dyn FnOnce(&mut App)>;
struct Layer {
    key: Id,
    title: String,
    width: f32,
    body: Body,
}
impl Layer {
    fn new(
        title: impl Into<String>,
        width: f32,
        body: impl FnMut(&mut App, &mut Ui) -> bool + 'static,
    ) -> Self {
        Self {
            key: Id::new_v4(),
            title: title.into(),
            width,
            body: Box::new(body),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum Page {
    #[default]
    Projects,
    Home,
    Map,
    Assets,
    Audits,
    Reports,
    Sources,
    Integrations,
    Settings,
}
struct Alert {
    tone: Tone,
    text: String,
    since: Instant,
}
#[derive(Default)]
struct Recents {
    items: Vec<settings::Item>,
    total: usize,
    skip: usize,
    search: String,
    request: Option<(String, usize)>,
    pending: bool,
}
#[derive(Default)]
struct DeviceList {
    adapters: Arc<Vec<Adapter>>,
    issues: Vec<String>,
    nmap: Detection,
    reading: bool,
    read_at: Time,
    watched: Option<bool>,
}
struct App {
    ctx: Context,
    pool: Pool,
    machine: PathBuf,
    prefs: Settings,
    session: Option<Session>,
    idx: Arc<Index>,
    recents: Recents,
    devices: DeviceList,
    running: Option<Running>,
    background: usize,
    serial: u64,
    ready: bool,
    view: Page,
    previous: Page,
    nav_small: bool,
    dialog: Vec<Layer>,
    drawers: Vec<Layer>,
    layer_epoch: u64,
    alert: Option<Alert>,
    unsaved_at: Option<Instant>,
    last_change: Instant,
    last_commit: Option<Instant>,
    retry_at: Option<Instant>,
    options_dirty: Option<Instant>,
    options_busy: bool,
    closing: bool,
    exit: bool,
    deferred: Option<Command>,
    locked: bool,
    passwords: password::Fields,
    lock_phrase: password::Field,
    last_input: Instant,
    focused: bool,
    settings_tab: usize,
    watch_time: Instant,
    watching: bool,
    watch_signature: String,
    source_tab: usize,
    connection_tab: usize,
    owner: isize,
    file_picker: rfd::FileDialog,
    notices: notices::State,
    library: library::State,
    audits: audits::State,
    map: map::State,
    inventory: inventory::State,
    undo: Option<(u64, Arc<Project>, String)>,
    outcome: Option<audit::run::Outcome>,
    renderer: String,
    probe: Option<Probe>,
    current_folder: Option<PathBuf>,
}
impl App {
    fn new(
        cc: &eframe::CreationContext<'_>,
        machine: PathBuf,
        probe: Option<Probe>,
        opening: Option<PathBuf>,
    ) -> Result<Self> {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let owner = cc
            .window_handle()
            .ok()
            .and_then(|w| {
                if let RawWindowHandle::Win32(a) = w.as_raw() {
                    Some(a.hwnd.get())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let ctx = cc.egui_ctx.clone();
        let mut prefs = Settings::default();
        #[cfg(feature = "glow")]
        let renderer = system::gl_info(cc);
        #[cfg(feature = "dx12")]
        let renderer = cc
            .wgpu_render_state
            .as_ref()
            .map(|r| {
                let a = r.adapter.get_info();
                format!(
                    "{:?} / {} / {:?} / {} {}",
                    a.backend, a.name, a.device_type, a.driver, a.driver_info
                )
            })
            .unwrap_or_else(|| "D3D12 / wgpu".into());
        if let Some(q) = &probe {
            prefs.plan.folder = Some(q.output.join("Files"));
            prefs.zoom_pct = q.script.scale.unwrap_or(100);
            if !q.script.lang.is_empty() {
                prefs.lang = q.script.lang.clone()
            }
            if !q.script.theme.is_empty() {
                prefs.theme = q.script.theme.clone()
            }
        }
        fonts(&ctx);
        styling(&ctx, &prefs);
        let mut app = Self {
            ctx: ctx.clone(),
            pool: Pool::new(&ctx)?,
            machine,
            prefs,
            session: None,
            idx: Arc::default(),
            recents: Default::default(),
            devices: Default::default(),
            running: None,
            background: 0,
            serial: 0,
            ready: false,
            view: Page::Projects,
            previous: Page::Projects,
            nav_small: false,
            dialog: vec![],
            drawers: vec![],
            layer_epoch: 0,
            alert: None,
            unsaved_at: None,
            last_change: Instant::now(),
            last_commit: None,
            retry_at: None,
            options_dirty: None,
            options_busy: false,
            closing: false,
            exit: false,
            deferred: None,
            locked: false,
            passwords: password::Fields::default(),
            lock_phrase: password::Field::default(),
            last_input: Instant::now(),
            focused: true,
            settings_tab: 0,
            watch_time: Instant::now(),
            watching: false,
            watch_signature: String::new(),
            source_tab: 0,
            connection_tab: 0,
            owner,
            file_picker: rfd::FileDialog::new().set_parent(cc),
            notices: Default::default(),
            library: Default::default(),
            audits: Default::default(),
            map: Default::default(),
            inventory: Default::default(),
            undo: None,
            outcome: None,
            renderer,
            probe,
            current_folder: None,
        };
        app.bootstrap(opening);
        Ok(app)
    }
    fn en(&self) -> bool {
        self.prefs.lang == "en"
    }
    fn tr(&self) -> Lang {
        language(self.en())
    }
    fn data(&self) -> Arc<Project> {
        self.session.as_ref().expect("project screen").data.clone()
    }
    fn pref(&self) -> &LocalProfile {
        &self.session.as_ref().expect("project profile").profile
    }
    fn testing(&self) -> bool {
        self.probe.is_some()
    }
    fn alert(&mut self, tone: Tone, s: impl Into<String>) {
        self.alert = Some(Alert {
            tone,
            text: s.into(),
            since: Instant::now(),
        });
        self.ctx.request_repaint();
    }
    fn fail(&mut self, e: anyhow::Error) {
        let cause = storage::failure::Cause::from_error(&e);
        let s = if cause != storage::failure::Cause::Other {
            cause.hint(self.en()).to_owned()
        } else {
            catalog::safe_text(&e.to_string())
        };
        self.alert(Tone::Bad, clip(&s, 700));
    }
    fn popup(&mut self, sheet: Layer) {
        self.dialog.push(sheet);
        self.ctx.request_repaint()
    }
    fn drawer(&mut self, sheet: Layer) {
        self.drawers.push(sheet);
        self.ctx.request_repaint()
    }
    fn clear_layers(&mut self) {
        self.layer_epoch += 1;
        self.dialog.clear();
        self.drawers.clear()
    }
    fn go(&mut self, page: Page) {
        if self.view != page {
            self.previous = self.view
        }
        if page != Page::Map {
            self.map.present = false
        }
        self.view = page;
        self.clear_layers();
        self.ctx.request_repaint();
        if self.view == Page::Projects {
            self.recent_refresh()
        }
    }
    fn active(&self) -> bool {
        self.running.is_some() || self.options_busy || self.background > 0
    }
    fn back(&mut self) {
        let p = if self.session.is_none() {
            Page::Projects
        } else {
            self.previous
        };
        self.go(p)
    }
}
impl eframe::App for App {
    fn ui(&mut self, root: &mut Ui, _frame: &mut eframe::Frame) {
        let current = root.ctx().clone();
        let ctx = &current;
        if let Some(q) = &mut self.probe {
            q.begin()
        }
        while let Some(done) = self.pool.next() {
            done(self)
        }
        self.poll(ctx);
        self.shell(root);
        fit_scale(ctx, self.prefs.zoom_pct);
        let active = self.active()
            || !self.ready
            || self.options_dirty.is_some()
            || self.unsaved_at.is_some();
        if let Some(q) = &mut self.probe
            && q.end(
                ctx,
                active,
                &self.renderer,
                probe::State {
                    home: if self.view == Page::Home {
                        self.session.as_ref().map(|s| s.data.data.assets.len())
                    } else {
                        None
                    },
                    map: if self.view == Page::Map {
                        self.map.frame_state()
                    } else {
                        None
                    },
                },
            )
        {
            self.request_exit()
        }
        if self.exit {
            ctx.send_viewport_cmd(ViewportCommand::Close)
        }
    }
    fn raw_input_hook(&mut self, _: &Context, raw: &mut egui::RawInput) {
        if let Some(q) = &mut self.probe {
            q.input(raw)
        }
    }
    fn clear_color(&self, v: &egui::Visuals) -> [f32; 4] {
        theme(v.dark_mode).bg.to_normalized_gamma_f32()
    }
    fn persist_egui_memory(&self) -> bool {
        false
    }
}
fn arg<'a>(args: &'a [OsString], k: &str) -> Option<&'a Path> {
    args.windows(2)
        .find(|a| a[0] == k)
        .map(|p| Path::new(&p[1]))
}
pub fn run(args: &[OsString]) -> Result<()> {
    let qa = arg(args, "--verify-ui")
        .map(|script| {
            Probe::open(
                script,
                arg(args, "--out").context("Wskaż osobny katalog testowy.")?,
            )
        })
        .transpose()?;
    let opening = if qa.is_none() {
        arg(args, "--open")
            .or_else(|| {
                args.first().map(Path::new).filter(|p| {
                    p.extension()
                        .is_some_and(|s| s.eq_ignore_ascii_case("nexora"))
                })
            })
            .map(Path::to_owned)
    } else if let Some(q) = &qa
        && q.script.workload
    {
        let path = q.output.join("Inputs").join("Workload-DEMO.nexora");
        system::check_local_input(&path)?;
        Some(path)
    } else {
        None
    };
    ensure!(
        args.is_empty() || qa.is_some() || opening.is_some(),
        "Nieznany parametr."
    );
    let base = if let Some(test) = &qa {
        test.machine.clone()
    } else {
        system::appdata()?
    };
    let size = qa
        .as_ref()
        .and_then(|q| q.script.size)
        .unwrap_or([1280., 760.]);
    let mut viewport = egui::ViewportBuilder::default()
        .with_icon(icons::app_icon())
        .with_app_id("Nexora")
        .with_title("Nexora")
        .with_inner_size(size)
        .with_min_inner_size([430., 300.])
        .with_drag_and_drop(true);
    if qa.is_some() {
        // A regression viewport may exceed the current monitor. Never enlarge
        // or move a real user's window outside its display.
        viewport = viewport
            .with_active(false)
            .with_position([-6000., -3800.])
            .with_clamp_size_to_monitor_size(false);
    }
    let mut options = eframe::NativeOptions {
        viewport,
        centered: qa.is_none(),
        persist_window: false,
        ..Default::default()
    };
    #[cfg(feature = "glow")]
    {
        options.renderer = eframe::Renderer::Glow;
    }
    #[cfg(feature = "dx12")]
    {
        options.renderer = eframe::Renderer::Wgpu;
        options.wgpu_options.surface.desired_maximum_frame_latency = Some(1);
        let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle();
        setup.instance_descriptor.backends = wgpu::Backends::DX12;
        // A 2D screen does not benefit from reserving large general-purpose GPU heaps.
        let descriptor = Arc::clone(&setup.device_descriptor);
        setup.device_descriptor = Arc::new(move |adapter| {
            let mut d = descriptor(adapter);
            d.memory_hints = wgpu::MemoryHints::MemoryUsage;
            // D3D12 reserves the entire descriptor heap when creating the device.
            // UI primitives share the atlas. Only page/attachment textures need
            // additional bindings, with a bounded 48-page raster cache.
            d.required_limits.max_non_sampler_bindings = 16_384;
            d
        });
        setup
            .instance_descriptor
            .backend_options
            .dx12
            .shader_compiler = wgpu::Dx12Compiler::Fxc;
        if qa.as_ref().is_some_and(|q| q.script.integrated) {
            setup.power_preference = wgpu::PowerPreference::LowPower;
            setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
                adapters
                    .iter()
                    .find(|a| {
                        a.get_info().device_type == wgpu::DeviceType::IntegratedGpu
                            && surface.is_none_or(|s| a.is_surface_supported(s))
                    })
                    .cloned()
                    .ok_or_else(|| "Brak dostępnej karty zintegrowanej.".into())
            }));
        }
        options.wgpu_options.wgpu_setup = eframe::egui_wgpu::WgpuSetup::CreateNew(setup);
    }
    eframe::run_native(
        "Nexora",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, base, qa, opening)?))),
    )
    .map_err(|e| anyhow::anyhow!("Błąd interfejsu Windows. {e}"))
}
