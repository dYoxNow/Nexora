//! Opt-in regression runner. Drives the release window via ordinary egui pointer
//! and keyboard events. It cannot issue application commands or OS input events.
//! Stores captures of its own viewport only in an isolated output directory.
mod performance;
use crate::{batch::write_new, storage, system};
use anyhow::{Context as _, Result, bail, ensure};
use eframe::egui::{self, Context, Event, Modifiers, PointerButton, Pos2, Response, pos2, vec2};
use performance::Metrics;
pub(crate) use performance::{MapFrame, State};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::VecDeque,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
#[derive(Serialize, Clone)]
struct Widget {
    label: String,
    rect: [f32; 4],
    visible: bool,
    enabled: bool,
    focus: bool,
    #[serde(skip)]
    layer: Option<egui::LayerId>,
}
thread_local! {static TRACE:RefCell<Option<Vec<Widget>>>=const{RefCell::new(None)};}
pub fn widget(r: &Response, label: &str) {
    TRACE.with_borrow_mut(|v| {
        if let Some(items) = v {
            let rect = r.interact_rect;
            items.push(Widget {
                label: crate::domain::clip(label, 120),
                rect: [r.rect.min.x, r.rect.min.y, r.rect.max.x, r.rect.max.y],
                visible: rect.is_positive() && rect.contains(r.rect.center()),
                enabled: r.enabled(),
                focus: r.has_focus(),
                layer: Some(r.layer_id),
            });
        }
    });
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Scenario {
    pub size: Option<[f32; 2]>,
    pub scale: Option<u16>,
    pub lang: String,
    pub theme: String,
    pub timeout: u32,
    pub steps: Vec<Step>,
    pub restart: bool,
    pub integrated: bool,
    pub passive: bool,
    pub print_pdf: bool,
    pub import_set: String,
    pub native_dialogs: bool,
    pub native_accessibility: bool,
    pub workload: bool,
}
#[derive(Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Step {
    click: String,
    nth: usize,
    contains: bool,
    double: bool,
    expect: String,
    shot: String,
    drop_inputs: bool,
    key: String,
    text: String,
    point: Option<[f32; 2]>,
    move_to: Option<[f32; 2]>,
    drag: Option<[f32; 4]>,
    scroll: Option<[f32; 3]>,
    frames: u32,
    idle_ms: u32,
    pan_frames: u32,
    quiet: bool,
    ms: u32,
}
#[derive(Debug)]
struct InputPath(PathBuf);
impl egui::DroppedFile for InputPath {
    fn path(&self) -> &Path {
        self.0.as_path()
    }
    fn bytes(&self) -> Result<Vec<u8>, String> {
        crate::sources::bounded_read(&self.0, crate::sources::MAX_FILE).map_err(|e| e.to_string())
    }
}
pub struct Probe {
    pub script: Scenario,
    pub path: PathBuf,
    pub machine: PathBuf,
    pub output: PathBuf,
    pub error: Option<String>,
    at: usize,
    frame: u64,
    skip: u32,
    events: VecDeque<Vec<Event>>,
    queued_files: Vec<egui::DroppedFileHandle>,
    started: Instant,
    step_time: Instant,
    last_busy: Instant,
    capture_rx: Option<std::sync::mpsc::Receiver<std::sync::Arc<egui::ColorImage>>>,
    shot: Option<String>,
    cursor: Option<Pos2>,
    status: Vec<serde_json::Value>,
    first: Option<f64>,
    metrics: Metrics,
    closed: bool,
}
fn safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}
impl Probe {
    pub fn open(path: &Path, output: &Path) -> Result<Self> {
        ensure!(
            !system::is_remote(path) && !system::is_remote(output),
            "Tylko lokalny test."
        );
        let mut script: Scenario =
            serde_json::from_slice(&crate::sources::bounded_read(path, 1024 * 1024)?)?;
        ensure!(
            !script.steps.is_empty() && script.steps.len() < 10_000,
            "Brak scenariusza lub przekroczono limit."
        );
        ensure!(
            script.import_set.is_empty()
                || (script.restart && !script.native_dialogs && safe(&script.import_set)),
            "Nieprawidłowy zestaw plików do importu."
        );
        let mut names = std::collections::BTreeSet::new();
        for step in &script.steps {
            if step.shot.is_empty() {
                continue;
            }
            let slug = step.shot.to_ascii_lowercase();
            ensure!(
                safe(&slug)
                    && !matches!(
                        slug.as_str(),
                        "result" | "failure-widgets" | "aux" | "con" | "nul" | "prn"
                    )
                    && names.insert(slug),
                "Powtórzona, zastrzeżona lub niepoprawna nazwa zrzutu."
            );
        }
        if let Some([w, h]) = script.size {
            ensure!(
                (480.0..=5120.).contains(&w) && (300.0..=3000.).contains(&h),
                "Nieobsługiwany rozmiar okna."
            )
        }
        ensure!(
            !script.native_accessibility
                || !(script.passive
                    || script.restart
                    || script.native_dialogs
                    || script.workload
                    || script.print_pdf),
            "Interakcje technologii asystujących tylko na nowym, odizolowanym profilu szkoleniowym."
        );
        if script.timeout == 0 {
            script.timeout = 60;
        }
        script.timeout = script.timeout.clamp(2, 600);
        let output = std::path::absolute(output)?;
        let stamp = output.join(".isolation");
        let machine = output.join("Machine");
        let folder = if script.restart {
            ensure!(
                stamp.is_file() && std::fs::read(&stamp)? == b"ui-regression-1",
                "Wymagany własny obszar testowy."
            );
            let restart = output.join(format!(
                "Restart-{}",
                crate::domain::short(crate::domain::Id::new_v4())
            ));
            std::fs::create_dir(&restart)?;
            restart
        } else {
            ensure!(
                !output.exists() || output.is_dir() && std::fs::read_dir(&output)?.next().is_none(),
                "Wymagany nowy lokalny folder testu."
            );
            std::fs::create_dir_all(&output)?;
            write_new(&stamp, b"ui-regression-1")?;
            std::fs::create_dir(&machine)?;
            output.clone()
        };
        Ok(Self {
            script,
            machine,
            path: folder,
            output,
            error: None,
            at: 0,
            frame: 0,
            skip: 4,
            events: VecDeque::new(),
            queued_files: vec![],
            started: Instant::now(),
            step_time: Instant::now(),
            last_busy: Instant::now(),
            capture_rx: None,
            shot: None,
            cursor: None,
            status: vec![],
            first: None,
            metrics: Metrics::default(),
            closed: false,
        })
    }
    pub fn input(&mut self, raw: &mut egui::RawInput) {
        self.metrics.input();
        if self.script.native_accessibility {
            raw.events
                .retain(|e| matches!(e, Event::AccessKitActionRequest(_)));
        } else {
            raw.events.clear();
        }
        raw.dropped_files = std::mem::take(&mut self.queued_files);
        raw.hovered_files.clear();
        // Synthetic key transitions reset modifiers, idle frames carry no input.
        if !self.events.is_empty() {
            raw.events.push(Event::ModifiersChanged(Modifiers::NONE));
        }
        raw.focused = true;
        if let Some(events) = self.events.pop_front() {
            for e in events {
                match &e {
                    Event::PointerMoved(pos) => self.cursor = Some(*pos),
                    Event::PointerButton { modifiers, .. }
                    | Event::Key { modifiers, .. }
                    | Event::MouseWheel { modifiers, .. } => {
                        raw.events.push(Event::ModifiersChanged(*modifiers))
                    }
                    _ => {}
                }
                let released = matches!(e, Event::Key { pressed: false, .. });
                raw.events.push(e);
                if released {
                    raw.events.push(Event::ModifiersChanged(Modifiers::NONE))
                }
            }
        }
    }
    pub fn begin(&mut self) {
        TRACE.with_borrow_mut(|v| *v = (!self.metrics.active()).then(Vec::new));
    }
    fn pointer(&mut self, pos: Pos2, double: bool) {
        self.events.push_back(vec![Event::PointerMoved(pos)]);
        for _ in 0..if double { 2 } else { 1 } {
            for pressed in [true, false] {
                self.events.push_back(vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                }]);
            }
        }
    }
    fn completed(&mut self, label: &str) {
        self.status.push(serde_json::json!({"n":self.at,"frame":self.frame,"elapsed_ms":self.started.elapsed().as_millis(),"action":label}));
        self.at += 1;
        self.skip = 2;
        self.step_time = Instant::now();
    }
    fn capture(&mut self, shot: &str) -> Result<bool> {
        let Some(rx) = &self.capture_rx else {
            bail!("Brak żądania przechwycenia okna.")
        };
        let img = match rx.try_recv() {
            Ok(image) => image,
            Err(std::sync::mpsc::TryRecvError::Empty) => return Ok(false),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => bail!("Brak odpowiedzi renderera."),
        };
        self.capture_rx = None;
        let bytes = img
            .pixels()
            .iter()
            .flat_map(|c| c.to_srgba_unmultiplied())
            .collect::<Vec<_>>();
        image::save_buffer(
            self.path.join(format!("{shot}.png")),
            &bytes,
            img.width() as u32,
            img.height() as u32,
            image::ColorType::Rgba8,
        )?;
        Ok(true)
    }
    fn drive(
        &mut self,
        ctx: &Context,
        widgets: &[Widget],
        busy: bool,
        view: State,
    ) -> Result<bool> {
        self.metrics.frame(view)?;
        self.frame += 1;
        if busy {
            self.last_busy = Instant::now();
        }
        if self.first.is_none() {
            self.first = Some(self.started.elapsed().as_secs_f64() * 1000.)
        }
        if self.step_time.elapsed() > Duration::from_secs(self.script.timeout as u64) {
            bail!("Przekroczono czas kroku nr {}.", self.at)
        }
        if self.metrics.active() {
            if let Some(label) = self.metrics.check(!self.events.is_empty())? {
                self.completed(label);
            }
            return Ok(false);
        }
        if let Some(shot) = self.shot.clone() {
            if self.capture(&shot)? {
                self.shot = None;
                self.completed(&format!("shot/{shot}"));
            }
            return Ok(false);
        }
        if self.skip > 0 || !self.events.is_empty() {
            self.skip = self.skip.saturating_sub(1);
            return Ok(false);
        }
        let Some(step) = self.script.steps.get(self.at) else {
            return Ok(!busy);
        };
        let settle = if !step.shot.is_empty() {
            step.ms.max(300)
        } else {
            step.ms
        };
        if step.quiet
            && (busy
                || !step.shot.is_empty() && self.last_busy.elapsed() < Duration::from_millis(250))
            || self.step_time.elapsed().as_millis() < settle as u128
        {
            return Ok(false);
        }
        let mut desc = String::new();
        if step.idle_ms > 0 {
            self.metrics.start_idle(step.idle_ms)?;
            return Ok(false);
        } else if step.pan_frames > 0 {
            let Some(frame) = view.map else {
                return Ok(false);
            };
            self.metrics
                .start_pan(frame, step.pan_frames, &mut self.events)?;
            return Ok(false);
        } else if !step.shot.is_empty() {
            ensure!(safe(&step.shot), "Niepoprawna nazwa obrazu.");
            write_new(
                &self.path.join(format!("{}.json", step.shot)),
                serde_json::to_vec_pretty(widgets)?,
            )?;
            self.shot = Some(step.shot.clone());
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            self.capture_rx = Some(rx);
            let repaint = ctx.clone();
            ctx.request_screenshot(move |image| {
                let _ = tx.send(image);
                repaint.request_repaint();
            });
            return Ok(false);
        } else if !step.click.is_empty() || !step.expect.is_empty() {
            let click = !step.click.is_empty();
            let name = if click { &step.click } else { &step.expect };
            // A popup can have the same item label as a visible row underneath it.
            // Match the foremost layer first, respecting clipping and stable row order.
            let mut options = widgets
                .iter()
                .filter(|w| {
                    w.visible
                        && (!click || w.enabled)
                        && (w.label == *name || step.contains && w.label.contains(name))
                })
                .collect::<Vec<_>>();
            if options.len() > 1 {
                options.sort_by_key(|w| {
                    let [x, y, u, v] = w.rect;
                    let hovered = ctx.layer_id_at(pos2((x + u) / 2., (y + v) / 2.));
                    std::cmp::Reverse((w.layer.map(|l| l.order), w.layer == hovered))
                });
            }
            let visible = options.get(step.nth).copied();
            let Some(w) = visible else { return Ok(false) };
            desc = format!("{}/{}", if click { "click" } else { "expect" }, name);
            if click {
                let [x, y, u, v] = w.rect;
                self.pointer(pos2((x + u) / 2., (y + v) / 2.), step.double)
            }
        } else if !step.key.is_empty() {
            let mut mods = Modifiers::NONE;
            let mut k = step.key.split('+').peekable();
            while let Some(part) = k.next() {
                if k.peek().is_some() {
                    match part {
                        "Ctrl" => {
                            mods.ctrl = true;
                            mods.command = true
                        }
                        "Shift" => mods.shift = true,
                        "Alt" => mods.alt = true,
                        _ => bail!("Nieznany modyfikator."),
                    }
                } else {
                    let key = egui::Key::from_name(part).context("Nieznany klawisz.")?;
                    for pressed in [true, false] {
                        self.events.push_back(vec![Event::Key {
                            key,
                            physical_key: Some(key),
                            pressed,
                            repeat: false,
                            modifiers: mods,
                        }]);
                    }
                    desc = format!("key/{}", step.key);
                }
            }
        } else if step.drop_inputs {
            let folder = self.output.join("Inputs");
            ensure!(
                folder
                    .canonicalize()?
                    .starts_with(self.output.canonicalize()?),
                "Poza zakresem testu."
            );
            let mut list = std::fs::read_dir(folder)?
                .take(501)
                .map(|p| p.map(|d| d.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            list.sort();
            ensure!(
                !list.is_empty() && list.len() <= 500,
                "Wymagane 1–500 plików."
            );
            for path in list {
                ensure!(
                    path.is_file()
                        && !path.is_symlink()
                        && path
                            .canonicalize()?
                            .starts_with(self.output.canonicalize()?),
                    "Nieprawidłowy plik testowy."
                );
                self.queued_files.push(std::sync::Arc::new(InputPath(path)));
            }
            desc = "drop_files".to_owned()
        } else if !step.text.is_empty() {
            self.events.push_back(vec![Event::Text(step.text.clone())]);
            desc = "type".into();
        } else if let Some([x, y]) = step.move_to {
            self.events.push_back(vec![Event::PointerMoved(pos2(x, y))]);
            desc = "move".into();
        } else if let Some([x, y]) = step.point {
            self.pointer(pos2(x, y), step.double);
            desc = "point".into();
        } else if let Some([x, y, d]) = step.scroll {
            self.events.push_back(vec![
                Event::PointerMoved(pos2(x, y)),
                Event::MouseWheel {
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Wheel,
                    unit: egui::MouseWheelUnit::Point,
                    delta: vec2(0., d),
                    modifiers: Modifiers::NONE,
                },
            ]);
            desc = "wheel".into();
        } else if let Some([x, y, u, v]) = step.drag {
            self.events.push_back(vec![Event::PointerMoved(pos2(x, y))]);
            self.events.push_back(vec![Event::PointerButton {
                pos: pos2(x, y),
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }]);
            let n = step.frames.clamp(8, 400);
            for i in 1..=n {
                self.events.push_back(vec![Event::PointerMoved(
                    pos2(x, y) + vec2(u - x, v - y) * (i as f32 / n as f32),
                )]);
            }
            self.events.push_back(vec![Event::PointerButton {
                pos: pos2(u, v),
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }]);
            desc = "drag".into();
        } else {
            let n = step.frames.min(1200);
            self.completed("wait");
            self.skip = n;
            return Ok(false);
        }
        self.completed(&desc);
        self.skip = self.events.len() as u32 + 2;
        Ok(false)
    }
    pub fn end(&mut self, ctx: &Context, busy: bool, render: &str, view: State) -> bool {
        let widgets = TRACE.with_borrow_mut(Option::take).unwrap_or_default();
        if self.closed {
            return true;
        }
        let done = match self.drive(ctx, &widgets, busy, view) {
            Ok(x) => x,
            Err(e) => {
                self.error = Some(e.to_string());
                let _ = write_new(
                    &self.path.join("failure-widgets.json"),
                    serde_json::to_vec_pretty(&widgets).unwrap_or_default(),
                );
                true
            }
        };
        if done {
            let status = serde_json::json!({"error":self.error,"actions":self.status,"first_ms":self.first,"frames":self.frame,"elapsed_ms":self.started.elapsed().as_millis(),"peak_working_set":system::peak_working_set(),"renderer":render,"metrics":self.metrics});
            let _ = storage::atomic_bytes(
                &self.path.join("result.json"),
                &serde_json::to_vec_pretty(&status).unwrap_or_default(),
                false,
            );
            self.closed = true;
        } else if let Some(delay) = self.metrics.delay() {
            ctx.request_repaint_after(delay)
        } else if !self.events.is_empty() || self.skip > 0 || self.shot.is_some() {
            ctx.request_repaint()
        } else {
            ctx.request_repaint_after(Duration::from_millis(32))
        }
        done
    }
}

pub(super) fn region(label: impl FnOnce() -> String, r: egui::Rect) {
    TRACE.with_borrow_mut(|v| {
        if let Some(items) = v
            && r.is_positive()
        {
            items.push(Widget {
                label: crate::domain::clip(&label(), 120),
                rect: [r.min.x, r.min.y, r.max.x, r.max.y],
                visible: true,
                enabled: true,
                focus: false,
                layer: None,
            });
        }
    })
}
