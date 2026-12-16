//! Native frame intervals during real pointer-driven camera motion.
//! Suppress the control inventory and artificial timer while measuring idle.
use super::*;
use serde_json::{Value, json};
use std::time::Duration;
use system::ProcessStats;

#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct MapFrame {
    pub screen_center: [f32; 2],
    pub center: [f32; 2],
    pub scale: f32,
    pub original_nodes: usize,
    pub displayed_nodes: usize,
    pub displayed_links: usize,
    pub panning: bool,
}
#[derive(Clone, Copy, Default)]
pub(crate) struct State {
    pub home: Option<usize>,
    pub map: Option<MapFrame>,
}
#[derive(Default, Serialize)]
pub(super) struct Metrics {
    native_frames: u64,
    first_ui: Option<ProcessStats>,
    first_presented: Option<ProcessStats>,
    home_assets: Option<usize>,
    home_ui: Option<ProcessStats>,
    home_presented: Option<ProcessStats>,
    idle: Vec<Value>,
    pan: Vec<Value>,
    #[serde(skip)]
    phase: Option<Phase>,
    #[serde(skip)]
    tick: Option<Instant>,
    #[serde(skip)]
    handled: u64,
}
enum Phase {
    Idle {
        start: Instant,
        millis: u32,
        before: ProcessStats,
        frame: u64,
    },
    Pan {
        start: Instant,
        before: ProcessStats,
        initial: MapFrame,
        prior: MapFrame,
        previous: Option<Instant>,
        samples: Vec<f64>,
        moving: u32,
        distance: f32,
        expected: u32,
    },
}
impl Metrics {
    pub fn active(&self) -> bool {
        self.phase.is_some()
    }
    pub fn input(&mut self) {
        self.tick = Some(Instant::now());
        self.native_frames += 1;
        if self.first_ui.is_some() && self.first_presented.is_none() {
            self.first_presented = system::process_stats().ok()
        }
        if self.home_ui.is_some() && self.home_presented.is_none() {
            self.home_presented = system::process_stats().ok()
        }
    }
    pub fn frame(&mut self, view: State) -> Result<()> {
        if self.handled == self.native_frames {
            return Ok(());
        }
        self.handled = self.native_frames;
        if self.first_ui.is_none() {
            self.first_ui = Some(system::process_stats()?)
        }
        if self.home_ui.is_none() && view.home.is_some() {
            self.home_assets = view.home;
            self.home_ui = Some(system::process_stats()?);
        }
        if let Some(Phase::Pan {
            prior,
            previous,
            samples,
            moving,
            distance,
            ..
        }) = &mut self.phase
        {
            let here = view
                .map
                .context("Utracono widok mapy podczas przesuwania.")?;
            let delta = (egui::Vec2::from(here.center) - egui::Vec2::from(prior.center)).length()
                * here.scale;
            if here.panning && delta > 0.01 {
                *distance += delta;
                *moving += 1;
                // The first moves include egui's drag threshold and pointer warm-up.
                let now = self.tick.context("Brak pomiaru czasu klatki.")?;
                if let Some(prev) = previous.replace(now)
                    && *moving > 12
                {
                    samples.push(now.duration_since(prev).as_secs_f64() * 1000.);
                }
            }
            *prior = here;
        }
        Ok(())
    }
    pub fn start_idle(&mut self, ms: u32) -> Result<()> {
        ensure!(
            (100..=540_000).contains(&ms),
            "Czas pomiaru w spoczynku poza limitem."
        );
        self.phase = Some(Phase::Idle {
            start: Instant::now(),
            millis: ms,
            before: system::process_stats()?,
            frame: self.native_frames,
        });
        Ok(())
    }
    pub fn delay(&self) -> Option<Duration> {
        match &self.phase {
            Some(Phase::Idle { start, millis, .. }) => {
                Some(Duration::from_millis(u64::from(*millis)).saturating_sub(start.elapsed()))
            }
            _ => None,
        }
    }
    pub fn start_pan(
        &mut self,
        g: MapFrame,
        n: u32,
        queue: &mut VecDeque<Vec<Event>>,
    ) -> Result<()> {
        ensure!(
            (30..=1500).contains(&n) && g.scale > 0. && g.displayed_nodes > 0,
            "Brak węzłów lub niewłaściwa liczba ruchów."
        );
        let point = |i: u32| {
            let angle = i as f32 * std::f32::consts::TAU / 90.;
            Pos2::from(g.screen_center) + vec2(88. * angle.sin(), 49. * angle.cos())
        };
        let button = |i, pressed| Event::PointerButton {
            pos: point(i),
            button: PointerButton::Middle,
            pressed,
            modifiers: Modifiers::NONE,
        };
        queue.push_back(vec![Event::PointerMoved(point(0))]);
        queue.push_back(vec![button(0, true)]);
        for i in 1..=n {
            queue.push_back(vec![Event::PointerMoved(point(i))]);
        }
        queue.push_back(vec![button(n, false)]);
        self.phase = Some(Phase::Pan {
            start: Instant::now(),
            before: system::process_stats()?,
            initial: g,
            prior: g,
            previous: None,
            samples: Vec::with_capacity(n as usize),
            moving: 0,
            distance: 0.,
            expected: n,
        });
        Ok(())
    }
    pub fn check(&mut self, queue_busy: bool) -> Result<Option<&'static str>> {
        if queue_busy || self.delay().is_some_and(|d| !d.is_zero()) {
            return Ok(None);
        }
        let Some(phase) = self.phase.take() else {
            return Ok(None);
        };
        let end = system::process_stats()?;
        match phase {
            Phase::Idle {
                start,
                before,
                frame,
                ..
            } => {
                let wall = start.elapsed().as_secs_f64() * 1000.;
                self.idle
                    .push(json!({"duration_ms":wall,"cpu_ms":end.cpu_ms-before.cpu_ms,
                    "frames":self.native_frames-frame,"before":before,"after":end}));
                Ok(Some("idle"))
            }
            Phase::Pan {
                start,
                before,
                initial,
                prior,
                samples,
                moving,
                expected,
                distance,
                ..
            } => {
                let wall = start.elapsed().as_secs_f64() * 1000.;
                self.pan.push(json!({"duration_ms":wall,"cpu_ms":end.cpu_ms-before.cpu_ms,"distance_px":distance,
                    "moves":moving,"expected":expected,"begin":initial,"end":prior,
                    "frame_ms":samples,"before":before,"after":end}));
                ensure!(
                    moving + 3 >= expected && distance > expected as f32 * 2.0 && !prior.panning,
                    "Nie potwierdzono ruchu kamery. {moving}/{expected} klatek."
                );
                Ok(Some("pan"))
            }
        }
    }
}
