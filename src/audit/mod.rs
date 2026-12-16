//! Single read-only collection pipeline used by interactive and batch runs.
use crate::{domain::*, system};
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Default, Clone)]
pub struct Control(Arc<AtomicU8>);
impl Control {
    pub fn cancel(&self) {
        // A task can be running (0), finishing its sample (1), cancelled (2)
        // or already committing (3). Late clicks cannot reverse a final save.
        self.0.fetch_max(2, Ordering::AcqRel);
    }
    pub fn committing(&self) -> bool {
        self.0.load(Ordering::Acquire) == 3
    }
    fn begin_commit(&self) -> bool {
        let mut state = self.0.load(Ordering::Acquire);
        while state < 2 {
            match self
                .0
                .compare_exchange(state, 3, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(now) => state = now,
            }
        }
        state == 3
    }
    pub fn finish_window(&self) {
        let _ = self
            .0
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::Relaxed);
    }
    pub fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire) == 2
    }
    pub fn stopped(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }
    pub fn check(&self) -> Result<()> {
        ensure!(!self.cancelled(), "Anulowano.");
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub struct Progress {
    pub stage: String,
    pub fraction: f32,
    pub count: usize,
    pub seconds: u64,
    pub samples: BTreeMap<String, Rate>,
}
impl Progress {
    pub fn new(stage: &str, fraction: f32, count: usize) -> Self {
        Self {
            stage: stage.into(),
            fraction,
            count,
            seconds: 0,
            samples: BTreeMap::new(),
        }
    }
}
#[derive(Clone, Debug)]
pub struct Scope {
    pub cards: Vec<Adapter>,
    pub profile: Profile,
    pub duration: u32,
    pub observe: bool,
    pub passive_only: bool,
    pub nmap_path: Option<PathBuf>,
}
impl Scope {
    pub fn passive(mut cards: Vec<Adapter>, seconds: u32) -> Self {
        for a in &mut cards {
            if a.vpn.is_none() && a.vpn_candidate() {
                // Implicit hints have no operator declaration or site number.
                a.vpn = Some(crate::vpn::Window {
                    binding: None,
                    id: Id::new_v4(),
                    site: 0,
                });
            }
        }
        Self {
            cards,
            profile: Profile::Quick,
            duration: seconds,
            observe: true,
            passive_only: true,
            nmap_path: None,
        }
    }
}
struct Sample {
    rates: BTreeMap<String, Vec<Rate>>,
    lost: Vec<String>,
    states: Fields,
    short: bool,
}
fn sample(scope: &Scope, ctl: &Control, tx: &(impl Fn(Progress) + Sync)) -> Sample {
    // The operator selected Windows tables only. Do not query counters,
    // start a recorder or wait for the configured observation window.
    if !scope.observe {
        return Sample {
            rates: BTreeMap::new(),
            lost: Vec::new(),
            states: scope
                .cards
                .iter()
                .map(|a| (a.guid.clone(), "brak danych".into()))
                .collect(),
            short: false,
        };
    }
    let start = Instant::now();
    let mut prev = BTreeMap::new();
    let mut out = Sample {
        rates: BTreeMap::new(),
        lost: Vec::new(),
        states: Fields::new(),
        short: false,
    };
    let watch: Vec<_> = scope
        .cards
        .iter()
        .filter(|a| a.vpn_candidate() && a.active())
        .collect();
    let mut deadline = Duration::ZERO;
    let duration = Duration::from_secs(scope.duration.min(3600) as u64);
    loop {
        let elapsed = start.elapsed();
        let mut batch = BTreeMap::new();
        // TAP and other virtual NICs often survive a reconnect with the
        // same GUID. Validate the session before each recorded interval.
        if watch.iter().any(|a| !out.lost.contains(&a.guid)) {
            let current = system::cards().ok().filter(|(_, issues)| issues.is_empty());
            for a in &watch {
                if !out.lost.contains(&a.guid)
                    && current
                        .as_ref()
                        .is_none_or(|(all, _)| crate::vpn::changed(a, all))
                {
                    out.lost.push(a.guid.clone());
                }
            }
        }
        for a in &scope.cards {
            if out.lost.contains(&a.guid) {
                continue;
            }
            let ms = start.elapsed().as_millis() as u64;
            match system::counter(a, ms) {
                Ok(c) => {
                    if a.vpn_candidate() && c.up != a.active() {
                        out.lost.push(a.guid.clone());
                        continue;
                    }
                    if let Some(p) = prev.insert(a.guid.clone(), c.clone()) {
                        let rate = c.delta(&p);
                        batch.insert(a.guid.clone(), rate.clone());
                        out.rates.entry(a.guid.clone()).or_default().push(rate);
                        if p.up && !c.up {
                            out.lost.push(a.guid.clone());
                        }
                    }
                }
                Err(_) => out.lost.push(a.guid.clone()),
            }
        }
        let fraction = if duration.is_zero() {
            1.
        } else {
            (elapsed.as_secs_f32() / duration.as_secs_f32()).min(1.)
        };
        tx(Progress {
            stage: "Pomiar liczników Windows".into(),
            fraction: 0.10 + fraction * 0.52,
            count: batch.len(),
            samples: batch,
            seconds: elapsed.as_secs(),
        });
        if elapsed >= duration || ctl.stopped() || out.lost.len() == scope.cards.len() {
            out.short = elapsed < duration;
            break;
        }
        deadline = (deadline + Duration::from_secs(1)).min(duration);
        while let Some(left) = deadline.checked_sub(start.elapsed()) {
            if ctl.stopped() {
                break;
            }
            thread::sleep(left.min(Duration::from_millis(60)));
        }
    }
    for a in &scope.cards {
        let state = if out.lost.contains(&a.guid) || ctl.cancelled() {
            "przerwano"
        } else if !out
            .rates
            .get(&a.guid)
            .is_some_and(|samples| samples.iter().any(|r| r.event.is_empty()))
        {
            "brak danych"
        } else {
            "tylko liczniki"
        };
        out.states.insert(a.guid.clone(), state.into());
    }
    out
}
pub fn collect(scope: &Scope, ctl: &Control, progress: impl Fn(Progress) + Sync) -> Result<Local> {
    ensure!(!scope.cards.is_empty(), "Wybierz kartę Windows.");
    ensure!(
        scope.duration <= 3600,
        "Maksymalny okres obserwacji wynosi godzinę."
    );
    if ctl.cancelled() {
        let at = now();
        return Ok(Local {
            start: at,
            end: at,
            cards: scope.cards.clone(),
            states: scope
                .cards
                .iter()
                .map(|a| (a.guid.clone(), "przerwano".into()))
                .collect(),
            incomplete: true,
            recorder: "Przerwano przed odczytem tablic Windows.".into(),
            ..Default::default()
        });
    }
    progress(Progress::new(
        "Zamrożono zakres kart",
        0.04,
        scope.cards.len(),
    ));
    let (tables, samples) = thread::scope(|s| {
        let worker = s.spawn(|| sample(scope, ctl, &progress));
        let table = system::read_tables(&scope.cards);
        (table, worker.join())
    });
    let measured = samples.map_err(|_| anyhow::anyhow!("Przerwano pomiar interfejsów."))?;
    let mut local = tables.unwrap_or_else(|e| Local {
        start: now(),
        cards: scope.cards.clone(),
        incomplete: true,
        issues: vec![e.to_string()],
        ..Default::default()
    });
    local.rates = measured.rates;
    local.states = measured.states;
    // The table read can overlap a disconnect, even in a tables-only run.
    if scope.cards.iter().any(Adapter::vpn_candidate) {
        let current = system::cards().ok().filter(|(_, issues)| issues.is_empty());
        for a in scope.cards.iter().filter(|a| a.vpn_candidate()) {
            if current
                .as_ref()
                .is_none_or(|(all, _)| crate::vpn::changed(a, all))
            {
                local.lost.push(a.guid.clone());
            }
        }
    }
    local.lost.extend(measured.lost);
    local.lost.sort();
    local.lost.dedup();
    local.incomplete |= measured.short || ctl.cancelled() || !local.lost.is_empty();
    if measured.short {
        local
            .issues
            .push("Skrócone okno pomiaru. Potrzebna dłuższa obserwacja.".into())
    }
    if scope.observe && scope.duration < 30 {
        local.incomplete = true;
        local
            .issues
            .push("Próbka krótsza niż 30 s. Nie wnioskuj o trendzie.".into())
    }
    local.nmap = system::detect_nmap(scope.nmap_path.as_deref());
    for id in &local.lost {
        local.states.insert(id.clone(), "przerwano".into());
        if let Some(adapter) = scope.cards.iter().find(|a| a.guid == *id) {
            let name = if adapter.name.is_empty() {
                &adapter.description
            } else {
                &adapter.name
            };
            local.issues.push(format!("Utracono pomiar wybranej karty „{}”. Sprawdź łącze i tożsamość interfejsu przed kolejną obserwacją.",clip(name,256)));
        }
    }
    local.recorder = if !scope.observe {
        "Tylko tablice Windows. Pomiar liczników i rejestrację metadanych wyłączono w profilu."
    } else if scope.passive_only {
        "Pasywny test lokalny • tylko tablice i liczniki."
    } else {
        "Brak potwierdzonego bezpiecznego punktu rejestracji. Pozostawiono liczniki."
    }
    .into();
    local.end = now();
    progress(Progress::new(
        "Porządkowanie dowodów",
        0.65,
        local.neighbors.len() + local.routes.len() + local.sockets.len(),
    ));
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rate_reset_and_disconnect() {
        let a = Counter {
            up: true,
            rx: 11,
            tx: 7,
            speed: 1_000_000,
            ..Default::default()
        };
        let mut b = Counter {
            ms: 500,
            rx: 211,
            tx: 17,
            ..a.clone()
        };
        assert_eq!(b.delta(&a).rx, 3200.);
        b.rx = 0;
        assert_eq!(b.delta(&a).event, "reset");
        b.speed = 2;
        assert_eq!(b.delta(&a).event, "speed");
        b.up = false;
        assert_eq!(b.delta(&a).event, "link down");
    }
}

pub mod changes;
pub mod metrics;
pub mod operations;
pub mod perimeter;
pub mod rules;
pub mod run;
pub mod templates;

#[cfg(test)]
mod window_tests {
    use super::*;
    #[test]
    fn tables_only_does_not_enter_the_diagnostic_window() {
        let mut scope = Scope::passive(
            vec![Adapter {
                guid: "fixture".into(),
                ..Default::default()
            }],
            120,
        );
        scope.observe = false;
        let result = sample(&scope, &Control::default(), &|_| {
            panic!("Counter sampling in tables only mode.")
        });
        assert!(result.rates.is_empty() && result.lost.is_empty() && !result.short);
        assert_eq!(result.states.get("fixture").unwrap(), "brak danych");
    }
}
