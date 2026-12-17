//! Shared, nonblocking safety limits. There is no queue or background worker.
//! Accounting uses a monotonic clock and opaque identities.
//!
//! Every packet the scan may cause, including retransmissions that Windows
//! sends on its own after a call returns control, is booked on one shared
//! timeline. Two booked packets are never closer than `1 s / per_second`, so
//! no one-second window holds more than the profile allows.
use super::plan::Profile;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub per_second: u32,
    pub hosts: usize,
    pub per_host: usize,
}

impl Profile {
    pub fn limits(self) -> Limits {
        let (per_second, hosts, per_host) = match self {
            Self::OtSafe => (20, 4, 1),
            Self::ItStandard => (200, 32, 4),
            Self::PassiveOnly => (0, 0, 0),
        };
        Limits {
            per_second,
            hosts,
            per_host,
        }
    }
}

#[derive(Default)]
struct State {
    last: Option<Instant>,
    slots: BTreeMap<Uuid, usize>,
    booked: BTreeSet<Instant>,
}

pub struct SafetyLimits {
    limits: Limits,
    cancelled: Arc<AtomicBool>,
    state: Mutex<State>,
    booked: Arc<AtomicU64>,
}

#[must_use]
pub struct Slot<'a> {
    owner: &'a SafetyLimits,
    host: Uuid,
}

impl SafetyLimits {
    pub fn new(profile: Profile, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            limits: profile.limits(),
            cancelled,
            state: Mutex::default(),
            booked: Arc::default(),
        }
    }

    pub fn with_counter(mut self, booked: Arc<AtomicU64>) -> Self {
        self.booked = booked;
        self
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Reject excess concurrency instead of waiting, including after cancellation.
    pub fn try_acquire(&self, host: Uuid) -> Option<Slot<'_>> {
        let mut state = self.state.lock().ok()?;
        if host.is_nil()
            || self.cancelled.load(Ordering::Acquire)
            || (state.slots.len() >= self.limits.hosts && !state.slots.contains_key(&host))
        {
            return None;
        }
        let count = state.slots.entry(host).or_default();
        if *count >= self.limits.per_host {
            return None;
        }
        *count += 1;
        Some(Slot { owner: self, host })
    }
}

impl Slot<'_> {
    pub fn try_charge(&self) -> bool {
        self.charge(Instant::now)
    }

    #[cfg(test)]
    fn charge_at(&self, now: Instant) -> bool {
        self.charge(|| now)
    }

    // A one-token bucket cannot accumulate a burst during idle time. There is
    // one clock for the entire budget, not one clock per slot.
    fn charge(&self, clock: impl FnOnce() -> Instant) -> bool {
        let Ok(mut state) = self.owner.state.lock() else {
            return false;
        };
        let now = clock();
        let rate = self.owner.limits.per_second;
        if rate == 0 || self.owner.cancelled.load(Ordering::Acquire) {
            return false;
        }
        let period = Duration::from_secs(1) / rate;
        if state
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < period)
            || conflict(&state.booked, now, period).is_some()
        {
            return false;
        }
        state.last = Some(now);
        prune(&mut state.booked, now);
        state.booked.insert(now);
        self.owner.booked.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Minimum spacing between two packets of this budget.
    pub fn period(&self) -> Option<Duration> {
        let rate = self.owner.limits.per_second;
        (rate > 0).then(|| Duration::from_secs(1) / rate)
    }

    /// Book one packet at each `offsets[i]` after a common start and return
    /// the earliest start that keeps every packet at least one period away
    /// from all others. `offsets` must be ascending and spaced by at least
    /// one period. Returns `None` after cancellation or for a passive profile.
    pub fn reserve(&self, offsets: &[Duration]) -> Option<Instant> {
        self.reserve_from(Instant::now(), offsets)
    }

    fn reserve_from(&self, now: Instant, offsets: &[Duration]) -> Option<Instant> {
        let period = self.period()?;
        if offsets.is_empty()
            || offsets
                .windows(2)
                .any(|w| w[1].saturating_sub(w[0]) < period)
        {
            return None;
        }
        let mut state = self.owner.state.lock().ok()?;
        if self.owner.cancelled.load(Ordering::Acquire) {
            return None;
        }
        prune(&mut state.booked, now);
        let mut start = now;
        if let Some(last) = state.last {
            start = start.max(last + period);
        }
        // Each conflict moves the start forward; bookings are finite.
        'search: loop {
            for offset in offsets {
                if let Some(busy) = conflict(&state.booked, start + *offset, period) {
                    start = (busy + period)
                        .checked_sub(*offset)
                        .unwrap_or(start)
                        .max(start);
                    continue 'search;
                }
            }
            break;
        }
        state.booked.extend(offsets.iter().map(|o| start + *o));
        self.owner
            .booked
            .fetch_add(offsets.len() as u64, Ordering::Relaxed);
        Some(start)
    }

    /// Book `offsets`, then sleep until the start in short steps. Returns
    /// `false` if the scan was cancelled before the first packet was due.
    pub fn wait(&self, offsets: &[Duration]) -> bool {
        let Some(start) = self.reserve(offsets) else {
            return false;
        };
        loop {
            if self.owner.cancelled.load(Ordering::Acquire) {
                return false;
            }
            let now = Instant::now();
            if now >= start {
                return true;
            }
            std::thread::sleep((start - now).min(STEP));
        }
    }
}

/// Cancellation is checked at least this often while a worker waits.
pub const STEP: Duration = Duration::from_millis(50);

fn conflict(booked: &BTreeSet<Instant>, at: Instant, period: Duration) -> Option<Instant> {
    let low = at.checked_sub(period).unwrap_or(at);
    booked
        .range(low..at + period)
        .rev()
        .find(|b| {
            b.saturating_duration_since(at) < period && at.saturating_duration_since(**b) < period
        })
        .copied()
}

fn prune(booked: &mut BTreeSet<Instant>, now: Instant) {
    if let Some(cutoff) = now.checked_sub(Duration::from_secs(2)) {
        *booked = booked.split_off(&cutoff);
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.owner.state.lock()
            && let Some(count) = state.slots.get_mut(&self.host)
        {
            *count -= 1;
            if *count == 0 {
                state.slots.remove(&self.host);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    fn one_budget_per_window_including_idle_and_boundary_times() {
        for (profile, limit) in [(Profile::OtSafe, 20), (Profile::ItStandard, 200)] {
            let budget = SafetyLimits::new(profile, Arc::default());
            let a = budget.try_acquire(Uuid::from_u128(1)).unwrap();
            let b = budget.try_acquire(Uuid::from_u128(2)).unwrap();
            let start = Instant::now();
            let mut allowed = Vec::new();
            for ms in 0..3000 {
                let t = start + Duration::from_millis(ms);
                let (first, second) = if ms % 2 == 0 { (&a, &b) } else { (&b, &a) };
                if first.charge_at(t) {
                    allowed.push(ms);
                }
                assert!(!second.charge_at(t));
            }
            assert_eq!(allowed.len(), 3 * limit);
            for window in allowed.windows(limit + 1) {
                assert!(window[limit] - window[0] >= 1000);
            }
            let later = start + Duration::from_secs(60);
            assert!(b.charge_at(later));
            assert!(!a.charge_at(later));
            assert!(!a.charge_at(start));
        }
    }

    #[test]
    fn reservations_keep_future_retransmissions_apart() {
        let budget = SafetyLimits::new(Profile::OtSafe, Arc::default());
        let a = budget.try_acquire(Uuid::from_u128(1)).unwrap();
        let b = budget.try_acquire(Uuid::from_u128(2)).unwrap();
        let p = a.period().unwrap();
        assert_eq!(p, Duration::from_millis(50));
        let t0 = Instant::now();
        let arp = [
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(2),
        ];
        assert_eq!(a.reserve_from(t0, &arp), Some(t0));
        assert_eq!(b.reserve_from(t0, &[Duration::ZERO]), Some(t0 + p));
        assert_eq!(a.reserve_from(t0, &arp), Some(t0 + 2 * p));
        // One second later the first retransmissions of both resolutions
        // hold t0+1s and t0+1s+2p; the gap between them is free.
        let later = t0 + Duration::from_secs(1);
        assert_eq!(b.reserve_from(later, &[Duration::ZERO]), Some(later + p));
        assert!(!b.charge_at(t0 + Duration::from_secs(2) + p / 2));
        let booked: Vec<_> = budget
            .state
            .lock()
            .unwrap()
            .booked
            .iter()
            .copied()
            .collect();
        assert!(booked.windows(2).all(|w| w[1] - w[0] >= p));
        // Offsets closer than one period cannot be honoured.
        assert_eq!(
            a.reserve_from(t0, &[Duration::ZERO, Duration::from_millis(10)]),
            None
        );
    }

    #[test]
    fn cancellation_also_blocks_existing_slots() {
        let stop = Arc::new(AtomicBool::new(false));
        let budget = SafetyLimits::new(Profile::OtSafe, stop.clone());
        let a = budget.try_acquire(Uuid::from_u128(1)).unwrap();
        assert!(a.try_charge());
        stop.store(true, Ordering::Release);
        assert!(!a.charge_at(Instant::now() + Duration::from_secs(2)));
        assert!(budget.try_acquire(Uuid::from_u128(2)).is_none());
        let passive = SafetyLimits::new(Profile::PassiveOnly, Arc::default());
        assert_eq!(passive.limits.per_second, 0);
        assert!(passive.try_acquire(Uuid::new_v4()).is_none());
    }

    #[test]
    fn per_host_and_global_slots_are_released_on_drop() {
        for (profile, hosts, per_host) in [(Profile::OtSafe, 4, 1), (Profile::ItStandard, 32, 4)] {
            let budget = SafetyLimits::new(profile, Arc::default());
            let mut held = Vec::new();
            for id in 1..=hosts {
                let key = Uuid::from_u128(id);
                for _ in 0..per_host {
                    held.push(budget.try_acquire(key).unwrap());
                }
                assert!(budget.try_acquire(key).is_none());
            }
            let extra = Uuid::from_u128(hosts + 1);
            assert!(budget.try_acquire(extra).is_none());
            held.truncate(held.len() - per_host);
            assert!(budget.try_acquire(extra).is_some());
        }
    }

    #[test]
    fn simultaneous_callers_cannot_double_charge() {
        let budget = SafetyLimits::new(Profile::OtSafe, Arc::default());
        let barrier = Barrier::new(4);
        let same_instant = Instant::now();
        thread::scope(|scope| {
            let workers: Vec<_> = (1..=4)
                .map(|id| {
                    let slot = budget.try_acquire(Uuid::from_u128(id)).unwrap();
                    let ready = &barrier;
                    scope.spawn(move || {
                        ready.wait();
                        slot.charge_at(same_instant)
                    })
                })
                .collect();
            let accepted = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|ok| *ok)
                .count();
            assert_eq!(accepted, 1);
        });
    }
}
