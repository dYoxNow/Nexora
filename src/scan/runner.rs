//! Scan engine: card context, ARP for on-link targets, ICMP for off-link
//! targets, then TCP connect to live hosts only (all targets with
//! `assume_up`). Every packet is booked with the shared limiter first.
use super::api::{Mac, NetApi};
use super::events::{CHANNEL, Phase, ScanEvent, Warning};
use super::plan::{Ipv6Evidence, Profile, ScanPlan, card_prefixes, source_prefix};
use super::rate::{STEP, SafetyLimits};
use super::{arp, icmp, tcp};
use crate::domain::{Adapter, now};
use crate::model::{PortState, ScanStatus, Source};
use anyhow::{Context, Result};
use crossbeam_channel::{Receiver, SendTimeoutError, Sender, bounded};
use ipnet::Ipv4Net;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

/// More open ports than this on one host: probably a firewall or tarpit.
pub const TARPIT: usize = 200;
/// More addresses than this with one MAC: proxy ARP is likely.
pub const PROXY_ARP: usize = 5;
const LINK_POLL: Duration = Duration::from_millis(200);

pub struct ScanHandle {
    pub events: Receiver<ScanEvent>,
    pub packets: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<ScanStatus>>,
}

impl ScanHandle {
    /// "Zatrzymaj": no new packet is booked after this; waiting workers
    /// notice within [`STEP`] and in-flight connects within their poll step.
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    pub fn join(mut self) -> ScanStatus {
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or(ScanStatus::Interrupted)
    }
}

impl Drop for ScanHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Ctx {
    api: Arc<dyn NetApi>,
    profile: Profile,
    luid: u64,
    v6_scope: u32,
    source4: Option<Ipv4Addr>,
    sources6: Vec<Ipv6Addr>,
    on_link: Vec<Ipv4Net>,
    gateway: Option<Ipv4Addr>,
    ports: Vec<u16>,
    assume_up: bool,
    cancel: Arc<AtomicBool>,
    lost: AtomicBool,
    tx: Sender<ScanEvent>,
    packets: Arc<AtomicU64>,
}

/// Validate the plan against the card as it is now and start the scan on a
/// background thread. Validation errors are returned before any packet.
pub fn start(
    api: Arc<dyn NetApi>,
    plan: &ScanPlan,
    card: &Adapter,
    evidence: &Ipv6Evidence,
) -> Result<ScanHandle> {
    let summary = plan.validate(card, evidence)?;
    let targets = plan.targets(card, evidence)?;
    let ports = if plan.tcp_ports.is_empty() {
        tcp::default_ports(plan.profile)
    } else {
        let mut ports: Vec<u16> = plan.tcp_ports.iter().copied().filter(|p| *p != 0).collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    };
    let on_link = card_prefixes(card);
    let (tx, events) = bounded(CHANNEL);
    let cancel = Arc::new(AtomicBool::new(false));
    let packets = Arc::new(AtomicU64::new(0));
    let ctx = Ctx {
        packets: packets.clone(),
        api,
        profile: plan.profile,
        luid: card.luid,
        v6_scope: card.v6_index,
        source4: source_prefix(card).map(|p| p.addr()),
        sources6: card
            .ips
            .iter()
            .filter_map(|s| s.split(['/', '%']).next()?.parse::<Ipv6Addr>().ok())
            .collect(),
        gateway: card
            .gateways
            .iter()
            .filter_map(|g| g.parse::<Ipv4Addr>().ok())
            .find(|g| on_link.iter().any(|n| n.contains(g))),
        on_link,
        ports,
        assume_up: plan.assume_up,
        cancel: cancel.clone(),
        lost: AtomicBool::new(false),
        tx,
    };
    let thread = thread::Builder::new()
        .name("nexora-scan".into())
        .spawn(move || ctx.run(targets, summary.skipped))
        .context("Nie można uruchomić wątku skanu.")?;
    Ok(ScanHandle {
        events,
        packets,
        cancel,
        thread: Some(thread),
    })
}

fn host_key(ip: IpAddr) -> Uuid {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, ip.to_string().as_bytes())
}

impl Ctx {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    /// Bounded channel: wait for the UI, but never past a stop.
    fn emit(&self, mut event: ScanEvent) {
        loop {
            match self.tx.send_timeout(event, STEP) {
                Ok(()) => return,
                Err(SendTimeoutError::Disconnected(_)) => {
                    self.cancel.store(true, Ordering::Release);
                    return;
                }
                Err(SendTimeoutError::Timeout(back)) => {
                    if self.cancelled() && !matches!(back, ScanEvent::Finished { .. }) {
                        return;
                    }
                    event = back;
                }
            }
        }
    }

    fn warn(&self, ip: Option<IpAddr>, warning: Warning) {
        self.emit(ScanEvent::Warning { ip, warning });
    }

    fn run(self, targets: Vec<IpAddr>, skipped: u64) -> ScanStatus {
        self.emit(ScanEvent::Started {
            targets: targets.len(),
            skipped,
            ports: self.ports.clone(),
            at: now(),
        });
        let limits =
            SafetyLimits::new(self.profile, self.cancel.clone()).with_counter(self.packets.clone());
        let done = AtomicBool::new(false);
        if self.profile != Profile::PassiveOnly && !targets.is_empty() {
            thread::scope(|scope| {
                scope.spawn(|| self.watch_link(&done));
                let live = self.discover(&limits, &targets);
                let hosts = if self.assume_up {
                    targets.clone()
                } else {
                    live
                };
                if !self.cancelled() {
                    self.ports(&limits, &hosts);
                }
                done.store(true, Ordering::Release);
            });
        }
        let status = if self.lost.load(Ordering::Acquire) {
            ScanStatus::Interrupted
        } else if self.cancelled() {
            ScanStatus::Stopped
        } else {
            ScanStatus::Complete
        };
        self.emit(ScanEvent::Finished { status, at: now() });
        status
    }

    /// Cable unplugged or card gone: stop and report "przerwany". Never
    /// switches to another card.
    fn watch_link(&self, done: &AtomicBool) {
        while !done.load(Ordering::Acquire) && !self.cancelled() {
            if !self.api.link_up(self.luid) {
                self.lost.store(true, Ordering::Release);
                self.cancel.store(true, Ordering::Release);
                return;
            }
            thread::sleep(LINK_POLL);
        }
    }

    /// Run `work` on up to `limits.hosts` workers, one item at a time.
    fn pool<T: Sync>(
        &self,
        limits: &SafetyLimits,
        items: &[T],
        phase: Phase,
        work: impl Fn(&T) + Sync,
    ) {
        let next = AtomicUsize::new(0);
        let finished = AtomicUsize::new(0);
        let workers = limits.limits().hosts.min(items.len()).max(1);
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while !self.cancelled() {
                        let i = next.fetch_add(1, Ordering::AcqRel);
                        let Some(item) = items.get(i) else { return };
                        work(item);
                        let done = finished.fetch_add(1, Ordering::AcqRel) + 1;
                        self.emit(ScanEvent::Progress {
                            phase,
                            done,
                            total: items.len(),
                        });
                    }
                });
            }
        });
    }

    fn on_link(&self, ip: Ipv4Addr) -> bool {
        self.on_link.iter().any(|n| n.contains(&ip))
    }

    fn discover(&self, limits: &SafetyLimits, targets: &[IpAddr]) -> Vec<IpAddr> {
        let live = Mutex::new(Vec::new());
        let macs: Mutex<BTreeMap<Mac, Vec<IpAddr>>> = Mutex::default();
        let off_link = targets
            .iter()
            .any(|ip| matches!(ip, IpAddr::V4(v4) if !self.on_link(*v4)));
        // The gateway's MAC first, so later echoes do not trigger ARP.
        let gateway = match (off_link, self.gateway, self.source4) {
            (false, ..) => None,
            (true, None, _) | (true, _, None) => {
                self.warn(None, Warning::NoRoute);
                None
            }
            (true, Some(gw), Some(src)) => {
                let slot = limits.try_acquire(host_key(IpAddr::V4(gw)));
                match slot.and_then(|s| arp::probe(&*self.api, &s, self.luid, src, gw)) {
                    Some(Ok(Some(_))) => Some(gw),
                    Some(Err(e)) => {
                        self.warn(Some(gw.into()), Warning::Io(e.to_string()));
                        None
                    }
                    _ => {
                        if !self.cancelled() {
                            self.warn(None, Warning::GatewayUnreachable(gw.into()));
                        }
                        None
                    }
                }
            }
        };
        self.pool(limits, targets, Phase::Discovery, |&ip| {
            let up = |mac: Option<Mac>, via, ttl, gw: Option<Ipv4Addr>| {
                live.lock().unwrap().push(ip);
                if let Some(mac) = mac {
                    macs.lock().unwrap().entry(mac).or_default().push(ip);
                }
                self.emit(ScanEvent::HostUp {
                    ip,
                    mac,
                    via,
                    ttl,
                    gateway: gw.map(IpAddr::V4),
                    at: now(),
                });
            };
            let v4 = match ip {
                // Already proven by neighbour cache or multicast replies.
                IpAddr::V6(_) => return up(None, Source::Windows, None, None),
                IpAddr::V4(v4) => v4,
            };
            let Some(src) = self.source4 else { return };
            let Some(slot) = limits.try_acquire(host_key(ip)) else {
                return;
            };
            if self.on_link(v4) {
                match arp::probe(&*self.api, &slot, self.luid, src, v4) {
                    Some(Ok(Some(mac))) => up(Some(mac), Source::Arp, None, None),
                    Some(Err(e)) => self.warn(Some(ip), Warning::Io(e.to_string())),
                    _ => {}
                }
            } else if let Some(gw) = gateway {
                match icmp::probe(&*self.api, &slot, src, v4) {
                    Some(Ok(Some(reply))) => up(None, Source::Icmp, Some(reply.ttl), Some(gw)),
                    Some(Err(e)) => self.warn(Some(ip), Warning::Io(e.to_string())),
                    _ => {}
                }
            }
        });
        for (mac, addresses) in macs.into_inner().unwrap() {
            if addresses.len() > PROXY_ARP {
                self.warn(
                    None,
                    Warning::ProxyArp {
                        mac,
                        addresses: addresses.len(),
                    },
                );
            }
        }
        let mut live = live.into_inner().unwrap();
        live.sort_unstable();
        live
    }

    fn source_for(&self, ip: IpAddr) -> Option<(IpAddr, SocketAddr)> {
        match ip {
            IpAddr::V4(_) => Some((IpAddr::V4(self.source4?), SocketAddr::new(ip, 0))),
            IpAddr::V6(v6) => {
                let link_local = v6.is_unicast_link_local();
                let src = *self
                    .sources6
                    .iter()
                    .find(|s| s.is_unicast_link_local() == link_local)?;
                let scope = if link_local { self.v6_scope } else { 0 };
                Some((
                    IpAddr::V6(src),
                    SocketAddr::V6(SocketAddrV6::new(v6, 0, 0, scope)),
                ))
            }
        }
    }

    fn ports(&self, limits: &SafetyLimits, hosts: &[IpAddr]) {
        let per_host = limits.limits().per_host.max(1);
        self.pool(limits, hosts, Phase::Ports, |&ip| {
            let Some((src, target)) = self.source_for(ip) else {
                return;
            };
            let next = AtomicUsize::new(0);
            let open = AtomicUsize::new(0);
            let tarpit = AtomicBool::new(false);
            let key = host_key(ip);
            thread::scope(|scope| {
                for _ in 0..per_host.min(self.ports.len()) {
                    scope.spawn(|| {
                        let Some(slot) = limits.try_acquire(key) else {
                            return;
                        };
                        let mut target = target;
                        while !self.cancelled() && !tarpit.load(Ordering::Acquire) {
                            let Some(&port) = self.ports.get(next.fetch_add(1, Ordering::AcqRel))
                            else {
                                return;
                            };
                            target.set_port(port);
                            let cancelled = || self.cancelled();
                            match tcp::probe(&*self.api, &slot, src, target, &cancelled) {
                                None => return,
                                Some(Err(e)) => self.warn(Some(ip), Warning::Io(e.to_string())),
                                Some(Ok(state)) => {
                                    // A connect aborted by Stop proves nothing.
                                    if self.cancelled() && state == PortState::Filtered {
                                        return;
                                    }
                                    self.emit(ScanEvent::Port {
                                        target,
                                        state,
                                        at: now(),
                                    });
                                    if state == PortState::Open
                                        && open.fetch_add(1, Ordering::AcqRel) + 1 >= TARPIT
                                        && !tarpit.swap(true, Ordering::AcqRel)
                                    {
                                        self.warn(Some(ip), Warning::Tarpit);
                                    }
                                }
                            }
                        }
                    });
                }
            });
        });
    }
}
