//! The real engine behind the scanner-level [`NetApi`] that the UI uses for
//! the DEMO fixture too. Hosts are sent when the scan ends, each with its own
//! observations and services, followed by `Finished`.
use super::api;
use super::events::{self, Recorder};
use super::fixture::{NetApi, ScanEvent};
use super::plan::{Ipv6Evidence, ScanPlan};
use super::runner;
use crate::domain::{Adapter, now};
use crate::model::{Scan, ScanStatus};
use anyhow::Result;
use crossbeam_channel::{RecvTimeoutError, Sender};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

pub struct LiveScanner {
    pub api: Arc<dyn api::NetApi>,
    /// The card as read just before the scan; the plan must match it.
    pub card: Adapter,
    pub evidence: Ipv6Evidence,
    /// Optional live feed of the engine's own events (progress, warnings).
    pub progress: Option<Sender<events::ScanEvent>>,
}

impl NetApi for LiveScanner {
    fn run(&self, plan: &ScanPlan, stop: &AtomicBool, out: Sender<ScanEvent>) -> Result<()> {
        let handle = runner::start(self.api.clone(), plan, &self.card, &self.evidence)?;
        let mut scan = Scan::new(now(), ScanStatus::Interrupted);
        scan.iface_guid.clone_from(&plan.iface_guid);
        scan.iface_name.clone_from(&self.card.name);
        scan.local_ip = super::plan::source_prefix(&self.card)
            .map(|p| p.addr().to_string())
            .unwrap_or_default();
        scan.ranges.clone_from(&plan.ranges);
        scan.profile = format!("{:?}", plan.profile);
        scan.flags.insert("assume_up".into(), plan.assume_up);
        let mut recorder = Recorder::new(scan);
        loop {
            if stop.load(Ordering::Acquire) {
                handle.stop();
            }
            match handle.events.recv_timeout(Duration::from_millis(50)) {
                Ok(event) => {
                    recorder.push(&event);
                    if let Some(feed) = &self.progress {
                        let _ = feed.try_send(event.clone());
                    }
                    if matches!(event, events::ScanEvent::Finished { .. }) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        handle.join();
        let (mut scan, hosts) = recorder.finish();
        let mut rows: BTreeMap<_, (Vec<_>, Vec<_>)> = BTreeMap::new();
        for o in std::mem::take(&mut scan.observations) {
            rows.entry(o.host_id).or_default().0.push(o);
        }
        for s in std::mem::take(&mut scan.services) {
            rows.entry(s.host_id).or_default().1.push(s);
        }
        for host in hosts {
            let (observations, services) = rows.remove(&host.id).unwrap_or_default();
            out.send(ScanEvent::Host(host, observations, services))?;
        }
        out.send(ScanEvent::Finished(scan))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::fake::FakeNet;
    use crate::scan::plan::Profile;
    use crossbeam_channel::unbounded;

    #[test]
    fn real_engine_speaks_the_fixture_interface() -> Result<()> {
        let card = Adapter {
            guid: "LAB".into(),
            luid: 7,
            status: 1,
            addresses_ok: true,
            ips: vec!["192.0.2.9/24".into()],
            gateways: vec!["192.0.2.1".into()],
            ..Adapter::default()
        };
        let plan = ScanPlan {
            profile: Profile::ItStandard,
            ranges: vec!["192.0.2.1-192.0.2.12".into()],
            tcp_ports: vec![80, 502],
            ..ScanPlan::from_adapter(&card)
        };
        let scanner = LiveScanner {
            api: Arc::new(FakeNet::lab()),
            card,
            evidence: Ipv6Evidence::default(),
            progress: None,
        };
        let (out, events) = unbounded();
        scanner.run(&plan, &AtomicBool::new(false), out)?;
        let events: Vec<_> = events.into_iter().collect();
        let hosts = events
            .iter()
            .filter(|e| matches!(e, ScanEvent::Host(..)))
            .count();
        assert_eq!(hosts, 3);
        let ScanEvent::Finished(scan) = events.last().unwrap() else {
            panic!("no Finished")
        };
        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(scan.observations.is_empty() && scan.services.is_empty());
        assert!(!scan.is_demo());
        Ok(())
    }
}
