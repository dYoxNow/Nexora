//! The only scanner implementation in the offline edition. Never access a NIC.
use super::plan::{OtOptions, Profile, ScanPlan};
use crate::model::*;
use anyhow::{Result, ensure};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
pub enum Fixture {
    First,
    Second,
}

pub enum ScanEvent {
    Host(Host, Vec<Observation>, Vec<Service>),
    Link(Link),
    Finished(Scan),
}

pub trait NetApi {
    fn run(&self, plan: &ScanPlan, stop: &AtomicBool, out: Sender<ScanEvent>) -> Result<()>;
}

impl Fixture {
    pub fn plan(self) -> ScanPlan {
        ScanPlan {
            iface_guid: "DEMO".into(),
            ranges: vec!["192.0.2.0/24".into()],
            profile: Profile::PassiveOnly,
            ..Default::default()
        }
    }
}

fn id(n: u8) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("urn:nexora:fixture:{n}").as_bytes(),
    )
}

impl NetApi for Fixture {
    fn run(&self, plan: &ScanPlan, stop: &AtomicBool, out: Sender<ScanEvent>) -> Result<()> {
        let expected = self.plan();
        ensure!(
            plan.iface_guid == expected.iface_guid
                && plan.iface_luid == 0
                && plan.ranges == expected.ranges
                && plan.profile == Profile::PassiveOnly
                && plan.ot == OtOptions::default()
                && !plan.egress,
            "Dane DEMO wymagają planu demonstracyjnego."
        );
        let second = matches!(self, Self::Second);
        let at = 1_767_254_400_000 + i64::from(second) * 86_400_000;
        let mut scan = Scan::new(at, ScanStatus::Complete);
        scan.iface_guid = plan.iface_guid.clone();
        scan.iface_name = "DEMO · dane przykładowe".into();
        scan.profile = "DEMO".into();
        scan.flags.insert("demo".into(), true);
        scan.ranges.clone_from(&plan.ranges);

        for n in 1..=28u8 {
            if stop.load(Ordering::Acquire) {
                scan.status = ScanStatus::Stopped;
                break;
            }
            let device = if second && n == 28 { 29 } else { n };
            let host_id = id(device);
            let host = Host::new(host_id, at);
            let (name, model, port, service) = match n {
                1 => ("Brama", "Router", 443, "HTTPS"),
                2..=3 => ("Switch", "Switch", 443, "HTTPS"),
                4..=9 => ("Stacja", "PC", 445, "SMB"),
                10..=17 => ("Sterownik", "PLC", 502, "Modbus"),
                18 => ("Rejestrator", "NVR", 554, "RTSP"),
                _ => ("Kamera", "Kamera", 80, "ONVIF"),
            };
            let ip = if second && n == 4 { 104 } else { n };
            use ObservationKey::*;
            let rows = [
                (Ip, format!("192.0.2.{ip}")),
                (Mac, format!("00:00:5E:00:53:{device:02X}")),
                (Name, format!("{name}-{device:02}")),
                (Model, model.into()),
                (Vendor, "DEMO".into()),
                (
                    Firmware,
                    if second && n == 10 { "1.1" } else { "1.0" }.into(),
                ),
                (Vlan, "10".into()),
                (Gateway, "192.0.2.1".into()),
            ]
            .into_iter()
            .map(|(key, value)| Observation {
                host_id,
                source: Source::Table,
                key,
                value,
                at,
            })
            .collect();
            let open = |port, name: &str| Service {
                host_id,
                proto: "tcp".into(),
                port,
                state: PortState::Open,
                name: name.into(),
                banner: String::new(),
                at,
            };
            let mut services = vec![open(port, service)];
            if second && n == 5 {
                services.push(open(443, "HTTPS"));
            }
            out.send(ScanEvent::Host(host, rows, services))?;
            if n > 1 {
                let (parent, a_port, kind, confidence) = match n {
                    2 | 3 => (
                        n - 1,
                        "uplink".to_string(),
                        LinkKind::Lldp,
                        Confidence::Confirmed,
                    ),
                    _ => (
                        2 + n % 2,
                        format!("P{}", n / 2),
                        LinkKind::Fdb,
                        Confidence::Probable,
                    ),
                };
                out.send(ScanEvent::Link(Link {
                    a_host: id(parent),
                    a_port,
                    b_host: host_id,
                    b_port: if n <= 3 { "P1".into() } else { String::new() },
                    kind,
                    confidence,
                }))?;
            }
        }
        scan.finished = Some(at);
        out.send(ScanEvent::Finished(scan))?;
        Ok(())
    }
}

pub fn replay(fixture: Fixture, stop: &AtomicBool) -> Result<Receiver<ScanEvent>> {
    // At most 56 events per fixture, so the producer can finish before the reader starts.
    let (out, events) = bounded(1024);
    fixture.run(&fixture.plan(), stop, out)?;
    Ok(events)
}

impl Scan {
    pub fn is_demo(&self) -> bool {
        self.flags.get("demo") == Some(&true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    #[test]
    fn both_reviews_round_trip_without_real_adapter() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut db = Store::create(&dir.path().join("demo.nexora"), "DEMO")?;
        for fixture in [Fixture::First, Fixture::Second] {
            let events = replay(fixture, &AtomicBool::new(false))?;
            assert_eq!(events.capacity(), Some(1024));
            let (mut hosts, mut rows, mut services, mut links) = (vec![], vec![], vec![], vec![]);
            for event in events {
                match event {
                    ScanEvent::Host(h, o, s) => {
                        hosts.push(h);
                        rows.extend(o);
                        services.extend(s);
                    }
                    ScanEvent::Link(link) => links.push(link),
                    ScanEvent::Finished(mut scan) => {
                        assert!(scan.is_demo());
                        assert_eq!((hosts.len(), links.len()), (28, 27));
                        scan.observations = std::mem::take(&mut rows);
                        scan.services = std::mem::take(&mut services);
                        scan.links = std::mem::take(&mut links);
                        db.save_scan(&scan, &hosts)?;
                        assert_eq!(db.load_scan(scan.id)?, scan);
                    }
                }
            }
        }
        assert_eq!(db.scans()?.len(), 2);
        assert_eq!(db.hosts()?.len(), 29);
        Ok(())
    }

    #[test]
    fn cannot_impersonate_real_scan_or_ignore_stop() -> Result<()> {
        let (out, events) = bounded(1024);
        let stop = AtomicBool::new(true);
        assert!(
            Fixture::First
                .run(&ScanPlan::default(), &stop, out)
                .is_err()
        );
        assert!(events.is_empty());
        let stopped = replay(Fixture::Second, &stop)?;
        assert_eq!(stopped.len(), 1);
        assert!(matches!(stopped.recv()?,ScanEvent::Finished(s) if s.status==ScanStatus::Stopped));
        Ok(())
    }
}
