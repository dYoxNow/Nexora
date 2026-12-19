use crate::{model::*, scan::oui};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

impl HostClass {
    pub const ALL: [Self; 5] = [Self::It, Self::Ot, Self::Cctv, Self::Network, Self::Unknown];
    pub fn label_pl(self) -> &'static str {
        match self {
            Self::It => "IT",
            Self::Ot => "OT",
            Self::Cctv => "CCTV",
            Self::Network => "Sieć",
            Self::Unknown => "Nieznane",
        }
    }
}

#[derive(Default)]
pub struct Evidence<'a> {
    pub observations: Vec<&'a Observation>,
    pub services: Vec<&'a Service>,
}
impl Evidence<'_> {
    pub fn values(&self, key: ObservationKey) -> impl Iterator<Item = &str> {
        self.observations
            .iter()
            .filter(move |o| o.key == key)
            .map(|o| o.value.trim())
            .filter(|v| !v.is_empty())
    }
    pub fn first(&self, key: ObservationKey) -> &str {
        self.values(key).next().unwrap_or_default()
    }
}

pub fn index(scan: &Scan) -> BTreeMap<Uuid, Evidence<'_>> {
    let mut result = BTreeMap::<Uuid, Evidence>::new();
    for o in &scan.observations {
        result.entry(o.host_id).or_default().observations.push(o)
    }
    for s in &scan.services {
        result.entry(s.host_id).or_default().services.push(s)
    }
    for l in &scan.links {
        result.entry(l.a_host).or_default();
        result.entry(l.b_host).or_default();
    }
    result
}

#[derive(Clone, Debug)]
pub struct Review {
    pub scan: Scan,
    pub hosts: Vec<Host>,
}
impl Review {
    pub fn new(mut scan: Scan, known: &[Host]) -> Self {
        let mut vendors = Vec::new();
        for (host_id, e) in index(&scan) {
            if e.first(ObservationKey::Vendor).is_empty() {
                let owners = e
                    .values(ObservationKey::Mac)
                    .filter_map(oui::vendor)
                    .collect::<BTreeSet<_>>();
                if owners.len() == 1 {
                    vendors.push(Observation {
                        host_id,
                        source: Source::Oui,
                        key: ObservationKey::Vendor,
                        value: owners.first().unwrap().to_string(),
                        at: scan.started,
                    })
                }
            }
        }
        scan.observations.extend(vendors);
        let known = known.iter().map(|h| (h.id, h)).collect::<BTreeMap<_, _>>();
        let mut hosts = Vec::new();
        for (id, e) in index(&scan) {
            let mut h = Host::new(id, scan.started);
            if let Some(old) = known.get(&id) {
                h.copy_description(old);
                h.first_seen = old.first_seen.min(h.first_seen);
            }
            h.last_seen = e
                .observations
                .iter()
                .map(|o| o.at)
                .chain(e.services.iter().map(|s| s.at))
                .max()
                .unwrap_or(scan.started)
                .max(h.first_seen);
            hosts.push(h);
        }
        Self { scan, hosts }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn services_ports_and_vendors_never_assign_categories() {
        let id = Uuid::new_v4();
        let mut s = Scan::new(1, ScanStatus::Import);
        let check = |s: &Scan| Review::new(s.clone(), &[]).hosts[0].class;
        s.services.push(Service {
            host_id: id,
            proto: "tcp".into(),
            port: 502,
            state: PortState::Filtered,
            name: String::new(),
            banner: String::new(),
            at: 1,
        });
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].state = PortState::Open;
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].name = "HTTP".into();
        assert_eq!(check(&s), HostClass::Unknown);
        s.observations.push(Observation {
            host_id: id,
            source: Source::Table,
            key: ObservationKey::Vendor,
            value: "Cisco Systems".into(),
            at: 1,
        });
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].name = "ONVIF".into();
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].name = "OPC UA".into();
        assert_eq!(check(&s), HostClass::Unknown);
        assert!(s.services[0].banner.is_empty());
    }
    #[test]
    fn enrichment_is_idempotent_and_does_not_leak_future_hosts() {
        let mut scan = Scan::new(5, ScanStatus::Import);
        let id = Uuid::new_v4();
        scan.observations.push(Observation {
            host_id: id,
            source: Source::Table,
            key: ObservationKey::Mac,
            value: "28:6F:B9:00:00:01".into(),
            at: 5,
        });
        let first = Review::new(scan, &[Host::new(Uuid::new_v4(), 15)]);
        let second = Review::new(first.scan.clone(), &first.hosts);
        assert_eq!(second.hosts.len(), 1);
        assert_eq!(second.scan, first.scan);
        assert_eq!(second.scan.observations[1].source, Source::Oui);
    }
}
