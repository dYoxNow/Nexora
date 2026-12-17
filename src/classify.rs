//! Classify saved evidence only. A port hint never changes a service name.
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

use HostClass::*;
const PROTOCOLS: &[(HostClass, &[&str])] = &[
    (Cctv, &["onvif"]),
    (
        Ot,
        &[
            "modbus",
            "modbus tcp",
            "profinet rt",
            "iec 61850 goose",
            "iec 61850 sv",
            "modbus/tcp",
            "sunspec",
            "s7",
            "s7comm",
            "mms",
            "opc ua",
            "opcua",
            "iec 104",
            "iec104",
            "dnp3",
            "ethernet/ip",
            "enip",
            "bacnet",
            "fins",
            "fox",
            "knx",
        ],
    ),
    (Cctv, &["rtsp"]),
    (Network, &["stp", "ospf", "bgp", "vrrp"]),
    (It, &["smb", "rdp", "winrm", "ldap", "kerberos"]),
];
const VENDORS: &[(HostClass, &[&str])] = &[
    (Cctv, &["axis communications", "hikvision", "dahua"]),
    (
        Ot,
        &[
            "siemens",
            "rockwell automation",
            "schneider electric",
            "beckhoff",
            "wago",
            "omron",
            "phoenix contact",
            "moxa",
            "abb automation",
        ],
    ),
    (
        Network,
        &[
            "cisco",
            "juniper networks",
            "mikrotik",
            "aruba networks",
            "ubiquiti",
            "teltonika",
            "fortinet",
            "hirschmann",
        ],
    ),
    (It, &["dell", "lenovo", "hewlett packard"]),
];

pub fn classify(e: &Evidence<'_>) -> (HostClass, String) {
    if e.observations
        .iter()
        .any(|o| o.source == Source::Onvif && !o.value.trim().is_empty())
    {
        return (Cctv, "Odpowiedź ONVIF".into());
    }
    for &(class, names) in PROTOCOLS {
        for &name in names {
            if e.values(ObservationKey::Protocol)
                .flat_map(|v| v.split(", "))
                .any(|p| p.eq_ignore_ascii_case(name))
                || e.services
                    .iter()
                    .any(|s| s.state == PortState::Open && s.name.trim().eq_ignore_ascii_case(name))
            {
                return (class, format!("Usługa w danych źródłowych · {name}"));
            }
        }
    }
    let catalogued: Vec<(HostClass, &str)> = e
        .services
        .iter()
        .filter(|s| s.state == PortState::Open && !s.name.trim().is_empty())
        .filter_map(|s| {
            Some((
                crate::scan::catalog::CATALOG.class_of(&s.name)?,
                s.name.as_str(),
            ))
        })
        .collect();
    for class in [Ot, Cctv, Network, It] {
        if let Some((_, name)) = catalogued.iter().find(|(c, _)| *c == class) {
            return (class, format!("Usługa rozpoznana po odpowiedzi · {name}"));
        }
    }
    if let Some(model) = e
        .values(ObservationKey::Model)
        .map(str::to_ascii_lowercase)
        .filter(|m| matches!(m.as_str(), "switch" | "router" | "plc" | "nvr"))
        .min()
    {
        return (
            match model.as_str() {
                "plc" => Ot,
                "nvr" => Cctv,
                _ => Network,
            },
            format!("Model · {model}"),
        );
    }
    for &(class, names) in VENDORS {
        for &name in names {
            if e.values(ObservationKey::Vendor).any(|v| {
                v.to_ascii_lowercase()
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .collect::<Vec<_>>()
                    .join(" ")
                    .contains(name)
            }) {
                return (
                    class,
                    format!("Przypuszczenie na podstawie producenta · {name}"),
                );
            }
        }
    }
    for (class, ports) in [
        (Ot, &[102, 502, 4840, 20000, 44818][..]),
        (Cctv, &[554]),
        (It, &[445, 3389]),
    ] {
        if let Some(port) = e
            .services
            .iter()
            .filter(|s| {
                s.state == PortState::Open
                    && s.proto.eq_ignore_ascii_case("tcp")
                    && s.name.trim().is_empty()
                    && ports.contains(&s.port)
            })
            .map(|s| s.port)
            .min()
        {
            return (
                class,
                format!("Przypuszczenie na podstawie portu TCP {port}"),
            );
        }
    }
    (Unknown, "Brak rozstrzygających danych".into())
}

/// A review contains only the hosts observed at that time. The project keeps
/// the operator's four shared fields. Classification is local to this review.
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
                h.label.clone_from(&old.label);
                h.role.clone_from(&old.role);
                h.note.clone_from(&old.note);
                h.location.clone_from(&old.location);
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
            (h.class, h.class_reason) = classify(&e);
            hosts.push(h);
        }
        Self { scan, hosts }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_service_beats_vendor_and_port() {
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
        assert_eq!(check(&s), Unknown);
        s.services[0].state = PortState::Open;
        assert_eq!(check(&s), Ot);
        s.services[0].name = "HTTP".into();
        assert_eq!(check(&s), Unknown);
        s.observations.push(Observation {
            host_id: id,
            source: Source::Table,
            key: ObservationKey::Vendor,
            value: "Cisco Systems".into(),
            at: 1,
        });
        assert_eq!(check(&s), Network);
        s.services[0].name = "ONVIF".into();
        assert_eq!(check(&s), Cctv);
        s.services[0].name = "OPC UA".into();
        assert_eq!(check(&s), Ot);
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
