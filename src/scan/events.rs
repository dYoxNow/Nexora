//! What the runner reports, and how a finished stream becomes a schema 3
//! scan. Host identities here are provisional (one per address); the
//! correlation step maps them onto persistent hosts.
use super::api::Mac;
use super::arp;
use crate::model::{
    Host, Observation, ObservationKey, PortState, Scan, ScanStatus, Service, Source,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};
use uuid::Uuid;

/// Capacity of the runner's event channel (backpressure, not loss).
pub const CHANNEL: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Discovery,
    Ports,
    Services,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Warning {
    /// More than five addresses answered with one MAC. Not merged.
    ProxyArp { mac: Mac, addresses: usize },
    /// 200 open ports: the rest of the host is skipped.
    Tarpit,
    /// Off-link target while the card has no default gateway.
    NoRoute,
    /// The gateway did not answer ARP, so off-link probing was skipped.
    GatewayUnreachable(IpAddr),
    /// The operating system refused a call; the scan continues.
    Io(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScanEvent {
    Started {
        targets: usize,
        skipped: u64,
        ports: Vec<u16>,
        at: i64,
    },
    Progress {
        phase: Phase,
        done: usize,
        total: usize,
    },
    /// Live host. `via` is `Arp` (on-link, with MAC) or `Icmp` (off-link,
    /// behind `gateway`), or `Windows` for IPv6 neighbour evidence.
    HostUp {
        ip: IpAddr,
        mac: Option<Mac>,
        via: Source,
        ttl: Option<u8>,
        gateway: Option<IpAddr>,
        at: i64,
    },
    Port {
        target: SocketAddr,
        state: PortState,
        at: i64,
    },
    /// What a probe learned about a port: the service name (empty when
    /// unknown), a short description, and fields for the host.
    Service {
        target: SocketAddr,
        proto: &'static str,
        state: PortState,
        name: String,
        detail: String,
        fields: Vec<(ObservationKey, String)>,
        source: Source,
        at: i64,
    },
    Egress {
        station: IpAddr,
        report: super::egress::Report,
        at: i64,
    },
    Switch {
        ip: IpAddr,
        records: Vec<crate::domain::Record>,
        at: i64,
    },
    Warning {
        ip: Option<IpAddr>,
        warning: Warning,
    },
    Finished {
        status: ScanStatus,
        at: i64,
    },
}

/// Collects events into a [`Scan`] and its provisional [`Host`] rows.
pub struct Recorder {
    scan: Scan,
    hosts: BTreeMap<IpAddr, Host>,
    switches: crate::domain::Register,
    pub warnings: Vec<(Option<IpAddr>, Warning)>,
}

impl Recorder {
    pub fn new(scan: Scan) -> Self {
        Self {
            scan,
            hosts: BTreeMap::new(),
            switches: crate::domain::Register::default(),
            warnings: Vec::new(),
        }
    }

    fn host(&mut self, ip: IpAddr, at: i64) -> Uuid {
        let scan = self.scan.id;
        let host = self
            .hosts
            .entry(ip)
            .or_insert_with(|| Host::new(Uuid::new_v5(&scan, ip.to_string().as_bytes()), at));
        host.last_seen = host.last_seen.max(at);
        host.id
    }

    pub fn push(&mut self, event: &ScanEvent) {
        match event {
            ScanEvent::Started { at, .. } => self.scan.started = *at,
            ScanEvent::HostUp {
                ip, mac, via, at, ..
            } => {
                let host_id = self.host(*ip, *at);
                let mut observe = |key, value: String| {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: *via,
                        key,
                        value,
                        at: *at,
                    })
                };
                observe(ObservationKey::Ip, ip.to_string());
                if let Some(mac) = mac {
                    observe(ObservationKey::Mac, arp::format(mac));
                }
            }
            ScanEvent::Port { target, state, at } => {
                // With `assume_up`, silence is not evidence that a host exists.
                let known = self.hosts.contains_key(&target.ip());
                if !known && *state == PortState::Filtered {
                    return;
                }
                let host_id = self.host(target.ip(), *at);
                if !known {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: Source::Tcp,
                        key: ObservationKey::Ip,
                        value: target.ip().to_string(),
                        at: *at,
                    });
                }
                self.scan.services.push(Service {
                    host_id,
                    proto: "tcp".into(),
                    port: target.port(),
                    state: *state,
                    name: String::new(),
                    banner: String::new(),
                    at: *at,
                });
            }
            ScanEvent::Service {
                target,
                proto,
                state,
                name,
                detail,
                fields,
                source,
                at,
            } => {
                let known = self.hosts.contains_key(&target.ip());
                let host_id = self.host(target.ip(), *at);
                if !known {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: *source,
                        key: ObservationKey::Ip,
                        value: target.ip().to_string(),
                        at: *at,
                    });
                }
                for (key, value) in fields {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: *source,
                        key: *key,
                        value: value.clone(),
                        at: *at,
                    });
                }
                let row =
                    self.scan.services.iter_mut().find(|s| {
                        s.host_id == host_id && s.proto == *proto && s.port == target.port()
                    });
                match row {
                    Some(s) => {
                        s.state = *state;
                        s.name.clone_from(name);
                        s.banner.clone_from(detail);
                        s.at = *at;
                    }
                    None => self.scan.services.push(Service {
                        host_id,
                        proto: (*proto).into(),
                        port: target.port(),
                        state: *state,
                        name: name.clone(),
                        banner: detail.clone(),
                        at: *at,
                    }),
                }
            }
            ScanEvent::Warning { ip, warning } => self.warnings.push((*ip, warning.clone())),
            ScanEvent::Egress {
                station,
                report,
                at,
            } => {
                let known = self.hosts.contains_key(station);
                let host_id = self.host(*station, *at);
                if !known {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: Source::Windows,
                        key: ObservationKey::Ip,
                        value: station.to_string(),
                        at: *at,
                    });
                }
                self.scan.observations.push(Observation {
                    host_id,
                    source: Source::Tcp,
                    key: ObservationKey::Egress,
                    value: report.value(),
                    at: *at,
                });
            }
            ScanEvent::Switch { ip, records, at } => {
                self.host(*ip, *at);
                for r in records {
                    self.switches.records.insert(r.id, r.clone());
                }
            }
            ScanEvent::Finished { status, at } => {
                self.scan.status = *status;
                self.scan.finished = Some(*at);
                if let Some(time) = self.switches.records.values().map(|r| r.at).max() {
                    crate::topology::offline::from_switches(&mut self.scan, &self.switches, time);
                }
            }
            ScanEvent::Progress { .. } => {}
        }
    }

    pub fn finish(self) -> (Scan, Vec<Host>) {
        (self.scan, self.hosts.into_values().collect())
    }
}
