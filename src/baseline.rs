//! Immutable, versioned expectations for one site. No authentication data.
use crate::{
    classify::{Review, index},
    diff::{Changes, Delta, covers, values},
    domain::{iso, now},
    model::*,
    reports::offline::{Report, change_section, identities},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub ranges: Vec<String>,
    pub profile: String,
    pub flags: BTreeMap<String, bool>,
    pub extra_ports: Vec<u16>,
    pub snmp_port: Option<u16>,
    pub snmp_version: Option<String>,
    pub demo: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Expected {
    pub ips: Vec<String>,
    pub mac: String,
    pub name: String,
    pub class: HostClass,
    pub firmware: String,
    pub ports: BTreeSet<(String, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Baseline {
    pub id: Uuid,
    pub created: i64,
    pub plan: Plan,
    pub note: String,
    pub hosts: BTreeMap<Uuid, Expected>,
}

fn inventory(r: &Review) -> BTreeMap<Uuid, Expected> {
    use ObservationKey::*;
    let ev = index(&r.scan);
    let mut hosts = BTreeMap::new();
    for h in &r.hosts {
        let e = &ev[&h.id];
        let mut ips = e.values(Ip).map(str::to_string).collect::<Vec<_>>();
        ips.sort();
        ips.dedup();
        let ports = e
            .services
            .iter()
            .filter(|s| s.state == PortState::Open)
            .map(|s| (s.proto.to_lowercase(), s.port))
            .collect();
        hosts.insert(
            h.id,
            Expected {
                ips,
                mac: values(e, Mac),
                name: if h.label.is_empty() {
                    values(e, Name)
                } else {
                    h.label.clone()
                },
                class: h.class,
                firmware: values(e, Firmware),
                ports,
            },
        );
    }
    hosts
}

impl Baseline {
    pub fn from_review(r: &Review, excluded: &BTreeSet<Uuid>, note: String) -> Result<Self> {
        let mut hosts = inventory(r);
        hosts.retain(|id, _| !excluded.contains(id));
        ensure!(!hosts.is_empty(), "Wybierz co najmniej jeden host.");
        let s = &r.scan;
        let allowed = [
            "arp", "icmp", "tcp", "tls", "http", "snmp", "onvif", "ssdp", "mdns", "netbios",
            "rtsp", "modbus", "sunspec", "s7", "mms", "opc_ua", "iec104", "dnp3", "enip", "bacnet",
            "fins", "fox", "knx", "coap",
        ];
        let plan = Plan {
            ranges: s.ranges.clone(),
            profile: s.profile.clone(),
            flags: s
                .flags
                .iter()
                .filter(|(k, _)| allowed.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            extra_ports: vec![],
            snmp_port: None,
            snmp_version: None,
            demo: s.is_demo(),
        };
        Ok(Self {
            id: Uuid::new_v4(),
            created: now(),
            plan,
            note,
            hosts,
        })
    }

    pub fn compare(&self, r: &Review) -> Result<Changes> {
        ensure!(
            self.plan.demo == r.scan.is_demo(),
            "Wzorzec i dane muszą pochodzić z tego samego obiektu."
        );
        let current = inventory(r);
        let ev = index(&r.scan);
        let mut changes = Changes::default();
        for (&id, old) in &self.hosts {
            let Some(new) = current.get(&id) else {
                if old.ips.iter().any(|ip| covers(&r.scan, ip)) {
                    changes.missing.insert(id);
                } else {
                    changes.unchecked.insert(id);
                }
                continue;
            };
            let mut deltas = vec![];
            for (field, before, after) in [
                ("IP", old.ips.join(", "), new.ips.join(", ")),
                ("MAC", old.mac.clone(), new.mac.clone()),
                ("Firmware", old.firmware.clone(), new.firmware.clone()),
            ] {
                if after.is_empty() && !before.is_empty() {
                    changes.unchecked.insert(id);
                }
                if !after.is_empty() && before != after {
                    deltas.push(Delta {
                        field: field.into(),
                        before,
                        after,
                    });
                }
            }
            for (proto, port) in new.ports.difference(&old.ports) {
                deltas.push(Delta {
                    field: format!("{proto}/{port}"),
                    before: "poza wzorcem".into(),
                    after: "otwarty".into(),
                });
            }
            for (proto, port) in old.ports.difference(&new.ports) {
                if ev[&id].services.iter().any(|s| {
                    s.port == *port
                        && proto.eq_ignore_ascii_case(&s.proto)
                        && s.state == PortState::Closed
                }) {
                    deltas.push(Delta {
                        field: format!("{proto}/{port}"),
                        before: "otwarty".into(),
                        after: "zamknięty".into(),
                    });
                } else {
                    changes.unchecked.insert(id);
                }
            }
            if !deltas.is_empty() {
                changes.changed.insert(id, deltas);
            }
        }
        changes
            .added
            .extend(current.keys().filter(|k| !self.hosts.contains_key(k)));
        Ok(changes)
    }

    /// Accept exactly the selected difference, leaving other deviations visible.
    pub fn accept(&self, r: &Review, id: Uuid, field: &str, note: String) -> Result<Self> {
        ensure!(!note.trim().is_empty(), "Dodaj notatkę do zmiany wzorca.");
        let d = self.compare(r)?;
        let mut next = self.clone();
        let mut current = inventory(r);
        if d.missing.contains(&id) && field.is_empty() {
            next.hosts.remove(&id);
        } else if d.added.contains(&id) && field.is_empty() {
            next.hosts
                .insert(id, current.remove(&id).context("Brak hosta.")?);
        } else {
            ensure!(
                d.changed
                    .get(&id)
                    .is_some_and(|ds| ds.iter().any(|v| v.field == field)),
                "Odchylenie jest już nieaktualne."
            );
            let data = &current[&id];
            let h = next.hosts.get_mut(&id).context("Brak hosta we wzorcu.")?;
            match field {
                "IP" => h.ips.clone_from(&data.ips),
                "MAC" => h.mac.clone_from(&data.mac),
                "Firmware" => h.firmware.clone_from(&data.firmware),
                _ => {
                    let (p, n) = field
                        .split_once('/')
                        .context("Niepoprawne oznaczenie usługi.")?;
                    let key = (p.to_string(), n.parse()?);
                    if data.ports.contains(&key) {
                        h.ports.insert(key);
                    } else {
                        h.ports.remove(&key);
                    }
                }
            }
        }
        next.id = Uuid::new_v4();
        next.created = now();
        next.note = note;
        Ok(next)
    }
    pub fn append_report(&self, report: &mut Report, r: &Review) -> Result<()> {
        let d = self.compare(r)?;
        let mut names = self
            .hosts
            .iter()
            .map(|(id, h)| (*id, format!("{} · {}", h.name, h.ips.join(", "))))
            .collect::<BTreeMap<_, _>>();
        names.extend(identities(r));
        let title = format!("Odchylenia od wzorca z {}", iso(self.created));
        let mut section = change_section(&title, &d, &names);
        if d.is_empty() {
            section.rows.push(vec![
                "Zgodne z wzorcem".into(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ]);
        }
        report.sections.push(section);
        Ok(())
    }
}
