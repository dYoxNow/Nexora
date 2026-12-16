//! Scope enforcement shared by the IP Helper reader and the offline regression
//! corpus. No interface names, peer data or identifiers from excluded rows
//! should be persisted. The all-interface index only lives during selection.
use crate::domain::*;
use anyhow::{Result, ensure};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

fn address(value: &str) -> Option<IpAddr> {
    let host = value.split('/').next()?.split('%').next()?;
    Some(host.parse::<IpAddr>().ok()?.to_canonical())
}

pub(crate) struct TableScope<'a> {
    by_key: HashMap<(u64, u32), String>,
    names: HashSet<String>,
    owners: HashMap<&'a str, HashSet<&'a str>>,
    omit: HashSet<IpAddr>,
}

impl<'a> TableScope<'a> {
    // Match again after the user has chosen the interfaces. A reused index
    // or ambiguous kernel identity can never bind a row to the selected card.
    pub(crate) fn resolve(frozen: &[Adapter], all: &'a [Adapter], out: &mut Local) -> Result<Self> {
        ensure!(
            !frozen.is_empty(),
            "Najpierw wybierz co najmniej jedną kartę."
        );
        ensure!(
            out.cards.is_empty(),
            "Odczyt wymaga nowej listy interfejsów."
        );
        let mut keys = HashMap::new();
        let mut guids = HashMap::new();
        for a in all {
            *keys.entry((a.luid, a.index)).or_insert(0_u32) += 1;
            *guids.entry(a.guid.as_str()).or_insert(0_u32) += 1;
        }
        let mut requested = HashSet::new();
        for expected in frozen {
            ensure!(
                !expected.guid.is_empty() && requested.insert(expected.guid.as_str()),
                "Niejednoznaczny zakres kart."
            );
            let Some(card) = all.iter().find(|a| {
                expected.same_window(a)
                    && guids.get(a.guid.as_str()) == Some(&1)
                    && keys.get(&(a.luid, a.index)) == Some(&1)
            }) else {
                out.lost.push(expected.guid.clone());
                continue;
            };
            if expected.active() && !card.active() {
                out.lost.push(expected.guid.clone());
            }
            let mut selected = card.clone();
            selected.vpn = expected.vpn;
            out.cards.push(selected);
        }
        let scope = Self::index(all, &out.cards);
        for card in &mut out.cards {
            for entries in [&mut card.gateways, &mut card.dns] {
                let prior = entries.len();
                entries.retain(|ip| !scope.excluded(ip));
                out.redacted += (prior - entries.len()) as u64;
            }
        }
        out.incomplete |= !out.lost.is_empty();
        Ok(scope)
    }

    fn index(all: &'a [Adapter], cards: &[Adapter]) -> Self {
        let names: HashSet<String> = cards.iter().map(|a| a.guid.clone()).collect();
        let by_key = cards
            .iter()
            .map(|a| ((a.luid, a.index), a.guid.clone()))
            .collect();
        let mut owners: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut omit = HashSet::new();
        for a in all {
            let outside = !names.contains(&a.guid);
            for s in &a.ips {
                if let Some((ip, _)) = s.split_once('/') {
                    // Local assignment is exact including the IPv6 scope ID.
                    owners.entry(ip).or_default().insert(&a.guid);
                    if outside && let Some(ip) = address(ip) {
                        omit.insert(ip);
                    }
                }
            }
        }
        Self {
            by_key,
            names,
            owners,
            omit,
        }
    }

    // Suppression is deliberately broader than positive attribution. Treat
    // zone variants and IPv4-mapped IPv6 as potentially referring to the
    // same local address. Never use these aliases to establish ownership.
    fn excluded(&self, value: &str) -> bool {
        !self.omit.is_empty() && address(value).is_some_and(|ip| self.omit.contains(&ip))
    }

    pub(crate) fn contains(&self, key: (u64, u32)) -> bool {
        self.by_key.contains_key(&key)
    }

    pub(crate) fn neighbor(&self, out: &mut Local, key: (u64, u32), mut row: Neighbor) {
        let Some(guid) = self.by_key.get(&key) else {
            return;
        };
        if self.excluded(&row.ip) {
            out.redacted += 1;
            return;
        }
        row.guid.clone_from(guid);
        out.neighbors.push(row);
    }

    // A selected adapter and a disconnected TAP can have the same
    // link-local address in different zones. Accept only the selected
    // interface's own on-link host route, never a peer or a foreign zone.
    fn own_link_local(cards: &[Adapter], guid: &str, row: &Route) -> bool {
        let Some(host) = row.prefix.strip_suffix("/128") else {
            return false;
        };
        if row.next_hop != "::" {
            return false;
        }
        let Some(IpAddr::V6(ip)) = address(host) else {
            return false;
        };
        let Some(card) = cards.iter().find(|c| c.guid == guid) else {
            return false;
        };
        let zone = card.v6_index;
        if !ip.is_unicast_link_local() || zone == 0 {
            return false;
        }
        if host
            .split_once('%')
            .is_some_and(|(_, id)| id.parse::<u32>() != Ok(zone))
        {
            return false;
        }
        card.ips.iter().any(|entry| {
            let Some((raw, _)) = entry.split_once('/') else {
                return false;
            };
            address(raw) == Some(IpAddr::V6(ip))
                && raw
                    .split_once('%')
                    .is_some_and(|(_, id)| id.parse::<u32>() == Ok(zone))
        })
    }

    pub(crate) fn route(&self, out: &mut Local, key: (u64, u32), mut row: Route) {
        let Some(guid) = self.by_key.get(&key) else {
            return;
        };
        if self.excluded(&row.next_hop)
            || (self.excluded(&row.prefix) && !Self::own_link_local(&out.cards, guid, &row))
        {
            out.redacted += 1;
            return;
        }
        row.guid.clone_from(guid);
        out.routes.push(row);
    }

    pub(crate) fn sockets(&self, rows: Vec<Socket>, out: &mut Local) {
        for mut s in rows {
            if s.ip == "0.0.0.0" || s.ip == "::" {
                if !self.names.is_empty() {
                    s.guid.clear();
                    s.remote = None;
                    s.remote_port = None;
                    out.review.push(s)
                }
                continue;
            }
            let Some(owners) = self.owners.get(s.ip.as_str()) else {
                out.unassigned += 1;
                continue;
            };
            let Some(id) = owners.iter().find(|g| self.names.contains(**g)) else {
                continue;
            };
            if owners.len() != 1 {
                out.unassigned += 1;
                continue;
            }
            s.guid = (*id).to_owned();
            if s.remote.as_deref().is_some_and(|v| self.excluded(v)) {
                s.remote = None;
                s.remote_port = None;
                out.redacted += 1;
            }
            out.sockets.push(s);
        }
        out.sockets.sort();
        out.review.sort();
    }
}

pub fn select_sockets(all: &[Adapter], rows: Vec<Socket>, out: &mut Local) {
    TableScope::index(all, &out.cards).sockets(rows, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tunnel(n: u32) -> Adapter {
        Adapter {
            guid: format!("V{n}"),
            luid: u64::from(n),
            index: n,
            v6_index: n,
            kind: "VPN / Tunnel".into(),
            if_type: 53,
            description: "TAP-Windows".into(),
            status: 1,
            addresses_ok: true,
            ips: vec![format!("fe80::a%{n}/64"), format!("10.8.{n}.1/24")],
            ..Default::default()
        }
    }
    #[test]
    fn identical_link_local_addresses_have_separate_zones() {
        let mut a = tunnel(11);
        a.freeze_vpn(None, 0).unwrap();
        let all = [tunnel(11), tunnel(12)];
        let mut out = Local::default();
        let scope = TableScope::resolve(std::slice::from_ref(&a), &all, &mut out).unwrap();
        let input = |prefix: &str, next_hop: &str| Route {
            prefix: prefix.into(),
            next_hop: next_hop.into(),
            ..Default::default()
        };
        scope.route(&mut out, (11, 11), input("fe80::a/128", "::"));
        scope.route(&mut out, (11, 11), input("fe80::a%12/128", "::"));
        scope.route(&mut out, (11, 11), input("fe80::a/128", "fe80::a%12"));
        scope.route(&mut out, (11, 11), input("10.8.12.1/32", "0.0.0.0"));
        scope.route(&mut out, (12, 12), input("fe80::a/128", "::"));
        scope.sockets(
            ["fe80::a%11", "fe80::a%12", "fe80::a"]
                .into_iter()
                .map(|s| Socket {
                    ip: s.into(),
                    ..Default::default()
                })
                .collect(),
            &mut out,
        );
        assert_eq!(out.routes.len(), 1);
        assert_eq!(out.routes[0].prefix, "fe80::a/128");
        assert_eq!(out.sockets.len(), 1);
        assert_eq!(out.sockets[0].ip, "fe80::a%11");
        assert_eq!(out.unassigned, 1);
        assert_eq!(out.redacted, 3);
        assert_eq!(out.cards[0].vpn, a.vpn);
        assert!(!serde_json::to_string(&out).unwrap().contains("%12"));
    }
    #[test]
    fn reconnected_tap_with_new_address_cannot_receive_any_rows() {
        let a = tunnel(11);
        let mut next = a.clone();
        next.ips[1] = "10.27.4.1/24".into();
        let all = [next, tunnel(12)];
        let mut out = Local::default();
        let scope = TableScope::resolve(&[a, tunnel(12)], &all, &mut out).unwrap();
        assert_eq!(out.lost, ["V11"]);
        assert!(out.incomplete && !scope.contains((11, 11)) && scope.contains((12, 12)));
        assert!(!serde_json::to_string(&out).unwrap().contains("10.27.4.1"));
    }
}
