use super::*;

/// A repeated address and VLAN are not enough to relate observations in
/// different routing contexts, bridge domains or IPv6 zones.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Realm<'a> {
    domain: &'a str,
    l2: &'a str,
    vlan: &'a str,
    vrf: &'a str,
    ip: std::net::IpAddr,
    scope: &'a str,
}

fn identity(r: &Record) -> Option<(Realm<'_>, String)> {
    let v = r.get("ip").trim();
    let (host, scope) = v.split_once('%').unwrap_or((v, ""));
    let ip = host.parse::<std::net::IpAddr>().ok()?;
    if ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() || r.domain.trim().is_empty() {
        return None;
    }
    let mac = canon_mac(r.get("mac"))?;
    if !mac.chars().any(|a| a != '0' && a != ':')
        || u8::from_str_radix(&mac[..2], 16).ok()? & 1 == 1
    {
        return None;
    }
    Some((
        Realm {
            domain: &r.domain,
            l2: r.get("l2_domain"),
            vlan: r.get("vlan"),
            vrf: r.get("vrf"),
            ip,
            scope,
        },
        mac,
    ))
}

pub(super) fn series(reg: &Register, at: Time) -> Vec<Record> {
    let mut out = vec![];
    let mut bins = BTreeMap::<Realm, Vec<(Time, String, Id)>>::new();
    let mut leases = BTreeMap::<(Realm, String), Vec<(Time, Id)>>::new();
    for r in reg
        .records
        .values()
        .filter(|r| r.at > 0 && r.at <= at && matches!(r.section.as_str(), "arp" | "dhcp"))
    {
        let Some((realm, mac)) = identity(r) else {
            continue;
        };
        if r.section == "dhcp" {
            leases.entry((realm, mac)).or_default().push((r.at, r.id));
        } else {
            bins.entry(realm).or_default().push((r.at, mac, r.id));
        }
    }
    for values in leases.values_mut() {
        values.sort_unstable();
    }
    for (realm, mut rows) in bins {
        rows.sort_unstable();
        rows.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        for pair in rows.windows(2) {
            if pair[0].1 == pair[1].1 {
                continue;
            }
            let a = &reg.records[&pair[0].2];
            let b = &reg.records[&pair[1].2];
            let simultaneous = a.at.abs_diff(b.at) <= 1000;
            let lease = leases
                .get(&(realm.clone(), pair[1].1.clone()))
                .and_then(|list| {
                    let after = list.partition_point(|(time, _)| *time <= b.at);
                    let (time, id) = list.get(after.checked_sub(1)?)?;
                    (*time > a.at).then_some(*id)
                });
            let point = Point {
                base: b.id,
                domain: realm.domain,
                label: if b.get("interface_id").is_empty() {
                    realm.domain
                } else {
                    b.get("interface_id")
                },
                start: a.at,
                end: b.at,
                source: Some(b),
                local: false,
            };
            let mut change = format!("{} • {} → {}", b.get("ip"), a.get("mac"), b.get("mac"));
            for (name, value) in [("VLAN", realm.vlan), ("VRF", realm.vrf), ("L2", realm.l2)] {
                if !value.is_empty() {
                    let _ = write!(change, " • {name} {value}");
                }
            }
            let meaning = if simultaneous {
                "Sprzeczne obserwacje w oknie jednej sekundy."
            } else if lease.is_some() {
                "Możliwa kolejna dzierżawa, zgodna z wpisem DHCP."
            } else {
                "Możliwa zmiana urządzenia lub adresacji."
            };
            let mut r=point.result("OM.BIND","REVIEW",2,["Historia IP–MAC",&change,meaning,"HA, proxy ARP, NAT, migracja lub niespójny zegar wymagają wyjaśnienia.","Porównaj czasy dzierżaw, identyfikatory urządzeń, historię zmian i eksport FDB."]);
            r.refs.insert(a.id);
            if let Some(id) = lease {
                r.refs.insert(id);
            }
            out.push(r);
        }
    }
    out
}
