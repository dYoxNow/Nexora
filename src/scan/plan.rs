//! Validate an operator's proposed scope without generating a list of targets.
use crate::domain::Adapter;
use anyhow::{Context, Result, ensure};
use ipnet::{Ipv4Net, Ipv6Net};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(test)]
mod tests;

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum Profile {
    #[default]
    OtSafe,
    ItStandard,
    PassiveOnly,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtOptions {
    pub modbus: bool,
    pub sunspec: bool,
    pub s7: bool,
    pub mms: bool,
    pub opc_ua: bool,
    pub iec104: bool,
    pub dnp3: bool,
    pub enip: bool,
    pub bacnet: bool,
    pub fins: bool,
    pub fox: bool,
    pub knx: bool,
    pub coap: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ScanPlan {
    pub iface_guid: String,
    pub iface_luid: u64,
    pub ranges: Vec<String>,
    pub profile: Profile,
    pub confirmed_large: bool,
    pub ot: OtOptions,
    pub egress: bool,
    /// Probe TCP ports on every target, not only on hosts that answered ARP
    /// or ICMP (`--assume-up`). Off by default.
    pub assume_up: bool,
    /// Operator's TCP port list. Empty means the profile's base list.
    pub tcp_ports: Vec<u16>,
    /// Hosts to check on every TCP port 1-65535 ("Pełny TCP").
    pub full_tcp: Vec<IpAddr>,
    pub snmp: Snmp,
    /// Recognise services on open ports and ask UDP services. Off only for
    /// the TCP connect test of the limiter.
    pub identify: bool,
}

/// SNMP read access. The community is never written to the project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snmp {
    pub enabled: bool,
    pub community: String,
}

impl Default for Snmp {
    fn default() -> Self {
        Self {
            enabled: true,
            community: "public".into(),
        }
    }
}

/// IPv6 evidence must be from the same observation window on the selected interface.
#[derive(Debug, Default)]
pub struct Ipv6Evidence {
    pub iface_guid: String,
    pub iface_luid: u64,
    pub neighbors: BTreeSet<Ipv6Addr>,
    pub multicast_replies: BTreeSet<Ipv6Addr>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ScopeSummary {
    pub requested: u64,
    pub skipped: u64,
    pub warning: Option<&'static str>,
}

fn ipv4_prefixes(card: &Adapter) -> impl Iterator<Item = Ipv4Net> + '_ {
    card.ips
        .iter()
        .filter_map(|s| s.parse::<Ipv4Net>().ok())
        .filter(|n| {
            let ip = n.addr();
            !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
        })
}

/// Own addresses plus the network and broadcast address of each prefix.
fn excluded(card: &Adapter) -> BTreeSet<Ipv4Addr> {
    let mut excluded = BTreeSet::from([Ipv4Addr::BROADCAST]);
    for prefix in ipv4_prefixes(card) {
        excluded.insert(prefix.addr());
        // Point-to-point and host routes have no reserved broadcast address.
        if prefix.prefix_len() <= 30 {
            excluded.extend([prefix.network(), prefix.broadcast()]);
        }
    }
    excluded
}

/// IPv4 prefixes of the card, for on-link decisions and the source address.
pub fn card_prefixes(card: &Adapter) -> Vec<Ipv4Net> {
    ipv4_prefixes(card).collect()
}

/// The prefix whose address the scan uses as its source.
pub fn source_prefix(card: &Adapter) -> Option<Ipv4Net> {
    default_prefix(card)
}

fn default_prefix(card: &Adapter) -> Option<Ipv4Net> {
    ipv4_prefixes(card).min_by_key(|n| n.addr().is_link_local())
}

impl ScanPlan {
    pub fn from_adapter(card: &Adapter) -> Self {
        Self {
            iface_guid: card.guid.clone(),
            iface_luid: card.luid,
            ranges: default_prefix(card)
                .map(|p| p.trunc().to_string())
                .into_iter()
                .collect(),
            identify: true,
            ..Self::default()
        }
    }

    pub fn validate(&self, current: &Adapter, evidence: &Ipv6Evidence) -> Result<ScopeSummary> {
        ensure!(
            current.active()
                && !self.iface_guid.trim().is_empty()
                && self.iface_luid != 0
                && self.iface_guid == current.guid
                && self.iface_luid == current.luid,
            "Wybrana karta jest niedostępna lub zmieniła tożsamość."
        );
        let primary = default_prefix(current);
        let isolated =
            current.gateways.is_empty() || primary.is_some_and(|p| p.addr().is_link_local());
        let warning = isolated.then_some("Brak DHCP lub kabel w izolowanej sieci");
        if self.profile == Profile::PassiveOnly {
            ensure!(
                !self.egress && self.ot == OtOptions::default(),
                "Tryb pasywny wyklucza sondy i test wyjścia."
            );
            return Ok(ScopeSummary {
                requested: 0,
                skipped: 0,
                warning,
            });
        }

        ensure!(!self.ranges.is_empty(), "Wybierz zakres ręcznie.");
        ensure!(
            current.addresses_ok,
            "Niepełny odczyt adresów wybranej karty."
        );
        let excluded = excluded(current);
        let mut requested = 0_u64;
        let mut skipped = 0_u64;
        for raw in &self.ranges {
            let raw = raw.trim();
            if raw.contains(':') {
                self.check_ipv6(raw, current, evidence)?;
                requested += 1;
            } else {
                ensure!(primary.is_some(), "Brak adresu IPv4 na wybranej karcie.");
                let (first, last, mut omit) = check_ipv4(raw, &excluded)?;
                let count = u64::from(u32::from(last)) - u64::from(u32::from(first)) + 1;
                ensure!(count <= 65536, "Zakres przekracza 65 536 adresów.");
                ensure!(
                    count < 65536 || !first.is_link_local(),
                    "Brak DHCP lub kabel w izolowanej sieci. Wybierz ręcznie zakres mniejszy niż /16."
                );
                omit.extend(excluded.range(first..=last).copied());
                requested += count;
                skipped += omit.len() as u64;
            }
            ensure!(
                requested <= 65536,
                "Łączny zakres przekracza 65 536 adresów."
            );
        }
        ensure!(
            !isolated || requested < 65536,
            "Brak DHCP lub kabel w izolowanej sieci. Wybierz ręcznie zakres mniejszy niż /16."
        );
        ensure!(
            requested <= 1024 || self.confirmed_large,
            "Ponad 1024 adresy. Potwierdź rozszerzony zakres."
        );
        ensure!(
            skipped < requested,
            "Zakres zawiera wyłącznie adresy wykluczone."
        );
        Ok(ScopeSummary {
            requested,
            skipped,
            warning,
        })
    }

    /// The validated targets in ascending order, without duplicates and
    /// without the addresses that `validate` reports as skipped.
    pub fn targets(&self, current: &Adapter, evidence: &Ipv6Evidence) -> Result<Vec<IpAddr>> {
        self.validate(current, evidence)?;
        if self.profile == Profile::PassiveOnly {
            return Ok(Vec::new());
        }
        let mut out = BTreeSet::new();
        let excluded = excluded(current);
        for raw in &self.ranges {
            let raw = raw.trim();
            if raw.contains(':') {
                let address = raw.split('/').next().unwrap_or(raw);
                out.insert(IpAddr::V6(
                    address.parse().context("Oczekiwano adresu IPv6.")?,
                ));
                continue;
            }
            let (first, last, omit) = check_ipv4(raw, &excluded)?;
            out.extend(
                (u32::from(first)..=u32::from(last))
                    .map(Ipv4Addr::from)
                    .filter(|ip| !omit.contains(ip) && !excluded.contains(ip))
                    .map(IpAddr::V4),
            );
        }
        Ok(out.into_iter().collect())
    }

    fn check_ipv6(&self, raw: &str, card: &Adapter, evidence: &Ipv6Evidence) -> Result<()> {
        let address = if raw.contains('/') {
            let prefix: Ipv6Net = raw.parse().context("Nieprawidłowy prefiks IPv6.")?;
            ensure!(
                prefix.prefix_len() == 128,
                "Przeglądanie zakresów IPv6 jest wyłączone."
            );
            prefix.addr()
        } else {
            raw.parse::<Ipv6Addr>()
                .context("Oczekiwano pojedynczego adresu IPv6.")?
        };
        let local = card.ips.iter().any(|s| {
            s.split(['/', '%'])
                .next()
                .and_then(|v| v.parse::<IpAddr>().ok())
                == Some(IpAddr::V6(address))
        });
        ensure!(
            !local
                && !address.is_multicast()
                && !address.is_unspecified()
                && !address.is_loopback()
                && address.to_ipv4_mapped().is_none()
                && self.iface_guid == evidence.iface_guid
                && self.iface_luid == evidence.iface_luid
                && (evidence.neighbors.contains(&address)
                    || evidence.multicast_replies.contains(&address)),
            "IPv6 wymaga wpisu sąsiada lub odpowiedzi multicast z wybranej karty."
        );
        Ok(())
    }
}

fn check_ipv4(
    raw: &str,
    excluded: &BTreeSet<Ipv4Addr>,
) -> Result<(Ipv4Addr, Ipv4Addr, BTreeSet<Ipv4Addr>)> {
    let mut omit = BTreeSet::new();
    let (first, last) = if let Some((a, b)) = raw.split_once('-') {
        (
            a.trim().parse().context("Błędny początek zakresu.")?,
            b.trim().parse().context("Błędny koniec zakresu.")?,
        )
    } else {
        let net: Ipv4Net = raw
            .parse()
            .context("Oczekiwano prefiksu IPv4 lub zakresu od-do.")?;
        if net.prefix_len() <= 30 {
            omit.extend([net.network(), net.broadcast()]);
        }
        (net.network(), net.broadcast())
    };
    ensure!(first <= last, "Odwrócony zakres adresów.");
    ensure!(
        !first.is_unspecified()
            && (last < Ipv4Addr::new(224, 0, 0, 0) || first > Ipv4Addr::new(239, 255, 255, 255)),
        "Adres nieokreślony lub zakres multicast."
    );
    ensure!(
        first != last || !excluded.contains(&first),
        "Adres lokalny, sieci lub rozgłoszeniowy."
    );
    Ok((first, last, omit))
}
