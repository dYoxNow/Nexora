//! Evidence about existing VPN paths. Never loads client settings, profile
//! names or credentials and never dials, disconnects or changes a route.
use crate::domain::{Adapter, Id, Local, Route};
use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const VERSION: &str = "VPN.1";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    L2tpIpsec,
    Sstp,
    OpenVpn,
    FortiSsl,
    FortiIpsec,
    Ipsec,
    Ikev2,
    WireGuard,
    Other,
}
impl Protocol {
    pub const ALL: [Protocol; 9] = [
        Self::L2tpIpsec,
        Self::Sstp,
        Self::OpenVpn,
        Self::FortiSsl,
        Self::FortiIpsec,
        Self::Ipsec,
        Self::Ikev2,
        Self::WireGuard,
        Self::Other,
    ];
    pub fn label(self, en: bool) -> &'static str {
        match self {
            Self::L2tpIpsec => "L2TP/IPsec",
            Self::Sstp => "SSTP",
            Self::OpenVpn => "OpenVPN",
            Self::FortiSsl => "FortiClient SSL VPN",
            Self::FortiIpsec => "FortiClient IPsec",
            Self::Ipsec => "IPsec",
            Self::Ikev2 => "IKEv2/IPsec",
            Self::WireGuard => "WireGuard",
            Self::Other => tr(en, "Inny VPN", "Other VPN"),
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::L2tpIpsec => "l2tp",
            Self::Sstp => "sstp",
            Self::OpenVpn => "openvpn",
            Self::FortiSsl => "forti-ssl",
            Self::FortiIpsec => "forti-ipsec",
            Self::Ipsec => "ipsec",
            Self::Ikev2 => "ikev2",
            Self::WireGuard => "wg",
            Self::Other => "other",
        }
    }
}

fn tr(en: bool, pl: &'static str, english: &'static str) -> &'static str {
    if en { english } else { pl }
}

/// A declaration, never deduced from a driver description.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Binding {
    pub protocol: Protocol,
    /// Host interface, e.g. policy-based IPsec without a distinct IP interface.
    pub shared: bool,
}
impl Binding {
    pub fn for_card(mut self, a: &Adapter) -> Self {
        self.shared |= a.physical;
        self
    }
}
/// One immutable snapshot of the user's selection. A stable site number is
/// opt-in for one audit only; zero assigns a fresh observation namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub binding: Option<Binding>,
    pub id: Id,
    pub site: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hint {
    L2tp,
    Sstp,
    OpenVpn,
    Fortinet,
    FortiSsl,
    FortiIpsec,
    Ipsec,
    Ikev2,
    WireGuard,
    Tap,
    Tun,
    Ppp,
    Tunnel,
}
impl Hint {
    pub fn label(self, en: bool) -> &'static str {
        match self {
            Self::L2tp => "L2TP",
            Self::Sstp => "SSTP",
            Self::OpenVpn => "OpenVPN",
            Self::Fortinet => tr(en, "Fortinet • typ nieustalony", "Fortinet • type unknown"),
            Self::FortiSsl => "Fortinet SSL VPN",
            Self::FortiIpsec => "Fortinet IPsec",
            Self::Ipsec => "IPsec",
            Self::Ikev2 => "IKEv2",
            Self::WireGuard => "WireGuard",
            Self::Tap => "TAP-Windows",
            Self::Tun => "Wintun",
            Self::Ppp => "PPP",
            Self::Tunnel => tr(en, "Tunel • typ nieustalony", "Tunnel • type unknown"),
        }
    }
}

/// A VPN plug-in can be reported as SSTP by Windows, and TAP, Wintun and
/// PPP are shared by many products. These are filter hints, never identity.
pub fn hint(if_type: u32, text: &str) -> Option<Hint> {
    if if_type == 24 {
        return None;
    }
    let s = text.to_ascii_lowercase();
    let has = |names: &[&str]| names.iter().any(|k| s.contains(k));
    let ipsec = has(&["ipsec", "ip-sec", "ip sec"]);
    Some(
        if has(&["forticlient", "fortinet", "forti client", "fortissl"]) {
            if ipsec && !s.contains("ssl") {
                Hint::FortiIpsec
            } else if !ipsec && s.contains("ssl") {
                Hint::FortiSsl
            } else {
                Hint::Fortinet
            }
        } else if has(&["openvpn", "ovpn-dco", "open vpn"]) {
            Hint::OpenVpn
        } else if s.contains("wireguard") {
            Hint::WireGuard
        } else if s.contains("l2tp") {
            Hint::L2tp
        } else if s.contains("sstp") {
            Hint::Sstp
        } else if s.contains("ikev2") {
            Hint::Ikev2
        } else if ipsec {
            Hint::Ipsec
        } else if has(&["tap-windows", "tap-win32"]) {
            Hint::Tap
        } else if s.contains("wintun") {
            Hint::Tun
        } else if if_type == 23 {
            Hint::Ppp
        } else if has(&["isatap", "teredo", "6to4", "ip-https"]) {
            return None;
        } else if if_type == 131 || has(&["vpn", "tunnel", "tunel"]) {
            Hint::Tunnel
        } else {
            return None;
        },
    )
}

impl Adapter {
    pub fn vpn_hint(&self) -> Option<Hint> {
        if self.if_type == 24 || self.kind == "Loopback" {
            return None;
        }
        let desc = format!("{} {}", self.description, self.name);
        hint(self.if_type, &desc).or_else(|| {
            (self.kind == "VPN / Tunnel" && self.description.is_empty() && self.if_type == 0)
                .then_some(Hint::Tunnel)
        })
    }
    pub fn vpn_candidate(&self) -> bool {
        self.vpn.is_some() || self.vpn_hint().is_some()
    }
    pub fn vpn_active(&self) -> bool {
        self.active()
            && self.addresses_ok
            && self.vpn_candidate()
            && (!self.physical || self.vpn.is_some_and(|w| w.binding.is_some()))
            && (self.has_unicast_family(false) || self.has_unicast_family(true))
    }
    pub fn vpn_shared(&self) -> bool {
        self.vpn.and_then(|w| w.binding).is_some_and(|b| b.shared)
            || (self.physical && self.vpn_candidate())
    }
    pub fn vpn_label(&self, en: bool) -> Option<String> {
        if let Some(b) = self.vpn.and_then(|w| w.binding) {
            let suffix = if self.vpn_shared() {
                tr(en, "wspólna karta", "shared adapter")
            } else {
                tr(en, "osobna karta", "dedicated adapter")
            };
            Some(format!(
                "{} • {} • {suffix}",
                b.protocol.label(en),
                tr(en, "operator", "operator")
            ))
        } else {
            self.vpn_hint().map(|h| {
                format!(
                    "{} • {}",
                    h.label(en),
                    tr(en, "wskazówka Windows", "Windows hint")
                )
            })
        }
    }
    pub fn freeze_vpn(&mut self, binding: Option<Binding>, site: u16) -> Result<()> {
        ensure!(site <= 9999, "Numer sieci VPN spoza zakresu 0–9999.");
        ensure!(
            binding.is_none() || (self.if_type != 24 && self.kind != "Loopback"),
            "Pętla lokalna nie jest kartą VPN."
        );
        let binding = binding.map(|b| b.for_card(self));
        ensure!(
            site == 0 || binding.is_some_and(|b| !b.shared),
            "Stały numer sieci wymaga wybrania typu VPN i osobnej karty."
        );
        self.vpn = (binding.is_some() || self.vpn_hint().is_some()).then(|| Window {
            binding,
            id: Id::new_v4(),
            site,
        });
        Ok(())
    }
    pub(crate) fn observation_domain(&self, base: String) -> String {
        match self.vpn {
            Some(w) => {
                if let Some(b) = w.binding
                    && !self.vpn_shared()
                    && (1..=9999).contains(&w.site)
                {
                    format!("{base}:vpn:{}:{}", b.protocol.key(), w.site)
                } else {
                    format!("{base}:vpn:{}", w.id)
                }
            }
            // Historical snapshots retain their original namespace.
            None => base,
        }
    }
    pub fn comparable_vpn(&self, other: &Self) -> bool {
        if !self.vpn_candidate() && !other.vpn_candidate() {
            return true;
        }
        self.vpn
            .is_some_and(|w| w.site > 0 && w.site <= 9999 && w.binding.is_some())
            && other.vpn.is_some()
            && !self.vpn_shared()
            && !other.vpn_shared()
            && self.net() == other.net()
    }
    /// The OS GUID may outlive a session. A change of observed identity,
    /// address set or state makes a live VPN sample unusable. Reordering
    /// the address list alone is immaterial.
    pub fn same_window(&self, current: &Self) -> bool {
        if !self.key_matches(&current.guid, current.index, current.luid)
            || self.compartment != current.compartment
        {
            return false;
        }
        if !self.vpn_candidate() && !current.vpn_candidate() {
            return true;
        }
        self.v6_index == current.v6_index
            && self.status == current.status
            && self.if_type == current.if_type
            && self.physical == current.physical
            && self.name == current.name
            && self.description == current.description
            && self.mac == current.mac
            && self.addresses_ok == current.addresses_ok
            && self.ips.len() == current.ips.len()
            && self.ips.iter().all(|ip| current.ips.contains(ip))
    }
}

/// Unscoped CIDR notation for the route comparisons. Windows may append an
/// IPv6 scope ID before the slash. It is local to the already matched card.
fn prefix(s: &str) -> Option<IpNet> {
    let (a, n) = s.split_once('/')?;
    let ip = if let Some((ip, zone)) = a.split_once('%') {
        if !ip.contains(':') || zone.parse::<u32>().is_err() {
            return None;
        }
        ip
    } else {
        a
    };
    let net = IpNet::new(ip.parse().ok()?, n.parse().ok()?).ok()?;
    (net == net.trunc()).then_some(net)
}
fn local_only(net: IpNet, a: &Adapter) -> bool {
    if net.prefix_len() == 0 {
        return false;
    }
    let addr = net.addr();
    let host = net.prefix_len() == if addr.is_ipv6() { 128 } else { 32 };
    if host
        && (addr.is_unspecified()
            || a.ips.iter().any(|v| {
                v.split(['%', '/'])
                    .next()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    == Some(addr)
            }))
    {
        return true;
    }
    let n = net.prefix_len();
    match addr {
        IpAddr::V4(v) => {
            (v.is_loopback() && n >= 8)
                || (v.is_link_local() && n >= 16)
                || (v.is_multicast() && n >= 4)
                || v.is_broadcast()
                || (host
                    && a.ips.iter().any(|s| {
                        s.parse::<IpNet>()
                            .is_ok_and(|p| p.prefix_len() < 31 && p.broadcast() == addr)
                    }))
        }
        IpAddr::V6(v) => {
            (v.is_loopback() && host)
                || (v.is_unicast_link_local() && n >= 10)
                || (v.is_multicast() && n >= 8)
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Coverage {
    pub unicast: bool,
    pub total: usize,
    pub ignored: usize,
    pub defaults: usize,
    pub pair: bool,
    pub public_v6_pair: bool,
    pub specific: usize,
}
impl Coverage {
    pub fn summary(&self, en: bool) -> String {
        let mut parts = vec![];
        if !self.unicast {
            parts.push(tr(en, "bez adresu unicast", "no unicast address").into())
        }
        if self.defaults > 0 {
            parts.push(format!(
                "{} /0 × {}",
                tr(en, "domyślna", "default"),
                self.defaults
            ))
        }
        if self.pair {
            parts.push(tr(en, "para tras /1", "pair of /1 routes").into())
        }
        if self.public_v6_pair {
            parts.push("2000::/4 + 3000::/4".into())
        }
        if self.specific > 0 {
            parts.push(format!(
                "{} {}",
                tr(en, "szczegółowe", "specific"),
                self.specific
            ))
        }
        if self.total == 0 {
            parts.push(tr(en, "brak wpisów", "no entries").into())
        } else if self.ignored == self.total {
            parts.push(tr(en, "bez innych tras", "no other routes").into())
        }
        if self.ignored > 0 {
            parts.push(format!(
                "{} {}",
                tr(en, "pominięte", "excluded"),
                self.ignored
            ))
        }
        parts.join(" • ")
    }
}
/// Describe observed entries, never infer split/full policy or coverage of
/// a remote service from them. Duplicate halves cannot fake a complete pair.
pub fn coverage(a: &Adapter, routes: &[Route], v6: bool) -> Coverage {
    let mut c = Coverage {
        unicast: a.has_unicast_family(v6),
        ..Default::default()
    };
    let mut halves = [0; 2];
    let mut global = [0; 2];
    for r in routes
        .iter()
        .filter(|r| r.guid == a.guid && r.prefix.contains(':') == v6)
    {
        c.total += 1;
        let Some(p) = prefix(&r.prefix) else {
            c.ignored += 1;
            continue;
        };
        if local_only(p, a) {
            c.ignored += 1;
            continue;
        }
        match p.prefix_len() {
            0 => c.defaults += 1,
            1 => halves[usize::from(!p.addr().is_unspecified())] += 1,
            4 if p.to_string() == "2000::/4" => global[0] += 1,
            4 if p.to_string() == "3000::/4" => global[1] += 1,
            _ => c.specific += 1,
        }
    }
    c.pair = halves[0] > 0 && halves[1] > 0;
    c.public_v6_pair = global[0] > 0 && global[1] > 0;
    if !c.pair {
        c.specific += halves[0] + halves[1]
    }
    if !c.public_v6_pair {
        c.specific += global[0] + global[1]
    }
    c
}

#[derive(Clone, Debug)]
pub struct Path<'a> {
    pub adapter: &'a Adapter,
    pub route: &'a Route,
    pub metric: u64,
    pub length: u8,
    pub ready: bool,
    pub best: bool,
}
pub fn usable_destination(destination: IpAddr) -> bool {
    !(destination.is_loopback()
        || destination.is_multicast()
        || destination.is_unspecified()
        || match destination {
            IpAddr::V4(v) => v.is_link_local() || v.is_broadcast(),
            IpAddr::V6(v) => v.is_unicast_link_local() || v.to_ipv4_mapped().is_some(),
        })
}
/// Pure offline match in a frozen selection, retaining ties. Invalid and
/// missing metric sources, lost interfaces and down links cannot be best.
/// No DNS resolution or network I/O; no destination is saved.
pub fn paths<'a>(local: &'a Local, guid: Option<&str>, destination: IpAddr) -> Vec<Path<'a>> {
    if !usable_destination(destination) {
        return vec![];
    }
    let mut matches = Vec::new();
    for a in &local.cards {
        if guid.is_some_and(|id| a.guid != id) {
            continue;
        }
        let v6 = destination.is_ipv6();
        let card_metric = if v6 { a.metric6 } else { a.metric4 };
        let up = a.active()
            && a.addresses_ok
            && a.has_unicast_family(v6)
            && !local.lost.contains(&a.guid)
            && local.cards.iter().filter(|c| c.guid == a.guid).count() == 1;
        for r in local.routes.iter().filter(|r| r.guid == a.guid) {
            let Some(net) = prefix(&r.prefix) else {
                continue;
            };
            if !net.contains(&destination) {
                continue;
            }
            let metric = u64::from(r.metric) + u64::from(card_metric);
            matches.push(Path {
                adapter: a,
                route: r,
                metric,
                length: net.prefix_len(),
                ready: up && card_metric != u32::MAX && r.metric != u32::MAX,
                best: false,
            })
        }
    }
    matches.sort_by_key(|m| {
        (
            m.adapter.compartment,
            !m.ready,
            std::cmp::Reverse(m.length),
            m.metric,
            &m.adapter.guid,
            &m.route.next_hop,
        )
    });
    for group in matches.chunk_by_mut(|a, b| a.adapter.compartment == b.adapter.compartment) {
        if let Some(first) = group.first().filter(|m| m.ready) {
            let key = (first.length, first.metric);
            for m in group {
                m.best = m.ready && (m.length, m.metric) == key
            }
        }
    }
    matches
}

/// A transient system-wide read error makes only the selected VPNs
/// unverifiable. Do not retain identifiers of adapters outside that scope.
pub(crate) fn changed(expected: &Adapter, all: &[Adapter]) -> bool {
    let mut matching = all.iter().filter(|a| {
        a.guid == expected.guid || (a.index == expected.index && a.luid == expected.luid)
    });
    match matching.next() {
        Some(current) => matching.next().is_some() || !expected.same_window(current),
        None => true,
    }
}
