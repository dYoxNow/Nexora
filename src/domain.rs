//! Persistent IDs and observations. A network address is not a device identity.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use time::OffsetDateTime;
pub use uuid::Uuid as Id;
pub type Fields = BTreeMap<String, String>;
pub type IdMap<T> = BTreeMap<Id, T>;
pub type Ids = BTreeSet<Id>;
pub type Time = i64;
pub const SCHEMA: u32 = 2;
pub const DEMO_DOMAIN: &str = "PV-05";
pub fn now() -> Time {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}
pub fn iso(t: Time) -> String {
    if t <= 0 {
        return "—".into();
    }
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(t) * 1_000_000)
        .ok()
        .and_then(|d| {
            d.format(time::macros::format_description!(
                "[year]-[month]-[day] [hour]:[minute]:[second] UTC"
            ))
            .ok()
        })
        .unwrap_or_default()
}
pub fn day(t: Time) -> String {
    iso(t).chars().take(10).collect()
}
pub fn clock(t: Time) -> String {
    iso(t).chars().skip(11).take(8).collect()
}
pub fn hash(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes.as_ref()))
}
pub fn stable(base: Id, key: &str) -> Id {
    Id::new_v5(&base, key.as_bytes())
}
pub fn short(id: Id) -> String {
    id.simple().to_string()[..8].into()
}
pub fn clip(s: &str, n: usize) -> String {
    let mut it = s.char_indices();
    if let Some((pos, _)) = it.nth(n) {
        format!("{}…", &s[..pos])
    } else {
        s.into()
    }
}
pub fn split(s: &str) -> impl Iterator<Item = &str> {
    s.split([';', ',', '|', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
}
pub fn field<'a>(f: &'a Fields, k: &str) -> &'a str {
    f.get(k).map(String::as_str).unwrap_or_default()
}
pub fn fields<const N: usize>(pairs: [(&str, &str); N]) -> Fields {
    pairs
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}
pub fn mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
pub fn canon_mac(s: &str) -> Option<String> {
    let s: String = s
        .chars()
        .filter(|x| !matches!(x, ':' | '-' | '.' | ' '))
        .collect();
    if !matches!(s.len(), 12 | 16) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|s| String::from_utf8_lossy(s).to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":"),
    )
}

#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub enum Strength {
    Field,
    Strong,
    Probable,
    #[default]
    Unknown,
    Conflict,
}
impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Self::Field => "Potwierdzone terenowo",
            Self::Strong => "Silnie udokumentowane",
            Self::Probable => "Prawdopodobne",
            Self::Unknown => "Nieustalone",
            Self::Conflict => "Sprzeczne",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Adapter {
    pub guid: String,
    pub luid: u64,
    pub index: u32,
    pub v6_index: u32,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub if_type: u32,
    pub physical: bool,
    pub status: u32,
    pub media: i32,
    pub speed: u64,
    pub tx_speed: u64,
    pub mtu: u32,
    pub mac: String,
    pub mac_len: u32,
    pub ips: Vec<String>,
    pub gateways: Vec<String>,
    pub dns: Vec<String>,
    pub metric4: u32,
    pub metric6: u32,
    pub compartment: u32,
    pub ncsi: Option<i32>,
    pub addresses_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<crate::vpn::Window>,
    pub at: Time,
}
impl Adapter {
    pub fn active(&self) -> bool {
        self.status == 1
    }
    pub fn state(&self) -> &'static str {
        match self.status {
            1 => "Up",
            2 => "Down",
            3 => "Testing",
            5 => "Dormant",
            6 => "NotPresent",
            7 => "LowerLayerDown",
            _ => "Unknown",
        }
    }
    pub fn net(&self) -> String {
        self.observation_domain(format!("if:{}:{}", self.guid, self.compartment))
    }
    pub fn active_ethernet(&self) -> bool {
        self.active() && self.physical && self.kind == "Ethernet" && !self.vpn_candidate()
    }
    /// Scope check only. Interface routing and actual source address are
    /// independently verified by the opt-in HTTPS client.
    pub fn has_unicast_family(&self, v6: bool) -> bool {
        self.ips.iter().any(|value| {
            let Some((raw, mask)) = value.split_once('/') else {
                return false;
            };
            let Ok(ip) = raw
                .split('%')
                .next()
                .unwrap_or("")
                .parse::<std::net::IpAddr>()
            else {
                return false;
            };
            if ip.is_ipv6() != v6
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || mask
                    .parse::<u8>()
                    .ok()
                    .is_none_or(|n| n > if v6 { 128 } else { 32 })
            {
                return false;
            }
            match ip {
                std::net::IpAddr::V4(a) => !a.is_broadcast() && !a.is_link_local(),
                std::net::IpAddr::V6(a) => {
                    !a.is_unicast_link_local() && a.to_ipv4_mapped().is_none()
                }
            }
        })
    }
    pub fn key_matches(&self, guid: &str, index: u32, luid: u64) -> bool {
        self.guid == guid && self.index == index && self.luid == luid
    }
    pub fn owns(&self, ip: &str) -> bool {
        self.ips.iter().any(|a| a.split('/').next() == Some(ip))
    }
    pub fn prefix(&self, ip: &str) -> Option<String> {
        let addr = ip.split('%').next()?.parse::<std::net::IpAddr>().ok()?;
        self.ips
            .iter()
            .filter_map(|s| {
                let (a, len) = s.split_once('/')?;
                ipnet::IpNet::new(a.split('%').next()?.parse().ok()?, len.parse().ok()?).ok()
            })
            .filter(|n| n.contains(&addr))
            .max_by_key(|n| n.prefix_len())
            .map(|n| n.trunc().to_string())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Neighbor {
    pub guid: String,
    pub ip: String,
    pub mac: String,
    pub mac_len: u32,
    pub state: String,
    pub at: Time,
}
impl Neighbor {
    pub fn candidate(&self) -> bool {
        if matches!(self.state.as_str(), "Unreachable" | "Incomplete")
            || self.mac.is_empty()
            || self.mac == "00:00:00:00:00:00"
        {
            return false;
        }
        if self
            .mac
            .split(':')
            .next()
            .and_then(|b| u8::from_str_radix(b, 16).ok())
            .is_some_and(|b| b & 1 == 1)
        {
            return false;
        }
        self.ip
            .split('%')
            .next()
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| !ip.is_multicast() && !ip.is_unspecified() && !ip.is_loopback())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Route {
    pub guid: String,
    pub prefix: String,
    pub next_hop: String,
    pub metric: u32,
    pub protocol: i32,
    pub origin: i32,
    pub age: u32,
    pub at: Time,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Socket {
    pub guid: String,
    pub ip: String,
    pub port: u16,
    pub proto: String,
    pub state: String,
    pub remote: Option<String>,
    pub remote_port: Option<u16>,
    pub at: Time,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Counter {
    pub ms: u64,
    pub rx: u64,
    pub tx: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub drops: u64,
    pub errors: u64,
    pub nonunicast: u64,
    pub speed: u64,
    pub up: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct Rate {
    pub ms: u64,
    pub span: u64,
    pub rx: f64,
    pub tx: f64,
    pub packets: u64,
    pub nonunicast: u64,
    pub errors: u64,
    pub drops: u64,
    pub event: String,
}
impl Counter {
    pub fn delta(&self, prev: &Counter) -> Rate {
        let span = self.ms.saturating_sub(prev.ms);
        let mut r = Rate {
            ms: self.ms,
            span,
            ..Rate::default()
        };
        let event = if !self.up {
            "link down"
        } else if !prev.up {
            "link up"
        } else if self.speed != prev.speed {
            "speed"
        } else if span == 0 {
            "clock"
        } else if self.rx < prev.rx
            || self.tx < prev.tx
            || self.drops < prev.drops
            || self.errors < prev.errors
            || self.rx_packets < prev.rx_packets
            || self.tx_packets < prev.tx_packets
            || self.nonunicast < prev.nonunicast
        {
            "reset"
        } else {
            ""
        };
        if !event.is_empty() {
            r.event = event.into();
            return r;
        }
        r.rx = (self.rx - prev.rx) as f64 * 8000.0 / span as f64;
        r.tx = (self.tx - prev.tx) as f64 * 8000.0 / span as f64;
        r.packets =
            (self.rx_packets - prev.rx_packets).saturating_add(self.tx_packets - prev.tx_packets);
        r.drops = self.drops - prev.drops;
        r.errors = self.errors - prev.errors;
        r.nonunicast = self.nonunicast - prev.nonunicast;
        r
    }
}
fn zero_count(n: &u64) -> bool {
    *n == 0
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Local {
    pub start: Time,
    pub end: Time,
    pub cards: Vec<Adapter>,
    pub lost: Vec<String>,
    pub neighbors: Vec<Neighbor>,
    pub routes: Vec<Route>,
    pub sockets: Vec<Socket>,
    pub review: Vec<Socket>,
    pub unassigned: u64,
    /// Number of fields or entries suppressed to avoid exposing a different
    /// local interface. No identifiers of the suppressed items are retained.
    #[serde(skip_serializing_if = "zero_count")]
    pub redacted: u64,
    pub rates: BTreeMap<String, Vec<Rate>>,
    pub issues: Vec<String>,
    pub states: Fields,
    pub recorder: String,
    pub incomplete: bool,
    pub nmap: Detection,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum Availability {
    Detected,
    Missing,
    #[default]
    Unverified,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Detection {
    pub state: Availability,
    pub version: String,
    pub stale: bool,
}
impl Detection {
    pub fn label(&self) -> &'static str {
        match self.state {
            Availability::Detected => "Wykryto lokalnie",
            Availability::Missing => "Nie wykryto",
            Availability::Unverified => "Nie można zweryfikować",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Port {
    pub protocol: String,
    pub number: u16,
    pub state: String,
    pub reason: String,
    pub service: String,
    pub product: String,
    pub version: String,
    pub method: String,
    pub confidence: Option<u8>,
    pub extra: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Host {
    pub id: Id,
    pub at: Time,
    pub status: String,
    pub names: Vec<String>,
    pub addresses: Vec<(String, String)>,
    pub vendor: String,
    pub os: Vec<String>,
    pub ports: Vec<Port>,
}
impl Host {
    pub fn of(&self, t: &str) -> Vec<String> {
        self.addresses
            .iter()
            .filter(|(k, _)| k == t)
            .map(|(_, a)| a.clone())
            .collect()
    }
    pub fn ips(&self) -> Vec<String> {
        self.addresses
            .iter()
            .filter(|(k, _)| matches!(k.as_str(), "ipv4" | "ipv6"))
            .map(|(_, a)| a.clone())
            .collect()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Source {
    pub id: Id,
    pub name: String,
    pub kind: String,
    pub sha256: String,
    pub domain: String,
    pub observed: Time,
    pub imported: Time,
    pub complete: bool,
    pub issues: Vec<String>,
    pub hosts: Vec<Host>,
    pub count: usize,
    pub version: String,
}
impl Source {
    pub fn new(project: Id, domain: &str, name: &str, kind: &str, data: &[u8]) -> Self {
        let digest = hash(data);
        Self {
            id: stable(project, &format!("source/{domain}/{kind}/{digest}")),
            name: name.into(),
            kind: kind.into(),
            sha256: digest,
            domain: domain.into(),
            imported: now(),
            complete: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Evidence {
    pub source: Id,
    pub at: Time,
    pub imported: Time,
    pub domain: String,
    pub strength: Strength,
    pub value: String,
    pub actor: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Asset {
    pub id: Id,
    pub rev: u64,
    pub domain: String,
    pub lifecycle: String,
    pub data: Fields,
    pub design: Fields,
    pub observations: BTreeMap<String, Vec<Evidence>>,
    pub approved: BTreeSet<String>,
    pub author: String,
    pub updated: Time,
    pub attachments: Ids,
    pub links: Ids,
}
impl Asset {
    pub fn new(domain: &str, name: &str, role: &str) -> Self {
        Self {
            id: Id::new_v4(),
            domain: domain.into(),
            lifecycle: "current".into(),
            rev: 1,
            updated: now(),
            data: fields([("name", name), ("role", role)]),
            ..Self::default()
        }
    }
    pub fn value(&self, k: &str) -> &str {
        self.data
            .get(k)
            .map(String::as_str)
            .or_else(|| self.observed(k).map(|e| e.value.as_str()))
            .unwrap_or("")
    }
    pub fn name(&self) -> &str {
        self.value("name")
    }
    pub fn observed(&self, k: &str) -> Option<&Evidence> {
        self.observations
            .get(k)?
            .iter()
            .max_by_key(|e| (e.at, e.imported))
    }
    pub fn observe(&mut self, k: &str, e: Evidence) -> bool {
        let entries = self.observations.entry(k.to_owned()).or_default();
        if entries
            .iter()
            .any(|a| a.source == e.source && a.at == e.at && a.value == e.value)
        {
            return false;
        }
        entries.push(e);
        true
    }
    pub fn conflicts(&self) -> Vec<&str> {
        self.observations
            .iter()
            .filter_map(|(k, values)| {
                let last = self.observed(k)?;
                (self.data.get(k).is_some_and(|v| v != &last.value)
                    || values
                        .iter()
                        .any(|v| v.at == last.at && v.value != last.value))
                .then_some(k.as_str())
            })
            .collect()
    }
    pub fn all(&self) -> Fields {
        let mut out = self.data.clone();
        for k in self.observations.keys() {
            out.entry(k.clone()).or_insert_with(|| self.value(k).into());
        }
        out
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Record {
    pub id: Id,
    pub section: String,
    pub revision: u64,
    pub domain: String,
    pub asset: Option<Id>,
    pub refs: Ids,
    pub data: Fields,
    pub source: Option<Id>,
    pub at: Time,
    pub author: String,
    pub modified: Time,
    pub approved: bool,
}
impl Record {
    pub fn new(section: &str, domain: &str, data: Fields) -> Self {
        Self {
            id: Id::new_v4(),
            section: section.into(),
            revision: 1,
            domain: domain.into(),
            data,
            at: now(),
            modified: now(),
            ..Self::default()
        }
    }
    pub fn get(&self, k: &str) -> &str {
        field(&self.data, k)
    }
    pub fn name(&self) -> &str {
        [
            "name", "label", "device", "action", "id", "address", "rule", "subject", "from", "note",
        ]
        .into_iter()
        .map(|k| self.get(k))
        .find(|x| !x.is_empty())
        .unwrap_or(&self.section)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Attachment {
    pub id: Id,
    pub name: String,
    pub digest: String,
    pub content_type: String,
    pub description: String,
    pub restricted: bool,
    pub external: String,
    pub at: Time,
    pub author: String,
    pub bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Stamp {
    pub time: Time,
    pub author: String,
    pub operation: String,
    pub target: Id,
    pub previous_asset: Option<Asset>,
    pub previous_record: Option<Record>,
    pub revision: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Register {
    pub assets: IdMap<Asset>,
    pub records: IdMap<Record>,
    pub sources: IdMap<Source>,
    pub files: IdMap<Attachment>,
    pub org: Fields,
}
impl Register {
    /// Preserve stable identifiers in data. Resolve them for human-facing summaries.
    pub fn endpoint<'a>(&'a self, value: &'a str) -> &'a str {
        if let Ok(id) = value.parse::<Id>() {
            if let Some(a) = self.asset(id)
                && !a.name().is_empty()
            {
                return a.name();
            }
            if let Some(r) = self.records.get(&id)
                && !r.get("name").is_empty()
            {
                return r.get("name");
            }
        }
        value
    }
    pub fn summary_names(&self, value: &str) -> String {
        if value.len() < 36 {
            return value.to_owned();
        }
        let mut out = String::new();
        for token in value.split_inclusive(char::is_whitespace) {
            let s = token.trim_end();
            out.push_str(self.endpoint(s));
            out.push_str(&token[s.len()..]);
        }
        out
    }
    pub fn rows<'a>(&'a self, section: &'a str) -> impl Iterator<Item = &'a Record> {
        self.records.values().filter(move |r| r.section == section)
    }
    /// Keep statements of a single source together and preserve the original
    /// order, including multi-digit line numbers. UUID is only a final tie-break.
    pub fn configuration_order<'a>(&'a self, r: &'a Record) -> impl Ord + 'a {
        let asset = r
            .asset
            .and_then(|id| self.asset(id))
            .map_or("", Asset::name);
        let source = r.source.and_then(|id| self.sources.get(&id));
        (
            &r.domain,
            asset,
            r.asset,
            std::cmp::Reverse(r.at),
            source.map(|s| &s.name),
            r.get("sheet"),
            r.source,
            r.get("line").parse::<u64>().unwrap_or(u64::MAX),
            r.get("setting"),
            r.id,
        )
    }
    pub fn last_xml(&self) -> Option<&Source> {
        self.sources
            .values()
            .filter(|s| s.kind == "Nmap XML")
            .max_by_key(|s| (s.observed, s.imported))
    }
    pub fn attach_xml(&mut self, source: Source) -> bool {
        if self.sources.contains_key(&source.id) {
            return false;
        }
        for (n, h) in source.hosts.iter().enumerate() {
            let mut a = Asset {
                id: h.id,
                rev: 1,
                domain: source.domain.clone(),
                updated: source.imported,
                lifecycle: "observed".into(),
                ..Asset::default()
            };
            let name = h
                .names
                .first()
                .cloned()
                .or_else(|| h.ips().first().cloned())
                .unwrap_or_else(|| format!("Host {}", n + 1));
            for (k, v) in [
                ("name", name),
                ("ip", h.ips().join("; ")),
                ("mac", h.of("mac").join("; ")),
                ("nic_vendor", h.vendor.clone()),
                ("os", h.os.join("; ")),
                ("host_status", h.status.clone()),
                ("names", h.names.join("; ")),
            ] {
                if !v.is_empty() {
                    a.observe(
                        k,
                        Evidence {
                            source: source.id,
                            at: h.at,
                            imported: source.imported,
                            domain: source.domain.clone(),
                            strength: Strength::Probable,
                            value: v,
                            actor: "XML".into(),
                        },
                    );
                }
            }
            self.assets.entry(h.id).or_insert(a);
        }
        self.sources.insert(source.id, source);
        true
    }
    pub fn asset(&self, id: Id) -> Option<&Asset> {
        self.assets.get(&id)
    }
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum Profile {
    #[default]
    Quick,
    Full,
    Acceptance,
    Ot,
    Custom,
}
impl Profile {
    pub const ALL: [Profile; 5] = [
        Self::Quick,
        Self::Full,
        Self::Acceptance,
        Self::Ot,
        Self::Custom,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Quick => "Szybki",
            Self::Full => "Pełny",
            Self::Acceptance => "Odbiorowy",
            Self::Ot => "OT",
            Self::Custom => "Własny",
        }
    }
    pub fn duration(self) -> u32 {
        if self == Self::Ot { 120 } else { 60 }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct MapState {
    pub pins: IdMap<[f32; 2]>,
    pub notes: IdMap<String>,
    pub layout: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Snapshot {
    pub site: String,
    pub origin: Id,
    pub id: Id,
    pub number: u32,
    pub at: Time,
    pub cutoff: Time,
    pub author: String,
    pub profile: Profile,
    pub local: Local,
    pub register: Arc<Register>,
    pub map: MapState,
    pub approved: bool,
    pub incomplete: bool,
    pub versions: Fields,
}
impl Snapshot {
    /// An alternative register created in conflict review has never measured
    /// the workstation. It is selectable for comparison but cannot supersede
    /// the last audit, even though its creation date is more recent.
    pub fn import_revision(&self) -> bool {
        self.versions.get("source").is_some_and(|s| s == "import")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ReportRef {
    pub id: Id,
    pub snapshot: Id,
    pub title: String,
    pub kind: String,
    pub revision: u32,
    pub at: Time,
    pub author: String,
    pub approved: bool,
    pub approved_by: String,
    pub approved_at: Time,
    pub site: String,
    pub pdf: String,
    pub model: String,
    pub number: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Update {
    pub id: Id,
    pub name: String,
    pub channel: String,
    pub release: u32,
    pub issued: String,
    pub key: String,
    pub applied: Time,
    pub author: String,
    pub digest: String,
    pub before: IdMap<Record>,
    pub installed: BTreeMap<Id, String>,
    pub reverted: Time,
    pub reverted_by: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Project {
    pub updates: Vec<Update>,
    pub schema: u32,
    pub id: Id,
    pub name: String,
    pub site: String,
    pub author: String,
    pub created: Time,
    pub changed: Time,
    pub revision: u64,
    pub demo: bool,
    pub data: Arc<Register>,
    pub map: MapState,
    pub history: Vec<Stamp>,
    pub snapshots: Vec<Arc<Snapshot>>,
    pub reports: Vec<ReportRef>,
    pub prefs: Fields,
    #[serde(skip)]
    pub blobs: BTreeMap<String, Arc<Vec<u8>>>,
}
impl Project {
    pub fn new(name: &str, site: &str, author: &str) -> Self {
        let t = now();
        Self {
            schema: SCHEMA,
            id: Id::new_v4(),
            name: name.trim().into(),
            site: site.trim().into(),
            author: author.trim().into(),
            created: t,
            changed: t,
            revision: 1,
            ..Self::default()
        }
    }
    pub fn touch(&mut self) {
        self.changed = now();
        self.revision += 1
    }
    pub fn reg(&mut self) -> &mut Register {
        Arc::make_mut(&mut self.data)
    }
    pub fn latest(&self) -> Option<&Snapshot> {
        self.snapshots
            .iter()
            .rev()
            .find(|s| !s.import_revision())
            .map(AsRef::as_ref)
    }
    pub fn put_blob(&mut self, b: Vec<u8>) -> String {
        let sha = hash(&b);
        self.blobs.entry(sha.clone()).or_insert_with(|| Arc::new(b));
        sha
    }
    pub fn stamp(&mut self, op: &str, id: Id) {
        self.touch();
        self.history.push(Stamp {
            time: self.changed,
            author: self.author.clone(),
            operation: op.into(),
            target: id,
            previous_asset: self.data.assets.get(&id).cloned(),
            previous_record: self.data.records.get(&id).cloned(),
            revision: self.revision,
        });
    }
    pub fn edit_asset(&mut self, mut a: Asset) -> anyhow::Result<()> {
        let prev = self.data.asset(a.id);
        anyhow::ensure!(
            prev.is_none_or(|v| v.rev == a.rev),
            "Zmieniono aktywo w tle. Porównaj wersje przed zapisem."
        );
        a.rev = prev.map_or(1, |v| v.rev + 1);
        a.updated = now();
        a.author = self.author.clone();
        self.stamp("asset", a.id);
        self.reg().assets.insert(a.id, a);
        Ok(())
    }
    pub fn edit_record(&mut self, mut r: Record) -> anyhow::Result<()> {
        crate::catalog::validate_approval(&self.data, &r)?;
        let prev = self.data.records.get(&r.id);
        anyhow::ensure!(
            prev.is_none_or(|v| v.revision == r.revision),
            "Zmieniono rekord w tle. Otwórz ponownie wersję lokalną."
        );
        r.revision = prev.map_or(1, |v| v.revision + 1);
        r.modified = now();
        r.author = self.author.clone();
        self.stamp("record", r.id);
        self.reg().records.insert(r.id, r);
        Ok(())
    }
    pub fn next_snapshot_number(&self) -> u32 {
        self.snapshots
            .iter()
            .map(|s| s.number)
            .max()
            .unwrap_or_default()
            .saturating_add(1)
    }
    pub fn snapshot(&mut self, profile: Profile, local: Local, cutoff: Time) -> Id {
        let id = Id::new_v4();
        self.snapshots.push(Arc::new(Snapshot {
            site: self.site.clone(),
            origin: self.id,
            id,
            number: self.next_snapshot_number(),
            at: now(),
            cutoff,
            author: self.author.clone(),
            profile,
            incomplete: local.incomplete,
            local,
            register: self.data.clone(),
            map: self.map.clone(),
            approved: false,
            versions: fields([
                ("app", env!("CARGO_PKG_VERSION")),
                ("rules", crate::audit::rules::VERSION),
            ]),
        }));
        self.touch();
        id
    }
}
