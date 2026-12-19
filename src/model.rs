use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Windows,
    Arp,
    Icmp,
    Tcp,
    Snmp,
    Lldp,
    Cdp,
    Dhcp,
    Mdns,
    Ssdp,
    Netbios,
    Http,
    Onvif,
    Capture,
    Table,
    LegacyXml,
    LegacyAsset,
    Oui,
    OtCheck,
    Dns,
    Tls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Confirmed,
    Probable,
    Undetermined,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostClass {
    It,
    Ot,
    Cctv,
    Network,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Complete,
    Stopped,
    Interrupted,
    Import,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    OpenOrFiltered,
}

impl PortState {
    pub fn label_pl(self) -> &'static str {
        match self {
            Self::Open => "otwarty",
            Self::Closed => "zamknięty",
            Self::Filtered => "filtrowany",
            Self::OpenOrFiltered => "otwarty lub filtrowany",
        }
    }

    pub fn changed_from(self, previous: Self, response_only: bool) -> bool {
        use PortState::{Open, OpenOrFiltered};
        if response_only
            && matches!(
                (previous, self),
                (Open, OpenOrFiltered) | (OpenOrFiltered, Open)
            )
        {
            return false;
        }
        self != previous
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Kind {
    Switch,
    Router,
    Lte,
    Computer,
    Edge,
    Server,
    Firewall,
    Wifi,
    Camera,
    Controller,
    Printer,
    Network,
    #[default]
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKey {
    Ip,
    Mac,
    Name,
    Vendor,
    Model,
    Firmware,
    Serial,
    Os,
    Vlan,
    Segment,
    RoutedVia,
    Prefix,
    Gateway,
    Protocol,
    Egress,
    /// Czas odpowiedzi w ms (ICMP albo TCP).
    Rtt,
    /// Liczba prób ICMP do pierwszej odpowiedzi.
    Attempts,
    /// Adres zauważony w odpowiedziach, spoza podsieci karty (B11).
    ForeignIp,
    /// Podpowiedź systemu operacyjnego (B10).
    OsHint,
    /// Zestaw szyfrów i wersja TLS (B4).
    Tls,
    /// Wersja i pozycja poświadczenia, które odpowiedziało na SNMP (B6).
    SnmpAccess,
    /// TTL odpowiedzi ICMP (B10).
    Ttl,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Lldp,
    Cdp,
    Fdb,
    Segment,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Scan {
    pub id: Uuid,
    pub started: i64,
    pub finished: Option<i64>,
    pub iface_guid: String,
    pub iface_name: String,
    pub local_ip: String,
    pub ranges: Vec<String>,
    pub profile: String,
    pub flags: BTreeMap<String, bool>,
    pub status: ScanStatus,
    pub observations: Vec<Observation>,
    pub services: Vec<Service>,
    pub links: Vec<Link>,
    pub imports: Vec<Import>,
    /// Zakresy zbadane w przeglądzie według segmentu (klucz pusty: sieć główna). Wypełniane
    /// tylko dla przeglądów złożonych z wizyt; nie jest zapisywane w pliku projektu.
    #[serde(skip)]
    pub coverage: BTreeMap<String, Vec<String>>,
}

impl Scan {
    pub fn new(started: i64, status: ScanStatus) -> Self {
        Self {
            id: Uuid::new_v4(),
            started,
            finished: None,
            iface_guid: String::new(),
            iface_name: String::new(),
            local_ip: String::new(),
            ranges: Vec::new(),
            profile: String::new(),
            flags: BTreeMap::new(),
            status,
            observations: Vec::new(),
            services: Vec::new(),
            links: Vec::new(),
            imports: Vec::new(),
            coverage: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub id: Uuid,
    pub first_seen: i64,
    pub last_seen: i64,
    pub class: HostClass,
    pub class_reason: String,
    pub label: String,
    pub role: String,
    pub location: String,
    pub note: String,
    /// Wartości wpisane ręcznie po skanie; mają pierwszeństwo przed wykrytymi.
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub firmware: String,
    #[serde(default)]
    pub category: Kind,
    #[serde(default)]
    pub details: std::collections::BTreeMap<ObservationKey, String>,
}

impl Host {
    pub fn copy_description(&mut self, h: &Self) {
        self.label.clone_from(&h.label);
        self.role.clone_from(&h.role);
        self.location.clone_from(&h.location);
        self.note.clone_from(&h.note);
        self.vendor.clone_from(&h.vendor);
        self.model.clone_from(&h.model);
        self.firmware.clone_from(&h.firmware);
        self.category = h.category;
        self.details.clone_from(&h.details);
    }

    /// Ręczna wartość producenta, modelu lub firmware, jeśli ją wpisano.
    pub fn manual(&self, key: ObservationKey) -> Option<&str> {
        let v = match key {
            ObservationKey::Vendor => &self.vendor,
            ObservationKey::Model => &self.model,
            ObservationKey::Firmware => &self.firmware,
            _ => self.details.get(&key)?,
        };
        (!v.trim().is_empty()).then_some(v.trim())
    }

    pub fn new(id: Uuid, seen: i64) -> Self {
        Self {
            id,
            first_seen: seen,
            last_seen: seen,
            class: HostClass::Unknown,
            class_reason: String::new(),
            label: String::new(),
            role: String::new(),
            location: String::new(),
            note: String::new(),
            vendor: String::new(),
            model: String::new(),
            firmware: String::new(),
            category: Kind::Other,
            details: Default::default(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub host_id: Uuid,
    pub source: Source,
    pub key: ObservationKey,
    pub value: String,
    pub at: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Service {
    pub host_id: Uuid,
    pub proto: String,
    pub port: u16,
    pub state: PortState,
    pub name: String,
    pub banner: String,
    pub at: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub a_host: Uuid,
    pub a_port: String,
    pub b_host: Uuid,
    pub b_port: String,
    pub kind: LinkKind,
    pub confidence: Confidence,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Import {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub sha256: String,
    pub imported: i64,
}
