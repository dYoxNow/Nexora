//! Service recognition on an open TCP port, independent of the port
//! number: wait for a banner, then TLS, HTTP and the enabled controller
//! queries, at most four active attempts and six seconds per port, stop at
//! the first answer that a probe recognises. Every packet is booked first.
use super::api::{NetApi, TcpOutcome, TcpSession, UdpReply};
use super::catalog::{CATALOG, Entry, Level};
use super::plan::OtOptions;
use super::probes::{self, Exchange, Found, LIMIT, Target, udp::UdpProbe, web};
use super::rate::Slot;
use super::tcp;
use crate::model::ObservationKey;
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

pub const BANNER_WAIT: Duration = Duration::from_secs(2);
pub const PORT_BUDGET: Duration = Duration::from_secs(6);
pub const ATTEMPTS: usize = 4;
pub const UDP_WAIT: Duration = Duration::from_millis(1500);

/// Ports where nothing but a TCP handshake is sent unless the operator
/// enabled controller queries.
pub const OT_PORTS: &[(u16, u16)] = &[
    (102, 102),
    (502, 503),
    (789, 789),
    (1217, 1217),
    (1502, 1502),
    (1911, 1911),
    (1962, 1962),
    (2222, 2222),
    (2404, 2404),
    (2455, 2455),
    (4059, 4059),
    (4840, 4843),
    (4911, 4911),
    (5006, 5007),
    (5094, 5094),
    (9600, 9600),
    (18245, 18245),
    (20000, 20000),
    (20547, 20547),
    (34962, 34964),
    (44818, 44818),
    (47808, 47808),
    (48010, 48010),
];

/// Controller queries tried on a port that hints none of them, most
/// distinctive first.
const OT_ORDER: &[&str] = &[
    "opcua", "modbus", "enip", "iec104", "dnp3", "s7", "fox", "sunspec", "mms",
];

pub fn ot_port(port: u16) -> bool {
    OT_PORTS.iter().any(|(a, b)| (*a..=*b).contains(&port))
}

pub fn ot_enabled(ot: &OtOptions, probe: &str) -> bool {
    match probe {
        "modbus" => ot.modbus,
        "sunspec" => ot.sunspec,
        "s7" => ot.s7,
        "mms" => ot.mms,
        "opcua" => ot.opc_ua,
        "iec104" => ot.iec104,
        "dnp3" => ot.dnp3,
        "enip" => ot.enip,
        "bacnet" => ot.bacnet,
        "fins" => ot.fins,
        "fox" => ot.fox,
        "knx" => ot.knx,
        "coap" => ot.coap,
        _ => false,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identified {
    /// Catalogue service name; empty when the service stays unknown.
    pub name: String,
    pub detail: String,
    pub fields: Vec<(ObservationKey, String)>,
    pub probe: &'static str,
}

impl Identified {
    fn from(found: Found, entry: Option<&Entry>, port: u16) -> Self {
        let mut fields = found.fields;
        let mut detail = found.detail;
        let name = entry.map(|e| e.service.clone()).unwrap_or_default();
        if let Some(e) = entry {
            if let Some(v) = &e.vendor
                && !fields.iter().any(|(k, _)| *k == ObservationKey::Vendor)
            {
                fields.push((ObservationKey::Vendor, v.clone()));
            }
            if !e.ports.is_empty() && !e.hints(port) {
                detail = format!("{detail} · port niestandardowy");
            }
        }
        Self {
            name,
            detail,
            fields,
            probe: found.probe,
        }
    }
}

struct Session<'a> {
    api: &'a dyn NetApi,
    slot: &'a Slot<'a>,
    source: IpAddr,
    target: SocketAddr,
    cancelled: &'a dyn Fn() -> bool,
    conn: Option<Box<dyn TcpSession>>,
    deadline: Instant,
    last: Vec<u8>,
    closed: bool,
}

impl Session<'_> {
    fn connect(&mut self) -> bool {
        if self.conn.is_some() {
            return true;
        }
        let Some(period) = self.slot.period() else {
            return false;
        };
        if (self.cancelled)() || !self.slot.wait(&tcp::connect_schedule(period)) {
            return false;
        }
        match self
            .api
            .tcp_connect(self.source, self.target, tcp::TIMEOUT, self.cancelled)
        {
            Ok(TcpOutcome::Open(conn)) => {
                self.conn = Some(conn);
                self.closed = false;
                true
            }
            _ => false,
        }
    }

    fn close(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = self.slot.wait(&tcp::CLOSE);
            conn.close();
        }
    }
}

impl Exchange for Session<'_> {
    fn ask(&mut self, request: &[u8], wait: Duration, done: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
        let mut buf = Vec::new();
        if self.closed || !self.connect() {
            return buf;
        }
        let Some(conn) = self.conn.as_mut() else {
            return buf;
        };
        if !request.is_empty()
            && (!self.slot.wait(&[Duration::ZERO]) || conn.send(request).is_err())
        {
            return buf;
        }
        let until = (Instant::now() + wait).min(self.deadline);
        let mut chunk = vec![0u8; 16 * 1024];
        while buf.len() < LIMIT && !done(&buf) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || (self.cancelled)() {
                break;
            }
            match conn.recv(&mut chunk, left, self.cancelled) {
                Ok(Some(0)) | Err(_) => {
                    self.closed = true;
                    break;
                }
                Ok(Some(n)) => {
                    buf.extend_from_slice(&chunk[..n.min(LIMIT - buf.len())]);
                    if !self.slot.wait(&[Duration::ZERO]) {
                        break;
                    }
                }
                Ok(None) => break,
            }
        }
        if !buf.is_empty() {
            self.last.clone_from(&buf);
        }
        buf
    }
}

fn http(x: &mut dyn Exchange, t: &Target) -> Option<(Found, &'static Entry)> {
    let page = web::fetch(x, t);
    let (entry, _) = CATALOG.matching("http", t.port, &page)?;
    let (detail, fields) = web::summary(&page)?;
    let mut found = Found::new("http", detail);
    found.fields = fields;
    Some((found, entry))
}

/// Identify the service on one open TCP port. `None` after a stop.
pub fn identify(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    target: SocketAddr,
    ot: &OtOptions,
    cancelled: &dyn Fn() -> bool,
) -> Option<Identified> {
    let port = target.port();
    let t = Target {
        ip: target.ip(),
        port,
        source,
    };
    let mut s = Session {
        api,
        slot,
        source,
        target,
        cancelled,
        conn: None,
        deadline: Instant::now() + BANNER_WAIT + PORT_BUDGET,
        last: Vec::new(),
        closed: false,
    };
    let result = run(&mut s, &t, ot);
    s.close();
    if cancelled() && result.is_none() {
        return None;
    }
    Some(result.unwrap_or_else(|| unknown(&s.last, port, ot)))
}

fn run(s: &mut Session<'_>, t: &Target, ot: &OtOptions) -> Option<Identified> {
    let port = t.port;
    let banner = s.ask(&[], BANNER_WAIT, &|b| b.contains(&b'\n') || b.len() >= 512);
    if !banner.is_empty() {
        let (entry, version) = CATALOG.matching("banner", port, &banner)?;
        let detail = if version.is_empty() {
            probes::text(&banner[..banner.len().min(120)])
        } else {
            format!("{} {version}", entry.service)
        };
        return Some(Identified::from(
            Found::new("banner", detail),
            Some(entry),
            port,
        ));
    }
    let hinted = |e: &&Entry| e.transport == "tcp" && e.hints(port);
    let probe_only_hints = CATALOG
        .entries
        .iter()
        .filter(hinted)
        .all(|e| e.level == Level::Port)
        && CATALOG.entries.iter().any(|e| hinted(&e));
    if probe_only_hints {
        return None;
    }
    let mut ot_list: Vec<&str> = CATALOG
        .entries
        .iter()
        .filter(|e| e.level == Level::Ot && e.transport == "tcp" && e.hints(port))
        .map(|e| e.probe.as_str())
        .filter(|p| ot_enabled(ot, p))
        .collect();
    for p in OT_ORDER {
        if ot_enabled(ot, p) && !ot_list.contains(p) {
            ot_list.push(p);
        }
    }
    let mut plan: Vec<&str> = Vec::new();
    if ot_port(port) {
        plan.extend(&ot_list);
        plan.extend(["tls", "http"]);
    } else {
        for e in CATALOG.entries.iter().filter(|e| {
            hinted(e) && e.level == Level::Safe && !matches!(e.probe.as_str(), "tls" | "http")
        }) {
            if !plan.contains(&e.probe.as_str()) {
                plan.push(e.probe.as_str());
            }
        }
        plan.extend(["tls", "http"]);
        plan.extend(&ot_list);
    }
    if ot_port(port) && ot_list.is_empty() {
        return None;
    }
    plan.dedup();
    for probe in plan.into_iter().take(ATTEMPTS) {
        if (s.cancelled)() || Instant::now() >= s.deadline {
            return None;
        }
        s.closed = false;
        let hit = if probe == "http" {
            http(s, t).map(|(f, e)| Identified::from(f, Some(e), port))
        } else {
            probes::tcp(probe).and_then(|f| f(s, t)).map(|found| {
                let entry = CATALOG.named(found.probe, port);
                Identified::from(found, entry, port)
            })
        };
        s.close();
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn unknown(last: &[u8], port: u16, ot: &OtOptions) -> Identified {
    let mut detail = "Otwarty port, usługa nieustalona".to_string();
    if !last.is_empty() {
        detail = format!("{detail} · {}", probes::sample(last));
    } else if ot_port(port) && OT_ORDER.iter().all(|p| !ot_enabled(ot, p)) {
        detail = format!("{detail} (zapytania OT wyłączone)");
    }
    if let Some(hint) = CATALOG.hint("tcp", port) {
        detail = format!("{detail} (podpowiedź: {})", hint.service);
        if hint.id == "smart-install" {
            detail = format!("{detail}, znany wektor ataku");
        }
    }
    Identified {
        detail,
        ..Identified::default()
    }
}

/// One UDP probe: book the datagram, send it, read one answer.
pub fn udp(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    ip: IpAddr,
    probe: &UdpProbe,
    request: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Option<(UdpReply, Option<Identified>)> {
    if !slot.wait(&[Duration::ZERO]) {
        return None;
    }
    let target = SocketAddr::new(ip, probe.port);
    let reply = api
        .udp_exchange(source, target, request, UDP_WAIT, cancelled)
        .ok()?;
    let found = match &reply {
        UdpReply::Data(data) => (probe.parse)(data).map(|f| {
            let entry = CATALOG.named(f.probe, probe.port);
            Identified::from(f, entry, probe.port)
        }),
        _ => None,
    };
    Some((reply, found))
}
