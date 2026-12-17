//! Streaming PCAP/NG metadata. Frame bytes, DNS questions, session contents, user
//! names and decryption keys never appear in the data model.
use super::feed::Import;
use crate::{catalog, domain::*};
use anyhow::{Context, Result, bail, ensure};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_parser::{Block, PcapBlockOwned, PcapError, create_reader};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
const MAX_PACKET: usize = 2 * 1024 * 1024;
const MAX_GROUPS: usize = 32_768;
const MAX_EVENTS: usize = 80_000;
pub fn resolution(raw: u8) -> Option<u64> {
    if raw & 0x80 == 0 {
        10u64.checked_pow(u32::from(raw))
    } else {
        1u64.checked_shl(u32::from(raw & 0x7f))
    }
}
#[derive(Clone, Copy, Debug, Default)]
struct Interface {
    link: i32,
    snap: u32,
    unit: u64,
    delta: i64,
}
impl Interface {
    fn nanos(self, ticks: u64) -> Option<u64> {
        if self.unit == 0 {
            return None;
        }
        let ns = (i128::from(ticks) * 1_000_000_000 / i128::from(self.unit))
            + i128::from(self.delta) * 1_000_000_000;
        u64::try_from(ns).ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    src: String,
    dst: String,
    sport: u16,
    dport: u16,
    transport: &'static str,
    tags: String,
}
impl FlowKey {
    fn reverse(&self) -> Self {
        Self {
            src: self.dst.clone(),
            dst: self.src.clone(),
            sport: self.dport,
            dport: self.sport,
            ..self.clone()
        }
    }
}
#[derive(Clone, Debug, Default)]
struct Flow {
    count: u64,
    bytes: u64,
    times: Vec<u64>,
    rst: u64,
    repeated: u64,
    apps: BTreeSet<&'static str>,
    last_seq: Option<(u32, usize)>,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Intervals {
    pub count: usize,
    pub median_ms: f64,
    pub p95_ms: f64,
    pub longest_ms: f64,
    pub gap_end_ns: u64,
}
pub fn intervals(times: &mut [u64]) -> Intervals {
    if times.len() < 2 {
        return Intervals::default();
    }
    times.sort_unstable();
    let mut gaps = times
        .windows(2)
        .map(|w| (w[1] - w[0], w[1]))
        .collect::<Vec<_>>();
    gaps.sort_unstable();
    let n = gaps.len();
    let median_ms = (gaps[(n - 1) / 2].0 as f64 + gaps[n / 2].0 as f64) / 2_000_000.;
    Intervals {
        count: n,
        median_ms,
        p95_ms: gaps[(n * 95).div_ceil(100) - 1].0 as f64 / 1e6,
        longest_ms: gaps[n - 1].0 as f64 / 1e6,
        gap_end_ns: gaps[n - 1].1,
    }
}
#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub section: u32,
    pub interface: u32,
    pub label: String,
    pub link: i32,
    pub unit: u64,
    pub offset_s: i64,
    pub snap: u32,
    pub frames: u64,
    pub bytes: u64,
    pub captured: u64,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub dropped: Option<u64>,
    pub invalid: u64,
    pub short: u64,
    pub unsupported: u64,
    pub undated: u64,
    pub broadcast: u64,
    pub multicast: u64,
    pub requests: u64,
    pub replies: u64,
    pub ns: u64,
    pub na: u64,
    pub dns_queries: u64,
    pub dns_responses: u64,
    pub dns_errors: u64,
    pub rst: u64,
    pub repeated: u64,
    pub vlan: BTreeSet<u16>,
    pub lldp: u64,
    flows: BTreeMap<FlowKey, Flow>,
    events: Vec<Record>,
    bindings: BTreeMap<(String, String), String>,
    tl: BTreeMap<u64, [u64; 4]>,
}
impl Sample {
    pub(super) fn offline_rows(self, at: i64) -> Vec<Record> {
        let mut rows = self.events;
        let scope = format!("PCAP-{}-{}", self.section, self.interface);
        for row in &mut rows {
            row.id = Id::new_v4();
            row.domain.clone_from(&scope);
            if row.at == 0 {
                row.at = at;
            }
        }
        let mut by_addr = BTreeMap::new();
        for (i, row) in rows.iter().enumerate().filter(|(_, r)| r.section == "arp") {
            for col in ["ip", "mac"] {
                let key = (row.get("vlan").to_string(), row.get(col).to_string());
                by_addr
                    .entry(key)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
        }
        let mut protocols = BTreeMap::<usize, BTreeSet<String>>::new();
        for (f, data) in self.flows {
            let col = if f.src.parse::<std::net::IpAddr>().is_ok() {
                "ip"
            } else {
                "mac"
            };
            let protocol = if col == "mac" {
                f.transport.to_string()
            } else {
                data.apps.into_iter().collect::<Vec<_>>().join(", ")
            };
            let Some(host) = (!f.src.is_empty()).then_some(f.src) else {
                continue;
            };
            if col == "ip"
                && host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_unspecified() || ip.is_multicast())
            {
                continue;
            }
            if col == "mac" && crate::scan::oui::mac(&host).is_none() {
                continue;
            }
            let key = (f.tags.clone(), host.clone());
            let matching = by_addr.entry(key).or_insert_with(|| {
                let i = rows.len();
                rows.push(Record {
                    id: Id::new_v4(),
                    section: "arp".into(),
                    at,
                    domain: scope.clone(),
                    data: fields([(col, host.as_str()), ("vlan", f.tags.as_str())]),
                    ..Default::default()
                });
                Some(i)
            });
            if let Some(i) = *matching
                && !protocol.is_empty()
            {
                protocols.entry(i).or_default().insert(protocol);
            }
        }
        for (i, p) in protocols {
            rows[i].data.insert(
                "protocol_name".into(),
                p.into_iter().collect::<Vec<_>>().join(", "),
            );
        }
        rows
    }

    fn cdp(&mut self, at: i64, packet: &[u8], tags: &str) -> bool {
        if packet.len() < 12 || !matches!(packet[8], 1 | 2) {
            return false;
        }
        let mut b = &packet[12..];
        let mut device = String::new();
        let mut port = String::new();
        for _ in 0..96 {
            if b.is_empty() {
                break;
            }
            if b.len() < 4 {
                return false;
            }
            let n = word(&b[2..]) as usize;
            if n < 4 || n > b.len() {
                return false;
            }
            match word(b) {
                1 if device.is_empty() => device = identifier(&b[4..n]),
                3 if port.is_empty() => port = identifier(&b[4..n]),
                1 | 3 => return false,
                _ => {}
            }
            b = &b[n..];
        }
        if !b.is_empty() || device.is_empty() || port.is_empty() {
            return false;
        }
        let observer = format!("observer-{}-{}", self.section, self.interface);
        let iface = format!("if-{}", self.interface);
        let ttl = packet[9].to_string();
        self.event(
            "cdp",
            at,
            fields([
                ("from", observer.as_str()),
                ("to", &device),
                ("port_a", &iface),
                ("port_b", &port),
                ("ttl", &ttl),
                ("single_frame", "yes"),
                ("vlan", tags),
            ]),
        );
        true
    }
}
impl Sample {
    pub fn start_ms(&self) -> i64 {
        (self.start.unwrap_or_default() / 1_000_000) as i64
    }
    pub fn end_ms(&self) -> i64 {
        (self.end.unwrap_or_default() / 1_000_000) as i64
    }
    pub fn new(section: u32, interface: u32, label: &str, link: i32) -> Self {
        Self {
            section,
            interface,
            label: label.to_owned(),
            link,
            ..Default::default()
        }
    }
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }
    fn event(&mut self, section: &str, at: i64, data: Fields) {
        self.events.push(Record {
            section: section.into(),
            at,
            data,
            revision: 1,
            ..Default::default()
        });
    }
    fn binding(&mut self, at: i64, ip: String, mac_addr: String, kind: &str, tags: &str) {
        if ip == "0.0.0.0" || ip == "::" || mac_addr == "00:00:00:00:00:00" {
            return;
        }
        let key = (tags.to_string(), ip.clone());
        if self.bindings.get(&key) == Some(&mac_addr) {
            return;
        }
        let prev = self
            .bindings
            .insert(key, mac_addr.clone())
            .unwrap_or_default();
        self.event(
            "arp",
            at,
            fields([
                ("ip", &ip),
                ("mac", &mac_addr),
                ("type", kind),
                ("previous", &prev),
                ("vlan", tags),
            ]),
        );
    }
    fn lldp(&mut self, at: i64, data: &[u8], tags: &str) -> bool {
        let mut buf = data;
        let mut f = Fields::new();
        let mut end = false;
        for n in 0..96 {
            if buf.len() < 2 {
                break;
            }
            let h = word(buf);
            let kind = h >> 9;
            let len = (h & 511) as usize;
            if buf.len() < len + 2 || n < 3 && kind != n + 1 {
                return false;
            }
            let val = &buf[2..2 + len];
            buf = &buf[2 + len..];
            match kind {
                0 if len == 0 => {
                    end = true;
                    break;
                }
                1 | 2 if (2..=256).contains(&len) && n < 2 => {
                    let text = if val[0] == if kind == 1 { 4 } else { 3 } && len == 7 {
                        mac(&val[1..])
                    } else {
                        identifier(&val[1..])
                    };
                    let (k, t) = if kind == 1 {
                        ("to", "chassis_b_type")
                    } else {
                        ("port_b", "port_b_type")
                    };
                    f.insert(k.into(), text);
                    f.insert(t.into(), val[0].to_string());
                }
                3 if n == 2 && len == 2 => {
                    f.insert("ttl".into(), word(val).to_string());
                }
                1..=3 => return false,
                5 => {
                    f.insert("station".into(), identifier(val));
                }
                _ => {}
            }
        }
        if !end || f.len() < 5 {
            return false;
        }
        f.insert(
            "from".into(),
            format!("observer-{}-{}", self.section, self.interface),
        );
        f.insert("port_a".into(), format!("if-{}", self.interface));
        f.insert("port_a_type".into(), "local".into());
        f.insert("vlan".into(), tags.into());
        f.insert("single_frame".into(), "yes".into());
        self.lldp += 1;
        self.event("lldp", at, f);
        true
    }
    pub fn observe(&mut self, ts_ns: Option<u64>, original: u32, data: &[u8]) -> Result<()> {
        ensure!(
            self.frames < 2_000_000
                && self.flows.len() < MAX_GROUPS
                && self.events.len() < MAX_EVENTS,
            "Przekroczony limit próbki. Podziel plik wejściowy."
        );
        ensure!(data.len() <= MAX_PACKET, "Zbyt długa ramka.");
        let len = data.len() as u64;
        self.frames += 1;
        self.bytes += u64::from(original);
        self.captured += len;
        if original as usize > data.len() {
            self.short += 1
        }
        if (original as usize) < data.len() {
            self.invalid += 1;
            return Ok(());
        }
        if let Some(t) = ts_ns {
            self.start = Some(self.start.unwrap_or(t).min(t));
            self.end = Some(self.end.unwrap_or(t).max(t));
        } else {
            self.undated += 1
        }
        let at = (ts_ns.unwrap_or_default() / 1_000_000) as i64;
        let mut tags = Vec::new();
        let mut frame = data;
        let mut ethertype = match self.link {
            1 => {
                if data.len() < 14 {
                    self.invalid += 1;
                    return Ok(());
                }
                if data[..6] == [0xff; 6] {
                    self.broadcast += 1
                } else if data[0] & 1 != 0 {
                    self.multicast += 1
                }
                frame = &data[14..];
                word(&data[12..])
            }
            101 => match data.first().map(|b| b >> 4) {
                Some(4) => 0x0800,
                Some(6) => 0x86dd,
                _ => {
                    self.invalid += 1;
                    return Ok(());
                }
            },
            228 => 0x0800,
            229 => 0x86dd,
            113 if data.len() >= 16 => {
                frame = &data[16..];
                word(&data[14..])
            }
            276 if data.len() >= 20 => {
                frame = &data[20..];
                word(data)
            }
            113 | 276 => {
                self.invalid += 1;
                return Ok(());
            }
            _ => {
                self.unsupported += 1;
                return Ok(());
            }
        };
        if let Some(t) = ts_ns
            && self.tl.len() < 4096
        {
            let bucket = self.tl.entry(t / 1_000_000_000).or_default();
            bucket[0] += 1;
            bucket[1] += len;
            if self.link == 1 && data[0] & 1 != 0 {
                bucket[if data[..6] == [0xff; 6] { 2 } else { 3 }] += 1
            }
        }
        while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            if frame.len() < 4 || tags.len() >= 4 {
                self.invalid += 1;
                return Ok(());
            }
            let vlan = word(frame) & 0xfff;
            self.vlan.insert(vlan);
            tags.push(vlan.to_string());
            ethertype = word(&frame[2..]);
            frame = &frame[4..];
        }
        let tags = tags.join(";");
        if self.link == 1
            && ethertype <= 1500
            && frame.starts_with(&[0xAA, 0xAA, 3, 0, 0, 12, 32, 0])
        {
            if !frame
                .get(..ethertype as usize)
                .is_some_and(|p| self.cdp(at, p, &tags))
            {
                self.invalid += 1;
            }
            return Ok(());
        }
        match ethertype {
            0x88cc => {
                if !self.lldp(at, frame, &tags) {
                    self.invalid += 1
                }
                return Ok(());
            }
            0x0806 => {
                if frame.len() < 28 || frame[..6] != [0, 1, 8, 0, 6, 4] {
                    self.invalid += 1;
                    return Ok(());
                }
                let op = word(&frame[6..]);
                match op {
                    1 => self.requests += 1,
                    2 => self.replies += 1,
                    _ => {
                        self.unsupported += 1;
                        return Ok(());
                    }
                }
                let ip = Ipv4Addr::new(frame[14], frame[15], frame[16], frame[17]);
                self.binding(
                    at,
                    ip.to_string(),
                    mac(&frame[8..14]),
                    if op == 1 { "ARP request" } else { "ARP reply" },
                    &tags,
                );
                return Ok(());
            }
            0x8892 | 0x88b8 | 0x88ba if self.link == 1 => {
                let ty = match ethertype {
                    0x8892 => "PROFINET RT",
                    0x88b8 => "IEC 61850 GOOSE",
                    _ => "IEC 61850 SV",
                };
                let key = FlowKey {
                    src: mac(&data[6..12]),
                    dst: mac(&data[..6]),
                    sport: 0,
                    dport: 0,
                    transport: ty,
                    tags,
                };
                let flow = self.flows.entry(key).or_default();
                flow.count += 1;
                flow.bytes += u64::from(original);
                if let Some(t) = ts_ns {
                    flow.times.push(t)
                }
                return Ok(());
            }
            0x0800 | 0x86dd => {}
            _ => {
                self.unsupported += 1;
                return Ok(());
            }
        }
        if frame.first().map(|b| b >> 4) != Some(if ethertype == 0x0800 { 4 } else { 6 }) {
            self.invalid += 1;
            return Ok(());
        }
        let Ok(packet) = SlicedPacket::from_ip(frame) else {
            self.invalid += 1;
            return Ok(());
        };
        let (src, dst) = match &packet.net {
            Some(NetSlice::Ipv4(h)) => (
                h.header().source_addr().to_string(),
                h.header().destination_addr().to_string(),
            ),
            Some(NetSlice::Ipv6(h)) => (
                h.header().source_addr().to_string(),
                h.header().destination_addr().to_string(),
            ),
            _ => {
                self.unsupported += 1;
                return Ok(());
            }
        };
        let mut rst = false;
        let mut seq = None;
        let (transport, sport, dport, header) = match packet.transport {
            Some(TransportSlice::Tcp(t)) => {
                rst = t.rst();
                if !t.payload().is_empty() {
                    seq = Some((t.sequence_number(), t.payload().len()))
                }
                ("TCP", t.source_port(), t.destination_port(), t.payload())
            }
            Some(TransportSlice::Udp(u)) => {
                ("UDP", u.source_port(), u.destination_port(), u.payload())
            }
            Some(TransportSlice::Icmpv6(v)) => {
                let raw = v.slice();
                if matches!(v.type_u8(), 135 | 136)
                    && v.code_u8() == 0
                    && raw.len() >= 24
                    && frame.get(7) == Some(&255)
                {
                    let request = v.type_u8() == 135;
                    if request {
                        self.ns += 1
                    } else {
                        self.na += 1
                    }
                    let mut options = &raw[24..];
                    while options.len() >= 2 {
                        let n = options[1] as usize * 8;
                        if n == 0 || n > options.len() {
                            break;
                        }
                        if options[0] == if request { 1 } else { 2 } && n == 8 {
                            let ip = if request {
                                src.clone()
                            } else {
                                Ipv6Addr::from(<[u8; 16]>::try_from(&raw[8..24])?).to_string()
                            };
                            self.binding(
                                at,
                                ip,
                                mac(&options[2..8]),
                                if request { "NDP NS" } else { "NDP NA" },
                                &tags,
                            );
                            break;
                        }
                        options = &options[n..];
                    }
                }
                ("ICMPv6", 0, 0, &[] as &[u8])
            }
            Some(TransportSlice::Icmpv4(_)) => ("ICMP", 0, 0, &[] as &[u8]),
            Some(TransportSlice::Igmp(_)) => ("IGMP", 0, 0, &[] as &[u8]),
            None => {
                self.unsupported += 1;
                return Ok(());
            }
        };
        let mut application = classify(transport, header, sport, dport);
        if sport == 53 || dport == 53 {
            let d = if transport == "TCP" {
                if header.len() >= 14 && word(header) as usize + 2 <= header.len() {
                    &header[2..]
                } else {
                    &[]
                }
            } else {
                header
            };
            if d.len() >= 12
                && d[2] & 0x78 <= 0x28
                && d[3] & 0x40 == 0
                && (word(&d[4..]) > 0 || d[2] & 128 != 0)
            {
                if d[2] & 128 == 0 {
                    self.dns_queries += 1
                } else {
                    self.dns_responses += 1;
                    if d[3] & 15 != 0 {
                        self.dns_errors += 1
                    }
                }
                application = Some("DNS");
            }
        }
        let key = FlowKey {
            src,
            dst,
            sport,
            dport,
            transport,
            tags,
        };
        let flow = self.flows.entry(key).or_default();
        flow.count += 1;
        flow.bytes += u64::from(original);
        if let Some(t) = ts_ns {
            flow.times.push(t)
        }
        if rst {
            flow.rst += 1;
            self.rst += 1;
        }
        if let Some(app) = application {
            flow.apps.insert(app);
        }
        if let Some(s) = seq {
            if flow.last_seq == Some(s) {
                flow.repeated += 1;
                self.repeated += 1;
            }
            flow.last_seq = seq;
        }
        Ok(())
    }
}
fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}
fn identifier(s: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(s) else {
        return format!("id-{}", &hash(s)[..12]);
    };
    if text.chars().any(|c| c.is_control()) || catalog::secret_value(text) {
        return format!("id-{}", &hash(s)[..12]);
    }
    clip(text.trim(), 96)
}
fn classify(proto: &str, h: &[u8], a: u16, b: u16) -> Option<&'static str> {
    let uses = |n| a == n || b == n;
    if proto == "TCP" {
        if h.len() >= 8
            && uses(502)
            && word(&h[2..]) == 0
            && (2..=254).contains(&word(&h[4..]))
            && word(&h[4..]) as usize + 6 == h.len()
        {
            return Some("Modbus TCP");
        }
        if h.len() >= 8
            && matches!(&h[..3], b"HEL" | b"ACK" | b"OPN" | b"MSG" | b"CLO" | b"ERR")
            && matches!(h[3], b'F' | b'C' | b'A')
            && u32::from_le_bytes(h[4..8].try_into().ok()?) as usize == h.len()
        {
            return Some("OPC UA");
        }
        if uses(2404)
            && h.len() >= 6
            && h[0] == 0x68
            && h[1] as usize + 2 == h.len()
            && (4..=253).contains(&h[1])
        {
            return Some("IEC 104");
        }
        if h.len() >= 10
            && h[0] == 0x10
            && h[1] & 128 == 0
            && h[1] as usize + 2 == h.len()
            && h[2..8] == *b"\x00\x04MQTT"
        {
            return Some("MQTT");
        }
        if h.len() >= 5
            && matches!(h[0], 20..=23)
            && h[1] == 3
            && h[2] <= 4
            && word(&h[3..]) as usize + 5 <= h.len()
        {
            return Some("TLS");
        }
    } else if proto == "UDP" {
        if uses(123)
            && h.len() >= 48
            && matches!((h[0] >> 3) & 7, 3 | 4)
            && matches!(h[0] & 7, 1..=5)
        {
            return Some("NTP");
        }
        if uses(47808)
            && h.len() >= 4
            && h[0] == 0x81
            && word(&h[2..]) as usize == h.len()
            && h[1] <= 12
        {
            return Some("BACnet/IP");
        }
        if (uses(161) || uses(162)) && h.len() >= 7 && h[0] == 0x30 {
            let n = if h[1] < 128 {
                2
            } else {
                2 + (h[1] & 127) as usize
            };
            if h.len() >= n + 3 && h[n..n + 2] == [2, 1] && matches!(h[n + 2], 0 | 1 | 3) {
                return Some("SNMP");
            }
        }
        if uses(514)
            && h.len() >= 5
            && h[0] == b'<'
            && h[1..5]
                .iter()
                .position(|&b| b == b'>')
                .is_some_and(|n| n > 0 && h[1..n + 1].iter().all(u8::is_ascii_digit))
        {
            return Some("Syslog");
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InterfaceKey {
    pub section: u32,
    pub interface: u32,
    pub label: String,
    pub link: i32,
    pub unit: u64,
}
impl InterfaceKey {
    pub fn pair(&self) -> (u32, u32) {
        (self.section, self.interface)
    }
}
impl Sample {
    pub fn key(&self) -> InterfaceKey {
        InterfaceKey {
            section: self.section,
            interface: self.interface,
            label: self.label.clone(),
            link: self.link,
            unit: self.unit,
        }
    }
}
#[derive(Default, Debug)]
pub struct Analysis {
    pub samples: Vec<Sample>,
    pub issues: Vec<String>,
    pub omitted: u64,
    pub sections: u32,
}
fn timed_option(bytes: &[u8], big: bool) -> Option<u64> {
    let v = bytes.try_into().ok()?;
    Some(if big {
        u64::from_be_bytes(v)
    } else {
        u64::from_le_bytes(v)
    })
}
impl Analysis {
    pub fn parse(
        reader: impl Read + Send,
        selection: Option<&BTreeSet<(u32, u32)>>,
        cancel: impl Fn() -> bool,
    ) -> Result<Self> {
        Self::read(reader, selection, cancel, false)
    }
    /// Lists interfaces without parsing packet payloads or retaining frame bytes.
    pub fn directory(
        reader: impl Read + Send,
        cancel: impl Fn() -> bool,
    ) -> Result<Vec<(InterfaceKey, u64)>> {
        Self::read(reader, None, cancel, true)
            .map(|a| a.samples.into_iter().map(|s| (s.key(), s.frames)).collect())
    }
    fn read(
        reader: impl Read + Send,
        selection: Option<&BTreeSet<(u32, u32)>>,
        cancel: impl Fn() -> bool,
        headers_only: bool,
    ) -> Result<Self> {
        let mut stream = create_reader(MAX_PACKET + 65536, reader.take(super::MAX_FILE + 1))
            .map_err(|_| anyhow::anyhow!("Brak prawidłowego nagłówka PCAP lub PCAPNG."))?;
        let mut result = Self::default();
        let mut ifaces: Vec<(Interface, Option<usize>)> = Vec::new();
        let mut count = 0usize;
        let mut total = 0usize;
        let mut frames = 0usize;
        let mut big = false;
        let begin = Instant::now();
        loop {
            count += 1;
            if count % 512 == 1 {
                ensure!(
                    begin.elapsed() < Duration::from_secs(90)
                        && count < 2_000_000
                        && frames < 1_500_000,
                    "Przekroczono limit analizy PCAP."
                );
                ensure!(!cancel(), "Anulowano odczyt PCAP.");
                let entries: usize = result
                    .samples
                    .iter()
                    .map(|s| s.events.len() + s.flows.len() + s.tl.len())
                    .sum();
                ensure!(
                    entries <= 100_000,
                    "Za wiele odrębnych obserwacji w próbce."
                );
            }
            let (len, block) = match stream.next() {
                Ok(pair) => pair,
                Err(PcapError::Eof) => break,
                Err(PcapError::Incomplete(_)) => {
                    stream
                        .refill()
                        .map_err(|_| anyhow::anyhow!("Nie można uzupełnić bufora PCAP."))?;
                    continue;
                }
                Err(PcapError::UnexpectedEof) if frames > 0 => {
                    result
                        .issues
                        .push("Plik urwany. Zachowano tylko zakończone bloki.".into());
                    break;
                }
                Err(_) => bail!("Uszkodzona struktura lub przekroczony limit bloku PCAP (2 MiB)."),
            };
            total += len;
            ensure!(
                len > 0 && total as u64 <= super::MAX_FILE,
                "Za duży zapis ruchu."
            );
            let mut frame = None;
            let mut add = |section: u32, iface: Interface, label: String| -> Result<()> {
                let index = ifaces.len() as u32;
                ensure!(
                    index < 256 && result.samples.len() < 512,
                    "Przekroczony limit interfejsów."
                );
                let idx = if selection.is_none_or(|s| s.contains(&(section, index))) {
                    let mut sample = Sample::new(section, index, &label, iface.link);
                    sample.unit = iface.unit;
                    sample.offset_s = iface.delta;
                    sample.snap = iface.snap;
                    result.samples.push(sample);
                    Some(result.samples.len() - 1)
                } else {
                    None
                };
                ifaces.push((iface, idx));
                Ok(())
            };
            match block {
                PcapBlockOwned::LegacyHeader(h) => {
                    ensure!(h.version_major == 2, "Nieobsługiwana wersja PCAP.");
                    result.sections = 1;
                    add(
                        1,
                        Interface {
                            link: h.network.0 & 0xffff,
                            snap: h.snaplen,
                            unit: if h.is_nanosecond_precision() {
                                1_000_000_000
                            } else {
                                1_000_000
                            },
                            delta: 0,
                        },
                        "PCAP • 1/0".into(),
                    )?;
                }
                PcapBlockOwned::Legacy(f) => {
                    let i = ifaces.first().context("Brak interfejsu PCAP.")?.0;
                    let ns = if (f.ts_usec as u64) < i.unit {
                        (f.ts_sec as u64 * i.unit + f.ts_usec as u64)
                            .checked_mul(1_000_000_000 / i.unit)
                    } else {
                        None
                    };
                    frame = Some((0, ns, f.origlen, f.caplen, f.data));
                }
                PcapBlockOwned::NG(block) => match block {
                    Block::SectionHeader(h) => {
                        ensure!(
                            h.major_version == 1 && h.block_len1 == h.block_len2,
                            "Nieobsługiwana wersja lub błędna sekcja PCAPNG."
                        );
                        big = h.big_endian();
                        result.sections += 1;
                        ifaces.clear();
                    }
                    Block::InterfaceDescription(d) => {
                        let unit = resolution(d.if_tsresol).unwrap_or_default();
                        let delta = d
                            .options
                            .iter()
                            .find(|o| o.code.0 == 14)
                            .and_then(|o| timed_option(&o.value, big))
                            .unwrap_or_default() as i64;
                        let label = d
                            .if_name()
                            .and_then(Result::ok)
                            .map(|name| identifier(name.as_bytes()))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "PCAPNG".into());
                        add(
                            result.sections,
                            Interface {
                                link: d.linktype.0,
                                snap: d.snaplen,
                                unit,
                                delta,
                            },
                            label,
                        )?;
                    }
                    Block::EnhancedPacket(e) => {
                        let i = ifaces
                            .get(e.if_id as usize)
                            .context("Nieznany identyfikator interfejsu w tej sekcji PCAPNG.")?
                            .0;
                        let ticks = ((e.ts_high as u64) << 32) + u64::from(e.ts_low);
                        frame = Some((e.if_id, i.nanos(ticks), e.origlen, e.caplen, e.data));
                    }
                    Block::SimplePacket(s) => {
                        let snap = ifaces
                            .first()
                            .context("Brak opisu interfejsu dla SPB.")?
                            .0
                            .snap;
                        frame = Some((
                            0,
                            None,
                            s.origlen,
                            if snap == 0 {
                                s.origlen
                            } else {
                                snap.min(s.origlen)
                            },
                            s.data,
                        ));
                    }
                    Block::InterfaceStatistics(s) => {
                        if let Some((_, Some(n))) = ifaces.get(s.if_id as usize) {
                            result.samples[*n].dropped = s
                                .options
                                .iter()
                                .find(|o| o.code.0 == 5)
                                .and_then(|o| timed_option(&o.value, big));
                        }
                    }
                    Block::Unknown(_) => result.omitted += 1,
                    _ => {} // do not store journal, resolution tables, comments, process or secrets
                },
            }
            if let Some((id, ts, original, caplen, data)) = frame {
                let (iface, idx) = ifaces.get(id as usize).context("Nieprawidłowa sekcja.")?;
                if let Some(n) = idx {
                    frames += 1;
                    ensure!(
                        iface.snap == 0 || caplen <= iface.snap,
                        "Przekroczona zadeklarowana długość ramki."
                    );
                    let frame = data
                        .get(..caplen as usize)
                        .context("Brak kompletnego bloku ramki.")?;
                    if headers_only {
                        result.samples[*n].frames += 1
                    } else {
                        result.samples[*n].observe(ts, original, frame)?;
                    }
                }
            }
            stream.consume(len);
        }
        ensure!(
            !result.samples.is_empty(),
            "Nie znaleziono wybranych interfejsów."
        );
        ensure!(
            selection.is_none_or(|set| set.len() == result.samples.len()),
            "W zapisie brakuje jednego z wybranych interfejsów. Ponownie wybierz zakres."
        );
        if result.samples.len() > 1 {
            result.issues.push(
                "Kilka punktów obserwacji. Możliwe kopie ruchu, brak sumy unikalnych pakietów."
                    .into(),
            );
        }
        if result.omitted > 0 {
            result
                .issues
                .push(format!("Pominięto {} nieznanych bloków.", result.omitted));
        }
        Ok(result)
    }
    pub fn into_import(mut self, p: &Project, mut source: Source) -> Result<Import> {
        source.complete = self.omitted == 0 && self.issues.is_empty();
        source.issues.append(&mut self.issues);
        source.count = self.samples.iter().map(|s| s.frames as usize).sum();
        source.observed = self
            .samples
            .iter()
            .map(Sample::end_ms)
            .max()
            .unwrap_or_default();
        let multi = self.samples.len() > 1;
        let mut records = Vec::new();
        for mut s in self.samples {
            let id = format!("{}/{}", s.section, s.interface);
            let domain = if multi {
                format!("{} • {id}", source.domain)
            } else {
                source.domain.clone()
            };
            let mut issue = vec![];
            if s.short > 0 {
                issue.push("Ucięte ramki")
            }
            if s.invalid > 0 {
                issue.push("Niepełne lub błędne nagłówki")
            }
            if s.unsupported > 0 || !matches!(s.link, 1 | 101 | 228 | 229 | 113 | 276) {
                issue.push("Nieobsługiwany typ łącza lub warstwy")
            }
            if s.undated > 0 || s.unit == 0 {
                issue.push("Brak czasu części danych")
            }
            if s.dropped.is_some_and(|v| v > 0) {
                issue.push("Odrzucenia rejestratora")
            }
            if s.frames == 0 {
                issue.push("Pusta próbka")
            }
            let quality = if issue.is_empty() {
                "Nagłówki odczytane. Ograniczony punkt obserwacji.".into()
            } else {
                source.complete = false;
                source.issues.push(format!("{id} • {}", issue.join(", ")));
                issue.join(", ")
            };
            let duration = s.end_ms().saturating_sub(s.start_ms());
            let tags = s
                .vlan
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            let mut desc = fields([
                ("name", &s.label),
                ("quality", &quality),
                ("interface_id", &id),
                ("vlan", &tags),
                ("scope", "Ruch widoczny dla tej karty"),
                ("link_type", &s.link.to_string()),
                ("ts_unit", &s.unit.to_string()),
                ("ts_offset", &s.offset_s.to_string()),
                ("snaplen", &s.snap.to_string()),
                ("duration_ms", &duration.to_string()),
                ("first", &s.start_ms().to_string()),
                ("last", &s.end_ms().to_string()),
                (
                    "recorder_drops",
                    &s.dropped.map(|v| v.to_string()).unwrap_or_default(),
                ),
            ]);
            for (k, v) in [
                ("count", s.frames),
                ("volume", s.bytes),
                ("captured", s.captured),
                ("invalid", s.invalid),
                ("short", s.short),
                ("unsupported", s.unsupported),
                ("undated", s.undated),
                ("broadcast", s.broadcast),
                ("multicast", s.multicast),
                ("arp_query", s.requests),
                ("arp_reply", s.replies),
                ("ns", s.ns),
                ("na", s.na),
                ("dns_query", s.dns_queries),
                ("dns_reply", s.dns_responses),
                ("dns_error", s.dns_errors),
                ("rst", s.rst),
                ("repeat", s.repeated),
                ("lldp", s.lldp),
            ] {
                desc.insert(k.into(), v.to_string());
            }
            let mut add = |mut r: Record| {
                r.domain = domain.clone();
                r.source = Some(source.id);
                r.id = stable(source.id, &format!("pcap/{id}/{}", records.len()));
                r.data.insert("interface_id".into(), id.clone());
                r.data
                    .insert("window".into(), format!("{}-{id}", source.id));
                records.push(r);
            };
            for (i, timeline) in s.tl.iter().collect::<Vec<_>>().chunks(300).enumerate() {
                let mut chunk = Record::new(
                    "traffic_series",
                    &domain,
                    fields([
                        ("series", &serde_json::to_string(timeline)?),
                        ("page", &i.to_string()),
                    ]),
                );
                chunk.at = s.start_ms();
                add(chunk);
            }
            let mut r = Record::new("capture", &domain, desc);
            r.at = s.end_ms();
            add(r);
            for event in s.events.drain(..) {
                add(event)
            }
            let keys: BTreeMap<_, _> = s.flows.iter().map(|(k, f)| (k.clone(), f.count)).collect();
            for (key, mut f) in s.flows {
                let reverse = keys.get(&key.reverse()).copied().unwrap_or_default();
                let gap = intervals(&mut f.times);
                let start = f.times.first().map_or(0, |t| t / 1_000_000);
                let end = f.times.last().map_or(0, |t| t / 1_000_000);
                let apps = f.apps.into_iter().collect::<Vec<_>>().join(" / ");
                let mut data = fields([
                    ("from", &key.src),
                    ("to", &key.dst),
                    ("protocol", key.transport),
                    ("application", &apps),
                    ("vlan", &key.tags),
                    ("direction", "A → B"),
                    ("count", &f.count.to_string()),
                    ("volume", &f.bytes.to_string()),
                    ("first", &start.to_string()),
                    ("last", &end.to_string()),
                    ("reverse", &reverse.to_string()),
                    ("rst", &f.rst.to_string()),
                    ("repeat", &f.repeated.to_string()),
                    ("intervals", &gap.count.to_string()),
                ]);
                if matches!(key.transport, "UDP" | "TCP") {
                    data.insert("port_a".into(), key.sport.to_string());
                    data.insert("port_b".into(), key.dport.to_string());
                }
                if gap.count > 0 {
                    data.insert("median_ms".into(), format!("{:.6}", gap.median_ms));
                    data.insert("p95_ms".into(), format!("{:.6}", gap.p95_ms));
                    data.insert("gap_ms".into(), format!("{:.6}", gap.longest_ms));
                    data.insert("gap_end".into(), (gap.gap_end_ns / 1_000_000).to_string());
                }
                if !apps.is_empty() {
                    data.insert(
                        "method".into(),
                        "Nagłówek zgodny ze wzorcem. Nie potwierdza funkcji ani stanu usługi."
                            .into(),
                    );
                }
                let mut r = Record::new("flow", &domain, data);
                r.at = end as i64;
                add(r);
            }
        }
        let mut out = Import::new(p, source);
        out.preview.new.extend(records.iter().map(|r| r.id));
        out.records = records;
        Ok(out)
    }
}
pub fn prepare(
    p: &Project,
    name: &str,
    bytes: &[u8],
    domain: &str,
    selected: Option<&BTreeSet<(u32, u32)>>,
    cancel: impl Fn() -> bool,
) -> Result<Import> {
    ensure!(
        !domain.trim().is_empty() && bytes.len() as u64 <= super::MAX_FILE,
        "Wymagana domena. Limit pliku wynosi 128 MiB."
    );
    let mut source = Source::new(
        p.id,
        domain,
        &catalog::safe_text(name),
        "PCAP / PCAPNG",
        bytes,
    );
    if let Some(set) = selected {
        source.id = stable(source.id, &format!("{set:?}"))
    }
    if p.data.sources.contains_key(&source.id) {
        return Ok(Import::new(p, source));
    }
    Analysis::parse(bytes, selected, cancel)?.into_import(p, source)
}
