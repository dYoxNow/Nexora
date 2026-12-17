use crate::model::ObservationKey;
use std::{net::IpAddr, time::Duration};

pub mod ber;
pub mod dns;
pub mod it;
pub mod ot;
pub mod tls;
pub mod udp;
pub mod web;

pub const LIMIT: usize = 64 * 1024;
pub const PAGE: usize = 8 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub ip: IpAddr,
    pub port: u16,
    pub source: IpAddr,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub probe: &'static str,
    pub detail: String,
    pub fields: Vec<(ObservationKey, String)>,
}

impl Found {
    pub fn new(probe: &'static str, detail: impl Into<String>) -> Self {
        Self {
            probe,
            detail: detail.into(),
            fields: Vec::new(),
        }
    }

    pub fn with(mut self, key: ObservationKey, value: impl AsRef<str>) -> Self {
        let value = clean(value.as_ref());
        if !value.is_empty() {
            self.fields.push((key, value));
        }
        self
    }
}

pub trait Exchange {
    fn ask(&mut self, request: &[u8], wait: Duration, done: &dyn Fn(&[u8]) -> bool) -> Vec<u8>;
}

pub type TcpProbe = fn(&mut dyn Exchange, &Target) -> Option<Found>;

pub fn tcp(id: &str) -> Option<TcpProbe> {
    Some(match id {
        "tls" => tls::probe,
        "rtsp" => web::rtsp,
        "sip" => web::sip,
        "rdp" => it::rdp,
        "smb" => it::smb,
        "mssql" => it::mssql,
        "postgres" => it::postgres,
        "redis" => it::redis,
        "mqtt" => it::mqtt,
        "amqp" => it::amqp,
        "rtmp" => it::rtmp,
        "ldap" => it::ldap,
        "modbus" => ot::modbus,
        "sunspec" => ot::sunspec,
        "s7" => ot::s7,
        "mms" => ot::mms,
        "opcua" => ot::opcua,
        "iec104" => ot::iec104,
        "dnp3" => ot::dnp3,
        "enip" => ot::enip,
        "fox" => ot::fox,
        _ => return None,
    })
}

pub const ANSWER: Duration = Duration::from_millis(1500);

pub fn clean(raw: &str) -> String {
    let mut out = String::new();
    for word in raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
    {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.chars().count() >= 160 {
            return out.chars().take(160).collect();
        }
    }
    out
}

pub fn text(bytes: &[u8]) -> String {
    clean(&String::from_utf8_lossy(bytes))
}

pub fn field(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    text(&bytes[..end])
}

pub fn sample(bytes: &[u8]) -> String {
    let head = &bytes[..bytes.len().min(64)];
    let hex = head
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii: String = head
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    format!("{hex} | {ascii}")
}

pub fn u16_be(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub fn u16_le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub fn u32_be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub fn tpkt_done(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] == 3 && u16_be(b, 2).is_some_and(|n| b.len() >= usize::from(n))
}

pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[cfg(test)]
pub mod recorded;
