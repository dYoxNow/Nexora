//! Read-only controller queries, each behind its own switch in the plan.
//! None of them writes, logs in or changes controller state.
use super::{ANSWER, Exchange, Found, Target, field, text, tpkt_done, u16_be, u16_le, u32_le};
use crate::model::ObservationKey;

const MBAP_UNIT: u8 = 0xff;

fn mbap_done(b: &[u8]) -> bool {
    u16_be(b, 4).is_some_and(|n| b.len() >= 6 + usize::from(n))
}

fn modbus_pdu(x: &mut dyn Exchange, unit: u8, pdu: &[u8]) -> Option<Vec<u8>> {
    let mut request = vec![0x4e, 0x58, 0, 0];
    request.extend(((pdu.len() + 1) as u16).to_be_bytes());
    request.push(unit);
    request.extend_from_slice(pdu);
    let r = x.ask(&request, ANSWER, &mbap_done);
    if !mbap_done(&r) || r[0..4] != [0x4e, 0x58, 0, 0] {
        return None;
    }
    Some(r[7..6 + usize::from(u16_be(&r, 4)?)].to_vec())
}

/// Function 43 / MEI 14: Read Device Identification, basic objects.
pub fn modbus(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let pdu = modbus_pdu(x, MBAP_UNIT, &[0x2b, 0x0e, 0x01, 0x00])?;
    match pdu.first()? {
        0xab => Some(Found::new(
            "modbus",
            "Modbus TCP bez identyfikacji (wyjątek)",
        )),
        0x2b if pdu.get(1) == Some(&0x0e) => {
            let mut found = Found::new("modbus", "Modbus TCP");
            let count = usize::from(*pdu.get(6)?);
            let mut at = 7;
            let mut parts = Vec::new();
            for _ in 0..count {
                let id = *pdu.get(at)?;
                let len = usize::from(*pdu.get(at + 1)?);
                let value = text(pdu.get(at + 2..at + 2 + len)?);
                match id {
                    0 => found = found.with(ObservationKey::Vendor, &value),
                    1 => found = found.with(ObservationKey::Model, &value),
                    2 => found = found.with(ObservationKey::Firmware, &value),
                    _ => {}
                }
                parts.push(value);
                at += 2 + len;
            }
            if !parts.is_empty() {
                found.detail = format!("Modbus TCP · {}", parts.join(" · "));
            }
            Some(found)
        }
        _ => None,
    }
}

/// Function 3, two holding registers at 40000: the SunSpec marker.
pub fn sunspec(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let pdu = modbus_pdu(x, 1, &[0x03, 0x9c, 0x40, 0x00, 0x02])?;
    match pdu.as_slice() {
        [0x03, 0x04, b'S', b'u', b'n', b'S', ..] => Some(Found::new("sunspec", "SunSpec (Modbus)")),
        [0x03 | 0x83, ..] => Some(Found::new("modbus", "Modbus TCP")),
        _ => None,
    }
}

fn cotp_cr(src: u16, dst: u16) -> Vec<u8> {
    let mut r = vec![
        0x03, 0x00, 0x00, 0x16, 0x11, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00,
    ];
    r.extend([0xc1, 0x02]);
    r.extend(src.to_be_bytes());
    r.extend([0xc2, 0x02]);
    r.extend(dst.to_be_bytes());
    r.extend([0xc0, 0x01, 0x0a]);
    r
}

fn cotp_cc(r: &[u8]) -> bool {
    tpkt_done(r) && r.len() >= 6 && r[5] == 0xd0
}

const S7_SETUP: [u8; 25] = [
    0x03, 0x00, 0x00, 0x19, 0x02, 0xf0, 0x80, 0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
    0x00, 0xf0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xe0,
];

fn szl_request(id: u16, index: u16) -> Vec<u8> {
    let mut r = vec![
        0x03, 0x00, 0x00, 0x21, 0x02, 0xf0, 0x80, 0x32, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00, 0x08,
        0x00, 0x08, 0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00, 0xff, 0x09, 0x00, 0x04,
    ];
    r.extend(id.to_be_bytes());
    r.extend(index.to_be_bytes());
    r
}

/// Records of an SZL answer: (record length, records).
fn szl(r: &[u8]) -> Option<(usize, &[u8])> {
    let s7 = r.get(7..)?;
    if s7.first() != Some(&0x32) || s7.get(1) != Some(&0x07) {
        return None;
    }
    let param = usize::from(u16_be(s7, 6)?);
    let data = s7.get(10 + param..)?;
    if data.first() != Some(&0xff) {
        return None;
    }
    let len = usize::from(u16_be(data, 8)?);
    let count = usize::from(u16_be(data, 10)?);
    Some((len, data.get(12..12 + len * count)?))
}

/// COTP connect to rack 0 slot 2, S7 setup, then two system status list
/// reads: 0x0011 (order number, firmware) and 0x001C (names, serial).
pub fn s7(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    if !cotp_cc(&x.ask(&cotp_cr(0x0100, 0x0102), ANSWER, &tpkt_done)) {
        return None;
    }
    let setup = x.ask(&S7_SETUP, ANSWER, &tpkt_done);
    if setup.get(7) != Some(&0x32) || setup.get(8) != Some(&0x03) {
        return None;
    }
    let mut found = Found::new("s7", "S7comm");
    let mut parts = Vec::new();
    if let Some((len, records)) = szl(&x.ask(&szl_request(0x0011, 0), ANSWER, &tpkt_done)) {
        for rec in records.chunks_exact(len.max(1)).filter(|r| r.len() >= 28) {
            match u16_be(rec, 0) {
                Some(1) => {
                    let order = field(&rec[2..22]);
                    parts.push(order.clone());
                    found = found.with(ObservationKey::Model, order);
                }
                Some(7) if rec[24] == b'V' => {
                    let fw = format!("V{}.{}.{}", rec[25], rec[26], rec[27]);
                    found = found.with(ObservationKey::Firmware, &fw);
                    parts.push(fw);
                }
                _ => {}
            }
        }
    }
    if let Some((len, records)) = szl(&x.ask(&szl_request(0x001c, 0), ANSWER, &tpkt_done)) {
        for rec in records.chunks_exact(len.max(1)).filter(|r| r.len() >= 26) {
            let value = field(&rec[2..rec.len().min(34)]);
            match u16_be(rec, 0) {
                Some(1) => found = found.with(ObservationKey::Name, &value),
                Some(2) => parts.push(value),
                Some(5) => found = found.with(ObservationKey::Serial, &value),
                Some(7) => found = found.with(ObservationKey::Model, &value),
                _ => {}
            }
        }
    }
    found = found.with(ObservationKey::Vendor, "Siemens");
    if !parts.is_empty() {
        found.detail = format!("S7comm · {}", parts.join(" · "));
    }
    Some(found)
}

/// COTP connect with the TSAPs used by IEC 61850 servers. A confirm shows
/// an ISO transport service; the MMS layers above it are not opened.
pub fn mms(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    cotp_cc(&x.ask(&cotp_cr(0x0001, 0x0001), ANSWER, &tpkt_done))
        .then(|| Found::new("mms", "ISO-TSAP (możliwe IEC 61850 MMS)"))
}

/// OPC UA Hello; any server answers Acknowledge or Error.
pub fn opcua(x: &mut dyn Exchange, t: &Target) -> Option<Found> {
    let url = format!("opc.tcp://{}:{}", t.ip, t.port);
    let mut msg = b"HELF".to_vec();
    msg.extend(((32 + url.len()) as u32).to_le_bytes());
    msg.extend(0u32.to_le_bytes());
    msg.extend(65536u32.to_le_bytes());
    msg.extend(65536u32.to_le_bytes());
    msg.extend(0u32.to_le_bytes());
    msg.extend(0u32.to_le_bytes());
    msg.extend((url.len() as u32).to_le_bytes());
    msg.extend(url.as_bytes());
    let done = |b: &[u8]| u32_le(b, 4).is_some_and(|n| b.len() >= n as usize);
    let r = x.ask(&msg, ANSWER, &done);
    match r.get(..4)? {
        b"ACKF" => Some(Found::new("opcua", "OPC UA")),
        b"ERRF" => Some(Found::new(
            "opcua",
            "OPC UA (serwer zgłosił błąd powitania)",
        )),
        _ => None,
    }
}

/// IEC 60870-5-104 TESTFR act; the station answers TESTFR con.
pub fn iec104(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let r = x.ask(&[0x68, 0x04, 0x43, 0x00, 0x00, 0x00], ANSWER, &|b| {
        b.len() >= 6
    });
    (r.len() >= 6 && r[0] == 0x68 && r[1] == 0x04 && r[2] == 0x83)
        .then(|| Found::new("iec104", "IEC 60870-5-104"))
}

pub fn dnp3_crc(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa6bc
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Link layer "Request Link Status" (function 9) to outstation 1.
pub fn dnp3_request() -> Vec<u8> {
    let mut frame = vec![0x05, 0x64, 0x05, 0xc9, 0x01, 0x00, 0x03, 0x00];
    let crc = dnp3_crc(&frame);
    frame.extend(crc.to_le_bytes());
    frame
}

pub fn dnp3_reply(r: &[u8]) -> Option<Found> {
    let head = r.get(..10)?;
    if head[..2] != [0x05, 0x64] || u16_le(head, 8)? != dnp3_crc(&head[..8]) {
        return None;
    }
    let source = u16_le(head, 6)?;
    Some(Found::new("dnp3", format!("DNP3, adres stacji {source}")))
}

pub fn dnp3(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    dnp3_reply(&x.ask(&dnp3_request(), ANSWER, &|b| b.len() >= 10))
}

pub fn enip_request() -> Vec<u8> {
    let mut r = vec![0x63, 0x00];
    r.extend([0u8; 22]);
    r
}

/// EtherNet/IP ListIdentity answer: vendor, product name, revision, serial.
pub fn enip_reply(r: &[u8]) -> Option<Found> {
    if u16_le(r, 0)? != 0x63 || u16_le(r, 24)? == 0 || u16_le(r, 26)? != 0x0c {
        return None;
    }
    let item = r.get(30..)?;
    let vendor = u16_le(item, 18)?;
    let revision = format!("{}.{}", item.get(24)?, item.get(25)?);
    let serial = format!("{:08X}", u32_le(item, 28)?);
    let len = usize::from(*item.get(32)?);
    let name = text(item.get(33..33 + len)?);
    let maker = match vendor {
        1 => "Rockwell Automation".to_string(),
        47 => "OMRON".to_string(),
        v => format!("CIP vendor {v}"),
    };
    Some(
        Found::new("enip", format!("EtherNet/IP · {name} · rev. {revision}"))
            .with(ObservationKey::Vendor, maker)
            .with(ObservationKey::Model, &name)
            .with(ObservationKey::Firmware, revision)
            .with(ObservationKey::Serial, serial),
    )
}

pub fn enip(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let done = |b: &[u8]| u16_le(b, 2).is_some_and(|n| b.len() >= 24 + usize::from(n));
    enip_reply(&x.ask(&enip_request(), ANSWER, &done))
}

/// Niagara Fox hello; the station answers with its own hello.
pub fn fox(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let hello = b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n";
    let r = x.ask(hello, ANSWER, &|b| b.windows(3).any(|w| w == b"};;"));
    if !r.starts_with(b"fox a 0") {
        return None;
    }
    let body = String::from_utf8_lossy(&r);
    let value = |key: &str| {
        body.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix("=s:").map(super::clean))
    };
    let mut found = Found::new("fox", "Niagara Fox");
    if let Some(app) = value("app.name") {
        let version = value("app.version").unwrap_or_default();
        found.detail = format!("Niagara Fox · {app} {version}").trim().to_string();
        found = found.with(ObservationKey::Firmware, version);
    }
    if let Some(name) = value("station.name").or_else(|| value("hostName")) {
        found = found.with(ObservationKey::Name, name);
    }
    if let Some(brand) = value("brandId") {
        found = found.with(ObservationKey::Vendor, brand);
    }
    Some(found)
}
