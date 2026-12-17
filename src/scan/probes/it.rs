//! IT services that answer one standard client request.
use super::ber::{self, Reader};
use super::{ANSWER, Exchange, Found, Target, field, tpkt_done, u16_be, u16_le};
use crate::model::ObservationKey;

/// X.224 Connection Request with an RDP negotiation request (TLS, CredSSP).
pub fn rdp(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let request = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    let r = x.ask(&request, ANSWER, &tpkt_done);
    if !tpkt_done(&r) || r.len() < 7 || r[5] != 0xd0 {
        return None;
    }
    let detail = match r.get(11) {
        Some(0x02) => match r.get(15) {
            Some(1) => "RDP, TLS",
            Some(2) => "RDP, NLA (CredSSP)",
            Some(0) => "RDP, standardowe szyfrowanie",
            _ => "RDP",
        },
        Some(0x03) => "RDP, negocjacja odrzucona",
        _ => "RDP",
    };
    Some(Found::new("rdp", detail))
}

/// SMB2 NEGOTIATE with dialects 2.0.2 to 3.0.2, after a NetBIOS session
/// header. No session setup follows.
pub fn smb(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let mut msg = Vec::with_capacity(112);
    msg.extend(b"\xfeSMB");
    msg.extend([64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
    msg.extend([0u8; 48]);
    msg.extend([36, 0, 4, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    msg.extend(b"NexoraScanClient");
    msg.extend([0u8; 8]);
    for d in [0x0202u16, 0x0210, 0x0300, 0x0302] {
        msg.extend(d.to_le_bytes());
    }
    let mut request = vec![0, 0, (msg.len() >> 8) as u8, msg.len() as u8];
    request.extend(msg);
    let done =
        |b: &[u8]| b.len() >= 4 && b.len() >= 4 + (usize::from(b[2]) << 8 | usize::from(b[3]));
    let r = x.ask(&request, ANSWER, &done);
    let body = r.get(4..)?;
    if body.starts_with(b"\xffSMB") {
        return Some(Found::new("smb", "SMB1"));
    }
    if !body.starts_with(b"\xfeSMB") {
        return None;
    }
    let neg = body.get(64..)?;
    let mode = u16_le(neg, 2)?;
    let dialect = match u16_le(neg, 4)? {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2",
        0x0311 => "3.1.1",
        _ => "2",
    };
    let signing = if mode & 2 != 0 {
        "podpisywanie wymagane"
    } else {
        "podpisywanie niewymagane"
    };
    Some(Found::new("smb", format!("SMB {dialect}, {signing}")))
}

/// TDS PRELOGIN with only the version and encryption options.
pub fn mssql(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let payload = [
        0x00, 0x00, 0x0b, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xff, 0, 0, 0, 0, 0, 0, 0x02,
    ];
    let mut request = vec![0x12, 0x01, 0x00, (8 + payload.len()) as u8, 0, 0, 0, 0];
    request.extend(payload);
    let done = |b: &[u8]| u16_be(b, 2).is_some_and(|n| b.len() >= usize::from(n));
    let r = x.ask(&request, ANSWER, &done);
    if r.first() != Some(&0x04) {
        return None;
    }
    let body = r.get(8..)?;
    let mut at = 0;
    while let Some(&token) = body.get(at) {
        if token == 0xff {
            break;
        }
        if token == 0 {
            let off = usize::from(u16_be(body, at + 1)?);
            let v = body.get(off..off + 4)?;
            let build = u16_be(v, 2)?;
            return Some(Found::new(
                "mssql",
                format!("MS SQL Server {}.{}.{build}", v[0], v[1]),
            ));
        }
        at += 5;
    }
    None
}

pub fn postgres(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let r = x.ask(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f], ANSWER, &|b| {
        !b.is_empty()
    });
    match r.as_slice() {
        b"S" => Some(Found::new("postgres", "PostgreSQL, TLS dostępny")),
        b"N" => Some(Found::new("postgres", "PostgreSQL, bez TLS")),
        _ => None,
    }
}

pub fn redis(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let r = x.ask(b"*1\r\n$4\r\nPING\r\n", ANSWER, &|b| b.ends_with(b"\r\n"));
    if r.starts_with(b"+PONG") {
        Some(Found::new("redis", "Redis, bez hasła"))
    } else if r.starts_with(b"-NOAUTH") || r.starts_with(b"-DENIED") {
        Some(Found::new("redis", "Redis, wymaga hasła"))
    } else {
        None
    }
}

/// CONNECT without credentials, then DISCONNECT at once.
pub fn mqtt(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let connect = [
        0x10, 0x12, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x06, b'n',
        b'e', b'x', b'o', b'r', b'a',
    ];
    let r = x.ask(&connect, ANSWER, &|b| b.len() >= 4);
    if r.len() < 4 || r[0] != 0x20 || r[1] != 0x02 {
        return None;
    }
    let detail = match r[3] {
        0 => {
            x.ask(&[0xe0, 0x00], std::time::Duration::ZERO, &|_| true);
            "MQTT, połączenie bez hasła przyjęte"
        }
        4 | 5 => "MQTT, wymaga uwierzytelnienia",
        _ => "MQTT",
    };
    Some(Found::new("mqtt", detail))
}

pub fn amqp(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let r = x.ask(b"AMQP\x00\x00\x09\x01", ANSWER, &|b| b.len() >= 8);
    if r.starts_with(b"AMQP") {
        return Some(Found::new("amqp", "AMQP, inna wersja protokołu"));
    }
    (r.len() >= 11 && r[0] == 1 && r[7..11] == [0, 10, 0, 10])
        .then(|| Found::new("amqp", "AMQP 0-9-1"))
}

/// RTMP handshake C0 and C1; the server answers S0 and S1.
pub fn rtmp(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let mut request = vec![0x03];
    request.extend([0u8; 8]);
    request.extend((0..1528u32).map(|i| (i * 7 + 3) as u8));
    let r = x.ask(&request, ANSWER, &|b| b.len() >= 1537);
    (r.len() >= 1537 && r[0] == 0x03).then(|| Found::new("rtmp", "RTMP"))
}

/// Anonymous search of the root DSE for a few public attributes.
pub fn ldap(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let attrs = ber::seq(&[
        ber::octets(b"dnsHostName"),
        ber::octets(b"defaultNamingContext"),
        ber::octets(b"vendorName"),
    ]);
    let search = ber::tlv(
        0x63,
        &[
            ber::octets(b""),
            ber::tlv(0x0a, &[0]),
            ber::tlv(0x0a, &[0]),
            ber::int(0),
            ber::int(5),
            ber::tlv(0x01, &[0]),
            ber::tlv(0x87, b"objectClass"),
            attrs,
        ]
        .concat(),
    );
    let request = ber::seq(&[ber::int(1), search]);
    let r = x.ask(&request, ANSWER, &ber::complete);
    let outer = Reader::new(&r).expect(0x30)?;
    let mut msg = Reader::new(outer);
    if ber::uint(msg.expect(0x02)?) != Some(1) {
        return None;
    }
    let (op, body) = msg.read()?;
    if op != 0x64 && op != 0x65 {
        return None;
    }
    let mut found = Found::new("ldap", "LDAP, odczyt RootDSE bez logowania");
    if op == 0x64 {
        let mut entry = Reader::new(body);
        entry.expect(0x04)?;
        let mut list = Reader::new(entry.expect(0x30)?);
        while let Some(attr) = list.expect(0x30) {
            let mut a = Reader::new(attr);
            let key = a.expect(0x04)?;
            let value = Reader::new(a.expect(0x31)?).expect(0x04).map(field);
            match (key, value) {
                (b"dnsHostName", Some(v)) => found = found.with(ObservationKey::Name, v),
                (b"defaultNamingContext", Some(v)) => {
                    found.detail = format!("{} · {v}", found.detail)
                }
                (b"vendorName", Some(v)) => found = found.with(ObservationKey::Vendor, v),
                _ => {}
            }
        }
    } else {
        found.detail = "LDAP".into();
    }
    Some(found)
}
