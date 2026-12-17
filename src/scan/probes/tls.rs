//! TLS 1.2 ClientHello and the server certificate, read without completing
//! the handshake. TLS 1.3 servers that refuse 1.2 answer with an alert.
use super::ber::{Reader, parse_oid};
use super::{ANSWER, Exchange, Found, Target, u16_be};

const SUITES: &[u16] = &[
    0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0xc014, 0xc009, 0xc00a, 0x009c, 0x009d, 0x002f, 0x0035,
    0x000a,
];

pub fn hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend((0u8..32).map(|i| i.wrapping_mul(37).wrapping_add(11)));
    body.push(0);
    body.extend(((SUITES.len() * 2) as u16).to_be_bytes());
    for s in SUITES {
        body.extend(s.to_be_bytes());
    }
    body.extend([1, 0]);
    let mut ext = Vec::new();
    ext.extend([0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18]);
    ext.extend([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    ext.extend([
        0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x04, 0x03, 0x05,
        0x03, 0x02, 0x01,
    ]);
    ext.extend([0xff, 0x01, 0x00, 0x01, 0x00]);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

struct Parsed {
    version: Option<u16>,
    certificate: Option<Vec<u8>>,
    alert: bool,
    finished: bool,
}

fn parse(b: &[u8]) -> Option<Parsed> {
    let mut handshake = Vec::new();
    let mut alert = false;
    let mut at = 0;
    if b.len() < 3 || !matches!(b[0], 0x15 | 0x16) || b[1] != 3 {
        return None;
    }
    while at + 5 <= b.len() {
        let kind = b[at];
        let len = usize::from(u16_be(b, at + 3)?);
        if b[at + 1] != 3 || !matches!(kind, 0x14..=0x17) {
            return None;
        }
        let Some(body) = b.get(at + 5..at + 5 + len) else {
            break;
        };
        match kind {
            0x16 => handshake.extend_from_slice(body),
            0x15 => alert = true,
            _ => {}
        }
        at += 5 + len;
    }
    let mut out = Parsed {
        version: None,
        certificate: None,
        alert,
        finished: alert,
    };
    let mut at = 0;
    while at + 4 <= handshake.len() {
        let kind = handshake[at];
        let len = usize::from(handshake[at + 1]) << 16 | usize::from(u16_be(&handshake, at + 2)?);
        let Some(body) = handshake.get(at + 4..at + 4 + len) else {
            break;
        };
        match kind {
            2 => out.version = u16_be(body, 0),
            11 => {
                let first = usize::from(*body.get(3)?) << 16 | usize::from(u16_be(body, 4)?);
                out.certificate = body.get(6..6 + first).map(<[u8]>::to_vec);
            }
            14 => out.finished = true,
            _ => {}
        }
        at += 4 + len;
    }
    Some(out)
}

fn done(b: &[u8]) -> bool {
    parse(b).is_none_or(|p| p.finished)
}

pub fn probe(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let reply = x.ask(&hello(), ANSWER, &done);
    let p = parse(&reply)?;
    let version = match p.version {
        Some(0x0303) => "TLS 1.2",
        Some(0x0302) => "TLS 1.1",
        Some(0x0301) => "TLS 1.0",
        Some(_) => "TLS",
        None if p.alert => {
            return Some(Found::new(
                "tls",
                "TLS, serwer odrzucił uzgodnienie TLS 1.2",
            ));
        }
        None => return None,
    };
    let detail = match p.certificate.as_deref().and_then(certificate) {
        Some(c) => format!("{version} · {c}"),
        None => version.to_string(),
    };
    Some(Found::new("tls", detail))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
}

impl std::fmt::Display for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CN {}",
            if self.subject.is_empty() {
                "—"
            } else {
                &self.subject
            }
        )?;
        if self.issuer == self.subject {
            f.write_str(", samopodpisany")?;
        } else if !self.issuer.is_empty() {
            write!(f, ", wystawca {}", self.issuer)?;
        }
        if !self.not_after.is_empty() {
            write!(f, ", ważny do {}", self.not_after)?;
        }
        Ok(())
    }
}

fn name(body: &[u8]) -> String {
    let mut cn = String::new();
    let mut org = String::new();
    let mut sets = Reader::new(body);
    while let Some((0x31, set)) = sets.read() {
        let mut attrs = Reader::new(set);
        while let Some(attr) = attrs.expect(0x30) {
            let mut r = Reader::new(attr);
            let (Some(oid), Some((_, value))) = (r.expect(0x06), r.read()) else {
                continue;
            };
            match parse_oid(oid).as_deref() {
                Some([2, 5, 4, 3]) => cn = super::text(value),
                Some([2, 5, 4, 10]) => org = super::text(value),
                _ => {}
            }
        }
    }
    if cn.is_empty() { org } else { cn }
}

fn time(tag: u8, body: &[u8]) -> String {
    let s = String::from_utf8_lossy(body);
    let (year, rest) = match tag {
        0x17 if s.len() >= 6 => {
            let yy: u32 = s[..2].parse().unwrap_or(0);
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        0x18 if s.len() >= 8 => (s[..4].parse().unwrap_or(0), &s[4..]),
        _ => return String::new(),
    };
    format!("{year:04}-{}-{}", &rest[..2], &rest[2..4])
}

pub fn certificate(der: &[u8]) -> Option<Certificate> {
    let cert = Reader::new(der).expect(0x30)?;
    let tbs = Reader::new(cert).expect(0x30)?;
    let mut r = Reader::new(tbs);
    let (mut tag, _) = r.read()?;
    if tag == 0xa0 {
        tag = r.read()?.0;
    }
    if tag != 0x02 {
        return None;
    }
    r.expect(0x30)?;
    let issuer = name(r.expect(0x30)?);
    let mut validity = Reader::new(r.expect(0x30)?);
    validity.read()?;
    let (end_tag, end) = validity.read()?;
    let subject = name(r.expect(0x30)?);
    Some(Certificate {
        subject,
        issuer,
        not_after: time(end_tag, end),
    })
}
