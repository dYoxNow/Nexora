//! DNS wire format for the DNS, mDNS and NetBIOS probes.
use super::{u16_be, u32_be};

pub const A: u16 = 1;
pub const PTR: u16 = 12;
pub const SOA: u16 = 6;
pub const SRV: u16 = 33;
pub const TXT: u16 = 16;
pub const NBSTAT: u16 = 0x21;

pub fn query(id: u16, flags: u16, name: &str, kind: u16, class: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend(id.to_be_bytes());
    out.extend(flags.to_be_bytes());
    out.extend([0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend(encode(name));
    out.extend(kind.to_be_bytes());
    out.extend(class.to_be_bytes());
    out
}

pub fn encode(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len().min(63) as u8);
        out.extend(&label.as_bytes()[..label.len().min(63)]);
    }
    out.push(0);
    out
}

/// Read a possibly compressed name starting at `at`. Returns the name and
/// the offset after it in the original position.
pub fn name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(at)?;
        match len {
            0 => {
                return Some((labels.join("."), end.unwrap_or(at + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let target = usize::from(u16_be(msg, at)? & 0x3fff);
                end.get_or_insert(at + 2);
                if target >= at {
                    return None;
                }
                at = target;
            }
            l if l < 64 => {
                let label = msg.get(at + 1..at + 1 + usize::from(l))?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + usize::from(l);
            }
            _ => return None,
        }
    }
    None
}

#[derive(Debug)]
pub struct Record<'a> {
    pub name: String,
    pub kind: u16,
    pub data: &'a [u8],
    pub data_at: usize,
}

pub struct Message<'a> {
    pub id: u16,
    pub flags: u16,
    pub records: Vec<Record<'a>>,
}

/// Parse a response: header, questions skipped, then every resource record.
pub fn parse(msg: &[u8]) -> Option<Message<'_>> {
    let id = u16_be(msg, 0)?;
    let flags = u16_be(msg, 2)?;
    let questions = u16_be(msg, 4)?;
    let total =
        usize::from(u16_be(msg, 6)?) + usize::from(u16_be(msg, 8)?) + usize::from(u16_be(msg, 10)?);
    let mut at = 12;
    for _ in 0..questions {
        at = name(msg, at)?.1 + 4;
    }
    let mut records = Vec::new();
    for _ in 0..total.min(256) {
        let (owner, next) = name(msg, at)?;
        let kind = u16_be(msg, next)?;
        u32_be(msg, next + 4)?;
        let len = usize::from(u16_be(msg, next + 8)?);
        let data_at = next + 10;
        let data = msg.get(data_at..data_at + len)?;
        records.push(Record {
            name: owner,
            kind,
            data,
            data_at,
        });
        at = data_at + len;
    }
    Some(Message { id, flags, records })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_loops_are_rejected() {
        let mut msg = query(7, 0, "a.local", A, 1);
        assert_eq!(name(&msg, 12).unwrap().0, "a.local");
        msg.extend([0xc0, 0x0c]);
        let at = msg.len() - 2;
        assert_eq!(name(&msg, at).unwrap(), ("a.local".into(), at + 2));
        let looped = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 12];
        assert!(name(&looped, 12).is_none());
    }
}
