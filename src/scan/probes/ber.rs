//! Minimal BER for SNMP and LDAP: definite lengths only, no recursion
//! beyond what the caller asks for.

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

pub fn int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7
        && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

pub fn octets(v: &[u8]) -> Vec<u8> {
    tlv(0x04, v)
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut chunk = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            chunk.push(0x80 | (rest & 0x7f) as u8);
            rest >>= 7;
        }
        chunk.reverse();
        body.extend(chunk);
    }
    tlv(0x06, &body)
}

pub fn parse_oid(body: &[u8]) -> Option<Vec<u32>> {
    let (&first, rest) = body.split_first()?;
    let mut arcs = vec![
        u32::from(first / 40).min(2),
        u32::from(first) - 40 * u32::from(first / 40).min(2),
    ];
    let mut value: u32 = 0;
    for &b in rest {
        value = value.checked_mul(128)? | u32::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    Some(arcs)
}

pub fn oid_text(arcs: &[u32]) -> String {
    arcs.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

pub fn uint(body: &[u8]) -> Option<u64> {
    if body.is_empty() || body.len() > 9 {
        return None;
    }
    Some(body.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// Sequential reader over concatenated TLVs.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub fn read(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, after) = self.rest.split_first()?;
        let (&first, after) = after.split_first()?;
        let (len, after) = if first < 0x80 {
            (usize::from(first), after)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 3 || after.len() < count {
                return None;
            }
            let len = after[..count]
                .iter()
                .fold(0usize, |a, b| (a << 8) | usize::from(*b));
            (len, &after[count..])
        };
        if after.len() < len {
            return None;
        }
        self.rest = &after[len..];
        Some((tag, &after[..len]))
    }

    pub fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (t, body) = self.read()?;
        (t == tag).then_some(body)
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }
}

/// True once `b` holds one whole outer TLV.
pub fn complete(b: &[u8]) -> bool {
    Reader::new(b).read().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let o = oid(&[1, 3, 6, 1, 4, 1, 14988, 1]);
        let mut r = Reader::new(&o);
        let (tag, body) = r.read().unwrap();
        assert_eq!(tag, 6);
        assert_eq!(oid_text(&parse_oid(body).unwrap()), "1.3.6.1.4.1.14988.1");
        assert_eq!(int(300), vec![2, 2, 1, 44]);
        assert_eq!(int(128), vec![2, 2, 0, 128]);
        assert_eq!(int(-1), vec![2, 1, 0xff]);
        let long = octets(&[7; 300]);
        assert_eq!(&long[..4], &[4, 0x82, 1, 44]);
        assert_eq!(Reader::new(&long).read().unwrap().1.len(), 300);
        assert!(Reader::new(&[0x30, 0x85, 0, 0, 0, 0, 1]).read().is_none());
        assert!(Reader::new(&[0x30, 0x05, 1]).read().is_none());
    }
}
