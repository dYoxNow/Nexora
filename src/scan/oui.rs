//! Public assignment data. See scripts/Build-Oui.ps1 for the offline build.
use flate2::read::ZlibDecoder;
use std::{collections::HashMap, io::Read, sync::LazyLock};

static PREFIXES: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    let mut listing = String::new();
    ZlibDecoder::new(include_bytes!("../../assets/oui.bin").as_slice())
        .read_to_string(&mut listing)
        .expect("invalid embedded registry");
    listing
        .lines()
        .map(|line| {
            let (key, name) = line.split_once('\t').expect("invalid registry line");
            (key.into(), name.into())
        })
        .collect()
});

pub fn mac(value: &str) -> Option<[u8; 6]> {
    let raw = value.trim();
    let sep = raw.chars().find(|c| !c.is_ascii_hexdigit());
    let compact = if let Some(c) = sep {
        let size = match c {
            ':' | '-' => 2,
            '.' => 4,
            _ => return None,
        };
        if raw.split(c).any(|p| p.len() != size) {
            return None;
        }
        raw.replace(c, "")
    } else {
        raw.to_owned()
    };
    if compact.len() != 12 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut address = [0; 6];
    for (n, v) in address.iter_mut().enumerate() {
        *v = u8::from_str_radix(&compact[n * 2..n * 2 + 2], 16).ok()?
    }
    (address != [0; 6] && address[0] & 1 == 0).then_some(address)
}

pub fn format_mac(address: [u8; 6]) -> String {
    address.map(|b| format!("{b:02X}")).join(":")
}

pub fn vendor(value: &str) -> Option<&'static str> {
    let bytes = mac(value)?;
    if bytes[0] & 2 != 0 || bytes.starts_with(&[0, 0, 94, 0, 1]) {
        return None;
    }
    let key = bytes.map(|v| format!("{v:02X}")).concat();
    [9, 7, 6]
        .into_iter()
        .find_map(|len| PREFIXES.get(&key[..len]))
        .filter(|s| !s.is_empty())
        .map(String::as_str)
}

#[test]
fn assignments() {
    assert!(PREFIXES.len() > 40000);
    for (address, org) in [
        ("28:6f:b9:00:00:01", "Nokia"),
        ("c8-5c-e2-7f-00-01", "SYNERGY"),
        ("8c1f.64af.a123", "DATA ELECTRONIC"),
    ] {
        assert!(vendor(address).unwrap().starts_with(org));
    }
    for bad in [
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
        "01:01:02:03:04:05",
        "00:01:c8:00:00:00",
        "02:00:00:00:00:01",
        "00:00:5e:00:01:ab",
        "aa:bbcc:ddeeff",
        "ø:00000",
    ] {
        assert_eq!(vendor(bad), None);
    }
}
