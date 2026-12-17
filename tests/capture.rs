//! Synthetic offline capture files only. No sockets, privileges, or packet transmission.
use nexora::{domain::*, sources::capture::*, storage::exchange::Resolution, topology};
use std::collections::BTreeSet;
fn ethernet(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut f = vec![255; 6];
    f.extend([2, 0, 0, 0, 0, 1]);
    f.extend(kind.to_be_bytes());
    f.extend(body);
    f
}
fn ip(proto: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x45, 0];
    v.extend(((body.len() + 20) as u16).to_be_bytes());
    v.extend([0, 1, 0, 0, 64, proto, 0, 0, 192, 0, 2, 1, 192, 0, 2, 5]);
    v.extend(body);
    v
}
fn dns(answer: bool) -> Vec<u8> {
    let mut d = vec![
        0,
        12,
        if answer { 129 } else { 1 },
        if answer { 3 } else { 0 },
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        10,
    ];
    d.extend(b"canary-dns");
    d.extend([0, 0, 1, 0, 1]);
    let mut udp = vec![0x0c, 1, 0, 53];
    udp.extend(((d.len() + 8) as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(d);
    ethernet(0x0800, &ip(17, &udp))
}
fn tcp(reset: bool) -> Vec<u8> {
    let mut t = vec![
        0x0c,
        0x01,
        0x01,
        0xf6,
        0,
        0,
        0,
        50,
        0,
        0,
        0,
        0,
        0x50,
        if reset { 4 } else { 0x18 },
        0,
        1,
        0,
        0,
        0,
        0,
    ];
    t.extend(b"NOT_A_SERVICE_PASSWORD=canary-payload");
    ethernet(0x0800, &ip(6, &t))
}
fn arp(last: u8, answer: bool) -> Vec<u8> {
    let mut buf = vec![
        0,
        1,
        8,
        0,
        6,
        4,
        0,
        if answer { 2 } else { 1 },
        2,
        0,
        0,
        0,
        0,
        last,
        192,
        0,
        2,
        7,
    ];
    buf.extend([0; 6]);
    buf.extend([192, 0, 2, 1]);
    ethernet(0x0806, &buf)
}
fn ndp() -> Vec<u8> {
    let mut v = vec![0x60, 0, 0, 0, 0, 32, 58, 255];
    let a = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    v.extend(a);
    v.extend([0; 16]);
    v.extend([136, 0, 0, 0, 0, 0, 0, 0]);
    v.extend(a);
    v.extend([2, 1, 2, 0, 0, 0, 0, 8]);
    ethernet(0x86dd, &v)
}
fn lldp() -> Vec<u8> {
    let b = [
        0, 25, 0x88, 0xcc, 2, 7, 4, 2, 0, 0, 0, 0, 1, 4, 3, 5, b'P', b'7', 6, 2, 0, 120, 10, 3,
        b'S', b'W', b'A', 0, 0,
    ];
    ethernet(0x8100, &b)
}
fn classic(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    b.extend([0; 8]);
    b.extend([255, 255, 0, 0, 1, 0, 0, 0]);
    for (i, d) in frames.iter().enumerate() {
        b.extend((1_700_000_000u32 + i as u32).to_le_bytes());
        b.extend(350000u32.to_le_bytes());
        b.extend((d.len() as u32).to_le_bytes());
        b.extend((d.len() as u32).to_le_bytes());
        b.extend(d);
    }
    b
}
#[derive(Clone, Copy)]
struct Ng(bool);
impl Ng {
    fn h(self, n: u16) -> [u8; 2] {
        if self.0 {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        }
    }
    fn w(self, n: u32) -> [u8; 4] {
        if self.0 {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        }
    }
    fn q(self, n: i64) -> [u8; 8] {
        if self.0 {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        }
    }
    fn block(self, kind: u32, mut b: Vec<u8>) -> Vec<u8> {
        while !b.len().is_multiple_of(4) {
            b.push(0)
        }
        let n = self.w(b.len() as u32 + 12);
        [self.w(kind).as_slice(), &n, &b, &n].concat()
    }
    fn header(self) -> Vec<u8> {
        self.block(
            0x0a0d0d0a,
            [
                self.w(0x1a2b3c4d).as_slice(),
                &self.h(1),
                &self.h(0),
                &self.q(-1),
            ]
            .concat(),
        )
    }
    fn descriptor(self, link: u16, res: u8, offset: i64) -> Vec<u8> {
        let body = [
            self.h(link).as_slice(),
            &self.h(0),
            &self.w(65535),
            &self.h(9),
            &self.h(1),
            &[res, 0, 0, 0],
            &self.h(14),
            &self.h(8),
            &self.q(offset),
            &[0, 0, 0, 0],
        ]
        .concat();
        self.block(1, body)
    }
    fn packet(self, id: u32, time: u64, data: &[u8], trunc: u32) -> Vec<u8> {
        let n = data.len() as u32;
        self.block(
            6,
            [
                self.w(id).as_slice(),
                &self.w((time >> 32) as u32),
                &self.w(time as u32),
                &self.w(n),
                &self.w(n + trunc),
                data,
            ]
            .concat(),
        )
    }
}
fn ng() -> Vec<u8> {
    let a = Ng(false);
    let b = Ng(true);
    [
        a.header(),
        a.descriptor(1, 9, 0),
        a.descriptor(101, 6, -1),
        a.packet(0, 1_700_000_000_400_000_000, &arp(250, true), 0),
        a.packet(1, 10_000_500, &dns(true)[14..], 0),
        b.header(),
        b.descriptor(1, 0x8a, 10),
        b.packet(0, 2560, &lldp(), 40),
    ]
    .concat()
}
#[test]
fn offline_capture_keeps_neighbors_but_never_payloads() {
    use nexora::{model::LinkKind, sources::offline::parse};
    let stop = Default::default();
    let mut cdp = vec![0xaa, 0xaa, 3, 0, 0, 12, 32, 0, 2, 120, 0, 0];
    cdp.extend([0, 1, 0, 6, b'S', b'1', 0, 3, 0, 6, b'P', b'9']);
    let frame = ethernet(cdp.len() as u16, &cdp);
    let bytes = classic(&[arp(7, true), lldp(), tcp(false), frame]);
    let scan = parse("lab.pcap", &bytes, "arp", &stop).unwrap();
    assert!(scan.links.iter().any(|l| l.kind == LinkKind::Cdp));
    assert!(scan.links.iter().any(|l| l.kind == LinkKind::Lldp));
    assert!(
        !serde_json::to_string(&scan)
            .unwrap()
            .contains("canary-payload")
    );
    assert!(scan.services.is_empty());
    assert!(parse("cut.pcap", &bytes[..14], "arp", &stop).is_err());
    let a = Ng(false);
    let ng = [
        a.header(),
        a.descriptor(1, 6, 0),
        a.packet(0, 1_700_000_000_000_000, &arp(7, true), 0),
    ]
    .concat();
    let s = parse("sample.pcapng", &ng, "arp", &stop).unwrap();
    assert!(s.observations.iter().any(|o| o.value == "192.0.2.7"));
}

#[test]
fn separation_and_time() {
    let bytes = ng();
    assert_eq!(resolution(0x8a), Some(1024));
    assert_eq!(resolution(0xff), None);
    let result = Analysis::parse(bytes.as_slice(), None, || false).unwrap();
    assert_eq!(result.sections, 2);
    assert_eq!(result.samples.len(), 3);
    let s = result.samples;
    assert_eq!(s[0].start_ms(), 1_700_000_000_400);
    assert_eq!(s[1].start_ms(), 9000);
    assert_eq!(s[1].dns_responses, 1);
    assert_eq!(s[2].section, 2);
    assert_eq!(s[2].interface, 0);
    assert_eq!(s[2].unit, 1024);
    assert_eq!(s[2].offset_s, 10);
    assert_eq!(s[2].start_ms(), 12500);
    assert_eq!(s[2].lldp, 1);
    assert_eq!(s[2].short, 1);
    let p = Project::new("Test", "Site", "Ops");
    let a = prepare(
        &p,
        "x.pcapng",
        &bytes,
        "A",
        Some(&BTreeSet::from([(2, 0)])),
        || false,
    )
    .unwrap();
    let p = a.apply(&p, Resolution::Keep).unwrap();
    let txt = serde_json::to_string(&p).unwrap();
    assert!(
        !txt.contains("192.0.2.7")
            && !txt.contains("canary-dns")
            && !txt.contains("02:00:00:00:00:FA")
    );
    assert_eq!(p.data.rows("capture").count(), 1);
    assert!(
        p.data
            .rows("lldp")
            .any(|r| r.get("port_b") == "P7" && r.get("vlan") == "25")
    );
}
#[test]
fn metadata_only() {
    let mut frames = vec![
        arp(1, false),
        arp(2, true),
        dns(false),
        dns(true),
        tcp(false),
        tcp(true),
        ndp(),
        lldp(),
    ];
    frames.push(ethernet(0x88b8, &[1; 14]));
    let bytes = classic(&frames);
    let s = Analysis::parse(bytes.as_slice(), None, || false)
        .unwrap()
        .samples
        .remove(0);
    assert_eq!((s.requests, s.replies, s.ns, s.na), (1, 1, 0, 1));
    assert_eq!(s.vlan, BTreeSet::from([25]));
    assert_eq!(
        (
            s.frames,
            s.dns_queries,
            s.dns_responses,
            s.dns_errors,
            s.repeated,
            s.rst
        ),
        (9, 1, 1, 1, 1, 1)
    );
    assert_eq!(s.flow_count(), 4);
    let p = Project::new("Test", "Site", "Ops");
    let a = prepare(&p, "x.pcap", &bytes, "A", None, || false).unwrap();
    let p = a.apply(&p, Resolution::Keep).unwrap();
    let txt = serde_json::to_string(&p).unwrap();
    assert!(!txt.contains("canary") && !txt.contains("PASSWORD"));
    assert_eq!(p.data.rows("arp").count(), 3);
    assert_eq!(
        p.data
            .rows("flow")
            .find(|r| r.get("protocol") == "TCP")
            .unwrap()
            .get("application"),
        ""
    );
    assert!(p.data.rows("flow").any(|r| r.get("application") == "DNS"));
    assert!(
        p.data
            .rows("flow")
            .any(|r| r.get("protocol") == "IEC 61850 GOOSE")
    );
    let graph = topology::derive(p.id, &p.data, &Local::default(), 1_700_000_008_000);
    assert!(graph.links.iter().all(|l| !l.is_cable()));
    if let Some(dir) = std::env::var_os("OT_VALIDATION") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("metadata.pcap"), bytes).unwrap();
        std::fs::write(dir.join("sections.pcapng"), ng()).unwrap();
    }
}
#[test]
fn intervals_and_invalid_data() {
    let v = intervals(&mut [5_000_000, 1_000_000, 2_000_000, 10_000_000, 7_000_000]);
    assert_eq!(
        (v.count, v.median_ms, v.p95_ms, v.longest_ms),
        (4, 2.5, 3., 3.)
    );
    assert_eq!(intervals(&mut [0]).count, 0);
    let a = Ng(false);
    let bytes = [
        a.header(),
        a.descriptor(1, 9, 0),
        a.packet(2, 1, &arp(2, true), 0),
    ]
    .concat();
    assert!(Analysis::parse(bytes.as_slice(), None, || false).is_err());
    assert!(Analysis::parse(&ng()[..], None, || true).is_err());
    let bytes = [
        a.header(),
        a.descriptor(99, 0xff, 0),
        a.packet(0, 1, &[0; 16], 0),
    ]
    .concat();
    let s = Analysis::parse(bytes.as_slice(), None, || false)
        .unwrap()
        .samples
        .remove(0);
    assert_eq!((s.unsupported, s.undated), (1, 1));
    let mut s = Sample::new(1, 1, "x", 1);
    for d in [dns(false), tcp(false), lldp(), ndp(), arp(1, false)] {
        for i in 0..d.len() {
            s.observe(None, d.len() as u32, &d[..i]).unwrap()
        }
    }
    assert_eq!(s.invalid, s.frames);
}

#[test]
fn assigned_capture_obeys_selected_descriptors() {
    use nexora::sources::feed::{self, Mapping};
    let bytes = ng();
    let dir = Analysis::directory(&bytes[..], || false).unwrap();
    assert_eq!(
        dir.iter().map(|(i, n)| (i.pair(), *n)).collect::<Vec<_>>(),
        vec![((1, 0), 1), ((1, 1), 1), ((2, 0), 1)]
    );
    assert!(
        Analysis::parse(&bytes[..], Some(&BTreeSet::from([(1, 0), (3, 0)])), || {
            false
        })
        .is_err()
    );
    let p = Project::new("A", "Test", "O&M");
    let mut m = Mapping::new("auto", "D");
    m.interfaces.push(dir[2].0.clone());
    let prepared = feed::prepare(&p, "a.pcapng", &bytes, &m, || false).unwrap();
    let next = prepared.apply(&p, Resolution::Keep).unwrap();
    assert_eq!(next.data.rows("capture").count(), 1);
    assert_eq!(
        next.data
            .rows("capture")
            .next()
            .unwrap()
            .get("interface_id"),
        "2/0"
    );
    assert_eq!(next.data.rows("arp").count(), 0);
    assert_eq!(next.data.rows("lldp").count(), 1);
    assert!(
        feed::prepare(&next, "a.pcapng", &bytes, &m, || false)
            .unwrap()
            .preview
            .duplicate
    );
    m.interfaces[0].label = "Changed".into();
    assert!(feed::prepare(&next, "a.pcapng", &bytes, &m, || false).is_err());
}
