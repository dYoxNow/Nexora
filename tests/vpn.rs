use nexora::{
    audit::{
        perimeter::{self, Check, CheckState},
        run,
    },
    catalog,
    domain::*,
    reports::{self, Kind},
    storage::{
        self, Key, Purpose,
        settings::{LocalProfile, OnlinePrefs, Settings},
    },
    system::online,
    topology,
    vpn::{self, Binding, Hint, Protocol},
};
use std::net::IpAddr;

const T: Time = 1_797_393_600_000;

fn card(id: u32, desc: &str, hw: bool) -> Adapter {
    Adapter {
        guid: format!("DEMO-CARD-{id}"),
        index: id,
        v6_index: id,
        luid: id as u64,
        name: format!("Punkt {id:02} DEMO"),
        description: desc.into(),
        kind: if hw { "Ethernet" } else { "VPN / Tunnel" }.into(),
        physical: hw,
        if_type: if hw { 6 } else { 53 },
        status: 1,
        ips: vec![format!("10.210.{id}.7/24"), format!("fd42:{id}::7/64")],
        mtu: 1400,
        addresses_ok: true,
        metric4: 20,
        metric6: 15,
        compartment: 1,
        speed: 100_000_000,
        tx_speed: 100_000_000,
        at: T,
        ..Default::default()
    }
}
fn bound(id: u32, desc: &str, protocol: Protocol, site: u16, shared: bool) -> Adapter {
    let mut a = card(id, desc, shared);
    a.freeze_vpn(Some(Binding { protocol, shared }), site)
        .unwrap();
    a
}
fn add(local: &mut Local, i: usize, prefix: &str, metric: u32) {
    let a = &local.cards[i];
    local.routes.push(Route {
        guid: a.guid.clone(),
        prefix: prefix.into(),
        next_hop: if prefix.contains(':') {
            "::"
        } else {
            "0.0.0.0"
        }
        .into(),
        metric,
        at: T + 10,
        ..Default::default()
    });
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn hints_distinguish_compatible_drivers_and_never_promote_to_declaration() {
    for (ty, desc, want) in [
        (131, "WAN Miniport (L2TP)", Some(Hint::L2tp)),
        (131, "WAN Miniport (SSTP)", Some(Hint::Sstp)),
        (23, "Dial-up", Some(Hint::Ppp)),
        (53, "OpenVPN Data Channel Offload", Some(Hint::OpenVpn)),
        (6, "TAP-Windows Adapter V9", Some(Hint::Tap)),
        (53, "Wintun Userspace Tunnel", Some(Hint::Tun)),
        (
            53,
            "Fortinet SSL VPN Virtual Ethernet Adapter",
            Some(Hint::FortiSsl),
        ),
        (53, "FortiClient IPsec Adapter", Some(Hint::FortiIpsec)),
        (6, "Fortinet Virtual Ethernet Adapter", Some(Hint::Fortinet)),
        (131, "Teredo Tunneling Pseudo-Interface", None),
        (131, "ISATAP", None),
        (24, "OpenVPN", None),
        (53, "Virtual", None),
        (6, "Ethernet", None),
        (71, "Wi-Fi", None),
        (53, "IPsec", Some(Hint::Ipsec)),
        (131, "IKEv2", Some(Hint::Ikev2)),
        (53, "WireGuard Tunnel", Some(Hint::WireGuard)),
    ] {
        assert_eq!(vpn::hint(ty, desc), want, "{desc}");
    }
    let mut a = card(1, "TAP-Windows Adapter V9", false);
    assert!(a.vpn_active());
    a.freeze_vpn(None, 0).unwrap();
    assert!(a.vpn.unwrap().binding.is_none());
    assert!(!a.vpn_label(false).unwrap().contains("OpenVPN"));
    a.ips = vec!["fe80::2%1/64".into(), "169.254.1.1/16".into()];
    assert!(!a.vpn_active());
    let mut lo = card(10, "Loopback", false);
    lo.if_type = 24;
    assert!(
        lo.freeze_vpn(
            Some(Binding {
                protocol: Protocol::Sstp,
                shared: false
            }),
            0
        )
        .is_err()
    );
    let lan = card(2, "Ethernet", true);
    let mut ambiguous = lan.clone();
    ambiguous.name = "VPN-IPsec".into();
    assert!(!ambiguous.vpn_active() && !ambiguous.active_ethernet());
    assert_eq!(
        Settings::default().selected(Id::new_v4(), &[a, ambiguous, lan.clone()]),
        vec![lan.guid]
    );
}

#[test]
fn repeated_tap_guid_isolates_networks_and_preserves_explicit_context() {
    let a = card(5, "TAP-Windows", false);
    let mut pr = LocalProfile {
        selection: Some(vec![a.guid.clone()]),
        ..Default::default()
    };
    pr.vpn.insert(
        a.guid.clone(),
        Binding {
            protocol: Protocol::OpenVpn,
            shared: false,
        },
    );
    let resolve = |p: &LocalProfile| {
        run::freeze(p, std::slice::from_ref(&a), true)
            .unwrap()
            .cards
            .remove(0)
    };
    let c = resolve(&pr);
    let d = resolve(&pr);
    assert_ne!(c.net(), d.net());
    assert!(!c.comparable_vpn(&d));
    pr.vpn_sites.insert(a.guid.clone(), 17);
    let a17 = resolve(&pr);
    let b17 = resolve(&pr);
    assert!(a17.comparable_vpn(&b17));
    assert_ne!(a17.vpn, b17.vpn);
    assert_eq!(a17.net(), b17.net());
    assert_ne!(c.net(), b17.net());
    let reloaded: LocalProfile = serde_json::from_slice(&serde_json::to_vec(&pr).unwrap()).unwrap();
    assert_eq!(reloaded.vpn, pr.vpn);
    assert!(reloaded.vpn_sites.is_empty());
    assert!(!resolve(&reloaded).comparable_vpn(&a17));
    pr.vpn_sites.insert(a.guid.clone(), 18);
    assert!(!a17.comparable_vpn(&resolve(&pr)));
    pr.vpn_sites.insert(a.guid.clone(), 17);
    pr.vpn.get_mut(&a.guid).unwrap().protocol = Protocol::FortiIpsec;
    assert!(!a17.comparable_vpn(&resolve(&pr)));
    pr.vpn.get_mut(&a.guid).unwrap().shared = true;
    assert!(run::freeze(&pr, &[a], true).is_err());
    for x in ["0", "-1", "0007", "10000"] {
        assert!(catalog::validate_field("vpn_site", x, true).is_err())
    }
    assert!(catalog::validate_field("vpn_site", "9999", true).is_ok());
}

#[test]
fn tunnel_reconnect_and_physical_fallback_cannot_reuse_a_check() {
    let a = bound(1, "OpenVPN", Protocol::OpenVpn, 23, false);
    let mut pref = OnlinePrefs {
        check_guid: a.guid.clone(),
        ..Default::default()
    };
    online::cloudflare(&mut pref, false);
    online::authorize(&mut pref).unwrap();
    assert!(online::eligible(&pref, std::slice::from_ref(&a)).is_err());
    online::authorize_card(&mut pref, std::slice::from_ref(&a)).unwrap();
    assert!(
        online::eligible(&pref, std::slice::from_ref(&a))
            .unwrap()
            .is_some()
    );
    let mut swapped = a.clone();
    swapped.ips.reverse();
    assert!(a.same_window(&swapped));
    for field in 0..10 {
        let mut b = a.clone();
        match field {
            0 => b.index += 1,
            1 => b.luid += 1,
            2 => b.guid.push('x'),
            3 => b.v6_index += 1,
            4 => b.ips[0] = "10.11.44.57/24".into(),
            5 => b.status = 2,
            6 => b.compartment += 1,
            7 => b.description.push('x'),
            8 => b.vpn.as_mut().unwrap().site += 1,
            _ => {
                b.vpn = None;
                b.kind = "Ethernet".into();
                b.description = "Ethernet".into();
                b.physical = true
            }
        };
        if field != 8 {
            assert!(!a.same_window(&b))
        }
        assert!(online::eligible(&pref, &[b]).is_err(), "field {field}");
    }
    pref.clear_vpn_approval();
    assert!(!pref.check_enabled && pref.check_approval.is_empty());
    let mut shared = card(1, "Ethernet", true);
    shared
        .freeze_vpn(
            Some(Binding {
                protocol: Protocol::Ipsec,
                shared: false,
            }),
            0,
        )
        .unwrap();
    assert!(shared.vpn_shared() && !shared.active_ethernet());
    assert!(online::authorize_card(&mut pref, std::slice::from_ref(&shared)).is_err());
    assert!(!pref.check_enabled);
    let chk = Check {
        guid: shared.guid.clone(),
        host: online::CF_HOST.into(),
        ip: ip(online::CF_V4),
        at: T + 1,
        state: CheckState::Matched,
        verified_interface: true,
        code: 200,
    };
    let local = Local {
        start: T,
        end: T + 60_000,
        cards: vec![shared.clone()],
        ..Default::default()
    };
    assert!(!chk.confirms(&local, &shared));
    assert!(
        perimeter::internet(&Project::default(), &local, &[chk])
            .iter()
            .all(|r| r.get("result") == "UNKNOWN")
    );
}

#[test]
fn routing_halves_and_host_addresses_are_not_confused_with_a_default() {
    let mut l = Local {
        cards: vec![card(1, "OpenVPN", false), card(2, "LAN", true)],
        ..Default::default()
    };
    for (i, p) in [
        (0, "0.0.0.0/1"),
        (0, "0.0.0.0/1"),
        (1, "128.0.0.0/1"),
        (0, "10.210.1.7/32"),
        (0, "224.0.0.0/4"),
        (0, "10.210.1.255/32"),
        (0, "10.33.0.0/16"),
        (0, "10.100.0.0/8"),
        (0, "bad/9"),
    ] {
        add(&mut l, i, p, 1);
    }
    let c = vpn::coverage(&l.cards[0], &l.routes, false);
    assert!(!c.pair && c.defaults == 0);
    assert_eq!((c.specific, c.ignored), (3, 5));
    add(&mut l, 0, "128.0.0.0/1", 1);
    let c = vpn::coverage(&l.cards[0], &l.routes, false);
    assert!(c.pair && c.defaults == 0 && c.specific == 1);
    for p in [
        "2000::/4",
        "3000::/4",
        "fe80::%1/64",
        "ff00::/8",
        "fd42:1::7/128",
    ] {
        add(&mut l, 0, p, 1)
    }
    let c = vpn::coverage(&l.cards[0], &l.routes, true);
    assert!(c.public_v6_pair && !c.pair && c.defaults == 0 && c.ignored == 3 && c.specific == 0);
    for p in ["::/1", "8000::/1", "::/0"] {
        add(&mut l, 0, p, 1)
    }
    let c = vpn::coverage(&l.cards[0], &l.routes, true);
    assert!(c.public_v6_pair && c.pair && c.defaults == 1 && c.specific == 0);
}
#[test]
fn scoped_lookup_handles_overlaps_metric_ties_compartments_and_lost_cards() {
    let mut l = Local {
        cards: vec![
            card(1, "OpenVPN", false),
            card(2, "LAN", true),
            card(3, "Wi-Fi", true),
            card(4, "IPsec", false),
        ],
        ..Default::default()
    };
    l.cards[0].metric4 = 5;
    l.cards[3].compartment = 9;
    add(&mut l, 0, "10.5.0.0/16", 20);
    add(&mut l, 1, "10.5.0.0/16", 5);
    add(&mut l, 2, "10.0.0.0/8", 0);
    add(&mut l, 3, "0.0.0.0/0", 800);
    let dst = ip("10.5.4.3");
    let r = vpn::paths(&l, None, dst);
    assert_eq!(r.len(), 4);
    assert_eq!(r.iter().filter(|v| v.best).count(), 3);
    assert!(r[0].best && r[1].best && !r[2].best && r[3].best);
    assert_eq!(r[0].metric, 25);
    l.cards[0].metric4 = 4;
    assert!(!vpn::paths(&l, None, dst)[1].best);
    let filtered = vpn::paths(&l, Some(&l.cards[1].guid), dst);
    assert_eq!(filtered.len(), 1);
    assert!(filtered[0].best);
    l.lost.push(l.cards[0].guid.clone());
    let r = vpn::paths(&l, None, dst);
    assert!(r[0].best && r[0].adapter.index == 2 && !r[2].ready && !r[2].best);
    add(&mut l, 0, "::/0", 7);
    add(&mut l, 1, "2001:db8::/32", u32::MAX - 1);
    let ipv6 = vpn::paths(&l, None, ip("2001:db8::100"));
    assert_eq!(ipv6[0].metric, u64::from(u32::MAX) + 14);
    assert!(ipv6[0].best && !ipv6[1].ready);
    assert!(vpn::paths(&l, Some("unknown-card"), dst).is_empty());
    for x in [
        "127.0.0.1",
        "::",
        "169.254.5.4",
        "::ffff:10.1.2.3",
        "fe80::1",
        "ff02::1",
        "255.255.255.255",
    ] {
        assert!(vpn::paths(&l, None, ip(x)).is_empty());
    }
}

fn scenario() -> Local {
    let mut hinted = card(8, "Wintun", false);
    hinted.freeze_vpn(None, 0).unwrap();
    let mut local = Local {
        start: T,
        end: T + 60_000,
        recorder: "DEMO • dane syntetyczne".into(),
        cards: vec![
            bound(1, "RAS L2TP", Protocol::L2tpIpsec, 11, false),
            bound(2, "RAS SSTP", Protocol::Sstp, 12, false),
            bound(3, "TAP-Windows", Protocol::OpenVpn, 13, false),
            bound(4, "Fortinet", Protocol::FortiSsl, 14, false),
            bound(5, "Fortinet", Protocol::FortiIpsec, 15, false),
            bound(6, "Ethernet", Protocol::Ipsec, 0, true),
            card(7, "Ethernet", true),
            hinted,
        ],
        ..Default::default()
    };
    for a in &local.cards {
        local
            .states
            .insert(a.guid.clone(), "Dane syntetyczne".into());
        local.rates.insert(
            a.guid.clone(),
            (1..=60)
                .map(|j| Rate {
                    ms: j * 1000,
                    span: 1000,
                    packets: 16,
                    rx: 16000.,
                    tx: 8000.,
                    ..Default::default()
                })
                .collect(),
        );
    }
    for (i, p, m) in [
        (0, "10.100.0.0/16", 2),
        (1, "0.0.0.0/0", 15),
        (2, "0.0.0.0/1", 4),
        (2, "128.0.0.0/1", 4),
        (2, "2000::/4", 3),
        (2, "3000::/4", 3),
        (2, "10.40.0.0/16", 8),
        (3, "10.40.1.0/24", 4),
        (3, "fd42:ffaa::/48", 0),
        (4, "10.40.1.0/24", 5),
        (5, "0.0.0.0/0", 4),
        (6, "10.40.1.0/24", 4),
        (6, "::/0", 50),
        (7, "fe80::/64", 1),
        (7, "ff00::/8", 1),
    ] {
        add(&mut local, i, p, m);
    }
    local
}
fn scenario_project() -> Project {
    let mut p = Project::new("Trasy tuneli DEMO", "Warsztat VPN DEMO", "Recenzent DEMO");
    p.demo = true;
    let local = scenario();
    for site in ["13", "99", ""] {
        let mut r = Record::new(
            "wan",
            "VPN-DEMO",
            fields([
                ("name", "Centrala DEMO"),
                ("guid", &local.cards[2].guid),
                ("vpn_site", site),
                ("scope", "laptop"),
                ("zone", "Centrala DEMO"),
                ("family_ip", "IPv4"),
                ("exit", "central-vpn"),
                ("allowed", "private-vpn"),
                ("evidence", "DEMO • decyzja właściciela"),
            ]),
        );
        r.at = T - 10;
        r.approved = true;
        p.reg().records.insert(r.id, r);
    }
    let mut r = Record::new(
        "vpn",
        "VPN-DEMO",
        fields([
            ("name", "Sieć obiektu 13 DEMO"),
            ("guid", &local.cards[2].guid),
            ("vpn_site", "13"),
            ("vpn", "OpenVPN"),
            ("prefix", "10.40.0.0/16"),
            ("owner", "Operator DEMO"),
        ]),
    );
    r.at = T - 1;
    p.reg().records.insert(r.id, r);
    p.snapshot(Profile::Quick, local, T + 60_000);
    p
}
#[test]
fn executable_vpn_corpus() {
    let p = scenario_project();
    let l = &p.latest().unwrap().local;
    assert!(run::training_available(&p));
    assert_eq!(l.cards.iter().filter(|v| v.vpn_candidate()).count(), 7);
    let g = topology::derive(p.id, &p.data, l, l.end);
    assert_eq!(g.links.iter().filter(|e| e.kind == "route").count(), 15);
    assert_eq!(
        g.nodes
            .values()
            .filter(|n| n.name == "10.40.1.0/24")
            .count(),
        3
    );
    assert!(g.links.iter().all(|e| e.kind != "cable"));
    let paths = vpn::paths(l, None, ip("10.40.1.64"));
    assert_eq!(paths.len(), 7);
    assert_eq!(
        paths
            .iter()
            .filter(|m| m.best)
            .map(|m| m.adapter.index)
            .collect::<Vec<_>>(),
        [4, 7]
    );
    let policy = perimeter::internet(&p, l, &[]);
    let v: Vec<_> = policy
        .iter()
        .filter(|r| r.get("guid") == "DEMO-CARD-3" && r.get("family_ip") == "IPv4")
        .collect();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].get("zone"), "Centrala DEMO");
    assert_eq!(v[0].get("status"), "Zatwierdzona polityka");
    assert!(policy.iter().all(|r| r.get("result") == "UNKNOWN"));
    storage::validate(&p, true).unwrap();
    if let Some(path) = std::env::var_os("OT_VALIDATION") {
        let path = std::path::PathBuf::from(path);
        std::fs::create_dir_all(&path).unwrap();
        storage::save(
            &path.join("VPN-DEMO.nexora"),
            &p,
            &Key::default(),
            None,
            Purpose::Project,
        )
        .unwrap();
    }
}

#[test]
fn reports_separate_internal_tunnel_evidence_from_restricted_versions() {
    let p = scenario_project();
    let s = p.latest().unwrap();
    for kind in [
        Kind::Wan,
        Kind::Summary,
        Kind::Technical,
        Kind::Investor,
        Kind::Ksc,
    ] {
        let doc = reports::build(&p, s, kind, 1);
        let vpn = doc
            .sections
            .iter()
            .find(|x| x.title == "VPN i trasy tuneli");
        let body = serde_json::to_string(&doc).unwrap();
        if matches!(kind, Kind::Ksc | Kind::Investor) {
            assert!(
                vpn.is_none()
                    && !body.contains("FortiClient")
                    && !body.contains("10.40.1.0")
                    && !body.contains("DEMO-CARD-3")
            );
        } else {
            let vpn = vpn.unwrap();
            assert!(vpn.required && vpn.rows.len() == 7);
            assert!(vpn.rows[2][3].contains("/1") && vpn.rows[5][1].contains("wspólna"));
        }
    }
}

#[test]
fn report_groups_address_families_by_interface() {
    let mut p = scenario_project();
    let local = p.latest().unwrap().local.clone();
    run::analyze(&mut p, local, Profile::Ot, T + 60_000, &[]).unwrap();
    let s = p.latest().unwrap();
    assert_eq!(s.versions["vpn"], "VPN.1");
    let doc = reports::build(&p, s, Kind::Wan, 1);
    let access = doc
        .sections
        .iter()
        .find(|x| x.title == "Dostęp do sieci zewnętrznych")
        .unwrap();
    assert_eq!(access.rows.len(), 16);
    for (i, row) in access.rows.iter().enumerate() {
        assert_eq!(row[0], format!("Punkt {:02} DEMO\nlaptop", 1 + i / 2));
        assert_eq!(row[1], if i % 2 == 0 { "IPv4" } else { "IPv6" });
    }
}
