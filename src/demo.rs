//! A separate, reproducible training site. It has no relationship to Windows
//! devices, network state, account data or a real operator.
use crate::{
    audit::{run, templates},
    catalog,
    domain::*,
    reports::{Kind, archive},
    sources::feed,
    storage::exchange::Resolution,
};
use anyhow::{Result, ensure};
use std::sync::Arc;
pub const NAME: &str = "Dolina • PV 5 MW";
pub const SITE: &str = "Dolina";
const OPS: &str = "Zespół O&M • DEMO";
const NET: &str = DEMO_DOMAIN;
fn id(key: &str) -> Id {
    stable(Id::nil(), &format!("example-site/5MW/{key}"))
}
fn txt(key: &str) -> String {
    id(key).to_string()
}
fn time(s: &str) -> Time {
    catalog::date(s).expect("fixed demo date") + 45 * 60 * 1000
}
fn put(p: &mut Project, section: &str, key: &str, t: Time, data: Fields, approved: bool) -> Id {
    let mut r = Record::new(section, NET, data);
    r.id = id(&format!("{section}/{key}"));
    r.at = t;
    r.approved = approved;
    r.author = OPS.into();
    r.modified = t;
    for k in [
        "from", "to", "device", "entity", "system", "service", "sites", "services",
    ] {
        let refs: Ids = split(r.get(k))
            .filter_map(|s| s.parse::<Id>().ok())
            .filter(|v| p.data.asset(*v).is_some() || p.data.records.contains_key(v))
            .collect();
        r.refs.extend(refs);
    }
    let id = r.id;
    p.reg().records.insert(id, r);
    id
}
fn add(p: &mut Project, t: Time, key: &str, name: &str, s: u8, device: [&str; 3], zone: &str) {
    let [role, vendor, model] = device;
    let number = p.data.assets.len() + 1;
    let mut a = Asset::new(NET, name, role);
    let tag = key.to_uppercase();
    a.id = id(key);
    a.author = OPS.into();
    a.updated = t;
    a.lifecycle = "planned".into();
    let station = if s == 0 {
        "Punkt przyłączenia".to_owned()
    } else {
        format!("Stacja {s:02}")
    };
    let (network, service, owner) = match zone {
        "CCTV" => (30, "Ochrona obiektu", "Ochrona"),
        "MGMT" => (90, "Zarządzanie", "IT"),
        "VPN" => (80, "Nadzór centralny", "IT"),
        _ => (20, "Produkcja energii", "O&M"),
    };
    let cab = if zone == "CCTV" {
        format!("CCTV-{s:02}")
    } else {
        format!("OT-{s:02}")
    };
    let control = matches!(
        role,
        "plc" | "relay" | "router" | "switch" | "logger" | "scada"
    );
    a.data.extend(fields([
        ("asset_id", &format!("05-{number:04}")),
        ("tag", &tag),
        ("vendor", vendor),
        ("model", model),
        ("zone", zone),
        ("station", &station),
        ("cabinet", &cab),
        ("site", SITE),
        ("location", &station),
        ("serial", &format!("D-05-{number:06}")),
        ("service", service),
        ("owner", owner),
        (
            "criticality",
            if control { "Wysoka" } else { "Standardowa" },
        ),
        ("classification", "Wewnętrzne"),
        ("authorization", "Zatwierdzone"),
        ("hw", "R1"),
        ("firmware", "D.1.0"),
        ("warranty", "2028-09-30"),
        ("confidentiality", "2"),
        ("integrity", if control { "5" } else { "3" }),
        ("availability", if control { "5" } else { "3" }),
        ("authenticity", "4"),
        (
            "control",
            if control {
                "Bezpośredni wpływ"
            } else {
                "Brak dowodu wpływu"
            },
        ),
        (
            "production",
            if zone == "OT" {
                "Ograniczenie nadzoru"
            } else {
                "Pośredni"
            },
        ),
        (
            "safety",
            if role == "relay" {
                "Wymagana ocena techniczna"
            } else {
                "Ocenia właściciel procesu"
            },
        ),
        ("reviewed", "2026-12-10"),
        ("support_source", "Karta gwarancyjna DEMO"),
        ("evidence", &format!("Karta wyposażenia DEMO {number}")),
    ]));
    if role == "inverter" {
        let gateway = id(&format!("lg{s}"));
        a.links.insert(gateway);
        let address = key.trim_start_matches("inv").parse::<u32>().unwrap_or(1);
        a.data.extend(fields([
            ("power_kw", "125"),
            ("serial_bus", &format!("RS485-{s}")),
            ("serial_address", &((address - 1) % 8 + 1).to_string()),
            ("baud", "19200"),
            ("parity", "E"),
            ("protocol", "Modbus RTU"),
            ("gateway_id", &gateway.to_string()),
            ("dependencies", &format!("Logger {s:02}")),
        ]));
    } else {
        a.data.extend(fields([
            ("ip", &format!("10.5.{network}.{number}")),
            ("mac", &format!("02:00:00:05:{s:02X}:{number:02X}")),
            ("prefix", "24"),
            ("vlan", &network.to_string()),
            ("allocation", "static"),
            ("interface_type", "Ethernet"),
        ]));
    }
    if matches!(role, "switch" | "router") {
        a.data.insert("chassis".into(), format!("DEMO-{tag}"));
    }
    if role == "router" {
        a.data.extend(fields([
            ("wan_type", "Współdzielony adres operatora"),
            ("os", "RouterOS"),
            ("firmware", "7.16.2"),
            ("vpn", "Centrala O&M"),
            ("isp", "Operator DEMO"),
        ]))
    }
    if role == "logger" {
        a.data.insert("cycle_ms".into(), "1000".into());
    }
    a.design = a
        .data
        .iter()
        .filter(|(k, _)| {
            matches!(
                k.as_str(),
                "model" | "ip" | "vlan" | "role" | "station" | "zone" | "serial_bus"
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    p.reg().assets.insert(a.id, a);
}
fn assets(p: &mut Project, t: Time) {
    add(
        p,
        t,
        "rt",
        "Router brzegowy",
        0,
        ["router", "MikroTik", "LHGG"],
        "MGMT",
    );
    add(
        p,
        t,
        "hq",
        "Centrala SCADA",
        0,
        ["scada", "DEMO", "Centrala"],
        "VPN",
    );
    add(
        p,
        t,
        "core",
        "Przełącznik główny",
        0,
        ["switch", "MikroTik", "CRS"],
        "MGMT",
    );
    for s in 1..=5 {
        let st = |k: &str| format!("{k}{s}");
        let title = |name: &str| format!("{name} {s:02}");
        add(
            p,
            t,
            &st("sw"),
            &title("Switch"),
            s,
            ["switch", "Teltonika", "TSW202"],
            "MGMT",
        );
        add(
            p,
            t,
            &st("plc"),
            &title("Sterownik PLC"),
            s,
            ["plc", "WAGO", "PFC200"],
            "OT",
        );
        add(
            p,
            t,
            &st("lg"),
            &title("Logger"),
            s,
            ["logger", "Huawei", "SmartLogger"],
            "OT",
        );
        add(
            p,
            t,
            &st("pm"),
            &title("Analizator"),
            s,
            ["analyzer", "Lumel", "ND45"],
            "OT",
        );
        add(
            p,
            t,
            &st("rp"),
            &title("Zabezpieczenie"),
            s,
            ["relay", "Elektrometal Energetyka", "e2Tango"],
            "OT",
        );
        for i in 1..=8 {
            let n = (s - 1) * 8 + i;
            add(
                p,
                t,
                &format!("inv{n}"),
                &format!("Falownik {n:02}"),
                s,
                ["inverter", "Huawei", "SUN2000"],
                "OT",
            );
        }
        for i in 1..=2 {
            let n = (s - 1) * 2 + i;
            add(
                p,
                t,
                &format!("cam{n}"),
                &format!("Kamera {n:02}"),
                s,
                ["cctv", "DEMO", "C-01"],
                "CCTV",
            );
        }
    }
    for (s, vendor) in [(1, "Lufft"), (5, "Kipp & Zonen")] {
        add(
            p,
            t,
            &format!("met{s}"),
            &format!("Stacja meteo {s:02}"),
            s,
            ["weather", vendor, "M-DEMO"],
            "OT",
        );
    }
    add(
        p,
        t,
        "archive",
        "Archiwum pomiarów",
        0,
        ["server", "DEMO", "Archiwum danych"],
        "MGMT",
    );
    add(
        p,
        t,
        "nvr",
        "Rejestrator NVR",
        0,
        ["nvr", "DEMO", "NVR-16"],
        "CCTV",
    );
}
fn connections() -> Vec<(String, String, String, String)> {
    let mut pairs = vec![];
    let mut link = |a: &str, pa: &str, b: &str, pb: &str| {
        pairs.push((a.to_owned(), pa.to_owned(), b.to_owned(), pb.to_owned()))
    };
    link("rt", "LAN1", "core", "P01");
    link("core", "P02", "archive", "eth0");
    link("core", "P03", "nvr", "LAN");
    for s in 1..=5 {
        let sw = format!("sw{s}");
        link("core", &format!("SFP{s}"), &sw, "SFP1");
        for (i, key) in ["plc", "lg", "pm", "rp"].iter().enumerate() {
            link(&sw, &format!("P{}", i + 1), &format!("{key}{s}"), "LAN")
        }
        for i in 1..=2 {
            link(
                &sw,
                &format!("P{}", 4 + i),
                &format!("cam{}", (s - 1) * 2 + i),
                "LAN",
            )
        }
        if s == 1 || s == 5 {
            link(&sw, "P7", &format!("met{s}"), "LAN")
        }
    }
    pairs
}
fn physical(p: &mut Project, at: Time, design: bool) {
    for (i, (a, pa, b, pb)) in connections().iter().enumerate() {
        let medium = if pa.starts_with("SFP") {
            "Światłowód"
        } else {
            "Miedź"
        };
        let name = format!("Tor {:02}", i + 1);
        let mut f = fields([
            ("name", &name),
            ("from", &txt(a)),
            ("port_a", pa),
            ("to", &txt(b)),
            ("port_b", pb),
            ("medium", medium),
            ("label", &format!("D05-{:03}", i + 1)),
        ]);
        if design {
            f.insert("evidence".into(), "Schemat D-05 DEMO".into());
            put(p, "design", &name, at, f, true);
        } else {
            let approved = !matches!(b.as_str(), "cam8" | "met5" | "cam10" | "pm3");
            if approved {
                f.extend(fields([
                    ("checked_by", "Technik DEMO"),
                    ("checked_on", &day(at)),
                    ("evidence", &format!("Protokół DEMO • {name}")),
                ]))
            }
            put(p, "cable", &name, at, f, approved);
        }
    }
}
fn logical(p: &mut Project, at: Time) {
    put(
        p,
        "vpn",
        "tunnel",
        at,
        fields([
            ("name", "Centrala O&M"),
            ("from", &txt("rt")),
            ("to", &txt("hq")),
            ("prefix", "10.5.80.0/24"),
            ("owner", "IT"),
            ("purpose", "Nadzór SCADA"),
            ("evidence", "Karta tunelu DEMO"),
        ]),
        true,
    );
    for s in 1..=5 {
        for i in 1..=8 {
            let n = (s - 1) * 8 + i;
            put(
                p,
                "serial",
                &format!("S{n}"),
                at,
                fields([
                    ("name", &format!("Magistrala S{s} • {i}")),
                    ("from", &txt(&format!("lg{s}"))),
                    ("port_a", "COM1"),
                    ("to", &txt(&format!("inv{n}"))),
                    ("port_b", "A/B"),
                    ("serial_bus", &format!("RS485-{s}")),
                    ("serial_address", &i.to_string()),
                    ("protocol", "Modbus RTU"),
                    ("baud", "19200"),
                    ("parity", "E"),
                    ("evidence", "Wykaz urządzeń DEMO"),
                ]),
                true,
            );
        }
    }
}

fn documentation(p: &mut Project, at: Time) {
    let entity = put(
        p,
        "entity",
        "owner",
        at,
        fields([
            ("name", "Dolina Energia • DEMO"),
            ("role", "Spółka celowa"),
            ("owner", "Inwestor DEMO"),
            ("router", "IT"),
            ("lan", "Integrator DEMO"),
            ("remote", "IT"),
            ("scada", "O&M"),
            ("cctv", "Ochrona"),
            ("boundary", "Granica obiektu w punkcie przyłączenia"),
        ]),
        true,
    );
    put(
        p,
        "entity",
        "operator",
        at,
        fields([
            ("name", "Serwis słoneczny • DEMO"),
            ("role", "Operator O&M"),
            ("owner", "Zespół utrzymania"),
            ("contract", "Eksploatacja i nadzór"),
        ]),
        true,
    );
    let site = put(
        p,
        "site",
        "main",
        at,
        fields([
            ("name", SITE),
            ("site", SITE),
            ("entity", &entity.to_string()),
            ("investor", "Inwestor DEMO"),
            ("operator", "Serwis słoneczny • DEMO"),
            ("portfolio", "Południe"),
            ("power_kw", "5000"),
            ("grid_point", "Punkt A"),
            ("integrator", "Integrator DEMO"),
        ]),
        true,
    );
    let system = put(
        p,
        "system",
        "scada",
        at,
        fields([
            ("name", "Nadzór obiektu"),
            ("owner", "O&M"),
            ("sites", &site.to_string()),
            ("scope", "Pomiary i nadzór"),
            ("dependencies", "VPN, źródło czasu"),
        ]),
        true,
    );
    for (key, name) in [
        ("pv", "Wytwarzanie energii elektrycznej"),
        ("ops", "Nadzór O&M"),
    ] {
        let service = put(
            p,
            "service",
            key,
            at,
            fields([
                ("name", name),
                (
                    "owner",
                    if key == "pv" {
                        "Spółka celowa"
                    } else {
                        "Zespół utrzymania"
                    },
                ),
                ("system", &system.to_string()),
                (
                    "entity",
                    &if key == "pv" {
                        entity
                    } else {
                        id("entity/operator")
                    }
                    .to_string(),
                ),
            ]),
            true,
        );
        if let Some(s) = p.reg().records.get_mut(&system) {
            s.refs.insert(service);
            s.data
                .entry("services".into())
                .and_modify(|v| v.push_str(&format!("; {service}")))
                .or_insert_with(|| service.to_string());
        }
    }
    put(
        p,
        "coverage",
        "scope",
        at,
        fields([
            ("name", "Wykaz obiektu D-05"),
            ("scope", "Instalacja 5 MW • 5 stacji"),
            ("expected_assets", "82"),
            ("expected_links", "40"),
            ("expected_risks", "3"),
            ("freshness_days", "90"),
            ("owner", "O&M"),
            ("approver", "Inwestor DEMO"),
            ("evidence", "Lista wyposażenia, torów i scenariuszy"),
            ("valid_from", "2026-10-01"),
            ("valid_to", "2027-03-31"),
        ]),
        true,
    );
    put(
        p,
        "public",
        "shared",
        at,
        fields([
            ("name", "Łącze operatora"),
            ("entity", &entity.to_string()),
            ("type", "shared"),
            ("address", "100.64.10.2"),
            ("administrator", "IT"),
            ("continuous", "yes"),
            ("confirmation", "yes"),
            ("valid_from", "2026-10-01"),
            ("source_ref", "Karta przyłącza DEMO"),
            ("handover", "Adres współdzielony. Poza propozycją wykazu."),
        ]),
        true,
    );
    put(
        p,
        "document",
        "design",
        at,
        fields([
            ("name", "Schemat powykonawczy D-05"),
            ("version", "2"),
            ("owner", "Integrator DEMO"),
            ("permissions", "Inwestor i O&M"),
            ("reference", "Rejestr DEMO • D-05"),
            ("retention_days", "3650"),
            ("basis", "Uzgodnienie demonstracyjne"),
            ("hold", "yes"),
        ]),
        true,
    );
    put(
        p,
        "access",
        "service",
        at,
        fields([
            ("name", "Dostęp serwisu"),
            ("role", "Inżynier dyżurny"),
            ("mfa", "yes"),
            ("owner", "IT"),
            ("expires", "2027-01-15"),
            ("evidence", "Karta uprawnień DEMO"),
            ("reviewed", "2026-12-10"),
        ]),
        true,
    );
    put(
        p,
        "recovery",
        "core",
        at,
        fields([
            ("name", "Konfiguracja rdzenia"),
            ("owner", "IT"),
            ("backup_ref", "Repozytorium DEMO • SW-01"),
            ("backup_date", "2026-12-10"),
            ("rto", "4 h"),
            ("rpo", "24 h"),
            ("single_failure", "Przełącznik główny"),
        ]),
        false,
    );
    put(
        p,
        "monitor",
        "ops",
        at,
        fields([
            ("name", "Nadzór produkcji"),
            ("log_source", "Dziennik lokalny"),
            ("owner", "O&M"),
            ("timezone", "UTC"),
            ("synchronization", "NTP"),
            ("retention_days", "180"),
            ("alarm_proof", "Próba alarmu A-05"),
        ]),
        true,
    );
    put(
        p,
        "standard",
        "logger",
        at,
        fields([
            ("id", "ORG.11"),
            ("name", "Wersja oprogramowania loggerów"),
            ("field", "firmware"),
            ("role", "logger"),
            ("zone", "OT"),
            ("expected", "D.1.1"),
            ("comparison", "equals"),
            ("version", "2"),
            ("owner", "O&M"),
            ("scope", "Loggery 01–05"),
            ("evidence", "Wzorzec oprogramowania DEMO"),
            ("valid_from", "2026-12-10"),
            ("valid_to", "2027-12-10"),
        ]),
        true,
    );
    put(
        p,
        "standard",
        "zone",
        at,
        fields([
            ("id", "ORG.12"),
            ("name", "Przypisanie kamer do CCTV"),
            ("field", "zone"),
            ("role", "cctv"),
            ("expected", "CCTV"),
            ("comparison", "equals"),
            ("version", "1"),
            ("owner", "Ochrona"),
            ("scope", "Wszystkie kamery"),
            ("evidence", "Wykaz stref DEMO"),
            ("valid_from", "2026-12-10"),
            ("valid_to", "2027-12-10"),
        ]),
        true,
    );
    for (name, prob, impact, owner, action) in [
        (
            "Utrata jedynego toru nadzoru",
            "3",
            "4",
            "IT",
            "Zweryfikować scenariusz przełączenia.",
        ),
        (
            "Brak dowodu odtworzenia rdzenia",
            "3",
            "3",
            "IT",
            "Uzyskać protokół ćwiczenia odtworzenia.",
        ),
        (
            "Niepełne oznaczenia torów",
            "2",
            "2",
            "O&M",
            "Uzgodnić oba końce i dołączyć dowód.",
        ),
    ] {
        put(
            p,
            "risk",
            name,
            at,
            fields([
                ("name", name),
                ("probability", prob),
                ("impact", impact),
                ("owner", owner),
                ("action", action),
                ("state", "open"),
                ("due", "2027-02-08"),
                ("evidence", "Warsztat ryzyka DEMO"),
            ]),
            true,
        );
    }
    for (i, (name, state, owner, due)) in [
        (
            "Potwierdź cztery brakujące tory",
            "todo",
            "Integrator",
            "2026-12-21",
        ),
        (
            "Uzgodnij wersję loggera w stacji 03",
            "doing",
            "O&M",
            "2026-12-18",
        ),
        (
            "Sprawdź odtwarzanie konfiguracji",
            "review",
            "IT",
            "2027-01-15",
        ),
        (
            "Odbierz dokumentację monitoringu",
            "done",
            "O&M",
            "2026-12-11",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let key = put(
            p,
            "task",
            name,
            at,
            fields([
                ("name", name),
                ("state", state),
                ("owner", owner),
                ("due", due),
                ("priority", if i == 1 { "high" } else { "normal" }),
                ("retest", "Porównaj z protokołem odbioru po korekcie."),
            ]),
            false,
        );
        if i == 1 {
            p.reg().records.get_mut(&key).unwrap().asset = Some(id("lg3"));
        }
    }
}
fn local(at: Time) -> Local {
    let guid = id("port-demo").to_string();
    let start = at - 60000;
    let mut rates = Vec::new();
    for i in 1..=60 {
        let pulse = (i as f64 / 4.).sin() + 1.1;
        rates.push(Rate {
            ms: i * 1000,
            span: 1000,
            rx: 426000. + pulse * 165000.,
            tx: 106000. + pulse * 59000.,
            packets: 720 + i % 33,
            nonunicast: 14 + i % 6,
            ..Default::default()
        });
    }
    Local {
        cards: vec![Adapter {
            guid: guid.clone(),
            luid: 42,
            index: 42,
            name: "Punkt DEMO".into(),
            kind: "Ethernet".into(),
            status: 1,
            physical: true,
            speed: 1_000_000_000,
            if_type: 6,
            ips: vec!["10.5.90.201/24".into()],
            at: start,
            ..Default::default()
        }],
        start,
        end: at,
        states: fields([(&guid, "Dane syntetyczne")]),
        rates: [(guid, rates)].into(),
        recorder: "Przebieg szkoleniowy. Liczniki syntetyczne. Bez połączeń z infrastrukturą."
            .into(),
        ..Default::default()
    }
}
fn evidence(p: &mut Project, at: Time) -> Result<()> {
    let mut m = feed::Mapping::new("routeros", NET);
    m.asset = Some(id("rt"));
    m.observed = at - 60000;
    let mut config = feed::prepare(
        p,
        "Ustawienia-DEMO.rsc",
        include_bytes!("../fixtures/config.rsc"),
        &m,
        || false,
    )?;
    config.source.imported = at - 1000;
    *p = config.apply(p, Resolution::Keep)?;
    let ip = p.data.assets[&id("archive")].value("ip").to_string();
    let mut s = Source::new(p.id, NET, "Usługi-DEMO", "DEMO", b"offline");
    s.observed = at - 50000;
    s.imported = at;
    s.count = 1;
    s.hosts.push(Host {
        id: id("archive"),
        at: s.observed,
        status: "up".into(),
        names: vec!["archive.demo.invalid".into()],
        addresses: vec![("ipv4".into(), ip.clone())],
        ports: vec![
            Port {
                protocol: "tcp".into(),
                number: 443,
                state: "open".into(),
                service: "https".into(),
                product: "Panel DEMO".into(),
                version: "1.0".into(),
                method: "probed".into(),
                confidence: Some(8),
                ..Default::default()
            },
            Port {
                protocol: "udp".into(),
                number: 161,
                state: "open|filtered".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    // This fixture explicitly declares the host identity. No address-based merge.
    s.hosts[0].id = id("archive");
    for port in &s.hosts[0].ports {
        let key = put(
            p,
            "service_port",
            &port.number.to_string(),
            at - 50000,
            fields([
                ("name", &port.service),
                ("ip", &ip),
                ("protocol", &port.protocol),
                ("port", &port.number.to_string()),
                ("state", &port.state),
                ("method", &port.method),
            ]),
            false,
        );
        let r = p.reg().records.get_mut(&key).unwrap();
        r.asset = Some(id("archive"));
        r.source = Some(s.id);
    }
    p.reg().sources.insert(s.id, s);
    let data = b"DEMO - D-05 - szkoleniowy wykaz torow. Rewizja 2.\n";
    let digest = p.put_blob(data.to_vec());
    let doc = id("evidence/cable");
    p.reg().files.insert(
        doc,
        Attachment {
            id: doc,
            name: "Oznaczenia-DEMO.txt".into(),
            digest,
            content_type: "text/plain".into(),
            description: "DEMO • opis rewizji".into(),
            at,
            author: OPS.into(),
            bytes: data.len() as u64,
            ..Default::default()
        },
    );
    p.reg()
        .assets
        .get_mut(&id("core"))
        .unwrap()
        .attachments
        .insert(doc);
    p.reg()
        .records
        .get_mut(&id("document/design"))
        .unwrap()
        .refs
        .insert(doc);
    Ok(())
}

fn traffic(p: &mut Project, at: Time) {
    let guid = id("port-demo").to_string();
    for (scope, zone, pol) in [
        ("laptop", "MGMT", "services"),
        ("router", "MGMT", "central-vpn"),
        ("PLC", "OT", "blocked"),
        ("CCTV", "CCTV", "blocked"),
    ] {
        let key = put(
            p,
            "wan",
            scope,
            at - 70000,
            fields([
                ("name", &format!("{scope} • IPv4")),
                ("guid", &guid),
                ("from", &txt("rt")),
                ("to", &txt("hq")),
                ("zone", zone),
                ("family_ip", "IPv4"),
                ("scope", scope),
                ("allowed", pol),
                ("required", pol),
                ("exit", pol),
                ("evidence", "Matryca wyjść DEMO"),
                ("valid_from", "2026-10-01"),
                ("valid_to", "2027-01-31"),
            ]),
            true,
        );
        if scope != "router" {
            let r = p.reg().records.get_mut(&key).unwrap();
            r.data.remove("from");
            r.data.remove("to");
            r.refs.clear();
        }
    }
    for (a, pa, b, pb) in connections()
        .iter()
        .filter(|(a, _, b, _)| a == "rt" || b.starts_with("sw"))
    {
        for (x, u, y, v) in [(a, pa, b, pb), (b, pb, a, pa)] {
            let f = fields([
                ("from", &txt(x)),
                ("to", &txt(y)),
                ("port_a", u),
                ("port_a_type", "5"),
                ("port_b", v),
                ("port_b_type", "5"),
                ("ttl", "180"),
                ("window", "W3"),
            ]);
            put(p, "lldp", &format!("{x}-{y}"), at - 8000, f, false);
        }
    }
    for s in 1..=5 {
        let sw = txt(&format!("sw{s}"));
        let mac = p.data.assets[&id(&format!("plc{s}"))]
            .value("mac")
            .to_string();
        for (section, f) in [
            (
                "vlan",
                fields([
                    ("device", &sw),
                    ("vlan", "20"),
                    ("fdb_id", "12"),
                    ("window", "W3"),
                ]),
            ),
            (
                "if_mib",
                fields([
                    ("device", &sw),
                    ("if_index", "48"),
                    ("if_name", "P1"),
                    ("if_alias", "PLC"),
                    ("window", "W3"),
                ]),
            ),
            (
                "bridge",
                fields([
                    ("device", &sw),
                    ("if_index", "48"),
                    ("bridge_port", "2"),
                    ("window", "W3"),
                ]),
            ),
            (
                "fdb",
                fields([
                    ("device", &sw),
                    ("bridge_port", "2"),
                    ("fdb_id", "12"),
                    ("mac", &mac),
                    ("state", "learned"),
                    ("window", "W3"),
                ]),
            ),
        ] {
            put(p, section, &s.to_string(), at - 5000, f, false);
        }
        let logger = txt(&format!("lg{s}"));
        let hq = txt("hq");
        let mut f = fields([
            ("from", &hq),
            ("to", &logger),
            ("zone_a", "VPN"),
            ("zone_b", "OT"),
            ("port_a", "51900"),
            ("port_b", "502"),
            ("protocol", "TCP"),
            ("application", "Modbus TCP"),
            ("direction", "A → B"),
            ("volume", "12288"),
            ("count", "58"),
            ("intervals", "57"),
            ("first", &(at - 59000).to_string()),
            ("median_ms", "1000"),
            ("p95_ms", if s == 3 { "1610" } else { "1020" }),
            ("gap_ms", if s == 3 { "3420" } else { "1080" }),
            ("gap_end", &(at - 3800).to_string()),
            ("reverse", "57"),
            ("interface_id", "Punkt DEMO"),
        ]);
        f.insert("name".into(), format!("Centrala → Logger {s:02}"));
        put(p, "flow", &format!("q{s}"), at - 1000, f, false);
        put(
            p,
            "standard",
            &format!("q{s}"),
            at - 62000,
            fields([
                ("name", &format!("Okres próbkowania • Logger {s:02}")),
                ("field", "cycle_ms"),
                ("expected", "1000"),
                ("from", &hq),
                ("to", &logger),
                ("protocol", "TCP"),
                ("port_b", "502"),
                ("version", "2"),
                ("valid_from", "2026-12-10"),
                ("valid_to", "2027-01-31"),
                ("owner", "Integrator"),
                ("evidence", "Wzorzec cyklu DEMO"),
            ]),
            true,
        );
    }
    put(
        p,
        "allowed",
        "flow",
        at - 90000,
        fields([
            ("name", "Centrala do loggerów"),
            ("from", "VPN"),
            ("to", "OT"),
            ("direction", "forward"),
            ("service", "Modbus TCP"),
            ("protocol", "TCP"),
            ("port", "502"),
            ("reason", "Nadzór produkcji"),
            ("owner", "IT"),
            ("valid_from", "2026-12-10"),
            ("valid_to", "2027-12-10"),
            ("approver", "O&M"),
        ]),
        true,
    );
}
fn round(p: &mut Project, at: Time, profile: Profile, local: Local) -> Result<Id> {
    let next = p.snapshots.len() + 1;
    for a in p.reg().assets.values_mut() {
        a.updated = at - 70_000
    }
    for r in p.reg().records.values_mut() {
        r.modified = r.modified.min(at - 1);
        r.at = r.at.min(at - 1)
    }
    run::analyze(p, local, profile, at, &[])?;
    let s = Arc::make_mut(p.snapshots.last_mut().unwrap());
    s.id = id(&format!("revision/{next}"));
    s.at = at;
    Ok(s.id)
}
pub fn pv() -> Result<Project> {
    let t1 = time("2026-11-18");
    let t2 = time("2026-12-10");
    let t3 = time("2026-12-16");
    let mut p = Project::new(NAME, SITE, OPS);
    p.id = id("project");
    p.created = t1 - 86400000;
    p.demo = true;
    assets(&mut p, t1 - 75000);
    ensure!(
        p.data.assets.len() == 82 && connections().len() == 40,
        "Niepełna definicja DEMO."
    );
    physical(&mut p, t1 - 80000, true);
    round(&mut p, t1, Profile::Quick, Local::default())?;
    for a in p.reg().assets.values_mut() {
        a.lifecycle = "accepted".into();
        a.rev += 1;
        a.approved = a.data.keys().cloned().collect();
    }
    physical(&mut p, t2 - 40000, false);
    logical(&mut p, t2 - 60000);
    documentation(&mut p, t2 - 5000);
    for group in ["pv", "om", "lan", "monitor"] {
        templates::add(&mut p, group, NET, None, "D-05")?;
    }
    let keys: Vec<_> = p.data.rows("check").map(|r| r.id).collect();
    for (i, key) in keys.iter().enumerate() {
        let r = p.reg().records.get_mut(key).unwrap();
        if i < 9 {
            r.data.extend(fields([
                ("result", if i == 5 { "PARTIAL" } else { "PASS" }),
                ("answer", "Decyzja przykładowa DEMO"),
                ("checked_by", OPS),
                ("checked_on", &day(t2)),
                (
                    "evidence",
                    &format!("Protokół szkoleniowy DEMO • pozycja {}", i + 1),
                ),
            ]));
            r.approved = true;
            r.data.insert("owner".into(), "O&M".into());
        }
    }
    round(&mut p, t2, Profile::Acceptance, Local::default())?;
    for i in [1, 2, 4, 5] {
        let mut a = p.data.assets[&id(&format!("lg{i}"))].clone();
        a.data.insert("firmware".into(), "D.1.1".into());
        a.lifecycle = "current".into();
        p.edit_asset(a)?;
    }
    let mut a = p.data.assets[&id("lg3")].clone();
    a.data.insert("reviewed".into(), "2026-07-14".into());
    a.data.insert(
        "note".into(),
        "Do uzgodnienia z serwisem • inna wersja firmware.".into(),
    );
    p.edit_asset(a)?;
    let mut a = p.data.assets[&id("cam10")].clone();
    a.approved.remove("owner");
    a.data.remove("owner");
    p.edit_asset(a)?;
    evidence(&mut p, t3 - 90000)?;
    traffic(&mut p, t3);
    let sid = round(&mut p, t3, Profile::Full, local(t3))?;
    for h in &mut p.history {
        h.time = h
            .time
            .min(if h.operation == "record" && keys.contains(&h.target) {
                t2 - 3000
            } else {
                t3 - 1000
            });
    }
    for k in [
        Kind::Summary,
        Kind::Technical,
        Kind::Investor,
        Kind::Router,
        Kind::Wan,
        Kind::Requirements,
        Kind::Acceptance,
    ] {
        let doc = archive::create(&mut p, sid, k, &Default::default())?;
        if k == Kind::Summary {
            archive::approve(&mut p, doc.meta.id)?
        }
    }
    crate::storage::validate(&p, true)?;
    Ok(p)
}
