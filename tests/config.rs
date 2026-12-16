use nexora::{
    domain::*,
    sources::{config::*, feed::*},
    storage::exchange::Resolution,
};
#[test]
fn ros_sections_order_and_redaction() {
    let p = Project::new("Site", "Site", "Ops");
    let text = format!(
        "{}\n/user\nadd name=test password=canary123\n/interface wireguard\nset private-key=canary123\n/ip firewall filter\nadd chain=input action=accept in-interface-list=WAN unknown-prop=xxx\n/system script\nadd name=run source=\"canary123\"\n",
        include_str!("../fixtures/config.rsc")
    );
    let import = nexora::sources::feed::prepare(
        &p,
        "x.rsc",
        text.as_bytes(),
        &Mapping::new("auto", "X"),
        || false,
    )
    .unwrap();
    assert!(!import.source.complete);
    assert_eq!(import.source.version, "7.16.2");
    let rec = &import.records;
    assert_eq!(
        rec.iter().filter(|r| r.get("scope") == "transit").count(),
        1
    );
    assert_eq!(
        rec.iter()
            .filter(|r| r.get("scope") == "router-out")
            .count(),
        1
    );
    let input = rec
        .iter()
        .filter(|r| r.get("scope") == "router-in")
        .collect::<Vec<_>>();
    assert_eq!(input.len(), 4);
    assert_eq!(input[0].get("state"), "disabled");
    assert_eq!(input[1].get("order"), "2");
    assert_eq!(input[1].get("in-interface-list-members"), "ether1");
    assert_eq!(input[1].get("src-address-list-evidence"), "declared");
    assert_eq!(input[2].get("family_ip"), "IPv6");
    assert_eq!(input[3].get("partial"), "yes");
    for cat in [
        "interface-list",
        "address-list",
        "firewall",
        "nat",
        "bridge",
        "vlan",
        "management",
        "logs",
        "time",
        "vpn",
    ] {
        assert!(rec.iter().any(|r| r.get("category") == cat), "{cat}");
    }
    let saved = serde_json::to_string(&import.apply(&p, Resolution::Keep).unwrap()).unwrap();
    assert!(!saved.contains("canary123") && !saved.contains("not-retained"));
}
#[test]
fn vendor_subsets() {
    let p = Project::new("T", "D", "A");
    for (vendor, ext, text, expected) in [
        (
            "teltonika",
            "txt",
            "config interface 'lan'\n option ipaddr '192.0.2.1'\n option password 'canary'\n list dns '192.0.2.5'\nnetwork.wan.proto='static'",
            3,
        ),
        (
            "wago",
            "txt",
            "[eth0]\nIP Address=192.0.2.11\nNetmask=255.255.255.0\nPassword=canary\nNTP Server=192.0.2.4",
            3,
        ),
        (
            "moxa",
            "ini",
            "[Port 1]\nBaud Rate = 9600\nData Bits=8\nEnable Password=canary\nParity=even",
            3,
        ),
        (
            "moxa",
            "csv",
            "section;key;value\nNPort;Mode;TCP\nNPort;Password;canary",
            1,
        ),
        (
            "wago",
            "xml",
            "<Settings><Interface><IPAddress>192.0.2.11</IPAddress><Netmask>255.255.255.0</Netmask></Interface></Settings>",
            2,
        ),
        (
            "fortinet",
            "conf",
            "config system interface\nedit port1\nset allowaccess ping https ssh\nset ip 192.0.2.1 255.255.255.0\nset password ENC canary\nnext\nend",
            2,
        ),
        (
            "cisco",
            "txt",
            "version 17.6\ninterface GigabitEthernet1\n ip address 192.0.2.1 255.255.255.0\n!\nlogging host 192.0.2.4\nusername X secret canary\nntp server 192.0.2.9",
            3,
        ),
    ] {
        let item = nexora::sources::config::prepare(
            &p,
            &format!("file.{ext}"),
            text.as_bytes(),
            &Mapping::new(vendor, "A"),
            || false,
        )
        .unwrap();
        assert_eq!(
            item.records.len(),
            expected,
            "{vendor}: {:?}",
            item.source.issues
        );
        assert!(!item.source.complete);
        assert!(
            !serde_json::to_string(&item.apply(&p, Resolution::Keep).unwrap())
                .unwrap()
                .contains("canary")
        );
    }
    assert_eq!(VENDORS.len(), 6);
}
#[test]
fn unsupported_is_not_pass() {
    let p = Project::new("T", "D", "A");
    let i = nexora::sources::config::prepare(
        &p,
        "x.rsc",
        b"/ip service\n:do { }",
        &Mapping::new("routeros", "A"),
        || false,
    )
    .unwrap();
    assert!(i.records.is_empty() && !i.source.complete && !i.source.issues.is_empty());
}

fn vendor_book() -> Vec<u8> {
    let mut book = rust_xlsxwriter::Workbook::new();
    for (name, section, key, value) in [
        ("Porty", "Port 01", "Baud Rate", "9600"),
        ("Zegar", "NTP", "Server", "192.0.2.18"),
    ] {
        let sheet = book.add_worksheet();
        sheet.set_name(name).unwrap();
        for (r, row) in [
            ["section", "key", "value"],
            [section, key, value],
            [section, "Password", "canary-VENDOR-88"],
            [section, "Unknown", "ignored-only"],
        ]
        .into_iter()
        .enumerate()
        {
            for (c, v) in row.into_iter().enumerate() {
                sheet.write_string(r as u32, c as u16, v).unwrap();
            }
        }
    }
    book.save_to_buffer().unwrap()
}
#[test]
fn workbook_sheets_have_independent_provenance_and_retain_the_original_issues() {
    let original = Project::new("Site", "Site", "Ops");
    let bytes = vendor_book();
    for vendor in ["moxa", "wago"] {
        let mut p = original.clone();
        let mut m = Mapping::new(vendor, "A");
        m.version = "v1 DEMO".into();
        m.observed = 1766550000000;
        for (sheet, what, v, cat) in [
            ("Porty", "baudrate", "9600", "interface"),
            ("Zegar", "server", "192.0.2.18", "time"),
        ] {
            m.sheet = sheet.into();
            let entry =
                nexora::sources::feed::prepare(&p, "ports.xlsx", &bytes, &m, || false).unwrap();
            assert!(!entry.preview.duplicate);
            assert!(!entry.source.complete);
            assert_eq!(entry.source.count, 1);
            let row = &entry.records[0];
            assert_eq!(
                (row.get("setting"), row.get("value"), row.get("category")),
                (what, v, cat)
            );
            assert_eq!(row.at, m.observed);
            let metadata = entry.source.clone();
            p = entry.apply(&p, Resolution::Keep).unwrap();
            let dupe = nexora::sources::feed::prepare(&p, "other-name.xlsx", &bytes, &m, || false)
                .unwrap();
            assert!(dupe.preview.duplicate);
            assert_eq!(dupe.source, metadata);
        }
        assert_eq!(p.data.rows("config").count(), 2);
        let saved = serde_json::to_string(&p).unwrap();
        assert!(!saved.contains("canary-VENDOR-88") && !saved.contains("ignored-only"));
        m.sheet = "Nie ma".into();
        assert!(nexora::sources::feed::prepare(&p, "bad.xlsx", &bytes, &m, || false).is_err());
    }
}
#[test]
fn a_new_mapping_can_recover_previously_unrecognised_fields() {
    let p = Project::new("Site", "Site", "Ops");
    let mut m = Mapping::new("wago", "X");
    let raw = b"section;adres\nNTP;192.0.2.19";
    let import = nexora::sources::feed::prepare(&p, "dos.csv", raw, &m, || false).unwrap();
    assert!(import.records.is_empty() && !import.source.complete);
    let p = import.apply(&p, Resolution::Keep).unwrap();
    m.columns.insert("adres".into(), "server".into());
    let corrected = nexora::sources::feed::prepare(&p, "dos.csv", raw, &m, || false).unwrap();
    assert!(!corrected.preview.duplicate);
    assert_eq!(corrected.records.len(), 1);
    assert_eq!(corrected.records[0].get("category"), "time");
}
#[test]
fn structured_config_does_not_save_sensitive_section_names() {
    let p = Project::new("Site", "Site", "Ops");
    let m = Mapping::new("moxa", "X");
    let raw = b"section;key;value\ncommunity canary-VENDOR-88;port;1234\nPort 01;Mode;TCP";
    let import = nexora::sources::feed::prepare(&p, "m.csv", raw, &m, || false).unwrap();
    let saved = serde_json::to_string(&import.apply(&p, Resolution::Keep).unwrap()).unwrap();
    assert!(!saved.contains("canary-VENDOR-88"));
    assert_eq!(import.records.len(), 1);
}
#[test]
fn sensitive_section_headers_do_not_retarget_settings_to_the_last_interface() {
    for (vendor, input) in [
        (
            "teltonika",
            "config interface 'lan'\n option ipaddr '192.0.2.1'\nconfig secret 'vault'\n option name 'canary-VENDOR-88'\nconfig interface 'wan'\n option ipaddr '192.0.2.4'",
        ),
        (
            "fortinet",
            "config system interface\nedit port1\nset ip 192.0.2.1\nconfig secret\nset name canary-VENDOR-88\nend\nset ip 192.0.2.4\nnext\nend",
        ),
        (
            "moxa",
            "[Port 01]\nIP=192.0.2.1\n[secret]\nName=canary-VENDOR-88\n[Port 02]\nIP=192.0.2.4",
        ),
        (
            "cisco",
            "interface Port01\n ip address 192.0.2.1\ninterface secret\n logging canary-VENDOR-88\n!\ninterface Port02\n ip address 192.0.2.4",
        ),
    ] {
        let p = Project::new("Site", "Site", "Ops");
        let m = Mapping::new(vendor, "X");
        let import =
            nexora::sources::feed::prepare(&p, "safe.txt", input.as_bytes(), &m, || false).unwrap();
        let copy = import.apply(&p, Resolution::Keep).unwrap();
        assert!(
            !serde_json::to_string(&copy)
                .unwrap()
                .contains("canary-VENDOR-88"),
            "{vendor}"
        );
        assert_eq!(import.records.len(), 2, "{vendor}");
        assert!(import.records[0].get("excerpt").contains("192.0.2.1"));
        assert!(import.records[1].get("excerpt").contains("192.0.2.4"));
        if vendor == "fortinet" {
            assert_eq!(
                import.records[1].get("section_name"),
                "system interface port1"
            )
        }
    }
}
#[test]
fn an_ipv6_value_after_a_space_is_not_a_key_delimiter() {
    let p = Project::new("Site", "Site", "Ops");
    let entry = nexora::sources::feed::prepare(
        &p,
        "settings.txt",
        b"iface eth0 inet6 static\naddress 2001:db8:0:1::12\nNTP Server: 2001:db8::8",
        &Mapping::new("wago", "A"),
        || false,
    )
    .unwrap();
    assert_eq!(entry.records.len(), 2);
    assert_eq!(entry.records[0].get("value"), "2001:db8:0:1::12");
    assert_eq!(entry.records[1].get("value"), "2001:db8::8");
}

/// Independent source files for the empty-to-imported configuration UI path.
/// Public documentation IP ranges only. All markers are artificial.
#[test]
fn offline_configuration_files() {
    use nexora::storage::{self, Key, Purpose};
    let Some(output) = std::env::var_os("OT_VALIDATION") else {
        return;
    };
    let root = std::path::PathBuf::from(output);
    std::fs::create_dir(&root).unwrap();
    let mut p = Project::new("Kontrola formatów DEMO", "Warsztat DEMO", "Recenzent DEMO");
    p.demo = true;
    let at = nexora::catalog::date("2026-12-16").unwrap() + 9 * 3600000;
    for (vendor, label) in VENDORS {
        let role = match vendor {
            "moxa" | "cisco" => "switch",
            "wago" => "plc",
            _ => "router",
        };
        let mut a = Asset::new("LAB-01", &format!("DEMO {label}"), role);
        a.data.insert("vendor".into(), label.into());
        p.edit_asset(a).unwrap();
    }
    p.snapshot(
        Profile::Full,
        Local {
            start: at - 60_000,
            end: at,
            ..Default::default()
        },
        at,
    );
    storage::save(
        &root.join("Vendors-DEMO.nexora"),
        &p,
        &Key::default(),
        None,
        Purpose::Project,
    )
    .unwrap();
    let files=[
        ("routeros","Router-DEMO.rsc",format!("{}\n/user\nadd name=test password=canary-VENDOR-88\n",include_str!("../fixtures/config.rsc"))),
        ("teltonika","Rut-DEMO.uci","config interface 'lan'\n option ipaddr '192.0.2.1'\n option proto 'static'\n option password 'canary-VENDOR-88'\n list dns '192.0.2.5'\nnetwork.wan.proto='static'\nconfig secret 'vault'\n option name 'canary-VENDOR-88'\nconfig interface 'wan'\n option ipaddr '192.0.2.4'\n option unhandled 'ignored-only'".to_string()),
        ("wago","WAGO-DEMO.txt","iface eth0 inet6 static\naddress 2001:db8:0:1::12\nNTP Server: 2001:db8::8\nPassword=canary-VENDOR-88\n[System]\nSyslog Server=192.0.2.18\nUnknown=ignored-only".to_string()),
        ("moxa","NPort-DEMO.ini","[Port 01]\nBaud Rate = 9600\nData Bits=8\nEnable Password=canary-VENDOR-88\nParity=even\n[secret]\nName=canary-VENDOR-88\n[Port 02]\nMode=TCP\nUnknown=ignored-only".to_string()),
        ("fortinet","Forti-DEMO.conf","config system interface\nedit port1\nset allowaccess ping https ssh\nset ip 192.0.2.1 255.255.255.0\nset password ENC canary-VENDOR-88\nnext\nend\nconfig firewall policy\n edit 22\n set srcintf LAN\n set dstintf Center\n set action deny\n set logtraffic all\n set unknown ignored-only\n next\nend".to_string()),
        ("cisco","Access-DEMO.cfg","version 17.6\ninterface GigabitEthernet1\n ip address 192.0.2.1 255.255.255.0\n switchport mode access\n no shutdown\n!\nlogging host 192.0.2.4\nusername X secret canary-VENDOR-88\nntp server 192.0.2.9\nunsupported ignored-only".to_string()),
        ("mo_csv","NPort-DEMO.csv","section;key;value\r\nNPort;Mode;TCP\r\nNPort;Password;canary-VENDOR-88\r\nNPort;Local TCP port;4001\r\ncommunity canary-VENDOR-88;port;1234".to_string()),
        ("wa_xml","PFC-DEMO.xml","<Settings><Interface><IPAddress>192.0.2.11</IPAddress><Netmask>255.255.255.0</Netmask></Interface></Settings>".to_string()),
        ("wa_json","Ports-DEMO.json",r#"[{"section":"NTP","key":"Server","value":"192.0.2.16"},{"section":"PLC","key":"Password","value":"canary-VENDOR-88"}]"#.to_string()),
    ];
    for (k, name, body) in files {
        let dir = root.join(format!("set-{k}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(name), body).unwrap();
    }
    let dir = root.join("set-book");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("Arkusze-DEMO.xlsx"), vendor_book()).unwrap();
}
