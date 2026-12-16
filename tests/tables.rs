use nexora::{catalog::*, domain::*, sources::tables::*};
use std::io::{Cursor, Write};
#[test]
fn words_and_fields() {
    for g in ASSET_GROUPS.iter().chain(SECTIONS.iter()) {
        for k in g.fields() {
            assert_ne!(label(k, false), k, "Missing label for {k} in {}", g.key);
            assert!(safe_key(k), "{k}");
        }
    }
    for k in [
        "password",
        "pin",
        "PUK",
        "api_key",
        "secret",
        "passphrase",
        "token",
        "pre-shared-key",
        "snmp.community",
        "passwd",
        "private-key",
    ] {
        assert!(!safe_key(k), "{k}");
    }
    for s in [
        "https://user:pass@example.org",
        "Bearer hidden",
        "private-key=321",
        "hasło: tajemnica",
        "pin=1234",
        "?token=abcd",
    ] {
        assert!(secret_value(s));
    }
    assert!(validate_field("ip", "fe80::a%4/64;192.0.2.1/32", false).is_ok());
    assert!(validate_field("ip", "192.0.2.1/65", false).is_err());
    assert!(validate_field("due", "2027-02-29", false).is_err());
    assert!(validate_field("vlan", "0;4000", false).is_err());
    assert!(date("2028-02-29").is_some());
    assert_eq!(
        parse_at("2026-02-03T20:01:00+02:00"),
        parse_at("2026-02-03T18:01:00Z")
    );
}
fn project() -> Project {
    let mut p = Project::new("DEMO", "Łąka", "żółć");
    for (n, test) in [
        "=1+2",
        "   +100",
        "-100",
        "@cmd",
        "'ABC",
        "'=SUM(A4)",
        "\t=2",
        "®: 01\nŚwiatło \"RF\", Łódź; ćż",
        "",
        "001203",
        "x|x",
    ]
    .iter()
    .enumerate()
    {
        let mut a = Asset::new("D-01", &format!("Urządzenie {n:02}"), "plc");
        a.data.extend(fields([
            ("serial", "0001054"),
            ("ip", "fe80::123%3/64; 192.0.2.4"),
            ("note", test),
            ("nr licznika", "0007"),
            ("uuid", "Własny"),
            ("field.port", "08"),
        ]));
        p.edit_asset(a).unwrap();
    }
    let mut r = Record::new(
        "check",
        "D-01",
        fields([
            ("name", "Test ąę"),
            ("action", "Potwierdź wynik\nz właścicielem"),
            ("answer", "@test"),
            ("due", "2026-11-30"),
            ("result", "MANUAL_REVIEW"),
        ]),
    );
    r.asset = p.data.assets.keys().next().copied();
    p.edit_record(r).unwrap();
    p
}
#[test]
fn csv_roundtrip() {
    let p = project();
    for t in [inventory(&p, None, None), records(&p, "check", None)] {
        for fmt in [
            EXCEL,
            UNIVERSAL,
            Delimited {
                delimiter: b'|',
                bom: false,
            },
            Delimited {
                delimiter: b'\t',
                bom: false,
            },
        ] {
            let raw = csv_bytes(&t, fmt).unwrap();
            assert_eq!(raw.starts_with(&[239, 187, 191]), fmt.bom);
            for d in [None, Some(fmt.delimiter)] {
                let back = read_csv(&raw, d).unwrap();
                assert_eq!(t.keys, back.keys);
                assert_eq!(back.rows, t.rows);
            }
            let text = String::from_utf8(raw).unwrap();
            assert!(!text.contains("\"=1+2\""));
        }
    }
    let ordinary = read_csv(b"name,ip,note\r\n001,::1,'+100\r\n", None).unwrap();
    assert_eq!(ordinary.rows[0][2], "'+100");
    assert!(read_csv(b"empty,empty\n1,2\n", None).is_err());
}
#[test]
fn workbook_roundtrip() {
    let p = project();
    let tables = linked(&p);
    let bytes = xlsx(&tables, "DEMO • Próbka kontrolna", "Łukasz", true).unwrap();
    for t in &tables {
        let back = read_xlsx(&bytes, Some(&t.name)).unwrap();
        assert_eq!(back.keys, t.keys);
        assert_eq!(back.rows, t.rows);
    }
    let a = read_xlsx(&bytes, None).unwrap();
    assert_eq!(a.rows.len(), 11);
    let dict = read_xlsx(&bytes, Some("Słownik pól")).unwrap();
    assert_eq!(dict, dictionary(&tables));
    if let Some(folder) = std::env::var_os("OT_VALIDATION") {
        let folder = std::path::PathBuf::from(folder);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("Rejestr.xlsx"), bytes).unwrap();
        std::fs::write(folder.join("PL.csv"), csv_bytes(&a, EXCEL).unwrap()).unwrap();
        std::fs::write(folder.join("EN.csv"), csv_bytes(&a, UNIVERSAL).unwrap()).unwrap();
        std::fs::write(
            folder.join("tables.json"),
            serde_json::to_vec_pretty(&tables).unwrap(),
        )
        .unwrap();
    }
}
#[test]
fn invalid_sources() {
    let mut wb = rust_xlsxwriter::Workbook::new();
    wb.add_worksheet()
        .write_string(0, 0, "name")
        .unwrap()
        .write_formula(1, 0, "=1+1")
        .unwrap();
    assert!(
        read_xlsx(&wb.save_to_buffer().unwrap(), None)
            .unwrap_err()
            .to_string()
            .contains("formuł")
    );
    for name in [
        "..\\xl\\workbook.xml",
        "../xl/workbook.xml",
        "xl/externalLinks/bad.xml",
        "xl/vbaProject.bin",
    ] {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"file").unwrap();
        assert!(read_xlsx(&zip.finish().unwrap().into_inner(), None).is_err());
    }
    let mut wb = rust_xlsxwriter::Workbook::new();
    wb.add_worksheet()
        .write_string(0, 0, "name")
        .unwrap()
        .write_string(1048575, 16383, "sparse")
        .unwrap();
    assert!(read_xlsx(&wb.save_to_buffer().unwrap(), None).is_err());
    assert!(read_csv(b"name,password\nfoo,xyz\n", None).is_err());
}
