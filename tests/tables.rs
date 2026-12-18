use nexora_scan::sources::tables::*;
use std::io::{Cursor, Write};

#[test]
fn operator_guide_csv_imports_two_hosts_without_claiming_coverage() -> anyhow::Result<()> {
    // Przykład z dawnej sekcji „Import z pliku” instrukcji (od 2.2.2 import nie ma
    // karty w widoku Skan, ale format tabel pozostaje obsługiwany).
    let csv = "section;ip;mac;name;prefix;gateway\n\
               arp;192.0.2.10;02:00:00:00:00:10;Panel;192.0.2.0/24;192.0.2.1\n\
               dhcp;192.0.2.11;02:00:00:00:00:11;Biuro;192.0.2.0/24;192.0.2.1";
    let scan = nexora_scan::sources::offline::parse(
        "guide.csv",
        csv.as_bytes(),
        "arp",
        &Default::default(),
    )?;
    let review = nexora_scan::correlate::correlate(scan, &[], &[]);
    assert_eq!(review.hosts.len(), 2);
    assert!(!nexora_scan::diff::covers(&review.scan, "192.0.2.12"));
    Ok(())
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
