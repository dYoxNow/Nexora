//! Constrained import into a single new review. No external references are followed.
use super::{
    MAX_FILE, bounded_read,
    capture::Analysis,
    feed::normalize,
    tables::{Table, read_csv, read_xlsx, sheet_names},
};
use crate::{
    domain::{Record, Register, now},
    model::*,
    scan::oui,
    topology::offline::from_switches,
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use uuid::Uuid;

pub const SECTIONS: [&str; 7] = ["arp", "lldp", "cdp", "fdb", "dhcp", "if_mib", "bridge"];

fn table_rows(mut table: Table, default: &str, at: i64, rows: &mut Vec<Record>) -> Result<()> {
    for k in &mut table.keys {
        *k = normalize(k).to_ascii_lowercase();
    }
    table.validate()?;
    ensure!(
        rows.len() + table.rows.len() <= super::tables::LIMIT_ROWS,
        "Za dużo wierszy w pliku."
    );
    for i in 0..table.rows.len() {
        let mut data = table.mapped(i);
        let section = data
            .remove("section")
            .unwrap_or_else(|| default.into())
            .trim()
            .to_ascii_lowercase();
        ensure!(
            SECTIONS.contains(&section.as_str()),
            "Nieobsługiwana sekcja w wierszu {}.",
            i + 2
        );
        let time = match data.get("at").filter(|s| !s.trim().is_empty()) {
            None => at,
            Some(s) => s
                .trim()
                .parse::<i64>()
                .context("Czas musi być podany w milisekundach UTC.")?,
        };
        ensure!(time > 0, "Nieprawidłowy czas obserwacji.");
        if let Some(name) = data.remove("sysname") {
            data.entry("name".into()).or_insert(name);
        }
        let domain = data.remove("segment").unwrap_or_default();
        rows.push(Record {
            id: Uuid::new_v4(),
            section,
            at: time,
            domain,
            data,
            ..Default::default()
        });
    }
    Ok(())
}

pub fn file(path: &Path, section: &str, stop: &AtomicBool) -> Result<Scan> {
    crate::system::check_local_input(path)?;
    let name = path
        .file_name()
        .context("Brak nazwy pliku.")?
        .to_string_lossy();
    parse(&name, &bounded_read(path, MAX_FILE)?, section, stop)
}

pub fn parse(name: &str, bytes: &[u8], section: &str, stop: &AtomicBool) -> Result<Scan> {
    let cancelled = || stop.load(Ordering::Acquire);
    ensure!(!cancelled(), "Anulowano import.");
    ensure!(bytes.len() as u64 <= MAX_FILE, "Za duży plik.");
    let at = now();
    let mut scan = Scan::new(at, ScanStatus::Import);
    scan.profile = "Import offline".into();
    let ext = Path::new(name)
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    let mut rows = Vec::new();
    let mut capture = false;
    match ext.as_str() {
        "csv" => table_rows(read_csv(bytes, None)?, section, at, &mut rows)?,
        "xlsx" => {
            let names = sheet_names(bytes)?;
            ensure!(names.len() <= 32, "Za dużo arkuszy.");
            for sheet in &names {
                let key = sheet.trim().to_ascii_lowercase();
                let default = if names.len() == 1 && !SECTIONS.contains(&key.as_str()) {
                    section
                } else {
                    &key
                };
                ensure!(
                    SECTIONS.contains(&default),
                    "Nieobsługiwany arkusz {sheet}."
                );
                table_rows(read_xlsx(bytes, Some(sheet))?, default, at, &mut rows)?;
                ensure!(!cancelled(), "Anulowano import.");
            }
        }
        "pcap" | "pcapng" | "cap" => {
            capture = true;
            let parsed = Analysis::parse(bytes, None, cancelled)?;
            ensure!(
                parsed.issues.is_empty() && parsed.omitted == 0,
                "Niepełny lub uszkodzony zapis ruchu."
            );
            for sample in parsed.samples {
                rows.extend(sample.offline_rows(at));
                ensure!(
                    rows.len() <= super::tables::LIMIT_ROWS,
                    "Zbyt dużo obserwacji."
                );
            }
        }
        _ => bail!("Obsługiwane pliki to CSV, XLSX, PCAP i PCAPNG."),
    }
    let mut reg = Register::default();
    let mut seen = BTreeSet::new();
    for mut row in rows {
        ensure!(!cancelled(), "Anulowano import.");
        let time = row.at;
        if matches!(row.section.as_str(), "arp" | "dhcp") {
            use ObservationKey::*;
            let ip = row.get("ip").trim();
            let mac = row.get("mac").trim();
            ensure!(
                !ip.is_empty() || !mac.is_empty(),
                "Brak IP i MAC w sekcji {}.",
                row.section
            );
            if !ip.is_empty() {
                let addr = ip.parse::<IpAddr>().context("Nieprawidłowy adres IP.")?;
                ensure!(
                    !addr.is_multicast() && !addr.is_unspecified(),
                    "Nieprawidłowy adres hosta."
                );
            }
            if !mac.is_empty() {
                ensure!(oui::mac(mac).is_some(), "Nieprawidłowy adres MAC.")
            }
            if !seen.insert((row.domain.clone(), row.data.clone(), time)) {
                continue;
            }
            let host_id = Uuid::new_v4();
            let source = if capture {
                Source::Capture
            } else if row.section == "arp" {
                Source::Arp
            } else {
                Source::Dhcp
            };
            for (key, col) in [
                (Ip, "ip"),
                (Mac, "mac"),
                (Name, "name"),
                (Vendor, "vendor"),
                (Model, "model"),
                (Firmware, "firmware"),
                (Serial, "serial"),
                (Os, "os"),
                (Vlan, "vlan"),
                (Gateway, "gateway"),
                (RoutedVia, "routed_via"),
                (Prefix, "prefix"),
                (Segment, "segment"),
                (Protocol, "protocol_name"),
            ] {
                let value = if key == Segment {
                    &row.domain
                } else {
                    row.get(col)
                }
                .trim();
                if value.is_empty() {
                    continue;
                }
                ensure!(value.len() <= 1024, "Za długa wartość w kolumnie {col}.");
                let value = match key {
                    Mac => oui::format_mac(oui::mac(value).context("Nieprawidłowy MAC.")?),
                    Ip | Gateway | RoutedVia => value.parse::<IpAddr>()?.to_string(),
                    Prefix => value.parse::<ipnet::IpNet>()?.trunc().to_string(),
                    _ => value.into(),
                };
                scan.observations.push(Observation {
                    host_id,
                    source,
                    key,
                    value,
                    at: time,
                });
            }
            if !row.get("port").is_empty() {
                let port = row.get("port").parse::<u16>()?;
                let proto = row.get("proto").to_ascii_lowercase();
                ensure!(
                    port > 0 && matches!(proto.as_str(), "tcp" | "udp"),
                    "Sprawdź port i protokół."
                );
                let state = match row.get("state") {
                    "open" => PortState::Open,
                    "closed" => PortState::Closed,
                    "filtered" => PortState::Filtered,
                    "open_or_filtered" | "open|filtered" if proto == "udp" => {
                        PortState::OpenOrFiltered
                    }
                    _ => bail!("Brak poprawnego stanu portu."),
                };
                scan.services.push(Service {
                    host_id,
                    port,
                    proto,
                    state,
                    name: row.get("service").into(),
                    banner: row.get("banner").chars().take(512).collect(),
                    at: time,
                });
            }
        } else {
            ensure!(
                SECTIONS.contains(&row.section.as_str()),
                "Nieobsługiwana sekcja."
            );
            if row.section == "fdb" {
                let mac = oui::mac(row.get("mac")).context("Niepoprawny MAC w FDB.")?;
                row.data.insert("mac".into(), oui::format_mac(mac));
            }
            reg.records.insert(row.id, row);
        }
    }
    if let Some(time) = reg.records.values().map(|r| r.at).max() {
        from_switches(&mut scan, &reg, time);
    }
    ensure!(
        !scan.observations.is_empty() || !reg.records.is_empty(),
        "Brak danych do importu."
    );
    scan.imports.push(Import {
        id: Uuid::new_v4(),
        name: name.into(),
        kind: ext,
        sha256: format!("{:x}", Sha256::digest(bytes)),
        imported: at,
    });
    scan.finished = Some(now().max(at));
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{classify::Review, correlate::correlate};
    fn csv(raw: &str) -> Result<Scan> {
        parse("data.csv", raw.as_bytes(), "arp", &AtomicBool::new(false))
    }
    #[test]
    fn xlsx_sections_form_one_import() -> Result<()> {
        let mut book = rust_xlsxwriter::Workbook::new();
        for (i, key) in ["arp", "dhcp"].iter().enumerate() {
            let sheet = book.add_worksheet();
            sheet.set_name(*key)?;
            sheet.write_string(0, 0, "ip")?;
            sheet.write_string(1, 0, format!("192.0.2.{}", i + 1))?;
        }
        let bytes = book.save_to_buffer()?;
        let scan = parse("export.xlsx", &bytes, "arp", &Default::default())?;
        assert_eq!(scan.imports.len(), 1);
        assert_eq!(scan.observations.len(), 2);
        Ok(())
    }

    #[test]
    fn supported_tables_are_explicit_and_never_promote_missing_states() -> Result<()> {
        let r = correlate(
            csv(
                "section;IP;MAC;HostName;prefix;port;proto;state;service\ndhcp;192.0.2.4;00-11-22-33-44-55;PLC;192.0.2.0/28;102;tcp;open;S7",
            )?,
            &[],
            &[],
        );
        assert_eq!(r.scan.status, ScanStatus::Import);
        assert_eq!(r.hosts[0].class, HostClass::Ot);
        assert_eq!(r.scan.imports[0].sha256.len(), 64);
        assert!(csv("section,ip\nother,192.0.2.1").is_err());
        assert!(csv("ip,port\n192.0.2.1,502").is_err());
        assert!(csv("ip,IPAddress\n192.0.2.1,192.0.2.2").is_err());
        assert!(parse("a.xml", b"", "arp", &AtomicBool::new(false)).is_err());
        assert!(parse("a.csv", b"ip\n192.0.2.2", "arp", &AtomicBool::new(true)).is_err());
        Ok(())
    }
    #[test]
    fn one_file_can_include_switch_data_and_address_bindings() -> Result<()> {
        let scan = csv(
            "section,from,to,port_a,port_b,ttl,device,port,mac,ip,vlan,state\nlldp,A,B,1,2,120,,,,,,\nlldp,B,A,2,1,120,,,,,,\nfdb,,,,,,B,3,00:11:22:33:44:55,,10,learned\narp,,,,,,,,00:11:22:33:44:55,192.0.2.1,10,",
        )?;
        let r: Review = correlate(scan, &[], &[]);
        assert_eq!(r.hosts.len(), 3);
        assert!(
            r.scan
                .links
                .iter()
                .any(|l| l.kind == LinkKind::Lldp && l.confidence == Confidence::Confirmed)
        );
        assert!(
            r.scan
                .links
                .iter()
                .any(|l| l.kind == LinkKind::Fdb && l.confidence != Confidence::Confirmed)
        );
        Ok(())
    }
}
