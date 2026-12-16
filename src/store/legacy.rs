//! Read only validated, already-decoded records from the current 1.x register.
//! No external files referenced by the project are opened.
use super::{Store, connect, version};
use crate::{domain as old, model::*, storage, system};
use anyhow::{Result, bail, ensure};
use rusqlite::OpenFlags;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, fs, io, os::windows::fs::OpenOptionsExt, path::Path};
use uuid::Uuid;

#[derive(Debug)]
pub struct LegacyProject {
    encrypted: bool,
}

impl LegacyProject {
    pub fn can_import(&self) -> bool {
        !self.encrypted
    }
}

impl fmt::Display for LegacyProject {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(if self.encrypted {
            "To zaszyfrowany projekt Nexora 1.x. Otwórz go w wersji archiwalnej."
        } else {
            "To projekt Nexora 1.x. Otwórz go w wersji archiwalnej albo zaimportuj hosty"
        })
    }
}

impl std::error::Error for LegacyProject {}

pub(super) fn inspect(path: &Path) -> Result<LegacyProject> {
    // P63 sets meta.version=2 and leaves PRAGMA user_version at its default (0).
    let header = storage::inspect(path)?;
    ensure!(
        header.schema == 2,
        "Nieobsługiwany schemat projektu Nexora 1.x."
    );
    Ok(LegacyProject {
        encrypted: header.encrypted,
    })
}

impl Store {
    pub fn import_legacy(&mut self, path: &Path) -> Result<Uuid> {
        self.ensure_writable()?;
        system::check_local_input(path)?;
        // Keep the source stable between header inspection, validation and hashing.
        let mut file = fs::OpenOptions::new()
            .read(true)
            .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
            .open(path)?;
        let db = connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        ensure!(
            matches!(version(&db)?, 0 | 2),
            "Oczekiwano projektu Nexora 1.x."
        );
        drop(db);
        let legacy = inspect(path)?;
        if !legacy.can_import() {
            return Err(legacy.into());
        }
        let input = storage::load_key(path, storage::Key::default())?;
        ensure!(
            input.purpose == storage::Purpose::Project && !input.migrated,
            "Wybierz pełny projekt Nexora 1.x."
        );
        let now = old::now();
        let mut scan = Scan::new(now, ScanStatus::Import);
        let mut hasher = Sha256::new();
        io::copy(&mut file, &mut hasher)?;
        scan.imports.push(Import {
            id: Uuid::new_v4(),
            name: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            kind: "Nexora 1.x".into(),
            sha256: format!("{:x}", hasher.finalize()),
            imported: now,
        });
        let hosts = convert(&input.project.data, &mut scan)?;
        ensure!(
            !hosts.is_empty(),
            "Projekt nie zawiera hostów do zaimportowania."
        );
        scan.finished = Some(old::now().max(now));
        self.save_scan(&scan, &hosts)?;
        Ok(scan.id)
    }
}

fn convert(reg: &old::Register, scan: &mut Scan) -> Result<Vec<Host>> {
    use ObservationKey as K;
    let mut hosts = BTreeMap::new();
    for source in reg.sources.values().filter(|s| s.kind == "Nmap XML") {
        scan.imports.push(Import {
            id: Uuid::new_v4(),
            name: source.name.clone(),
            kind: source.kind.clone(),
            sha256: source.sha256.clone(),
            imported: source.imported,
        });
        for h in &source.hosts {
            let at = [h.at, source.observed, source.imported]
                .into_iter()
                .find(|t| *t > 0)
                .unwrap_or(0);
            let host = hosts.entry(h.id).or_insert_with(|| Host::new(h.id, at));
            host.first_seen = host.first_seen.min(at);
            host.last_seen = host.last_seen.max(at);
            let mut add = |key, value: &str| {
                if !value.is_empty() {
                    scan.observations.push(Observation {
                        host_id: h.id,
                        source: Source::LegacyXml,
                        key,
                        value: value.into(),
                        at,
                    });
                }
            };
            for (kind, addr) in &h.addresses {
                match kind.as_str() {
                    "ipv4" | "ipv6" => add(K::Ip, addr),
                    "mac" => add(K::Mac, addr),
                    _ => {}
                }
            }
            for name in &h.names {
                add(K::Name, name);
            }
            for os in &h.os {
                add(K::Os, os);
            }
            add(K::Vendor, &h.vendor);
            for port in &h.ports {
                let state = match port.state.as_str() {
                    "open" => PortState::Open,
                    "closed" => PortState::Closed,
                    "filtered" => PortState::Filtered,
                    "open|filtered" => PortState::OpenOrFiltered,
                    _ => bail!(
                        "Nie można bezstratnie przenieść stanu portu {}.",
                        port.number
                    ),
                };
                scan.services.push(Service {
                    host_id: h.id,
                    proto: port.protocol.clone(),
                    port: port.number,
                    state,
                    name: port.service.clone(),
                    banner: String::new(),
                    at,
                });
            }
        }
    }

    for asset in reg.assets.values().filter(|a| a.lifecycle == "observed") {
        let from_xml = hosts.contains_key(&asset.id);
        let host = hosts
            .entry(asset.id)
            .or_insert_with(|| Host::new(asset.id, asset.updated));
        let manual = |key| old::field(&asset.data, key).to_owned();
        host.label = manual("name");
        host.role = manual("role");
        host.location = manual("location");
        host.note = manual("note");
        for (field, key) in [
            ("ip", K::Ip),
            ("mac", K::Mac),
            ("name", K::Name),
            ("names", K::Name),
            ("vendor", K::Vendor),
            ("nic_vendor", K::Vendor),
            ("model", K::Model),
            ("firmware", K::Firmware),
            ("serial", K::Serial),
            ("os", K::Os),
            ("vlan", K::Vlan),
        ] {
            let mut add = |value: &str, at| {
                if value.is_empty() {
                    return;
                }
                let mut record = |s: &str| {
                    scan.observations.push(Observation {
                        host_id: asset.id,
                        source: Source::LegacyAsset,
                        key,
                        value: s.into(),
                        at,
                    });
                };
                if matches!(field, "ip" | "mac" | "names" | "vlan") {
                    old::split(value).for_each(record);
                } else {
                    record(value)
                }
            };
            if field != "name" {
                add(old::field(&asset.data, field), asset.updated);
            }
            for item in asset.observations.get(field).into_iter().flatten() {
                // attach_xml mirrored these values into an asset under the same UUID.
                if from_xml
                    && reg
                        .sources
                        .get(&item.source)
                        .is_some_and(|s| s.kind == "Nmap XML")
                    && matches!(field, "name" | "names" | "ip" | "mac" | "nic_vendor" | "os")
                {
                    continue;
                }
                if reg
                    .sources
                    .get(&item.source)
                    .is_some_and(|s| s.kind != "Nmap XML")
                {
                    continue;
                }
                add(&item.value, item.at);
                host.first_seen = host.first_seen.min(item.at);
                host.last_seen = host.last_seen.max(item.at);
            }
        }
    }
    Ok(hosts.into_values().collect())
}
