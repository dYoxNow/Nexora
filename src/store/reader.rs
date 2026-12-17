//! Restricted schema-2 reader. Only verified unencrypted project records reach conversion.
use crate::{domain::*, system};
use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use rusqlite::{Connection, OpenFlags, config::DbConfig, limits::Limit, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
    time::{Duration, Instant},
};

const APP_ID: i64 = 0x4e585231;
const MAX_FILE: u64 = 1024 * 1024 * 1024;
const MAX_BLOCK: usize = 160 * 1024 * 1024;
const MAX_TOTAL: usize = 1024 * 1024 * 1024;
const MAX_PARTS: usize = 250_000;
const MAX_INDEX: usize = 96 * 1024 * 1024;
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Purpose {
    #[default]
    Project,
    Selection,
    Anonymous,
}
#[derive(Serialize, Deserialize, Clone)]
struct Item {
    kind: String,
    id: String,
    digest: String,
    #[serde(default)]
    stored: String,
    len: usize,
    domain: String,
}
#[derive(Serialize, Deserialize)]
struct Manifest {
    schema: u32,
    purpose: Purpose,
    project: Id,
    revision: u64,
    site: String,
    items: Vec<Item>,
}
#[derive(Clone, Debug)]
pub struct Header {
    pub encrypted: bool,
    pub schema: u32,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Project {
    schema: u32,
    id: Id,
    revision: u64,
    site: String,
    name: String,
    data: Register,
    map: MapState,
    #[serde(skip)]
    snapshots: Vec<Snapshot>,
    #[serde(skip)]
    blobs: BTreeMap<String, u64>,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Snapshot {
    id: Id,
    number: u32,
    map: MapState,
    register: Register,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct MapState {
    pins: IdMap<[f32; 2]>,
}

fn connect(path: &Path) -> Result<Connection> {
    ensure!(
        !system::is_remote(path),
        "Skopiuj zamknięty plik projektu na lokalny nośnik. Sesja SQLite przez udział sieciowy jest wyłączona."
    );
    let m = fs::symlink_metadata(path).context("Projekt nie jest dostępny. Sprawdź nośnik.")?;
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    ensure!(
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "Otwórz zwykły lokalny plik projektu."
    );
    ensure!(m.len() > 0, "Pusty plik projektu.");
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        ensure!(
            !Path::new(&name).try_exists()?,
            "Otwórz zamknięty projekt 1.x bez plików pomocniczych."
        );
    }
    ensure!(
        m.is_file() && !m.is_symlink() && m.len() <= MAX_FILE,
        "Niepoprawny typ lub rozmiar projektu."
    );
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY;
    let mut db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_millis(1050))?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, (MAX_BLOCK + 4096) as i32)?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 16384)?;
    db.set_limit(Limit::SQLITE_LIMIT_COLUMN, 128)?;
    let start = Instant::now();
    db.progress_handler(
        20000,
        Some(move || start.elapsed() > Duration::from_secs(120)),
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=ON; PRAGMA mmap_size=0;")?;
    if m.len() > 0 {
        ensure!(
            db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? == APP_ID,
            "Plik nie ma nagłówka projektu."
        );
        ensure!(db.query_row("SELECT count(*) FROM sqlite_schema WHERE type IN ('trigger','view') OR sql LIKE 'CREATE VIRTUAL%'",[],|r|r.get::<_,i64>(0))?==0,"Niedozwolony schemat pliku.");
        ensure!(
            db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))? == "delete",
            "Niezamknięty dziennik bazy. Użyj spójnej kopii."
        );
    }
    Ok(db)
}
fn integrity(db: &Connection) -> Result<()> {
    let res: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    ensure!(res == "ok", "Uszkodzony projekt. Użyj kopii odzyskiwania.");
    Ok(())
}
fn decompress(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    ensure!(limit <= MAX_BLOCK, "Przekroczono limit odczytu.");
    let mut out = Vec::new();
    let mut reader = ZlibDecoder::new(data).take(limit as u64 + 1);
    reader.read_to_end(&mut out)?;
    ensure!(out.len() <= limit, "Przekroczono rozmiar po dekompresji.");
    Ok(out)
}
pub fn inspect(path: &Path) -> Result<Header> {
    let db = connect(path)?;
    let (version, salt): (u32, i64) =
        db.query_row("SELECT version,length(salt) FROM meta WHERE k=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    ensure!(
        version <= SCHEMA && matches!(salt, 0 | 16),
        "Nieobsługiwana wersja lub nagłówek."
    );
    Ok(Header {
        schema: version,
        encrypted: salt != 0,
    })
}
fn head(db: &Connection) -> Result<Manifest> {
    let (ver, salt, digest, b): (u32, Vec<u8>, String, Vec<u8>) = db.query_row(
        "SELECT version,salt,digest,payload FROM meta WHERE k=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(
        ver == SCHEMA && salt.is_empty(),
        "Wymagany jest niezaszyfrowany projekt 1.x."
    );
    ensure!(hash(&b) == digest, "Błędna suma zapisanego manifestu.");
    let m: Manifest = serde_json::from_slice(&decompress(&b, MAX_INDEX)?)?;
    ensure!(
        m.schema == ver && m.project != Id::nil() && m.items.len() <= MAX_PARTS,
        "Niespójny manifest."
    );
    let mut seen = BTreeSet::new();
    let mut size = 0usize;
    for i in &m.items {
        ensure!(
            i.len <= MAX_BLOCK
                && i.digest.len() == 64
                && (i.stored.len() == 64)
                && seen.insert((&i.kind, &i.id)),
            "Błędny rozmiar, suma lub powtórzenie pozycji."
        );
        size = size.saturating_add(i.len);
        ensure!(size <= MAX_TOTAL, "Rozpakowane dane przekraczają 1 GiB.");
    }
    Ok(m)
}
fn index(kind: &str, id: &str) -> String {
    let mut dig = Sha256::new();
    dig.update(kind.as_bytes());
    dig.update([0]);
    dig.update((id.len() as u64).to_le_bytes());
    dig.update(id.as_bytes());
    format!("{:x}", dig.finalize())
}
fn packed(kind: &str, len: usize) -> bool {
    kind != "blob" && (!matches!(kind, "asset" | "record") || len >= 8192)
}
pub(super) fn load(path: &Path) -> Result<Register> {
    let connection = connect(path)?;
    let tx = connection.unchecked_transaction()?;
    let db = &tx;
    let started = Instant::now();
    integrity(db)?;
    let m = head(db)?;
    ensure!(
        m.purpose == Purpose::Project,
        "Wybierz pełny projekt Nexora 1.x."
    );
    let count: i64 = db.query_row("SELECT count(*) FROM item", [], |r| r.get(0))?;
    ensure!(
        count == m.items.len() as i64,
        "Liczba rekordów nie odpowiada manifestowi."
    );
    let site = index("site", &m.project.to_string());
    let mut q = db.prepare("SELECT body FROM item WHERE k=?1 AND site=?2 AND domain=?3")?;
    let mut project = None;
    let mut assets = IdMap::new();
    let mut records = IdMap::new();
    let mut snapshots = Vec::new();
    let mut blobs = BTreeMap::new();
    for i in &m.items {
        ensure!(
            started.elapsed() < Duration::from_secs(150),
            "Przekroczono czas odczytu projektu."
        );
        let k = index(&i.kind, &i.id);
        let b: Vec<u8> = q.query_row(params![k, site, index("domain", &i.domain)], |r| r.get(0))?;
        ensure!(hash(&b) == i.stored, "Zmieniony zapis pozycji pakietu.");
        let mut data = b;
        if packed(&i.kind, i.len) {
            data = decompress(&data, i.len)?
        }
        ensure!(
            data.len() == i.len && hash(&data) == i.digest,
            "Zmieniony lub brakujący element pakietu."
        );
        match i.kind.as_str() {
            "project" => {
                ensure!(
                    project.is_none() && i.id == m.project.to_string(),
                    "Błędny identyfikator projektu."
                );
                project = Some(serde_json::from_slice::<Project>(&data)?)
            }
            "asset" => {
                let v = serde_json::from_slice::<Asset>(&data)?;
                ensure!(
                    v.id.to_string() == i.id && v.domain == i.domain,
                    "Niezgodny identyfikator aktywa."
                );
                assets.insert(v.id, v);
            }
            "record" => {
                let v = serde_json::from_slice::<Record>(&data)?;
                ensure!(
                    v.id.to_string() == i.id && v.domain == i.domain,
                    "Niezgodny identyfikator rekordu."
                );
                records.insert(v.id, v);
            }
            "snapshot" => {
                let v = serde_json::from_slice::<Snapshot>(&data)?;
                ensure!(
                    v.id.to_string() == i.id,
                    "Błędny identyfikator przeglądu 1.x."
                );
                snapshots.push(v);
            }
            "blob" => {
                ensure!(i.id == i.digest, "Suma załącznika różni się od nazwy.");
                blobs.insert(i.id.clone(), data.len() as u64);
            }
            _ => bail!("Nieznany typ danych."),
        }
    }
    let mut p = project.context("Brak projektu w pakiecie.")?;
    ensure!(
        p.schema == m.schema && p.id == m.project && p.revision == m.revision && p.site == m.site,
        "Niespójne dane główne."
    );
    p.data.assets = assets;
    p.data.records = records;
    p.snapshots = snapshots;
    p.blobs = blobs;
    validate(&p)?;
    Ok(p.data)
}
fn validate(p: &Project) -> Result<()> {
    ensure!(
        !p.id.is_nil() && !p.name.trim().is_empty() && p.name.len() <= 2048 && p.schema == SCHEMA,
        "Nieprawidłowa tożsamość projektu."
    );
    let valid_map = |m: &MapState| {
        m.pins
            .values()
            .flatten()
            .all(|n| n.is_finite() && n.abs() < 1e7)
    };
    ensure!(valid_map(&p.map), "Nieprawidłowe współrzędne.");
    let check = |reg: &Register| -> Result<()> {
        ensure!(
            reg.assets.keys().all(|id| !reg.records.contains_key(id)
                && !reg.files.contains_key(id)
                && !reg.sources.contains_key(id))
                && reg
                    .records
                    .keys()
                    .all(|id| !reg.files.contains_key(id) && !reg.sources.contains_key(id))
                && reg.files.keys().all(|id| !reg.sources.contains_key(id)),
            "Ten sam UUID wskazuje różne typy pozycji w rejestrze."
        );
        if let Some(logo) = reg.org.get("logo") {
            ensure!(p.blobs.contains_key(logo), "Brak dołączonego pliku logo.");
        }
        for (id, a) in &reg.assets {
            ensure!(
                *id == a.id
                    && a.rev < u64::MAX
                    && !id.is_nil()
                    && a.attachments.iter().all(|id| reg.files.contains_key(id))
                    && a.links
                        .iter()
                        .all(|id| reg.assets.contains_key(id) || reg.records.contains_key(id)),
                "Niespójne powiązanie aktywa."
            );
        }
        for (id, r) in &reg.records {
            ensure!(
                *id == r.id
                    && r.revision < u64::MAX
                    && !id.is_nil()
                    && r.asset.is_none_or(|id| reg.assets.contains_key(&id))
                    && r.source.is_none_or(|id| reg.sources.contains_key(&id)),
                "Brak źródła lub aktywa rekordu."
            );
            ensure!(
                r.refs.iter().all(|id| reg.assets.contains_key(id)
                    || reg.records.contains_key(id)
                    || reg.files.contains_key(id)
                    || reg.sources.contains_key(id)),
                "Niepełne zależności rekordu."
            );
        }
        for (id, f) in &reg.files {
            ensure!(
                !f.restricted
                    && *id == f.id
                    && !id.is_nil()
                    && !f.name.contains(['\\', '/', '\0'])
                    && f.name != ".."
                    && f.name != ".",
                "Niedozwolona nazwa załącznika."
            );
            ensure!(
                !f.external.is_empty() || p.blobs.get(&f.digest).is_some_and(|b| *b == f.bytes),
                "Brak załącznika lub błędny rozmiar."
            );
        }
        for (id, s) in &reg.sources {
            ensure!(*id == s.id && !id.is_nil(), "Błędne źródło.")
        }
        Ok(())
    };
    check(&p.data)?;
    let in_register = |id: &Id| {
        p.data.assets.contains_key(id)
            || p.data.records.contains_key(id)
            || p.data.files.contains_key(id)
            || p.data.sources.contains_key(id)
    };
    let mut ids = Ids::new();
    for s in &p.snapshots {
        ensure!(
            !s.id.is_nil()
                && !in_register(&s.id)
                && ids.insert(s.id)
                && valid_map(&s.map)
                && s.number < u32::MAX,
            "Powtórzony przegląd 1.x lub błędny układ."
        );
        check(&s.register)?;
    }
    Ok(())
}
