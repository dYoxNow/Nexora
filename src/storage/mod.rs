//! Single-writer portable store. The SQLite schema carries opaque records. Protected
//! files never pass plaintext to SQLite, including journals and backup pages.
mod crypto;
pub(crate) mod failure;
mod recover;
pub(crate) mod trial;
pub use crypto::Key;
pub(crate) use crypto::{MAX_PASSWORD_BYTES, MIN_NEW_PASSWORD_CHARS};
pub mod exchange;
pub mod settings;
use crate::{domain::*, system};
use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use rusqlite::{
    Connection, OpenFlags, TransactionBehavior, config::DbConfig, limits::Limit, params,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const APP_ID: i64 = 0x4e585231;
const MAX_FILE: u64 = 1024 * 1024 * 1024;
const MAX_BLOCK: usize = 160 * 1024 * 1024;
const MAX_TOTAL: usize = 1024 * 1024 * 1024;
const MAX_PARTS: usize = 250_000;
const MAX_INDEX: usize = 96 * 1024 * 1024;
const ROOT: &str = "project-manifest/1";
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
pub struct Loaded {
    pub project: Project,
    pub key: Key,
    pub purpose: Purpose,
    pub migrated: bool,
    pub recovered: bool,
    seal: String,
}
#[derive(Clone, Debug, Default)]
pub struct Saved {
    pub changed: usize,
    pub bytes: u64,
    pub revision: u64,
    seal: String,
}
#[derive(Clone, Debug)]
pub struct Header {
    pub encrypted: bool,
    pub schema: u32,
}
fn connect(path: &Path, write: bool) -> Result<Connection> {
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
    if m.len() > 0 {
        recover::check_companions(path)?;
    } else {
        ensure!(write, "Pusty plik projektu.");
    }
    ensure!(
        m.is_file() && !m.is_symlink() && m.len() <= MAX_FILE,
        "Niepoprawny typ lub rozmiar projektu."
    );
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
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
    if write {
        db.execute_batch(
            "PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA max_page_count=262144;",
        )?
    }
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
fn schema(db: &Connection) -> Result<()> {
    db.pragma_update(None, "application_id", APP_ID)?;
    db.execute_batch("PRAGMA journal_mode=DELETE;
        CREATE TABLE meta (k INTEGER PRIMARY KEY CHECK(k=1), version INTEGER NOT NULL, salt BLOB NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL);
        CREATE TABLE item (k TEXT PRIMARY KEY, site TEXT NOT NULL, domain TEXT NOT NULL, body BLOB NOT NULL) WITHOUT ROWID;
        CREATE INDEX scope_lookup ON item(site,domain,k);")?;
    Ok(())
}
fn compress(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(data.len() <= MAX_BLOCK, "Rekord przekracza limit.");
    let mut f = ZlibEncoder::new(Vec::new(), Compression::fast());
    f.write_all(data)?;
    Ok(Zeroizing::new(f.finish()?))
}
fn decompress(data: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(limit <= MAX_BLOCK, "Przekroczono limit odczytu.");
    let mut out = Zeroizing::new(Vec::new());
    let mut reader = ZlibDecoder::new(data).take(limit as u64 + 1);
    reader.read_to_end(&mut out)?;
    ensure!(out.len() <= limit, "Przekroczono rozmiar po dekompresji.");
    Ok(out)
}
pub fn inspect(path: &Path) -> Result<Header> {
    let source = recover::Input::prepare(path)?;
    let db = connect(&source.path, false)?;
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
fn head(db: &Connection, key: &Key) -> Result<Manifest> {
    let (ver, salt, digest, b): (u32, Vec<u8>, String, Vec<u8>) = db.query_row(
        "SELECT version,salt,digest,payload FROM meta WHERE k=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(
        ver <= SCHEMA && salt == key.salt(),
        "Niewłaściwa wersja lub klucz projektu."
    );
    if ver >= 2 {
        ensure!(hash(&b) == digest, "Błędna suma zapisanego manifestu.");
    }
    let plain = key.open(ROOT, b)?;
    if ver < 2 {
        ensure!(hash(&*plain) == digest, "Błędna suma manifestu.");
    }
    let m: Manifest = serde_json::from_slice(&decompress(&plain, MAX_INDEX)?)?;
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
                && (ver < 2 || i.stored.len() == 64)
                && seen.insert((&i.kind, &i.id)),
            "Błędny rozmiar, suma lub powtórzenie pozycji."
        );
        size = size.saturating_add(i.len);
        ensure!(size <= MAX_TOTAL, "Rozpakowane dane przekraczają 1 GiB.");
    }
    Ok(m)
}
fn index(key: &Key, kind: &str, id: &str) -> Result<String> {
    key.tag(kind, id.as_bytes())
}
fn context(id: &str, digest: &str) -> String {
    format!("item/1/{id}/{digest}")
}
struct Pack<'a> {
    key: &'a Key,
    db: &'a Connection,
    manifest: Manifest,
    previous: BTreeMap<String, Item>,
    site: String,
    changed: usize,
    total: usize,
}
impl Pack<'_> {
    fn add(&mut self, kind: &str, id: &str, domain: &str, data: &[u8]) -> Result<()> {
        ensure!(
            data.len() <= MAX_BLOCK && self.manifest.items.len() < MAX_PARTS,
            "Za duża pozycja lub zbyt wiele rekordów."
        );
        self.total = self
            .total
            .checked_add(data.len())
            .context("Limit rozmiaru projektu.")?;
        ensure!(
            self.total <= MAX_TOTAL,
            "Projekt po odczycie przekroczyłby 1 GiB."
        );
        let digest = if kind == "blob" {
            id.to_owned()
        } else {
            hash(data)
        };
        let k = index(self.key, kind, id)?;
        let stored = if let Some(part) = self.previous.remove(&k)
            && part.digest == digest
            && part.domain == domain
            && part.len == data.len()
        {
            part.stored
        } else {
            let payload = if !packed(kind, data.len()) {
                self.key.seal(&context(&k, &digest), data)?
            } else {
                self.key.seal(&context(&k, &digest), &compress(data)?)?
            };
            let domain_idx = index(self.key, "domain", domain)?;
            self.db.execute("INSERT INTO item(k,site,domain,body) VALUES(?1,?2,?3,?4) ON CONFLICT(k) DO UPDATE SET body=excluded.body,site=excluded.site,domain=excluded.domain",params![k,self.site,domain_idx,payload])?;
            self.changed += 1;
            hash(&payload)
        };
        self.manifest.items.push(Item {
            stored,
            kind: kind.into(),
            id: id.into(),
            domain: domain.into(),
            digest,
            len: data.len(),
        });
        Ok(())
    }
    fn json(&mut self, kind: &str, id: Id, domain: &str, data: &impl Serialize) -> Result<()> {
        self.add(
            kind,
            &id.to_string(),
            domain,
            &Zeroizing::new(serde_json::to_vec(data)?),
        )
    }
}
fn packed(kind: &str, len: usize) -> bool {
    kind != "blob" && (!matches!(kind, "asset" | "record") || len >= 8192)
}
/// Check in the same IMMEDIATE transaction, in physical key order. No
/// re-encryption or decompression of unchanged attachments is required.
fn check_stored_items(
    db: &Connection,
    key: &Key,
    project: Id,
    expected: &BTreeMap<String, Item>,
) -> Result<()> {
    let site = index(key, "site", &project.to_string())?;
    let mut q = db.prepare("SELECT k,site,domain,body FROM item ORDER BY k")?;
    let mut rows = q.query([])?;
    for (name, i) in expected {
        let r = rows
            .next()?
            .context("Brakuje danych w projekcie. Otwórz ostatnią poprawną kopię.")?;
        ensure!(
            r.get_ref(0)?.as_str()? == name
                && r.get_ref(1)?.as_str()? == site
                && r.get_ref(2)?.as_str()? == index(key, "domain", &i.domain)?
                && hash(r.get_ref(3)?.as_blob()?) == i.stored,
            "Zmieniona lub uszkodzona pozycja w pliku. Zapisz bieżący projekt w innym folderze."
        );
    }
    ensure!(
        rows.next()?.is_none(),
        "W pliku znaleziono pozycje spoza manifestu."
    );
    Ok(())
}
fn manifest_seal(db: &Connection) -> Result<String> {
    Ok(db.query_row(
        "SELECT digest FROM meta WHERE k=1 AND length(digest)=64",
        [],
        |r| r.get(0),
    )?)
}
fn store_db(
    db: &mut Connection,
    p: &Project,
    key: &Key,
    expected: Option<u64>,
    purpose: Purpose,
    seal: Option<&str>,
) -> Result<Saved> {
    ensure!(
        p.schema == SCHEMA && !p.id.is_nil(),
        "Błędna wersja projektu."
    );
    ensure!(
        p.data.assets.len() + p.data.records.len() < MAX_PARTS,
        "Limit aktywów i wpisów."
    );
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .context("Projekt jest zajęty lub nośnik niedostępny.")?;
    let mut previous = BTreeMap::new();
    if let Some(rev) = expected {
        let old = head(&tx, key)?;
        if let Some(seal) = seal {
            ensure!(
                seal == manifest_seal(&tx)?,
                "Nadpisanie innej kopii zablokowane. Otwarty plik został zastąpiony lub zmieniony w drugiej sesji. Zapisz w nowym folderze."
            );
        }
        ensure!(
            old.schema == SCHEMA
                && old.project == p.id
                && old.purpose == purpose
                && old.revision == rev
                && p.revision >= rev,
            "Plik na dysku zmienił się. Porównaj rewizje lub zapisz w innym folderze."
        );
        for i in old.items {
            previous.insert(index(key, &i.kind, &i.id)?, i);
        }
        check_stored_items(&tx, key, p.id, &previous)?;
    }
    let mut info = p.clone();
    info.snapshots.clear();
    info.blobs.clear();
    info.data = Arc::new(Register {
        sources: p.data.sources.clone(),
        files: p.data.files.clone(),
        org: p.data.org.clone(),
        ..Register::default()
    });
    let mut package = Pack {
        key,
        db: &tx,
        manifest: Manifest {
            schema: SCHEMA,
            purpose,
            project: p.id,
            revision: p.revision,
            site: p.site.clone(),
            items: Vec::new(),
        },
        previous,
        site: index(key, "site", &p.id.to_string())?,
        changed: 0,
        total: 0,
    };
    package.json("project", p.id, "", &info)?;
    for a in p.data.assets.values() {
        package.json("asset", a.id, &a.domain, a)?
    }
    for r in p.data.records.values() {
        package.json("record", r.id, &r.domain, r)?
    }
    for s in &p.snapshots {
        package.json("snapshot", s.id, "", s)?
    }
    for (sha, b) in &p.blobs {
        ensure!(
            hash(b.as_slice()) == *sha,
            "Zmiana danych załącznika w trakcie edycji."
        );
        package.add("blob", sha, "", b)?
    }
    let changed = package.changed + package.previous.len();
    for k in package.previous.keys() {
        tx.execute("DELETE FROM item WHERE k=?1", [k])?;
    }
    if changed == 0 && expected == Some(p.revision) {
        let seal = manifest_seal(&tx)?;
        tx.commit()?;
        return Ok(Saved {
            changed,
            bytes: 0,
            revision: p.revision,
            seal,
        });
    }
    let raw = Zeroizing::new(serde_json::to_vec(&package.manifest)?);
    ensure!(
        raw.len() <= MAX_INDEX,
        "Za duży indeks. Zapisz mniejszy zakres dokumentacji."
    );
    let manifest = compress(&raw)?;
    let sealed = key.seal(ROOT, &manifest)?;
    let digest = hash(&sealed);
    tx.execute(
        "INSERT OR REPLACE INTO meta(k,version,salt,digest,payload) VALUES(1,?1,?2,?3,?4)",
        params![SCHEMA, key.salt(), digest, sealed],
    )?;
    tx.commit()?;
    Ok(Saved {
        seal: digest,
        changed,
        bytes: 0,
        revision: p.revision,
    })
}
fn temp(path: &Path) -> Result<PathBuf> {
    let parent = path.parent().context("Brak folderu docelowego.")?;
    ensure!(!system::is_remote(parent), "Wybierz folder lokalny.");
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(".{}.tmp", Id::new_v4().simple()));
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    Ok(temp)
}
pub fn atomic_bytes(path: &Path, b: &[u8], overwrite: bool) -> Result<()> {
    let tmp = temp(path)?;
    let operation = || -> Result<()> {
        let mut f = fs::OpenOptions::new().write(true).open(&tmp)?;
        f.write_all(b)?;
        f.sync_all()?;
        drop(f);
        system::replace(&tmp, path, overwrite)?;
        Ok(())
    };
    let res = operation();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
pub fn save(
    path: &Path,
    p: &Project,
    key: &Key,
    expected: Option<u64>,
    purpose: Purpose,
) -> Result<Saved> {
    save_checked(path, p, key, expected, purpose, None)
}
fn save_checked(
    path: &Path,
    p: &Project,
    key: &Key,
    expected: Option<u64>,
    purpose: Purpose,
    seal: Option<&str>,
) -> Result<Saved> {
    validate(p, false)?;
    ensure!(
        key.protected() || !has_restricted(p),
        "Zastrzeżone załączniki wymagają szyfrowania."
    );
    if expected.is_some() {
        ensure!(
            !recover::check_companions(path)?,
            "Zapis został przerwany. Otwórz projekt ponownie, aby odzyskać dane."
        );
        let mut db = connect(path, true)?;
        let mut s = store_db(&mut db, p, key, expected, purpose, seal)?;
        s.bytes = path.metadata()?.len();
        return Ok(s);
    }
    ensure!(
        !path.try_exists()?,
        "Taki plik już istnieje. Wybierz inną nazwę."
    );
    let tmp = temp(path)?;
    let operation = || -> Result<Saved> {
        let mut db = connect(&tmp, true)?;
        schema(&db)?;
        let mut s = store_db(&mut db, p, key, None, purpose, None)?;
        integrity(&db)?;
        drop(db);
        s.bytes = tmp.metadata()?.len();
        system::replace(&tmp, path, false)?;
        Ok(s)
    };
    let res = operation();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
pub fn backup(path: &Path, dest: &Path) -> Result<()> {
    ensure!(!dest.try_exists()?, "Kopia już istnieje.");
    let src = connect(path, false)?;
    integrity(&src)?;
    let tmp = temp(dest)?;
    let op = || -> Result<()> {
        src.backup(
            rusqlite::MAIN_DB,
            &tmp,
            None::<fn(rusqlite::backup::Progress)>,
        )?;
        let check = connect(&tmp, false)?;
        integrity(&check)?;
        drop(check);
        system::replace(&tmp, dest, false)?;
        Ok(())
    };
    let res = op();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
fn file_key(db: &Connection, pass: &str) -> Result<Key> {
    let (version, salt): (u32, Vec<u8>) = db.query_row(
        "SELECT version,salt FROM meta WHERE k=1 AND length(salt) IN (0,16)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure!(version <= SCHEMA, "Plik pochodzi z nowszej wersji.");
    Key::derive(pass, &salt, version < 2)
}
pub fn load(path: &Path, pass: &str) -> Result<Loaded> {
    let source = recover::Input::prepare(path)?;
    let db = connect(&source.path, false)?;
    // One read snapshot, including the header used for the password.
    let tx = db.unchecked_transaction()?;
    let key = file_key(&tx, pass)?;
    let mut result = read_db(&tx, key)?;
    result.recovered = source.recovered();
    tx.commit()?;
    if result.migrated && result.key.protected() {
        // The user may be migrating an older, short but valid password.
        // Generate a new salt even when the passphrase does not change.
        result.key = Key::renew(pass)?;
    }
    Ok(result)
}
pub fn load_key(path: &Path, key: Key) -> Result<Loaded> {
    let source = recover::Input::prepare(path)?;
    let db = connect(&source.path, false)?;
    let tx = db.unchecked_transaction()?;
    let mut result = read_db(&tx, key)?;
    result.recovered = source.recovered();
    tx.commit()?;
    Ok(result)
}
fn read_db(db: &Connection, key: Key) -> Result<Loaded> {
    let started = Instant::now();
    integrity(db)?;
    let m = head(db, &key)?;
    let count: i64 = db.query_row("SELECT count(*) FROM item", [], |r| r.get(0))?;
    ensure!(
        count == m.items.len() as i64,
        "Liczba rekordów nie odpowiada manifestowi."
    );
    let site = index(&key, "site", &m.project.to_string())?;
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
        let k = index(&key, &i.kind, &i.id)?;
        let b: Vec<u8> = q.query_row(params![k, site, index(&key, "domain", &i.domain)?], |r| {
            r.get(0)
        })?;
        ensure!(
            m.schema < 2 || hash(&b) == i.stored,
            "Zmieniony zapis pozycji pakietu."
        );
        let mut data = key.open(&context(&k, &i.digest), b)?;
        if packed(&i.kind, i.len) {
            data = decompress(&data, i.len)?
        }
        ensure!(
            data.len() == i.len && hash(&*data) == i.digest,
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
                ensure!(v.id.to_string() == i.id, "Błędny identyfikator migawki.");
                snapshots.push(Arc::new(v));
            }
            "blob" => {
                ensure!(i.id == i.digest, "Suma załącznika różni się od nazwy.");
                blobs.insert(i.id.clone(), Arc::new(std::mem::take(&mut *data)));
            }
            _ => bail!("Nieznany typ danych."),
        }
    }
    let mut p = project.context("Brak projektu w pakiecie.")?;
    ensure!(
        p.schema == m.schema && p.id == m.project && p.revision == m.revision && p.site == m.site,
        "Niespójne dane główne."
    );
    p.reg().assets = assets;
    p.reg().records = records;
    p.snapshots = snapshots;
    p.blobs = blobs;
    let migrated = migrate(&mut p)?;
    validate(&p, true)?;
    ensure!(
        key.protected() || !has_restricted(&p),
        "Zastrzeżone załączniki wymagają szyfrowania."
    );
    Ok(Loaded {
        recovered: false,
        seal: manifest_seal(db)?,
        project: p,
        key,
        purpose: m.purpose,
        migrated,
    })
}
pub fn migrate(p: &mut Project) -> Result<bool> {
    match p.schema {
        SCHEMA => Ok(false),
        1 => {
            p.schema = SCHEMA;
            Ok(true)
        }
        0 => {
            for a in p.reg().assets.values_mut() {
                a.rev = a.rev.max(1);
                if a.lifecycle.is_empty() {
                    a.lifecycle = "current".into()
                }
            }
            p.schema = SCHEMA;
            Ok(true)
        }
        _ => bail!("Nowsza wersja schematu. Otwórz projekt w zgodnej aplikacji."),
    }
}
fn has_restricted(p: &Project) -> bool {
    p.data.files.values().any(|f| f.restricted)
        || p.snapshots
            .iter()
            .any(|s| s.register.files.values().any(|f| f.restricted))
}
pub fn validate(p: &Project, deep: bool) -> Result<()> {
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
                *id == f.id
                    && !id.is_nil()
                    && !f.name.contains(['\\', '/', '\0'])
                    && f.name != ".."
                    && f.name != ".",
                "Niedozwolona nazwa załącznika."
            );
            ensure!(
                !f.external.is_empty()
                    || p.blobs
                        .get(&f.digest)
                        .is_some_and(|b| b.len() as u64 == f.bytes),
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
            "Powtórzona migawka lub błędny układ."
        );
        if deep {
            check(&s.register)?
        }
    }
    let mut reports = Ids::new();
    let mut editions = BTreeSet::new();
    for r in &p.reports {
        ensure!(
            !r.id.is_nil()
                && !in_register(&r.id)
                && !ids.contains(&r.id)
                && r.revision < u32::MAX
                && reports.insert(r.id)
                && editions.insert((r.snapshot, r.kind.as_str(), r.revision))
                && ids.contains(&r.snapshot)
                && p.blobs.contains_key(&r.model)
                && p.blobs.contains_key(&r.pdf),
            "Brak rewizji, migawki lub dokumentu PDF."
        );
    }
    if deep {
        pack::validate_history(p)?;
        for (sha, b) in &p.blobs {
            ensure!(&hash(b.as_slice()) == sha, "Niezgodny SHA-256 załącznika.")
        }
    }
    Ok(())
}

pub mod pack;
pub mod session;
