//! Machine-local state. Network tokens and passwords have no representation here.
use super::*;
use crate::domain::{Fields, Id};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SavePlan {
    pub folder: Option<PathBuf>,
    pub enabled: bool,
    pub interval: u32,
    pub recovery: u32,
    pub csv: bool,
    pub pdf: bool,
    pub package: bool,
}
impl Default for SavePlan {
    fn default() -> Self {
        Self {
            folder: None,
            enabled: true,
            interval: 4,
            recovery: 4,
            csv: false,
            pdf: false,
            package: false,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LocalProfile {
    pub drafts: IdMap<Draft>,
    #[serde(skip)]
    pub allow_elevation: bool,
    pub assigned: Vec<InputFile>,
    pub profile: Profile,
    pub selection: Option<Vec<String>>,
    /// Operator declarations for explicitly selected GUIDs, not client profiles.
    pub vpn: BTreeMap<String, crate::vpn::Binding>,
    /// Network numbers require a new explicit decision for each audit.
    #[serde(skip)]
    pub vpn_sites: BTreeMap<String, u16>,
    pub plan: Option<SavePlan>,
    pub watched: Option<PathBuf>,
    pub watch_domain: String,
    pub mapping: Fields,
    pub pins: BTreeMap<String, String>,
    pub nmap: Option<PathBuf>,
    pub observation_disabled: bool,
    pub seconds: Option<u32>,
    pub online: OnlinePrefs,
    pub last_path: Option<PathBuf>,
    pub last_domain: String,
    pub custom_reports: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Draft {
    pub time: Time,
    pub rev: u64,
    pub is_new: bool,
    pub asset: Option<Asset>,
    pub record: Option<Record>,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct InputFile {
    pub path: PathBuf,
    pub mapping: crate::sources::feed::Mapping,
    pub enabled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OnlinePrefs {
    pub check_enabled: bool,
    pub check_approval: String,
    pub check_host: String,
    pub check_addr: String,
    pub check_guid: String,
    pub check_status: u16,
    pub check_digest: String,
    pub check_dns: String,
}
impl OnlinePrefs {
    pub fn clear_vpn_approval(&mut self) {
        if self.check_approval.starts_with("vpn/") {
            self.check_enabled = false;
            self.check_approval.clear();
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub lang: String,
    pub theme: String,
    pub reduce_motion: bool,
    pub lock_minutes: u32,
    pub plan: SavePlan,
    pub profiles: IdMap<LocalProfile>,
    pub trusted_keys: Vec<String>,
    pub zoom_pct: u16,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            lang: "pl".into(),
            theme: "system".into(),
            reduce_motion: false,
            lock_minutes: 10,
            plan: SavePlan::default(),
            profiles: IdMap::new(),
            trusted_keys: vec![],
            zoom_pct: 100,
        }
    }
}
impl Settings {
    pub fn load(base: &Path) -> Result<Self> {
        let f = base.join("settings.json");
        if !f.try_exists()? {
            return Ok(Self::default());
        }
        let mut s: Self =
            serde_json::from_slice(&crate::sources::bounded_read(&f, 8 * 1024 * 1024)?)?;
        s.zoom_pct = s.zoom_pct.clamp(80, 250);
        s.lock_minutes = s.lock_minutes.clamp(1, 120);
        for v in s.profiles.values_mut() {
            v.seconds = v.seconds.map(|n| n.clamp(1, 3600))
        }
        Ok(s)
    }
    pub fn save(&self, base: &Path) -> Result<()> {
        let mut local = self.clone();
        for v in local.profiles.values_mut() {
            v.drafts.clear();
            v.online.clear_vpn_approval();
            if v.online.check_host.contains(['@', '?', '#', '/']) {
                v.online.check_host.clear();
                v.online.check_enabled = false
            }
        }
        atomic_bytes(
            &base.join("settings.json"),
            &serde_json::to_vec_pretty(&local)?,
            true,
        )
    }
    pub fn plan_for(&self, id: Id) -> &SavePlan {
        self.profiles
            .get(&id)
            .and_then(|v| v.plan.as_ref())
            .unwrap_or(&self.plan)
    }
    pub fn selected(&self, id: Id, adapters: &[Adapter]) -> Vec<String> {
        self.profiles
            .get(&id)
            .and_then(|v| v.selection.clone())
            .unwrap_or_else(|| {
                adapters
                    .iter()
                    .filter(|a| a.active_ethernet())
                    .take(1)
                    .map(|a| a.guid.clone())
                    .collect()
            })
    }
}
pub fn safe_name(s: &str) -> String {
    let name: String = s
        .chars()
        .map(|ch| {
            if ch.is_control() || "<>:\"/\\|?*".contains(ch) {
                '_'
            } else {
                ch
            }
        })
        .take(60)
        .collect();
    let name = name.trim_matches([' ', '.']).trim();
    let stem = name.split('.').next().unwrap_or("").trim().to_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "AUX" | "PRN" | "NUL" | "CLOCK$")
        || (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.chars().count() == 4
            && stem.ends_with([
                '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '¹', '²', '³',
            ]);
    if name.is_empty() {
        "Obiekt".into()
    } else if reserved {
        format!("_{name}")
    } else {
        name.to_owned()
    }
}
#[derive(Debug, Clone)]
pub struct Location {
    pub base: PathBuf,
    pub project: PathBuf,
    pub copies: PathBuf,
    pub audits: PathBuf,
    pub reports: PathBuf,
    pub risk: bool,
}
impl Location {
    pub fn new(folder: Option<&Path>, p: &Project, protected: bool) -> Result<Self> {
        let folder = if let Some(f) = folder {
            f.to_path_buf()
        } else {
            system::downloads()?
        };
        ensure!(folder.is_absolute(), "Wskaż pełną ścieżkę folderu.");
        let tag = if protected {
            "Chroniony".into()
        } else {
            safe_name(if p.site.is_empty() { &p.name } else { &p.site })
        };
        let label = format!("{}-{}", tag, short(p.id));
        let risk = system::is_remote(&folder)
            || [
                "onedrive",
                "dropbox",
                "google drive",
                "icloud",
                "nextcloud",
                "syncthing",
            ]
            .iter()
            .any(|name| folder.to_string_lossy().to_lowercase().contains(name));
        let base = folder.join("Dokumentacja_OT").join(&label);
        Ok(Self {
            project: base.join("Projekt").join(format!("{label}.nexora")),
            copies: base.join("Kopie"),
            audits: base.join("Audyty"),
            reports: base.join("Raporty"),
            base,
            risk,
        })
    }
    pub fn create(&self) -> Result<()> {
        ensure!(
            !system::is_remote(&self.base),
            "Nie otwieraj projektu przez SMB. Wybierz lokalną kopię."
        );
        for dir in [
            &self.base.join("Projekt"),
            &self.copies,
            &self.audits,
            &self.reports,
        ] {
            fs::create_dir_all(dir)?
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default)]
pub struct Item {
    pub id: Id,
    pub name: String,
    pub site: String,
    pub path: PathBuf,
    pub modified: Time,
    pub secure: bool,
    pub recovery: bool,
}
fn open_index(base: &Path) -> Result<Connection> {
    ensure!(
        !system::is_remote(base),
        "Indeks wymaga katalogu lokalnego."
    );
    fs::create_dir_all(base)?;
    let db = Connection::open(base.join("projects.sqlite"))?;
    db.busy_timeout(Duration::from_secs(2))?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS projects(id TEXT NOT NULL,name TEXT NOT NULL,site TEXT NOT NULL,path TEXT NOT NULL UNIQUE,modified INTEGER NOT NULL,secure INTEGER NOT NULL,recovery INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS last ON projects(recovery DESC,modified DESC);
        CREATE INDEX IF NOT EXISTS by_site ON projects(site,id);")?;
    Ok(db)
}
pub fn remember(
    base: &Path,
    p: &Project,
    path: &Path,
    protected: bool,
    recovery: bool,
) -> Result<()> {
    index_file(base, p, path, protected, recovery)
}
pub fn index_open(base: &Path, p: &Project, path: &Path, protected: bool) -> Result<()> {
    index_file(base, p, path, protected, false)
}
fn index_file(
    base: &Path,
    p: &Project,
    path: &Path,
    protected: bool,
    recovery: bool,
) -> Result<()> {
    let db = open_index(base)?;
    let name = if protected {
        format!("Chroniony · {}", short(p.id))
    } else {
        p.name.clone()
    };
    let site = if protected { "" } else { &p.site };
    db.execute(
        "INSERT OR REPLACE INTO projects VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            p.id.to_string(),
            name,
            site,
            path.to_string_lossy().as_ref(),
            now(),
            protected,
            recovery
        ],
    )?;
    Ok(())
}
/// A successful save of a different branch with the same project UUID
/// must never dismiss another session's emergency copies.
pub(super) fn resolved(base: &Path, id: Id, paths: &[PathBuf]) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut db = open_index(base)?;
    let tx = db.transaction()?;
    for file in paths {
        tx.execute(
            "DELETE FROM projects WHERE recovery=1 AND id=?1 AND path=?2",
            params![id.to_string(), file.to_string_lossy().as_ref()],
        )?;
    }
    tx.commit()?;
    Ok(())
}
pub fn recent(base: &Path, search: &str, offset: usize) -> Result<(usize, Vec<Item>)> {
    let db = open_index(base)?;
    let filter = search
        .to_lowercase()
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let filter = format!("%{filter}%");
    let where_clause = "WHERE lower(name||' '||site||' '||id||
        CASE WHEN secure=1 THEN ' protected · '||substr(id,1,8) ELSE '' END) LIKE ?1 ESCAPE '\\'";
    let count = db
        .query_row(
            &format!("SELECT count(*) FROM projects {where_clause}"),
            [&filter],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or_default();
    let mut stmt=db.prepare(&format!("SELECT id,name,site,path,modified,secure,recovery FROM projects {where_clause} ORDER BY recovery DESC,modified DESC,path LIMIT 50 OFFSET ?2"))?;
    let entries = stmt
        .query_map(params![filter, offset as i64], |r| {
            Ok(Item {
                id: r.get::<_, String>(0)?.parse().unwrap_or_default(),
                name: r.get(1)?,
                site: r.get(2)?,
                path: r.get::<_, String>(3)?.into(),
                modified: r.get(4)?,
                secure: r.get(5)?,
                recovery: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((count as usize, entries))
}
pub fn recovery(base: &Path, p: &Project, key: &Key) -> Result<PathBuf> {
    let dest = base.join("Odzyskiwanie").join(format!(
        "{}-{}-{}.nexora",
        p.id,
        p.revision,
        short(Id::new_v4())
    ));
    save(&dest, p, key, None, Purpose::Project)?;
    remember(base, p, &dest, key.protected(), true)?;
    Ok(dest)
}
pub fn rotate(path: &Path, copies: &Path, id: Id, n: u32) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    fs::create_dir_all(copies)?;
    let prefix = format!("recovery-{}-", id.simple());
    let file = copies.join(format!("{prefix}{}-{}.nexora", now(), short(Id::new_v4())));
    backup(path, &file)?;
    let mut files = fs::read_dir(copies)?
        .flatten()
        .map(|entry| entry.path())
        .filter(|p| {
            p.file_name().and_then(|s| s.to_str()).is_some_and(|s| {
                s.starts_with(&prefix)
                    && s.ends_with(".nexora")
                    && s.len() == prefix.len() + 13 + 1 + 8 + 7
            })
        })
        .collect::<Vec<_>>();
    files.sort();
    for prior in files.iter().rev().skip(n.clamp(1, 30) as usize) {
        if let Ok(db) = connect(prior, false)
            && integrity(&db).is_ok()
        {
            drop(db);
            fs::remove_file(prior)?
        }
    }
    Ok(())
}

/// A local profile is not part of the portable file. Its identity is bound to
/// the path and project key. A second copy must be explicitly configured.
fn profile_id(id: Id, path: &Path, key: &Key) -> Result<String> {
    use std::os::windows::ffi::OsStrExt;
    let bytes: Vec<_> = path
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect();
    key.tag(&format!("local/1/{id}"), &bytes)
}
pub fn read_profile(base: &Path, id: Id, path: &Path, key: &Key) -> Result<LocalProfile> {
    let tag = profile_id(id, path, key)?;
    let file = base.join("Profiles").join(&tag);
    if !file.try_exists()? {
        return Ok(LocalProfile::default());
    }
    let bytes = crate::sources::bounded_read(&file, 8 * 1024 * 1024)?;
    let plain = key.open(&tag, bytes)?;
    let mut profile: LocalProfile = serde_json::from_slice(&plain)?;
    profile.seconds = profile.seconds.map(|s| s.clamp(1, 3600));
    if profile.last_path.as_deref() != Some(path) {
        return Ok(LocalProfile::default());
    }
    Ok(profile)
}
pub fn write_profile(
    base: &Path,
    id: Id,
    path: &Path,
    key: &Key,
    profile: &LocalProfile,
) -> Result<()> {
    let tag = profile_id(id, path, key)?;
    let mut copy = profile.clone();
    copy.last_path = Some(path.to_owned());
    copy.online.clear_vpn_approval();
    if copy.online.check_host.contains(['@', '?', '#', '/']) {
        copy.online.check_host.clear();
        copy.online.check_enabled = false
    }
    let plain = Zeroizing::new(serde_json::to_vec(&copy)?);
    ensure!(
        plain.len() < 8 * 1024 * 1024 - 40,
        "Skróć listę źródeł i ustawień."
    );
    atomic_bytes(
        &base.join("Profiles").join(&tag),
        &key.seal(&tag, &plain)?,
        true,
    )
}
