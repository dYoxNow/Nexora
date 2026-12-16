//! Serial writer state. The desktop passes the handle by value across its
//! bounded writer queue. A writer never reports a fallback as a committed save.
use super::{
    settings::{self, LocalProfile, Location, SavePlan},
    *,
};
use crate::{audit::run::Outcome, reports::archive, sources::tables};
#[derive(Clone)]
pub struct File {
    pub machine: PathBuf,
    pub path: PathBuf,
    pub key: Key,
    pub folders: Location,
    pub purpose: Purpose,
    pub committed: Option<u64>,
    confirmed_seal: Option<String>,
    emergency_files: Vec<PathBuf>,
    pub saved_at: Time,
    pub recovery: Option<PathBuf>,
    pub error: String,
    fault: failure::Cause,
    fallback_failed: bool,
    pub warning: String,
    pub plan: SavePlan,
    pub last_rotation: Time,
}
pub struct Session {
    pub data: Arc<Project>,
    pub file: File,
    pub profile: LocalProfile,
}
fn append(target: &mut String, item: &str) {
    if !target.is_empty() {
        target.push(' ')
    }
    target.push_str(item);
}
pub fn save_global(machine: &Path, prefs: &settings::Settings) -> Result<()> {
    let mut prefs = prefs.clone();
    prefs.profiles.clear();
    prefs.save(machine)
}
impl File {
    pub fn new(machine: &Path, p: &Project, key: Key, plan: SavePlan) -> Result<Self> {
        let protected = key.protected();
        let mut warning = String::new();
        let folders = Location::new(plan.folder.as_deref(), p, protected).or_else(|_| {
            warning =
                "System nie zwrócił folderu Pobrane. Zastosowano lokalną ścieżkę użytkownika."
                    .into();
            Location::new(Some(machine), p, protected)
        })?;
        if folders.risk {
            append(
                &mut warning,
                "Folder może być współdzielony lub synchronizowany. Sprawdź uprawnienia.",
            )
        }
        Ok(Self {
            machine: machine.into(),
            path: folders.project.clone(),
            key,
            folders,
            purpose: Purpose::Project,
            committed: None,
            confirmed_seal: None,
            emergency_files: Vec::new(),
            saved_at: 0,
            recovery: None,
            error: String::new(),
            fault: failure::Cause::Other,
            fallback_failed: false,
            warning,
            plan,
            last_rotation: 0,
        })
    }
    /// A successful commit cannot be undone by failure to rotate or index.
    pub fn flush(&mut self, project: &Project, rotate: bool) -> Result<()> {
        let result = (|| -> Result<_> {
            if self.committed.is_none() {
                self.folders.create()?;
            }
            save_checked(
                &self.path,
                project,
                &self.key,
                self.committed,
                self.purpose,
                self.confirmed_seal.as_deref(),
            )
        })();
        match result {
            Ok(saved) => {
                self.committed = Some(saved.revision);
                self.confirmed_seal = Some(saved.seal);
                self.saved_at = now();
                self.error.clear();
                self.fallback_failed = false;
                self.recovery = None;
                if settings::remember(
                    &self.machine,
                    project,
                    &self.path,
                    self.key.protected(),
                    false,
                )
                .is_err()
                {
                    self.note_warning("Projekt zapisano. Nie zaktualizowano indeksu projektów.");
                }
                if settings::resolved(&self.machine, project.id, &self.emergency_files).is_ok() {
                    self.emergency_files.clear()
                } else {
                    self.note_warning("Projekt zapisano. Sprawdź listę starszych kopii awaryjnych.")
                }
                if rotate
                    && self.plan.recovery > 0
                    && (self.last_rotation == 0 || self.saved_at - self.last_rotation > 30_000)
                {
                    match settings::rotate(&self.path,&self.folders.copies,project.id,self.plan.recovery){
                    Ok(())=>self.last_rotation=self.saved_at,
                    Err(_)=>self.note_warning("Zapisano plik główny. Nie udało się utworzyć kolejnej kopii roboczej. Wybierz dostępny folder."),
                }
                }
                Ok(())
            }
            Err(e) => {
                self.error = format!("{e}");
                self.fault = failure::Cause::from_error(&e);
                self.fallback_failed = false;
                if self.recovery.as_ref().is_some_and(|path| {
                    load_key(path, self.key.clone()).is_ok_and(|v| v.project == *project)
                }) {
                    bail!("Nie zapisano w folderze docelowym. {}", self.error)
                }
                match settings::recovery(&self.machine, project, &self.key) {
                    Ok(f) => {
                        self.emergency_files.push(f.clone());
                        self.recovery = Some(f)
                    }
                    Err(_) => {
                        self.fallback_failed = true;
                        append(
                            &mut self.error,
                            "Nie udało się też zapisać najnowszej kopii awaryjnej. Zmień folder przed zamknięciem.",
                        )
                    }
                }
                bail!("Nie zapisano w folderze docelowym. {}", self.error)
            }
        }
    }
    pub fn save_guidance(&self, en: bool) -> String {
        let reason = if self.fault == failure::Cause::Other && !en {
            self.error.as_str()
        } else {
            self.fault.hint(en)
        };
        let outcome = match (self.fallback_failed, en) {
            (true, true) => {
                "The latest changes could not be saved to a recovery file either. Keep this window open."
            }
            (true, false) => {
                "Najnowszych zmian nie zapisano też w kopii awaryjnej. Pozostaw okno otwarte."
            }
            (false, true) => "Only the recovery copy contains the latest save.",
            (false, false) => "Najnowszy zapis trafił tylko do kopii awaryjnej.",
        };
        format!("{reason} {outcome}")
    }
    pub fn warning_text(&self, en: bool) -> String {
        let mut s = self.warning.clone();
        if en {
            for (pl, english) in [
                (
                    "System nie zwrócił folderu Pobrane. Zastosowano lokalną ścieżkę użytkownika.",
                    "Windows did not return Downloads. A local user folder is in use.",
                ),
                (
                    "Folder może być współdzielony lub synchronizowany. Sprawdź uprawnienia.",
                    "The folder may be shared or synced. Check its permissions.",
                ),
                (
                    "Projekt zapisano. Nie zaktualizowano indeksu projektów.",
                    "Saved. Could not update the project index.",
                ),
                (
                    "Projekt zapisano. Sprawdź listę starszych kopii awaryjnych.",
                    "Saved. Check the list of previous recovery copies.",
                ),
                (
                    "Zapisano plik główny. Nie udało się utworzyć kolejnej kopii roboczej. Wybierz dostępny folder.",
                    "The main file was saved but the next backup failed. Select a writable folder.",
                ),
                (
                    "Plik zapisany. Ponownie skonfiguruj lokalny profil.",
                    "Saved. Set up your local profile again.",
                ),
                (
                    "Nie można sprawdzić folderu projektu. Wskaż lokalizację zapisu.",
                    "Could not check the project location. Select a folder.",
                ),
                (
                    "Nie zapisano ustawień profilu na tym komputerze.",
                    "Could not save your profile on this computer.",
                ),
                (
                    "Nie odczytano profilu na tym komputerze. Integracje pozostają wyłączone.",
                    "The local profile is unavailable. Integrations remain disabled.",
                ),
                (
                    "Sprawdź listę wcześniejszych kopii awaryjnych.",
                    "Review the list of previous recovery copies.",
                ),
                (
                    "Po przerwanym zapisie odtworzono ostatnią zatwierdzoną transakcję. Sprawdź dane i folder kopii.",
                    "Recovered the last committed transaction after an interruption. Check the data and backup location.",
                ),
                (
                    "Zaktualizowano starszy format projektu.",
                    "Upgraded an older project format.",
                ),
                (
                    "Otworzono kopię roboczą. Oryginał pozostaje bez zmian.",
                    "Opened a working copy. The original is unchanged.",
                ),
                (
                    "Oryginał tylko do odczytu. Do edycji wybrano kopię lokalną. Sprawdź folder.",
                    "The original is read-only. You are editing a local copy. Check the folder.",
                ),
                (
                    "Nie odświeżono indeksu projektów.",
                    "Could not refresh the project index.",
                ),
            ] {
                s = s.replace(pl, english);
            }
        }
        s
    }
    pub fn note_warning(&mut self, note: &str) {
        if !self.warning.contains(note) {
            append(&mut self.warning, note)
        }
    }
    pub fn pending(&self, p: &Project) -> bool {
        self.committed != Some(p.revision) || !self.error.is_empty()
    }
    pub fn options(&mut self, id: Id, profile: &LocalProfile) -> Result<()> {
        settings::write_profile(&self.machine, id, &self.path, &self.key, profile)
    }
    pub fn move_to(
        &self,
        p: &Project,
        plan: SavePlan,
        key: Key,
        profile: &LocalProfile,
    ) -> Result<Self> {
        ensure!(
            !self.key.protected() || key.protected(),
            "Nowe miejsce musi zachować szyfrowanie."
        );
        let mut next = Self::new(&self.machine, p, key, plan)?;
        next.emergency_files = self.emergency_files.clone();
        if next.path == self.path && next.key.salt() == self.key.salt() {
            next.committed = self.committed;
            next.confirmed_seal = self.confirmed_seal.clone();
            next.purpose = self.purpose;
        } else {
            next.unique()?;
        }
        next.flush(p, true)?;
        if next.options(p.id, profile).is_err() {
            next.note_warning("Plik zapisany. Ponownie skonfiguruj lokalny profil.")
        }
        Ok(next)
    }
    pub fn unique(&mut self) -> Result<()> {
        if self.path.try_exists()? {
            let stem = self
                .path
                .file_stem()
                .context("Brak nazwy pliku.")?
                .to_string_lossy();
            self.path
                .set_file_name(format!("{stem}-{}.nexora", short(Id::new_v4())));
            ensure!(
                !self.path.try_exists()?,
                "Konflikt nazwy pliku. Zmień lokalizację."
            );
        }
        Ok(())
    }
    pub fn pin_copy(&self, p: &Project) -> Result<PathBuf> {
        ensure!(!self.pending(p), "Najpierw zapisz zmiany lokalne.");
        let dest = self.folders.copies.join(format!(
            "przed-zmiana-{}-{}.nexora",
            now(),
            short(Id::new_v4())
        ));
        backup(&self.path, &dest)?;
        let copy = load_key(&dest, self.key.clone())?;
        ensure!(
            copy.project == *p && self.confirmed_seal.as_ref() == Some(&copy.seal),
            "Kopia źródłowa zmieniła się. Sprawdź dokumentację przed scaleniem."
        );
        Ok(dest)
    }
    pub fn post_audit(&self, p: &Project, out: &Outcome) -> Result<Vec<PathBuf>> {
        if !self.plan.csv && !self.plan.pdf && !self.plan.package {
            return Ok(vec![]);
        }
        ensure!(
            !self.pending(p),
            "Automatyczny eksport wymaga poprawnego zapisu."
        );
        let snapshot = p
            .snapshots
            .iter()
            .find(|s| s.id == out.snapshot)
            .context("Brak migawki, której dotyczy eksport po audycie.")?;
        ensure!(
            out.reports.iter().all(|id| p
                .reports
                .iter()
                .any(|r| r.id == *id && r.snapshot == snapshot.id)),
            "Raport nie jest powiązany z eksportowaną migawką."
        );
        self.folders.create()?;
        let tag = format!("{}-{}", short(out.snapshot), short(Id::new_v4()));
        let mut files = vec![];
        if self.plan.csv {
            let dest = self.folders.audits.join(format!("Rejestr-{tag}.csv"));
            // A report stage can resume after new edits or a later import.
            // Export the same cutoff as the original documents.
            let mut original = p.clone();
            original.data = snapshot.register.clone();
            atomic_bytes(
                &dest,
                &tables::csv_bytes(&tables::inventory(&original, None, None), tables::EXCEL)?,
                false,
            )?;
            files.push(dest);
        }
        if self.plan.pdf {
            for id in &out.reports {
                let report = archive::OpenReport::read(p, *id)?;
                let info = &report.meta;
                let dest = self
                    .folders
                    .reports
                    .join(format!("{}-R{:02}-{tag}.pdf", info.kind, info.revision));
                ensure!(
                    report.document().kind.code() == info.kind,
                    "Niespójny typ raportu."
                );
                atomic_bytes(&dest, &report.pdf, false)?;
                files.push(dest);
            }
        }
        if self.plan.package {
            let dest = self
                .folders
                .audits
                .join(format!("Dokumentacja-{tag}.nexora"));
            backup(&self.path, &dest)?;
            files.push(dest);
        }
        Ok(files)
    }
}
impl Session {
    pub fn create(
        machine: &Path,
        plan: SavePlan,
        p: Project,
        key: Key,
        mut profile: LocalProfile,
    ) -> Result<Self> {
        let mut file = File::new(machine, &p, key, plan)?;
        if file.unique().is_err() {
            file.note_warning("Nie można sprawdzić folderu projektu. Wskaż lokalizację zapisu.");
        }
        profile.allow_elevation = false;
        let _ = file.flush(&p, true);
        if file.options(p.id, &profile).is_err() {
            file.note_warning("Nie zapisano ustawień profilu na tym komputerze.")
        }
        Ok(Self {
            data: Arc::new(p),
            file,
            profile,
        })
    }
    pub fn open(
        machine: &Path,
        plan: SavePlan,
        path: &Path,
        pass: &str,
        restore: bool,
    ) -> Result<Self> {
        let loaded = load(path, pass)?;
        let p = loaded.project;
        let mut warning = String::new();
        let mut profile = match settings::read_profile(machine, p.id, path, &loaded.key) {
            Ok(v) => v,
            Err(_) => {
                warning =
                    "Nie odczytano profilu na tym komputerze. Integracje pozostają wyłączone."
                        .into();
                LocalProfile::default()
            }
        };
        if restore || loaded.purpose != Purpose::Project || loaded.migrated || loaded.recovered {
            profile.online = Default::default();
            profile.assigned.clear();
            profile.watched = None;
            let mut plan = plan;
            // Do not carry automatic output permissions into an imported copy.
            plan.pdf = false;
            plan.csv = false;
            plan.package = false;
            profile.plan = Some(plan.clone());
            let mut session = Self::create(machine, plan, p, loaded.key, profile)?;
            if restore
                && session.file.error.is_empty()
                && settings::resolved(machine, session.data.id, &[path.to_owned()]).is_err()
            {
                session
                    .file
                    .note_warning("Sprawdź listę wcześniejszych kopii awaryjnych.");
            }
            if loaded.recovered {
                session.file.note_warning("Po przerwanym zapisie odtworzono ostatnią zatwierdzoną transakcję. Sprawdź dane i folder kopii.");
            }
            if loaded.migrated {
                session
                    .file
                    .note_warning("Zaktualizowano starszy format projektu.");
            }
            session
                .file
                .note_warning("Otworzono kopię roboczą. Oryginał pozostaje bez zmian.");
            return Ok(session);
        }
        let mut file = File::new(
            machine,
            &p,
            loaded.key,
            profile.plan.clone().unwrap_or(plan),
        )?;
        file.path = path.into();
        if !warning.is_empty() {
            file.note_warning(&warning)
        }
        if fs::metadata(path)?.permissions().readonly()
            || fs::OpenOptions::new().write(true).open(path).is_err()
        {
            file.path = file.folders.project.clone();
            file.unique()?;
            file.note_warning(
                "Oryginał tylko do odczytu. Do edycji wybrano kopię lokalną. Sprawdź folder.",
            );
            let _ = file.flush(&p, false);
        } else {
            file.committed = Some(p.revision);
            file.confirmed_seal = Some(loaded.seal);
            file.saved_at = fs::metadata(path)?
                .modified()
                .ok()
                .and_then(|v| v.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(p.changed, |d| d.as_millis() as Time);
            if settings::index_open(machine, &p, path, file.key.protected()).is_err() {
                file.note_warning("Nie odświeżono indeksu projektów.")
            }
        }
        Ok(Self {
            data: Arc::new(p),
            file,
            profile,
        })
    }
}
