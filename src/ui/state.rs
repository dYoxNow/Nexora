use super::*;
#[cfg(test)]
use crate::{
    correlate::correlate,
    scan::{Fixture, ScanEvent, replay},
};
use crate::{diff::diff, sources::offline, store::LegacyProject};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::Ordering;

/// Domyślny folder plików Nexora Scan: „Dokumenty\nexora-scan” bieżącego użytkownika.
/// Folder „Dokumenty\Nexora” z wersji sprzed zmiany nazwy jest przenoszony pod nową nazwę,
/// a gdy przeniesienie się nie uda, program dalej z niego korzysta.
pub(super) fn home_dir() -> Option<PathBuf> {
    let docs = crate::system::documents_dir()?;
    let dir = migrate(&docs.join("Nexora"), &docs.join("nexora-scan"));
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// Przenosi folder pod nową nazwę, jeśli nowego jeszcze nie ma. Zwraca folder do użycia.
pub(super) fn migrate(old: &Path, new: &Path) -> PathBuf {
    if !new.exists() && old.is_dir() && std::fs::rename(old, new).is_err() {
        return old.to_path_buf();
    }
    new.to_path_buf()
}

/// „Review_Hala A_2026-12-17_1627”: czas bez dwukropków, nazwa projektu bez znaków
/// zabronionych w Windows.
pub(super) fn export_file_name(kind: &str, project: &str, time: &str) -> String {
    let stamp: String = time
        .chars()
        .filter_map(|c| match c {
            ' ' | 'T' => Some('_'),
            ':' => None,
            c if c.is_ascii_digit() || c == '-' => Some(c),
            _ => None,
        })
        .collect();
    let project = file_name(project);
    if stamp.is_empty() {
        format!("{kind}_{project}")
    } else {
        format!("{kind}_{project}_{stamp}")
    }
}

/// Logo firmy do raportów: plik „logo-raportu.png” albo „.jpg” w Dokumenty\nexora-scan.
pub(super) fn logo_path() -> Option<PathBuf> {
    let dir = home_dir()?;
    ["png", "jpg"]
        .iter()
        .map(|e| dir.join(format!("logo-raportu.{e}")))
        .find(|p| p.is_file())
}

pub(super) fn load_logo() -> Option<Arc<crate::reports::image::Image>> {
    let bytes = std::fs::read(logo_path()?).ok()?;
    crate::reports::image::Image::decode(&bytes)
        .ok()
        .map(Arc::new)
}

/// Usuwa z nazwy znaki niedozwolone w nazwach plików Windows.
pub(super) fn file_name(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| {
            if c.is_control() || r#"<>:"/\|?*"#.contains(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let clean = clean
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_matches(['.', ' '])
        .chars()
        .take(80)
        .collect::<String>();
    let upper = clean.to_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit());
    if clean.is_empty() || reserved {
        "nexora-scan".into()
    } else {
        clean
    }
}

/// Dopisuje rozszerzenie, gdy użytkownik go nie podał albo podał inne.
pub(super) fn with_extension(path: PathBuf, ext: &str) -> (PathBuf, bool) {
    if path
        .extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case(ext))
    {
        return (path, false);
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(ext);
    (path.with_file_name(name), true)
}

pub(super) fn filter_label(ext: &str) -> &'static str {
    match ext {
        "nexora" => "Projekt Nexora Scan",
        "pdf" => "Dokument PDF",
        "csv" => "Arkusz CSV",
        "json" => "Dane JSON",
        "zip" => "Archiwum ZIP",
        _ => "Plik",
    }
}

/// Zapis przez plik tymczasowy i zamianę, aby przerwany zapis nie zostawił uszkodzonego pliku.
pub(super) fn write_file(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().context("Wybierz folder lokalny.")?;
    crate::system::check_local_input(parent)?;
    ensure!(
        replace || !path.exists(),
        "Plik {} już istnieje. Wybierz inną nazwę.",
        path.display()
    );
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let result = (|| -> Result<()> {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .context("Nie można utworzyć pliku w wybranym folderze.")?;
        output.write_all(bytes)?;
        output.sync_all()?;
        drop(output);
        std::fs::rename(&tmp, path)
            .context("Nie można zastąpić pliku. Czy jest otwarty w innym programie?")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
pub(super) fn sample(stop: &AtomicBool) -> Result<Vec<Review>> {
    let mut reviews = vec![];
    for f in [Fixture::First, Fixture::Second] {
        let mut rows = vec![];
        let mut services = vec![];
        let mut links = vec![];
        for event in replay(f, stop)? {
            match event {
                ScanEvent::Host(_, o, s) => {
                    rows.extend(o);
                    services.extend(s);
                }
                ScanEvent::Link(l) => links.push(l),
                ScanEvent::Finished(mut scan) => {
                    scan.observations = std::mem::take(&mut rows);
                    scan.services = std::mem::take(&mut services);
                    scan.links = std::mem::take(&mut links);
                    reviews.push(correlate(scan, &reviews, &[]));
                }
            }
        }
        if stop.load(Ordering::Acquire) {
            anyhow::bail!("Anulowano.")
        }
    }
    Ok(reviews)
}

impl Project {
    pub(super) fn read(db: Store, path: PathBuf) -> Result<Self> {
        let site = db.site()?;
        let known = db.hosts()?;
        let mut reviews = vec![];
        for id in db.scans()? {
            reviews.push(Review::new(db.load_scan(id)?, &known));
        }
        let versions = db.baselines()?;
        Ok(Self {
            site,
            path,
            db: Some(db),
            reviews,
            versions,
        })
    }
    #[cfg(test)]
    pub(super) fn sample() -> Result<Self> {
        Ok(Self {
            site: "Zakład testowy".into(),
            path: PathBuf::new(),
            db: None,
            reviews: sample(&AtomicBool::new(false))?,
            versions: vec![],
        })
    }
    pub(super) fn locked(&self) -> bool {
        self.db.as_ref().is_some_and(Store::is_read_only)
    }
    #[cfg(test)]
    pub(super) fn simulated(&self) -> bool {
        self.reviews
            .first()
            .is_some_and(|r| r.scan.iface_guid == "TEST")
    }
}

impl App {
    pub(super) fn replace(&mut self, project: Project) {
        self.project = project;
        self.ot = OtOptions::default();
        self.ot_ports.clear();
        self.history.clear();
        self.legacy = None;
        self.current = self.project.reviews.len().saturating_sub(1);
        self.previous = self.current.checked_sub(1);
        self.reversed = false;
        self.page = if self.project.reviews.is_empty() {
            0
        } else {
            1
        };
        self.last = None;
        let filters = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.meta("ui.filters").ok().flatten())
            .unwrap_or_default();
        self.filters.restore(&filters);
        self.reset_board();
        self.table_state.collapse();
        self.view = View::L3;
        self.pending = None;
        self.message.clear();
        self.dirty = Dirty::default();
        self.host_edits.clear();

        self.edited = None;
        self.saved_at = None;
        if let Some(db) = &self.project.db {
            self.autosave = db.meta("ui.autosave").ok().flatten().as_deref() != Some("0");
            if let Some(json) = db.meta("ui.scan").ok().flatten() {
                self.restore_settings(&json);
            }
        }
        if let Some(json) = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.meta("ui.compare").ok().flatten())
        {
            self.restore_pair(&json);
        }
        if let Some(dir) = self.project.path.parent().filter(|d| d.is_dir()) {
            self.last_dir = Some(dir.to_path_buf());
        }
        self.refresh();
    }
    pub(super) fn refresh(&mut self) {
        self.rows.clear();
        self.map = Map::default();
        self.delta = Changes::default();
        for pair in self.project.reviews.windows(2).skip(self.history.len()) {
            self.history.push(diff(&pair[0], &pair[1]));
        }
        self.deviations = Changes::default();
        let Some(now) = self.project.reviews.get(self.current) else {
            return;
        };
        if let Some(b) = self.project.versions.last() {
            match b.compare(now) {
                Ok(d) => self.deviations = d,
                Err(err) => self.message = err.to_string(),
            }
        }
        if let Some(prev) = self.previous.and_then(|i| self.project.reviews.get(i)) {
            self.delta = if self.previous == self.current.checked_sub(1) {
                self.history[self.current - 1].clone()
            } else {
                diff(prev, now)
            };
            let mut gone = hosts::rows(prev, &self.delta);
            gone.retain(|row| {
                self.delta.missing.contains(&row.h.id) || self.delta.unchecked.contains(&row.h.id)
            });
            self.rows.extend(gone);
        }
        self.map = Map::from_review(now);
        self.rows.extend(hosts::rows(now, &self.delta));
        self.table_state.sort(&mut self.rows);
    }

    pub(super) fn open(&mut self, path: PathBuf) -> Result<()> {
        match Store::open(&path) {
            Ok(db) => self.replace(Project::read(db, path)?),
            Err(err) => {
                if err
                    .downcast_ref::<LegacyProject>()
                    .is_some_and(LegacyProject::can_import)
                {
                    self.legacy = Some(path);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub(super) fn create(&mut self, legacy: Option<PathBuf>) -> Result<()> {
        ensure!(
            self.project.db.is_some() || self.project.reviews.is_empty(),
            "Najpierw zapisz bieżące wyniki (Ctrl+S)."
        );
        self.flush()?;
        let Some((path, _)) = self.ask_save("Nowy obiekt", "nexora") else {
            return Ok(());
        };
        let site = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let mut db = Store::create(&path, &site).map_err(new_project_error)?;
        if let Some(source) = legacy {
            db.import_legacy(&source)?;
        }
        self.replace(Project::read(db, path)?);
        self.legacy = None;
        Ok(())
    }

    pub(super) fn copy_project(&mut self) -> Result<()> {
        if self.project.db.is_none() {
            return Ok(());
        };
        self.flush()?;
        let name = format!("{} - kopia", self.project.site);
        let Some((path, _)) = self.ask_save(&name, "nexora") else {
            return Ok(());
        };
        let db = self.project.db.as_ref().context("Brak projektu.")?;
        let mut copy = db.copy_to(&path).map_err(new_project_error)?;
        if let Some(r) = &self.pending {
            copy.save_scan(&r.scan, &r.hosts)?;
        }
        self.replace(Project::read(copy, path)?);
        Ok(())
    }

    pub(super) fn open_dialog(&mut self) -> Result<()> {
        self.flush()?;
        if let Some(path) = self.ask_open("Projekt Nexora Scan", &["nexora"]) {
            self.open(path)?;
        }
        Ok(())
    }

    /// Okno zapisu: domyślnie „Dokumenty\nexora-scan”, filtr i rozszerzenie zgodne z formatem.
    /// Drugi element mówi, czy wolno zastąpić istniejący plik (użytkownik potwierdził go w oknie).
    pub(super) fn ask_save(&mut self, name: &str, ext: &str) -> Option<(PathBuf, bool)> {
        let mut dialog = rfd::FileDialog::new()
            .set_title("Zapisz jako")
            .add_filter(filter_label(ext), &[ext])
            .set_file_name(format!("{}.{ext}", file_name(name)));
        if let Some(dir) = self.start_dir() {
            dialog = dialog.set_directory(dir);
        }
        let path = dialog.save_file()?;
        if let Some(dir) = path.parent() {
            self.last_dir = Some(dir.to_path_buf());
        }
        let (path, changed) = with_extension(path, ext);
        Some((path, !changed))
    }

    pub(super) fn ask_open(&mut self, label: &str, exts: &[&str]) -> Option<PathBuf> {
        let mut dialog = rfd::FileDialog::new().add_filter(label, exts);
        if let Some(dir) = self.start_dir() {
            dialog = dialog.set_directory(dir);
        }
        let path = dialog.pick_file()?;
        if let Some(dir) = path.parent() {
            self.last_dir = Some(dir.to_path_buf());
        }
        Some(path)
    }

    pub(super) fn pick_logo(&mut self) -> Result<()> {
        let Some(path) = self.ask_open("Obraz PNG lub JPEG", &["png", "jpg", "jpeg"]) else {
            return Ok(());
        };
        let bytes = std::fs::read(&path)?;
        ensure!(
            bytes.len() <= 8 * 1024 * 1024,
            "Logo może mieć najwyżej 8 MB."
        );
        let image = crate::reports::image::Image::decode(&bytes)?;
        let ext = match image {
            crate::reports::image::Image::Jpeg { .. } => "jpg",
            crate::reports::image::Image::Raw { .. } => "png",
        };
        let dir = home_dir().context("Brak folderu Dokumenty\\nexora-scan.")?;
        self.remove_logo()?;
        write_file(&dir.join(format!("logo-raportu.{ext}")), &bytes, true)?;
        let (w, h) = image.size();
        self.message = format!("Logo raportu: {w}×{h} px.");
        Ok(())
    }

    pub(super) fn remove_logo(&mut self) -> Result<()> {
        while let Some(path) = logo_path() {
            std::fs::remove_file(path)?;
        }
        self.message = "Usunięto logo raportu.".into();
        Ok(())
    }

    fn start_dir(&self) -> Option<PathBuf> {
        self.last_dir
            .clone()
            .filter(|d| d.is_dir())
            .or_else(home_dir)
    }

    /// Domyślna nazwa eksportu: „Obiekt - rodzaj RRRR-MM-DD”.
    /// Nazwa eksportu: „{Rodzaj}_{Projekt}_{rrrr-mm-dd_ggmm}” z czasem przeglądu.
    pub(super) fn export_name(&self, kind: &str) -> String {
        let project = self
            .project
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.project.site.clone());
        let time = self
            .project
            .reviews
            .get(self.current)
            .map(|r| crate::domain::local(r.scan.started))
            .unwrap_or_default();
        let project = if kind == "Hosts" {
            format!("{}_{}", project, self.filters.export_label())
        } else {
            project
        };
        export_file_name(kind, &project, &time)
    }

    /// Eksporty są dostępne dopiero po zapisaniu projektu na dysk.
    pub(super) fn can_export(&self) -> bool {
        self.project.db.is_some()
    }

    pub(super) fn export(&mut self, name: &str, ext: &str, bytes: &[u8]) -> Result<()> {
        let Some((path, replace)) = self.ask_save(name, ext) else {
            self.message = "Anulowano zapis.".into();
            return Ok(());
        };
        write_file(&path, bytes, replace)?;
        self.message = format!("Zapisano {}", path.display());
        Ok(())
    }

    pub(super) fn import(&mut self) -> Result<()> {
        ensure!(
            self.job.is_none() && self.pending.is_none(),
            "Najpierw zakończ poprzedni import."
        );
        ensure!(!self.project.locked(), "Projekt jest tylko do odczytu.");
        let Some(path) = self.ask_open(
            "Tabele i zapisy ruchu",
            &["csv", "xlsx", "pcap", "pcapng", "cap"],
        ) else {
            return Ok(());
        };
        let (send, recv) = crossbeam_channel::bounded(1);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let section = self.section;
        let command = format!(
            "nexora-scan import \"{}\"",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        std::thread::Builder::new()
            .name("Import offline".into())
            .spawn(move || {
                let _ = send.send(offline::file(&path, section, &flag));
            })?;
        self.term.command(command);
        self.job = Some((stop, recv));
        self.message = "Odczyt pliku…".into();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn show_sample(&mut self) -> Result<()> {
        self.replace(Project::sample()?);
        Ok(())
    }
    pub(super) fn poll(&mut self, ctx: &egui::Context) -> Result<()> {
        let Some((stop, recv)) = &self.job else {
            return Ok(());
        };
        use crossbeam_channel::TryRecvError;
        let result = match recv.try_recv() {
            Ok(data) => data,
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(70));
                return Ok(());
            }
            Err(TryRecvError::Disconnected) => Err(anyhow::anyhow!("Przerwano import.")),
        };
        let cancelled = stop.load(Ordering::Acquire);
        self.job = None;
        let result = if cancelled {
            Err(anyhow::anyhow!("Anulowano import. Projekt bez zmian."))
        } else {
            result
        };
        let scan = match result {
            Ok(scan) => scan,
            Err(e) => {
                self.term
                    .push(scan::Tone::Warn, format!("Błąd importu: {e:#}"));
                self.term.finish_command(cancelled);
                return Err(e);
            }
        };
        let hosts = self.finish_review(scan);
        if self.pending.is_none() {
            self.term.push(
                scan::Tone::Good,
                format!("Dodano przegląd z pliku · {hosts} hostów"),
            );
            self.message = "Dodano przegląd z pliku.".into();
            self.page = 1;
        }
        self.term.finish_command(false);
        Ok(())
    }

    /// Ctrl+S: pierwszy zapis tworzy plik projektu, kolejne zapisują zmiany opisu i ustawień.
    pub(super) fn save_project(&mut self) -> Result<()> {
        if self.project.db.is_some() {
            self.flush()?;
            self.message = "Zapisano zmiany projektu.".into();
            return Ok(());
        }
        let name = if self.project.site.trim().is_empty() {
            "Obiekt".to_owned()
        } else {
            self.project.site.trim().to_owned()
        };
        let Some((path, _)) = self.ask_save(&name, "nexora") else {
            return Ok(());
        };
        let site = if self.project.site.trim().is_empty() {
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string()
        } else {
            self.project.site.trim().to_owned()
        };
        let mut db = Store::create(&path, &site).map_err(new_project_error)?;
        for r in &self.project.reviews {
            db.save_scan(&r.scan, &r.hosts)?;
        }
        let mut parent = None;
        for b in &self.project.versions {
            db.save_baseline(b, parent)?;
            parent = Some(b.id);
        }
        db.set_meta("ui.scan", &self.settings_json())?;
        db.set_meta("ui.filters", &self.filters.json()?)?;
        if let Some(data) = self.pair_json() {
            db.set_meta("ui.compare", &data)?;
        }
        for (key, json) in self.board.entries()? {
            db.set_meta(&key, &json)?;
        }
        let page = self.page;
        let expanded = std::mem::take(&mut self.table_state.expanded);
        self.replace(Project::read(db, path)?);

        self.page = page;
        self.table_state.expanded = expanded;
        self.refresh();
        self.message = format!("Zapisano projekt „{site}”. Autozapis jest teraz dostępny.");
        Ok(())
    }

    /// Zapisuje oczekujące zmiany (nazwa obiektu, opis hosta, ustawienia skanu) w pliku projektu.
    pub(super) fn flush(&mut self) -> Result<()> {
        self.edited = None;
        if !self.dirty.any() || self.project.db.is_none() || self.project.locked() {
            return Ok(());
        }
        let dirty = std::mem::take(&mut self.dirty);
        let settings = self.settings_json();
        let db = self.project.db.as_mut().context("Brak projektu.")?;
        if dirty.site {
            let site = self.project.site.trim();
            if !site.is_empty() {
                db.set_site(site)?;
            }
        }
        if dirty.settings {
            db.set_meta("ui.scan", &settings)?;
        }
        if dirty.host {
            self.save_host_edits()?;
        }
        if dirty.map {
            self.save_maps(false)?;
        }
        self.saved_at = Some(crate::domain::local(crate::domain::now()));
        Ok(())
    }

    /// Autozapis: 1,5 s po ostatniej zmianie albo przy zamykaniu okna.
    pub(super) fn autosave_tick(&mut self, ctx: &egui::Context) {
        if !self.autosave || self.project.db.is_none() || !self.dirty.any() {
            return;
        }
        let closing = ctx.input(|i| i.viewport().close_requested());
        let due = self
            .edited
            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(1500));
        let typing = ctx.memory(|m| m.focused().is_some()) && !closing;
        if closing || (due && !typing) || self.edited.is_some_and(|t| t.elapsed().as_secs() >= 10) {
            self.action(Self::flush);
        } else {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
    }

    pub(super) fn touch(&mut self, what: impl FnOnce(&mut Dirty)) {
        what(&mut self.dirty);
        self.edited = Some(std::time::Instant::now());
    }

    pub(super) fn set_autosave(&mut self, on: bool) {
        self.autosave = on;
        if let Some(db) = self.project.db.as_mut()
            && !db.is_read_only()
        {
            let _ = db.set_meta("ui.autosave", if on { "1" } else { "0" });
        }
        if on {
            self.action(Self::flush);
        }
    }

    /// Zapisuje opisy hostów zmienione w panelu szczegółów.
    pub(super) fn save_host_edits(&mut self) -> Result<()> {
        let edits = std::mem::take(&mut self.host_edits);
        let message = std::mem::take(&mut self.message);
        for h in edits.into_values() {
            self.edit(h)?;
        }
        self.message = message;
        self.dirty.host = false;
        if self.project.db.is_none() {
            self.message =
                "Zapisano opis hosta w wynikach. Zapisz projekt, aby zachować go na dysku.".into();
        }
        Ok(())
    }

    /// Odświeża widoki także wtedy, gdy autozapis jest wyłączony.
    pub(super) fn apply_host(&mut self, h: &Host) {
        for r in &mut self.project.reviews {
            if let Some(old) = r.hosts.iter_mut().find(|old| old.id == h.id) {
                old.label.clone_from(&h.label);
                old.role.clone_from(&h.role);
                old.location.clone_from(&h.location);
                old.note.clone_from(&h.note);
                old.vendor.clone_from(&h.vendor);
                old.model.clone_from(&h.model);
                old.firmware.clone_from(&h.firmware);
            }
        }
        self.refresh();
    }

    pub(super) fn edit(&mut self, h: Host) -> Result<()> {
        if let Some(db) = &mut self.project.db {
            db.edit_host(&h)?;
        }
        for r in &mut self.project.reviews {
            if let Some(old) = r.hosts.iter_mut().find(|old| old.id == h.id) {
                old.label.clone_from(&h.label);
                old.role.clone_from(&h.role);
                old.location.clone_from(&h.location);
                old.note.clone_from(&h.note);
                old.vendor.clone_from(&h.vendor);
                old.model.clone_from(&h.model);
                old.firmware.clone_from(&h.firmware);
            }
        }
        self.refresh();
        self.message = "Zapisano opis hosta.".into();
        Ok(())
    }
}

fn new_project_error(err: anyhow::Error) -> anyhow::Error {
    err.context("Nexora Scan nie nadpisuje istniejących projektów. Wybierz nową nazwę pliku.")
}
