use super::*;
#[cfg(test)]
use crate::{
    correlate::correlate,
    scan::{Fixture, ScanEvent, replay},
};
use crate::{diff::diff, sources::offline, store::LegacyProject};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::Ordering;

pub(super) fn save_file(suggested: &str, bytes: &[u8]) -> Result<String> {
    let Some(file) = rfd::FileDialog::new().set_file_name(suggested).save_file() else {
        return Ok("Anulowano zapis.".into());
    };
    crate::system::check_local_input(file.parent().context("Wybierz folder lokalny.")?)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .context("Wybierz nową nazwę pliku.")?;
    output.write_all(bytes)?;
    output.sync_all()?;
    Ok(format!("Zapisano {}", file.display()))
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
        self.history.clear();
        self.editing_template = false;
        self.legacy = None;
        self.current = self.project.reviews.len().saturating_sub(1);
        self.previous = self.current.checked_sub(1);
        self.page = if self.project.reviews.is_empty() {
            0
        } else {
            1
        };
        self.last = None;
        self.query.clear();
        self.class = None;
        self.pins.clear();
        self.exclude.clear();
        self.draft = None;
        self.note.clear();
        self.view = View::L3;
        self.pending = None;
        self.template = false;
        self.message.clear();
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
        self.rows.sort_by_key(|r| (r.address, r.h.id));
        if self.descending {
            self.rows.reverse();
        }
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
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("Obiekt.nexora")
            .save_file()
        else {
            return Ok(());
        };
        let site = if self.site.trim().is_empty() {
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string()
        } else {
            self.site.clone()
        };
        let mut db = Store::create(&path, &site)?;
        if let Some(source) = legacy {
            db.import_legacy(&source)?;
        }
        self.replace(Project::read(db, path)?);
        self.legacy = None;
        Ok(())
    }

    pub(super) fn copy_project(&mut self) -> Result<()> {
        let Some(db) = self.project.db.as_ref() else {
            return Ok(());
        };
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("Kopia.nexora")
            .save_file()
        else {
            return Ok(());
        };
        let mut copy = db.copy_to(&path)?;
        if let Some(r) = &self.pending {
            copy.save_scan(&r.scan, &r.hosts)?;
        }
        self.replace(Project::read(copy, path)?);
        Ok(())
    }

    pub(super) fn import(&mut self) -> Result<()> {
        ensure!(
            self.job.is_none() && self.pending.is_none(),
            "Najpierw zakończ poprzedni import."
        );
        ensure!(!self.project.locked(), "Projekt jest tylko do odczytu.");
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Dane offline", &["csv", "xlsx", "pcap", "pcapng", "cap"])
            .pick_file()
        else {
            return Ok(());
        };
        let (send, recv) = crossbeam_channel::bounded(1);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let section = self.section;
        std::thread::Builder::new()
            .name("Import offline".into())
            .spawn(move || {
                let _ = send.send(offline::file(&path, section, &flag));
            })?;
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
        ensure!(!cancelled, "Anulowano import. Projekt bez zmian.");
        let scan = result?;
        self.finish_review(scan);
        if self.pending.is_none() {
            self.message = "Dodano przegląd z pliku.".into();
            self.page = 1;
        }
        Ok(())
    }

    pub(super) fn save_project(&mut self) -> Result<()> {
        if self.project.db.is_some() {
            return Ok(());
        }
        ensure!(
            !self.project.reviews.is_empty(),
            "Brak wyników do zapisania."
        );
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Nexora", &["nexora"])
            .set_file_name("Obiekt.nexora")
            .save_file()
        else {
            return Ok(());
        };
        let site = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let mut db = Store::create(&path, &site)?;
        for r in &self.project.reviews {
            db.save_scan(&r.scan, &r.hosts)?;
        }
        let mut parent = None;
        for b in &self.project.versions {
            db.save_baseline(b, parent)?;
            parent = Some(b.id);
        }
        let current = self.current;
        let previous = self.previous;
        let page = self.page;
        self.replace(Project::read(db, path)?);
        self.current = current.min(self.project.reviews.len().saturating_sub(1));
        self.previous = previous;
        self.page = page;
        self.refresh();
        self.message = format!("Zapisano projekt „{site}”.");
        Ok(())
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
            }
        }
        self.refresh();
        self.message = "Zapisano opis hosta.".into();
        Ok(())
    }
    pub(super) fn save_version(&mut self, b: Baseline) -> Result<()> {
        if let Some(db) = &mut self.project.db {
            db.save_baseline(&b, self.project.versions.last().map(|b| b.id))?;
        }
        self.project.versions.push(b);
        self.note.clear();
        self.exclude.clear();
        self.template = false;
        self.refresh();
        self.message = "Zapisano wersję wzorca.".into();
        Ok(())
    }
}
