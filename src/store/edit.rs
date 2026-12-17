use super::Store;
use crate::model::Host;
use anyhow::{Context, Result, ensure};
use rusqlite::params;
use std::path::Path;

impl Store {
    pub fn edit_host(&mut self, host: &Host) -> Result<()> {
        self.ensure_writable()?;
        ensure!(
            self.db.execute(
                "UPDATE host SET label=?1,role=?2,location=?3,note=?4 WHERE id=?5",
                params![
                    host.label,
                    host.role,
                    host.location,
                    host.note,
                    host.id.to_string()
                ]
            )? == 1,
            "Host nie istnieje."
        );
        Ok(())
    }

    pub fn copy_to(&self, path: &Path) -> Result<Self> {
        crate::system::check_local_input(path.parent().context("Brak folderu.")?)?;
        std::fs::File::create_new(path).context("Wybierz nową nazwę pliku.")?;
        self.db.backup(
            rusqlite::MAIN_DB,
            path,
            None::<fn(rusqlite::backup::Progress)>,
        )?;
        let db = rusqlite::Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        drop(db);
        Self::open(path)
    }
}

#[test]
fn edits_and_copy_preserve_classification() -> Result<()> {
    use crate::model::*;
    let d = tempfile::tempdir()?;
    let mut db = Store::create(&d.path().join("a.nexora"), "A")?;
    let mut h = Host::new(uuid::Uuid::new_v4(), 1);
    db.save_scan(&Scan::new(1, ScanStatus::Import), &[h.clone()])?;
    h.class = HostClass::Ot;
    h.role = "Rola".into();
    db.edit_host(&h)?;
    let copy = db.copy_to(&d.path().join("b.nexora"))?;
    let saved = &copy.hosts()?[0];
    assert_eq!(saved.role, "Rola");
    assert_eq!(saved.class, HostClass::Unknown);
    Ok(())
}
