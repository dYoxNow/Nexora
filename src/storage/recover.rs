//! Crash recovery on an isolated database/journal pair. Never let an
//! untrusted import roll back, delete, rename or truncate the user's source.
use super::*;
use std::io::{Seek, SeekFrom};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};
const JOURNAL_HEADER: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

fn companion(file: &Path, suffix: &str) -> PathBuf {
    let mut p = file.as_os_str().to_os_string();
    p.push(suffix);
    p.into()
}
fn regular(m: &fs::Metadata) -> bool {
    m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}
fn open_exclusive_read(path: &Path) -> Result<fs::File> {
    let f = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .context("Plik jest zajęty lub niedostępny. Zamknij drugi zapis i ponów.")?;
    ensure!(
        regular(&f.metadata()?),
        "Zamiast dowiązania wybierz zwykły plik."
    );
    Ok(f)
}
/// Only a single SQLite database in DELETE mode is supported. Exclude an
/// attached-database master journal (its name could point outside the pair).
pub(super) fn check_companions(path: &Path) -> Result<bool> {
    ensure!(!system::is_remote(path), "Wybierz lokalną kopię.");
    ensure!(
        !companion(path, "-wal").try_exists()? && !companion(path, "-shm").try_exists()?,
        "Niedozwolony plik WAL lub SHM. Otwórz spójną kopię projektu."
    );
    let journal = companion(path, "-journal");
    match fs::symlink_metadata(&journal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
        Ok(m) => ensure!(
            regular(&m) && m.len() <= MAX_FILE * 2,
            "Niepoprawny dziennik zapisu."
        ),
    }
    let mut f = open_exclusive_read(&journal)?;
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(false);
    }
    ensure!(
        len >= 8,
        "Dziennik jest niekompletny. Użyj ostatniej poprawnej kopii."
    );
    let mut head = [0; 8];
    f.read_exact(&mut head)?;
    let mut tail = [0; 8];
    f.seek(SeekFrom::End(-8))?;
    f.read_exact(&mut tail)?;
    ensure!(
        tail != JOURNAL_HEADER && (head == JOURNAL_HEADER || head == [0; 8]),
        "Nieobsługiwany dziennik zapisu. Użyj ostatniej poprawnej kopii."
    );
    Ok(head == JOURNAL_HEADER)
}
fn copy(mut from: fs::File, to: &Path) -> Result<()> {
    let n = from.metadata()?.len();
    let mut dest = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(to)?;
    ensure!(
        std::io::copy(&mut from, &mut dest)? == n,
        "Przerwano kopiowanie projektu."
    );
    dest.sync_all()?;
    Ok(())
}
pub(super) struct Input {
    pub path: PathBuf,
    staging: Option<PathBuf>,
}
impl Input {
    pub fn prepare(path: &Path) -> Result<Self> {
        if !check_companions(path)? {
            return Ok(Self {
                path: path.into(),
                staging: None,
            });
        }
        let mut original = open_exclusive_read(path)?;
        let journal = open_exclusive_read(&companion(path, "-journal"))?;
        ensure!(
            original.metadata()?.len() <= MAX_FILE
                && journal.metadata()?.len() <= 2 * MAX_FILE
                && check_companions(path)?,
            "Dziennik uległ zmianie. Ponów odczyt."
        );
        let mut header = [0u8; 72];
        original.read_exact(&mut header)?;
        ensure!(
            &header[..16] == b"SQLite format 3\0"
                && header[18..20] == [1, 1]
                && header[68..72] == (APP_ID as u32).to_be_bytes(),
            "Brak rozpoznawalnego nagłówka projektu z dziennikiem."
        );
        original.rewind()?;
        let root = std::env::temp_dir();
        ensure!(
            root.is_absolute() && !system::is_remote(&root),
            "Wymagany lokalny katalog roboczy."
        );
        let dir = root.join(format!("Nexora-{}", Id::new_v4().simple()));
        fs::create_dir(&dir)?;
        let staged = Self {
            path: dir.join("recovery.nexora"),
            staging: Some(dir),
        };
        copy(original, &staged.path)?;
        copy(journal, &companion(&staged.path, "-journal"))?;
        // SQLite, not application code, applies the rollback journal.
        let db =
            connect(&staged.path, true).context("Nie można odtworzyć projektu z dziennika.")?;
        integrity(&db)?;
        drop(db);
        ensure!(
            !check_companions(&staged.path)?,
            "Nie zakończono odzyskiwania."
        );
        Ok(staged)
    }
    pub fn recovered(&self) -> bool {
        self.staging.is_some()
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        if let Some(dir) = &self.staging {
            let _ = fs::remove_file(companion(&self.path, "-journal"));
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_dir(dir);
        }
    }
}
