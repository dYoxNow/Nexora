//! File-only ingestion. File names never become commands or extraction paths.
pub mod offline;
use anyhow::{Result, ensure};
use std::path::Path;
pub const MAX_FILE: u64 = 128 * 1024 * 1024;
pub fn bounded_read(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::{fs, io::Read, os::windows::fs::OpenOptionsExt};
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file() && !meta.is_symlink(), "Wybierz zwykły plik.");
    ensure!(
        meta.len() <= max,
        "Plik przekracza limit {} MiB.",
        max / 1024 / 1024
    );
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    // Do not ingest a file held open by a writer even if it shares read access.
    fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max,
        "Plik zmienił rozmiar podczas odczytu."
    );
    Ok(bytes)
}
pub fn stabilized(path: &Path) -> Result<Vec<u8>> {
    let meta = path.metadata()?;
    let start = meta.modified()?;
    std::thread::sleep(std::time::Duration::from_millis(450));
    let bytes = bounded_read(path, MAX_FILE)?;
    ensure!(
        meta.len() == bytes.len() as u64 && path.metadata()?.modified()? == start,
        "Plik jest jeszcze zapisywany. Ponów po zakończeniu zapisu."
    );
    Ok(bytes)
}

pub mod capture;
pub mod config;
pub mod feed;
pub mod tables;
