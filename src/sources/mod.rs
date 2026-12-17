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
pub mod capture;
pub mod feed;
pub mod tables;
use regex::Regex;
use std::sync::LazyLock;
static SECRET_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s._/-])(?:passwords?|passwd|passw|pwd|has[łl][oa]|passphrase|pin[12]?|puk[12]?|private[-_ ]?key|pre[-_ ]?shared[-_ ]?key|secret|psk|token|access[-_ ]?token|community|api[-_ ]?key|auth[-_ ]?key|credentials?|bearer|cookie)(?:$|[\s._/-])").unwrap()
});
static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:-----BEGIN [^\n]{0,40}PRIVATE KEY|://[^/\s:]+:[^/@\s]+@|(?:bearer|authorization:\s*basic)\s+\S+|(?:password|passwd|passphrase|has[łl]o|p[ui][nk][12]?|pwd|secret|psk|token|api[-_ ]?key|private[-_ ]?key|community|signature|x-amz-credential|sig)["']?\s*[:=]\s*["']?[^;\s,'"]+|(?:^|\s)eyJ[\w\-]{8,}\.[\w\-]{8,}\.)"#).unwrap()
});
pub fn secret_key(s: &str) -> bool {
    SECRET_FIELD.is_match(s)
}
pub fn secret_value(s: &str) -> bool {
    SECRET_VALUE.is_match(s)
}
pub fn safe_key(k: &str) -> bool {
    !k.trim().is_empty()
        && k.len() <= 192
        && !k.chars().any(|c| c.is_control())
        && !secret_key(k)
        && !k.trim_start().starts_with(['=', '+', '-', '@', '\''])
}
