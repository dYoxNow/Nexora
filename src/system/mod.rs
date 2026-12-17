//! Windows boundary for local file checks and startup.
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::Storage::FileSystem::*;
mod net;
mod scan_net;
pub use net::{cards, neighbors};
pub use scan_net::WindowsNet;

pub fn open_shared_read(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
pub fn is_remote(p: &Path) -> bool {
    use std::path::{Component, Prefix};
    match p.components().next() {
        Some(Component::Prefix(v)) => match v.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                let root = wide(format!("{}:\\", letter as char));
                // SAFETY: root is terminated and kept alive through the call.
                unsafe { GetDriveTypeW(root.as_ptr()) == 4 }
            }
            _ => true,
        },
        _ => false,
    }
}
/// Unattended sources must be ordinary paths. Inspect ancestors from the root
/// before querying a child so a directory junction cannot silently change scope.
pub(crate) fn check_local_input(path: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let absolute = std::path::absolute(path)?;
    if is_remote(&absolute)
        || absolute
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    for p in absolute
        .ancestors()
        .filter(|x| x.parent().is_some())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let attr = std::fs::symlink_metadata(p)?.file_attributes();
        if attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
pub fn utc_offset_seconds() -> i32 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut info: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    let kind = unsafe { GetTimeZoneInformation(&mut info) };
    let bias = match kind {
        1 => info.Bias + info.StandardBias,
        2 => info.Bias + info.DaylightBias,
        0 => info.Bias,
        _ => 0,
    };
    -bias * 60
}
pub fn startup_message() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    let body = wide(concat!(
        "Nie udało się otworzyć okna Nexory. Sprawdź dostęp do profilu Windows, sterownik grafiki oraz sumę SHA-256 aplikacji. Projekt nie został otwarty.\r\n\r\n",
        "Nexora could not open a window. Check access to your Windows profile, the graphics driver and the application SHA-256 digest. The project was not opened."
    ));
    let title = wide("Nexora");
    // SAFETY: valid UTF-16 strings remain alive until MessageBoxW returns.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}
