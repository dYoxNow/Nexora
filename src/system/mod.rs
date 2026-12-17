//! Windows boundary. Optional, operator-scoped TLS is separate from passive inventory.
pub(crate) mod locked;
mod net;
mod nmap;
pub mod online;
pub mod printing;
mod scan_net;
pub(crate) mod scope;
use anyhow::{Result, bail, ensure};
pub use net::{cards, counter, read_tables};
pub use nmap::{detect_candidate, detect_nmap};
pub use scan_net::WindowsNet;
pub use scope::select_sockets;
use std::{
    ffi::{OsStr, OsString},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::{
    Win32::{Storage::FileSystem::*, System::Com::CoTaskMemFree, UI::Shell::*},
    core::GUID,
};

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
fn known(g: &GUID) -> Result<PathBuf> {
    let mut p = ptr::null_mut();
    // SAFETY: the shell allocates p with CoTaskMemAlloc. It must be freed even on failure.
    unsafe {
        let hr = SHGetKnownFolderPath(g, 0, ptr::null_mut(), &mut p);
        if p.is_null() {
            bail!("Nie można ustalić katalogu użytkownika ({hr:X}).")
        }
        let mut len = 0;
        while len < 32768 && *p.add(len) != 0 {
            len += 1
        }
        let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(p, len)));
        CoTaskMemFree(p.cast());
        ensure!(
            hr >= 0 && path.is_absolute() && len < 32768,
            "Niepoprawna ścieżka katalogu Windows ({hr:X})."
        );
        Ok(path)
    }
}
pub fn downloads() -> Result<PathBuf> {
    known(&FOLDERID_Downloads)
}
pub fn appdata() -> Result<PathBuf> {
    Ok(known(&FOLDERID_LocalAppData)?.join("Nexora"))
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
pub fn replace(src: &Path, dest: &Path, overwrite: bool) -> std::io::Result<()> {
    let flags = MOVEFILE_WRITE_THROUGH
        | if overwrite {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: both paths are NUL-terminated and valid for the duration of the system call.
    if unsafe { MoveFileExW(wide(src).as_ptr(), wide(dest).as_ptr(), flags) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct ProcessStats {
    pub working_set: u64,
    pub peak_working_set: u64,
    pub private_bytes: u64,
    pub faults: u32,
    pub cycles: u64,
    pub cpu_ms: f64,
    pub age_ms: f64,
}
pub fn process_stats() -> std::io::Result<ProcessStats> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
            SystemInformation::GetSystemTimePreciseAsFileTime,
            Threading::{GetCurrentProcess, GetProcessTimes},
            WindowsProgramming::QueryProcessCycleTime,
        },
    };
    let bytes = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let mut p = PROCESS_MEMORY_COUNTERS_EX {
        cb: bytes,
        ..Default::default()
    };
    let mut cycles = 0;
    let [mut start, mut end, mut kernel, mut user, mut wall] = [FILETIME::default(); 5];
    // SAFETY: all output pointers live through the synchronous calls. Windows
    // accepts the extended counters when cb matches the allocated buffer.
    unsafe {
        let h = GetCurrentProcess();
        if K32GetProcessMemoryInfo(h, (&raw mut p).cast(), bytes) == 0
            || GetProcessTimes(h, &mut start, &mut end, &mut kernel, &mut user) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        QueryProcessCycleTime(h, &mut cycles);
        GetSystemTimePreciseAsFileTime(&mut wall);
    }
    let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
    Ok(ProcessStats {
        working_set: p.WorkingSetSize as u64,
        peak_working_set: p.PeakWorkingSetSize as u64,
        private_bytes: p.PrivateUsage as u64,
        faults: p.PageFaultCount,
        cycles,
        cpu_ms: (ticks(user) + ticks(kernel)) as f64 / 10_000.,
        age_ms: ticks(wall).saturating_sub(ticks(start)) as f64 / 10_000.,
    })
}
pub fn peak_working_set() -> u64 {
    process_stats()
        .map(|v| v.peak_working_set)
        .unwrap_or_default()
}

pub fn external_link(url: &str) -> Result<()> {
    ensure!(
        url == "https://nmap.org/book/inst-windows.html",
        "Niedozwolony odnośnik."
    );
    open_path(OsStr::new(url))
}
pub fn open_folder(path: &Path) -> Result<()> {
    ensure!(path.is_dir(), "Nie znaleziono folderu.");
    open_path(path.as_os_str())
}
fn open_path(path: &OsStr) -> Result<()> {
    // SAFETY: restricted to an explicit folder or the constant documentation URL.
    let code = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            wide("open").as_ptr(),
            wide(path).as_ptr(),
            ptr::null(),
            ptr::null(),
            1,
        )
    } as isize;
    ensure!(code > 32, "Windows nie mógł otworzyć lokalizacji ({code}).");
    Ok(())
}

pub mod pktmon;

/// Called during eframe creation, on the thread owning the current GL context.
#[cfg(feature = "glow")]
pub(crate) fn gl_info(cc: &eframe::CreationContext<'_>) -> String {
    use eframe::glow::{HasContext, RENDERER, VERSION};
    let Some(gl) = &cc.gl else {
        return "OpenGL / glow".to_owned();
    };
    // SAFETY: eframe makes the initialized context current while invoking
    // AppCreator. RENDERER and VERSION are valid glGetString selectors.
    unsafe {
        format!(
            "OpenGL / {} / {}",
            gl.get_parameter_string(RENDERER),
            gl.get_parameter_string(VERSION)
        )
    }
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
