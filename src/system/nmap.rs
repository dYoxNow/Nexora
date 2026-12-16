use super::{is_remote, wide};
use crate::domain::{Availability, Detection};
use std::{
    io::{Read, Seek, SeekFrom},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{Storage::FileSystem::*, System::Registry::*};

fn reg(root: HKEY, sub: &str, name: &str, view: u32) -> std::io::Result<Option<String>> {
    let mut buf = vec![0u16; 32768];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: valid UTF-16 inputs, byte size checked by RegGetValueW.
    let rc = unsafe {
        RegGetValueW(
            root,
            wide(sub).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | view,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    match rc {
        0 => Ok(Some(String::from_utf16_lossy(
            &buf[..buf.iter().position(|v| *v == 0).unwrap_or(buf.len())],
        ))),
        2 | 3 => Ok(None),
        _ => Err(std::io::Error::from_raw_os_error(rc as i32)),
    }
}
/// Metadata only. FileVersion is used independently for Windows components
/// that do not need a product-name check (e.g. the platform monitor DLL).
struct Resource {
    data: Vec<u32>,
    size: usize,
}
impl Resource {
    fn read(path: &Path) -> Option<Self> {
        let name = wide(path);
        // SAFETY: name is terminated. No entry point from the file is called.
        let n = unsafe { GetFileVersionInfoSizeW(name.as_ptr(), ptr::null_mut()) };
        if n == 0 || n > 4 * 1024 * 1024 {
            return None;
        }
        let mut data = vec![0u32; (n as usize).div_ceil(4)];
        // SAFETY: data is aligned and at least n bytes long.
        if unsafe { GetFileVersionInfoW(name.as_ptr(), 0, n, data.as_mut_ptr().cast()) } == 0 {
            return None;
        }
        Some(Self {
            data,
            size: n as usize,
        })
    }
    fn query(&self, name: &str, unit: usize) -> Option<&[u8]> {
        let mut p = ptr::null_mut();
        let mut length = 0;
        // SAFETY: the blob is the successful output of GetFileVersionInfoW.
        // VerQueryValueW returns an interior pointer, not a new allocation.
        if unsafe {
            VerQueryValueW(
                self.data.as_ptr().cast(),
                wide(name).as_ptr(),
                &mut p,
                &mut length,
            )
        } == 0
            || p.is_null()
            || length == 0
        {
            return None;
        }
        let start = p.addr().checked_sub(self.data.as_ptr().addr())?;
        let n = (length as usize).checked_mul(unit)?;
        if start.checked_add(n)? > self.size {
            return None;
        }
        // SAFETY: start..start+n was checked against the initialized buffer.
        Some(unsafe { std::slice::from_raw_parts(self.data.as_ptr().cast::<u8>().add(start), n) })
    }
    fn fixed(&self) -> Option<VS_FIXEDFILEINFO> {
        let bytes = self.query("\\", 1)?;
        if bytes.len() < size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        // SAFETY: the value contains only integers. The read is unaligned and bounded.
        let info = unsafe { bytes.as_ptr().cast::<VS_FIXEDFILEINFO>().read_unaligned() };
        (info.dwSignature == 0xFEEF04BD).then_some(info)
    }
    fn labels(&self) -> Vec<(u16, u16)> {
        let mut ret = vec![];
        if let Some(pairs) = self.query("\\VarFileInfo\\Translation", 1) {
            for b in pairs.as_chunks::<4>().0.iter().take(16) {
                let v = (
                    u16::from_le_bytes([b[0], b[1]]),
                    u16::from_le_bytes([b[2], b[3]]),
                );
                if !ret.contains(&v) {
                    ret.push(v)
                }
            }
        }
        for pair in [(0x0409, 1200), (0x0409, 1252), (0, 1200)] {
            if !ret.contains(&pair) {
                ret.push(pair)
            }
        }
        ret
    }
    fn field(&self, lang: u16, page: u16, key: &str) -> Option<String> {
        let bytes = self.query(&format!("\\StringFileInfo\\{lang:04x}{page:04x}\\{key}"), 2)?;
        if bytes.len() > 2048 {
            return None;
        }
        let words = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .take_while(|v| *v != 0)
            .collect::<Vec<_>>();
        let value = String::from_utf16(&words).ok()?.trim().to_ascii_lowercase();
        (!value.is_empty()).then_some(value)
    }
    fn identifies_nmap(&self) -> Option<bool> {
        let mut positive = false;
        let mut named = false;
        for (lang, page) in self.labels() {
            for field in ["OriginalFilename", "InternalName"] {
                if let Some(s) = self.field(lang, page, field) {
                    if !matches!(s.as_str(), "nmap" | "nmap.exe") {
                        return Some(false);
                    }
                    positive = true;
                }
            }
            for field in ["ProductName", "FileDescription"] {
                if let Some(s) = self.field(lang, page, field) {
                    named = true;
                    positive |= s
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|p| p == "nmap");
                }
            }
        }
        (named || positive).then_some(positive)
    }
}
fn file_version(value: VS_FIXEDFILEINFO) -> String {
    let (a, b) = (value.dwFileVersionMS, value.dwFileVersionLS);
    format!("{}.{}.{}.{}", a >> 16, a & 65535, b >> 16, b & 65535)
}
pub(super) fn version(path: &Path) -> Option<String> {
    Some(file_version(Resource::read(path)?.fixed()?))
}
fn invalid() -> std::io::Error {
    std::io::ErrorKind::InvalidData.into()
}
fn inspect_header(f: &mut std::fs::File) -> std::io::Result<()> {
    let m = f.metadata()?;
    if !m.is_file()
        || !(256..=128 * 1024 * 1024).contains(&m.len())
        || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(invalid());
    }
    let mut head = [0; 64];
    f.read_exact(&mut head)?;
    let offset = u64::from(u32::from_le_bytes(head[60..64].try_into().unwrap()));
    if &head[..2] != b"MZ" || offset < 64 || offset > m.len().saturating_sub(24) {
        return Err(invalid());
    }
    f.seek(SeekFrom::Start(offset))?;
    let mut pe = [0; 24];
    f.read_exact(&mut pe)?;
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let count = u16::from_le_bytes([pe[6], pe[7]]);
    let size = u16::from_le_bytes([pe[20], pe[21]]);
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    if &pe[..4] != b"PE\0\0"
        || !matches!(machine, 0x14c | 0x8664 | 0xaa64)
        || !(1..=96).contains(&count)
        || flags & 0x2002 != 2
        || size < 96
        || offset + 24 + u64::from(size) + 40 * u64::from(count) > m.len()
    {
        return Err(invalid());
    }
    let mut opt = [0; 70];
    f.read_exact(&mut opt)?;
    let kind = u16::from_le_bytes([opt[0], opt[1]]);
    let subsystem = u16::from_le_bytes([opt[68], opt[69]]);
    let entry = u32::from_le_bytes(opt[16..20].try_into().unwrap());
    if !matches!(subsystem, 2 | 3)
        || entry == 0
        || (machine == 0x14c && kind != 0x10b)
        || (machine != 0x14c && (kind != 0x20b || size < 112))
    {
        return Err(invalid());
    }
    f.seek(SeekFrom::Start(offset + 24 + u64::from(size)))?;
    let mut valid = false;
    for _ in 0..count {
        let mut section = [0; 40];
        f.read_exact(&mut section)?;
        let word = |i: usize| u32::from_le_bytes(section[i..i + 4].try_into().unwrap());
        let addr = word(12);
        let bytes = word(16);
        let pos = word(20);
        if bytes > 0 && (pos == 0 || u64::from(pos) + u64::from(bytes) > m.len()) {
            return Err(invalid());
        }
        valid |= word(36) & 0x2000_0000 != 0 && entry >= addr && entry - addr < bytes;
    }
    if !valid {
        return Err(invalid());
    }
    Ok(())
}
fn inspect(path: &Path, registered: bool) -> std::io::Result<Option<String>> {
    use std::os::windows::fs::OpenOptionsExt;
    if !path.is_absolute()
        || is_remote(path)
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || !path
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("nmap.exe"))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    super::check_local_input(path)?;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    inspect_header(&mut f)?;
    let Some(info) = Resource::read(path) else {
        return if registered { Ok(None) } else { Err(invalid()) };
    };
    let fixed = info.fixed().ok_or_else(invalid)?;
    if !matches!(fixed.dwFileType, 0 | 1) || !info.identifies_nmap().unwrap_or(registered) {
        return Err(invalid());
    }
    Ok(Some(file_version(fixed)))
}
pub fn detect_candidate(path: &Path, registry_entry: bool) -> Detection {
    match inspect(path, registry_entry) {
        Ok(v) => Detection {
            state: Availability::Detected,
            version: v.unwrap_or_default(),
            stale: false,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Detection {
            state: Availability::Missing,
            stale: registry_entry,
            ..Default::default()
        },
        _ => Detection::default(),
    }
}
pub fn detect_nmap(custom: Option<&Path>) -> Detection {
    if let Some(p) = custom {
        return detect_candidate(p, false);
    }
    let mut out = Detection {
        state: Availability::Missing,
        ..Default::default()
    };
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for view in [RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY] {
            let u = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Nmap";
            for (key, val) in [
                (r"SOFTWARE\Nmap", ""),
                (u, "InstallLocation"),
                (
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\nmap.exe",
                    "",
                ),
            ] {
                match reg(root, key, val, view) {
                    Ok(Some(s)) if !s.trim().is_empty() => {
                        let mut path = PathBuf::from(s.trim().trim_matches('"'));
                        if !path
                            .file_name()
                            .is_some_and(|s| s.eq_ignore_ascii_case("nmap.exe"))
                        {
                            path.push("nmap.exe")
                        }
                        let mut f = detect_candidate(&path, true);
                        if f.state == Availability::Detected {
                            if f.version.is_empty() && key == u {
                                f.version = reg(root, u, "DisplayVersion", view)
                                    .ok()
                                    .flatten()
                                    .filter(|v| {
                                        v.len() < 32
                                            && v.chars().all(|c| {
                                                c.is_ascii_alphanumeric() || ".- ".contains(c)
                                            })
                                    })
                                    .unwrap_or_default()
                            }
                            return f;
                        }
                        if f.state == Availability::Unverified {
                            out.state = Availability::Unverified
                        }
                        out.stale |= f.stale;
                    }
                    Err(_) => out.state = Availability::Unverified,
                    _ => {}
                }
            }
        }
    }
    out
}
