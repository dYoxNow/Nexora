//! Windows Packet Monitor v1. All handles are process-local. No global
//! start/stop, filter reset, ETL file or raw data crosses the boundary.
use super::{nmap, wide};
use crate::{
    audit::Control,
    domain::*,
    sources::capture::{Analysis, Sample},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsString, c_void},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    ptr,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{
        LibraryLoader::*, SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
    },
};
mod api;
mod helper;
pub use helper::run_helper;
const SNAP: u16 = 96;
const LIMIT: u64 = 64 * 1024 * 1024;
#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub description: String,
    pub sets: Vec<Measurement>,
    pub interrupted: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Measurement {
    pub guid: String,
    pub source: Source,
    pub records: Vec<Record>,
}
#[derive(Clone, Debug, Default)]
pub struct Capability {
    pub installed: bool,
    pub tool: String,
    pub library: String,
    pub pcapng: bool,
    pub live: bool,
    pub privileged: bool,
    pub idle: bool,
    pub details: String,
}
pub(super) fn system_dir() -> Result<PathBuf> {
    let mut buf = vec![0u16; 32768];
    // SAFETY: system call writes at most the specified UTF-16 capacity.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(n > 0 && n < buf.len(), "Brak ścieżki systemowej.");
    Ok(OsString::from_wide(&buf[..n]).into())
}
fn query(args: &[&str]) -> Result<String> {
    let root = system_dir()?;
    let mut child = Command::new(root.join("PktMon.exe"))
        .current_dir(root)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let timer = Instant::now();
    while child.try_wait()?.is_none() {
        if timer.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Przekroczono czas odczytu stanu PktMon.")
        }
        thread::sleep(Duration::from_millis(15))
    }
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success() && output.stdout.len() <= 16 * 1024,
        "Nie udało się potwierdzić stanu PktMon."
    );
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
fn idle(raw: &str) -> bool {
    // Fail closed on localized or unrecognised messages, multiple status lines,
    // permissions errors, and a session owned by another user.
    matches!(
        raw.trim().trim_end_matches('.'),
        "Packet Monitor is not running"
            | "Packet Monitor is not active"
            | "Monitor pakietów nie jest uruchomiony"
    )
}
fn supports_version(v: &str) -> bool {
    let v = v
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default();
    matches!(v.as_slice(),[10,0,build,_] if *build>=26100)
}
pub fn capability() -> Capability {
    let mut c = Capability::default();
    let Ok(root) = system_dir() else {
        c.details = "Nie ustalono lokalizacji PktMon.".into();
        return c;
    };
    let tool = root.join("PktMon.exe");
    let dll = root.join("PktMonApi.dll");
    c.installed = tool.is_file();
    if !c.installed {
        c.details = "Brak systemowego PktMon.".into();
        return c;
    }
    c.tool = nmap::version(&tool).unwrap_or_default();
    c.library = nmap::version(&dll).unwrap_or_default();
    c.pcapng = query(&["etl2pcap", "/?"])
        .is_ok_and(|s| s.contains("etl2pcap") && s.contains("--component-id"));
    c.live = supports_version(&c.library) && api::Api::load().is_ok();
    // SAFETY: no parameters or external memory. Query token membership only.
    c.privileged = unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 };
    c.idle = query(&["status"]).is_ok_and(|s| idle(&s));
    c.details = if !c.live {
        "Brak kompletnego API strumieniowego v1 na obsługiwanym buildzie."
    } else if !c.privileged {
        "Dostęp do PktMon wymaga osobnego uprawnienia. Wybrano liczniki."
    } else if !c.idle {
        "Trwa sesja lub nie potwierdzono bezczynności. Nie zmieniano filtrów."
    } else {
        "Dostępne API v1. Wymagane potwierdzenie GUID i zakresu."
    }
    .into();
    c
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    project: Id,
    keys: Vec<(String, u64, u32)>,
    seconds: u32,
}
fn eligible(a: &Adapter) -> bool {
    a.active_ethernet()
        && a.if_type == 6
        && a.guid.parse::<Id>().is_ok_and(|id| !id.is_nil())
        && a.index != 0
        && a.luid != 0
}
fn validate_scope(req: &Request) -> Result<Vec<Adapter>> {
    ensure!(
        (1..=3600).contains(&req.seconds) && (1..=32).contains(&req.keys.len()),
        "Brak zakresu PktMon lub przekroczono limit."
    );
    let (cards, _) = super::cards()?;
    let mut scope = vec![];
    let mut unique = Ids::new();
    for (guid, luid, index) in &req.keys {
        let mut matching = cards
            .iter()
            .filter(|a| eligible(a) && a.key_matches(guid, *index, *luid));
        let a = matching
            .next()
            .context("Nie potwierdzono GUID, LUID i indeksu Ethernet.")?;
        ensure!(
            matching.next().is_none() && unique.insert(guid.parse()?),
            "Niejednoznaczny identyfikator karty."
        );
        scope.push(a.clone())
    }
    Ok(scope)
}
fn observe(
    project: Id,
    cards: &[Adapter],
    seconds: u32,
    elevate: bool,
    ctl: &Control,
) -> Result<Observation> {
    let start = Instant::now();
    let req = Request {
        project,
        keys: cards
            .iter()
            .filter(|a| eligible(a))
            .map(|a| (a.guid.clone(), a.luid, a.index))
            .collect(),
        seconds,
    };
    ensure!(
        !req.keys.is_empty(),
        "Nie wybrano aktywnego fizycznego Ethernet z weryfikowalnym GUID. Tylko liczniki."
    );
    let c = capability();
    ensure!(c.live && !ctl.stopped(), "{}", c.details);
    if !c.privileged && elevate {
        return helper::elevate(&req, ctl, start);
    }
    ensure!(c.privileged && c.idle, "{}", c.details);
    api::run(&req, || {
        ctl.stopped() || start.elapsed() >= Duration::from_secs(u64::from(seconds))
    })
}
pub fn collect(
    project: Id,
    cards: &[Adapter],
    seconds: u32,
    elevate: bool,
    ctl: &Control,
) -> Observation {
    observe(project, cards, seconds, elevate, ctl).unwrap_or_else(|e| Observation {
        description: format!("PktMon • {e} Zachowano pomiar liczników i obsługę plików offline."),
        ..Default::default()
    })
}
struct Sink {
    sources: std::collections::BTreeMap<u16, usize>,
    samples: Vec<Sample>,
    seen: u64,
    failed: bool,
    missed: Vec<u64>,
    edges: Vec<Option<u16>>,
}
impl Sink {
    fn consume(&mut self, entry: api::Header, frame: &[u8], misses: u64) {
        if self.failed {
            return;
        }
        let Some(&ix) = self.sources.get(&entry.component) else {
            self.failed = true;
            return;
        };
        if entry.kind != 1 || frame.len() > usize::from(SNAP) || entry.time < 116444736000000000 {
            self.failed = true;
            return;
        }
        self.seen += frame.len() as u64;
        if self.seen > LIMIT || self.edges[ix].is_some_and(|p| p != entry.edge) {
            self.failed = true;
            return;
        }
        self.edges[ix] = Some(entry.edge);
        let time = (entry.time - 116444736000000000).checked_mul(100);
        self.missed[ix] = self.missed[ix].saturating_add(misses);
        // The stream describes prefixes, not original frame lengths. The model
        // explicitly labels measured bytes as prefix volume.
        if self.samples[ix]
            .observe(time, frame.len() as u32, frame)
            .is_err()
        {
            self.failed = true;
        }
    }
    fn finish(self, req: &Request, cards: &[Adapter]) -> Result<Observation> {
        let mut result = Observation {
            description: format!(
                "PktMon v1 • strumień do {SNAP} B, bez plików. Wolumen dotyczy widocznych nagłówków i fragmentów. Możliwe kopie i brakujące kierunki. Porównuj karty oddzielnie. Podczas odbioru odczytano {} B.",
                self.seen
            ),
            ..Default::default()
        };
        ensure!(
            !self.failed,
            "Przerwano własną sesję. Utracono jednoznaczność źródła, przekroczono limit lub nie można odczytać metadanych. Pominięto próbkę."
        );
        for (n, mut sample) in self.samples.into_iter().enumerate() {
            let a = &cards[n];
            if sample.frames == 0 {
                continue;
            }
            sample.dropped = Some(self.missed[n]);
            let analysis = Analysis {
                samples: vec![sample],
                sections: 1,
                ..Default::default()
            };
            let base = Project {
                id: req.project,
                ..Default::default()
            };
            let mut src = Source::new(
                req.project,
                &a.net(),
                "Pomiar metadanych Windows",
                "PktMon",
                &Id::new_v4().as_bytes()[..],
            );
            src.version = "API 1.0 • prefiksy 96 B".into();
            let mut imp = analysis.into_import(&base, src)?;
            for r in &mut imp.records {
                r.data.insert("guid".into(), a.guid.clone());
                if r.section == "capture" {
                    r.data.insert(
                        "volume_type".into(),
                        "Liczba zarejestrowanych bajtów prefiksów".into(),
                    );
                }
            }
            imp.source.sha256 = hash(serde_json::to_vec(&imp.records)?);
            result.sets.push(Measurement {
                guid: a.guid.clone(),
                source: imp.source,
                records: imp.records,
            });
        }
        Ok(result)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_status_never_means_idle() {
        assert!(!idle("Packet Monitor is running."));
        assert!(!idle("Access denied"));
        assert!(!idle("Packet Monitor is not running.\nSession 2 active"));
        assert!(idle("Packet Monitor is not running.\r\n"));
        assert!(supports_version("10.0.26100.9818"));
        assert!(!supports_version("10.0.19045.1"));
    }
    #[test]
    fn broken_scope_discards_entire_stream() {
        let mut sink = Sink {
            sources: [(4, 0)].into(),
            samples: vec![Sample::new(0, 0, "Ethernet", 1)],
            seen: 0,
            failed: false,
            missed: vec![0],
            edges: vec![None],
        };
        let mut header = api::Header::default();
        header.component = 4;
        header.kind = 1;
        header.time = 116444736000000000 + 123;
        sink.consume(header, &[0; 14], 0);
        assert!(!sink.failed);
        header.component = 5;
        sink.consume(header, &[0; 14], 0);
        assert!(sink.failed);
    }
}
