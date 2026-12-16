//! Optional single-purpose UAC operation. Local byte pipe, first-instance only,
//! random name and peer process checks in both directions. The helper accepts
//! only a finite list of GUIDs/LUIDs/indices plus a duration. No file names,
//! commands, paths, credentials, network targets or database access.
use super::*;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::{
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::*},
    UI::Shell::*,
};
use zeroize::Zeroizing;
const MAX_MESSAGE: usize = 48 * 1024 * 1024;
fn name(nonce: Id) -> String {
    format!(r"\\.\pipe\OT-{}", nonce.simple())
}
fn ready(file: &File) -> Result<usize> {
    let mut n = 0u32;
    // SAFETY: the file owns our connected pipe handle. No bytes are copied.
    let ok = unsafe {
        PeekNamedPipe(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut n,
            ptr::null_mut(),
        )
    };
    ensure!(ok != 0, "Kanał PktMon został zamknięty.");
    Ok(n as usize)
}
fn send(f: &mut File, b: &[u8]) -> Result<()> {
    ensure!(b.len() <= MAX_MESSAGE, "Za dużo metadanych PktMon.");
    f.write_all(&(b.len() as u32).to_le_bytes())?;
    f.write_all(b)?;
    Ok(())
}
fn receive(f: &mut File, limit: usize, stop: impl Fn() -> bool) -> Result<Vec<u8>> {
    let mut data = vec![0; 4];
    let mut pos = 0;
    let mut header = true;
    loop {
        ensure!(!stop(), "Przerwano odczyt metadanych.");
        let n = ready(f)?.min(data.len() - pos);
        if n == 0 {
            thread::sleep(Duration::from_millis(32));
            continue;
        }
        f.read_exact(&mut data[pos..pos + n])?;
        pos += n;
        if pos == data.len() {
            if !header {
                return Ok(data);
            }
            let len = u32::from_le_bytes(data[..4].try_into()?) as usize;
            ensure!(
                (1..=limit).contains(&len),
                "Przekroczono limit kanału PktMon."
            );
            data.resize(len, 0);
            header = false;
            pos = 0;
        }
    }
}
fn peer(pid: u32) -> Result<()> {
    // SAFETY: query only the image path. OwnedHandle closes the handle on all paths.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        ensure!(
            !h.is_null(),
            "Nie potwierdzono tożsamości drugiego procesu."
        );
        let _guard = OwnedHandle::from_raw_handle(h);
        let mut path = vec![0u16; 32768];
        let mut n = path.len() as u32;
        ensure!(
            QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut n) != 0
                && n > 0
                && n as usize <= path.len(),
            "Nie odczytano ścieżki procesu."
        );
        let exe = PathBuf::from(OsString::from_wide(&path[..n as usize]));
        ensure!(
            !super::super::is_remote(&exe)
                && exe.canonicalize()? == std::env::current_exe()?.canonicalize()?,
            "Niezgodny proces kanału PktMon."
        );
        Ok(())
    }
}
pub(super) fn elevate(req: &Request, ctl: &Control, start: Instant) -> Result<Observation> {
    let nonce = Id::new_v4();
    let pipe = wide(name(nonce));
    let exe = std::env::current_exe()?;
    ensure!(
        !super::super::is_remote(&exe) && !ctl.stopped(),
        "Przerwano przed uruchomieniem operacji lokalnej."
    );
    let path = wide(exe.as_os_str());
    let params = wide(format!("--observe-pipe {nonce} {}", std::process::id()));
    let runas = wide("runas");
    let directory = wide(system_dir()?);
    // SAFETY: random, nonremote, single-instance pipe, current token default DACL.
    // String buffers stay live through ShellExecuteExW, the process is verified
    // before sending the minimal scope. No token impersonation is performed.
    let (mut f, _child) = unsafe {
        let raw = CreateNamedPipeW(
            pipe.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            16_384,
            65_536,
            4_000,
            ptr::null(),
        );
        ensure!(
            raw != INVALID_HANDLE_VALUE,
            "Nie można utworzyć chronionego kanału lokalnego."
        );
        let pipe = File::from_raw_handle(raw);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpFile: path.as_ptr(),
            lpParameters: params.as_ptr(),
            lpVerb: runas.as_ptr(),
            lpDirectory: directory.as_ptr(),
            nShow: 0,
            ..Default::default()
        };
        ensure!(
            ShellExecuteExW(&mut info) != 0 && !info.hProcess.is_null(),
            "Odmowa UAC lub niedostępna operacja PktMon."
        );
        let child = OwnedHandle::from_raw_handle(info.hProcess);
        let pid = GetProcessId(info.hProcess);
        ensure!(pid != 0, "Brak identyfikatora pomocnika.");
        let deadline = Instant::now();
        loop {
            let connected = ConnectNamedPipe(raw, ptr::null_mut());
            let err = GetLastError();
            if connected == 0 && err == ERROR_PIPE_CONNECTED {
                break;
            }
            if connected != 0 {
                let mut actual = 0;
                if GetNamedPipeClientProcessId(raw, &mut actual) != 0 && actual == pid {
                    break;
                }
            }
            ensure!(
                !ctl.stopped() && deadline.elapsed() < Duration::from_secs(8),
                "Nie nawiązano połączenia z operacją PktMon."
            );
            thread::sleep(Duration::from_millis(50));
        }
        let mut actual = 0;
        ensure!(
            GetNamedPipeClientProcessId(raw, &mut actual) != 0 && actual == pid,
            "Niewłaściwy proces operacji PktMon."
        );
        let wait = PIPE_READMODE_BYTE | PIPE_WAIT;
        ensure!(
            SetNamedPipeHandleState(raw, &wait, ptr::null(), ptr::null()) != 0,
            "Nie można ustawić lokalnego kanału danych."
        );
        (pipe, child)
    };
    let duration = Duration::from_secs(u64::from(req.seconds));
    let available = duration.saturating_sub(start.elapsed()).as_secs() as u32;
    ensure!(available > 0 && !ctl.stopped(), "Minęło okno pomiaru.");
    let request = Request {
        project: req.project,
        keys: req.keys.clone(),
        seconds: available,
    };
    send(&mut f, &serde_json::to_vec(&request)?)?;
    let bytes = Zeroizing::new(receive(&mut f, MAX_MESSAGE, || {
        ctl.stopped() || start.elapsed() > duration + Duration::from_secs(12)
    })?);
    let result: Observation = serde_json::from_slice(&bytes)?;
    ensure!(
        result
            .sets
            .iter()
            .all(|v| req.keys.iter().any(|k| k.0 == v.guid)),
        "Niezgodny zakres odpowiedzi."
    );
    Ok(result)
}
pub fn run_helper(args: &[OsString]) -> Result<()> {
    ensure!(
        args.len() == 3 && args[0] == "--observe-pipe",
        "Niewłaściwy tryb pomocnika."
    );
    let nonce = args[1].to_string_lossy().parse::<Id>()?;
    let expected = args[2].to_string_lossy().parse::<u32>()?;
    ensure!(
        expected > 0 && !nonce.is_nil(),
        "Pusty identyfikator kanału."
    );
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
        .open(name(nonce))?;
    let mut pid = 0;
    // SAFETY: handles are open for the entire query.
    ensure!(
        unsafe { GetNamedPipeServerProcessId(f.as_raw_handle(), &mut pid) } != 0 && expected == pid,
        "Niezgodny proces nadrzędny."
    );
    peer(pid)?;
    let timer = Instant::now();
    let query = receive(&mut f, 16_384, || timer.elapsed() > Duration::from_secs(8))?;
    let req: Request = serde_json::from_slice(&query)?;
    let capability = capability();
    let result = if capability.privileged && capability.live && capability.idle {
        api::run(&req, || ready(&f).is_err()).unwrap_or_else(|e| Observation {
            description: format!("PktMon • {e}"),
            ..Default::default()
        })
    } else {
        Observation {
            description: capability.details,
            ..Default::default()
        }
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&result)?);
    send(&mut f, &bytes)
}
