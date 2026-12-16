//! Windows x64 Packet Monitor v1 ABI. Dynamic dispatch keeps old Windows
//! installations usable. No API entry point for global capture is resolved.
use super::*;
type H = *mut c_void;
type Initialize = unsafe extern "system" fn(u32, *mut c_void, *mut H) -> i32;
type EnumSources = unsafe extern "system" fn(H, u32, u8, usize, *mut usize, *mut c_void) -> i32;
type Create = unsafe extern "system" fn(H, *const u16, *mut H) -> i32;
type Add = unsafe extern "system" fn(H, *const Spec) -> i32;
type Stream = unsafe extern "system" fn(H, *const Config, *mut H) -> i32;
type Attach = unsafe extern "system" fn(H, H) -> i32;
type SetActive = unsafe extern "system" fn(H, u8) -> i32;
type Close = unsafe extern "system" fn(H);
#[repr(C)]
struct Config {
    context: *mut c_void,
    event: Option<unsafe extern "system" fn(*mut c_void, *const c_void, u32)>,
    data: Option<unsafe extern "system" fn(*mut c_void, *const Descriptor)>,
    multiplier: u16,
    truncation: u16,
}
#[repr(C)]
struct Descriptor {
    data: *const u8,
    size: u32,
    metadata: u32,
    offset: u32,
    length: u32,
    missed_write: u32,
    missed_read: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Header {
    group: u64,
    packet: u16,
    count: u16,
    direction: u16,
    pub kind: u16,
    pub component: u16,
    pub edge: u16,
    reserved: u16,
    reason: u32,
    location: u32,
    processor: u16,
    pub time: u64,
}
#[repr(C)]
struct Spec {
    kind: u32,
    name: [u16; 64],
    description: [u16; 128],
    id: u32,
    secondary: u32,
    parent: u32,
    present: u32,
    detail: [u64; 2],
}
const _: () = assert!(
    size_of::<Spec>() == 424
        && size_of::<Header>() == 48
        && size_of::<Descriptor>() == 32
        && size_of::<Config>() == 32
);

struct Module(HMODULE);
impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: the module's single LoadLibraryExW reference is held by this guard.
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
pub(super) struct Api {
    initialize: Initialize,
    enumerate: EnumSources,
    create: Create,
    add: Add,
    stream: Stream,
    attach: Attach,
    active: SetActive,
    close_stream: Close,
    close_session: Close,
    uninitialize: Close,
    _dll: Module,
}
impl Api {
    pub(super) fn load() -> Result<Self> {
        // SAFETY: resolve only the versioned system ABI. No search in the application's
        // current directory. Each pointer lives no longer than the module guard.
        unsafe {
            let dll = LoadLibraryExW(
                wide("PktMonApi.dll").as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            ensure!(!dll.is_null(), "Brak systemowego PktMonApi.dll.");
            let dll = Module(dll);
            macro_rules! function {
                ($name:literal,$ty:ty) => {{
                    let f = GetProcAddress(dll.0, concat!("PacketMonitor", $name, "\0").as_ptr())
                        .context("Niepełne API Packet Monitor.")?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f)
                }};
            }
            Ok(Self {
                initialize: function!("Initialize", Initialize),
                enumerate: function!("EnumDataSources", EnumSources),
                create: function!("CreateLiveSession", Create),
                add: function!("AddSingleDataSourceToSession", Add),
                stream: function!("CreateRealtimeStream", Stream),
                attach: function!("AttachOutputToSession", Attach),
                active: function!("SetSessionActive", SetActive),
                close_stream: function!("CloseRealtimeStream", Close),
                close_session: function!("CloseSessionHandle", Close),
                uninitialize: function!("Uninitialize", Close),
                _dll: dll,
            })
        }
    }
}
fn check(rc: i32) -> Result<()> {
    ensure!(
        rc == 0,
        "Windows nie potwierdził operacji PktMon ({rc:08X})."
    );
    Ok(())
}
struct Session<'a> {
    api: &'a Api,
    driver: H,
    session: H,
    stream: H,
    active: bool,
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        // SAFETY: only non-null handles returned for this invocation are used.
        // The stream is closed before the memory containing the callback state drops.
        unsafe {
            if self.active {
                (self.api.active)(self.session, 0);
            }
            if !self.stream.is_null() {
                (self.api.close_stream)(self.stream);
            }
            if !self.session.is_null() {
                (self.api.close_session)(self.session);
            }
            if !self.driver.is_null() {
                (self.api.uninitialize)(self.driver);
            }
        }
    }
}
struct Sources {
    buffer: Vec<u64>,
    indices: Vec<usize>,
}
impl Sources {
    fn read(s: &Session<'_>, hidden: bool) -> Result<Self> {
        let mut required = 0;
        // SAFETY: initial call reports required size, second call has an aligned,
        // initialized buffer of at least the reported byte count.
        unsafe {
            (s.api.enumerate)(
                s.driver,
                1,
                u8::from(hidden),
                0,
                &mut required,
                ptr::null_mut(),
            );
        }
        ensure!(
            (16..=4 * 1024 * 1024).contains(&required),
            "Niedostępny wykaz źródeł PktMon."
        );
        let mut buffer = vec![0u64; required.div_ceil(8)];
        let cap = required;
        let ptr = buffer.as_mut_ptr();
        // SAFETY: same arguments as for the size query, with output storage.
        check(unsafe {
            (s.api.enumerate)(
                s.driver,
                1,
                u8::from(hidden),
                cap,
                &mut required,
                ptr.cast(),
            )
        })?;
        ensure!(
            (16..=cap).contains(&required),
            "Zmienny rozmiar danych PktMon."
        );
        let n = buffer[0] as u32 as usize;
        let first = 8 + n * 8;
        ensure!(
            n > 0 && n <= 8192 && first + n * size_of::<Spec>() <= required,
            "Nierozpoznany układ źródeł monitorowania."
        );
        let mut indices = vec![];
        for addr in &buffer[1..=n] {
            let offset = (*addr as usize)
                .checked_sub(ptr as usize)
                .context("Identyfikator poza wykazem PktMon.")?;
            ensure!(
                offset >= first
                    && offset.is_multiple_of(8)
                    && offset <= required - size_of::<Spec>(),
                "Niezgodny format wpisu źródła."
            );
            indices.push(offset / 8);
        }
        let mut spans = indices.clone();
        spans.sort_unstable();
        ensure!(
            spans
                .windows(2)
                .all(|ab| (ab[1] - ab[0]) * 8 >= size_of::<Spec>()),
            "Niejednoznaczne źródła PktMon."
        );
        Ok(Self { buffer, indices })
    }
    fn items(&self) -> impl Iterator<Item = &Spec> {
        self.indices.iter().map(|pos| {
            // SAFETY: all indices have been checked for alignment, size and
            // containment in the owned backing allocation. Spec contains integers only.
            unsafe { &*self.buffer.as_ptr().add(*pos).cast::<Spec>() }
        })
    }
}
impl Spec {
    fn guid(&self) -> Option<Id> {
        if self.kind != 1 || self.present != 1 || self.id == 0 || self.id > u16::MAX as u32 {
            return None;
        }
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.detail[0].to_le_bytes());
        bytes[8..].copy_from_slice(&self.detail[1].to_le_bytes());
        Some(Id::from_bytes_le(bytes))
    }
}
fn map<'a>(
    visible: &'a Sources,
    all: &Sources,
    cards: &[Adapter],
) -> Result<(Vec<&'a Spec>, Sink)> {
    let mut targets = vec![];
    let mut links = std::collections::BTreeMap::new();
    let mut samples = vec![];
    for (n, card) in cards.iter().enumerate() {
        let id = card.guid.parse::<Id>()?;
        let mut matching = visible.items().filter(|s| s.guid() == Some(id));
        let entry = matching
            .next()
            .context("Brak komponentu z dokładnie tym GUID karty.")?;
        ensure!(
            matching.next().is_none(),
            "Wiele punktów obserwacji dla GUID."
        );
        let hidden = all
            .items()
            .filter(|s| s.guid() == Some(id))
            .collect::<Vec<_>>();
        ensure!(
            hidden.iter().any(|h| h.id == entry.id),
            "Niespójna lista źródeł ukrytych."
        );
        for spec in hidden {
            for key in [spec.id, spec.secondary, entry.id, entry.secondary]
                .into_iter()
                .filter(|v| *v != 0)
            {
                ensure!(
                    key <= u16::MAX as u32
                        && all
                            .items()
                            .filter(|it| it.id == key || it.secondary == key)
                            .all(|it| it.guid() == Some(id)),
                    "Konflikt numerów komponentów PktMon."
                );
                ensure!(
                    links.insert(key as u16, n).is_none_or(|old| old == n),
                    "Powtórzony punkt obserwacji."
                );
            }
        }
        let mut sample = Sample::new(0, n as u32, &card.name, 1);
        sample.snap = u32::from(SNAP);
        sample.unit = 10_000_000;
        targets.push(entry);
        samples.push(sample);
    }
    ensure!(
        !targets.is_empty(),
        "Nie wybrano odpowiedniej karty fizycznej."
    );
    Ok((
        targets,
        Sink {
            sources: links,
            samples,
            seen: 0,
            missed: vec![0; cards.len()],
            failed: false,
            edges: vec![None; cards.len()],
        },
    ))
}
unsafe extern "system" fn on_data(user: *mut c_void, desc: *const Descriptor) {
    if user.is_null() || desc.is_null() {
        return;
    }
    // SAFETY: the stable Box<Mutex<Sink>> is released after closing the stream.
    let state = unsafe { &*user.cast::<Mutex<Sink>>() };
    let _ = std::panic::catch_unwind(|| {
        let Ok(mut out) = state.lock() else { return };
        // SAFETY: Packet Monitor provides the data descriptor until callback return.
        let d = unsafe { &*desc };
        let len = d.size as usize;
        let start = d.offset as usize;
        let end = start + d.length as usize;
        let head = d.metadata as usize;
        if d.data.is_null()
            || len > 1024 * 1024
            || d.length > u32::from(SNAP)
            || head + size_of::<Header>() > len
            || end > len
        {
            out.failed = true;
            return;
        }
        // SAFETY: the driver owns this single event. Both slices are in bounds.
        // No raw frame is copied, persisted or lent past the callback.
        let (meta, bytes) = unsafe {
            (
                d.data.add(head).cast::<Header>().read_unaligned(),
                std::slice::from_raw_parts(d.data.add(start), d.length as usize),
            )
        };
        out.consume(
            meta,
            bytes,
            u64::from(d.missed_write) + u64::from(d.missed_read),
        );
    });
}
pub(super) fn run(req: &Request, stop: impl Fn() -> bool) -> Result<Observation> {
    let cards = validate_scope(req)?;
    ensure!(
        !stop() && idle(&query(&["status"])?),
        "Brak potwierdzenia wolnej sesji PktMon."
    );
    let api = Api::load()?;
    let mut sink;
    let mut s = Session {
        api: &api,
        driver: ptr::null_mut(),
        session: ptr::null_mut(),
        stream: ptr::null_mut(),
        active: false,
    };
    // SAFETY: v1 initialize, no extension, owned handle slot.
    check(unsafe { (api.initialize)(0x10000, ptr::null_mut(), &mut s.driver) })?;
    ensure!(!s.driver.is_null(), "Brak uchwytu PktMon.");
    let primary = Sources::read(&s, false)?;
    let all = Sources::read(&s, true)?;
    let (specs, state) = map(&primary, &all, &cards)?;
    sink = Box::new(Mutex::new(state));
    let name = wide(format!("OT-{}", Id::new_v4()));
    let config = Config {
        context: ptr::from_mut(&mut *sink).cast(),
        event: None,
        data: Some(on_data),
        multiplier: 1,
        truncation: SNAP,
    };
    ensure!(
        !stop() && idle(&query(&["status"])?),
        "W międzyczasie zmienił się stan PktMon."
    );
    // SAFETY: valid initialized driver, lifetime-bound enum results, application-only
    // handles and stable callback memory. No activation until every add succeeds.
    unsafe {
        check((api.create)(s.driver, name.as_ptr(), &mut s.session))?;
        ensure!(!s.session.is_null(), "Brak własnej sesji PktMon.");
        for source in specs {
            check((api.add)(s.session, source))?
        }
        check((api.stream)(s.driver, &config, &mut s.stream))?;
        ensure!(!s.stream.is_null(), "Brak strumienia PktMon.");
        check((api.attach)(s.session, s.stream))?;
        ensure!(
            !stop() && idle(&query(&["status"])?),
            "Brak gwarancji wyłączności sesji."
        );
        validate_scope(req)?;
        check((api.active)(s.session, 1))?;
        s.active = true;
    }
    let timer = Instant::now();
    while !stop() && timer.elapsed() < Duration::from_secs(req.seconds as u64) {
        if sink
            .lock()
            .map_err(|_| anyhow::anyhow!("Błąd odczytu metadanych."))?
            .failed
        {
            break;
        }
        if cards
            .iter()
            .any(|a| !super::super::counter(a, 0).is_ok_and(|v| v.up))
        {
            bail!("Karta zmieniła stan lub identyfikator. Przerwano strumień.")
        }
        thread::sleep(Duration::from_millis(80))
    }
    drop(s);
    let sample = sink
        .into_inner()
        .map_err(|_| anyhow::anyhow!("Uszkodzona próbka."))?;
    sample.finish(req, &cards)
}
