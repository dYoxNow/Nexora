//! Windows print boundary. Keep the dialog, driver and DC on one worker.
//! The operator chooses a printer. Regression runs have a separate, fixed
//! local PDF queue and never fall back to a physical or default device.
use super::{is_remote, wide};
use crate::reports::archive::Edition;
use anyhow::{Result, bail, ensure};
use std::{
    mem::size_of,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::GlobalFree,
    Graphics::{Gdi::*, Printing::*},
    Storage::Xps::*,
    System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
    UI::{Controls::Dialogs::*, WindowsAndMessaging::GetWindowThreadProcessId},
};

pub enum Target {
    Choose { owner: isize },
    TrainingPdf(PathBuf),
}
pub struct Request {
    pub first: usize,
    pub last: usize,
    pub grey: bool,
    pub target: Target,
}
pub struct Receipt {
    pub job: i32,
    pub first: usize,
    pub last: usize,
    pub file: Option<PathBuf>,
}
struct Apartment;
impl Apartment {
    fn new() -> Result<Self> {
        // SAFETY: no COM object crosses threads. S_OK and S_FALSE need matching release.
        let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        ensure!(
            hr >= 0,
            "Windows nie mógł przygotować okna wydruku. Kod {hr:X}."
        );
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: lifetime is confined to the thread in deliver.
        unsafe { CoUninitialize() }
    }
}
struct Context {
    dc: HDC,
    pending: bool,
}
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: this type uniquely owns a printer DC; handles cannot escape the job.
        unsafe {
            if self.pending {
                AbortDoc(self.dc);
            }
            DeleteDC(self.dc);
        }
    }
}
fn choose(
    owner: isize,
    first: usize,
    last: usize,
    count: usize,
) -> Result<Option<(Context, usize, usize)>> {
    ensure!(
        owner != 0,
        "Nie znaleziono okna nadrzędnego. Ponów po otwarciu widoku."
    );
    let hwnd = owner as *mut std::ffi::c_void;
    let mut pid = 0;
    // SAFETY: the OS validates the value of the window handle.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    ensure!(
        pid == std::process::id(),
        "Okno nadrzędne jest niedostępne."
    );
    let mut options = PRINTDLGW {
        lStructSize: size_of::<PRINTDLGW>() as u32,
        hwndOwner: hwnd,
        nMinPage: 1,
        nMaxPage: count as u16,
        nFromPage: first as u16,
        nToPage: last as u16,
        nCopies: 1,
        Flags: PD_NOSELECTION
            | PD_USEDEVMODECOPIESANDCOLLATE
            | PD_RETURNDC
            | PD_HIDEPRINTTOFILE
            | if first == 1 && last == count {
                0
            } else {
                PD_PAGENUMS
            },
        ..Default::default()
    };
    // SAFETY: PRINTDLGW has the platform ABI, zeroed optional pointers, a live
    // owner and no hooks. Returned HGLOBALs belong to the caller.
    let (ok, code) = unsafe {
        let ok = PrintDlgW(&mut options) != 0;
        let err = if ok { 0 } else { CommDlgExtendedError() };
        if !options.hDevNames.is_null() {
            GlobalFree(options.hDevNames);
        }
        if !options.hDevMode.is_null() {
            GlobalFree(options.hDevMode);
        }
        (ok, err)
    };
    let dc = (!options.hDC.is_null()).then(|| Context {
        dc: options.hDC,
        pending: false,
    });
    if !ok {
        if code == 0 {
            return Ok(None);
        }
        bail!("Nie otwarto ustawień drukarki. Sprawdź usługę drukowania. Kod {code:X}.")
    }
    let Some(dc) = dc else {
        bail!("Nie uzyskano dostępu do wybranej drukarki.")
    };
    let (start, end) = if options.Flags & PD_PAGENUMS != 0 {
        (options.nFromPage as usize, options.nToPage as usize)
    } else {
        (1, count)
    };
    ensure!(
        start > 0 && start <= end && end <= count,
        "Sprawdź zakres stron w oknie drukowania."
    );
    Ok(Some((dc, start, end)))
}

const PDF_PRINTER: &str = "Microsoft Print to PDF";
struct Handle(PRINTER_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: handle from OpenPrinterW, no alias leaves the scope.
        unsafe {
            ClosePrinter(self.0);
        }
    }
}
fn training(path: &Path) -> Result<Context> {
    ensure!(
        path.is_absolute()
            && !is_remote(path)
            && path.extension().is_some_and(|s| s == "pdf")
            && !path.try_exists()?,
        "Wymagana nowa lokalna ścieżka próbnego PDF."
    );
    let name = wide(PDF_PRINTER);
    let mut h = PRINTER_HANDLE::default();
    // SAFETY: nul-terminated fixed local name, no write access requested.
    ensure!(
        unsafe { OpenPrinterW(name.as_ptr(), &mut h, ptr::null()) } != 0,
        "Brak lokalnego sterownika Microsoft Print to PDF."
    );
    let printer = Handle(h);
    let mut cb = 0;
    // SAFETY: first call asks for exact byte count. Subsequent buffer is aligned
    // for PRINTER_INFO_2W, includes all string data and lives through comparison.
    unsafe {
        GetPrinterW(printer.0, 2, ptr::null_mut(), 0, &mut cb);
    }
    ensure!(
        (size_of::<PRINTER_INFO_2W>()..=1_048_576).contains(&(cb as usize)),
        "Błędne dane kolejki PDF."
    );
    let mut data = vec![0usize; (cb as usize).div_ceil(size_of::<usize>())];
    let begin = data.as_mut_ptr().cast::<u8>();
    let cap = cb;
    // SAFETY: returned byte count is rechecked, and all accessed fields are plain values.
    ensure!(
        unsafe { GetPrinterW(printer.0, 2, begin, cap, &mut cb) } != 0
            && cb <= cap
            && cb as usize >= size_of::<PRINTER_INFO_2W>(),
        "Nie odczytano danych drukarki PDF."
    );
    let value = unsafe { &*begin.cast::<PRINTER_INFO_2W>() };
    let specific = |p: *mut u16, target: &str| {
        let Some(n) = (p as usize).checked_sub(begin as usize) else {
            return false;
        };
        let expected = wide(target);
        if n % 2 != 0 || n > cb as usize || expected.len() * 2 > cb as usize - n {
            return false;
        }
        // SAFETY: range and alignment checked above, no unbounded UTF-16 read.
        let slice =
            unsafe { std::slice::from_raw_parts(begin.add(n).cast::<u16>(), expected.len()) };
        String::from_utf16_lossy(slice).eq_ignore_ascii_case(&String::from_utf16_lossy(&expected))
    };
    ensure!(
        value.Attributes & PRINTER_ATTRIBUTE_LOCAL != 0
            && value.Attributes & PRINTER_ATTRIBUTE_NETWORK == 0
            && specific(value.pPortName, "PORTPROMPT:")
            && specific(value.pPrinterName, PDF_PRINTER)
            && specific(value.pDriverName, PDF_PRINTER),
        "Test wymaga lokalnej kolejki Microsoft Print to PDF na PORTPROMPT."
    );
    let driver = wide("WINSPOOL");
    // SAFETY: fixed, verified local PDF queue only; create no default device DC.
    let dc = unsafe { CreateDCW(driver.as_ptr(), name.as_ptr(), ptr::null(), ptr::null()) };
    ensure!(!dc.is_null(), "Nie utworzono kontekstu PDF.");
    Ok(Context { dc, pending: false })
}
struct Dims {
    w: i32,
    h: i32,
    x: i32,
    y: i32,
}
impl Dims {
    fn query(dc: HDC) -> Result<Self> {
        // SAFETY: non-owning borrow during printing with a live DC.
        let read = |index: u32| unsafe { GetDeviceCaps(dc, index as i32) };
        let d = Self {
            w: read(HORZRES),
            h: read(VERTRES),
            x: read(LOGPIXELSX),
            y: read(LOGPIXELSY),
        };
        ensure!(
            [d.w, d.h, d.x, d.y]
                .into_iter()
                .all(|n| (1..=1_000_000).contains(&n)),
            "Sterownik nie podał rozmiaru zadruku."
        );
        Ok(d)
    }
    fn place(&self, w: f64, h: f64) -> (bool, i32, i32) {
        let (a, b) = (self.w as f64 / self.x as f64, self.h as f64 / self.y as f64);
        let rotate = (w > h) != (a > b);
        let (w, h) = if rotate { (h, w) } else { (w, h) };
        let fit = (a / w).min(b / h);
        (
            rotate,
            (fit * w * self.x as f64).round() as i32,
            (fit * h * self.y as f64).round() as i32,
        )
    }
}
fn page(dc: HDC, edition: &Edition, index: usize, grey: bool) -> Result<()> {
    let size = Dims::query(dc)?;
    let page = &edition.pages[index];
    let (rotate, w, h) = size.place(page.width.into(), page.height.into());
    let scale = (size.x.min(size.y) as f32 / 72.).clamp(2., 3.5);
    let rgb = edition.render(index, scale)?;
    let mut img = if rotate {
        image::imageops::rotate90(&rgb)
    } else {
        rgb
    };
    let (cols, rows) = (img.width() as usize, img.height() as usize);
    let stride = (cols * 3).next_multiple_of(4);
    let raw = img.as_mut();
    let mut data = zeroize::Zeroizing::new(vec![0u8; stride * rows]);
    for (input, output) in raw
        .chunks_exact(cols * 3)
        .zip(data.chunks_exact_mut(stride))
    {
        for (src, dst) in input
            .as_chunks::<3>()
            .0
            .iter()
            .zip(output.as_chunks_mut::<3>().0.iter_mut())
        {
            if grey {
                let y = (u32::from(src[0]) * 2126
                    + u32::from(src[1]) * 7152
                    + u32::from(src[2]) * 722
                    + 5000)
                    / 10000;
                dst.fill(y as u8)
            } else {
                dst.copy_from_slice(&[src[2], src[1], src[0]])
            }
        }
    }
    drop(img);
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: cols as i32,
            biHeight: -(rows as i32),
            biPlanes: 1,
            biBitCount: 24,
            biCompression: BI_RGB,
            biSizeImage: data.len() as u32,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: a 4-byte aligned top-down BGR scanline buffer is used synchronously.
    unsafe {
        ensure!(StartPage(dc) > 0, "Nie rozpoczęto strony {}.", index + 1);
        if SetStretchBltMode(dc, HALFTONE) != 0 {
            SetBrushOrgEx(dc, 0, 0, ptr::null_mut());
        }
        let n = StretchDIBits(
            dc,
            (size.w - w) / 2,
            (size.h - h) / 2,
            w,
            h,
            0,
            0,
            cols as i32,
            rows as i32,
            data.as_ptr().cast(),
            &info,
            DIB_RGB_COLORS,
            SRCCOPY,
        );
        ensure!(
            n != 0 && n != GDI_ERROR,
            "Sterownik odrzucił stronę {}.",
            index + 1
        );
        ensure!(
            EndPage(dc) > 0,
            "Nie zakończono wydruku strony {}.",
            index + 1
        );
    }
    Ok(())
}

pub fn deliver(
    edition: &Edition,
    request: Request,
    checkpoint: impl Fn(usize, usize) -> Result<()>,
) -> Result<Option<Receipt>> {
    edition.validate()?;
    let count = edition.pages.len();
    let Request {
        first,
        last,
        grey,
        target,
    } = request;
    ensure!(
        first > 0 && first <= last && last <= count,
        "Zakres stron jest poza dokumentem."
    );
    let _apartment = Apartment::new()?;
    let (mut driver, from, to, file) = match target {
        Target::Choose { owner } => {
            let Some((dc, a, b)) = choose(owner, first, last, count)? else {
                return Ok(None);
            };
            (dc, a, b, None)
        }
        Target::TrainingPdf(file) => {
            ensure!(
                edition.document.demo,
                "Wydruk próbny jest dostępny wyłącznie na danych DEMO."
            );
            (training(&file)?, first, last, Some(file))
        }
    };
    let dc = driver.dc;
    let title = wide(edition.document.filename());
    let filename = file.as_ref().map(wide);
    let doc = DOCINFOW {
        cbSize: size_of::<DOCINFOW>() as i32,
        lpszDocName: title.as_ptr(),
        lpszOutput: filename.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
        ..Default::default()
    };
    let n = to - from + 1;
    checkpoint(0, n)?;
    // SAFETY: local strings (including the optional output path) outlive the spool job.
    let job = unsafe { StartDocW(dc, &doc) };
    ensure!(
        job > 0,
        "Nie rozpoczęto wydruku. Sprawdź kolejkę lub anulowanie zapisu."
    );
    driver.pending = true;
    for i in from..=to {
        checkpoint(i - from, n)?;
        page(dc, edition, i - 1, grey)?;
    }
    checkpoint(n, n)?;
    // SAFETY: exactly one matching StartDocW above; errors trigger AbortDoc.
    ensure!(
        unsafe { EndDoc(dc) } > 0,
        "Kolejka nie potwierdziła dokumentu. Sprawdź jej stan przed ponowieniem."
    );
    driver.pending = false;
    Ok(Some(Receipt {
        job,
        first: from,
        last: to,
        file,
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn placement_obeys_physical_aspect() {
        let d = Dims {
            w: 2400,
            h: 6600,
            x: 300,
            y: 600,
        };
        assert_eq!(d.place(800., 1100.), (false, 2400, 6600));
        assert_eq!(d.place(1100., 800.), (true, 2400, 6600));
        let (_, w, h) = d.place(595.276, 841.89);
        assert!(w < 2400 && w > 2300 && h == 6600);
    }
}
