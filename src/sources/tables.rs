//! Text-only workbooks and delimited files. No field is interpreted as spreadsheet code.
use crate::domain::Fields;
use anyhow::{Context, Result, bail, ensure};
use calamine::{DataRef, Reader as _, Xlsx};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::time::{Duration, Instant};
pub const SCHEMA_ID: &str = "OTREG1";
pub const LIMIT_ROWS: usize = 200_000;
pub const LIMIT_COLS: usize = 512;
pub const LIMIT_CELLS: usize = 3_000_000;
const LIMIT_TEXT: usize = 96 * 1024 * 1024;
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub name: String,
    pub keys: Vec<String>,
    pub rows: Vec<Vec<String>>,
}
impl Table {
    pub fn new(name: &str, keys: &[&str]) -> Self {
        Self {
            name: name.into(),
            keys: keys.iter().map(|k| k.to_string()).collect(),
            rows: Vec::new(),
        }
    }
    pub fn push(&mut self, cells: &[&str]) {
        self.rows
            .push(cells.iter().map(|s| s.to_string()).collect());
    }
    pub fn mapped(&self, i: usize) -> Fields {
        self.keys
            .iter()
            .cloned()
            .zip(self.rows[i].iter().cloned())
            .collect()
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.keys.is_empty()
                && self.keys.len() <= LIMIT_COLS
                && self.rows.len() <= LIMIT_ROWS
                && self.rows.len() * self.keys.len() <= LIMIT_CELLS,
            "Pusta tabela lub przekroczone limity."
        );
        let mut keys = BTreeSet::new();
        for k in &self.keys {
            ensure!(
                super::safe_key(k) && keys.insert(k.trim().to_ascii_lowercase()),
                "Puste, niedozwolone lub powtórzone nagłówki. Sprawdź mapowanie."
            );
        }
        let mut size = 0;
        for row in &self.rows {
            ensure!(row.len() == self.keys.len(), "Nierówna liczba kolumn.");
            for cell in row {
                size += cell.len();
                ensure!(
                    cell.len() <= 128000 && size <= LIMIT_TEXT,
                    "Za dużo danych tekstowych."
                );
            }
        }
        Ok(())
    }
}
fn special(v: &str) -> bool {
    v.starts_with(['\'', '\t', '\r', '\n'])
        || v.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '\u{feff}' | '\u{200b}'))
            .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
}
fn raw(v: &str) -> &str {
    v.strip_prefix('\'')
        .filter(|inner| special(inner))
        .unwrap_or(v)
}
fn valid_delimiter(d: u8) -> Result<()> {
    ensure!(
        matches!(d, b';' | b',' | b'|' | b'\t'),
        "Wybierz średnik, przecinek, tabulator lub pionową kreskę."
    );
    Ok(())
}
fn detect_delimiter(input: &[u8]) -> u8 {
    let mut best = (0, b',');
    for d in *b"\t|;," {
        let mut r = csv::ReaderBuilder::new()
            .delimiter(d)
            .has_headers(false)
            .from_reader(input);
        if let Some(Ok(row)) = r.byte_records().next()
            && row.len() > best.0
        {
            best = (row.len(), d)
        }
    }
    best.1
}
pub fn read_csv(input: &[u8], delimiter: Option<u8>) -> Result<Table> {
    ensure!(input.len() as u64 <= super::MAX_FILE, "Za duży plik CSV.");
    let input = input.strip_prefix(&[239, 187, 191]).unwrap_or(input);
    let d = delimiter.unwrap_or_else(|| detect_delimiter(input));
    valid_delimiter(d)?;
    let mut r = csv::ReaderBuilder::new().delimiter(d).from_reader(input);
    let keys: Vec<_> = r
        .headers()
        .context("Nie odczytano nagłówka UTF-8.")?
        .iter()
        .map(|k| k.trim().to_string())
        .collect();
    let mut t = Table {
        name: "CSV".into(),
        keys,
        ..Default::default()
    };
    t.validate()?;
    let own = t.keys.iter().position(|k| k == "ot_schema");
    let start = Instant::now();
    for (i, row) in r.records().enumerate() {
        let row = row.with_context(|| {
            format!(
                "Sprawdź kodowanie UTF-8, cytowanie i separator w wierszu {}.",
                i + 2
            )
        })?;
        ensure!(
            (i + 1) * t.keys.len() <= LIMIT_CELLS
                && i < LIMIT_ROWS
                && start.elapsed() < Duration::from_secs(30),
            "Limit wierszy lub czasu odczytu CSV."
        );
        let restore = own.is_some_and(|n| row.get(n) == Some(SCHEMA_ID));
        if row.iter().all(str::is_empty) {
            continue;
        }
        t.rows.push(
            row.iter()
                .map(|v| if restore { raw(v) } else { v }.to_string())
                .collect(),
        );
    }
    t.validate()?;
    Ok(t)
}

fn check_xlsx(input: &[u8]) -> Result<()> {
    use quick_xml::{Reader, events::Event};
    ensure!(
        input.len() as u64 <= super::MAX_FILE,
        "Zbyt duży plik XLSX."
    );
    let mut zip = zip::ZipArchive::new(Cursor::new(input))?;
    ensure!(zip.len() <= 768, "Zbyt wiele elementów w XLSX.");
    let mut total = 0u64;
    let mut names = BTreeSet::new();
    let started = Instant::now();
    for n in 0..zip.len() {
        let mut f = zip.by_index(n)?;
        let name = f.name()?.to_ascii_lowercase();
        ensure!(
            f.enclosed_name().is_some()
                && !name.contains(['\\', ':'])
                && !name.split('/').any(|s| s == ".." || s == ".")
                && names.insert(name.clone())
                && !f.encrypted(),
            "Niedozwolona ścieżka w XLSX."
        );
        ensure!(
            !name.ends_with(".bin")
                && !name.starts_with("xl/externallinks/")
                && !name.starts_with("xl/embeddings/")
                && !name.contains("vbaproject")
                && !name.starts_with("xl/activex/"),
            "Usuń makra, obiekty i połączenia zewnętrzne z XLSX."
        );
        total = total.saturating_add(f.size());
        ensure!(
            total <= 192 * 1024 * 1024
                && f.size()
                    <= f.compressed_size()
                        .saturating_mul(1024)
                        .saturating_add(4096),
            "Przekroczony limit dekompresji XLSX."
        );
        if name.ends_with(".xml") || name.ends_with(".rels") {
            let mut xml = Vec::with_capacity(f.size() as usize);
            let size = f.size();
            (&mut f).take(size + 1).read_to_end(&mut xml)?;
            ensure!(
                xml.len() as u64 == size && !xml.contains(&0),
                "Nieprawidłowy rozmiar lub kodowanie XLSX."
            );
            let mut r = Reader::from_reader(xml.as_slice());
            let mut depth = 0u32;
            let mut count = 0usize;
            loop {
                count += 1;
                if count % 2048 == 1 {
                    ensure!(
                        started.elapsed() < Duration::from_secs(45) && count < 16_000_000,
                        "Limit czasu i złożoności arkusza."
                    );
                }
                match r.read_event()? {
                    Event::DocType(_) => bail!("Deklaracja DTD w XLSX."),
                    e @ (Event::Start(_) | Event::Empty(_)) => {
                        if matches!(e, Event::Start(_)) {
                            depth += 1;
                            ensure!(depth <= 96, "Zbyt głęboka struktura XLSX.");
                        }
                        let tag = match e {
                            Event::Start(t) | Event::Empty(t) => t,
                            _ => unreachable!(),
                        };
                        let t = tag.local_name();
                        ensure!(
                            !matches!(
                                t.as_ref(),
                                "f" | "oleObject"
                                    | "externalReference"
                                    | "ddeLink"
                                    | "externalLink"
                                    | "legacyDrawing"
                                    | "formula1"
                                    | "formula2"
                            ),
                            "Zaimportuj arkusz wartości bez formuł i osadzonych obiektów."
                        );
                        if name.ends_with(".rels") {
                            for a in tag.attributes().with_checks(true) {
                                let a = a?;
                                ensure!(
                                    a.key.as_ref() != "TargetMode"
                                        || !a.value.eq_ignore_ascii_case("External"),
                                    "Łącza zewnętrzne w XLSX są niedozwolone."
                                );
                            }
                        }
                    }
                    Event::End(_) => {
                        depth = depth.checked_sub(1).context("Błędna struktura XLSX.")?
                    }
                    Event::Eof => {
                        ensure!(depth == 0, "Niedokończona struktura XLSX.");
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

pub fn sheet_names(input: &[u8]) -> Result<Vec<String>> {
    check_xlsx(input)?;
    let book = Xlsx::new(Cursor::new(input)).context("Nie można odczytać XLSX.")?;
    Ok(book.sheet_names())
}
pub fn read_xlsx(input: &[u8], sheet: Option<&str>) -> Result<Table> {
    check_xlsx(input)?;
    let mut book = Xlsx::new(Cursor::new(input)).context("Nie można odczytać XLSX.")?;
    let name = sheet
        .map(str::to_string)
        .or_else(|| book.sheet_names().first().cloned())
        .context("Brak arkuszy.")?;
    let mut stream = book.worksheet_cells_reader(&name)?;
    let mut rows: BTreeMap<usize, BTreeMap<usize, String>> = BTreeMap::new();
    let started = Instant::now();
    let mut n = 0;
    let mut size = 0;
    while let Some(cell) = stream.next_cell()? {
        let (r, c) = cell.get_position();
        n += 1;
        ensure!(
            n <= (LIMIT_CELLS + LIMIT_COLS * 8)
                && r <= LIMIT_ROWS as u32 + 6
                && c <= LIMIT_COLS as u32 + 1
                && started.elapsed() < Duration::from_secs(45),
            "Przekroczono limit pozycji lub czasu arkusza."
        );
        let v = match cell.get_value() {
            DataRef::Empty => continue,
            DataRef::Error(_) => bail!("Błędna wartość w wierszu {}.", r + 1),
            DataRef::SharedString(s) => s.to_string(),
            DataRef::String(s) | DataRef::DateTimeIso(s) | DataRef::DurationIso(s) => s.clone(),
            DataRef::Int(i) => i.to_string(),
            DataRef::Float(f) => f.to_string(),
            DataRef::Bool(b) => b.to_string(),
            DataRef::DateTime(dt) => {
                ensure!(!dt.is_duration(), "Czas trwania podaj jako tekst.");
                let (y, m, d, h, mi, s, ms) = dt.to_ymd_hms_milli();
                if h == 0 && mi == 0 && s == 0 && ms == 0 {
                    format!("{y:04}-{m:02}-{d:02}")
                } else {
                    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}")
                }
            }
        };
        if v.is_empty() {
            continue;
        }
        size += v.len();
        ensure!(size <= LIMIT_TEXT, "Za dużo danych tekstowych.");
        ensure!(
            rows.entry(r as usize)
                .or_default()
                .insert(c as usize, v)
                .is_none(),
            "Powtórzona komórka."
        );
    }
    let top = *rows.keys().next().context("Brak nagłówka.")?;
    let headers = rows.remove(&top).context("Brakuje nazw kolumn.")?;
    let start = *headers.keys().next().context("Brak nagłówka.")?;
    let end = *headers.keys().next_back().unwrap();
    let mut t = Table {
        name,
        keys: (start..=end)
            .map(|i| headers.get(&i).cloned().unwrap_or_default())
            .collect(),
        rows: Vec::new(),
    };
    t.validate()?;
    for (r, mut row) in rows {
        if r <= top {
            continue;
        }
        ensure!(
            row.keys().all(|c| (start..=end).contains(c)),
            "Dane poza tabelą w wierszu {}.",
            r + 1
        );
        ensure!(
            (t.rows.len() + 1) * t.keys.len() <= LIMIT_CELLS,
            "Za duża tabela."
        );
        t.rows.push(
            (start..=end)
                .map(|i| row.remove(&i).unwrap_or_default())
                .collect(),
        );
    }
    t.validate()?;
    Ok(t)
}
