//! Text-only workbooks and delimited files. No field is interpreted as spreadsheet code.
use crate::{catalog, domain::*};
use anyhow::{Context, Result, bail, ensure};
use calamine::{DataRef, Reader as _, Xlsx};
use rust_xlsxwriter::{Color, DocProperties, Format, FormatAlign, Workbook};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::time::{Duration, Instant};
pub const SCHEMA_ID: &str = "OTREG1";
const RESERVED: &[&str] = &[
    "uuid",
    "revision",
    "domain",
    "lifecycle",
    "asset_uuid",
    "refs",
    "links",
    "ot_source",
    "ot_section",
    "ot_schema",
    "ot_time",
    "ot_attachments",
    "ot_approved",
    "ot_updated",
    "ot_author",
];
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
                catalog::safe_key(k) && keys.insert(k.trim().to_ascii_lowercase()),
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
fn column(k: &str) -> String {
    if RESERVED.contains(&k) || k.starts_with("field.") {
        format!("field.{k}")
    } else {
        k.to_string()
    }
}
pub fn column_name(k: &str) -> &str {
    k.strip_prefix("field.").unwrap_or(k)
}
pub fn data_fields(row: &Fields) -> Fields {
    row.iter()
        .filter(|(k, _)| !RESERVED.contains(&k.as_str()))
        .map(|(k, v)| (column_name(k).to_string(), v.clone()))
        .collect()
}
fn join_ids(ids: &Ids) -> String {
    ids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}
pub fn inventory(p: &Project, selection: Option<&Ids>, cols: Option<&[String]>) -> Table {
    let iter = || {
        p.data
            .assets
            .values()
            .filter(|a| selection.is_none_or(|s| s.contains(&a.id)))
    };
    let columns = cols.map_or_else(|| catalog::all_fields(iter()), |cols| cols.to_owned());
    let mut table = Table::new("Inwentaryzacja", &[]);
    table.keys = columns.iter().map(|k| column(k)).collect();
    table.keys.extend(
        [
            "uuid",
            "revision",
            "domain",
            "lifecycle",
            "links",
            "ot_attachments",
            "ot_approved",
            "ot_author",
            "ot_updated",
            "ot_section",
            "ot_schema",
        ]
        .map(String::from),
    );
    for a in iter() {
        let mut v = columns
            .iter()
            .map(|k| a.value(k).to_string())
            .collect::<Vec<_>>();
        v.extend([
            a.id.to_string(),
            a.rev.to_string(),
            a.domain.clone(),
            a.lifecycle.clone(),
            join_ids(&a.links),
            join_ids(&a.attachments),
            a.approved.iter().cloned().collect::<Vec<_>>().join("; "),
            a.author.clone(),
            a.updated.to_string(),
            "asset".to_string(),
            SCHEMA_ID.to_string(),
        ]);
        table.rows.push(v);
    }
    table
}
pub fn records(p: &Project, section: &str, selection: Option<&Ids>) -> Table {
    let iter = || {
        p.data
            .records
            .values()
            .filter(|r| r.section == section && selection.is_none_or(|s| s.contains(&r.id)))
    };
    let mut table = Table::new(catalog::title(section, false), &[]);
    let mut keys: Vec<String> = catalog::group(section)
        .into_iter()
        .flat_map(|g| g.fields())
        .map(str::to_string)
        .collect();
    for r in iter() {
        for k in r.data.keys() {
            if !keys.contains(k) {
                keys.push(k.to_owned());
            }
        }
    }
    keys.sort_by_key(|k| match k.as_str() {
        "id" => 0,
        "name" => 1,
        "result" | "answer" => 2,
        _ => 3,
    });
    table.keys = keys.iter().map(|k| column(k)).collect();
    table.keys.extend(
        [
            "uuid",
            "revision",
            "domain",
            "asset_uuid",
            "refs",
            "ot_source",
            "ot_time",
            "ot_approved",
            "ot_author",
            "ot_updated",
            "ot_section",
            "ot_schema",
        ]
        .map(String::from),
    );
    for r in iter() {
        let mut v = keys.iter().map(|k| r.get(k).to_owned()).collect::<Vec<_>>();
        v.extend([
            r.id.to_string(),
            r.revision.to_string(),
            r.domain.clone(),
            r.asset.map(|id| id.to_string()).unwrap_or_default(),
            join_ids(&r.refs),
            r.source.map(|id| id.to_string()).unwrap_or_default(),
            r.at.to_string(),
            r.approved.to_string(),
            r.author.clone(),
            r.modified.to_string(),
            section.to_string(),
            SCHEMA_ID.to_string(),
        ]);
        table.rows.push(v);
    }
    table
}
pub fn linked(p: &Project) -> Vec<Table> {
    let mut out = vec![inventory(p, None, None)];
    let sections: BTreeSet<_> = p
        .data
        .records
        .values()
        .map(|r| r.section.as_str())
        .collect();
    for key in sections {
        out.push(records(p, key, None))
    }
    let mut sources = Table::new(
        "Źródła",
        &[
            "uuid", "name", "type", "domain", "at", "digest", "count", "imported", "complete",
        ],
    );
    let mut services = Table::new(
        "Usługi XML",
        &[
            "asset_uuid",
            "ot_source",
            "protocol",
            "port",
            "state",
            "name",
            "product",
            "version",
            "method",
            "confidence",
            "at",
        ],
    );
    let mut evidence = Table::new(
        "Obserwacje",
        &[
            "asset_uuid",
            "field",
            "value",
            "ot_source",
            "domain",
            "at",
            "imported",
            "strength",
        ],
    );
    let mut docs = Table::new(
        "Załączniki",
        &["uuid", "name", "description", "at", "digest", "restricted"],
    );
    for s in p.data.sources.values() {
        sources.push(&[
            &s.id.to_string(),
            &s.name,
            &s.kind,
            &s.domain,
            &s.observed.to_string(),
            &s.sha256,
            &s.count.to_string(),
            &s.imported.to_string(),
            &s.complete.to_string(),
        ]);
        for h in &s.hosts {
            for port in &h.ports {
                services.push(&[
                    &h.id.to_string(),
                    &s.id.to_string(),
                    &port.protocol,
                    &port.number.to_string(),
                    &port.state,
                    &port.service,
                    &port.product,
                    &port.version,
                    &port.method,
                    &port.confidence.map(|c| c.to_string()).unwrap_or_default(),
                    &h.at.to_string(),
                ]);
            }
        }
    }
    for a in p.data.assets.values() {
        for (field, values) in &a.observations {
            for e in values {
                evidence.push(&[
                    &a.id.to_string(),
                    field,
                    &e.value,
                    &e.source.to_string(),
                    &e.domain,
                    &e.at.to_string(),
                    &e.imported.to_string(),
                    e.strength.label(),
                ]);
            }
        }
    }
    for f in p.data.files.values() {
        docs.push(&[
            &f.id.to_string(),
            &f.name,
            &f.description,
            &f.at.to_string(),
            &f.digest,
            &f.restricted.to_string(),
        ])
    }
    out.extend([sources, services, evidence, docs]);
    out
}
pub fn dictionary(tables: &[Table]) -> Table {
    let mut table = Table::new(
        "Słownik pól",
        &[
            "Klucz",
            "Znaczenie",
            "Format i weryfikacja",
            "Edycja",
            "Field",
        ],
    );
    let mut done = BTreeSet::new();
    for t in tables {
        for name in &t.keys {
            if done.insert(name) {
                let key = column_name(name);
                let mode = if RESERVED.contains(&name.as_str()) && name != "lifecycle" {
                    "Systemowe"
                } else {
                    "Tekst"
                };
                table.push(&[
                    name,
                    catalog::label(key, false),
                    catalog::hint(key, false),
                    mode,
                    catalog::label(key, true),
                ]);
            }
        }
    }
    table
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delimited {
    pub delimiter: u8,
    pub bom: bool,
}
pub const EXCEL: Delimited = Delimited {
    delimiter: b';',
    bom: true,
};
pub const UNIVERSAL: Delimited = Delimited {
    delimiter: b',',
    bom: false,
};
fn special(v: &str) -> bool {
    v.starts_with(['\'', '\t', '\r', '\n'])
        || v.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '\u{feff}' | '\u{200b}'))
            .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
}
pub fn neutral(v: &str) -> Cow<'_, str> {
    if special(v) {
        Cow::Owned(format!("'{v}"))
    } else {
        Cow::Borrowed(v)
    }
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
pub fn csv_bytes(t: &Table, format: Delimited) -> Result<Vec<u8>> {
    t.validate()?;
    valid_delimiter(format.delimiter)?;
    let mut w = csv::WriterBuilder::new()
        .delimiter(format.delimiter)
        .terminator(csv::Terminator::CRLF)
        .quote_style(csv::QuoteStyle::Always)
        .from_writer(if format.bom {
            vec![239, 187, 191]
        } else {
            Vec::new()
        });
    w.write_record(&t.keys)?;
    for row in &t.rows {
        for v in row {
            w.write_field(neutral(v).as_bytes())?
        }
        w.write_record(None::<&str>)?
    }
    Ok(w.into_inner()?)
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

fn width(t: &Table, col: usize) -> f64 {
    let k = &t.keys[col];
    let title = catalog::label(k, false).chars().count();
    let base = match k.as_str() {
        "uuid" | "asset_uuid" | "ot_source" => 40,
        "digest" => 68,
        "name"
        | "device"
        | "action"
        | "evidence"
        | "ip"
        | "reason"
        | "risk"
        | "Format i weryfikacja" => 36,
        _ => 16,
    };
    let cell = t
        .rows
        .iter()
        .take(4000)
        .map(|row| {
            row[col]
                .lines()
                .map(|line| line.chars().count())
                .max()
                .unwrap_or_default()
        })
        .max()
        .unwrap_or_default()
        .min(55);
    ((title + 4)
        .max(base)
        .max(cell + 3)
        .max(k.chars().count() + 5)
        .min(70)) as f64
}
fn sheet_name(s: &str, used: &mut BTreeSet<String>) -> String {
    let clean = s
        .replace(['*', '[', ']', '/', '\\', ':', '?', '\''], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut tmp: String = clean.chars().take(30).collect();
    if tmp.is_empty() || tmp.eq_ignore_ascii_case("history") {
        tmp = "Rejestr".into()
    }
    let mut name = tmp.clone();
    let mut i = 2usize;
    while !used.insert(name.to_lowercase()) {
        name = format!("{} {i}", tmp.chars().take(25).collect::<String>());
        i += 1;
    }
    name
}
const TAB_HEADER: &str = "OTREG1   /   ";
const VIEW_HEADER: &str = "DOKUMENT   /   ";
pub fn xlsx(tables: &[Table], title: &str, author: &str, with_dict: bool) -> Result<Vec<u8>> {
    ensure!(
        !tables.is_empty() && tables.len() <= 96,
        "Wybierz od 1 do 96 tabel."
    );
    let mut out = Workbook::new();
    out.set_properties(
        &DocProperties::new()
            .set_title(title)
            .set_author(author)
            .set_category("Dokumentacja techniczna"),
    );
    let mut used = BTreeSet::new();
    let navy = Color::RGB(0x102F4A);
    let base = Format::new()
        .set_font_name("Calibri")
        .set_font_size(11)
        .set_align(FormatAlign::VerticalCenter)
        .set_align(FormatAlign::Left)
        .set_indent(1);
    let banner = base
        .clone()
        .set_font_size(17)
        .set_bold()
        .set_font_color(Color::White)
        .set_background_color(navy);
    let sub = base
        .clone()
        .set_font_size(10)
        .set_font_color(0x344E69u32)
        .set_background_color(0xE3EDF6u32);
    let head = base
        .clone()
        .set_font_size(11)
        .set_text_wrap()
        .set_bold()
        .set_background_color(0x175170u32)
        .set_font_color(Color::White);
    let code = base
        .clone()
        .set_font_size(10)
        .set_background_color(0xDEEBF0u32)
        .set_font_color(0x163C54u32);
    let locked = code.clone().set_background_color(0xE2E7EFu32);
    let entry = base
        .clone()
        .set_font_color(0x144C80u32)
        .set_text_wrap()
        .set_num_format("@");
    let meta = entry.clone().set_font_color(0x445C72u32);
    let dark = entry.clone().set_font_color(0x182F45u32);
    let formats = [entry, meta, dark].map(|f| {
        [
            f.clone().set_background_color(0xFFFFFFu32),
            f.set_background_color(0xF1F6FAu32),
        ]
    });
    let ok = base
        .clone()
        .set_font_color(0x075546u32)
        .set_bold()
        .set_background_color(0xDBF5EAu32)
        .set_num_format("@");
    let fail = ok
        .clone()
        .set_font_color(0x8B302Eu32)
        .set_background_color(0xFDEAE5u32);
    let warn = ok
        .clone()
        .set_font_color(0x734910u32)
        .set_background_color(0xFFF2CCu32);
    let dict = with_dict.then(|| dictionary(tables));
    let started = Instant::now();
    let mut cells = 0;
    for (n, t) in tables.iter().chain(&dict).enumerate() {
        t.validate()?;
        cells += t.keys.len() * t.rows.len();
        ensure!(cells <= LIMIT_CELLS, "Podziel eksport na mniejsze tabele.");
        let editing = t.keys.iter().any(|k| k == "ot_schema");
        let ws = out.add_worksheet();
        let name = sheet_name(&t.name, &mut used);
        let last = t.keys.len() as u16;
        let end_row = 4 + t.rows.len() as u32;
        let freeze = if last > 2 { 3 } else { 2 };
        let header = if editing { TAB_HEADER } else { VIEW_HEADER };
        ws.set_name(&name)?
            .set_screen_gridlines(false)
            .set_zoom(90)
            .set_tab_color(if n == 0 {
                0x12557Cu32
            } else if editing {
                0x0E8278u32
            } else {
                0x748DA3u32
            })
            .set_landscape()
            .set_paper_size(if last > 7 { 8 } else { 9 })
            .set_print_fit_to_pages(last.div_ceil(7), 0)
            .set_footer("&L&A&R&P / &N")
            .set_repeat_rows(1, 4)?
            .set_repeat_columns(1, freeze - 1)?
            .set_freeze_panes(5, freeze)?
            .set_column_width(0, 2.4)?
            .set_row_height(0, 9)?
            .set_row_height(1, 35)?
            .set_row_height(2, 25)?
            .set_row_height(3, if with_dict { 34 } else { 6 })?
            .set_row_height(4, if with_dict { 23 } else { 36 })?;
        let span = last.clamp(2, 7);
        ws.merge_range(
            1,
            1,
            1,
            span,
            &format!("{header}{name}   ·   {title}"),
            &banner,
        )?;
        let note = if editing {
            "Niebieski tekst można edytować. Zachowaj UUID i wersję. Powiązania zmieniaj w projekcie."
        } else {
            "Odczyt danych dokumentu. Powiązania i decyzje potwierdzaj w rejestrze."
        };
        ws.merge_range(
            2,
            1,
            2,
            span,
            &format!("{} pozycji   /   {note}", t.rows.len()),
            &sub,
        )?;
        let mut widths = Vec::new();
        for (col, k) in t.keys.iter().enumerate() {
            let w = width(t, col);
            widths.push(w);
            let x = 1 + col as u16;
            ws.set_column_width(x, w)?;
            if with_dict {
                ws.write_string_with_format(3, x, catalog::label(column_name(k), false), &head)?
                    .write_string_with_format(
                        4,
                        x,
                        k,
                        if RESERVED.contains(&k.as_str()) {
                            &locked
                        } else {
                            &code
                        },
                    )?;
            } else {
                ws.write_string_with_format(4, x, k, &head)?;
            }
        }
        if last == 1 {
            ws.set_column_width(2, 90.)?;
        }
        if span <= 3 && widths.iter().sum::<f64>() < 104. {
            ws.set_column_width(
                span,
                widths[span as usize - 1] + 104. - widths.iter().sum::<f64>(),
            )?;
        }
        ws.autofilter(4, 1, end_row.max(5), last)?;
        for (row, data) in t.rows.iter().enumerate() {
            if row % 500 == 0 {
                ensure!(
                    started.elapsed() < Duration::from_secs(120),
                    "Przekroczono czas budowy arkusza."
                );
            }
            let mut lines = 1usize;
            for (c, v) in data.iter().enumerate() {
                let k = t.keys[c].as_str();
                let style = if !editing {
                    2
                } else if RESERVED.contains(&k) && k != "lifecycle" {
                    1
                } else {
                    0
                };
                let mut f = &formats[style][row % 2];
                if matches!(k, "result" | "Wynik" | "Ocena" | "Result") {
                    f = match v.as_str() {
                        "PASS" => &ok,
                        "FAIL" => &fail,
                        "PARTIAL" | "MANUAL_REVIEW" => &warn,
                        _ => f,
                    };
                }
                if v.is_empty() {
                    if t.rows.len() < 2000 {
                        ws.write_blank(row as u32 + 5, c as u16 + 1, f)?;
                    }
                    continue;
                }
                let est = v
                    .lines()
                    .map(|l| {
                        l.chars()
                            .count()
                            .div_ceil(((widths[c] - 3.) * 0.85) as usize)
                            .max(1)
                    })
                    .sum::<usize>();
                lines = lines.max(est);
                ws.write_string_with_format(row as u32 + 5, c as u16 + 1, v, f)?;
            }
            ws.set_row_height(row as u32 + 5, (lines as f64 * 15.0 + 10.0).min(408.0))?;
        }
    }
    out.save_to_buffer().context("Nie udało się utworzyć XLSX.")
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
    let first = rows
        .values()
        .next()
        .and_then(|r| r.values().next())
        .context("Brak treści arkusza.")?;
    let top = if first.starts_with(TAB_HEADER) || first.starts_with(VIEW_HEADER) {
        4
    } else {
        *rows.keys().next().context("Brak nagłówka.")?
    };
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
