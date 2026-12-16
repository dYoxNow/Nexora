//! Durable, immutable report revisions. Stored page operations are data, never
//! drawing scripts or external font names. Verify limits before rasterising.
use super::*;
use crate::sources::tables::{self, Delimited, Table};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use std::collections::BTreeSet;
use std::io::Read;
use std::sync::Arc;

const MAX_MODEL: u64 = 192 * 1024 * 1024;
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub paper: Option<Paper>,
    pub hidden: BTreeSet<String>,
    pub omit_map: bool,
}
impl Options {
    pub fn apply(&self, d: &mut Document) {
        if let Some(size) = self.paper {
            d.sheet = size
        }
        d.sections
            .retain(|s| s.required || !self.hidden.contains(&s.title));
        if self.omit_map && d.kind != Kind::Map {
            d.graph = None;
            d.positions.clear()
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Edition {
    pub document: Document,
    pub pages: Vec<Page>,
    pub sha256: String,
}
impl Edition {
    pub fn validate(&self) -> Result<()> {
        let d = &self.document;
        ensure!(
            d.version == 1
                && self.sha256.len() == 64
                && d.number.len() <= 100
                && d.number
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "Nieobsługiwany numer lub wersja dokumentu."
        );
        ensure!(
            !self.pages.is_empty() && self.pages.len() <= 10000 && d.sections.len() <= 95,
            "Błędna liczba stron lub sekcji."
        );
        for s in &d.sections {
            ensure!(
                s.refs.len() == s.rows.len()
                    && s.heads.len() == s.widths.len()
                    && s.rows.iter().all(|r| r.len() == s.heads.len()),
                "Błędna liczba kolumn dokumentu."
            );
        }
        if !d.logo.is_empty() {
            logo_dimensions(&d.logo)?;
        }
        for page in &self.pages {
            ensure!(
                [Paper::Portrait, Paper::Landscape, Paper::A3]
                    .iter()
                    .any(|s| s.size() == (page.width, page.height))
                    && page.ops.len() < 1_000_000,
                "Nieprawidłowy format lub złożoność strony."
            );
            let point = |[x, y]: [f32; 2]| {
                (-1.0..=page.width + 1.).contains(&x) && (-1.0..=page.height + 1.).contains(&y)
            };
            for op in &page.ops {
                let valid = match op {
                    Op::Text { x, y, pt, s, .. } => {
                        point([*x, *y]) && (0.01..=64.).contains(pt) && s.len() <= 16_384
                    }
                    Op::Line { a, b, pt, .. } => {
                        point(*a) && point(*b) && (0.01..=32.).contains(pt)
                    }
                    Op::Box { xy, wh, .. } | Op::Logo { xy, wh } => {
                        point(*xy)
                            && wh[0] >= 0.
                            && wh[1] >= 0.
                            && point([xy[0] + wh[0], xy[1] + wh[1]])
                    }
                };
                ensure!(
                    valid,
                    "Element poza arkuszem „{}”. Zmień zakres mapy lub układ strony.",
                    page.heading
                );
            }
        }
        Ok(())
    }
    fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut buffer = ZlibEncoder::new(Vec::new(), Compression::fast());
        serde_json::to_writer(&mut buffer, self)?;
        ensure!(
            buffer.total_in() <= MAX_MODEL,
            "Dokument przekracza limit 192 MiB. Zmniejsz zakres."
        );
        Ok(buffer.finish()?)
    }
    fn decode(blob: &[u8]) -> Result<Self> {
        let mut plain = zeroize::Zeroizing::new(Vec::new());
        ZlibDecoder::new(blob)
            .take(MAX_MODEL + 1)
            .read_to_end(&mut plain)?;
        ensure!(
            plain.len() as u64 <= MAX_MODEL,
            "Przekroczono limit odczytu raportu."
        );
        let edition: Self =
            serde_json::from_slice(&plain).context("Uszkodzony model dokumentu.")?;
        edition.validate()?;
        Ok(edition)
    }
    pub fn render(&self, index: usize, scale: f32) -> Result<image::RgbImage> {
        let page = self.pages.get(index).context("Brak strony.")?;
        vector::raster(page, scale.clamp(0.06, 5.), Some(&self.document.logo))
    }
    pub fn search(&self, term: &str) -> Vec<usize> {
        self.pages
            .iter()
            .enumerate()
            .filter(|(_, p)| term.trim().is_empty() || p.contains(term.trim()))
            .map(|(i, _)| i)
            .collect()
    }
}
pub fn logo_dimensions(data: &[u8]) -> Result<(u32, u32)> {
    ensure!(
        data.len() <= 8 * 1024 * 1024,
        "Logo nie może przekraczać 8 MiB."
    );
    let reader = image::ImageReader::new(std::io::Cursor::new(data)).with_guessed_format()?;
    ensure!(
        matches!(
            reader.format(),
            Some(image::ImageFormat::Png | image::ImageFormat::Jpeg)
        ),
        "Wybierz PNG lub JPEG."
    );
    let (w, h) = reader.into_dimensions()?;
    ensure!(
        (1..=2048).contains(&w) && (1..=2048).contains(&h),
        "Maksymalny rozmiar logo to 2048 × 2048."
    );
    Ok((w, h))
}
pub fn set_logo(p: &mut Project, bytes: &[u8]) -> Result<()> {
    logo_dimensions(bytes)?;
    let mut clean = std::io::Cursor::new(vec![]);
    image::load_from_memory(bytes)?.write_to(&mut clean, image::ImageFormat::Png)?;
    let raw = clean.into_inner();
    logo_dimensions(&raw)?;
    let sha = p.put_blob(raw);
    p.reg().org.insert("logo".into(), sha);
    p.touch();
    Ok(())
}
#[derive(Clone, Debug)]
pub struct OpenReport {
    pub meta: ReportRef,
    pub edition: Arc<Edition>,
    pub pdf: Arc<Vec<u8>>,
}
impl OpenReport {
    pub fn document(&self) -> &Document {
        &self.edition.document
    }
    pub fn create(p: &Project, s: &Snapshot, kind: Kind, options: &Options) -> Result<Self> {
        let rev = p
            .reports
            .iter()
            .filter(|r| r.snapshot == s.id && r.kind == kind.code())
            .map(|r| r.revision)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .context("Wyczerpano numerację raportu.")?;
        let mut d = build(p, s, kind, rev);
        options.apply(&mut d);
        Self::assemble(d, s.id)
    }
    pub(crate) fn assemble(d: Document, snapshot: Id) -> Result<Self> {
        let pages = paginate(&d);
        let bytes = pdf(&d, &pages)?;
        let checksum = hash(&bytes);
        let meta = ReportRef {
            id: Id::new_v4(),
            snapshot,
            title: d.title.clone(),
            kind: d.kind.code().into(),
            revision: d.revision,
            at: d.date,
            author: d.author.clone(),
            approved: false,
            pdf: checksum.clone(),
            site: d.site.clone(),
            number: d.number.clone(),
            ..Default::default()
        };
        let edition = Edition {
            document: d,
            pages,
            sha256: checksum,
        };
        edition.validate()?;
        Ok(Self {
            meta,
            edition: Arc::new(edition),
            pdf: Arc::new(bytes),
        })
    }
    pub fn persist(&mut self, p: &mut Project) -> Result<Id> {
        ensure!(
            p.snapshots.iter().any(|s| s.id == self.meta.snapshot),
            "Brak migawki źródłowej."
        );
        ensure!(
            !p.reports.iter().any(|r| r.id == self.meta.id
                || r.snapshot == self.meta.snapshot
                    && r.kind == self.meta.kind
                    && r.revision == self.meta.revision),
            "Rewizja została już zapisana."
        );
        ensure!(
            self.edition.sha256 == self.meta.pdf && hash(&*self.pdf) == self.meta.pdf,
            "Zmieniony dokument."
        );
        self.meta.model = p.put_blob(self.edition.encode()?);
        p.blobs
            .entry(self.meta.pdf.clone())
            .or_insert_with(|| self.pdf.clone());
        p.reports.push(self.meta.clone());
        p.touch();
        Ok(self.meta.id)
    }
    pub fn read(p: &Project, id: Id) -> Result<Self> {
        let meta = p
            .reports
            .iter()
            .find(|r| r.id == id)
            .context("Brak dokumentu.")?
            .clone();
        let pdf = p
            .blobs
            .get(&meta.pdf)
            .context("Brak oryginału PDF.")?
            .clone();
        let model = p.blobs.get(&meta.model).context("Brak danych wydania.")?;
        ensure!(
            hash(&*pdf) == meta.pdf && hash(&**model) == meta.model && pdf.starts_with(b"%PDF-"),
            "Niezgodny dokument lub podgląd."
        );
        let ed = Edition::decode(model)?;
        let d = &ed.document;
        ensure!(
            ed.sha256 == meta.pdf
                && d.number == meta.number
                && d.revision == meta.revision
                && d.kind.code() == meta.kind
                && d.title == meta.title
                && d.date == meta.at,
            "Niezgodna rewizja podglądu i dokumentu."
        );
        Ok(Self {
            meta,
            pdf,
            edition: Arc::new(ed),
        })
    }
    pub fn xlsx(&self) -> Result<Vec<u8>> {
        let d = self.document();
        let mut overview = Table::new("Informacje", &["Pozycja", "Wartość"]);
        for (name, value) in [
            ("Dokument", d.filename()),
            ("Tytuł", d.title.clone()),
            ("Data", iso(d.date)),
            ("Autor", d.author.clone()),
            ("Obiekt", d.site.clone()),
            ("Klasyfikacja", d.class.clone()),
            ("Organizacja", d.organization.clone()),
            ("SHA-256 PDF", self.meta.pdf.clone()),
        ] {
            overview.push(&[name, &value])
        }
        for (k, v) in &d.stats {
            overview.push(&[k, v])
        }
        let mut sheets = vec![overview];
        for s in &d.sections {
            if !s.note.is_empty() {
                sheets[0].push(&[&s.title, &s.note])
            }
            if s.rows.is_empty() {
                continue;
            }
            sheets.push(Table {
                name: s.title.clone(),
                keys: s.heads.clone(),
                rows: s.rows.clone(),
            })
        }
        tables::xlsx(
            &sheets,
            &format!("{} • {}", d.filename(), d.title),
            &d.author,
            false,
        )
    }
    pub fn csv(&self, dialect: Delimited) -> Result<Vec<u8>> {
        let d = self.document();
        let mut t = Table::new(
            "Dokument",
            &["Dokument", "Sekcja", "Wiersz", "Pole", "Wartość"],
        );
        let name = d.filename();
        for (k, v) in [
            ("Tytuł", &d.title),
            ("Autor", &d.author),
            ("Obiekt", &d.site),
            ("Klasyfikacja", &d.class),
            ("Data", &iso(d.date)),
            ("SHA-256 PDF", &self.meta.pdf),
        ] {
            t.push(&[&name, "Informacje", "0", k, v])
        }
        for (k, v) in &d.stats {
            t.push(&[&name, "Wskaźniki", "0", k, v])
        }
        for s in &d.sections {
            if !s.note.is_empty() {
                t.push(&[&name, &s.title, "0", "Uwagi", &s.note])
            }
            for (i, row) in s.rows.iter().enumerate() {
                let index = (i + 1).to_string();
                for (k, v) in s.heads.iter().zip(row) {
                    t.push(&[&name, &s.title, &index, k, v])
                }
            }
        }
        tables::csv_bytes(&t, dialect)
    }
    pub fn json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(self.document())?)
    }
}
pub fn create(p: &mut Project, snapshot: Id, kind: Kind, options: &Options) -> Result<OpenReport> {
    let s = p
        .snapshots
        .iter()
        .find(|s| s.id == snapshot)
        .context("Nie znaleziono migawki.")?;
    let mut report = OpenReport::create(p, s, kind, options)?;
    report.persist(p)?;
    Ok(report)
}
pub fn approve(p: &mut Project, id: Id) -> Result<()> {
    ensure!(
        !p.author.trim().is_empty(),
        "Wpisz autora decyzji w ustawieniach projektu."
    );
    let r = p
        .reports
        .iter_mut()
        .find(|r| r.id == id)
        .context("Nie znaleziono dokumentu.")?;
    ensure!(!r.approved, "Dokument jest już zatwierdzony.");
    r.approved = true;
    r.approved_by = p.author.clone();
    r.approved_at = now();
    if let Some(s) = p.snapshots.iter_mut().find(|s| s.id == r.snapshot) {
        Arc::make_mut(s).approved = true
    }
    p.stamp("report-approved", id);
    Ok(())
}
