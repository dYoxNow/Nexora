//! Page coordinates in PDF points, from the top left. Text uses a baseline.
use super::typeface::font;
use super::*;
pub const NAVY: [u8; 3] = [21, 50, 78];
const TEXT: [u8; 3] = [32, 53, 71];
const MID: [u8; 3] = [63, 86, 106];
const TINT: [u8; 3] = [232, 239, 244];
const RULE: [u8; 3] = [201, 213, 224];
const PALE: [u8; 3] = [246, 248, 250];
const M: f32 = 35.;
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Default)]
pub enum Paper {
    #[default]
    Portrait,
    Landscape,
    A3,
}
impl Paper {
    pub fn size(self) -> (f32, f32) {
        match self {
            Self::Portrait => (595.276, 841.89),
            Self::Landscape => (841.89, 595.276),
            Self::A3 => (1190.55, 841.89),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Op {
    Text {
        x: f32,
        y: f32,
        pt: f32,
        bold: bool,
        // Old stored editions used Lato for every character, including
        // missing glyphs. Retain their original layout in the print preview.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        fallback: bool,
        rgb: [u8; 3],
        s: String,
    },
    Line {
        a: [f32; 2],
        b: [f32; 2],
        pt: f32,
        rgb: [u8; 3],
        dash: bool,
    },
    Box {
        xy: [f32; 2],
        wh: [f32; 2],
        rgb: [u8; 3],
    },
    Logo {
        xy: [f32; 2],
        wh: [f32; 2],
    },
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Page {
    pub width: f32,
    pub height: f32,
    pub ops: Vec<Op>,
    pub heading: String,
}
fn advance(c: char, bold: bool) -> f32 {
    let f = super::typeface::face_for(c, bold);
    f.advance(f.glyph(c))
}
pub fn width(s: &str, pt: f32, bold: bool) -> f32 {
    s.chars().map(|c| advance(c, bold)).sum::<f32>() * pt
}
pub fn fit(s: &str, max: f32, pt: f32, bold: bool) -> String {
    if width(s, pt, bold) <= max {
        return s.replace(['\r', '\n', '\t'], " ");
    }
    let mut sz = advance('…', bold) * pt;
    let mut data = String::new();
    for c in s.chars() {
        sz += advance(c, bold) * pt;
        if sz > max {
            break;
        }
        data.push(c)
    }
    data.push('…');
    data
}
// Keep short overlong tokens such as file names or hashes legible. Prefer
// a separator near the middle when two complete lines suffice.
fn balanced_split(word: &str, w: f32, max: f32, bold: bool) -> Option<(usize, f32)> {
    if w > 2. * max {
        return None;
    }
    let mut x = 0.;
    let mut chosen = None;
    let mut best = f32::MAX;
    for (i, c) in word.char_indices() {
        x += advance(c, bold);
        if x > max {
            break;
        }
        if w - x > max || i + c.len_utf8() == word.len() {
            continue;
        }
        let natural = matches!(c, '-' | '_' | '/' | '–');
        let score = (w * 0.5 - x).abs() / w + if natural { 0. } else { 0.13 };
        if score < best {
            best = score;
            chosen = Some((i + c.len_utf8(), x));
        }
    }
    chosen
}
pub fn wrap(s: &str, max: f32, pt: f32, bold: bool) -> Vec<String> {
    let mut out = Vec::new();
    let max = (max / pt).max(0.8);
    for paragraph in s.split('\n') {
        let mut line = String::new();
        let mut size = 0.;
        let blank = advance(' ', bold);
        for word in paragraph.split_whitespace() {
            let w = width(word, 1., bold);
            if !line.is_empty() && size + blank + w > max {
                out.push(std::mem::take(&mut line));
                size = 0.
            }
            if !line.is_empty() {
                line.push(' ');
                size += blank
            }
            if w > max
                && let Some((cut, first)) = balanced_split(word, w, max, bold)
            {
                out.push(word[..cut].to_owned());
                line.push_str(&word[cut..]);
                size = w - first;
            } else if w > max {
                for c in word.chars() {
                    let a = advance(c, bold);
                    if size + a > max && !line.is_empty() {
                        out.push(std::mem::take(&mut line));
                        size = 0.
                    }
                    line.push(c);
                    size += a
                }
            } else {
                line.push_str(word);
                size += w
            }
        }
        out.push(line)
    }
    out
}
impl Page {
    pub fn blank(p: Paper, heading: &str) -> Self {
        let (width, height) = p.size();
        Self {
            width,
            height,
            heading: heading.into(),
            ops: vec![],
        }
    }
    pub fn text(&mut self, xy: [f32; 2], pt: f32, bold: bool, rgb: [u8; 3], s: impl Into<String>) {
        let s = s.into();
        if !s.is_empty() {
            let primary = font(bold);
            self.ops.push(Op::Text {
                x: xy[0],
                y: xy[1],
                pt,
                bold,
                fallback: s.chars().any(|c| primary.lacks(c)),
                rgb,
                s,
            });
        }
    }
    pub fn line(&mut self, a: [f32; 2], b: [f32; 2], pt: f32, rgb: [u8; 3], dash: bool) {
        self.ops.push(Op::Line {
            a,
            b,
            pt,
            rgb,
            dash,
        })
    }
    pub fn rect(&mut self, xy: [f32; 2], wh: [f32; 2], rgb: [u8; 3]) {
        self.ops.push(Op::Box { xy, wh, rgb })
    }
    fn header(&mut self, d: &Document) {
        let w = self.width - 2. * M;
        self.rect([M, 24.], [w, 2.4], NAVY);
        let mut dx = 0.;
        if !d.logo.is_empty()
            && let Ok(reader) =
                image::ImageReader::new(std::io::Cursor::new(&d.logo)).with_guessed_format()
            && let Ok((lw, lh)) = reader.into_dimensions()
            && lw > 0
            && lh > 0
        {
            let scale = (20. / lh as f32).min(60. / lw as f32);
            self.ops.push(Op::Logo {
                xy: [M, 29.],
                wh: [lw as f32 * scale, lh as f32 * scale],
            });
            dx = lw as f32 * scale + 9.;
        }
        let right = format!(
            "{}    /    R{:02}    /    {}",
            d.number,
            d.revision,
            day(d.date)
        );
        let visible = format!("{}{}", if d.demo { "DEMO    /    " } else { "" }, d.class);
        let available = (w - dx - width(&right, 8.4, true) - 13.).max(0.);
        // The entire classification must survive even a long organisation
        // name next to a wide logo. The full organisation is on page one.
        let full = format!("{visible}    /    {}", d.organization);
        if d.organization.is_empty() {
            self.text([M + dx, 42.], 8.4, true, NAVY, visible);
        } else if width(&full, 8.4, true) <= available {
            self.text([M + dx, 42.], 8.4, true, NAVY, full);
        } else if width(&d.organization, 8., false) <= available {
            self.text([M + dx, 36.5], 8.4, true, NAVY, visible);
            self.text([M + dx, 47.], 8., false, MID, &d.organization);
        } else {
            // The organisation appears unabridged in the opening block.
            self.text([M + dx, 42.], 8.4, true, NAVY, visible);
        }
        self.text(
            [self.width - M - width(&right, 8.4, true), 42.],
            8.4,
            true,
            MID,
            right,
        );
    }
    fn footer(&mut self, d: &Document, i: usize, total: usize) {
        let h = self.height;
        self.line([M, h - 39.], [self.width - M, h - 39.], 0.7, RULE, false);
        let s = format!("{}    /    {}", d.site, d.title);
        self.text(
            [M, h - 23.],
            8.3,
            false,
            MID,
            fit(&s, self.width - M * 2. - 105., 8.3, false),
        );
        let r = format!("{i}   /   {total}");
        self.text(
            [self.width - M - width(&r, 8.3, true), h - 23.],
            8.3,
            true,
            NAVY,
            r,
        );
    }
    pub fn contains(&self, search: &str) -> bool {
        let query = search
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if query.is_empty() {
            return true;
        }
        let mut previous = String::new();
        let mut last = None;
        for op in &self.ops {
            if let Op::Text { s, x, y, pt, .. } = op {
                let value = s
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_lowercase();
                if value.contains(&query) {
                    return true;
                }
                if let Some((a, b)) = last
                    && f32::abs(a - *x) < 0.4
                    && *y > b
                    && *y - b < pt * 2.2
                {
                    previous.push(' ');
                    previous.push_str(&value);
                    if previous.contains(&query) {
                        return true;
                    }
                    if previous.len() > query.len() + 512 {
                        let mut start = previous.len() - query.len();
                        while !previous.is_char_boundary(start) {
                            start += 1
                        }
                        previous.drain(..start);
                    }
                } else {
                    previous = value
                }
                last = Some((*x, *y));
            } else {
                last = None;
            }
        }
        false
    }
}
struct Composer<'a> {
    d: &'a Document,
    pages: Vec<Page>,
    y: f32,
    contents: Vec<(String, usize)>,
}
impl Composer<'_> {
    fn current(&mut self) -> &mut Page {
        self.pages.last_mut().expect("page initialized")
    }
    fn next(&mut self, title: &str) {
        let mut p = Page::blank(self.d.sheet, title);
        p.header(self.d);
        self.pages.push(p);
        self.y = 66.
    }
    fn remaining(&self) -> f32 {
        self.d.sheet.size().1 - 53. - self.y
    }
    fn start(&mut self) {
        self.next(&self.d.title);
        let w = self.d.sheet.size().0 - 2. * M;
        let d = self.d;
        self.current()
            .text([M, 84.], 23., true, NAVY, fit(&d.title, w, 23., true));
        let mut info = format!("{}    /    {}    /    {}", d.site, d.author, iso(d.date));
        let printed_in_header = self.current().ops.iter().any(|op| matches!(op,Op::Text{s,..} if s == &d.organization || s.ends_with(&format!("    /    {}",d.organization))));
        if !d.organization.is_empty() && !printed_in_header {
            info.push_str("    /    ");
            info.push_str(&d.organization);
        }
        let mut y = 105.;
        for s in wrap(&info, w, 10., false) {
            if y > d.sheet.size().1 - 58. {
                self.next(&d.title);
                y = self.y + 10.;
            }
            self.current().text([M, y], 10., false, MID, s);
            y += 13.
        }
        y += 7.;
        if !d.stats.is_empty() {
            if y + 48. > d.sheet.size().1 - 53. {
                self.next(&d.title);
                y = self.y;
            }
            let p = self.current();
            let width = (w + 6.) / d.stats.len() as f32;
            for (i, (k, v)) in d.stats.iter().enumerate() {
                let x = M + width * i as f32;
                p.rect([x, y], [width - 6., 48.], PALE);
                p.rect([x, y], [2., 48.], NAVY);
                p.text(
                    [x + 11., y + 15.],
                    8.6,
                    false,
                    MID,
                    fit(k, width - 22., 8.6, false),
                );
                p.text(
                    [x + 11., y + 35.],
                    14.,
                    true,
                    NAVY,
                    fit(v, width - 22., 14., true),
                );
            }
            y += 66.;
        }
        self.y = y;
    }
    fn table_header(&mut self, title: &str, heads: &[Vec<String>], widths: &[f32], cont: bool) {
        let header = if cont {
            format!("{title}  /  ciąg dalszy")
        } else {
            title.to_owned()
        };
        let y = self.y;
        let p = self.current();
        p.text(
            [M, y + 9.],
            12.,
            true,
            NAVY,
            fit(&header, p.width - 2. * M, 12., true),
        );
        let mut x = M;
        let ht = heads.iter().map(Vec::len).max().unwrap_or_default() as f32 * 10.8 + 10.;
        p.rect([M, y + 19.], [p.width - 2. * M, ht], TINT);
        for (col, lines) in heads.iter().enumerate() {
            for (i, s) in lines.iter().enumerate() {
                p.text([x + 5., y + 32. + 10.8 * i as f32], 8.4, true, NAVY, s);
            }
            x += widths[col];
        }
        self.y = y + 19. + ht;
    }
    fn section(&mut self, s: &Section) {
        let full = self.d.sheet.size().0 - 2. * M;
        let total = s.widths.iter().sum::<f32>().max(1.);
        let widths = s
            .widths
            .iter()
            .map(|w| w * full / total)
            .collect::<Vec<_>>();
        let heads = s
            .heads
            .iter()
            .zip(&widths)
            .map(|(h, w)| wrap(h, w - 10., 8.4, true))
            .collect::<Vec<_>>();
        let hh = heads.iter().map(Vec::len).max().unwrap_or_default() as f32 * 10.8 + 29.;
        let notes = if s.note.is_empty() {
            vec![]
        } else {
            wrap(&s.note, full - 16., 9., false)
        };
        let height = if s.title == "Podpisy stron" { 42. } else { 9. };
        let note_h = if notes.is_empty() {
            0.
        } else {
            notes.len() as f32 * 12. + 12.
        };
        let fresh = self.d.sheet.size().1 - 119.;
        let layout_row = |row: &Vec<String>| {
            let lines = widths
                .iter()
                .enumerate()
                .map(|(i, w)| wrap(row.get(i).map_or("", String::as_str), w - 10., 8.6, false))
                .collect::<Vec<_>>();
            let count = lines.iter().map(Vec::len).max().unwrap_or(1);
            (lines, count)
        };
        // Reserve space for two short final entries. Avoid a trailing page
        // consisting solely of a repeated table heading and one identifier.
        let pair_height = if s.rows.len() >= 2 {
            let last = &s.rows[s.rows.len() - 2..];
            let both = last
                .iter()
                .map(|r| layout_row(r).1 as f32 * 11.6 + height)
                .sum::<f32>()
                + note_h;
            if both + hh <= fresh && both <= fresh * 0.4 {
                both
            } else {
                0.
            }
        } else {
            0.
        };
        // Keep the first complete row with its heading when it fits on a
        // fresh page. For a very tall row keep at least three lines.
        let mut rows = s.rows.iter().map(layout_row).peekable();
        let need = if let Some((_, count)) = rows.peek() {
            let row_h = height + *count as f32 * 11.6;
            let foot = if s.rows.len() == 1 && hh + row_h + note_h <= fresh {
                note_h
            } else {
                0.
            };
            hh + if hh + row_h <= fresh {
                if s.rows.len() == 2 && pair_height > 0. {
                    pair_height
                } else {
                    row_h + foot
                }
            } else {
                height + 34.8
            }
        } else {
            (18. + note_h).min(fresh)
        };
        if self.remaining() < need + 0.02 && self.y > 66.1 {
            self.next(&s.title)
        }
        self.contents.push((s.title.clone(), self.pages.len()));
        if !s.rows.is_empty() {
            self.table_header(&s.title, &heads, &widths, false)
        } else {
            let y = self.y;
            self.current().text([M, y + 9.], 12., true, NAVY, &s.title);
            self.y += 18.;
        }
        for (idx, (body, count)) in rows.enumerate() {
            let row_h = count as f32 * 11.6 + height;
            let foot = if idx + 1 == s.rows.len() && row_h + hh + note_h <= fresh {
                note_h
            } else if idx + 2 == s.rows.len() && pair_height > 0. {
                pair_height - row_h
            } else {
                0.
            };
            let mut start = 0;
            while start < count {
                if self.remaining() < height + 11.6 - 0.01
                    || start == 0
                        && self.remaining() < row_h + foot - 0.01
                        && row_h <= fresh - hh
                        && self.y > 66. + hh + 0.1
                {
                    self.next(&s.title);
                    self.table_header(&s.title, &heads, &widths, true);
                }
                let n = ((self.remaining() - height + 0.01) / 11.6).floor().max(1.) as usize;
                let end = (start + n).min(count);
                let ht = (end - start) as f32 * 11.6 + height;
                let y = self.y;
                let p = self.current();
                if idx % 2 == 1 {
                    p.rect([M, y], [full, ht], PALE)
                }
                let mut x = M;
                for (i, col) in body.iter().enumerate() {
                    for (line, text) in col.iter().skip(start).take(end - start).enumerate() {
                        p.text(
                            [x + 5., y + 12.9 + line as f32 * 11.6],
                            8.6,
                            false,
                            TEXT,
                            text,
                        )
                    }
                    x += widths[i];
                }
                p.line([M, y + ht], [M + full, y + ht], 0.38, RULE, false);
                self.y += ht;
                start = end;
            }
        }
        if !notes.is_empty() {
            if self.remaining() < note_h - 0.01 && (note_h + 19. <= fresh || self.remaining() < 30.)
            {
                self.next(&s.title);
                let top = self.y;
                self.current().text(
                    [M, top + 9.],
                    11.,
                    true,
                    NAVY,
                    fit(&format!("{}  /  uwagi", s.title), full, 11., true),
                );
                self.y += 19.;
            }
            self.y += 5.;
            for line in notes {
                if self.remaining() < 13. {
                    self.next(&s.title)
                }
                let y = self.y;
                self.current().text([M + 2., y + 9.], 9., false, MID, line);
                self.y += 12.;
            }
        }
        self.y += 22.;
    }
}
pub fn paginate(d: &Document) -> Vec<Page> {
    let mut c = Composer {
        d,
        pages: Vec::new(),
        y: 0.,
        contents: Vec::new(),
    };
    c.start();
    for s in &d.sections {
        c.section(s)
    }
    if let Some(g) = &d.graph {
        c.contents
            .push(("Mapa i legenda".into(), c.pages.len() + 1));
        let mut sheets = super::vector::map_pages(g, &d.positions);
        for page in &mut sheets {
            page.header(d)
        }
        c.pages.extend(sheets)
    }
    if c.pages.len() >= 4 && c.contents.len() > 1 {
        let capacity = ((d.sheet.size().1 - 205.) / 17.).floor().max(1.) as usize;
        let indexes = c.contents.len().div_ceil(capacity);
        let entries = c.contents.len().div_ceil(indexes);
        let mut all = Vec::with_capacity(indexes + c.pages.len());
        for (part, section) in c.contents.chunks(entries).enumerate() {
            let mut index = Page::blank(d.sheet, "Spis treści");
            index.header(d);
            index.text([M, 87.], 21., true, NAVY, "Spis treści");
            index.text(
                [M, 109.],
                10.,
                false,
                MID,
                fit(&d.title, index.width - 2. * M, 10., false),
            );
            let mut y = 145f32;
            let step = ((index.height - 205.) / entries as f32).clamp(17., 29.);
            for (i, (s, num)) in section.iter().enumerate() {
                let tag = format!("{:02}", part * entries + i + 1);
                index.text([M, y], 9., true, MID, tag);
                index.text(
                    [M + 33., y],
                    10.,
                    false,
                    TEXT,
                    fit(s, index.width - M * 2. - 83., 10., false),
                );
                index.text(
                    [index.width - M - 25., y],
                    10.,
                    true,
                    NAVY,
                    (num + indexes).to_string(),
                );
                index.line([M, y + 5.], [index.width - M, y + 5.], 0.45, RULE, false);
                y += step
            }
            all.push(index);
        }
        all.append(&mut c.pages);
        c.pages = all;
    }
    let count = c.pages.len();
    for (i, p) in c.pages.iter_mut().enumerate() {
        p.footer(d, i + 1, count)
    }
    c.pages
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wide_logo_never_competes_with_classification_and_number() {
        let mut logo = std::io::Cursor::new(Vec::new());
        image::RgbImage::new(192, 64)
            .write_to(&mut logo, image::ImageFormat::Png)
            .unwrap();
        let organization = "Stowarzyszenie szkoleniowe • Łódź • ".repeat(4) + "Koniec nazwy";
        for sheet in [Paper::Landscape, Paper::Portrait, Paper::A3] {
            let doc = Document {
                title: "Podsumowanie zarządcze".into(),
                number: "SUM-00112233-003".into(),
                date: crate::domain::now(),
                revision: 12,
                demo: true,
                organization: organization.clone(),
                class: "Do użytku wewnętrznego".into(),
                logo: logo.get_ref().clone(),
                sheet,
                ..Default::default()
            };
            let pages = paginate(&doc);
            let mut end = 0.;
            for o in &pages[0].ops {
                if let Op::Text {
                    s, x, y, bold, pt, ..
                } = o
                    && *y == 42.
                {
                    if s.starts_with("DEMO") {
                        assert!(s.contains(&doc.class));
                        end = *x + width(s, *pt, *bold)
                    } else {
                        assert!(end > 0. && end + 12. < *x && s.contains(&doc.number))
                    }
                }
            }
            assert!(pages[0].contains(&doc.class));
            let text: String = pages[0]
                .ops
                .iter()
                .filter_map(|op| {
                    if let Op::Text { s, .. } = op {
                        Some(s.as_str())
                    } else {
                        None
                    }
                })
                .collect();
            let compact = |s: &str| s.split_whitespace().collect::<String>();
            assert!(compact(&text).contains(&compact(&organization)));
        }
    }
    #[test]
    fn multi_page_contents_name_the_real_pages_and_keep_all_site_text() {
        let site = "Próba dostępności Łódź • 東京 ".repeat(120);
        for sheet in [Paper::Landscape, Paper::Portrait, Paper::A3] {
            let mut d = Document {
                title: "Dokument kontrolny".into(),
                site: site.clone(),
                author: "Ostatni autor".into(),
                sheet,
                ..Default::default()
            };
            for i in 0..95 {
                let mut s = Section::new(&format!("Sekcja {i:03}"), [("LP", 8.), ("Uwagi", 92.)]);
                s.values(None, &[&format!("{i}"), "Przyjęte"]);
                d.add(s);
            }
            let pages = paginate(&d);
            let toc = pages
                .iter()
                .take_while(|p| p.heading == "Spis treści")
                .count();
            assert!(toc > 1);
            let mut found = 0;
            let mut contents = String::new();
            for page in &pages {
                for (j, op) in page.ops.iter().enumerate() {
                    if let Op::Text {
                        s, x, y, bold, pt, ..
                    } = op
                    {
                        assert!(*x >= M - 0.01 && *y < page.height - 20.);
                        assert!(*x + width(s, *pt, *bold) <= page.width - M + 0.1);
                        contents.push_str(s);
                        if page.heading == "Spis treści" && s.starts_with("Sekcja ") {
                            let Op::Text { s: ref num, .. } = page.ops[j + 1] else {
                                panic!("missing page reference")
                            };
                            let dest = num.parse::<usize>().unwrap() - 1;
                            assert!(dest >= toc && pages[dest].contains(s));
                            assert_eq!(*s, format!("Sekcja {found:03}"));
                            found += 1;
                        }
                    }
                }
            }
            assert_eq!(found, 95);
            assert!(contents.contains("Ostatni autor"));
            assert!(contents.matches("東京").count() >= 120);
        }
    }
    #[test]
    fn wrap_does_not_leave_a_single_letter_on_a_new_line() {
        let word = "Arkusze-DEMO.xlsx";
        let target = width(word, 8.6, false) - 1.;
        let result = wrap(word, target, 8.6, false);
        assert_eq!(result, ["Arkusze-", "DEMO.xlsx"]);
        let digest = crate::domain::hash(word);
        let target = width(&digest, 8.6, false) * 0.84;
        let result = wrap(&digest, target, 8.6, false);
        assert_eq!(result.len(), 2);
        assert!(
            result
                .iter()
                .all(|s| s.len() >= 25 && width(s, 8.6, false) <= target + 0.02)
        );
        assert_eq!(result.concat(), digest);
    }
    #[test]
    fn short_final_group_is_not_split_into_a_single_item_page() {
        let d = Document {
            sheet: Paper::Portrait,
            ..Default::default()
        };
        let mut c = Composer {
            d: &d,
            pages: vec![],
            y: 0.,
            contents: vec![],
        };
        c.start();
        // Room for the heading and four single-line items, but not all five.
        c.y = d.sheet.size().1 - 53. - 127.;
        let mut s = Section::new("Kontrola końca", [("Dowód", 100.)]);
        for i in 1..=5 {
            s.values(None, &[&format!("Wiersz {i}")]);
        }
        c.section(&s);
        assert_eq!(c.pages.len(), 2);
        assert!(c.pages[0].contains("Wiersz 1") && c.pages[0].contains("Wiersz 2"));
        assert!(c.pages[1].contains("Wiersz 4") && c.pages[1].contains("Wiersz 5"));
    }

    #[test]
    fn keep_first_row_and_last_note_with_the_table() {
        let d = Document {
            sheet: Paper::Landscape,
            ..Default::default()
        };
        for tail in [false, true] {
            let mut c = Composer {
                d: &d,
                pages: vec![],
                y: 0.,
                contents: vec![],
            };
            c.start();
            c.y = d.sheet.size().1 - 53. - 94.;
            let mut s = Section::new("Kontrola A", [("Dowód", 100.)]);
            if tail {
                s.values(None, &["Pierwszy"]);
                s.note = "Nota odbioru".to_owned();
                s.values(None, &["Ostatni"]);
            } else {
                s.values(None, &["Pierwszy\nDrugi\nTrzeci\nCzwarty\nPiąty"]);
            }
            c.section(&s);
            assert_eq!(c.pages.len(), 2);
            assert!(c.pages[1].contains("Kontrola A"));
            if tail {
                assert!(c.pages[1].contains("Ostatni") && c.pages[1].contains("Nota odbioru"));
            } else {
                assert!(!c.pages[0].contains("Kontrola A"));
                assert!(c.pages[1].contains("Pierwszy") && c.pages[1].contains("Piąty"));
            }
        }
    }
    #[test]
    fn long_cells_paginate() {
        let mut d = Document {
            title: "Próba".into(),
            ..Default::default()
        };
        let mut t = Section::new("Porównania", [("Nazwa", 13.), ("Wartość", 87.)]);
        t.values(None, &["ABC", &"śćąŁ".repeat(3000)]);
        d.add(t);
        let pages = paginate(&d);
        assert!(pages.len() > 1);
        for p in &pages {
            for o in &p.ops {
                if let Op::Text {
                    x, y, pt, bold, s, ..
                } = o
                {
                    assert!(*x + width(s, *pt, *bold) < p.width - 20.);
                    assert!(*y < p.height - 15.);
                }
            }
        }
    }
}
