use super::typeface::font;
use super::*;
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
    Image {
        xy: [f32; 2],
        wh: [f32; 2],
        image: std::sync::Arc<super::image::Image>,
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
        // Twarda spacja (U+00A0) łączy słowa, których nie wolno rozdzielić, np. „Model: X”.
        for word in paragraph.split(|c: char| c.is_whitespace() && c != '\u{a0}') {
            if word.is_empty() {
                continue;
            }
            let word = &word.replace('\u{a0}', " ");
            let word = word.as_str();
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
    pub fn image(
        &mut self,
        xy: [f32; 2],
        wh: [f32; 2],
        image: std::sync::Arc<super::image::Image>,
    ) {
        self.ops.push(Op::Image { xy, wh, image })
    }
    /// Tekst wyśrodkowany poziomo na stronie.
    pub fn center(&mut self, y: f32, pt: f32, bold: bool, rgb: [u8; 3], s: impl Into<String>) {
        let s = s.into();
        let x = (self.width - width(&s, pt, bold)) / 2.;
        self.text([x, y], pt, bold, rgb, s)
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
#[test]
fn wrap_does_not_leave_a_single_letter_on_a_new_line() {
    let word = "Arkusze-TEST.xlsx";
    let target = width(word, 8.6, false) - 1.;
    let result = wrap(word, target, 8.6, false);
    assert_eq!(result, ["Arkusze-", "TEST.xlsx"]);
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
