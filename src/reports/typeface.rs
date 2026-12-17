//! Only bundled Lato and Unifont faces are accepted. Use the same character map,
//! advances for PDF. Tests rasterize glyphs to verify the embedded fonts.
use super::{BOLD, REGULAR};
#[cfg(test)]
use ab_glyph_rasterizer::{Rasterizer, point};
#[cfg(test)]
use skrifa::{DrawMemory, font::glyph::outline::PathElement};
use skrifa::{Font, GlyphId, ScalerFont};
use std::sync::LazyLock;
#[cfg(test)]
use std::sync::OnceLock;

#[cfg(test)]
struct Outline {
    path: Vec<PathElement>,
    bounds: [f32; 4],
}
#[cfg(test)]
impl Outline {
    fn collect(scaler: &ScalerFont, id: GlyphId) -> Option<Self> {
        use PathElement::*;
        let glyph = scaler.outline(id)?;
        let mut path = Vec::new();
        glyph.draw(DrawMemory::Scratch, &mut path).ok()?;
        if path.is_empty() {
            return None;
        }
        let mut bounds = [f32::MAX, f32::MAX, f32::MIN, f32::MIN];
        let mut record = |x: f32, y: f32| {
            bounds[0] = bounds[0].min(x);
            bounds[1] = bounds[1].min(y);
            bounds[2] = bounds[2].max(x);
            bounds[3] = bounds[3].max(y);
        };
        for element in &path {
            match *element {
                MoveTo { x, y } | LineTo { x, y } => record(x, y),
                QuadTo { cx0, cy0, x, y } => {
                    record(cx0, cy0);
                    record(x, y)
                }
                CurveTo {
                    cx0,
                    cy0,
                    cx1,
                    cy1,
                    x,
                    y,
                } => {
                    record(cx0, cy0);
                    record(cx1, cy1);
                    record(x, y)
                }
                Close => {}
            }
        }
        (bounds[0] < bounds[2] && bounds[1] < bounds[3]).then_some(Self { path, bounds })
    }
}
pub(super) struct Face {
    scaler: ScalerFont,
    latin: Vec<u16>,
    widths: Vec<f32>,
    #[cfg(test)]
    outlines: Vec<OnceLock<Option<Outline>>>,
    pub units: f32,
    pub cap: f32,
    pub bounds: [f32; 4],
    pub ascender: f32,
    pub descender: f32,
}
impl Face {
    fn new(raw: &'static [u8]) -> Self {
        let face = Font::new(raw, 0).expect("embedded font");
        let units = f32::from(face.units_per_em());
        let count = face.num_glyphs();
        let scaler = ScalerFont::force_unhinted(face, Some(units));
        let metrics = scaler.metrics();
        let b = metrics.bounds();
        let line = metrics.h_line().expect("embedded line metrics");
        let cap = metrics.cap_height().unwrap_or(line.ascender);
        let bounds = [b.x_min, b.y_min, b.x_max, b.y_max];
        let widths = {
            let width = scaler.linear_glyph_metrics();
            (0..count)
                .map(|id| width.h_advance(GlyphId::new(id)))
                .collect()
        };
        let latin = {
            let map = scaler.font().charmap();
            let missing = map.map_unicode('?').unwrap_or_default();
            (0..=0x2fffu32)
                .map(|code| map.map_unicode(code).unwrap_or(missing).to_u32() as u16)
                .collect()
        };
        Self {
            scaler,
            latin,
            widths,
            #[cfg(test)]
            outlines: (0..count).map(|_| OnceLock::new()).collect(),
            units,
            cap,
            bounds,
            ascender: line.ascender,
            descender: line.descender,
        }
    }
    pub fn glyph(&self, c: char) -> u16 {
        self.latin.get(c as usize).copied().unwrap_or_else(|| {
            self.scaler
                .font()
                .charmap()
                .map_unicode(c)
                .map_or(self.latin[b'?' as usize], |id| id.to_u32() as u16)
        })
    }
    pub fn lacks(&self, c: char) -> bool {
        // The two primary faces map missing characters to their question mark.
        // Never reinterpret a literal question mark as missing.
        !c.is_ascii() && self.glyph(c) == self.latin[b'?' as usize]
    }
    pub fn advance(&self, id: u16) -> f32 {
        self.widths[id as usize] / self.units
    }
    #[cfg(test)]
    pub fn draw(
        &self,
        raster: &mut Rasterizer,
        id: u16,
        origin: [f32; 2],
        em: f32,
        mut pixel: impl FnMut(i32, i32, f32),
    ) {
        use PathElement::*;
        let Some(shape) = self.outlines[id as usize]
            .get_or_init(|| Outline::collect(&self.scaler, GlyphId::new(id.into())))
        else {
            return;
        };
        let [x, y] = origin;
        let [left, down, right, up] = shape.bounds;
        let f = em / self.units;
        let x0 = (x + left * f).floor();
        let y0 = (y - up * f).floor();
        let w = (x + right * f).ceil() - x0;
        let h = (y - down * f).ceil() - y0;
        if !(1.0..=4096.0).contains(&w) || !(1.0..=4096.0).contains(&h) {
            return;
        }
        raster.reset(w as usize, h as usize);
        let at = |a: f32, b: f32| point(x - x0 + a * f, y - y0 - b * f);
        let mut start = at(0., 0.);
        let mut last = start;
        for element in &shape.path {
            match *element {
                MoveTo { x, y } => {
                    start = at(x, y);
                    last = start
                }
                LineTo { x, y } => {
                    let p = at(x, y);
                    raster.draw_line(last, p);
                    last = p
                }
                QuadTo { cx0, cy0, x, y } => {
                    let p = at(x, y);
                    raster.draw_quad(last, at(cx0, cy0), p);
                    last = p
                }
                CurveTo {
                    cx0,
                    cy0,
                    cx1,
                    cy1,
                    x,
                    y,
                } => {
                    let p = at(x, y);
                    raster.draw_cubic(last, at(cx0, cy0), at(cx1, cy1), p);
                    last = p
                }
                Close => {
                    raster.draw_line(last, start);
                    last = start
                }
            }
        }
        raster.for_each_pixel_2d(|a, b, v| {
            if v > 0. {
                pixel(a as i32 + x0 as i32, b as i32 + y0 as i32, v.min(1.))
            }
        });
    }
}
pub(super) fn font(bold: bool) -> &'static Face {
    static REG: LazyLock<Face> = LazyLock::new(|| Face::new(REGULAR));
    static HEAVY: LazyLock<Face> = LazyLock::new(|| Face::new(BOLD));
    if bold { &HEAVY } else { &REG }
}
pub(super) fn fallback() -> &'static Face {
    static BMP: LazyLock<Face> = LazyLock::new(|| Face::new(super::fallback_ttf()));
    &BMP
}
pub(super) fn face_for(c: char, bold: bool) -> &'static Face {
    let f = font(bold);
    if f.lacks(c) { fallback() } else { f }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_maps_to_distinct_visible_glyphs() {
        for ch in ['例', '中', 'Ж', 'Ł', '＋', 'あ', '漢', '字'] {
            let f = face_for(ch, false);
            assert_ne!(f.glyph(ch), f.glyph('?'));
            let mut r = Rasterizer::new(1, 1);
            let mut ink = 0.;
            f.draw(&mut r, f.glyph(ch), [10., 22.], 16., |_, _, v| ink += v);
            assert!(ink > 3.0 && f.advance(f.glyph(ch)) > 0.);
        }
        assert!(std::ptr::eq(font(true), face_for('ą', true)));
        assert!(std::ptr::eq(fallback(), face_for('例', true)));
    }
    #[test]
    fn polish_glyphs_and_metrics() {
        for bold in [false, true] {
            let face = font(bold);
            assert!(face.ascender > 0. && face.descender < 0.);
            let mut r = Rasterizer::new(1, 1);
            for c in "ąćęłńóśźż ĄĆĘŁŃÓŚŹŻ 0123456789 × • – – … →".chars()
            {
                let id = face.glyph(c);
                assert_ne!(id, face.glyph('?'), "{c}");
                assert!(face.advance(id) > 0.);
                let mut ink = 0.;
                face.draw(&mut r, id, [10., 18.], 14., |_, _, v| ink += v);
                assert_eq!(ink > 0., c != ' ');
            }
        }
    }
}
