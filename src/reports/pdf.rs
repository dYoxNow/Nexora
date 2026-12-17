use super::{BOLD, Op, Page, REGULAR, UNIFONT_ZLIB, image::Image, typeface::font};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::ZlibEncoder};
use std::sync::Arc;
use std::{collections::BTreeMap, fmt::Write as _, io::Write as _, sync::OnceLock};

fn zip(b: &[u8]) -> Result<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(b)?;
    Ok(enc.finish()?)
}
#[derive(Default)]
struct Writer {
    out: Vec<u8>,
    offsets: Vec<usize>,
}
impl Writer {
    fn start(&mut self, id: usize) {
        if self.offsets.len() <= id {
            self.offsets.resize(id + 1, 0)
        }
        self.offsets[id] = self.out.len();
        writeln!(self.out, "{id} 0 obj").unwrap()
    }
    fn object(&mut self, id: usize, value: &str) {
        self.start(id);
        writeln!(self.out, "{value}\nendobj").unwrap()
    }
    fn stream(&mut self, id: usize, fields: &str, bytes: &[u8]) {
        self.start(id);
        writeln!(
            self.out,
            "<< /Length {} /Filter /FlateDecode {fields} >>\nstream",
            bytes.len()
        )
        .unwrap();
        self.out.extend_from_slice(bytes);
        self.out.extend_from_slice(b"\nendstream\nendobj\n");
    }
    fn raw_stream(&mut self, id: usize, fields: &str, bytes: &[u8]) {
        self.start(id);
        writeln!(self.out, "<< /Length {} {fields} >>\nstream", bytes.len()).unwrap();
        self.out.extend_from_slice(bytes);
        self.out.extend_from_slice(b"\nendstream\nendobj\n");
    }
    fn finish(mut self) -> Result<Vec<u8>> {
        let xref = self.out.len();
        let n = self.offsets.len();
        writeln!(self.out, "xref\n0 {n}\n0000000000 65535 f ").unwrap();
        for off in &self.offsets[1..] {
            ensure!(*off > 0, "Brak obiektu PDF");
            writeln!(self.out, "{off:010} 00000 n ").unwrap();
        }
        writeln!(
            self.out,
            "trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF"
        )
        .unwrap();
        Ok(self.out)
    }
}
type Cids = BTreeMap<char, u16>;
fn encode_font(w: &mut Writer, n: usize, index: usize, cids: &Cids) -> Result<()> {
    let bold = index == 1;
    let (face, name, raw) = match index {
        0 => (font(false), "Lato-Regular", REGULAR),
        1 => (font(true), "Lato-Bold", BOLD),
        _ => (
            super::typeface::fallback(),
            "UnifontMedium",
            super::fallback_ttf(),
        ),
    };
    static FONT: [OnceLock<Vec<u8>>; 2] = [OnceLock::new(), OnceLock::new()];
    let bytes = if index == 2 {
        UNIFONT_ZLIB
    } else {
        FONT[index]
            .get_or_init(|| zip(raw).expect("memory deflation"))
            .as_slice()
    };
    let scale = |v: f32| (v * 1000. / face.units).round() as i32;
    let [x0, y0, x1, y1] = face.bounds.map(scale);
    let bbox = format!("{x0} {y0} {x1} {y1}");
    let up = scale(face.ascender);
    let down = scale(face.descender);
    w.object(n,&format!("<< /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /Identity-H /DescendantFonts [{} 0 R] /ToUnicode {} 0 R >>",n+1,n+4));
    let mut glyphs = vec![0u8; 2 * (cids.len() + 1)];
    let mut widths = vec![0; cids.len()];
    let mut unicode = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    let pairs = cids.iter().collect::<Vec<_>>();
    for block in pairs.chunks(100) {
        writeln!(unicode, "{} beginbfchar", block.len())?;
        for &(&ch, &cid) in block {
            let gid = face.glyph(ch);
            let offset = cid as usize * 2;
            glyphs[offset..offset + 2].copy_from_slice(&gid.to_be_bytes());
            widths[cid as usize - 1] = (face.advance(gid) * 1000.).round() as u32;
            write!(unicode, "<{cid:04X}> <")?;
            for u in ch.encode_utf16(&mut [0; 2]) {
                write!(unicode, "{u:04X}")?
            }
            unicode += ">\n";
        }
        unicode += "endbfchar\n";
    }
    unicode += "endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n";
    let widthlist = widths
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    w.object(n+1,&format!("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {} 0 R /DW 500 /W [1 [{widthlist}]] /CIDToGIDMap {} 0 R >>",n+2,n+5));
    w.object(n+2,&format!("<< /Type /FontDescriptor /FontName /{name} /Flags 32 /FontBBox [{bbox}] /ItalicAngle 0 /Ascent {up} /Descent {down} /CapHeight {} /StemV {} /FontFile2 {} 0 R >>",scale(face.cap),if bold{120}else{80},n+3));
    w.stream(n + 3, &format!("/Length1 {}", raw.len()), bytes);
    w.stream(n + 4, "", &zip(unicode.as_bytes())?);
    w.stream(n + 5, "", &zip(&glyphs)?);
    Ok(())
}
fn color(rgb: [u8; 3]) -> String {
    let [r, g, b] = rgb.map(|n| n as f32 / 255.);
    format!("{r:.4} {g:.4} {b:.4}")
}
fn content(page: &Page, fonts: &mut [Cids; 3], images: &[*const Image]) -> Result<Vec<u8>> {
    let mut out = String::new();
    let h = page.height;
    for op in &page.ops {
        match op {
            Op::Text {
                x,
                y,
                pt,
                bold,
                fallback,
                rgb,
                s,
            } => {
                let mut f = *bold as usize;
                let primary = font(*bold);
                write!(
                    out,
                    "BT /F{f} {pt:.2} Tf {} rg 1 0 0 1 {x:.2} {:.2} Tm <",
                    color(*rgb),
                    h - y
                )?;
                for ch in s.chars() {
                    if *fallback {
                        let which = if primary.lacks(ch) { 2 } else { *bold as usize };
                        if which != f {
                            f = which;
                            write!(out, "> Tj /F{f} {pt:.2} Tf <")?;
                        }
                    }
                    let cid = (fonts[f].len() + 1).min(65535) as u16;
                    ensure!(cid < 65535, "Dokument przekracza limit glifów.");
                    let cid = fonts[f].entry(ch).or_insert(cid);
                    write!(out, "{cid:04X}")?;
                }
                out += "> Tj ET\n";
            }
            Op::Box {
                xy: [x, y],
                wh: [w, z],
                rgb,
            } => writeln!(
                out,
                "{} rg {x:.2} {:.2} {w:.2} {z:.2} re f",
                color(*rgb),
                h - y - z
            )?,
            Op::Line {
                a: [x, y],
                b: [u, v],
                pt,
                rgb,
                dash,
            } => writeln!(
                out,
                "{} RG {pt:.2} w {} 0 d {x:.2} {:.2} m {u:.2} {:.2} l S",
                color(*rgb),
                if *dash { "[4 3]" } else { "[]" },
                h - y,
                h - v
            )?,
            Op::Image {
                xy: [x, y],
                wh: [w, z],
                image,
            } => {
                let k = images
                    .iter()
                    .position(|p| std::ptr::eq(*p, Arc::as_ptr(image)))
                    .context("Brak obrazu PDF")?;
                writeln!(
                    out,
                    "q {w:.2} 0 0 {z:.2} {x:.2} {:.2} cm /Im{k} Do Q",
                    h - y - z
                )?
            }
        }
    }
    zip(out.as_bytes())
}
fn write_image(w: &mut Writer, n: usize, image: &Image) -> Result<()> {
    match image {
        Image::Jpeg {
            w: x,
            h: y,
            components,
            bytes,
        } => {
            let space = match components {
                1 => "/DeviceGray",
                4 => "/DeviceCMYK /Decode [1 0 1 0 1 0 1 0]",
                _ => "/DeviceRGB",
            };
            w.raw_stream(n, &format!("/Type /XObject /Subtype /Image /Width {x} /Height {y} /ColorSpace {space} /BitsPerComponent 8 /Filter /DCTDecode"), bytes);
            // Obiekt maski nie jest potrzebny, ale numer musi istnieć.
            w.object(n + 1, "null");
        }
        Image::Raw {
            w: x,
            h: y,
            rgb,
            alpha,
        } => {
            let mask = if alpha.is_some() {
                format!(" /SMask {} 0 R", n + 1)
            } else {
                String::new()
            };
            w.stream(n, &format!("/Type /XObject /Subtype /Image /Width {x} /Height {y} /ColorSpace /DeviceRGB /BitsPerComponent 8{mask}"), &zip(rgb)?);
            match alpha {
                Some(a) => w.stream(n + 1, &format!("/Type /XObject /Subtype /Image /Width {x} /Height {y} /ColorSpace /DeviceGray /BitsPerComponent 8"), &zip(a)?),
                None => w.object(n + 1, "null"),
            }
        }
    }
    Ok(())
}
pub fn pdf(pages: &[Page]) -> Result<Vec<u8>> {
    ensure!(
        !pages.is_empty() && pages.len() <= 10000,
        "Niedozwolona liczba stron PDF."
    );
    let mut w = Writer::default();
    w.out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
    w.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    let base = 15;
    let children = (0..pages.len())
        .map(|i| format!("{} 0 R", base + i * 2))
        .collect::<Vec<_>>()
        .join(" ");
    w.object(
        2,
        &format!(
            "<< /Type /Pages /Count {} /Kids [{children}] >>",
            pages.len()
        ),
    );
    let mut fonts = [Cids::new(), Cids::new(), Cids::new()];
    let alternate = base + pages.len() * 2;
    let uses_fallback = pages
        .iter()
        .flat_map(|p| &p.ops)
        .any(|op| matches!(op, Op::Text { fallback: true, s, .. } if !s.is_empty()));
    // Obrazy (logo) po czcionkach; każdy obraz zapisany raz, nawet gdy jest na wielu stronach.
    let mut images: Vec<*const Image> = Vec::new();
    let mut owned: Vec<Arc<Image>> = Vec::new();
    for op in pages.iter().flat_map(|p| &p.ops) {
        if let Op::Image { image, .. } = op
            && !images.contains(&Arc::as_ptr(image))
        {
            images.push(Arc::as_ptr(image));
            owned.push(Arc::clone(image));
        }
    }
    let first_image = alternate + if uses_fallback { 6 } else { 0 };
    let image_id = |k: usize| first_image + k * 2;
    for (i, p) in pages.iter().enumerate() {
        let n = base + i * 2;
        let extra = if p
            .ops
            .iter()
            .any(|op| matches!(op, Op::Text { fallback: true, .. }))
        {
            format!(" /F2 {alternate} 0 R")
        } else {
            String::new()
        };
        let xobjects = if images.is_empty() {
            String::new()
        } else {
            let list = (0..images.len())
                .map(|k| format!("/Im{k} {} 0 R", image_id(k)))
                .collect::<Vec<_>>()
                .join(" ");
            format!(" /XObject << {list} >>")
        };
        w.object(n,&format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.3} {:.3}] /Resources << /Font << /F0 3 0 R /F1 9 0 R{extra} >>{xobjects} >> /Contents {} 0 R >>",p.width,p.height,n+1));
        w.stream(n + 1, "", &content(p, &mut fonts, &images)?);
        ensure!(
            w.out.len() < 256 * 1024 * 1024,
            "Przekroczono limit dokumentu PDF."
        );
    }
    encode_font(&mut w, 3, 0, &fonts[0])?;
    encode_font(&mut w, 9, 1, &fonts[1])?;
    if uses_fallback {
        encode_font(&mut w, alternate, 2, &fonts[2])?;
    }
    for (k, image) in owned.iter().enumerate() {
        write_image(&mut w, image_id(k), image)?;
    }
    ensure!(
        w.out.len() < 256 * 1024 * 1024,
        "Przekroczono limit dokumentu PDF."
    );
    w.finish()
}
