//! Logo firmy w raporcie PDF: JPEG trafia do PDF bez dekodowania (DCTDecode),
//! PNG jest dekodowany tutaj (bez nowych zależności) do RGB i kanału alfa.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::io::Read;

/// Największy obsługiwany wymiar logo w pikselach.
const MAX_SIDE: u32 = 4096;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Image {
    Jpeg {
        w: u32,
        h: u32,
        components: u8,
        bytes: Vec<u8>,
    },
    Raw {
        w: u32,
        h: u32,
        rgb: Vec<u8>,
        alpha: Option<Vec<u8>>,
    },
}

impl Image {
    pub fn size(&self) -> (u32, u32) {
        match self {
            Self::Jpeg { w, h, .. } | Self::Raw { w, h, .. } => (*w, *h),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(&[0xFF, 0xD8]) {
            jpeg(bytes)
        } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            png(bytes)
        } else {
            bail!("Logo musi być plikiem PNG albo JPEG.")
        }
    }
}

fn jpeg(bytes: &[u8]) -> Result<Image> {
    let mut i = 2;
    while i + 4 <= bytes.len() {
        ensure!(bytes[i] == 0xFF, "Uszkodzony plik JPEG.");
        let marker = bytes[i + 1];
        if marker == 0xFF {
            i += 1;
            continue;
        }
        let len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        // SOF0–SOF15 bez DHT (C4), JPG (C8) i DAC (CC).
        if (0xC0..=0xCF).contains(&marker) && ![0xC4, 0xC8, 0xCC].contains(&marker) {
            let s = bytes.get(i + 4..i + 10).context("Uszkodzony plik JPEG.")?;
            let h = u16::from_be_bytes([s[1], s[2]]) as u32;
            let w = u16::from_be_bytes([s[3], s[4]]) as u32;
            let components = s[5];
            ensure!(
                s[0] == 8 && matches!(components, 1 | 3 | 4),
                "Nieobsługiwany format JPEG."
            );
            ensure!(
                (1..=MAX_SIDE).contains(&w) && (1..=MAX_SIDE).contains(&h),
                "Logo jest za duże."
            );
            return Ok(Image::Jpeg {
                w,
                h,
                components,
                bytes: bytes.to_vec(),
            });
        }
        i += 2 + len;
    }
    bail!("Uszkodzony plik JPEG.")
}

fn png(bytes: &[u8]) -> Result<Image> {
    let mut i = 8;
    let mut header = None;
    let mut palette = Vec::new();
    let mut transparency = Vec::new();
    let mut data = Vec::new();
    while i + 8 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[i..i + 4].try_into()?) as usize;
        let kind = &bytes[i + 4..i + 8];
        let body = bytes
            .get(i + 8..i + 8 + len)
            .context("Uszkodzony plik PNG.")?;
        match kind {
            b"IHDR" => {
                ensure!(len == 13, "Uszkodzony plik PNG.");
                let w = u32::from_be_bytes(body[0..4].try_into()?);
                let h = u32::from_be_bytes(body[4..8].try_into()?);
                header = Some((w, h, body[8], body[9], body[12]));
            }
            b"PLTE" => palette = body.to_vec(),
            b"tRNS" => transparency = body.to_vec(),
            b"IDAT" => data.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        i += 12 + len;
    }
    let (w, h, depth, color, interlace) = header.context("Uszkodzony plik PNG.")?;
    ensure!(
        (1..=MAX_SIDE).contains(&w) && (1..=MAX_SIDE).contains(&h),
        "Logo jest za duże."
    );
    ensure!(
        depth == 8 && interlace == 0,
        "Zapisz logo jako 8-bitowy PNG bez przeplotu."
    );
    let channels = match color {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => bail!("Nieobsługiwany format PNG."),
    };
    let stride = w as usize * channels;
    let expected = (stride + 1) * h as usize;
    let mut raw = Vec::with_capacity(expected);
    flate2::read::ZlibDecoder::new(data.as_slice())
        .take(expected as u64 + 1)
        .read_to_end(&mut raw)?;
    ensure!(raw.len() == expected, "Uszkodzony plik PNG.");
    let mut pixels = vec![0u8; stride * h as usize];
    for y in 0..h as usize {
        let filter = raw[y * (stride + 1)];
        let line = &raw[y * (stride + 1) + 1..(y + 1) * (stride + 1)];
        let (done, rest) = pixels.split_at_mut(y * stride);
        let prior = if y > 0 {
            &done[(y - 1) * stride..]
        } else {
            &[][..]
        };
        let out = &mut rest[..stride];
        for x in 0..stride {
            let a = if x >= channels { out[x - channels] } else { 0 };
            let b = prior.get(x).copied().unwrap_or(0);
            let c = if x >= channels {
                prior.get(x - channels).copied().unwrap_or(0)
            } else {
                0
            };
            let v = line[x];
            out[x] = match filter {
                0 => v,
                1 => v.wrapping_add(a),
                2 => v.wrapping_add(b),
                3 => v.wrapping_add(((a as u16 + b as u16) / 2) as u8),
                4 => v.wrapping_add(paeth(a, b, c)),
                _ => bail!("Uszkodzony plik PNG."),
            };
        }
    }
    let n = (w * h) as usize;
    let mut rgb = Vec::with_capacity(n * 3);
    let mut alpha = Vec::with_capacity(n);
    for px in pixels.chunks_exact(channels) {
        match color {
            0 => {
                rgb.extend([px[0]; 3]);
                alpha.push(255);
            }
            2 => {
                rgb.extend_from_slice(px);
                alpha.push(255);
            }
            3 => {
                let k = px[0] as usize;
                let c = palette
                    .get(k * 3..k * 3 + 3)
                    .context("Uszkodzony plik PNG.")?;
                rgb.extend_from_slice(c);
                alpha.push(transparency.get(k).copied().unwrap_or(255));
            }
            4 => {
                rgb.extend([px[0]; 3]);
                alpha.push(px[1]);
            }
            _ => {
                rgb.extend_from_slice(&px[..3]);
                alpha.push(px[3]);
            }
        }
    }
    let alpha = alpha.iter().any(|&a| a != 255).then_some(alpha);
    Ok(Image::Raw { w, h, rgb, alpha })
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = a as i16 + b as i16 - c as i16;
    let (pa, pb, pc) = (
        (p - a as i16).abs(),
        (p - b as i16).abs(),
        (p - c as i16).abs(),
    );
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn chunk(out: &mut Vec<u8>, kind: &[u8], body: &[u8]) {
        out.extend((body.len() as u32).to_be_bytes());
        out.extend(kind);
        out.extend(body);
        out.extend([0; 4]);
    }

    #[test]
    fn decodes_rgba_png_with_filters_and_reads_jpeg_size() -> Result<()> {
        // 2×2 RGBA: wiersz 0 filtr Sub, wiersz 1 filtr Up.
        let rows: [&[u8]; 2] = [
            &[1, 10, 20, 30, 255, 5, 5, 5, 0],
            &[2, 1, 1, 1, 0, 0, 0, 0, 0],
        ];
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        for r in rows {
            z.write_all(r)?;
        }
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend(2u32.to_be_bytes());
        ihdr.extend(2u32.to_be_bytes());
        ihdr.extend([8, 6, 0, 0, 0]);
        chunk(&mut png, b"IHDR", &ihdr);
        chunk(&mut png, b"IDAT", &z.finish()?);
        chunk(&mut png, b"IEND", &[]);
        let Image::Raw { w, h, rgb, alpha } = Image::decode(&png)? else {
            bail!("PNG")
        };
        assert_eq!((w, h), (2, 2));
        assert_eq!(&rgb[..6], &[10, 20, 30, 15, 25, 35]);
        assert_eq!(&rgb[6..], &[11, 21, 31, 15, 25, 35]);
        assert_eq!(alpha, None);
        let jpeg = [
            0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 0, 0, 0xFF, 0xC0, 0, 11, 8, 0, 20, 0, 40, 3, 0, 0, 0,
        ];
        assert_eq!(Image::decode(&jpeg)?.size(), (40, 20));
        assert!(Image::decode(b"GIF89a").is_err());
        Ok(())
    }
}
