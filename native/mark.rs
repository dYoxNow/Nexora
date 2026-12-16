//! The application's own vector mark, sampled in sRGB for Windows icons.
fn color(x: f32, y: f32) -> Option<[u32; 3]> {
    if (x - x.clamp(9., 23.)).hypot(y - y.clamp(9., 23.)) > 9. {
        return None;
    }
    let mut c = [35, 91, 224];
    if (6.0..11.).contains(&x) && y >= 9. - 0.6 * (x - 6.) && y < 26. - 0.6 * (x - 6.) {
        c = [192, 225, 255]
    }
    if (21.0..26.).contains(&x) && y >= 9. - 0.6 * (x - 21.) && y < 26. - 0.6 * (x - 21.) {
        c = [128, 217, 253]
    }
    if (6.0..26.).contains(&x)
        && y >= 9. - 0.6 * (x - 6.)
        && y < 26. - 0.6 * (x - 21.)
        && y >= 6. + (x - 11.) * 17. / 15.
        && y < 9. + (x - 6.) * 17. / 15.
    {
        c = [255, 255, 255]
    }
    Some(c)
}
pub fn rgba(w: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(w * w * 4);
    let at = |n: usize, d: usize| ((n * 4 + d) as f32 + 0.5) * 8. / w as f32;
    for y in 0..w {
        for x in 0..w {
            let mut sum = [0u32; 3];
            let mut k = 0;
            for v in 0..4 {
                for u in 0..4 {
                    if let Some(rgb) = color(at(x, u), at(y, v)) {
                        for (a, b) in sum.iter_mut().zip(rgb) {
                            *a += b
                        }
                        k += 1
                    }
                }
            }
            data.extend(sum.map(|a| (a / k.max(1)) as u8));
            data.push(((255 * k + 8) / 16) as u8)
        }
    }
    data
}
