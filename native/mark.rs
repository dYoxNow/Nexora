// Znak Nexora Scan: biały sześciokąt z ciemnym plusem na czarnym, zaokrąglonym kwadracie.
// Współrzędne w siatce 32×32; ten sam plik rysuje ikonę .exe (build.rs) i ikonę okna.
const BACK: [u32; 3] = [12, 12, 14];
const FACE: [u32; 3] = [245, 245, 247];

fn color(x: f32, y: f32) -> Option<[u32; 3]> {
    if (x - x.clamp(9., 23.)).hypot(y - y.clamp(9., 23.)) > 9. {
        return None;
    }
    let (dx, dy) = ((x - 16.).abs(), (y - 16.).abs());
    // Sześciokąt z wierzchołkami po lewej i prawej stronie, promień 11.
    let r = 11.;
    let s3 = 3f32.sqrt();
    let hexagon = dy <= r * s3 / 2. && s3 * dx + dy <= s3 * r;
    if !hexagon {
        return Some(BACK);
    }
    let plus = dx.min(dy) <= 1.3 && (2.3..=6.4).contains(&dx.max(dy));
    Some(if plus { BACK } else { FACE })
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
