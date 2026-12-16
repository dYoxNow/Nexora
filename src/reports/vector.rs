use super::{
    pages::{NAVY, fit},
    *,
};
use ab_glyph_rasterizer::Rasterizer;
use anyhow::{Result, ensure};
use image::{Rgb, RgbImage};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

fn ink(c: Strength) -> [u8; 3] {
    match c {
        Strength::Field => [17, 94, 98],
        Strength::Strong => NAVY,
        Strength::Probable => [71, 103, 141],
        Strength::Unknown => [112, 120, 128],
        Strength::Conflict => [139, 58, 43],
    }
}
fn hex([r, g, b]: [u8; 3]) -> String {
    format!("#{r:02x}{g:02x}{b:02x}")
}
fn glyph_kind(k: &str) -> &str {
    match k {
        "LLDP" | "CDP" => "L2",
        "cable" => "F",
        "route" | "prefix" => "L3",
        "flow" | "TCP" => "T",
        "segment" => "?",
        "lag" => "LAG",
        "FDB" | "FDB path" => "MAC",
        "ARP/NDP" => "A",
        "serial" => "S",
        "vpn" => "VPN",
        _ => "•",
    }
}

pub fn map_canvas(g: &Topology, pos: &IdMap<[f32; 2]>) -> Page {
    let b = topology::SpatialIndex::build(g, pos).bounds;
    let mut page = Page {
        width: (b[2] - b[0] + 264.).max(780.),
        height: (b[3] - b[1] + 236.).max(320.),
        heading: "Topologia".into(),
        ..Page::default()
    };
    page.rect([0., 0.], [page.width, page.height], [255, 255, 255]);
    page.text([28., 36.], 19., true, NAVY, "Topologia i relacje");
    let points = pos
        .iter()
        .map(|(id, p)| (*id, [p[0] - b[0] + 132., p[1] - b[1] + 118.]))
        .collect();
    draw(&mut page, g, &points, 1., true);
    let y = page.height - 34.;
    legend(&mut page, y);
    page
}
fn legend(p: &mut Page, y: f32) {
    let mut x = 34.;
    for c in [
        Strength::Field,
        Strength::Strong,
        Strength::Probable,
        Strength::Unknown,
        Strength::Conflict,
    ] {
        p.line(
            [x, y - 3.],
            [x + 23., y - 3.],
            1.6,
            ink(c),
            matches!(c, Strength::Unknown | Strength::Probable),
        );
        let txt = c.label();
        p.text([x + 29., y], 9., true, ink(c), txt);
        x += pages::width(txt, 9., true) + 57.;
    }
}
fn draw(p: &mut Page, g: &Topology, points: &IdMap<[f32; 2]>, scale: f32, labels: bool) {
    let mut parallel: HashMap<(Id, Id), usize> = HashMap::new();
    for e in &g.links {
        let (Some(&[x, y]), Some(&[u, v])) = (points.get(&e.a), points.get(&e.b)) else {
            continue;
        };
        let count = parallel.entry((e.a.min(e.b), e.a.max(e.b))).or_default();
        let k = if *count == 0 {
            0.
        } else if *count % 2 == 1 {
            (*count + 1) as f32 * 6.
        } else {
            -(*count as f32) * 6.
        };
        *count += 1;
        let k = k.clamp(-40., 40.) * scale;
        let delta = [u - x, v - y];
        let dist = delta[0].hypot(delta[1]).max(1.);
        let mid = [
            (x + u) / 2. - delta[1] * k / dist,
            (y + v) / 2. + delta[0] * k / dist,
        ];
        let dashed = matches!(e.confidence, Strength::Unknown | Strength::Probable);
        let width = (if e.is_cable() { 2.2 } else { 1.25 } * scale).max(0.35);
        p.line([x, y], mid, width, ink(e.confidence), dashed);
        p.line(mid, [u, v], width, ink(e.confidence), dashed);
        if e.directed && dist > 5. {
            let dx = delta[0] / dist;
            let dy = delta[1] / dist;
            for sign in [-1., 1.] {
                p.line(
                    mid,
                    [
                        mid[0] - scale * (8. * dx + sign * 3.5 * dy),
                        mid[1] - scale * (8. * dy - sign * 3.5 * dx),
                    ],
                    width,
                    ink(e.confidence),
                    false,
                )
            }
        }
        if labels && dist > 70. && *count < 5 {
            p.text(
                [mid[0] + 2., mid[1] - 4.],
                8.,
                true,
                ink(e.confidence),
                glyph_kind(&e.kind),
            )
        }
    }
    for (id, &[x, y]) in points {
        let Some(n) = g.nodes.get(id) else { continue };
        let w = 160. * scale;
        let h = 53. * scale;
        if labels {
            let size = (11.5 * scale).clamp(7.5, 12.);
            let shade = if n.role == "segment" {
                [244, 240, 229]
            } else {
                [239, 244, 248]
            };
            p.rect([x - w / 2., y - h / 2.], [w, h], shade);
            p.rect([x - w / 2., y - h / 2.], [3. * scale, h], NAVY);
            p.text(
                [x - w / 2. + 8., y - 1.],
                size,
                true,
                NAVY,
                fit(&n.name, w - 16., size, true),
            );
            let small = (size - 1.6).max(6.7);
            p.text(
                [x - w / 2. + 8., y + small + 3.],
                small,
                false,
                [54, 78, 100],
                fit(&node_desc(n), w - 16., small, false),
            );
        } else {
            p.rect([x - 1.8, y - 1.8], [3.6, 3.6], NAVY)
        }
    }
}
fn node_desc(n: &topology::Node) -> String {
    [
        crate::catalog::role_label(&n.role, false),
        &n.detail,
        &n.group,
    ]
    .into_iter()
    .filter(|s| !s.trim().is_empty())
    .collect::<Vec<_>>()
    .join("   /   ")
}
fn centered(p: &mut Page, center: [f32; 2], width: f32, size: f32, ink: [u8; 3], s: &str) {
    let t = fit(s, width, size, true);
    p.text(
        [center[0] - pages::width(&t, size, true) / 2., center[1]],
        size,
        true,
        ink,
        t,
    );
}
fn index_bar(p: &mut Page, g: &Topology, unlinked: usize, aggregated: bool) {
    let x = 864.;
    p.rect([x, 130.], [292., 594.], [244, 247, 250]);
    p.text([x + 20., 162.], 15., true, NAVY, "Warstwy i zakres");
    let mut groups = BTreeMap::new();
    for e in &g.links {
        *groups.entry(e.layer).or_insert(0usize) += 1;
    }
    let mut y = 196.;
    for (layer, count) in groups {
        p.text([x + 20., y], 11., true, NAVY, layer.title());
        let max = g.links.len().max(1) as f32;
        p.rect([x + 115., y - 7.], [100., 6.], [222, 230, 237]);
        p.rect([x + 115., y - 7.], [100. * count as f32 / max, 6.], NAVY);
        let s = count.to_string();
        p.text(
            [x + 270. - pages::width(&s, 11., true), y],
            11.,
            true,
            NAVY,
            s,
        );
        y += 29.;
    }
    y += 8.;
    for (a, b) in [
        ("Węzły z relacją", g.nodes.len() - unlinked),
        ("Bez relacji w tym widoku", unlinked),
        ("Potwierdzenia terenowe", g.count(Strength::Field)),
        ("Sprzeczności", g.count(Strength::Conflict)),
    ] {
        let text = b.to_string();
        p.line(
            [x + 20., y - 14.],
            [x + 270., y - 14.],
            0.7,
            [215, 224, 233],
            false,
        );
        p.text([x + 20., y + 3.], 11., false, NAVY, a);
        p.text(
            [x + 270. - pages::width(&text, 11., true), y + 3.],
            11.,
            true,
            NAVY,
            text,
        );
        y += 30.;
    }
    p.text([x + 20., 628.], 11., true, NAVY, "Jak czytać mapę");
    let legend = if aggregated {
        [
            "Liczby pokazują węzły w polach mapy.",
            "Ciemniejsze pola zawierają więcej węzłów.",
            "Bliskość na mapie nie dowodzi połączenia.",
            "Szczegóły relacji są na kolejnych arkuszach.",
        ]
    } else {
        [
            "Położenie węzłów służy wyłącznie prezentacji.",
            "Linie łączą dowody z różnych warstw.",
            "Kierunek wskazuje strzałka. Odczytaj typ",
            "oraz siłę dowodu na arkuszach szczegółowych.",
        ]
    };
    for (i, s) in legend.iter().enumerate() {
        p.text([x + 20., 650. + i as f32 * 16.], 10., false, NAVY, *s);
    }
}
/// Printing thousands of marks on a single sheet can join unrelated nodes
/// and edges even at printer resolution. Bucket in the plane of the actual
/// layout, then print all individual paths and nodes on the detail sheets.
fn density(p: &mut Page, points: &IdMap<[f32; 2]>) {
    let mut bins = [[0usize; 24]; 18];
    for &[x, y] in points.values() {
        let col = (((x - 44.) * 24. / 790.) as usize).min(23);
        let row = (((y - 130.) * 18. / 600.) as usize).min(17);
        bins[row][col] += 1;
    }
    let peak = bins.iter().flatten().copied().max().unwrap_or(1).max(1);
    p.text(
        [55., 133.],
        11.,
        true,
        NAVY,
        format!("Rozmieszczenie węzłów    /    liczba w polu    /    maks. {peak}"),
    );
    for (j, line) in bins.iter().enumerate() {
        for (i, &n) in line.iter().enumerate() {
            let x = 55. + i as f32 * 32.;
            let y = 148. + j as f32 * 32.;
            let intensity = (n as f32 / peak as f32).sqrt();
            let color = if n == 0 {
                [246, 248, 250]
            } else {
                std::array::from_fn(|k| {
                    let light = [223., 235., 244.][k];
                    (light + (NAVY[k] as f32 - light) * intensity).round() as u8
                })
            };
            p.rect([x, y], [30., 30.], color);
            if n > 0 {
                let f = if n >= 10000 {
                    7.
                } else if n >= 1000 {
                    9.
                } else {
                    10.5
                };
                centered(
                    p,
                    [x + 15., y + 15. + f * 0.34],
                    29.,
                    f,
                    if intensity > 0.53 {
                        [255; 3]
                    } else {
                        [10, 27, 42]
                    },
                    &n.to_string(),
                );
            }
        }
    }
}
/// A wiring schedule avoids crossing arbitrary grid cells. Each strip has
/// exactly two endpoints and represents one typed relation, including parallel
/// links. No conclusion about physical connectivity is implied by adjacency.
fn connection_pages(g: &Topology) -> Vec<Page> {
    let mut edges = g
        .links
        .iter()
        .filter(|e| g.nodes.contains_key(&e.a) && g.nodes.contains_key(&e.b))
        .collect::<Vec<_>>();
    edges.sort_by_cached_key(|e| {
        (
            e.layer,
            &e.domain,
            &g.nodes[&e.a].group,
            g.name(e.a),
            &e.port_a,
            g.name(e.b),
            e.id,
        )
    });
    let mut sheets = vec![];
    for (sheet, links) in edges.chunks(12).enumerate() {
        let mut p = Page::blank(Paper::A3, "Mapa szczegółowa");
        p.text(
            [35., 78.],
            18.,
            true,
            NAVY,
            format!(
                "Relacje i zakończenia    /    arkusz {} z {}",
                sheet + 1,
                edges.len().div_ceil(12)
            ),
        );
        for (x, t) in [
            (35., "Pozycja"),
            (90., "Punkt A"),
            (415., "Port A"),
            (525., "Typ   /   siła dowodu"),
            (724., "Port B"),
            (795., "Punkt B"),
        ] {
            p.text([x, 112.], 10., true, NAVY, t);
        }
        for (i, e) in links.iter().enumerate() {
            let y = 148. + i as f32 * 52.;
            let color = ink(e.confidence);
            let dashed = matches!(e.confidence, Strength::Unknown | Strength::Probable);
            p.text(
                [35., y + 4.],
                10.,
                true,
                NAVY,
                format!("{:03}", sheet * 12 + i + 1),
            );
            for (id, x, w) in [(e.a, 78., 314.), (e.b, 783., 373.)] {
                let n = &g.nodes[&id];
                p.rect([x, y - 21.], [w, 42.], [242, 246, 249]);
                p.rect([x, y - 21.], [2.5, 42.], color);
                p.text(
                    [x + 12., y - 2.],
                    11.5,
                    true,
                    NAVY,
                    fit(&n.name, w - 21., 11.5, true),
                );
                p.text(
                    [x + 12., y + 12.],
                    9.5,
                    false,
                    [53, 77, 98],
                    fit(&node_desc(n), w - 21., 9.5, false),
                );
            }
            p.line(
                [392., y],
                [783., y],
                if e.is_cable() { 2. } else { 1.1 },
                color,
                dashed,
            );
            if e.directed {
                for dy in [-3.6, 3.6] {
                    p.line([780., y], [772., y + dy], 1.3, color, false)
                }
            }
            let name = match e.kind.as_str() {
                "cable" => "Tor fizyczny",
                "serial" => "Magistrala szeregowa",
                "vpn" => "VPN",
                "flow" => "Przepływ",
                "route" => "Trasa",
                "prefix" => "Prefiks",
                "segment" => "Segment",
                "design" => "Projekt",
                x => x,
            };
            centered(&mut p, [588., y - 6.], 175., 10., color, name);
            centered(
                &mut p,
                [588., y + 14.],
                189.,
                10.,
                color,
                e.confidence.label(),
            );
            centered(
                &mut p,
                [447., y - 6.],
                90.,
                10.,
                NAVY,
                if e.port_a.is_empty() {
                    "—"
                } else {
                    &e.port_a
                },
            );
            centered(
                &mut p,
                [731., y - 6.],
                90.,
                10.,
                NAVY,
                if e.port_b.is_empty() {
                    "—"
                } else {
                    &e.port_b
                },
            );
        }
        legend(&mut p, 775.);
        sheets.push(p);
    }
    sheets
}
pub fn map_pages(g: &Topology, pos: &IdMap<[f32; 2]>) -> Vec<Page> {
    let mut p = Page::blank(Paper::A3, "Mapa");
    p.text([35., 78.], 19., true, NAVY, "Mapa ogólna");
    p.text([35.,101.],10.,false,NAVY,format!("Węzły {}    /    Relacje {}    /    F – tor, L2 – sąsiedztwo, MAC – widoczność, L3 – trasa, T – komunikacja, S – magistrala, A – pamięć sąsiadów",g.nodes.len(),g.links.len()));
    let b = topology::SpatialIndex::build(g, pos).bounds;
    let scale = ((p.width - 90.) / (b[2] - b[0] + 182.))
        .min((p.height - 242.) / (b[3] - b[1] + 70.))
        .min(1.05);
    if pos.is_empty() {
        p.text(
            [35., 152.],
            12.,
            false,
            NAVY,
            "Brak pozycji do odwzorowania. Uzupełnij źródła i oznaczenia portów.",
        )
    }
    let detailed = scale < 0.58 || pos.len() > 42;
    let center = if detailed { 439. } else { p.width / 2. };
    let scale = if detailed {
        scale.min(790. / (b[2] - b[0] + 182.))
    } else {
        scale
    };
    let target: IdMap<_> = pos
        .iter()
        .filter(|(k, _)| g.nodes.contains_key(k))
        .map(|(k, xy)| {
            (
                *k,
                [
                    (xy[0] - (b[0] + b[2]) / 2.) * scale + center,
                    (xy[1] - (b[1] + b[3]) / 2.) * scale + 430.,
                ],
            )
        })
        .collect();
    let aggregated = detailed && (target.len() > 900 || (target.len() > 80 && scale < 0.042));
    if aggregated {
        density(&mut p, &target);
    } else {
        draw(&mut p, g, &target, scale, !detailed);
    }
    legend(&mut p, 775.);
    if !detailed {
        return vec![p];
    }
    let linked = g
        .links
        .iter()
        .flat_map(|l| [l.a, l.b])
        .collect::<BTreeSet<_>>();
    let mut ids = g
        .nodes
        .keys()
        .filter(|id| !linked.contains(id))
        .copied()
        .collect::<Vec<_>>();
    ids.sort_by_key(|i| (&g.nodes[i].domain, &g.nodes[i].group, &g.nodes[i].name, *i));
    index_bar(&mut p, g, ids.len(), aggregated);
    let mut pages = vec![p];
    pages.extend(connection_pages(g));
    for (i, chunk) in ids.chunks(30).enumerate() {
        let mut p = Page::blank(Paper::A3, "Mapa szczegółowa");
        p.text(
            [35., 78.],
            18.,
            true,
            NAVY,
            format!(
                "Węzły bez relacji w tej projekcji    /    arkusz {} z {}",
                i + 1,
                ids.len().div_ceil(30)
            ),
        );
        p.text([35.,102.],10.,false,NAVY,"Położenie w tabeli nie wskazuje sąsiedztwa. Sprawdź dane portów i pełny zakres źródeł.");
        let subset = Topology {
            nodes: chunk.iter().map(|k| (*k, g.nodes[k].clone())).collect(),
            ..Default::default()
        };
        let grid = chunk
            .iter()
            .enumerate()
            .map(|(ix, &k)| {
                (
                    k,
                    [145. + (ix % 5) as f32 * 223., 172. + (ix / 5) as f32 * 106.],
                )
            })
            .collect();
        draw(&mut p, &subset, &grid, 1., true);
        pages.push(p);
    }
    pages
}
/// Optional *display* metadata. Never used when deriving the graph.
#[derive(Default)]
pub struct Markup {
    pub demo: bool,
    pub notes: IdMap<(String, String)>,
}
impl Markup {
    fn page(&self, g: &Topology, pos: &IdMap<[f32; 2]>) -> Page {
        let mut pg = map_canvas(g, pos);
        if self.demo {
            pg.text([pg.width - 96., 35.], 13., true, NAVY, "DEMO")
        }
        if self.notes.is_empty() {
            return pg;
        }
        let mut y = pg.height + 8.;
        let start = y - 16.;
        pg.text([34., y], 14., true, NAVY, "Adnotacje");
        y += 27.;
        for (&id, (caption, body)) in &self.notes {
            pg.text(
                [34., y],
                11.,
                true,
                NAVY,
                fit(
                    &format!("{caption}  /  {}", short(id)),
                    pg.width - 84.,
                    11.,
                    true,
                ),
            );
            y += 17.;
            for line in pages::wrap(body, (pg.width - 84.).min(1230.), 11., false) {
                pg.text([34., y], 11., false, NAVY, line);
                y += 15.;
            }
            y += 12.;
        }
        pg.height = y + 16.;
        pg.ops.insert(
            1,
            Op::Box {
                xy: [0., start],
                wh: [pg.width, pg.height - start],
                rgb: [255; 3],
            },
        );
        pg
    }
    fn body(&self, id: &Id) -> &str {
        self.notes.get(id).map_or("", |(_, body)| body)
    }
    fn title(&self) -> &'static str {
        if self.demo {
            "Topologia i relacje • DEMO"
        } else {
            "Topologia i relacje"
        }
    }
    pub fn svg(&self, g: &Topology, pos: &IdMap<[f32; 2]>) -> String {
        let page = self.page(g, pos);
        let title = self.title();
        let mut xml = format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{:.0}" height="{:.0}" viewBox="0 0 {:.2} {:.2}" role="img" aria-label="{title}"><title>{title}</title>"#,
            page.width, page.height, page.width, page.height
        );
        for o in page.ops {
            match o{
        Op::Box{xy:[x,y],wh:[w,h],rgb}=>write!(xml,r#"<rect x="{x:.2}" y="{y:.2}" width="{w:.2}" height="{h:.2}" fill="{}"/>"#,hex(rgb)).unwrap(),
        Op::Text{x,y,pt,bold,rgb,s,..}=>write!(xml,r#"<text x="{x:.2}" y="{y:.2}" font-size="{pt:.2}" fill="{}" font-family="Lato,Arial,Unifont,sans-serif" font-weight="{}">{}</text>"#,hex(rgb),if bold{"700"}else{"400"},esc(&s)).unwrap(),
        Op::Line{a:[x,y],b:[u,v],pt,rgb,dash}=>write!(xml,r#"<path d="M{x:.2} {y:.2}L{u:.2} {v:.2}" stroke="{}" stroke-width="{pt:.2}" {}/>"#,hex(rgb),if dash{r#"stroke-dasharray="4 3""#}else{""}).unwrap(),
        _=>{}
    }
        }
        xml += "</svg>";
        xml
    }
    pub fn graphml(&self, g: &Topology, pos: &IdMap<[f32; 2]>) -> String {
        let mut s = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><graphml xmlns="http://graphml.graphdrawing.org/xmlns">"#,
        );
        for k in [
            "name",
            "role",
            "domain",
            "x",
            "y",
            "kind",
            "port_a",
            "port_b",
            "confidence",
            "why",
            "evidence",
            "at",
            "detail",
            "note",
            "title",
            "annotations",
        ] {
            write!(
                s,
                r#"<key id="{k}" for="all" attr.name="{k}" attr.type="string"/>"#
            )
            .unwrap()
        }
        s += r#"<graph id="G" edgedefault="undirected">"#;
        let other: IdMap<_> = self
            .notes
            .iter()
            .filter(|(k, _)| !g.nodes.contains_key(k) && !g.links.iter().any(|e| e.id == **k))
            .map(|(k, v)| (*k, v))
            .collect();
        write!(
            s,
            r#"<data key="title">{}</data><data key="annotations">{}</data>"#,
            self.title(),
            esc(&serde_json::to_string(&other).unwrap_or_default())
        )
        .unwrap();
        for n in g.nodes.values() {
            let [x, y] = pos.get(&n.id).copied().unwrap_or_default();
            write!(s,r#"<node id="n{}"><data key="name">{}</data><data key="role">{}</data><data key="domain">{}</data><data key="x">{x}</data><data key="y">{y}</data><data key="detail">{}</data><data key="note">{}</data></node>"#,n.id,esc(&n.name),esc(&n.role),esc(&n.domain),esc(&n.detail),esc(self.body(&n.id))).unwrap();
        }
        for l in &g.links {
            write!(
                s,
                r#"<edge id="e{}" source="n{}" target="n{}" directed="{}">"#,
                l.id, l.a, l.b, l.directed
            )
            .unwrap();
            for (k, v) in [
                ("kind", l.kind.clone()),
                ("port_a", l.port_a.clone()),
                ("port_b", l.port_b.clone()),
                ("domain", l.domain.clone()),
                ("confidence", l.confidence.label().to_string()),
                ("why", l.explanation.clone()),
                (
                    "evidence",
                    l.sources
                        .iter()
                        .map(Id::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                ),
                ("at", iso(l.at)),
                ("note", self.body(&l.id).to_owned()),
            ] {
                write!(s, r#"<data key="{k}">{}</data>"#, esc(&v)).unwrap()
            }
            s += "</edge>";
        }
        s += "</graph></graphml>";
        s
    }
    pub fn drawio(&self, g: &Topology, pos: &IdMap<[f32; 2]>) -> String {
        let mut s = format!(
            r#"<mxfile><diagram id="map" name="{}"><mxGraphModel grid="1"><root><mxCell id="0"/><mxCell id="1" parent="0"/>"#,
            self.title()
        );
        let bbox = topology::SpatialIndex::build(g, pos).bounds;
        for n in g.nodes.values() {
            let [x, y] = pos.get(&n.id).copied().unwrap_or_default();
            write!(s,r##"<mxCell id="{}" value="{}" style="rounded=1;whiteSpace=wrap;html=0;fillColor=#edf3f8;strokeColor=#214962;" vertex="1" parent="1"><mxGeometry x="{}" y="{}" width="160" height="56" as="geometry"/></mxCell>"##,n.id,esc(&n.name),x-bbox[0]+24.,y-bbox[1]+24.).unwrap()
        }
        for l in &g.links {
            write!(s,r#"<mxCell id="{}" value="{}" style="html=0;endArrow={};strokeColor={};dashed={};" edge="1" parent="1" source="{}" target="{}"><mxGeometry relative="1" as="geometry"/></mxCell>"#,l.id,esc(&l.label()),if l.directed{"classic"}else{"none"},hex(ink(l.confidence)),u8::from(l.confidence==Strength::Unknown),l.a,l.b).unwrap()
        }
        let mut y = bbox[3] - bbox[1] + 152.;
        for (id, (title, body)) in &self.notes {
            let value = format!("{title}   /   {}\n{body}", short(*id));
            let h = 40. + pages::wrap(&value, 450., 13., false).len() as f32 * 20.;
            write!(s,r##"<mxCell id="note-{}" value="{}" style="shape=note;whiteSpace=wrap;html=0;fillColor=#fff6de;align=left;spacing=10;" vertex="1" parent="1"><mxGeometry x="24" y="{}" width="520" height="{}" as="geometry"/></mxCell>"##,id,esc(&value).replace('\n',"&#10;"),y,h).unwrap();
            y += h + 16.;
        }
        s += "</root></mxGraphModel></diagram></mxfile>";
        s
    }
    pub fn png(&self, g: &Topology, pos: &IdMap<[f32; 2]>) -> Result<Vec<u8>> {
        png_page(&self.page(g, pos))
    }
}
pub fn drawio(g: &Topology, pos: &IdMap<[f32; 2]>) -> String {
    Markup::default().drawio(g, pos)
}
pub fn graphml(g: &Topology, pos: &IdMap<[f32; 2]>) -> String {
    Markup::default().graphml(g, pos)
}
pub fn svg(g: &Topology, pos: &IdMap<[f32; 2]>) -> String {
    Markup::default().svg(g, pos)
}
fn pixel(im: &mut RgbImage, x: i32, y: i32, rgb: [u8; 3], a: f32) {
    if x >= 0 && y >= 0 && (x as u32) < im.width() && (y as u32) < im.height() {
        let p = im.get_pixel_mut(x as u32, y as u32);
        for (c, v) in p.0.iter_mut().zip(rgb) {
            *c = (*c as f32 * (1. - a) + v as f32 * a).round() as u8
        }
    }
}
pub fn raster(page: &Page, scale: f32, logo: Option<&[u8]>) -> Result<RgbImage> {
    let w = (page.width * scale).ceil() as u32;
    let h = (page.height * scale).ceil() as u32;
    ensure!(
        w > 0 && h > 0 && w as u64 * h as u64 <= 32_000_000 && w < 32768 && h < 32768,
        "Zbyt duży obraz. Zawęź zakres lub użyj SVG."
    );
    let mut out = RgbImage::from_pixel(w, h, Rgb([255; 3]));
    let mut raster = Rasterizer::new(1, 1);
    for o in &page.ops {
        match o {
            Op::Box {
                xy: [x, y],
                wh: [a, b],
                rgb,
            } => {
                for j in (y * scale) as u32..(((y + b) * scale).ceil() as u32).min(h) {
                    for i in (x * scale) as u32..(((x + a) * scale).ceil() as u32).min(w) {
                        out.put_pixel(i, j, Rgb(*rgb))
                    }
                }
            }
            Op::Line {
                a: [x, y],
                b: [u, v],
                pt,
                rgb,
                dash,
            } => {
                let dx = (u - x) * scale;
                let dy = (v - y) * scale;
                let n = dx.hypot(dy).ceil().max(1.) as usize;
                let rad = ((pt * scale - 1.) / 2.).round().max(0.) as i32;
                for i in 0..=n {
                    if *dash && ((i as f32 / scale) as u32 % 7) > 3 {
                        continue;
                    }
                    let t = i as f32 / n as f32;
                    for a in -rad..=rad {
                        for b in -rad..=rad {
                            pixel(
                                &mut out,
                                (x * scale + t * dx).round() as i32 + a,
                                (y * scale + t * dy).round() as i32 + b,
                                *rgb,
                                1.,
                            )
                        }
                    }
                }
            }
            Op::Text {
                x,
                y,
                pt,
                bold,
                fallback,
                rgb,
                s,
            } => {
                let mut x = x * scale;
                let primary = super::typeface::font(*bold);
                let em = pt * scale;
                for c in s.chars() {
                    let f = if *fallback && primary.lacks(c) {
                        super::typeface::fallback()
                    } else {
                        primary
                    };
                    let id = f.glyph(c);
                    f.draw(&mut raster, id, [x, y * scale], em, |a, b, v| {
                        pixel(&mut out, a, b, *rgb, v)
                    });
                    x += f.advance(id) * em;
                }
            }
            Op::Logo {
                xy: [x, y],
                wh: [a, b],
            } => {
                if let Some(bytes) = logo
                    && let Ok(img) = image::load_from_memory(bytes)
                {
                    let size = img
                        .resize(
                            (a * scale) as u32,
                            (b * scale) as u32,
                            image::imageops::FilterType::Lanczos3,
                        )
                        .into_rgba8();
                    for (i, j, p) in size.enumerate_pixels() {
                        pixel(
                            &mut out,
                            (x * scale) as i32 + i as i32,
                            (y * scale) as i32 + j as i32,
                            [p[0], p[1], p[2]],
                            p[3] as f32 / 255.,
                        )
                    }
                }
            }
        }
    }
    Ok(out)
}
pub fn png(g: &Topology, pos: &IdMap<[f32; 2]>) -> Result<Vec<u8>> {
    Markup::default().png(g, pos)
}
fn png_page(page: &Page) -> Result<Vec<u8>> {
    let scale = (5200. / page.width.max(page.height)).min(2.);
    let im = raster(page, scale, None)?;
    let mut data = std::io::Cursor::new(Vec::new());
    im.write_to(&mut data, image::ImageFormat::Png)?;
    Ok(data.into_inner())
}
