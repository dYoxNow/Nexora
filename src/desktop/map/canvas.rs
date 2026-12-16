//! Native pan/zoom canvas. Hit testing uses the same clipped lines and bounds as drawing.
use super::*;
use egui::{Painter, Shape};

#[derive(Clone, Debug)]
pub(super) enum Drag {
    Pan { start: Pos2, center: Vec2 },
    Move { start: Pos2, delta: Vec2 },
    Box { start: Pos2, last: Pos2, keep: Ids },
    Mini,
}
fn icon_for(role: &str) -> I {
    match role {
        "router" | "ap" | "Windows" => I::Router,
        "switch" | "vpn" | "lag" | "VLAN" => I::Source,
        "firewall" | "relay" => I::Shield,
        "group" => I::Layers,
        "inverter" | "weather" => I::Sun,
        "meter" | "analyzer" | "plc" | "logger" | "rtu" | "serial" => I::Live,
        "zone" | "site" => I::Building,
        "server" | "vm" | "nvr" => I::Database,
        "cctv" => I::Photo,
        "ARP/NDP" | "segment" | "reference" => I::Search,
        "peer" | "prefix" | "cloud" => I::Globe,
        "cable" | "passive" => I::Link,
        _ => I::Assets,
    }
}
fn kind_tone(role: &str) -> Tone {
    match role {
        "group" | "Windows" | "router" | "switch" | "server" | "vpn" => Tone::Blue,
        "prefix" | "peer" | "ARP/NDP" | "reference" => Tone::Neutral,
        "inverter" | "weather" | "meter" | "segment" => Tone::Note,
        _ => Tone::Good,
    }
}
fn edge_color(c: Colors, level: Strength, dark: bool) -> C {
    match level {
        Strength::Field => {
            if dark {
                C::from_rgb(89, 217, 180)
            } else {
                C::from_rgb(15, 134, 115)
            }
        }
        Strength::Strong => {
            if dark {
                C::from_rgb(137, 182, 255)
            } else {
                C::from_rgb(57, 106, 210)
            }
        }
        Strength::Probable => {
            if dark {
                C::from_rgb(239, 185, 111)
            } else {
                C::from_rgb(167, 103, 23)
            }
        }
        Strength::Unknown => c.strong,
        Strength::Conflict => c.bad,
    }
}
fn bounds_zoom(scale: f32) -> Vec2 {
    if scale < 0.24 {
        let pt = (54. * scale).clamp(3.2, 12.);
        vec2(pt, pt)
    } else if scale < 0.46 {
        vec2(152., 68.) * scale
    } else {
        vec2(179., 72.) * scale.min(1.34)
    }
}
fn placed(s: &Scene, id: Id, st: &State) -> Pos2 {
    let mut at = st.camera.screen(s.positions[&id]);
    if let Some(Drag::Move { delta, .. }) = &st.drag
        && st.selection.contains(&id)
    {
        at += *delta
    }
    at
}
fn boundary(center: Pos2, to: Pos2, half: Vec2) -> Pos2 {
    let d = to - center;
    let f = (half.x / d.x.abs().max(0.01)).min(half.y / d.y.abs().max(0.01));
    center + d * f.min(0.84)
}
fn path(a: Pos2, b: Pos2, offset: f32, size: Vec2, scale: f32) -> Vec<Pos2> {
    let d = b - a;
    if d.length_sq() < 1. {
        return vec![];
    }
    let mid = a + d * 0.5 + d.rot90().normalized() * offset * scale.min(1.4);
    let half = (size * 0.5 - vec2(0.7, 0.7)).max(Vec2::splat(1.));
    let from = boundary(a, mid, half);
    let to = boundary(b, mid, half);
    if offset == 0. || scale < 0.15 {
        return vec![from, to];
    }
    let mut pts = Vec::with_capacity(17);
    for n in 0..=16 {
        let u = n as f32 / 16.;
        pts.push(from + (mid - from) * (2. * u * (1. - u)) + (to - from) * u * u);
    }
    pts
}
fn near(p: Pos2, pts: &[Pos2]) -> f32 {
    pts.windows(2)
        .map(|w| {
            let v = w[1] - w[0];
            let t = ((p - w[0]).dot(v) / v.length_sq().max(0.01)).clamp(0., 1.);
            p.distance_sq(w[0] + v * t)
        })
        .fold(f32::INFINITY, f32::min)
}
fn draw_link(p: &Painter, pts: Vec<Pos2>, s: Stroke, dash: bool, arrow: bool) {
    if pts.len() < 2 {
        return;
    }
    if arrow {
        let tip = pts[pts.len() - 1];
        let back = (pts[pts.len() - 2] - tip).normalized() * (5. + s.width * 1.35);
        if pts[0].distance_sq(tip) > 104. {
            p.add(Shape::convex_polygon(
                vec![
                    tip,
                    tip + back + back.rot90() * 0.48,
                    tip + back - back.rot90() * 0.48,
                ],
                s.color,
                Stroke::NONE,
            ));
        }
    }
    if dash {
        p.extend(Shape::dashed_line(&pts, s, 6., 4.))
    } else {
        p.add(Shape::line(pts, s));
    }
}
fn grid(p: &Painter, c: Colors, camera: Camera) {
    let r = camera.rect;
    let z = camera.scale.max(0.001);
    let step = 30. * z * 2f32.powf((0.7 / z).log2().ceil());
    let o = camera.screen([0., 0.]);
    let x0 = r.left() + (o.x - r.left()).rem_euclid(step);
    let y0 = r.top() + (o.y - r.top()).rem_euclid(step);
    let mut x = x0;
    let color = c.strong.gamma_multiply(0.25);
    while x < r.right() {
        let mut y = y0;
        while y < r.bottom() {
            p.circle_filled(pos2(x, y), 0.84, color);
            y += step
        }
        x += step
    }
}
fn node_card(p: &Painter, ui: &Ui, s: &Scene, state: &State, id: Id, r: Rect, hover: bool) {
    let c = colors(ui);
    let en = s.en;
    let n = &s.display.graph.nodes[&id];
    let selected = state.selection.contains(&id);
    let matched = state.hits.contains(&id);
    let grouped = s.display.members.contains_key(&id);
    let (ink, bg) = pair(c, kind_tone(&n.role));
    let edge = if selected || hover || matched {
        c.accent
    } else if grouped {
        if ui.visuals().dark_mode {
            C::from_rgb(67, 108, 164)
        } else {
            C::from_rgb(143, 177, 241)
        }
    } else {
        c.line
    };
    if state.camera.scale < 0.24 {
        if grouped {
            p.circle_filled(r.center(), r.width() * 0.52 + 1.6, c.paper);
            p.circle_stroke(r.center(), r.width() * 0.52 + 1.3, Stroke::new(0.9, ink));
        }
        p.circle_filled(
            r.center(),
            r.width() * 0.52,
            if matched || selected || hover {
                c.accent
            } else {
                ink
            },
        );
        if matched || selected {
            p.circle_stroke(
                r.center(),
                r.width() * 0.52 + 3.,
                Stroke::new(1.5_f32, c.accent),
            );
        }
        return;
    }
    let shadow_color = C::from_black_alpha(if ui.visuals().dark_mode { 38 } else { 14 });
    p.rect_filled(r.translate(vec2(0., 2.)), 9, shadow_color);
    if selected || matched {
        p.rect_stroke(
            r.expand(3.),
            12,
            Stroke::new(2.5_f32, c.accent.gamma_multiply(0.24)),
            StrokeKind::Outside,
        );
    }
    p.rect(
        r,
        9,
        if selected { c.tint } else { c.paper },
        Stroke::new(
            if selected || hover || matched {
                1.8_f32
            } else {
                1.0_f32
            },
            edge,
        ),
        StrokeKind::Inside,
    );
    let factor = state.camera.scale.clamp(0.82, 1.19);
    if state.camera.scale < 0.46 {
        text(
            p,
            r.left_center() + vec2(4., 0.),
            &n.name,
            bold(10.5),
            c.ink,
            r.width() - 8.,
        );
        return;
    }
    let small = r.width() < 115.;
    let ico = if small { 21. } else { 32. * factor };
    let inset = if small { 6. } else { 10. * factor };
    let at = r.left_center() + vec2(inset + ico / 2., 0.);
    p.rect_filled(Rect::from_center_size(at, Vec2::splat(ico)), 8, bg);
    icon(p, icon_for(&n.role), at, ico * 0.64, ink);
    let x = at.x + ico / 2. + inset * 0.78;
    let available = r.right() - x - 7.;
    let mut name = clip(&n.name, 95);
    if small && name.starts_with("Stacja ") {
        name = name.replacen("Stacja ", "S ", 1)
    }
    if r.height() < 40. {
        text(
            p,
            pos2(x, r.center().y),
            &name,
            bold(11.5),
            c.ink,
            available,
        );
    } else {
        let title_size = (14.5 * factor).max(11.6);
        text(
            p,
            pos2(x, r.center().y - 9. * factor),
            &name,
            bold(title_size),
            c.ink,
            available,
        );
        let desc = if let Some(members) = s.display.members.get(&id) {
            format!(
                "{}  •  {}",
                members.len(),
                if en { "in group" } else { "w grupie" }
            )
        } else if matches!(n.role.as_str(), "ARP/NDP" | "peer" | "prefix" | "reference") {
            relation(&n.role, en).to_owned()
        } else if !n.zone.is_empty() {
            format!("{}   /   {}", relation(&n.role, en), n.zone)
        } else {
            relation(&n.role, en).to_owned()
        };
        text(
            p,
            pos2(x, r.center().y + 10. * factor),
            &desc,
            font((12.5 * factor).max(10.5)),
            if grouped { c.accent } else { c.dim },
            available,
        );
    }
    if s.marks.pins.contains_key(&id) || s.marks.notes.contains_key(&id) {
        let at = r.right_top() + vec2(-7., 6.);
        p.circle_filled(at, 9., c.paper);
        icon(
            p,
            if s.marks.notes.contains_key(&id) {
                I::Edit
            } else {
                I::Pin
            },
            at,
            13.,
            c.accent,
        )
    }
}
// Label only landmarks with an empty spot to one side. Full names remain
// available in the inspector and in the table for every node and edge.
fn draw_landmarks(
    p: &Painter,
    ui: &Ui,
    s: &Scene,
    st: &State,
    visible: &Visible,
    mini: Rect,
    legend: Rect,
) {
    let c = colors(ui);
    let frame = st.camera.rect.shrink(5.);
    let mut used = vec![mini, legend];
    let mut seen = BTreeSet::new();
    for &id in &s.landmarks {
        let at = placed(s, id, st);
        if !frame.contains(at) {
            continue;
        }
        let n = &s.display.graph.nodes[&id];
        let title = if n.role == "group" || n.group.is_empty() {
            n.name.as_str()
        } else {
            n.group
                .split(" / ")
                .nth(1)
                .filter(|v| !v.is_empty())
                .unwrap_or(n.name.as_str())
        };
        if !seen.insert(title) {
            continue;
        }
        let name = clip(title, 18);
        let font = bold(10.5);
        let size = vec2((width(ui, &name, font.clone()) + 13.).min(118.), 17.);
        let offset = bounds_zoom(st.camera.scale).x * 0.5 + 4.;
        let u = size.x * 0.5 + offset;
        let v = size.y * 0.5 + offset;
        let spot = [vec2(0., -v), vec2(0., v), vec2(u, 0.), vec2(-u, 0.)]
            .into_iter()
            .map(|delta| Rect::from_center_size(at + delta, size))
            .find(|r| {
                frame.contains_rect(*r)
                    && !used.iter().any(|b| r.intersects(*b))
                    && !visible
                        .nodes
                        .iter()
                        .any(|(_, b)| r.intersects(b.expand(1.5)))
            });
        if let Some(r) = spot {
            p.rect(r, 5, c.paper, Stroke::new(0.8, c.line), StrokeKind::Inside);
            text(
                p,
                r.left_center() + vec2(6., 0.),
                &name,
                font,
                c.ink,
                r.width() - 11.,
            );
            used.push(r.expand2(vec2(12., 7.)));
            if used.len() >= 16 {
                break;
            }
        }
    }
}
fn mini_rect(show: bool, r: Rect) -> Rect {
    if show && r.width() > 440. && r.height() > 220. {
        let s = vec2(
            (r.width() * 0.17).clamp(112., 172.),
            (r.height() * 0.22).clamp(68., 100.),
        );
        Rect::from_min_size(r.right_bottom() - s - vec2(12., 12.), s)
    } else {
        Rect::NOTHING
    }
}
fn mini_camera(s: &Scene, r: Rect) -> Camera {
    let b = s.spatial.bounds;
    Camera {
        rect: r,
        center: vec2((b[0] + b[2]) / 2., (b[1] + b[3]) / 2.),
        scale: ((r.width() - 16.) / (b[2] - b[0] + 186.))
            .min((r.height() - 14.) / (b[3] - b[1] + 82.))
            .max(0.000001),
    }
}
fn minimap(p: &Painter, c: Colors, s: &Scene, state: &State, r: Rect) {
    if !r.is_positive() {
        return;
    }
    let p = p.with_clip_rect(r);
    let mini = mini_camera(s, r);
    p.rect(
        r,
        9,
        c.paper,
        Stroke::new(1.0_f32, c.strong),
        StrokeKind::Inside,
    );
    let graph = &s.display.graph;
    for l in graph.links.iter().step_by(1 + graph.links.len() / 1000) {
        p.line_segment(
            [
                mini.screen(s.positions[&l.a]),
                mini.screen(s.positions[&l.b]),
            ],
            Stroke::new(0.85_f32, c.line),
        );
    }
    for (id, point) in s.positions.iter().step_by(1 + s.positions.len() / 1600) {
        let pt = mini.screen(*point);
        p.circle_filled(
            pt,
            if state.selection.contains(id) {
                2.8
            } else {
                1.7
            },
            if state.selection.contains(id) {
                c.accent
            } else {
                c.dim
            },
        );
    }
    let view = Rect::from_center_size(
        mini.screen(state.camera.center.into()),
        state.camera.rect.size() * mini.scale / state.camera.scale,
    );
    let clip = view.intersect(r.shrink(4.));
    if clip.is_positive() {
        p.rect(
            clip,
            3,
            c.accent.gamma_multiply(0.1),
            Stroke::new(1.5_f32, c.accent),
            StrokeKind::Inside,
        );
    }
}
fn legend(p: &Painter, ui: &Ui, r: Rect, en: bool) {
    let c = colors(ui);
    let t = language(en);
    let bg = Rect::from_min_size(r.min + vec2(10., 10.), vec2(214., 178.));
    p.rect(
        bg,
        12,
        c.paper,
        Stroke::new(1.0_f32, c.line),
        StrokeKind::Inside,
    );
    text(
        p,
        bg.min + vec2(15., 18.),
        t("Siła dowodu", "Confidence"),
        bold(14.5),
        c.ink,
        173.,
    );
    for (i, level) in LEVELS.into_iter().enumerate() {
        let y = bg.top() + 47. + i as f32 * 26.;
        let a = pos2(bg.left() + 14., y);
        let b = a + vec2(31., 0.);
        draw_link(
            p,
            vec![a, b],
            Stroke::new(2.1_f32, edge_color(c, level, ui.visuals().dark_mode)),
            matches!(level, Strength::Unknown | Strength::Probable),
            false,
        );
        text(
            p,
            b + vec2(9., 0.),
            strength(level, en),
            font(13.),
            c.ink,
            158.,
        );
    }
}

// Clip very long links before tessellation. Especially important for dashed links
// joining distant domains in a zoomed-in view.
fn clipped(a: Pos2, b: Pos2, r: Rect) -> Option<(Pos2, Pos2)> {
    if r.contains(a) && r.contains(b) {
        return Some((a, b));
    }
    let d = b - a;
    let (mut s, mut e) = (0.0_f32, 1.0_f32);
    for (p, q) in [
        (-d.x, a.x - r.left()),
        (d.x, r.right() - a.x),
        (-d.y, a.y - r.top()),
        (d.y, r.bottom() - a.y),
    ] {
        if p == 0. {
            if q < 0. {
                return None;
            }
        } else if p < 0. {
            s = s.max(q / p)
        } else {
            e = e.min(q / p)
        }
    }
    (s < e).then_some((a + d * s, a + d * e))
}
struct Visible {
    nodes: Vec<(Id, Rect)>,
    hit: Option<Id>,
}
fn in_view(s: &Scene, state: &State, cursor: Option<Pos2>) -> Visible {
    let cam = state.camera;
    let size = bounds_zoom(cam.scale);
    let pad = size * 0.5 + vec2(4., 4.);
    let min = cam.world(cam.rect.min - pad);
    let max = cam.world(cam.rect.max + pad);
    let mut ids = s.spatial.query(min.into(), max.into());
    if let Some(Drag::Move { .. }) = &state.drag {
        ids.retain(|id| !state.selection.contains(id));
        ids.extend(&state.selection);
    }
    let mut v = Visible {
        nodes: Vec::with_capacity(ids.len()),
        hit: None,
    };
    for id in ids {
        let r = Rect::from_center_size(placed(s, id, state), size);
        if r.intersects(cam.rect) {
            if cursor.is_some_and(|p| r.expand(1.).contains(p)) {
                v.hit = Some(id)
            }
            v.nodes.push((id, r));
        }
    }
    v
}
fn display_name(l: &Link, s: &Scene) -> String {
    let n = s.display.bundles.get(&l.id).map_or(1, Vec::len);
    let kind = relation(&l.kind, s.en);
    if n > 1 {
        return format!("{kind}  × {n}");
    }
    let (a, b) = (clip(&l.port_a, 12), clip(&l.port_b, 12));
    let arrow = if l.directed { "→" } else { "↔" };
    if a.is_empty() && b.is_empty() {
        kind.to_owned()
    } else if a.is_empty() || b.is_empty() {
        format!("{kind}   {a}{b}")
    } else {
        format!("{a}  {arrow}  {b}")
    }
}
fn draw_connections(
    p: &Painter,
    ui: &Ui,
    s: &Scene,
    st: &State,
    visible: &Visible,
    mouse: Option<Pos2>,
) -> Option<usize> {
    let c = colors(ui);
    let cam = st.camera;
    let z = cam.scale;
    let dark = ui.visuals().dark_mode;
    let size = bounds_zoom(z);
    let g = &s.display.graph;
    let mut nearest = None;
    let mut best = 6.5_f32.powi(2);
    let mut labels = Vec::new();
    let mut occupied = if visible.nodes.len() < 400 {
        visible.nodes.iter().map(|(_, r)| r.expand(3.)).collect()
    } else {
        vec![]
    };
    let crop = cam.rect.expand(12.);
    let candidates = if matches!(st.drag, Some(Drag::Move { .. })) {
        None
    } else {
        s.spatial
            .candidate_links(cam.world(crop.min).into(), cam.world(crop.max).into())
    };
    let count = candidates.as_ref().map_or(g.links.len(), Vec::len);
    for draw_id in 0..count {
        let i = candidates.as_ref().map_or(draw_id, |ids| ids[draw_id]);
        let l = &g.links[i];
        let a = placed(s, l.a, st);
        let b = placed(s, l.b, st);
        let offset = s.parallel.offsets[i];
        if !crop.intersects(Rect::from_two_pos(a, b).expand(offset.abs() * z.min(1.4))) {
            continue;
        }
        let mut points = path(a, b, offset, size, z);
        if points.len() < 2 {
            continue;
        }
        let middle = if points.len() == 2 {
            points[0].lerp(points[1], 0.5)
        } else {
            points[points.len() / 2]
        };
        let arrow = l.directed && z > 0.23 && crop.contains(*points.last().unwrap());
        if a.distance(b) > 6400. {
            let mut segment = Vec::new();
            for w in points.windows(2) {
                if let Some((v, u)) = clipped(w[0], w[1], crop) {
                    if segment.is_empty() {
                        segment.push(v)
                    }
                    segment.push(u)
                }
            }
            if segment.len() < 2 {
                continue;
            }
            points = segment;
        }
        let under = mouse.is_some_and(|at| {
            let d = near(at, &points);
            if d < best {
                nearest = Some(i);
                best = d;
                true
            } else {
                false
            }
        });
        let marked = st.chosen_edge == Some(l.id)
            || st.selection.contains(&l.a)
            || st.selection.contains(&l.b);
        let level = if l.conflicts.is_empty() {
            l.confidence
        } else {
            Strength::Conflict
        };
        let tone = edge_color(c, level, dark);
        let dashed = z > 0.14 && matches!(level, Strength::Unknown | Strength::Probable);
        let width_line = if marked || under {
            2.8_f32
        } else if z < 0.24 {
            0.95
        } else if level == Strength::Field {
            2.1
        } else {
            1.6
        };
        let tint = if under {
            c.accent
        } else if !marked && !st.selection.is_empty() {
            tone.gamma_multiply(0.55)
        } else if !marked && z < 0.24 && visible.nodes.len() > 120 {
            tone.gamma_multiply(0.58)
        } else {
            tone
        };
        draw_link(p, points, Stroke::new(width_line, tint), dashed, arrow);
        if cam.rect.shrink(8.).contains(middle)
            && visible.nodes.len() < 400
            && !occupied.iter().any(|r| r.contains(middle))
        {
            let name = display_name(l, s);
            probe::region(
                || {
                    format!(
                        "{}  /  {}  /  {}",
                        if s.en { "Link" } else { "Relacja" },
                        name,
                        short(l.id)
                    )
                },
                Rect::from_center_size(middle, vec2(8., 8.)),
            );
            if !st.no_labels && (z > 0.62 || under || marked) && labels.len() < 160 {
                let w = (width(ui, &name, bold(11.5)) + 16.).min(194.);
                let r = Rect::from_center_size(middle, vec2(w, 21.));
                if !occupied.iter().any(|o| o.intersects(r)) && cam.rect.contains_rect(r) {
                    occupied.push(r.expand(4.));
                    labels.push((i, r, name, level))
                }
            }
        }
    }
    for (i, r, label, level) in labels {
        if mouse.is_some_and(|p| r.contains(p)) {
            nearest = Some(i)
        }
        let color = if nearest == Some(i) { c.accent } else { c.dim };
        p.rect(
            r,
            6,
            c.paper,
            Stroke::new(
                1.0_f32,
                if level == Strength::Conflict {
                    c.bad
                } else {
                    c.line
                },
            ),
            StrokeKind::Inside,
        );
        text(
            p,
            r.left_center() + vec2(8., 0.),
            &label,
            bold(11.5),
            color,
            r.width() - 14.,
        );
    }
    nearest
}
fn watch_drag(st: &mut State, s: &Scene, where_now: Pos2, mini: Rect) {
    match &mut st.drag {
        Some(Drag::Pan { start, center }) => {
            st.camera.center = *center - (where_now - *start) / st.camera.scale
        }
        Some(Drag::Move { start, delta }) => *delta = where_now - *start,
        Some(Drag::Box { last, .. }) => *last = where_now,
        Some(Drag::Mini) if mini.is_positive() => {
            st.camera.center = mini_camera(s, mini).world(mini.clamp(where_now))
        }
        _ => {}
    }
}
impl App {
    pub(super) fn map_canvas(&mut self, ui: &mut Ui, s: &Arc<Scene>, height: f32) {
        let t = self.tr();
        let c = colors(ui);
        let en = self.en();
        let demo = self.data().demo;
        let (r, res) =
            ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click_and_drag());
        named(&res, t("Widok grafu", "Graph view"));
        let p = ui.painter_at(r);
        p.rect_filled(r, 9, c.bg);
        let mini = mini_rect(!self.map.mini_off, r);
        let legend_rect = if self.map.legend {
            Rect::from_min_size(r.min + vec2(10., 10.), vec2(214., 178.))
        } else {
            Rect::NOTHING
        };
        let st = &mut self.map;
        let cam = &mut st.camera;
        if st.fit
            || cam.scale <= 0.
            || st.drag.is_none() && (cam.rect.width() - r.width()).abs() > 80.
        {
            cam.fit(r, s.spatial.bounds);
            st.fit = false;
        }
        cam.rect = r;
        if let Some(id) = st.move_to.take()
            && let Some(&pt) = s.positions.get(&id)
        {
            cam.center = pt.into();
            cam.scale = cam.scale.max(1.);
            st.chosen_edge = None;
        }
        let (current, origin, mods, scroll, zoom) = ui.input(|i| {
            (
                i.pointer.interact_pos(),
                i.pointer.press_origin(),
                i.modifiers,
                i.smooth_scroll_delta(),
                i.zoom_delta(),
            )
        });
        let over = res.hover_pos().filter(|pt| !legend_rect.contains(*pt));
        let at = over.filter(|p| !mini.contains(*p));
        if let Some(pos) = at
            && st.drag.is_none()
            && (scroll.y != 0. || zoom != 1.)
        {
            let zoom = if zoom != 1. {
                zoom
            } else {
                (scroll.y * 0.0028).clamp(-0.74, 0.74).exp()
            };
            cam.zoom(pos, zoom);
        }
        if res.has_focus() && !ui.ctx().egui_is_using_pointer() {
            let (delta, zoom, fit) = ui.input(|i| {
                let k = |key| i.key_pressed(key) as u8 as f32;
                (
                    vec2(
                        k(K::ArrowRight) - k(K::ArrowLeft),
                        k(K::ArrowDown) - k(K::ArrowUp),
                    ),
                    k(K::Plus) + k(K::Equals) - k(K::Minus),
                    i.key_pressed(K::Home),
                )
            });
            cam.center += delta * 52. / cam.scale;
            if zoom != 0. {
                cam.zoom(r.center(), 1.25_f32.powf(zoom))
            }
            if fit {
                st.fit = true
            }
        }
        let multi = mods.shift || mods.command || st.select_mode;
        if res.drag_started()
            && let Some(start) = origin.or(current)
            && !legend_rect.contains(start)
        {
            let hit = in_view(s, st, Some(start)).hit;
            st.drag_had_selection = !st.selection.is_empty();
            st.drag = Some(if res.drag_started_by(egui::PointerButton::Middle) {
                Drag::Pan {
                    start,
                    center: st.camera.center,
                }
            } else if mini.contains(start) {
                Drag::Mini
            } else if let Some(id) = hit
                && s.settings.history.is_none()
                && self.running.is_none()
            {
                if !st.selection.contains(&id) {
                    if !multi {
                        st.selection.clear()
                    }
                    st.selection.insert(id);
                }
                Drag::Move {
                    start,
                    delta: Vec2::ZERO,
                }
            } else if multi {
                Drag::Box {
                    start,
                    last: start,
                    keep: if mods.command || mods.shift {
                        st.selection.clone()
                    } else {
                        Ids::new()
                    },
                }
            } else {
                Drag::Pan {
                    start,
                    center: st.camera.center,
                }
            });
        }
        if let Some(point) = current {
            watch_drag(st, s, point, mini)
        }
        let visible = in_view(s, st, at);
        let selection_rect = if let Some(Drag::Box { start, last, keep }) = &st.drag {
            let rect = Rect::from_two_pos(*start, *last);
            st.selection = keep.clone();
            st.selection.extend(
                visible
                    .nodes
                    .iter()
                    .filter(|(_, r)| rect.contains(r.center()))
                    .map(|(id, _)| id),
            );
            Some(rect)
        } else {
            None
        };
        grid(&p, c, st.camera);
        let edge = draw_connections(
            &p,
            ui,
            s,
            st,
            &visible,
            at.filter(|_| visible.hit.is_none() && st.drag.is_none()),
        );
        for &(id, b) in &visible.nodes {
            node_card(&p, ui, s, st, id, b, Some(id) == visible.hit);
            if r.contains(b.center())
                && !mini.contains(b.center())
                && !legend_rect.contains(b.center())
            {
                probe::region(
                    || format!("{}  /  {}", t("Węzeł", "Node"), s.display.graph.name(id)),
                    b,
                )
            }
        }
        if !st.no_labels && st.camera.scale < 0.24 && visible.nodes.len() <= 2500 {
            draw_landmarks(&p, ui, s, st, &visible, mini, legend_rect);
        }
        if let Some(b) = selection_rect {
            p.rect(
                b,
                2,
                c.accent.gamma_multiply(0.09),
                Stroke::new(1.2_f32, c.accent),
                StrokeKind::Inside,
            );
        }
        if demo {
            text(
                &p,
                r.left_bottom() + vec2(12., -12.),
                "DEMO",
                bold(12.),
                c.dim,
                70.,
            )
        }
        minimap(&p, c, s, st, mini);
        if st.legend {
            legend(&p, ui, r, en)
        }
        if res.has_focus() {
            focus(&res, c)
        }
        let icon = if st.drag.is_some() {
            egui::CursorIcon::Grabbing
        } else if visible.hit.is_some() || edge.is_some() {
            egui::CursorIcon::PointingHand
        } else if multi {
            egui::CursorIcon::Crosshair
        } else {
            egui::CursorIcon::Grab
        };
        let mut res = res.on_hover_cursor(icon);
        if let Some(id) = visible.hit
            && let Some(n) = s.node(id)
        {
            res = res.on_hover_text(format!(
                "{}    /    {}\n{}",
                n.name,
                n.domain,
                relation(&n.role, en)
            ));
        } else if let Some(i) = edge {
            let g = &s.display.graph;
            let l = &g.links[i];
            res = res.on_hover_text(format!(
                "{}    /    {}\n{}    {}    {}   •   {}",
                relation(&l.kind, en),
                strength(l.confidence, en),
                g.name(l.a),
                if l.directed { "→" } else { "↔" },
                g.name(l.b),
                display_name(l, s)
            ));
        }
        if res.drag_stopped() || st.drag.is_some() && !ui.input(|i| i.pointer.any_down()) {
            if let Some(Drag::Move { delta, .. }) = st.drag.take()
                && delta.length_sq() > 3.
            {
                let pts = st
                    .selection
                    .iter()
                    .filter_map(|id| {
                        s.positions
                            .get(id)
                            .map(|pos| (*id, (Vec2::from(*pos) + delta / st.camera.scale).into()))
                    })
                    .collect();
                self.move_nodes(pts, s);
            }
            return;
        }
        if res.clicked()
            && let Some(point) = over
        {
            if mini.contains(point) {
                st.camera.center = mini_camera(s, mini).world(point);
                return;
            }
            let last = st.last_blank.take();
            if visible.hit.is_none() && edge.is_none() && !multi {
                if res.double_clicked()
                    && last.is_some_and(|(time, pos)| {
                        time.elapsed() < Duration::from_millis(650) && point.distance(pos) < 6.
                    })
                {
                    st.camera.zoom(point, 1.65);
                    return;
                }
                st.last_blank = Some((Instant::now(), point));
            }
            st.chosen_edge = None;
            if let Some(id) = visible.hit {
                if multi {
                    if !st.selection.remove(&id) {
                        st.selection.insert(id);
                    }
                } else {
                    st.selection.clear();
                    st.selection.insert(id);
                    self.clear_layers();
                    self.show_node(s.clone(), id);
                }
            } else if let Some(i) = edge {
                st.selection.clear();
                self.clear_layers();
                self.bundle_details(s.clone(), i);
            } else if !multi {
                st.selection.clear();
                self.clear_layers();
            }
        }
    }
}
