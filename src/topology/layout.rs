use super::*;
use std::collections::{HashSet, VecDeque};
use std::f32::consts::TAU;
mod compact;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Layout {
    Tree,
    #[default]
    Layered,
    Radial,
    Force,
    Manual,
}
impl Layout {
    pub const ALL: [Layout; 5] = [
        Self::Layered,
        Self::Tree,
        Self::Radial,
        Self::Force,
        Self::Manual,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Tree => "Drzewo",
            Self::Layered => "Warstwy",
            Self::Radial => "Radialny",
            Self::Force => "Siłowy",
            Self::Manual => "Ręczny",
        }
    }
}
#[derive(Clone, Debug, Default)]
pub struct SpatialIndex {
    pub bounds: [f32; 4],
    buckets: HashMap<(i32, i32), Vec<Id>>,
    pub incident: HashMap<Id, Vec<usize>>,
    link_cells: HashMap<(i32, i32), Vec<usize>>,
    long_links: Vec<usize>,
    link_count: usize,
}
fn cell([x, y]: [f32; 2]) -> (i32, i32) {
    ((x / 360.).floor() as i32, (y / 360.).floor() as i32)
}
fn cell_count(a: i32, b: i32, c: i32, d: i32) -> u64 {
    (1 + u64::from(a.abs_diff(c))).saturating_mul(1 + u64::from(b.abs_diff(d)))
}
impl SpatialIndex {
    /// None means every link must be considered. Long links are never dropped.
    pub fn candidate_links(&self, min: [f32; 2], max: [f32; 2]) -> Option<Vec<usize>> {
        let (a, b) = cell(min);
        let (c, d) = cell(max);
        let total = self.link_count;
        if total < 320
            || self.long_links.len() > total / 2
            || cell_count(a, b, c, d) > 12_000.min((self.link_cells.len() / 2) as u64)
        {
            return None;
        }
        let mut links = self.long_links.clone();
        for x in a..=c {
            for y in b..=d {
                if let Some(items) = self.link_cells.get(&(x, y)) {
                    if links.len() + items.len() >= total {
                        return None;
                    }
                    links.extend_from_slice(items);
                }
            }
        }
        links.sort_unstable();
        links.dedup();
        Some(links)
    }
    pub fn build(g: &Topology, pos: &IdMap<[f32; 2]>) -> Self {
        let mut s = Self {
            bounds: [f32::MAX, f32::MAX, f32::MIN, f32::MIN],
            ..Default::default()
        };
        for (&id, &xy) in pos {
            s.buckets.entry(cell(xy)).or_default().push(id);
            for (i, &v) in xy.iter().enumerate() {
                s.bounds[i] = s.bounds[i].min(v);
                s.bounds[i + 2] = s.bounds[i + 2].max(v);
            }
        }
        s.link_count = g.links.len();
        let mut remaining = 1_000_000;
        for (i, l) in g.links.iter().enumerate() {
            for k in [l.a, l.b] {
                s.incident.entry(k).or_default().push(i)
            }
            if s.link_count < 320 {
                continue;
            }
            // Include the complete curve envelope, not just visible endpoints.
            // Parallel::build caps the control-point offset below 84 world units.
            let (Some(a), Some(b)) = (pos.get(&l.a), pos.get(&l.b)) else {
                s.long_links.push(i);
                continue;
            };
            let (x, y) = cell([a[0].min(b[0]) - 96., a[1].min(b[1]) - 96.]);
            let (u, v) = cell([a[0].max(b[0]) + 96., a[1].max(b[1]) + 96.]);
            let cost = cell_count(x, y, u, v);
            if cost > 48 || cost > remaining {
                s.long_links.push(i);
                continue;
            }
            remaining -= cost;
            for x0 in x..=u {
                for y0 in y..=v {
                    s.link_cells.entry((x0, y0)).or_default().push(i);
                }
            }
        }
        if pos.is_empty() {
            s.bounds = [0.; 4]
        }
        s
    }
    pub fn query(&self, min: [f32; 2], max: [f32; 2]) -> Vec<Id> {
        let (a, b) = cell(min);
        let (c, d) = cell(max);
        if cell_count(a, b, c, d) > 50000
            || cell_count(a, b, c, d) > 8 * (self.buckets.len() + 1) as u64
        {
            let mut ids: Vec<Id> = self.buckets.values().flatten().copied().collect();
            ids.sort_unstable();
            return ids;
        }
        let mut ids = Vec::new();
        for x in a..=c {
            for y in b..=d {
                if let Some(v) = self.buckets.get(&(x, y)) {
                    ids.extend_from_slice(v)
                }
            }
        }
        ids
    }
}
fn priority(n: &Node) -> u8 {
    match n.role.to_ascii_lowercase().as_str() {
        "router" | "windows" | "firewall" | "vpn" => 0,
        "core" | "switch" | "przełącznik" => 1,
        "plc" | "scada" => 2,
        _ => 3,
    }
}
fn grid(n: usize, i: usize) -> [f32; 2] {
    let cols = (n.max(1) as f32).sqrt().ceil() as usize;
    [(i % cols) as f32 * 206., (i / cols) as f32 * 116.]
}
pub fn positions(g: &Topology, layout: Layout, pins: &IdMap<[f32; 2]>) -> IdMap<[f32; 2]> {
    let (graph, refs) = g.graph();
    let mut result = IdMap::new();
    let mut order: Vec<_> = g.nodes.values().collect();
    let degrees: HashMap<_, _> = refs
        .iter()
        .map(|(id, idx)| (*id, graph.neighbors(*idx).count()))
        .collect();
    order.sort_by_key(|n| {
        (
            &n.domain,
            priority(n),
            std::cmp::Reverse(degrees[&n.id]),
            &n.group,
            &n.name,
            n.id,
        )
    });
    if g.links.is_empty() || layout == Layout::Manual {
        for (i, n) in order.iter().enumerate() {
            result.insert(n.id, grid(order.len(), i));
        }
    } else {
        let mut visited = HashSet::new();
        let mut groups = Vec::new();
        let mut space = Vec::new();
        for n in order {
            if degrees[&n.id] == 0 {
                space.push(n.id);
                continue;
            }
            if !visited.insert(n.id) {
                continue;
            }
            let mut breadth = vec![n.id];
            let mut children = vec![vec![]];
            let mut queue = VecDeque::from([(0usize, 0usize)]);
            let mut levels: Vec<Vec<Id>> = Vec::new();
            while let Some((idx, d)) = queue.pop_front() {
                let id = breadth[idx];
                if d >= levels.len() {
                    levels.push(vec![])
                }
                levels[d].push(id);
                let mut next = graph
                    .neighbors(refs[&id])
                    .map(|v| graph[v])
                    .collect::<Vec<_>>();
                next.sort_by_key(|i| (&g.nodes[i].group, &g.nodes[i].name, *i));
                for child in next {
                    if visited.insert(child) {
                        children[idx].push(breadth.len());
                        queue.push_back((breadth.len(), d + 1));
                        breadth.push(child);
                        children.push(vec![]);
                    }
                }
            }
            if breadth.len() >= 42 && matches!(layout, Layout::Tree | Layout::Layered) {
                groups.push(compact::tree(&breadth, children, layout));
                continue;
            }
            if breadth.len() >= 42 && layout == Layout::Radial {
                groups.push(compact::rings(&levels));
                continue;
            }
            let max_count = levels.iter().map(Vec::len).max().unwrap_or_default();
            let vertical = layout == Layout::Layered && max_count >= levels.len();
            let mut ring = 0f32;
            let mut local = Vec::new();
            let mut col = 0f32;
            for (depth, layer) in levels.iter().enumerate() {
                let count = layer.len();
                let wrap = ((count as f32).sqrt() * if vertical { 1.8 } else { 1.12 })
                    .ceil()
                    .max(8.) as usize;
                if depth > 0 {
                    ring = (ring + 236.).max(count as f32 * 206. / TAU)
                }
                for (i, id) in layer.iter().enumerate() {
                    let lane = (i % wrap) as f32 - (wrap.min(count) - 1) as f32 / 2.;
                    let offset = (i / wrap) as f32;
                    let p = match layout {
                        Layout::Layered if vertical => [lane * 222., col + offset * 126.],
                        Layout::Radial if count <= 240 => {
                            let angle = TAU * (i as f32 / count as f32) - TAU / 4.;
                            [angle.cos() * ring, angle.sin() * ring]
                        }
                        Layout::Layered => [col + offset * 244., lane * 105.],
                        _ => [col + offset * 226., lane * 116.],
                    };
                    local.push((*id, p));
                }
                col += count.div_ceil(wrap) as f32
                    * if vertical {
                        134.
                    } else if layout == Layout::Layered {
                        292.
                    } else {
                        252.
                    };
            }
            groups.push(Block::new(local));
        }
        if !space.is_empty() {
            let count = space.len();
            let cols = (count as f32 * 1.6).sqrt().ceil() as usize;
            groups.push(Block::new(
                space
                    .into_iter()
                    .enumerate()
                    .map(|(i, id)| (id, [(i % cols) as f32 * 210., (i / cols) as f32 * 120.]))
                    .collect(),
            ));
        }
        pack(&mut result, groups);
    }
    for (&id, &xy) in pins {
        if result.contains_key(&id) && xy.iter().all(|n| n.is_finite() && n.abs() < 1e7) {
            result.insert(id, xy);
        }
    }
    if layout == Layout::Force {
        relax(&mut result, g, pins)
    }
    result
}
fn relax(p: &mut IdMap<[f32; 2]>, g: &Topology, pins: &IdMap<[f32; 2]>) {
    let iterations = if p.len() > 1000 { 6 } else { 28 };
    let mut forces = HashMap::with_capacity(p.len());
    for iteration in 0..iterations {
        forces.clear();
        let mut bins: HashMap<_, Vec<_>> = HashMap::new();
        for (&id, &pt) in p.iter() {
            bins.entry(cell(pt)).or_default().push((id, pt));
        }
        for (&id, &[x, y]) in p.iter() {
            let (cx, cy) = cell([x, y]);
            let mut f = [0f32; 2];
            for i in cx - 1..=cx + 1 {
                for j in cy - 1..=cy + 1 {
                    if let Some(bin) = bins.get(&(i, j)) {
                        for &(other, [a, b]) in bin.iter().take(128) {
                            if id == other {
                                continue;
                            }
                            let dx = x - a;
                            let dy = y - b;
                            let d2 = (dx * dx + dy * dy).max(0.01);
                            if d2 < 360. * 360. {
                                let amount = (23500. / d2.sqrt() - 65.).max(0.) / d2.sqrt() * 0.32;
                                f[0] += dx * amount;
                                f[1] += dy * amount;
                            }
                        }
                    }
                }
            }
            forces.insert(id, f);
        }
        for l in &g.links {
            let (Some([x, y]), Some([a, b])) = (p.get(&l.a), p.get(&l.b)) else {
                continue;
            };
            let dx = x - a;
            let dy = y - b;
            let d = dx.hypot(dy).max(0.1);
            let f = 0.052 * (d - 230.) / d;
            for (id, sign) in [(l.a, -1.), (l.b, 1.)] {
                if let Some(v) = forces.get_mut(&id) {
                    v[0] += sign * dx * f;
                    v[1] += sign * dy * f;
                }
            }
        }
        let limit = 32. * (1. - iteration as f32 / iterations as f32);
        for (id, pt) in p.iter_mut() {
            if !pins.contains_key(id) {
                let f = forces[id];
                for i in 0..2 {
                    pt[i] += f[i].clamp(-limit, limit)
                }
            }
        }
    }
}

// Keep disconnected components apart and fill shelves deterministically. Each
// component has its own bounds and padding, also when a domain has no edges.
struct Block {
    w: f32,
    h: f32,
    nodes: Vec<(Id, [f32; 2])>,
}
impl Block {
    fn new(mut nodes: Vec<(Id, [f32; 2])>) -> Self {
        let (mut low, mut high) = ([f32::MAX; 2], [f32::MIN; 2]);
        for (_, p) in &nodes {
            for i in 0..2 {
                low[i] = low[i].min(p[i]);
                high[i] = high[i].max(p[i])
            }
        }
        for (_, p) in &mut nodes {
            for i in 0..2 {
                p[i] -= low[i]
            }
        }
        Self {
            w: high[0] - low[0] + 268.,
            h: high[1] - low[1] + 159.,
            nodes,
        }
    }
}
fn pack(out: &mut IdMap<[f32; 2]>, mut blocks: Vec<Block>) {
    blocks.sort_by(|a, b| b.h.total_cmp(&a.h).then_with(|| b.w.total_cmp(&a.w)));
    if blocks.first().is_some_and(|b| b.h > 350. && b.w >= 760.) {
        for b in blocks
            .iter_mut()
            .skip(1)
            .filter(|b| b.nodes.len() == 2 && b.h < 162.)
        {
            b.nodes[1].1 = [0., 148.];
            b.w = 268.;
            b.h = 307.;
        }
        blocks.sort_by(|a, b| b.h.total_cmp(&a.h).then_with(|| b.w.total_cmp(&a.w)));
    }
    let area = blocks.iter().map(|b| b.w * b.h).sum::<f32>();
    let max_w = blocks.iter().map(|b| b.w).fold(0., f32::max);
    let limit = (area * 2.8).sqrt().max(max_w) * 1.21;
    let (mut x, mut y, mut h) = (0., 0., 0.0_f32);
    let mut shelves: Vec<(f32, f32, f32, f32)> = vec![];
    for block in blocks {
        // A thin component can use a side column instead of a whole second row.
        let mut start = [x, y];
        if x > 0. && x + block.w > limit {
            if let Some(slot) = shelves
                .iter_mut()
                .rev()
                .take(8)
                .find(|(_, _, w, v)| *w >= block.w && *v >= block.h)
            {
                start = [slot.0, y + slot.1];
                slot.1 += block.h;
                slot.3 -= block.h;
            } else {
                y += h;
                x = block.w;
                h = block.h;
                start = [0., y];
                shelves.clear();
            }
        } else {
            h = h.max(block.h);
            if h > block.h + 125. {
                shelves.push((x, block.h, block.w, h - block.h));
            }
            x += block.w;
        }
        for (id, [a, b]) in block.nodes {
            out.insert(id, [start[0] + a, start[1] + b]);
        }
    }
}
