//! Pack a large breadth-first forest without mixing up siblings from different
//! branches. These indices are local to placement and never become evidence.
use super::{Block, Id, Layout, TAU};
#[derive(Clone, Copy, Default)]
struct Tile {
    w: usize,
    h: usize,
    anchor: f32,
    x: f32,
    y: f32,
}
struct Shelf {
    width: usize,
    height: usize,
    begin: usize,
    end: usize,
}

fn shelves(ids: &[usize], tiles: &[Tile], limit: usize, rows: &mut Vec<Shelf>) -> (usize, usize) {
    rows.clear();
    let mut width = 0;
    let mut height = 0;
    let (mut w, mut h, mut begin) = (0, 0, 0);
    for (i, &id) in ids.iter().enumerate() {
        let t = tiles[id];
        if w != 0 && w + t.w > limit {
            rows.push(Shelf {
                width: w,
                height: h,
                begin,
                end: i,
            });
            width = width.max(w);
            height += h;
            begin = i;
            (w, h) = (0, 0);
        }
        w += t.w;
        h = h.max(t.h);
    }
    if w != 0 {
        rows.push(Shelf {
            width: w,
            height: h,
            begin,
            end: ids.len(),
        })
    }
    (width.max(w), height + h)
}

fn assign(ids: &mut [usize], tiles: &mut [Tile], goal: f64, rows: &mut Vec<Shelf>) -> Tile {
    if ids.is_empty() {
        return Tile {
            w: 1,
            h: 1,
            ..Default::default()
        };
    }
    // Equal-height siblings keep their input order, sorted by location/name.
    ids.sort_by_key(|i| std::cmp::Reverse((tiles[*i].h, tiles[*i].w)));
    let split = ids.partition_point(|&i| tiles[i].w > 1 || tiles[i].h > 1);
    let (branches, leaves) = ids.split_at(split);
    // Keep direct endpoints in one band around the parent instead of
    // scattering them in empty slots on the far side of deeper subtrees.
    let count = leaves.len();
    let columns = (((count as f64 * goal).sqrt().ceil() as usize).min(count)).max(1);
    let depth = count.div_ceil(columns);
    let band = depth + 1;
    let max_w = branches
        .iter()
        .map(|&i| tiles[i].w)
        .max()
        .unwrap_or(1)
        .max(columns);
    let area = band * columns
        + branches
            .iter()
            .map(|&i| tiles[i].w * tiles[i].h)
            .sum::<usize>();
    let ideal = (area as f64 * goal).sqrt();
    let mut limit = max_w;
    let mut best = f64::INFINITY;
    // A small fixed search balances empty slots, long links and aspect ratio.
    if !branches.is_empty() {
        for factor in [0.65, 0.82, 1., 1.15, 1.30, 1.6, 2., 2.6] {
            let trial = ((factor * ideal).round() as usize).max(max_w);
            let (width, height) = shelves(branches, tiles, trial, rows);
            let (w, h) = (width.max(columns), height + band);
            let aspect = w as f64 / (h as f64 * goal);
            let cost = (w * h) as f64 / area as f64
                + 0.6 * aspect.ln().abs()
                + 0.065 * (rows.len() as f64).ln();
            if cost < best {
                best = cost;
                limit = trial;
            }
        }
    }
    let (width, height) = shelves(branches, tiles, limit, rows);
    let w = columns.max(width);
    let h = height + band;
    let boundary = rows.len() / 2;
    let mut y = 0;
    for (i, shelf) in rows.iter().enumerate() {
        if i == boundary {
            y += band;
        }
        let mut x = (w - shelf.width) as f32 * 0.5;
        for &idx in &branches[shelf.begin..shelf.end] {
            tiles[idx].x = x;
            tiles[idx].y = y as f32;
            x += tiles[idx].w as f32;
        }
        y += shelf.height;
    }
    let top: usize = rows.iter().take(boundary).map(|s| s.height).sum();
    let half = depth.div_ceil(2);
    for (layer, items) in leaves.chunks(columns).enumerate() {
        let x = (w - items.len()) as f32 * 0.5;
        let y = top + layer + usize::from(layer >= half);
        for (i, &leaf) in items.iter().enumerate() {
            tiles[leaf].x = x + i as f32;
            tiles[leaf].y = y as f32;
        }
    }
    Tile {
        w,
        h,
        anchor: (top + half) as f32,
        ..Default::default()
    }
}

pub(super) fn tree(order: &[Id], mut children: Vec<Vec<usize>>, layout: Layout) -> Block {
    let horizontal = layout == Layout::Tree;
    let mut tiles = vec![Tile::default(); order.len()];
    let mut shelves = vec![];
    for idx in (0..order.len()).rev() {
        tiles[idx] = assign(
            &mut children[idx],
            &mut tiles,
            if horizontal { 0.8 } else { 1.36 },
            &mut shelves,
        )
    }
    let root = tiles[0];
    let mut positions = Vec::with_capacity(order.len());
    // Deep chains should not become an off-screen column millions of points tall.
    // Preserve adjacency in a meander without recursion, including long chains.
    if root.h > root.w * 12 || root.w * root.h > order.len() * 8 {
        let width = (1.34 * order.len() as f32).sqrt().ceil() as usize;
        let mut stack = vec![0];
        while let Some(i) = stack.pop() {
            let (x, y) = (positions.len() % width, positions.len() / width);
            let x = if y % 2 == 0 { x } else { width - 1 - x };
            positions.push((order[i], [x as f32 * 222., y as f32 * 124.]));
            stack.extend(children[i].iter().rev().copied());
        }
    } else {
        for (i, &id) in order.iter().enumerate() {
            let t = tiles[i];
            let across = t.x + (t.w - 1) as f32 * 0.5;
            let axis = t.y + t.anchor;
            let (x, y) = if horizontal {
                (axis, across)
            } else {
                (across, axis)
            };
            positions.push((id, [x * 220., y * 126.]));
            for &j in &children[i] {
                tiles[j].x += t.x;
                tiles[j].y += t.y;
            }
        }
    }
    Block::new(positions)
}

pub(super) fn rings(levels: &[Vec<Id>]) -> Block {
    let mut result = vec![(levels[0][0], [0., 0.])];
    let mut radius = 0f32;
    for layer in levels.iter().skip(1) {
        let mut remaining = layer.as_slice();
        while !remaining.is_empty() {
            radius += 1.2;
            let capacity = (TAU * radius / 1.12).floor() as usize;
            let n = remaining.len().min(capacity);
            let (row, rest) = remaining.split_at(n);
            for (ix, id) in row.iter().enumerate() {
                let a = TAU * (ix as f32 / n as f32 - 0.25);
                result.push((*id, [a.cos() * radius * 218., a.sin() * radius * 129.]));
            }
            remaining = rest;
        }
    }
    Block::new(result)
}
