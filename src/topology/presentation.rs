//! Lossless grouping of a projection for interactive display. A group never
//! becomes a recorded device or a new assertion about reachability.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum GroupBy {
    #[default]
    Auto,
    None,
    Site,
    Station,
    Cabinet,
    Domain,
    Zone,
    Role,
}
impl GroupBy {
    pub const ALL: [GroupBy; 8] = [
        Self::Auto,
        Self::None,
        Self::Site,
        Self::Station,
        Self::Cabinet,
        Self::Domain,
        Self::Zone,
        Self::Role,
    ];
    pub fn label(self, en: bool) -> &'static str {
        let (pl, eng) = match self {
            Self::Auto => ("Automatycznie", "Auto"),
            Self::None => ("Bez grup", "No grouping"),
            Self::Role => ("Rola", "Role"),
            Self::Site => ("Obiekt", "Site"),
            Self::Station => ("Stacja", "Station"),
            Self::Cabinet => ("Szafa", "Cabinet"),
            Self::Domain => ("Domena", "Domain"),
            Self::Zone => ("Strefa", "Zone"),
        };
        if en { eng } else { pl }
    }
}
#[derive(Default, Clone, Debug)]
pub struct Groups {
    pub graph: Topology,
    pub members: IdMap<Vec<Id>>,
    pub parent: IdMap<Id>,
    pub bundles: IdMap<Vec<usize>>,
    pub inside: IdMap<Vec<usize>>,
}
fn group_name(
    node: &Node,
    reg: &Register,
    by: GroupBy,
    en: bool,
    large: bool,
) -> Option<(String, String)> {
    let v = |key| reg.asset(node.id).map_or("", |a| a.value(key)).trim();
    let role = crate::catalog::role_label(&node.role, en);
    let grouping = match by {
        GroupBy::Auto if !large || node.role == "Windows" => return None,
        GroupBy::Auto if !v("station").is_empty() => GroupBy::Station,
        GroupBy::Auto => GroupBy::Role,
        other => other,
    };
    let (keys, caption) = match grouping {
        GroupBy::Site => (vec![v("site")], v("site")),
        GroupBy::Station => (vec![v("site"), v("station")], v("station")),
        GroupBy::Cabinet => (vec![v("site"), v("station"), v("cabinet")], v("cabinet")),
        GroupBy::Domain => (vec![node.domain.as_str()], node.domain.as_str()),
        GroupBy::Zone => (vec![node.zone.as_str()], node.zone.as_str()),
        GroupBy::Role => (vec![node.role.as_str()], role),
        _ => return None,
    };
    if caption.is_empty() {
        return None;
    }
    let id = format!("{:?}/{:?}/{keys:?}", node.domain, grouping);
    Some((id, caption.to_owned()))
}
pub fn aggregate(
    scope: Id,
    source: &Topology,
    reg: &Register,
    by: GroupBy,
    unfold: &Ids,
    en: bool,
) -> Groups {
    let mut groups = Groups::default();
    let mut keys: IdMap<(String, Vec<Id>)> = IdMap::new();
    for (&id, node) in &source.nodes {
        if let Some((key, title)) = group_name(node, reg, by, en, source.nodes.len() >= 24) {
            let bucket = stable(scope, &format!("group/{key}"));
            keys.entry(bucket).or_insert((title, vec![])).1.push(id)
        }
    }
    for (group, (name, mut rows)) in keys {
        if rows.len() < 2 || by == GroupBy::Auto && rows.len() < 6 || unfold.contains(&group) {
            continue;
        }
        rows.sort_by(|a, b| source.name(*a).cmp(source.name(*b)).then(a.cmp(b)));
        let domain = source.nodes[&rows[0]].domain.clone();
        let noun = if en { "nodes" } else { "węzłów" };
        let node = Node {
            id: group,
            name,
            role: "group".into(),
            domain,
            group: by.label(en).into(),
            detail: format!("{} {noun}", rows.len()),
            ..Default::default()
        };
        groups.graph.nodes.insert(group, node);
        for id in &rows {
            groups.parent.insert(*id, group);
        }
        groups.members.insert(group, rows);
    }
    for (&id, n) in &source.nodes {
        if let std::collections::btree_map::Entry::Vacant(e) = groups.parent.entry(id) {
            e.insert(id);
            groups.graph.nodes.insert(id, n.clone());
        }
    }
    type Bundle<'a> = (Id, Id, View, &'a str, Strength, bool);
    let mut combined: BTreeMap<Bundle<'_>, Vec<usize>> = BTreeMap::new();
    for (i, link) in source.links.iter().enumerate() {
        let (Some(&a), Some(&b)) = (groups.parent.get(&link.a), groups.parent.get(&link.b)) else {
            continue;
        };
        if a == b {
            groups.inside.entry(a).or_default().push(i);
            continue;
        }
        if a == link.a && b == link.b {
            groups.graph.links.push(link.clone());
            groups.bundles.insert(link.id, vec![i]);
        } else {
            let (a, b) = if link.directed || a < b {
                (a, b)
            } else {
                (b, a)
            };
            combined
                .entry((a, b, link.layer, &link.kind, link.confidence, link.directed))
                .or_default()
                .push(i);
        }
    }
    for ((a, b, layer, kind, confidence, directed), entries) in combined {
        let id = stable(
            scope,
            &format!("bundle/{a}/{b}/{layer:?}/{kind}/{confidence:?}/{directed}"),
        );
        let n = entries.len();
        let domain = source.links[entries[0]].domain.clone();
        let why = if en {
            "Expand for individual records and evidence."
        } else {
            "Rozwiń, aby odczytać konkretne wpisy i dowody."
        };
        groups.graph.links.push(Link {
            id,
            a,
            b,
            domain,
            layer,
            kind: kind.into(),
            confidence,
            directed,
            explanation: format!("× {n}   /   {why}"),
            ..Default::default()
        });
        groups.bundles.insert(id, entries);
    }
    groups.graph.links.sort_by_key(|l| l.id);
    groups
}
#[derive(Default, Clone, Debug)]
pub struct Parallel {
    pub offsets: Vec<f32>,
}
impl Parallel {
    pub fn build(g: &Topology) -> Self {
        let mut entries: BTreeMap<(Id, Id), Vec<usize>> = BTreeMap::new();
        let mut offsets = vec![0.; g.links.len()];
        for (i, l) in g.links.iter().enumerate() {
            entries
                .entry((l.a.min(l.b), l.a.max(l.b)))
                .or_default()
                .push(i);
        }
        for (list, rows) in entries {
            let n = rows.len();
            let center = (n as f32 - 1.) * 0.5;
            let spacing = (168. / n.max(1) as f32).min(42.);
            for (i, key) in rows.into_iter().enumerate() {
                let l = &g.links[key];
                offsets[key] = (i as f32 - center) * spacing * if l.a == list.0 { 1. } else { -1. };
            }
        }
        Self { offsets }
    }
}
