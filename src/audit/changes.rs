//! UUID comparisons, with explicit qualifiers for observations missing from a
//! later, potentially incomplete window. Network identifiers do not merge assets.
use crate::{
    catalog,
    domain::*,
    topology::{self, Topology, View},
};
use std::collections::{BTreeMap, BTreeSet};

pub fn graph(s: &Snapshot, project: Id) -> Topology {
    topology::derive(
        if s.origin.is_nil() { project } else { s.origin },
        &s.register,
        &s.local,
        s.cutoff,
    )
}
fn note(
    base: Id,
    at: Time,
    id: Id,
    domain: &str,
    name: &str,
    key: &str,
    values: [&str; 3],
) -> Record {
    let [old, new, why] = values;
    let mut r = Record::new(
        "change",
        domain,
        fields([
            ("name", name),
            ("field", key),
            ("previous", old),
            ("current", new),
            ("reason", why),
            ("original_id", &id.to_string()),
        ]),
    );
    r.id = stable(base, &format!("change/{at}/{id}/{key}/{old}/{new}"));
    r.at = at;
    r.modified = at;
    r
}
fn new_value(v: &str) -> &str {
    if v.is_empty() { "Brak wartości" } else { v }
}
fn fields_diff(old: &Fields, new: &Fields, mut changed: impl FnMut(&str, &str, &str)) {
    for k in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
        if catalog::secret_key(k) {
            continue;
        }
        let a = field(old, k);
        let b = field(new, k);
        if a != b {
            changed(
                k,
                &catalog::safe_text(new_value(a)),
                &catalog::safe_text(new_value(b)),
            )
        }
    }
}
fn record_value(r: &Record) -> String {
    match r.section.as_str() {
        "service_port" => format!(
            "{} / {} • {} • {} {}",
            r.get("protocol"),
            r.get("port"),
            r.get("state"),
            r.name(),
            r.get("version")
        ),
        "config" => format!(
            "{} • {} • {} • {}",
            r.get("vendor"),
            r.get("section_name"),
            r.get("order"),
            r.get("excerpt")
        ),
        _ => format!("{} • {}", r.name(), r.get("version")),
    }
}
fn compare_rows(base: Id, at: Time, old: &Register, current: &Register, out: &mut Vec<Record>) {
    let wanted = |r: &&Record| {
        matches!(
            r.section.as_str(),
            "service_port"
                | "config"
                | "document"
                | "standard"
                | "allowed"
                | "access"
                | "vpn"
                | "wan"
                | "public"
                | "recovery"
                | "monitor"
                | "lifecycle"
                | "risk"
        )
    };
    for r in current.records.values().filter(wanted) {
        let label = catalog::title(&r.section, false);
        let name = if let Some(a) = r.asset.and_then(|id| current.asset(id)) {
            format!("{} • {label}", a.name())
        } else {
            r.name().to_owned()
        };
        let mut add = |key: &str, a: &str, b: &str, why: &str| {
            let mut change = note(base, at, r.id, &r.domain, &name, key, [a, b, why]);
            change.asset = r.asset;
            change.refs.insert(r.id);
            out.push(change)
        };
        if let Some(prev) = old
            .records
            .get(&r.id)
            .filter(|x| x.domain == r.domain && x.section == r.section)
        {
            fields_diff(&prev.data, &r.data, |k, a, b| {
                add(k, a, b, "Zmiana rekordu o tym samym UUID.")
            });
            if r.approved != prev.approved {
                add(
                    "approval",
                    &prev.approved.to_string(),
                    &r.approved.to_string(),
                    "Zmieniono status decyzji.",
                )
            }
        } else {
            add(
                label,
                "—",
                &catalog::safe_text(&record_value(r)),
                "Nowy wpis. Nie przesądza o dacie zmiany infrastruktury.",
            );
        }
    }
    for r in old
        .records
        .values()
        .filter(wanted)
        .filter(|r| !current.records.contains_key(&r.id))
    {
        out.push(note(
            base,
            at,
            r.id,
            &r.domain,
            r.name(),
            catalog::title(&r.section, false),
            [
                &catalog::safe_text(&record_value(r)),
                "Nie wykazano",
                "Oceń kompletność źródła. Nie potwierdzono usunięcia.",
            ],
        ));
    }
    // A different XML source describes a new measurement, even when IP and names agree.
    for s in current
        .sources
        .values()
        .filter(|s| !old.sources.contains_key(&s.id) && !s.hosts.is_empty())
    {
        for host in &s.hosts {
            for port in &host.ports {
                let name = format!("{} • {}", s.name, short(host.id));
                let key = format!("{} / {}", port.protocol, port.number);
                let state = format!(
                    "{} • {} • {} {}",
                    port.state, port.service, port.product, port.version
                );
                let mut r = note(
                    base,
                    at,
                    host.id,
                    &s.domain,
                    &name,
                    &key,
                    [
                        "—",
                        &catalog::safe_text(&state),
                        "Nowy wynik źródłowy. Bez utożsamiania hostów na podstawie adresu.",
                    ],
                );
                r.source = Some(s.id);
                r.asset = current.assets.contains_key(&host.id).then_some(host.id);
                out.push(r);
            }
        }
    }
}
type Pair = (String, String, Id, String, Id, String);
fn paths(graph: &Topology) -> BTreeMap<Pair, String> {
    let mut out = BTreeMap::<Pair, BTreeSet<&str>>::new();
    for l in &graph.links {
        if !matches!(
            l.layer,
            View::Physical | View::L2 | View::Serial | View::Design | View::Wan
        ) || l.kind == "ARP/NDP"
            || l.domain.starts_with("if:")
        {
            continue;
        }
        let (a, b) = if l.directed || l.a <= l.b {
            ((l.a, &l.port_a), (l.b, &l.port_b))
        } else {
            ((l.b, &l.port_b), (l.a, &l.port_a))
        };
        let k = (
            l.domain.clone(),
            l.kind.clone(),
            a.0,
            a.1.clone(),
            b.0,
            b.1.clone(),
        );
        out.entry(k).or_default().insert(l.confidence.label());
    }
    out.into_iter()
        .map(|(k, v)| (k, v.into_iter().collect::<Vec<_>>().join(", ")))
        .collect()
}
fn compare_paths(base: Id, at: Time, g1: &Topology, g2: &Topology, out: &mut Vec<Record>) {
    let old = paths(g1);
    let new = paths(g2);
    for k in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
        let a = old.get(k);
        let b = new.get(k);
        if a == b {
            continue;
        }
        let (domain, kind, from, pa, to, pb) = k;
        let labels = if b.is_some() { g2 } else { g1 };
        let name = format!(
            "{} {} • {} {}",
            labels.name(*from),
            pa,
            labels.name(*to),
            pb
        );
        let why = if b.is_none() {
            "Połączenie nie wystąpiło w tej próbce. Możliwe wygaśnięcie lub brak źródła. Usunięcie niepotwierdzone."
        } else if a.is_none() {
            "Relacja widoczna po raz pierwszy w tym porównaniu."
        } else {
            "Zmiana klasy dowodu. Zweryfikuj źródła i okna."
        };
        let id = stable(base, &format!("{k:?}"));
        let mut r = note(
            base,
            at,
            id,
            domain,
            &name,
            kind,
            [
                a.map_or("—", String::as_str),
                b.map_or("Nie wykazano", String::as_str),
                why,
            ],
        );
        if g2.nodes.get(from).is_some_and(|n| n.asset) {
            r.asset = Some(*from)
        }
        out.push(r)
    }
}
pub fn between(project: Id, old: &Snapshot, new: &Snapshot) -> Vec<Record> {
    // A comparison re-opened in an imported project must reproduce the same
    // change and relationship IDs as the original audit, including derived links.
    let base = if new.origin.is_nil() {
        project
    } else {
        new.origin
    };
    let (first, last) = (&old.register, &new.register);
    let at = new.cutoff;
    let mut out = Vec::new();
    for a in last.assets.values() {
        let mut add = |k: &str, x: &str, y: &str, why: &str| {
            let mut r = note(base, at, a.id, &a.domain, a.name(), k, [x, y, why]);
            r.asset = Some(a.id);
            out.push(r);
        };
        if let Some(prev) = first.asset(a.id).filter(|v| v.domain == a.domain) {
            fields_diff(&prev.all(), &a.all(), |k, x, y| {
                add(k, x, y, "Porównanie pól aktywa według UUID i domeny.")
            });
            fields_diff(&prev.design, &a.design, |k, x, y| {
                add(&format!("design • {k}"), x, y, "Zmieniono projekt.")
            });
            if prev.lifecycle != a.lifecycle {
                add(
                    "lifecycle",
                    &prev.lifecycle,
                    &a.lifecycle,
                    "Zmiana etapu w ewidencji.",
                )
            }
            if prev.approved != a.approved {
                add(
                    "approval",
                    &prev.approved.iter().cloned().collect::<Vec<_>>().join(", "),
                    &a.approved.iter().cloned().collect::<Vec<_>>().join(", "),
                    "Zmiana zatwierdzenia wartości.",
                )
            }
        } else {
            add(
                "asset",
                "—",
                a.name(),
                "Nowy wpis w domenie. Nie przesądza o dacie instalacji.",
            )
        }
    }
    for a in first
        .assets
        .values()
        .filter(|a| !last.asset(a.id).is_some_and(|b| a.domain == b.domain))
    {
        out.push(note(
            base,
            at,
            a.id,
            &a.domain,
            a.name(),
            "asset",
            [
                a.name(),
                "Nie wykazano",
                "Brak w późniejszym zakresie. Usunięcie niepotwierdzone.",
            ],
        ));
    }
    compare_rows(base, at, first, last, &mut out);
    compare_paths(
        base,
        at,
        &graph(old, project),
        &graph(new, project),
        &mut out,
    );
    out.sort_by(|a, b| {
        (&a.domain, a.name(), a.get("field"), a.id).cmp(&(
            &b.domain,
            b.name(),
            b.get("field"),
            b.id,
        ))
    });
    out
}
