//! FDB entries identify learning directions within one domain. They never
//! introduce a physical link, even for one MAC behind an otherwise empty port.
use super::*;

#[derive(Default)]
struct VlanMap {
    by_fdb: BTreeMap<String, (BTreeSet<String>, Ids)>,
    by_vlan: BTreeMap<String, BTreeSet<String>>,
}
type FdbKey = (Id, String, String, String);
fn table_key(id: Id, r: &Record) -> FdbKey {
    (
        id,
        window(r),
        r.get("l2_domain").into(),
        r.get("vrf").into(),
    )
}
impl VlanMap {
    fn all(b: &Builder<'_>) -> HashMap<FdbKey, Self> {
        let mut result = HashMap::new();
        for r in b.reg.rows("vlan") {
            if r.at > b.at || r.get("device").is_empty() || r.get("fdb_id").is_empty() {
                continue;
            }
            let dev = b.reference_id(&r.domain, r.get("device"));
            let m = result
                .entry(table_key(dev, r))
                .or_insert_with(Self::default);
            let fid = r.get("fdb_id");
            for vid in split(r.get("vlan")) {
                let (vlans, sources) = m.by_fdb.entry(fid.to_string()).or_default();
                vlans.insert(vid.into());
                sources.extend(src(r));
                m.by_vlan.entry(vid.into()).or_default().insert(fid.into());
            }
        }
        result
    }
    fn resolve(&self, e: &mut Observation<'_>) {
        for vid in &e.vlans {
            if let Some(keys) = self.by_vlan.get(vid) {
                for key in keys {
                    e.proof.extend(&self.by_fdb[key].1);
                }
                if keys.len() != 1 || !e.fdb.is_empty() && !keys.contains(&e.fdb) {
                    e.conflicts
                        .push("Sprzeczne przypisanie VLAN do bazy FDB.".into())
                } else if let Some(key) = keys.first() {
                    e.fdb = key.clone()
                }
            }
        }
        if let Some((vlans, refs)) = self.by_fdb.get(&e.fdb) {
            e.proof.extend(refs);
            if e.vlans.is_empty() {
                e.vlans = vlans.clone()
            } else if !e.vlans.is_subset(vlans) {
                e.conflicts
                    .push("VLAN poza wykazem wskazanego FDB ID.".into())
            }
            if e.vlans
                .iter()
                .any(|v| self.by_vlan.get(v).is_some_and(|ids| ids.len() > 1))
            {
                e.conflicts
                    .push("Co najmniej dwa FDB ID dla tego samego VLAN.".into())
            }
        }
    }
}
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Scope {
    window: String,
    l2: String,
    vrf: String,
    local_fdb: String,
    vlans: BTreeSet<String>,
}
struct Observation<'a> {
    row: &'a Record,
    id: Id,
    port: String,
    mac: String,
    vlans: BTreeSet<String>,
    fdb: String,
    window: String,
    proof: Ids,
    conflicts: Vec<String>,
    stp: String,
    blocked: bool,
}
impl Observation<'_> {
    fn scope(&self) -> Scope {
        Scope {
            window: self.window.clone(),
            l2: self.row.get("l2_domain").into(),
            vrf: self.row.get("vrf").into(),
            local_fdb: self.fdb.clone(),
            vlans: self.vlans.clone(),
        }
    }
    fn point(&self) -> ScopedPort {
        (self.id, self.port.clone(), self.window.clone())
    }
    fn shares(&self, other: &Self) -> bool {
        self.row.domain == other.row.domain
            && self.window == other.window
            && self.row.at.abs_diff(other.row.at) <= 60_000
            && self.row.get("vrf") == other.row.get("vrf")
            && self.row.get("l2_domain") == other.row.get("l2_domain")
            && self.mac == other.mac
            && (!self.vlans.is_disjoint(&other.vlans)
                || self.vlans.is_empty()
                    && other.vlans.is_empty()
                    && self.fdb.is_empty()
                    && other.fdb.is_empty()
                    && !self.row.get("l2_domain").is_empty())
    }
    fn consistent(&self) -> bool {
        !self.blocked && self.conflicts.is_empty()
    }
    fn mac_key(&self) -> String {
        // A forwarding database number is local to a bridge. A MAC in
        // unidentified VLAN scope is not a global device identifier.
        let unresolved = if self.vlans.is_empty()
            && (self.row.get("l2_domain").is_empty() || !self.fdb.is_empty())
        {
            Some((self.id, &self.fdb))
        } else {
            None
        };
        format!(
            "{:?}",
            (
                self.row.get("vrf"),
                self.row.get("l2_domain"),
                &self.vlans,
                unresolved,
                &self.mac
            )
        )
    }
}
struct Hop {
    index: usize,
    port: String,
    proof: Ids,
}
#[derive(Default)]
struct Count {
    unique: BTreeSet<String>,
    proof: Ids,
}
fn unicast(s: &str) -> Option<String> {
    let mac = canon_mac(s)?;
    if mac.len() != 17
        || u8::from_str_radix(&mac[..2], 16).ok()? & 1 != 0
        || mac == "00:00:00:00:00:00"
    {
        return None;
    }
    Some(mac)
}
/// A single successor per row still permits faulty input to form cycles.
/// Resolve iteratively so that a long chain consumes no recursion stack.
fn loops(next: &[Option<Hop>]) -> Vec<bool> {
    let mut resolved = vec![false; next.len()];
    let mut cyclic = vec![false; next.len()];
    let mut marked = vec![false; next.len()];
    for start in 0..next.len() {
        if resolved[start] {
            continue;
        }
        let mut chain = Vec::new();
        let mut at = start;
        let has_cycle = loop {
            if resolved[at] {
                break cyclic[at];
            }
            if marked[at] {
                break true;
            }
            chain.push(at);
            marked[at] = true;
            if let Some(ref hop) = next[at] {
                at = hop.index
            } else {
                break false;
            }
        };
        for idx in chain {
            resolved[idx] = true;
            cyclic[idx] = has_cycle;
        }
    }
    cyclic
}

impl Builder<'_> {
    pub(super) fn learn(&mut self, ports: &Ports, stp: &Stp<'_>, peers: &PeerMap) {
        let tables = VlanMap::all(self);
        let mut entries: Vec<Observation<'_>> = Vec::new();
        let mut by_dev: HashMap<(Id, String, String), Vec<usize>> = HashMap::new();
        let mut unique: HashMap<(Id, String, Scope, String), usize> = HashMap::new();
        let mut segments: HashMap<(Id, String, Scope), Count> = HashMap::new();
        // One independent witness per port is enough to identify a conflict.
        // Its own edge carries all original evidence for that port.
        type Witnesses = BTreeMap<String, Id>;
        let mut port_sets: HashMap<(Id, String, Scope), Witnesses> = HashMap::new();
        let mut noncurrent = 0usize;
        for r in self.reg.rows("fdb") {
            let device = r.get("device");
            if r.at > self.at {
                continue;
            }
            let Some(mac) = unicast(r.get("mac")) else {
                noncurrent += 1;
                continue;
            };
            if device.trim().is_empty()
                || !matches!(
                    r.get("state").trim().to_ascii_lowercase().as_str(),
                    "learned" | "dynamic" | "3"
                )
                || !current(r, self.at, 300)
            {
                noncurrent += 1;
                continue;
            }
            let dev = self.reference_id(&r.domain, device);
            let port = if !r.get("bridge_port").is_empty() {
                ports.get(dev, r, "bridge", r.get("bridge_port"))
            } else {
                ports.get(dev, r, r.get("port_type"), r.get("port"))
            };
            if port.name.is_empty() {
                noncurrent += 1;
                continue;
            }
            let id = self.endpoint(&r.domain, device, View::L2);
            let mut proof = src(r);
            proof.extend(port.refs);
            let mut e = Observation {
                row: r,
                id,
                port: port.name,
                mac,
                vlans: split(r.get("vlan")).map(str::to_owned).collect(),
                fdb: r.get("fdb_id").to_owned(),
                window: window(r),
                proof,
                conflicts: Vec::new(),
                stp: String::new(),
                blocked: false,
            };
            if let Some(table) = tables.get(&table_key(dev, r)) {
                table.resolve(&mut e)
            }
            if self
                .ambiguous
                .contains(&(r.domain.clone(), canonical(device)))
            {
                e.conflicts
                    .push("Niejednoznaczny identyfikator przełącznika.".into());
            }
            if e.vlans
                .iter()
                .any(|v| !v.parse::<u16>().is_ok_and(|n| (1..=4094).contains(&n)))
            {
                e.conflicts.push("Nieprawidłowy identyfikator VLAN.".into());
            }
            (e.stp, e.blocked) = stp.inspect(&e.point(), Some(&e.vlans), &mut e.proof);
            let scope = e.scope();
            let set = segments
                .entry((id, e.port.clone(), scope.clone()))
                .or_default();
            set.unique.insert(e.mac.clone());
            set.proof.extend(&e.proof);
            let set = port_sets
                .entry((id, e.mac.clone(), scope.clone()))
                .or_default();
            set.entry(e.port.clone()).or_insert(r.id);
            let identity = (id, e.port.clone(), scope, e.mac.clone());
            if let Some(&idx) = unique.get(&identity) {
                let old = &mut entries[idx];
                old.proof.extend(e.proof);
                if old.row.at < e.row.at {
                    old.row = e.row
                }
                old.conflicts.extend(e.conflicts);
                continue;
            }
            by_dev
                .entry((id, e.mac.clone(), e.window.clone()))
                .or_default()
                .push(entries.len());
            unique.insert(identity, entries.len());
            entries.push(e);
        }
        if noncurrent > 0 {
            self.out.warnings.push(format!("FDB • {noncurrent} poza bieżącą analizą. Sprawdź stan, czas, MAC i oznaczenie portu w źródle."))
        }
        for e in &mut entries {
            let set = &port_sets[&(e.id, e.mac.clone(), e.scope())];
            if set.len() > 1 {
                e.conflicts.push(format!(
                    "Sprzeczne porty lub migracja tego samego MAC. Liczba portów w oknie • {}.",
                    set.len()
                ));
                if let Some((_, witness)) = set.iter().find(|(port, _)| **port != e.port) {
                    e.proof.insert(*witness);
                }
            }
        }
        let mut next = Vec::with_capacity(entries.len());
        for e in &entries {
            let hop = (|| {
                if !e.consistent() {
                    return None;
                }
                let choices = peers.get(&e.point())?;
                if choices.len() != 1 {
                    return None;
                }
                let ((id, port), proof) = choices.first_key_value()?;
                let ingress = (*id, port.clone(), e.window.clone());
                let mut refs = proof.clone();
                let (_, blocked) = stp.inspect(&ingress, Some(&e.vlans), &mut refs);
                if blocked {
                    return None;
                }
                let indexes = by_dev.get(&(*id, e.mac.clone(), e.window.clone()))?;
                let mut matching = indexes
                    .iter()
                    .copied()
                    .filter(|&idx| e.shares(&entries[idx]));
                let idx = matching.next()?;
                if matching.next().is_some() {
                    return None;
                }
                let other = &entries[idx];
                if !other.consistent() || &other.port == port {
                    return None;
                }
                refs.extend(&other.proof);
                Some(Hop {
                    index: idx,
                    port: port.clone(),
                    proof: refs,
                })
            })();
            next.push(hop);
        }
        let cyclic = loops(&next);
        let mut nodes = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            let d = &e.row.domain;
            let mut details = e.row.data.clone();
            details.remove("last_observation");
            details.remove("STP");
            if !e.stp.is_empty() {
                details.insert("STP".into(), e.stp.clone());
            }
            details.insert(
                "vlans".into(),
                e.vlans.iter().cloned().collect::<Vec<_>>().join(", "),
            );
            if !e.fdb.is_empty() {
                details.insert("fdb_id".into(), e.fdb.clone());
            }
            let mut sources = e.proof.clone();
            if let Some(hop) = &next[i]
                && !cyclic[i]
            {
                let other = &entries[hop.index];
                sources.extend(&hop.proof);
                let reason = format!(
                    "{} widoczny przez {} / {}. FDB i zgodne sąsiedztwo. To kierunek uczenia MAC, nie dowód kabla do hosta.",
                    e.mac,
                    self.out.name(other.id),
                    other.port
                );
                self.link(Link {
                    a: e.id,
                    b: other.id,
                    port_a: e.port.clone(),
                    port_b: hop.port.clone(),
                    kind: "FDB path".into(),
                    layer: View::L2,
                    domain: d.clone(),
                    at: e.row.at,
                    confidence: Strength::Probable,
                    directed: true,
                    explanation: reason,
                    sources,
                    details,
                    ..Default::default()
                });
                continue;
            }
            let mut conflicts = e.conflicts.clone();
            if cyclic[i] {
                conflicts.push(
                    "Cykl kierunków FDB. Sprawdź stan drzewa, czasy i możliwą migrację.".into(),
                )
            }
            let has_peer = peers.contains_key(&e.point());
            let mut parent = e.id;
            let key = (e.id, e.port.clone(), e.scope());
            let group = &segments[&key];
            let n = group.unique.len();
            let question = format!(
                "Sprawdź, do którego urządzenia prowadzi kabel z {}/{} i zapisz oznaczenia obu końców.",
                self.out.name(e.id),
                e.port
            );
            if n > 1 && !has_peer && !e.blocked && conflicts.is_empty() {
                if let Some(&id) = nodes.get(&key) {
                    parent = id
                } else {
                    // Preserve grouping positions across successive samples.
                    let mut group_scope = e.scope();
                    group_scope.window.clear();
                    parent = self.node(
                        d,
                        "segment",
                        &format!("{}-{}-{group_scope:?}", e.id, e.port),
                        "Segment za portem — typ nieustalony",
                        View::L2,
                    );
                    nodes.insert(key, parent);
                    self.link(Link{a:e.id,b:parent,port_a:e.port.clone(),kind:"segment".into(),domain:d.clone(),at:e.row.at,layer:View::L2,
                        explanation:format!("{n} MAC. Możliwe AP, most, telefon, host wirtualizacji lub przełącznik. {question}"),sources:group.proof.clone(),..Default::default()});
                }
            }
            let b = self.node(d, "MAC", &e.mac_key(), &e.mac, View::L2);
            if !has_peer && !e.blocked && conflicts.is_empty() {
                details.insert("last_observation".into(), "true".into());
            }
            let confidence = if conflicts.is_empty() {
                Strength::Unknown
            } else {
                Strength::Conflict
            };
            let explanation = if e.blocked {
                "Stan STP nie potwierdza przekazywania dla tego zakresu. Wpis mógł powstać wcześniej.".to_owned()
            } else if !conflicts.is_empty() {
                conflicts.join(" ")
            } else if has_peer {
                "Sąsiad nie ma jednego spójnego kierunku dla tego MAC i okna.".to_owned()
            } else {
                "Brakuje dowodu bezpośredniości.".to_owned()
            };
            self.link(Link {
                a: parent,
                b,
                kind: "FDB".into(),
                port_a: if parent == e.id {
                    e.port.clone()
                } else {
                    String::new()
                },
                at: e.row.at,
                domain: d.clone(),
                layer: View::L2,
                directed: true,
                confidence,
                explanation: format!(
                    "{} widoczny przez {}, port {}. {explanation} {question}",
                    e.mac,
                    self.out.name(e.id),
                    e.port
                ),
                conflicts,
                details,
                sources,
                ..Default::default()
            });
        }
    }
}
