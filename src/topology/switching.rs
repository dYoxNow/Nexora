//! Evidence scoped to an individual device, broadcast domain and observation window.
use super::*;
mod identity;
mod learning;
use identity::{Ports, chassis_type};

fn window(r: &Record) -> String {
    match r.get("window").trim() {
        "" => format!("time:{}", r.at),
        v => format!("window:{v}"),
    }
}
fn current(r: &Record, at: Time, default: u64) -> bool {
    let ttl = match r.get("ttl").trim() {
        "" => default,
        s => s.parse().unwrap_or(0),
    };
    r.at > 0 && r.at <= at && at.abs_diff(r.at) < ttl.saturating_mul(1000)
}
fn src(r: &Record) -> Ids {
    [r.id].into_iter().chain(r.source).collect()
}
type ScopedPort = (Id, String, String);
#[derive(Default)]
struct Stp<'a> {
    values: HashMap<ScopedPort, Vec<(&'a Record, Ids)>>,
}
impl<'a> Stp<'a> {
    fn collect(b: &Builder<'a>, ports: &Ports) -> Self {
        let mut state = Self::default();
        for r in b
            .reg
            .rows("stp")
            .filter(|r| r.at > 0 && r.at <= b.at && !r.get("device").is_empty())
        {
            let dev = b.reference_id(&r.domain, r.get("device"));
            let port = ports.get(dev, r, r.get("port_type"), r.get("port"));
            if port.name.is_empty() {
                continue;
            }
            let mut ids = src(r);
            ids.extend(port.refs);
            state
                .values
                .entry((dev, port.name, window(r)))
                .or_default()
                .push((r, ids));
        }
        state
    }
    fn inspect(
        &self,
        point: &ScopedPort,
        vlans: Option<&BTreeSet<String>>,
        ids: &mut Ids,
    ) -> (String, bool) {
        let Some(rows) = self.values.get(point) else {
            return (String::new(), false);
        };
        let mut notes = Vec::new();
        let mut blocked = false;
        for (r, proof) in rows {
            if let Some(v) = vlans
                && !v.is_empty()
                && !r.get("vlan").is_empty()
                && !split(r.get("vlan")).any(|vid| v.contains(vid))
            {
                continue;
            }
            ids.extend(proof);
            notes.push(format!(
                "{} / {} / {}",
                r.get("instance"),
                r.get("vlan"),
                r.get("state")
            ));
            if !matches!(
                r.get("state").trim().to_ascii_lowercase().as_str(),
                "forwarding" | "5" | "forward"
            ) {
                blocked = true;
            }
        }
        (notes.join("; "), blocked)
    }
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Adj {
    d: String,
    a: Id,
    pa: String,
    b: Id,
    pb: String,
    proto: String,
    period: String,
}
impl Adj {
    fn reverse(&self) -> Adj {
        Adj {
            d: self.d.clone(),
            a: self.b,
            pa: self.pb.clone(),
            b: self.a,
            pb: self.pa.clone(),
            proto: self.proto.clone(),
            period: self.period.clone(),
        }
    }
}
struct Advertisement<'a> {
    row: &'a Record,
    refs: Ids,
}
type Receivers = BTreeMap<(Id, String), Ids>;
type PeerMap = HashMap<ScopedPort, Receivers>;
fn neighbours(graph: &Topology) -> PeerMap {
    let mut peers = PeerMap::new();
    for l in &graph.links {
        if !matches!(l.kind.as_str(), "LLDP" | "CDP")
            || l.confidence != Strength::Strong
            || !l.conflicts.is_empty()
        {
            continue;
        }
        let (Some(a_window), Some(b_window)) =
            (l.details.get("window_a"), l.details.get("window_b"))
        else {
            continue;
        };
        if a_window != b_window {
            continue;
        }
        for (a, port_a, b, port_b) in [
            (l.a, &l.port_a, l.b, &l.port_b),
            (l.b, &l.port_b, l.a, &l.port_a),
        ] {
            peers
                .entry((a, port_a.clone(), a_window.clone()))
                .or_default()
                .entry((b, port_b.clone()))
                .or_default()
                .extend(&l.sources);
        }
    }
    peers
}
impl Builder<'_> {
    pub(super) fn switching(&mut self) {
        let ports = Ports::build(self);
        let stp = Stp::collect(self, &ports);
        self.memberships(&ports);
        self.advertisements(&ports, &stp);
        // Decide contested ports before using a neighbour as the next switch.
        self.flag_conflicts();
        let peers = neighbours(&self.out);
        self.learn(&ports, &stp, &peers);
    }
    fn memberships(&mut self, ports: &Ports) {
        for r in self
            .reg
            .records
            .values()
            .filter(|r| matches!(r.section.as_str(), "lag" | "mlag" | "stack" | "if_mib"))
        {
            if r.at > self.at {
                continue;
            }
            let device = r.get("device");
            if r.section != "if_mib" && !r.get("from").is_empty() && !r.get("to").is_empty() {
                continue;
            }
            let (kind, group, member) = if r.section == "if_mib" {
                if r.get("lag_id").is_empty() {
                    continue;
                }
                ("lag", r.get("lag_id"), r.get("if_name"))
            } else {
                (
                    r.section.as_str(),
                    if r.get("name").is_empty() {
                        r.get("lag_id")
                    } else {
                        r.get("name")
                    },
                    [r.get("member"), r.get("members"), r.get("port")]
                        .into_iter()
                        .find(|x| !x.is_empty())
                        .unwrap_or(""),
                )
            };
            let device = if device.is_empty() && kind != "lag" {
                member
            } else {
                device
            };
            if group.trim().is_empty() || device.trim().is_empty() || member.trim().is_empty() {
                self.out.warnings.push(format!(
                    "{} • uzupełnij nazwę grupy i członka w {}",
                    kind,
                    short(r.id)
                ));
                continue;
            }
            let a = self.endpoint(&r.domain, device, View::L2);
            let key = if kind == "lag" {
                format!("{a}/{group}")
            } else {
                group.to_string()
            };
            let b = self.node(&r.domain, kind, &key, group, View::L2);
            for name in split(member) {
                let port = ports.get(a, r, r.get("port_type"), name);
                let mut sources = src(r);
                sources.extend(port.refs);
                self.link(Link{a,b,port_a:port.name,layer:View::L2,kind:format!("{kind}_member"),domain:r.domain.clone(),at:r.at,
                    confidence:if r.approved||r.source.is_some(){Strength::Strong}else{Strength::Probable},
                    explanation:format!("{} • {name} • {}. Członkostwo logiczne według ewidencji. Sprawdź stan i porty drugiego końca.",kind.to_uppercase(),r.get("state")),
                    sources,details:r.data.clone(),..Default::default()})
            }
        }
    }
    fn advertisements(&mut self, ports: &Ports, state: &Stp<'_>) {
        let mut pairs: BTreeMap<Adj, Advertisement<'_>> = BTreeMap::new();
        let mut latest: BTreeMap<(Id, String, String), Time> = BTreeMap::new();
        for r in self
            .reg
            .records
            .values()
            .filter(|r| matches!(r.section.as_str(), "lldp" | "cdp"))
        {
            if r.at > self.at {
                continue;
            }
            let from = r.get("from");
            let to = r.get("to");
            if from.trim().is_empty() || to.trim().is_empty() {
                continue;
            }
            let a = if r.get("single_frame") == "yes" {
                self.observer(r, View::L2)
            } else {
                self.endpoint(&r.domain, from, View::L2)
            };
            let b = self.endpoint(&r.domain, to, View::L2);
            if a == b {
                self.out
                    .warnings
                    .push(format!("Jednakowe końce sąsiedztwa w {}.", short(r.id)));
                continue;
            }
            let pa = ports.get(a, r, r.get("port_a_type"), r.get("port_a"));
            let pb = ports.get(b, r, r.get("port_b_type"), r.get("port_b"));
            let k = Adj {
                d: r.domain.clone(),
                a,
                pa: pa.name,
                b,
                pb: pb.name,
                proto: r.section.to_ascii_uppercase(),
                period: r.get("window").trim().into(),
            };
            let mut refs = src(r);
            refs.extend(pa.refs);
            refs.extend(pb.refs);
            let time = latest
                .entry((a, k.pa.clone(), k.proto.clone()))
                .or_insert(r.at);
            *time = (*time).max(r.at);
            if let Some(old) = pairs.get_mut(&k) {
                if old.row.at > r.at {
                    continue;
                }
                if old.row.at == r.at {
                    old.refs.extend(refs);
                    // A simultaneous withdrawal or invalid TTL must not be hidden.
                    if !current(r, self.at, 0) || r.get("single_frame") == "yes" {
                        old.row = r
                    }
                    continue;
                }
            }
            pairs.insert(k, Advertisement { row: r, refs });
        }
        let cutoff = self.at;
        let fresh = |key: &Adj, r: &Record| {
            current(r, cutoff, 0)
                && latest
                    .get(&(key.a, key.pa.clone(), key.proto.clone()))
                    .is_none_or(|t| *t <= r.at)
        };
        for (k, adv) in &pairs {
            let r = adv.row;
            let rev = k.reverse();
            let other = pairs.get(&rev);
            let reciprocal = r.get("single_frame") != "yes"
                && !k.pa.is_empty()
                && !k.pb.is_empty()
                && fresh(k, r)
                && other.is_some_and(|p| {
                    let o = p.row;
                    o.get("single_frame") != "yes"
                        && fresh(&rev, o)
                        && r.at.abs_diff(o.at) <= 60_000
                        && chassis_type(r.get("chassis_a_type"))
                            == chassis_type(o.get("chassis_b_type"))
                        && chassis_type(r.get("chassis_b_type"))
                            == chassis_type(o.get("chassis_a_type"))
                });
            if reciprocal && rev < *k {
                continue;
            }
            let mut sources = adv.refs.clone();
            let ambiguous = [r.get("from"), r.get("to")]
                .into_iter()
                .any(|key| self.ambiguous.contains(&(k.d.clone(), canonical(key))));
            let certainty = if ambiguous {
                Strength::Conflict
            } else if reciprocal {
                Strength::Strong
            } else if fresh(k, r) {
                Strength::Probable
            } else {
                Strength::Unknown
            };
            let reason = match certainty {
                Strength::Strong => {
                    "Wzajemne obserwacje ze zgodnymi portami i ważnym TTL. Brak dowodu toru przez elementy pasywne."
                }
                Strength::Probable => {
                    "Obserwacja jednostronna lub niezgodne identyfikatory. Zweryfikuj port po drugiej stronie."
                }
                Strength::Conflict => {
                    "Niejednoznaczny identyfikator końca. Zweryfikuj chassis ID i UUID w tej domenie."
                }
                _ => {
                    "Obserwacja historyczna, brak TTL lub TTL wygasł. Wymagany aktualny eksport obu końców."
                }
            };
            let mut details = r.data.clone();
            // Values derived by this procedure must not be supplied by an input file.
            for field in ["window_a", "window_b", "STP", "STP_peer", "ttl_peer"] {
                details.remove(field);
            }
            details.insert("window_a".into(), window(r));
            let (stp, _) = state.inspect(&(k.a, k.pa.clone(), window(r)), None, &mut sources);
            if !stp.is_empty() {
                details.insert("STP".into(), stp);
            }
            if let Some(peer) = other.filter(|_| reciprocal) {
                let o = peer.row;
                sources.extend(&peer.refs);
                details.insert("ttl_peer".into(), o.get("ttl").into());
                details.insert("window_b".into(), window(o));
                let (stp, _) = state.inspect(&(k.b, k.pb.clone(), window(o)), None, &mut sources);
                if !stp.is_empty() {
                    details.insert("STP_peer".into(), stp);
                }
            }
            let info = format!(
                "{} • {} TTL {} s • {reason}",
                k.proto,
                iso(r.at),
                r.get("ttl")
            );
            self.link(Link {
                a: k.a,
                b: k.b,
                port_a: k.pa.clone(),
                port_b: k.pb.clone(),
                kind: k.proto.clone(),
                layer: View::L2,
                domain: k.d.clone(),
                at: r.at,
                confidence: certainty,
                sources,
                explanation: info,
                details,
                ..Default::default()
            });
        }
    }
}
