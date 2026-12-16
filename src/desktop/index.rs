//! Presentation index. Built off the UI thread after a revision changes.
use super::{
    audit::metrics::{Gap, Measure},
    *,
};
use crate::topology::{self, Topology, View};
#[derive(Default)]
pub struct Index {
    field_aliases: BTreeMap<String, [String; 2]>,
    pub graph: Arc<Topology>,
    pub overview: Arc<Topology>,
    pub reference: Time,
    pub measures: Vec<Measure>,
    pub gaps: Vec<Gap>,
    pub missing: Ids,
    pub conflicts: Ids,
    pub unresolved: Ids,
    pub sites: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub vendors: BTreeSet<String>,
    pub subnets: BTreeSet<String>,
    pub vlans: BTreeSet<String>,
    pub domains: BTreeSet<String>,
    pub zones: BTreeSet<String>,
    pub owners: BTreeSet<String>,
    pub asset_keys: BTreeSet<String>,
    pub assets: Vec<Id>,
    pub records: BTreeMap<String, Vec<Id>>,
    pub hits: IdMap<String>,
    pub related: IdMap<Ids>,
    pub tasks: usize,
    pub failed: usize,
    pub review: usize,
    pub hosts: usize,
    pub services: usize,
    pub hosts_index: BTreeMap<(Id, usize), String>,
    pub series: BTreeMap<String, Vec<(u64, [u64; 4])>>,
    pub ports: Vec<(Id, usize, usize, String)>,
    pub matrix: Vec<(audit::rules::MatrixKey, audit::rules::MatrixCounts)>,
}
fn collect(set: &mut BTreeSet<String>, value: &str) {
    if !value.trim().is_empty() {
        set.insert(value.trim().to_owned());
    }
}
fn corpus<'a>(id: Id, domain: &str, v: impl Iterator<Item = &'a str>) -> String {
    let mut buffer = format!("{id} {domain}");
    for s in v {
        if buffer.len() >= 32_768 {
            break;
        }
        if s.is_empty() {
            continue;
        }
        buffer.push(' ');
        buffer.push_str(s);
    }
    buffer.to_lowercase()
}
impl Index {
    pub fn label<'a>(&'a self, key: &'a str, en: bool) -> &'a str {
        self.field_aliases
            .get(key)
            .map(|pair| pair[usize::from(en)].as_str())
            .unwrap_or_else(|| forms::key_label(key, en))
    }
    pub fn count(&self, k: &str) -> usize {
        self.records.get(k).map_or(0, Vec::len)
    }
    pub fn ids(&self, k: &str) -> &[Id] {
        self.records.get(k).map_or(&[], Vec::as_slice)
    }
    pub fn matches(&self, id: &Id, q: &str) -> bool {
        q.is_empty()
            || self
                .hits
                .get(id)
                .is_some_and(|s| q.split_whitespace().all(|word| s.contains(word)))
    }
    pub fn prepare(p: &Project, en: bool) -> Self {
        let r = &p.data;
        let mut out = Self {
            field_aliases: storage::pack::field_aliases(p),
            ..Default::default()
        };
        let no_local = Local::default();
        let local = p.latest().map_or(&no_local, |s| &s.local);
        let at = if p.demo {
            p.latest().map_or_else(now, |s| s.cutoff)
        } else {
            p.latest().map_or_else(now, |s| {
                s.cutoff.max(
                    r.sources
                        .values()
                        .map(|u| u.observed)
                        .max()
                        .unwrap_or_default()
                        .min(now()),
                )
            })
        };
        let clock = now();
        let latest_field = r
            .rows("cable")
            .filter(|rec| rec.approved && rec.at <= clock)
            .map(|rec| rec.at)
            .max()
            .unwrap_or_default();
        let at = at.max(latest_field);
        let graph = topology::derive(p.id, r, local, at);
        out.reference = at;
        out.measures = audit::metrics::measures(r, &graph, at);
        out.overview = Arc::new(graph.projection(View::Overview, ""));
        out.graph = Arc::new(graph);
        out.gaps = audit::metrics::gaps(r, at, en);
        out.missing = out.gaps.iter().filter_map(|g| g.asset).collect();
        out.matrix = audit::rules::matrix(r).into_iter().collect();
        for a in r.assets.values() {
            out.assets.push(a.id);
            for &id in a.attachments.iter().chain(&a.links) {
                out.related.entry(id).or_default().insert(a.id);
            }
            let role = a.value("role");
            if role.is_empty() || matches!(role, "unknown" | "host") {
                out.unresolved.insert(a.id);
            }
            if !a.conflicts().is_empty() {
                out.conflicts.insert(a.id);
            }
            collect(&mut out.sites, a.value("site"));
            collect(&mut out.vendors, a.value("vendor"));
            collect(&mut out.owners, a.value("owner"));
            collect(&mut out.roles, role);
            collect(&mut out.zones, a.value("zone"));
            collect(&mut out.domains, &a.domain);
            for v in split(a.value("vlan")) {
                out.vlans.insert(format!("{} / {v}", a.domain));
            }
            for ip in split(a.value("ip")) {
                let addr = if ip.contains('/') {
                    ip.to_owned()
                } else {
                    format!("{ip}/{}", a.value("prefix"))
                };
                if let Ok(net) = addr.parse::<ipnet::IpNet>() {
                    out.subnets
                        .insert(format!("{} / {}", a.domain, net.trunc()));
                }
            }
            out.asset_keys
                .extend(a.data.keys().chain(a.observations.keys()).cloned());
            let words = a
                .data
                .values()
                .map(String::as_str)
                .chain(
                    a.observations
                        .values()
                        .flat_map(|v| v.iter().map(|e| e.value.as_str())),
                )
                .chain([a.lifecycle.as_str(), catalog::role_label(role, en)]);
            out.hits.insert(a.id, corpus(a.id, &a.domain, words));
        }
        out.assets
            .sort_by_cached_key(|id| (r.assets[id].name().to_lowercase(), *id));
        for a in &local.cards {
            let d = a.net();
            out.domains.insert(d.clone());
            for v in &a.ips {
                if let Ok(net) = v.parse::<ipnet::IpNet>() {
                    out.subnets.insert(format!("{d} / {}", net.trunc()));
                }
            }
        }
        for r in r.records.values() {
            if r.section == "traffic_series"
                && !r.get("window").is_empty()
                && let Ok(rows) = serde_json::from_str::<Vec<(u64, [u64; 4])>>(r.get("series"))
            {
                out.series
                    .entry(r.get("window").to_owned())
                    .or_default()
                    .extend(rows)
            }
            out.records.entry(r.section.clone()).or_default().push(r.id);
            for id in r.refs.iter().copied().chain(r.asset).chain(r.source) {
                out.related.entry(id).or_default().insert(r.id);
            }
            for k in [
                "from", "to", "device", "entity", "system", "service", "parent",
            ] {
                if let Ok(id) = r.get(k).parse::<Id>() {
                    out.related.entry(id).or_default().insert(r.id);
                }
            }
            if r.section == "task" && r.get("state") != "done" {
                out.tasks += 1
            }
            if r.section == "finding" {
                match r.get("result") {
                    "FAIL" | "PARTIAL" => out.failed += 1,
                    "MANUAL_REVIEW" | "UNKNOWN" => out.review += 1,
                    _ => {}
                }
            }
            collect(&mut out.domains, &r.domain);
            let title = p.data.summary_names(r.name());
            let words = [
                r.author.as_str(),
                r.section.as_str(),
                &title,
                r.asset
                    .and_then(|id| p.data.asset(id))
                    .map_or("", Asset::name),
                r.source
                    .and_then(|id| p.data.sources.get(&id))
                    .map_or("", |s| &s.name),
                p.data.endpoint(r.get("entity")),
                p.data.endpoint(r.get("from")),
                p.data.endpoint(r.get("to")),
            ]
            .into_iter()
            .chain(r.data.values().map(String::as_str));
            out.hits.insert(r.id, corpus(r.id, &r.domain, words));
        }
        for (section, group) in &mut out.records {
            if section == "config" {
                group.sort_by_key(|id| r.configuration_order(&r.records[id]));
                continue;
            }
            group.sort_by_cached_key(|id| {
                let x = &r.records[id];
                (x.get("id").to_owned(), x.name().to_lowercase(), *id)
            });
        }
        for v in out.series.values_mut() {
            v.sort_by_key(|r| r.0)
        }
        for s in r.sources.values() {
            for (i, h) in s.hosts.iter().enumerate() {
                let words = h
                    .names
                    .iter()
                    .chain(h.addresses.iter().map(|(_, a)| a))
                    .map(String::as_str)
                    .chain([s.name.as_str(), &h.status, &h.vendor]);
                out.hosts_index
                    .insert((s.id, i), corpus(h.id, &s.domain, words));
                for (j, port) in h.ports.iter().enumerate() {
                    let keywords = format!(
                        "{} {} {} {} {} {} {} {} {}",
                        port.protocol,
                        port.number,
                        port.service,
                        port.method,
                        port.state,
                        port.product,
                        port.version,
                        port.reason,
                        port.extra
                    );
                    out.ports.push((s.id, i, j, keywords.to_lowercase()));
                }
            }
            out.hosts += s.hosts.len();
            out.services += s.hosts.iter().map(|h| h.ports.len()).sum::<usize>();
            out.hits.insert(
                s.id,
                corpus(
                    s.id,
                    &s.domain,
                    [s.kind.as_str(), &s.name, &s.sha256].into_iter(),
                ),
            );
        }
        for a in r.files.values() {
            out.hits.insert(
                a.id,
                corpus(
                    a.id,
                    "",
                    [a.name.as_str(), &a.description, &a.digest].into_iter(),
                ),
            );
        }
        for m in &p.reports {
            out.hits.insert(
                m.id,
                corpus(
                    m.id,
                    &m.site,
                    [m.number.as_str(), &m.kind, &m.title, &m.author].into_iter(),
                ),
            );
        }
        out
    }
}
