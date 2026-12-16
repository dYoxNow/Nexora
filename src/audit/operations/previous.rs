use super::*;

/// A previous built-in recording is removed from the live register on a new
/// run. It remains immutable in its snapshot. Read it only as a comparison
/// for the same selected adapter. Never reattach the earlier observations.
#[derive(Default)]
pub(super) struct Earlier<'a> {
    pub(super) by_card: BTreeMap<&'a str, &'a Snapshot>,
    pub(super) rows: BTreeMap<Id, (&'a Record, &'a Snapshot)>,
}
impl<'a> Earlier<'a> {
    pub(super) fn collect(p: &'a Project, local: &Local, at: Time) -> Self {
        let mut saved = Self::default();
        for card in &local.cards {
            if local.lost.contains(&card.guid) {
                continue;
            }
            if let Some(s) = preceding(p, local, card, at)
                && let Some(previous) = s.local.cards.iter().find(|c| c.guid == card.guid)
            {
                saved.by_card.insert(&previous.guid, s);
            }
        }
        let mut visited = BTreeSet::new();
        for &s in saved.by_card.values() {
            if !visited.insert(s.id) {
                continue;
            }
            for r in s.register.records.values() {
                if !matches!(r.section.as_str(), "capture" | "flow")
                    || p.data.records.contains_key(&r.id)
                    || r.at < s.local.start
                    || r.at > s.local.end
                {
                    continue;
                }
                let guid = r.get("guid");
                if guid.is_empty()
                    || saved.by_card.get(guid).is_none_or(|v| v.id != s.id)
                    || !s
                        .local
                        .cards
                        .iter()
                        .any(|a| a.guid == guid && a.net() == r.domain)
                    || !r
                        .source
                        .and_then(|id| s.register.sources.get(&id))
                        .is_some_and(|src| src.kind == "PktMon" && src.domain == r.domain)
                {
                    continue;
                }
                saved.rows.insert(r.id, (r, s));
            }
        }
        saved
    }
    pub(super) fn reliable(&self, reg: &Register, r: &Record) -> bool {
        let Some(id) = r.source else { return true };
        let register = self
            .rows
            .get(&r.id)
            .map(|(_, s)| s.register.as_ref())
            .unwrap_or(reg);
        register.sources.get(&id).is_some_and(|s| s.complete)
    }
    pub(super) fn records(&self, section: &'static str) -> impl Iterator<Item = &'a Record> + '_ {
        self.rows
            .values()
            .filter(move |(r, _)| r.section == section)
            .map(|(r, _)| *r)
    }
    pub(super) fn attach(&self, r: &mut Record, old: Id) {
        if let Some((_, s)) = self.rows.get(&old) {
            mark(r, s);
        } else {
            r.refs.insert(old);
        }
    }
}
pub(super) fn mark(r: &mut Record, s: &Snapshot) {
    if r.data.contains_key("baseline_snapshot") {
        return;
    }
    r.data.insert("baseline_snapshot".into(), s.id.to_string());
    let _ = write!(
        r.data.entry("difference".into()).or_default(),
        " • pomiar odniesienia {:02}, {} – {}",
        s.number,
        iso(s.local.start),
        iso(s.local.end)
    );
}
