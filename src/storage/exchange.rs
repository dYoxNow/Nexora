//! Selection closure, immutable audit revisions and merge planning. Build a candidate
//! separately, validate it, back up and commit through the same writer as autosave.
use super::*;
use std::collections::VecDeque;
use std::ops::RangeInclusive;

/// Restriction follows the content, including aliases and older evidence in
/// the same project. Do not edit any archived register or approved report.
fn embedded(p: &Project) -> impl Iterator<Item = &Attachment> {
    p.data
        .files
        .values()
        .chain(p.snapshots.iter().flat_map(|s| s.register.files.values()))
        .filter(|f| f.external.is_empty() && !f.digest.is_empty())
}
pub fn requires_password(p: &Project, f: &Attachment) -> bool {
    f.restricted
        || f.external.is_empty() && embedded(p).any(|a| a.restricted && a.digest == f.digest)
}
pub fn retain_protection(p: &mut Project, previous: &Project) -> usize {
    let restricted: BTreeSet<_> = embedded(p)
        .chain(embedded(previous))
        .filter(|a| a.restricted)
        .map(|a| a.digest.clone())
        .collect();
    if restricted.is_empty() {
        return 0;
    }
    let mut count = 0;
    for a in p.reg().files.values_mut() {
        if !a.restricted && a.external.is_empty() && restricted.contains(&a.digest) {
            a.restricted = true;
            count += 1;
        }
    }
    count
}

#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub ids: Ids,
    pub snapshot: Option<Id>,
    pub dates: Option<RangeInclusive<Time>>,
    pub site: Option<String>,
    pub anonymous: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Counts {
    pub assets: usize,
    pub records: usize,
    pub files: usize,
    pub snapshots: usize,
    pub reports: usize,
    pub dependencies: usize,
    pub sensitive: usize,
    pub bytes: u64,
    pub external: usize,
}
impl Counts {
    pub fn of(p: &Project) -> Self {
        Self {
            assets: p.data.assets.len(),
            records: p.data.records.len(),
            files: p.data.files.len(),
            snapshots: p.snapshots.len(),
            reports: p.reports.len(),
            dependencies: p.data.sources.len(),
            sensitive: p.data.assets.len()
                + p.data.files.len()
                + p.data.records.len()
                + p.snapshots.len()
                + p.data.sources.len()
                + p.reports.len(),
            bytes: p.blobs.values().map(|b| b.len() as u64).sum(),
            external: p
                .data
                .files
                .values()
                .filter(|a| !a.external.is_empty())
                .count(),
        }
    }
}
fn remap_anon(mut p: Project, graph: &crate::topology::Topology) -> Project {
    let base = Id::new_v4();
    // Independent opaque IDs. No reversible lookup table in the result.
    let aliases: IdMap<_> = p.data.assets.keys().map(|&id| (id, Id::new_v4())).collect();
    let map = |id: Id| aliases[&id];
    let mut reg = Register::default();
    let mut pins = IdMap::new();
    let digits = p.data.assets.len().to_string().len().max(3);
    for (i, a) in p.data.assets.values().enumerate() {
        let mut asset = Asset::new("D-01", &format!("A-{:0digits$}", i + 1), "Aktywo");
        asset.id = map(a.id);
        asset.updated = 0;
        asset.links = a
            .links
            .iter()
            .filter(|id| p.data.assets.contains_key(id))
            .map(|&id| map(id))
            .collect();
        if let Some(xy) = p.map.pins.get(&a.id) {
            pins.insert(asset.id, *xy);
        }
        reg.assets.insert(asset.id, asset);
    }
    for edge in graph
        .links
        .iter()
        .filter(|edge| edge.is_cable() && p.data.records.contains_key(&edge.id))
    {
        if let (Some(a), Some(b)) = (aliases.get(&edge.a), aliases.get(&edge.b)) {
            let item = Record::new(
                "design",
                "D-01",
                fields([("from", &a.to_string()), ("to", &b.to_string())]),
            );
            reg.records.insert(item.id, item);
        }
    }
    let demo = p.demo;
    p = Project::new("Projekt anonimowy", "Obiekt 01", "Operator");
    p.demo = demo;
    p.id = base;
    p.data = Arc::new(reg);
    p.map.pins = pins;
    p
}
pub fn select(p: &Project, selection: &Selection) -> Result<(Project, Purpose)> {
    let mut out = p.clone();
    let mut keep = selection.ids.clone();
    let full = selection.dates.is_none()
        && selection.site.is_none()
        && selection.snapshot.is_none()
        && keep.is_empty();
    if let Some(id) = selection.snapshot {
        let snap = p
            .snapshots
            .iter()
            .find(|s| s.id == id)
            .context("Nie znaleziono migawki.")?;
        out.data = snap.register.clone();
        out.map = snap.map.clone();
        out.snapshots = vec![snap.clone()];
        out.reports.retain(|r| r.snapshot == id);
        out.history.retain(|h| h.time <= snap.cutoff);
    } else if !full {
        if let Some(range) = &selection.dates {
            keep.extend(
                p.data
                    .assets
                    .values()
                    .filter(|r| range.contains(&r.updated))
                    .map(|a| a.id),
            );
            keep.extend(
                p.data
                    .records
                    .values()
                    .filter(|r| range.contains(&r.at))
                    .map(|r| r.id),
            );
        }
        if let Some(site) = &selection.site {
            keep.extend(
                p.data
                    .assets
                    .values()
                    .filter(|r| r.value("site") == site)
                    .map(|a| a.id),
            );
            keep.extend(
                p.data
                    .records
                    .values()
                    .filter(|r| r.get("site") == site)
                    .map(|r| r.id),
            );
        }
        ensure!(!keep.is_empty(), "Wybór jest pusty.");
        let mut work: VecDeque<Id> = keep.iter().copied().collect();
        while let Some(id) = work.pop_front() {
            let mut add = |other: Id| {
                if keep.insert(other) {
                    work.push_back(other)
                }
            };
            if let Some(a) = p.data.asset(id) {
                for &other in a.attachments.iter().chain(&a.links) {
                    add(other)
                }
                for e in a.observations.values().flatten() {
                    add(e.source)
                }
            }
            if let Some(r) = p.data.records.get(&id) {
                for other in r
                    .asset
                    .into_iter()
                    .chain(r.source)
                    .chain(r.refs.iter().copied())
                {
                    add(other)
                }
                for k in ["from", "to", "device", "parent", "related"] {
                    if let Ok(id) = r.get(k).parse::<Id>() {
                        add(id)
                    }
                }
            }
        }
        let reg = out.reg();
        reg.assets.retain(|id, _| keep.contains(id));
        reg.records.retain(|id, r| {
            keep.contains(id)
                || r.asset.is_some_and(|k| keep.contains(&k))
                    && r.refs.iter().all(|i| keep.contains(i))
                    && r.source.is_none_or(|k| keep.contains(&k))
                    && matches!(r.section.as_str(), "change" | "lifecycle")
        });
        reg.files.retain(|id, _| keep.contains(id));
        reg.sources.retain(|id, _| keep.contains(id));
        for s in reg.sources.values_mut() {
            let prior = s.hosts.len();
            s.hosts.retain(|h| keep.contains(&h.id));
            if s.hosts.len() != prior {
                s.complete = false;
                s.count = s.hosts.len();
            }
        }
        reg.org.clear();
        out.history.retain(|h| keep.contains(&h.target));
        out.map.pins.retain(|id, _| keep.contains(id));
        out.map.notes.retain(|id, _| keep.contains(id));
        out.snapshots.clear();
        out.reports.clear();
        ensure!(
            !out.data.assets.is_empty()
                || !out.data.records.is_empty()
                || !out.data.files.is_empty()
                || !out.data.sources.is_empty(),
            "Wybór nie zawiera danych."
        );
    }
    if !full {
        let mut hashes = BTreeSet::new();
        for r in std::iter::once(out.data.as_ref())
            .chain(out.snapshots.iter().map(|s| s.register.as_ref()))
        {
            hashes.extend(r.files.values().map(|a| a.digest.clone()));
            if let Some(logo) = r.org.get("logo") {
                hashes.insert(logo.to_owned());
            }
        }
        for r in &out.reports {
            hashes.insert(r.model.clone());
            hashes.insert(r.pdf.clone());
        }
        out.blobs.retain(|k, _| hashes.contains(k));
        out.prefs.clear();
        out.updates.clear();
    }
    if selection.anonymous {
        // Derive against the entire register. Filtering out a competing
        // assignment must never upgrade a conflict to a confirmed path.
        let graph = if selection.snapshot.is_some() {
            let snap = &out.snapshots[0];
            crate::topology::derive(
                if snap.origin.is_nil() {
                    p.id
                } else {
                    snap.origin
                },
                &snap.register,
                &snap.local,
                snap.cutoff,
            )
        } else {
            crate::topology::derive(p.id, &p.data, &Local::default(), now())
        };
        let anon = remap_anon(out, &graph);
        validate(&anon, true)?;
        return Ok((anon, Purpose::Anonymous));
    }
    if !full {
        retain_protection(&mut out, p);
    }
    validate(&out, true)?;
    Ok((
        out,
        if full {
            Purpose::Project
        } else {
            Purpose::Selection
        },
    ))
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Difference {
    pub new: Ids,
    pub same: Ids,
    pub conflicting: Ids,
    pub rejected: Ids,
    pub missing: Ids,
    pub warnings: Vec<String>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Resolution {
    #[default]
    Keep,
    Incoming,
    Revision,
}
impl Difference {
    fn inspect<T: PartialEq>(&mut self, local: &IdMap<T>, incoming: &IdMap<T>) {
        for (&id, value) in incoming {
            match local.get(&id) {
                None => {
                    self.new.insert(id);
                }
                Some(v) if v == value => {
                    self.same.insert(id);
                }
                _ => {
                    self.conflicting.insert(id);
                }
            }
        }
        self.missing
            .extend(local.keys().filter(|k| !incoming.contains_key(*k)).copied());
    }
    pub fn between(local: &Project, incoming: &Project) -> Self {
        let mut d = Self::default();
        d.inspect(&local.data.assets, &incoming.data.assets);
        d.inspect(&local.data.records, &incoming.data.records);
        d.inspect(&local.data.files, &incoming.data.files);
        d.inspect(&local.data.sources, &incoming.data.sources);
        // A conflict previously resolved with "Use incoming" has a newer
        // local revision counter. Compare actual content, including author
        // and time, so a later operator edit still requires a decision.
        let matches: Vec<_> = d
            .conflicting
            .iter()
            .copied()
            .filter(|id| {
                if let (Some(a), Some(b)) =
                    (local.data.assets.get(id), incoming.data.assets.get(id))
                {
                    let mut normalized = b.clone();
                    normalized.rev = a.rev;
                    return b.rev <= a.rev && normalized == *a;
                }
                if let (Some(a), Some(b)) =
                    (local.data.records.get(id), incoming.data.records.get(id))
                {
                    let mut normalized = b.clone();
                    normalized.revision = a.revision;
                    return b.revision <= a.revision && normalized == *a;
                }
                false
            })
            .collect();
        for id in matches {
            d.conflicting.remove(&id);
            d.same.insert(id);
        }
        for s in &incoming.snapshots {
            match local.snapshots.iter().find(|n| n.id == s.id) {
                Some(n) if n == s => {
                    d.same.insert(s.id);
                }
                Some(n) if n.approved => {
                    d.rejected.insert(s.id);
                    d.warnings
                        .push("Zatwierdzona migawka pozostanie bez zmian.".into());
                }
                Some(_) => {
                    d.conflicting.insert(s.id);
                }
                None => {
                    d.new.insert(s.id);
                }
            }
        }
        for s in &incoming.reports {
            match local.reports.iter().find(|n| n.id == s.id) {
                Some(n) if n == s => {
                    d.same.insert(s.id);
                }
                Some(_) => {
                    d.rejected.insert(s.id);
                    d.warnings
                        .push("Zachowano istniejący oryginał dokumentu.".into());
                }
                None => {
                    d.new.insert(s.id);
                }
            }
        }
        if local.id != incoming.id {
            d.warnings
                .push("Inny identyfikator projektu. Adresy nie są kryterium scalania.".into())
        }
        if incoming.data.files.values().any(|f| !f.external.is_empty()) {
            d.warnings
                .push("Sprawdź odnośniki do zewnętrznych repozytoriów.".into())
        }
        d
    }
}
pub fn merge(
    local: &Project,
    other: &Project,
    policy: Resolution,
) -> Result<(Project, Difference)> {
    validate(other, true)?;
    let mut diff = Difference::between(local, other);
    let mut out = local.clone();
    let fingerprint = hash(serde_json::to_vec(other)?);
    let merge_id = stable(local.id, &format!("merge-{fingerprint}-{policy:?}"));
    let prior = local
        .history
        .iter()
        .rev()
        .find(|s| s.target == merge_id && s.operation == "merge");
    if prior.is_some_and(|s| s.revision == local.revision) {
        diff.same.append(&mut diff.conflicting);
        diff.warnings
            .push("Ten pakiet już uwzględniono. Projekt pozostanie bez zmian.".into());
        return Ok((out, diff));
    }
    let branch = stable(merge_id, "rev");
    if policy == Resolution::Revision
        && diff.conflicting.iter().any(|id| {
            other.data.assets.contains_key(id)
                || other.data.records.contains_key(id)
                || other.data.files.contains_key(id)
                || other.data.sources.contains_key(id)
        })
        && !out.snapshots.iter().any(|s| s.id == branch)
    {
        out.snapshots.push(Arc::new(Snapshot {
            origin: other.id,
            site: other.site.clone(),
            id: branch,
            number: out.next_snapshot_number(),
            at: now(),
            cutoff: other.changed,
            author: other.author.clone(),
            register: other.data.clone(),
            map: other.map.clone(),
            incomplete: true,
            versions: fields([("source", "import")]),
            ..Default::default()
        }));
    }
    for (&id, v) in &other.data.assets {
        if diff.new.contains(&id) {
            out.reg().assets.insert(id, v.clone());
        } else if diff.conflicting.contains(&id) && policy == Resolution::Incoming {
            let mut copy = v.clone();
            copy.rev = copy.rev.max(local.data.assets[&id].rev) + 1;
            out.stamp("merge-asset", id);
            out.reg().assets.insert(id, copy);
        }
    }
    for (&id, v) in &other.data.records {
        if diff.new.contains(&id) {
            out.reg().records.insert(id, v.clone());
        } else if diff.conflicting.contains(&id) && policy == Resolution::Incoming {
            let mut copy = v.clone();
            copy.revision = copy.revision.max(local.data.records[&id].revision) + 1;
            out.stamp("merge-record", id);
            out.reg().records.insert(id, copy);
        }
    }
    for (&id, v) in &other.data.files {
        if let Some(old) = local.data.files.get(&id) {
            ensure!(
                old.digest == v.digest && old.external == v.external,
                "Ten sam UUID wskazuje różne dowody. Otwórz pakiet jako osobny projekt."
            );
        }
        if diff.new.contains(&id) || policy == Resolution::Incoming {
            out.reg().files.insert(id, v.clone());
        }
    }
    for (&id, v) in &other.data.sources {
        if diff.new.contains(&id) || policy == Resolution::Incoming {
            out.reg().sources.insert(id, v.clone());
        }
    }
    for (k, v) in &other.data.org {
        if policy == Resolution::Incoming || !out.data.org.contains_key(k) {
            out.reg().org.insert(k.clone(), v.clone());
        }
    }
    for (&id, xy) in &other.map.pins {
        if policy == Resolution::Incoming || !out.map.pins.contains_key(&id) {
            out.map.pins.insert(id, *xy);
        }
    }
    for (&id, text) in &other.map.notes {
        if policy == Resolution::Incoming || !out.map.notes.contains_key(&id) {
            out.map.notes.insert(id, text.clone());
        }
    }
    let mut branches = BTreeMap::new();
    for s in &other.snapshots {
        if diff.new.contains(&s.id) {
            out.snapshots.push(s.clone());
        } else if diff.conflicting.contains(&s.id) && policy != Resolution::Keep {
            if policy == Resolution::Incoming && !out.reports.iter().any(|r| r.snapshot == s.id) {
                let existing = out
                    .snapshots
                    .iter_mut()
                    .find(|old| old.id == s.id)
                    .context("Brak lokalnej migawki.")?;
                ensure!(
                    !existing.approved,
                    "Zatwierdzona migawka pozostanie bez zmian."
                );
                *existing = s.clone();
            } else {
                // A published document must still point to its historic
                // register. Assign a new local snapshot ID to the inbound
                // version and retain provenance and original document bytes.
                let target = stable(merge_id, &format!("snapshot/{}", s.id));
                branches.insert(s.id, target);
                if !out.snapshots.iter().any(|a| a.id == target) {
                    let mut revision = s.as_ref().clone();
                    revision.id = target;
                    revision.approved = false;
                    revision.number = out.next_snapshot_number();
                    revision
                        .versions
                        .insert("import_snapshot".into(), s.id.to_string());
                    revision
                        .versions
                        .insert("import_number".into(), s.number.to_string());
                    out.snapshots.push(Arc::new(revision));
                }
                diff.warnings.push("Wariant migawki zapisano osobno. Zachowano oryginalne odwołania wcześniejszych publikacji.".into());
            }
        }
    }
    let mut revisions: BTreeSet<_> = out
        .reports
        .iter()
        .map(|r| (r.snapshot, r.kind.clone(), r.revision))
        .collect();
    for r in &other.reports {
        if !diff.new.contains(&r.id) {
            continue;
        }
        let snapshot = branches.get(&r.snapshot).copied().unwrap_or(r.snapshot);
        if diff.rejected.contains(&r.snapshot)
            || diff.conflicting.contains(&r.snapshot) && policy == Resolution::Keep
            || !revisions.insert((snapshot, r.kind.clone(), r.revision))
        {
            diff.new.remove(&r.id);
            diff.rejected.insert(r.id);
            diff.warnings.push(
                "Pominięto dokument powiązany z inną wersją migawki lub istniejącą rewizją.".into(),
            );
        } else {
            let mut imported = r.clone();
            imported.snapshot = snapshot;
            out.reports.push(imported)
        }
    }
    // Never import orphaned bytes from a conflicting/rejected revision.
    let mut needed = BTreeSet::new();
    for reg in std::iter::once(&out.data).chain(out.snapshots.iter().map(|s| &s.register)) {
        needed.extend(
            reg.files
                .values()
                .filter(|a| a.external.is_empty())
                .map(|a| a.digest.clone()),
        );
        needed.extend(reg.org.get("logo").cloned());
    }
    for r in &out.reports {
        needed.extend([r.pdf.clone(), r.model.clone()]);
    }
    needed.extend(out.updates.iter().map(|u| u.digest.clone()));
    for (k, v) in &other.blobs {
        if needed.contains(k) {
            out.blobs.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    let changed = retain_protection(&mut out, local) + retain_protection(&mut out, other);
    if changed > 0 {
        diff.warnings.push(format!(
            "Zachowano mocniejszą ochronę dowodów o tej samej treści ({changed})."
        ));
    }
    let known: BTreeSet<_> = out
        .history
        .iter()
        .map(|s| (s.target, s.time, s.revision))
        .collect();
    out.history.extend(
        other
            .history
            .iter()
            .filter(|s| !known.contains(&(s.target, s.time, s.revision)))
            .cloned(),
    );
    if &out != local || !diff.conflicting.is_empty() && prior.is_none() {
        out.stamp("merge", merge_id);
    }
    validate(&out, true)?;
    Ok((out, diff))
}
pub fn merge_file(
    path: &Path,
    key: &Key,
    expected: u64,
    local: &Project,
    incoming: &Project,
    policy: Resolution,
) -> Result<(Project, Difference, PathBuf)> {
    let (result, diff) = merge(local, incoming, policy)?;
    let parent = path.parent().context("Brak folderu.")?;
    let copy = parent.join("Kopie").join(format!(
        "przed-scaleniem-{}-{}.nexora",
        now(),
        short(Id::new_v4())
    ));
    backup(path, &copy)?;
    save(path, &result, key, Some(expected), Purpose::Project)?;
    Ok((result, diff, copy))
}
pub fn attach(
    p: &mut Project,
    path: &Path,
    description: &str,
    restricted: bool,
    protected: bool,
) -> Result<Id> {
    ensure!(!description.trim().is_empty(), "Podaj opis dowodu.");
    ensure!(
        !restricted || protected,
        "Zastrzeżony załącznik wymaga szyfrowania projektu."
    );
    let ext = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    ensure!(
        matches!(
            ext.as_str(),
            "pdf" | "png" | "jpg" | "jpeg" | "txt" | "docx" | "odt" | "xlsx" | "csv"
        ),
        "Obsługiwane są PDF, obrazy, arkusze i dokumenty tekstowe."
    );
    let data = crate::sources::bounded_read(path, 48 * 1024 * 1024)?;
    ensure!(!data.is_empty(), "Pusty załącznik.");
    let bytes = data.len() as u64;
    let digest = hash(&data);
    let id = stable(p.id, &format!("attachment/{digest}"));
    if let Some(f) = p.data.files.get(&id) {
        ensure!(
            f.digest == digest && f.external.is_empty(),
            "UUID dowodu wskazuje inny plik."
        );
    }
    let restricted = restricted || embedded(p).any(|f| f.restricted && f.digest == digest);
    ensure!(
        !restricted || protected,
        "Zastrzeżony załącznik wymaga szyfrowania projektu."
    );
    if restricted
        && p.data
            .files
            .values()
            .any(|a| a.digest == digest && !a.restricted && a.external.is_empty())
    {
        for item in p
            .reg()
            .files
            .values_mut()
            .filter(|a| a.digest == digest && a.external.is_empty())
        {
            item.restricted = true;
        }
        p.stamp("restrict-attachment", id);
    }
    if p.data.files.contains_key(&id) {
        return Ok(id);
    }
    p.blobs
        .entry(digest.clone())
        .or_insert_with(|| Arc::new(data));
    let entry = Attachment {
        id,
        name: path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into(),
        digest,
        content_type: ext,
        description: description.into(),
        restricted,
        external: String::new(),
        at: now(),
        author: p.author.clone(),
        bytes,
    };
    p.reg().files.insert(id, entry);
    p.stamp("attachment", id);
    Ok(id)
}
pub fn read_attachment(
    p: &Project,
    id: Id,
    project_file: &Path,
    session_key: &Key,
    pass: &str,
) -> Result<Arc<Vec<u8>>> {
    let f = p.data.files.get(&id).context("Brak załącznika.")?;
    if requires_password(p, f) {
        ensure!(
            !pass.is_empty() && session_key.protected(),
            "Wymagana ponowna autoryzacja."
        );
        session_key.verify(pass)?;
        let db = connect(project_file, false)?;
        // A replaced file with the same project UUID must not be a new
        // password verifier for the already loaded evidence.
        let m = head(&db, session_key)?;
        ensure!(m.project == p.id, "Inny projekt.");
    }
    ensure!(
        f.external.is_empty(),
        "Odnośnik zewnętrzny. Sprawdź dostęp w chronionym repozytorium."
    );
    let data = p.blobs.get(&f.digest).context("Brak danych załącznika.")?;
    ensure!(
        hash(data.as_slice()) == f.digest,
        "Suma załącznika jest błędna."
    );
    Ok(data.clone())
}
