//! Auditable import. Parsing, preparing field changes and committing are distinct.
use super::{tables::*, xml};
use crate::{catalog, domain::*, storage::exchange::Resolution};
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mapping {
    pub interfaces: Vec<super::capture::InterfaceKey>,
    pub section: String,
    pub domain: String,
    pub columns: Fields,
    pub separator: Option<u8>,
    pub sheet: String,
    pub observed: Time,
    pub version: String,
    pub asset: Option<Id>,
}
impl Mapping {
    pub fn new(section: &str, domain: &str) -> Self {
        Self {
            section: section.into(),
            domain: domain.trim().into(),
            ..Default::default()
        }
    }
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.domain.is_empty() && self.domain.len() <= 256,
            "Wybierz projekt i domenę obserwacji."
        );
        catalog::validate_field("domain", &self.domain, false)?;
        ensure!(!self.section.is_empty(), "Wybierz typ źródła.");
        if !self.interfaces.is_empty() {
            ensure!(
                matches!(self.section.as_str(), "capture" | "auto") && self.interfaces.len() <= 512,
                "Wybór interfejsów wymaga źródła PCAP / PCAPNG."
            );
            let mut keys = BTreeSet::new();
            for key in &self.interfaces {
                ensure!(
                    key.section > 0
                        && key.interface < 256
                        && keys.insert(key.pair())
                        && !catalog::secret_value(&key.label),
                    "Nieprawidłowy opis interfejsu."
                );
            }
        }
        for (a, b) in &self.columns {
            ensure!(
                catalog::safe_key(a) && (b.is_empty() || catalog::safe_key(b)),
                "Nieprawidłowa nazwa w mapowaniu."
            );
        }
        Ok(())
    }
}
pub fn normalize(k: &str) -> &str {
    match k {
        "ifIndex" => "if_index",
        "ifName" => "if_name",
        "ifAlias" => "if_alias",
        "ifType" => "if_type",
        "ifPhysAddress" => "port_mac",
        "dot1dBasePort" | "dot1dTpFdbPort" | "dot1qTpFdbPort" => "bridge_port",
        "dot1dBasePortIfIndex" => "if_index",
        "dot1qVlanFdbId" | "dot1qFdbId" => "fdb_id",
        "dot1qVlanIndex" => "vlan",
        "dot1dTpFdbAddress" | "dot1qTpFdbAddress" => "mac",
        "dot1dTpFdbStatus" | "dot1qTpFdbStatus" => "state",
        "lldpRemChassisId" => "to",
        "lldpLocChassisId" => "from",
        "lldpRemPortId" => "port_b",
        "lldpLocPortId" => "port_a",
        "lldpLocPortIdSubtype" => "port_a_type",
        "lldpRemPortIdSubtype" => "port_b_type",
        "lldpLocChassisIdSubtype" => "chassis_a_type",
        "lldpRemChassisIdSubtype" => "chassis_b_type",
        "IP" | "IPAddress" | "ip_address" | "ip-address" => "ip",
        "MAC" | "MacAddress" | "mac_address" | "mac-address" => "mac",
        "HostName" | "hostname" | "Nazwa" => "name",
        "UUID" => "uuid",
        "VLAN" => "vlan",
        "VRF" => "vrf",
        "timestamp" => "at",
        _ => k,
    }
}
pub fn map(mut t: Table, m: &Mapping) -> Result<Table> {
    let mut keep = Vec::new();
    for (i, key) in t.keys.iter_mut().enumerate() {
        if let Some(new) = m.columns.get(key) {
            if new.is_empty() {
                continue;
            }
            key.clone_from(new);
        } else if !key.starts_with("field.") {
            *key = normalize(key).to_string();
        }
        keep.push(i);
    }
    if keep.len() < t.keys.len() {
        t.keys = keep.iter().map(|&i| t.keys[i].clone()).collect();
        for row in &mut t.rows {
            *row = keep.iter().map(|&i| std::mem::take(&mut row[i])).collect()
        }
    }
    t.validate()?;
    Ok(t)
}
fn make_table(rows: Vec<Fields>, name: &str) -> Result<Table> {
    let mut keys = BTreeSet::new();
    for row in &rows {
        keys.extend(row.keys().cloned());
        ensure!(keys.len() <= LIMIT_COLS, "Za dużo różnych kolumn.")
    }
    ensure!(
        rows.len() <= LIMIT_ROWS && rows.len() * keys.len() <= LIMIT_CELLS,
        "Zbyt wiele wierszy lub kolumn."
    );
    let keys: Vec<_> = keys.into_iter().collect();
    let mut out = Table {
        name: name.into(),
        keys,
        rows: Vec::new(),
    };
    for mut r in rows {
        out.rows.push(
            out.keys
                .iter()
                .map(|k| r.remove(k).unwrap_or_default())
                .collect(),
        );
    }
    out.validate()?;
    Ok(out)
}
pub fn read_json(input: &[u8]) -> Result<Table> {
    use serde_json::Value;
    ensure!(input.len() <= 48 * 1024 * 1024, "Limit JSON wynosi 48 MiB.");
    let root: Value =
        serde_json::from_slice(input.strip_prefix(&[239, 187, 191]).unwrap_or(input))?;
    let data = ["rows", "result", "hosts", "data", "records"]
        .iter()
        .find_map(|k| root.get(k).filter(|v| v.is_array()))
        .unwrap_or(&root);
    let rows = data.as_array().context("Wymagana tablica rekordów JSON.")?;
    ensure!(rows.len() <= LIMIT_ROWS, "Za dużo rekordów w JSON.");
    let mut out = Vec::with_capacity(rows.len());
    let scalar = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        _ => v.to_string(),
    };
    for row in rows {
        let mut fields = Fields::new();
        for (k, v) in row
            .as_object()
            .context("Element powinien być obiektem JSON.")?
        {
            match v {
                Value::Array(vs) if vs.iter().all(|i| !i.is_array() && !i.is_object()) => {
                    fields.insert(
                        k.clone(),
                        vs.iter().map(scalar).collect::<Vec<_>>().join("; "),
                    );
                }
                Value::Object(_) | Value::Array(_) => {
                    bail!("Nieobsługiwana zagnieżdżona kolumna. Przygotuj płaską tabelę JSON.")
                }
                _ => {
                    fields.insert(k.to_owned(), scalar(v));
                }
            }
            ensure!(fields.len() <= LIMIT_COLS, "Zbyt szeroki rekord JSON.");
        }
        out.push(fields);
    }
    make_table(out, "JSON")
}
pub fn read_xml(input: &[u8]) -> Result<Table> {
    let mut r = Reader::from_reader(input);
    r.config_mut().expand_empty_elements = true;
    let mut rows = Vec::new();
    let mut row = Fields::new();
    let mut stack = Vec::new();
    let mut value = String::new();
    let mut root = false;
    let begin = Instant::now();
    loop {
        match r.read_event()? {
            Event::DocType(_) => bail!("Deklaracja DTD nie jest obsługiwana dla tabeli."),
            Event::Start(s) => {
                let tag = s.local_name().as_ref().to_string();
                match stack.len() {
                    0 => {
                        ensure!(!root, "Wiele korzeni w XML.");
                        root = true;
                    }
                    1 => {
                        ensure!(
                            rows.len() < LIMIT_ROWS && begin.elapsed() < Duration::from_secs(30),
                            "Limit XML."
                        );
                        row = xml::attrs(&s)?;
                    }
                    2 => {
                        ensure!(
                            row.len() < LIMIT_COLS
                                && !row.contains_key(&tag)
                                && s.attributes().next().is_none(),
                            "Każde pole XML musi mieć niepowtarzalną nazwę i prostą wartość."
                        );
                        value.clear();
                    }
                    _ => bail!("Tabela XML wymaga elementów rekordów, a w nich płaskich pól."),
                }
                stack.push(tag);
            }
            Event::End(_) => {
                let tag = stack.pop().context("Nieprawidłowy koniec XML.")?;
                if stack.len() == 2 {
                    row.insert(tag, std::mem::take(&mut value));
                } else if stack.len() == 1 {
                    rows.push(std::mem::take(&mut row));
                }
            }
            Event::Text(t) if stack.len() == 3 => value.push_str(t.as_ref()),
            Event::CData(t) if stack.len() == 3 => value.push_str(t.as_ref()),
            Event::Text(t) => ensure!(
                t.as_ref().trim().is_empty(),
                "Nieoczekiwany tekst między rekordami XML."
            ),
            Event::GeneralRef(t) if stack.len() == 3 => value.push(match t.as_ref() {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "apos" => '\'',
                "quot" => '"',
                _ => bail!("Niedozwolona encja XML."),
            }),
            Event::GeneralRef(_) => bail!("Niedozwolona encja XML."),
            Event::Eof => {
                ensure!(root && stack.is_empty(), "Niepełny XML.");
                break;
            }
            _ => {}
        }
        ensure!(value.len() <= 128000, "Za długie pole w XML.");
    }
    make_table(rows, "XML")
}
pub fn raw_table(name: &str, bytes: &[u8], m: &Mapping) -> Result<Table> {
    ensure!(bytes.len() as u64 <= super::MAX_FILE, "Za duży plik.");
    let t = match extension(name).as_str() {
        "xlsx" => read_xlsx(bytes, (!m.sheet.is_empty()).then_some(m.sheet.as_str()))?,
        "csv" | "tsv" | "txt" => read_csv(bytes, m.separator)?,
        "json" => read_json(bytes)?,
        "xml" => read_xml(bytes)?,
        _ => bail!("Wybierz CSV, JSON, XML, XLSX, TSV lub TXT."),
    };
    Ok(t)
}
pub fn read_table(name: &str, bytes: &[u8], m: &Mapping) -> Result<Table> {
    map(raw_table(name, bytes, m)?, m)
}
pub fn extension(name: &str) -> String {
    Path::new(name)
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase()
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delta {
    pub id: Id,
    pub name: String,
    pub field: String,
    pub before: String,
    pub after: String,
    pub conflict: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Preview {
    pub new: Ids,
    pub updated: Ids,
    pub conflicts: Ids,
    pub unchanged: Ids,
    pub missing: Ids,
    pub rejected: Vec<String>,
    pub changes: Vec<Delta>,
    pub duplicate: bool,
}
impl Preview {
    fn push(&mut self, id: Id, name: &str, key: &str, before: &str, after: &str, conflict: bool) {
        if self.changes.len() < 1000 {
            self.changes.push(Delta {
                id,
                name: clip(name, 100),
                field: key.to_string(),
                before: clip(before, 512),
                after: clip(after, 512),
                conflict,
            });
        }
    }
}
#[derive(Clone, Debug)]
pub struct Import {
    pub project: Id,
    pub revision: u64,
    pub source: Source,
    pub assets: Vec<Asset>,
    pub records: Vec<Record>,
    pub preview: Preview,
}
impl Import {
    pub fn new(p: &Project, source: Source) -> Self {
        let duplicate = p.data.sources.contains_key(&source.id);
        Self {
            project: p.id,
            revision: p.revision,
            source,
            assets: Vec::new(),
            records: Vec::new(),
            preview: Preview {
                duplicate,
                ..Default::default()
            },
        }
    }
    // Identify a repeat decision by the exact input and the versions of the
    // conflicting rows, independently of unrelated project edits or snapshots.
    fn revision_basis(&self, p: &Project) -> Result<String> {
        let mut keys = Vec::with_capacity(self.preview.conflicts.len());
        for id in &self.preview.conflicts {
            let row = (p.data.assets.get(id), p.data.records.get(id));
            keys.push((*id, hash(serde_json::to_vec(&row)?)));
        }
        Ok(hash(serde_json::to_vec(&(self.source.id, keys))?))
    }
    pub fn apply(&self, p: &Project, choice: Resolution) -> Result<Project> {
        ensure!(
            p.id == self.project && p.revision == self.revision,
            "Zmieniono projekt. Ponów podgląd importu."
        );
        if self.preview.duplicate {
            return Ok(p.clone());
        }
        ensure!(
            self.preview.rejected.is_empty(),
            "Kwarantanna danych. Popraw wiersze i ponów import bez częściowego zapisu."
        );
        let mut out = p.clone();
        if self.source.kind == "Nmap XML" {
            for host in &self.source.hosts {
                ensure!(
                    !p.data.assets.contains_key(&host.id),
                    "Istnieje inne aktywo o tym UUID."
                );
            }
            out.reg().attach_xml(self.source.clone());
        } else {
            let existing = p.data.sources.contains_key(&self.source.id);
            let mut branch_key = None;
            if choice == Resolution::Revision && !self.preview.conflicts.is_empty() {
                let key = self.revision_basis(p)?;
                if !p.snapshots.iter().any(|s| {
                    s.origin == p.id
                        && s.versions.get("import_basis") == Some(&key)
                        && s.register.sources.contains_key(&self.source.id)
                }) {
                    branch_key = Some(key);
                }
            }
            if existing
                && self.preview.new.is_empty()
                && self.preview.updated.is_empty()
                && branch_key.is_none()
                && (choice != Resolution::Incoming || self.preview.conflicts.is_empty())
            {
                return Ok(p.clone());
            }
            if !existing {
                out.reg()
                    .sources
                    .insert(self.source.id, self.source.clone());
            }
            let mut branch = branch_key.as_ref().map(|_| out.clone());
            for a in &self.assets {
                if self.preview.conflicts.contains(&a.id) && choice != Resolution::Incoming {
                    if let Some(ref mut b) = branch {
                        b.edit_asset(a.clone())?;
                    }
                } else {
                    out.edit_asset(a.clone())?;
                }
            }
            for r in &self.records {
                if self.preview.conflicts.contains(&r.id) && choice != Resolution::Incoming {
                    if let Some(ref mut b) = branch {
                        b.edit_record(r.clone())?;
                    }
                } else {
                    out.edit_record(r.clone())?;
                }
            }
            if let (Some(mut branch), Some(key)) = (branch, branch_key) {
                for id in self.preview.new.iter().chain(&self.preview.updated) {
                    if let Some(a) = out.data.asset(*id) {
                        branch.reg().assets.insert(*id, a.clone());
                    }
                    if let Some(r) = out.data.records.get(id) {
                        branch.reg().records.insert(*id, r.clone());
                    }
                }
                out.snapshots.push(Arc::new(Snapshot {
                    site: p.site.clone(),
                    origin: p.id,
                    id: Id::new_v4(),
                    number: out.next_snapshot_number(),
                    at: now(),
                    cutoff: self.source.imported,
                    author: p.author.clone(),
                    register: branch.data,
                    map: p.map.clone(),
                    incomplete: true,
                    versions: fields([("source", "import"), ("import_basis", &key)]),
                    ..Default::default()
                }));
            }
        }
        out.stamp("import", self.source.id);
        crate::storage::validate(&out, true)?;
        Ok(out)
    }
}

fn optional_id(raw: &str) -> Result<Option<Id>> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let id: Id = raw.trim().parse().context("Nieprawidłowy UUID.")?;
    ensure!(!id.is_nil(), "Pusty UUID.");
    Ok(Some(id))
}
fn uuid_set(raw: &str) -> Result<Ids> {
    split(raw)
        .map(|s| s.parse().context("Niepoprawny odsyłacz UUID."))
        .collect()
}
pub fn prepare(
    p: &Project,
    name: &str,
    bytes: &[u8],
    m: &Mapping,
    cancel: impl Fn() -> bool,
) -> Result<Import> {
    m.check()?;
    ensure!(!cancel(), "Anulowano odczyt.");
    catalog::validate_field("name", name, false)?;
    ensure!(!name.contains(['\\', '/']), "Podaj nazwę bez ścieżki.");
    if !m.interfaces.is_empty() {
        ensure!(
            m.section == "capture" || matches!(extension(name).as_str(), "pcap" | "pcapng" | "cap"),
            "Zmień wybór interfejsów dla tego typu pliku."
        );
        let dir = super::capture::Analysis::directory(bytes, &cancel)?;
        ensure!(
            m.interfaces
                .iter()
                .all(|i| dir.iter().any(|(key, _)| key == i)),
            "Interfejs w pliku zniknął lub zmienił opis. Ponownie wybierz zakres w imporcie."
        );
        let ids = m
            .interfaces
            .iter()
            .map(|i| i.pair())
            .collect::<BTreeSet<_>>();
        return super::capture::prepare(p, name, bytes, &m.domain, Some(&ids), cancel);
    }
    if super::config::vendor(&m.section).is_some()
        || m.section == "auto" && extension(name) == "rsc"
    {
        return super::config::prepare(p, name, bytes, m, cancel);
    }
    if m.section == "capture"
        || m.section == "auto" && matches!(extension(name).as_str(), "pcap" | "pcapng" | "cap")
    {
        return super::capture::prepare(p, name, bytes, &m.domain, None, cancel);
    }
    if m.section == "nmap"
        || m.section == "auto"
            && extension(name) == "xml"
            && bytes.windows(8).take(8192).any(|s| s == b"<nmaprun")
    {
        let mut s = Source::new(p.id, &m.domain, name, "Nmap XML", bytes);
        if p.data.sources.contains_key(&s.id) {
            return Ok(Import::new(p, s));
        }
        xml::parse(bytes, &mut s, cancel)?;
        let mut result = Import::new(p, s);
        result
            .preview
            .new
            .extend(result.source.hosts.iter().map(|h| h.id));
        return Ok(result);
    }
    let t = read_table(name, bytes, m)?;
    prepare_table(p, name, bytes, m, &t, cancel)
}
pub fn prepare_table(
    p: &Project,
    name: &str,
    bytes: &[u8],
    m: &Mapping,
    table: &Table,
    cancel: impl Fn() -> bool,
) -> Result<Import> {
    m.check()?;
    table.validate()?;
    ensure!(!table.rows.is_empty(), "Nie znaleziono wierszy danych.");
    let own = table.keys.iter().any(|k| k == "ot_schema");
    let first = table.mapped(0);
    let section = if own {
        field(&first, "ot_section")
    } else if m.section == "auto" {
        "asset"
    } else {
        &m.section
    };
    ensure!(
        section == "asset" || catalog::group(section).is_some(),
        "Wybierz rejestr docelowy."
    );
    ensure!(
        !own || m.section == "auto" || section == m.section,
        "Typ rejestru jest inny niż wskazany."
    );
    let imported_verdict = section == "finding";
    let section = if imported_verdict {
        "external_finding"
    } else {
        section
    };
    ensure!(
        !catalog::computed(section),
        "Wyniki obliczane wymagają analizy w projekcie. Użyj rejestru dowodów."
    );
    let mut source = Source::new(p.id, &m.domain, name, section, bytes);
    if imported_verdict {
        source
            .issues
            .push("Wyniki zewnętrzne pozostają w oddzielnym rejestrze do sprawdzenia.".into())
    }
    if section == "config" {
        source.complete = false;
        source
            .issues
            .push("Tabela ustawień nie potwierdza pełnej konfiguracji.".into());
    }
    source.id = stable(
        source.id,
        &hash(serde_json::to_vec(&(&m.columns, &m.sheet, m.asset))?),
    );
    source.observed = m.observed;
    source.version = if own {
        SCHEMA_ID.into()
    } else {
        m.version.clone()
    };
    source.count = table.rows.len();
    let mut out = Import::new(p, source);
    // A previous decision to keep the local row does not consume an
    // editable document. Compare again. Immutable observations stay idempotent.
    let recheck = out.preview.duplicate;
    if recheck {
        if !own || imported_verdict {
            return Ok(out);
        }
        let original = &p.data.sources[&out.source.id];
        ensure!(
            original.domain == out.source.domain
                && original.kind == out.source.kind
                && original.sha256 == out.source.sha256,
            "Identyfikator źródła wskazuje na inne dane. Sprawdź pochodzenie pliku."
        );
        out.source = original.clone();
        out.preview.duplicate = false;
    }
    let mut seen = Ids::new();
    for i in 0..table.rows.len() {
        if i % 100 == 0 {
            ensure!(!cancel(), "Anulowano import.")
        }
        let row = table.mapped(i);
        let result = (|| -> Result<()> {
            if own {
                ensure!(
                    field(&row, "ot_schema") == SCHEMA_ID
                        && field(&row, "ot_section")
                            == if imported_verdict { "finding" } else { section },
                    "Nieobsługiwana lub mieszana wersja tabeli."
                );
                ensure!(
                    table.keys.iter().any(|k| k == "uuid")
                        && table.keys.iter().any(|k| k == "revision"),
                    "Wymagany UUID i wersja."
                );
            }
            let domain = if own && !field(&row, "domain").is_empty() {
                field(&row, "domain")
            } else {
                &m.domain
            };
            let explicit = optional_id(field(&row, "uuid"))?;
            let id = if imported_verdict {
                stable(out.source.id, &format!("external/{i}"))
            } else {
                explicit.unwrap_or_else(|| stable(out.source.id, &format!("row/{i}")))
            };
            ensure!(seen.insert(id), "Powtórzony UUID w tej samej tabeli.");
            let supplied = if own && explicit.is_some() {
                field(&row, "revision")
                    .parse::<u64>()
                    .context("Brak prawidłowej wersji wiersza.")?
            } else {
                0
            };
            let mut data = data_fields(&row);
            let at = if !field(&row, "at").is_empty() {
                catalog::parse_at(field(&row, "at")).context("Nieprawidłowy czas pomiaru.")?
            } else if own && !field(&row, "ot_time").is_empty() {
                catalog::parse_at(field(&row, "ot_time")).context("Błędna data UTC.")?
            } else {
                m.observed
            };
            out.source.observed = out.source.observed.max(at);
            if imported_verdict && let Some(original) = explicit {
                data.insert("original_id".into(), original.to_string());
            }
            catalog::validate_fields(&data)?;
            if section == "asset" {
                ensure!(
                    !p.data.records.contains_key(&id),
                    "UUID wskazuje na istniejący wpis innego rejestru."
                );
                let existing = p.data.asset(id);
                if let Some(old) = existing {
                    ensure!(
                        old.domain == domain,
                        "UUID w innej domenie. Ustal powiązanie ręcznie."
                    );
                }
                let mut a = existing.cloned().unwrap_or_else(|| Asset {
                    id,
                    domain: domain.into(),
                    lifecycle: if own { "current" } else { "observed" }.into(),
                    ..Default::default()
                });
                let mut conflict = false;
                let mut changed = false;
                if own {
                    if existing.is_none() {
                        a.links = uuid_set(field(&row, "links"))?;
                        a.attachments = uuid_set(field(&row, "ot_attachments"))?;
                    }
                    let state = field(&row, "lifecycle");
                    if !state.is_empty() && state != a.lifecycle {
                        ensure!(
                            catalog::LIFECYCLES.iter().any(|(key, _, _)| *key == state),
                            "Niepoprawny etap cyklu życia."
                        );
                        conflict |= existing.is_some() && (recheck || a.rev != supplied);
                        out.preview
                            .push(id, a.name(), "lifecycle", &a.lifecycle, state, conflict);
                        a.lifecycle = state.into();
                        changed = true;
                    }
                }
                for (k, v) in data {
                    if own {
                        if a.value(&k) == v {
                            continue;
                        }
                        let c = existing.is_some()
                            && (recheck || a.rev != supplied || a.approved.contains(&k));
                        if existing.is_some() {
                            out.preview.push(id, a.name(), &k, a.value(&k), &v, c);
                        }
                        conflict |= c;
                        changed = true;
                        a.approved.remove(&k);
                        a.data.insert(k, v);
                    } else if !v.is_empty() {
                        let mismatch = !a.value(&k).is_empty() && a.value(&k) != v;
                        if existing.is_some() {
                            out.preview
                                .push(id, a.name(), &k, a.value(&k), &v, mismatch);
                        }
                        changed |= a.observe(
                            &k,
                            Evidence {
                                source: out.source.id,
                                at,
                                imported: out.source.imported,
                                domain: domain.into(),
                                strength: Strength::Probable,
                                value: v,
                                actor: section.into(),
                            },
                        );
                    }
                }
                if a.name().is_empty() && !own {
                    let name = ["hostname", "host", "asset_id", "ip", "serial"]
                        .iter()
                        .map(|k| a.value(k))
                        .find(|v| !v.is_empty())
                        .unwrap_or_default()
                        .to_owned();
                    ensure!(
                        !name.is_empty(),
                        "Brak kolumny name lub identyfikatora. Sprawdź mapowanie."
                    );
                    a.observe(
                        "name",
                        Evidence {
                            source: out.source.id,
                            at,
                            imported: out.source.imported,
                            domain: domain.into(),
                            strength: Strength::Unknown,
                            value: name,
                            actor: "table".into(),
                        },
                    );
                }
                catalog::validate_asset(&a)?;
                if existing.is_none() {
                    out.preview.new.insert(id);
                } else if !changed {
                    out.preview.unchanged.insert(id);
                    return Ok(());
                } else if conflict {
                    out.preview.conflicts.insert(id);
                } else {
                    out.preview.updated.insert(id);
                }
                out.assets.push(a);
            } else {
                ensure!(!p.data.assets.contains_key(&id), "UUID wskazuje na aktywo.");
                let existing = p.data.records.get(&id);
                if let Some(old) = existing {
                    ensure!(
                        old.section == section && old.domain == domain,
                        "UUID należy do innej tabeli lub domeny."
                    );
                }
                let mut r = existing.cloned().unwrap_or_else(|| Record {
                    id,
                    section: section.into(),
                    domain: domain.to_owned(),
                    asset: m.asset,
                    at,
                    ..Default::default()
                });
                if existing.is_none() {
                    if let Some(asset) = optional_id(field(&row, "asset_uuid"))? {
                        r.asset = Some(asset);
                    }
                    r.refs = uuid_set(field(&row, "refs"))?;
                }
                let conflict =
                    existing.is_some() && (recheck || !own || r.approved || r.revision != supplied);
                let mut changed = false;
                data.retain(|k, v| r.get(k) != v);
                for (k, v) in data {
                    if existing.is_some() {
                        out.preview.push(id, r.name(), &k, r.get(&k), &v, conflict);
                    }
                    changed = true;
                    r.data.insert(k, v);
                }
                r.approved = false;
                r.source = Some(out.source.id);
                if !own {
                    r.at = at;
                }
                catalog::validate_record(&r)?;
                if existing.is_none() {
                    out.preview.new.insert(id);
                } else if !changed {
                    out.preview.unchanged.insert(id);
                    return Ok(());
                } else if conflict {
                    out.preview.conflicts.insert(id);
                } else {
                    out.preview.updated.insert(id);
                }
                out.records.push(r);
            }
            Ok(())
        })();
        if let Err(e) = result {
            out.preview.rejected.push(format!("Wiersz {} • {e}", i + 1));
        }
        if out.preview.rejected.len() >= 200 {
            out.preview
                .rejected
                .push("Przerwano po 200 błędach.".into());
            break;
        }
    }
    if own {
        let existing: Ids = if section == "asset" {
            p.data.assets.keys().copied().collect()
        } else {
            p.data.rows(section).map(|r| r.id).collect()
        };
        out.preview.missing.extend(existing.difference(&seen));
    }
    if recheck
        && out.preview.rejected.is_empty()
        && out.preview.conflicts.is_empty()
        && out.preview.new.is_empty()
        && out.preview.updated.is_empty()
    {
        out.preview.duplicate = true;
    }
    if out.source.observed == 0 && !own {
        out.source
            .issues
            .push("Brak czasu obserwacji. Pominięto w bieżącej korelacji czasowej.".to_owned());
    }
    Ok(out)
}

pub fn quarantine(p: &mut Project, name: &str, domain: &str, data: &[u8], reason: &str) {
    let mut s = Source::new(p.id, domain, &catalog::safe_text(name), "Kwarantanna", data);
    if p.data.sources.contains_key(&s.id) {
        return;
    }
    s.complete = false;
    s.issues.push(clip(&catalog::safe_text(reason), 256));
    let id = s.id;
    p.reg().sources.insert(id, s);
    p.stamp("quarantine", id)
}

#[derive(Clone, Debug)]
pub struct ReadyFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub modified: std::time::SystemTime,
}
pub fn discover(dir: &Path, cutoff: Time) -> Result<Vec<ReadyFile>> {
    let mut files = vec![];
    ensure!(
        crate::system::check_local_input(dir).is_ok() && dir.is_dir(),
        "Brak folderu lub uprawnień."
    );
    for (n, item) in std::fs::read_dir(dir)?.enumerate() {
        ensure!(
            n < 10_000,
            "Katalog ma ponad 10 000 pozycji. Wskaż mniejszy folder z raportami."
        );
        let item = item?;
        let path = item.path();
        if !item.file_type()?.is_file()
            || !path
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("xml"))
        {
            continue;
        }
        let meta = item.metadata()?;
        let modified = meta.modified()?;
        if modified
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            > cutoff.max(0) as u128
        {
            continue;
        }
        ensure!(
            files.len() < 500,
            "Wybierz mniejszy folder. Limit to 500 raportów."
        );
        files.push(ReadyFile {
            path,
            bytes: meta.len(),
            modified,
        });
    }
    files.sort_by(|x, y| {
        x.modified
            .cmp(&y.modified)
            .then_with(|| x.path.cmp(&y.path))
    });
    Ok(files)
}
pub fn watch(
    p: &mut Project,
    dir: &Path,
    domain: &str,
    cutoff: Time,
    cancel: impl Fn() -> bool,
) -> Result<(usize, usize)> {
    let (ok, bad, _) = watch_files(p, &discover(dir, cutoff)?, domain, cancel)?;
    Ok((ok, bad))
}
/// Return (new reports, skipped, transient errors). A locked or in-progress
/// file should not suppress valid reports or suppress a retry on the next tick.
pub(crate) fn watch_files(
    p: &mut Project,
    items: &[ReadyFile],
    domain: &str,
    cancel: impl Fn() -> bool,
) -> Result<(usize, usize, usize)> {
    let m = Mapping::new("nmap", domain);
    m.check()?;
    let mut temporary = 0;

    let mut ok = 0;
    let mut bad = 0;
    let mut total = 0u64;
    if !items.is_empty() {
        std::thread::sleep(Duration::from_millis(650));
    }
    for f in items {
        ensure!(!cancel(), "Anulowano odczyt folderu.");
        let stable = || {
            f.path
                .metadata()
                .is_ok_and(|m| m.modified().ok() == Some(f.modified) && m.len() == f.bytes)
        };
        if crate::system::check_local_input(&f.path).is_err() || !stable() {
            temporary += 1;
            bad += 1;
            continue;
        }
        if f.bytes > super::MAX_FILE || total.saturating_add(f.bytes) > 512 * 1024 * 1024 {
            bad += 1;
            continue;
        }
        total += f.bytes;
        let name = f.path.file_name().unwrap_or_default().to_string_lossy();
        let Ok(data) = super::bounded_read(&f.path, super::MAX_FILE) else {
            temporary += 1;
            bad += 1;
            continue;
        };
        let data = zeroize::Zeroizing::new(data);
        if !stable() || data.len() as u64 != f.bytes {
            temporary += 1;
            bad += 1;
            continue;
        }
        match prepare(p, &name, &data, &m, &cancel) {
            Ok(plan) if plan.preview.duplicate => {}
            Ok(plan)
                if !plan.source.complete
                    && f.modified.elapsed().is_ok_and(|age| age.as_secs() < 8) =>
            {
                temporary += 1;
                bad += 1;
            }
            Ok(plan) => {
                let id = plan.source.id;
                if plan
                    .source
                    .hosts
                    .iter()
                    .any(|h| p.data.assets.contains_key(&h.id))
                {
                    quarantine(
                        p,
                        &name,
                        domain,
                        &data,
                        "UUID hosta pokrywa się z istniejącym aktywem. Porównaj oryginały.",
                    );
                    bad += 1;
                    continue;
                }
                if p.reg().attach_xml(plan.source) {
                    p.stamp("import", id);
                    ok += 1;
                }
            }
            Err(_) if cancel() => bail!("Anulowano."),
            Err(_) if f.modified.elapsed().is_ok_and(|age| age.as_secs() < 8) => {
                // A report may still contain only a prefix, without a complete host yet.
                temporary += 1;
                bad += 1;
            }
            Err(_) => {
                quarantine(
                    p,
                    &name,
                    domain,
                    &data,
                    "Uszkodzony lub nieobsługiwany raport XML. Sprawdź format i ponów.",
                );
                bad += 1;
            }
        }
    }
    Ok((ok, bad, temporary))
}
