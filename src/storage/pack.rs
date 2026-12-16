//! Signed declarative content. Trust comes only from the machine-local list,
//! never from the project, payload, signer name or an embedded key.
use super::*;
use crate::{audit::templates, catalog};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::BTreeSet;

const LIMIT: usize = 4 * 1024 * 1024;
pub const PREFIX: &[u8] = b"NEXORA-PACK\0v1\0";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub format: String,
    pub key: String,
    pub body: String,
    pub signature: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub name: String,
    pub publisher: String,
    pub channel: String,
    pub version: u32,
    pub issued: String,
    pub entries: Vec<Entry>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub kind: String,
    pub id: String,
    pub fields: Fields,
}
#[derive(Clone, Debug)]
pub struct Preview {
    pub data: Payload,
    pub key: String,
    pub fingerprint: String,
    pub digest: String,
    pub trusted: bool,
    pub affected: Vec<(Id, bool)>,
    pub prior: IdMap<Record>,
    pub raw: Arc<Vec<u8>>,
}
pub fn decode_key(s: &str) -> Result<VerifyingKey> {
    let b: [u8; 32] = STANDARD
        .decode(s.trim())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Wymagany 32-bajtowy klucz publiczny Ed25519 w Base64."))?;
    let key = VerifyingKey::from_bytes(&b)
        .map_err(|_| anyhow::anyhow!("Nieprawidłowy klucz publiczny."))?;
    ensure!(!key.is_weak(), "Odrzucono klucz małego rzędu.");
    Ok(key)
}
pub fn fingerprint(raw: &str) -> Result<String> {
    Ok(hash(decode_key(raw)?.as_bytes()))
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 65
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && !id.contains("..")
}
fn allowed(kind: &str) -> Option<&'static str> {
    match kind {
        "rule" => Some("requirement"),
        "catalog" => Some("catalog"),
        "template" => Some("template"),
        "translation" => Some("translation"),
        _ => None,
    }
}
pub fn validate_body(data: &Payload) -> Result<()> {
    validate_at(data, now())
}
fn validate_at(data: &Payload, at: Time) -> Result<()> {
    ensure!(
        valid_id(&data.channel)
            && data.version > 0
            && catalog::date(&data.issued).is_some_and(|t| t <= at),
        "Błędny kanał, wersja lub data pakietu."
    );
    ensure!(
        !data.entries.is_empty() && data.entries.len() <= 4096,
        "Wymagana jest zawartość do 4096 pozycji."
    );
    for s in [&data.name, &data.publisher] {
        ensure!(
            !s.is_empty()
                && s.len() <= 192
                && !s.chars().any(|c| c.is_control()
                    || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
                && !catalog::secret_value(s),
            "Błędny opis publikacji."
        );
    }
    let mut seen = BTreeSet::new();
    for x in &data.entries {
        ensure!(
            valid_id(&x.id) && seen.insert((&x.kind, &x.id)),
            "Błędny lub powtórzony identyfikator elementu."
        );
        let section = allowed(&x.kind)
            .context("Pakiet może zawierać tylko reguły, katalog, etykiety i szablony.")?;
        let fields = if section == "translation" {
            "field pl en"
        } else {
            catalog::group(section).context("Brak słownika.")?.keys
        };
        for (k, v) in &x.fields {
            ensure!(
                !matches!(k.as_str(), "id" | "version" | "entity")
                    && fields.split_whitespace().any(|s| s == k),
                "Niedozwolony klucz w elemencie pakietu."
            );
            ensure!(
                v.len() <= 8192
                    && !v
                        .chars()
                        .any(|c| matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')),
                "Zbyt długi tekst lub znaki zmiany kierunku."
            );
        }
        catalog::validate_fields(&x.fields)?;
        let required = match section {
            "requirement" => {
                "name basis reference category verified valid_from scope applicability required owner review_due test recommendation retest"
            }
            "catalog" => "name role vendor model",
            "translation" => "field pl en",
            "template" => "group device action criterion required discrepancy",
            _ => unreachable!(),
        };
        ensure!(
            required
                .split_whitespace()
                .all(|k| !field(&x.fields, k).trim().is_empty()),
            "Brak wymaganych pól w {}.",
            x.id
        );
        match section {
            "translation" => {
                let name = field(&x.fields, "field");
                ensure!(
                    catalog::safe_key(name)
                        && valid_id(name)
                        && x.fields
                            .values()
                            .all(|s| s.len() <= 120 && !s.contains(['\r', '\n'])),
                    "Błędny klucz lub za długa etykieta."
                );
            }
            "template" => ensure!(
                templates::TYPES
                    .iter()
                    .any(|v| v.0 == field(&x.fields, "group")),
                "Nieznana grupa sprawdzeń."
            ),
            "catalog" => ensure!(
                catalog::role(field(&x.fields, "role")).is_some(),
                "Nieznana rola urządzenia."
            ),
            _ => {}
        }
    }
    Ok(())
}
fn identity(p: Id, d: &Payload, x: &Entry) -> Id {
    stable(p, &format!("update/{}/{}/{}", d.channel, x.kind, x.id))
}
fn unpack(raw: &[u8], at: Time) -> Result<(Payload, String)> {
    ensure!(raw.len() <= LIMIT, "Limit wielkości pakietu wynosi 4 MiB.");
    let file: Envelope = serde_json::from_slice(raw).context("Nieobsługiwany format pakietu.")?;
    ensure!(file.format == "nexora-pack/1", "Nieznana wersja pakietu.");
    let key = decode_key(&file.key)?;
    let signature = Signature::from_slice(&STANDARD.decode(&file.signature)?)
        .map_err(|_| anyhow::anyhow!("Niepoprawna długość podpisu."))?;
    let bytes = STANDARD.decode(&file.body)?;
    key.verify_strict(&[PREFIX, bytes.as_slice()].concat(), &signature)
        .map_err(|_| {
            anyhow::anyhow!("Podpis nieprawidłowy. Plik został zmieniony lub użyto innego klucza.")
        })?;
    let body: Payload =
        serde_json::from_slice(&bytes).context("Odrzucono nieznany typ danych w pakiecie.")?;
    validate_at(&body, at)?;
    Ok((body, STANDARD.encode(key.as_bytes())))
}
pub fn inspect_pack(project: &Project, raw: Arc<Vec<u8>>, trusted: &[String]) -> Result<Preview> {
    let (body, pk) = unpack(&raw, now())?;
    let installed = project
        .updates
        .iter()
        .rev()
        .find(|i| i.channel == body.channel && i.reverted == 0);
    if let Some(active) = installed {
        ensure!(
            body.version > active.release,
            "W projekcie jest już ta lub nowsza wersja."
        );
        ensure!(
            active.key == pk,
            "Kanał ma innego wydawcę. Najpierw zweryfikuj klucz i historię."
        );
    }
    let affected: Vec<_> = body
        .entries
        .iter()
        .map(|x| {
            let id = identity(project.id, &body, x);
            (id, project.data.records.contains_key(&id))
        })
        .collect();
    Ok(Preview {
        data: body,
        key: pk.clone(),
        prior: affected
            .iter()
            .filter_map(|(id, _)| project.data.records.get(id).cloned().map(|r| (*id, r)))
            .collect(),
        fingerprint: fingerprint(&pk)?,
        digest: hash(&*raw),
        trusted: trusted.contains(&pk),
        affected,
        raw,
    })
}
pub fn preview(p: &Project, path: &Path, keys: &[String]) -> Result<Preview> {
    inspect_pack(
        p,
        Arc::new(crate::sources::bounded_read(path, LIMIT as u64)?),
        keys,
    )
}
fn row_hash(r: &Record) -> Result<String> {
    Ok(hash(serde_json::to_vec(r)?))
}
pub fn apply(p: &Project, stage: &Preview, keys: &[String]) -> Result<Project> {
    let confirmed = inspect_pack(p, stage.raw.clone(), keys)?;
    ensure!(
        confirmed.trusted
            && confirmed.digest == stage.digest
            && confirmed.affected == stage.affected
            && confirmed.prior == stage.prior,
        "Ponów podgląd i sprawdź zaufany klucz wydawcy."
    );
    let mut out = p.clone();
    let data = &confirmed.data;
    let mut update = Update {
        id: Id::new_v4(),
        name: data.name.clone(),
        channel: data.channel.clone(),
        release: data.version,
        issued: data.issued.clone(),
        key: confirmed.key.clone(),
        applied: now(),
        author: p.author.clone(),
        digest: confirmed.digest.clone(),
        ..Default::default()
    };
    let domain = format!("pack.{}", data.channel);
    for (item, &(id, _)) in data.entries.iter().zip(&confirmed.affected) {
        let section = allowed(&item.kind).context("Nieznany element.")?;
        let mut record = Record::new(section, &domain, item.fields.clone());
        record.id = id;
        record
            .data
            .insert("id".into(), format!("{}.{}", data.channel, item.id));
        record
            .data
            .insert("version".into(), data.version.to_string());
        record
            .data
            .insert("pack_digest".into(), confirmed.digest.clone());
        // Signing authenticates the publisher only. The operator must review a new rule.
        record.approved = section != "requirement";
        if let Some(old) = p.data.records.get(&id) {
            ensure!(
                old.domain == domain && (old.section == section || old.section == "withdrawn"),
                "Konflikt wpisu pakietu z lokalnym rejestrem."
            );
            update.before.insert(id, old.clone());
            record.revision = old.revision;
        }
        catalog::validate_record(&record)?;
        out.edit_record(record)?;
        update
            .installed
            .insert(id, row_hash(&out.data.records[&id])?);
    }
    out.blobs.insert(confirmed.digest, confirmed.raw);
    out.stamp("update", update.id);
    out.updates.push(update);
    super::validate(&out, true)?;
    Ok(out)
}
fn active_update(p: &Project, id: Id) -> Result<(usize, &Update)> {
    let ix = p
        .updates
        .iter()
        .position(|u| u.id == id && u.reverted == 0)
        .context("Pakiet nie jest aktywny.")?;
    let update = &p.updates[ix];
    ensure!(
        !p.updates
            .iter()
            .skip(ix + 1)
            .any(|x| x.channel == update.channel && x.reverted == 0),
        "Wycofaj najpierw nowszą wersję kanału."
    );
    Ok((ix, update))
}
pub fn rollback_review(p: &Project, id: Id) -> Result<Vec<Id>> {
    let (_, update) = active_update(p, id)?;
    let mut modified = Vec::new();
    for (key, fingerprint) in &update.installed {
        let active = p
            .data
            .records
            .get(key)
            .context("Brakuje elementu pakietu.")?;
        if *fingerprint != row_hash(active)? {
            modified.push(*key)
        }
    }
    Ok(modified)
}
pub fn rollback(p: &Project, id: Id, accept_modified: bool) -> Result<Project> {
    let (ix, update) = active_update(p, id)?;
    let changed = rollback_review(p, id)?;
    ensure!(
        accept_modified || changed.is_empty(),
        "Zmieniono element po zastosowaniu pakietu. Porównaj historię i zatwierdź wycofanie zmian."
    );
    let mut out = p.clone();
    let used: Ids = p
        .data
        .records
        .values()
        .flat_map(|r| r.refs.iter())
        .chain(p.data.assets.values().flat_map(|a| a.links.iter()))
        .copied()
        .collect();
    for key in update.installed.keys() {
        if let Some(old) = update.before.get(key) {
            let mut r = old.clone();
            r.revision = p.data.records[key].revision;
            out.edit_record(r)?;
        } else {
            out.stamp("withdraw-entry", *key);
            if used.contains(key) {
                let mut r = p.data.records[key].clone();
                r.section = "withdrawn".into();
                r.approved = false;
                out.edit_record(r)?;
            } else {
                out.reg().records.remove(key);
            }
        }
    }
    out.updates[ix].reverted = now();
    out.updates[ix].reverted_by = p.author.clone();
    // Reset checksums for the reactivated rows after the revision increment.
    for i in 0..ix {
        if out.updates[i].channel == update.channel && out.updates[i].reverted == 0 {
            for (k, f) in &mut out.updates[i].installed {
                if let Some(prior) = update.before.get(k)
                    && row_hash(prior)? == *f
                    && let Some(r) = out.data.records.get(k)
                    && r.get("pack_digest") == p.updates[i].digest
                {
                    *f = row_hash(r)?;
                }
            }
        }
    }
    out.stamp("withdraw-update", id);
    super::validate(&out, true)?;
    Ok(out)
}
pub fn label<'a>(reg: &'a Register, key: &'a str, en: bool) -> &'a str {
    reg.rows("translation")
        .filter(|r| r.approved && r.get("field") == key)
        .max_by_key(|r| (r.modified, r.id))
        .map(|r| r.get(if en { "en" } else { "pl" }))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| catalog::label(key, en))
}

/// Only present live aliases which match a signed original in this project.
/// A partial import or a locally altered label cannot rename a data field.
/// Never translate action prompts, identifiers or secret inputs through data.
pub fn field_aliases(p: &Project) -> BTreeMap<String, [String; 2]> {
    let mut aliases = BTreeMap::new();
    if p.updates.is_empty() {
        return aliases;
    }
    let mut claimed = Ids::new();
    for u in p.updates.iter().rev().filter(|u| u.reverted == 0) {
        let Some(raw) = p.blobs.get(&u.digest) else {
            continue;
        };
        let Ok((body, pk)) = unpack(raw, u.applied) else {
            continue;
        };
        if pk != u.key
            || body.channel != u.channel
            || body.version != u.release
            || hash(&**raw) != u.digest
        {
            continue;
        }
        for item in body.entries.iter().filter(|e| e.kind == "translation") {
            let id = identity(p.id, &body, item);
            if !claimed.insert(id) {
                continue;
            }
            let Some(r) = p.data.records.get(&id) else {
                continue;
            };
            if !r.approved
                || r.section != "translation"
                || r.get("pack_digest") != u.digest
                || !u.installed.contains_key(&id)
                || item.fields.iter().any(|(k, v)| r.get(k) != v)
            {
                continue;
            }
            let key = r.get("field");
            if key.starts_with('@')
                || matches!(key, "uuid" | "domain" | "ot_approved" | "rule_version")
            {
                continue;
            }
            let pair = || [r.get("pl").to_string(), r.get("en").to_string()];
            aliases.entry(key.to_string()).or_insert_with(pair);
        }
    }
    aliases
}

/// Check the publisher's original payload and its binding to the update
/// history, independently of this computer's current trust list. An editable
/// record may differ from its published state, but a receipt must still
/// reference its signed source and the correct project-scoped IDs.
pub(super) fn validate_history(p: &Project) -> Result<()> {
    let mut ids = Ids::new();
    let mut current = BTreeMap::<&str, (&str, u32)>::new();
    for u in &p.updates {
        ensure!(
            !u.id.is_nil() && ids.insert(u.id) && u.applied > 0,
            "Nieprawidłowy identyfikator lub czas aktualizacji."
        );
        let raw = p
            .blobs
            .get(&u.digest)
            .context("Brak podpisanego oryginału aktualizacji.")?;
        let (body, key) = unpack(raw, u.applied)?;
        ensure!(
            body.name == u.name
                && body.channel == u.channel
                && body.version == u.release
                && body.issued == u.issued
                && key == u.key
                && u.installed.len() == body.entries.len(),
            "Opis aktualizacji jest niezgodny z podpisanym pakietem."
        );
        if u.reverted == 0
            && let Some((pk, version)) = current.insert(&u.channel, (&u.key, u.release))
        {
            ensure!(
                pk == u.key && version < u.release,
                "Niespójna ciągłość wersji albo wydawcy kanału."
            );
        }
        let domain = format!("pack.{}", u.channel);
        ensure!(
            u.before.keys().all(|id| u.installed.contains_key(id)),
            "Nieprawidłowy zakres przywracania aktualizacji."
        );
        for x in &body.entries {
            let id = identity(p.id, &body, x);
            ensure!(
                u.installed
                    .get(&id)
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|v| v.is_ascii_hexdigit())),
                "Brak pozycji aktualizacji lub niepoprawny odcisk wpisu."
            );
            if let Some(r) = u.before.get(&id) {
                ensure!(
                    r.id == id
                        && r.domain == domain
                        && (r.section == "withdrawn"
                            || Some(r.section.as_str()) == allowed(&x.kind)),
                    "Nieprawidłowe powiązanie poprzedniej wersji pozycji."
                );
                catalog::validate_record(r)?;
            }
        }
    }
    Ok(())
}
