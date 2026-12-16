//! Checklist definitions never create sign-offs. An individual instance carries
//! the evidence request separately from the evidence that was eventually attached.
use crate::{catalog, domain::*};
use anyhow::{Context, Result, ensure};
use std::sync::LazyLock;
pub const TYPES: [(&str, &str, &str); 9] = [
    ("pv", "Odbiór PV", "PV acceptance"),
    ("om", "Przejęcie do O&M", "Operations handover"),
    ("lan", "Sieć LAN", "LAN"),
    ("scada", "SCADA", "SCADA"),
    ("monitor", "Monitoring", "Monitoring"),
    ("cctv", "CCTV", "CCTV"),
    ("remote", "Dostęp zdalny", "Remote access"),
    ("upgrade", "Modernizacja", "Upgrade"),
    ("ksc", "Dokumentacja KSC", "KSC documentation"),
];
pub fn title(key: &str, en: bool) -> &str {
    TYPES
        .iter()
        .find(|t| t.0 == key)
        .map(|t| if en { t.2 } else { t.1 })
        .unwrap_or(key)
}
#[derive(Clone, Debug)]
pub struct Item {
    pub id: String,
    pub group: String,
    pub device: String,
    pub action: String,
    pub criterion: String,
    pub required: String,
    pub discrepancy: String,
}
pub static ITEMS: LazyLock<Vec<Item>> = LazyLock::new(|| {
    let mut count = std::collections::BTreeMap::new();
    include_str!("../../assets/checklists.tsv")
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let cells = l.split('\t').collect::<Vec<_>>();
            let n = count.entry(cells[0]).or_insert(0_u32);
            *n += 1;
            Item {
                id: format!("{}.{}", cells[0], n),
                group: cells[0].into(),
                device: cells[1].into(),
                action: cells[2].into(),
                criterion: cells[3].into(),
                required: cells[4].into(),
                discrepancy: cells[5].into(),
            }
        })
        .collect()
});
pub fn items(reg: &Register, group: &str) -> Vec<Item> {
    let mut out: Vec<_> = ITEMS.iter().filter(|i| i.group == group).cloned().collect();
    for r in reg
        .rows("template")
        .filter(|r| r.get("group") == group && r.approved)
    {
        out.push(Item {
            id: r.get("id").into(),
            group: group.into(),
            device: r.get("device").into(),
            action: r.get("action").into(),
            criterion: r.get("criterion").into(),
            required: r.get("required").into(),
            discrepancy: r.get("discrepancy").into(),
        });
    }
    out
}
pub fn add(
    p: &mut Project,
    group: &str,
    domain: &str,
    target: Option<Id>,
    round: &str,
) -> Result<usize> {
    ensure!(
        target.is_none_or(|id| p.data.asset(id).is_some_and(|a| a.domain == domain)),
        "Wybierz aktywo z właściwej domeny."
    );
    ensure!(
        !domain.trim().is_empty() && !round.trim().is_empty(),
        "Podaj domenę i nazwę przeglądu."
    );
    let list = items(&p.data, group);
    ensure!(!list.is_empty(), "Nie znaleziono definicji listy.");
    let mut out = Vec::new();
    for i in list {
        let id = stable(p.id, &format!("check/{domain}/{target:?}/{round}/{}", i.id));
        if p.data.records.contains_key(&id) {
            continue;
        }
        let mut r = Record::new(
            "check",
            domain,
            fields([
                ("id", &i.id),
                ("name", &format!("{} • {}", round, i.device)),
                ("round", round),
                ("group", group),
                ("device", &i.device),
                ("action", &i.action),
                ("criterion", &i.criterion),
                ("required", &i.required),
                ("discrepancy", &i.discrepancy),
                ("result", "UNKNOWN"),
                ("version", "1"),
            ]),
        );
        r.id = id;
        r.asset = target;
        catalog::validate_record(&r)?;
        out.push(r);
    }
    let n = out.len();
    for r in out {
        p.edit_record(r)?;
    }
    Ok(n)
}
pub fn follow_up(p: &mut Project, id: Id, owner: &str, due: &str) -> Result<Id> {
    let check = p
        .data
        .records
        .get(&id)
        .filter(|r| r.section == "check")
        .context("Nie znaleziono sprawdzenia.")?;
    let mut task = Record::new(
        "task",
        &check.domain,
        fields([
            ("name", check.name()),
            ("action", check.get("discrepancy")),
            ("criterion", check.get("criterion")),
            ("retest", check.get("action")),
            ("owner", owner),
            ("due", due),
            ("state", "todo"),
            ("priority", "normal"),
        ]),
    );
    task.asset = check.asset;
    task.refs.insert(id);
    catalog::validate_record(&task)?;
    let id = task.id;
    p.edit_record(task)?;
    Ok(id)
}
pub fn recheck(p: &mut Project, id: Id, round: &str) -> Result<Id> {
    let prev = p
        .data
        .records
        .get(&id)
        .filter(|r| r.section == "check")
        .context("Nie znaleziono sprawdzenia.")?;
    let mut r = Record::new("check", &prev.domain, Fields::new());
    for k in [
        "id",
        "group",
        "device",
        "action",
        "criterion",
        "required",
        "discrepancy",
        "owner",
        "version",
    ] {
        r.data.insert(k.into(), prev.get(k).into());
    }
    r.data.extend(fields([
        ("result", "UNKNOWN"),
        ("round", round),
        ("name", &format!("{} • {}", round, prev.get("device"))),
    ]));
    r.asset = prev.asset;
    r.refs.insert(id);
    let id = r.id;
    catalog::validate_record(&r)?;
    p.edit_record(r)?;
    Ok(id)
}
pub const POLICY_EXAMPLES: [(&str, &str, &str); 4] = [
    (
        "Podwykonawca",
        "Wyłącznie zatwierdzone zasoby LAN",
        "Uzyskaj wykaz urządzeń, usług, dat i decyzję właściciela.",
    ),
    (
        "Centrala",
        "Dostęp do SCADA tylko zatwierdzonym tunelem",
        "Uzyskaj obie strony tunelu i matrycę komunikacji.",
    ),
    (
        "Utrzymanie",
        "Odrębne imienne uprawnienia O&M",
        "Sprawdź zakresy ról, dowody MFA i wycofania.",
    ),
    (
        "Producent",
        "Dostęp na czas zgłoszenia",
        "Sprawdź termin wygaśnięcia i rejestr zgód.",
    ),
];
pub fn propose(p: &mut Project, domain: &str) -> Result<usize> {
    ensure!(!domain.trim().is_empty(), "Wprowadź domenę.");
    let mut count = 0;
    for (i, (name, scope, retest)) in POLICY_EXAMPLES.iter().enumerate() {
        let mut r = Record::new(
            "requirement",
            domain,
            fields([
                ("id", &format!("ORG.{:02}", i + 1)),
                ("version", "1"),
                ("name", name),
                ("scope", scope),
                ("basis", "Propozycja do decyzji właściciela"),
                ("category", "Polityka firmowa"),
                ("test", retest),
                ("retest", retest),
                ("required", retest),
                (
                    "recommendation",
                    "Przygotuj decyzję właściciela i aktualne dowody.",
                ),
            ]),
        );
        r.id = stable(p.id, &format!("example/{domain}/{i}"));
        if !p.data.records.contains_key(&r.id) {
            catalog::validate_record(&r)?;
            p.edit_record(r)?;
            count += 1;
        }
    }
    Ok(count)
}
