//! Ratios are scoped to declared populations. Unknown findings stay in the
//! denominator. Legal obligations are never rolled up into a compliance grade.
use super::perimeter::active_period;
use crate::{catalog, domain::*, topology::Topology};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub const THRESHOLD: u64 = 70;
pub const PROBABILITY: [(&str, &str); 5] = [
    (
        "Wyjątkowe • wymaga kilku niezależnych zdarzeń",
        "Rare • multiple independent events required",
    ),
    (
        "Mało prawdopodobne • istnieje wyjątkowa ścieżka",
        "Unlikely • exceptional scenario",
    ),
    (
        "Możliwe • znany scenariusz i realna ekspozycja",
        "Possible • known scenario and real exposure",
    ),
    (
        "Prawdopodobne • zdarzenie już obserwowane",
        "Likely • event previously observed",
    ),
    (
        "Częste • powtarzalne w ocenianym okresie",
        "Frequent • recurrent in the assessed period",
    ),
];
pub const IMPACT: [(&str, &str); 5] = [
    (
        "Pomijalny • bez wpływu na obsługę i wytwarzanie",
        "Negligible • no service or generation impact",
    ),
    (
        "Mały • lokalna interwencja, bez przerwy w produkcji",
        "Minor • local intervention, production unaffected",
    ),
    (
        "Znaczący • ograniczona utrata sterowania lub wydajności",
        "Moderate • limited loss of control or capacity",
    ),
    (
        "Poważny • przerwa, naruszenie umowy lub szkoda",
        "Major • outage, contractual breach or damage",
    ),
    (
        "Krytyczny • zagrożenie ludzi lub trwała utrata sterowania",
        "Critical • people at risk or lasting loss of control",
    ),
];
pub fn risk_level(score: u8, en: bool) -> &'static str {
    let (pl, eng) = match score {
        1..=4 => ("Niskie", "Low"),
        5..=9 => ("Umiarkowane", "Moderate"),
        10..=16 => ("Wysokie", "High"),
        17..=25 => ("Krytyczne", "Critical"),
        _ => ("Brak danych", "Unknown"),
    };
    if en { eng } else { pl }
}
pub fn risk(r: &Record) -> Option<(u8, u8)> {
    let grade = |k: &str| r.get(k).parse::<u8>().ok().filter(|v| (1..=5).contains(v));
    Some((grade("probability")?, grade("impact")?))
}
pub fn risk_cells(reg: &Register) -> [[usize; 5]; 5] {
    let mut cells = [[0; 5]; 5];
    for (p, s) in reg.rows("risk").filter_map(risk) {
        cells[usize::from(p - 1)][usize::from(s - 1)] += 1;
    }
    cells
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Metric {
    Coverage,
    Freshness,
    Inventory,
    Standard,
    Security,
    Links,
    Risk,
}
impl Metric {
    pub fn title(self, en: bool) -> &'static str {
        let (a, b) = match self {
            Self::Coverage => ("Pokrycie dowodami", "Evidence coverage"),
            Self::Freshness => ("Aktualność przeglądu", "Review freshness"),
            Self::Inventory => ("Kompletność rejestru", "Inventory completeness"),
            Self::Standard => ("Zgodność ze wzorcem", "Baseline alignment"),
            Self::Security => ("Wynik zabezpieczeń", "Security controls"),
            Self::Links => ("Połączenia potwierdzone", "Confirmed physical links"),
            Self::Risk => ("Maksymalne ryzyko", "Maximum risk"),
        };
        if en { b } else { a }
    }
    pub fn route(self) -> &'static str {
        match self {
            Self::Inventory | Self::Freshness => "assets",
            Self::Links => "cable",
            Self::Risk => "risk",
            _ => "finding",
        }
    }
    pub fn rule(self, en: bool) -> &'static str {
        let (a, b) = match self {
            Self::Coverage => (
                "Rozstrzygnięte / stosowalne pozycje przeglądu. PASS, FAIL i PARTIAL mają ocenę.",
                "Reviewed / applicable findings. PASS, FAIL and PARTIAL are evaluated.",
            ),
            Self::Freshness => (
                "Ważne zatwierdzone daty przeglądu / oczekiwane aktywa.",
                "Valid, approved reviews / expected assets.",
            ),
            Self::Inventory => (
                "Zatwierdzone identyfikator, nazwa, rola, miejsce i właściciel / oczekiwane aktywa.",
                "Approved ID, name, role, location and owner / expected assets.",
            ),
            Self::Standard => (
                "PASS / wszystkie stosowalne pozycje wzorca organizacji.",
                "PASS / all applicable internal baseline checks.",
            ),
            Self::Security => (
                "PASS / stosowalne kontrole brzegowe i praktyki techniczne. Bez oceny prawnej.",
                "PASS / applicable perimeter checks and technical practices. No legal opinion.",
            ),
            Self::Links => (
                "Jednoznaczne, różne kable z potwierdzeniem / liczba oczekiwana.",
                "Distinct field-confirmed cables / expected links.",
            ),
            Self::Risk => (
                "Najwyższy zatwierdzony iloczyn P × S wśród udokumentowanych scenariuszy.",
                "Largest approved probability × impact across documented scenarios.",
            ),
        };
        if en { b } else { a }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Measure {
    pub metric: Metric,
    pub numerator: u64,
    pub assessed: u64,
    pub total: Option<u64>,
    pub value: Option<u64>,
    pub missing: u64,
    pub inconsistent: bool,
}
impl Measure {
    fn new(metric: Metric, n: u64, assessed: u64, total: Option<u64>, inconsistent: bool) -> Self {
        let total = total.filter(|n| *n > 0);
        let inconsistent = inconsistent || total.is_some_and(|t| assessed > t);
        let value = total
            .filter(|t| !inconsistent && assessed.saturating_mul(100) >= THRESHOLD * t)
            .map(|t| {
                if metric == Metric::Risk {
                    n
                } else {
                    n * 100 / t
                }
            });
        Self {
            metric,
            numerator: n,
            assessed,
            total,
            value,
            missing: total.unwrap_or_default().saturating_sub(assessed),
            inconsistent,
        }
    }
    pub fn display(&self, en: bool) -> String {
        match self.value {
            Some(v) if self.metric == Metric::Risk => format!("{v} / 25"),
            Some(v) => format!("{v}%"),
            None => if en {
                "Insufficient evidence"
            } else {
                "Brak podstaw do oceny"
            }
            .into(),
        }
    }
    pub fn detail(&self, en: bool) -> String {
        let all = self
            .total
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".into());
        let info = if self.inconsistent {
            if en {
                "Conflicting population"
            } else {
                "Sprzeczne dane o zakresie"
            }
        } else if self.total.is_none() {
            if en {
                "No approved denominator"
            } else {
                "Brak potwierdzonego mianownika"
            }
        } else if self.value.is_none() {
            if en {
                "Coverage below 70%"
            } else {
                "Pokrycie poniżej 70%"
            }
        } else if en {
            "Coverage at least 70%"
        } else {
            "Pokrycie co najmniej 70%"
        };
        if en {
            format!(
                "{info} • assessed {} / {all} • missing {}. {}",
                self.assessed,
                if self.total.is_some() {
                    self.missing.to_string()
                } else {
                    "?".into()
                },
                self.metric.rule(true)
            )
        } else {
            format!(
                "{info} • oceniono {} / {all} • braki {}. {}",
                self.assessed,
                if self.total.is_some() {
                    self.missing.to_string()
                } else {
                    "?".into()
                },
                self.metric.rule(false)
            )
        }
    }
}
fn basis(reg: &Register, at: Time) -> (Option<&Record>, bool) {
    let mut scopes = reg.rows("coverage").filter(|r| {
        r.approved
            && r.at <= at
            && active_period(r, at)
            && [
                "scope",
                "evidence",
                "owner",
                "approver",
                "valid_from",
                "valid_to",
            ]
            .iter()
            .all(|k| !r.get(k).trim().is_empty())
    });
    let first = scopes.next();
    (first, scopes.next().is_some())
}
pub fn needed(a: &Asset) -> Vec<&'static str> {
    let mut list = vec!["name", "role", "owner"];
    list.push(
        if !a.value("tag").is_empty() && a.approved.contains("tag") {
            "tag"
        } else {
            "asset_id"
        },
    );
    list.push(
        if !a.value("site").is_empty() && a.approved.contains("site") {
            "site"
        } else {
            "location"
        },
    );
    let conflicts = a.conflicts();
    list.retain(|k| {
        a.value(k).trim().is_empty() || !a.approved.contains(*k) || conflicts.contains(k)
    });
    list
}
pub fn measures(reg: &Register, g: &Topology, at: Time) -> Vec<Measure> {
    let (base, invalid) = basis(reg, at);
    let expected = |k: &str| {
        base.and_then(|r| r.get(k).parse::<u64>().ok())
            .filter(|n| *n <= 1_000_000)
    };
    let valid_days = expected("freshness_days").filter(|n| (1..=3650).contains(n));
    let (mut current, mut complete, mut registered, mut dated) = (0, 0, 0, 0);
    let mut ids = BTreeSet::new();
    let mut duplicate = false;
    for a in reg
        .assets
        .values()
        .filter(|a| matches!(a.lifecycle.as_str(), "current" | "built" | "accepted"))
    {
        registered += 1;
        if needed(a).is_empty() {
            complete += 1;
            let k = if a.approved.contains("asset_id") && !a.value("asset_id").is_empty() {
                "asset_id"
            } else {
                "tag"
            };
            duplicate |= !ids.insert((&a.domain, k, a.value(k)));
        }
        if a.approved.contains("reviewed")
            && let Some(review) = catalog::date(a.value("reviewed")).filter(|t| *t <= at)
        {
            dated += 1;
            if valid_days.is_some_and(|n| at.abs_diff(review) < 86_400_000 * n) {
                current += 1
            }
        }
    }
    let count = expected("expected_assets");
    let bad = duplicate || invalid || count.is_some_and(|d| registered > d);
    let completeness = Measure::new(Metric::Inventory, complete, complete, count, bad);
    let freshness = Measure::new(
        Metric::Freshness,
        current,
        dated,
        if valid_days.is_some() { count } else { None },
        bad,
    );
    let cables = g
        .links
        .iter()
        .filter(|l| l.is_cable() && !l.port_a.is_empty() && !l.port_b.is_empty())
        .map(|l| {
            let a = (l.a, &l.port_a);
            let b = (l.b, &l.port_b);
            (&l.domain, a.min(b), a.max(b))
        })
        .collect::<BTreeSet<_>>()
        .len() as u64;
    let links = Measure::new(
        Metric::Links,
        cables,
        cables,
        expected("expected_links"),
        invalid,
    );
    let mut highest = 0;
    let mut evaluated = 0;
    let mut scenarios = 0;
    for r in reg
        .rows("risk")
        .filter(|r| !matches!(r.get("state"), "closed" | "retired"))
    {
        scenarios += 1;
        if r.approved
            && catalog::evidence_reference(reg, r)
            && !r.get("owner").is_empty()
            && let Some((p, s)) = risk(r)
        {
            highest = highest.max(u64::from(p * s));
            evaluated += 1
        }
    }
    let expected_risks = expected("expected_risks");
    let risk = Measure::new(
        Metric::Risk,
        highest,
        evaluated,
        expected_risks,
        invalid || expected_risks.is_some_and(|t| t < scenarios),
    );
    let verdicts = |key: Metric| {
        let (mut total, mut pass, mut assessed) = (0, 0, 0);
        for f in reg
            .rows("finding")
            .filter(|r| r.get("result") != "NOT_APPLICABLE")
        {
            if match key {
                Metric::Security => !matches!(f.get("group"), "router" | "guidance"),
                Metric::Standard => f.get("group") != "standard",
                _ => false,
            } {
                continue;
            }
            total += 1;
            if f.get("result") == "PASS" {
                pass += 1
            }
            if matches!(f.get("result"), "PASS" | "FAIL" | "PARTIAL") {
                assessed += 1
            }
        }
        Measure::new(
            key,
            if key == Metric::Coverage {
                assessed
            } else {
                pass
            },
            assessed,
            Some(total),
            false,
        )
    };
    vec![
        verdicts(Metric::Coverage),
        freshness,
        completeness,
        verdicts(Metric::Standard),
        verdicts(Metric::Security),
        links,
        risk,
    ]
}

#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Gap {
    pub target: Id,
    pub asset: Option<Id>,
    pub title: String,
    pub owner: String,
    pub site: String,
    pub service: String,
    pub rule: String,
    pub request: String,
    pub reason: String,
    pub due: String,
}
impl Gap {
    pub fn task(&self, reg: &Register) -> Record {
        let base = self
            .asset
            .and_then(|id| reg.asset(id))
            .map_or("review", |a| &a.domain);
        let mut r = Record::new(
            "task",
            base,
            fields([
                ("name", &self.title),
                ("owner", &self.owner),
                (
                    "due",
                    if catalog::date(&self.due).is_some() {
                        &self.due
                    } else {
                        ""
                    },
                ),
                ("action", &self.request),
                ("note", &self.reason),
                (
                    "retest",
                    "Dołącz potwierdzenie, uruchom ponowną ocenę i sprawdź wynik.",
                ),
                ("state", "todo"),
                ("rule", &self.rule),
            ]),
        );
        if reg.records.contains_key(&self.target) || reg.assets.contains_key(&self.target) {
            r.refs.insert(self.target);
        }
        r.asset = self.asset;
        r
    }
}
pub fn gaps(reg: &Register, at: Time, en: bool) -> Vec<Gap> {
    let mut out = Vec::new();
    let mut sites = BTreeMap::new();
    let om = if en {
        "Operations / asset owner"
    } else {
        "O&M / właściciel aktywa"
    };
    for a in reg
        .assets
        .values()
        .filter(|a| !matches!(a.lifecycle.as_str(), "retired" | "planned"))
    {
        let site = if a.value("site").is_empty() {
            a.domain.as_str()
        } else {
            a.value("site")
        };
        sites.insert(a.id, (site, a.value("service")));
        let who = if a.value("owner").is_empty() {
            om
        } else {
            a.value("owner")
        };
        let mut absent = needed(a);
        for f in ["warranty", "eos", "eol"] {
            if catalog::date(a.value(f)).is_some_and(|d| d <= at)
                && a.value("support_source").is_empty()
            {
                absent.push("support_source");
                break;
            }
        }
        for k in ["availability", "production", "safety"] {
            if a.value(k).is_empty() {
                absent.push(k)
            }
        }
        let conflicts = a.conflicts();
        if absent.is_empty() && conflicts.is_empty() {
            continue;
        }
        let names = |items: Vec<&str>| {
            items
                .iter()
                .map(|k| catalog::label(k, en))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut reason = Vec::new();
        if !absent.is_empty() {
            reason.push(format!(
                "{} • {}",
                if en {
                    "Missing or pending approval"
                } else {
                    "Brak lub oczekuje na zatwierdzenie"
                },
                names(absent)
            ))
        }
        if !conflicts.is_empty() {
            reason.push(format!(
                "{} • {}",
                if en { "Conflict" } else { "Konflikt" },
                names(conflicts)
            ))
        }
        out.push(Gap{target:a.id,asset:Some(a.id),title:a.name().into(),site:site.into(),owner:who.into(),service:a.value("service").into(),rule:"REG.01".into(),reason:reason.join("\n"),
        request:if en{"Obtain the asset register, site label or owner confirmation for the listed fields."}else{"Uzyskaj kartę majątkową, oznaczenie terenowe lub potwierdzenie właściciela dla wskazanych pól."}.into(),..Default::default()})
    }
    for r in reg.records.values() {
        let (rule, request, why) = match r.section.as_str() {
            "finding" if !matches!(r.get("result"), "PASS" | "NOT_APPLICABLE") => {
                (r.get("id"), r.get("required"), r.get("reason"))
            }
            "check"
                if !r.approved
                    || !catalog::evidence_reference(reg, r)
                    || !matches!(r.get("result"), "PASS" | "NOT_APPLICABLE") =>
            {
                ("CHECK", r.get("criterion"), r.get("discrepancy"))
            }
            "exception" if !active_period(r, at) => (
                "EXC",
                r.get("compensating"),
                if en {
                    "Review the exception period."
                } else {
                    "Sprawdź okres wyjątku."
                },
            ),
            "cable"
                if !r.approved
                    || r.get("port_a").is_empty()
                    || r.get("port_b").is_empty()
                    || r.get("checked_on").is_empty()
                    || !catalog::evidence_reference(reg, r) =>
            {
                (
                    "LINK.01",
                    if en {
                        "Identify both devices and port labels, photograph the ends and record the inspection date."
                    } else {
                        "Potwierdź oba urządzenia i porty, dołącz zdjęcia końców i zapisz datę kontroli."
                    },
                    if en {
                        "Cable requires a field check."
                    } else {
                        "Tor wymaga potwierdzenia terenowego."
                    },
                )
            }
            "recovery" if r.get("restored").is_empty() => (
                "BC",
                if en {
                    "Obtain evidence of a restore exercise."
                } else {
                    "Uzyskaj protokół testu odtworzenia."
                },
                r.get("backup_ref"),
            ),
            _ => continue,
        };
        let (site, service) = r
            .asset
            .and_then(|id| sites.get(&id))
            .copied()
            .unwrap_or((&r.domain, r.get("service")));
        let context = r
            .get("entity")
            .parse::<Id>()
            .ok()
            .and_then(|id| reg.records.get(&id))
            .map(|d| d.name())
            .or_else(|| r.asset.and_then(|id| reg.asset(id)).map(Asset::name));
        let title = context.map_or_else(
            || r.name().to_owned(),
            |name| format!("{} • {name}", r.name()),
        );
        out.push(Gap {
            target: r.id,
            asset: r.asset,
            site: site.into(),
            service: service.into(),
            rule: rule.into(),
            title,
            owner: if r.get("owner").is_empty() {
                om
            } else {
                r.get("owner")
            }
            .into(),
            request: if request.is_empty() {
                if en {
                    "Obtain documented acceptance criteria."
                } else {
                    "Uzyskaj udokumentowane kryteria odbioru."
                }
            } else {
                request
            }
            .into(),
            reason: why.into(),
            due: r.get("due").into(),
        });
    }
    out.sort_by(|a, b| {
        (&a.owner, &a.site, &a.rule, &a.title, a.target)
            .cmp(&(&b.owner, &b.site, &b.rule, &b.title, b.target))
    });
    out
}
