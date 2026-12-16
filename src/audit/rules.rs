//! Evidence review, not certification. A rule record describes an external
//! verification process and identifies the artefacts needed to repeat it.
use super::perimeter::active_period;
use crate::{catalog, domain::*};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
pub const VERIFIED: &str = "2026-12-16";
pub const VERSION: &str = "PL.2026.12.16";
pub const LEGAL: &str = "https://eli.gov.pl/api/acts/DU/2026/20/text/U/D20260020Lj.pdf";
pub const AMENDMENT: &str = "https://eli.gov.pl/api/acts/DU/2026/252/text/T/D20260252L.pdf";
pub const BORDER: &str = "https://www.gov.pl/attachment/728b0c38-85ec-44f2-af95-e9af7a1781d1";
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub code: String,
    pub group: String,
    pub version: String,
    pub basis: String,
    pub reference: String,
    pub category: String,
    pub effective: String,
    pub until: String,
    pub verified: String,
    pub name: String,
    pub fields: String,
    pub required: String,
    pub owner: String,
    pub test: String,
    pub next: String,
    pub retest: String,
    pub scope: String,
    pub applicability: String,
    pub due: String,
}
pub static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    include_str!("../../assets/controls.tsv").lines().map(|line|{
    let a:Vec<_>=line.split('\t').map(str::trim).collect();
    let legal=a[0]=="ksc";let official=a[2].starts_with("MC ");
    let (category,link)=if legal{("Ustawa",if a[1]=="K.38"{AMENDMENT}else{LEGAL})}
     else if official{("Rekomendacja MC",BORDER)}
     else if a[1]=="G.01"{("Poradnik OT • MC / NIST","https://www.gov.pl/web/baza-wiedzy/zabezpieczania-technologii-operacyjnych-ang-operational-technology---ot")}
     else if a[1]=="G.02"{("Zalecenie CERT Polska","https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-sieci/konfiguracja-bezpiecznego-dostepu-administratora/")}
     else{("Dobra praktyka","")};
    let active=if legal{"2026-04-03"}else if official{"2026-07-21"}else{VERIFIED};
    Rule{group:a[0].into(),code:a[1].into(),basis:if legal{format!("UKSC • {}",a[2])}else{a[2].into()},
        reference:if a[3]!="0"{format!("{link}#page={}",a[3])}else if !link.is_empty(){link.into()}else{format!("Wewnętrzny katalog przeglądów • {}",a[1])},
        category:category.into(),version:VERSION.into(),effective:active.into(),until:String::new(),verified:VERIFIED.into(),
        name:a[4].into(),fields:a[5].into(),required:a[6].into(),owner:a[7].into(),
        test:format!("Uzyskaj i zweryfikuj dowód. {}",a[8]),next:format!("{} • uzyskaj dokument i odnotuj decyzję.",a[7]),retest:a[8].into(),
        scope:if legal{"Odrębnie dla podmiotu i usługi"}else if a[0]=="router"{"Urządzenie brzegowe i odpowiedzialność IT"}else{"Eksploatacja systemu"}.into(),
        applicability:if legal{"Ustal obowiązek, właściwe przepisy i terminy"}else{"Zalecenie do oceny przez właściciela"}.into(),
        due:"Według decyzji właściciela".into(),
    }
 }).collect()
});
impl Rule {
    pub fn from_record(r: &Record) -> Self {
        let key = |s: &str| r.get(s).to_string();
        Self {
            group: "standard".into(),
            code: key("id"),
            version: key("version"),
            basis: key("basis"),
            reference: key("reference"),
            category: key("category"),
            effective: key("valid_from"),
            until: key("valid_to"),
            verified: key("verified"),
            name: key("name"),
            fields: key("required_fields"),
            required: key("required"),
            owner: key("owner"),
            test: key("test"),
            next: key("recommendation"),
            retest: key("retest"),
            scope: key("scope"),
            applicability: key("applicability"),
            due: key("review_due"),
        }
    }
    pub fn data(&self) -> Fields {
        fields([
            ("id", &self.code),
            ("group", &self.group),
            ("name", &self.name),
            ("version", &self.version),
            ("basis", &self.basis),
            ("reference", &self.reference),
            ("category", &self.category),
            ("verified", &self.verified),
            ("valid_from", &self.effective),
            ("valid_to", &self.until),
            ("scope", &self.scope),
            ("applicability", &self.applicability),
            ("required_fields", &self.fields),
            ("required", &self.required),
            ("owner", &self.owner),
            ("due", &self.due),
            ("test", &self.test),
            ("recommendation", &self.next),
            ("retest", &self.retest),
        ])
    }
    pub fn valid(&self, at: Time) -> bool {
        let today = day(at);
        [
            &self.name,
            &self.code,
            &self.version,
            &self.basis,
            &self.reference,
            &self.verified,
            &self.required,
            &self.owner,
            &self.test,
            &self.retest,
            &self.next,
            &self.scope,
        ]
        .iter()
        .all(|v| !v.trim().is_empty())
            && catalog::date(&self.verified).is_some()
            && catalog::date(&self.effective).is_some()
            && self.effective <= today
            && self.verified <= today
            && (self.until.is_empty()
                || catalog::date(&self.until).is_some() && self.until >= today)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Partial,
    #[default]
    Unknown,
    Manual,
    Na,
}
impl Verdict {
    pub fn code(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Partial => "PARTIAL",
            Self::Unknown => "UNKNOWN",
            Self::Manual => "MANUAL_REVIEW",
            Self::Na => "NOT_APPLICABLE",
        }
    }
    pub fn of(code: &str) -> Self {
        match code {
            "PASS" => Self::Pass,
            "FAIL" => Self::Fail,
            "PARTIAL" => Self::Partial,
            "MANUAL_REVIEW" => Self::Manual,
            "NOT_APPLICABLE" => Self::Na,
            _ => Self::Unknown,
        }
    }
}
fn filled(r: &Record, keys: &[&str]) -> bool {
    keys.iter().all(|k| !r.get(k).trim().is_empty())
}
fn qualifies(r: &Record, at: Time) -> bool {
    r.approved
        && active_period(r, at)
        && r.at <= at
        && filled(
            r,
            &[
                "entity",
                "service",
                "sector",
                "basis",
                "scope",
                "exclusions",
                "transition",
                "evidence",
                "owner",
                "approver",
            ],
        )
        && r.get("verified") == day(at)
        && catalog::date(r.get("eligibility")).is_some_and(|t| t <= at)
}
fn scope_status<'a>(
    ctx: &EvidenceIndex<'a>,
    entity: Option<Id>,
) -> (Option<&'a Record>, &'static str) {
    let Some(id) = entity else {
        return (None, "Brak podmiotu i udokumentowanej kwalifikacji.");
    };
    let id = id.to_string();
    let mut rows = ctx
        .jurisdictions
        .get(id.as_str())
        .into_iter()
        .flatten()
        .copied();
    let first = rows.next();
    if rows.next().is_some() {
        return (
            None,
            "Kilka kwalifikacji. Rozstrzygnij zakres usług i kryteria oddzielnie.",
        );
    }
    match first.map(|r| r.get("qualification")) {
        Some("key" | "important") => (
            first,
            "Zakres określony decyzją właściciela. Zweryfikuj zastosowanie pozycji.",
        ),
        Some("excluded") => (
            first,
            "Zatwierdzono indywidualne wyłączenie podmiotu. Sprawdź uzasadnienie i datę.",
        ),
        _ => (
            None,
            "Brak zatwierdzonego zakresu z oceną wyłączeń, przejścia i stanu prawa na dzień przeglądu.",
        ),
    }
}
fn valid_evidence(reg: &Register, r: &Record, at: Time) -> bool {
    r.approved
        && filled(
            r,
            &[
                "reason",
                "owner",
                "approver",
                "valid_from",
                "valid_to",
                "verified",
            ],
        )
        && catalog::evidence_reference(reg, r)
        && catalog::date(r.get("verified")).is_some_and(|v| v <= at)
        && r.at <= at
        && active_period(r, at)
}
type Scope<'a> = (&'a str, Option<Id>, &'a str);

/// Evaluation has one immutable register and one cutoff. Index it once so
/// every router only visits its own statements, including for negative cases.
struct EvidenceIndex<'a> {
    reg: &'a Register,
    at: Time,
    jurisdictions: BTreeMap<&'a str, Vec<&'a Record>>,
    config: BTreeMap<Id, Vec<&'a Record>>,
    proofs: BTreeMap<Scope<'a>, Vec<&'a Record>>,
    exceptions: BTreeMap<Scope<'a>, Vec<&'a Record>>,
    custom_domains: BTreeMap<&'a str, &'a str>,
    collisions: BTreeSet<&'a str>,
}
impl<'a> EvidenceIndex<'a> {
    fn new(reg: &'a Register, at: Time) -> Self {
        let mut this = Self {
            reg,
            at,
            jurisdictions: BTreeMap::new(),
            config: BTreeMap::new(),
            proofs: BTreeMap::new(),
            exceptions: BTreeMap::new(),
            custom_domains: BTreeMap::new(),
            collisions: BTreeSet::new(),
        };
        let mut codes = RULES
            .iter()
            .map(|rule| rule.code.as_str())
            .collect::<BTreeSet<_>>();
        for r in reg.records.values() {
            if r.at > at {
                continue;
            }
            match r.section.as_str() {
                "jurisdiction" if qualifies(r, at) => this
                    .jurisdictions
                    .entry(r.get("entity"))
                    .or_default()
                    .push(r),
                "config" if r.source.is_some() && !r.get("vendor").is_empty() => {
                    if let Some(id) = r.asset {
                        this.config.entry(id).or_default().push(r);
                    }
                }
                "evidence" if valid_evidence(reg, r, at) => {
                    this.proofs
                        .entry((r.get("rule"), r.asset, r.get("entity")))
                        .or_default()
                        .push(r);
                }
                "exception" if active_exception(r, at) => {
                    this.exceptions
                        .entry((r.get("rule"), r.asset, r.get("entity")))
                        .or_default()
                        .push(r);
                }
                "requirement" if r.approved && active_period(r, at) => {
                    let code = r.get("id").trim();
                    this.custom_domains.insert(code, r.domain.as_str());
                    if !codes.insert(code) {
                        this.collisions.insert(code);
                    }
                }
                _ => {}
            }
        }
        for rows in this.proofs.values_mut() {
            rows.sort_unstable_by_key(|r| (r.at, r.id));
        }
        for rows in this.config.values_mut() {
            rows.sort_unstable_by_key(|r| {
                (
                    std::cmp::Reverse(r.at),
                    r.source,
                    r.get("line").parse::<u64>().unwrap_or(u64::MAX),
                    r.id,
                )
            });
        }
        this
    }
}
fn active_exception(r: &Record, at: Time) -> bool {
    r.at <= at
        && r.approved
        && active_period(r, at)
        && filled(r, &["reason", "compensating", "approver", "valid_to"])
}
#[derive(Default)]
struct Decision {
    status: Verdict,
    why: String,
    refs: Ids,
    excerpt: String,
    due: String,
    responsible: String,
}
fn review(rule: &Rule, ctx: &EvidenceIndex<'_>, asset: Option<Id>, entity: Option<Id>) -> Decision {
    use Verdict::*;
    let reg = ctx.reg;
    let at = ctx.at;
    let mut d = Decision::default();
    if ctx.collisions.contains(rule.code.trim()) {
        d.status = Manual;
        d.why="Niejednoznaczny identyfikator wymagania. Nadaj unikatowe ID lub rozdziel okresy stosowania.".into();
        return d;
    }
    let mut max_status = Pass;
    if rule.group == "ksc" {
        let (qualification, reason) = scope_status(ctx, entity);
        d.why = reason.to_string();
        if let Some(q) = qualification {
            d.refs.insert(q.id);
            if q.get("qualification") == "excluded" {
                d.status = Na;
                return d;
            }
        } else {
            max_status = Manual
        }
    }
    if !rule.valid(at) {
        d.status = Manual;
        d.why =
            "Brak aktualnego okresu, pełnej definicji lub weryfikacji źródła dla tej daty.".into();
        return d;
    }
    if rule.group == "router" {
        if asset.is_none() {
            d.why =
                "Brak przypisanego routera. Poproś IT o identyfikację urządzenia i jego eksport."
                    .into();
            return d;
        }
        let filtered = asset
            .and_then(|id| ctx.config.get(&id))
            .map_or(&[][..], Vec::as_slice);
        let categories = rule.fields.split_whitespace().collect::<BTreeSet<_>>();
        let subset = filtered
            .iter()
            .filter(|r| {
                categories.contains(r.get("category"))
                    && match rule.code.as_str() {
                        "R.01" => r.get("category") != "firewall" || r.get("scope") == "router-in",
                        "R.16" => {
                            r.get("scope") == "transit"
                                || r.get("section_name").contains("firewall policy")
                        }
                        "R.17" => r.get("scope") == "router-out" || r.get("category") == "route",
                        "R.18" => r.get("category") == "nat" || r.get("scope") == "transit",
                        _ => true,
                    }
            })
            .copied()
            .collect::<Vec<_>>();
        if filtered.is_empty() {
            d.why = format!(
                "Brak przypisanego eksportu. Poproś IT o zanonimizowane ustawienia oraz dowód „{}”.",
                rule.required
            );
            max_status = Unknown;
        } else if subset.is_empty() {
            d.why="W rozpoznanym fragmencie nie znaleziono odpowiedniego ustawienia. Potrzebny dowód od właściciela.".into();
            max_status = Manual;
        } else {
            let mut lines = Vec::new();
            for r in subset.iter().take(6) {
                d.refs.insert(r.id);
                d.refs.extend(r.source);
                lines.push(format!(
                    "{} • wiersz {} • {} • {}",
                    r.get("vendor"),
                    r.get("line"),
                    r.get("scope"),
                    r.get("excerpt")
                ));
            }
            d.excerpt = clip(&lines.join("\n"), 1500);
            d.why = format!(
                "Rozpoznano {} wpisów. Wymaga oceny kompletności, wartości domyślnych i wdrożenia. Bez potwierdzenia osiągalności.",
                subset.len()
            );
            // Router configuration alone cannot grant a positive or negative normative result.
            d.status = Manual;
            if subset.iter().any(|r| {
                r.at == 0
                    || r.get("partial") == "yes"
                    || r.get("version").is_empty()
                    || r.source
                        .and_then(|id| reg.sources.get(&id))
                        .is_none_or(|s| !s.complete)
            }) {
                max_status = Partial;
            }
        }
    }
    let entity_key = entity.map(|id| id.to_string()).unwrap_or_default();
    let key = (rule.code.as_str(), asset, entity_key.as_str());
    let domain = ctx.custom_domains.get(rule.code.trim()).copied();
    let proof = ctx
        .proofs
        .get(&key)
        .into_iter()
        .flatten()
        .copied()
        .filter(|r| {
            if domain.is_some_and(|d| d != r.domain) {
                return false;
            }
            let version = r.get("rule_version");
            if version.is_empty() {
                rule.group != "standard"
            } else {
                version == rule.version
            }
        })
        .collect::<Vec<_>>();
    if let Some(r) = proof.last() {
        d.refs.extend(proof.iter().map(|r| r.id));
        d.due = r.get("valid_to").into();
        d.responsible = r.get("owner").into();
        let assessment = Verdict::of(r.get("result"));
        if proof
            .iter()
            .any(|other| other.get("result") != r.get("result"))
        {
            d.why = "Sprzeczne aktualne oceny. Uzgodnij decyzję i okresy obowiązywania.".into();
            d.status = Manual;
        } else if max_status != Pass && matches!(assessment, Pass | Na) {
            d.status = max_status;
            d.why.push_str(
                " Istnieje decyzja, ale materiał lub zakres nie wystarcza do wyniku pozytywnego.",
            );
        } else if max_status == Manual && rule.group == "ksc" {
            d.status = Manual;
        } else {
            d.status = assessment;
            d.why = if rule.group == "ksc" {
                "Odnotowano decyzję recenzenta oraz powiązanie z dowodem. Uzasadnienie w chronionym rejestrze.".into()
            } else {
                format!(
                    "Decyzja recenzenta • {}",
                    catalog::safe_text(r.get("reason"))
                )
            };
        }
    } else {
        if d.why.is_empty() && ctx.proofs.contains_key(&key) {
            d.why="Dostępny dowód dotyczy innej domeny albo niewłaściwej wersji reguły. Zweryfikuj zakres i wersję przed oceną.".into();
        }
        if d.why.is_empty() {
            d.why =
                "Brak aktualnego, zatwierdzonego dowodu z okresem ważności i uzasadnieniem.".into();
        }
        if max_status == Manual {
            d.status = Manual
        } else if rule.group == "ksc" && max_status == Pass {
            d.why.push_str(" Brak aktualnego dowodu wykonania.");
            d.status = Unknown;
        }
    }
    let exceptions = ctx
        .exceptions
        .get(&key)
        .into_iter()
        .flatten()
        .copied()
        .filter(|e| domain.is_none_or(|d| d == e.domain))
        .collect::<Vec<_>>();
    if !exceptions.is_empty() {
        d.refs.extend(exceptions.iter().map(|e| e.id));
        if d.status == Pass {
            d.status = Partial
        }
        d.why
            .push_str(" Istnieje zatwierdzony wyjątek z terminem. Oceń środek kompensacyjny.");
    }
    d
}
fn finding(
    p: &Project,
    rule: &Rule,
    asset: Option<Id>,
    entity: Option<Id>,
    ctx: &EvidenceIndex<'_>,
) -> Record {
    let at = ctx.at;
    let mut r = Record::new(
        "finding",
        asset
            .and_then(|id| p.data.asset(id))
            .map(|a| a.domain.as_str())
            .unwrap_or("review"),
        rule.data(),
    );
    r.id = stable(p.id, &format!("review/{}/{asset:?}/{entity:?}", rule.code));
    r.author = p.author.clone();
    r.at = at;
    r.modified = at;
    r.asset = asset;
    let d = review(rule, ctx, asset, entity);
    r.refs = d.refs;
    if let Some(id) = entity {
        r.refs.insert(id);
        r.data.insert("entity".into(), id.to_string());
    }
    r.data.extend(fields([
        ("result", d.status.code()),
        ("reason", &d.why),
        ("excerpt", &d.excerpt),
        (
            "evidence",
            &r.refs
                .iter()
                .map(|id| short(*id))
                .collect::<Vec<_>>()
                .join(" • "),
        ),
    ]));
    if !d.due.is_empty() {
        r.data.insert("due".into(), d.due);
    }
    if !d.responsible.is_empty() && rule.group != "ksc" {
        r.data.insert("owner".into(), d.responsible);
    }
    if let Some(a) = asset.and_then(|id| p.data.asset(id)) {
        r.data.insert("device".into(), a.name().into());
        if !a.value("owner").is_empty() {
            r.data.insert("owner".into(), a.value("owner").into());
        }
    }
    r
}

pub fn active_rules(reg: &Register) -> Vec<Rule> {
    let mut rules = RULES.clone();
    rules.extend(reg.rows("requirement").map(Rule::from_record));
    rules
}
pub fn assess(p: &Project, at: Time, include_full: bool) -> Vec<Record> {
    let mut out = Vec::new();
    let ctx = EvidenceIndex::new(&p.data, at);
    let mut entities: Vec<Option<Id>> = p.data.rows("entity").map(|r| Some(r.id)).collect();
    if entities.is_empty() {
        entities.push(None)
    }
    let mut routers: Vec<Option<Id>> = p
        .data
        .assets
        .values()
        .filter(|a| {
            a.lifecycle != "retired"
                && catalog::role(a.value("role"))
                    .is_some_and(|r| matches!(r.key, "router" | "firewall"))
        })
        .map(|a| Some(a.id))
        .collect();
    if routers.is_empty() {
        routers.push(None)
    }
    for rule in RULES.iter() {
        match rule.group.as_str() {
            "ksc" if include_full => {
                for &e in &entities {
                    out.push(finding(p, rule, None, e, &ctx))
                }
            }
            "router" => {
                for &router in &routers {
                    out.push(finding(p, rule, router, None, &ctx))
                }
            }
            "guidance" if include_full => out.push(finding(p, rule, None, None, &ctx)),
            _ => {}
        }
    }
    if include_full {
        for r in p.data.rows("requirement") {
            let rule = Rule::from_record(r);
            let mut item = finding(p, &rule, r.asset, optional_uuid(r.get("entity")), &ctx);
            item.id = stable(r.id, "review");
            item.refs.insert(r.id);
            item.domain = r.domain.clone();
            let invalid_entity = !r.get("entity").trim().is_empty()
                && optional_uuid(r.get("entity"))
                    .and_then(|id| p.data.records.get(&id))
                    .is_none_or(|e| e.section != "entity" || e.at > at);
            if invalid_entity || !r.approved || r.at > at {
                item.data.extend(fields([
                    ("result", "MANUAL_REVIEW"),
                    (
                        "reason",
                        if invalid_entity {
                            "Brak jednoznacznego powiązania wymagania z podmiotem."
                        } else {
                            "Wymaganie oczekuje na zatwierdzenie zakresu przez właściciela."
                        },
                    ),
                ]));
            }
            out.push(item);
        }
        out.extend(standards(p, at));
        out.extend(traffic(p, at));
    }
    out
}
fn optional_uuid(s: &str) -> Option<Id> {
    s.parse().ok()
}
fn standards(p: &Project, at: Time) -> Vec<Record> {
    let mut out = Vec::new();
    for r in p
        .data
        .rows("standard")
        .filter(|r| r.get("field") != "cycle_ms")
    {
        let mut matched = 0;
        let mut passed = 0;
        let mut failed = 0;
        let mut unknown = 0;
        let mut examples = Vec::new();
        let mut refs = Ids::from([r.id]);
        let rule_id = if r.get("id").is_empty() {
            format!("ORG.{}", short(r.id))
        } else {
            r.get("id").to_string()
        };
        let exception = p.data.rows("exception").find(|e| {
            e.get("rule") == rule_id
                && e.domain == r.domain
                && active_exception(e, at)
                && r.asset.is_none_or(|id| e.asset.is_none_or(|a| a == id))
        });
        let valid = r.approved
            && r.at <= at
            && active_period(r, at)
            && filled(r, &["field", "expected", "version", "owner", "evidence"])
            && matches!(
                r.get("comparison"),
                "equals" | "contains" | "one-of" | "minimum" | "maximum"
            );
        for a in p.data.assets.values().filter(|a| {
            a.lifecycle != "retired"
                && a.domain == r.domain
                && r.asset.is_none_or(|id| a.id == id)
                && ["role", "zone"]
                    .iter()
                    .all(|k| r.get(k).is_empty() || r.get(k) == a.value(k))
        }) {
            matched += 1;
            let key = r.get("field");
            let actual = a.value(key);
            let expected = r.get("expected");
            let known = a.approved.contains(key)
                || a.observed(key).is_some_and(|e| {
                    e.at > 0
                        && e.at <= at
                        && at.abs_diff(e.at) <= 30 * 86400000
                        && matches!(e.strength, Strength::Field | Strength::Strong)
                        && !a.data.contains_key(key)
                });
            let result = if !valid || actual.is_empty() || !known || a.conflicts().contains(&key) {
                None
            } else {
                match r.get("comparison") {
                    "equals" => Some(expected == actual),
                    "contains" => Some(split(actual).any(|s| s == expected)),
                    "one-of" => Some(split(expected).any(|s| s == actual)),
                    "minimum" | "maximum" => actual
                        .parse::<f64>()
                        .ok()
                        .zip(expected.parse::<f64>().ok())
                        .filter(|(a, b)| a.is_finite() && b.is_finite())
                        .map(|(a, b)| {
                            if r.get("comparison") == "minimum" {
                                a >= b
                            } else {
                                a <= b
                            }
                        }),
                    _ => None,
                }
            };
            match result {
                Some(true) => passed += 1,
                Some(false) => failed += 1,
                None => unknown += 1,
            }
            if result != Some(true) && examples.len() < 10 {
                examples.push(short(a.id));
                refs.insert(a.id);
            }
        }
        let status = if !valid {
            Verdict::Manual
        } else if failed > 0 {
            Verdict::Fail
        } else if matched == 0 || unknown == matched {
            Verdict::Unknown
        } else if unknown > 0 || exception.is_some() {
            Verdict::Partial
        } else {
            Verdict::Pass
        };
        if let Some(e) = exception {
            refs.insert(e.id);
        }
        let why = format!(
            "W zakresie {matched} • zgodne {passed} • rozbieżne {failed} • bez potwierdzenia {unknown}. {} {}",
            if !valid {
                "Ustal wersję, dowód, termin, porównanie i zatwierdzenie."
            } else if exception.is_some() {
                "Zachowano wyjątek do przeglądu."
            } else {
                ""
            },
            examples.join(", ")
        );
        let mut item = Record::new(
            "finding",
            &r.domain,
            fields([
                ("group", "standard"),
                ("id", &rule_id),
                ("name", r.name()),
                ("result", status.code()),
                ("version", r.get("version")),
                ("category", "Standard wewnętrzny"),
                ("basis", r.get("evidence")),
                ("reference", &r.id.to_string()),
                ("verified", &day(r.at)),
                ("valid_from", r.get("valid_from")),
                ("valid_to", r.get("valid_to")),
                ("owner", r.get("owner")),
                ("scope", r.get("scope")),
                ("due", r.get("valid_to")),
                ("required", r.get("field")),
                ("reason", &why),
                (
                    "test",
                    &format!(
                        "{} {} {}",
                        r.get("field"),
                        r.get("comparison"),
                        r.get("expected")
                    ),
                ),
                (
                    "recommendation",
                    "Rozstrzygnij wpisy bez potwierdzenia i oceń rozbieżności.",
                ),
                (
                    "retest",
                    "Zbierz aktualną wartość, zatwierdź i ponów porównanie.",
                ),
            ]),
        );
        item.id = stable(r.id, "standard");
        item.at = at;
        item.refs = refs;
        item.asset = r.asset;
        out.push(item);
    }
    out
}
/// Domain, source zone, destination zone, reported protocol.
pub type MatrixKey = (String, String, String, String);
pub type MatrixCounts = (u64, u64, u64);
pub fn matrix(reg: &Register) -> BTreeMap<MatrixKey, MatrixCounts> {
    let mut out = BTreeMap::new();
    for flow in reg.rows("flow") {
        let zone = |s: &str| {
            if s.is_empty() {
                "?".to_string()
            } else {
                s.to_string()
            }
        };
        let key = (
            flow.domain.clone(),
            zone(flow.get("zone_a")),
            zone(flow.get("zone_b")),
            flow.get("protocol").to_string(),
        );
        let row = out.entry(key).or_insert((0_u64, 0_u64, 0_u64));
        row.0 += 1;
        row.1 = row
            .1
            .saturating_add(super::operations::integer(flow, "count"));
        row.2 = row
            .2
            .saturating_add(super::operations::integer(flow, "volume"));
    }
    out
}
fn traffic(p: &Project, at: Time) -> Vec<Record> {
    let mut out = Vec::new();
    let mut rules = BTreeMap::<(&str, &str, &str, &str), Vec<&Record>>::new();
    for r in p.data.rows("allowed").filter(|r| {
        r.at <= at
            && r.approved
            && filled(
                r,
                &[
                    "from",
                    "to",
                    "protocol",
                    "reason",
                    "owner",
                    "approver",
                    "valid_from",
                    "valid_to",
                    "service",
                ],
            )
    }) {
        let k = (&*r.domain, r.get("from"), r.get("to"), r.get("protocol"));
        if matches!(r.get("direction"), "both" | "A → B" | "forward") {
            rules.entry(k).or_default().push(r);
        }
        if matches!(r.get("direction"), "both" | "B → A" | "reverse") {
            rules.entry((k.0, k.2, k.1, k.3)).or_default().push(r);
        }
    }
    for f in p.data.rows("flow").filter(|f| f.at <= at) {
        let approved = [
            (f.get("from"), f.get("to")),
            (f.get("zone_a"), f.get("zone_b")),
        ]
        .into_iter()
        .filter(|(a, b)| !a.is_empty() && !b.is_empty())
        .flat_map(|(a, b)| {
            rules
                .get(&(&*f.domain, a, b, f.get("protocol")))
                .into_iter()
                .flatten()
                .copied()
        })
        .filter(|r| {
            active_period(r, f.at)
                && (r.get("port").is_empty() || r.get("port") == f.get("port_b"))
                && (r.get("service") == f.get("application")
                    || r.get("service") == f.get("protocol")
                    || r.get("service") == f.get("service"))
        })
        .collect::<Vec<_>>();
        let state = if f.at == 0 || rules.is_empty() {
            Verdict::Unknown
        } else if approved.is_empty() {
            Verdict::Manual
        } else {
            Verdict::Pass
        };
        let reason = match state {
            Verdict::Pass => {
                "Kierunek, protokół i zakres czasu pasują do zatwierdzonej pozycji. Nie potwierdza pełnej polityki."
            }
            Verdict::Unknown => "Brakuje daty lub zatwierdzonej matrycy komunikacji.",
            _ => {
                "Brak dopasowania w zatwierdzonej części matrycy. Możliwe odstępstwo lub niepełny wykaz."
            }
        };
        let mut item = Record::new(
            "finding",
            &f.domain,
            fields([
                ("id", "FLOW.01"),
                (
                    "name",
                    &format!(
                        "{} → {} • {}",
                        f.get("from"),
                        f.get("to"),
                        f.get("protocol")
                    ),
                ),
                ("group", "traffic"),
                ("category", "Polityka firmowa"),
                ("version", VERSION),
                ("reference", &f.id.to_string()),
                ("verified", &day(at)),
                ("basis", "Matryca dozwolonej komunikacji"),
                ("required", "Zatwierdzony kierunek, cel, okres i usługa"),
                ("scope", &f.domain),
                (
                    "owner",
                    approved.first().map_or("IT i OT", |a| a.get("owner")),
                ),
                ("result", state.code()),
                ("reason", reason),
                (
                    "test",
                    "Porównanie czasu i kierunku dla zatwierdzonych końców lub stref.",
                ),
                (
                    "recommendation",
                    "Potwierdź zasadność i udokumentuj wyjątki.",
                ),
                (
                    "retest",
                    "Porównaj ponownie w tym samym punkcie po aktualizacji matrycy.",
                ),
            ]),
        );
        item.at = at;
        item.refs.insert(f.id);
        item.refs.extend(approved.iter().map(|r| r.id));
        item.id = stable(f.id, "flow-review");
        out.push(item);
    }
    out
}
