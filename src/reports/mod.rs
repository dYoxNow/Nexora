//! Immutable, audience-specific report data. Screen, spreadsheet and paper use the same rows.
use crate::{
    domain::*,
    topology::{self, Layout, Topology, View},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod archive;
pub mod offline;
pub mod pages;
pub mod pdf;
mod typeface;
pub mod vector;
pub use pages::{Op, Page, Paper, paginate};
pub use pdf::pdf;
pub use vector::{drawio, graphml, svg};
// Give the arrays one identity across codegen units. A const byte slice
// alone allowed the linker to keep a full copy for each consumer.
static REGULAR_BYTES: [u8; 656568] = *include_bytes!("../../assets/Lato-Regular.ttf");
static BOLD_BYTES: [u8; 656544] = *include_bytes!("../../assets/Lato-Bold.ttf");
static BACKUP_BYTES: [u8; 3137674] = *include_bytes!("../../assets/unifont-15.0.06.ttf.zlib");
pub const REGULAR: &[u8] = &REGULAR_BYTES;
pub const BOLD: &[u8] = &BOLD_BYTES;
const UNIFONT_ZLIB: &[u8] = &BACKUP_BYTES;
pub(crate) fn fallback_ttf() -> &'static [u8] {
    use std::{io::Read, sync::LazyLock};
    static DATA: LazyLock<Vec<u8>> = LazyLock::new(|| {
        const LEN: usize = 12_452_236;
        let mut bytes = Vec::with_capacity(LEN);
        flate2::read::ZlibDecoder::new(UNIFONT_ZLIB)
            .take(LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .expect("verified embedded Unifont");
        assert_eq!(bytes.len(), LEN);
        bytes
    });
    DATA.as_slice()
}

#[derive(Default, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Summary,
    Investor,
    Technical,
    Inventory,
    Map,
    Services,
    Config,
    Risk,
    Ksc,
    Changes,
    Acceptance,
    Plan,
    Lifecycle,
    Portfolio,
    Standard,
    Router,
    Wan,
    Requirements,
}
impl Kind {
    pub const ALL: [Kind; 18] = [
        Self::Summary,
        Self::Investor,
        Self::Technical,
        Self::Inventory,
        Self::Map,
        Self::Services,
        Self::Config,
        Self::Risk,
        Self::Ksc,
        Self::Changes,
        Self::Acceptance,
        Self::Plan,
        Self::Lifecycle,
        Self::Portfolio,
        Self::Standard,
        Self::Router,
        Self::Wan,
        Self::Requirements,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Summary => "Podsumowanie zarządcze",
            Self::Investor => "Informacja dla inwestora",
            Self::Technical => "Raport techniczny IT/OT",
            Self::Inventory => "Inwentaryzacja aktywów",
            Self::Map => "Topologia i relacje",
            Self::Services => "Usługi i sesje",
            Self::Config => "Przegląd konfiguracji",
            Self::Risk => "Rejestr ryzyka",
            Self::Ksc => "Dokumentacja wspierająca KSC",
            Self::Changes => "Porównanie stanów",
            Self::Acceptance => "Protokół odbioru",
            Self::Plan => "Plan działań naprawczych",
            Self::Lifecycle => "Cykl życia aktywów",
            Self::Portfolio => "Portfolio obiektów",
            Self::Standard => "Zgodność ze wzorcem",
            Self::Router => "Zabezpieczenia routera",
            Self::Wan => "Karta wyjść WAN",
            Self::Requirements => "Macierz wymagań i dowodów",
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::Summary => "SUM",
            Self::Investor => "INV",
            Self::Technical => "TECH",
            Self::Inventory => "REG",
            Self::Map => "MAP",
            Self::Services => "SVC",
            Self::Config => "CFG",
            Self::Risk => "RISK",
            Self::Ksc => "KSC",
            Self::Changes => "DIFF",
            Self::Acceptance => "ACC",
            Self::Plan => "PLAN",
            Self::Lifecycle => "LIFE",
            Self::Portfolio => "PORT",
            Self::Standard => "STD",
            Self::Router => "RTR",
            Self::Wan => "WAN",
            Self::Requirements => "REQ",
        }
    }
    pub fn for_profile(p: Profile) -> Vec<Self> {
        match p {
            Profile::Quick => vec![Self::Summary],
            Profile::Full => vec![
                Self::Summary,
                Self::Technical,
                Self::Risk,
                Self::Ksc,
                Self::Config,
                Self::Changes,
            ],
            Profile::Acceptance => vec![
                Self::Summary,
                Self::Acceptance,
                Self::Inventory,
                Self::Map,
                Self::Plan,
            ],
            Profile::Ot => vec![Self::Technical, Self::Risk, Self::Wan, Self::Plan],
            Profile::Custom => vec![Self::Summary, Self::Inventory],
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Section {
    pub title: String,
    pub heads: Vec<String>,
    pub widths: Vec<f32>,
    pub rows: Vec<Vec<String>>,
    pub refs: Vec<Option<Id>>,
    pub required: bool,
    pub note: String,
}
impl Section {
    pub fn new<const N: usize>(name: &str, columns: [(&str, f32); N]) -> Self {
        let (heads, widths) = columns.into_iter().map(|(h, v)| (h.into(), v)).unzip();
        Self {
            title: name.into(),
            heads,
            widths,
            ..Default::default()
        }
    }
    pub fn push(&mut self, values: Vec<String>, id: Option<Id>) {
        self.rows.push(values);
        self.refs.push(id)
    }
    pub fn values(&mut self, id: Option<Id>, values: &[&str]) {
        self.push(values.iter().map(|v| v.trim().to_owned()).collect(), id)
    }
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }
    pub fn explain(mut self, note: &str) -> Self {
        self.note = note.into();
        self
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Document {
    pub version: u32,
    pub kind: Kind,
    pub number: String,
    pub revision: u32,
    pub title: String,
    pub class: String,
    pub author: String,
    pub site: String,
    pub date: Time,
    pub demo: bool,
    pub sections: Vec<Section>,
    pub stats: Vec<(String, String)>,
    pub graph: Option<Topology>,
    pub positions: IdMap<[f32; 2]>,
    pub organization: String,
    pub sheet: Paper,
    #[serde(default)]
    pub logo: Vec<u8>,
}
impl Document {
    pub fn filename(&self) -> String {
        format!(
            "{}{}-R{:02}",
            if self.demo { "DEMO-" } else { "" },
            self.number,
            self.revision
        )
    }
    pub fn add(&mut self, mut s: Section) {
        if s.rows.is_empty() && s.note.is_empty() {
            s.note="Brak danych w zakresie tej rewizji. Nie potwierdza nieobecności urządzeń, usług ani zagrożeń.".into()
        }
        self.sections.push(s)
    }
    pub fn html(&self) -> String {
        let mut out = String::from(
            r#"<!doctype html><html lang="pl"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:"><style>body{font:15px/1.5 system-ui,sans-serif;color:#142c44;background:#fff;max-width:1120px;padding:4%;margin:auto}header{border-top:5px solid #16364f;padding:18px 0}table{width:100%;border-collapse:collapse;table-layout:fixed}td,th{padding:9px 10px;overflow-wrap:anywhere;white-space:pre-wrap;text-align:left;vertical-align:top}th{background:#e5edf3}tr{border-bottom:1px solid #c8d4e0;break-inside:avoid}h2{font-size:19px;margin:32px 0 8px;break-after:avoid}p{color:#405970}svg{width:100%;height:auto}thead{display:table-header-group}</style><title>"#,
        );
        out += &esc(&self.title);
        out += "</title></head><body>";
        out += &format!(
            "<header>{}{} · {} · R{}<h1>{}</h1>{} · {} · {} · {}</header>",
            if self.demo { "DEMO · " } else { "" },
            esc(&self.class),
            esc(&self.number),
            self.revision,
            esc(&self.title),
            esc(&self.site),
            esc(&self.author),
            iso(self.date),
            esc(&self.organization)
        );
        for s in &self.sections {
            out += &format!("<section><h2>{}</h2><p>{}</p>", esc(&s.title), esc(&s.note));
            if !s.rows.is_empty() {
                out += "<table><thead><tr>";
                for h in &s.heads {
                    out += &format!("<th>{}</th>", esc(h))
                }
                out += "</tr></thead><tbody>";
                for row in &s.rows {
                    out += "<tr>";
                    for cell in row {
                        out += &format!("<td>{}</td>", esc(cell))
                    }
                    out += "</tr>"
                }
                out += "</tbody></table>";
            }
            out += "</section>"
        }
        if let Some(g) = &self.graph {
            out += &svg(g, &self.positions)
        }
        out += "</body></html>";
        out
    }
}
pub fn esc(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn missing(s: &str) -> &str {
    if s.is_empty() { "—" } else { s }
}
fn rows(
    doc: &mut Document,
    reg: &Register,
    section: &str,
    title: &str,
    columns: &[(&str, &str, f32)],
) {
    let mut s = Section {
        title: title.into(),
        heads: columns.iter().map(|c| c.1.to_string()).collect(),
        widths: columns.iter().map(|c| c.2).collect(),
        ..Default::default()
    };
    let mut records: Vec<_> = reg.rows(section).collect();
    match section {
        "internet" => records.sort_by_key(|r| {
            (
                r.name(),
                r.get("family_ip"),
                r.get("scope"),
                r.get("zone"),
                r.id,
            )
        }),
        "insight" => records.sort_by_key(|r| (r.get("window"), r.get("id"), r.get("origin"), r.id)),
        _ => {}
    }
    for r in records {
        let vals = columns
            .iter()
            .map(|(k, _, _)| match *k {
                "@asset" => r
                    .asset
                    .and_then(|id| reg.asset(id))
                    .map(|a| a.name().to_owned())
                    .unwrap_or_default(),
                "score" if section == "risk" => r
                    .get("probability")
                    .parse::<u8>()
                    .ok()
                    .zip(r.get("impact").parse::<u8>().ok())
                    .filter(|(p, s)| (1..=5).contains(p) && (1..=5).contains(s))
                    .map(|(p, s)| (p * s).to_string())
                    .unwrap_or_else(|| "—".into()),
                "@observation" => {
                    let state = match r.get("state") {
                        "OBSERVED" => "Opis próbki",
                        "REVIEW" => "Do weryfikacji",
                        "OUTSIDE" => "Poza obserwacją",
                        "SHORT" => "Za mało danych",
                        other => other,
                    };
                    format!(
                        "{}\n{} • {}\n{} • n = {}",
                        r.name(),
                        r.get("id"),
                        r.get("version"),
                        state,
                        missing(r.get("count"))
                    )
                }
                "@internet" => {
                    let scope = r.get("scope");
                    let suffix = format!(" • {} • {scope}", r.get("family_ip"));
                    let card = r.name().strip_suffix(&suffix).unwrap_or_else(|| r.name());
                    if scope.is_empty() {
                        card.to_owned()
                    } else {
                        format!("{card}\n{scope}")
                    }
                }
                "@point" => format!("{}\n{}", r.get("window"), missing(r.get("origin"))),
                "@id" => short(r.id),
                "@domain" => r.domain.clone(),
                "@date" => day(r.at),
                "@author" => r.author.clone(),
                "@approved" => if r.approved {
                    "Tak"
                } else {
                    "Do zatwierdzenia"
                }
                .into(),
                k => r.get(k).into(),
            })
            .collect();
        s.push(vals, Some(r.id));
    }
    doc.add(s)
}
fn configuration(doc: &mut Document, reg: &Register) {
    let mut group = Section::new(
        "Konfiguracje po redakcji",
        [
            ("Urządzenie i system", 19.),
            ("Źródło i pozycja", 16.),
            ("Sekcja i zakres", 20.),
            ("Fragment", 33.),
            ("Stan wpisu", 12.),
        ],
    );
    let mut lines = reg.rows("config").collect::<Vec<_>>();
    lines.sort_by_key(|r| reg.configuration_order(r));
    if !lines.is_empty() {
        group=group.explain("Odczyt częściowy. Pozycja oznacza wiersz tekstu lub numer rekordu w tabeli danych. Numer w łańcuchu dotyczy rozpoznanych wpisów. Deklaracje w eksporcie nie potwierdzają działania reguł ani dostępności usługi.");
    }
    for r in lines {
        let asset = r
            .asset
            .and_then(|id| reg.asset(id))
            .map_or("Bez przypisania", Asset::name);
        let source = r.source.and_then(|id| reg.sources.get(&id));
        let mut origin = if let Some(source) = source {
            let name = source.name.rsplit(['/', '\\']).next().unwrap_or_default();
            format!("{}\n{}", name, short(source.id))
        } else {
            "Wpis w rejestrze".into()
        };
        if !r.get("sheet").is_empty() {
            origin += &format!("\n{}", r.get("sheet"));
        }
        if !r.get("line").is_empty() {
            origin += &format!("\npoz. {}", r.get("line"));
        }
        let mut scope = r.get("section_name").to_string();
        if !r.get("scope").is_empty() && scope != r.get("scope") {
            if !scope.is_empty() {
                scope.push('\n')
            }
            scope += r.get("scope");
        }
        if !r.get("chain").is_empty() {
            scope += &format!("\n{} • {}", r.get("chain"), missing(r.get("order")));
        }
        let declaration = match r.get("state") {
            "enabled" => "Włączone",
            "disabled" => "Wyłączone",
            "implicit" => "Domyślne",
            "declared" => "Deklaracja",
            "unknown" => "Brak danych",
            "" => "—",
            other => other,
        };
        let details = if r.get("partial") == "yes" {
            format!("{declaration}\nNiepełne")
        } else {
            declaration.into()
        };
        group.values(
            Some(r.id),
            &[
                &format!(
                    "{}\n{}\n{} • {}",
                    asset,
                    r.domain,
                    missing(r.get("vendor")),
                    missing(r.get("version"))
                ),
                &origin,
                missing(&scope),
                missing(r.get("excerpt")),
                &details,
            ],
        );
    }
    doc.add(group);
}
fn vpn_report(doc: &mut Document, l: &Local) {
    if !l.cards.iter().any(Adapter::vpn_candidate) {
        return;
    }
    let mut s=Section::new("VPN i trasy tuneli",[
        ("Karta i stan",20.),("Typ i źródło",23.),("Zakres porównania",17.),("Trasy IPv4",20.),("Trasy IPv6",20.)
    ]).required().explain("Wskazówka Windows pochodzi z typu i opisu karty. Operator może określić typ połączenia. Wpisy /0 i pary /1 opisują widoczne trasy. Nie potwierdzają zestawienia tunelu, jego polityki ani dostępu do obiektu. Pominięto m.in. własne adresy hosta, multicast i łącze lokalne. Przy karcie wspólnej widoczne są dane całego łącza.");
    for a in &l.cards {
        let Some(label) = a.vpn_label(false) else {
            continue;
        };
        let scope = if a.vpn_shared() {
            "Cała karta • bez przypisania do tunelu".to_owned()
        } else if let Some(window) = a.vpn
            && window.site > 0
        {
            format!("Sieć nr {}", window.site)
        } else {
            "Osobna obserwacja".to_owned()
        };
        let state = if l.lost.contains(&a.guid) {
            "przerwano"
        } else {
            a.state()
        };
        s.values(
            None,
            &[
                &format!("{} • {state}", a.name),
                &label,
                &scope,
                &crate::vpn::coverage(a, &l.routes, false).summary(false),
                &crate::vpn::coverage(a, &l.routes, true).summary(false),
            ],
        );
    }
    doc.add(s)
}
fn local_report(doc: &mut Document, l: &Local) {
    let mut s = Section::new(
        "Widoczność Windows",
        [
            ("Karta", 20.),
            ("Typ i stan", 17.),
            ("Adresy i prefiksy", 30.),
            ("Bramy", 17.),
            ("Pomiar", 16.),
        ],
    )
    .required();
    for a in &l.cards {
        s.values(
            None,
            &[
                &a.name,
                &format!("{} · {}", a.kind, a.state()),
                &a.ips.join("\n"),
                &a.gateways.join("\n"),
                field(&l.states, &a.guid),
            ],
        )
    }
    doc.add(s);
    let mut s=Section::new("Pomiary na wybranych kartach",[("Karta",22.),("Próbki",12.),("Odbiór bit/s",17.),("Wysyłka bit/s",17.),("Pakiety",12.),("Błędy",10.),("Odrz.",10.)]).explain("Średnie z poprawnych przedziałów. Odrzucenia na tej karcie nie są miarą strat w całej sieci.");
    for a in &l.cards {
        if let Some(series) = l.rates.get(&a.guid) {
            let valid = series
                .iter()
                .filter(|r| r.event.is_empty())
                .collect::<Vec<_>>();
            let n = valid.len();
            if n == 0 {
                continue;
            }
            let ms = valid.iter().map(|r| r.span).sum::<u64>().max(1) as f64;
            let rx = valid.iter().map(|r| r.rx * r.span as f64).sum::<f64>() / ms;
            let tx = valid.iter().map(|r| r.tx * r.span as f64).sum::<f64>() / ms;
            s.values(
                None,
                &[
                    &a.name,
                    &n.to_string(),
                    &format!("{rx:.0}"),
                    &format!("{tx:.0}"),
                    &valid.iter().map(|r| r.packets).sum::<u64>().to_string(),
                    &valid.iter().map(|r| r.errors).sum::<u64>().to_string(),
                    &valid.iter().map(|r| r.drops).sum::<u64>().to_string(),
                ],
            );
        }
    }
    doc.add(s);
    let name = |guid: &str| {
        l.cards
            .iter()
            .find(|a| a.guid == guid)
            .map_or("—", |a| &a.name)
    };
    let mut s = Section::new(
        "Pamięć sąsiadów IPv4 i IPv6",
        [
            ("Karta", 22.),
            ("Adres", 36.),
            ("Adres łącza", 24.),
            ("Stan", 18.),
        ],
    )
    .explain("Wpis ARP lub NDP nie identyfikuje kabla, urządzenia za routerem ani zdalnej usługi.");
    for n in &l.neighbors {
        s.values(None, &[name(&n.guid), &n.ip, &n.mac, &n.state])
    }
    doc.add(s);
    let mut s = Section::new(
        "Trasy w widocznym przedziale routingu",
        [
            ("Karta", 20.),
            ("Prefiks", 36.),
            ("Następny skok", 30.),
            ("Metryka trasy", 14.),
        ],
    );
    for r in &l.routes {
        s.values(
            None,
            &[name(&r.guid), &r.prefix, &r.next_hop, &r.metric.to_string()],
        )
    }
    doc.add(s)
}
fn services(doc: &mut Document, reg: &Register, l: &Local) {
    let mut s=Section::new("Lokalne gniazda Windows",[("Typ",10.),("Adres lokalny",29.),("Port",10.),("Stan",19.),("Drugi koniec",32.)]).explain("Są to gniazda widoczne na stanowisku. Nie potwierdzają dostępności usługi zdalnie. Dla UDP nie ustalono odbiorcy.");
    for a in &l.sockets {
        s.values(
            None,
            &[
                &a.proto,
                &a.ip,
                &a.port.to_string(),
                &a.state,
                &a.remote
                    .as_ref()
                    .map(|r| format!("{r} • {}", a.remote_port.unwrap_or_default()))
                    .unwrap_or_default(),
            ],
        )
    }
    doc.add(s);
    let mut s = Section::new(
        "Obserwacje z raportów usług",
        [
            ("Host", 22.),
            ("Protokół", 12.),
            ("Port", 9.),
            ("Stan", 15.),
            ("Usługa", 15.),
            ("Produkt / wersja / metoda", 27.),
        ],
    )
    .explain(
        "Stan i identyfikacja z raportu źródłowego. Brak wpisu nie oznacza portu zamkniętego.",
    );
    for src in reg.sources.values() {
        for h in &src.hosts {
            for p in &h.ports {
                let product = [
                    p.product.clone(),
                    p.version.clone(),
                    p.method.clone(),
                    p.confidence
                        .map(|c| format!("ocena {c}"))
                        .unwrap_or_default(),
                ]
                .into_iter()
                .filter(|v| !v.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
                s.values(
                    Some(h.id),
                    &[
                        &h.ips().join("\n"),
                        &p.protocol,
                        &p.number.to_string(),
                        &p.state,
                        &p.service,
                        &product,
                    ],
                );
            }
        }
    }
    doc.add(s)
}
fn inventory(doc: &mut Document, reg: &Register) {
    let mut s = Section::new(
        "Rejestr urządzeń",
        [
            ("Id.", 11.),
            ("Nazwa i rola", 24.),
            ("Producent / model", 20.),
            ("IP / MAC", 23.),
            ("Stacja i szafa", 14.),
            ("Rew.", 8.),
        ],
    );
    let mut sorted = reg.assets.values().collect::<Vec<_>>();
    sorted.sort_by_key(|a| (&a.domain, a.name()));
    for a in sorted {
        s.values(
            Some(a.id),
            &[
                &short(a.id),
                &format!("{}\n{}", a.name(), a.value("role")),
                &format!("{} {}", a.value("vendor"), a.value("model")),
                &format!("{}\n{}", a.value("ip"), a.value("mac")),
                &format!("{} {}", a.value("station"), a.value("cabinet")),
                &a.rev.to_string(),
            ],
        )
    }
    doc.add(s)
}
fn evidence(doc: &mut Document, reg: &Register) {
    let mut s = Section::new(
        "Źródła i integralność",
        [
            ("Źródło", 22.),
            ("Obserwacja", 20.),
            ("Rekordy", 12.),
            ("SHA-256", 46.),
        ],
    )
    .required();
    for a in reg.sources.values() {
        s.values(
            Some(a.id),
            &[
                &format!(
                    "{} · {}\n{}{}",
                    a.kind,
                    a.name,
                    short(a.id),
                    if a.complete { "" } else { " • częściowe" }
                ),
                &iso(a.observed),
                &a.count.to_string(),
                &a.sha256,
            ],
        )
    }
    for a in reg.files.values() {
        s.values(
            Some(a.id),
            &[
                if a.restricted {
                    "Dowód zastrzeżony"
                } else {
                    &a.name
                },
                &iso(a.at),
                "1",
                &a.digest,
            ],
        )
    }
    if s.rows.is_empty() {
        s.note = "Brak dodatkowych źródeł plikowych. Pomiary Windows są opisane w zakresie.".into()
    }
    doc.add(s)
}
fn investor_graph(g: &Topology) -> Topology {
    let mut out = Topology::default();
    let mut pseudonyms = BTreeMap::new();
    let digits = g
        .nodes
        .values()
        .filter(|n| n.asset)
        .count()
        .to_string()
        .len()
        .max(3);
    for (i, n) in g.nodes.values().filter(|n| n.asset).enumerate() {
        let id = stable(Id::nil(), &format!("alias/{i}"));
        pseudonyms.insert(n.id, id);
        out.nodes.insert(
            id,
            topology::Node {
                id,
                name: format!("A-{:0digits$}", i + 1),
                role: "Aktywo".into(),
                asset: true,
                ..Default::default()
            },
        );
    }
    let mut ordinals = BTreeMap::new();
    for l in &g.links {
        if l.is_cable()
            && let (Some(&a), Some(&b)) = (pseudonyms.get(&l.a), pseudonyms.get(&l.b))
        {
            // Endpoints alone cannot identify parallel cables. A local
            // ordinal preserves multiplicity without importing port labels.
            let pair = (a.min(b), a.max(b));
            let ordinal = ordinals.entry(pair).or_insert(0usize);
            *ordinal += 1;
            out.links.push(topology::Link {
                a,
                b,
                id: stable(pair.0, &format!("{}/{ordinal}", pair.1)),
                kind: "cable".into(),
                layer: View::Physical,
                confidence: Strength::Field,
                ..Default::default()
            });
        }
    }
    out
}
pub fn build(p: &Project, s: &Snapshot, kind: Kind, rev: u32) -> Document {
    let reg = &s.register;
    let l = &s.local;
    let is_investor = kind == Kind::Investor;
    let restricted = is_investor || kind == Kind::Ksc;
    let origin = if s.origin.is_nil() { p.id } else { s.origin };
    let site = if s.site.is_empty() { &p.site } else { &s.site };
    let mut doc = Document {
        version: 1,
        kind,
        number: format!(
            "{}-{}-{:03}",
            kind.code(),
            if restricted {
                "01".to_string()
            } else {
                short(origin).to_uppercase()
            },
            s.number
        ),
        revision: rev,
        title: kind.title().into(),
        class: if is_investor {
            "Do przekazania"
        } else {
            "Do użytku wewnętrznego"
        }
        .into(),
        author: if restricted {
            "Zespół audytu"
        } else {
            missing(&s.author)
        }
        .into(),
        site: if restricted {
            "Obiekt 01"
        } else {
            missing(site)
        }
        .into(),
        date: s.at,
        demo: p.demo,
        organization: if restricted {
            String::new()
        } else {
            field(&reg.org, "organization").into()
        },
        ..Default::default()
    };
    if !restricted && let Some(blob) = p.blobs.get(field(&reg.org, "logo")) {
        doc.logo = blob.as_ref().clone()
    }
    let card_count = l.cards.len()
        + l.lost
            .iter()
            .filter(|id| !l.cards.iter().any(|a| a.guid == **id))
            .count();
    let scope = if card_count == 0 {
        "Rejestry i przypisane dokumenty".to_string()
    } else if restricted || l.cards.is_empty() {
        format!(
            "Zakres rejestru i obserwacji lokalnej • wybrane karty {} • {} – {}",
            card_count,
            iso(l.start),
            iso(l.end)
        )
    } else {
        format!(
            "{} · {} – {}",
            l.cards
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            iso(l.start),
            iso(l.end)
        )
    };
    let g = topology::derive(origin, reg, l, s.cutoff).projection(View::Overview, "");
    let mut base = Section::new(
        "Zakres i podstawa wniosków",
        [("Pozycja", 26.), ("Ustalenie", 74.)],
    )
    .required();
    base.values(None, &["Zakres", &scope]);
    if !restricted && l.cards.iter().any(Adapter::vpn_candidate) {
        base.values(None,&["VPN i tunele","Obserwacje interfejsów są odrębne. Nie sumowano tunelu i łącza fizycznego. Stan karty i trasy nie potwierdzają dostępności sieci obiektu."]);
    }
    base.values(
        None,
        &[
            "Profil i stan",
            &format!(
                "{} • {} • {}",
                if s.import_revision() {
                    "Rewizja importu bez nowego pomiaru"
                } else {
                    s.profile.title()
                },
                if s.incomplete || l.incomplete {
                    "wynik częściowy"
                } else {
                    "zamknięta rewizja"
                },
                iso(s.cutoff)
            ),
        ],
    );
    base.values(None,&["Ograniczenia","Widoczność określają źródła i czas pomiaru. Brak wpisu nie dowodzi braku urządzenia. Wynik techniczny nie jest certyfikatem ani audytem ustawowym."]);
    if !l.lost.is_empty() {
        base.values(
            None,
            &[
                "Utracone źródła",
                &format!(
                    "Liczba utraconych kart {} z {card_count}. Nie przełączano zakresu.",
                    l.lost.len()
                ),
            ],
        );
    }
    if !restricted {
        if card_count > 0 {
            base.values(None,&["Windows",&format!("IP Helper • lokalny przedział routingu. Pozostałe przedziały mogą być niewidoczne. {} Nasłuchy bez jednoznacznego przypisania i inne rekordy do weryfikacji: {}.",l.recorder,l.review.len() as u64+l.unassigned)])
        }
        if l.redacted > 0 {
            base.values(None,&["Zakres kart",&format!("Pominięte pola lub wpisy powiązane z adresem spoza wyboru: {}. Nie odtwarzano powiązań.",l.redacted)]);
        }
        for issue in &l.issues {
            base.values(None, &["Ograniczenie", issue])
        }
        for src in reg.sources.values() {
            for i in &src.issues {
                base.values(
                    Some(src.id),
                    &[&format!("{} • {}", src.kind, short(src.id)), i],
                )
            }
        }
        if !s.versions.is_empty() {
            base.values(
                None,
                &["Wersja reguł", missing(field(&s.versions, "rules"))],
            )
        }
    } else if is_investor {
        base.values(None,&["Źródła","Rejestr aktywów i terenowe potwierdzenia połączeń. Identyfikatory zastąpiono pseudonimami."])
    } else {
        base.values(None,&["Źródła","Rejestr podmiotów, kwalifikacje i decyzje recenzentów. Dane identyfikacyjne pozostają w źródłowym wykazie. Dokument pomocniczy. Weryfikuj stan prawny na dzień audytu i kwalifikację każdego podmiotu."])
    }

    let asset_count = reg.assets.len();
    let cables = g.links.iter().filter(|l| l.is_cable()).count();
    let unknown = g.count(Strength::Unknown);
    doc.stats = vec![
        (
            "Wpisy rejestru".into(),
            if asset_count == 0 {
                "Brak danych".into()
            } else {
                asset_count.to_string()
            },
        ),
        (
            "Kable potwierdzone".into(),
            if cables == 0 {
                "Brak danych".into()
            } else {
                cables.to_string()
            },
        ),
        ("Źródła plikowe".into(), reg.sources.len().to_string()),
    ];
    if !is_investor {
        base.values(None,&["Stan dowodów",&format!("Relacje nieustalone: {unknown}. Konflikty: {}. Nie sumowano niepowiązanych obserwacji jako unikalnych urządzeń.",g.count(Strength::Conflict))])
    }
    doc.add(base);
    let technical = kind == Kind::Technical;
    if matches!(kind, Kind::Summary | Kind::Technical | Kind::Map) {
        let mut s=Section::new("Siła dowodów",[("Klasa relacji",52.),("Liczba",20.),("Zakres",28.)]).explain("Zestawienie dotyczy relacji z tej projekcji. Trasa, sąsiedztwo i kabel są odrębnymi relacjami.");
        for class in [
            Strength::Field,
            Strength::Strong,
            Strength::Probable,
            Strength::Unknown,
            Strength::Conflict,
        ] {
            s.values(
                None,
                &[class.label(), &g.count(class).to_string(), "Widok ogólny"],
            )
        }
        doc.add(s);
        if !l.cards.is_empty() {
            let mut s = Section::new(
                "Okno lokalne",
                [
                    ("Interfejs", 28.),
                    ("Sąsiedzi", 18.),
                    ("Trasy", 14.),
                    ("Gniazda", 18.),
                    ("Widoczność", 22.),
                ],
            );
            for a in &l.cards {
                s.values(
                    None,
                    &[
                        &a.name,
                        &l.neighbors
                            .iter()
                            .filter(|n| n.guid == a.guid)
                            .count()
                            .to_string(),
                        &l.routes
                            .iter()
                            .filter(|r| r.guid == a.guid)
                            .count()
                            .to_string(),
                        &l.sockets
                            .iter()
                            .filter(|r| r.guid == a.guid)
                            .count()
                            .to_string(),
                        field(&l.states, &a.guid),
                    ],
                )
            }
            doc.add(s)
        }
    }
    if matches!(
        kind,
        Kind::Summary | Kind::Risk | Kind::Standard | Kind::Technical | Kind::Acceptance
    ) {
        let mut m=Section::new("Wskaźniki i zakres oceny",[("Miara",22.),("Wynik",21.),("Podstawa i ograniczenia",57.)]).required().explain("Waga jednostkowa dla każdej pozycji. Wynik przy co najmniej 70% pokrycia. Nieznane wyniki nie zwiększają liczby sukcesów. Mianowniki dotyczą zadeklarowanego zakresu lub pozycji wykonanego przeglądu.");
        for v in crate::audit::metrics::measures(reg, &g, s.cutoff) {
            m.values(
                None,
                &[v.metric.title(false), &v.display(false), &v.detail(false)],
            );
        }
        doc.add(m)
    }
    if s.profile == Profile::Ot && matches!(kind, Kind::Technical | Kind::Risk) {
        let mut t = Section::new(
            "OT • wpływ i odpowiedzialność",
            [
                ("Aktywo", 18.),
                ("Dostępność", 14.),
                ("Produkcja", 15.),
                ("Ludzie", 13.),
                ("Zależności", 21.),
                ("Opiekun", 19.),
            ],
        )
        .required();
        for a in reg.assets.values() {
            t.values(
                Some(a.id),
                &[
                    a.name(),
                    missing(a.value("availability")),
                    missing(a.value("production")),
                    missing(a.value("safety")),
                    missing(a.value("dependencies")),
                    missing(a.value("owner")),
                ],
            )
        }
        doc.add(t)
    }
    if technical && !l.cards.is_empty() {
        local_report(&mut doc, l)
    }
    if technical || matches!(kind, Kind::Wan | Kind::Summary) {
        vpn_report(&mut doc, l)
    }
    if technical || kind == Kind::Inventory {
        inventory(&mut doc, reg)
    }
    if technical || kind == Kind::Services {
        services(&mut doc, reg, l)
    }
    if technical || kind == Kind::Map {
        let mut t = Section::new(
            "Dlaczego ten link?",
            [
                ("Początek", 16.),
                ("Koniec", 16.),
                ("Typ", 13.),
                ("Ocena", 17.),
                ("Podstawa i ograniczenia", 38.),
            ],
        );
        for e in &g.links {
            t.values(
                Some(e.id),
                &[
                    &format!("{} {}", g.name(e.a), e.port_a),
                    &format!("{} {}", g.name(e.b), e.port_b),
                    &e.kind,
                    e.confidence.label(),
                    &format!("{} {}", e.explanation, e.conflicts.join(" · ")),
                ],
            )
        }
        doc.add(t)
    }
    if is_investor {
        let clean = investor_graph(&g);
        let mut t = Section::new(
            "Połączenia potwierdzone w terenie",
            [
                ("Punkt A", 30.),
                ("Punkt B", 30.),
                ("Zakres potwierdzenia", 40.),
            ],
        );
        for e in &clean.links {
            t.values(
                None,
                &[clean.name(e.a), clean.name(e.b), "Kontrola terenowa"],
            )
        }
        doc.add(t);
        doc.positions = topology::positions(&clean, Layout::Layered, &IdMap::new());
        doc.graph = Some(clean);
    }
    detail(&mut doc, reg, kind);
    if technical {
        let mut gaps = Section::new(
            "Zakres bez danych",
            [("Obszar", 36.), ("Ograniczenie", 64.)],
        )
        .required();
        doc.sections.retain(|s| {
            if s.required || !s.rows.is_empty() {
                return true;
            }
            let note = if s.note.starts_with("Brak danych") {
                "Brak źródła lub wpisów w tej rewizji."
            } else {
                s.note.as_str()
            };
            gaps.values(None, &[&s.title, note]);
            false
        });
        if !gaps.rows.is_empty() {
            doc.add(gaps)
        }
    }
    if !restricted {
        evidence(&mut doc, reg)
    }
    if matches!(kind, Kind::Map | Kind::Technical | Kind::Acceptance) {
        doc.positions = topology::positions(&g, Layout::Layered, &s.map.pins);
        doc.graph = Some(g)
    }
    if matches!(
        kind,
        Kind::Inventory | Kind::Requirements | Kind::Technical | Kind::Services
    ) {
        doc.sheet = Paper::Landscape
    }
    protect(&mut doc);
    doc
}
fn detail(doc: &mut Document, reg: &Register, k: Kind) {
    use Kind::*;
    if k == Ksc {
        review_ksc(doc, reg)
    }
    if k == Summary {
        results(doc, reg)
    }
    if matches!(k, Technical | Standard | Router | Requirements | Acceptance) {
        let mut s = Section::new(
            "Wymagania i wyniki",
            [
                ("ID", 14.),
                ("Wymaganie", 24.),
                ("Wynik", 17.),
                ("Dowód / uzasadnienie", 25.),
                ("Ponowna kontrola", 20.),
            ],
        )
        .explain("UNKNOWN oznacza brak podstaw do oceny. Nie jest wynikiem pozytywnym.");

        for r in reg.rows("finding") {
            if k == Router && r.get("group") != "router"
                || k == Standard && r.get("group") != "standard"
                || k == Ksc && r.get("group") != "ksc"
            {
                continue;
            }

            s.values(
                Some(r.id),
                &[
                    r.get("id"),
                    r.get("name"),
                    r.get("result"),
                    r.get("reason"),
                    r.get("retest"),
                ],
            );
        }
        doc.add(s);
        if matches!(k, Ksc | Requirements | Router) {
            let mut s = Section::new(
                "Podstawa, odpowiedzialność i terminy",
                [
                    ("ID", 14.),
                    ("Podstawa i wersja", 31.),
                    ("Brakujący dowód", 25.),
                    ("Odpowiedzialny", 16.),
                    ("Termin", 14.),
                ],
            );
            for r in reg.rows("finding") {
                if k == Ksc && r.get("group") != "ksc" || k == Router && r.get("group") != "router"
                {
                    continue;
                }
                s.values(
                    Some(r.id),
                    &[
                        r.get("id"),
                        &format!(
                            "{} · {} · {}",
                            r.get("basis"),
                            r.get("version"),
                            r.get("verified")
                        ),
                        r.get("required"),
                        r.get("owner"),
                        r.get("due"),
                    ],
                );
            }
            doc.add(s)
        }
    }
    if matches!(k, Config | Technical | Router) {
        configuration(doc, reg);
    }
    if k == Risk {
        use crate::audit::metrics::{IMPACT, PROBABILITY, risk_cells};
        let mut matrix=Section::new("Liczba wpisów o danym prawdopodobieństwie i skutku",[("P / S",22.),("1",15.),("2",15.),("3",16.),("4",16.),("5",16.)]).explain("Wszystkie wpisy z wypełnioną skalą, także niezatwierdzone. P × S w zakresie 1–4 oznacza niskie, 5–9 umiarkowane, 10–16 wysokie, a 17–25 krytyczne ryzyko. Skala robocza do zatwierdzenia przez właściciela.");
        for (i, cells) in risk_cells(reg).iter().enumerate().rev() {
            let mut row = vec![(i + 1).to_string()];
            row.extend(cells.map(|n| n.to_string()));
            matrix.push(row, None);
        }
        let mut scale = Section::new(
            "Kryteria oceny",
            [
                ("Poziom", 12.),
                ("Prawdopodobieństwo", 44.),
                ("Skutek", 44.),
            ],
        );
        for n in 0..5 {
            scale.values(None, &[&(n + 1).to_string(), PROBABILITY[n].0, IMPACT[n].0])
        }
        doc.add(matrix);
        doc.add(scale)
    }
    if matches!(k, Risk | Technical | Acceptance) {
        rows(
            doc,
            reg,
            "risk",
            "Macierz 5 × 5 i ryzyka",
            &[
                ("name", "Ryzyko", 22.),
                ("probability", "P", 8.),
                ("impact", "S", 8.),
                ("score", "P × S", 11.),
                ("owner", "Właściciel", 18.),
                ("action", "Postępowanie", 33.),
            ],
        )
    }
    if matches!(k, Plan | Acceptance | Risk) {
        rows(
            doc,
            reg,
            "task",
            "Działania do wykonania",
            &[
                ("name", "Zadanie", 26.),
                ("owner", "Właściciel", 18.),
                ("due", "Termin", 15.),
                ("state", "Stan", 14.),
                ("retest", "Odbiór", 27.),
            ],
        )
    }
    if matches!(k, Changes | Technical) {
        rows(
            doc,
            reg,
            "change",
            "Różnice między migawkami",
            &[
                ("@date", "Data", 14.),
                ("name", "Pozycja", 18.),
                ("field", "Pole", 15.),
                ("previous", "Poprzednio", 25.),
                ("current", "Teraz", 28.),
            ],
        )
    }
    if matches!(k, Wan | Router | Technical) {
        rows(
            doc,
            reg,
            "internet",
            "Dostęp do sieci zewnętrznych",
            &[
                ("@internet", "Punkt i zakres", 19.),
                ("family_ip", "Rodzina", 10.),
                ("zone", "Strefa", 12.),
                ("observed", "Obserwacja", 27.),
                ("allowed", "Dozwolone", 16.),
                ("required", "Wymagane", 16.),
            ],
        )
    }
    if matches!(k, Technical | Wan | Services) {
        rows(
            doc,
            reg,
            "insight",
            "Wnioski eksploatacyjne",
            &[
                ("@observation", "Obserwacja", 14.),
                ("@point", "Gdzie i kiedy", 17.),
                ("difference", "Co ustalono", 18.),
                ("significance", "Znaczenie", 15.),
                ("limitations", "Ograniczenia", 17.),
                ("recommendation", "Co sprawdzić", 19.),
            ],
        );
        rows(
            doc,
            reg,
            "flow",
            "Kierunki komunikacji",
            &[
                ("@domain", "Domena", 12.),
                ("from", "Źródło", 16.),
                ("to", "Cel", 16.),
                ("protocol", "Protokół", 11.),
                ("application", "Usługa", 13.),
                ("@date", "Data", 14.),
                ("count", "Liczba", 8.),
                ("volume", "Bajty", 10.),
            ],
        );
        let mut matrix=Section::new("Macierz stref",[("Domena",18.),("Z",15.),("Do",15.),("Protokół",13.),("Strumienie",13.),("Liczba",12.),("Bajty",14.)]).explain("Kierunek w widocznym ruchu. Bez usuwania możliwych kopii z wielu punktów pomiaru. Znak zapytania oznacza brak przypisania strefy.");
        for ((domain, z1, z2, name), (n, count, total)) in crate::audit::rules::matrix(reg) {
            matrix.values(
                None,
                &[
                    &domain,
                    &z1,
                    &z2,
                    &name,
                    &n.to_string(),
                    &count.to_string(),
                    &total.to_string(),
                ],
            )
        }
        doc.add(matrix);
    }
    if matches!(k, Router | Requirements) {
        let mut t = Section::new(
            "Kryteria i odwołania do dowodów",
            [
                ("ID i obiekt", 14.),
                ("Test i zakres", 24.),
                ("Materiał", 27.),
                ("Odnośnik", 19.),
                ("Zalecenie", 16.),
            ],
        );
        for r in reg
            .rows("finding")
            .filter(|r| k != Router || r.get("group") == "router")
        {
            t.values(
                Some(r.id),
                &[
                    &format!("{}\n{}", r.get("id"), r.get("device")),
                    &format!("{}\n{}", r.get("test"), r.get("scope")),
                    &format!("{}\n{}", r.get("evidence"), r.get("excerpt")),
                    r.get("reference"),
                    r.get("recommendation"),
                ],
            )
        }
        doc.add(t)
    }
    if k == Lifecycle {
        let mut s = Section::new(
            "Gwarancja i cykl wsparcia",
            [
                ("Urządzenie", 20.),
                ("Firmware", 15.),
                ("Gwarancja", 15.),
                ("EOL", 12.),
                ("EOS", 12.),
                ("Źródło", 26.),
            ],
        );
        for a in reg.assets.values() {
            s.values(
                Some(a.id),
                &[
                    a.name(),
                    a.value("firmware"),
                    a.value("warranty"),
                    a.value("eol"),
                    a.value("eos"),
                    a.value("support_source"),
                ],
            )
        }
        doc.add(s)
    }
    if k == Portfolio {
        rows(
            doc,
            reg,
            "site",
            "Obiekty i odpowiedzialność",
            &[
                ("name", "Obiekt", 24.),
                ("entity", "Spółka", 22.),
                ("portfolio", "Portfolio", 18.),
                ("operator", "O&M", 20.),
                ("power_kw", "Moc kW", 16.),
            ],
        )
    }
    if matches!(k, Plan | Acceptance | Router) {
        let mut t = Section::new(
            "Brakujące potwierdzenia",
            [
                ("Pozycja", 22.),
                ("Odpowiedzialność", 20.),
                ("Co uzyskać", 30.),
                ("Dlaczego", 28.),
            ],
        );
        for gap in crate::audit::metrics::gaps(reg, doc.date, false) {
            if k != Router || gap.rule.starts_with("R.") {
                t.values(
                    Some(gap.target),
                    &[&gap.title, &gap.owner, &gap.request, &gap.reason],
                )
            }
        }
        doc.add(t)
    }
    if k == Acceptance {
        let mut checks = Section::new(
            "Lista czynności odbiorowych",
            [
                ("Czynność", 20.),
                ("Aktywo", 13.),
                ("Kryterium", 18.),
                ("Wymagany dowód", 15.),
                ("Dowód i osoba", 15.),
                ("Wynik", 10.),
                ("Działanie", 15.),
            ],
        );
        for r in reg.rows("check") {
            let name = r
                .asset
                .and_then(|id| reg.asset(id))
                .map_or(r.get("device"), Asset::name);
            let approval = if r.approved {
                "Zatwierdzono"
            } else {
                "Do decyzji"
            };
            checks.values(
                Some(r.id),
                &[
                    r.get("action"),
                    name,
                    r.get("criterion"),
                    r.get("required"),
                    &format!(
                        "{}\n{} {}",
                        missing(r.get("evidence")),
                        r.get("checked_by"),
                        r.get("checked_on")
                    ),
                    &format!("{}\n{approval}", r.get("result")),
                    r.get("discrepancy"),
                ],
            );
        }
        doc.add(checks);
        let mut s = Section::new(
            "Podpisy stron",
            [
                ("Rola", 30.),
                ("Imię i nazwisko", 35.),
                ("Data i podpis", 35.),
            ],
        )
        .required();
        for who in ["Przekazujący", "Przyjmujący", "Przedstawiciel inwestora"] {
            s.values(None, &[who, "\n\n", "\n\n"])
        }
        doc.add(s)
    }
}

// Keep free-form project data out of the compliance overview, including file names,
// notes, Windows aliases and operator-entered decisions. IDs still open the evidence
// inside the project. Explanations use a fixed, auditable vocabulary.
fn review_ksc(doc: &mut Document, reg: &Register) {
    use crate::audit::rules::{RULES, VERSION, Verdict};
    let ids: BTreeMap<_, _> = reg
        .rows("entity")
        .enumerate()
        .map(|(i, r)| (r.id, format!("P-{:02}", i + 1)))
        .collect();
    let mut s=Section::new("Pokrycie wymagań dla podmiotu",[("Podmiot / ID",15.),("Wymaganie",24.),("Wynik",18.),("Podstawa oceny",23.),("Odnośniki do rejestru",20.)]).required().explain("Brak kwalifikacji spółki, aktualnego sprawdzenia prawa lub właściwego dowodu wymaga oceny ręcznej. Odnośniki skrócone są rozstrzygane w chronionym projekcie.");
    let mut matrix = Section::new(
        "Podstawa i wymagany materiał",
        [
            ("ID", 10.),
            ("Przepis", 22.),
            ("Wymagany dowód", 27.),
            ("Odpowiedzialność", 17.),
            ("Weryfikacja", 24.),
        ],
    )
    .required();
    let mut total = 0;
    let mut resolved = 0;
    let mut exempt = 0;
    for rule in RULES.iter().filter(|v| v.group == "ksc") {
        matrix.values(
            None,
            &[
                &rule.code,
                &format!("{}\n{}\n{}", rule.basis, rule.version, rule.reference),
                &rule.required,
                &rule.owner,
                &rule.retest,
            ],
        );
        for result in reg
            .rows("finding")
            .filter(|r| r.get("group") == "ksc" && r.get("id") == rule.code)
        {
            let party = result
                .get("entity")
                .parse::<Id>()
                .ok()
                .and_then(|id| ids.get(&id));
            let status = if result.get("version") != VERSION || party.is_none() {
                Verdict::Manual
            } else {
                Verdict::of(result.get("result"))
            };
            let basis = match status {
                Verdict::Pass => "Ocena recenzenta w zakresie podmiotu. Wymaga aktualnego dowodu.",
                Verdict::Fail => "Udokumentowana rozbieżność wskazana przez recenzenta.",
                Verdict::Partial => "Częściowy dowód lub zatwierdzony wyjątek.",
                Verdict::Unknown => "Brakuje ważnych dowodów wykonania.",
                Verdict::Na => "Indywidualne wyłączenie. Uzasadnienie w decyzji.",
                Verdict::Manual => {
                    "Sprawdź zakres, podstawę, terminy i decyzję osoby odpowiedzialnej."
                }
            };
            let links = result
                .refs
                .iter()
                .map(|id| short(*id))
                .collect::<Vec<_>>()
                .join("\n");
            s.values(
                Some(result.id),
                &[
                    &format!("{}\n{}", party.map_or("—", String::as_str), rule.code),
                    &rule.name,
                    status.code(),
                    basis,
                    missing(&links),
                ],
            );
            if status == Verdict::Na {
                exempt += 1
            } else {
                total += 1;
                if matches!(status, Verdict::Pass | Verdict::Fail | Verdict::Partial) {
                    resolved += 1
                }
            }
        }
    }
    let expected = RULES.iter().filter(|v| v.group == "ksc").count() * ids.len().max(1);
    s.note = format!(
        "Rozpatrzono {} pozycji. Oceniono {resolved} z {total} w analizie, oznaczono jako niestosowalne {exempt}. {} {}",
        s.rows.len(),
        if expected != s.rows.len() {
            "Brak kompletnego przeglądu. Uruchom profil pełny."
        } else {
            ""
        },
        s.note
    );
    matrix.note = format!(
        "Katalog {VERSION}. Podstawa czasowa w słowniku wymagań. Pola i kryteria pomocnicze nie są urzędowym formularzem. Zastosowanie ustala właściwy podmiot."
    );
    doc.add(s);
    doc.add(matrix)
}
fn protect(doc: &mut Document) {
    use crate::catalog::safe_text;
    use std::sync::LazyLock;
    static PATH: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)(?:\b[A-Z]:[\\/]|\\\\[^\\]+\\|file:///)[^\r\n]*").unwrap()
    });
    let clean = |s: &mut String| {
        if !s.is_empty() {
            *s = safe_text(&PATH.replace_all(s, "[lokalizacja pominięta]"));
        }
    };
    for f in [&mut doc.author, &mut doc.site, &mut doc.organization] {
        clean(f)
    }
    for s in &mut doc.sections {
        clean(&mut s.note);
        for value in s.rows.iter_mut().flatten() {
            clean(value)
        }
    }
    if let Some(g) = &mut doc.graph {
        for n in g.nodes.values_mut() {
            for v in [
                &mut n.name,
                &mut n.role,
                &mut n.domain,
                &mut n.group,
                &mut n.zone,
                &mut n.detail,
            ] {
                clean(v)
            }
        }
        for l in &mut g.links {
            for v in [
                &mut l.port_a,
                &mut l.port_b,
                &mut l.kind,
                &mut l.domain,
                &mut l.explanation,
            ] {
                clean(v)
            }
            l.details.retain(|k, _| crate::catalog::safe_key(k));
            for v in l.details.values_mut().chain(&mut l.conflicts) {
                clean(v)
            }
        }
        for w in &mut g.warnings {
            clean(w)
        }
    }
}
fn results(doc: &mut Document, reg: &Register) {
    let mut counts = BTreeMap::<&str, [usize; 6]>::new();
    for r in reg.rows("finding") {
        let idx = match r.get("result") {
            "PASS" => 0,
            "FAIL" => 1,
            "PARTIAL" => 2,
            "MANUAL_REVIEW" => 3,
            "NOT_APPLICABLE" => 4,
            _ => 5,
        };
        counts.entry(r.get("group")).or_default()[idx] += 1;
    }
    let mut tab=Section::new("Wyniki według zakresu",[("Zakres",22.),("PASS",10.),("FAIL",10.),("PARTIAL",15.),("Ręcznie",14.),("Nie dotyczy",14.),("Nieznane",15.)]).explain("Ocena ręczna i brak danych nie są dowodem spełnienia warunku. Liczby pozycji nie są wynikiem certyfikacji.");
    for (k, v) in counts {
        let key = match k {
            "ksc" => "KSC",
            "standard" => "Wzorzec",
            "router" => "Router",
            "guidance" => "Zalecenia",
            "traffic" => "Przepływy",
            _ => "Pozostałe",
        };
        let mut row = vec![key.to_string()];
        row.extend(v.map(|x| x.to_string()));
        tab.push(row, None)
    }
    doc.add(tab);
    let mut needs = Section::new(
        "Sprawy do rozstrzygnięcia",
        [
            ("ID", 13.),
            ("Wymaganie", 28.),
            ("Ocena", 17.),
            ("Następny krok", 42.),
        ],
    );
    let mut items = reg
        .rows("finding")
        .filter(|r| !matches!(r.get("result"), "PASS" | "NOT_APPLICABLE"))
        .collect::<Vec<_>>();
    items.sort_by_key(|r| {
        (
            match r.get("result") {
                "FAIL" => 0,
                "PARTIAL" => 1,
                _ => 2,
            },
            r.get("id"),
        )
    });
    for r in items.iter().take(6) {
        needs.values(
            Some(r.id),
            &[r.get("id"), r.get("name"), r.get("result"), r.get("retest")],
        );
    }
    if items.len() > 6 {
        needs.note = format!(
            "Pokazano 6 z {} pozycji, zaczynając od niezgodności. Pełna lista w macierzy wymagań.",
            items.len()
        )
    }
    if !needs.rows.is_empty() {
        doc.add(needs)
    }
}

#[cfg(test)]
mod audience {
    use super::*;
    #[test]
    fn investor_preserves_parallel_confirmed_cables_without_linkable_labels() {
        let mut g = Topology::default();
        let endpoints = [Id::new_v4(), Id::new_v4(), Id::new_v4()];
        for &id in &endpoints {
            g.nodes.insert(
                id,
                topology::Node {
                    id,
                    name: "Private-Identifier".into(),
                    asset: true,
                    domain: "Private-Domain".into(),
                    ..Default::default()
                },
            );
        }
        let [a, b, c] = endpoints;
        for (i, (a, b, confidence)) in [
            (a, b, Strength::Field),
            (a, b, Strength::Field),
            (b, a, Strength::Field),
            (a, c, Strength::Unknown),
            (b, c, Strength::Conflict),
        ]
        .into_iter()
        .enumerate()
        {
            g.links.push(topology::Link {
                a,
                b,
                confidence,
                id: Id::new_v4(),
                kind: "cable".into(),
                port_a: format!("Private-Slot{i}"),
                port_b: format!("Private-P{i}"),
                ..Default::default()
            })
        }
        let out = investor_graph(&g);
        assert_eq!(out, investor_graph(&g));
        assert_eq!(out.nodes.len(), 3);
        assert_eq!(out.links.len(), 3);
        assert_eq!(out.links.iter().map(|l| l.id).collect::<Ids>().len(), 3);
        assert!(
            out.links
                .iter()
                .all(|l| l.is_cable() && l.port_a.is_empty() && l.port_b.is_empty())
        );
        assert_eq!(
            out.links
                .iter()
                .flat_map(|l| [l.a, l.b])
                .collect::<Ids>()
                .len(),
            2
        );
        let s = serde_json::to_string(&out).unwrap();
        assert!(!s.contains("Private"));
        assert!(
            !endpoints
                .into_iter()
                .chain(g.links.iter().map(|l| l.id))
                .any(|id| s.contains(&id.to_string()))
        );
    }
}
