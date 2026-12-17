use super::{
    Page, Paper,
    pages::{fit, wrap},
};
use crate::{
    classify::{Evidence, Review, index},
    correlate::warnings,
    diff::{Changes, diff, values},
    domain::iso,
    model::*,
};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct Section {
    pub title: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}
impl Section {
    pub fn new(title: &str, columns: &[&str]) -> Self {
        Self {
            title: title.into(),
            columns: columns.iter().map(|s| s.to_string()).collect(),
            rows: Vec::new(),
        }
    }
    fn push<const N: usize>(&mut self, row: [String; N]) {
        self.rows.push(row.into())
    }
}
#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
pub enum Kind {
    Network,
    Changes,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub kind: Kind,
    pub title: String,
    pub site: String,
    pub operator: String,
    pub date: String,
    pub adapter: String,
    pub ranges: String,
    pub profile: String,
    pub sections: Vec<Section>,
    /// Bloki PDF: hosty z otwartymi portami albo hosty ze zmianami.
    pub blocks: Vec<Card>,
    pub notes: Vec<String>,
    /// Logo firmy na stronie tytułowej (z ustawień aplikacji).
    #[serde(skip)]
    pub logo: Option<std::sync::Arc<super::image::Image>>,
    /// Data i godzina eksportu (stopka każdej strony).
    pub exported: String,
}

pub fn identities(r: &Review) -> BTreeMap<Uuid, String> {
    let evidence = index(&r.scan);
    r.hosts
        .iter()
        .map(|h| {
            let e = &evidence[&h.id];
            let parts = [
                h.label.as_str(),
                e.first(ObservationKey::Name),
                e.first(ObservationKey::Ip),
                e.first(ObservationKey::Mac),
            ];
            let s = parts
                .into_iter()
                .filter(|v| !v.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            (h.id, if s.is_empty() { h.id.to_string() } else { s })
        })
        .collect()
}

fn cell(s: &str) -> String {
    if s.trim_start_matches(|c: char| c.is_whitespace() || c.is_control() || c == '\u{feff}')
        .starts_with(['=', '+', '-', '@'])
        || s.starts_with(['\t', '\n', '\r'])
    {
        format!("'{s}")
    } else {
        s.into()
    }
}
pub(crate) fn encode(rows: impl IntoIterator<Item = Vec<String>>) -> Result<Vec<u8>> {
    let mut out = csv::WriterBuilder::new()
        .delimiter(b';')
        .terminator(csv::Terminator::CRLF)
        .flexible(true)
        .from_writer(vec![239, 187, 191]);
    for row in rows {
        out.write_record(row.iter().map(|s| cell(s)))?
    }
    Ok(out.into_inner()?)
}
pub fn host_table(r: &Review, filter: Option<&BTreeSet<Uuid>>) -> Section {
    use ObservationKey::*;
    let mut rows = Section::new(
        "Hosty",
        &[
            "IP",
            "MAC",
            "Nazwa",
            "Producent",
            "Model",
            "Firmware",
            "Rola",
            "Lokalizacja",
            "Notatka",
            "Usługi",
            "Uwagi",
        ],
    );
    let flags = warnings(&r.scan);
    let evidence = index(&r.scan);
    for h in &r.hosts {
        if filter.is_some_and(|ids| !ids.contains(&h.id)) {
            continue;
        }
        let e = &evidence[&h.id];
        let ports = e
            .services
            .iter()
            .filter(|s| s.state == PortState::Open)
            .map(|s| format!("{}/{} {}", s.proto, s.port, s.name))
            .collect::<Vec<_>>()
            .join(", ");
        rows.push([
            values(e, Ip),
            values(e, Mac),
            if h.label.is_empty() {
                values(e, Name)
            } else {
                h.label.clone()
            },
            h.manual(Vendor)
                .map_or_else(|| values(e, Vendor), str::to_owned),
            h.manual(Model)
                .map_or_else(|| values(e, Model), str::to_owned),
            h.manual(Firmware)
                .map_or_else(|| values(e, Firmware), str::to_owned),
            h.role.clone(),
            h.location.clone(),
            h.note.clone(),
            ports,
            flags[&h.id].join(", "),
        ]);
    }
    rows
}
pub fn csv_hosts(r: &Review, filter: &BTreeSet<Uuid>) -> Result<Vec<u8>> {
    let table = host_table(r, Some(filter));
    encode(std::iter::once(table.columns).chain(table.rows))
}

impl Report {
    fn new(kind: Kind, title: &str, site: &str, operator: &str, s: &Scan) -> Self {
        Self {
            kind,
            title: title.into(),
            site: site.into(),
            operator: operator.into(),
            date: iso(s.started),
            adapter: s.iface_name.clone(),
            ranges: s.ranges.join(", "),
            profile: s.profile.clone(),
            sections: vec![],
            blocks: vec![],
            notes: s
                .observations
                .iter()
                .filter(|o| o.key == ObservationKey::Egress)
                .flat_map(|o| o.value.split(" · "))
                .map(|line| format!("Wyjście do Internetu · {line}"))
                .collect(),
            logo: None,
            exported: crate::domain::local(crate::domain::now()),
        }
    }

    pub fn network(site: &str, operator: &str, r: &Review) -> Self {
        use ObservationKey::*;
        let mut doc = Self::new(Kind::Network, "Przegląd sieci", site, operator, &r.scan);
        let ids = identities(r);
        let open = |s: &&Service| s.state == PortState::Open;
        let mut services = Section::new(
            "Otwarte porty",
            &["Host", "Protokół", "Port", "Usługa", "Baner"],
        );
        for s in r.scan.services.iter().filter(open) {
            services.push([
                ids[&s.host_id].clone(),
                s.proto.clone(),
                s.port.to_string(),
                if s.name.is_empty() {
                    "Usługa nieustalona".into()
                } else {
                    s.name.clone()
                },
                s.banner.clone(),
            ]);
        }
        let mut summary = Section::new("Podsumowanie", &["Pozycja", "Liczba"]);
        summary.push(["Hosty".into(), r.hosts.len().to_string()]);
        summary.push(["Otwarte porty".into(), services.rows.len().to_string()]);
        let evidence = index(&r.scan);
        let mut hosts = r.hosts.iter().collect::<Vec<_>>();
        let first_ip = |h: &Host| {
            evidence[&h.id]
                .values(Ip)
                .filter_map(|v| v.parse::<std::net::IpAddr>().ok())
                .min()
        };
        hosts.sort_by_key(|h| (first_ip(h).is_none(), first_ip(h)));
        for h in hosts {
            let e = &evidence[&h.id];
            let name = if h.label.is_empty() {
                values(e, Name)
            } else {
                h.label.clone()
            };
            let ip = values(e, Ip);
            let title = [name.as_str(), ip.as_str()]
                .into_iter()
                .filter(|v| !v.is_empty())
                .collect::<Vec<_>>()
                .join("  ·  ");
            let mut ports = e
                .services
                .iter()
                .filter(|s| s.state == PortState::Open)
                .collect::<Vec<_>>();
            ports.sort_by_key(|s| (s.proto.clone(), s.port));
            ports.dedup_by_key(|s| (s.proto.clone(), s.port));
            doc.blocks.push(Card {
                title: if title.is_empty() {
                    h.id.to_string()
                } else {
                    title
                },
                details: host_details(h, e),
                items: if ports.is_empty() {
                    vec!["Brak otwartych portów".into()]
                } else {
                    ports
                        .iter()
                        .map(|s| {
                            let name = if s.name.is_empty() {
                                "usługa nieustalona"
                            } else {
                                &s.name
                            };
                            format!("{} {} {name}", s.proto.to_uppercase(), s.port)
                        })
                        .collect()
                },
                tag: String::new(),
                inline: true,
            });
        }
        doc.notes.push(
            match r.scan.status {
                ScanStatus::Complete => "Wyniki odnoszą się do zakresu i czasu przeglądu.",
                ScanStatus::Import => {
                    "Import offline. Brak wpisu w pliku nie potwierdza nieobecności hosta."
                }
                ScanStatus::Stopped => "Przegląd zatrzymany. Wyniki częściowe.",
                ScanStatus::Interrupted => "Przegląd przerwany. Wyniki częściowe.",
            }
            .into(),
        );
        doc.notes
            .push("Raport pokazuje tylko porty, które odpowiedziały jako otwarte.".into());
        for i in &r.scan.imports {
            doc.notes.push(format!("{} · SHA-256 {}", i.name, i.sha256));
        }
        let mut limits = Section::new("Ograniczenia", &["Pochodzenie i zakres danych"]);
        for n in &doc.notes {
            limits.push([n.clone()]);
        }
        doc.sections = vec![summary, host_table(r, None), services, limits];
        doc
    }

    pub fn changes(site: &str, operator: &str, prev: Option<&Review>, r: &Review) -> Result<Self> {
        let Some(old) = prev else {
            anyhow::bail!("Raport zmian wymaga dwóch przeglądów.")
        };
        ensure!(
            old.scan.id != r.scan.id,
            "Wybierz dwa różne przeglądy tego samego obiektu."
        );
        let mut report = Self::new(
            Kind::Changes,
            "Zmiany od poprzedniego przeglądu",
            site,
            operator,
            &r.scan,
        );
        let mut ids = identities(old);
        ids.extend(identities(r));
        let changes = diff(old, r);
        let rows = change_section(
            &format!("Porównanie z {}", iso(old.scan.started)),
            &changes,
            &ids,
        );
        // Opis hosta z bieżącego przeglądu, a dla hostów, które zniknęły, z poprzedniego.
        let mut described = BTreeMap::new();
        for review in [old, r] {
            let evidence = index(&review.scan);
            for h in &review.hosts {
                described.insert(ids[&h.id].clone(), host_details(h, &evidence[&h.id]));
            }
        }
        for block in rows.rows.chunk_by(|a, b| a[0] == b[0]) {
            let mut card = Card {
                title: block[0][0].clone(),
                details: described.get(&block[0][0]).cloned().unwrap_or_default(),
                items: vec![],
                tag: block[0][1].clone(),
                inline: false,
            };
            for row in block {
                if !row[3].is_empty() || !row[4].is_empty() {
                    let dash = |v: &str| {
                        if v.is_empty() {
                            "—".to_owned()
                        } else {
                            v.to_owned()
                        }
                    };
                    card.items.push(format!(
                        "{}:  {}  →  {}",
                        row[2],
                        dash(&row[3]),
                        dash(&row[4])
                    ));
                } else if !row[2].is_empty() {
                    card.details.push(row[2].clone());
                }
                if row[1] != card.tag && !card.tag.contains(&row[1]) {
                    card.tag = format!("{} · {}", card.tag, row[1]);
                }
            }
            report.blocks.push(card);
        }
        report.notes.push(format!(
            "Porównanie przeglądu z {} z przeglądem z {}.",
            iso(r.scan.started),
            iso(old.scan.started)
        ));
        report.sections.push(rows);
        let now = changes
            .added
            .iter()
            .chain(&changes.unchecked)
            .chain(changes.changed.keys())
            .copied()
            .collect::<BTreeSet<_>>();
        let mut hosts = host_table(r, Some(&now));
        hosts.title = "Hosty ze zmianami".into();
        let mut gone = host_table(old, Some(&changes.missing));
        gone.title = "Hosty, które zniknęły".into();
        report
            .sections
            .extend([hosts, gone].into_iter().filter(|s| !s.rows.is_empty()));
        Ok(report)
    }
    fn meta(&self) -> [(&'static str, &str); 6] {
        [
            ("Obiekt", &self.site),
            ("Data", &self.date),
            ("Wykonawca", &self.operator),
            ("Karta", &self.adapter),
            ("Zakres", &self.ranges),
            ("Profil", &self.profile),
        ]
    }
    pub fn json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(self)?)
    }
    pub fn csv(&self) -> Result<Vec<u8>> {
        let mut rows = vec![vec![self.title.clone(), String::new()]];
        rows.extend(self.meta().map(|(k, v)| vec![k.into(), v.into()]));
        for section in &self.sections {
            rows.push(vec![section.title.clone()]);
            rows.push(section.columns.clone());
            rows.extend(section.rows.iter().cloned());
        }
        encode(rows)
    }
}

/// Opis hosta w raporcie: „MAC / Producent / Model / Firmware” oraz „Rola / Lokalizacja /
/// Notatka”. Ręczne wartości z opisu hosta mają pierwszeństwo przed wykrytymi.
fn host_details(h: &Host, e: &Evidence<'_>) -> Vec<String> {
    use ObservationKey::*;
    let pick = |k| h.manual(k).map_or_else(|| values(e, k), str::to_owned);
    let labelled = |pairs: &[(&str, String)]| {
        pairs
            .iter()
            .filter(|(_, v)| !v.trim().is_empty())
            .map(|(k, v)| {
                // Krótka wartość nie jest rozdzielana od etykiety przy łamaniu wiersza.
                let v = v.trim();
                let v = if v.chars().count() <= 24 {
                    v.replace(' ', "\u{a0}")
                } else {
                    v.to_owned()
                };
                format!("{k}:\u{a0}{v}")
            })
            .collect::<Vec<_>>()
            .join("   ")
    };
    [
        labelled(&[
            ("MAC", values(e, Mac)),
            ("Producent", pick(Vendor)),
            ("Model", pick(Model)),
            ("Firmware", pick(Firmware)),
        ]),
        labelled(&[
            ("Rola", h.role.clone()),
            ("Lokalizacja", h.location.clone()),
            ("Notatka", h.note.replace(['\r', '\n'], " ")),
        ]),
    ]
    .into_iter()
    .filter(|l| !l.is_empty())
    .collect()
}

pub fn change_section(title: &str, d: &Changes, names: &BTreeMap<Uuid, String>) -> Section {
    let mut rows = Section::new(title, &["Host", "Zmiana", "Pole", "Przed", "Po"]);
    for id in d
        .added
        .iter()
        .chain(&d.missing)
        .chain(&d.unchecked)
        .chain(d.changed.keys().filter(|id| !d.unchecked.contains(id)))
    {
        let label = names.get(id).cloned().unwrap_or_else(|| id.to_string());
        if d.unchecked.contains(id) && d.changed.contains_key(id) {
            rows.push([
                label.clone(),
                "Nie sprawdzono".into(),
                "Część oczekiwanych danych".into(),
                String::new(),
                String::new(),
            ]);
        }
        if let Some(fields) = d.changed.get(id) {
            for field in fields {
                rows.push([
                    label.clone(),
                    "Zmieniony".into(),
                    field.field.clone(),
                    field.before.clone(),
                    field.after.clone(),
                ]);
            }
        } else {
            rows.push([
                label,
                d.status(*id).into(),
                if d.possible.contains_key(id) {
                    "Możliwa wymiana".into()
                } else {
                    String::new()
                },
                String::new(),
                String::new(),
            ]);
        }
    }
    rows
}

const INK: [u8; 3] = [24, 24, 28];
const MUTED: [u8; 3] = [112, 112, 120];
const ACCENT: [u8; 3] = [214, 36, 42];
const CARD: [u8; 3] = [245, 245, 247];
const RULE: [u8; 3] = [222, 222, 228];
const MARGIN: f32 = 34.;
const GAP: f32 = 8.;
const TOP: f32 = 72.;
const BOTTOM: f32 = 808.;

/// Blok raportu: host z otwartymi portami albo host ze zmianami.
#[derive(Debug, Serialize)]
pub struct Card {
    pub title: String,
    pub details: Vec<String>,
    pub items: Vec<String>,
    pub tag: String,
    /// Pozycje w jednym ciągu (porty), zamiast po jednej w wierszu (zmiany).
    #[serde(skip)]
    pub inline: bool,
}

struct Line {
    pt: f32,
    bold: bool,
    rgb: [u8; 3],
    text: String,
    rule: bool,
}

impl Card {
    /// Wiersze bloku dla kolumny o szerokości `width`; najwyżej `max` punktów wysokości.
    fn lay(&self, width: f32, max: f32) -> (Vec<Line>, f32) {
        let mut out = Vec::new();
        let mut push = |pt: f32, bold: bool, rgb: [u8; 3], text: &str| {
            for t in wrap(text, width, pt, bold) {
                out.push(Line {
                    pt,
                    bold,
                    rgb,
                    text: t,
                    rule: false,
                });
            }
        };
        if !self.tag.is_empty() {
            push(7.5, true, ACCENT, &self.tag.to_uppercase());
        }
        push(10., true, INK, &self.title);
        for d in self.details.iter().filter(|d| !d.is_empty()) {
            push(7.8, false, MUTED, d);
        }
        if !self.items.is_empty() {
            if self.inline {
                push(8.6, false, INK, &self.items.join("   •   "));
            } else {
                for item in &self.items {
                    push(8.6, false, INK, item);
                }
            }
        }
        // Linia oddzielająca opis od portów/zmian.
        if let Some(n) = out.iter().position(|l| l.pt == 8.6) {
            out.insert(
                n,
                Line {
                    pt: 3.,
                    bold: false,
                    rgb: RULE,
                    text: String::new(),
                    rule: true,
                },
            );
        }
        let step = |l: &Line| l.pt * 1.32;
        let mut height = 16.;
        let mut keep = 0;
        for l in &out {
            if height + step(l) > max {
                break;
            }
            height += step(l);
            keep += 1;
        }
        if keep < out.len() {
            out.truncate(keep.saturating_sub(1));
            out.push(Line {
                pt: 8.,
                bold: false,
                rgb: MUTED,
                text: "… (dalsze pozycje w CSV)".into(),
                rule: false,
            });
        }
        (out, height)
    }
}

impl Report {
    fn sheet(&self, section: &str) -> Page {
        let mut page = Page::blank(Paper::Portrait, section);
        let head = format!("{}  ·  {}", self.site, self.title);
        page.center(28., 7.5, false, MUTED, fit(&head, 500., 7.5, false));
        let mid = page.width / 2.;
        page.line([mid - 14., 35.], [mid + 14., 35.], 1.2, ACCENT, false);
        page.center(56., 13., true, INK, fit(section, 500., 13., true));
        page
    }

    fn cover(&self) -> Page {
        let mut page = Page::blank(Paper::Portrait, "");
        let mid = page.width / 2.;
        let mut y = 150.;
        if let Some(logo) = &self.logo {
            let (w, h) = logo.size();
            let scale = (220. / w as f32).min(100. / h as f32);
            let (w, h) = (w as f32 * scale, h as f32 * scale);
            page.image([mid - w / 2., 110.], [w, h], std::sync::Arc::clone(logo));
            y = 110. + h + 70.;
        }
        let y = y.max(250.);
        page.center(y, 11., true, ACCENT, "NEXORA SCAN");
        let title = wrap(&self.title, 470., 30., true);
        let mut y = y + 46.;
        for line in &title {
            page.center(y, 30., true, INK, line);
            y += 36.;
        }
        if !self.site.is_empty() {
            for line in wrap(&self.site, 470., 18., false) {
                page.center(y + 4., 18., false, INK, line);
                y += 24.;
            }
        }
        y += 22.;
        page.line([mid - 30., y], [mid + 30., y], 2., ACCENT, false);
        y += 46.;
        for (key, val) in self.meta().into_iter().skip(1) {
            if val.is_empty() {
                continue;
            }
            page.center(y, 8.5, true, MUTED, key.to_uppercase());
            for line in wrap(val, 440., 12., false).into_iter().take(3) {
                page.center(y + 17., 12., false, INK, line);
                y += 16.;
            }
            y += 30.;
        }

        page
    }

    fn cards(
        &self,
        title: &str,
        cards: &[&Card],
        empty: &str,
        pages: &mut Vec<Page>,
    ) -> Result<()> {
        let width = 595.276 - 2. * MARGIN;
        let col = (width - GAP) / 2.;
        let mut page = self.sheet(title);
        let mut y = TOP;
        if cards.is_empty() {
            page.center(TOP + 20., 10., false, MUTED, empty);
        }
        // Dwie kolumny; wiersz ma wysokość wyższego bloku.
        for row in cards.chunks(2) {
            let laid = row
                .iter()
                .map(|c| c.lay(col - 20., BOTTOM - TOP))
                .collect::<Vec<_>>();
            let height = laid.iter().map(|l| l.1).fold(0., f32::max);
            if y + height > BOTTOM {
                pages.push(page);
                ensure!(pages.len() < 10000, "Zbyt wiele stron. Zawęź zakres.");
                page = self.sheet(title);
                y = TOP;
            }
            for (n, (lines, _)) in laid.iter().enumerate() {
                let x = MARGIN + n as f32 * (col + GAP);
                page.rect([x, y], [col, height], CARD);
                page.rect([x, y], [col, 2.], ACCENT);
                let mut ly = y + 8.;
                for l in lines {
                    ly += l.pt * 1.32;
                    if l.rule {
                        page.line(
                            [x + 10., ly - 2.],
                            [x + col - 10., ly - 2.],
                            0.5,
                            RULE,
                            false,
                        );
                        continue;
                    }
                    page.text(
                        [x + 10., ly - l.pt * 0.25],
                        l.pt,
                        l.bold,
                        l.rgb,
                        l.text.clone(),
                    );
                }
            }
            y += height + GAP;
        }
        pages.push(page);
        Ok(())
    }

    pub fn pages(&self) -> Result<Vec<Page>> {
        let mut pages = vec![self.cover()];
        let empty = if self.kind == Kind::Changes {
            "Brak zmian."
        } else {
            "Nie znaleziono hostów."
        };
        let heading = if self.kind == Kind::Changes {
            "Zmiany"
        } else {
            "Hosty i otwarte porty"
        };
        let notes = Card {
            title: "Uwagi".into(),
            details: vec![],
            items: self.notes.clone(),
            tag: String::new(),
            inline: false,
        };
        let none = Card {
            title: empty.into(),
            details: vec![],
            items: vec![],
            tag: String::new(),
            inline: false,
        };
        let mut list = self.blocks.iter().collect::<Vec<_>>();
        if list.is_empty() {
            list.push(&none);
        }
        if !self.notes.is_empty() {
            list.push(&notes);
        }
        self.cards(heading, &list, empty, &mut pages)?;
        let count = pages.len();
        let mark = super::app_mark();
        let label = "Wygenerowane przez";
        let lw = super::pages::width(label, 7.5, false);
        for (i, page) in pages.iter_mut().enumerate() {
            let y = 826.;
            page.line(
                [MARGIN, y - 12.],
                [page.width - MARGIN, y - 12.],
                0.5,
                RULE,
                false,
            );
            page.text([MARGIN, y], 7.5, false, MUTED, label);
            page.image(
                [MARGIN + lw + 4., y - 7.5],
                [9., 9.],
                std::sync::Arc::clone(&mark),
            );
            page.text([MARGIN + lw + 16., y], 7.5, true, INK, "Nexora Scan");
            let date = &self.exported;
            let dw = super::pages::width(date, 7.5, false);
            page.text(
                [page.width - MARGIN - dw, y],
                7.5,
                false,
                MUTED,
                date.clone(),
            );
            if i > 0 {
                page.center(y, 7.5, true, MUTED, format!("{}  /  {count}", i + 1));
            }
        }
        Ok(pages)
    }
    pub fn pdf(&self) -> Result<Vec<u8>> {
        super::pdf(&self.pages()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Fixture, ScanEvent, replay};
    fn sample(f: Fixture) -> Result<Review> {
        let mut rows = vec![];
        let mut services = vec![];
        let mut links = vec![];
        for event in replay(f, &Default::default())? {
            match event {
                ScanEvent::Host(_, o, s) => {
                    rows.extend(o);
                    services.extend(s);
                }
                ScanEvent::Link(l) => links.push(l),
                ScanEvent::Finished(mut scan) => {
                    scan.observations = rows;
                    scan.services = services;
                    scan.links = links;
                    return Ok(Review::new(scan, &[]));
                }
            }
        }
        anyhow::bail!("Brak wyników testowych.")
    }
    #[test]
    fn host_card_moves_whole_to_the_next_portrait_page() -> Result<()> {
        let mut report = Report::network("Łódź", "", &sample(Fixture::First)?);
        let card = |i: usize| Card {
            title: format!("Panel {i}"),
            details: vec!["00:00:5E:00:53:0C".into()],
            items: vec!["TCP 502 Modbus".into()],
            tag: String::new(),
            inline: true,
        };
        report.blocks = (0..40).map(card).collect();
        report.notes.clear();
        let pages = report.pages()?;
        assert!(pages.len() > 2);
        for page in &pages {
            assert_eq!((page.width, page.height), Paper::Portrait.size());
        }
        // Każdy panel w całości na jednej stronie: tytuł i jego port razem.
        for i in 0..40 {
            let title = format!("Panel {i}");
            let page = pages
                .iter()
                .find(|p| {
                    p.ops
                        .iter()
                        .any(|o| matches!(o, super::super::Op::Text { s, .. } if *s == title))
                })
                .expect("panel");
            assert!(page.contains("TCP 502"));
        }
        Ok(())
    }

    #[test]
    fn both_sample_reviews_and_their_changes_share_exports() -> Result<()> {
        let mut a = sample(Fixture::First)?;
        let b = sample(Fixture::Second)?;
        assert!(Report::changes("", "", None, &a).is_err());
        let delta = diff(&a, &b);
        assert_eq!(
            (delta.added.len(), delta.missing.len(), delta.changed.len()),
            (1, 1, 3)
        );
        for doc in [
            Report::network("Łódź", "Anna", &a),
            Report::network("Łódź", "Anna", &b),
            Report::changes("Łódź", "Anna", Some(&a), &b)?,
        ] {
            let pages = doc.pages()?;
            assert!(pages[0].contains("NEXORA SCAN") && pages[0].contains("Łódź"));
            assert!(pages[1..].iter().all(|p| p.contains("Łódź")));
            let pdf = doc.pdf()?;
            assert!(pdf.starts_with(b"%PDF-1.7") && pdf.ends_with(b"%%EOF\n"));
            let json: serde_json::Value = serde_json::from_slice(&doc.json()?)?;
            assert_eq!(json["site"], "Łódź");
            assert!(String::from_utf8(doc.csv()?)?.contains("Łódź"));
        }
        a.hosts[0].label = " =1+1".into();
        let data = csv_hosts(&a, &[a.hosts[0].id].into())?;
        let text = String::from_utf8(data)?;
        assert!(text.starts_with("\u{feff}IP;MAC;Nazwa;"));
        assert!(text.contains("' =1+1"));
        assert_eq!(text.lines().count(), 2);
        Ok(())
    }
}
