//! One set of rows for the PDF, spreadsheet and JSON views of a review.
use super::{
    Page, Paper,
    pages::{fit, wrap},
};
use crate::{
    classify::{Review, index},
    correlate::warnings,
    diff::{Changes, diff, values},
    domain::iso,
    model::*,
    topology::offline::Map,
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
#[derive(Debug, Serialize)]
pub struct Report {
    pub title: String,
    pub site: String,
    pub operator: String,
    pub date: String,
    pub adapter: String,
    pub ranges: String,
    pub profile: String,
    pub demo: bool,
    pub sections: Vec<Section>,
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
            "Klasa",
            "Model",
            "Firmware",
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
            values(e, Vendor),
            h.class.label_pl().into(),
            values(e, Model),
            values(e, Firmware),
            ports,
            flags[&h.id].join(", "),
        ]);
    }
    rows
}
pub fn csv_hosts(r: &Review, filter: &BTreeSet<Uuid>) -> Result<Vec<u8>> {
    let mut table = host_table(r, Some(filter));
    if r.scan.is_demo() {
        table.columns.insert(0, "Źródło".into());
        for row in &mut table.rows {
            row.insert(0, "DEMO".into());
        }
    }
    encode(std::iter::once(table.columns).chain(table.rows))
}

impl Report {
    fn new(title: &str, site: &str, operator: &str, s: &Scan) -> Self {
        Self {
            title: title.into(),
            site: site.into(),
            operator: operator.into(),
            date: iso(s.started),
            adapter: s.iface_name.clone(),
            ranges: s.ranges.join(", "),
            profile: s.profile.clone(),
            demo: s.is_demo(),
            sections: vec![],
        }
    }

    pub fn network(site: &str, operator: &str, r: &Review) -> Self {
        let mut doc = Self::new("Przegląd sieci", site, operator, &r.scan);
        let mut summary = Section::new("Podsumowanie", &["Klasa lub podsieć", "Liczba hostów"]);
        for c in HostClass::ALL {
            summary.push([
                c.label_pl().into(),
                r.hosts.iter().filter(|h| h.class == c).count().to_string(),
            ]);
        }
        let ids = identities(r);
        let mut map = Section::new("Mapa L3", &["Podsieć", "Brama", "Host"]);
        for g in Map::from_review(r).groups {
            summary.push([g.subnet.clone(), g.hosts.len().to_string()]);
            let gateway = g
                .gateways
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            for id in g.hosts {
                map.push([g.subnet.clone(), gateway.clone(), ids[&id].clone()]);
            }
        }
        let mut services = Section::new(
            "Usługi",
            &["Host", "Protokół", "Port", "Stan", "Usługa", "Baner"],
        );
        for s in &r.scan.services {
            services.push([
                ids[&s.host_id].clone(),
                s.proto.clone(),
                s.port.to_string(),
                s.state.label_pl().into(),
                if s.state == PortState::Open && s.name.is_empty() {
                    "Usługa nieustalona".into()
                } else {
                    s.name.clone()
                },
                s.banner.clone(),
            ]);
        }
        let mut limits = Section::new("Ograniczenia", &["Pochodzenie i zakres danych"]);
        limits.push([match r.scan.status {
            ScanStatus::Complete if doc.demo => {
                "DEMO · dane przykładowe. Nie wykonano pomiaru sieci."
            }
            ScanStatus::Complete => "Wyniki odnoszą się do zakresu i czasu przeglądu.",
            ScanStatus::Import => {
                "Import offline. Brak wpisu w pliku nie potwierdza nieobecności hosta."
            }
            ScanStatus::Stopped => "Przegląd zatrzymany. Wyniki częściowe.",
            ScanStatus::Interrupted => "Przegląd przerwany. Wyniki częściowe.",
        }
        .into()]);
        limits.push(["Mapa L3 grupuje adresy według dostępnych prefiksów. FDB nie potwierdza przebiegu kabli.".into()]);
        for i in &r.scan.imports {
            limits.push([format!("{} · SHA-256 {}", i.name, i.sha256)]);
        }
        doc.sections = vec![summary, host_table(r, None), services, map, limits];
        doc
    }

    pub fn changes(site: &str, operator: &str, prev: Option<&Review>, r: &Review) -> Result<Self> {
        let Some(old) = prev else {
            anyhow::bail!("Raport zmian wymaga dwóch przeglądów.")
        };
        ensure!(
            old.scan.id != r.scan.id && old.scan.is_demo() == r.scan.is_demo(),
            "Wybierz dwa różne przeglądy tego samego obiektu."
        );
        let mut report = Self::new("Zmiany od poprzedniego przeglądu", site, operator, &r.scan);
        let mut ids = identities(old);
        ids.extend(identities(r));
        let changes = diff(old, r);
        let rows = change_section(
            &format!("Porównanie z {}", iso(old.scan.started)),
            &changes,
            &ids,
        );
        report.sections.push(rows);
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
        let mut rows = vec![vec![
            self.title.clone(),
            if self.demo {
                "DEMO".into()
            } else {
                String::new()
            },
        ]];
        rows.extend(self.meta().map(|(k, v)| vec![k.into(), v.into()]));
        for section in &self.sections {
            rows.push(vec![section.title.clone()]);
            rows.push(section.columns.clone());
            rows.extend(section.rows.iter().cloned());
        }
        encode(rows)
    }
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

const INK: [u8; 3] = [19, 43, 60];
const ACCENT: [u8; 3] = [0, 105, 106];
const WHITE: [u8; 3] = [255; 3];
const TINT: [u8; 3] = [234, 245, 245];

impl Report {
    fn sheet(&self, title: &str) -> Page {
        let mut page = Page::blank(Paper::Landscape, title);
        page.rect([0., 0.], [page.width, 6.], ACCENT);
        let badge = if self.demo {
            "NEXORA   /   DEMO   /   DANE PRZYKŁADOWE"
        } else {
            "NEXORA   /   PRZEGLĄDY"
        };
        page.text([32., 32.], 9., true, ACCENT, badge);
        page.text(
            [410., 32.],
            9.,
            false,
            INK,
            fit(
                &format!("{}    ·    {}", self.site, self.date),
                395.,
                9.,
                false,
            ),
        );
        page.text([32., 66.], 21., true, INK, fit(title, 770., 21., true));
        page
    }
    pub fn pages(&self) -> Result<Vec<Page>> {
        let mut cover = self.sheet("");
        cover.rect([32., 76.], [777., 107.], INK);
        cover.text([54., 141.], 30., true, WHITE, &self.title);
        for (i, (key, val)) in self.meta().into_iter().enumerate() {
            let y = 231. + 46. * i as f32;
            cover.text([54., y], 12., true, ACCENT, key);
            cover.text(
                [178., y],
                13.,
                false,
                INK,
                fit(if val.is_empty() { "—" } else { val }, 602., 13., false),
            );
            cover.line([54., y + 15.], [788., y + 15.], 0.5, TINT, false);
        }
        let mut pages = vec![cover];
        for table in &self.sections {
            ensure!(!table.columns.is_empty(), "Brak kolumn.");
            if table.title == "Mapa L3" && !table.rows.is_empty() {
                let mut page = self.sheet(&table.title);
                let mut y = 86.;
                for block in table.rows.chunk_by(|a, b| a.first() == b.first()) {
                    ensure!(block.iter().all(|row| row.len() == 3), "Niepełne dane L3.");
                    for part in block.chunks(36) {
                        let height = 40. + part.len().div_ceil(3) as f32 * 32.;
                        if y + height > 550. {
                            pages.push(page);
                            ensure!(pages.len() < 10000, "Zbyt wiele stron.");
                            page = self.sheet(&table.title);
                            y = 86.;
                        }
                        page.rect([32., y], [777., 29.], INK);
                        page.text(
                            [44., y + 19.],
                            11.,
                            true,
                            WHITE,
                            fit(&part[0][0], 370., 11., true),
                        );
                        let gateway = if part[0][1].is_empty() {
                            "nieustalona"
                        } else {
                            &part[0][1]
                        };
                        page.text(
                            [445., y + 19.],
                            10.,
                            true,
                            WHITE,
                            fit(&format!("Brama · {gateway}"), 348., 10., true),
                        );
                        for (i, row) in part.iter().enumerate() {
                            let x = 32. + (i % 3) as f32 * 260.;
                            let top = y + 33. + (i / 3) as f32 * 32.;
                            page.rect([x, top], [257., 29.], TINT);
                            page.rect([x, top], [2.5, 29.], ACCENT);
                            page.text(
                                [x + 9., top + 18.],
                                8.5,
                                false,
                                INK,
                                fit(&row[2], 239., 8.5, false),
                            );
                        }
                        y += height;
                    }
                }
                pages.push(page);
                continue;
            }
            let col = 777. / table.columns.len() as f32;
            let make = || {
                let mut page = self.sheet(&table.title);
                page.rect([32., 84.], [777., 24.], ACCENT);
                for (i, k) in table.columns.iter().enumerate() {
                    page.text(
                        [37. + col * i as f32, 100.],
                        9.,
                        true,
                        WHITE,
                        fit(k, col - 9., 9., true),
                    );
                }
                page
            };
            let mut page = make();
            if table.rows.is_empty() {
                page.text([37., 135.], 11., false, INK, "Brak pozycji.");
            }
            const TOP: f32 = 108.;
            const BOTTOM: f32 = 550.;
            const LINE: f32 = 17.;
            let mut y = TOP;
            for (n, row) in table.rows.iter().enumerate() {
                ensure!(row.len() == table.columns.len(), "Niespójna liczba kolumn.");
                let lines = row
                    .iter()
                    .map(|v| wrap(&v.replace(['\r', '\t'], " "), col - 11., 8.5, false))
                    .collect::<Vec<_>>();
                let count = lines.iter().map(Vec::len).max().unwrap_or_default().max(1);
                let height = count as f32 * LINE;
                for line in 0..count {
                    // Keep a row together if it fits on a fresh page. Only
                    // taller rows can continue underneath a repeated header.
                    let needed = if line == 0 && height <= BOTTOM - TOP {
                        height
                    } else {
                        LINE
                    };
                    if y + needed > BOTTOM {
                        pages.push(page);
                        ensure!(pages.len() < 10000, "Zbyt wiele stron. Zawęź zakres.");
                        page = make();
                        y = TOP;
                    }
                    if n % 2 == 0 {
                        page.rect([32., y], [777., LINE], TINT);
                    }
                    for (i, cell) in lines.iter().enumerate() {
                        if let Some(value) = cell.get(line) {
                            page.text([37. + col * i as f32, y + 12.], 8.5, false, INK, value);
                        }
                    }
                    y += LINE;
                }
            }
            pages.push(page);
        }
        let count = pages.len();
        for (i, page) in pages.iter_mut().enumerate() {
            page.text([32., 576.], 9., false, INK, &self.title);
            page.text(
                [724., 576.],
                9.,
                true,
                ACCENT,
                format!("{}   /   {count}", i + 1),
            );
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
    fn demo(f: Fixture) -> Result<Review> {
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
        anyhow::bail!("Brak wyników DEMO.")
    }
    #[test]
    fn wrapped_host_stays_together_at_the_last_line_of_a_page() -> Result<()> {
        let mut report = Report::network("Łódź", "", &demo(Fixture::First)?);
        for (before, expected) in [(24, 1), (25, 2)] {
            let mut table = Section::new("Usługi", &["Host"]);
            for i in 0..before {
                table.push([format!("Panel {i}")]);
            }
            table.push(["Sterownik\n00:00:5E:00:53:0C".into()]);
            report.sections = vec![table];
            let pages = report.pages()?;
            assert_eq!(pages.len(), expected + 1);
            assert!(pages[expected].contains("Sterownik"));
            assert!(pages[expected].contains("00:00:5E:00:53:0C"));
        }
        Ok(())
    }

    #[test]
    fn both_demo_reviews_and_their_changes_share_exports() -> Result<()> {
        let mut a = demo(Fixture::First)?;
        let b = demo(Fixture::Second)?;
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
            assert!(pages.iter().all(|p| p.contains("DEMO")));
            let pdf = doc.pdf()?;
            assert!(pdf.starts_with(b"%PDF-1.7") && pdf.ends_with(b"%%EOF\n"));
            let json: serde_json::Value = serde_json::from_slice(&doc.json()?)?;
            assert_eq!(json["site"], "Łódź");
            assert!(String::from_utf8(doc.csv()?)?.contains("Łódź"));
        }
        a.hosts[0].label = " =1+1".into();
        let data = csv_hosts(&a, &[a.hosts[0].id].into())?;
        let text = String::from_utf8(data)?;
        assert!(text.starts_with("\u{feff}Źródło;IP;MAC;Nazwa;"));
        assert!(text.contains("' =1+1"));
        assert_eq!(text.lines().count(), 2);
        Ok(())
    }
}
