//! The service catalogue (`assets/services.tsv`): which probe recognises
//! which service, the port hints, and the patterns for banners and pages.
//! A port number is only ever a hint; a service is named after an answer.
use crate::model::HostClass;
use anyhow::{Context, Result, bail, ensure};
use regex::bytes::{Regex, RegexBuilder};
use std::{collections::BTreeSet, sync::LazyLock};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    Passive,
    Safe,
    Ot,
    Port,
}

#[derive(Debug)]
pub struct Entry {
    pub id: String,
    pub service: String,
    pub transport: String,
    pub ports: Vec<(u16, u16)>,
    pub probe: String,
    pub level: Level,
    pub class: Option<HostClass>,
    pub vendor: Option<String>,
    pub pattern: Option<Regex>,
}

impl Entry {
    pub fn hints(&self, port: u16) -> bool {
        self.ports.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }
}

pub struct Catalog {
    pub entries: Vec<Entry>,
}

const SOURCE: &str = include_str!("../../assets/services.tsv");

pub static CATALOG: LazyLock<Catalog> =
    LazyLock::new(|| Catalog::parse(SOURCE).expect("assets/services.tsv"));

fn ports(text: &str) -> Result<Vec<(u16, u16)>> {
    if text == "-" {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(|p| {
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            let (a, b) = (a.parse::<u16>()?, b.parse::<u16>()?);
            ensure!(a > 0 && a <= b, "zakres portów {p}");
            Ok((a, b))
        })
        .collect()
}

impl Catalog {
    pub fn parse(source: &str) -> Result<Self> {
        let mut entries = Vec::new();
        let mut ids = BTreeSet::new();
        for (n, line) in source.lines().enumerate().skip(1) {
            if line.trim().is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            let [
                id,
                _area,
                service,
                transport,
                port_list,
                probe,
                level,
                class,
                vendor,
                pattern,
            ] = cols[..]
            else {
                bail!("wiersz {}: oczekiwano 10 kolumn", n + 1);
            };
            ensure!(ids.insert(id.to_string()), "powtórzony identyfikator {id}");
            ensure!(
                matches!(transport, "tcp" | "udp" | "l2"),
                "{id}: transport {transport}"
            );
            let level = match level {
                "passive" => Level::Passive,
                "safe" => Level::Safe,
                "ot" => Level::Ot,
                "port" => Level::Port,
                other => bail!("{id}: poziom {other}"),
            };
            let class = match class {
                "it" => Some(HostClass::It),
                "ot" => Some(HostClass::Ot),
                "cctv" => Some(HostClass::Cctv),
                "network" => Some(HostClass::Network),
                "-" => None,
                other => bail!("{id}: klasa {other}"),
            };
            let pattern = match pattern {
                "-" => None,
                p => Some(
                    RegexBuilder::new(p)
                        .unicode(false)
                        .dot_matches_new_line(true)
                        .size_limit(1 << 20)
                        .build()
                        .with_context(|| format!("{id}: wzorzec"))?,
                ),
            };
            ensure!(
                pattern.is_some() == matches!(probe, "banner" | "http"),
                "{id}: wzorzec tylko dla sond banner i http"
            );
            entries.push(Entry {
                id: id.into(),
                service: service.into(),
                transport: transport.into(),
                ports: ports(port_list).with_context(|| id.to_string())?,
                probe: probe.into(),
                level,
                class,
                vendor: (vendor != "-").then(|| vendor.to_string()),
                pattern,
            });
        }
        Ok(Self { entries })
    }

    /// The entry a probe's answer belongs to: one hinted by this port if
    /// several fit, otherwise the first in file order.
    pub fn named(&self, probe: &str, port: u16) -> Option<&Entry> {
        let fits = || self.entries.iter().filter(|e| e.probe == probe);
        fits().find(|e| e.hints(port)).or_else(|| fits().next())
    }

    /// The entry whose pattern matches a banner or page: a product
    /// fingerprint first, then one hinted by the port, then file order.
    pub fn matching(&self, probe: &str, port: u16, bytes: &[u8]) -> Option<(&Entry, String)> {
        let hit =
            |e: &&Entry| e.probe == probe && e.pattern.as_ref().is_some_and(|p| p.is_match(bytes));
        let entry = self
            .entries
            .iter()
            .filter(hit)
            .find(|e| e.vendor.is_some())
            .or_else(|| self.entries.iter().filter(hit).find(|e| e.hints(port)))
            .or_else(|| self.entries.iter().find(hit))?;
        let version = entry
            .pattern
            .as_ref()
            .and_then(|p| p.captures(bytes))
            .and_then(|c| c.name("v"))
            .map(|m| super::probes::text(m.as_bytes()))
            .unwrap_or_default();
        Some((entry, version))
    }

    /// Hint from the port number alone, shown in brackets.
    pub fn hint(&self, transport: &str, port: u16) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.transport == transport && e.hints(port))
    }

    pub fn class_of(&self, service: &str) -> Option<HostClass> {
        self.entries
            .iter()
            .filter(|e| e.service.eq_ignore_ascii_case(service))
            .find_map(|e| e.class)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_is_valid_and_complete() {
        let c = &*CATALOG;
        assert!(c.entries.len() >= 60, "{}", c.entries.len());
        for e in &c.entries {
            let wired = match e.probe.as_str() {
                "banner" | "http" | "port" | "capture" | "onvif" | "ssdp" | "mdns" => true,
                p if e.transport == "udp" => {
                    crate::scan::probes::udp::UNICAST.iter().any(|u| u.id == p)
                }
                p => crate::scan::probes::tcp(p).is_some(),
            };
            assert!(wired, "sonda {} bez implementacji", e.probe);
            if e.level == Level::Ot {
                assert!(e.class == Some(HostClass::Ot), "{}", e.id);
            }
        }
        for bad in ["a\tb", "id\tx\ty\ttcp\t1\tbanner\tpassive\t-\t-\t("] {
            assert!(Catalog::parse(&format!("header\n{bad}")).is_err());
        }
        let dup = "h\nx\tIT\tA\ttcp\t1\tport\tport\t-\t-\t-\nx\tIT\tA\ttcp\t1\tport\tport\t-\t-\t-";
        assert!(Catalog::parse(dup).is_err());
    }

    #[test]
    fn hinted_entries_win_but_the_port_never_names_a_service() {
        let c = &*CATALOG;
        assert_eq!(
            c.matching("banner", 21, b"220 ready\r\n")
                .unwrap()
                .0
                .service,
            "FTP"
        );
        assert_eq!(
            c.matching("banner", 25, b"220 ready\r\n")
                .unwrap()
                .0
                .service,
            "SMTP"
        );
        assert_eq!(
            c.matching("banner", 2222, b"SSH-2.0-dropbear_2022\r\n")
                .unwrap()
                .1,
            "dropbear_2022"
        );
        let page = b"HTTP/1.1 200 OK\r\nServer: App-webs/\r\n\r\n<title>login</title>";
        assert_eq!(
            c.matching("http", 8888, page).unwrap().0.vendor.as_deref(),
            Some("Hikvision")
        );
        assert_eq!(
            c.matching("http", 502, b"HTTP/1.0 404 Not Found\r\n\r\n")
                .unwrap()
                .0
                .service,
            "HTTP"
        );
        assert!(c.matching("banner", 22, b"hello").is_none());
        assert_eq!(c.hint("tcp", 8291).unwrap().service, "MikroTik Winbox");
        assert_eq!(c.class_of("OPC UA"), Some(HostClass::Ot));
    }
}
