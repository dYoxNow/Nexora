use crate::domain::*;
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{
    Reader,
    errors::SyntaxError,
    events::{BytesStart, Event},
};
use std::{
    io::BufRead,
    time::{Duration, Instant},
};
pub fn attrs(e: &BytesStart<'_>) -> Result<Fields> {
    let mut row = Fields::new();
    for (n, a) in e.attributes().with_checks(true).enumerate() {
        let a = a?;
        ensure!(
            n < 256 && a.key.as_ref().len() < 256 && a.value.len() <= 8 * 1024 * 1024,
            "Przekroczono limit atrybutu XML."
        );
        let key = a.key.as_ref().to_owned();
        if matches!(
            key.as_str(),
            "args" | "output" | "script" | "password" | "key" | "token"
        ) {
            continue;
        }
        ensure!(a.value.len() <= 65536, "Przekroczono limit wartości XML.");
        row.insert(
            key,
            crate::catalog::safe_text(&a.normalized_value(quick_xml::XmlVersion::Implicit1_0)?),
        );
    }
    Ok(row)
}
fn timestamp(s: &str) -> Time {
    s.parse::<i64>()
        .ok()
        .filter(|v| *v > 0 && *v < 253402300800)
        .map_or(0, |t| t * 1000)
}
pub fn nmap(project: Id, domain: &str, name: &str, data: &[u8]) -> Result<Source> {
    ensure!(!domain.trim().is_empty(), "Nadaj domenę raportowi.");
    ensure!(data.len() as u64 <= super::MAX_FILE, "Za duży plik XML.");
    let mut src = Source::new(project, domain, name, "Nmap XML", data);
    parse(data, &mut src, || false)?;
    Ok(src)
}
pub fn parse<R: BufRead>(input: R, src: &mut Source, cancel: impl Fn() -> bool) -> Result<()> {
    let mut reader = Reader::from_reader(input);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().trim_text(true);
    let mut buf = Vec::with_capacity(4096);
    let mut host = None;
    let mut port = None;
    let mut stack: Vec<String> = Vec::new();
    let mut root = false;
    let mut closed = false;
    let mut finished = false;
    let mut doctype = false;
    let mut declaration = false;
    let mut total_ports = 0usize;
    let start = Instant::now();
    let mut count = 0usize;
    loop {
        count += 1;
        if count % 512 == 1 {
            ensure!(
                count < 8_000_000
                    && reader.buffer_position() <= super::MAX_FILE
                    && start.elapsed() < Duration::from_secs(90),
                "Przekroczono limit odczytu XML."
            );
            ensure!(!cancel(), "Anulowano odczyt XML.");
        }
        let event = match reader.read_event_into(&mut buf) {
            // Finite files may end halfway through an element. Only complete
            // host records before that element have evidential value.
            Err(quick_xml::Error::Syntax(
                SyntaxError::UnclosedTag
                | SyntaxError::UnclosedSingleQuotedAttributeValue
                | SyntaxError::UnclosedDoubleQuotedAttributeValue,
            )) if !src.hosts.is_empty() && !closed && !stack.is_empty() => break,
            result => result.context("Uszkodzony XML")?,
        };
        match event {
            Event::Decl(d) => {
                ensure!(
                    !root && !doctype && !declaration,
                    "Błędna deklaracja dokumentu XML."
                );
                declaration = true;
                if let Some(enc) = d.encoding() {
                    let enc = enc?;
                    ensure!(
                        enc.eq_ignore_ascii_case("utf-8") || enc.eq_ignore_ascii_case("us-ascii"),
                        "Zapisz raport w UTF-8."
                    );
                }
            }
            Event::DocType(d) => {
                ensure!(
                    !root && !doctype && d.as_ref().trim_ascii() == "nmaprun",
                    "Zewnętrzne i wewnętrzne definicje DTD są niedozwolone."
                );
                doctype = true;
            }
            Event::GeneralRef(r) => ensure!(
                !stack.is_empty() && matches!(r.as_ref(), "amp" | "lt" | "gt" | "apos" | "quot"),
                "Niedozwolona encja XML."
            ),
            Event::Start(ref e) => {
                ensure!(
                    stack.len() < 64 && e.name().as_ref().len() <= 256,
                    "Nadmierne zagnieżdżenie XML."
                );
                let tag = e.name().as_ref().to_owned();
                let a = attrs(e)?;
                let get = |k: &str| field(&a, k);
                let parent = stack.last().map(String::as_str).unwrap_or_default();
                if stack.is_empty() {
                    ensure!(!root && tag == "nmaprun", "To nie jest raport Nmap XML.");
                    src.observed = timestamp(get("start"));
                    src.version = get("version").to_owned();
                    root = true;
                } else if tag == "host" && parent == "nmaprun" {
                    ensure!(
                        src.hosts.len() < 100_000,
                        "Raport zawiera zbyt wiele hostów."
                    );
                    let at = ["endtime", "starttime"]
                        .into_iter()
                        .map(|k| timestamp(get(k)))
                        .find(|t| *t > 0)
                        .unwrap_or(src.observed);
                    host = Some(Host {
                        id: stable(src.id, &format!("host/{}", src.hosts.len())),
                        at,
                        ..Default::default()
                    });
                } else if let Some(h) = host.as_mut()
                    && (stack.len() == 2
                        || stack.len() == 3 && matches!(parent, "hostnames" | "os" | "ports")
                        || stack.len() == 4 && stack[2] == "ports" && parent == "port")
                {
                    match (parent, tag.as_str()) {
                        ("host", "status") => h.status = get("state").to_owned(),
                        ("host", "address") => {
                            let kind = get("addrtype");
                            let addr = get("addr");
                            ensure!(h.addresses.len() < 4096, "Za dużo adresów.");
                            let ok = match kind {
                                "ipv4" => addr.parse::<std::net::Ipv4Addr>().is_ok(),
                                "ipv6" => addr.parse::<std::net::Ipv6Addr>().is_ok(),
                                "mac" => canon_mac(addr).is_some(),
                                _ => false,
                            };
                            if ok {
                                h.addresses.push((kind.to_owned(), addr.to_owned()));
                                if kind == "mac" {
                                    h.vendor = get("vendor").into()
                                }
                            } else {
                                src.complete = false;
                                if src.issues.len() < 20 {
                                    src.issues
                                        .push("Pominięto niepoprawny typ lub zapis adresu.".into())
                                }
                            }
                        }
                        ("hostnames", "hostname") => {
                            if !get("name").is_empty() {
                                ensure!(h.names.len() < 4096, "Za dużo nazw hosta.");
                                h.names.push(get("name").to_owned())
                            }
                        }
                        ("os", "osmatch") => h.os.push(if get("accuracy").is_empty() {
                            get("name").to_owned()
                        } else {
                            format!("{} (raport: {})", get("name"), get("accuracy"))
                        }),
                        ("ports", "port") => {
                            total_ports += 1;
                            ensure!(
                                h.ports.len() < 262144 && total_ports <= 500_000,
                                "Nadmierna liczba portów."
                            );
                            port = Some(Port {
                                number: get("portid")
                                    .parse::<u16>()
                                    .context("Błędny numer portu")?,
                                protocol: get("protocol").into(),
                                ..Default::default()
                            });
                        }
                        ("port", "state") => {
                            if let Some(p) = port.as_mut() {
                                p.state = get("state").into();
                                p.reason = get("reason").into()
                            }
                        }
                        ("port", "service") => {
                            if let Some(p) = port.as_mut() {
                                p.service = get("name").into();
                                p.product = get("product").into();
                                p.version = get("version").into();
                                p.method = get("method").into();
                                p.confidence = get("conf").parse().ok().filter(|v| *v <= 10);
                                if !get("conf").is_empty() && p.confidence.is_none() {
                                    src.complete = false;
                                    if src.issues.len() < 20 {
                                        src.issues.push(
                                            "Pominięto niepoprawną pewność rozpoznania usługi."
                                                .into(),
                                        )
                                    }
                                }
                                p.extra = get("extrainfo").into()
                            }
                        }
                        _ => {}
                    }
                } else if tag == "finished" && parent == "runstats" && stack.len() == 2 {
                    finished = get("exit") == "success";
                    if src.observed == 0 {
                        src.observed = timestamp(get("time"))
                    }
                }
                stack.push(tag);
            }
            Event::End(e) => {
                let Some(tag) = stack.pop() else {
                    bail!("Nieoczekiwany koniec elementu XML.")
                };
                ensure!(tag == e.name().as_ref(), "Niespójna struktura XML.");
                match tag.as_str() {
                    "port" if stack.len() == 3 && stack.last().is_some_and(|s| s == "ports") => {
                        if let (Some(p), Some(h)) = (port.take(), host.as_mut()) {
                            if p.protocol.is_empty() || p.state.is_empty() {
                                src.complete = false;
                                if src.issues.len() < 20 {
                                    src.issues
                                        .push("Brak protokołu lub stanu portu w XML.".into());
                                }
                            }
                            h.ports.push(p)
                        }
                    }
                    "host" if stack.len() == 1 => {
                        if let Some(h) = host.take() {
                            src.hosts.push(h)
                        }
                    }
                    "nmaprun" if stack.is_empty() => closed = true,
                    _ => {}
                }
            }
            Event::Text(ref e) if stack.is_empty() && !e.as_ref().is_empty() => {
                bail!("Tekst poza raportem XML.")
            }
            Event::CData(_) if stack.is_empty() => bail!("Dane poza raportem XML."),
            Event::Eof => break,
            // Stylesheets and scripts are intentionally ignored. No resolution of external resources.
            _ => {}
        }
        buf.clear();
    }
    ensure!(
        root && (closed || !src.hosts.is_empty()),
        "Brak zakończonych danych raportu XML."
    );
    src.count = src.hosts.len();
    if !closed || !finished {
        src.complete = false;
        src.issues.push("Raport przerwany lub bez potwierdzenia zakończenia. Uwzględniono tylko domknięte rekordy hostów.".into());
    }
    if src.observed == 0 {
        src.issues
            .push("Brak czasu obserwacji. Czas przyjęcia nie potwierdza świeżości.".into())
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn run(d: &[u8]) -> Result<Source> {
        nmap(Id::nil(), "A", "sample.xml", d)
    }
    #[test]
    fn secure_stream() {
        let src = run(include_bytes!("../../fixtures/report.xml")).unwrap();
        assert_eq!(src.hosts.len(), 2);
        let h = &src.hosts[0];
        assert_eq!(h.ips().len(), 2);
        assert_eq!(h.ports[0].state, "open|filtered");
        assert!(h.ports[0].service.is_empty());
        assert_eq!(h.ports[1].confidence, Some(9));
        assert_eq!(h.ports[1].product, "A & B");
        assert!(src.complete);
        assert_eq!(src.hosts[1].status, "down");
        assert_eq!(src.observed, 1700000000000);
        let mut r = Register::default();
        assert!(r.attach_xml(src.clone()));
        assert!(!r.attach_xml(src));
        assert_eq!(r.assets.len(), 2);
    }
    #[test]
    fn reject_invalid() {
        for data in [
            r#"<!DOCTYPE nmaprun SYSTEM "file:///C:/test"><nmaprun/>"#,
            r#"<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///test">]><nmaprun>&x;</nmaprun>"#,
            "<nmaprun><host></nmaprun>",
            "<nmaprun><host>",
            "<nmaprun/><nmaprun/>",
            "<other/>",
            "<nmaprun><host><address addr='&xxe;'/></host></nmaprun>",
        ] {
            assert!(run(data.as_bytes()).is_err(), "{data}")
        }
    }
    #[test]
    fn ignore_embedded_markup_and_isolate_truncated_tail() {
        let src = run(include_bytes!("../../fixtures/xml/ignored.xml")).unwrap();
        assert_eq!(src.count, 1);
        assert!(src.complete);
        assert!(src.hosts[0].names.is_empty());
        assert_eq!(src.hosts[0].ports.len(), 1);
        assert_eq!(src.hosts[0].ports[0].state, "closed|filtered");
        assert!(!serde_json::to_string(&src).unwrap().contains("IGNORED"));
        let partial = run(include_bytes!("../../fixtures/xml/interrupted.xml")).unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.hosts.len(), 1);
        assert_eq!(partial.hosts[0].ips(), ["198.51.100.59"]);
        assert!(run(include_bytes!("../../fixtures/xml/blocked.xml")).is_err());
        assert!(run(include_bytes!("../../fixtures/xml/corrupt.xml")).is_err());
        let spoof=run(b"<nmaprun><host/><script><runstats><finished exit='success'/></runstats></script></nmaprun>").unwrap();
        assert!(!spoof.complete);
    }
    #[test]
    fn interrupted() {
        let s = run(b"<nmaprun><host/><host>").unwrap();
        assert_eq!(s.count, 1);
        assert!(!s.complete)
    }
}
