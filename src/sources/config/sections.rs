//! Text profiles with sections. A masked heading must change the active scope
//! even when the heading itself is discarded.
use super::*;

#[derive(Default)]
struct Area {
    section: String,
    item: String,
    suppressed: bool,
    masked_item: bool,
}
impl Area {
    fn blocked(&self) -> bool {
        self.suppressed || self.masked_item
    }
    fn enter(head: &str, parent_is_hidden: bool, x: &mut Extract, i: usize) -> Self {
        let concealed = parent_is_hidden || restricted(head);
        if concealed || !literal(head) {
            if concealed {
                x.masked += 1;
            }
            x.skip(
                i,
                "Pominięto sekcję wymagającą redakcji lub poprawy nagłówka.",
            );
            return Self {
                suppressed: true,
                ..Default::default()
            };
        }
        Self {
            section: clip(head, 112),
            ..Default::default()
        }
    }
    fn clear_item(&mut self) {
        self.item.clear();
        self.masked_item = false;
    }
}
pub(super) fn restricted(section: &str) -> bool {
    sensitive(section)
        || section
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|token| {
                matches!(
                    token.to_ascii_lowercase().as_str(),
                    "credentials"
                        | "secrets"
                        | "passwords"
                        | "users"
                        | "user"
                        | "keychain"
                        | "keys"
                        | "certificate"
                        | "certificates"
                        | "vault"
                        | "admin"
                        | "authentication"
                )
            })
}

fn fortinet(
    line: &str,
    area: &mut Area,
    parents: &mut Vec<Area>,
    x: &mut Extract,
    i: usize,
) -> Result<bool> {
    if let Some(head) = line.strip_prefix("config ") {
        ensure!(parents.len() < 16, "Zbyt złożona konfiguracja.");
        let new = Area::enter(head.trim(), area.blocked(), x, i);
        parents.push(std::mem::replace(area, new));
    } else if line == "end" {
        if let Some(old) = parents.pop() {
            *area = old
        } else {
            x.skip(i, "Nieoczekiwany koniec.")
        }
    } else if line == "next" {
        area.clear_item();
    } else if let Some(item) = line.strip_prefix("edit ") {
        area.clear_item();
        let item = item.trim().trim_matches('"');
        if area.suppressed || restricted(item) || !literal(item) {
            area.masked_item = true;
            x.masked += 1;
            x.skip(i, "Pominięto blok ustawień.");
        } else if matches!(
            area.section.as_str(),
            "system interface"
                | "firewall policy"
                | "firewall policy6"
                | "router static"
                | "system ntp"
                | "system zone"
                | "system vlan"
                | "vpn ipsec phase1-interface"
                | "vpn ipsec phase2-interface"
        ) {
            area.item = clip(item, 96);
        }
    } else {
        return Ok(false);
    }
    Ok(true)
}
fn heading(
    kind: &str,
    line: &str,
    area: &mut Area,
    parents: &mut Vec<Area>,
    x: &mut Extract,
    i: usize,
) -> Result<bool> {
    let new = match kind {
        "cisco"
            if [
                "interface ",
                "line ",
                "vlan ",
                "ip access-list ",
                "ipv6 access-list ",
            ]
            .iter()
            .any(|key| line.starts_with(key)) =>
        {
            Area::enter(line, false, x, i)
        }
        "fortinet" => return fortinet(line, area, parents, x, i),
        "teltonika" if matches!(line.split_whitespace().next(), Some("config" | "package")) => {
            let value = tokens(line)
                .ok()
                .filter(|v| v.len() >= 2)
                .map(|v| v[1..].join(" "))
                .unwrap_or_default();
            Area::enter(&value, false, x, i)
        }
        "wago" | "moxa" if line.starts_with('[') => {
            let value = line
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .unwrap_or_default()
                .trim();
            Area::enter(value, false, x, i)
        }
        "wago" | "moxa" if line.starts_with("iface ") => Area::enter(line[6..].trim(), false, x, i),
        _ => return Ok(false),
    };
    *area = new;
    Ok(true)
}

pub(super) fn read(
    text: &str,
    x: &mut Extract,
    m: &Mapping,
    cancel: &impl Fn() -> bool,
) -> Result<()> {
    let mut area = Area {
        section: "global".into(),
        ..Default::default()
    };
    let mut parents = vec![];
    let clock = Instant::now();
    let mut block = false;
    let kind = m.section.as_str();
    for (n, raw) in text.lines().enumerate() {
        if n % 512 == 0 {
            ensure!(
                !cancel() && clock.elapsed() < Duration::from_secs(30) && n < 160_000,
                "Anulowano odczyt lub przekroczono limit konfiguracji."
            );
        }
        let i = n + 1;
        let line = raw.trim();
        ensure!(line.len() <= 65536, "Za długi wiersz konfiguracji.");
        if line.contains("-----BEGIN") {
            block = true;
        }
        if block {
            if line.contains("-----END") {
                block = false
            }
            x.masked += 1;
            x.skip(i, "Usunięto blok danych.");
            continue;
        }
        if kind == "cisco" && (line.starts_with('!') || line == "exit" || line == "end") {
            area = Area {
                section: "global".into(),
                ..Default::default()
            };
            continue;
        }
        if line.is_empty() || line.starts_with(['#', ';', '!']) {
            continue;
        }
        if heading(kind, line, &mut area, &mut parents, x, i)? {
            continue;
        }
        if area.blocked() || sensitive(line) {
            x.masked += 1;
            x.skip(i, "Usunięto poufny wiersz.");
            continue;
        }
        match kind {
            "cisco" => cisco(line, &area.section, x, i),
            "fortinet" => {
                if let Some(kv) = line.strip_prefix("set ")
                    && let Some((k, v)) = kv.trim().split_once(char::is_whitespace)
                {
                    config_value(
                        x,
                        i,
                        format!("{} {}", area.section, area.item).trim(),
                        k,
                        v.trim().trim_matches('"'),
                    );
                } else {
                    x.skip(i, "Nieobsługiwana składnia FortiOS.")
                }
            }
            "teltonika" => {
                let Ok(t) = tokens(line) else {
                    x.skip(i, "Niepełna składnia UCI.");
                    continue;
                };
                if matches!(t.first().map(String::as_str), Some("list" | "option")) && t.len() == 3
                {
                    config_value(x, i, &area.section, &t[1], &t[2]);
                } else if let Some((k, v)) = line.split_once('=')
                    && let Some((group, key)) = k.rsplit_once('.')
                    && group.contains('.')
                {
                    config_value(x, i, group, key, v.trim_matches(['\'', '"']));
                } else {
                    x.skip(i, "Pominięta składnia UCI.")
                }
            }
            "wago" | "moxa" => {
                if let Some((k, v)) = get_pair(line) {
                    config_value(x, i, &area.section, k, v)
                } else {
                    x.skip(i, "Nieobsługiwane pole ustawień.")
                }
            }
            _ => bail!("Nieznany profil konfiguracji."),
        }
    }
    if !parents.is_empty() || block {
        x.skip(text.lines().count(), "Niedokończona sekcja.")
    }
    Ok(())
}
