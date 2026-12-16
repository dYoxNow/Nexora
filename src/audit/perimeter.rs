//! A confirmed public resource, a WAN address and one successful HTTPS response
//! are deliberately separate facts. No network operation is initiated here.
use crate::{catalog, domain::*, sources::tables::Table};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use std::sync::LazyLock;
use std::{collections::BTreeMap, net::IpAddr};
static SPECIAL: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "2620:4f:8000::/48",
        "3ffe::/16",
        "3fff::/20",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect()
});
fn public_range(start: IpAddr, end: IpAddr) -> bool {
    if start.is_ipv4() != end.is_ipv4() || end < start {
        return false;
    }
    if let (IpAddr::V6(s), IpAddr::V6(e)) = (start, end)
        && (s.segments()[0] >> 13 != 1 || e.segments()[0] >> 13 != 1)
    {
        return false;
    }
    !SPECIAL.iter().any(|a| {
        a.addr().is_ipv4() == start.is_ipv4() && a.network() <= end && a.broadcast() >= start
    })
}
pub fn public_ip(ip: IpAddr) -> bool {
    public_range(ip, ip)
}
pub fn check_range(input: &str) -> Result<(&'static str, String)> {
    let s = input.trim();
    let (a, b, display) = if let Ok(net) = s.parse::<IpNet>() {
        ensure!(net == net.trunc(), "Podaj prefiks od adresu sieci.");
        (net.network(), net.broadcast(), net.to_string())
    } else if let Some((a, b)) = s.split_once(['-', '–']) {
        let a = a.trim().parse::<IpAddr>()?;
        let b = b.trim().parse::<IpAddr>()?;
        (a, b, format!("{a}–{b}"))
    } else {
        let a = s
            .parse::<IpAddr>()
            .context("Błędny adres lub zakres adresów.")?;
        (a, a, a.to_string())
    };
    ensure!(
        public_range(a, b),
        "Zakres prywatny, specjalny, współdzielony lub nieprawidłowy."
    );
    Ok((if a.is_ipv4() { "IPv4" } else { "IPv6" }, display))
}
pub fn valid_host(s: &str) -> bool {
    if s.len() > 253
        || s.is_empty()
        || !s.contains('.')
        || !s.is_ascii()
        || s.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if [
        "example",
        "localhost",
        "local",
        "example.com",
        "example.org",
        "example.net",
        "test",
        "invalid",
        "internal",
        "onion",
        "alt",
        // Infrastructure, including reverse and special-use zones.
        "arpa",
        "localdomain",
        "lan",
        "corp",
        "home",
        "private",
    ]
    .iter()
    .any(|d| *d == lower || lower.ends_with(&format!(".{d}")))
    {
        return false;
    }
    if !lower.rsplit('.').next().is_some_and(|s| {
        s.len() >= 2 && (s.starts_with("xn--") || s.bytes().all(|c| c.is_ascii_alphabetic()))
    }) {
        return false;
    }
    if resembles_hardware_id(&lower) {
        return false;
    }
    lower.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}
fn resembles_hardware_id(host: &str) -> bool {
    // Match complete EUI-48 / EUI-64 tokens, including those embedded in a
    // hostname. Short alphabetic labels such as aa.bb.de are legitimate.
    let mut pairs = 0;
    let mut groups = 0;
    for part in host.split(['.', '-']) {
        let hex = part.bytes().all(|c| c.is_ascii_hexdigit());
        pairs = if hex && part.len() == 2 { pairs + 1 } else { 0 };
        groups = if hex && part.len() == 4 {
            groups + 1
        } else {
            0
        };
        if pairs >= 6 || groups >= 3 || (hex && matches!(part.len(), 12 | 16)) {
            return true;
        }
    }
    false
}
fn has_address_label(host: &str) -> bool {
    let labels: Vec<_> = host.split(['.', '-']).collect();
    labels.windows(4).any(|four| {
        four.iter().all(|s| {
            s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u8>().is_ok()
        })
    })
}
pub fn active_period(r: &Record, at: Time) -> bool {
    let key = day(at);
    for k in ["valid_from", "valid_to"] {
        if !r.get(k).is_empty() && catalog::date(r.get(k)).is_none() {
            return false;
        }
    }
    (r.get("valid_from").is_empty() || r.get("valid_from") <= key.as_str())
        && (r.get("valid_to").is_empty() || r.get("valid_to") >= key.as_str())
}
pub const PUBLIC_TYPES: [&str; 6] = ["assigned", "own-domain", "wan", "nat", "shared", "cloud"];
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exclusion {
    Decision,
    Time,
    Confirmation,
    Entity,
    Link,
    Period,
    Range,
    Domain,
    Kind,
}
impl Exclusion {
    pub fn reason(self, en: bool) -> &'static str {
        use Exclusion::*;
        let (pl, english) = match self {
            Decision => (
                "Brak decyzji zatwierdzającej.",
                "This entry has not been approved.",
            ),
            Time => (
                "Brak wpisu aktualnego na wskazany moment.",
                "The entry was unavailable at the review time.",
            ),
            Confirmation => (
                "Brak potwierdzenia ciągłego użycia przez administratora.",
                "The administrator has not confirmed continuous use.",
            ),
            Entity => ("Wskaż UUID podmiotu.", "Select the entity UUID."),
            Link => (
                "Potwierdź powiązanie z istniejącym podmiotem.",
                "Verify the link to an existing entity.",
            ),
            Period => (
                "Sprawdź podstawę przydziału i okres użycia.",
                "Check the allocation source and period of use.",
            ),
            Range => (
                "Sprawdź adres, kolejność końców i prefiks sieci. Zakresy prywatne, współdzielone i specjalne są wyłączone.",
                "Check the address, range order and network prefix. Private, shared and special ranges are excluded.",
            ),
            Domain => (
                "Sprawdź składnię domeny. Pomiń nazwy lokalne, specjalne i zawierające adresy urządzeń.",
                "Check the domain syntax. Exclude local or special names and embedded device addresses.",
            ),
            Kind => (
                "Adres WAN, wyjście NAT, pula operatora i chmura wymagają odrębnej kwalifikacji.",
                "WAN addresses, NAT egress, shared carrier pools and cloud services require separate assessment.",
            ),
        };
        if en { english } else { pl }
    }
}
pub fn public_entry(
    reg: &Register,
    r: &Record,
    at: Time,
) -> Result<(&'static str, String, Id), Exclusion> {
    use Exclusion::*;
    if r.section != "public" || !r.approved {
        return Err(Decision);
    }
    if r.at <= 0 || r.at > at {
        return Err(Time);
    }
    if r.get("continuous") != "yes"
        || r.get("confirmation") != "yes"
        || r.get("administrator").trim().is_empty()
    {
        return Err(Confirmation);
    }
    let id = r.get("entity").parse::<Id>().map_err(|_| Entity)?;
    if !r.refs.contains(&id)
        || !reg.records.get(&id).is_some_and(|rec| {
            rec.section == "entity"
                && rec.at > 0
                && rec.at <= at
                && !rec.get("name").trim().is_empty()
                && active_period(rec, at)
        })
    {
        return Err(Link);
    }
    if r.get("source_ref").trim().is_empty()
        || r.get("valid_from").is_empty()
        || !active_period(r, at)
    {
        return Err(Period);
    }
    let raw = r.get("address").trim();
    match r.get("type") {
        "assigned" => check_range(raw)
            .map(|(kind, v)| (kind, v, id))
            .map_err(|_| Range),
        "own-domain" if valid_host(raw) && !has_address_label(raw) => {
            Ok(("Domena", raw.to_ascii_lowercase(), id))
        }
        "own-domain" => Err(Domain),
        _ => Err(Kind),
    }
}
pub fn public_list(reg: &Register, at: Time) -> (Table, Vec<(Id, Exclusion)>) {
    let mut t = Table::new(
        "Wykaz pomocniczy",
        &["Podmiot UUID", "Rodzaj zasobu", "Zakres lub domena"],
    );
    let mut rejected = Vec::new();
    for r in reg.rows("public") {
        match public_entry(reg, r, at) {
            Ok((kind, value, id)) => t.push(&[&id.to_string(), kind, &value]),
            Err(e) => rejected.push((r.id, e)),
        }
    }
    t.rows.sort();
    t.rows.dedup();
    rejected.sort_by_cached_key(|(id, _)| reg.records[id].name().to_ascii_lowercase());
    (t, rejected)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckState {
    Unavailable,
    Blocked,
    Timeout,
    TlsError,
    Redirect,
    Unexpected(u16),
    ContentMismatch,
    Matched,
}
#[derive(Clone, Debug)]
pub struct Check {
    pub guid: String,
    pub ip: IpAddr,
    pub at: Time,
    pub host: String,
    pub state: CheckState,
    pub verified_interface: bool,
    pub code: u16,
}
impl Check {
    pub fn confirms(&self, local: &Local, c: &Adapter) -> bool {
        self.state == CheckState::Matched
            && self.verified_interface
            && self.guid == c.guid
            && local.start <= self.at
            && self.at <= local.end
            && c.active()
            && !c.vpn_shared()
            && !local.lost.contains(&c.guid)
            && valid_host(&self.host)
            && public_ip(self.ip)
            && (200..300).contains(&self.code)
    }
    fn explain(&self) -> String {
        match self.state {
            CheckState::Unavailable => "Nie skonfigurowano aktywnej próby.",
            CheckState::Blocked => {
                "Pominięto próbę. Brak gwarancji zgodności zakresu lub wybranego źródła."
            }
            CheckState::Timeout => "Brak odpowiedzi w oknie próby. Sprawdź dostępność tego celu.",
            CheckState::TlsError => "Nie potwierdzono sesji TLS z zatwierdzonym celem.",
            CheckState::Redirect => {
                "Przekierowanie. Możliwy portal logowania. Nie podążano za odsyłaczem."
            }
            CheckState::Unexpected(code) => return format!("Otrzymano inny status HTTP ({code})."),
            CheckState::ContentMismatch => "Treść nie odpowiada zatwierdzonemu celowi. Sprawdź portal logowania, pośrednika i wzorzec.",
            CheckState::Matched => "Sprawdź potwierdzenie interfejsu i warunki próby.",
        }
        .into()
    }
}
fn hint(c: &Adapter) -> &'static str {
    match c.ncsi {
        Some(1) => "brak łączności",
        Some(2) => "łączność lokalna",
        Some(3) => "sygnał dostępu do Internetu",
        Some(4) => "dostęp ograniczony",
        Some(5) => "stan ukryty",
        _ => "brak danych",
    }
}
pub const POLICIES: [&str; 7] = [
    "direct",
    "central-vpn",
    "proxy",
    "services",
    "blocked",
    "private-vpn",
    "unknown",
];
pub fn policy_label(k: &str) -> &str {
    match k {
        "direct" => "Wyjście bezpośrednie",
        "central-vpn" => "Przez centralę / VPN",
        "proxy" => "Przez proxy",
        "services" => "Wybrane usługi",
        "blocked" => "Blokada według polityki",
        "private-vpn" => "VPN ograniczony do sieci prywatnych",
        "unknown" | "" => "Brak dowodów",
        _ => k,
    }
}
fn policy<'a>(reg: &'a Register, c: &Adapter, version: &str, at: Time) -> Vec<&'a Record> {
    reg.rows("wan")
        .filter(|r| {
            r.approved
                && r.at <= at
                && active_period(r, at)
                && r.get("guid") == c.guid
                && match c.vpn {
                    Some(w) => {
                        (1..=9999).contains(&w.site)
                            && !c.vpn_shared()
                            && w.binding.is_some()
                            && r.get("vpn_site") == w.site.to_string()
                    }
                    None => r.get("vpn_site").is_empty(),
                }
                && r.get("family_ip") == version
        })
        .collect()
}
pub fn internet(p: &Project, local: &Local, checks: &[Check]) -> Vec<Record> {
    let mut out = vec![];
    for card in &local.cards {
        let domain = card.net();
        for family in ["IPv4", "IPv6"] {
            let v6 = family == "IPv6";
            let f = |ip: &str| ip.contains(':') == v6;
            let has = card.has_unicast_family(v6);
            let route = local
                .routes
                .iter()
                .filter(|r| {
                    r.guid == card.guid && r.prefix == if v6 { "::/0" } else { "0.0.0.0/0" }
                })
                .count();
            let sockets = local
                .sockets
                .iter()
                .filter(|s| {
                    s.guid == card.guid
                        && s.proto.eq_ignore_ascii_case("tcp")
                        && s.state == "Established"
                        && s.remote
                            .as_deref()
                            .is_some_and(|ip| f(ip) && ip.parse().is_ok_and(public_ip))
                })
                .count();
            let mut signal = format!(
                "Windows • {} (karta, bez rozdzielenia rodzin). Adres unicast poza pętlą i łączem lokalnym tej rodziny {}. Trasy /0 {route}. Sesje z adresem spoza pul specjalnych {sockets}.",
                hint(card),
                if has { "tak" } else { "nie" }
            );
            if let Some(label) = card.vpn_label(false) {
                let routes = crate::vpn::coverage(card, &local.routes, v6);
                signal.push_str(&format!(" VPN • {label}. {}.", routes.summary(false)));
                if card.vpn_shared() {
                    signal.push_str(
                        " Dane dotyczą karty wspólnej. Brak przypisania ruchu do tunelu.",
                    );
                }
            }
            let policies = policy(&p.data, card, family, local.end);
            let laptop_policies = policies
                .iter()
                .filter(|r| r.get("scope") == "laptop")
                .count();
            let multi_zone = laptop_policies > 1;
            let mut grouped = BTreeMap::<(&str, &str), Vec<&Record>>::new();
            for r in policies {
                let scope = if r.get("scope").is_empty() {
                    "nieustalony"
                } else {
                    r.get("scope")
                };
                grouped.entry((scope, r.get("zone"))).or_default().push(r);
            }
            // The approved target is bound to an interface and address family,
            // not all zones served by a trunk or VPN. Keep one unzoned row.
            if laptop_policies != 1 {
                grouped
                    .entry(("laptop", ""))
                    .or_insert_with(|| vec![null_policy()]);
            }
            let mut matching = checks
                .iter()
                .filter(|c| c.guid == card.guid && c.ip.is_ipv6() == v6);
            let probe = matching.next();
            let ambiguous = matching.next().is_some()
                || local.cards.iter().filter(|a| a.guid == card.guid).count() > 1;
            for ((scope, zone), rows) in grouped {
                let resolved = rows.len() == 1 && !rows[0].id.is_nil();
                let pol = if resolved { rows[0] } else { null_policy() };
                let zone_unknown = multi_zone && !zone.is_empty();
                let accepted = scope == "laptop"
                    && !zone_unknown
                    && !ambiguous
                    && has
                    && probe.is_some_and(|s| s.confirms(local, card));
                let (observed, why, state) = if accepted {
                    let Some(t) = probe else { continue };
                    (
                        format!("Odpowiedź {} • {} • {}", t.code, t.host, iso(t.at)),
                        format!("{signal} Wyłącznie wskazany cel z laptopa w czasie próby."),
                        "TARGET_ONLY",
                    )
                } else if scope != "laptop" {
                    (
                        "Brak pomiaru na urządzeniu.".into(),
                        "Widoczność z karty serwisowej nie przesądza o łączności innych urządzeń."
                            .into(),
                        "UNKNOWN",
                    )
                } else if zone_unknown || ambiguous {
                    let reason = if ambiguous {
                        "Więcej niż jedna próba lub powtórzony identyfikator karty. Sprawdź zakres i czas pomiaru."
                    } else {
                        "Do interfejsu przypisano kilka polityk. Wynik z karty nie określa strefy pochodzenia."
                    };
                    (
                        "Brak jednoznacznego przypisania".into(),
                        reason.into(),
                        "UNKNOWN",
                    )
                } else {
                    let what = if sockets > 0 {
                        "Sesje TCP • cel usługi nieustalony"
                    } else if card.ncsi == Some(3) {
                        "Wskazanie Windows dla karty"
                    } else {
                        "Brak wystarczających dowodów"
                    };
                    (
                        what.to_owned(),
                        format!("{signal} {}", probe.map(Check::explain).unwrap_or_default()),
                        "UNKNOWN",
                    )
                };
                let name = format!("{} • {family} • {scope}", card.name);
                let mut r = Record::new(
                    "internet",
                    &domain,
                    fields([
                        ("name", &name),
                        ("guid", &card.guid),
                        ("family_ip", family),
                        ("scope", scope),
                        ("zone", zone),
                        ("observed", &observed),
                        ("allowed", policy_label(pol.get("allowed"))),
                        ("required", policy_label(pol.get("required"))),
                        ("exit", policy_label(pol.get("exit"))),
                        ("reason", &why),
                        ("result", state),
                        ("evidence", pol.get("evidence")),
                        (
                            "status",
                            if rows.len() > 1 {
                                "Konflikt polityk"
                            } else if resolved {
                                "Zatwierdzona polityka"
                            } else {
                                "Brak zatwierdzonej polityki"
                            },
                        ),
                    ]),
                );
                r.id = stable(p.id, &format!("wan/{domain}/{family}/{scope}/{zone}"));
                r.at = local.end;
                r.refs
                    .extend(rows.iter().filter(|r| !r.id.is_nil()).map(|r| r.id));
                out.push(r);
            }
        }
    }
    out
}
fn null_policy() -> &'static Record {
    static EMPTY: LazyLock<Record> = LazyLock::new(Record::default);
    &EMPTY
}
