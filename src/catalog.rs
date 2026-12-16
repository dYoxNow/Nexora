//! Shared editor, audit and exchange vocabulary. Fields are stored as text, including
//! leading zeroes, multi-valued addresses and custom identifiers.
use crate::domain::*;
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Group {
    pub key: &'static str,
    pub pl: &'static str,
    pub en: &'static str,
    pub keys: &'static str,
}
impl Group {
    pub fn title(self, en: bool) -> &'static str {
        if en { self.en } else { self.pl }
    }
    pub fn fields(self) -> impl Iterator<Item = &'static str> {
        self.keys.split_whitespace()
    }
}
macro_rules! groups {
 ($( $key:literal,$pl:literal,$en:literal,$keys:literal ; )*)=>{
   &[$(Group{key:$key,pl:$pl,en:$en,keys:$keys},)*]
 }
}
pub const ASSET_GROUPS: &[Group] = groups!(
 "main","Najważniejsze","Overview","name role asset_id tag vendor family model serial criticality owner zone";
 "location","Lokalizacja i utrzymanie","Location and service","site station location cabinet port service operator supplier authorization support warranty eol eos support_source reviewed changed_on";
 "device","Sprzęt i oprogramowanie","Hardware and software","hw firmware os software dependencies chassis chassis_type interfaces virtual_id ha proxy";
 "network","Sieć","Network","ip mac prefix allocation dns ntp vlan vrf interface_type state gateway";
 "router","Router i WAN","Router and WAN","isp apn wan_type redundancy exit vpn policy";
 "switch","Przełączanie","Switching","ports management stp lag native_vlan";
 "serial","Urządzenie szeregowe","Serial equipment","serial_bus serial_address baud parity gateway_id";
 "sim","Karta SIM","SIM card","sim_id isp apn subscription expires";
 "process","Funkcja technologiczna","Process","protocol cycle_ms power_kw process controlled_by";
 "passive","Tor pasywny","Passive path","medium port_a port_b length route_label";
 "virtual","Maszyna lub usługa","VM or service","provider platform tenancy shared backup_ref";
 "camera","Wideo i monitoring","Video and monitoring","recorder retention_days access_group";
 "impact","Wpływ na działalność","Business impact","classification confidentiality integrity availability authenticity control production safety";
 "notes","Dowody i notatki","Evidence and notes","evidence reference note";
);
pub const ROLES: &[Group] = groups!(
 "router","Router","Router","network router";
 "switch","Przełącznik","Switch","network switch";
 "ap","Punkt dostępowy","Access point","network switch";
 "firewall","Zapora","Firewall","network router";
 "plc","PLC","PLC","network process serial";
 "rtu","RTU","RTU","network process serial";
 "hmi","HMI","HMI","network process";
 "scada","SCADA","SCADA","network process";
 "inverter","Falownik","Inverter","network process serial";
 "logger","Logger","Data logger","network process serial";
 "relay","Zabezpieczenie","Protection relay","network process serial";
 "meter","Licznik","Meter","network process serial";
 "analyzer","Analizator","Analyser","network process serial";
 "weather","Stacja meteo","Weather station","network process serial";
 "serial","Serwer portów","Serial gateway","network serial";
 "cctv","Kamera CCTV","CCTV camera","network camera";
 "nvr","Rejestrator NVR","NVR","network camera";
 "ups","UPS","UPS","network serial";
 "server","Serwer","Server","network virtual";
 "vm","Maszyna wirtualna","Virtual machine","network virtual";
 "sim","Karta SIM","SIM card","sim";
 "passive","Element pasywny","Passive element","passive";
 "cloud","Usługa zewnętrzna","External service","virtual";
 "serial_node","Urządzenie bez IP","Offline equipment","serial process";
 "other","Inne","Other","network";
);
pub const LIFECYCLES: &[(&str, &str, &str)] = &[
    ("planned", "Projektowane", "Planned"),
    ("built", "Wykonane", "Built"),
    ("accepted", "Odebrane", "Accepted"),
    ("current", "Aktualne", "Current"),
    ("retired", "Wycofane", "Retired"),
    ("observed", "Zaobserwowane", "Observed"),
];
/// Handwritten model suggestions, never used to infer type from an address.
pub const PRODUCTS: &[(&str, &str, &str)] = &[
    ("MikroTik", "LHG", "router"),
    ("MikroTik", "LHGG", "router"),
    ("MikroTik", "CRS", "switch"),
    ("Teltonika", "TSW202", "switch"),
    ("WAGO", "PFC200", "plc"),
    ("WAGO", "PFC300", "plc"),
    ("WAGO", "852", "switch"),
    ("Moxa", "", "serial"),
    ("Siemens", "", "plc"),
    ("ABB", "", "relay"),
    ("Schneider Electric", "", "meter"),
    ("Huawei", "SmartLogger", "logger"),
    ("Huawei", "SUN2000", "inverter"),
    ("Sungrow", "", "inverter"),
    ("Kehua", "", "inverter"),
    ("Elektrometal Energetyka", "e2Tango", "relay"),
    ("Lumel", "ND45", "analyzer"),
    ("ITR", "", "relay"),
    ("Landis+Gyr", "", "meter"),
    ("Lufft", "", "weather"),
    ("Kipp & Zonen", "", "weather"),
];
pub fn role(key: &str) -> Option<Group> {
    ROLES
        .iter()
        .find(|r| {
            [r.key, r.pl, r.en]
                .iter()
                .any(|s| s.eq_ignore_ascii_case(key))
        })
        .copied()
}
pub fn role_label(key: &str, en: bool) -> &str {
    role(key).map(|r| r.title(en)).unwrap_or(key)
}
pub fn asset_groups(key: &str) -> impl Iterator<Item = Group> {
    let spec = role(key).unwrap_or(ROLES[ROLES.len() - 1]);
    ASSET_GROUPS.iter().copied().filter(move |g| {
        matches!(g.key, "main" | "location" | "impact" | "notes")
            || g.key == "device" && !matches!(spec.key, "passive" | "sim")
            || spec.fields().any(|f| f == g.key)
    })
}
pub const SECTIONS: &[Group] = groups!(
 "entity","Podmioty i odpowiedzialność","Entities and responsibilities","name type owner role manager contact deputy escalation lan router scada cctv remote contract supplier dependencies note";
 "service","Usługi biznesowe","Business services","name entity owner system scope dependencies boundary evidence review_due";
 "system","Systemy","Systems","name owner operator services sites scope dependencies boundary evidence review_due";
 "site","Obiekty i stacje","Sites and stations","name investor entity portfolio site station grid_point cabinet location power_kw owner operator om security integrator manufacturer note";
 "jurisdiction","Kwalifikacja KSC","KSC applicability","name entity service sector qualification scope boundary basis exclusions eligibility valid_from transition verified review_due owner approver evidence";
 "public","Zasoby publiczne","Public resources","name entity type address continuous administrator confirmation allocation valid_from valid_to handover source_ref note";
 "interface","Interfejsy","Interfaces","name type state if_index alias mac medium speed mtu vrf vlan zone";
 "address","Adresy","Addresses","ip prefix mac interface_id allocation dns ntp vlan vrf gateway valid_from valid_to";
 "service_port","Usługi sieciowe","Network services","name ip protocol port state version method confidence evidence";
 "session","Sesje","Sessions","from to protocol port_a port_b direction state volume count";
 "port","Porty fizyczne","Physical ports","name device port if_index alias medium cabinet state vlan lag";
 "broadcast","Domeny L2","Broadcast domains","name vlan vrf zone site note";
 "vrf","VRF","VRF","name route_id site zone note";
 "allowed","Dozwolona komunikacja","Permitted traffic","name from to direction service protocol port reason owner rule valid_from valid_to approver evidence";
 "wan","Wyjścia WAN","WAN exits","name from to port_a port_b zone family_ip scope guid vpn_site isp apn wan_type redundancy exit observed allowed required valid_from valid_to evidence";
 "vpn","Tunele VPN","VPN tunnels","name from to port_a port_b guid vpn_site vpn vrf prefix owner purpose scope allowed evidence";
 "access","Dostępy i uprawnienia","Access and permissions","name role access_group owner mfa remote supplier cloud consent expires revoke reviewed evidence";
 "protection","Ochrona","Protection","name certificate expires updates advisory exception risk support evidence reviewed";
 "recovery","Kopie i odtwarzanie","Backup and recovery","name backup_ref backup_date restored rto rpo spare single_failure wan_loss owner evidence";
 "monitor","Logi i alarmy","Logs and alerts","name log_source timezone synchronization retention_days last_event alarm_proof owner evidence";
 "document","Dokumenty i retencja","Documents and retention","name category permissions version owner reference valid_from withdrawn retention_days basis exception hold disposal approver evidence";
 "requirement","Wymagania organizacji","Organisation requirements","id name version entity basis reference category verified valid_from valid_to scope applicability required required_fields owner review_due test recommendation retest";
 "evidence","Dowody spełnienia","Control evidence","name rule rule_version entity scope result reason owner valid_from valid_to verified evidence reference approver";
 "exception","Wyjątki","Exceptions","name rule entity reason compensating owner approver valid_from valid_to evidence";
 "coverage","Podstawa oceny","Assessment scope","name scope expected_assets expected_links expected_risks freshness_days owner approver evidence valid_from valid_to";
 "standard","Wzorce","Baselines","id name version group role zone scope field expected comparison from to protocol port_a port_b vlan vrf l2_domain owner valid_from valid_to evidence";
 "risk","Ryzyka","Risks","name probability impact consequence controls owner action due state evidence";
 "task","Zadania","Tasks","name action owner due state priority criterion retest evidence note";
 "template","Pozycje szablonów","Template items","id group name device action criterion required discrepancy version";
 "check","Sprawdzenia","Checks","id name round group action device criterion required answer result evidence discrepancy owner due checked_by checked_on note";
 "lifecycle","Cykl życia","Lifecycle","name warranty eol eos support_source reviewed evidence";
 "catalog","Katalog urządzeń","Device catalogue","name role vendor family model version firmware reference note";
 "design","Projekt połączeń","Design links","name from port_a to port_b medium label zone evidence";
 "cable","Potwierdzenia terenowe","Field confirmations","name from port_a to port_b medium label checked_by checked_on evidence note";
 "serial","RS485 / RS232","RS485 / RS232","name from port_a to port_b serial_bus serial_address protocol baud parity evidence";
 "dhcp","DHCP","DHCP","name ip mac client valid_from valid_to vlan vrf l2_domain at";
 "dns","DNS","DNS","name ip type ttl at";
 "arp","ARP / NDP","ARP / NDP","name ip mac type state vlan vrf l2_domain at";
 "lldp","LLDP","LLDP","from chassis_a_type port_a port_a_type to chassis_b_type port_b port_b_type ttl window at";
 "cdp","CDP","CDP","from chassis_a_type port_a port_a_type to chassis_b_type port_b port_b_type ttl window at";
 "fdb","FDB","FDB","device mac bridge_port port port_type fdb_id vlan l2_domain vrf state ttl window at";
 "if_mib","IF-MIB","IF-MIB","device if_index if_name if_alias if_type lldp_port local_id port_mac lag_id window at";
 "bridge","Porty mostu","Bridge ports","device bridge_port if_index window at";
 "vlan","VLAN","VLAN","device vlan fdb_id l2_domain vrf zone window at";
 "stp","STP / RSTP / MSTP","STP / RSTP / MSTP","device port port_type instance state vlan window at";
 "lag","LAG / LACP","LAG / LACP","device name lag_id port member members from port_a to port_b state window at";
 "stack","Stosy","Stacks","name device from to member state window at";
 "mlag","MLAG","MLAG","name device from to member state window at";
 "route","Trasy","Routes","from to prefix next_hop interface_id metric if_metric vrf protocol at";
 "flow","Przepływy","Flows","from to zone_a zone_b port_a port_b protocol direction vlan vrf l2_domain volume count window median_ms p95_ms gap_ms at";
 "config","Konfiguracje","Configurations","name vendor version sheet line section_name scope category chain order setting value excerpt state partial reason";
 "external_finding","Ustalenia zewnętrzne","Imported findings","id name group result reason required evidence owner due retest";
 "finding","Wyniki audytu","Findings","id name group result reason required evidence owner due retest";
 "traffic_series","Szereg czasowy ruchu","Traffic timeline","name interface_id at count volume";
 "change","Zmiany","Changes","name field previous current reason note";
 "internet","Internet","Internet","name guid family_ip zone scope observed allowed required reason evidence";
 "insight","Wnioski eksploatacyjne","Operational observations","name difference significance limitations recommendation count window";
 "capture","Próbki ruchu","Traffic samples","name link_type interface_id count window quality";
 "attachment","Załączniki","Attachments","name description digest";
);
pub fn computed(section: &str) -> bool {
    matches!(
        section,
        "finding" | "insight" | "change" | "internet" | "archived"
    )
}
pub fn group(section: &str) -> Option<Group> {
    SECTIONS.iter().find(|g| g.key == section).copied()
}
pub fn title(section: &str, en: bool) -> &str {
    group(section).map(|g| g.title(en)).unwrap_or(section)
}
pub fn field_list() -> Vec<String> {
    let mut out = vec![];
    for k in ASSET_GROUPS.iter().flat_map(|g| g.fields()) {
        if !out.iter().any(|x| x == k) {
            out.push(k.to_owned())
        }
    }
    out
}
pub fn all_fields<'a>(assets: impl Iterator<Item = &'a Asset>) -> Vec<String> {
    let mut out = field_list();
    for a in assets {
        for k in a.data.keys().chain(a.observations.keys()) {
            if !out.contains(k) {
                out.push(k.clone());
            }
        }
    }
    out
}

static LABELS: LazyLock<BTreeMap<&str, (&str, &str)>> = LazyLock::new(|| {
    include_str!("../assets/fields.tsv")
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            Some((parts.next()?, (parts.next()?, parts.next()?)))
        })
        .collect()
});
pub fn label(k: &str, en: bool) -> &str {
    LABELS
        .get(k)
        .map(|p| if en { p.1 } else { p.0 })
        .unwrap_or(k)
}
pub fn hint(k: &str, en: bool) -> &'static str {
    let (pl, eng) = match k {
        "uuid" | "asset_uuid" | "refs" | "links" => (
            "UUID powiązania. Kilka wartości oddziel średnikiem",
            "Linked UUIDs, separated by semicolons",
        ),
        "revision" => (
            "Wersja rekordu. Pozostaw bez zmian",
            "Record revision. Leave unchanged",
        ),
        "from" | "to" | "device" => (
            "UUID, jednoznaczny identyfikator majątkowy lub chassis ID",
            "UUID, unique asset ID or chassis ID",
        ),
        "protocol" => (
            "Tylko rozpoznany protokół, bez zgadywania po porcie",
            "Identified protocol only, never inferred from port",
        ),
        "mac" => (
            "Np. 02:00:00:00:00:01. Wiele wartości oddziel średnikiem",
            "Example 02:00:00:00:00:01. Separate entries with semicolons",
        ),
        "ip" => (
            "IPv4 lub IPv6, opcjonalny prefiks, rozdziel średnikiem",
            "IPv4 or IPv6 with optional prefix, separated by semicolons",
        ),
        "vlan" => (
            "Identyfikatory 1–4094, rozdziel średnikiem",
            "IDs 1–4094, separated by semicolons",
        ),
        "expected_assets" | "expected_links" | "expected_risks" => (
            "Oczekiwana liczba według zatwierdzonego wykazu obiektu",
            "Expected count in the approved site register",
        ),
        "vpn_site" => (
            "Numer 1–9999 uzgodniony dla sieci w tym projekcie. Pomiń poza VPN.",
            "Agreed network number 1–9999 in this project. Leave blank outside a VPN.",
        ),
        "freshness_days" => (
            "Ważność przeglądu w dniach, 1–3650",
            "Review validity in days, 1–3650",
        ),
        "probability" | "impact" => (
            "Skala 1–5 zgodnie z opisem macierzy",
            "Scale 1–5 as defined in the risk matrix",
        ),
        "result" => (
            "PASS / FAIL / PARTIAL / UNKNOWN / MANUAL_REVIEW / NOT_APPLICABLE",
            "PASS / FAIL / PARTIAL / UNKNOWN / MANUAL_REVIEW / NOT_APPLICABLE",
        ),
        "at" => (
            "Znacznik UTC w ms lub RFC 3339",
            "Milliseconds UTC or RFC 3339",
        ),
        "scope" => (
            "Wyznacz granicę odpowiedzialności i zakres pomiaru",
            "Define the scope and responsibilities",
        ),
        "reference" | "backup_ref" | "evidence" => (
            "Opis lub odnośnik bez hasła i tokenu",
            "Description or reference without passwords or tokens",
        ),
        "continuous" | "ha" | "proxy" | "mfa" | "hold" | "confirmation" => {
            ("yes / no / unknown", "yes / no / unknown")
        }
        _ if date_key(k) => ("Data RRRR-MM-DD", "Date YYYY-MM-DD"),
        _ => (
            "Tekst. Nie wpisuj danych logowania",
            "Text. Do not enter credentials",
        ),
    };
    if en { eng } else { pl }
}
pub fn date_key(k: &str) -> bool {
    matches!(
        k,
        "due"
            | "review_due"
            | "expires"
            | "reviewed"
            | "changed_on"
            | "warranty"
            | "eol"
            | "eos"
            | "valid_from"
            | "valid_to"
            | "backup_date"
            | "restored"
            | "withdrawn"
            | "checked_on"
            | "verified"
            | "eligibility"
    )
}
pub fn date(s: &str) -> Option<Time> {
    let d = time::Date::parse(s, time::macros::format_description!("[year]-[month]-[day]")).ok()?;
    Some(d.midnight().assume_utc().unix_timestamp() * 1000)
}
pub fn parse_at(s: &str) -> Option<Time> {
    if let Ok(t) = s.parse::<i64>() {
        return (0..=253402300799999).contains(&t).then_some(t);
    }
    if let Some(t) = date(s) {
        return Some(t);
    }
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|t| (t.unix_timestamp_nanos() / 1000000) as Time)
}
static SECRET_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s._/-])(?:passwords?|passwd|passw|pwd|has[łl][oa]|passphrase|pin[12]?|puk[12]?|private[-_ ]?key|pre[-_ ]?shared[-_ ]?key|secret|psk|token|access[-_ ]?token|community|api[-_ ]?key|auth[-_ ]?key|credentials?|bearer|cookie)(?:$|[\s._/-])").unwrap()
});
static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:-----BEGIN [^\n]{0,40}PRIVATE KEY|://[^/\s:]+:[^/@\s]+@|(?:bearer|authorization:\s*basic)\s+\S+|(?:password|passwd|passphrase|has[łl]o|p[ui][nk][12]?|pwd|secret|psk|token|api[-_ ]?key|private[-_ ]?key|community|signature|x-amz-credential|sig)["']?\s*[:=]\s*["']?[^;\s,'"]+|(?:^|\s)eyJ[\w\-]{8,}\.[\w\-]{8,}\.)"#).unwrap()
});
pub fn secret_key(s: &str) -> bool {
    SECRET_FIELD.is_match(s)
}
pub fn secret_value(s: &str) -> bool {
    SECRET_VALUE.is_match(s)
}
pub fn safe_text(s: &str) -> String {
    if secret_value(s) {
        "[usunięto dane dostępowe]".to_string()
    } else {
        s.chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
            .collect()
    }
}
pub fn safe_key(k: &str) -> bool {
    !k.trim().is_empty()
        && k.len() <= 192
        && !k.chars().any(|c| c.is_control())
        && !secret_key(k)
        && !k.trim_start().starts_with(['=', '+', '-', '@', '\''])
}
fn check_ip(s: &str) -> bool {
    let (ip, prefix) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
    let (ip, scope) = ip.split_once('%').map_or((ip, None), |(a, b)| (a, Some(b)));
    if let Ok(a) = ip.parse::<std::net::IpAddr>() {
        return scope.is_none_or(|s| {
            a.is_ipv6()
                && !s.is_empty()
                && s.chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
        }) && prefix.is_none_or(|p| {
            p.parse::<u8>()
                .is_ok_and(|n| n <= if a.is_ipv4() { 32 } else { 128 })
        });
    }
    false
}
pub const RESULTS: [&str; 6] = [
    "PASS",
    "FAIL",
    "PARTIAL",
    "UNKNOWN",
    "MANUAL_REVIEW",
    "NOT_APPLICABLE",
];
pub fn validate_field(key: &str, val: &str, en: bool) -> Result<()> {
    let why = |pl: &'static str, eng: &'static str| if en { eng } else { pl };
    ensure!(
        safe_key(key) && !secret_value(val),
        "{}",
        why(
            "Usuń dane logowania lub nieprawidłowy klucz.",
            "Remove credentials or invalid field key."
        )
    );
    ensure!(
        val.chars().count() <= 32000
            && !val
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r')),
        "{}",
        why(
            "Nieprawidłowy znak lub ponad 32 000 znaków.",
            "Invalid character or over 32,000 characters."
        )
    );
    let v = val.trim();
    if v.is_empty() {
        return Ok(());
    }
    let valid = match key {
        "ip" => split(v).next().is_some() && split(v).all(check_ip),
        "mac" => split(v).next().is_some() && split(v).all(|s| canon_mac(s).is_some()),
        "vlan" => {
            split(v).next().is_some()
                && split(v).all(|s| s.parse::<u16>().is_ok_and(|n| (1..=4094).contains(&n)))
        }
        "probability" | "impact" => v.parse::<u8>().is_ok_and(|n| (1..=5).contains(&n)),
        "expected_assets" | "expected_links" | "expected_risks" => {
            v.parse::<u32>().is_ok_and(|n| n <= 1_000_000)
        }
        "vpn_site" => v
            .parse::<u16>()
            .is_ok_and(|n| (1..=9999).contains(&n) && n.to_string() == v),
        "freshness_days" => v.parse::<u16>().is_ok_and(|n| (1..=3650).contains(&n)),
        "retention_days" | "ttl" | "baud" | "cycle_ms" => v.parse::<u32>().is_ok(),
        "result" => RESULTS.contains(&v),
        "at" => parse_at(v).is_some(),
        _ if date_key(key) => date(v).is_some(),
        _ => true,
    };
    ensure!(valid, "{}", hint(key, en));
    Ok(())
}
pub fn validate_fields(fields: &Fields) -> Result<()> {
    for (k, v) in fields {
        validate_field(k, v, false).with_context(|| {
            format!(
                "Nieprawidłowa wartość pola „{}”.",
                if safe_key(k) { label(k, false) } else { "?" }
            )
        })?;
    }
    if let (Some(a), Some(b)) = (
        date(field(fields, "valid_from")),
        date(field(fields, "valid_to")),
    ) {
        ensure!(a <= b, "Koniec okresu poprzedza początek.")
    }
    Ok(())
}
pub fn validate_asset(a: &Asset) -> Result<()> {
    ensure!(
        !a.domain.trim().is_empty() && !a.id.is_nil(),
        "Wymagany jest zakres i UUID."
    );
    ensure!(!a.name().trim().is_empty(), "Podaj nazwę aktywa.");
    validate_field("domain", &a.domain, false)?;
    validate_fields(&a.data)?;
    validate_fields(&a.design)
}
/// Context links (asset, previous check, recommendation, task) are never proof.
/// The register validates file identity. An external record must identify a
/// document that has actually been approved and has not been withdrawn.
pub fn evidence_reference(reg: &Register, r: &Record) -> bool {
    let present = |s: &str| !s.trim().is_empty();
    if present(r.get("evidence")) || present(r.get("reference")) {
        return true;
    }
    r.refs.iter().any(|id| {
        *id != r.id
            && (reg.files.get(id).is_some_and(|f| {
                present(&f.description)
                    && ((f.bytes > 0 && f.digest.len() == 64) || present(&f.external))
            }) || reg.records.get(id).is_some_and(|d| {
                d.section == "document"
                    && d.approved
                    && d.get("withdrawn").trim().is_empty()
                    && present(d.get("reference"))
            }))
    })
}
pub fn validate_approval(reg: &Register, r: &Record) -> Result<()> {
    if r.approved && matches!(r.section.as_str(), "check" | "cable" | "evidence") {
        ensure!(
            evidence_reference(reg, r),
            "Wskaż dowód, dołącz plik lub powiąż zatwierdzony dokument z odnośnikiem. Samo powiązanie z zadaniem lub wcześniejszą oceną nie jest dowodem."
        );
    }
    Ok(())
}
pub fn validate_record(r: &Record) -> Result<()> {
    ensure!(
        !r.domain.trim().is_empty() && !r.id.is_nil() && !r.section.is_empty(),
        "Wymagane są rodzaj, zakres i UUID."
    );
    ensure!(
        r.data.values().any(|v| !v.trim().is_empty()),
        "Uzupełnij co najmniej jedno pole."
    );
    validate_field("domain", &r.domain, false)?;
    validate_fields(&r.data)?;
    if r.section == "check" && r.approved {
        ensure!(
            [
                "action",
                "criterion",
                "result",
                "checked_by",
                "checked_on",
                "discrepancy"
            ]
            .iter()
            .all(|k| !r.get(k).trim().is_empty())
                && (!r.get("evidence").trim().is_empty()
                    || !r.get("reference").trim().is_empty()
                    || !r.refs.is_empty()),
            "Do zatwierdzenia podaj kryterium, czynność, osobę, datę, wynik, dowód i działanie przy rozbieżności."
        );
    }
    if r.section == "coverage" && r.approved {
        ensure!(
            [
                "scope",
                "evidence",
                "owner",
                "approver",
                "valid_from",
                "valid_to"
            ]
            .iter()
            .all(|k| !r.get(k).is_empty()),
            "Podaj zakres, dowód, odpowiedzialność, zatwierdzenie i okres."
        );
    }
    if r.section == "cable" && r.approved {
        ensure!(
            ["from", "to", "port_a", "port_b", "checked_on", "checked_by"]
                .iter()
                .all(|k| !r.get(k).trim().is_empty())
                && (!r.get("evidence").trim().is_empty()
                    || !r.get("reference").trim().is_empty()
                    || !r.refs.is_empty()),
            "Zapis terenowy wymaga obu końców z portami, osoby, daty i dowodu."
        );
    }
    Ok(())
}
pub fn restore_history(project: &mut Project, index: usize) -> Result<()> {
    let h = project
        .history
        .get(index)
        .context("Brak wpisu historii.")?
        .clone();
    if let Some(mut a) = h.previous_asset {
        let current = project.data.asset(a.id).context("Brak aktywa.")?;
        a.rev = current.rev;
        for (k, entries) in &current.observations {
            for e in entries {
                a.observe(k, e.clone());
            }
        }
        a.attachments.extend(&current.attachments);
        project.edit_asset(a)?;
    } else if let Some(mut r) = h.previous_record {
        let current = project.data.records.get(&r.id).context("Brak rekordu.")?;
        r.revision = current.revision;
        r.refs.extend(
            current
                .refs
                .iter()
                .filter(|id| project.data.files.contains_key(id))
                .copied(),
        );
        project.edit_record(r)?;
    } else {
        bail!("Nie ma wcześniejszej wersji wpisu.")
    }
    Ok(())
}
pub fn update_set(project: &Project, selection: &Ids, key: &str, v: &str) -> Result<Project> {
    ensure!(
        !selection.is_empty() && safe_key(key),
        "Wybierz aktywa i pole."
    );
    validate_field(key, v, false)?;
    let mut result = project.clone();
    for id in selection {
        let mut a = project
            .data
            .asset(*id)
            .context("Aktywo zmieniono w tle.")?
            .clone();
        if a.value(key) != v {
            a.approved.remove(key);
            a.data.insert(key.into(), v.into());
            validate_asset(&a)?;
            result.edit_asset(a)?;
        }
    }
    Ok(result)
}
