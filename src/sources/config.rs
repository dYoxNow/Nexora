//! Declarative extraction from administrator-provided exports. No interpolation,
//! shell, dynamic evaluation, logins or reconstruction of reachability.
mod sections;
use super::feed::{Import, Mapping};
use crate::{catalog, domain::*};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

pub const VENDORS: [(&str, &str); 6] = [
    ("routeros", "MikroTik RouterOS"),
    ("teltonika", "Teltonika"),
    ("wago", "WAGO"),
    ("moxa", "Moxa"),
    ("fortinet", "Fortinet"),
    ("cisco", "Cisco"),
];
pub fn vendor(key: &str) -> Option<&'static str> {
    VENDORS.iter().find(|(k, _)| *k == key).map(|p| p.1)
}
#[derive(Default)]
struct Extract {
    rows: Vec<Record>,
    omitted: usize,
    masked: usize,
    problems: Vec<String>,
    version: String,
}
impl Extract {
    fn skip(&mut self, line: usize, why: &str) {
        self.omitted += 1;
        if self.problems.len() < 16 {
            self.problems.push(format!("Wiersz {line} • {why}"));
        }
    }
    fn add(&mut self, line: usize, group: &str, scope: &str, section: &str, mut data: Fields) {
        if data.is_empty() {
            self.skip(line, "Brak rozpoznanych pól.");
            return;
        }
        let excerpt = data
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        data.extend(fields([
            ("section_name", section),
            ("scope", scope),
            ("category", group),
            ("line", &line.to_string()),
            ("excerpt", &clip(&excerpt, 500)),
        ]));
        let r = Record::new("config", "", data);
        self.rows.push(r);
    }
}
fn tokens(line: &str) -> Result<Vec<String>> {
    let mut toks = Vec::new();
    let mut t = String::new();
    let mut quote = None;
    let mut escape = false;
    for c in line.chars() {
        if escape {
            t.push(c);
            escape = false;
            continue;
        }
        if c == '\\' {
            escape = true;
            continue;
        }
        if quote.is_some() {
            if quote == Some(c) {
                quote = None
            } else {
                t.push(c)
            }
            continue;
        }
        if matches!(c, '"' | '\'') {
            quote = Some(c);
            continue;
        }
        if matches!(c, ';' | '$' | '{' | '}' | '\0') {
            bail!("Składnia dynamiczna poza zakresem.")
        }
        if c == '#' {
            break;
        }
        if c.is_whitespace() {
            if !t.is_empty() {
                toks.push(std::mem::take(&mut t));
            }
        } else {
            t.push(c)
        }
        ensure!(toks.len() < 384, "Za dużo tokenów.");
    }
    ensure!(quote.is_none() && !escape, "Niedomknięta wartość.");
    if !t.is_empty() {
        toks.push(t);
    }
    Ok(toks)
}
static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s/=._-])(?:pass(?:word|wd|phrase)?|has[łl]o|pin[12]?|puk[12]?|secret|key|priv(?:ate)?-key|identity|auth-password|psk(?:secret)?|credential|community|token|authentication-string|username|user-name|ssh-key|snmp-server|enable secret|certificate-data|client-secret|bearer|passwd|password-hash|tls-auth)(?:$|[\s=._-])").unwrap()
});
fn sensitive(s: &str) -> bool {
    catalog::secret_value(s) || SENSITIVE.is_match(s)
}
fn literal(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 1024
        && !v.contains(['\x60', '$', '[', ']', ';', '{', '}', '\\', '\0'])
        && !catalog::secret_value(v)
        && !v.chars().any(|c| c.is_control())
}
fn scope(chain: &str) -> &'static str {
    match chain {
        "input" => "router-in",
        "forward" => "transit",
        "output" => "router-out",
        "dstnat" => "destination-translation",
        "srcnat" => "source-translation",
        _ => "other",
    }
}
fn menu(path: &str) -> Option<(&'static str, &'static str)> {
    Some(match path {
        "ip firewall filter" | "ipv6 firewall filter" => ("firewall", "chain"),
        "ip firewall raw" | "ipv6 firewall raw" => ("raw", "chain"),
        "ip firewall mangle" | "ipv6 firewall mangle" => ("mangle", "chain"),
        "ip firewall nat" | "ipv6 firewall nat" => ("nat", "chain"),
        "ip firewall address-list" | "ipv6 firewall address-list" => ("address-list", "L3"),
        "interface list" | "interface list member" => ("interface-list", "membership"),
        "interface bridge" | "interface bridge port" => ("bridge", "L2"),
        "interface bridge filter" => ("bridge-filter", "L2"),
        "interface bridge vlan" => ("vlan", "L2"),
        "interface vlan" => ("vlan", "L3"),
        "interface ethernet" | "interface bonding" | "interface wireless" | "interface wifi" => {
            ("interface", "L2")
        }
        "ip address" | "ipv6 address" => ("address", "L3"),
        "ip route" | "ipv6 route" | "routing table" | "routing rule" | "ip vrf" => ("route", "L3"),
        "ip service"
        | "ip ssh"
        | "ip neighbor discovery-settings"
        | "tool mac-server"
        | "tool mac-server mac-winbox"
        | "tool bandwidth-server" => ("management", "router"),
        "ip dns" | "ip dhcp-server" | "ip dhcp-client" | "ip dhcp-server network" => {
            ("services", "router")
        }
        "system ntp client"
        | "system ntp client servers"
        | "system ntp server"
        | "system clock" => ("time", "router"),
        "system logging" | "system logging action" | "system logging target" => ("logs", "router"),
        "snmp" | "tool netwatch" => ("monitor", "router"),
        "system package update" | "system routerboard settings" => ("updates", "router"),
        "user group" | "user aaa" | "radius" => ("access", "router"),
        "interface wireguard"
        | "interface wireguard peers"
        | "interface ovpn-client"
        | "interface ovpn-server server"
        | "interface l2tp-client"
        | "interface l2tp-server server"
        | "interface sstp-client"
        | "interface sstp-server server"
        | "ip ipsec peer"
        | "ip ipsec policy"
        | "ip ipsec profile"
        | "interface gre"
        | "interface eoip" => ("vpn", "tunnel"),
        _ => return None,
    })
}
fn ros_key(k: &str) -> bool {
    matches!(
        k,
        "action"
            | "chain"
            | "disabled"
            | "active"
            | "dynamic"
            | "enabled"
            | "name"
            | "default-name"
            | "numbers"
            | "interface"
            | "interfaces"
            | "interface-list"
            | "in-interface"
            | "out-interface"
            | "in-interface-list"
            | "out-interface-list"
            | "src-address"
            | "dst-address"
            | "src-address-list"
            | "dst-address-list"
            | "address"
            | "addresses"
            | "address-list"
            | "address-list-timeout"
            | "protocol"
            | "src-port"
            | "dst-port"
            | "port"
            | "to-ports"
            | "to-addresses"
            | "jump-target"
            | "connection-state"
            | "connection-nat-state"
            | "connection-mark"
            | "routing-mark"
            | "routing-table"
            | "routing-rule"
            | "route-dst"
            | "icmp-options"
            | "log"
            | "limit"
            | "list"
            | "include"
            | "exclude"
            | "network"
            | "gateway"
            | "distance"
            | "bridge"
            | "vlan-ids"
            | "vlan-id"
            | "tagged"
            | "untagged"
            | "pvid"
            | "vlan-filtering"
            | "ingress-filtering"
            | "frame-types"
            | "protocol-mode"
            | "horizon"
            | "mode"
            | "slaves"
            | "mac-address"
            | "mtu"
            | "type"
            | "allowed-interface-list"
            | "allowed-address"
            | "discover-interface-list"
            | "listen-port"
            | "endpoint-address"
            | "endpoint-port"
            | "remote"
            | "remote-address"
            | "remote-port"
            | "local-address"
            | "local-port"
            | "profile"
            | "use-ipsec"
            | "verify-server-certificate"
            | "auth"
            | "cipher"
            | "strong-crypto"
            | "tls-version"
            | "certificate"
            | "vrf"
            | "group"
            | "policy"
            | "service"
            | "allow-remote-requests"
            | "servers"
            | "server"
            | "primary-ntp"
            | "secondary-ntp"
            | "time-zone-name"
            | "topics"
            | "target"
            | "bsd-syslog"
            | "remote-log-format"
            | "channel"
            | "interval"
            | "timeout"
            | "authentication"
            | "auth-method"
            | "exchange-mode"
            | "address-pool"
    )
}

fn parse_ros(text: &str, x: &mut Extract, cancel: &impl Fn() -> bool) -> Result<()> {
    let mut path = String::new();
    let mut carry = String::new();
    let mut start = 0;
    let mut order = BTreeMap::<(String, String), u32>::new();
    let clock = Instant::now();
    for (i, raw) in text.lines().enumerate() {
        if i % 512 == 0 {
            ensure!(
                !cancel() && clock.elapsed() < Duration::from_secs(30) && i < 160_000,
                "Anulowano odczyt lub przekroczono limit konfiguracji."
            );
        }
        let mut line = raw.trim();
        if line.starts_with('#') && carry.is_empty() {
            if let Some((_, version)) = line.split_once("RouterOS ") {
                let t = version.split_whitespace().next().unwrap_or_default();
                if t.len() < 40 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') {
                    x.version = t.into();
                }
            }
            continue;
        }
        if carry.is_empty() {
            start = i + 1
        }
        if let Some(part) = line.strip_suffix('\\') {
            carry.push_str(part);
            ensure!(carry.len() <= 64 * 1024, "Za długi wpis konfiguracji.");
            continue;
        }
        let joined;
        if !carry.is_empty() {
            carry.push_str(line);
            joined = std::mem::take(&mut carry);
            line = &joined;
        }
        if line.is_empty() {
            continue;
        }
        ensure!(line.len() <= 65536, "Za długi wpis konfiguracji.");
        if line.starts_with('/') {
            path.clear();
        }
        if sensitive(line) {
            x.masked += 1;
            x.skip(start, "Usunięto wiersz z potencjalnym sekretem.");
            continue;
        }
        let Ok(mut parts) = tokens(line) else {
            x.skip(start, "Pominięto złożoną składnię.");
            continue;
        };
        if parts.is_empty() {
            continue;
        }
        if line.starts_with('/') {
            let n = parts
                .iter()
                .position(|k| {
                    matches!(
                        k.as_str(),
                        "set"
                            | "add"
                            | "enable"
                            | "disable"
                            | "remove"
                            | "move"
                            | "print"
                            | "export"
                    )
                })
                .unwrap_or(parts.len());
            path = parts[..n]
                .join(" ")
                .replace('/', " ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            parts.drain(..n);
            if parts.is_empty() {
                continue;
            }
        }
        let Some((cat, s)) = menu(&path) else {
            x.skip(start, "Poza zakresem obsługiwanych sekcji.");
            continue;
        };
        let cmd = parts[0].as_str();
        if !matches!(cmd, "set" | "add" | "enable" | "disable") {
            x.skip(start, "Pominięto inną operację.");
            continue;
        }
        let mut data = Fields::new();
        let mut extra = false;
        let mut selector = false;
        for (n, item) in parts[1..].iter().enumerate() {
            if item == "[" {
                selector = true;
                continue;
            }
            if item == "]" {
                selector = false;
                continue;
            }
            if selector && item == "find" {
                continue;
            }
            if let Some((k, v)) = item.split_once('=') {
                if k == "comment" {
                    continue;
                }
                if !ros_key(k)
                    || !literal(v)
                    || selector && !matches!(k, "default-name" | "name")
                    || data.insert(k.into(), v.into()).is_some()
                {
                    extra = true
                }
            } else if n == 0 && cmd != "add" && literal(item) {
                data.insert("selector".into(), item.into());
            } else {
                extra = true
            }
        }
        if selector || data.is_empty() {
            x.skip(start, "Niepełna składnia lub brak pól.");
            continue;
        }
        if extra {
            x.skip(start, "Pominięto część warunków.");
        }
        let chain = field(&data, "chain").to_owned();
        let direct = if s == "chain" { scope(&chain) } else { s };
        let n = order.entry((path.clone(), chain)).or_default();
        *n += 1;
        let active = match (cmd, field(&data, "disabled"), field(&data, "enabled")) {
            ("disable", _, _) | (_, "yes" | "true", _) | (_, _, "no" | "false") => "disabled",
            ("enable", _, _) | (_, "no" | "false", _) | (_, _, "yes" | "true") => "enabled",
            ("add", _, _) => "implicit",
            _ => "unknown",
        };
        let family = if path.starts_with("ipv6 ") {
            "IPv6"
        } else if path.starts_with("ip ") {
            "IPv4"
        } else {
            "L2 / system"
        };
        data.extend(fields([
            ("family_ip", family),
            ("order", &n.to_string()),
            ("state", active),
            ("operation", cmd),
            ("partial", if extra { "yes" } else { "no" }),
        ]));
        x.add(start, cat, direct, &path, data);
    }
    if !carry.is_empty() {
        x.skip(start, "Plik urwany podczas kontynuacji wpisu.");
    }
    // Preserve the distinction between declared membership and effective policy.
    let mut if_lists = BTreeMap::<String, BTreeSet<String>>::new();
    let mut addr_lists = BTreeSet::new();
    for r in &x.rows {
        if r.get("state") == "disabled" {
            continue;
        }
        if r.get("category") == "interface-list"
            && !r.get("list").is_empty()
            && !r.get("interface").is_empty()
        {
            if_lists
                .entry(r.get("list").into())
                .or_default()
                .insert(r.get("interface").into());
        }
        if r.get("category") == "address-list" && !r.get("list").is_empty() {
            addr_lists.insert((r.get("family_ip").to_string(), r.get("list").to_string()));
        }
    }
    for r in &mut x.rows {
        for k in ["in-interface-list", "out-interface-list"] {
            let name = r.get(k);
            if name.is_empty() {
                continue;
            }
            let members = if_lists
                .get(name)
                .map(|m| m.iter().take(32).cloned().collect::<Vec<_>>().join("; "))
                .unwrap_or_else(|| "unknown".into());
            r.data.insert(format!("{k}-members"), clip(&members, 512));
        }
        for k in ["src-address-list", "dst-address-list"] {
            let name = r.get(k);
            if name.is_empty() {
                continue;
            }
            let found = addr_lists.contains(&(r.get("family_ip").to_string(), name.to_string()));
            r.data.insert(
                format!("{k}-evidence"),
                if found { "declared" } else { "unknown" }.to_string(),
            );
        }
    }
    Ok(())
}

fn category(k: &str) -> Option<&'static str> {
    Some(match k {
        "address" | "ip" | "inet" | "ipaddress" | "ipv4address" | "ipv6address" | "ipv4"
        | "ipv6" | "ipaddr" | "ip6addr" | "ipconfiguration" | "netmask" | "subnetmask"
        | "network" | "gateway" | "dns" | "dhcp" | "ipgateway" | "gw" | "proto" | "ip6gw"
        | "macaddr" | "macaddress" | "ipmode" => "address",
        "device" | "enabled" | "interface" | "ifname" | "name" | "status" | "baudrate"
        | "databits" | "stopbits" | "parity" | "flowcontrol" | "operationmode" | "localtcpport"
        | "tcpport" | "mtu" | "speed" | "port" | "portname" | "porttype" | "mode" | "disabled"
        | "type" => "interface",
        "vlan" | "vid" | "vlanid" | "pvid" | "trunk" | "tagged" | "untagged" | "stp"
        | "switchport" | "bridge" | "bridgeports" | "ports" => "vlan",
        "src" | "dst" | "dest" | "srcip" | "srcaddr" | "dstaddr" | "destip" | "srcport"
        | "dstport" | "destport" | "forward" | "input" | "output" | "action" | "target" | "nat"
        | "masq" | "srcintf" | "dstintf" | "service" | "policy" | "zone" | "accept" => "firewall",
        "ntp" | "ntpserver" | "timeserver" | "timeserver1" | "timeserver2" | "timezone"
        | "sntp" | "syncinterval" => "time",
        "server" | "logtraffic" | "logip" | "syslog" | "syslogserver" | "syslogserver1"
        | "syslogserver2" | "logging" | "logport" | "logremote" => "logs",
        "ssh" | "telnet" | "https" | "http" | "allowaccess" | "adminsport" | "adminport"
        | "webconsole" | "sshconsole" | "telnetconsole" | "remoteaccess" | "management" => {
            "management"
        }
        "snmp" | "monitor" | "trapserver" => "monitor",
        "remoteip" | "localip" | "remotegw" | "tunnel" | "vpn" | "endpoint" | "tunneltype" => "vpn",
        _ => return None,
    })
}
fn norm(k: &str) -> String {
    k.to_lowercase().replace([' ', '_', '-', '.'], "")
}
fn get_pair(line: &str) -> Option<(&str, &str)> {
    line.split_once('=')
        .or_else(|| {
            line.split_once(':').filter(|(k, _)| {
                category(&norm(k)).is_some() || !k.trim().contains(char::is_whitespace)
            })
        })
        .or_else(|| line.split_once(char::is_whitespace))
        .map(|(k, v)| (k.trim(), v.trim().trim_matches(['\'', '"'])))
}
fn config_value(x: &mut Extract, i: usize, section: &str, key: &str, v: &str) {
    if sections::restricted(section) || sensitive(key) || sensitive(v) {
        x.masked += 1;
        x.skip(i, "Usunięto poufną wartość.");
        return;
    }
    let k = norm(key);
    let Some(group) = category(&k) else {
        x.skip(i, "Pole poza zakresem parsera.");
        return;
    };
    if !literal(v) || !literal(section) {
        x.skip(i, "Brak jawnej i statycznej wartości.");
        return;
    }
    let area = section.to_ascii_lowercase();
    let cat = if area.contains("ntp") {
        "time"
    } else if area.contains("syslog") {
        "logs"
    } else if area.contains("vpn") {
        "vpn"
    } else {
        group
    };
    x.add(
        i,
        cat,
        section,
        section,
        fields([("setting", &k), ("value", v)]),
    );
}
fn cisco(line: &str, section: &str, x: &mut Extract, i: usize) {
    if let Some(v) = line.strip_prefix("version ") {
        if literal(v) {
            x.version = clip(v, 32)
        }
        return;
    }

    let (state, raw) = line
        .strip_prefix("no ")
        .map_or(("declared", line), |t| ("disabled", t));
    let keys = [
        ("ip address", "address"),
        ("ipv6 address", "address"),
        ("ip route", "route"),
        ("ipv6 route", "route"),
        ("switchport", "vlan"),
        ("encapsulation dot1Q", "vlan"),
        ("spanning-tree", "bridge"),
        ("channel-group", "lag"),
        ("logging", "logs"),
        ("ntp", "time"),
        ("clock timezone", "time"),
        ("ip ssh", "management"),
        ("ip http", "management"),
        ("transport input", "management"),
        ("ip access-group", "firewall"),
        ("ipv6 traffic-filter", "firewall"),
        ("access-class", "management"),
        ("shutdown", "interface"),
        ("permit", "firewall"),
        ("deny", "firewall"),
        ("access-list", "firewall"),
    ];
    if let Some((key, cat)) = keys.into_iter().find(|(k, _)| {
        raw == *k
            || raw
                .strip_prefix(*k)
                .is_some_and(|tail| tail.starts_with(' '))
    }) {
        let v = raw[key.len()..].trim();
        if v.is_empty() || literal(v) {
            x.add(
                i,
                cat,
                section,
                key,
                fields([("setting", key), ("value", v), ("state", state)]),
            );
            return;
        }
    }
    x.skip(i, "Pominięty składnik IOS.");
}

fn config_text(bytes: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(bytes.strip_prefix(&[239, 187, 191]).unwrap_or(bytes))
        .context("Podaj zanonimizowany eksport tekstowy UTF-8.")?;
    ensure!(
        !text.contains('\0'),
        "Binarna kopia urządzenia jest nieobsługiwana."
    );
    Ok(text)
}
pub fn prepare(
    p: &Project,
    name: &str,
    bytes: &[u8],
    mapping: &Mapping,
    cancel: impl Fn() -> bool,
) -> Result<Import> {
    let mut m = mapping.clone();
    if m.section == "auto" && super::feed::extension(name) == "rsc" {
        m.section = "routeros".into()
    }
    m.check()?;
    let device = vendor(&m.section).context("Wybierz producenta pliku konfiguracyjnego.")?;
    ensure!(
        bytes.len() <= 12 * 1024 * 1024,
        "Maksymalny rozmiar konfiguracji wynosi 12 MiB."
    );
    if let Some(id) = m.asset {
        ensure!(
            p.data.asset(id).is_some_and(|a| a.domain == m.domain),
            "Przypisz urządzenie do właściwej domeny."
        );
    }
    let mut s = Source::new(p.id, &m.domain, &catalog::safe_text(name), device, bytes);
    s.id = stable(s.id, &format!("{:?}", m.asset));
    let ext = super::feed::extension(name);
    let table = if matches!(m.section.as_str(), "wago" | "moxa")
        && matches!(ext.as_str(), "xml" | "json" | "csv" | "tsv" | "xlsx")
    {
        // The XLSX reader validates its own binary ZIP stream. Never pass an
        // OOXML container through the UTF-8 test for a plain text profile.
        let t = super::feed::read_table(name, bytes, &m)?;
        if ext == "xlsx" || !m.columns.is_empty() {
            let profile = hash(serde_json::to_vec(&(&m.columns, &t.name, &t.keys))?);
            s.id = stable(s.id, &profile);
        }
        Some(t)
    } else {
        None
    };
    if let Some(first) = p.data.sources.get(&s.id) {
        return Ok(Import::new(p, first.clone()));
    }
    let sheet = table
        .as_ref()
        .filter(|_| ext == "xlsx")
        .map(|t| t.name.clone());
    if let Some(name) = &sheet {
        ensure!(
            !sections::restricted(name) && literal(name),
            "Zmień nazwę arkusza zawierającą dane wrażliwe lub specjalne znaki."
        );
    }
    let mut x = Extract::default();
    if m.section == "routeros" {
        parse_ros(config_text(bytes)?, &mut x, &cancel)?;
    } else if let Some(t) = table {
        for (i, row) in t.rows.iter().enumerate() {
            ensure!(
                i < 40000 && !cancel() && x.rows.len() < 120_000,
                "Limit konfiguracji."
            );
            let f = t
                .keys
                .iter()
                .cloned()
                .zip(row.iter().cloned())
                .collect::<Fields>();
            let group = if !field(&f, "section").is_empty() {
                field(&f, "section")
            } else {
                "general"
            };
            if !field(&f, "key").is_empty() {
                config_value(&mut x, i + 1, group, field(&f, "key"), field(&f, "value"));
            } else {
                for (k, v) in &f {
                    if k != "section" && !v.is_empty() {
                        config_value(&mut x, i + 1, group, k, v)
                    }
                }
            }
        }
    } else {
        sections::read(config_text(bytes)?, &mut x, &m, &cancel)?;
    }
    s.version = if x.version.is_empty() {
        catalog::safe_text(&m.version)
    } else {
        x.version
    };
    s.complete = false; // Even a syntactically complete export is not proof of effective policy.
    s.observed = m.observed;
    s.count = x.rows.len();
    s.issues.push(format!("Odczyt częściowy • ustawienia {} • pominięcia {} (w tym po redakcji {}). Nie ustalono wartości domyślnych, list dynamicznych ani polityki operatora.",s.count,x.omitted,x.masked));
    if s.version.is_empty() {
        s.issues
            .push("Brak potwierdzonej wersji oprogramowania.".into());
    }
    s.issues.append(&mut x.problems);
    if x.rows.is_empty() {
        s.issues
            .push("Żaden wpis nie został rozpoznany. Wymagany inny eksport.".into())
    }
    let mut out = Import::new(p, s);
    for (i, mut r) in x.rows.into_iter().enumerate() {
        r.domain = m.domain.clone();
        r.at = m.observed;
        r.asset = m.asset;
        r.source = Some(out.source.id);
        r.id = stable(out.source.id, &format!("setting/{i}"));
        r.data.insert("vendor".into(), device.into());
        if let Some(sheet) = &sheet {
            r.data.insert("sheet".into(), sheet.clone());
        }
        r.data.insert("version".into(), out.source.version.clone());
        if !r.data.contains_key("name") {
            r.data
                .insert("name".into(), r.get("section_name").to_string());
        }
        ensure!(
            !r.data.values().any(|v| catalog::secret_value(v)),
            "Wykryto potencjalny sekret. Zanonimizuj eksport."
        );
        out.preview.new.insert(r.id);
        out.records.push(r);
    }
    Ok(out)
}
