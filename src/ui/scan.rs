use super::*;
use crate::{
    correlate::correlate,
    domain::now,
    model::{PortState, ScanStatus, Source},
    scan::{
        Recorder, ScanHandle,
        api::Mac,
        arp,
        events::{CheckResult, Phase, ScanEvent, Stage, Warning},
        icmp,
        plan::{Ipv6Evidence, ScanPlan, ScopeSummary, card_prefixes, source_prefix},
        tcp,
    },
};
use std::{collections::VecDeque, net::IpAddr, time::Instant};

pub(super) struct Found {
    pub ip: IpAddr,
    pub mac: Option<Mac>,
    pub via: Source,
    pub open: Vec<(u16, String)>,
}

pub(super) struct Live {
    pub handle: ScanHandle,
    pub recorder: Recorder,
    pub started: Instant,
    pub targets: usize,
    pub phase: Phase,
    pub done: usize,
    pub total: usize,
    pub found: Vec<Found>,
    pub notes: Vec<String>,
    pub rate: f32,
    progress: f32,
    ot_tcp: Vec<&'static str>,
    ports: Vec<u16>,
    sample: (Instant, u64),
    /// Ostatni sprawdzany cel, pokazywany w linii poleceń terminala.
    pub last: String,
}

impl Live {
    /// Postęp całego skanu: wykrywanie 0–40%, porty i usługi 40–92%, zapytania UDP do końca.
    pub fn overall(&self) -> f32 {
        self.progress
    }

    fn update_progress(&mut self) {
        let f = if self.total > 0 {
            (self.done as f32 / self.total as f32).clamp(0., 1.)
        } else {
            0.
        };
        let (from, to) = match self.phase {
            Phase::Discovery => (0., 0.4),
            Phase::Ports => (0.4, 0.92),
            Phase::Services => (0.92, 0.99),
        };
        self.progress = self.progress.max(from + (to - from) * f);
    }

    /// Bieżąca akcja w stylu powłoki, np. „tcp-connect 192.0.2.10:502”.
    pub fn action(&self) -> String {
        let verb = match self.phase {
            Phase::Discovery => "arp-scan",
            Phase::Ports => "tcp-connect",
            Phase::Services => "udp-probe",
        };
        if self.phase == Phase::Discovery {
            format!("{verb} --icmp …  odpowiada {} hostów", self.found.len())
        } else if self.last.is_empty() {
            format!("{verb} …")
        } else {
            format!("{verb} {}", self.last)
        }
    }

    /// Pasek postępu w stylu apt: „[###.....]  42%  12/254”.
    pub fn bar(&self, width: usize) -> String {
        progress_bar(self.overall(), self.done, self.total, width)
    }

    pub fn phase_label(&self) -> &'static str {
        match self.phase {
            Phase::Discovery => "Wykrywanie hostów",
            Phase::Ports => "Porty i usługi",
            Phase::Services => "Zapytania UDP",
        }
    }
}

pub(super) fn progress_bar(f: f32, done: usize, total: usize, width: usize) -> String {
    let f = f.clamp(0., 1.);
    let fill = ((f * width as f32).round() as usize).min(width);
    let count = if total > 0 {
        format!("  {done}/{total}")
    } else {
        String::new()
    };
    format!(
        "[{}{}] {:>3.0}%{count}",
        "#".repeat(fill),
        ".".repeat(width - fill),
        f * 100.
    )
}

fn range_field<'t>(text: &'t mut String, width: f32, hint: &str) -> egui::TextEdit<'t> {
    egui::TextEdit::singleline(text)
        .min_size(egui::vec2(0., theme::FIELD_H))
        .font(egui::TextStyle::Monospace)
        .desired_width(width)
        .margin(Margin::symmetric(8, 7))
        .hint_text(hint.to_owned())
}

/// Pierwszy i ostatni adres hosta pierwszego prefiksu IPv4 z pola maski.
pub(super) fn span_of(range: &str) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    let first = range
        .split([',', ';', '\n'])
        .map(str::trim)
        .find(|s| !s.is_empty())?;
    if let Some((a, b)) = first.split_once('-') {
        return Some((a.trim().parse().ok()?, b.trim().parse().ok()?));
    }
    let net: ipnet::Ipv4Net = first.parse().ok()?;
    if net.prefix_len() <= 30 {
        let lo = u32::from(net.network()) + 1;
        let hi = u32::from(net.broadcast()) - 1;
        Some((lo.into(), hi.into()))
    } else {
        Some((net.network(), net.broadcast()))
    }
}

#[derive(Clone)]
pub(super) struct Summary {
    at: String,
    pub status: ScanStatus,
    pub hosts: usize,
    pub open: usize,
    pub seconds: u64,
}

/// Profil widoczny dla użytkownika. „Własny” pozwala wybrać tempo i listę portów.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Preset {
    Ot,
    It,
    Custom,
}

impl Preset {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ot => "OT",
            Self::It => "IT",
            Self::Custom => "Własny",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Ot => "ot",
            Self::It => "it",
            Self::Custom => "custom",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tone {
    Prompt,
    Info,
    Good,
    Open,
    Quiet,
    Warn,
}

pub(super) struct Line {
    time: String,
    tone: Tone,
    text: String,
    /// Wiersz szczegółowy (port filtrowany, usługa zamknięta): tylko w trybie Verbose.
    verbose: bool,
}

/// Dziennik w stylu terminala: komendy wykonywane przez Nexorę i ich wyniki na żywo.
pub(super) struct Terminal {
    active: Option<Command>,
    parallel: Option<Command>,
    lines: VecDeque<Line>,
    pub prompt: String,
    /// Pokazuj także wiersze szczegółowe.
    pub verbose: bool,
}

impl Default for Terminal {
    fn default() -> Self {
        let mut t = Self {
            active: None,
            parallel: None,
            lines: VecDeque::new(),
            prompt: "nexora-scan".into(),
            verbose: false,
        };
        t.push(
            Tone::Info,
            format!(
                "Nexora Scan {} · inwentaryzacja sieci OT/IT",
                env!("CARGO_PKG_VERSION")
            ),
        );
        t
    }
}

const TERMINAL_LINES: usize = 6000;

struct Command {
    name: String,
    start: Instant,
    results: usize,
    errors: usize,
    scope: String,
    open: usize,
    filtered: usize,
    lines: usize,
    /// Liczba adresów w wykrywaniu hostów (do licznika „bez odpowiedzi”).
    targets: usize,
}

impl Command {
    fn summary(&self, stopped: bool) -> (Tone, String) {
        let detail = match self.name.as_str() {
            "tcp-connect" => format!("{} otwartych, {} filtrowanych", self.open, self.filtered),
            "arp-scan" | "ping-sweep" if self.targets > 0 => format!(
                "{} hostów, {} adresów bez odpowiedzi",
                self.results,
                self.targets.saturating_sub(self.results)
            ),
            "arp-scan" | "ping-sweep" => format!("{} hostów", self.results),
            _ => format!("{} wyników", self.results),
        };
        let status = if stopped { "przerwano, " } else { "" };
        let tone = if stopped || self.errors > 0 {
            Tone::Warn
        } else {
            Tone::Good
        };
        (
            tone,
            format!(
                "└─ {}: {status}{}{detail}, {} błędów, {} s",
                self.name,
                self.scope,
                self.errors,
                self.start.elapsed().as_secs()
            ),
        )
    }
}

fn clock() -> String {
    let local = now() / 1000 + i64::from(crate::domain::offset().whole_seconds());
    let s = local.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

impl Terminal {
    pub fn push(&mut self, tone: Tone, text: impl Into<String>) {
        self.push_line(tone, text.into(), false);
    }

    /// Wiersz widoczny tylko w trybie Verbose (liczony w podsumowaniu jak inne).
    pub fn push_detail(&mut self, tone: Tone, text: impl Into<String>) {
        self.push_line(tone, text.into(), true);
    }

    /// Wiersze widoczne przy bieżącym ustawieniu Verbose.
    fn visible(&self) -> Vec<usize> {
        (0..self.lines.len())
            .filter(|&i| self.verbose || !self.lines[i].verbose)
            .collect()
    }

    /// Komenda bez własnego podsumowania (np. nagłówek całego skanu).
    pub fn announce(&mut self, cmd: impl AsRef<str>) {
        self.finish_command(false);
        self.begin(cmd.as_ref());
        self.active = None;
    }

    fn push_line(&mut self, tone: Tone, text: String, verbose: bool) {
        if let Some(cmd) = &mut self.active {
            cmd.lines += 1;
            if tone != Tone::Prompt {
                if tone == Tone::Warn {
                    cmd.errors += 1;
                } else if !verbose {
                    cmd.results += 1;
                }
            }
        }
        if self.lines.len() >= TERMINAL_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(Line {
            time: clock(),
            tone,
            text,
            verbose,
        });
    }

    /// Komenda z promptem; długie komendy są łamane jak w powłoce, znakiem „\\” na końcu linii.
    pub fn command(&mut self, cmd: impl AsRef<str>) {
        self.finish_command(false);
        self.begin(cmd.as_ref());
    }

    fn begin(&mut self, cmd: &str) {
        let name = if cmd.starts_with("nexora-scan import ") {
            "nexora-scan import"
        } else {
            cmd.split_whitespace().next().unwrap_or_default()
        };
        self.active = Some(Command {
            name: name.into(),
            start: Instant::now(),
            results: 0,
            errors: 0,
            scope: String::new(),
            open: 0,
            filtered: 0,
            lines: 0,
            targets: 0,
        });
        let mut lines: Vec<String> = vec![format!("{}:~$", self.prompt)];
        for (i, part) in cmd.split(" --").enumerate() {
            let part = if i == 0 {
                part.to_owned()
            } else {
                format!("--{part}")
            };
            let last = lines.last_mut().expect("line");
            if last.chars().count() + part.chars().count() > 64 && last.len() > 8 {
                last.push_str(" \\");
                lines.push(format!("    {part}"));
            } else {
                last.push(' ');
                last.push_str(&part);
            }
        }
        for line in lines {
            self.push(Tone::Prompt, line);
        }
    }

    // SNMP i OT przebiegają równolegle z fazą główną. Ich blok poprzedza
    // blok główny, żeby najczęstsze zdarzenia TCP dopisywać w O(1).
    fn parallel_command(&mut self, cmd: String) {
        self.finish_command(false);
        self.begin(&cmd);
        self.parallel = self.active.take();
    }

    fn insert_parallel(&mut self, tone: Tone, text: String) {
        self.insert_parallel_line(tone, text, false);
    }

    fn insert_parallel_line(&mut self, tone: Tone, text: String, verbose: bool) {
        let tail = self.active.as_ref().map_or(0, |c| c.lines);
        let index = self.lines.len().saturating_sub(tail);
        if index == 0 && self.lines.len() == TERMINAL_LINES {
            return;
        }
        self.lines.insert(
            index,
            Line {
                time: clock(),
                tone,
                text,
                verbose,
            },
        );
        if self.lines.len() > TERMINAL_LINES {
            self.lines.pop_front();
        }
    }

    /// Kończy bieżącą komendę własnym podsumowaniem.
    pub(super) fn finish_with(&mut self, tone: Tone, summary: String) {
        if let Some(cmd) = self.active.take()
            && cmd.results == 0
            && cmd.errors == 0
        {
            self.push(Tone::Quiet, "Brak odpowiedzi.");
        }
        self.push(tone, summary);
    }

    pub(super) fn finish_command(&mut self, stopped: bool) {
        if let Some(cmd) = self.parallel.take() {
            if cmd.results == 0 {
                self.insert_parallel(Tone::Quiet, "Brak odpowiedzi.".into());
            }
            let (tone, text) = cmd.summary(stopped);
            self.insert_parallel(tone, text);
        }
        if let Some(cmd) = self.active.take() {
            if cmd.results == 0 && cmd.errors == 0 {
                self.push(Tone::Quiet, "Brak odpowiedzi.");
            }
            let (tone, text) = cmd.summary(stopped);
            self.push(tone, text);
        }
    }

    fn stage(&mut self, stage: &Stage, ports: &[u16], ot: &[&str]) {
        self.finish_command(false);
        match stage {
            Stage::Multicast => self.begin("discover wsd,ssdp,mdns"),
            Stage::Tcp(hosts) => {
                if !ot.is_empty() {
                    self.parallel_command(format!(
                        "ot-probe {} --ports {} --hosts {hosts}",
                        ot.join(","),
                        ports_arg(ports)
                    ));
                }
                self.begin(&format!(
                    "tcp-connect -p {} --hosts {hosts} --banner",
                    ports_arg(ports)
                ));
                if let Some(cmd) = &mut self.active {
                    cmd.scope = format!("{hosts} hostów × {} portów, ", ports.len());
                }
            }
            Stage::Udp { hosts, probes } => {
                if probes.contains(&"snmp") {
                    self.parallel_command(format!("snmp-get --hosts {hosts}"));
                }
                self.begin(&format!("udp-probe {} --hosts {hosts}", probes.join(",")));
            }
            Stage::Switches(n) => self.begin(&format!("snmp-walk bridge --switches {n}")),
            Stage::Egress => self.begin("egress-test"),
        }
    }

    fn text(&self) -> String {
        self.lines
            .iter()
            .filter(|l| self.verbose || !l.verbose)
            .map(|l| format!("{}  {}", l.time, l.text))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[cfg(test)]
    pub fn contains(&self, needle: &str) -> bool {
        self.lines.iter().any(|l| l.text.contains(needle))
    }
}

/// Np. „32 portów TCP + 2 z zapytań OT”.
fn port_summary(total: usize, ot: usize) -> String {
    if ot == 0 {
        format!("{total} portów TCP")
    } else {
        format!("{} portów TCP + {ot} z zapytań OT", total - ot)
    }
}

pub(super) fn port_list(profile: Profile) -> String {
    tcp::default_ports(profile)
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn custom_char(c: char) -> bool {
    ot_char(c) || c == '-'
}

pub(super) fn parse_ports(text: &str) -> Result<Vec<u16>> {
    let mut out = BTreeSet::new();
    ensure!(
        text.chars().all(custom_char),
        "Wpisz numery portów lub zakresy oddzielone przecinkami."
    );
    for part in text.split([',', ' ']).filter(|s| !s.trim().is_empty()) {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            let (a, b): (u16, u16) = (
                a.trim().parse().context("Błędny port.")?,
                b.trim().parse().context("Błędny port.")?,
            );
            ensure!(a > 0 && a <= b, "Błędny zakres portów {part}.");
            ensure!(b - a < 4096, "Lista przekracza 4096 portów.");
            out.extend(a..=b);
        } else {
            let n: u16 = part.parse().context("Błędny numer portu.")?;
            ensure!(n > 0, "Port 0 jest niedozwolony.");
            out.insert(n);
        }
    }
    ensure!(out.len() <= 4096, "Lista przekracza 4096 portów.");
    Ok(out.into_iter().collect())
}

fn warning_text(w: &Warning, ip: Option<IpAddr>) -> String {
    let at = ip.map(|i| format!("{i}: ")).unwrap_or_default();
    match w {
        Warning::ProxyArp { mac, addresses } => format!(
            "Prawdopodobne proxy ARP: {} odpowiada za {addresses} adresów. Hosty nie zostały scalone.",
            arp::format(mac)
        ),
        Warning::Tarpit => format!(
            "{at}ponad 200 otwartych portów, prawdopodobnie zapora lub tarpit. Dalsze porty pominięto."
        ),
        Warning::NoRoute => "Karta nie ma bramy. Adresy spoza podsieci pominięto.".into(),
        Warning::GatewayUnreachable(gw) => {
            format!("Brama {gw} nie odpowiada na ARP. Adresy za bramą pominięto.")
        }
        Warning::Io(e) => format!("{at}{e}"),
    }
}

pub(super) fn status_text(s: ScanStatus) -> &'static str {
    match s {
        ScanStatus::Complete => "Zakończono",
        ScanStatus::Stopped => "Zatrzymano",
        ScanStatus::Interrupted => "Przerwano: utracono połączenie karty",
        ScanStatus::Import => "Import",
    }
}

fn ports_arg(ports: &[u16]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < ports.len() {
        let start = ports[i];
        let mut end = start;
        while i + 1 < ports.len() && ports[i + 1] == end + 1 {
            i += 1;
            end = ports[i];
        }
        out.push(if end > start + 1 {
            format!("{start}-{end}")
        } else if end == start + 1 {
            format!("{start},{end}")
        } else {
            start.to_string()
        });
        i += 1;
    }
    let mut text = out.join(",");
    if text.len() > 90 {
        let cut = text[..90].rfind(',').unwrap_or(90);
        text.truncate(cut);
        text.push_str(",…");
    }
    text
}

const OT_PROBES: [(&str, &str); 13] = [
    ("Modbus TCP", "Identyfikacja urządzenia (funkcja 43/14)"),
    ("SunSpec", "Odczyt znacznika SunS (funkcja 3)"),
    ("Siemens S7", "Odczyt SZL: model i firmware"),
    ("IEC 61850 MMS", "Identify: producent i model"),
    ("OPC UA", "Wiadomość HEL"),
    ("IEC 60870-5-104", "TESTFR act"),
    ("DNP3", "Request Link Status"),
    ("EtherNet/IP", "ListIdentity"),
    ("BACnet/IP", "Who-Is i odczyt obiektu Device"),
    ("Omron FINS", "Odczyt danych kontrolera"),
    ("Niagara Fox", "fox hello"),
    ("KNX/IP", "SEARCH_REQUEST"),
    ("CoAP", "GET /.well-known/core"),
];

fn ot_char(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, ',' | ' ')
}

fn parse_ot_ports(text: &str) -> Result<Vec<u16>> {
    ensure!(
        text.chars().all(ot_char),
        "Dozwolone są cyfry, przecinki i spacje."
    );
    let mut ports = BTreeSet::new();
    for token in text.replace(' ', "").split(',').filter(|s| !s.is_empty()) {
        let port = token
            .parse::<u16>()
            .ok()
            .filter(|n| *n > 0)
            .context("Port musi być w zakresie 1–65535.")?;
        ports.insert(port);
    }
    ensure!(
        text.trim().is_empty() || !ports.is_empty(),
        "Wpisz numer portu."
    );
    Ok(ports.into_iter().collect())
}

fn ot_field(
    ui: &mut Ui,
    p: &Palette,
    key: &'static str,
    text: &mut String,
    enabled: bool,
    width: f32,
) {
    let default = OtOptions::default_port(key).expect("znany protokół OT");
    let response = ui
        .add_enabled(
            enabled,
            egui::TextEdit::singleline(text)
                .id_salt(("ot-port", key))
                .desired_width(width)
                .min_size(vec2(0., theme::FIELD_H))
                .margin(Margin::symmetric(8, 0))
                .align(egui::Align2::LEFT_CENTER)
                .hint_text(Text::new(default.to_string()).color(p.muted)),
        )
        .on_hover_text("Porty po przecinku. Puste pole: port domyślny.");
    if response.changed() {
        text.retain(ot_char);
    }
    if enabled && parse_ot_ports(text).is_err() {
        ui.painter().rect_stroke(
            response.rect,
            4.,
            Stroke::new(1., p.bad),
            egui::StrokeKind::Inside,
        );
    }
}

fn ot_flags(o: &mut OtOptions) -> [&mut bool; 13] {
    [
        &mut o.modbus,
        &mut o.sunspec,
        &mut o.s7,
        &mut o.mms,
        &mut o.opc_ua,
        &mut o.iec104,
        &mut o.dnp3,
        &mut o.enip,
        &mut o.bacnet,
        &mut o.fins,
        &mut o.fox,
        &mut o.knx,
        &mut o.coap,
    ]
}

const OT_KEYS: [&str; 13] = [
    "modbus", "sunspec", "s7", "mms", "opc_ua", "iec104", "dnp3", "enip", "bacnet", "fins", "fox",
    "knx", "coap",
];

impl App {
    pub(super) fn load_cards(&mut self) -> Result<()> {
        let previous = self
            .cards
            .get(self.card)
            .map(|c| c.guid.clone())
            .or_else(|| self.preferred_card.take());
        self.cards = crate::system::cards()?;
        self.card = previous
            .as_ref()
            .and_then(|g| self.cards.iter().position(|c| &c.guid == g))
            .unwrap_or(0);
        let same =
            previous.is_some() && previous == self.cards.get(self.card).map(|c| c.guid.clone());
        if !same || self.range.trim().is_empty() {
            self.reset_range();
        }
        if let Some(c) = self.cards.get(self.card) {
            self.term.prompt = format!("nexora-scan@{}", c.name.replace(' ', "-"));
            let ip = source_prefix(c)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "brak IPv4".into());
            let gw = if c.gateways.is_empty() {
                "brak bramy".to_owned()
            } else {
                format!("brama {}", c.gateways.join(", "))
            };
            self.term.push(
                Tone::Info,
                format!("Karta {} · {} · {ip} · {gw}", c.name, c.description),
            );
        } else {
            self.term
                .push(Tone::Warn, "Nie znaleziono kart sieciowych.".to_owned());
        }
        Ok(())
    }

    fn reset_range(&mut self) {
        self.range = self
            .cards
            .get(self.card)
            .map(ScanPlan::from_adapter)
            .map(|p| p.ranges.join(", "))
            .unwrap_or_default();
        self.fill_span();
    }

    /// Wypełnia pola „od” i „do” pierwszym prefiksem z pola maski (bez adresu sieci i rozgłoszenia).
    fn fill_span(&mut self) {
        if let Some((from, to)) = span_of(&self.range) {
            self.range_from = from.to_string();
            self.range_to = to.to_string();
        }
    }

    /// Zakresy przekazywane do silnika, zależnie od trybu „maska” albo „od–do”.
    pub(super) fn ranges(&self) -> std::result::Result<Vec<String>, String> {
        if !self.span {
            return Ok(self
                .range
                .split([',', ';', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect());
        }
        let parse = |s: &str, what: &str| {
            s.trim()
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("Podaj poprawny adres IPv4 w polu „{what}”."))
        };
        let from = parse(&self.range_from, "od")?;
        let to = parse(&self.range_to, "do")?;
        if from > to {
            return Err("Adres „od” jest wyższy niż adres „do”.".into());
        }
        Ok(vec![format!("{from}-{to}")])
    }

    fn set_preset(&mut self, preset: Preset) {
        self.preset = preset;
        match preset {
            Preset::Ot => self.profile = Profile::OtSafe,
            Preset::It => self.profile = Profile::ItStandard,
            Preset::Custom => {
                self.profile = if self.listen {
                    Profile::PassiveOnly
                } else {
                    Profile::Custom(self.custom)
                }
            }
        }
    }

    pub(super) fn settings_json(&self) -> String {
        let tempo = match self.profile {
            Profile::Custom(_) => "custom",
            Profile::OtSafe => "ot",
            Profile::ItStandard => "it",
            Profile::PassiveOnly => "passive",
        };
        serde_json::json!({
            "range": self.range,
            "span": self.span,
            "from": self.range_from,
            "to": self.range_to,
            "preset": self.preset.key(),
            "tempo": tempo,
            "custom": [self.custom.per_second as usize,self.custom.hosts,self.custom.per_host],
            "listen": self.listen,
            "ports": self.ports,
            "ot_ports": self.ot_ports.iter().filter(|(_,v)| !v.is_empty()).collect::<BTreeMap<_,_>>(),
            "assume_up": self.assume_up,
            "snmp": self.snmp,
            "egress": self.egress,
        })
        .to_string()
    }

    pub(super) fn restore_settings(&mut self, json: &str) {
        self.ot = OtOptions::default();
        self.ot_ports.clear();
        let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
            return;
        };
        if let Some(r) = v["range"].as_str().filter(|r| !r.trim().is_empty()) {
            self.range = r.to_owned();
        }
        self.span = v["span"].as_bool().unwrap_or(false);
        if let (Some(f), Some(t)) = (v["from"].as_str(), v["to"].as_str()) {
            self.range_from = f.to_owned();
            self.range_to = t.to_owned();
        }
        if self.range_from.trim().is_empty() {
            self.fill_span();
        }
        self.profile = match v["tempo"].as_str() {
            Some("it") => Profile::ItStandard,
            Some("passive") => Profile::PassiveOnly,
            _ => Profile::OtSafe,
        };
        self.preset = match v["preset"].as_str() {
            Some("it") => Preset::It,
            Some("custom") => Preset::Custom,
            _ => Preset::Ot,
        };
        let legacy = if self.profile == Profile::ItStandard {
            Profile::ItStandard
        } else {
            Profile::OtSafe
        };
        self.listen = v["listen"]
            .as_bool()
            .unwrap_or(self.profile == Profile::PassiveOnly);
        self.custom = serde_json::from_value::<(u32, usize, usize)>(v["custom"].clone())
            .map(|(per_second, hosts, per_host)| crate::scan::rate::Limits {
                per_second,
                hosts,
                per_host,
            })
            .unwrap_or_else(|_| legacy.limits())
            .bounded();
        self.ports = v["ports"]
            .as_str()
            .filter(|s| !s.trim().is_empty() || v["custom"].is_array())
            .map(str::to_owned)
            .unwrap_or_else(|| port_list(legacy));
        self.set_preset(self.preset);
        self.assume_up = v["assume_up"].as_bool().unwrap_or(false);
        self.snmp = v["snmp"].as_bool().unwrap_or(true);
        for key in OT_KEYS {
            if let Some(text) = v["ot_ports"][key].as_str() {
                self.ot_ports.insert(key.into(), text.to_owned());
            }
        }
        if let Some(value) = v["egress"].as_bool() {
            self.egress = value;
        }
    }

    fn evidence(&self, card: &Adapter, ipv6: bool) -> Ipv6Evidence {
        let mut evidence = Ipv6Evidence {
            iface_guid: card.guid.clone(),
            iface_luid: card.luid,
            ..Default::default()
        };
        if ipv6 && let Ok(rows) = crate::system::neighbors(card.luid) {
            for (ip, _) in rows {
                if let IpAddr::V6(v6) = ip {
                    evidence.neighbors.insert(v6);
                }
            }
        }
        evidence
    }

    fn plan(&self) -> Result<(ScanPlan, Adapter, Ipv6Evidence)> {
        let card = self
            .cards
            .get(self.card)
            .cloned()
            .context("Wybierz kartę sieciową.")?;
        let mut plan = ScanPlan::from_adapter(&card);
        plan.ranges = self.ranges().map_err(anyhow::Error::msg)?;
        plan.profile = self.profile;
        plan.ot = if self.profile == Profile::PassiveOnly {
            OtOptions::default()
        } else {
            let mut options = self.ot.clone();
            let mut ports = BTreeMap::new();
            for ((key, (name, _)), enabled) in OT_KEYS
                .into_iter()
                .zip(OT_PROBES)
                .zip(ot_flags(&mut options))
            {
                if *enabled && let Some(text) = self.ot_ports.get(key) {
                    let values = parse_ot_ports(text).with_context(|| name.to_owned())?;
                    if !values.is_empty() {
                        ports.insert(key, values);
                    }
                }
            }
            options.ports = ports;
            options
        };
        plan.assume_up = self.assume_up;
        plan.confirmed_large = true;
        plan.tcp_ports = if self.preset == Preset::Custom {
            parse_ports(&self.ports)?
        } else {
            vec![]
        };
        plan.snmp = crate::scan::plan::Snmp {
            enabled: self.snmp,
            community: if self.community.trim().is_empty() {
                "public".into()
            } else {
                self.community.trim().into()
            },
        };
        plan.egress = self.egress && self.profile != Profile::PassiveOnly;
        if let Some(ip) = self.full_tcp {
            plan.ranges = vec![ip.to_string()];
            plan.full_tcp = vec![ip];
            plan.assume_up = true;
        }
        let ipv6 = plan.ranges.iter().any(|r| r.contains(':'));
        let evidence = self.evidence(&card, ipv6);
        Ok((plan, card, evidence))
    }

    fn scope(&self) -> Result<ScopeSummary> {
        let (plan, card, evidence) = self.plan()?;
        plan.validate(&card, &evidence)
    }

    /// Czy można teraz uruchomić skan; w razie przeszkody zwraca jej opis.
    pub(super) fn can_scan(&self) -> std::result::Result<(), String> {
        if self.project.locked() {
            return Err("Projekt jest tylko do odczytu.".into());
        }
        if self.job.is_some() {
            return Err("Trwa import pliku.".into());
        }
        if self.pending.is_some() {
            return Err("Najpierw zapisz kopię projektu.".into());
        }
        if self.cards.is_empty() {
            return Err("Brak karty sieciowej.".into());
        }
        if self.profile == Profile::PassiveOnly {
            return Err("Tempo „pasywnie”: Nexora Scan nie wyśle pakietów.".into());
        }
        self.scope().map(|_| ()).map_err(|e| format!("{e:#}"))
    }

    pub(super) fn start_scan(&mut self) -> Result<()> {
        ensure!(!self.busy(), "Skan już trwa.");
        ensure!(!self.project.locked(), "Projekt jest tylko do odczytu.");
        let planned = self.plan();
        self.full_tcp = None;
        let (plan, card, evidence) = planned?;
        let api: Arc<dyn crate::scan::api::NetApi> = Arc::new(crate::system::WindowsNet);
        let handle = match crate::scan::start(api, &plan, &card, &evidence) {
            Ok(h) => h,
            Err(e) => {
                self.term.push(Tone::Warn, format!("Błąd: {e:#}"));
                return Err(e);
            }
        };
        let limits = plan.profile.limits();
        let mut cmd = format!(
            "nexora-scan --iface {} --range {} --profile {} --rate {}/s --hosts {}",
            card.name.replace(' ', "-"),
            plan.ranges.join(","),
            profile_label(plan.profile)
                .split_whitespace()
                .next()
                .unwrap_or("OT")
                .to_lowercase(),
            limits.per_second,
            limits.hosts
        );
        if plan.assume_up {
            cmd.push_str(" --assume-up");
        }
        if plan.snmp.enabled {
            cmd.push_str(" --snmp-get");
        }
        let probes: Vec<&str> = {
            let mut ot = plan.ot.clone();
            OT_KEYS
                .iter()
                .zip(ot_flags(&mut ot))
                .filter(|(_, f)| **f)
                .map(|(k, _)| *k)
                .collect()
        };
        if !probes.is_empty() {
            cmd.push_str(&format!(" --ot {}", probes.join(",")));
        }
        if plan.egress {
            cmd.push_str(" --egress");
        }
        if !plan.full_tcp.is_empty() {
            cmd.push_str(" --tcp-all");
        }
        self.term.push(Tone::Quiet, String::new());
        self.term.announce(cmd);
        let mut scan = Scan::new(now(), ScanStatus::Interrupted);
        scan.iface_guid.clone_from(&card.guid);
        scan.iface_name = format!("{} · {}", card.name, card.description);
        scan.local_ip = source_prefix(&card)
            .map(|p| p.addr().to_string())
            .unwrap_or_default();
        scan.ranges.clone_from(&plan.ranges);
        scan.profile = profile_label(plan.profile).into();
        for (k, v) in [
            ("assume_up", plan.assume_up),
            ("modbus", plan.ot.modbus),
            ("sunspec", plan.ot.sunspec),
            ("s7", plan.ot.s7),
            ("mms", plan.ot.mms),
            ("opc_ua", plan.ot.opc_ua),
            ("iec104", plan.ot.iec104),
            ("dnp3", plan.ot.dnp3),
            ("enip", plan.ot.enip),
            ("bacnet", plan.ot.bacnet),
            ("fins", plan.ot.fins),
            ("fox", plan.ot.fox),
            ("knx", plan.ot.knx),
            ("coap", plan.ot.coap),
        ] {
            scan.flags.insert(k.into(), v);
        }
        for port in &plan.tcp_ports {
            scan.flags.insert(format!("tcp/{port}"), true);
        }
        let mut recorder = Recorder::new(scan);
        let prefixes = card_prefixes(&card);
        let mut found = Vec::new();
        if let Ok(rows) = crate::system::neighbors(card.luid) {
            let at = now();
            for (ip, mac) in rows {
                let inside = match ip {
                    IpAddr::V4(v4) => prefixes.iter().any(|n| n.contains(&v4)),
                    IpAddr::V6(_) => false,
                };
                if !inside || card.owns(&ip.to_string()) {
                    continue;
                }
                recorder.push(&ScanEvent::HostUp {
                    ip,
                    mac,
                    via: Source::Windows,
                    ttl: None,
                    gateway: None,
                    at,
                });
                self.term.push(
                    Tone::Good,
                    format!(
                        "host   {:<15}  {}  tablica ARP Windows",
                        ip.to_string(),
                        mac.map(|m| arp::format(&m)).unwrap_or_else(|| "—".into())
                    ),
                );
                found.push(Found {
                    ip,
                    mac,
                    via: Source::Windows,
                    open: vec![],
                });
            }
        }
        self.live = Some(Live {
            handle,
            recorder,
            started: Instant::now(),
            targets: 0,
            phase: Phase::Discovery,
            done: 0,
            total: 0,
            found,
            notes: vec![],
            rate: 0.,
            progress: 0.,
            ot_tcp: probes
                .into_iter()
                .filter(|k| plan.identify && !matches!(*k, "bacnet" | "fins" | "knx" | "coap"))
                .collect(),
            ports: vec![],
            sample: (Instant::now(), 0),
            last: String::new(),
        });
        self.last = None;
        self.message.clear();
        Ok(())
    }

    pub(super) fn poll_scan(&mut self, ctx: &egui::Context) {
        let point_to_point = self
            .cards
            .get(self.card)
            .is_some_and(|c| c.point_to_point());
        let Some(live) = self.live.as_mut() else {
            return;
        };
        let term = &mut self.term;
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
        let mut finished = None;
        for _ in 0..2000 {
            let Ok(event) = live.handle.events.try_recv() else {
                break;
            };
            live.recorder.push(&event);
            match &event {
                ScanEvent::Started {
                    targets,
                    skipped,
                    ports,
                    ot_ports,
                    ..
                } => {
                    live.targets = *targets;
                    live.ports.clone_from(ports);
                    let skipped = if *skipped == 0 {
                        String::new()
                    } else {
                        format!(", pominięto {skipped} (adres tej karty, sieci lub rozgłoszeniowy)")
                    };
                    term.push(
                        Tone::Info,
                        format!(
                            "cel: {targets} adresów{skipped}, {}",
                            port_summary(ports.len(), *ot_ports)
                        ),
                    );
                    if point_to_point {
                        term.push(
                            Tone::Info,
                            "łącze punkt‑punkt (VPN): ARP niedostępny, wykrywanie pingiem \
                             (do 3 prób), MAC tylko z tablic przełączników (SNMP)",
                        );
                    }
                    if *targets > 0 {
                        term.command(if point_to_point {
                            format!(
                                "ping-sweep --retries {} --targets {targets}",
                                icmp::ATTEMPTS
                            )
                        } else {
                            format!("arp-scan --icmp --targets {targets}")
                        });
                        if let Some(cmd) = &mut term.active {
                            cmd.scope = format!("{targets} adresów, ");
                            cmd.targets = *targets;
                        }
                    }
                }
                ScanEvent::Stage(stage) => {
                    term.stage(stage, &live.ports, &live.ot_tcp);
                }
                ScanEvent::Progress { phase, done, total } => {
                    live.phase = *phase;
                    live.done = *done;
                    live.total = *total;
                    live.update_progress();
                }
                ScanEvent::HostUp { ip, mac, via, .. } => {
                    live.last = ip.to_string();
                    let fresh = !live.found.iter().any(|f| f.ip == *ip);
                    if let Some(f) = live.found.iter_mut().find(|f| f.ip == *ip) {
                        f.mac = f.mac.or(*mac);
                        f.via = *via;
                    } else {
                        live.found.push(Found {
                            ip: *ip,
                            mac: *mac,
                            via: *via,
                            open: vec![],
                        });
                    }
                    if fresh {
                        let mac = mac.map(|m| arp::format(&m));
                        let vendor = mac
                            .as_deref()
                            .and_then(crate::scan::oui::vendor)
                            .unwrap_or("")
                            .trim_end_matches([',', ' ']);
                        term.push(
                            Tone::Good,
                            format!(
                                "host   {:<15}  {:<17}  {:<5} {vendor}",
                                ip.to_string(),
                                mac.as_deref().unwrap_or("—"),
                                hosts::source_label(*via)
                            ),
                        );
                    }
                }
                ScanEvent::Port { target, state, .. } => {
                    live.last = target.to_string();
                    if live.phase == Phase::Discovery {
                        live.phase = Phase::Ports;
                        live.done = 0;
                        live.total = live.found.len().max(1);
                        live.update_progress();
                    }
                    if let Some(cmd) = &mut term.active {
                        cmd.open += usize::from(*state == PortState::Open);
                        cmd.filtered += usize::from(*state == PortState::Filtered);
                    }
                    let open = *state == PortState::Open;
                    let line = format!("tcp    {:<21}  {}", target.to_string(), state.label_pl());
                    if open {
                        term.push(Tone::Open, line);
                    } else {
                        term.push_detail(Tone::Quiet, line);
                    }
                    if open {
                        if let Some(f) = live.found.iter_mut().find(|f| f.ip == target.ip()) {
                            f.open.push((target.port(), String::new()));
                        } else {
                            live.found.push(Found {
                                ip: target.ip(),
                                mac: None,
                                via: Source::Tcp,
                                open: vec![(target.port(), String::new())],
                            });
                        }
                    }
                }
                ScanEvent::Service {
                    target,
                    proto,
                    name,
                    detail,
                    probe,
                    fields,
                    state,
                    ..
                } => {
                    live.last = format!("{target}/{proto}");
                    let kind = match *probe {
                        "snmp" => "snmp",
                        "opcua" | "modbus" | "sunspec" | "s7" | "mms" | "iec104" | "dnp3"
                        | "enip" | "fox" | "bacnet" | "fins" | "knx" | "coap" => "ot",
                        _ => "usługa",
                    };
                    let description = if name.is_empty() {
                        state.label_pl()
                    } else {
                        name.as_str()
                    };
                    let mut line = format!(
                        "{kind:<6} {target:<21}  {proto:<3}  {description}  {}",
                        detail.chars().take(80).collect::<String>()
                    );
                    if kind == "snmp"
                        && let Some((_, value)) = fields
                            .iter()
                            .find(|(k, _)| *k == crate::model::ObservationKey::Name)
                    {
                        line.push_str(&format!(" sysName={value}"));
                    }
                    // Zamknięte usługi (np. UDP bez odpowiedzi) tylko w trybie Verbose.
                    let closed = name.is_empty() && *state != PortState::Open;
                    if let Some(cmd) = &mut term.parallel
                        && (kind == "snmp" || (kind == "ot" && *proto == "tcp"))
                    {
                        cmd.results += usize::from(!closed);
                        let tone = if closed { Tone::Quiet } else { Tone::Open };
                        term.insert_parallel_line(tone, line, closed);
                    } else if closed {
                        term.push_detail(Tone::Quiet, line);
                    } else {
                        term.push(
                            if name.is_empty() {
                                Tone::Quiet
                            } else {
                                Tone::Open
                            },
                            line,
                        );
                    }
                    if name.is_empty() {
                        continue;
                    }
                    let label = if *proto == "udp" {
                        format!("{}/udp {name}", target.port())
                    } else {
                        name.clone()
                    };
                    if let Some(f) = live.found.iter_mut().find(|f| f.ip == target.ip()) {
                        match f.open.iter_mut().find(|(p, _)| *p == target.port()) {
                            Some(slot) if *proto == "tcp" => slot.1 = label,
                            _ if *proto == "udp" => f.open.push((target.port(), label)),
                            _ => {}
                        }
                    }
                }
                ScanEvent::EgressCheck(check) => term.push(Tone::Info, format!("egress {check}")),
                ScanEvent::OtChecked {
                    target,
                    probe,
                    result,
                } => {
                    // Rozpoznanie jest już wypisane jako usługa; tu widać zapytania bez wyniku.
                    if matches!(result, CheckResult::Found(_)) {
                        continue;
                    }
                    let line = format!(
                        "ot     {:<21}  tcp  {:<15}  {}",
                        target.to_string(),
                        super::ot_check::protocol_name(probe),
                        result.label()
                    );
                    if let Some(cmd) = &mut term.parallel {
                        cmd.results += 1;
                        term.insert_parallel(Tone::Quiet, line);
                    } else {
                        term.push(Tone::Quiet, line);
                    }
                }
                ScanEvent::Egress { report, .. } => {
                    let line = format!("{} · {}", report.line(), report.checks.join(" · "));
                    if let Some(cmd) = &mut term.active {
                        cmd.scope = format!("{}, ", report.line());
                    }
                    live.notes.push(line);
                }
                ScanEvent::Switch { ip, records, .. } => {
                    let line = format!(
                        "{ip}: odczyt SNMP przełącznika, {} wierszy tablic",
                        records.len()
                    );
                    term.push(Tone::Info, format!("snmp   {line}"));
                    live.notes.push(line);
                }
                ScanEvent::Warning { ip, warning } => {
                    let line = warning_text(warning, *ip);
                    term.push(Tone::Warn, format!("uwaga  {line}"));
                    live.notes.push(line);
                }
                ScanEvent::Finished { status, .. } => finished = Some(*status),
            }
        }
        let elapsed = live.sample.0.elapsed();
        if elapsed.as_secs_f32() >= 1. {
            let total = live.handle.packets.load(Ordering::Relaxed);
            live.rate = (total - live.sample.1) as f32 / elapsed.as_secs_f32();
            live.sample = (Instant::now(), total);
        }
        if finished.is_none() && live.handle.events.is_empty() && live.handle.is_finished() {
            finished = Some(ScanStatus::Interrupted);
        }
        let Some(status) = finished else {
            return;
        };
        self.term.finish_command(status != ScanStatus::Complete);
        let live = self.live.take().expect("live scan");
        let seconds = live.started.elapsed().as_secs();
        let open = live.found.iter().map(|f| f.open.len()).sum();
        let (mut scan, _) = live.recorder.finish();
        scan.status = status;
        if scan.finished.is_none() {
            scan.finished = Some(now());
        }
        let hosts = self.finish_review(scan);
        self.term.push(
            if status == ScanStatus::Complete {
                Tone::Good
            } else {
                Tone::Warn
            },
            format!(
                "{} · {hosts} hostów · {open} otwartych portów · {seconds} s",
                status_text(status)
            ),
        );
        self.last = Some(Summary {
            at: clock(),
            status,
            hosts,
            open,
            seconds,
        });
    }

    pub(super) fn finish_review(&mut self, scan: Scan) -> usize {
        let known = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.hosts().ok())
            .unwrap_or_default();
        let r = correlate(scan, &self.project.reviews, &known);
        let count = r.hosts.len();
        if let Some(db) = self.project.db.as_mut()
            && let Err(e) = db.save_scan(&r.scan, &r.hosts)
        {
            self.message = format!(
                "{:#}",
                e.context("Nie udało się zapisać. Wybierz „Projekt → Zapisz kopię”.")
            );
            self.term.push(Tone::Warn, self.message.clone());
            self.pending = Some(r);
            return count;
        }
        self.project.reviews.push(r);
        self.current = self.project.reviews.len() - 1;
        self.previous = self.current.checked_sub(1);
        self.reversed = false;
        self.action(Self::store_pair);
        self.filters.clear();
        self.table_state.collapse();
        self.refresh();
        count
    }

    pub(super) fn scan_page(&mut self, ui: &mut Ui) {
        let before = self.settings_json();
        let area = ui.available_rect_before_wrap();
        if area.width() >= 860. {
            let right = (area.width() * 0.42).clamp(370., 580.);
            let gap = 16.;
            let left = egui::Rect::from_min_max(
                area.min,
                egui::pos2(area.right() - right - gap, area.bottom()),
            );
            let side =
                egui::Rect::from_min_max(egui::pos2(area.right() - right, area.top()), area.max);
            ui.scope_builder(egui::UiBuilder::new().max_rect(left), |ui| {
                self.terminal(ui, left);
            });
            ui.scope_builder(egui::UiBuilder::new().max_rect(side), |ui| {
                ScrollArea::vertical()
                    .id_salt("scan-settings")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let w = ui.available_width();
                        self.settings_card(ui, w);
                        ui.add_space(12.);
                        self.import_card(ui, w);
                    });
            });
            ui.allocate_rect(area, egui::Sense::hover());
        } else {
            ScrollArea::vertical()
                .id_salt("scan-narrow")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let w = ui.available_width();
                    self.settings_card(ui, w);
                    ui.add_space(12.);
                    let (rect, _) = ui.allocate_exact_size(vec2(w, 360.), egui::Sense::hover());
                    ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                        self.terminal(ui, rect);
                    });
                    ui.add_space(12.);
                    self.import_card(ui, w);
                });
        }
        if self.settings_json() != before {
            self.touch(|d| d.settings = true);
        }
    }

    fn idle_prompt(&self) -> String {
        if self.job.is_some() {
            return "trwa import pliku".into();
        }
        if self.cards.get(self.card).is_none() {
            return "brak karty sieciowej · wybierz kartę w ustawieniach skanu".into();
        }
        if let Err(why) = self.can_scan() {
            return if self.project.locked()
                || self.pending.is_some()
                || self.profile == Profile::PassiveOnly
            {
                why
            } else {
                format!("zakres wymaga poprawy · {why}")
            };
        }
        if let Some(last) = &self.last {
            return format!(
                "ostatni skan {}: {} · {} hostów · {} otwartych portów",
                last.at,
                status_text(last.status),
                last.hosts,
                last.open
            );
        }
        "czeka na skan · F5 albo Skanuj".into()
    }

    fn terminal(&mut self, ui: &mut Ui, rect: egui::Rect) {
        // Terminal jest zawsze ciemny, także w jasnym motywie.
        let p = if self.p.dark { self.p } else { theme::DARK };
        let mut clear = false;
        ui.painter().rect(
            rect,
            14.,
            p.term,
            Stroke::new(1., p.border),
            egui::StrokeKind::Inside,
        );
        let bar = egui::Rect::from_min_size(rect.min, vec2(rect.width(), 42.));
        ui.painter().hline(
            rect.x_range().shrink(1.),
            bar.bottom(),
            Stroke::new(1., p.border),
        );
        let mut top = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(bar.shrink2(vec2(14., 0.)))
                .layout(Flow::left_to_right(Align::Center)),
        );
        top.spacing_mut().item_spacing.x = 8.;
        for c in [p.accent, p.warn, p.accent2] {
            let (r, _) = top.allocate_exact_size(vec2(10., 20.), egui::Sense::hover());
            top.painter().circle_filled(r.center(), 5., c);
        }
        top.add_space(6.);
        top.add(
            egui::Label::new(
                Text::new(format!("{} — terminal", self.term.prompt))
                    .monospace()
                    .size(12.5)
                    .color(p.muted),
            )
            .truncate(),
        );
        top.with_layout(Flow::right_to_left(Align::Center), |ui| {
            let small = |t: &str| {
                Button::new(Text::new(t).size(12.5).color(p.muted))
                    .fill(C::TRANSPARENT)
                    .stroke(Stroke::new(1., p.border))
                    .corner_radius(12)
                    .min_size(vec2(0., 24.))
            };
            if ui.add(small("Wyczyść")).clicked() {
                clear = true;
            }
            let verbose = self.term.verbose;
            let toggle = Button::new(
                Text::new("Verbose")
                    .size(12.5)
                    .color(if verbose { p.text } else { p.muted }),
            )
            .fill(if verbose {
                p.accent.gamma_multiply(0.25)
            } else {
                C::TRANSPARENT
            })
            .stroke(Stroke::new(1., if verbose { p.accent } else { p.border }))
            .corner_radius(12)
            .min_size(vec2(0., 24.));
            if ui
                .add(toggle)
                .on_hover_text(if verbose {
                    "Pokazuje wszystko, także porty filtrowane i zamknięte usługi. Kliknij, aby ukryć."
                } else {
                    "Ukryte: porty filtrowane i zamknięte usługi (są w podsumowaniach). Kliknij, aby pokazać."
                })
                .clicked()
            {
                self.term.verbose = !verbose;
            }
            if ui.add(small("Kopiuj")).clicked() {
                ui.ctx().copy_text(self.term.text());
                self.message = "Skopiowano dziennik terminala do schowka.".into();
            }
        });
        let body = egui::Rect::from_min_max(
            egui::pos2(rect.left() + 14., bar.bottom() + 8.),
            egui::pos2(rect.right() - 6., rect.bottom() - 8.),
        );
        let mut inner = ui.new_child(egui::UiBuilder::new().max_rect(body));
        inner.spacing_mut().item_spacing = vec2(0., 0.);
        let row = 19.;
        let font = FontId::monospace(12.5);
        let running = self.live.is_some();
        // Podczas skanu dwie dodatkowe linie: bieżąca akcja i pasek postępu.
        let status = self.live.as_ref().map(|l| {
            let spin = ["|", "/", "-", "\\"][(ui.input(|i| i.time) * 8.) as usize % 4];
            let secs = l.started.elapsed().as_secs();
            let cols = ((body.width() - 380.) / 7.6).clamp(10., 40.) as usize;
            (
                l.action(),
                format!(
                    "{}  {spin} {:02}:{:02}  {}",
                    l.bar(cols),
                    secs / 60,
                    secs % 60,
                    l.phase_label()
                ),
            )
        });
        let idle = (!running).then(|| self.idle_prompt());
        let extra = if status.is_some() { 2 } else { 1 };
        let shown = self.term.visible();
        ScrollArea::vertical()
            .id_salt("terminal")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show_rows(&mut inner, row, shown.len() + extra, |ui, range| {
                let w = ui.available_width() - 8.;
                for i in range {
                    let (rect, _) = ui.allocate_exact_size(vec2(w, row), egui::Sense::hover());
                    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
                    let Some(l) = shown.get(i).and_then(|&j| self.term.lines.get(j)) else {
                        if let Some((_, bar)) = status.as_ref().filter(|_| i > shown.len()) {
                            painter.text(
                                rect.left_center(),
                                egui::Align2::LEFT_CENTER,
                                bar,
                                font.clone(),
                                p.accent,
                            );
                            continue;
                        }
                        let mut x = painter.text(
                            rect.left_center(),
                            egui::Align2::LEFT_CENTER,
                            format!("{}:~$", self.term.prompt),
                            font.clone(),
                            p.accent2,
                        );
                        if let Some((action, _)) = &status {
                            x = painter.text(
                                x.right_center() + vec2(8., 0.),
                                egui::Align2::LEFT_CENTER,
                                action,
                                font.clone(),
                                p.text,
                            );
                        }
                        if let Some(message) = &idle {
                            let mut job = egui::text::LayoutJob::simple_singleline(
                                message.clone(),
                                font.clone(),
                                p.muted,
                            );
                            job.wrap.max_width = (rect.right() - x.right() - 24.).max(1.);
                            job.wrap.max_rows = 1;
                            let galley = painter.layout_job(job);
                            let pos = x.right_center() + vec2(8., -galley.size().y / 2.);
                            x = egui::Rect::from_min_size(pos, galley.size());
                            painter.galley(pos, galley, p.muted);
                        }
                        let blink = running || (ui.input(|i| i.time) * 1.6) as i64 % 2 == 0;
                        if blink {
                            painter.rect_filled(
                                egui::Rect::from_min_size(
                                    egui::pos2(x.right() + 8., rect.top() + 3.),
                                    vec2(8., row - 6.),
                                ),
                                1.,
                                p.text.gamma_multiply(0.8),
                            );
                        }
                        ui.ctx()
                            .request_repaint_after(std::time::Duration::from_millis(400));
                        continue;
                    };
                    let color = match l.tone {
                        Tone::Prompt => p.accent2,
                        Tone::Info | Tone::Open => p.text,
                        Tone::Good => p.good,
                        Tone::Quiet => p.muted.gamma_multiply(0.75),
                        Tone::Warn => p.warn,
                    };
                    painter.text(
                        rect.left_center(),
                        egui::Align2::LEFT_CENTER,
                        &l.text,
                        font.clone(),
                        color,
                    );
                }
            });
        if clear {
            self.term.lines.clear();
        }
    }

    fn settings_card(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        let locked = self.busy();
        card(&p).show(ui, |ui| {
            let inner = width - 38.;
            ui.set_width(inner);
            ui.horizontal(|ui| {
                theme::heading(&p, ui, "Ustawienia skanu");
                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(!locked, ghost(&p, "Odśwież karty"))
                        .clicked()
                    {
                        self.action(Self::load_cards);
                    }
                });
            });
            ui.add_space(4.);
            ui.add_enabled_ui(!locked, |ui| {
                caption(&p, ui, "Karta sieciowa");
                let selected = self
                    .cards
                    .get(self.card)
                    .map(|c| format!("{}  ·  {}", c.name, c.description))
                    .unwrap_or_else(|| "Brak kart sieciowych".into());
                let mut pick = None;
                egui::ComboBox::from_id_salt("card")
                    .width(inner)
                    .truncate()
                    .selected_text(Text::new(selected))
                    .show_ui(ui, |ui| {
                        for (i, c) in self.cards.iter().enumerate() {
                            let ip = source_prefix(c)
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "brak IPv4".into());
                            let state = if c.active() { "połączona" } else { "rozłączona" };
                            let text = format!("{}  ·  {}  ·  {ip}  ·  {state}", c.name, c.kind);
                            if ui
                                .selectable_label(i == self.card, text)
                                .on_hover_text(&c.description)
                                .clicked()
                            {
                                pick = Some(i);
                            }
                        }
                    });
                if let Some(i) = pick
                    && i != self.card
                {
                    self.card = i;
                    self.reset_range();
                    if let Some(c) = self.cards.get(i) {
                        self.term.prompt = format!("nexora-scan@{}", c.name.replace(' ', "-"));
                    }
                }
                if let Some(c) = self.cards.get(self.card) {
                    let gw = if c.gateways.is_empty() {
                        "brak".into()
                    } else {
                        c.gateways.join(", ")
                    };
                    let dns = if c.dns.is_empty() {
                        "brak".into()
                    } else {
                        c.dns.join(", ")
                    };
                    ui.add(
                        egui::Label::new(
                            Text::new(format!(
                                "MAC {}  ·  brama {gw}  ·  DNS {dns}",
                                if c.mac.is_empty() { "—" } else { &c.mac }
                            ))
                            .size(12.)
                            .monospace()
                            .color(p.muted),
                        )
                        .truncate(),
                    );
                    if !c.active() {
                        ui.label(
                            Text::new("Karta jest rozłączona. Podłącz kabel albo wybierz inną kartę.")
                                .size(12.5)
                                .color(p.warn),
                        );
                    } else if c.gateways.is_empty() {
                        ui.label(
                            Text::new("Brak bramy: sieć izolowana albo brak DHCP. Sprawdź zakres ręcznie.")
                                .size(12.5)
                                .color(p.warn),
                        );
                    }
                }
                ui.add_space(8.);
                caption(&p, ui, "Zakres adresów");
                ui.horizontal(|ui| {
                    let button = 96.;
                    let field = range_field;
                    let free = inner - button - 10.;
                    if self.span {
                        let label = |ui: &mut Ui, t: &str| {
                            ui.label(Text::new(t).size(13.).color(p.muted));
                        };
                        // Dwa pola po 50% miejsca minus etykiety „od” i „do”.
                        let half = ((free - 2. * 26. - 10.) / 2.).max(80.);
                        label(ui, "od");
                        ui.add(field(&mut self.range_from, half, "10.1.2.1"));
                        label(ui, "do");
                        ui.add(field(&mut self.range_to, half, "10.3.10.254"));
                    } else {
                        ui.add(field(
                            &mut self.range,
                            free,
                            "np. 10.20.0.0/24, 10.20.1.10-10.20.1.50",
                        ));
                    }
                    if ui
                        .add(ghost(&p, "Domyślny").min_size(vec2(button, theme::BUTTON_H)))
                        .on_hover_text("Podsieć wybranej karty")
                        .clicked()
                    {
                        self.reset_range();
                    }
                });
                ui.add_space(4.);
                let mut span = self.span;
                if theme::segmented(
                    &p,
                    ui,
                    &mut span,
                    &[(false, "Według maski"), (true, "Według adresów od–do")],
                    inner,
                ) {
                    self.span = span;
                    if span && (self.range_from.trim().is_empty() || self.range_to.trim().is_empty())
                    {
                        self.fill_span();
                    }
                }
                match self.scope() {
                    Ok(s) => {
                        let mut text = format!(
                            "{} adresów, {} pominiętych (sieć, rozgłoszenie, ten komputer)",
                            s.requested, s.skipped
                        );
                        if let Some(w) = s.warning {
                            text.push_str(&format!("  ·  {w}"));
                        }
                        ui.label(Text::new(text).size(12.5).color(p.muted));
                        if s.requested > 1024 {
                            ui.label(
                                Text::new(format!(
                                    "⚠ Duży zakres: {} adresów, szacowany czas ok. {} min. Upewnij się, że zakres jest właściwy.",
                                    s.requested,
                                    self.estimate_minutes(s.requested)
                                ))
                                .size(12.5)
                                .color(p.warn),
                            );
                        }
                    }
                    Err(e) => {
                        ui.label(Text::new(format!("{e:#}")).size(12.5).color(p.warn));
                    }
                }
                ui.add_space(8.);
                caption(&p, ui, "Profil");
                let mut preset = self.preset;
                if theme::segmented(
                    &p,
                    ui,
                    &mut preset,
                    &[
                        (Preset::Ot, "OT"),
                        (Preset::It, "IT"),
                        (Preset::Custom, "Własny"),
                    ],
                    inner,
                ) {
                    self.set_preset(preset);
                }
                self.profile_fields(ui,inner);
                let active = self.profile != Profile::PassiveOnly;
                ui.add_space(8.);
                ui.add_enabled_ui(active, |ui| {
                    ui.spacing_mut().item_spacing.y = 6.;
                    theme::switch_row(
                        &p,
                        ui,
                        &mut self.assume_up,
                        "Porty także na adresach bez odpowiedzi ARP/ICMP",
                    );
                    ui.horizontal(|ui| {
                        theme::switch_row(&p, ui, &mut self.snmp, "Odczyt SNMP (tylko GET)");
                        if self.snmp {
                            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.community)
    .min_size(egui::vec2(0., theme::FIELD_H))
                                        .desired_width(110.)
                                        .hint_text("public"),
                                )
                                .on_hover_text("Community SNMP. Nie jest zapisywane w projekcie.");
                            });
                        }
                    });
                    theme::switch_row(
                        &p,
                        ui,
                        &mut self.egress,
                        "Test wyjścia do Internetu",
                    );
                    if self.egress {
                        Frame::new()
                            .fill(p.warn.gamma_multiply(0.12))
                            .corner_radius(10)
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(inner - 20.);
                                ui.label(
                                    Text::new(format!(
                                        "Ustawienie jest zapamiętywane. Test wysyła zapytania DNS o {} do serwera karty oraz do {} i {}. Sprawdza TCP 443 dla obu adresów i nazw one.one.one.one oraz dns.quad9.net. Wysyła do {} pakietów ICMP z rosnącym TTL. Systemy IDS mogą to zgłosić. Uruchamiaj w uzgodnieniu z właścicielem sieci.",
                                        crate::scan::egress::DNS_NAME,
                                        crate::scan::egress::TCP_TARGETS[0],
                                        crate::scan::egress::TCP_TARGETS[1],
                                        crate::scan::egress::HOPS
                                    ))
                                    .size(12.5)
                                    .color(p.warn),
                                );
                            });
                    }
                });
                ui.add_space(10.);
                self.ot_probes(ui, inner, active);
            });
        });
    }

    fn profile_fields(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        let custom = self.preset == Preset::Custom;
        ui.add_space(6.);
        if custom {
            ui.columns(3, |cols| {
                for (col, label) in
                    cols.iter_mut()
                        .zip(["Pakiety/s", "Hosty naraz", "Połączenia na host"])
                {
                    col.add(egui::Label::new(Text::new(label).size(12.)).truncate())
                        .on_hover_text(label);
                }
                let l = &mut self.custom;
                for (col, drag) in cols.iter_mut().zip([
                    egui::DragValue::new(&mut l.per_second).range(1..=100),
                    egui::DragValue::new(&mut l.hosts).range(1..=32),
                    egui::DragValue::new(&mut l.per_host).range(1..=4),
                ]) {
                    col.add_sized([col.available_width(), theme::FIELD_H], drag);
                }
            });
            if self.custom.per_second > 20 {
                ui.colored_label(
                    p.warn,
                    "Powyżej tempa OT. Używaj tylko w sieciach bez sterowników.",
                );
            }
            ui.horizontal(|ui| {
                for (label, profile) in [
                    ("Wczytaj OT", Profile::OtSafe),
                    ("Wczytaj IT", Profile::ItStandard),
                ] {
                    if ui
                        .add(ghost(&p, label).min_size(vec2(110., theme::BUTTON_H)))
                        .clicked()
                    {
                        self.custom = profile.limits().bounded();
                        self.ports = port_list(profile);
                    }
                }
            });
        }
        caption(&p, ui, "Porty TCP");
        let mut preset = port_list(self.profile);
        let text = if custom { &mut self.ports } else { &mut preset };
        let font = FontId::monospace(12.);
        let line = ui
            .painter()
            .layout_no_wrap("0".into(), font.clone(), p.text)
            .size()
            .y;
        ScrollArea::vertical()
            .id_salt("tcp-list")
            .max_height(line * 8. + 8.)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let response = ui.add_enabled(
                    custom,
                    egui::TextEdit::multiline(text)
                        .font(font)
                        .margin(Margin::symmetric(4, 4))
                        .desired_rows(1)
                        .desired_width(width.min(ui.available_width()) - 10.)
                        .hint_text("22, 80, 443, 502"),
                );
                if response.changed() {
                    *text = text.replace(['\n', '\r'], " ");
                    text.retain(custom_char);
                }
            });
        let ports = match parse_ports(text) {
            Ok(ports) => ports.len(),
            Err(e) => {
                ui.colored_label(p.bad, e.to_string());
                0
            }
        };
        if custom {
            self.set_preset(Preset::Custom);
            if ports == 0 && !self.listen {
                ui.colored_label(p.bad, "Wybierz od 1 do 4096 portów TCP.");
            }
        }
        let l = self.profile.limits();
        let minutes = self
            .scope()
            .map(|s| self.estimate_minutes(s.requested))
            .unwrap_or_default();
        let label = format!(
            "{ports} portów · {} pakietów/s · {} hostów naraz · {} poł./host · szac. czas: ~{minutes} min",
            l.per_second, l.hosts, l.per_host
        );
        ui.add(egui::Label::new(Text::new(&label).size(11.).color(p.muted)).truncate())
            .on_hover_text(label);
        if custom {
            theme::switch_row(
                &p,
                ui,
                &mut self.listen,
                "Tylko nasłuch (bez wysyłania pakietów)",
            );
            self.set_preset(Preset::Custom);
        }
    }

    fn ot_probes(&mut self, ui: &mut Ui, inner: f32, active: bool) {
        let p = self.p;
        let enabled = self.ot_count();
        // Sekcja zawsze widoczna: bez strzałki zwijania, nagłówek jak pozostałe pola.
        ui.horizontal(|ui| {
            caption(&p, ui, "Zapytania do sterowników OT");
            ui.label(
                Text::new(format!("{enabled}/13"))
                    .font(bold(11.5))
                    .color(if enabled == 0 { p.muted } else { p.warn }),
            );
        });
        ui.add_enabled_ui(active, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Label::new(
                                Text::new("Tylko odczyt. Włączaj w uzgodnieniu z właścicielem instalacji.")
                                    .size(12.)
                                    .color(p.warn),
                            )
                            .truncate(),
                        )
                        .on_hover_text("Każde zapytanie jest tylko do odczytu, ale starsze sterowniki mogą źle reagować na nietypowy ruch.");
                    });
                    ui.add_space(4.);
                    ui.label(Text::new("Puste pole: port domyślny. Porty z pól TCP są dopisywane do skanu, a zapytanie trafia tylko na otwarte. UDP: na każdy port z pola.").size(12.).color(p.muted));
                    // Jedna linia na usługę: przełącznik z nazwą i wyrównane pole portów.
                    let columns = if inner >= 600. { 2 } else { 1 };
                    let name_w = 170.;
                    let field = ((inner - 16. * (columns - 1) as f32) / columns as f32 - name_w - 8.)
                        .clamp(90., 220.);
                    let mut ot = self.ot.clone();
                    let mut error = None;
                    egui::Grid::new("otgrid")
                        .num_columns(columns * 2)
                        .min_col_width(0.)
                        .spacing([8., 4.])
                        .show(ui, |ui| {
                            for (n, ((name, what), flag)) in
                                OT_PROBES.iter().zip(ot_flags(&mut ot)).enumerate()
                            {
                                let key = OT_KEYS[n];
                                let text = self.ot_ports.entry(key.into()).or_default();
                                ui.allocate_ui_with_layout(
                                    vec2(name_w, theme::FIELD_H),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.set_min_size(vec2(name_w, theme::FIELD_H));
                                        theme::switch_row(&p, ui, flag, name).on_hover_text(*what);
                                    },
                                );
                                ot_field(ui, &p, key, text, *flag, field);
                                if *flag && error.is_none() && let Err(e) = parse_ot_ports(text) {
                                    error = Some(format!("{name}: {e}"));
                                }
                                if (n + 1) % columns == 0 {
                                    ui.end_row();
                                }
                            }
                        });
                    if let Some(e) = error {
                        ui.colored_label(p.bad, Text::new(e).size(12.));
                    }
                    self.ot = ot;
                    if enabled > 0 {
                        ui.add_space(4.);
                        if ui
                            .add(
                                Button::new(Text::new("Wyłącz wszystkie").size(12.5).color(p.text))
                                    .min_size(vec2(0., 28.)),
                            )
                            .clicked()
                        {
                            self.ot = OtOptions::default();
                        }
                    }
                });
    }

    fn ot_count(&self) -> usize {
        let mut o = self.ot.clone();
        ot_flags(&mut o).iter().filter(|b| ***b).count()
    }

    fn estimate_minutes(&self, addresses: u64) -> u64 {
        let limits = self.profile.limits();
        if limits.per_second == 0 {
            return 0;
        }
        let arp = addresses * 3;
        let hosts = addresses / 6;
        let ports = if self.preset == Preset::Custom {
            parse_ports(&self.ports).unwrap_or_default().len()
        } else {
            tcp::default_ports(self.profile).len()
        } as u64;
        (arp + hosts * ports * 4) / u64::from(limits.per_second) / 60 + 1
    }

    fn import_card(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        card(&p).show(ui, |ui| {
            let inner = width - 38.;
            ui.set_width(inner);
            theme::heading(&p, ui, "Import z pliku");
            ui.label(
                Text::new("Tabele ARP/LLDP/FDB/DHCP z przełączników (CSV, XLSX) albo zapis ruchu (PCAP, PCAPNG). Każdy plik tworzy osobny przegląd.")
                    .size(12.5)
                    .color(p.muted),
            );
            ui.add_space(6.);
            ui.horizontal(|ui| {
                ui.label(Text::new("Tabela bez oznaczeń to").size(13.).color(p.muted));
                egui::ComboBox::from_id_salt("section")
                    .width(90.)
                    .selected_text(self.section)
                    .show_ui(ui, |ui| {
                        for name in crate::sources::offline::SECTIONS {
                            ui.selectable_value(&mut self.section, name, name);
                        }
                    });
                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                    if self.job.is_some() {
                        if ui.add(ghost(&p, "Anuluj")).clicked() {
                            self.stop_all();
                        }
                        ui.spinner();
                    } else if ui
                        .add_enabled(
                            !self.busy() && !self.project.locked() && self.pending.is_none(),
                            ghost(&p, "Wybierz plik…"),
                        )
                        .clicked()
                    {
                        self.action(Self::import);
                    }
                });
            });
        });
    }
}

pub(super) fn profile_label(p: Profile) -> &'static str {
    match p {
        Profile::Custom(_) => "Własny",
        Profile::OtSafe => "OT bezpieczny",
        Profile::ItStandard => "IT standard",
        Profile::PassiveOnly => "Tylko pasywnie",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Fixture, replay};
    #[test]
    fn port_summary_names_ports_added_by_ot_queries() {
        assert_eq!(port_summary(32, 0), "32 portów TCP");
        assert_eq!(port_summary(34, 2), "32 portów TCP + 2 z zapytań OT");
    }

    #[test]
    fn ot_lists_and_settings_are_restrictive() -> Result<()> {
        assert!(parse_ot_ports("")?.is_empty());
        assert_eq!(parse_ot_ports("502, 10502 ,")?, vec![502, 10502]);
        for bad in ["0", "65536", "502-503", "a", ",,"] {
            assert!(parse_ot_ports(bad).is_err());
        }
        assert_eq!(
            "x5;02".chars().filter(|c| ot_char(*c)).collect::<String>(),
            "502"
        );
        let mut a = App::default();
        a.ot.modbus = true;
        a.ot_ports.insert("modbus".into(), "502, 10502".into());
        let mut b = App::default();
        b.restore_prefs(&a.prefs_json());
        assert_eq!(b.ot_ports, a.ot_ports);
        assert_eq!(b.ot, OtOptions::default());
        b.ot.s7 = true;
        b.restore_settings(&a.settings_json());
        assert_eq!(b.ot_ports, a.ot_ports);
        assert_eq!(b.ot, OtOptions::default());
        b.ot.fins = true;
        b.restore_settings("{");
        assert_eq!(b.ot, OtOptions::default());
        b.ot.knx = true;
        b.replace(Project::default());
        assert_eq!(b.ot, OtOptions::default());
        Ok(())
    }

    #[test]
    fn fixture_commands_have_results_and_summaries() -> Result<()> {
        let mut app = App::default();
        assert!(app.idle_prompt().contains("brak karty"));
        let (send, events) = crossbeam_channel::unbounded();
        let at = now();
        let mut ports = Vec::new();
        let mut hosts = Vec::new();
        for row in replay(Fixture::First, &AtomicBool::new(false))? {
            if let crate::scan::ScanEvent::Host(_, observations, services) = row {
                let ip = observations
                    .iter()
                    .find(|o| o.key == crate::model::ObservationKey::Ip)
                    .unwrap()
                    .value
                    .parse()?;
                hosts.push(ScanEvent::HostUp {
                    ip,
                    mac: None,
                    via: Source::Table,
                    ttl: None,
                    gateway: None,
                    at,
                });
                for s in services {
                    ports.push(ScanEvent::Port {
                        target: std::net::SocketAddr::new(ip, s.port),
                        state: s.state,
                        at,
                    });
                }
            }
        }
        let targets = hosts.len();
        let numbers = ports
            .iter()
            .filter_map(|p| match p {
                ScanEvent::Port { target, .. } => Some(target.port()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        send.send(ScanEvent::Started {
            targets,
            skipped: 0,
            ports: numbers.into_iter().collect(),
            ot_ports: 0,
            at,
        })?;
        for h in hosts {
            send.send(h)?;
        }
        send.send(ScanEvent::Stage(Stage::Multicast))?;
        send.send(ScanEvent::Stage(Stage::Tcp(targets)))?;
        for p in ports {
            send.send(p)?;
        }
        send.send(ScanEvent::Stage(Stage::Udp {
            hosts: targets,
            probes: vec!["snmp", "netbios"],
        }))?;
        send.send(ScanEvent::Service {
            target: "192.0.2.1:161".parse()?,
            probe: "snmp",
            proto: "udp",
            state: PortState::Open,
            source: Source::Snmp,
            name: "SNMP".into(),
            detail: "PLC-1".into(),
            fields: vec![],
            at,
        })?;
        send.send(ScanEvent::Stage(Stage::Switches(1)))?;
        send.send(ScanEvent::Stage(Stage::Egress))?;
        send.send(ScanEvent::Finished {
            status: ScanStatus::Complete,
            at,
        })?;
        app.egress = true;
        app.term.command("nexora-scan --iface TEST");
        app.live = Some(Live {
            handle: ScanHandle::recorded(events),
            recorder: Recorder::new(Scan::new(at, ScanStatus::Interrupted)),
            started: Instant::now(),
            targets: 0,
            phase: Phase::Discovery,
            done: 0,
            total: 0,
            found: vec![],
            notes: vec![],
            rate: 0.,
            progress: 0.,
            ot_tcp: vec!["modbus"],
            ports: vec![],
            sample: (Instant::now(), 0),
            last: String::new(),
        });
        app.poll_scan(&egui::Context::default());
        assert!(app.egress);
        let log = app.term.text();
        assert!(log.contains("udp-probe snmp,netbios"));
        assert!(log.contains("PLC-1"));
        let commands = log.split(":~$").skip(1).collect::<Vec<_>>();
        assert_eq!(commands.len(), 9, "{log}");
        for cmd in commands {
            assert_eq!(cmd.matches("└─").count(), 1, "{cmd}");
            assert!(
                cmd.split("└─")
                    .next()
                    .unwrap()
                    .lines()
                    .skip(1)
                    .any(|l| !l.contains("    --") && l.len() > 10),
                "{cmd}"
            );
        }
        Ok(())
    }

    #[test]
    fn stopped_and_failed_commands_warn() {
        let mut t = Terminal::default();
        t.command("nexora-scan import test.csv");
        t.push(Tone::Warn, "Błąd importu");
        t.finish_command(false);
        assert!(t.lines.back().unwrap().tone == Tone::Warn);
        t.command("arp-scan");
        t.finish_command(true);
        assert!(t.lines.back().unwrap().tone == Tone::Warn);
    }

    #[test]
    fn verbose_hides_closed_and_filtered_lines_until_enabled() {
        let mut t = Terminal::default();
        t.announce("nexora-scan --profile ot");
        t.command("tcp-connect -p 502 --hosts 1");
        t.push(Tone::Good, "tcp  10.0.0.1:502  otwarty");
        t.push_detail(Tone::Quiet, "tcp  10.0.0.1:80  filtrowany");
        t.finish_command(false);
        let quiet = t.text();
        assert!(quiet.contains("nexora-scan --profile ot"));
        assert!(quiet.contains("otwarty"));
        assert!(!quiet.contains("10.0.0.1:80"));
        // Root komenda nie dostaje własnego podsumowania.
        assert_eq!(quiet.matches("└─").count(), 1);
        assert!(quiet.contains("└─ tcp-connect: "), "{quiet}");
        t.verbose = true;
        assert!(t.text().contains("10.0.0.1:80  filtrowany"));
        assert_eq!(t.visible().len(), t.lines.len());
    }
}
