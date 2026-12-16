//! Operational observations. Baselines are explicit or comparable, never inferred
//! from another interface or a shorter capture. Thresholds signal review only.
mod bindings;
mod flows;
mod previous;
use previous::Earlier;
pub const VERSION: &str = "OM.2";
use crate::domain::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
#[derive(Default, Debug)]
struct Window {
    duration: u64,
    samples: u64,
    packets: u64,
    group: u64,
    drops: u64,
    errors: u64,
    interruptions: u64,
    events: Vec<(u64, u64, String)>,
}
impl Window {
    fn local(rates: &[Rate]) -> Self {
        let mut w = Window {
            samples: rates.len() as u64,
            ..Default::default()
        };
        for r in rates {
            if r.event.is_empty() {
                w.duration = w.duration.saturating_add(r.span);
                w.packets = w.packets.saturating_add(r.packets);
                w.group = w.group.saturating_add(r.nonunicast);
                w.drops = w.drops.saturating_add(r.drops);
                w.errors = w.errors.saturating_add(r.errors);
            } else {
                w.interruptions += 1
            }
            if r.drops > 0 || r.errors > 0 || !r.event.is_empty() {
                let event = if !r.event.is_empty() {
                    r.event.clone()
                } else {
                    format!("odrzucenia {} • błędy {}", r.drops, r.errors)
                };
                w.events.push((r.ms.saturating_sub(r.span), r.ms, event));
            }
        }
        w
    }
    fn from_record(s: &Record) -> Self {
        Self {
            duration: integer(s, "duration_ms"),
            packets: integer(s, "count"),
            group: integer(s, "broadcast").saturating_add(integer(s, "multicast")),
            drops: integer(s, "recorder_drops"),
            errors: integer(s, "invalid"),
            interruptions: integer(s, "undated").saturating_add(integer(s, "short")),
            ..Default::default()
        }
    }
    fn sufficient(&self) -> bool {
        self.packets >= 100
            && self.duration >= 30_000
            && self.interruptions == 0
            && self.group <= self.packets
    }
    fn comparable(&self, b: &Self) -> bool {
        self.sufficient()
            && b.sufficient()
            && self.duration.abs_diff(b.duration) <= self.duration.min(b.duration) / 2
    }
    fn fraction(&self) -> Option<f64> {
        (self.packets > 0 && self.group <= self.packets)
            .then(|| 100.0 * self.group as f64 / self.packets as f64)
    }
    fn rate(&self) -> f64 {
        self.group as f64 * 1000. / self.duration.max(1) as f64
    }
    fn metrics(&self) -> String {
        let part = self
            .fraction()
            .map(|n| format!("{n:.2}%"))
            .unwrap_or_else(|| "brak mianownika".into());
        format!(
            "{} z {} pakietów • {part} • {:.2} pak./s • {:.1} s • błędy {} • odrzucenia {} • zmiany stanu {}",
            self.group,
            self.packets,
            self.rate(),
            self.duration as f64 / 1000.,
            self.errors,
            self.drops,
            self.interruptions
        )
    }
}
pub fn integer(r: &Record, key: &str) -> u64 {
    r.get(key).parse().unwrap_or_default()
}
pub fn number(r: &Record, key: &str) -> Option<f64> {
    r.get(key)
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && *n >= 0.)
}
fn period(r: &Record, t: Time) -> bool {
    r.at > 0 && r.at <= t && valid_day(r, t)
}
fn valid_day(r: &Record, t: Time) -> bool {
    let day = day(t);
    (r.get("valid_from").is_empty()
        || crate::catalog::date(r.get("valid_from")).is_some()
            && r.get("valid_from") <= day.as_str())
        && (r.get("valid_to").is_empty()
            || crate::catalog::date(r.get("valid_to")).is_some()
                && r.get("valid_to") >= day.as_str())
}
fn preceding<'a>(
    project: &'a Project,
    local: &Local,
    c: &Adapter,
    at: Time,
) -> Option<&'a Snapshot> {
    // Choose the most recent measurement of this interface, not the most
    // recent project save. Other interfaces can legitimately have separate runs.
    let snap = project
        .snapshots
        .iter()
        .filter(|s| {
            s.cutoff <= at
                && s.local.end > 0
                && s.local.end <= local.start
                && s.local
                    .cards
                    .iter()
                    .any(|a| a.guid == c.guid && a.compartment == c.compartment)
        })
        .max_by_key(|s| (s.local.end, s.cutoff, s.number))?;
    let prev = &snap.local;
    let other = prev
        .cards
        .iter()
        .find(|a| a.guid == c.guid && a.compartment == c.compartment)?;
    if prev.lost.contains(&c.guid)
        || prev.incomplete
        || other.mac != c.mac
        || other.ips != c.ips
        || other.speed != c.speed
        || other.tx_speed != c.tx_speed
        || other.kind != c.kind
        || !c.comparable_vpn(other)
    {
        return None;
    }
    Some(snap)
}
fn precise(t: Time) -> String {
    let date = iso(t);
    if t > 0
        && t % 1000 != 0
        && let Some(s) = date.strip_suffix(" UTC")
    {
        format!("{s}.{:03} UTC", t % 1000)
    } else {
        date
    }
}

struct Point<'a> {
    base: Id,
    domain: &'a str,
    label: &'a str,
    start: Time,
    end: Time,
    source: Option<&'a Record>,
    local: bool,
}
impl Point<'_> {
    fn result(&self, rule: &str, status: &str, n: u64, item: [&str; 5]) -> Record {
        let [name, what, meaning, limits, next] = item;
        let mut window = self.label.to_owned();
        if !self.local
            && !self.domain.is_empty()
            && self.label != self.domain
            && self.source.is_none_or(|s| s.get("guid").is_empty())
        {
            let _ = write!(window, " • {}", self.domain);
        }
        let _ = write!(window, " • {} – {}", precise(self.start), precise(self.end));
        let mut r = Record::new(
            "insight",
            self.domain,
            fields([
                ("id", rule),
                ("name", name),
                ("difference", what),
                ("significance", meaning),
                ("limitations", limits),
                ("recommendation", next),
                ("count", &n.to_string()),
                ("window", &window),
                ("state", status),
                (
                    "origin",
                    if self.local {
                        "Windows"
                    } else if self.source.is_some_and(|s| !s.get("guid").is_empty()) {
                        "Metadane z powiązaniem karty"
                    } else if self.source.is_some_and(|s| s.source.is_none()) {
                        "Rejestr projektu"
                    } else {
                        "Eksport administracyjny"
                    },
                ),
                ("version", VERSION),
            ]),
        );
        r.id = stable(
            self.base,
            &format!("ops/{}/{}/{rule}", self.domain, self.label),
        );
        if let Some(s) = self.source {
            r.source = s.source;
            r.refs.insert(s.id);
            r.asset = s.asset;
        }
        r.at = self.end;
        r.modified = self.end;
        r
    }
    fn grouped(&self, w: &Window, baseline: Option<&Window>) -> Record {
        let mut message = w.metrics();
        let mut meaning = "Opis bieżącej próbki. Brak porównywalnego wcześniejszego pomiaru.";
        let mut status = "OBSERVED";
        if !w.sufficient() {
            status = "SHORT";
            meaning =
                "Zbierz co najmniej 30 s i 100 pakietów w stabilnym oknie przed oceną trendu.";
        } else if let Some(b) = baseline.filter(|b| w.comparable(b)) {
            let _ = write!(message, " • poprzednio {}", b.metrics());
            if w.rate() >= 2.0 * b.rate()
                && w.fraction().unwrap_or_default() >= b.fraction().unwrap_or_default() + 10.0
                && w.group >= 20
            {
                status = "REVIEW";
                meaning = "Większy udział i tempo ruchu grupowego. Przyrost może obciążyć segment.";
            } else {
                meaning = "Nie osiągnięto obu progów przeglądu w tych oknach."
            }
        }
        self.result("OM.GROUP",status,w.packets,["Rozgłoszenia i multicast",&message,meaning,
        "Liczniki Windows łączą oba typy. Zmiana ruchu nie dowodzi pętli. Odrzucenia dotyczą tylko punktu obserwacji.",
        "Porównaj zadania okresowe, logi portów, STP i obciążenie w tej samej porze. Próg przeglądu to 2× tempo oraz +10 p.p. i co najmniej 20 pakietów grupowych."])
    }
    fn link(&self, w: &Window, lost: bool) -> Record {
        let events = w
            .events
            .iter()
            .take(6)
            .map(|(a, b, s)| format!("+{a}–{b} ms • {s}"))
            .collect::<Vec<_>>()
            .join("\n");
        let summary = if lost {
            "Karta lub jej tożsamość zniknęła z pomiaru."
        } else if !events.is_empty() {
            &events
        } else if w.duration == 0 {
            "Brak ważnych różnic liczników."
        } else {
            "W próbkach liczników nie stwierdzono przerw pomiaru, odrzuceń ani błędów."
        };
        let status = if lost || !events.is_empty() {
            "REVIEW"
        } else if w.duration < 30_000 {
            "SHORT"
        } else {
            "OBSERVED"
        };
        self.result("OM.LINK",status,w.samples,["Ciągłość pomiaru lokalnego",summary,
        "Zdarzenie na karcie ogranicza widoczność laptopa. Cisza nie przesądza o stanie sterownika.",
        "Próbkowanie może nie pokazać krótkiej zmiany. Reset nie daje wiarygodnej różnicy liczników.",
        "Zestaw znaczniki czasu z historią łącza, zasilania i niezależnym monitoringiem urządzenia."])
    }
    fn not_visible(&self) -> Record {
        self.result(
            "OM.CYCLE",
            "OUTSIDE",
            0,
            [
                "Komunikacja cykliczna",
                "Poza zakresem obserwacji. Brak metadanych kierunkowego przepływu.",
                "Nie można ocenić cyklu wymiany między innymi portami przełącznika.",
                "Sama sesja TCP, wpis ARP lub liczniki karty nie potwierdzają telemetrii.",
                "Uzyskaj zatwierdzony wzorzec cyklu i eksport z odpowiedniego punktu pomiarowego.",
            ],
        )
    }
}
fn local_bindings(
    p: &Point<'_>,
    local: &Local,
    c: &Adapter,
    prior: Option<&Snapshot>,
) -> Vec<Record> {
    let valid = |n: &&Neighbor| {
        n.guid == c.guid
            && n.candidate()
            && !matches!(n.state.as_str(), "Stale" | "Delay" | "Probe")
    };
    let mut out = vec![];
    let mut pending = BTreeMap::<String, BTreeSet<String>>::new();
    if let Some(prev) = prior.filter(|s| {
        s.local.end <= local.start
            && s.local
                .cards
                .iter()
                .any(|a| a.net() == c.net() && a.ips == c.ips)
    }) {
        for n in prev.local.neighbors.iter().filter(valid) {
            pending
                .entry(n.ip.clone())
                .or_default()
                .insert(n.mac.clone());
        }
    }
    for n in local.neighbors.iter().filter(valid) {
        let before = pending.entry(n.ip.clone()).or_default();
        if !before.is_empty() && !before.contains(&n.mac) {
            let s = format!(
                "{} • {} → {} • {}",
                n.ip,
                before.iter().cloned().collect::<Vec<_>>().join(" / "),
                n.mac,
                iso(n.at)
            );
            let mut r = p.result(
                "OM.BIND",
                "REVIEW",
                before.len() as u64 + 1,
                [
                    "Zmiana powiązania IP–MAC",
                    &s,
                    "Możliwe odnowienie dzierżawy, wymiana urządzenia, HA, migracja lub proxy ARP.",
                    "Pamięć podręczna nie potwierdza jednoczesności ani własności adresu.",
                    "Potwierdź dzierżawy DHCP, stan pary HA i wpisy portu w tym samym oknie.",
                ],
            );
            r.id = stable(r.id, &s);
            out.push(r);
        }
        before.insert(n.mac.clone());
    }
    out
}

fn cycle(
    p: &Point<'_>,
    flow: &Record,
    standard: Option<&Record>,
    local: &Local,
    quality: bool,
) -> Record {
    let intervals = integer(flow, "intervals");
    let name = format!(
        "Cykl • {} → {} • {} {}",
        flow.get("from"),
        flow.get("to"),
        flow.get("protocol"),
        flow.get("port_b")
    );
    let mut msg = format!(
        "Odstępy {intervals} • mediana {} ms • p95 {} ms • maks. {} ms",
        flow.get("median_ms"),
        flow.get("p95_ms"),
        flow.get("gap_ms")
    );
    let mut status = "OBSERVED";
    let mut meaning = "Brak jednoznacznego zatwierdzonego okresu dla tego kierunku. Opis próbki.";
    let at = integer(flow, "gap_end");
    let length = number(flow, "gap_ms").unwrap_or(0.).ceil() as u64;
    let start = at.saturating_sub(length);
    let coincident = !flow.get("guid").is_empty()
        && start >= local.start.max(0) as u64
        && at <= local.end.max(0) as u64
        && start.saturating_add(1) >= p.start.max(0) as u64
        && at <= p.end.max(0) as u64
        && local
            .cards
            .iter()
            .any(|c| c.guid == flow.get("guid") && c.net() == flow.domain)
        && local.rates.get(flow.get("guid")).is_some_and(|rates| {
            rates.iter().any(|r| {
                let end = (local.start.max(0) as u64).saturating_add(r.ms);
                (!r.event.is_empty() || r.errors > 0 || r.drops > 0)
                    && end >= start
                    && end.saturating_sub(r.span) <= at
            })
        });
    let consistent = matches!((number(flow,"median_ms"),number(flow,"p95_ms"),number(flow,"gap_ms")),
        (Some(median),Some(p95),Some(max)) if median<=p95 && p95<=max && max<=p.end.saturating_sub(p.start) as f64 + 1.);
    if !quality
        || !consistent
        || intervals < 8
        || integer(flow, "count") <= intervals
        || p.start <= 0
        || p.end.saturating_sub(p.start) < 1000
    {
        status = "SHORT";
        meaning = "Sprawdź kompletność metadanych. Potrzeba co najmniej 8 wiarygodnych odstępów i sekundy obserwacji w tym samym kierunku.";
    } else if coincident {
        status = "REVIEW";
        meaning = "Najdłuższa przerwa pokrywa się z lokalnym zdarzeniem karty. Najpierw wyjaśnij utratę widoczności.";
    } else if let Some(s) = standard {
        let expected = number(s, "expected").unwrap_or_default();
        let _ = write!(
            msg,
            " • oczekiwano {expected} ms • wersja {}",
            s.get("version")
        );
        if number(flow, "p95_ms").unwrap_or_default() > expected * 1.5
            || number(flow, "gap_ms").unwrap_or_default() > expected * 3.0
        {
            status = "REVIEW";
            meaning = "Przekroczony próg przeglądu odstępów. Sprawdź wpływ na odświeżanie danych.";
        } else {
            meaning = "W tym oknie nie przekroczono progu przeglądu. Sama obecność pakietów nie potwierdza telemetrii."
        }
    }
    let mut r=p.result("OM.CYCLE",status,intervals,[&name,&msg,meaning,"Czasy dotyczą widocznych pakietów. Offload, zmiana kolejkowania, brak kierunku lub utrata ramek w rejestratorze mogą zmienić odstępy.","Porównaj znaczniki SCADA i logów loggera. Próg przeglądu to p95 powyżej 1,5× okresu lub przerwa powyżej 3×."]);
    if let Some(s) = standard {
        r.refs.insert(s.id);
    }
    r
}

fn complete_sample(s: &Record) -> bool {
    [
        "short",
        "invalid",
        "undated",
        "unsupported",
        "recorder_drops",
    ]
    .iter()
    .all(|k| s.get(k).is_empty() || s.get(k).parse::<u64>() == Ok(0))
}
fn valid_span(s: &Record) -> bool {
    let first = integer(s, "first");
    first > 0
        && s.at > 0
        && (s.at as u64) > first
        && (s.at as u64 - first).abs_diff(integer(s, "duration_ms")) <= 1
        && (s.get("last").is_empty() || integer(s, "last") == s.at as u64)
}
fn same_setup(a: &Record, b: &Record) -> bool {
    (!a.get("name").is_empty() || !a.get("guid").is_empty())
        && !a.get("link_type").is_empty()
        && a.domain == b.domain
        && [
            "name",
            "guid",
            "interface_id",
            "link_type",
            "snaplen",
            "vlan",
            "vrf",
            "l2_domain",
            "ts_unit",
            "ts_offset",
        ]
        .iter()
        .all(|k| a.get(k) == b.get(k))
}
fn valid_count(row: &Record, k: &str) -> bool {
    row.get(k)
        .parse::<u64>()
        .is_ok_and(|n| n <= integer(row, "count"))
}
fn capture_detail<'a>(reg: &'a Register, earlier: &Earlier<'a>, at: Time, out: &mut Vec<Record>) {
    let mut sets: BTreeMap<[&str; 4], Vec<&Record>> = BTreeMap::new();
    let mut stations = BTreeMap::<_, Vec<&Record>>::new();
    for r in reg.rows("lldp").filter(|r| r.at > 0 && r.at <= at) {
        stations
            .entry((
                r.source,
                &r.domain,
                r.get("interface_id"),
                r.get("window"),
                r.get("guid"),
            ))
            .or_default()
            .push(r);
    }
    for s in reg
        .rows("capture")
        .chain(earlier.records("capture"))
        .filter(|r| r.at > 0 && r.at <= at)
    {
        sets.entry([
            &s.domain,
            s.get("guid"),
            s.get("interface_id"),
            s.get("name"),
        ])
        .or_default()
        .push(s);
    }
    for ([domain, ..], mut windows) in sets {
        windows.sort_by_key(|r| (r.at, r.id));
        let Some(&current) = windows.last() else {
            continue;
        };
        if earlier.rows.contains_key(&current.id) {
            continue;
        }
        let label = if current.get("name").is_empty() {
            if current.get("interface_id").is_empty() {
                domain
            } else {
                current.get("interface_id")
            }
        } else {
            current.name()
        };
        let start = integer(current, "first").min(i64::MAX as u64) as i64;
        let point = Point {
            base: current.id,
            domain,
            label,
            start,
            end: current.at,
            source: Some(current),
            local: false,
        };
        let complete =
            complete_sample(current) && valid_span(current) && earlier.reliable(reg, current);
        let sample = Window::from_record(current);
        let previous = windows.iter().rev().skip(1).copied().find(|r| {
            complete
                && r.at < start
                && same_setup(current, r)
                && complete_sample(r)
                && earlier.reliable(reg, r)
                && valid_span(r)
                && sample.comparable(&Window::from_record(r))
        });
        if current.get("link_type") == "1" {
            let group_known =
                |s: &Record| valid_count(s, "multicast") && valid_count(s, "broadcast");
            let prior = previous.filter(|pr| group_known(pr));
            let mut r = point.grouped(&sample, prior.map(Window::from_record).as_ref());
            if !complete || !group_known(current) {
                r.data.insert("state".into(), "SHORT".into());
                r.data.insert("significance".into(),"Niepełne metadane. Sprawdź rejestrację i uzyskaj wiarygodne okno do porównania.".into());
                if !group_known(current) {
                    r.data.insert(
                        "difference".into(),
                        "Brak wiarygodnych liczników broadcast lub multicast.".into(),
                    );
                }
            } else if let Some(prior) = prior {
                earlier.attach(&mut r, prior.id);
            }
            out.push(r);
        }
        let count = integer(current, "count");
        let lldp = integer(current, "lldp");
        let vlan = current.get("vlan");
        let mut visible = BTreeMap::new();
        if lldp > 0 && start > 0 && lldp <= count {
            let key = (
                current.source,
                &current.domain,
                current.get("interface_id"),
                current.get("window"),
                current.get("guid"),
            );
            for r in stations
                .get(&key)
                .into_iter()
                .flatten()
                .copied()
                .filter(|r| r.at >= start && r.at <= current.at)
            {
                visible
                    .entry((r.get("station"), r.get("to"), r.get("port_b")))
                    .or_insert(r.id);
            }
        }
        let status = if lldp > count || visible.len() as u64 > lldp {
            "REVIEW"
        } else if lldp > 0 || !vlan.is_empty() {
            "OBSERVED"
        } else {
            "OUTSIDE"
        };
        let mut detail = format!(
            "LLDP {lldp} • tagi {}",
            if vlan.is_empty() { "niewidoczne" } else { vlan }
        );
        for (station, chassis, port) in visible.keys().take(6) {
            let _ = write!(
                detail,
                " • {} • chassis {} • port {}",
                clip(station, 96),
                clip(chassis, 96),
                clip(port, 64)
            );
        }
        if visible.len() > 6 {
            let _ = write!(detail, " • dalsze wskazania: {}", visible.len() - 6);
        }
        let mut r=point.result("OM.LLDP",status,count,["Punkt przyłączenia",&detail,
       "Ramka może wskazywać port przyłączenia. Nie potwierdza pełnego toru fizycznego.",
       "Brak tagu nie wyklucza VLAN. Uwzględnij tryb portu i odciążanie karty.",
       "Uzyskaj tabelę portów, zgodny LLDP drugiej strony, dokumentację krosowania lub zdjęcie obu końców."]);
        r.refs.extend(visible.values().take(6).copied());
        out.push(r);
        let mut resets = format!(
            "TCP RST {} • możliwe retransmisje {} • ramki {count}",
            current.get("rst"),
            current.get("repeat")
        );
        let reset_ok = complete && sample.sufficient() && valid_count(current, "rst");
        let previous = previous.filter(|prev| reset_ok && valid_count(prev, "rst"));
        let mut status = if reset_ok { "OBSERVED" } else { "SHORT" };
        let mut why = "Opis próbki bez porównywalnego wzorca.";
        if let Some(prior) = previous {
            let now = integer(current, "rst");
            let then = integer(prior, "rst");
            let before = integer(prior, "count");
            let _ = write!(resets, " • poprzednio {then} z {before}");
            if now >= 5 && (now as f64 / count as f64) > (2. * then as f64 / before as f64) {
                status = "REVIEW";
                why = "Wzrost udziału resetów w próbce. Przyczynę trzeba ustalić niezależnie.";
            } else {
                why = "Nie osiągnięto progu przeglądu resetów.";
            }
        } else if status == "SHORT" {
            why = "Wydłuż pomiar i sprawdź jakość rejestracji.";
        }
        let mut r=point.result("OM.RESET",status,count,["Resety i powtórzenia TCP",&resets,why,
      "Ograniczona widoczność drugiego kierunku, offload, kopie w stosie i ucięte nagłówki. Wskaźnik nie jest pomiarem utraty pakietów.",
      "Sprawdź monitoring sesji po obu stronach. Próg przeglądu to co najmniej 5 RST i ponad dwukrotny udział w porównywalnej próbce."]);
        if let Some(prior) = previous {
            earlier.attach(&mut r, prior.id);
        }
        out.push(r);
    }
}
pub fn derive(p: &Project, local: &Local, at: Time) -> Vec<Record> {
    let mut out = bindings::series(&p.data, at);
    let earlier = Earlier::collect(p, local, at);
    let visible = flows::analyze(&p.data, &earlier, local, at, &mut out);
    capture_detail(&p.data, &earlier, at, &mut out);
    for c in &local.cards {
        let domain = c.net();
        let point = Point {
            base: p.id,
            domain: &domain,
            label: &c.name,
            start: local.start,
            end: local.end,
            source: None,
            local: true,
        };
        let prior = earlier.by_card.get(c.guid.as_str()).copied();
        let w = Window::local(local.rates.get(&c.guid).map_or(&[], Vec::as_slice));
        let lost = local.lost.contains(&c.guid);
        let baseline = prior
            .and_then(|s| s.local.rates.get(&c.guid).map(|v| (s, Window::local(v))))
            .filter(|(_, b)| !lost && !local.incomplete && w.comparable(b));
        let mut group = point.grouped(&w, baseline.as_ref().map(|(_, b)| b));
        if let Some((s, _)) = baseline {
            previous::mark(&mut group, s);
        }
        out.push(group);
        out.push(point.link(&w, lost));
        if !visible.contains(domain.as_str()) {
            out.push(point.not_visible());
        }
        out.extend(local_bindings(&point, local, c, prior));
    }
    out
}
