use super::*;

// Baselines are keyed by both endpoints in order and by the actual address
// space. Optional source ports may narrow a direction, never widen a conflict.
type Direction<'a> = [&'a str; 8];
fn direction(r: &Record) -> Direction<'_> {
    let protocol = r.get("protocol").trim();
    let protocol = if protocol.eq_ignore_ascii_case("tcp") {
        "TCP"
    } else if protocol.eq_ignore_ascii_case("udp") {
        "UDP"
    } else {
        protocol
    };
    [
        &r.domain,
        r.get("l2_domain"),
        r.get("vrf"),
        r.get("vlan"),
        r.get("from"),
        r.get("to"),
        protocol,
        r.get("port_b"),
    ]
}
struct Baselines<'a> {
    choices: BTreeMap<(Direction<'a>, &'a str), Option<&'a Record>>,
    selected: Vec<&'a Record>,
}
impl<'a> Baselines<'a> {
    fn new(reg: &'a Register, at: Time) -> Self {
        let mut choices = BTreeMap::new();
        let mut selected = vec![];
        for r in reg
            .rows("standard")
            .filter(|r| r.approved && r.get("field") == "cycle_ms" && period(r, at))
        {
            selected.push(r);
            if r.domain.trim().is_empty()
                || r.get("from").is_empty()
                || r.get("to").is_empty()
                || r.get("protocol").is_empty()
            {
                continue;
            }
            let usable = number(r, "expected")
                .filter(|v| *v > 0. && *v <= 86_400_000.)
                .map(|_| r);
            choices
                .entry((direction(r), r.get("port_a")))
                .and_modify(|v| *v = None)
                .or_insert(usable);
        }
        Self { choices, selected }
    }
    fn matching(&self, r: &Record) -> Option<&'a Record> {
        let d = direction(r);
        let port = r.get("port_a");
        let generic = self.choices.get(&(d, ""));
        let exact = if port.is_empty() {
            None
        } else {
            self.choices.get(&(d, port))
        };
        let choice = match (generic, exact) {
            (Some(v), None) | (None, Some(v)) => *v,
            _ => None,
        };
        let start = integer(r, "first").min(i64::MAX as u64) as Time;
        choice.filter(|s| valid_day(s, r.at) && (start == 0 || valid_day(s, start)))
    }
}

type SampleId<'a> = (Option<Id>, [&'a str; 4]);
fn association(r: &Record) -> SampleId<'_> {
    (
        r.source,
        [
            &r.domain,
            r.get("interface_id"),
            r.get("window"),
            r.get("guid"),
        ],
    )
}
fn label<'a>(r: &'a Record, local: &'a Local, sample: Option<&'a Record>) -> &'a str {
    if !r.get("guid").is_empty()
        && let Some(card) = local
            .cards
            .iter()
            .find(|c| c.guid == r.get("guid") && c.net() == r.domain && !c.name.is_empty())
    {
        return &card.name;
    }
    [
        sample.map_or("", |s| s.get("name")),
        r.get("interface_id"),
        &r.domain,
        r.get("guid"),
    ]
    .into_iter()
    .find(|x| !x.is_empty())
    .unwrap_or("Punkt nieustalony")
}

type FlowKey<'a> = (Direction<'a>, [&'a str; 4]);
fn point_key<'a>(f: &'a Record, c: &'a Record) -> FlowKey<'a> {
    (
        direction(f),
        [
            f.get("port_a"),
            f.get("guid"),
            f.get("interface_id"),
            c.name(),
        ],
    )
}

#[derive(Clone, Copy)]
struct Pair<'a> {
    flow: &'a Record,
    sample: &'a Record,
}
struct History<'a> {
    samples: BTreeMap<SampleId<'a>, Option<(&'a Record, bool)>>,
    prior: BTreeMap<FlowKey<'a>, Vec<Pair<'a>>>,
}
impl<'a> History<'a> {
    fn new(reg: &'a Register, earlier: &Earlier<'a>, at: Time) -> Self {
        let mut item = Self {
            samples: BTreeMap::new(),
            prior: BTreeMap::new(),
        };
        for r in reg
            .rows("capture")
            .chain(earlier.records("capture"))
            .filter(|r| r.at > 0 && r.at <= at)
        {
            item.samples
                .entry(association(r))
                .and_modify(|v| *v = None)
                .or_insert(Some((r, earlier.reliable(reg, r))));
        }
        for r in reg
            .rows("flow")
            .chain(earlier.records("flow"))
            .filter(|r| r.at > 0 && r.at <= at && r.get("protocol") == "TCP")
        {
            if let Some((Some(sample), true)) = item.assessment(r)
                && comparable_session(r, sample)
            {
                item.prior
                    .entry(point_key(r, sample))
                    .or_default()
                    .push(Pair { flow: r, sample });
            }
        }
        for v in item.prior.values_mut() {
            v.sort_by_key(|p| (p.sample.at, p.flow.at, p.flow.id));
        }
        item
    }
    // A standalone administrative flow without a linked recording can be
    // described by its own statistics. It is not a two-way reference sample.
    fn assessment(&self, f: &Record) -> Option<(Option<&'a Record>, bool)> {
        let entry = self.samples.get(&association(f))?;
        let Some((s, reliable)) = *entry else {
            return Some((None, false));
        };
        let first = integer(f, "first");
        let valid = reliable
            && complete_sample(s)
            && valid_span(s)
            && first >= integer(s, "first")
            && f.at <= s.at
            && f.at > 0
            && integer(f, "count") <= integer(s, "count");
        Some((Some(s), valid))
    }
    fn prior(&self, f: &Record, s: &Record) -> Option<Pair<'a>> {
        if !comparable_session(f, s) {
            return None;
        }
        let entries = self.prior.get(&point_key(f, s))?;
        let before = integer(s, "first");
        let n = entries.partition_point(|p| p.sample.at >= 0 && (p.sample.at as u64) < before);
        let candidate = entries.get(n.checked_sub(1)?)?;
        let old = candidate.sample;
        if n > 1 && entries[n - 2].sample.at == old.at {
            return None;
        }
        if !same_setup(s, old)
            || s.get("window") == old.get("window")
            || !Window::from_record(s).comparable(&Window::from_record(old))
        {
            return None;
        }
        Some(*candidate)
    }
}
fn comparable_session(f: &Record, s: &Record) -> bool {
    !s.get("window").is_empty()
        && !s.get("interface_id").is_empty()
        && !f.get("from").is_empty()
        && !f.get("to").is_empty()
        && !f.get("port_a").is_empty()
        && !f.get("port_b").is_empty()
        && integer(f, "count") >= 8
        && integer(f, "first") > 0
        && (f.at as u64).saturating_sub(integer(f, "first")) >= 1000
        && f.get("reverse")
            .parse::<u64>()
            .is_ok_and(|reverse| reverse.saturating_add(integer(f, "count")) <= integer(s, "count"))
        && Window::from_record(s).sufficient()
}

fn no_reply(point: &Point<'_>, flow: &Record, prior: Option<Pair<'_>>) -> Record {
    let count = integer(flow, "count");
    let mut msg = format!(
        "{} → {} • {count} widocznych pakietów, kierunek odwrotny poza próbką.",
        flow.get("from"),
        flow.get("to")
    );
    let mut meaning =
        "W tym punkcie nie potwierdzono transmisji zwrotnej. Nie przypisano awarii do urządzenia.";
    let mut status = "OUTSIDE";
    if let Some(pair) = prior {
        let reverse = integer(pair.flow, "reverse");
        let _ = write!(
            msg,
            " • poprzednio {} w tym kierunku oraz {reverse} w odwrotnym • {} – {}",
            integer(pair.flow, "count"),
            iso(integer(pair.flow, "first") as Time),
            iso(pair.flow.at)
        );
        if reverse >= 8 {
            status = "REVIEW";
            meaning = "W porównywalnym oknie widziano oba kierunki. Sprawdź najpierw, czy nadal są widoczne w punkcie obserwacji.";
        }
    }
    point.result("OM.REPLY",status,count,["Brak widocznej odpowiedzi",&msg,meaning,
        "Asymetryczna trasa, ustawienia rejestratora, krótka próbka, NAT i filtrowanie mogą ukryć drugi kierunek. Widoczność nie dowodzi odpowiedzi aplikacji.",
        "Porównaj liczniki po obu stronach oraz historię sesji w zatwierdzonym monitoringu. Do wskazania zmiany potrzeba co najmniej 8 pakietów w obu kierunkach poprzednio, 8 w jednym obecnie i porównywalnych okien."])
}

pub(super) fn analyze<'a>(
    reg: &'a Register,
    earlier: &Earlier<'a>,
    local: &Local,
    at: Time,
    out: &mut Vec<Record>,
) -> BTreeSet<&'a str> {
    let standards = Baselines::new(reg, at);
    let history = History::new(reg, earlier, at);
    let mut visible = BTreeSet::new();
    let mut known = BTreeSet::new();
    for flow in reg.rows("flow").filter(|f| f.at > 0 && f.at <= at) {
        let approved = standards.matching(flow);
        let (sample, reliable) = history.assessment(flow).unwrap_or_else(|| {
            (
                None,
                flow.get("window").is_empty() && earlier.reliable(reg, flow),
            )
        });
        let point = Point {
            base: flow.id,
            domain: &flow.domain,
            label: label(flow, local, sample),
            start: integer(flow, "first").min(i64::MAX as u64) as i64,
            end: flow.at,
            source: Some(flow),
            local: false,
        };

        let current = point.start > 0
            && point.start >= local.start
            && point.end <= local.end
            && point.start <= point.end
            && !flow.get("guid").is_empty()
            && local
                .cards
                .iter()
                .any(|c| c.guid == flow.get("guid") && c.net() == flow.domain);
        if approved.is_some() || integer(flow, "intervals") >= 2 {
            if current {
                visible.insert(flow.domain.as_str());
            }
            if let Some(s) = approved
                && (current || local.cards.is_empty())
            {
                known.insert(s.id);
            }
            let mut r = cycle(&point, flow, approved, local, reliable);
            if let Some(s) = sample {
                r.refs.insert(s.id);
            }
            out.push(r);
        }
        if flow.get("reverse") == "0"
            && integer(flow, "count") >= 8
            && flow.get("protocol") == "TCP"
        {
            let prior = sample
                .filter(|_| reliable)
                .and_then(|s| history.prior(flow, s));
            let mut r = no_reply(&point, flow, prior);
            if let Some(pair) = prior {
                earlier.attach(&mut r, pair.flow.id);
                earlier.attach(&mut r, pair.sample.id);
            }
            if let Some(s) = sample {
                r.refs.insert(s.id);
            }
            out.push(r);
        }
    }
    for rule in standards
        .selected
        .into_iter()
        .filter(|s| !known.contains(&s.id))
    {
        let point = Point {
            base: rule.id,
            domain: &rule.domain,
            label: rule.name(),
            start: if local.start > 0 {
                local.start
            } else {
                rule.at
            },
            end: at,
            source: Some(rule),
            local: false,
        };
        out.push(point.not_visible());
    }
    visible
}
