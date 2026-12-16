use super::*;
use sources::tables::{EXCEL, Table, csv_bytes};

#[derive(Default)]
pub(super) struct State {
    pending: bool,
    fault: String,
    current: Option<Arc<Grid>>,
    ids: Vec<usize>,
    term: String,
}
struct Grid {
    snap: Id,
    kind: usize,
    guid: String,
    table: Table,
    description: &'static str,
    search: Vec<String>,
}
impl Grid {
    fn new(snap: &Snapshot, guid: String, kind: usize) -> Self {
        let l = &snap.local;
        let valid = |id: &str| guid.is_empty() || id == guid;
        let aliases = l
            .cards
            .iter()
            .map(|a| (a.guid.as_str(), a.name.as_str()))
            .collect::<BTreeMap<_, _>>();
        let name = |id: &str| aliases.get(id).copied().unwrap_or("—").to_owned();
        let (keys, description): (&[&str], _) = match kind {
            0 => (
                &[
                    "name",
                    "type",
                    "state",
                    "speed",
                    "ip",
                    "gateway",
                    "dns",
                    "mac",
                    "mac_len",
                    "mtu",
                    "v4_index",
                    "v6_index",
                    "metric4",
                    "metric6",
                    "vpn",
                    "vpn_site",
                    "compartment",
                    "guid",
                    "luid",
                    "at",
                ],
                "GetAdaptersAddresses  /  GetIfTable2",
            ),
            1 => (
                &["name", "ip", "mac", "state", "mac_len", "guid", "at"],
                "GetIpNetTable2",
            ),
            2 => (
                &[
                    "name", "prefix", "next_hop", "metric", "protocol", "origin", "age", "guid",
                    "at",
                ],
                "GetIpForwardTable2",
            ),
            5 => (
                &[
                    "name",
                    "ms",
                    "rx_bit_s",
                    "tx_bit_s",
                    "rx_tx_packets",
                    "nonunicast",
                    "errors",
                    "drops",
                    "event",
                    "span_ms",
                    "guid",
                ],
                "GetIfEntry2",
            ),
            _ => (
                &[
                    "name",
                    "protocol",
                    "ip",
                    "port",
                    "state",
                    "remote",
                    "remote_port",
                    "guid",
                    "at",
                ],
                "GetExtendedTcpTable  /  GetExtendedUdpTable",
            ),
        };
        let mut table = Table::new(description, keys);
        match kind {
            0 => {
                for a in l.cards.iter().filter(|a| valid(&a.guid)) {
                    table.rows.push(vec![
                        a.name.clone(),
                        a.kind.clone(),
                        a.state().into(),
                        run::speed(a.speed),
                        a.ips.join(" • "),
                        a.gateways.join(" • "),
                        a.dns.join(" • "),
                        a.mac.clone(),
                        a.mac_len.to_string(),
                        a.mtu.to_string(),
                        a.index.to_string(),
                        a.v6_index.to_string(),
                        a.metric4.to_string(),
                        a.metric6.to_string(),
                        a.vpn_label(false).unwrap_or_default(),
                        a.vpn
                            .filter(|w| w.site > 0)
                            .map(|w| w.site.to_string())
                            .unwrap_or_default(),
                        a.compartment.to_string(),
                        a.guid.clone(),
                        a.luid.to_string(),
                        iso(a.at),
                    ]);
                }
            }
            1 => {
                for n in l.neighbors.iter().filter(|n| valid(&n.guid)) {
                    table.rows.push(vec![
                        name(&n.guid),
                        n.ip.clone(),
                        n.mac.clone(),
                        n.state.clone(),
                        n.mac_len.to_string(),
                        n.guid.clone(),
                        iso(n.at),
                    ]);
                }
            }
            2 => {
                for r in l.routes.iter().filter(|r| valid(&r.guid)) {
                    table.rows.push(vec![
                        name(&r.guid),
                        r.prefix.clone(),
                        r.next_hop.clone(),
                        r.metric.to_string(),
                        r.protocol.to_string(),
                        r.origin.to_string(),
                        r.age.to_string(),
                        r.guid.clone(),
                        iso(r.at),
                    ]);
                }
            }
            5 => {
                for (id, rr) in &l.rates {
                    if !valid(id) || !aliases.contains_key(id.as_str()) {
                        continue;
                    }
                    for r in rr {
                        let val = |v: String| if r.event.is_empty() { v } else { String::new() };
                        table.rows.push(vec![
                            name(id),
                            r.ms.to_string(),
                            val(format!("{:.3}", r.rx)),
                            val(format!("{:.3}", r.tx)),
                            val(r.packets.to_string()),
                            val(r.nonunicast.to_string()),
                            val(r.errors.to_string()),
                            val(r.drops.to_string()),
                            r.event.clone(),
                            r.span.to_string(),
                            id.clone(),
                        ]);
                    }
                }
            }
            _ => {
                let sockets = if kind == 6 { &l.review } else { &l.sockets };
                for r in sockets.iter().filter(|s| {
                    kind == 6
                        || valid(&s.guid)
                            && s.proto
                                .eq_ignore_ascii_case(if kind == 3 { "tcp" } else { "udp" })
                }) {
                    table.rows.push(vec![
                        name(&r.guid),
                        r.proto.clone(),
                        r.ip.clone(),
                        r.port.to_string(),
                        r.state.clone(),
                        r.remote.clone().unwrap_or_default(),
                        r.remote_port.map(|x| x.to_string()).unwrap_or_default(),
                        r.guid.clone(),
                        iso(r.at),
                    ]);
                }
            }
        }
        let search = table
            .rows
            .iter()
            .map(|r| r.join(" ").to_lowercase())
            .collect();
        Grid {
            snap: snap.id,
            kind,
            guid,
            table,
            description,
            search,
        }
    }
    fn valid(&self, snap: Id, guid: &str, k: usize) -> bool {
        self.snap == snap && self.kind == k && self.guid == guid
    }
}
fn key_title(k: &str, en: bool) -> &str {
    let t = language(en);
    match k {
        "name" => t("Karta", "Interface"),
        "metric" => t("Metryka trasy", "Route metric"),
        "age" => t("Wiek [s]", "Age [s]"),
        "rx_bit_s" => "RX [bit/s]",
        "tx_bit_s" => "TX [bit/s]",
        "span_ms" => "Δt [ms]",
        "ms" => "t [ms]",
        "remote" => t("Zdalny IP", "Remote IP"),
        "remote_port" => t("Zdalny port", "Remote port"),
        "nonunicast" => "Non-unicast",
        "errors" => t("Błędy", "Errors"),
        "drops" => t("Odrzucenia", "Discards"),
        "event" => t("Zdarzenie", "Event"),
        "rx_tx_packets" => t("Pakiety RX + TX", "RX + TX packets"),
        "mac_len" => t("Długość MAC", "MAC length"),
        "v4_index" => "ifIndex v4",
        "v6_index" => "ifIndex v6",
        "metric4" => "IPv4",
        "metric6" => "IPv6",
        "luid" => "LUID",
        "guid" => "GUID",
        "mtu" => "MTU",
        "compartment" => t("Przedział", "Compartment"),
        "state" => t("Stan", "State"),
        "gateway" => t("Bramy", "Gateways"),
        "speed" => t("Prędkość", "Speed"),
        "origin" => t("Pochodzenie", "Origin"),
        _ => catalog::label(k, en),
    }
}
impl App {
    pub(super) fn system_tables(&mut self, ui: &mut Ui, p: &Project, snap: &Snapshot) {
        let t = self.tr();
        let en = self.en();
        let c = colors(ui);
        let st = &mut self.audits.network;
        let local = &snap.local;
        let categories = [
            t("Karty", "Interfaces"),
            "ARP / NDP",
            t("Trasy", "Routes"),
            "TCP",
            "UDP",
            t("Liczniki w czasie", "Counter series"),
            t("Do przypisania", "Unassigned"),
        ];
        subtabs(ui, &mut st.kind, &categories);
        let kind = st.kind;
        let tip = match kind {
            0 => t(
                "Zamrożony zakres w chwili pomiaru. Inne przedziały routingu mogą być niewidoczne.",
                "Selected interfaces at capture time. Other routing compartments may be invisible.",
            ),
            1 => t(
                "Rekordy pamięci sąsiadów mogą być nieaktualne. Nie utożsamiaj wpisu grupowego lub adresu bramy z urządzeniem końcowym.",
                "Cached neighbours can be stale. Group or gateway addresses do not identify end devices.",
            ),
            2 => t(
                "Metryka trasy jest oddzielna od metryki interfejsu. Trasa domyślna nie potwierdza Internetu.",
                "The route metric is separate from the interface metric. A default route does not establish Internet access.",
            ),
            3 => t(
                "Lokalny stan gniazda w chwili odczytu. Nie przesądza o dostępności usługi zdalnie.",
                "Local socket state at the observation time. No inference of remote reachability.",
            ),
            4 => t(
                "Tablica UDP zawiera lokalne punkty końcowe. Nie ustala drugiej strony.",
                "The UDP table identifies local endpoints only.",
            ),
            5 => t(
                "Czas od początku pomiaru. Puste przedziały oznaczają brak poprawnej różnicy liczników.",
                "Elapsed time. Missing values represent intervals without a valid delta.",
            ),
            _ => t(
                "Odrębna kolejka całej migawki. Bez przypisania do konkretnych kart i bez potwierdzania usług.",
                "A separate queue for the entire snapshot. No interface attribution or confirmed services.",
            ),
        };
        hint(ui, tip);
        if kind == 6 {
            hint(
                ui,
                format!(
                    "{}  {}    /    {}  {}",
                    t("Niejednoznaczne", "Unassigned"),
                    local.unassigned,
                    t("Pozycje do przeglądu", "Reviewable rows"),
                    local.review.len()
                ),
            );
        }
        if local.redacted > 0 {
            hint(
                ui,
                format!(
                    "{}  {}",
                    t(
                        "Pominięte pola lub wpisy odnoszące się do kart poza zakresem",
                        "Fields or rows omitted because they reference excluded adapters"
                    ),
                    local.redacted
                ),
            );
        }
        let grid = &mut st.grid;
        if !grid.fault.is_empty() {
            message(ui, Tone::Bad, &grid.fault);
            if small(ui, I::Refresh, t("Ponów", "Retry")).clicked() {
                grid.fault.clear()
            }
            return;
        }
        let Some(table) = grid
            .current
            .as_ref()
            .filter(|g| g.valid(snap.id, &st.guid, kind))
            .cloned()
        else {
            ui.spinner();
            if !grid.pending
                && let Some(s) = p.snapshots.iter().find(|s| s.id == snap.id).cloned()
            {
                let guid = st.guid.clone();
                grid.pending = true;
                self.post(
                    Lane::Read,
                    move || Ok(Arc::new(Grid::new(&s, guid, kind))),
                    move |app, result| {
                        let g = &mut app.audits.network.grid;
                        g.pending = false;
                        g.ids.clear();
                        g.term.clear();
                        match result {
                            Ok(data) => {
                                g.ids = (0..data.table.rows.len()).collect();
                                g.current = Some(data)
                            }
                            Err(e) => g.fault = e.to_string(),
                        }
                    },
                );
            }
            return;
        };
        let mut csv = false;
        ui.horizontal_wrapped(|ui| {
            let b = search(
                ui,
                &mut st.local_search,
                t("Szukaj w tablicy", "Find in table"),
                ui.available_width().min(261.),
            );
            if self.audits.focus {
                b.request_focus();
                self.audits.focus = false
            }
            if grid.term != st.local_search {
                grid.term = st.local_search.clone();
                let q = grid.term.trim().to_lowercase();
                grid.ids = table
                    .search
                    .iter()
                    .enumerate()
                    .filter(|(_, hay)| q.split_whitespace().all(|word| hay.contains(word)))
                    .map(|(i, _)| i)
                    .collect();
            }
            badge(
                ui,
                Tone::Blue,
                &format!("{} / {}", grid.ids.len(), table.table.rows.len()),
            );
            hint(ui, table.description);
            if !grid.ids.is_empty() {
                csv = small(ui, I::Export, "CSV").clicked()
            }
        });
        if grid.ids.is_empty() {
            message(
                ui,
                Tone::Neutral,
                t(
                    "Brak wpisów w tym zakresie. Sprawdź filtr i ograniczenia próbki.",
                    "No rows in this scope. Check filters and sample limitations.",
                ),
            );
            return;
        }
        let mut open = None;
        let headers = match kind {
            3 | 4 | 6 => vec![0, 2, 3, 4, 5, 6],
            _ => vec![0, 1, 2, 3, 4],
        };
        let spacing = if kind == 0 {
            181.
        } else if kind == 3 || kind == 4 || kind == 6 {
            151.
        } else {
            161.
        };
        let width = (ui.available_width() - 12.).max(spacing * headers.len() as f32);
        let col = width / headers.len() as f32;
        ScrollArea::horizontal()
            .id_salt(("win-x", kind))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.set_width(width);
                let (r, _) = ui.allocate_exact_size(vec2(width, 31.), Sense::hover());
                ui.painter().rect_filled(r, 7, c.hover);
                for (i, &k) in headers.iter().enumerate() {
                    text(
                        ui.painter(),
                        r.left_center() + vec2(8. + i as f32 * col, 0.),
                        key_title(&table.table.keys[k], en),
                        bold(12.5),
                        c.dim,
                        col - 13.,
                    );
                }
                ScrollArea::vertical()
                    .id_salt(("win-y", kind, snap.id))
                    .max_height(
                        (ui.ctx().content_rect().height() - ui.cursor().min.y - 91.).max(216.),
                    )
                    .auto_shrink([false, true])
                    .show_rows(ui, 37., grid.ids.len(), |ui, range| {
                        for n in range {
                            let ix = grid.ids[n];
                            let values = &table.table.rows[ix];
                            let name = join(&[&values[0], &values[1], &values[2]]);
                            let b = row(ui, 37., &name, false);
                            for (i, &k) in headers.iter().enumerate() {
                                let v = if values[k].is_empty() {
                                    "—"
                                } else {
                                    &values[k]
                                };
                                text(
                                    ui.painter(),
                                    b.rect.left_center() + vec2(8. + i as f32 * col, 0.),
                                    v,
                                    font(13.5),
                                    if i == 0 { c.accent } else { c.ink },
                                    col - 14.,
                                );
                            }
                            ui.painter().hline(
                                b.rect.x_range(),
                                b.rect.bottom() + 0.5,
                                Stroke::new(1.0_f32, c.line),
                            );
                            if b.on_hover_text(values.join("   •   ")).clicked() {
                                open = Some(ix)
                            }
                        }
                    });
            });
        if csv {
            let keys = grid.ids.clone();
            let g = table.clone();
            let name = format!(
                "{}WIN-{:02}-{:02}-{}",
                if p.demo { "DEMO-" } else { "" },
                snap.number,
                kind,
                short(Id::new_v4())
            );
            let note = format!(
                "{}   •   {}    /    {}. {}",
                categories[kind],
                keys.len(),
                iso(snap.cutoff),
                t(
                    "Zawiera adresację i identyfikatory. CSV Excel PL.",
                    "Includes addresses and identifiers. Excel PL CSV."
                )
            );
            self.save_document(&name, "csv", note, move |work| {
                work.check()?;
                let subset = Table {
                    name: g.table.name.clone(),
                    keys: g.table.keys.clone(),
                    rows: keys.iter().map(|i| g.table.rows[*i].clone()).collect(),
                };
                Ok(Arc::new(csv_bytes(&subset, EXCEL)?))
            });
        }
        if let Some(ix) = open {
            let title = categories[kind];
            let at = iso(snap.cutoff);
            self.drawer(Layer::new(title, 474., move |_, ui| {
                hint(ui, join(&[table.description, &at]));
                wrap(ui, tip);
                for (key, value) in table.table.keys.iter().zip(&table.table.rows[ix]) {
                    if key == "event" {
                        key_value(ui, key_title(key, en), reason(value, en))
                    } else {
                        key_value(ui, key_title(key, en), value)
                    }
                }
                false
            }))
        }
    }
}
