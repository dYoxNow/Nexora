use super::*;
use audit::operations::integer;
use egui::Shape;
mod captures;
mod sources_panel;
mod tabulation;
mod tunnels;
#[derive(Default)]
pub(super) struct State {
    pub tab: usize,
    pub snap: Option<Id>,
    pub guid: String,
    vpn_address: String,
    kind: usize,
    plot: usize,
    grid: tabulation::State,
    local_search: String,
    service_search: String,
    unit: usize,
    flows: usize,
    matrix_search: String,
    capture: usize,
}
fn sample_state(v: &str, en: bool) -> &str {
    let t = language(en);
    if v.is_empty() {
        return t("Brak danych", "No data");
    }
    if !en {
        return v;
    }
    match v {
        "tylko liczniki" => "Counters only",
        "przerwano" => "Interrupted",
        "brak danych" => "No data",
        "Dane syntetyczne" => "Synthetic",
        "metadane częściowe" => "Partial metadata",
        "obserwacja metadanych" => "Metadata observation",
        _ => v,
    }
}
use run::rate_event as reason;
fn card_label(a: &Adapter) -> String {
    format!("{}   /   {}   •   #{}", a.name, a.kind, a.index)
}
fn stamp(ms: u64) -> String {
    let seconds = ms / 1000;
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}
fn rate_value(v: f64, plot: usize) -> String {
    if plot == 0 {
        run::rate(v)
    } else if plot == 1 {
        format!("{v:.1} p/s")
    } else {
        format!("{v:.0}")
    }
}
fn pair_for(r: &Rate, plot: usize) -> [f64; 2] {
    match plot {
        0 => [r.rx, r.tx],
        1 => [
            r.packets as f64 * 1000. / r.span.max(1) as f64,
            r.nonunicast as f64 * 1000. / r.span.max(1) as f64,
        ],
        _ => [r.errors as f64, r.drops as f64],
    }
}
#[derive(Default)]
struct Totals {
    ms: u64,
    quality: u64,
    packets: u64,
    group: u64,
    rx: f64,
    tx: f64,
    errors: u64,
    drops: u64,
    events: u64,
}
impl Totals {
    fn from_rates(rr: &[Rate]) -> Self {
        let mut total = Self::default();
        for r in rr {
            total.ms = total.ms.saturating_add(r.span);
            if r.event.is_empty() && r.span != 0 {
                total.quality = total.quality.saturating_add(r.span);
                total.rx += r.rx * r.span as f64;
                total.tx += r.tx * r.span as f64;
                total.packets = total.packets.saturating_add(r.packets);
                total.group = total.group.saturating_add(r.nonunicast);
                total.errors = total.errors.saturating_add(r.errors);
                total.drops = total.drops.saturating_add(r.drops);
            } else {
                total.events += 1
            }
        }
        total
    }
    fn mean(&self, v: f64) -> String {
        if self.quality == 0 {
            "—".to_string()
        } else {
            run::rate(v / self.quality as f64)
        }
    }
    fn share(&self) -> String {
        if self.packets > 0 && self.group <= self.packets {
            format!("{:.2}%", self.group as f64 * 100. / self.packets as f64)
        } else {
            "—".into()
        }
    }
}
fn time_chart(ui: &mut Ui, rr: &[Rate], plot: usize, en: bool) {
    let t = language(en);
    let c = colors(ui);
    let series = match plot {
        0 => [t("Odbiór", "Receive"), t("Wysyłanie", "Transmit")],
        1 => [t("Wszystkie pakiety", "All packets"), "Non-unicast"],
        _ => [t("Błędy", "Errors"), t("Odrzucenia", "Discards")],
    };
    let inks = [c.accent, c.ok];
    let last = rr.last().map_or(1, |r| r.ms.max(1));
    let peak = rr
        .iter()
        .filter(|r| r.event.is_empty())
        .flat_map(|r| pair_for(r, plot))
        .filter(|n| n.is_finite() && *n >= 0.)
        .fold(1.0_f64, f64::max);
    ui.horizontal_wrapped(|ui| {
        for (i, key) in series.iter().enumerate() {
            let (r, _) = ui.allocate_exact_size(vec2(21., 16.), Sense::hover());
            ui.painter().line_segment(
                [r.left_center(), r.right_center()],
                Stroke::new(1.9_f32, inks[i]),
            );
            if i == 0 {
                ui.painter().circle_filled(r.center(), 3., inks[i]);
            } else {
                ui.painter().rect_filled(
                    Rect::from_center_size(r.center(), vec2(6., 6.)),
                    1,
                    inks[i],
                );
            }
            label(ui, *key, 13., true, c.ink);
            gap(ui, 9.);
        }
        hint(
            ui,
            t("Oś X • czas od początku pomiaru", "X axis • elapsed time"),
        );
    });
    let (area, res) = ui.allocate_exact_size(vec2(ui.available_width(), 177.), Sense::hover());
    let left = if area.width() > 360. { 96. } else { 65. };
    let frame = Rect::from_min_max(area.min + vec2(left, 16.), area.max - vec2(24., 28.));
    if frame.width() < 44. {
        return;
    }
    let pen = ui.painter_at(area);
    pen.rect_filled(area, 9, c.bg);
    for l in 0..=4 {
        let f = l as f32 / 4.;
        let y = egui::lerp(frame.bottom()..=frame.top(), f);
        pen.hline(frame.x_range(), y, Stroke::new(1.0_f32, c.line));
        if l % 2 == 0 && (plot != 2 || l != 2 || peak % 2. == 0.) {
            text(
                &pen,
                pos2(area.left() + 7., y),
                &rate_value(peak * f as f64, plot),
                font(11.5),
                c.dim,
                left - 9.,
            )
        }
    }
    let marks = if frame.width() < 250. { 2 } else { 4 };
    for k in 0..=marks {
        let f = k as f32 / marks as f32;
        let x = egui::lerp(frame.x_range(), f);
        let at = (last as f64 * f as f64).round() as u64;
        text(
            &pen,
            pos2(x - 16., area.bottom() - 14.),
            &stamp(at),
            font(11.8),
            c.dim,
            45.,
        );
    }
    let at_x =
        |ms: u64| frame.left() + frame.width() * (ms as f64 / last as f64).clamp(0., 1.) as f32;
    let at_y = |value: f64| frame.bottom() - frame.height() * (value / peak).clamp(0., 1.) as f32;
    let flush = |pen: &egui::Painter, line: &mut Vec<Pos2>, ink: C| {
        if line.len() > 1 {
            pen.add(Shape::line(
                std::mem::take(line),
                Stroke::new(1.75_f32, ink),
            ));
        } else if let Some(point) = line.pop() {
            pen.circle_filled(point, 2.4, ink);
        }
    };
    let markers = rr.len().div_ceil(28).max(1);
    for (i, color) in inks.iter().enumerate() {
        let mut line = Vec::new();
        for (ix, r) in rr.iter().enumerate() {
            let x = at_x(r.ms);
            if !r.event.is_empty() || r.span == 0 {
                flush(&pen, &mut line, *color);
                if i == 0 {
                    let start = at_x(r.ms.saturating_sub(r.span));
                    pen.rect_filled(
                        Rect::from_min_max(
                            pos2(start, frame.top()),
                            pos2(x.max(start + 1.), frame.bottom()),
                        ),
                        0,
                        c.note.gamma_multiply(0.18),
                    );
                    pen.vline(x, frame.y_range(), Stroke::new(1.3_f32, c.note));
                }
                continue;
            }
            let y = at_y(pair_for(r, plot)[i]);
            if line.is_empty() {
                line.push(pos2(at_x(r.ms.saturating_sub(r.span)), y))
            }
            line.push(pos2(x, y));
            if ix % markers == 0 {
                if i == 0 {
                    pen.circle_filled(pos2(x, y), 2.6, *color);
                } else {
                    pen.rect_filled(
                        Rect::from_center_size(pos2(x, y), vec2(4.4, 4.4)),
                        1,
                        *color,
                    );
                }
            }
        }
        flush(&pen, &mut line, *color);
    }
    if let Some(pos) = res.hover_pos()
        && frame.contains(pos)
    {
        let at = (last as f64 * ((pos.x - frame.left()) / frame.width()) as f64) as u64;
        let ix = rr
            .partition_point(|r| r.ms < at)
            .min(rr.len().saturating_sub(1));
        if let Some(r) = rr.get(ix) {
            pen.vline(at_x(r.ms), frame.y_range(), Stroke::new(1.0_f32, c.strong));
            let values = pair_for(r, plot);
            let info = if r.event.is_empty() {
                format!(
                    "{}   {}\n{}   {}",
                    series[0],
                    rate_value(values[0], plot),
                    series[1],
                    rate_value(values[1], plot)
                )
            } else {
                reason(&r.event, en).into()
            };
            res.on_hover_text(format!(
                "{} – {}\n{info}",
                stamp(r.ms.saturating_sub(r.span)),
                stamp(r.ms)
            ));
        }
    }
}
impl App {
    pub(super) fn network_health(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();

        surface(ui, 13, |ui| {
            subtabs(
                ui,
                &mut self.audits.network.tab,
                &[
                    t("Liczniki", "Counters"),
                    t("Tablice Windows", "Windows tables"),
                    t("Próbki ruchu", "Traffic samples"),
                    t("Komunikacja", "Communication"),
                    t("Macierz stref", "Zone matrix"),
                    t("Usługi", "Services"),
                    t("Trasy VPN", "VPN routes"),
                ],
            );

            match self.audits.network.tab {
                0 | 1 | 6 => self.local_health(ui, p),
                2 => self.captures(ui, p),
                3 => self.flow_health(ui, p),
                4 => self.zone_matrix(ui, p),
                _ => self.imported_services(ui, p),
            }
        });
    }
    fn local_health(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        let st = &mut self.audits.network;
        let Some(last) = p.latest() else {
            message(
                ui,
                Tone::Neutral,
                t(
                    "Brak migawki z kartami Windows. Wybierz zakres i rozpocznij audyt. Przygotowane pliki są w zakładce Próbki ruchu.",
                    "No Windows observations yet. Choose interfaces and start an audit. Imported files are listed under Traffic samples.",
                ),
            );
            return;
        };
        let named = |s: &Snapshot| format!("{:02}   /   {}", s.number, iso(s.cutoff));
        ui.horizontal_wrapped(|ui| {
            let caption = t("Migawka pomiaru", "Measurement snapshot");
            let name = st
                .snap
                .and_then(|id| p.snapshots.iter().find(|s| s.id == id))
                .map_or_else(
                    || t("Ostatni pomiar", "Latest sample").to_owned(),
                    |s| named(s),
                );
            let b = egui::ComboBox::from_id_salt(caption)
                .width(212.)
                .truncate()
                .selected_text(&name)
                .show_ui(ui, |ui| {
                    forms::select(
                        ui,
                        caption,
                        &mut st.snap,
                        None,
                        t("Ostatni pomiar", "Latest sample"),
                    );
                    for s in p.snapshots.iter().rev().filter(|s| !s.import_revision()) {
                        if forms::select(ui, caption, &mut st.snap, Some(s.id), &named(s)) {
                            st.guid.clear()
                        }
                    }
                })
                .response;
            control(&b, caption);
            b.on_hover_text(name);
            let snap = st
                .snap
                .and_then(|id| p.snapshots.iter().find(|s| s.id == id))
                .map_or(last, AsRef::as_ref);
            if !snap.local.cards.iter().any(|a| a.guid == st.guid) {
                st.guid.clear()
            }
            let title = t("Karta pomiaru", "Measured interface");
            let current = snap
                .local
                .cards
                .iter()
                .find(|a| a.guid == st.guid)
                .map_or_else(
                    || t("Wszystkie wybrane", "All selected").to_owned(),
                    card_label,
                );
            let b = egui::ComboBox::from_id_salt(title)
                .width(248.)
                .truncate()
                .selected_text(&current)
                .show_ui(ui, |ui| {
                    forms::select(
                        ui,
                        title,
                        &mut st.guid,
                        String::new(),
                        t("Wszystkie wybrane", "All selected"),
                    );
                    for a in &snap.local.cards {
                        forms::select(ui, title, &mut st.guid, a.guid.clone(), &card_label(a));
                    }
                })
                .response;
            control(&b, title);
            b.on_hover_text(current);
            if snap.incomplete {
                badge(ui, Tone::Note, t("Próbka częściowa", "Partial sample"));
            }
            hint(
                ui,
                format!("{}  –  {}", iso(snap.local.start), iso(snap.local.end)),
            );
        });
        let snap = st
            .snap
            .and_then(|id| p.snapshots.iter().find(|s| s.id == id))
            .map_or(last, AsRef::as_ref);
        let local = &snap.local;
        if st.tab == 6 {
            self.vpn_routes(ui, snap);
            return;
        }
        if st.tab == 1 {
            self.system_tables(ui, p, snap);
            return;
        }
        if local.cards.is_empty() {
            message(
                ui,
                Tone::Note,
                t(
                    "Brak danych kart w tej migawce.",
                    "No interface data in this snapshot.",
                ),
            );
            return;
        }
        ui.horizontal_wrapped(|ui| {
            for (i, name) in [
                t("Przepływność", "Bit rate"),
                t("Pakiety/s", "Packets/s"),
                t("Błędy i odrzucenia", "Errors and discards"),
            ]
            .into_iter()
            .enumerate()
            {
                if chip(ui, self.audits.network.plot == i, I::Trend, name).clicked() {
                    self.audits.network.plot = i
                }
            }
            if small(ui, I::Info, t("Jakość próbki", "Sample quality")).clicked() {
                let key = snap.id;
                let historical = self.audits.network.snap.is_some();
                self.drawer(Layer::new(t("Jakość próbki", "Sample quality"), 488., move |app, ui| {
                    let p = app.data();
                    let Some(s) = p.snapshots.iter().find(|s| s.id == key) else {
                        return true;
                    };
                    let v = &s.local;
                    if historical {
                        badge(ui, Tone::Note, t("Dane historyczne", "Historical data"));
                    }
                    key_value(
                        ui,
                        t("Okno", "Window"),
                        &format!("{} – {}", iso(v.start), iso(v.end)),
                    );
                    wrap(ui, &v.recorder);
                    for card in &v.cards {
                        let times = v
                            .rates
                            .get(&card.guid)
                            .map_or(&[] as &[Rate], Vec::as_slice);
                        let totals = Totals::from_rates(times);
                        hr(ui);
                        heading(ui, &card.name);
                        badge(
                            ui,
                            if v.lost.contains(&card.guid) {
                                Tone::Note
                            } else {
                                Tone::Blue
                            },
                            sample_state(field(&v.states, &card.guid), en),
                        );
                        key_value(ui, t("Przedziały", "Intervals"), &times.len().to_string());
                        key_value(
                            ui,
                            t("Czas z danymi", "Valid duration"),
                            &format!("{} / {} ms", totals.quality, totals.ms),
                        );
                        for r in times.iter().filter(|r| !r.event.is_empty()).take(120) {
                            key_value(ui, &stamp(r.ms), reason(&r.event, en));
                        }
                    }
                    for note in &v.issues {
                        message(ui, Tone::Note, note);
                    }
                    wrap(ui, t(
                        "Krótki pomiar, agregacja kart wirtualnych, offload, utrata na rejestratorze i brak drugiego kierunku ograniczają ocenę. Sprawdź równoległe logi urządzeń.",
                        "Short windows, virtual adapters, offload, recorder loss and missing directions limit interpretation. Compare device logs.",
                    ));
                    false
                }))
            }
        });
        hint(
            ui,
            t(
                "Każdy wykres dotyczy jednej karty. Nie sumujemy kopii obserwacji między kartami. Odrzucenia opisują lokalny interfejs.",
                "Each chart represents one interface. Observations from different interfaces are kept separate. Discards are local.",
            ),
        );
        let filter = self.audits.network.guid.clone();
        let rows = local
            .cards
            .iter()
            .filter(|c| filter.is_empty() || c.guid == filter)
            .collect::<Vec<_>>();
        let n = if rows.len() >= 2 && ui.available_width() > 955. {
            2
        } else {
            1
        };
        for pair in rows.chunks(n) {
            ui.columns(n, |cols| {
                for (col, card) in cols.iter_mut().zip(pair) {
                    self.counter_panel(col, snap, card);
                }
            });
        }
    }
    fn counter_panel(&mut self, ui: &mut Ui, snap: &Snapshot, a: &Adapter) {
        let t = self.tr();
        let c = colors(ui);
        let en = self.en();
        let local = &snap.local;
        let points = local
            .rates
            .get(&a.guid)
            .map_or(&[] as &[Rate], Vec::as_slice);
        let lost = local.lost.contains(&a.guid);
        let status = sample_state(field(&local.states, &a.guid), en);
        hr(ui);
        ui.horizontal_wrapped(|ui| {
            if link(ui, &clip(&a.name, 38))
                .on_hover_text(&a.description)
                .clicked()
            {
                self.interface_panel(a.clone())
            }
            badge(
                ui,
                if lost || points.is_empty() {
                    Tone::Note
                } else {
                    Tone::Blue
                },
                status,
            );
            if lost {
                badge(ui, Tone::Bad, t("Utracono kartę", "Interface lost"));
            }
            hint(ui, join(&[&a.kind, a.state(), &run::speed(a.speed)]));
            if let Some(label) = a.vpn_label(en)
                && link(ui, &format!("VPN • {label}")).clicked()
            {
                self.audits.network.tab = 6;
                self.audits.network.guid = a.guid.clone();
            }
        });
        if points.is_empty() {
            hint(
                ui,
                t(
                    "Brak przedziałów pomiaru dla tej karty.",
                    "No measurement intervals for this interface.",
                ),
            );
            return;
        }
        let totals = Totals::from_rates(points);
        if totals.quality == 0 {
            message(
                ui,
                Tone::Note,
                t(
                    "Brak ciągłego przedziału pomiaru. Sprawdź zdarzenia i stan karty.",
                    "No continuous interval available. Review events and interface state.",
                ),
            );
        } else {
            let items = [
                (t("Średni odbiór", "Mean RX"), totals.mean(totals.rx)),
                (t("Średnia wysyłka", "Mean TX"), totals.mean(totals.tx)),
                (t("Pakiety", "Packets"), totals.packets.to_string()),
                ("Non-unicast", totals.share()),
                (t("Błędy", "Errors"), totals.errors.to_string()),
                (t("Odrzucenia", "Discards"), totals.drops.to_string()),
            ];
            let count = if ui.available_width() > 710. {
                6
            } else if ui.available_width() > 346. {
                3
            } else {
                2
            };
            for chunk in items.chunks(count) {
                ui.columns(count, |cols| {
                    for (col, (key, v)) in cols.iter_mut().zip(chunk) {
                        col.spacing_mut().item_spacing.y = 2.;
                        hint(col, *key);
                        label(col, v, 15.5, true, c.ink);
                    }
                });
            }
        }
        if ui.is_rect_visible(Rect::from_min_size(
            ui.cursor().min,
            vec2(ui.available_width(), 221.),
        )) {
            time_chart(ui, points, self.audits.network.plot, en);
        } else {
            ui.allocate_space(vec2(ui.available_width(), 204.));
        }
        ui.horizontal_wrapped(|ui| {
            hint(
                ui,
                format!(
                    "{}  {}     /     {}  {}    /    {}  {}",
                    t("Próbki", "Samples"),
                    points.len(),
                    t("Zdarzenia", "Events"),
                    totals.events,
                    t("Czas", "Elapsed"),
                    stamp(totals.ms)
                ),
            );
            if link(ui, t("Dane tabelaryczne", "View values")).clicked() {
                self.audits.network.guid = a.guid.clone();
                self.audits.network.tab = 1;
                self.audits.network.kind = 5;
            }
        });
    }
    fn interface_panel(&mut self, a: Adapter) {
        let t = self.tr();
        let en = self.en();
        self.drawer(Layer::new(a.name.clone(), 471., move |_, ui| {
            wrap(ui, &a.description);
            if let Some(label) = a.vpn_label(en) {
                key_value(ui, "VPN", &label);
                if let Some(w) = a.vpn {
                    let site = if w.site == 0 {
                        t("Osobna obserwacja", "Isolated observation").to_owned()
                    } else {
                        w.site.to_string()
                    };
                    key_value(ui, t("Numer sieci", "Network number"), &site);
                }
            }
            let which = if a.physical {
                t("Fizyczna", "Physical")
            } else {
                t("Logiczna", "Logical")
            };
            for (k, v) in [
                (t("Typ", "Type"), join(&[which, &a.kind, a.state()])),
                ("GUID", a.guid.clone()),
                ("LUID", a.luid.to_string()),
                ("ifIndex v4 / v6", format!("{} / {}", a.index, a.v6_index)),
                (t("Przedział", "Compartment"), a.compartment.to_string()),
                ("MAC", a.mac.clone()),
                (t("Długość MAC", "MAC length"), a.mac_len.to_string()),
                ("MTU", a.mtu.to_string()),
                ("IP", a.ips.join("\n")),
                ("DNS", a.dns.join("\n")),
                (t("Bramy", "Gateways"), a.gateways.join("\n")),
                (
                    t("Metryka v4 / v6", "Metric v4 / v6"),
                    format!("{} / {}", a.metric4, a.metric6),
                ),
                (
                    "RX / TX",
                    format!("{} / {}", run::speed(a.speed), run::speed(a.tx_speed)),
                ),
                (t("Obserwacja", "Observed"), iso(a.at)),
            ] {
                key_value(ui, k, &v);
            }
            hint(ui, "GetAdaptersAddresses   /   GetIfTable2");
            if !a.addresses_ok {
                message(
                    ui,
                    Tone::Note,
                    t(
                        "Brak pełnego odczytu adresacji.",
                        "Address information is incomplete.",
                    ),
                );
            }
            false
        }))
    }
}
