use super::*;

fn sample_name(r: &Record) -> String {
    join(&[&r.domain, r.get("interface_id"), r.get("name"), &iso(r.at)])
}
fn flow_chart(ui: &mut Ui, rows: &[(u64, [u64; 4])], kind: usize, en: bool) {
    let t = language(en);
    let c = colors(ui);
    let Some(&(first, _)) = rows.first() else {
        hint(
            ui,
            t(
                "Brak przedziałów ze znacznikiem czasu.",
                "No timestamped intervals.",
            ),
        );
        return;
    };
    let last = rows.last().unwrap().0;
    let peak = rows
        .iter()
        .map(|(_, r)| r[kind])
        .max()
        .unwrap_or_default()
        .max(1);
    let (area, res) = ui.allocate_exact_size(vec2(ui.available_width(), 147.), Sense::hover());
    let f = Rect::from_min_max(area.min + vec2(84., 18.), area.max - vec2(32., 28.));
    if f.width() < 54. {
        return;
    }
    let pen = ui.painter_at(area);
    pen.rect_filled(area, 9, c.bg);
    for l in 0..=2 {
        let y = f.bottom() - l as f32 * f.height() / 2.;
        pen.hline(f.x_range(), y, Stroke::new(1.0_f32, c.line));
        if l != 1 || peak % 2 == 0 {
            text(
                &pen,
                pos2(area.left() + 7., y),
                &format!("{:.0}", l as f64 * peak as f64 / 2.),
                font(11.5),
                c.dim,
                74.,
            );
        }
    }
    let span = last.saturating_sub(first) as f64 + 1.;
    let dx = (f.width() as f64 / span) as f32;
    let x = |ts: u64| f.left() + ((ts.saturating_sub(first) as f64 + 0.5) * dx as f64) as f32;
    let mut px = None;
    let mut max_count = 0;
    // Keep the maximum per visible column and never join missing observations.
    let draw = |column: u32, y: u64| {
        let center = f.left() + column as f32;
        let h = (f.height() * y as f32 / peak.max(1) as f32).max(1.);
        let w = (dx * 0.8).clamp(1.1, 19.);
        pen.rect_filled(
            Rect::from_center_size(pos2(center, f.bottom() - h / 2.), vec2(w, h)),
            1,
            if y > 0 { c.accent } else { c.dim },
        );
    };
    for &(sec, counts) in rows {
        let col = (x(sec) - f.left()).round() as u32;
        if let Some(prev) = px
            && prev != col
        {
            draw(prev, max_count);
            max_count = 0;
        }
        max_count = max_count.max(counts[kind]);
        px = Some(col);
    }
    if let Some(col) = px {
        draw(col, max_count)
    }
    let steps = ((f.width() / 150.) as u64).clamp(1, 6).min(last - first);
    for i in 0..=steps {
        let delta = ((last - first) as u128 * i as u128 / steps.max(1) as u128) as u64;
        let at = x(first + delta);
        text(
            &pen,
            pos2((at - 18.).min(area.right() - 58.), area.bottom() - 14.),
            &format!("+{delta} s"),
            font(11.5),
            c.dim,
            82.,
        );
    }
    if let Some(pos) = res.hover_pos()
        && f.contains(pos)
    {
        let s = first
            .saturating_add(((pos.x - f.left()) as f64 * span / f.width() as f64) as u64)
            .min(last);
        pen.vline(x(s), f.y_range(), Stroke::new(1.0_f32, c.strong));
        let details = match rows.binary_search_by_key(&s, |r| r.0) {
            Ok(i) => {
                let [n, b, bb, mm] = rows[i].1;
                format!(
                    "{}  {n}   /   {b} B\nBroadcast   {bb}\nMulticast   {mm}",
                    t("Ramki", "Frames")
                )
            }
            Err(_) => t(
                "Brak obserwacji w tej sekundzie.",
                "No observations for this second.",
            )
            .to_owned(),
        };
        res.on_hover_text(format!("+{} s\n{details}", s - first));
    }
}
impl App {
    pub(super) fn captures(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let en = self.en();
        let idx = self.idx.clone();
        let c = colors(ui);
        let ids = idx.ids("capture");
        if ids.is_empty() {
            message(
                ui,
                Tone::Neutral,
                t(
                    "Brak próbek nagłówków. Możesz dołączyć istniejący PCAP lub PCAPNG i wybrać interfejs. Liczniki Windows nie rozróżniają protokołów.",
                    "No header samples. Import a PCAP or PCAPNG file and select an interface. Windows counters do not distinguish protocols.",
                ),
            );
            if btn(ui, I::Import, t("Importuj próbkę", "Import sample")).clicked() {
                self.import_files(Vec::new(), Some("capture"), None)
            }
            return;
        }
        let st = &mut self.audits.network;
        st.capture = st.capture.min(ids.len() - 1);
        let name = t("Sekcja i interfejs", "Section and interface");
        let title = sample_name(&p.data.records[&ids[st.capture]]);
        let b = egui::ComboBox::from_id_salt(name)
            .width(ui.available_width().min(630.) - 10.)
            .truncate()
            .selected_text(&title)
            .show_ui(ui, |ui| {
                for (i, id) in ids.iter().enumerate() {
                    forms::select(
                        ui,
                        name,
                        &mut st.capture,
                        i,
                        &sample_name(&p.data.records[id]),
                    );
                }
            })
            .response;
        control(&b, name);
        b.on_hover_text(title);
        let r = &p.data.records[&ids[st.capture]];
        let count = integer(r, "count");
        let duration = integer(r, "duration_ms");
        let ethernet = r.get("link_type") == "1";
        let win = r.get("window");
        let share = |k: &str| {
            let n = integer(r, k);
            if count == 0 || !ethernet || n > count {
                "—".to_owned()
            } else {
                format!("{n}  ({:.1}%)", 100. * n as f64 / count as f64)
            }
        };
        ui.horizontal_wrapped(|ui| {
            badge(
                ui,
                Tone::Blue,
                t(
                    "Ruch widoczny dla tej karty",
                    "Traffic visible to this interface",
                ),
            );
            hint(ui, r.get("quality"));
            if small(ui, I::Eye, t("Metadane źródła", "Source metadata")).clicked() {
                self.inspect(r.id)
            }
        });
        let nd = t("brak danych", "unavailable");
        let keys = [
            (t("Ramki", "Frames"), count.to_string()),
            (
                t("Rozmiar na łączu", "Wire length"),
                format!("{} B", r.get("volume")),
            ),
            (
                t("Czas", "Elapsed"),
                format!("{:.3} s", duration as f64 / 1000.),
            ),
            ("Broadcast", share("broadcast")),
            ("Multicast", share("multicast")),
            (
                t("Straty rejestratora", "Recorder drops"),
                if r.get("recorder_drops").is_empty() {
                    nd
                } else {
                    r.get("recorder_drops")
                }
                .to_owned(),
            ),
        ];
        let n = if ui.available_width() > 955. {
            6
        } else if ui.available_width() > 440. {
            3
        } else {
            2
        };
        for group in keys.chunks(n) {
            ui.columns(n, |cols| {
                for (col, (key, v)) in cols.iter_mut().zip(group) {
                    col.spacing_mut().item_spacing.y = 2.;
                    hint(col, *key);
                    label(col, v, 15.5, true, c.ink);
                }
            });
        }
        if let Some(rows) = idx.series.get(win) {
            ui.horizontal_wrapped(|ui| {
                for (i, title) in [
                    t("Ramki/s", "Frames/s"),
                    "B/s",
                    "Broadcast/s",
                    "Multicast/s",
                ]
                .into_iter()
                .enumerate()
                {
                    if chip(ui, self.audits.network.unit == i, I::Trend, title).clicked() {
                        self.audits.network.unit = i
                    }
                }
                hint(
                    ui,
                    t(
                        "Maksimum na kolumnę obrazu. Odstępy bez danych są puste.",
                        "Maximum per screen column. Blank gaps have no data.",
                    ),
                );
            });
            flow_chart(ui, rows, self.audits.network.unit, en);
        } else {
            hint(
                ui,
                t(
                    "Brak danych czasowych dla tej próbki.",
                    "No timing data in this sample.",
                ),
            );
        }
        let pair = |a: &str, b: &str| format!("{} / {}", r.get(a), r.get(b));
        let fields = [
            (
                t("ARP • pytania / odpowiedzi", "ARP • queries / replies"),
                pair("arp_query", "arp_reply"),
            ),
            ("IPv6 • NS / NA", pair("ns", "na")),
            (
                t("DNS • pytania / odpowiedzi", "DNS • queries / replies"),
                pair("dns_query", "dns_reply"),
            ),
            (
                t("DNS • błędy", "DNS • errors"),
                r.get("dns_error").to_string(),
            ),
            ("TCP • RST / repeat", pair("rst", "repeat")),
            ("LLDP", r.get("lldp").to_string()),
            (
                t("Skrócone / błędne", "Truncated / invalid"),
                pair("short", "invalid"),
            ),
            (
                t("Brak czasu / nieobsługiwane", "Undated / unsupported"),
                pair("undated", "unsupported"),
            ),
            (
                "VLAN",
                if r.get("vlan").is_empty() {
                    "—"
                } else {
                    r.get("vlan")
                }
                .to_owned(),
            ),
        ];
        let n = if ui.available_width() > 1080. {
            3
        } else if ui.available_width() > 610. {
            2
        } else {
            1
        };
        for part in fields.chunks(n) {
            ui.columns(n, |cols| {
                for (col, (k, v)) in cols.iter_mut().zip(part) {
                    key_value(col, k, v);
                }
            });
        }
        ui.horizontal_wrapped(|ui| {
            for (section, title) in [
                ("flow", t("Przepływy próbki", "Sample flows")),
                ("arp", "ARP / NDP"),
                ("lldp", "LLDP"),
            ] {
                if small(ui, I::Layers, title).clicked() {
                    self.list(
                        title,
                        p.data
                            .rows(section)
                            .filter(|r| r.get("window") == win && !win.is_empty())
                            .map(|r| r.id)
                            .collect(),
                    )
                }
            }
            if small(ui, I::Trend, t("Wnioski O&M", "O&M findings")).clicked() {
                self.insights()
            }
        });
        message(
            ui,
            if duration < 60_000 || integer(r, "short") > 0 || integer(r, "invalid") > 0 {
                Tone::Note
            } else {
                Tone::Neutral
            },
            t(
                "Liczby dotyczą odczytanych nagłówków. Offload, wycinek czasu i widoczność jednego kierunku ograniczają ocenę. Powtórzenie TCP wymaga weryfikacji. Brak ramki lub odpowiedzi w próbce nie dowodzi awarii.",
                "Counts apply to decoded headers. Offload, a short window and one-sided visibility limit interpretation. Verify repeated TCP segments. A missing frame or reply is inconclusive.",
            ),
        );
    }
}
