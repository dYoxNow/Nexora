use super::*;
use crate::{
    classify::index,
    correlate::warnings,
    diff::values,
    domain::local,
    model::ObservationKey::{self, *},
    topology::offline::{confidence, relation},
};
use std::net::IpAddr;

pub(super) struct Row {
    pub h: Host,
    pub address: Option<IpAddr>,
    pub fields: [String; 10],
    pub search: String,
    export: Vec<String>,
    pub scope: String,
    pub tooltip: String,
}
pub(super) fn rows(r: &Review, d: &Changes) -> Vec<Row> {
    let lookup = index(&r.scan);
    let alerts = warnings(&r.scan);
    let mut groups = BTreeMap::new();
    for g in Map::from_review(r).groups {
        for id in g.hosts {
            groups.insert(id, g.subnet.clone());
        }
    }
    let mut result = Vec::new();
    for h in &r.hosts {
        let e = &lookup[&h.id];
        let ips = e
            .values(Ip)
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect::<BTreeSet<_>>();
        let mut ip = ips.first().map(ToString::to_string).unwrap_or_default();
        if ips.len() > 1 {
            ip.push_str(&format!(" +{}", ips.len() - 1));
        }
        let mut status = d.status(h.id).to_string();
        if d.possible.contains_key(&h.id) {
            status.push_str(" · możliwa wymiana");
        }
        let mut flags = alerts[&h.id].join(", ");
        if !flags.is_empty() {
            if !status.is_empty() {
                status.push_str(" · ");
            }
            status.push_str(&flags);
        }
        let name = if h.label.is_empty() {
            values(e, Name)
        } else {
            h.label.clone()
        };
        let ports = e
            .services
            .iter()
            .filter(|s| s.state == crate::model::PortState::Open)
            .map(|s| format!("{} {}", s.port, s.name))
            .collect::<Vec<_>>();
        let mut services = ports
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(" · ");
        if ports.len() > 2 {
            services.push_str(&format!(" +{}", ports.len() - 2));
        }
        let time = local(h.last_seen);
        let last = if time.get(..10) == local(crate::domain::now()).get(..10) {
            time.get(11..16)
        } else {
            time.get(..10)
        }
        .unwrap_or("—")
        .to_string();
        let fields = [
            status,
            ip,
            values(e, Mac),
            shown(h, e, Vendor),
            h.class.label_pl().to_owned(),
            name,
            services,
            shown(h, e, Model),
            last,
            shown(h, e, Firmware),
        ];
        let source = if h.label.is_empty() {
            e.observations
                .iter()
                .find(|o| o.key == Name)
                .map(|o| source_label(o.source).to_owned())
                .unwrap_or_default()
        } else {
            "Opis ręczny".into()
        };
        let search = format!(
            "{} {} {}",
            fields.join(" "),
            values(e, Ip),
            e.services
                .iter()
                .map(|s| format!("{} {} {}", s.proto, s.port, s.name))
                .collect::<Vec<_>>()
                .join(" ")
        )
        .to_lowercase();
        flags.push_str(&format!(
            "\n{} · {}\n{} · {}\n{}\n{}",
            values(e, Ip),
            fields[2],
            fields[5],
            source,
            fields[3],
            fields[0]
        ));
        let export = vec![
            local(r.scan.started),
            fields[0].clone(),
            values(e, Ip),
            fields[2].clone(),
            fields[3].clone(),
            fields[5].clone(),
            ports.join(" · "),
            shown(h, e, Model),
            shown(h, e, Firmware),
            h.role.clone(),
            h.location.clone(),
            h.note.replace(['\r', '\n'], " "),
            time,
        ];
        result.push(Row {
            export,
            h: h.clone(),
            address: ips.first().copied(),
            fields,
            scope: groups[&h.id].clone(),
            search,
            tooltip: flags.trim().into(),
        });
    }
    result
}

pub(super) fn source_label(s: crate::model::Source) -> &'static str {
    use crate::model::Source as S;
    match s {
        S::Windows => "tablica ARP Windows",
        S::Arp => "ARP",
        S::Icmp => "ICMP",
        S::Tcp => "TCP",
        S::Snmp => "SNMP",
        S::Lldp => "LLDP",
        S::Cdp => "CDP",
        S::Dhcp => "DHCP",
        S::Mdns => "mDNS",
        S::Ssdp => "SSDP",
        S::Netbios => "NetBIOS",
        S::Http => "HTTP",
        S::Onvif => "ONVIF",
        S::Capture => "zapis ruchu",
        S::Table => "tabela z przełącznika",
        S::LegacyXml => "import 1.x",
        S::LegacyAsset => "rejestr 1.x",
        S::Oui => "rejestr IEEE",
        #[allow(unreachable_patterns)]
        _ => "inne",
    }
}

const COLUMNS: [(&str, f32); 10] = [
    ("Zmiana", 104.),
    ("IP", 128.),
    ("MAC", 146.),
    ("Producent", 140.),
    ("Klasa", 88.),
    ("Nazwa", 130.),
    ("Usługi", 170.),
    ("Model", 120.),
    ("Widziany", 84.),
    ("Firmware", 100.),
];

/// Kolumny dobierane według ważności i dostępnej szerokości; nadmiar trafia do kolumny „Nazwa”.
fn columns(width: f32, changes: bool) -> Vec<(usize, f32)> {
    let mut order = vec![1, 5, 6, 3, 2];
    if changes {
        order.insert(2, 0);
    }
    order.extend([7, 9, 8]);
    let mut chosen = Vec::new();
    let mut left = width;
    for i in order {
        if COLUMNS[i].1 <= left || chosen.len() < 3 {
            chosen.push(i);
            left -= COLUMNS[i].1;
        }
    }
    // Kolejność na ekranie: „Model” i „Firmware” obok siebie, „Widziany” na końcu.
    const SHOWN: [usize; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 9, 8];
    chosen.sort_unstable_by_key(|i| SHOWN.iter().position(|s| s == i));
    let mut cols: Vec<(usize, f32)> = chosen.into_iter().map(|i| (i, COLUMNS[i].1)).collect();
    let extra = left.max(0.);
    if let Some(name) = cols.iter_mut().find(|c| c.0 == 5) {
        name.1 += extra * 0.6;
    }
    if let Some(services) = cols.iter_mut().find(|c| c.0 == 6) {
        services.1 += extra * 0.4;
    } else if let Some(name) = cols.iter_mut().find(|c| c.0 == 5) {
        name.1 += extra * 0.4;
    }
    cols
}

/// Wartość do pokazania: ręczna, jeśli ją wpisano, w przeciwnym razie wykryta.
pub(super) fn shown(h: &Host, e: &crate::classify::Evidence<'_>, key: ObservationKey) -> String {
    h.manual(key)
        .map(str::to_owned)
        .unwrap_or_else(|| values(e, key))
}

/// Jedna linia na rodzaj danych: wszystkie źródła razem i najnowszy czas.
pub(super) fn provenance(
    scan: &crate::model::Scan,
    id: Uuid,
) -> Vec<(crate::model::ObservationKey, Vec<&'static str>, i64)> {
    let mut out: Vec<(crate::model::ObservationKey, Vec<&'static str>, i64)> = Vec::new();
    for o in scan.observations.iter().filter(|o| o.host_id == id) {
        let label = source_label(o.source);
        match out.iter_mut().find(|(k, _, _)| *k == o.key) {
            Some((_, sources, at)) => {
                if !sources.contains(&label) {
                    sources.push(label);
                }
                *at = (*at).max(o.at);
            }
            None => out.push((o.key, vec![label], o.at)),
        }
    }
    out
}

/// Podsieci hosta znane z pewnego źródła, z opisem pochodzenia.
pub(super) fn located(
    e: &crate::classify::Evidence<'_>,
    r: &Review,
    cards: &[crate::domain::Adapter],
) -> Vec<(ipnet::IpNet, &'static str)> {
    let ips = e
        .values(crate::model::ObservationKey::Ip)
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect::<BTreeSet<_>>();
    let mut out = Vec::new();
    for net in e
        .values(crate::model::ObservationKey::Prefix)
        .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
    {
        if ips.iter().any(|ip| net.contains(ip)) && !out.iter().any(|(n, _)| *n == net) {
            out.push((net, "maska z urządzenia lub tablic"));
        }
    }
    if out.is_empty()
        && let Some(card) = cards.iter().find(|c| c.guid == r.scan.iface_guid)
    {
        for net in crate::scan::plan::card_prefixes(card) {
            let net = ipnet::IpNet::V4(net.trunc());
            if ips.iter().any(|ip| net.contains(ip)) {
                out.push((net, "podsieć karty skanującej"));
            }
        }
    }
    out
}

fn cell(ui: &Ui, rect: egui::Rect, text: &str, font: FontId, color: C) {
    let p = ui
        .painter()
        .with_clip_rect(rect.shrink2(vec2(4., 0.)).intersect(ui.clip_rect()));
    p.text(
        rect.left_center() + vec2(10., 0.),
        egui::Align2::LEFT_CENTER,
        text,
        font,
        color,
    );
}

impl App {
    fn visible(&self) -> Vec<usize> {
        let q = self.query.to_lowercase();
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.search.contains(q.trim()))
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    }

    pub(super) fn csv(&mut self) -> Result<()> {
        let header = [
            "Przegląd",
            "Zmiana",
            "IP",
            "MAC",
            "Producent",
            "Nazwa",
            "Usługi",
            "Model",
            "Firmware",
            "Rola",
            "Lokalizacja",
            "Notatka",
            "Ostatnio widziany",
        ]
        .map(str::to_string)
        .to_vec();
        let bytes = reports::offline::encode(
            std::iter::once(header).chain(
                self.visible()
                    .into_iter()
                    .map(|i| self.rows[i].export.clone()),
            ),
        )?;
        let name = self.export_name("Hosts");
        self.export(&name, "csv", &bytes)
    }

    /// Widok „Sieć”: lista hostów połączona z podsieciami (L3) i połączeniami przełączników (L2).
    pub(super) fn network(&mut self, ui: &mut Ui) {
        let p = self.p;
        let width = ui.available_width();
        let side = width >= 1060. && self.view == View::L2;
        let l2 = !self.map.links.is_empty();
        if !l2 {
            self.view = View::L3;
        }
        ui.horizontal(|ui| {
            ui.label(Text::new("Sieć").font(bold(24.)));
            ui.add_space(6.);
            let r = &self.project.reviews[self.current];
            ui.add(
                egui::Label::new(
                    Text::new(format!(
                        "przegląd {}  ·  {}",
                        local(r.scan.started),
                        r.scan.profile
                    ))
                    .color(p.muted),
                )
                .truncate(),
            );
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                let saved = self.can_export();
                if self.view == View::L3
                    && ui
                        .add_enabled(saved, ghost(&p, "Eksport CSV"))
                        .on_hover_text("Ctrl+E · tylko widoczne wiersze")
                        .on_disabled_hover_text("Najpierw zapisz projekt na dysku (Ctrl+S).")
                        .clicked()
                {
                    self.action(Self::csv);
                }
                if l2 {
                    let mut view = self.view;
                    theme::segmented(
                        &p,
                        ui,
                        &mut view,
                        &[(View::L3, "Lista hostów"), (View::L2, "Połączenia L2")],
                        280.,
                    );
                    self.view = view;
                }
            });
        });
        ui.add_space(10.);
        if self.view == View::L3 {
            self.filters(ui);
            ui.add_space(10.);
        }
        let area = ui.available_rect_before_wrap();
        if side {
            let sidebar = (width * 0.24).clamp(240., 320.);
            let left = egui::Rect::from_min_size(area.min, vec2(sidebar, area.height()));
            let right = egui::Rect::from_min_max(
                egui::pos2(area.left() + sidebar + 12., area.top()),
                area.max,
            );
            ui.scope_builder(egui::UiBuilder::new().max_rect(left), |ui| {
                self.relations(ui, sidebar, area.height());
            });
            ui.scope_builder(egui::UiBuilder::new().max_rect(right), |ui| {
                self.l2(ui);
            });
            ui.allocate_rect(area, egui::Sense::hover());
        } else if self.view == View::L3 {
            self.table(ui);
        } else {
            self.l2(ui);
        }
    }

    fn filters(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(8., 8.);
            let search = Frame::new()
                .fill(p.card)
                .stroke(Stroke::new(1., p.border))
                .corner_radius(17)
                .inner_margin(Margin::symmetric(14, 3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(vec2(16., 26.), egui::Sense::hover());
                        theme::paint_icon(
                            ui.painter(),
                            theme::Icon::Search,
                            rect.center(),
                            14.,
                            p.muted,
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.query)
                                .min_size(egui::vec2(0., theme::FIELD_H))
                                .frame(Frame::NONE)
                                .margin(Margin::ZERO)
                                .align(egui::Align2::LEFT_CENTER)
                                .desired_width(260.)
                                .hint_text("Szukaj: IP, MAC, nazwa, producent, port"),
                        )
                    })
                    .inner
                })
                .inner;
            if self.focus_search {
                search.request_focus();
                self.focus_search = false;
            }
        });
    }

    fn table(&mut self, ui: &mut Ui) {
        let p = self.p;
        let visible = self.visible();
        let avail = ui.available_width();
        let width = avail.max(420.);
        let cols = columns(width - 16., self.previous.is_some());
        let entries: Vec<(usize, bool)> = visible.into_iter().map(|i| (i, false)).collect();
        card(&p).inner_margin(Margin::same(0)).show(ui, |ui| {
            ui.set_width(avail - 2.);
            ScrollArea::horizontal().id_salt("hscroll").show(ui, |ui| {
                ui.set_min_width(width);
                let (head, _) = ui.allocate_exact_size(vec2(width, 40.), egui::Sense::hover());
                ui.painter().rect_filled(
                    head,
                    egui::CornerRadius {
                        nw: 14,
                        ne: 14,
                        sw: 0,
                        se: 0,
                    },
                    p.raised,
                );
                let mut x = head.left() + 8.;
                for &(k, w) in &cols {
                    let rect = egui::Rect::from_min_size(egui::pos2(x, head.top()), vec2(w, 40.));
                    let mut title = COLUMNS[k].0.to_uppercase();
                    if k == 1 {
                        title.push_str(if self.descending { "  ↓" } else { "  ↑" });
                        if ui
                            .interact(rect, ui.scope_id().with("sort"), egui::Sense::click())
                            .clicked()
                        {
                            self.rows.reverse();
                            self.descending = !self.descending;
                        }
                    }
                    cell(ui, rect, &title, bold(11.5), p.muted);
                    x += w;
                }
                ui.spacing_mut().item_spacing.y = 0.;
                let height = (ui.available_height() - 4.).max(200.);
                ScrollArea::vertical()
                    .id_salt("rows")
                    .max_height(height)
                    .auto_shrink([false, false])
                    .show_rows(ui, 38., entries.len(), |ui, range| {
                        for n in range {
                            let (i, group) = entries[n];
                            let row = &self.rows[i];
                            let (rect, response) =
                                ui.allocate_exact_size(vec2(width, 38.), egui::Sense::click());
                            if group {
                                ui.painter()
                                    .rect_filled(rect, 0., p.accent.gamma_multiply(0.14));
                                cell(
                                    ui,
                                    rect.translate(vec2(8., 0.)),
                                    &row.scope,
                                    FontId::monospace(13.),
                                    p.accent,
                                );
                                continue;
                            }
                            let selected = self.draft.as_ref().is_some_and(|h| h.id == row.h.id);
                            if selected {
                                ui.painter()
                                    .rect_filled(rect, 0., p.accent.gamma_multiply(0.22));
                            } else if response.hovered() {
                                ui.painter().rect_filled(rect, 0., p.raised);
                            }
                            ui.painter().hline(
                                rect.x_range(),
                                rect.bottom(),
                                Stroke::new(1., p.border.gamma_multiply(0.6)),
                            );
                            let clicked = response.clicked();
                            response
                                .on_hover_text(&row.tooltip)
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            let mut x = rect.left() + 8.;
                            for &(k, w) in &cols {
                                let c = egui::Rect::from_min_size(
                                    egui::pos2(x, rect.top()),
                                    vec2(w, 38.),
                                );
                                let text = &row.fields[k];
                                match k {
                                    0 if !text.is_empty() => {
                                        let color = match text.split(" · ").next().unwrap_or("") {
                                            "Nowy" => p.good,
                                            "Zmieniony" => p.warn,
                                            "Zniknął" => p.bad,
                                            _ => p.muted,
                                        };
                                        let label: String =
                                            text.split(" · ").next().unwrap_or("").into();
                                        let g =
                                            ui.painter().layout_no_wrap(label, bold(11.5), color);
                                        let pill = egui::Rect::from_min_size(
                                            egui::pos2(c.left() + 8., c.center().y - 11.),
                                            vec2(g.size().x + 16., 22.),
                                        );
                                        ui.painter().rect_filled(
                                            pill,
                                            11.,
                                            color.gamma_multiply(0.16),
                                        );
                                        ui.painter().galley(
                                            pill.center() - g.size() / 2.,
                                            g,
                                            color,
                                        );
                                    }
                                    1 | 2 | 6 => cell(
                                        ui,
                                        c,
                                        text,
                                        FontId::monospace(12.5),
                                        if k == 6 { p.accent2 } else { p.text },
                                    ),
                                    3 => {
                                        let mut t = text.clone();
                                        if t.chars().count() > 22 {
                                            t = t.chars().take(21).collect::<String>() + "…";
                                        }
                                        cell(ui, c, &t, FontId::proportional(13.5), p.muted)
                                    }
                                    _ => cell(
                                        ui,
                                        c,
                                        text,
                                        FontId::proportional(13.5),
                                        if k == 5 { p.text } else { p.muted },
                                    ),
                                }
                                x += w;
                            }
                            if clicked {
                                self.draft = Some(row.h.clone());
                            }
                        }
                    });
                if entries.is_empty() {
                    ui.add_space(30.);
                    ui.vertical_centered(|ui| {
                        ui.label(Text::new("Brak hostów dla tego filtra.").color(p.muted));
                    });
                    ui.add_space(30.);
                }
            });
        });
    }

    pub(super) fn detail(&mut self, ui: &mut Ui) {
        let p = self.p;
        let Some(mut h) = self.draft.take() else {
            return;
        };
        let id = h.id;
        let mut close = false;
        let mut save = false;
        let mut edited = false;
        let current = &self.project.reviews[self.current];
        let (r, old) = if current.hosts.iter().any(|h| h.id == id) {
            (current, false)
        } else if let Some(i) = self.previous {
            (&self.project.reviews[i], true)
        } else {
            return;
        };
        let e = crate::classify::index(&r.scan);
        let Some(ev) = e.get(&id) else {
            return;
        };
        let title = if !h.label.is_empty() {
            h.label.clone()
        } else {
            let n = values(ev, Name);
            if n.is_empty() { values(ev, Ip) } else { n }
        };
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.;
                ui.add(egui::Label::new(Text::new(&title).font(bold(17.))).truncate());
                let vendor = shown(&h, ev, Vendor);
                ui.label(
                    Text::new(if vendor.is_empty() {
                        values(ev, Ip)
                    } else {
                        format!("{}  ·  {vendor}", values(ev, Ip))
                    })
                    .size(12.5)
                    .color(p.muted),
                );
            });
            ui.with_layout(Flow::right_to_left(Align::Min), |ui| {
                close = ui
                    .add(Button::new(Text::new("✕").size(16.).color(p.muted)).frame(false))
                    .on_hover_text("Esc")
                    .clicked();
            });
        });
        if old {
            ui.label(
                Text::new("Host nie występuje w bieżącym przeglądzie. Dane z poprzedniego.")
                    .color(p.warn),
            );
        }
        ui.add_space(8.);
        let can_full =
            !self.busy() && !self.project.locked() && self.profile != Profile::PassiveOnly;
        let minutes = 65_535 * 4 / self.profile.limits().per_second.max(1) / 60;
        let mut full = None;
        ScrollArea::vertical().id_salt(id).show(ui, |ui| {
            let section = |ui: &mut Ui, name: &str| {
                ui.add_space(10.);
                caption(&p, ui, name);
            };
            section(ui, "Identyfikacja");
            egui::Grid::new("ident")
                .num_columns(2)
                .spacing([14., 6.])
                .show(ui, |ui| {
                    for key in [Ip, Mac, Vendor, Name, Model, Firmware, Serial, Os, Vlan] {
                        let v = shown(&h, ev, key);
                        if v.is_empty() {
                            continue;
                        }
                        let title = if h.manual(key).is_some() {
                            format!("{} (ręcznie)", key_label(key))
                        } else {
                            key_label(key).to_owned()
                        };
                        ui.label(Text::new(title).color(p.muted));
                        if matches!(key, Ip | Mac | Serial) {
                            ui.label(Text::new(v).monospace());
                        } else {
                            ui.label(v);
                        }
                        ui.end_row();
                    }
                });
            // Podsieć tylko z wiarygodnego źródła: maska zgłoszona przez urządzenie lub
            // tablice (SNMP, import), albo podsieć karty, przez którą skanowano.
            // Sam zakres skanu (np. /16) nie mówi nic o konfiguracji hosta.
            let r = &self.project.reviews[self.current];
            let nets = located(ev, r, &self.cards);
            let links = self
                .map
                .links
                .iter()
                .filter(|l| l.a_host == id || l.b_host == id)
                .collect::<Vec<_>>();
            if !nets.is_empty() || !links.is_empty() {
                section(ui, "Położenie w sieci");
            }
            for (net, how) in &nets {
                ui.horizontal(|ui| {
                    ui.label(Text::new(net.to_string()).monospace());
                    ui.label(Text::new(*how).size(12.5).color(p.muted));
                });
                for g in &self.map.groups {
                    if g.subnet == net.to_string() && g.hosts.contains(&id) {
                        for gateway in &g.gateways {
                            ui.label(
                                Text::new(format!("Brama {gateway}"))
                                    .monospace()
                                    .color(p.muted),
                            );
                        }
                    }
                }
            }
            for l in links {
                ui.label(format!("{}  ·  {}", relation(l), confidence(l.confidence)));
            }
            section(ui, "Opis");
            ui.add_enabled_ui(!self.project.locked(), |ui| {
                let found = |key| values(ev, key);
                for (title, v, hint) in [
                    ("Nazwa własna", &mut h.label, String::new()),
                    ("Rola", &mut h.role, String::new()),
                    ("Lokalizacja", &mut h.location, String::new()),
                    ("Producent", &mut h.vendor, found(Vendor)),
                    ("Model", &mut h.model, found(Model)),
                    ("Firmware", &mut h.firmware, found(Firmware)),
                ] {
                    ui.label(Text::new(title).size(12.5).color(p.muted));
                    edited |= ui
                        .add(
                            egui::TextEdit::singleline(v)
                                .min_size(egui::vec2(0., theme::FIELD_H))
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(8, 6))
                                .hint_text(if hint.is_empty() {
                                    "—".to_owned()
                                } else {
                                    format!("wykryto: {hint}")
                                }),
                        )
                        .changed();
                }
                ui.label(Text::new("Notatka").size(12.5).color(p.muted));
                edited |= ui
                    .add(
                        egui::TextEdit::multiline(&mut h.note)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY),
                    )
                    .changed();
                ui.add_space(6.);
                if !(self.autosave && self.project.db.is_some()) || self.dirty.host {
                    let label = if self.autosave && self.project.db.is_some() {
                        "Zapisz teraz"
                    } else {
                        "Zapisz opis"
                    };
                    save = ui
                        .add_enabled(self.dirty.host || self.project.db.is_none(), primary(&p, label))
                        .clicked();
                }
            });
            let mut history = false;
            for (pair, d) in self.project.reviews.windows(2).zip(&self.history) {
                if d.status(id).is_empty() {
                    continue;
                }
                if !history {
                    section(ui, "Historia");
                    history = true;
                }
                ui.label(
                    Text::new(format!(
                        "{}  ·  {}",
                        local(pair[1].scan.started),
                        d.status(id)
                    ))
                    .font(bold(13.)),
                );
                if let Some(fields) = d.changed.get(&id) {
                    for v in fields {
                        ui.label(
                            Text::new(format!("{}   {} → {}", v.field, v.before, v.after))
                                .size(12.5)
                                .color(p.muted),
                        );
                    }
                }
            }
            ui.add_space(8.);
            egui::CollapsingHeader::new(Text::new("SKĄD TO WIEMY").font(bold(11.5)).color(p.muted))
                .id_salt(("source", id))
                .default_open(false)
                .show_unindented(ui, |ui| {
            for key in [Vendor, Model, Firmware] {
                if h.manual(key).is_some() {
                    ui.label(
                        Text::new(format!("{}  ·  wpisano ręcznie", key_label(key)))
                            .size(12.5)
                            .color(p.muted),
                    );
                }
            }
            for (key, sources, at) in provenance(&r.scan, id) {
                ui.label(
                    Text::new(format!(
                        "{}  ·  {}  ·  {}",
                        key_label(key),
                        sources.join(", "),
                        local(at)
                    ))
                    .size(12.5)
                    .color(p.muted),
                );
            }
                });
            section(ui, "Usługi");
            let all: Vec<_> = r.scan.services.iter().filter(|s| s.host_id == id).collect();
            let closed = all
                .iter()
                .filter(|s| s.state == crate::model::PortState::Closed)
                .count();
            let mut services: Vec<_> = all
                .into_iter()
                .filter(|s| s.state != crate::model::PortState::Closed)
                .collect();
            services.sort_by_key(|s| {
                (
                    s.name.is_empty(),
                    s.state != crate::model::PortState::Open,
                    s.proto.clone(),
                    s.port,
                )
            });
            let known = services.iter().filter(|s| !s.name.is_empty()).count();
            if !services.is_empty() || closed > 0 {
                ui.label(
                    Text::new(format!(
                        "{known} rozpoznanych  ·  {} nierozpoznanych  ·  {closed} zamkniętych pominięto",
                        services.len() - known
                    ))
                    .size(12.5)
                    .color(p.muted),
                );
            }
            if services.is_empty() {
                ui.label(Text::new("Brak otwartych portów.").color(p.muted));
            }
            for s in services {
                Frame::new()
                    .fill(p.card)
                    .corner_radius(10)
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                Text::new(format!("{}/{}", s.port, s.proto))
                                    .monospace()
                                    .color(p.accent2),
                            );
                            let color = match s.state {
                                crate::model::PortState::Open => p.good,
                                crate::model::PortState::Closed => p.muted,
                                _ => p.warn,
                            };
                            theme::pill(ui, s.state.label_pl(), color, color.gamma_multiply(0.15));
                        });
                        ui.label(if s.name.is_empty() {
                            "Otwarty port, usługa nieustalona"
                        } else {
                            &s.name
                        });
                        if !s.banner.is_empty() {
                            ui.label(Text::new(&s.banner).size(12.).monospace().color(p.muted));
                        }
                    });
                ui.add_space(4.);
            }
            if let Some(ip) = values(ev, Ip)
                .split(", ")
                .next()
                .and_then(|v| v.parse::<std::net::IpAddr>().ok())
                && !old
            {
                ui.add_space(4.);
                if ui
                    .add_enabled(
                        can_full,
                        theme::ghost(&p, &format!("Pełny skan TCP 1–65535 · ok. {minutes} min")),
                    )
                    .on_hover_text(
                        "Sprawdza wszystkie porty TCP tylko tego hosta, w wybranym profilu.",
                    )
                    .clicked()
                {
                    full = Some(ip);
                }
            }
            ui.add_space(12.);
        });
        if edited {
            self.host_edits.insert(h.id, h.clone());
            self.touch(|d| d.host = true);
        }
        if save {
            self.action(Self::save_host_edits);
        }
        if !close {
            self.draft = Some(h);
        }
        if let Some(ip) = full {
            self.full_tcp = Some(ip);
            self.action(|s| {
                s.start_scan()?;
                s.page = 0;
                Ok(())
            });
        }
    }
}

fn key_label(key: ObservationKey) -> &'static str {
    match key {
        Ip => "IP",
        Mac => "MAC",
        Name => "Nazwa",
        Vendor => "Producent",
        Model => "Model",
        Firmware => "Firmware",
        Serial => "Numer seryjny",
        Os => "System",
        Vlan => "VLAN",
        Gateway => "Brama",
        Prefix => "Podsieć",
        RoutedVia => "Za bramą",
        Segment => "Segment",
        Protocol => "Protokół",
        Egress => "Wyjście",
    }
}
