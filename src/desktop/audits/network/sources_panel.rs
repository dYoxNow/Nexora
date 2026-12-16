//! Imported observation points stay separate even when their clocks overlap.
use super::*;
impl App {
    pub(super) fn zone_matrix(&mut self, ui: &mut Ui, p: &Project) {
        let idx = self.idx.clone();
        let t = self.tr();
        let c = colors(ui);
        ui.horizontal_wrapped(|ui| {
            let st = &mut self.audits.network;
            let b = search(
                ui,
                &mut st.matrix_search,
                t("Domena, strefy, protokół", "Domain, zones or protocol"),
                ui.available_width().min(380.),
            );
            if std::mem::take(&mut self.audits.focus) {
                b.request_focus()
            }
            if small(ui, I::Layers, t("Otwórz przepływy", "Open flows")).clicked() {
                st.tab = 3;
                st.flows = 0;
            }
            if small(ui, I::Export, t("Eksport przepływów", "Export flows")).clicked() {
                self.export_rows("flow", idx.ids("flow").to_vec());
            }
        });
        let query = self.audits.network.matrix_search.to_lowercase();
        let matches = idx
            .matrix
            .iter()
            .filter(|((d, a, b, proto), _)| {
                query.is_empty()
                    || format!("{d} {a} {b} {proto}")
                        .to_lowercase()
                        .contains(query.trim())
            })
            .collect::<Vec<_>>();
        hint(
            ui,
            t(
                "Wybierz kierunek, by otworzyć obserwacje. „?” oznacza nieustaloną strefę. Sumy obejmują wszystkie okna i mogą zawierać kopie tej samej komunikacji. Brak licznika nie dodaje wartości.",
                "Select a direction to open its observations. “?” indicates an unknown zone. Totals include all windows and can contain duplicates. Missing counters do not contribute.",
            ),
        );
        if matches.is_empty() {
            message(
                ui,
                Tone::Neutral,
                t("Brak pasujących przepływów.", "No matching flows."),
            );
            return;
        }
        let h = (ui.ctx().content_rect().height() - 398.).max(176.);
        ScrollArea::vertical()
            .id_salt("matrix")
            .max_height(h)
            .auto_shrink([false, true])
            .show_rows(ui, 54., matches.len(), |ui, range| {
                for i in range {
                    let ((d, a, b, proto), (n, obs, bytes)) = matches[i];
                    let line = format!("{a}   →   {b}    /    {proto}");
                    let res = row(ui, 54., &line, false);
                    let xy = res.rect.left_center() + vec2(12., -10.);
                    let w = res.rect.width() - 24.;
                    text(ui.painter(), xy, &line, bold(14.5), c.ink, w * 0.68);
                    text(
                        ui.painter(),
                        xy + vec2(w * 0.69, 0.),
                        d,
                        font(13.5),
                        c.accent,
                        w * 0.31,
                    );
                    let details = format!(
                        "{n}  {}    /    {obs}  {}    /    {bytes} B",
                        t("wierszy", "rows"),
                        t("obserwacji", "observations")
                    );
                    text(
                        ui.painter(),
                        xy + vec2(0., 21.),
                        &details,
                        font(13.),
                        c.dim,
                        w,
                    );
                    if res
                        .on_hover_text(format!("{line}\n{d}\n{details}"))
                        .clicked()
                    {
                        let zone = |s: &str, target: &str| {
                            if s.is_empty() {
                                target == "?"
                            } else {
                                s == target
                            }
                        };
                        let ids = p
                            .data
                            .rows("flow")
                            .filter(|r| {
                                &r.domain == d
                                    && r.get("protocol") == proto
                                    && zone(r.get("zone_a"), a)
                                    && zone(r.get("zone_b"), b)
                            })
                            .map(|r| r.id)
                            .collect();
                        self.list(&line, ids)
                    }
                }
            });
    }
    pub(super) fn imported_services(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        let idx = self.idx.clone();
        let c = colors(ui);
        ui.horizontal_wrapped(|ui| {
            let b = search(
                ui,
                &mut self.audits.network.service_search,
                t(
                    "Adres, usługa, port, wersja lub stan",
                    "Address, service, port, version or state",
                ),
                ui.available_width().min(355.),
            );
            if std::mem::take(&mut self.audits.focus) {
                b.request_focus()
            }
            if small(ui, I::Sheet, t("Rejestr usług", "Service register")).clicked() {
                self.inventory_scope("service_port", 0)
            }
            if small(ui, I::Desktop, t("Gniazda Windows", "Windows sockets")).clicked() {
                self.audits.network.tab = 1;
                self.audits.network.kind = 3;
            }
        });
        let query = self.audits.network.service_search.to_lowercase();
        let words = query.split_whitespace().collect::<Vec<_>>();
        let matches = idx
            .ports
            .iter()
            .filter(|(sid, hi, _, v)| {
                words
                    .iter()
                    .all(|w| v.contains(w) || idx.hosts_index[&(*sid, *hi)].contains(w))
            })
            .collect::<Vec<_>>();
        hint(
            ui,
            format!(
                "{} / {}    •    {}",
                matches.len(),
                idx.services,
                t(
                    "Stany z XML. Brak wpisu nie przesądza o zamknięciu portu. Wersja i nazwa usługi wymagają weryfikacji.",
                    "States from XML. An omitted port has no inferred state. Verify service names and versions."
                )
            ),
        );
        if matches.is_empty() {
            message(
                ui,
                Tone::Neutral,
                t(
                    "Brak usług spełniających kryteria.",
                    "No services match these criteria.",
                ),
            );
            return;
        }
        let h = (ui.ctx().content_rect().height() - 378.).max(176.);
        ScrollArea::vertical()
            .id_salt("services")
            .max_height(h)
            .auto_shrink([false, true])
            .show_rows(ui, 54., matches.len(), |ui, range| {
                for i in range {
                    let &(sid, hi, pi, _) = matches[i];
                    let source = &p.data.sources[&sid];
                    let host = &source.hosts[hi];
                    let port = &host.ports[pi];
                    let endpoint = join(&[
                        &host.ips().join(", "),
                        &host.names.join(", "),
                        &host.of("mac").join(", "),
                    ]);
                    let title = format!(
                        "{} / {}     {}   {}  {}",
                        port.protocol, port.number, port.service, port.product, port.version
                    );
                    let b = row(ui, 54., &title, false);
                    let xy = b.rect.left_center() + vec2(11., -10.);
                    let w = b.rect.width() - 23.;
                    text(ui.painter(), xy, &title, bold(14.), c.ink, w * 0.65);
                    text(
                        ui.painter(),
                        xy + vec2(w * 0.67, 0.),
                        &port.state,
                        bold(13.5),
                        c.accent,
                        w * 0.33,
                    );
                    text(
                        ui.painter(),
                        xy + vec2(0., 21.),
                        &join(&[&source.domain, &endpoint, &source.name]),
                        font(13.),
                        c.dim,
                        w,
                    );
                    if b.on_hover_text(format!("{title}\n{endpoint}\n{}", port.state))
                        .clicked()
                    {
                        let en = self.en();
                        self.drawer(Layer::new(
                            t("Usługa z XML", "Service from XML"),
                            477.,
                            move |app, ui| {
                                let p = app.data();
                                let Some(s) = p.data.sources.get(&sid) else {
                                    return true;
                                };
                                let Some(h) = s.hosts.get(hi) else {
                                    return true;
                                };
                                let Some(port) = h.ports.get(pi) else {
                                    return true;
                                };
                                ui.horizontal_wrapped(|ui| {
                                    badge(
                                        ui,
                                        if s.complete { Tone::Blue } else { Tone::Note },
                                        if s.complete {
                                            t("Pełny XML", "Complete XML")
                                        } else {
                                            t("Częściowy XML", "Partial XML")
                                        },
                                    );
                                    if link(ui, &s.name).clicked() {
                                        app.inspect(sid)
                                    }
                                });
                                key_value(ui, t("Domena", "Domain"), &s.domain);
                                key_value(ui, t("Czas", "Time"), &iso(h.at));
                                if p.data.assets.contains_key(&h.id)
                                    && link(ui, p.data.assets[&h.id].name()).clicked()
                                {
                                    app.inspect(h.id)
                                }
                                key_value(ui, t("Stan hosta", "Host state"), &h.status);
                                key_value(ui, t("Nazwy", "Names"), &h.names.join(", "));
                                for (k, v) in &h.addresses {
                                    key_value(ui, k, v);
                                }
                                inspect::port_card(ui, port, en);
                                false
                            },
                        ))
                    }
                }
            });
    }
}
impl App {
    pub(super) fn flow_health(&mut self, ui: &mut Ui, p: &Project) {
        let t = self.tr();
        subtabs(
            ui,
            &mut self.audits.network.flows,
            &[
                t("Przepływy", "Flows"),
                t("Dozwolone relacje", "Allowed traffic"),
                t("Odchylenia", "Deviations"),
                "ARP / NDP",
                "LLDP",
            ],
        );
        let (section, key, group) = [
            ("flow", "flow", ""),
            ("allowed", "allowed", ""),
            ("finding", "flow_checks", "traffic"),
            ("arp", "arp", ""),
            ("lldp", "lldp", ""),
        ][self.audits.network.flows];
        hint(
            ui,
            match section {
                "flow" => t(
                    "Kierunek, porty, czas, wolumen i przerwy dotyczą jednego okna obserwacji. Sygnatura protokołu to wskazówka.",
                    "Direction, ports, time, volume and gaps apply to one observation window. Protocol signatures are indicators.",
                ),
                "allowed" => t(
                    "Przy ocenie liczą się zatwierdzone relacje we właściwej domenie, kierunku i okresie ważności.",
                    "Assessment uses approved relationships in the applicable domain, direction and validity period.",
                ),
                "finding" => t(
                    "Wynik ostatniej analizy. Po zmianie zasad uruchom audyt, by przeliczyć odchylenia.",
                    "Latest analysis. Run an audit after policy changes to update deviations.",
                ),
                "lldp" => t(
                    "Osobno oceniaj oba kierunki, identyfikatory portów oraz czas życia informacji.",
                    "Verify both directions, port identifiers and time to live.",
                ),
                _ => t(
                    "Informacje o sąsiedztwie wymagają kontekstu karty i domeny.",
                    "Neighbor observations require interface and domain context.",
                ),
            },
        );
        self.records_panel(ui, p, section, key, group);
    }
}
