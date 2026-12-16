use super::*;
use crate::vpn;
use std::net::IpAddr;

fn note(ui: &mut Ui, msg: &str) {
    let r = hint(ui, msg);
    control(&r, msg);
}
fn family(ui: &mut Ui, a: &Adapter, local: &Local, v6: bool, en: bool) {
    let prefix = if v6 { "IPv6" } else { "IPv4" };
    let coverage = vpn::coverage(a, &local.routes, v6);
    let status = coverage.summary(en);
    ui.horizontal_wrapped(|ui| {
        badge(
            ui,
            if coverage.unicast {
                Tone::Blue
            } else {
                Tone::Neutral
            },
            prefix,
        );
        note(ui, &status);
    });
}
fn match_paths(ui: &mut Ui, local: &Local, sel: Option<&str>, dest: &str, en: bool) {
    let t = language(en);
    let value = dest.trim();
    if value.is_empty() {
        return;
    }
    let Some(address) = value
        .parse::<IpAddr>()
        .ok()
        .filter(|ip| vpn::usable_destination(*ip))
    else {
        note(
            ui,
            t(
                "Podaj jeden adres unicast IPv4 lub IPv6, bez nazwy, portu, maski i strefy. Pomiń pętlę i adresy łącza lokalnego.",
                "Enter one unicast IPv4 or IPv6 address without a hostname, port, mask or scope ID. Skip loopback and link-local addresses.",
            ),
        );
        return;
    };
    let paths = vpn::paths(local, sel, address);
    if paths.is_empty() {
        note(
            ui,
            t(
                "Brak pasującego wpisu w wybranych tablicach. Sprawdź zakres i czas migawki.",
                "No matching entry in selected tables. Check the selection and snapshot time.",
            ),
        );
        return;
    }
    let count = paths.len();
    let top = paths.iter().filter(|p| p.best).count();
    let n = format!(
        "{} {count}   •   {} {top}",
        t("Pasujące trasy", "Matching routes"),
        t("Najlepsze dopasowania", "Best matches")
    );
    let b = badge(ui, Tone::Blue, &n);
    control(&b, &n);
    hint(
        ui,
        t(
            "Porównanie w każdym przedziale według najdłuższego prefiksu, potem sumy metryk trasy i karty. Zachowano remisy. Inne karty i reguły klienta mogą zmienić wybór Windows.",
            "Within each compartment, longest prefix first, then the sum of route and adapter metrics. Ties are retained. Other interfaces and client policy can change the Windows choice.",
        ),
    );
    let height = (ui.ctx().content_rect().height() * 0.22).clamp(115., 260.);
    ScrollArea::vertical()
        .id_salt("matched-vpn-routes")
        .max_height(height)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            for p in paths {
                let a = p.adapter;
                ui.horizontal_wrapped(|ui| {
                    let name = if !p.ready {
                        t("Poza oceną", "Unranked")
                    } else if p.best {
                        t("Najlepsza", "Best")
                    } else {
                        t("Inna", "Other")
                    };
                    badge(ui, if p.best { Tone::Blue } else { Tone::Neutral }, name);
                    let label = format!(
                        "#{}   •   {}   /   {}   →   {}",
                        a.compartment, a.name, p.route.prefix, p.route.next_hop
                    );
                    let r = wrap(ui, &label);
                    control(&r, &label);
                    let cost = if address.is_ipv6() {
                        a.metric6
                    } else {
                        a.metric4
                    };
                    let cost = if p.ready {
                        format!("{} + {} = {}", p.route.metric, cost, p.metric)
                    } else {
                        "—".to_string()
                    };
                    note(ui, &cost);
                    if a.vpn_shared() {
                        badge(ui, Tone::Note, t("Karta wspólna", "Shared adapter"));
                    }
                });
            }
        });
}

impl App {
    pub(super) fn vpn_routes(&mut self, ui: &mut Ui, snap: &Snapshot) {
        let t = self.tr();
        let en = self.en();
        let local = &snap.local;
        let selection = self.audits.network.guid.clone();
        let filter = (!selection.is_empty()).then_some(selection.as_str());
        let shown = local
            .cards
            .iter()
            .filter(|a| filter.is_none_or(|id| a.guid == id) && a.vpn_candidate())
            .collect::<Vec<_>>();
        let count = shown.len();
        let desc = t(
            "Dopasuj znany adres obiektu do tras zapisanych w migawce. Bez DNS, pakietów testowych i zapisu wpisanego adresu.",
            "Match a known site address to snapshot routes. No DNS, test packets or storage of the entered address.",
        );
        ui.add_space(5.);
        let name = t("Adres IP obiektu", "Site IP address");
        ui.horizontal_wrapped(|ui| {
            let address = &mut self.audits.network.vpn_address;
            search(ui, address, name, ui.available_width().min(280.));
            if !address.is_empty()
                && small(ui, I::Close, t("Wyczyść adres", "Clear address")).clicked()
            {
                address.clear();
            }
            let cap = format!(
                "{}   {count}",
                t("Karty VPN i tuneli", "VPN and tunnel adapters")
            );
            let r = badge(ui, Tone::Blue, &cap);
            control(&r, &cap);
            if small(ui, I::Link, t("Rejestr tuneli", "Tunnel register")).clicked() {
                self.inventory_scope("vpn", 0);
            }
        });
        hint(ui, desc);
        match_paths(ui, local, filter, &self.audits.network.vpn_address, en);
        if shown.is_empty() {
            hr(ui);
            let reason = if filter.is_some() {
                t(
                    "Wybrana karta nie ma oznaczenia tunelu. Wybierz wszystkie karty tej migawki, aby sprawdzić inne punkty obserwacji.",
                    "This adapter has no tunnel designation. Select all interfaces in this snapshot to review the other observation points.",
                )
            } else {
                t(
                    "W tym pomiarze brak kart oznaczonych jako VPN. Przed kolejnym wybierz aktywny tunel w Interfejsach Windows. Jeśli klient używa łącza fizycznego bez osobnej karty, określ typ VPN w szczegółach łącza.",
                    "No VPN adapter identified in this sample. For a new observation, select an active tunnel in Windows interfaces. For clients without a separate adapter, set VPN type in physical adapter details.",
                )
            };
            note(ui, reason);
            if filter.is_some()
                && btn(ui, I::Filter, t("Pokaż cały pomiar", "Show whole sample")).clicked()
            {
                self.audits.network.guid.clear();
            }
            return;
        }
        message(
            ui,
            Tone::Blue,
            t(
                "Trasa opisuje konfigurację Windows. Wskazówka sterownika nie poświadcza protokołu, działania VPN ani dostępu do obiektu. Nie sumuj tunelu z łączem fizycznym.",
                "Routes describe the Windows configuration. Driver hints do not confirm a protocol, VPN session or access to the site. Keep tunnel and uplink counters separate.",
            ),
        );
        let n = if ui.available_width() > 955. && count > 1 {
            2
        } else {
            1
        };
        for cards in shown.chunks(n) {
            ui.columns(n, |cols| {
                for (col, &a) in cols.iter_mut().zip(cards) {
                    col.push_id(&a.guid, |ui| self.tunnel_panel(ui, a, local));
                }
            });
        }
        hint(
            ui,
            t(
                "Trasy szczegółowe mogą obejmować lokalną podsieć. Pominięte pozycje obejmują m.in. własny adres, łącze lokalne i multicast. Pełne wpisy znajdziesz w tablicach Windows.",
                "Specific routes may include a connected subnet. Exclusions include own-address, link-local and multicast entries. See Windows tables for all rows.",
            ),
        );
    }
    fn tunnel_panel(&mut self, ui: &mut Ui, a: &Adapter, local: &Local) {
        let en = self.en();
        let t = self.tr();
        let lost = local.lost.contains(&a.guid);
        hr(ui);
        ui.horizontal_wrapped(|ui| {
            if link(ui, &clip(&a.name, 38))
                .on_hover_text(&a.description)
                .clicked()
            {
                self.interface_panel(a.clone())
            }
            let state = if lost {
                t("Utracono kartę", "Interface lost")
            } else {
                a.state()
            };
            badge(ui, if lost { Tone::Note } else { Tone::Neutral }, state);
            if let Some(window) = a.vpn {
                let cap = if window.site == 0 {
                    t("Osobna obserwacja", "Isolated observation").to_string()
                } else {
                    format!("{} {}", t("Sieć", "Network"), window.site)
                };
                let r = badge(ui, Tone::Neutral, &cap);
                control(&r, &cap);
            }
        });
        if let Some(v) = a.vpn_label(en) {
            let r = label(ui, &v, 14., true, colors(ui).ink);
            control(&r, &v);
        }
        if a.vpn_shared() {
            note(
                ui,
                t(
                    "Cała karta • polityka klienta może działać bez odrębnych tras. Nie da się wydzielić ruchu VPN.",
                    "Whole adapter • client policy may operate without distinct routes. VPN traffic cannot be isolated.",
                ),
            );
        }
        family(ui, a, local, false, en);
        family(ui, a, local, true, en);
        ui.horizontal_wrapped(|ui| {
            if small(ui, I::Sheet, t("Trasy karty", "Adapter routes")).clicked() {
                let st = &mut self.audits.network;
                st.guid = a.guid.clone();
                st.tab = 1;
                st.kind = 2;
                st.local_search.clear();
            }
            if small(ui, I::Trend, t("Wykres karty", "Adapter chart")).clicked() {
                let st = &mut self.audits.network;
                st.guid = a.guid.clone();
                st.tab = 0;
            }
        });
    }
}
