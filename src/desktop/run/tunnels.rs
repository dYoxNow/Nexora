use super::*;
use crate::vpn::{Binding, Protocol};

/// Changes to the selector are provisional until "Apply selection".
pub(super) struct Draft {
    bindings: BTreeMap<String, Binding>,
    sites: BTreeMap<String, u16>,
    pub(super) only: bool,
    pub(super) empty: bool,
}
impl Draft {
    pub(super) fn from_profile(p: &LocalProfile) -> Self {
        Self {
            bindings: p.vpn.clone(),
            sites: p.vpn_sites.clone(),
            only: false,
            empty: false,
        }
    }
    pub(super) fn apply(&self, selected: &BTreeSet<String>, profile: &mut LocalProfile) {
        let bindings: BTreeMap<_, _> = self
            .bindings
            .iter()
            .filter(|(k, _)| selected.contains(*k))
            .map(|(k, b)| (k.clone(), *b))
            .collect();
        let sites: BTreeMap<_, _> = self
            .sites
            .iter()
            .filter(|(k, n)| **n > 0 && bindings.get(*k).is_some_and(|b| !b.shared))
            .map(|(k, n)| (k.clone(), *n))
            .collect();
        let egress = &profile.online.check_guid;
        if !selected.contains(egress)
            || bindings.get(egress) != profile.vpn.get(egress)
            || sites.get(egress) != profile.vpn_sites.get(egress)
        {
            profile.online.check_enabled = false;
            profile.online.check_approval.clear();
        }
        profile.selection = Some(selected.iter().cloned().collect());
        profile.vpn = bindings;
        profile.vpn_sites = sites;
    }
    pub(super) fn marked(&self, a: &Adapter) -> bool {
        self.bindings.contains_key(&a.guid) || a.vpn_hint().is_some()
    }
    pub(super) fn keywords(&self, a: &Adapter, en: bool) -> String {
        let hint = a.vpn_hint().map(|h| h.label(en)).unwrap_or("");
        let label = self
            .bindings
            .get(&a.guid)
            .map(|b| b.protocol.label(en))
            .unwrap_or("");
        if self.marked(a) {
            format!("VPN {label} {hint}")
        } else {
            String::new()
        }
    }
    pub(super) fn select(&mut self, cards: &[Adapter], selected: &mut BTreeSet<String>) -> bool {
        let eligible: BTreeSet<_> = cards
            .iter()
            .filter(|a| {
                a.vpn_active()
                    || (self.bindings.contains_key(&a.guid)
                        && a.active()
                        && a.addresses_ok
                        && (a.has_unicast_family(false) || a.has_unicast_family(true)))
            })
            .map(|a| a.guid.clone())
            .collect();
        self.empty = eligible.is_empty();
        if self.empty {
            return false;
        }
        *selected = eligible;
        self.only = true;
        true
    }
    pub(super) fn options(&mut self, ui: &mut Ui, a: &Adapter, checked: bool, en: bool) {
        if a.if_type == 24 || a.kind == "Loopback" {
            return;
        }
        let t = language(en);
        let label = t("Typ VPN", "VPN type");
        let blank = t("Bez deklaracji", "Not specified");
        let mut current = self.bindings.get(&a.guid).copied();
        let mut selected = current.map(|b| b.protocol);
        ui.horizontal_wrapped(|ui| {
            let title = hint(ui, label);
            let r = egui::ComboBox::from_id_salt(label)
                .width(ui.available_width().min(204.))
                .height(352.)
                .selected_text(selected.map_or(blank, |p| p.label(en)))
                .truncate()
                .show_ui(ui, |ui| {
                    forms::select(ui, label, &mut selected, None, blank);
                    for p in Protocol::ALL {
                        forms::select(ui, label, &mut selected, Some(p), p.label(en));
                    }
                })
                .response;
            let r = r.labelled_by(title.id);
            control_id(&r, &format!("{label} • {}", a.name), label);
            if let Some(h) = a.vpn_hint() {
                let note = format!(
                    "{} • {}",
                    t("Wskazówka Windows", "Windows hint"),
                    h.label(en)
                );
                let r = hint(ui, &note);
                control(&r, &note);
            }
        });
        if let Some(protocol) = selected {
            let b = current.get_or_insert(Binding {
                protocol,
                shared: a.physical,
            });
            b.protocol = protocol;
            b.shared |= a.physical;
            let name = t(
                "Wspólna karta • bez osobnego interfejsu VPN",
                "Shared adapter • no separate VPN interface",
            );
            ui.add_enabled_ui(!a.physical, |ui| check(ui, &mut b.shared, name));
            if b.shared {
                self.sites.remove(&a.guid);
                hint(
                    ui,
                    t(
                        "Tablice i liczniki całej karty. Nie da się wydzielić ruchu tunelu. Próba HTTPS dla tej karty jest wyłączona.",
                        "Tables and counters cover the whole adapter. Tunnel traffic cannot be isolated. HTTPS testing is disabled for this adapter.",
                    ),
                );
            } else {
                let n = self.sites.entry(a.guid.clone()).or_default();
                let cap = t("Numer sieci VPN", "VPN network number");
                ui.horizontal_wrapped(|ui|{
                    let l=hint(ui,cap);
                    let r=ui.add(egui::DragValue::new(n).range(0..=9999).speed(0.1));
                    let r=r.labelled_by(l.id);
                    control(&r,cap);
                    hint(ui,if *n==0{
                        t(
                            "0 • osobna obserwacja. Podaj 1–9999, by porównać tę samą sieć.",
                            "0 • isolated observation. Enter 1–9999 to compare the same network.",
                        )
                    }else{
                        t(
                            "Raz, przy następnym audycie. Sprawdź numer obiektu.",
                            "Once, on the next audit. Check the site number.",
                        )
                    });
                });
            }
            if !checked {
                hint(
                    ui,
                    t(
                        "Zaznacz tę kartę, aby zachować oznaczenie.",
                        "Select this adapter to retain its label.",
                    ),
                );
            }
            self.bindings.insert(a.guid.clone(), *b);
        } else {
            self.bindings.remove(&a.guid);
            self.sites.remove(&a.guid);
        }
    }
}
