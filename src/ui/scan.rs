use super::*;
use crate::{
    correlate::correlate,
    domain::now,
    model::{ScanStatus, Source},
    scan::{
        Recorder, ScanHandle,
        api::Mac,
        arp,
        events::{Phase, ScanEvent, Warning},
        plan::{Ipv6Evidence, ScanPlan, card_prefixes, source_prefix},
        tcp,
    },
};
use std::{net::IpAddr, time::Instant};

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
    sample: (Instant, u64),
}

#[derive(Clone)]
pub(super) struct Summary {
    pub status: ScanStatus,
    pub hosts: usize,
    pub open: usize,
    pub seconds: u64,
    pub notes: Vec<String>,
}

pub(super) fn parse_ports(text: &str) -> Result<Vec<u16>> {
    let mut out = BTreeSet::new();
    for part in text.split([',', ' ', ';']).filter(|s| !s.trim().is_empty()) {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            let (a, b): (u16, u16) = (
                a.trim().parse().context("Błędny port.")?,
                b.trim().parse().context("Błędny port.")?,
            );
            ensure!(a > 0 && a <= b, "Błędny zakres portów {part}.");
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

fn status_text(s: ScanStatus) -> &'static str {
    match s {
        ScanStatus::Complete => "Zakończono",
        ScanStatus::Stopped => "Zatrzymano",
        ScanStatus::Interrupted => "Przerwano: utracono połączenie karty",
        ScanStatus::Import => "Import",
    }
}

impl App {
    pub(super) fn load_cards(&mut self) -> Result<()> {
        let previous = self.cards.get(self.card).map(|c| c.guid.clone());
        self.cards = crate::system::cards()?;
        self.card = previous
            .and_then(|g| self.cards.iter().position(|c| c.guid == g))
            .unwrap_or(0);
        self.reset_range();
        Ok(())
    }

    fn reset_range(&mut self) {
        self.range = self
            .cards
            .get(self.card)
            .map(ScanPlan::from_adapter)
            .map(|p| p.ranges.join(", "))
            .unwrap_or_default();
        self.confirm_large = false;
    }

    fn plan(&self) -> Result<(ScanPlan, Adapter, Ipv6Evidence)> {
        let card = self
            .cards
            .get(self.card)
            .cloned()
            .context("Wybierz kartę sieciową.")?;
        let mut plan = ScanPlan::from_adapter(&card);
        plan.ranges = self
            .range
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        plan.profile = self.profile;
        plan.ot = if self.profile == Profile::PassiveOnly {
            OtOptions::default()
        } else {
            self.ot.clone()
        };
        plan.assume_up = self.assume_up;
        plan.confirmed_large = self.confirm_large;
        plan.tcp_ports = parse_ports(&self.ports)?;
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
        let mut evidence = Ipv6Evidence {
            iface_guid: card.guid.clone(),
            iface_luid: card.luid,
            ..Default::default()
        };
        if let Ok(rows) = crate::system::neighbors(card.luid) {
            for (ip, _) in rows {
                if let IpAddr::V6(v6) = ip {
                    evidence.neighbors.insert(v6);
                }
            }
        }
        Ok((plan, card, evidence))
    }

    pub(super) fn start_scan(&mut self) -> Result<()> {
        ensure!(!self.busy(), "Skan już trwa.");
        ensure!(!self.project.locked(), "Projekt jest tylko do odczytu.");
        let planned = self.plan();
        self.full_tcp = None;
        self.egress = false;
        let (plan, card, evidence) = planned?;
        let api: Arc<dyn crate::scan::api::NetApi> = Arc::new(crate::system::WindowsNet);
        let handle = crate::scan::start(api, &plan, &card, &evidence)?;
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
            sample: (Instant::now(), 0),
        });
        self.last = None;
        self.message.clear();
        Ok(())
    }

    pub(super) fn poll_scan(&mut self, ctx: &egui::Context) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
        let mut finished = None;
        for _ in 0..2000 {
            let Ok(event) = live.handle.events.try_recv() else {
                break;
            };
            live.recorder.push(&event);
            match &event {
                ScanEvent::Started { targets, .. } => live.targets = *targets,
                ScanEvent::Progress { phase, done, total } => {
                    live.phase = *phase;
                    live.done = *done;
                    live.total = *total;
                }
                ScanEvent::HostUp { ip, mac, via, .. } => {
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
                }
                ScanEvent::Port { target, state, .. } => {
                    if *state == crate::model::PortState::Open {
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
                    ..
                } if !name.is_empty() => {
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
                ScanEvent::Service { .. } => {}
                ScanEvent::Egress { report, .. } => {
                    live.notes
                        .push(format!("{} · {}", report.line(), report.checks.join(" · ")))
                }
                ScanEvent::Switch { ip, records, .. } => live.notes.push(format!(
                    "{ip}: odczyt SNMP przełącznika, {} wierszy tablic",
                    records.len()
                )),
                ScanEvent::Warning { ip, warning } => live.notes.push(warning_text(warning, *ip)),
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
        let live = self.live.take().expect("live scan");
        let seconds = live.started.elapsed().as_secs();
        let notes = live.notes.clone();
        let open = live.found.iter().map(|f| f.open.len()).sum();
        let (mut scan, _) = live.recorder.finish();
        scan.status = status;
        if scan.finished.is_none() {
            scan.finished = Some(now());
        }
        let hosts = self.finish_review(scan);
        self.last = Some(Summary {
            status,
            hosts,
            open,
            seconds,
            notes,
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
                e.context("Nie udało się zapisać. Wybierz „Zapisz kopię”.")
            );
            self.pending = Some(r);
            return count;
        }
        self.project.reviews.push(r);
        self.current = self.project.reviews.len() - 1;
        self.previous = self.current.checked_sub(1);
        self.query.clear();
        self.class = None;
        self.draft = None;
        self.refresh();
        if self.template {
            self.template = false;
            self.page = 3;
        }
        count
    }

    pub(super) fn scan_page(&mut self, ui: &mut Ui) {
        let p = self.p;
        let width = ui.available_width();
        let narrow = width < 980.;
        ScrollArea::vertical().id_salt("scan").show(ui, |ui| {
            if narrow {
                self.hero(ui, width);
                ui.add_space(16.);
                self.settings_card(ui, width);
            } else {
                let left = (width * 0.46).clamp(420., 560.);
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(left);
                        self.hero(ui, left);
                    });
                    ui.add_space(16.);
                    ui.vertical(|ui| {
                        let rest = ui.available_width();
                        self.settings_card(ui, rest);
                    });
                });
            }
            ui.add_space(16.);
            self.results_card(ui, width);
            ui.add_space(16.);
            self.import_card(ui, width);
            let _ = p;
        });
    }

    fn hero(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        card(&p).show(ui, |ui| {
            ui.set_width(width - 42.);
            ui.vertical_centered(|ui| {
                ui.add_space(6.);
                let running = self.live.is_some();
                let (title, subtitle, progress) = if let Some(l) = &self.live {
                    let frac = if l.total > 0 {
                        l.done as f32 / l.total as f32
                    } else {
                        0.
                    };
                    let step = match l.phase {
                        Phase::Discovery => "Wykrywanie hostów",
                        Phase::Ports => "Sprawdzanie portów i usług",
                        Phase::Services => "Zapytania UDP",
                    };
                    (
                        "Zatrzymaj".to_owned(),
                        format!("{step} · {:.0}%", frac * 100.),
                        Some(frac),
                    )
                } else if self.last.is_some() {
                    ("Skanuj ponownie".to_owned(), "F5".to_owned(), Some(1.))
                } else {
                    ("Skanuj".to_owned(), "F5".to_owned(), None)
                };
                let enabled = self.live.is_some()
                    || (self.job.is_none()
                        && !self.cards.is_empty()
                        && self.profile != Profile::PassiveOnly
                        && !self.project.locked());
                if theme::ring(
                    &p,
                    ui,
                    196.,
                    theme::Ring {
                        progress,
                        running,
                        enabled,
                        title: &title,
                        subtitle: &subtitle,
                    },
                )
                .clicked()
                    && enabled
                {
                    if running {
                        self.stop_all();
                    } else {
                        self.action(Self::start_scan);
                    }
                }
                ui.add_space(14.);
                let (headline, detail, color) = if let Some(l) = &self.live {
                    (
                        "Skanowanie w toku".to_owned(),
                        format!(
                            "{} adresów  ·  {} s  ·  {:.0} pakietów/s",
                            l.targets,
                            l.started.elapsed().as_secs(),
                            l.rate
                        ),
                        p.good,
                    )
                } else if let Some(s) = &self.last {
                    (
                        status_text(s.status).to_owned(),
                        format!(
                            "{} hostów  ·  {} otwartych portów  ·  {} s",
                            s.hosts, s.open, s.seconds
                        ),
                        if s.status == ScanStatus::Complete {
                            p.good
                        } else {
                            p.warn
                        },
                    )
                } else if self.profile == Profile::PassiveOnly {
                    (
                        "Tryb pasywny".to_owned(),
                        "Nexora nie wyśle żadnego pakietu. Użyj importu plików poniżej.".to_owned(),
                        p.muted,
                    )
                } else {
                    (
                        "Gotowy do skanu".to_owned(),
                        "Sprawdź kartę, zakres i profil, a potem kliknij Skanuj.".to_owned(),
                        p.text,
                    )
                };
                ui.label(Text::new(headline).font(bold(19.)).color(color));
                ui.label(Text::new(detail).color(p.muted));
                ui.add_space(12.);
                let counts: Vec<(HostClass, usize)> = if self.live.is_some() {
                    vec![]
                } else if let Some(r) = self.project.reviews.get(self.current) {
                    HostClass::ALL
                        .into_iter()
                        .map(|c| (c, r.hosts.iter().filter(|h| h.class == c).count()))
                        .collect()
                } else {
                    vec![]
                };
                if !counts.is_empty() {
                    let w = ((width - 42. - 4. * 8.) / 5.).max(70.);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.;
                        for (c, n) in counts {
                            theme::stat(&p, ui, &n.to_string(), c.label_pl(), p.class(c), w);
                        }
                    });
                } else if let Some(l) = &self.live {
                    let w = ((width - 42. - 2. * 8.) / 3.).max(90.);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.;
                        theme::stat(
                            &p,
                            ui,
                            &l.found.len().to_string(),
                            "aktywne hosty",
                            p.good,
                            w,
                        );
                        let open: usize = l.found.iter().map(|f| f.open.len()).sum();
                        theme::stat(&p, ui, &open.to_string(), "otwarte porty", p.accent, w);
                        theme::stat(
                            &p,
                            ui,
                            &format!("{}/{}", l.done, l.total.max(l.targets)),
                            "postęp",
                            p.text,
                            w,
                        );
                    });
                }
                ui.add_space(4.);
            });
        });
    }

    fn settings_card(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        let locked = self.busy();
        card(&p).show(ui, |ui| {
            ui.set_width(width - 42.);
            let inner = width - 42.;
            ui.horizontal(|ui| {
                ui.label(Text::new("Ustawienia skanu").font(bold(17.)));
                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(!locked, ghost(&p, "Odśwież karty"))
                        .clicked()
                    {
                        self.action(Self::load_cards);
                    }
                });
            });
            ui.add_space(6.);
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
                    .selected_text(Text::new(selected))
                    .show_ui(ui, |ui| {
                        for (i, c) in self.cards.iter().enumerate() {
                            let ip = source_prefix(c)
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "brak IPv4".into());
                            let state = if c.active() { "połączona" } else { "rozłączona" };
                            let text = format!("{}  ·  {}  ·  {ip}  ·  {state}", c.name, c.kind);
                            if ui.selectable_label(i == self.card, text).on_hover_text(&c.description).clicked() {
                                pick = Some(i);
                            }
                        }
                    });
                if let Some(i) = pick
                    && i != self.card
                {
                    self.card = i;
                    self.reset_range();
                }
                if let Some(c) = self.cards.get(self.card) {
                    let gw = if c.gateways.is_empty() {
                        "brak".into()
                    } else {
                        c.gateways.join(", ")
                    };
                    let dns = if c.dns.is_empty() { "brak".into() } else { c.dns.join(", ") };
                    ui.label(
                        Text::new(format!("MAC {}   ·   brama {gw}   ·   DNS {dns}", if c.mac.is_empty() { "—" } else { &c.mac }))
                            .size(12.5)
                            .monospace()
                            .color(p.muted),
                    );
                    if !c.active() {
                        ui.label(Text::new("Karta jest rozłączona. Podłącz kabel albo wybierz inną kartę.").color(p.warn));
                    } else if c.gateways.is_empty() {
                        ui.label(Text::new("Brak bramy: sieć izolowana albo brak DHCP. Sprawdź zakres ręcznie.").color(p.warn));
                    }
                }
                ui.add_space(8.);
                caption(&p, ui, "Zakres adresów");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.range)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(inner - 110.)
                            .hint_text("np. 10.20.0.0/24, 10.20.1.10-10.20.1.50"),
                    );
                    if ui.add(ghost(&p, "Domyślny")).clicked() {
                        self.reset_range();
                    }
                });
                if let Ok((plan, card, evidence)) = self.plan() {
                    match plan.validate(&card, &evidence) {
                        Ok(s) => {
                            let mut text = format!(
                                "{} adresów, {} pominiętych (sieć, rozgłoszenie, ten komputer)",
                                s.requested, s.skipped
                            );
                            if let Some(w) = s.warning {
                                text.push_str(&format!("  ·  {w}"));
                            }
                            ui.label(Text::new(text).size(12.5).color(p.muted));
                        }
                        Err(e) => {
                            ui.label(Text::new(e.to_string()).size(12.5).color(p.warn));
                        }
                    }
                }
                if self.range_size() > 1024 {
                    ui.horizontal(|ui| {
                        theme::toggle(&p, ui, &mut self.confirm_large);
                        ui.label(format!(
                            "Potwierdzam duży zakres (szacowany czas {} min)",
                            self.estimate_minutes()
                        ));
                    });
                }
                ui.add_space(8.);
                caption(&p, ui, "Profil");
                let mut profile = self.profile;
                if theme::segmented(
                    &p,
                    ui,
                    &mut profile,
                    &[
                        (Profile::OtSafe, "OT bezpieczny"),
                        (Profile::ItStandard, "IT standard"),
                        (Profile::PassiveOnly, "Tylko pasywnie"),
                    ],
                    inner,
                ) {
                    self.profile = profile;
                }
                let limits = self.profile.limits();
                let ports = if self.ports.trim().is_empty() {
                    tcp::default_ports(self.profile).len()
                } else {
                    parse_ports(&self.ports).map(|v| v.len()).unwrap_or(0)
                };
                ui.label(
                    Text::new(match self.profile {
                        Profile::PassiveOnly => "Bez wysyłania pakietów.".to_owned(),
                        _ => format!(
                            "{} pakietów/s  ·  {} hosty naraz  ·  {} połączenie na host  ·  {ports} portów TCP",
                            limits.per_second, limits.hosts, limits.per_host
                        ),
                    })
                    .size(12.5)
                    .color(p.muted),
                );
                if self.profile != Profile::PassiveOnly {
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        theme::toggle(&p, ui, &mut self.assume_up);
                        ui.label("Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP");
                    });
                    ui.add_space(4.);
                    ui.horizontal(|ui| {
                        theme::toggle(&p, ui, &mut self.snmp);
                        ui.label("Odczyt SNMP (tylko GET)");
                        if self.snmp {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.community)
                                    .desired_width(120.)
                                    .hint_text("public"),
                            )
                            .on_hover_text("Community nie jest zapisywane w projekcie.");
                        }
                    });
                    ui.add_space(4.);
                    ui.horizontal(|ui| {
                        theme::toggle(&p, ui, &mut self.egress);
                        ui.label("Test wyjścia z tego portu (tylko w najbliższym skanie)");
                    });
                    if self.egress {
                        Frame::new()
                            .fill(p.warn.gamma_multiply(0.12))
                            .corner_radius(10)
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(inner - 20.);
                                ui.label(
                                    Text::new(format!(
                                        "Wysyła poza sieć zakładu: zapytanie DNS o {} przez serwer DNS karty, połączenia TCP 443 do {} i {} oraz do {} pakietów ICMP z rosnącym TTL. Systemy IDS mogą to zgłosić jako ruch podejrzany. Uruchamiaj w uzgodnieniu z właścicielem sieci.",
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
                    ui.add_space(6.);
                    let enabled = self.ot_count();
                    egui::CollapsingHeader::new(
                        Text::new(if enabled == 0 {
                            "Zapytania do sterowników OT  ·  wyłączone".to_owned()
                        } else {
                            format!("Zapytania do sterowników OT  ·  włączone: {enabled}")
                        })
                        .font(bold(14.))
                        .color(if enabled == 0 { p.text } else { p.warn }),
                    )
                    .id_salt("ot")
                    .show(ui, |ui| {
                        Frame::new()
                            .fill(p.warn.gamma_multiply(0.12))
                            .corner_radius(10)
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(inner - 30.);
                                ui.label(
                                    Text::new("Każde zapytanie jest tylko do odczytu, ale starsze sterowniki mogą źle reagować na nietypowy ruch. Włączaj wyłącznie w uzgodnieniu z właścicielem instalacji.")
                                        .color(p.warn),
                                );
                            });
                        let p = self.p;
                        let ot = &mut self.ot;
                        let items: [(&str, &str, &mut bool); 13] = [
                            ("Modbus TCP", "Identyfikacja urządzenia (funkcja 43/14)", &mut ot.modbus),
                            ("SunSpec", "Odczyt znacznika SunS (funkcja 3)", &mut ot.sunspec),
                            ("Siemens S7", "Odczyt SZL: model i firmware", &mut ot.s7),
                            ("IEC 61850 MMS", "Identify: producent i model", &mut ot.mms),
                            ("OPC UA", "Wiadomość HEL", &mut ot.opc_ua),
                            ("IEC 60870-5-104", "TESTFR act", &mut ot.iec104),
                            ("DNP3", "Request Link Status", &mut ot.dnp3),
                            ("EtherNet/IP", "ListIdentity", &mut ot.enip),
                            ("BACnet/IP", "Who-Is i odczyt obiektu Device", &mut ot.bacnet),
                            ("Omron FINS", "Odczyt danych kontrolera", &mut ot.fins),
                            ("Niagara Fox", "fox hello", &mut ot.fox),
                            ("KNX/IP", "SEARCH_REQUEST", &mut ot.knx),
                            ("CoAP", "GET /.well-known/core", &mut ot.coap),
                        ];
                        egui::Grid::new("otgrid").num_columns(3).spacing([12., 8.]).show(ui, |ui| {
                            for (name, what, flag) in items {
                                theme::toggle(&p, ui, flag);
                                ui.label(Text::new(name).font(bold(13.5)));
                                ui.label(Text::new(what).size(12.5).color(p.muted));
                                ui.end_row();
                            }
                        });
                    });
                }
            });
        });
    }

    fn ot_count(&self) -> usize {
        let o = &self.ot;
        [
            o.modbus, o.sunspec, o.s7, o.mms, o.opc_ua, o.iec104, o.dnp3, o.enip, o.bacnet, o.fins,
            o.fox, o.knx, o.coap,
        ]
        .iter()
        .filter(|b| **b)
        .count()
    }

    fn range_size(&self) -> u64 {
        let Ok((mut plan, card, evidence)) = self.plan() else {
            return 0;
        };
        plan.confirmed_large = true;
        plan.validate(&card, &evidence)
            .map(|s| s.requested)
            .unwrap_or(0)
    }

    fn estimate_minutes(&self) -> u64 {
        let limits = self.profile.limits();
        if limits.per_second == 0 {
            return 0;
        }
        let addresses = self.range_size();
        let arp = addresses * 3;
        let hosts = addresses / 6;
        let ports = tcp::default_ports(self.profile).len() as u64;
        (arp + hosts * ports * 4) / u64::from(limits.per_second) / 60 + 1
    }

    fn results_card(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        let notes: Vec<String> = self
            .live
            .as_ref()
            .map(|l| l.notes.clone())
            .or_else(|| self.last.as_ref().map(|s| s.notes.clone()))
            .unwrap_or_default();
        let Some(live) = &self.live else {
            if !notes.is_empty() {
                card(&p).show(ui, |ui| {
                    ui.set_width(width - 42.);
                    ui.label(Text::new("Uwagi ze skanu").font(bold(16.)));
                    for n in &notes {
                        ui.label(Text::new(format!("•  {n}")).color(p.warn));
                    }
                });
            }
            if self.last.is_some() && !self.project.reviews.is_empty() {
                ui.add_space(10.);
                ui.horizontal(|ui| {
                    if ui.add(primary(&p, "Zobacz hosty")).clicked() {
                        self.page = 1;
                    }
                    if ui.add(ghost(&p, "Mapa")).clicked() {
                        self.page = 2;
                    }
                    if self.project.db.is_none() && ui.add(ghost(&p, "Zapisz projekt")).clicked() {
                        self.action(Self::save_project);
                    }
                });
            }
            return;
        };
        card(&p).show(ui, |ui| {
            ui.set_width(width - 42.);
            ui.horizontal(|ui| {
                ui.label(Text::new("Wyniki na żywo").font(bold(16.)));
                theme::pill(
                    ui,
                    &format!("{} hostów", live.found.len()),
                    p.good,
                    p.good.gamma_multiply(0.14),
                );
            });
            for n in &notes {
                ui.label(Text::new(format!("•  {n}")).color(p.warn));
            }
            ui.add_space(4.);
            let mut found: Vec<&Found> = live.found.iter().collect();
            found.sort_by_key(|f| f.ip);
            ScrollArea::vertical()
                .id_salt("live")
                .max_height(300.)
                .show_rows(ui, 30., found.len(), |ui, range| {
                    for f in &found[range] {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [150., 24.],
                                egui::Label::new(Text::new(f.ip.to_string()).monospace()),
                            );
                            ui.add_sized(
                                [160., 24.],
                                egui::Label::new(
                                    Text::new(
                                        f.mac
                                            .map(|m| arp::format(&m))
                                            .unwrap_or_else(|| "—".into()),
                                    )
                                    .monospace()
                                    .color(p.muted),
                                ),
                            );
                            let vendor = f
                                .mac
                                .and_then(|m| crate::scan::oui::vendor(&arp::format(&m)))
                                .unwrap_or("");
                            ui.add_sized(
                                [200., 24.],
                                egui::Label::new(Text::new(vendor).color(p.muted)).truncate(),
                            );
                            let via = match f.via {
                                Source::Arp => "ARP",
                                Source::Icmp => "ICMP",
                                Source::Windows => "tablica ARP",
                                _ => "TCP",
                            };
                            ui.add_sized(
                                [90., 24.],
                                egui::Label::new(Text::new(via).size(12.).color(p.muted)),
                            );
                            let ports = f
                                .open
                                .iter()
                                .map(|(port, name)| {
                                    if name.contains('/') {
                                        name.clone()
                                    } else if name.is_empty() {
                                        port.to_string()
                                    } else {
                                        format!("{port} {name}")
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(" · ");
                            ui.label(Text::new(ports).monospace().color(p.accent));
                        });
                    }
                });
        });
    }

    fn import_card(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        card(&p).show(ui, |ui| {
            ui.set_width(width - 42.);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(Text::new("Import z pliku").font(bold(16.)));
                    ui.label(
                        Text::new("Tabele ARP/LLDP/FDB/DHCP z przełączników (CSV, XLSX) albo zapis ruchu (PCAP, PCAPNG). Każdy plik tworzy osobny przegląd.")
                            .color(p.muted),
                    );
                });
            });
            ui.add_space(6.);
            ui.horizontal(|ui| {
                ui.label(Text::new("Tabela bez oznaczeń to").color(p.muted));
                egui::ComboBox::from_id_salt("section")
                    .width(120.)
                    .selected_text(self.section)
                    .show_ui(ui, |ui| {
                        for name in crate::sources::offline::SECTIONS {
                            ui.selectable_value(&mut self.section, name, name);
                        }
                    });
                if self.job.is_some() {
                    ui.spinner();
                    if ui.add(ghost(&p, "Anuluj")).clicked() {
                        self.stop_all();
                    }
                } else if ui
                    .add_enabled(!self.busy() && !self.project.locked() && self.pending.is_none(), ghost(&p, "Wybierz plik…"))
                    .clicked()
                {
                    self.action(Self::import);
                }
            });
        });
    }
}

pub(super) fn profile_label(p: Profile) -> &'static str {
    match p {
        Profile::OtSafe => "OT bezpieczny",
        Profile::ItStandard => "IT standard",
        Profile::PassiveOnly => "Tylko pasywnie",
    }
}
