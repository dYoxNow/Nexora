use super::*;
use sources::feed;
use storage::pack;
use system::online;
impl App {
    pub(super) fn tick_watch(&mut self, ctx: &Context) {
        let Some(s) = self.session.as_ref() else {
            return;
        };
        if s.data.demo || self.watching || self.running.is_some() || self.closing {
            return;
        }
        let Some(dir) = s.profile.watched.clone() else {
            return;
        };
        if self.watch_time > Instant::now() {
            ctx.request_repaint_after(self.watch_time.saturating_duration_since(Instant::now()));
            return;
        }
        self.watching = true;
        self.watch_time = Instant::now() + Duration::from_secs(12);
        let domain = s.profile.watch_domain.clone();
        let old_sig = self.watch_signature.clone();
        let current = s.data.clone();
        let rev = current.revision;
        let en = self.en();
        let chosen = (dir.clone(), domain.clone());
        self.post(
            Lane::Read,
            move || {
                let at = now();
                let files = feed::discover(&dir, at)?;
                let sig = hash(format!("{dir:?}|{domain}|{files:?}"));
                if sig == old_sig {
                    return Ok((sig, None, 0, 0, 0));
                }
                let mut next = (*current).clone();
                let (ok, bad, temporary) = feed::watch_files(&mut next, &files, &domain, || false)?;
                let changed = if next.revision != rev {
                    let idx = Index::prepare(&next, en);
                    Some((Arc::new(next), Arc::new(idx)))
                } else {
                    None
                };
                let wait = files
                    .iter()
                    .any(|f| f.modified.elapsed().is_ok_and(|d| d.as_secs() < 10));
                Ok((
                    if wait || temporary > 0 {
                        String::new()
                    } else {
                        sig
                    },
                    changed,
                    ok,
                    bad,
                    temporary,
                ))
            },
            move |app, r| {
                app.watching = false;
                app.ctx.request_repaint_after(Duration::from_secs(12));
                if app.pref().watched.as_ref() != Some(&chosen.0)
                    || app.pref().watch_domain != chosen.1
                {
                    return;
                }
                if app.running.is_some() || app.data().revision != rev || app.locked {
                    return;
                }
                match r {
                    Err(e) => {
                        if app.devices.watched != Some(false) {
                            app.fail(e)
                        }
                        app.devices.watched = Some(false);
                    }
                    Ok((sig, changed, added, bad, temporary)) => {
                        let notify =
                            bad > 0 && (temporary == 0 || app.devices.watched != Some(false));
                        app.devices.watched = Some(temporary == 0);
                        app.watch_signature = sig;
                        if let Some((project, idx)) = changed {
                            app.session.as_mut().unwrap().data = project;
                            app.idx = idx;
                            app.modified();
                        }
                        if notify || added > 0 {
                            let t = app.tr();
                            app.alert(
                                if bad == 0 { Tone::Good } else { Tone::Note },
                                format!(
                                    "{}  {added}    /    {}  {bad}",
                                    t("Zaimportowano XML", "XML imports"),
                                    t("Pominięto", "Skipped")
                                ),
                            );
                        }
                    }
                }
                app.ctx.request_repaint_after(Duration::from_secs(12));
            },
        )
    }
    pub(super) fn watch_setup(&mut self) {
        let t = self.tr();
        let mut domain = self.pref().watch_domain.clone();
        if domain.is_empty() {
            domain = self.pref().last_domain.clone()
        }
        let mut path = self.pref().watched.clone();
        self.popup(Layer::new(t("Obserwowany folder XML", "Watch an XML folder"), 465., move |app, ui| {
            hint(ui, t(
                "Wyłącznie lokalny folder z raportami jednego punktu obserwacji. Pliki XML są sprawdzane co 12 s i podczas audytu. Uszkodzone pliki nie są usuwane.",
                "Choose a local directory for one observation point. XML reports are checked every 12 seconds and during audits. Damaged files are retained.",
            ));
            field_line(ui, t("Domena obserwacji", "Observation domain"), &mut domain);
            if let Some(dir) = &path {
                wrap(ui, dir.display().to_string());
            }
            if btn(ui, I::Folder, t("Wybierz folder", "Choose folder")).clicked() {
                if let Some(q) = app.probe.as_ref()
                    && !app.native_picker()
                {
                    path = Some(q.output.join("Inputs"))
                } else if let Some(f) = app
                    .dialog_start(t("Wybierz folder XML", "Choose XML folder"))
                    .pick_folder()
                    .filter(|v| app.allowed_path(v))
                {
                    path = Some(f)
                }
            }
            let demo = app.data().demo;
            let ok = path.as_ref().is_some_and(|v| !system::is_remote(v))
                && feed::Mapping::new("nmap", &domain).check().is_ok()
                && !demo;
            if !ok {
                hint(
                    ui,
                    if demo {
                        t(
                            "Projekt szkoleniowy nie obserwuje zewnętrznych plików.",
                            "The training project does not watch external files.",
                        )
                    } else {
                        t(
                            "Wybierz folder lokalny i nazwij domenę.",
                            "Choose a local folder and name the domain.",
                        )
                    },
                );
            }
            hr(ui);
            ui.horizontal_wrapped(|ui| {
                let yes = ui
                    .add_enabled_ui(ok, |ui| main_button(ui, I::Check, t("Obserwuj XML", "Watch XML")))
                    .inner
                    .clicked();
                let clear = app.pref().watched.is_some()
                    && small(ui, I::Close, t("Wyłącz", "Disable")).clicked();
                if yes || clear {
                    let cfg = &mut app.session.as_mut().unwrap().profile;
                    cfg.watched = if clear { None } else { path.clone() };
                    cfg.watch_domain = if clear {
                        String::new()
                    } else {
                        domain.trim().into()
                    };
                    app.watch_signature.clear();
                    app.watch_time = Instant::now();
                    app.options_changed();
                    app.scan_metadata();
                    return true;
                }
                flat(ui, t("Anuluj", "Cancel")).clicked()
            })
            .inner
        }))
    }
    pub(super) fn sources_view(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let p = self.data();
        ScrollArea::vertical()
            .id_salt(("sources", self.source_tab))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::same(if ui.available_width() > 780. {
                        23
                    } else {
                        12
                    }))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        self.controls(ui, t("Źródła", "Sources"));
                        ui.horizontal_wrapped(|ui| {
                            if btn(ui, I::Import, t("Importuj", "Import")).clicked() {
                                self.import_dialog(vec![])
                            }
                            if small(ui, I::Folder, t("Folder XML", "XML folder")).clicked() {
                                self.watch_setup()
                            }
                            if small(ui, I::Clip, t("Dodaj dowód", "Add evidence")).clicked() {
                                self.import_files(vec![], Some("attachment"), None)
                            }
                        });
                        gap(ui, 5.);
                        ui.horizontal_wrapped(|ui| {
                            for (n, title) in [
                                (0, t("Historia źródeł", "Source history")),
                                (1, t("Przypisane pliki", "Assigned files")),
                                (2, t("Repozytorium dowodów", "Evidence repository")),
                                (3, t("Kwarantanna", "Quarantine")),
                                (4, t("Profile kolumn", "Column profiles")),
                            ] {
                                if tab(ui, n == self.source_tab, title).clicked() {
                                    self.source_tab = n
                                }
                            }
                        });
                        gap(ui, 5.);
                        surface(ui, 16, |ui| match self.source_tab {
                            1 => {
                                heading(ui, t("Odczyt przy każdym audycie", "Read on each audit"));
                                hint(ui, t(
                                    "Po podglądzie importu zaznacz przypisanie plików. Opóźnione pliki czekają na kolejną migawkę. Istniejące dane nie znikają po odłączeniu źródła.",
                                    "Assign files during import. Late files wait for the next snapshot. Unlinking a source retains existing data.",
                                ));
                                if let Some(folder) = &self.pref().watched {
                                    key_value(ui, "XML", &folder.display().to_string());
                                }
                                let mut remove = None;
                                let mut change = false;
                                for (n, f) in self
                                    .session
                                    .as_mut()
                                    .unwrap()
                                    .profile
                                    .assigned
                                    .iter_mut()
                                    .enumerate()
                                {
                                    hr(ui);
                                    ui.push_id(n, |ui| {
                                        let name = f
                                            .path
                                            .file_name()
                                            .unwrap_or_default()
                                            .to_string_lossy();
                                        ui.horizontal_wrapped(|ui| {
                                            change |= check(ui, &mut f.enabled, &name).changed();
                                            badge(ui, Tone::Neutral, &f.mapping.domain);
                                            if small(ui, I::Close, t("Odłącz", "Unlink")).clicked() {
                                                remove = Some(n)
                                            }
                                        });
                                        hint(ui, f.path.display().to_string());
                                        for i in &f.mapping.interfaces {
                                            hint(
                                                ui,
                                                format!(
                                                    "PCAPNG  {} / {}   •   {}    /    DLT {}",
                                                    i.section, i.interface, i.label, i.link
                                                ),
                                            );
                                        }
                                    });
                                }
                                if let Some(n) = remove {
                                    self.confirm(
                                        t("Odłącz plik", "Unlink source"),
                                        t(
                                            "Pominąć ten plik przy kolejnych audytach?",
                                            "Skip this file in future audits?",
                                        ),
                                        t("Odłącz", "Unlink"),
                                        move |app| {
                                            let list =
                                                &mut app.session.as_mut().unwrap().profile.assigned;
                                            if n < list.len() {
                                                list.remove(n);
                                                app.options_changed()
                                            }
                                        },
                                    )
                                }
                                if change {
                                    self.options_changed()
                                }
                            }
                            2 => {
                                heading(ui, t("Dokumenty i zdjęcia", "Documents and photos"));
                                hint(ui, t(
                                    "Oddzielnie od załączników można rejestrować odnośniki do chronionego repozytorium.",
                                    "Protected repository references can be registered separately.",
                                ));
                                if p.data.files.is_empty() {
                                    message(ui, Tone::Neutral, t(
                                        "Brak załączników. Dołącz dowód z opisem albo dodaj odnośnik w rejestrze dokumentów.",
                                        "No attachments. Add an evidence file and description or register a document reference.",
                                    ));
                                }
                                for f in p.data.files.values() {
                                    self.item_row(ui, &p, f.id);
                                    key_value(ui, "SHA-256", &f.digest);
                                    if !f.external.is_empty() {
                                        key_value(ui, t("Odnośnik zewnętrzny", "External reference"), &f.external);
                                    }
                                    rule(ui);
                                }
                                if link(ui, t("Pokaż rejestr dokumentów", "Show document register")).clicked() {
                                    self.view_section("document")
                                }
                            }
                            4 => {
                                heading(ui, t("Profile zapisane lokalnie", "Local profiles"));
                                hint(ui, t(
                                    "W podglądzie importu rozwiń mapowanie, nadaj mu nazwę i zakończ scalanie. Wczytanie profilu nie uruchamia importu.",
                                    "Expand mapping during import, enter a name and finish merging. Loading a profile never starts an import.",
                                ));
                                let prof = self.pref().mapping.clone();
                                for (name, data) in prof {
                                    hr(ui);
                                    ui.horizontal_wrapped(|ui| {
                                        label(ui, &name, 15., true, colors(ui).ink);
                                        if small(ui, I::Trash, t("Usuń profil", "Remove profile")).clicked() {
                                            self.confirm(
                                                t("Usuń profil", "Remove profile"),
                                                &name.clone(),
                                                t("Usuń", "Remove"),
                                                move |app| {
                                                    app.session
                                                        .as_mut()
                                                        .unwrap()
                                                        .profile
                                                        .mapping
                                                        .remove(&name);
                                                    app.options_changed();
                                                },
                                            )
                                        }
                                    });
                                    if let Ok(m) = serde_json::from_str::<feed::Mapping>(&data) {
                                        key_value(
                                            ui,
                                            transfer::type_label(&m.section, self.en()),
                                            &m.domain,
                                        );
                                        for (a, b) in m.columns {
                                            key_value(ui, &a, &b)
                                        }
                                    }
                                }
                            }
                            _ => {
                                let bad = self.source_tab == 3;
                                let mut list = p
                                    .data
                                    .sources
                                    .values()
                                    .filter(|s| (s.kind == "Kwarantanna") == bad)
                                    .collect::<Vec<_>>();
                                list.sort_by_key(|s| std::cmp::Reverse(s.imported));
                                heading(
                                    ui,
                                    if bad {
                                        t("Pliki wymagające sprawdzenia", "Files requiring review")
                                    } else {
                                        t("Punkty obserwacji i importy", "Observation points and imports")
                                    },
                                );
                                if bad {
                                    hint(ui, t(
                                        "Kwarantanna przechowuje nazwę, datę, skrót i przyczynę. Popraw oryginalny plik i powtórz import.",
                                        "Quarantine retains the name, date, hash and reason. Correct the original file and retry.",
                                    ));
                                } else {
                                    hint(ui, t(
                                        "Wybierz źródło, aby przejrzeć sumę SHA-256, czasy i związane rekordy.",
                                        "Select a source to inspect its SHA-256, timestamps and related records.",
                                    ));
                                }
                                if list.is_empty() {
                                    message(
                                        ui,
                                        Tone::Neutral,
                                        if bad {
                                            t("Nie ma pozycji w kwarantannie.", "No quarantined files.")
                                        } else {
                                            t(
                                                "Brak importów. Możesz upuścić lokalne pliki w oknie projektu.",
                                                "No imports. You can drop local files onto the project window.",
                                            )
                                        },
                                    );
                                }
                                for s in list {
                                    hr(ui);
                                    self.item_row(ui, &p, s.id);
                                    ui.horizontal_wrapped(|ui| {
                                        badge(
                                            ui,
                                            if s.complete { Tone::Good } else { Tone::Note },
                                            if s.complete {
                                                t("Pełny odczyt", "Complete read")
                                            } else {
                                                t("Ograniczenia", "Limited")
                                            },
                                        );
                                        hint(
                                            ui,
                                            format!("{}    /    {}    /    {}", s.domain, s.count, iso(s.imported)),
                                        );
                                    });
                                    if let Some(note) = s.issues.first() {
                                        hint(ui, note);
                                    }
                                }
                            }
                        });
                    });
            });
    }
    pub(super) fn integrations_view(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let c = colors(ui);
        ScrollArea::vertical()
            .id_salt(("integrations", self.connection_tab))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::same(if ui.available_width() > 740. {
                        24
                    } else {
                        12
                    }))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().min(1020.));
                        label(ui, t("Integracje", "Integrations"), 25., true, c.ink);
                        hint(ui, t(
                            "Wybór jest lokalny dla projektu na tym komputerze. Zmiana ustawień nie inicjuje połączenia.",
                            "These settings belong to this project on this computer. Editing does not start a connection.",
                        ));
                        gap(ui, 7.);
                        ui.horizontal_wrapped(|ui| {
                            for (n, i, title) in [
                                (0, I::Globe, "Internet"),
                                (1, I::Source, "Nmap / XML"),
                                (2, I::Shield, t("Pakiety offline", "Offline packages")),
                            ] {
                                if chip(ui, self.connection_tab == n, i, title).clicked() {
                                    self.connection_tab = n;
                                }
                            }
                        });
                        gap(ui, 7.);
                        match self.connection_tab {
                            0 => self.https_panel(ui),
                            1 => surface(ui, 18, |ui| {
                                heading(ui, t("Nmap i import XML", "Nmap and XML import"));
                                hint(ui, t(
                                    "Metadane z rejestru Windows i wskazanego pliku. Program nie jest tu uruchamiany.",
                                    "Windows registry and file metadata only. The program is never launched here.",
                                ));
                                key_value(ui, t("Sprawdzono", "Last checked"), &iso(self.devices.read_at));
                                ui.horizontal_wrapped(|ui| {
                                    if btn(ui, I::Source, t("Pokaż szczegóły", "Show details")).clicked() {
                                        self.nmap_details()
                                    }
                                    if btn(ui, I::Folder, t("Folder XML", "XML folder")).clicked() {
                                        self.watch_setup()
                                    }
                                    if btn(ui, I::Import, t("Importuj XML", "Import XML")).clicked() {
                                        self.import_files(vec![], Some("nmap"), None)
                                    }
                                });
                            }),
                            _ => self.pack_panel(ui),
                        }
                    });
            });
    }
}

impl App {
    fn https_panel(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let s = self.pref().online.clone();
        let demo = self.data().demo;
        let active = s.check_enabled;
        surface(ui, 20, |ui| {
            ui.horizontal_wrapped(|ui| {
                heading(ui, t("Punkt odniesienia HTTPS", "HTTPS reference"));
                badge(
                    ui,
                    if active { Tone::Blue } else { Tone::Neutral },
                    if active {
                        t("Włączony", "Enabled")
                    } else {
                        t("Wyłączony", "Disabled")
                    },
                );
            });
            wrap(
                ui,
                t(
                    "Po zatwierdzeniu Nexora sprawdza jeden cel w trakcie audytu. Nie podąża za przekierowaniami i nie przechodzi na inną kartę.",
                    "Once authorised, Nexora checks one endpoint during an audit. It does not follow redirects or switch to another interface.",
                ),
            );
            hr(ui);
            let mut v = s.clone();
            if v.check_host.is_empty() {
                online::cloudflare(&mut v, false);
            }
            let cf = v.check_host == online::CF_HOST;
            ui.horizontal_wrapped(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(35., 35.), Sense::hover());
                ui.painter().circle_filled(r.center(), 17., colors(ui).tint);
                icon(ui.painter(), I::Globe, r.center(), 20., colors(ui).accent);
                label(
                    ui,
                    if cf {
                        "Cloudflare"
                    } else {
                        t("Własny punkt", "Custom endpoint")
                    },
                    17.5,
                    true,
                    colors(ui).ink,
                );
                if s.check_host.is_empty() {
                    badge(ui, Tone::Neutral, t("Propozycja", "Suggested target"));
                }
            });
            key_value(
                ui,
                t("Nazwa hosta i TLS", "Host name and TLS"),
                &v.check_host,
            );
            key_value(ui, t("Stały adres", "Fixed address"), &v.check_addr);
            key_value(
                ui,
                t("Żądanie", "Request"),
                &format!(
                    "GET {}   •   HTTPS 443   •   HTTP {}",
                    online::check_path(&v),
                    v.check_status
                ),
            );
            let adapter = self
                .devices
                .adapters
                .iter()
                .find(|c| c.guid == v.check_guid);
            key_value(
                ui,
                t("Karta wyjściowa", "Egress interface"),
                adapter.map_or(t("Wymaga wyboru", "Select an interface"), |a| &a.name),
            );
            hint(
                ui,
                t(
                    "Adres przypięty do jednej rodziny IP. Sprawdzenie trasy, przypisania gniazda do karty i certyfikatu TLS. Bez zapytania DNS, inwentaryzacji i przekierowań.",
                    "One address and IP family. Route, interface binding and TLS verification. No DNS query, inventory data or redirects.",
                ),
            );
            hr(ui);
            if demo {
                message(
                    ui,
                    Tone::Neutral,
                    t(
                        "W przykładzie DEMO wszystkie połączenia pozostają wyłączone.",
                        "All connections remain disabled for the training project.",
                    ),
                );
            } else {
                ui.horizontal_wrapped(|ui| {
                    if btn(ui, I::Filter, t("Skonfiguruj cel", "Configure endpoint")).clicked() {
                        self.https_setup(v)
                    }
                    if active
                        && small(ui, I::Close, t("Wyłącz kontrolę", "Disable check")).clicked()
                    {
                        let cfg = &mut self.session.as_mut().unwrap().profile.online;
                        cfg.check_enabled = false;
                        cfg.check_approval.clear();
                        self.options_changed();
                    }
                });
            }
        });
        gap(ui, 9.);
        surface(ui, 18, |ui| {
            heading(ui, t("Znaczenie wyniku", "Interpreting the result"));
            hint(
                ui,
                t(
                    "Sukces dotyczy tylko danego celu, karty, rodziny IP i chwili. Pojedyncze niepowodzenie nie dowodzi blokady Internetu. Stan laptopa, routera i OT jest rozpatrywany osobno.",
                    "Success applies only to this target, interface, IP family and time. One failure cannot prove a full block. Laptop, router and OT scopes are separate.",
                ),
            );
            if link(
                ui,
                t(
                    "Pokaż obserwacje i polityki",
                    "Review observations and policies",
                ),
            )
            .clicked()
            {
                self.view_section("internet")
            }
        });
    }
    fn https_setup(&mut self, mut cfg: settings::OnlinePrefs) {
        let t = self.tr();
        let mut approved = false;
        let mut error_text = String::new();
        self.popup(Layer::new(t("Zewnętrzny punkt HTTPS", "External HTTPS endpoint"), 565., move |app, ui| {
            let old = online::approval(&cfg);
            overline(ui, t(
                "Wybierz adres lub wpisz własny zatwierdzony cel",
                "Choose an address or enter an approved endpoint",
            ));
            ui.horizontal_wrapped(|ui| {
                for (ip, label, v6) in [
                    (online::CF_V4, "Cloudflare IPv4", false),
                    (online::CF_V6, "Cloudflare IPv6", true),
                ] {
                    if chip(
                        ui,
                        cfg.check_host == online::CF_HOST && cfg.check_addr == ip,
                        I::Globe,
                        label,
                    )
                    .clicked()
                    {
                        online::cloudflare(&mut cfg, v6)
                    }
                }
            });
            field_line(ui, t("Nazwa DNS do TLS i HTTP", "TLS and HTTP host name"), &mut cfg.check_host);
            field_line(ui, t("Pojedynczy adres IPv4 lub IPv6", "Single IPv4 or IPv6 address"), &mut cfg.check_addr);
            ui.horizontal_wrapped(|ui| {
                overline(ui, t("Oczekiwany kod HTTP", "Expected HTTP status"));
                let r = ui.add(egui::DragValue::new(&mut cfg.check_status).range(200..=299));
                control_id(&r, t("Oczekiwany kod HTTP", "Expected HTTP status"), "https.status");
                badge(
                    ui,
                    Tone::Neutral,
                    &format!("GET  {}", online::check_path(&cfg)),
                );
            });
            if cfg.check_host.eq_ignore_ascii_case(online::CF_HOST) {
                hint(ui, t(
                    "Cloudflare • kod 200 oraz potwierdzenie hosta, TLS i węzła w odpowiedzi tekstowej. Treść, w tym zwrócony adres wyjścia, nie jest zapisywana.",
                    "Cloudflare • status 200 and a text response matching the host, TLS and data center. No response body or returned egress IP is retained.",
                ));
            } else if cfg.check_status != 204 {
                field_line(ui, t("SHA-256 oczekiwanej treści", "Expected response SHA-256"), &mut cfg.check_digest);
                hint(ui, t(
                    "Wymagany stały wzorzec odpowiedzi do 8 KiB. Dla usługi bez treści ustaw 204.",
                    "A stable response of up to 8 KiB is required. Use 204 for a no-content endpoint.",
                ));
            }
            overline(ui, t(
                "Wyjście w wybranym zakresie Windows",
                "Egress in selected Windows scope",
            ));
            let selected = app.pref().selection.as_deref().unwrap_or_default();
            let mut subset = app
                .devices
                .adapters
                .iter()
                .filter(|a| selected.contains(&a.guid))
                .cloned()
                .collect::<Vec<_>>();
            for a in &mut subset {
                let pref = app.pref();
                let b = pref.vpn.get(&a.guid).copied();
                let n = pref.vpn_sites.get(&a.guid).copied().unwrap_or_default();
                if b.is_some() || a.vpn_candidate() {
                    a.vpn = Some(crate::vpn::Window {
                        binding: b,
                        id: Id::nil(),
                        site: n,
                    });
                }
            }
            for a in &subset {
                let s = format!("{}    /    {}    •    {}", a.name, a.kind, a.state());
                let r = ui
                    .add_enabled_ui(!a.vpn_shared(), |ui| {
                        ui.radio_value(&mut cfg.check_guid, a.guid.clone(), &s)
                    })
                    .inner;
                control(&r, &s);
                if a.vpn_shared() {
                    hint(ui, t(
                        "Karta wspólna. Nie da się potwierdzić wyjścia przez tunel.",
                        "Shared adapter. Egress through a tunnel cannot be verified.",
                    ));
                } else if a.vpn_candidate() {
                    hint(ui, t(
                        "VPN • zgoda na jeden audyt w tej sesji. Zmiana karty lub adresacji unieważni zgodę.",
                        "VPN • authorisation for one audit in this session. A change of interface or addresses voids approval.",
                    ));
                }
            }
            if subset.is_empty() {
                hint(ui, t(
                    "Wróć do pulpitu i wybierz interfejs.",
                    "Select an interface on the dashboard.",
                ));
            }
            if old != online::approval(&cfg) {
                approved = false;
                error_text.clear();
            }
            message(ui, Tone::Note, t(
                "Przy zatwierdzeniu aplikacja zapisze lokalnie nazwę TLS, stałe przypisanie nazwy do IP, kod odpowiedzi oraz identyfikator karty. Próba dopiero przy rozpoczęciu audytu.",
                "Approval stores the TLS name, fixed name-to-IP binding, response code and adapter ID locally. The request runs only during an audit.",
            ));
            check(ui, &mut approved, t(
                "Organizacja zatwierdziła cel, przypisanie i kartę wyjściową",
                "My organisation authorised the target, binding and interface",
            ));
            if !error_text.is_empty() {
                error(ui, &error_text);
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled_ui(approved, |ui| {
                        main_button(ui, I::Check, t("Zatwierdź i włącz", "Authorise and enable"))
                    })
                    .inner
                    .clicked()
                {
                    cfg.check_dns = online::PIN.into();
                    match online::authorize_card(&mut cfg, &subset) {
                        Ok(()) => {
                            let s = &mut app.session.as_mut().unwrap().profile.online;
                            s.check_enabled = cfg.check_enabled;
                            s.check_guid = cfg.check_guid.clone();
                            s.check_status = cfg.check_status;
                            s.check_digest = cfg.check_digest.clone();
                            s.check_host = cfg.check_host.clone();
                            s.check_addr = cfg.check_addr.clone();
                            s.check_dns = cfg.check_dns.clone();
                            s.check_approval = cfg.check_approval.clone();
                            app.options_changed();
                            app.alert(Tone::Good, t(
                                "Zapisano punkt. Nie wykonano połączenia.",
                                "Endpoint saved. No request was sent.",
                            ));
                            return true;
                        }
                        Err(e) => error_text = e.to_string(),
                    }
                }
                flat(ui, t("Anuluj", "Cancel")).clicked()
            })
            .inner
        }))
    }
    fn pack_panel(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let p = self.data();
        surface(ui, 18, |ui| {
            heading(ui, t("Aktualizacje danych offline", "Offline data updates"));
            hint(
                ui,
                t(
                    "Reguły, katalogi, etykiety i checklisty w podpisanym pliku .nexora-pack. Klucze zaufanych wydawców przechowuje ten komputer.",
                    "Rules, catalogues, labels and checklists in a signed .nexora-pack file. Trusted keys stay on this computer.",
                ),
            );
            ui.horizontal_wrapped(|ui| {
                if btn(ui, I::Import, t("Sprawdź pakiet", "Verify package")).clicked() {
                    let file = self.choose_input(
                        t("Aktualizacja danych", "Data update"),
                        &["nexora-pack"],
                        Some("update.nexora-pack"),
                    );
                    if let Some(path) = file {
                        let data = p.clone();
                        let keys = self.prefs.trusted_keys.clone();
                        self.work(
                            Job::Import,
                            t("Weryfikacja podpisu", "Verifying signature"),
                            false,
                            move |_| pack::preview(&data, &path, &keys),
                            |app, stage| app.pack_preview(stage),
                        );
                    }
                }
                if small(ui, I::Key, t("Dodaj klucz publiczny", "Trust a public key")).clicked() {
                    let mut key = String::new();
                    let mut valid = false;
                    self.popup(Layer::new(
                        t("Klucz wydawcy", "Publisher public key"),
                        480.,
                        move |app, ui| {
                            if field_line(ui, "Ed25519   /   Base64", &mut key).changed() {
                                valid = false
                            }
                            if let Ok(hash) = pack::fingerprint(&key) {
                                key_value(ui, "SHA-256", &hash);
                                check(
                                    ui,
                                    &mut valid,
                                    t(
                                        "Porównałem odcisk niezależnym kanałem",
                                        "I verified the fingerprint independently",
                                    ),
                                );
                                if ui
                                    .add_enabled_ui(valid, |ui| {
                                        main_button(ui, I::Check, t("Zaufaj kluczowi", "Trust key"))
                                    })
                                    .inner
                                    .clicked()
                                {
                                    let k = key.trim().to_owned();
                                    if !app.prefs.trusted_keys.contains(&k) {
                                        app.prefs.trusted_keys.push(k);
                                        app.options_changed()
                                    }
                                    return true;
                                }
                            } else {
                                hint(
                                    ui,
                                    t(
                                        "Wprowadź 32-bajtowy klucz publiczny wydawcy.",
                                        "Enter the publisher’s 32-byte public key.",
                                    ),
                                );
                            }
                            false
                        },
                    ))
                }
            });
            for k in self.prefs.trusted_keys.clone() {
                if let Ok(hash) = pack::fingerprint(&k) {
                    hr(ui);
                    key_value(ui, "SHA-256", &hash);
                    if link(ui, t("Usuń zaufanie", "Remove trust")).clicked() {
                        self.confirm(
                            t("Usuń zaufanie", "Remove trust"),
                            &hash,
                            t("Usuń", "Remove"),
                            move |app| {
                                app.prefs.trusted_keys.retain(|v| v != &k);
                                app.options_changed()
                            },
                        )
                    }
                }
            }
            hr(ui);
            heading(ui, t("Historia aktualizacji", "Update history"));
            if p.updates.is_empty() {
                hint(
                    ui,
                    t("Brak zastosowanych pakietów.", "No packages applied."),
                );
            }
            for u in p.updates.iter().rev() {
                label(
                    ui,
                    format!("{}  /  {}  /  {}", u.name, u.channel, u.release),
                    15.,
                    true,
                    colors(ui).ink,
                );
                hint(ui, format!("{}  /  {}", iso(u.applied), u.author));
                key_value(ui, "SHA-256", &u.digest);
                if u.reverted > 0 {
                    key_value(ui, t("Wycofano", "Reverted"), &iso(u.reverted));
                } else if small(ui, I::Undo, t("Wycofaj aktualizację", "Roll back update"))
                    .clicked()
                {
                    self.rollback_panel(u.id);
                }
            }
        })
    }
    fn rollback_panel(&mut self, key: Id) {
        let t = self.tr();
        let data = self.data();
        let revision = data.revision;
        self.post(
            Lane::Read,
            move || pack::rollback_review(&data, key),
            move |app, result| {
                let modified = match result {
                    Err(e) => {
                        app.fail(e);
                        return;
                    }
                    Ok(v) => v,
                };
                let mut accept = false;
                app.popup(Layer::new(t("Wycofaj aktualizację", "Roll back update"), 600., move |app, ui| {
                    let p = app.data();
                    let Some(u) = p.updates.iter().find(|u| u.id == key) else {
                        return true;
                    };
                    heading(ui, format!("{}  /  {}  /  {}", u.name, u.channel, u.release));
                    key_value(ui, t("Zostaną przywrócone", "Restore"), &u.before.len().to_string());
                    key_value(
                        ui,
                        t("Zostaną wycofane", "Withdraw"),
                        &u.installed.len().saturating_sub(u.before.len()).to_string(),
                    );
                    hint(ui, t(
                        "Powiązane wpisy pozostaną oznaczone jako wycofane. Wcześniejsze raporty i migawki zostaną zachowane.",
                        "Referenced entries stay marked as withdrawn. Existing snapshots and reports are preserved.",
                    ));
                    let local = !modified.is_empty();
                    if local {
                        message(ui, Tone::Note, t(
                            "Po aktualizacji zmieniono poniższe wpisy. Wycofanie zastąpi także te zmiany. Przed podjęciem decyzji sprawdź nazwę i bieżące wartości.",
                            "These entries were edited after the update. Rolling back will also replace these edits. Review each name and current value first.",
                        ));
                        ScrollArea::vertical()
                            .id_salt("rollback-edits")
                            .auto_shrink([false, true])
                            .max_height(240.)
                            .show(ui, |ui| {
                                for id in &modified {
                                    if let Some(row) = p.data.records.get(id) {
                                        let caption = format!(
                                            "{}  /  {}  /  r{}",
                                            row.get("id"),
                                            row.name(),
                                            row.revision
                                        );
                                        let r = egui::CollapsingHeader::new(&caption)
                                            .id_salt(id)
                                            .show(ui, |ui| {
                                                key_value(ui, "UUID", &id.to_string());
                                                key_value(ui, t("Zmienił", "Edited by"), &row.author);
                                                key_value(
                                                    ui,
                                                    t("Zatwierdzono", "Approved"),
                                                    if row.approved {
                                                        t("Tak", "Yes")
                                                    } else {
                                                        t("Nie", "No")
                                                    },
                                                );
                                                for (k, v) in &row.data {
                                                    if k != "pack_digest" && !v.is_empty() {
                                                        key_value(
                                                            ui,
                                                            catalog::label(k, app.en()),
                                                            &catalog::safe_text(v),
                                                        );
                                                    }
                                                }
                                            });
                                        control(&r.header_response, &caption);
                                    }
                                }
                            });
                        check(ui, &mut accept, t(
                            "Wycofaj także sprawdzone zmiany lokalne",
                            "Discard the reviewed local edits as well",
                        ));
                    }
                    hr(ui);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled_ui(!local || accept, |ui| {
                                main_button(ui, I::Undo, t("Wycofaj", "Roll back"))
                            })
                            .inner
                            .clicked()
                        {
                            let approved = local && accept;
                            app.edit(
                                t("Wycofywanie", "Rolling back"),
                                true,
                                move |p| {
                                    ensure!(p.revision == revision, "Dane zmieniły się podczas przeglądu. Sprawdź ponownie.");
                                    *p = pack::rollback(p, key, approved)?;
                                    Ok(())
                                },
                                move |app, _| {
                                    app.dialog.pop();
                                    app.alert(Tone::Good, t("Wycofano pakiet.", "Package reverted."));
                                },
                            );
                        }
                        flat(ui, t("Anuluj", "Cancel")).clicked()
                    })
                    .inner
                }))
            },
        );
    }
    fn pack_preview(&mut self, stage: pack::Preview) {
        let t = self.tr();
        let stage = Arc::new(stage);
        let mut accept = false;
        self.popup(Layer::new(t("Weryfikacja aktualizacji", "Verify update"), 665., move |app, ui| {
            let p = &stage.data;
            heading(ui, &p.name);
            key_value(ui, t("Wydawca", "Publisher"), &p.publisher);
            key_value(
                ui,
                t("Kanał i wersja", "Channel and version"),
                &format!("{}   /   {}   /   {}", p.channel, p.version, p.issued),
            );
            key_value(ui, t("Odcisk klucza", "Key fingerprint"), &stage.fingerprint);
            key_value(ui, "SHA-256", &stage.digest);
            if !stage.trusted {
                message(ui, Tone::Note, t(
                    "Podpis poprawny. Klucz nie jest zaufany na tym komputerze. Porównaj odcisk niezależnym kanałem.",
                    "Valid signature, but the key is not trusted here. Verify the fingerprint independently.",
                ));
            } else {
                badge(ui, Tone::Good, t("Podpis zweryfikowany", "Signature verified"));
            }
            hint(
                ui,
                format!(
                    "{}   {}    /    {}   {}",
                    t("Pozycje", "Items"),
                    p.entries.len(),
                    t("Nadpisania", "Replacements"),
                    stage.affected.iter().filter(|e| e.1).count()
                ),
            );
            ScrollArea::vertical()
                .id_salt("pack-preview")
                .auto_shrink([false, true])
                .max_height(275.)
                .show(ui, |ui| {
                    for (n, item) in p.entries.iter().enumerate() {
                        let caption = format!("{} / {}", item.kind, item.id);
                        let r = egui::CollapsingHeader::new(&caption)
                            .id_salt((n, stage.affected[n].0))
                            .show(ui, |ui| {
                                let old = stage.prior.get(&stage.affected[n].0);
                                if let Some(row) = old {
                                    key_value(
                                        ui,
                                        t("Obecna wersja", "Current version"),
                                        &format!(
                                            "{}  /  r{}  /  {}",
                                            row.get("version"),
                                            row.revision,
                                            row.author
                                        ),
                                    );
                                    if row.approved && row.section == "requirement" {
                                        message(ui, Tone::Note, t(
                                            "Nową wersję wymagania trzeba zatwierdzić ponownie.",
                                            "Approve the new revision of the requirement separately.",
                                        ));
                                    }
                                }
                                for (k, v) in &item.fields {
                                    let previous = old.map(|row| row.get(k)).unwrap_or_default();
                                    let label = catalog::label(k, app.en());
                                    if previous.is_empty() || previous == v {
                                        key_value(ui, label, v)
                                    } else {
                                        key_value(
                                            ui,
                                            label,
                                            &format!("{}  →  {}", catalog::safe_text(previous), v),
                                        )
                                    }
                                }
                                if let Some(row) = old {
                                    for (k, v) in &row.data {
                                        if !v.is_empty()
                                            && !item.fields.contains_key(k)
                                            && !matches!(k.as_str(), "id" | "version" | "pack_digest")
                                        {
                                            key_value(
                                                ui,
                                                catalog::label(k, app.en()),
                                                &format!("{}  →  —", catalog::safe_text(v)),
                                            );
                                        }
                                    }
                                }
                            });
                        control(&r.header_response, &caption);
                    }
                });
            if !stage.prior.is_empty() {
                check(ui, &mut accept, t(
                    "Sprawdziłem zastępowane wpisy i zgadzam się na ich zmianę",
                    "I reviewed the entries and approve replacing them",
                ));
            }
            if ui
                .add_enabled_ui(stage.trusted && (stage.prior.is_empty() || accept), |ui| {
                    main_button(ui, I::Check, t("Zastosuj pakiet", "Apply package"))
                })
                .inner
                .clicked()
            {
                let preview = stage.clone();
                let trusted = app.prefs.trusted_keys.clone();
                app.edit(
                    t("Aktualizacja danych", "Updating data"),
                    true,
                    move |p| {
                        *p = pack::apply(p, &preview, &trusted)?;
                        Ok(())
                    },
                    move |a, _| {
                        a.dialog.pop();
                        a.alert(Tone::Good, t("Zastosowano pakiet.", "Package applied."));
                    },
                );
            }
            false
        }))
    }
}
