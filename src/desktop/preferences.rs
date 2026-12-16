use super::*;
impl App {
    pub(super) fn flip_lang(&mut self) {
        self.prefs.lang = if self.en() { "pl" } else { "en" }.into();
        self.fresh_index();
        self.options_changed();
    }
    pub(super) fn flip_theme(&mut self) {
        self.prefs.theme = if self.ctx.global_style().visuals.dark_mode {
            "light"
        } else {
            "dark"
        }
        .into();
        styling(&self.ctx, &self.prefs);
        self.options_changed();
    }
    pub(super) fn preferences(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let c = colors(ui);
        ScrollArea::vertical()
            .id_salt(("prefs", self.settings_tab))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::same(if ui.available_width() > 660. {
                        26
                    } else {
                        12
                    }))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().min(1040.));
                        ui.horizontal_wrapped(|ui| {
                            if tiny(ui, I::Back, t("Wróć", "Back")).clicked() {
                                self.back()
                            }
                            label(ui, t("Ustawienia", "Settings"), 25., true, c.ink);
                        });
                        ui.horizontal_wrapped(|ui| {
                            for (n, title) in [
                                (0, t("Wygląd", "Appearance")),
                                (1, t("Zapis globalny", "Global storage")),
                                (2, t("Projekt", "Project")),
                                (3, t("Pomoc", "Help")),
                                (4, t("Licencje i wersja", "Licensing and version")),
                            ] {
                                if n == 2 && self.session.is_none() {
                                    continue;
                                }
                                if tab(ui, n == self.settings_tab, title).clicked() {
                                    self.settings_tab = n
                                }
                            }
                        });
                        gap(ui, 5.);
                        match self.settings_tab {
                            1 => self.storage_settings(ui, false),
                            2 if self.session.is_some() => {
                                self.project_settings(ui);
                                gap(ui, 8.);
                                self.storage_settings(ui, true)
                            }
                            3 => self.help(ui),
                            4 => self.licenses(ui),
                            _ => self.appearance(ui),
                        }
                    });
            });
    }
    fn appearance(&mut self, ui: &mut Ui) {
        let t = self.tr();
        surface(ui, 20, |ui| {
            heading(ui, t("Wygląd i język", "Appearance and language"));
            hint(
                ui,
                t(
                    "Ustawienia tego komputera. Dokumenty zachowują własną typografię i język źródła.",
                    "Local settings. Documents retain their own typography and source language.",
                ),
            );
            hr(ui);
            overline(ui, t("Motyw", "Theme"));
            ui.horizontal_wrapped(|ui| {
                for (key, s, i) in [
                    ("system", t("Systemowy", "System"), I::Desktop),
                    ("light", t("Jasny", "Light"), I::Sun),
                    ("dark", t("Ciemny", "Dark"), I::Moon),
                ] {
                    if chip(ui, self.prefs.theme == key, i, s).clicked() {
                        self.prefs.theme = key.into();
                        styling(&self.ctx, &self.prefs);
                        self.options_changed()
                    }
                }
            });
            gap(ui, 4.);
            overline(ui, t("Język aplikacji", "Interface language"));
            ui.horizontal_wrapped(|ui| {
                for (en, title) in [(false, "Polski"), (true, "English")] {
                    if chip(ui, self.en() == en, I::Globe, title).clicked() && en != self.en() {
                        self.flip_lang()
                    }
                }
            });
            hr(ui);
            overline(ui, t("Skala interfejsu", "Interface scale"));
            ui.horizontal_wrapped(|ui| {
                for n in ZOOM_LEVELS {
                    if tab(ui, self.prefs.zoom_pct == n, &format!("{n}%")).clicked() {
                        self.prefs.zoom_pct = n;
                        styling(&self.ctx, &self.prefs);
                        self.options_changed()
                    }
                }
            });
            let actual = (ui.ctx().zoom_factor() * 100.).round() as u16;
            if actual < self.prefs.zoom_pct {
                hint(
                    ui,
                    format!(
                        "{}  {actual}%",
                        t("Dopasowano do rozmiaru okna", "Fitted to window size")
                    ),
                );
            }
            hint(
                ui,
                t(
                    "Skala dodatkowa względem ustawień monitora. Ctrl + 0 przywraca 100%.",
                    "Additional zoom on top of monitor scaling. Ctrl + 0 resets to 100%.",
                ),
            );
            if check(
                ui,
                &mut self.prefs.reduce_motion,
                t("Ogranicz animacje", "Reduce motion"),
            )
            .changed()
            {
                styling(&self.ctx, &self.prefs);
                self.options_changed()
            }
            hr(ui);
            overline(
                ui,
                t(
                    "Blokada zaszyfrowanego projektu po bezczynności",
                    "Lock encrypted projects after inactivity",
                ),
            );
            ui.horizontal_wrapped(|ui| {
                for n in [1, 3, 5, 10, 15, 30, 60, 120] {
                    if tab(ui, self.prefs.lock_minutes == n, &format!("{n} min")).clicked() {
                        self.prefs.lock_minutes = n;
                        self.options_changed()
                    }
                }
            });
        })
    }
    fn storage_settings(&mut self, ui: &mut Ui, project: bool) {
        let t = self.tr();
        let mut plan = if project {
            self.session.as_ref().unwrap().file.plan.clone()
        } else {
            self.prefs.plan.clone()
        };
        let original = plan.clone();
        surface(ui, 18, |ui| {
            heading(
                ui,
                if project {
                    t("Autozapis projektu", "Project autosave")
                } else {
                    t("Domyślne ustawienia zapisu", "Default save settings")
                },
            );
            if !project {
                hint(
                    ui,
                    t(
                        "Stosowane przy tworzeniu i otwieraniu projektów bez własnych ustawień.",
                        "Used when creating or opening a project without custom settings.",
                    ),
                );
            }
            let mut transfer = None;
            if project {
                let s = self.session.as_ref().unwrap();
                key_value(
                    ui,
                    t("Plik roboczy", "Working file"),
                    &s.file.path.display().to_string(),
                );
                key_value(ui, t("Ostatni zapis", "Last save"), &iso(s.file.saved_at));
                if !s.file.error.is_empty() {
                    message(ui, Tone::Bad, &s.file.save_guidance(self.en()))
                }
                if let Some(path) = &s.file.recovery {
                    key_value(
                        ui,
                        t("Kopia awaryjna", "Emergency copy"),
                        &path.display().to_string(),
                    );
                }
                if s.file.folders.risk {
                    message(
                        ui,
                        Tone::Note,
                        t(
                            "Folder może być synchronizowany. Sprawdź dostęp i lokalną dostępność pliku.",
                            "The folder may be synchronised. Verify access rights and local availability.",
                        ),
                    );
                }
            }
            let folder = plan
                .folder
                .as_ref()
                .or(self.current_folder.as_ref())
                .cloned();
            if let Some(dir) = &folder {
                key_value(
                    ui,
                    t("Folder bazowy", "Root folder"),
                    &dir.join("Dokumentacja_OT").display().to_string(),
                );
            }
            if project {
                let s = self.session.as_ref().unwrap();
                for (key, f) in [
                    (t("Kopie", "Copies"), &s.file.folders.copies),
                    (t("Audyty", "Audits"), &s.file.folders.audits),
                    (t("Raporty", "Reports"), &s.file.folders.reports),
                ] {
                    key_value(ui, key, &f.display().to_string());
                }
            }
            ui.horizontal_wrapped(|ui| {
                if project
                    && self
                        .session
                        .as_ref()
                        .is_some_and(|s| !s.file.error.is_empty())
                    && small(ui, I::Refresh, t("Ponów", "Retry")).clicked()
                {
                    self.flush()
                }
                if small(ui, I::Folder, t("Wybierz folder", "Choose folder")).clicked()
                    && let Some(f) = self.storage_target()
                {
                    transfer = Some(Some(f))
                }
                if small(ui, I::Undo, t("Przywróć Pobrane", "Restore Downloads")).clicked() {
                    transfer = Some(self.downloads_override())
                }
                if small(ui, I::External, t("Otwórz folder", "Open folder")).clicked()
                    && !self.testing()
                {
                    let target = if project {
                        self.session
                            .as_ref()
                            .unwrap()
                            .file
                            .path
                            .parent()
                            .map(Path::to_owned)
                    } else {
                        folder.clone()
                    };
                    if let Some(path) = target
                        && let Err(e) = system::open_folder(&path)
                    {
                        self.fail(e)
                    }
                }
                if small(ui, I::Save, t("Zapisz teraz", "Save now")).clicked() {
                    if !project {
                        self.options_changed();
                        self.persist_preferences()
                    }
                    if self.session.is_some() {
                        self.flush()
                    }
                }
            });
            if let Some(folder) = transfer {
                let mut dest = plan.clone();
                dest.folder = folder;
                if project {
                    self.change_folder(dest)
                } else {
                    plan = dest
                }
            }
            hr(ui);
            check(
                ui,
                &mut plan.enabled,
                t("Autozapis po bezczynności", "Autosave while idle"),
            );
            ui.horizontal_wrapped(|ui| {
                label(
                    ui,
                    t("Odstęp w sekundach", "Interval in seconds"),
                    14.,
                    true,
                    colors(ui).ink,
                );
                let r = ui.add(egui::DragValue::new(&mut plan.interval).range(1..=30));
                control_id(
                    &r,
                    t("Odstęp w sekundach", "Interval in seconds"),
                    "save.seconds",
                );
                label(
                    ui,
                    t("Kopie odzyskiwania", "Recovery versions"),
                    14.,
                    true,
                    colors(ui).ink,
                );
                let r = ui.add(egui::DragValue::new(&mut plan.recovery).range(1..=30));
                control_id(
                    &r,
                    t("Kopie odzyskiwania", "Recovery versions"),
                    "save.copies",
                );
            });
            hint(
                ui,
                t(
                    "Przy ciągłej edycji zapis co najwyżej co 30 s. Zamknięcie etapu i zmiana projektu uruchamiają zapis niezależnie od interwału.",
                    "Continuous editing saves within 30 s. Finishing a stage or switching projects also saves.",
                ),
            );
            hr(ui);
            overline(
                ui,
                t(
                    "Automatyczny eksport po audycie",
                    "Automatic export after audit",
                ),
            );
            let mut enable = None;
            for (i, key, desc) in [
                (
                    0,
                    &mut plan.csv,
                    t("Rejestr CSV • jawny", "CSV register • plaintext"),
                ),
                (
                    1,
                    &mut plan.pdf,
                    t("Raporty PDF • jawne", "PDF reports • plaintext"),
                ),
                (
                    2,
                    &mut plan.package,
                    t(
                        "Pełny pakiet • ochrona jak w projekcie",
                        "Full archive • same protection as project",
                    ),
                ),
            ] {
                if check(ui, key, desc).changed() && *key && i < 2 {
                    *key = false;
                    enable = Some(i);
                }
            }
            if let Some(ix) = enable {
                self.confirm(
                    t("Jawny eksport po audycie", "Unencrypted exports"),
                    t(
                        "Ten wybór zapisze wyniki bez szyfrowania, również dla projektów chronionych. Dostęp do plików będzie zależał od uprawnień folderu.",
                        "This will save unencrypted results even for protected projects. Access will depend on folder permissions.",
                    ),
                    t("Włącz eksport", "Enable export"),
                    move |app| {
                        let mut p = if project {
                            app.session.as_ref().unwrap().file.plan.clone()
                        } else {
                            app.prefs.plan.clone()
                        };
                        if ix == 0 {
                            p.csv = true
                        } else {
                            p.pdf = true
                        }
                        app.apply_plan(project, p);
                    },
                )
            }
            if plan != original {
                self.apply_plan(project, plan)
            }
            if project
                && self.pref().plan.is_some()
                && link(ui, t("Użyj ustawień globalnych", "Use global settings")).clicked()
            {
                self.change_folder(self.prefs.plan.clone())
            }
        })
    }
    fn apply_plan(&mut self, project: bool, plan: SavePlan) {
        if project {
            if let Some(s) = &mut self.session {
                s.profile.plan = Some(plan.clone());
                s.file.plan = plan;
            }
        } else {
            self.prefs.plan = plan.clone();
            if let Some(s) = &mut self.session
                && s.profile.plan.is_none()
            {
                let mut p = plan;
                p.folder = s.file.plan.folder.clone();
                s.file.plan = p;
            }
        }
        self.options_changed();
    }
    fn change_folder(&mut self, plan: SavePlan) {
        let t = self.tr();
        self.confirm(
            t("Nowe miejsce zapisu", "New save location"),
            t(
                "Utworzyć nową kopię roboczą i kontynuować edycję w wybranym folderze? Dotychczasowy plik pozostanie na dysku.",
                "Create a new working copy in this folder and continue editing there? The previous file will remain on disk.",
            ),
            t("Zapisz kopię", "Save copy"),
            move |app| {
                let s = app.session.as_ref().unwrap();
                let f = s.file.clone();
                let project = s.data.clone();
                let mut profile = s.profile.clone();
                profile.plan = (plan != app.prefs.plan).then(|| plan.clone());
                app.work(
                    Job::Save,
                    t("Zapis w nowej lokalizacji", "Saving in new folder"),
                    false,
                    move |_| {
                        let next = f.move_to(&project, plan, f.key.clone(), &profile)?;
                        Ok((next, profile))
                    },
                    move |app, (next, profile)| {
                        if let Some(s) = &mut app.session {
                            s.profile = profile
                        }
                        app.written(next);
                        app.alert(Tone::Good, t("Zapisano w wybranym folderze.", "Saved in the selected folder."));
                    },
                );
            },
        )
    }
    pub(super) fn save_problem(&mut self) {
        let t = self.tr();
        self.popup(Layer::new(t("Zapis i odzyskiwanie", "Save and recovery"), 600., move |app, ui| {
            let failed = app
                .session
                .as_ref()
                .is_some_and(|s| !s.file.error.is_empty());
            if app.session.is_none() {
                return true;
            }
            app.storage_settings(ui, true);
            if failed {
                hr(ui);
                if danger(ui, I::Close, t("Zamknij bez zapisu", "Close without saving")).clicked() {
                    app.confirm(
                        t("Niezapisane zmiany", "Unsaved changes"),
                        t(
                            "Zamknięcie może spowodować utratę niezapisanych danych. Zamknąć program?",
                            "Closing may lose unsaved data. Close the application?",
                        ),
                        t("Zamknij bez zapisu", "Close without saving"),
                        |a| a.exit = true,
                    )
                }
            }
            false
        }))
    }
    fn project_settings(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let p = self.data();
        let secure = self.session.as_ref().unwrap().file.key.protected();
        surface(ui, 18, |ui| {
            heading(ui, t("Dane projektu", "Project information"));
            for (k, v) in [
                (t("Nazwa", "Name"), &p.name),
                (t("Obiekt", "Site"), &p.site),
                (t("Autor", "Author"), &p.author),
                ("UUID", &p.id.to_string()),
            ] {
                key_value(ui, k, v);
            }
            ui.horizontal_wrapped(|ui| {
                badge(
                    ui,
                    if secure { Tone::Good } else { Tone::Neutral },
                    if secure {
                        t("Szyfrowanie aktywne", "Encrypted")
                    } else {
                        t("Bez szyfrowania", "Not encrypted")
                    },
                );
                if small(ui, I::Edit, t("Edytuj dane", "Edit details")).clicked() {
                    self.edit_details()
                }
                if small(
                    ui,
                    I::Key,
                    if secure {
                        t("Zmień hasło", "Change password")
                    } else {
                        t("Utwórz kopię szyfrowaną", "Create encrypted copy")
                    },
                )
                .clicked()
                {
                    self.new_key()
                }
                if small(ui, I::Import, t("Importuj", "Import")).clicked() {
                    self.import_dialog(vec![])
                }
                if small(ui, I::Export, t("Eksportuj", "Export")).clicked() {
                    self.project_export()
                }
                if secure && small(ui, I::Lock, t("Zablokuj", "Lock")).clicked() {
                    self.lock()
                }
            });
        })
    }
    pub(super) fn edit_details(&mut self) {
        let t = self.tr();
        let p = self.data();
        let mut name = p.name.clone();
        let mut site = p.site.clone();
        let mut author = p.author.clone();
        let mut org = field(&p.data.org, "organization").to_owned();
        let mut picture = None;
        let mut clear = false;
        self.popup(Layer::new(t("Opis projektu", "Project details"), 470., move |app, ui| {
            field_line(ui, t("Nazwa", "Name"), &mut name);
            field_line(ui, t("Obiekt", "Site"), &mut site);
            field_line(ui, t("Autor", "Author"), &mut author);
            field_line(ui, t("Organizacja na raportach", "Organisation on reports"), &mut org);
            ui.horizontal_wrapped(|ui| {
                if small(ui, I::Photo, t("Logo PNG lub JPEG", "PNG or JPEG logo")).clicked()
                    && let Some(f) =
                        app.choose_input(t("Logo organizacji", "Organisation logo"), &["png", "jpg", "jpeg"], None)
                {
                    picture = Some(f);
                    clear = false
                }
                if link(ui, t("Usuń logo", "Clear logo")).clicked() {
                    picture = None;
                    clear = true
                }
            });
            if let Some(f) = &picture {
                hint(ui, f.display().to_string());
            }
            if !clear && picture.is_none() && p.data.org.contains_key("logo") {
                badge(ui, Tone::Good, t("Logo zapisane", "Logo configured"));
            }
            hint(ui, t(
                "Zmiany obowiązują dla nowych migawek. Dołączaj tylko własne lub licencjonowane logo.",
                "Changes apply to new snapshots. Use your own or licensed logo only.",
            ));
            let ok = [&name, &site, &author].iter().all(|v| !v.trim().is_empty())
                && [&name, &site, &author, &org]
                    .iter()
                    .all(|s| s.chars().count() <= 175 && !catalog::secret_value(s));
            if !ok {
                error(ui, t(
                    "Sprawdź wymagane pola, treść i długość do 175 znaków.",
                    "Check required fields, content and length up to 175 characters.",
                ));
            }
            if ui
                .add_enabled_ui(ok, |ui| main_button(ui, I::Check, t("Zapisz", "Save")))
                .inner
                .clicked()
            {
                let (n, s, a, o, f) = (
                    name.clone(),
                    site.clone(),
                    author.clone(),
                    org.clone(),
                    picture.clone(),
                );
                app.edit(
                    t("Zapis", "Save"),
                    true,
                    move |p| {
                        p.name = n;
                        p.site = s;
                        p.author = a;
                        p.reg().org.insert("organization".into(), o);
                        if clear {
                            p.reg().org.remove("logo");
                        }
                        if let Some(path) = f {
                            reports::archive::set_logo(
                                p,
                                &sources::bounded_read(&path, 8 * 1024 * 1024)?,
                            )?;
                        }
                        p.stamp("project", p.id);
                        Ok(())
                    },
                    |a, _| {
                        a.dialog.pop();
                    },
                );
            }
            false
        }))
    }
    fn new_key(&mut self) {
        let t = self.tr();
        let old = self.passwords.field();
        let a = self.passwords.field();
        let b = self.passwords.field();
        self.popup(Layer::new(t("Nowa kopia z hasłem", "New password-protected copy"), 480., move |app, ui| {
            let s = app.session.as_ref().unwrap();
            message(ui, Tone::Note, t(
                "Dotychczasowy plik, wcześniejsze kopie i eksporty zachowają dotychczasową ochronę. Zabezpiecz je osobno.",
                "Existing files, backups and exports keep their previous protection. Safeguard them separately.",
            ));
            if s.file.key.protected() {
                old.input(ui, t("Dotychczasowe hasło", "Current password"), "", t);
            }
            a.input(ui, t("Nowe hasło", "New password"), "", t);
            b.input(ui, t("Powtórz hasło", "Repeat password"), "", t);
            let valid = a.confirms(&b);
            if !valid {
                hint(ui, a.feedback(t));
            }
            if ui
                .add_enabled_ui(valid && app.running.is_none(), |ui| {
                    main_button(ui, I::Lock, t("Przejdź do nowej kopii", "Switch to new copy"))
                })
                .inner
                .clicked()
            {
                let file = s.file.clone();
                let p = s.data.clone();
                let profile = s.profile.clone();
                let pass = a.take();
                b.clear();
                let previous = old.take();
                app.work(
                    Job::Save,
                    t("Szyfrowanie projektu", "Encrypting project"),
                    false,
                    move |_| {
                        if file.key.protected() {
                            file.key.verify(previous.expose())?;
                        }
                        drop(previous);
                        let key = Key::create(pass.expose())?;
                        drop(pass);
                        let mut plan = file.plan.clone();
                        plan.csv = false;
                        plan.pdf = false;
                        let mut profile = profile;
                        profile.plan = Some(plan.clone());
                        let f = file.move_to(&p, plan, key, &profile)?;
                        Ok((f, profile))
                    },
                    move |app, (f, profile)| {
                        app.session.as_mut().unwrap().profile = profile;
                        app.written(f);
                        app.dialog.pop();
                        app.alert(Tone::Good, t(
                            "Otwarta kopia jest zaszyfrowana. Poprzedni plik pozostał na dysku.",
                            "Current copy encrypted. The previous file remains on disk.",
                        ));
                    },
                );
            }
            false
        }))
    }
}

impl App {
    fn help(&mut self, ui: &mut Ui) {
        let t = self.tr();
        surface(ui, 18, |ui| {
            heading(ui, t("Praca z obiektem", "Working with a site"));
            for (k, v) in [
                (
                    t("1. Projekt", "1. Project"),
                    t(
                        "Utwórz projekt lub otwórz plik .nexora. Każdy obiekt i domena obserwacji mają własny zakres. Przykład DEMO otworzy się osobno.",
                        "Create a project or open a .nexora file. Site and observation domain define scope. The sample opens separately.",
                    ),
                ),
                (
                    t("2. Interfejsy", "2. Interfaces"),
                    t(
                        "Sprawdź proponowany Ethernet. Wybierz tylko uprawnione karty Windows. Zakres zostaje zamrożony przy starcie.",
                        "Check the suggested Ethernet adapter. Select authorised Windows adapters only. Scope is frozen at start.",
                    ),
                ),
                (
                    t("3. Dokumentacja", "3. Sources"),
                    t(
                        "Przypisz domenę i obejrzyj różnice przed scaleniem. Raport XML ani pamięć ARP nie potwierdzają fizycznego toru.",
                        "Assign a domain and review differences before merging. XML and ARP cache cannot confirm a cable.",
                    ),
                ),
                (
                    t("4. Audyt", "4. Audit"),
                    t(
                        "Wybierz profil i rozpocznij. Zachowaj zebrane dowody także przy brakach. Rozdziel widoczność laptopa, routera i urządzeń OT.",
                        "Select a profile and start. Retain the evidence even when partial. Separate laptop, router and OT visibility.",
                    ),
                ),
                (
                    t("5. Weryfikacja", "5. Review"),
                    t(
                        "Porównaj ustalenie ze źródłem i wymaganiem. Uzupełnij braki, zleć działania i zarejestruj ponowne potwierdzenie.",
                        "Trace each finding to its evidence and requirement. Fill gaps, assign actions and record verification.",
                    ),
                ),
                (
                    t("6. Raport", "6. Report"),
                    t(
                        "Sprawdź odbiorcę, podgląd i treść. Zatwierdzenie jest decyzją operatora, bez podpisu kwalifikowanego lub certyfikacji.",
                        "Review audience, preview and content. Approval records an operator decision. It does not certify or digitally sign a report.",
                    ),
                ),
            ] {
                hr(ui);
                key_value(ui, k, v);
            }
            hr(ui);
            heading(ui, t("Skróty", "Keyboard"));
            for (s, k) in [
                (
                    "Ctrl + N / Ctrl + O",
                    t("Nowy lub otwórz projekt", "New or open project"),
                ),
                ("Ctrl + F", t("Wyszukiwanie", "Search")),
                ("Ctrl + S", t("Zapisz teraz", "Save now")),
                (
                    "Ctrl + Z",
                    t(
                        "Cofnij w aktywnym polu lub widoku",
                        "Undo in active field or view",
                    ),
                ),
                (
                    "Tab / Shift + Tab",
                    t("Następne lub poprzednie pole", "Next or previous field"),
                ),
                (
                    "Enter / Esc",
                    t("Uruchom lub zamknij okno", "Activate or dismiss"),
                ),
                ("Ctrl + 0", t("Przywróć skalę", "Reset zoom")),
            ] {
                key_value(ui, s, k);
            }
            hr(ui);
            message(
                ui,
                Tone::Note,
                t(
                    "Przechowuj hasło osobno. Przy uszkodzeniu lub utracie pliku otwórz zweryfikowaną kopię z folderu Kopie i zapisz ją pod inną nazwą. Nie wprowadzaj haseł, PIN, PUK ani kluczy do rejestru.",
                    "Keep the project password separately. If a file is lost or damaged, open a verified recovery copy and save under a different name. Never enter passwords, PIN, PUK or keys into the register.",
                ),
            );
        })
    }
}
