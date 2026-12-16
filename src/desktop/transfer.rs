use super::*;
mod pickers;
use sources::{
    capture,
    feed::{self, Delta, Mapping, Preview},
};
use storage::exchange::{self, Counts, Resolution};
#[derive(Clone, Default)]
struct Request {
    files: Vec<PathBuf>,
    mapping: Mapping,
    policy: Resolution,
    description: String,
    restricted: bool,
    expected: String,
    force_select: bool,
    record: Option<Id>,
    remember: bool,
}
#[derive(Default)]
struct Plan {
    total: [usize; 6],
    actual: [usize; 3],
    notes: Vec<String>,
    changes: Vec<Delta>,
    problems: Vec<String>,
    quarantine: Vec<Source>,
    rows: Vec<(String, String, usize)>,
    imported: Ids,
    updated: Ids,
}
impl Plan {
    fn absorb(&mut self, v: &Preview) {
        self.total[0] += v.new.len();
        self.total[1] += v.updated.len();
        self.total[2] += v.unchanged.len().max(usize::from(v.duplicate));
        self.total[3] += v.conflicts.len();
        self.total[4] += v.rejected.len();
        self.total[5] += v.missing.len();
        self.changes.extend(
            v.changes
                .iter()
                .take(1000usize.saturating_sub(self.changes.len()))
                .cloned(),
        );
        self.problems.extend(v.rejected.iter().take(30).cloned());
        self.updated.extend(&v.new);
        self.updated.extend(&v.updated);
    }
}
fn file_name(file: &Path) -> String {
    file.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string()
}
fn attachment(name: &str) -> bool {
    matches!(
        feed::extension(name).as_str(),
        "pdf" | "docx" | "odt" | "png" | "jpg" | "jpeg"
    )
}
fn package(name: &str) -> bool {
    matches!(feed::extension(name).as_str(), "nexora" | "nexora-part")
}
fn assign_to(proj: &mut Project, id: Id, record: Option<Id>) -> Result<()> {
    if let Some(record) = record {
        if let Some(a) = proj.data.asset(record) {
            let mut a = a.clone();
            if a.attachments.insert(id) {
                proj.edit_asset(a)?
            }
        } else {
            let mut r = proj
                .data
                .records
                .get(&record)
                .context("Brak powiązanej pozycji.")?
                .clone();
            ensure!(
                !catalog::computed(&r.section),
                "Dowód dołącz do wpisu kontrolnego, a nie do wyniku analizy."
            );
            if r.refs.insert(id) {
                proj.edit_record(r)?
            }
        }
    }
    Ok(())
}
fn preview(
    job: &Token,
    p: &Project,
    req: &Request,
    secure: bool,
    password: &str,
) -> Result<(Project, Plan)> {
    let mut next = p.clone();
    let mut plan = Plan::default();
    ensure!(
        !req.files.is_empty() && req.files.len() <= 500,
        "Wybierz od jednego do 500 plików."
    );
    let mut bytes = 0u64;
    let mut in_batch = Ids::new();
    for (i, file) in req.files.iter().enumerate() {
        job.check()?;
        job.set("Podgląd importu", i as f32 / req.files.len() as f32, i);
        let name = file_name(file);
        let result = (|| -> Result<()> {
            ensure!(
                !system::is_remote(file),
                "Przenieś plik do lokalnego folderu."
            );
            let details = std::fs::symlink_metadata(file)?;
            ensure!(
                details.is_file() && !details.is_symlink(),
                "Niedozwolony typ pliku wejściowego."
            );
            bytes = bytes.saturating_add(details.len());
            ensure!(
                bytes
                    <= if req.files.len() == 1 && package(&name) {
                        1024
                    } else {
                        512
                    } * 1024
                        * 1024,
                "Przekroczono limit rozmiaru grupy."
            );
            if package(&name) {
                let doc = storage::load(file, password)?;
                ensure!(
                    !doc.key.protected() || secure,
                    "Zaszyfrowany pakiet wymaga chronionego projektu docelowego."
                );
                ensure!(
                    doc.project.demo == next.demo,
                    "Projekt szkoleniowy i dane rzeczywiste muszą pozostać oddzielne."
                );
                for r in &doc.project.reports {
                    job.check()?;
                    reports::archive::OpenReport::read(&doc.project, r.id)?;
                }
                let (merged, diff) = exchange::merge(&next, &doc.project, req.policy)?;
                for (idx, set) in [
                    (0, &diff.new),
                    (2, &diff.same),
                    (3, &diff.conflicting),
                    (4, &diff.rejected),
                    (5, &diff.missing),
                ] {
                    plan.total[idx] += set.len();
                }
                plan.updated.extend(&diff.new);
                plan.updated.extend(&diff.conflicting);
                if diff.new.is_empty() && diff.conflicting.is_empty() {
                    plan.updated.extend(&diff.same);
                }
                for id in diff.conflicting.iter().take(1000) {
                    let a = next.data.assets.get(id);
                    let b = doc.project.data.assets.get(id);
                    let before = a
                        .map(Asset::all)
                        .or_else(|| next.data.records.get(id).map(|r| r.data.clone()))
                        .unwrap_or_default();
                    let after = b
                        .map(Asset::all)
                        .or_else(|| doc.project.data.records.get(id).map(|r| r.data.clone()))
                        .unwrap_or_default();
                    let keys: BTreeSet<_> = before.keys().chain(after.keys()).collect();
                    for k in keys {
                        if plan.changes.len() >= 1000 {
                            break;
                        }
                        if before.get(k) != after.get(k) {
                            plan.changes.push(Delta {
                                id: *id,
                                name: inspect::item(&next, *id)
                                    .map_or_else(|| short(*id), |(_, n)| clip(n, 100)),
                                field: k.clone(),
                                before: clip(field(&before, k), 256),
                                after: clip(field(&after, k), 256),
                                conflict: true,
                            });
                        }
                    }
                }
                plan.notes.extend(diff.warnings);
                plan.rows.push((
                    name.clone(),
                    "Pakiet".into(),
                    diff.new.len() + diff.conflicting.len(),
                ));
                next = merged;
                return Ok(());
            }
            if req.mapping.section == "attachment" || attachment(&name) {
                ensure!(
                    !catalog::secret_value(&req.description) && !catalog::secret_value(&name),
                    "Zmień nazwę lub opis zawierające dane logowania."
                );
                let size = next.data.files.len();
                let before = next.revision;
                let id =
                    exchange::attach(&mut next, file, &req.description, req.restricted, secure)?;
                let tightened = next.revision != before && next.data.files.len() == size;
                assign_to(&mut next, id, req.record.or(req.mapping.asset))?;
                if next.data.files.len() != size {
                    plan.total[0] += 1;
                } else if next.revision != before {
                    plan.total[1] += 1;
                } else {
                    plan.total[2] += 1;
                }
                if tightened {
                    plan.notes.push("Ten sam plik będzie wymagał hasła również pod istniejącymi powiązaniami. Zmiana nie obejmuje wcześniejszych kopii i publikacji.".into());
                } else if next.data.files.len() == size && next.data.files[&id].restricted {
                    plan.notes
                        .push("Ten dowód już istnieje i zachowuje ochronę hasłem.".into());
                }
                plan.updated.insert(id);
                plan.rows.push((name.clone(), "Dowód".into(), 1));
                return Ok(());
            }
            let data = Zeroizing::new(sources::stabilized(file)?);
            if !req.expected.is_empty() {
                ensure!(
                    req.expected == hash(&data),
                    "Źródło zmieniło się od odczytu struktury. Wybierz plik ponownie."
                );
            }
            let parse = feed::prepare(&next, &name, &data, &req.mapping, || {
                job.control.cancelled()
            });

            match parse {
                Ok(stage) if stage.preview.rejected.is_empty() => {
                    for id in stage
                        .preview
                        .new
                        .iter()
                        .chain(&stage.preview.updated)
                        .chain(&stage.preview.conflicts)
                    {
                        ensure!(
                            in_batch.insert(*id),
                            "Kilka plików zmienia ten sam UUID. Sprawdź każdy plik osobno."
                        );
                    }
                    plan.absorb(&stage.preview);
                    if !stage.preview.duplicate {
                        plan.imported.insert(stage.source.id);
                    }
                    plan.notes
                        .extend(stage.source.issues.iter().take(10).cloned());
                    plan.rows
                        .push((name.clone(), stage.source.kind.clone(), stage.source.count));
                    next = stage.apply(&next, req.policy)?;
                    Ok(())
                }
                bad => {
                    job.check()?;
                    let error = match bad {
                        Ok(b) => {
                            plan.absorb(&b.preview);
                            "Odrzucone pozycje w pliku.".to_owned()
                        }
                        Err(e) => e.to_string(),
                    };
                    let mut quarantine = Project::new("Kontrola", "", "");
                    quarantine.id = next.id;
                    feed::quarantine(&mut quarantine, &name, &req.mapping.domain, &data, &error);
                    plan.quarantine
                        .extend(quarantine.data.sources.values().cloned());
                    bail!("{error}")
                }
            }
        })();
        if let Err(e) = result {
            plan.problems.push(format!(
                "{}   /   {}",
                clip(&catalog::safe_text(&name), 100),
                clip(&catalog::safe_text(&e.to_string()), 300)
            ));
            plan.total[4] += 1;
        }
    }
    job.check()?;
    if plan.problems.is_empty() {
        storage::validate(&next, true)?;
        let changed = exchange::Difference::between(p, &next);
        let kept = plan.total[3].saturating_sub(changed.conflicting.len());
        plan.actual = [
            changed.new.len(),
            changed.conflicting.len(),
            plan.total[2]
                + if req.policy == Resolution::Keep || req.policy == Resolution::Revision {
                    kept
                } else {
                    0
                },
        ];
    }
    Ok((next, plan))
}
pub(super) fn type_label(name: &str, en: bool) -> &str {
    let t = language(en);
    match name {
        "auto" => t("Rozpoznaj format", "Detect format"),
        "asset" => t("Rejestr urządzeń", "Device register"),
        "nmap" => "Nmap XML",
        "capture" => "PCAP / PCAPNG",
        "attachment" => t("Dokument jako dowód", "Evidence file"),
        _ => sources::config::vendor(name).unwrap_or_else(|| catalog::title(name, en)),
    }
}
fn mapping_controls(ui: &mut Ui, m: &mut Mapping, en: bool, term: &mut String) {
    let t = language(en);
    field_line(
        ui,
        t("Domena obserwacji", "Observation domain"),
        &mut m.domain,
    );
    let title = t("Format lub rejestr docelowy", "Format or target register");
    overline(ui, title);
    let format = egui::ComboBox::from_id_salt("mapping-type")
        .width(ui.available_width().min(430.))
        .height(350.)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .selected_text(type_label(&m.section, en))
        .show_ui(ui, |ui| {
            search(
                ui,
                term,
                t("Szukaj formatu lub rejestru", "Find format or register"),
                ui.available_width(),
            );
            let query = term.trim().to_lowercase();
            let list = ["auto", "asset", "nmap", "capture", "attachment"]
                .into_iter()
                .chain(sources::config::VENDORS.map(|v| v.0))
                .chain(
                    catalog::SECTIONS
                        .iter()
                        .filter(|v| !catalog::computed(v.key))
                        .map(|g| g.key),
                );
            let mut shown = false;
            for k in list {
                let s = type_label(k, en);
                if !query.is_empty() && !s.to_lowercase().contains(&query) && !k.contains(&query) {
                    continue;
                }
                let r = ui.selectable_value(&mut m.section, k.to_owned(), s);
                control(&r, s);
                shown = true;
                if r.clicked() {
                    term.clear();
                    ui.close();
                }
            }
            if !shown {
                hint(
                    ui,
                    t(
                        "Brak wyników. Skróć nazwę lub usuń filtr.",
                        "No results. Shorten the name or clear the filter.",
                    ),
                );
            }
        })
        .response;
    control(&format, title);
}
pub(super) fn choose_asset(
    ui: &mut Ui,
    p: &Project,
    selected: &mut Option<Id>,
    en: bool,
    term: &mut String,
) {
    let t = language(en);
    let current = selected
        .and_then(|id| p.data.asset(id))
        .map_or(t("Bez przypisania", "Unassigned"), Asset::name);
    overline(ui, t("Urządzenie", "Device"));
    let w = ui.available_width().min(435.);
    let r = egui::ComboBox::from_id_salt("assign-asset")
        .width(w)
        .height(350.)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .truncate()
        .selected_text(clip(current, 55))
        .show_ui(ui, |ui| {
            search(
                ui,
                term,
                t("Szukaj nazwy lub UUID", "Find name or UUID"),
                ui.available_width(),
            );
            let none = t("Bez przypisania", "Unassigned");
            let r = ui.selectable_value(selected, None, none);
            control(&r, none);
            if r.clicked() {
                term.clear();
                ui.close();
            }
            let q = term.to_lowercase();
            for a in p
                .data
                .assets
                .values()
                .filter(|a| {
                    q.is_empty()
                        || a.name().to_lowercase().contains(&q)
                        || a.id.to_string().contains(&q)
                })
                .take(250)
            {
                let s = format!(
                    "{}   /   {}   •   {}",
                    clip(a.name(), 36),
                    clip(&a.domain, 18),
                    short(a.id)
                );
                let r = ui.selectable_value(selected, Some(a.id), &s);
                control(&r, &s);
                if r.clicked() {
                    term.clear();
                    ui.close();
                }
            }
        })
        .response;
    control(&r, t("Urządzenie", "Device"));
    r.on_hover_text(current);
}
fn column_editor(ui: &mut Ui, m: &mut Mapping, extra: &mut String, to: &mut String, t: Lang) {
    hint(
        ui,
        t(
            "Wpisz nazwę kolumny źródłowej i klucz docelowy. Pusta wartość docelowa pomija kolumnę.",
            "Map a source column to a field key. A blank target skips that column.",
        ),
    );
    ui.columns(2, |cols| {
        field_line(&mut cols[0], t("Kolumna źródłowa", "Source column"), extra);
        input(
            &mut cols[1],
            t("Klucz pola", "Target key"),
            to,
            "name, ip, owner…",
        );
    });
    let enabled = catalog::safe_key(extra) && (to.is_empty() || catalog::safe_key(to));
    if ui
        .add_enabled_ui(enabled, |ui| {
            small(ui, I::Add, t("Dodaj mapowanie", "Add mapping"))
        })
        .inner
        .clicked()
    {
        m.columns.insert(std::mem::take(extra), std::mem::take(to));
    }
    let mut remove = None;
    for (k, v) in m.columns.iter_mut() {
        ui.horizontal_wrapped(|ui| {
            hint(ui, k);
            let edit = ui.add(
                egui::TextEdit::singleline(v)
                    .char_limit(240)
                    .desired_width(140.),
            );
            control(&edit, &format!("{}  /  {k}", t("Klucz pola", "Target key")));
            if tiny(ui, I::Close, t("Usuń mapowanie", "Remove mapping")).clicked() {
                remove = Some(k.clone())
            }
        });
    }
    if let Some(k) = remove {
        m.columns.remove(&k);
    }
}

impl App {
    pub(super) fn import_dialog(&mut self, files: Vec<PathBuf>) {
        self.import_files(files, None, None)
    }
    pub(super) fn import_files(
        &mut self,
        files: Vec<PathBuf>,
        kind: Option<&str>,
        record: Option<Id>,
    ) {
        let t = self.tr();
        let pass = self.passwords.field();
        let mut req = Request {
            files,
            mapping: Mapping::new(kind.unwrap_or("auto"), &self.pref().last_domain),
            record,
            ..Default::default()
        };
        let mut time = String::new();
        let mut mapping_name = String::new();
        let mut format_term = String::new();
        let mut find = String::new();
        let mut col = String::new();
        let mut key = String::new();
        let profiles = self.pref().mapping.clone();
        let mut choices = pickers::Choices::default();
        self.alert = None;
        self.popup(Layer::new(t("Importuj dokumentację", "Import documentation"), 590., move |app, ui| {
            let p = app.data();
            let en = app.en();
            let secure = app.session.as_ref().unwrap().file.key.protected();
            let count = req.files.len();
            ui.horizontal_wrapped(|ui| {
                if btn(ui, I::Folder, t("Wybierz pliki", "Choose files")).clicked()
                    && let Some(files) = app.choose_import()
                {
                    pass.clear();
                    req.files = files;
                }
                badge(
                    ui,
                    Tone::Neutral,
                    &format!("{}  {}", t("Plików", "Files"), count),
                );
                if count > 0 && link(ui, t("Wyczyść", "Clear")).clicked() {
                    req.files.clear();
                }
            });
            choices.refresh(&mut req);
            if req.files.is_empty() {
                hint(ui, t(
                    "Możesz też przeciągnąć pliki do okna. XML, XLSX, CSV, tekst, PCAP, archiwa i załączniki.",
                    "You can also drop files on the window. XML, XLSX, CSV, text, PCAP, archives and evidence files.",
                ));
            }
            for path in req.files.iter().take(5) {
                hint(ui, file_name(path));
            }
            let mut ok = !req.files.is_empty();
            let contains_package = req.files.iter().any(|f| package(&file_name(f)));
            let only_packages = ok && req.files.iter().all(|f| package(&file_name(f)));
            if contains_package {
                pass.input(ui, t(
                    "Hasło pakietu, jeśli jest zaszyfrowany",
                    "Password for encrypted archives",
                ), "", t);
                hint(ui, t(
                    "Przed scaleniem zostanie utworzona spójna kopia projektu.",
                    "A consistent recovery copy will be made before merging.",
                ));
            } else {
                pass.clear();
            }
            let wants_attachment = req.mapping.section == "attachment"
                || req.files.iter().any(|f| attachment(&file_name(f)));
            let only_attachment = req.mapping.section == "attachment"
                || ok
                    && req
                        .files
                        .iter()
                        .all(|f| attachment(&file_name(f)) || package(&file_name(f)));
            if !only_packages {
                if !only_attachment || record.is_none() {
                    mapping_controls(ui, &mut req.mapping, en, &mut format_term);
                    if req.mapping.domain.is_empty() && !only_attachment {
                        if app.idx.domains.len() <= 10 {
                            ui.horizontal_wrapped(|ui| {
                                for d in app.idx.domains.iter().filter(|v| !v.starts_with("if:")) {
                                    if link(ui, d).clicked() {
                                        req.mapping.domain = d.clone()
                                    }
                                }
                            });
                        }
                        hint(ui, t(
                            "Podaj obiekt i domenę L2, np. PV-01 / OT.",
                            "Provide a site and L2 domain such as PV-01 / OT.",
                        ));
                        ok = false;
                    }
                }
                if record.is_none() && !p.data.assets.is_empty() {
                    choose_asset(ui, &p, &mut req.mapping.asset, en, &mut find);
                }
                if wants_attachment {
                    message(ui, Tone::Note, t(
                        "Załącznik pozostaje niezmienionym dowodem. Dołącz tylko pliki po redakcji sekretów. PDF nie odtwarza bazy danych.",
                        "Attachments remain intact. Remove secrets from them before import. A PDF cannot restore a database.",
                    ));
                    field_line(ui, t("Opis dowodu", "Evidence description"), &mut req.description);
                    check(ui, &mut req.restricted, t(
                        "Zastrzeżony • ponowne hasło przy dostępie",
                        "Restricted • re-enter password to access",
                    ));
                    if req.restricted && !secure {
                        error(ui, t(
                            "Najpierw utwórz zaszyfrowaną kopię projektu.",
                            "Create an encrypted working copy first.",
                        ));
                        ok = false
                    }
                    if req.description.trim().is_empty() {
                        ok = false
                    }
                }
                if !only_attachment {
                    if req.mapping.section == "capture"
                        || req.files.iter().any(|f| {
                            matches!(
                                feed::extension(&file_name(f)).as_str(),
                                "pcap" | "pcapng" | "cap"
                            )
                        })
                    {
                        ok &= choices.capture(app, ui, &mut req);
                    } else {
                        req.force_select = false;
                        req.mapping.interfaces.clear();
                    }

                    let collapse =
                        egui::CollapsingHeader::new(t("Arkusz, kolumny i czas obserwacji", "Worksheet, mapping and time")).show(ui, |ui| {
                            if !profiles.is_empty() {
                                ui.horizontal_wrapped(|ui| {
                                    for (name, value) in &profiles {
                                        if chip(ui, false, I::Bookmark, name).clicked()
                                            && let Ok(profile) =
                                                serde_json::from_str::<Mapping>(value)
                                        {
                                            req.force_select = !profile.interfaces.is_empty();
                                            req.mapping = profile;
                                            mapping_name = name.clone()
                                        }
                                    }
                                });
                            }
                            ui.columns(2, |cols| {
                                input(
                                    &mut cols[0],
                                    t("Arkusz XLSX", "XLSX sheet"),
                                    &mut req.mapping.sheet,
                                    t("Pierwszy", "First"),
                                );
                                input(
                                    &mut cols[1],
                                    t("Wersja eksportu", "Source version"),
                                    &mut req.mapping.version,
                                    "",
                                );
                            });
                            input(ui, t("Czas UTC, data lub ms epoki", "UTC timestamp, date or epoch ms"), &mut time, "2026-12-16T08:30:00Z");
                            ui.horizontal_wrapped(|ui| {
                                for (title, v) in [
                                    ("Auto", None),
                                    (";", Some(b';')),
                                    (",", Some(b',')),
                                    ("TAB", Some(b'\t')),
                                    ("|", Some(b'|')),
                                ] {
                                    if tab(ui, req.mapping.separator == v, title).clicked() {
                                        req.mapping.separator = v;
                                    }
                                }
                            });
                            choices.table(app, ui, &mut req.mapping, &mut col, &mut key);
                            column_editor(ui, &mut req.mapping, &mut col, &mut key, t);
                            field_line(ui, t("Zapisz profil pod nazwą", "Save profile as"), &mut mapping_name);
                        });
                    control(&collapse.header_response, t("Arkusz, kolumny i czas obserwacji", "Worksheet, mapping and time"));
                    req.mapping.observed = if time.trim().is_empty() {
                        0
                    } else {
                        catalog::parse_at(time.trim()).unwrap_or(-1)
                    };
                    if req.mapping.observed < 0 {
                        error(ui, t("Sprawdź czas obserwacji.", "Check observation time."));
                        ok = false
                    }
                    if !p.demo {
                        check(ui, &mut req.remember, t(
                            "Przypisz do kolejnych audytów na tym komputerze",
                            "Assign to future audits on this computer",
                        ));
                    } else {
                        hint(ui, t(
                            "DEMO • Przykład pomija przypisane pliki przy ponownych audytach.",
                            "DEMO • Subsequent training runs ignore assigned files.",
                        ));
                    }
                }
            }
            hr(ui);
            overline(ui, t("Konflikt wersji", "Revision conflicts"));
            ui.horizontal_wrapped(|ui| {
                for (v, s) in [
                    (Resolution::Keep, t("Zachowaj lokalną", "Keep local")),
                    (Resolution::Incoming, t("Przyjmij importowaną", "Use incoming")),
                    (Resolution::Revision, t("Osobna rewizja", "Separate revision")),
                ] {
                    if tab(ui, req.policy == v, s).clicked() {
                        req.policy = v;
                    }
                }
            });
            if !ok {
                hint(ui, t(
                    "Wybierz pliki i uzupełnij wymagane pola.",
                    "Choose files and fill the required fields.",
                ));
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled_ui(ok && app.running.is_none(), |ui| {
                        main_button(ui, I::Eye, t("Podgląd zmian", "Preview changes"))
                    })
                    .inner
                    .clicked()
                {
                    let request = req.clone();
                    let preset = mapping_name.trim().to_owned();
                    let rev = p.revision;
                    if !preset.is_empty() && !catalog::safe_key(&preset) {
                        app.alert(Tone::Bad, t("Zmień nazwę profilu.", "Change the profile name."));
                        return false;
                    }
                    let password = pass.take();
                    app.work(
                        Job::Import,
                        t("Podgląd importu", "Import preview"),
                        true,
                        move |work| {
                            let (next, result) =
                                preview(&work, &p, &request, secure, password.expose())?;
                            Ok((next, result, request))
                        },
                        move |app, (next, result, req)| {
                            app.review_import(rev, next, result, req, preset)
                        },
                    );
                }
                if app.running.as_ref().is_some_and(|r| r.kind == Job::Import)
                    && small(ui, I::Clock, t("Postęp", "Progress")).clicked()
                {
                    app.busy_detail()
                }
                flat(ui, t("Zamknij", "Close")).clicked()
            })
            .inner
        }))
    }
    fn review_import(
        &mut self,
        rev: u64,
        next: Project,
        result: Plan,
        req: Request,
        preset: String,
    ) {
        let t = self.tr();
        let original = self.data();
        let next = Arc::new(next);
        let en = self.en();
        let counts = Counts::of(&next);
        let summary = result.total;
        let actual = result.actual;
        let path = self.session.as_ref().unwrap().file.path.clone();
        let mut acknowledged = false;
        let rejected = !result.problems.is_empty();
        self.popup(Layer::new(t("Podgląd zmian", "Preview changes"), 700., move |app, ui| {
            ui.horizontal_wrapped(|ui| {
                for (n, title) in [
                    (0, t("Nowe", "New")),
                    (1, t("Zmienione", "Changed")),
                    (2, t("Bez zmian", "Unchanged")),
                    (3, t("Konflikty", "Conflicts")),
                    (4, t("Odrzucone", "Rejected")),
                    (5, t("Brakujące", "Missing")),
                ] {
                    badge(
                        ui,
                        if n == 4 && summary[n] > 0 {
                            Tone::Bad
                        } else if n >= 3 && summary[n] > 0 {
                            Tone::Note
                        } else {
                            Tone::Neutral
                        },
                        &format!("{title}   {}", summary[n]),
                    );
                }
            });
            hint(ui, path.display().to_string());
            hint(
                ui,
                format!(
                    "{}   {}    /    {}   {}    /    {}   {}",
                    t("Rekordy po scaleniu", "Resulting records"),
                    counts.assets + counts.records,
                    t("Dowody", "Evidence"),
                    counts.files,
                    t("Raporty", "Reports"),
                    counts.reports
                ),
            );
            if rejected {
                message(ui, Tone::Bad, t(
                    "Grupa nie zostanie scalona. Sprawdź odrzucone pliki i ponów import z oryginałów.",
                    "No files will be merged. Review rejected files and retry using the originals.",
                ));
                if !result.quarantine.is_empty() {
                    hint(ui, t(
                        "Kwarantanna zachowa tylko metadane odrzuconych źródeł.",
                        "Quarantine stores only rejected source metadata.",
                    ));
                }
            }
            for reason in result.problems.iter().take(25) {
                error(ui, reason);
            }
            for n in result.notes.iter().take(12) {
                hint(ui, n);
            }
            egui::CollapsingHeader::new(t("Pliki i typy źródeł", "Files and source types")).show(ui, |ui| {
                for (name, kind, n) in &result.rows {
                    key_value(ui, name, &format!("{kind}  /  {n}"));
                }
            });
            if !result.changes.is_empty() {
                hr(ui);
                overline(ui, t("Różnice pól • do 1000 pozycji", "Field changes • up to 1,000 items"));
                ScrollArea::vertical()
                    .id_salt("delta")
                    .max_height(240.)
                    .show_rows(ui, 64., result.changes.len(), |ui, range| {
                        for ix in range {
                            let d = &result.changes[ix];
                            let c = colors(ui);
                            let w = ui.available_width();
                            let (r, response) =
                                ui.allocate_exact_size(vec2(w, 64.), Sense::hover());
                            ui.painter()
                                .rect_filled(r, 9, if d.conflict { c.cream } else { c.bg });
                            let note = format!(
                                "{}  /  {}  /  {}",
                                d.name,
                                catalog::label(&d.field, en),
                                short(d.id)
                            );
                            text(
                                ui.painter(),
                                r.min + vec2(12., 17.),
                                &note,
                                bold(13.5),
                                c.ink,
                                w - 24.,
                            );
                            text(
                                ui.painter(),
                                r.min + vec2(12., 41.),
                                &d.before,
                                font(13.5),
                                c.dim,
                                w * 0.45 - 10.,
                            );
                            icon(
                                ui.painter(),
                                I::Right,
                                r.min + vec2(w * 0.48, 41.),
                                16.,
                                c.accent,
                            );
                            text(
                                ui.painter(),
                                r.min + vec2(w * 0.53, 41.),
                                &d.after,
                                bold(13.5),
                                c.ink,
                                w * 0.45 - 10.,
                            );
                            response.on_hover_text(format!("{note}\n{}\n{}", d.before, d.after));
                        }
                    });
            }
            if summary[5] > 0 {
                message(ui, Tone::Note, t(
                    "Brakujące wpisy nie zostaną usunięte.",
                    "Missing entries will be retained.",
                ));
            }
            if summary[3] > 0 {
                let s = match req.policy {
                    Resolution::Keep => t("Zachowaj lokalną", "Keep local"),
                    Resolution::Incoming => t("Przyjmij importowaną", "Use incoming"),
                    Resolution::Revision => t("Osobna rewizja", "Separate revision"),
                };
                check(
                    ui,
                    &mut acknowledged,
                    &format!("{} • {s}", t("Potwierdzam decyzję", "I confirm")),
                );
            }
            hr(ui);
            ui.horizontal_wrapped(|ui| {
                if small(ui, I::Back, t("Wstecz", "Back")).clicked() {
                    return true;
                }
                if rejected {
                    if !result.quarantine.is_empty()
                        && small(ui, I::Warn, t("Zapisz w kwarantannie", "Quarantine")).clicked()
                    {
                        let data = result.quarantine.clone();
                        app.edit(
                            t("Kwarantanna", "Quarantine"),
                            true,
                            move |p| {
                                for s in data {
                                    let id = s.id;
                                    if !p.data.sources.contains_key(&id) {
                                        p.reg().sources.insert(id, s);
                                        p.stamp("quarantine", id)
                                    }
                                }
                                Ok(())
                            },
                            move |app, _| {
                                app.clear_layers();
                                app.alert(Tone::Note, t("Zapisano powody odrzucenia.", "Rejection reasons saved."));
                            },
                        );
                    }
                } else if ui
                    .add_enabled_ui(
                        (summary[3] == 0 || acknowledged) && app.running.is_none(),
                        |ui| main_button(ui, I::Check, t("Scal i zapisz", "Merge and save")),
                    )
                    .inner
                    .clicked()
                {
                    let data = next.clone();
                    let request = req.clone();
                    let mut f = app.session.as_ref().unwrap().file.clone();
                    let old = original.clone();
                    let name = preset.clone();
                    let mut ids = result.updated.clone();
                    ids.extend(&result.imported);
                    if app.data().revision != rev {
                        app.alert(Tone::Bad, t("Projekt zmieniono. Ponów podgląd.", "Project changed. Repeat preview."));
                        return true;
                    }
                    app.work(
                        Job::Import,
                        t("Scalanie", "Merging"),
                        false,
                        move |_| {
                            if f.pending(&old) {
                                f.flush(&old, false)?;
                            }
                            let backup = f.pin_copy(&old)?;
                            let index = Index::prepare(&data, en);
                            f.flush(&data, true)?;
                            Ok((data, index, f, backup))
                        },
                        move |app, (p, index, file, backup)| {
                            app.undo =
                                Some((p.revision, app.data(), t("Import", "Import").to_owned()));
                            let s = app.session.as_mut().unwrap();
                            s.data = p.clone();
                            s.profile.last_domain = request.mapping.domain.clone();
                            if !name.is_empty()
                                && let Ok(json) = serde_json::to_string(&request.mapping)
                            {
                                s.profile.mapping.insert(name, json);
                            }
                            if request.remember && !p.demo {
                                for path in request.files {
                                    let filename = file_name(&path);
                                    if attachment(&filename)
                                        || package(&filename)
                                        || request.mapping.section == "attachment"
                                    {
                                        continue;
                                    }
                                    s.profile.assigned.retain(|i| i.path != path);
                                    s.profile.assigned.push(settings::InputFile {
                                        path,
                                        mapping: request.mapping.clone(),
                                        enabled: true,
                                    });
                                }
                            }
                            app.idx = Arc::new(index);
                            app.written(file);
                            app.clear_layers();
                            app.options_changed();
                            app.popup(Layer::new(t("Import zakończony", "Import complete"), 510., move |app, ui| {
                                message(
                                    ui,
                                    Tone::Good,
                                    &format!(
                                        "{}   {}      /      {}   {}      /      {}   {}",
                                        t("Nowe", "New"),
                                        actual[0],
                                        t("Zmienione", "Updated"),
                                        actual[1],
                                        t("Bez zmian", "Unchanged"),
                                        actual[2]
                                    ),
                                );
                                hint(ui, t(
                                    "Podsumowanie uwzględnia źródła, dowody, migawki i wydania raportów.",
                                    "Counts include sources, evidence, snapshots and report editions.",
                                ));
                                if summary[4] > 0 {
                                    message(
                                        ui,
                                        Tone::Note,
                                        &format!("{}   {}", t("Pominięte przy scalaniu", "Excluded from merge"), summary[4]),
                                    );
                                }
                                key_value(ui, t("Kopia przed scaleniem", "Backup before merge"), &backup.display().to_string());
                                if main_button(ui, I::Folder, t("Otwórz dane", "Open data")).clicked() {
                                    app.list(
                                        t("Zaimportowano", "Imported"),
                                        ids.iter()
                                            .copied()
                                            .filter(|id| inspect::item(&p, *id).is_some())
                                            .collect(),
                                    );
                                    return true;
                                }
                                false
                            }));
                        },
                    );
                }
                false
            })
            .inner
        }))
    }
}
