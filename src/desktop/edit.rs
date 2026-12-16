use super::forms::{choose, key_label, value_box};
use super::*;
use settings::Draft;
pub(super) fn editable(section: &str) -> bool {
    (section == "asset" || catalog::group(section).is_some())
        && !catalog::computed(section)
        && !matches!(section, "attachment" | "traffic_series" | "capture")
}

#[derive(Default)]
struct Editor {
    group: String,
    design: bool,
    custom: String,
    search: String,
    term: String,
    refs: String,
    filter: String,
    new_value: String,
    products: bool,
    changed: bool,
    staged: bool,
}
fn safe_fields(f: &Fields) -> bool {
    f.iter()
        .all(|(k, v)| catalog::safe_key(k) && !catalog::secret_value(v))
        && f.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() < 262144
}
fn valid_draft(d: &Draft) -> bool {
    d.asset.as_ref().is_none_or(|a| {
        safe_fields(&a.data) && safe_fields(&a.design) && !catalog::secret_value(&a.domain)
    }) && d
        .record
        .as_ref()
        .is_none_or(|r| safe_fields(&r.data) && !catalog::secret_value(&r.domain))
}
fn draft_info(d: &Draft) -> (Id, &str, &str) {
    if let Some(a) = &d.asset {
        (a.id, "asset", a.name())
    } else if let Some(r) = &d.record {
        (r.id, &r.section, r.name())
    } else {
        (Id::nil(), "", "")
    }
}
fn attempt(d: &Draft, p: &Project, en: bool) -> Result<()> {
    let t = language(en);
    let (id, kind, _) = draft_info(d);
    ensure!(
        !id.is_nil() && editable(kind),
        "{}",
        t(
            "Ta pozycja jest tylko do odczytu.",
            "This entry is read-only."
        )
    );
    if let Some(a) = &d.asset {
        ensure!(
            !a.name().trim().is_empty(),
            "{}",
            t("Podaj nazwę aktywa.", "Enter an asset name.")
        );
        ensure!(
            !a.domain.trim().is_empty(),
            "{}",
            t(
                "Podaj domenę. Dla sprzętu offline podaj obiekt lub grupę lokalizacji.",
                "Specify a domain. Use a site or location group for offline equipment."
            )
        );
        ensure!(
            a.links
                .iter()
                .all(|i| *i != id
                    && (p.data.assets.contains_key(i) || p.data.records.contains_key(i))),
            "{}",
            t(
                "Sprawdź odnośniki. Dozwolone są UUID innych aktywów i wpisów.",
                "Review references. Use other asset and register UUIDs."
            )
        );
        catalog::validate_asset(a)?;
    } else if let Some(r) = &d.record {
        ensure!(
            !r.domain.trim().is_empty(),
            "{}",
            t(
                "Podaj domenę lub zakres organizacyjny.",
                "Enter a domain or organisational scope."
            )
        );
        ensure!(
            r.refs.iter().all(|i| *i != id
                && (p.data.assets.contains_key(i)
                    || p.data.records.contains_key(i)
                    || p.data.files.contains_key(i)
                    || p.data.sources.contains_key(i))),
            "{}",
            t(
                "Sprawdź powiązania i usuń odwołania do bieżącego wpisu.",
                "Check links and remove self references."
            )
        );
        ensure!(
            r.data.values().any(|v| !v.trim().is_empty()),
            "{}",
            t(
                "Uzupełnij co najmniej jedno pole.",
                "Fill in at least one field."
            )
        );
        catalog::validate_record(r)?;
        catalog::validate_approval(&p.data, r)?;
    }
    Ok(())
}
fn changed_since(d: &Draft, p: &Project) -> bool {
    let (id, _, _) = draft_info(d);
    let version = p
        .data
        .asset(id)
        .map(|a| a.rev)
        .or_else(|| p.data.records.get(&id).map(|r| r.revision));
    if d.is_new {
        version.is_some()
    } else {
        version != Some(d.rev)
    }
}
fn choices(ui: &mut Ui, idx: &Index, v: &mut String, en: bool) -> bool {
    let t = language(en);
    let title = t("Domena lub zakres", "Domain or scope");
    let mut changed = false;
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.;
        let l = label(ui, title, 13.4, true, colors(ui).ink);
        ui.horizontal(|ui| {
            let e = egui::TextEdit::singleline(v)
                .hint_text(t("Np. obiekt / segment", "Site / segment"))
                .margin(Margin::symmetric(10, 9))
                .char_limit(240)
                .desired_width((ui.available_width() - 68.).max(40.));
            let r = ui.add(e).labelled_by(l.id);
            control(&r, title);
            changed |= r.changed();
            let b = tool(ui, I::Down, t("Znane domeny", "Known domains"));
            egui::Popup::menu(&b).show(|ui| {
                if idx.domains.is_empty() {
                    hint(
                        ui,
                        t(
                            "Utwórz pierwszą domenę w polu tekstowym.",
                            "Enter the first domain in the text field.",
                        ),
                    );
                }
                ScrollArea::vertical().max_height(240.).show(ui, |ui| {
                    for domain in &idx.domains {
                        if forms::select(ui, title, v, domain.clone(), domain) {
                            changed = true;
                            ui.close()
                        }
                    }
                });
            });
        });
        if v.trim().is_empty() {
            hint(
                ui,
                t(
                    "Wymagany zakres, również dla sprzętu offline.",
                    "A scope is required, even for offline assets.",
                ),
            );
        }
    });
    changed
}
fn two(ui: &mut Ui, mut body: impl FnMut(&mut Ui, usize)) {
    if ui.available_width() >= 502. {
        ui.columns(2, |cols| {
            body(&mut cols[0], 0);
            body(&mut cols[1], 1)
        })
    } else {
        for i in 0..2 {
            ui.push_id(i, |ui| body(ui, i));
        }
    }
}
fn custom_keys(keys: &[&str], data: &Fields) -> Vec<String> {
    data.keys()
        .filter(|k| !keys.contains(&k.as_str()))
        .cloned()
        .collect()
}
fn custom(
    ui: &mut Ui,
    idx: &Index,
    state: &mut Editor,
    keys: &[&str],
    section: &str,
    fields: &mut Fields,
    en: bool,
) -> bool {
    let t = language(en);
    let mut changed = false;
    hint(
        ui,
        t(
            "Nazwij pole bez danych uwierzytelniających. Zostanie dodane do słownika tabeli.",
            "Choose a name without credentials. It will be added to the data dictionary.",
        ),
    );
    two(ui, |ui, i| {
        if i == 0 {
            field_line(ui, t("Nowe pole", "New field"), &mut state.custom);
        } else {
            field_line(ui, t("Wartość pola", "Field value"), &mut state.new_value);
        }
    });
    let key = state.custom.trim();
    let allowed = catalog::safe_key(key)
        && !keys.contains(&key)
        && !fields.contains_key(key)
        && !catalog::secret_value(&state.new_value);
    if !key.is_empty() && !allowed {
        error(
            ui,
            t(
                "Sprawdź unikalność nazwy i usuń sekrety.",
                "Choose a unique name and remove any secrets.",
            ),
        );
    }
    if ui
        .add_enabled_ui(allowed, |ui| {
            small(ui, I::Add, t("Dodaj pole", "Add field"))
        })
        .inner
        .clicked()
    {
        fields.insert(key.to_owned(), std::mem::take(&mut state.new_value));
        state.custom.clear();
        changed = true
    }
    for k in custom_keys(keys, fields) {
        ui.push_id(&k, |ui| {
            let label = idx.label(&k, en);
            if label != k {
                hint(ui, format!("{}  /  {}", t("Klucz pola", "Field key"), k));
            }
            changed |= value_box(ui, label, section, &k, fields.get_mut(&k).unwrap(), en);
        });
    }
    changed
}
fn reference_picker(
    ui: &mut Ui,
    p: &Project,
    idx: &Index,
    (id, links): (Id, &mut Ids),
    term: &mut String,
    is_asset: bool,
    en: bool,
) -> bool {
    let t = language(en);
    let mut changed = false;
    hint(
        ui,
        t(
            "Powiąż inne pozycje przez UUID. Przy współdzielonym systemie wskaż wszystkie właściwe usługi i obiekty.",
            "Link entries by UUID. For a shared system, choose every applicable service and site.",
        ),
    );
    let mut remove = None;
    for link_id in links.iter() {
        let record = inspect::item(p, *link_id);
        let caption = record.map_or_else(
            || link_id.to_string(),
            |(k, v)| {
                format!(
                    "{}  /  {}  •  {}",
                    inspect::category(k, en),
                    clip(v, 38),
                    short(*link_id)
                )
            },
        );
        ui.horizontal(|ui| {
            if tiny(
                ui,
                I::Close,
                &format!("{}  /  {}", t("Odłącz", "Unlink"), caption),
            )
            .clicked()
            {
                remove = Some(*link_id)
            }
            wrap(ui, caption);
        });
    }
    if let Some(id) = remove {
        links.remove(&id);
        changed = true
    }
    hr(ui);
    search(
        ui,
        term,
        t(
            "Szukaj po nazwie, treści lub UUID",
            "Search by title, content or UUID",
        ),
        ui.available_width(),
    );
    let q = term.trim().to_lowercase();
    let mut add = None;
    let group = |id: &Id| {
        p.data.assets.contains_key(id)
            || p.data.records.contains_key(id)
            || !is_asset && (p.data.files.contains_key(id) || p.data.sources.contains_key(id))
    };
    let mut options: Vec<_> = idx
        .hits
        .keys()
        .filter(|k| **k != id && !links.contains(k) && group(k) && idx.matches(k, &q))
        .copied()
        .take(500)
        .collect();
    options.sort_by_key(|i| {
        inspect::item(p, *i).map(|(k, n)| {
            (
                matches!(k, "finding" | "flow" | "asset"),
                k,
                n.to_lowercase(),
            )
        })
    });
    hint(
        ui,
        t(
            "Do 500 wyników. Zawęź wyszukiwanie, aby znaleźć pozostałe.",
            "Up to 500 matches. Refine the query for other entries.",
        ),
    );
    ScrollArea::vertical()
        .id_salt("links")
        .max_height(260.)
        .show_rows(ui, 33., options.len(), |ui, range| {
            for i in range {
                let k = options[i];
                if let Some((kind, what)) = inspect::item(p, k) {
                    let caption = format!(
                        "{}   /   {}   •   {}",
                        inspect::category(kind, en),
                        clip(what, 40),
                        short(k)
                    );
                    if small(ui, I::Add, &caption)
                        .on_hover_text(k.to_string())
                        .clicked()
                    {
                        add = Some(k)
                    }
                }
            }
        });
    if let Some(id) = add {
        changed |= links.insert(id)
    }
    changed
}
fn asset_catalogue(
    ui: &mut Ui,
    p: &Project,
    a: &mut Asset,
    design: bool,
    state: &mut Editor,
    en: bool,
) -> bool {
    let t = language(en);
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        if chip(
            ui,
            state.products,
            I::Database,
            t("Katalog urządzeń", "Device catalogue"),
        )
        .clicked()
        {
            state.products = !state.products
        }
        hint(
            ui,
            t(
                "Sugestie. Sprawdź model na tabliczce.",
                "Suggestions. Verify the model on the label.",
            ),
        );
    });
    if !state.products {
        return false;
    }
    search(
        ui,
        &mut state.filter,
        t("Producent lub rodzina", "Vendor or family"),
        ui.available_width(),
    );
    let q = state.filter.to_lowercase();
    let built_in = catalog::PRODUCTS
        .iter()
        .map(|(manufacturer, family, role)| (*manufacturer, *family, *role, ""));
    let custom = p.data.rows("catalog").filter(|rec| rec.approved).map(|r| {
        (
            r.get("vendor"),
            r.get("family"),
            r.get("role"),
            r.get("model"),
        )
    });
    let mut apply = None;
    ScrollArea::vertical()
        .id_salt("product-list")
        .max_height(163.)
        .show(ui, |ui| {
            for (v, f, role, m) in built_in.chain(custom) {
                let text = format!("{v}  {f}  {m}    /    {}", catalog::role_label(role, en));
                if !q.is_empty() && !text.to_lowercase().contains(&q) {
                    continue;
                }
                if small(ui, I::Add, &text).clicked() {
                    apply = Some((v, f, role, m))
                }
            }
        });
    if let Some((v, f, role, m)) = apply {
        for (k, v) in [("vendor", v), ("family", f), ("role", role), ("model", m)] {
            if v.is_empty() {
                continue;
            }
            if design {
                a.design.insert(k.into(), v.into());
            } else if a.value(k) != v {
                a.data.insert(k.into(), v.into());
                a.approved.remove(k);
            }
        }
        changed = true;
        state.products = false;
    }
    changed
}

fn render_asset(
    ui: &mut Ui,
    p: &Project,
    idx: &Index,
    a: &mut Asset,
    state: &mut Editor,
    en: bool,
) -> bool {
    let t = language(en);
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        if tab(ui, !state.design, t("Rejestr", "Recorded")).clicked() {
            state.design = false
        }
        if tab(ui, state.design, t("Projektowane", "Design")).clicked() {
            state.design = true
        }
        hint(
            ui,
            if state.design {
                t(
                    "Założenia projektu pozostają oddzielne.",
                    "Design targets are kept separately.",
                )
            } else {
                t(
                    "Zatwierdzaj wyłącznie zweryfikowane pola.",
                    "Only approve verified values.",
                )
            },
        );
    });
    let groups: Vec<_> = catalog::asset_groups(if state.design && a.design.contains_key("role") {
        field(&a.design, "role")
    } else {
        a.value("role")
    })
    .collect();
    if !groups.iter().any(|g| g.key == state.group)
        && !matches!(state.group.as_str(), "links" | "custom" | "other")
    {
        state.group = "main".into()
    }
    ui.horizontal_wrapped(|ui| {
        for g in &groups {
            if tab(ui, state.group == g.key, g.title(en)).clicked() {
                state.group = g.key.to_owned()
            }
        }
        for (k, label) in [
            ("custom", t("Pola własne", "Custom fields")),
            ("links", t("Powiązania", "Links")),
            ("other", t("Inne role", "Other roles")),
        ] {
            if tab(ui, state.group == k, label).clicked() {
                state.group = k.into()
            }
        }
    });
    rule(ui);
    if state.group == "links" {
        return reference_picker(ui, p, idx, (a.id, &mut a.links), &mut state.refs, true, en);
    }
    if state.group == "custom" {
        let keys: Vec<_> = catalog::ASSET_GROUPS
            .iter()
            .flat_map(|g| g.fields())
            .collect();
        let data = if state.design {
            &mut a.design
        } else {
            &mut a.data
        };
        let before = data.clone();
        let changed = custom(ui, idx, state, &keys, "asset", data, en);
        if !state.design && changed {
            for (k, v) in data {
                if before.get(k) != Some(v) {
                    a.approved.remove(k);
                }
            }
        }
        return changed;
    }
    if state.group == "main" {
        if !state.design {
            two(ui, |ui, col| {
                if col == 0 {
                    changed |= choices(ui, idx, &mut a.domain, en)
                } else {
                    changed |= choose(
                        ui,
                        t("Faza", "Lifecycle"),
                        &mut a.lifecycle,
                        catalog::LIFECYCLES,
                        en,
                        false,
                    )
                }
            });
        }
        changed |= asset_catalogue(ui, p, a, state.design, state, en);
    }
    let keys = if state.group == "other" {
        let mut keys = vec![];
        for g in catalog::ASSET_GROUPS.iter().filter(|g| !groups.contains(g)) {
            for key in g.fields() {
                if !keys.contains(&key) {
                    keys.push(key)
                }
            }
        }
        keys
    } else {
        groups
            .iter()
            .find(|g| g.key == state.group)
            .into_iter()
            .flat_map(|g| g.fields())
            .collect::<Vec<_>>()
    };
    for block in keys.chunks(2) {
        two(ui, |ui, col| {
            let Some(&k) = block.get(col) else { return };
            ui.push_id((state.design, k), |ui| {
                let mut v = if state.design {
                    field(&a.design, k)
                } else {
                    a.value(k)
                }
                .to_owned();
                let title = idx.label(k, en);
                if value_box(ui, title, "asset", k, &mut v, en) {
                    if state.design {
                        a.design.insert(k.into(), v.clone());
                    } else {
                        a.data.insert(k.into(), v.clone());
                        a.approved.remove(k);
                    }
                    changed = true
                }
                if !state.design {
                    let mut approved = a.approved.contains(k);
                    let can_approve =
                        !v.trim().is_empty() && catalog::validate_field(k, &v, en).is_ok();
                    ui.horizontal_wrapped(|ui| {
                        let name = t("Zatwierdzone", "Approved");
                        let resp = ui
                            .add_enabled_ui(can_approve, |ui| check(ui, &mut approved, name))
                            .inner;
                        control(&resp, &format!("{name}  /  {title}"));
                        if resp.changed() {
                            if approved {
                                a.data.insert(k.into(), v.clone());
                                a.approved.insert(k.into());
                            } else {
                                a.approved.remove(k);
                            }
                            changed = true
                        }
                        if let Some(e) = a.observed(k)
                            && small(ui, I::Eye, t("Z obserwacji", "Use observation"))
                                .on_hover_text(clip(&e.value, 290))
                                .clicked()
                        {
                            a.data.remove(k);
                            a.approved.remove(k);
                            changed = true
                        }
                    });
                }
                if k == "name" && v.trim().is_empty() && !state.design {
                    error(ui, t("Podaj nazwę aktywa.", "Enter an asset name."));
                }
            });
        });
    }
    changed
}
fn foreign_key(
    ui: &mut Ui,
    r: &mut Record,
    key: &str,
    p: &Project,
    idx: &Index,
    state: &mut Editor,
    en: bool,
) -> bool {
    let t = language(en);
    let kind = match key {
        "entity"
            if matches!(
                r.section.as_str(),
                "public" | "evidence" | "jurisdiction" | "site" | "service" | "exception"
            ) =>
        {
            "entity"
        }
        "from" | "to"
            if matches!(
                r.section.as_str(),
                "design"
                    | "cable"
                    | "serial"
                    | "lldp"
                    | "cdp"
                    | "stack"
                    | "mlag"
                    | "vpn"
                    | "wan"
                    | "allowed"
                    | "flow"
                    | "route"
                    | "standard"
            ) =>
        {
            "asset"
        }
        "device"
            if matches!(
                r.section.as_str(),
                "port" | "if_mib" | "bridge" | "fdb" | "stp" | "lag" | "vlan"
            ) =>
        {
            "asset"
        }
        "service" if r.section == "jurisdiction" => "service",
        "interface_id" if r.section == "address" => "interface",
        _ => return false,
    };
    let current = r.get(key).parse::<Id>().ok();
    let label = current
        .and_then(|id| inspect::item(p, id))
        .map(|(_, n)| clip(n, 18))
        .unwrap_or_else(|| inspect::category(kind, en).to_string());
    let b = small(ui, I::Link, &format!("{}  /  {label}", t("Wskaż", "Link")));
    let mut add = None;
    egui::Popup::from_toggle_button_response(&b)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_width(290_f32.min(ui.ctx().content_rect().width() - 55.));
            search(
                ui,
                &mut state.term,
                t("Filtruj po nazwie lub UUID", "Find name or UUID"),
                ui.available_width(),
            );
            let q = state.term.trim().to_lowercase();
            let ids = if kind == "asset" {
                &idx.assets[..]
            } else {
                idx.ids(kind)
            };
            let rows: Vec<_> = ids
                .iter()
                .filter(|id| idx.matches(id, &q))
                .copied()
                .take(500)
                .collect();
            if rows.is_empty() {
                hint(
                    ui,
                    t(
                        "Brak pasujących wpisów. Najpierw dodaj je w rejestrze.",
                        "No matching entries. Add them to the register first.",
                    ),
                );
            }
            ScrollArea::vertical()
                .max_height(240.)
                .show_rows(ui, 33., rows.len(), |ui, range| {
                    for n in range {
                        let id = rows[n];
                        if let Some((_, name)) = inspect::item(p, id) {
                            let caption = format!("{}  •  {}", clip(name, 28), short(id));
                            if tab(ui, Some(id) == current, &caption)
                                .on_hover_text(id.to_string())
                                .clicked()
                            {
                                add = Some(id);
                                ui.close()
                            }
                        }
                    }
                });
        });
    if let Some(id) = add {
        r.data.insert(key.to_owned(), id.to_string());
        r.refs.insert(id);
        state.term.clear();
        return true;
    }
    false
}
fn render_record(
    ui: &mut Ui,
    p: &Project,
    idx: &Index,
    r: &mut Record,
    state: &mut Editor,
    en: bool,
) -> bool {
    let t = language(en);
    let mut changed = false;
    let section = r.section.clone();
    let keys: Vec<_> = catalog::group(&section)
        .into_iter()
        .flat_map(|g| g.fields())
        .collect();
    let overview: &[&str] = match section.as_str() {
        "check" => &[
            "name",
            "result",
            "answer",
            "evidence",
            "checked_by",
            "checked_on",
            "owner",
            "due",
            "note",
        ],
        "cable" | "design" | "serial" => &[
            "name",
            "label",
            "from",
            "to",
            "port_a",
            "port_b",
            "medium",
            "checked_by",
            "checked_on",
            "evidence",
        ],
        "task" => &[
            "name",
            "action",
            "owner",
            "due",
            "state",
            "priority",
            "criterion",
            "retest",
        ],
        "evidence" => &[
            "name",
            "rule",
            "entity",
            "scope",
            "result",
            "reason",
            "evidence",
            "reference",
            "verified",
            "approver",
        ],
        "risk" => &[
            "name",
            "owner",
            "probability",
            "impact",
            "consequence",
            "controls",
            "action",
            "due",
            "state",
        ],
        _ => &keys[..keys.len().min(8)],
    };
    let base: Vec<_> = overview
        .iter()
        .filter(|k| keys.contains(k))
        .copied()
        .collect();
    let other: Vec<_> = keys.iter().filter(|k| !base.contains(k)).copied().collect();
    if state.group.is_empty() {
        state.group = "main".into()
    }
    ui.horizontal_wrapped(|ui| {
        for (k, title) in [
            ("main", t("Podstawowe", "Overview")),
            ("advanced", t("Szczegóły", "Details")),
            ("links", t("Powiązania", "Links")),
            ("custom", t("Pola własne", "Custom fields")),
        ] {
            if tab(ui, state.group == k, title).clicked() {
                state.group = k.into()
            }
        }
        if !r.refs.is_empty() {
            badge(ui, Tone::Blue, &r.refs.len().to_string());
        }
    });
    rule(ui);
    match state.group.as_str() {
        "links" => {
            let old = r.asset;
            transfer::choose_asset(ui, p, &mut r.asset, en, &mut state.search);
            changed |= r.asset != old;
            hr(ui);
            changed |=
                reference_picker(ui, p, idx, (r.id, &mut r.refs), &mut state.refs, false, en);
        }
        "custom" => changed = custom(ui, idx, state, &keys, &section, &mut r.data, en),
        other_group => {
            if other_group == "main" {
                two(ui, |ui, col| {
                    if col == 0 {
                        changed |= choices(ui, idx, &mut r.domain, en)
                    } else {
                        let old = r.asset;
                        transfer::choose_asset(ui, p, &mut r.asset, en, &mut state.search);
                        changed |= r.asset != old;
                    }
                });
                if section == "check" {
                    for key in ["action", "criterion", "required", "discrepancy"] {
                        if !r.get(key).is_empty() {
                            key_value(ui, catalog::label(key, en), r.get(key));
                        }
                    }
                }
                if section == "public" {
                    hint(
                        ui,
                        t(
                            "Wskaż podmiot przyciskiem „Wskaż”. Wykaz obejmuje tylko ciągłe użycie potwierdzone przez administratora.",
                            "Link an entity using the Link button. Only continuous use confirmed by an administrator can reach the list.",
                        ),
                    );
                }
            } else {
                let stamp = iso(r.at);
                key_value(ui, t("Czas wpisu", "Entry time"), &stamp);
                if let Some(source) = r.source {
                    key_value(ui, t("Źródło", "Source"), &source.to_string());
                }
                if other.is_empty() {
                    hint(
                        ui,
                        t(
                            "Wszystkie standardowe pola znajdują się w pierwszej zakładce.",
                            "All standard fields are in Overview.",
                        ),
                    );
                }
            }
            let group = if other_group == "main" { base } else { other };
            for row in group.chunks(2) {
                two(ui, |ui, col| {
                    let Some(&key) = row.get(col) else { return };
                    ui.push_id(key, |ui| {
                        let mut v = r.get(key).to_owned();
                        if key == "group" && section == "template" {
                            if choose(
                                ui,
                                key_label(key, en),
                                &mut v,
                                &audit::templates::TYPES,
                                en,
                                true,
                            ) {
                                r.data.insert(key.into(), v);
                                changed = true
                            }
                        } else if value_box(ui, idx.label(key, en), &section, key, &mut v, en) {
                            r.data.insert(key.into(), v.clone());
                            changed = true;
                            if key == "at"
                                && let Some(at) = catalog::parse_at(&v)
                            {
                                r.at = at
                            }
                            if key == "entity"
                                && let Ok(id) = v.parse::<Id>()
                                && p.data
                                    .records
                                    .get(&id)
                                    .is_some_and(|e| e.section == "entity")
                            {
                                r.refs.insert(id);
                            }
                        }
                        changed |= foreign_key(ui, r, key, p, idx, state, en);
                    });
                });
            }
        }
    }
    if changed {
        r.approved = false
    }
    changed
}

fn compare(ui: &mut Ui, a: &Fields, b: &Fields, en: bool) {
    let t = language(en);
    let keys: BTreeSet<_> = a.keys().chain(b.keys()).collect();
    let mut differences = 0;
    for key in keys {
        if a.get(key) == b.get(key) {
            continue;
        }
        differences += 1;
        overline(ui, catalog::label(key, en));
        key_value(ui, t("Obecnie", "Current"), field(a, key));
        key_value(
            ui,
            t("Wersja porównywana", "Compared version"),
            field(b, key),
        );
    }
    if differences == 0 {
        hint(
            ui,
            t(
                "Wartości widocznych pól są zgodne. Sprawdź również zatwierdzenia i powiązania.",
                "The visible values match. Review approvals and links as well.",
            ),
        );
    }
}
fn asset_fields(a: &Asset) -> Fields {
    let mut v = a.all();
    v.insert("domain".into(), a.domain.clone());
    v.insert("lifecycle".into(), a.lifecycle.clone());
    v.insert(
        "approved".into(),
        a.approved.iter().cloned().collect::<Vec<_>>().join(", "),
    );
    v.insert(
        "links".into(),
        a.links
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    );
    v.insert(
        "attachments".into(),
        a.attachments
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    );
    for (k, s) in &a.design {
        v.insert(format!("D / {k}"), s.clone());
    }
    v
}
fn record_fields(r: &Record) -> Fields {
    let mut v = r.data.clone();
    v.insert("domain".into(), r.domain.clone());
    v.insert("approved".into(), r.approved.to_string());
    v.insert(
        "asset_uuid".into(),
        r.asset.map(|id| id.to_string()).unwrap_or_default(),
    );
    v.insert(
        "refs".into(),
        r.refs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    );
    v
}
fn resolve(ui: &mut Ui, p: &Project, d: &mut Draft, en: bool) -> bool {
    let t = language(en);
    message(
        ui,
        Tone::Note,
        t(
            "Rejestr zmienił się w tle. Sprawdź różnice. Zachowamy oba wpisy w historii, w tym aktualne obserwacje.",
            "A newer version was saved. Review differences. Both versions will remain in history, including current observations.",
        ),
    );
    if let Some(a) = &mut d.asset
        && let Some(current) = p.data.asset(a.id)
    {
        compare(ui, &asset_fields(current), &asset_fields(a), en);
        if small(
            ui,
            I::Refresh,
            t(
                "Przenieś szkic na bieżącą wersję",
                "Rebase draft on latest version",
            ),
        )
        .clicked()
        {
            a.observations = current.observations.clone();
            a.attachments.extend(&current.attachments);
            a.approved
                .retain(|k| a.data.get(k) == current.data.get(k) && current.approved.contains(k));
            a.rev = current.rev;
            d.rev = current.rev;
            return true;
        }
    }
    if let Some(r) = &mut d.record
        && let Some(current) = p.data.records.get(&r.id)
    {
        compare(ui, &record_fields(current), &record_fields(r), en);
        if small(
            ui,
            I::Refresh,
            t(
                "Przenieś szkic na bieżącą wersję",
                "Rebase draft on latest version",
            ),
        )
        .clicked()
        {
            r.approved = false;
            r.revision = current.revision;
            d.rev = current.revision;
            r.source = current.source;
            return true;
        }
    }
    if small(
        ui,
        I::Copy,
        t("Przygotuj osobny wpis", "Create a separate entry"),
    )
    .clicked()
    {
        let id = Id::new_v4();
        if let Some(a) = &mut d.asset {
            a.id = id;
            a.rev = 1;
            a.observations.clear();
            a.approved.clear()
        }
        if let Some(r) = &mut d.record {
            r.id = id;
            r.revision = 1;
            r.approved = false
        }
        d.rev = 1;
        d.is_new = true;
        return true;
    }
    false
}
impl App {
    pub(super) fn new_asset(&mut self) {
        let p = self.data();
        let mut a = Asset::new(&forms::scope_default(self), "", "");
        if !p.site.is_empty() {
            a.data.insert("site".into(), p.site.clone());
        }
        self.asset_form(a, true)
    }
    pub(super) fn new_record(&mut self, section: &str, asset: Option<Id>) {
        let domain = asset
            .and_then(|id| self.data().data.asset(id).map(|a| a.domain.clone()))
            .unwrap_or_else(|| forms::scope_default(self));
        let mut record = Record::new(section, &domain, Fields::new());
        record.asset = asset;
        if section == "task" {
            record.data = fields([("state", "todo"), ("priority", "normal")]);
        }
        self.record_form(record, true)
    }
    pub(super) fn edit_item(&mut self, id: Id) {
        let p = self.data();
        if let Some(old) = self.pref().drafts.get(&id) {
            let t = self.tr();
            let mut draft = old.clone();
            if let Some(a) = &mut draft.asset
                && let Some(current) = p.data.asset(id)
            {
                a.observations = current.observations.clone();
            }
            self.popup(Layer::new(
                t("Zachowany szkic", "Saved draft"),
                474.,
                move |app, ui| {
                    hint(ui, iso(draft.time));
                    if main_button(ui, I::History, t("Wznów edycję", "Resume editing")).clicked()
                    {
                        app.do_edit(draft.clone(), true);
                        return true;
                    }
                    if flat(ui, t("Otwórz wersję z rejestru", "Edit current version")).clicked() {
                        app.current_item(id);
                        return true;
                    }
                    false
                },
            ));
            return;
        }
        self.current_item(id);
    }
    fn current_item(&mut self, id: Id) {
        let p = self.data();
        if let Some(a) = p.data.asset(id) {
            self.asset_form(a.clone(), false)
        } else if let Some(r) = p.data.records.get(&id)
            && editable(&r.section)
        {
            self.record_form(r.clone(), false)
        }
    }
    pub(super) fn asset_form(&mut self, a: Asset, is_new: bool) {
        self.do_edit(
            Draft {
                time: now(),
                rev: a.rev,
                is_new,
                asset: Some(a),
                record: None,
            },
            false,
        )
    }
    pub(super) fn record_form(&mut self, r: Record, is_new: bool) {
        if !editable(&r.section) {
            return;
        }
        self.do_edit(
            Draft {
                time: now(),
                rev: r.revision,
                is_new,
                asset: None,
                record: Some(r),
            },
            false,
        )
    }
    fn stage_draft(&mut self, d: &Draft) -> bool {
        if !valid_draft(d) {
            return false;
        }
        let mut d = d.clone();
        d.time = now();
        if let Some(a) = &mut d.asset {
            a.observations.clear()
        }
        let (id, _, _) = draft_info(&d);
        let s = &mut self.session.as_mut().unwrap().profile;
        if !s.drafts.contains_key(&id) && s.drafts.len() >= 25 {
            return false;
        }
        s.drafts.insert(id, d);
        self.options_dirty.get_or_insert_with(Instant::now);
        self.ctx.request_repaint();
        true
    }
    pub(super) fn show_drafts(&mut self) {
        let t = self.tr();
        let en = self.en();
        self.popup(Layer::new(t("Szkice na tym komputerze", "Drafts on this computer"), 553., move |app, ui| {
            hint(ui, t(
                "Po otwarciu sprawdź wersję i zapisz do rejestru. Zmiany w szkicu nie wpływają na audyt.",
                "Review a draft and save it to the register to include it in the audit.",
            ));
            let mut open = None;
            let mut remove = None;
            for (id, d) in &app.pref().drafts {
                let (_, section, name) = draft_info(d);
                ui.horizontal(|ui| {
                    if tiny(
                        ui,
                        I::Trash,
                        &format!("{}  /  {}", t("Usuń szkic", "Delete draft"), short(*id)),
                    )
                    .clicked()
                    {
                        remove = Some(*id)
                    }
                    ui.vertical(|ui| {
                        if link(
                            ui,
                            &format!("{}  /  {}", inspect::category(section, en), clip(name, 35)),
                        )
                        .clicked()
                        {
                            open = Some(*id)
                        }
                        hint(ui, iso(d.time));
                    });
                });
            }
            if let Some(id) = open {
                let mut d = app.pref().drafts[&id].clone();
                if let Some(a) = &mut d.asset
                    && let Some(current) = app.data().data.asset(id)
                {
                    a.observations = current.observations.clone();
                }
                app.do_edit(d, true);
                return true;
            }
            if let Some(id) = remove {
                app.confirm(
                    t("Usuń szkic", "Delete draft"),
                    t(
                        "Usunąć niezapisane zmiany tego wpisu?",
                        "Discard the pending changes to this entry?",
                    ),
                    t("Usuń", "Delete"),
                    move |app| {
                        app.session.as_mut().unwrap().profile.drafts.remove(&id);
                        app.options_changed()
                    },
                );
            }
            app.pref().drafts.is_empty()
        }))
    }
    fn do_edit(&mut self, mut d: Draft, staged: bool) {
        let en = self.en();
        let t = self.tr();
        let (_, section, _) = draft_info(&d);
        let title = if section == "asset" {
            if d.is_new {
                t("Dodaj aktywo", "Add asset")
            } else {
                t("Edytuj aktywo", "Edit asset")
            }
            .to_owned()
        } else {
            format!(
                "{}   /   {}",
                if d.is_new {
                    t("Nowy wpis", "New entry")
                } else {
                    t("Edycja", "Edit")
                },
                inspect::category(section, en)
            )
        };
        let mut state = Editor {
            group: "main".into(),
            staged,
            ..Default::default()
        };
        let mut waiting = false;
        self.popup(Layer::new(title, 813., move |app, ui| {
            let p = app.data();
            let idx = app.idx.clone();
            let (id, _, _) = draft_info(&d);
            let mut save = false;
            let mut close = false;
            if app.running.is_none() {
                waiting = false
            }
            let mut changed = false;
            let clash = changed_since(&d, &p);
            let mut approve = d.record.as_ref().is_some_and(|r| r.approved);
            let result = attempt(&d, &p, en);
            let can_save = result.is_ok() && !clash && !waiting && app.running.is_none();
            let shortcut = ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, K::S));
            ui.horizontal_wrapped(|ui| {
                let title = t("Zapisz wpis", "Save entry");
                if ui
                    .add_enabled_ui(can_save, |ui| main_button(ui, I::Save, title))
                    .inner
                    .on_hover_text("Ctrl + S")
                    .clicked()
                    || shortcut && can_save
                {
                    save = true
                }
                if d.record.is_some()
                    && check(ui, &mut approve, t("Zatwierdzam wpis", "Approve entry")).changed()
                    && let Some(r) = d.record.as_mut()
                {
                    r.approved = approve;
                    changed = true
                }
                if state.staged {
                    badge(ui, Tone::Blue, t("Szkic lokalny", "Local draft"));
                } else if state.changed {
                    badge(ui, Tone::Note, t("Szkic poza zapisem", "Draft not persisted"));
                }
                if waiting {
                    ui.spinner();
                } else if flat(ui, t("Zamknij", "Close")).clicked() {
                    close = true
                }
                if !d.is_new {
                    hint(
                        ui,
                        format!("{}  {}  /  {}", t("Wersja", "Revision"), d.rev, short(id)),
                    );
                }
            });
            if clash {
                if resolve(ui, &p, &mut d, en) {
                    if draft_info(&d).0 != id {
                        app.session.as_mut().unwrap().profile.drafts.remove(&id);
                    }
                    state.staged = app.stage_draft(&d);
                }
                return close;
            }
            if let Err(e) = result {
                error(ui, e.to_string());
            }
            let available = (ui.ctx().content_rect().height() - 264.).max(176.);
            rule(ui);
            ui.add_enabled_ui(!waiting, |ui| {
                ScrollArea::vertical()
                    .id_salt(("editor", &state.group, state.design))
                    .auto_shrink([false, true])
                    .max_height(available)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if let Some(a) = &mut d.asset {
                            changed |= render_asset(ui, &p, &idx, a, &mut state, en);
                        } else if let Some(r) = &mut d.record {
                            changed |= render_record(ui, &p, &idx, r, &mut state, en);
                        }
                        gap(ui, 9.);
                    });
            });
            if changed {
                state.changed = true;
                state.staged = app.stage_draft(&d)
            }
            rule(ui);
            if !state.staged && state.changed {
                error(ui, t(
                    "Nie zachowano szkicu. Usuń dane dostępowe albo sprawdź limit 25 szkiców i długość wpisu.",
                    "Draft not saved. Remove secrets or check the 25-draft and size limits.",
                ));
            } else {
                hint(ui, t(
                    "Bez haseł i kluczy. Zmiana pola wycofuje jego zatwierdzenie. Zapis wpisu tworzy rewizję.",
                    "Do not enter credentials. Changes reset approval. Saving creates a revision.",
                ));
            }
            if save && attempt(&d, &p, en).is_ok() {
                let copy = d.clone();
                let new = d.is_new;
                waiting = app.edit(
                    t("Zapis wpisu", "Saving entry"),
                    shortcut,
                    move |p| {
                        ensure!(!changed_since(&copy, p), "Zmieniono wpis w tle.");
                        attempt(&copy, p, en)?;
                        if let Some(a) = copy.asset {
                            p.edit_asset(a)?
                        }
                        if let Some(mut r) = copy.record {
                            if let Some(at) = catalog::parse_at(r.get("at")) {
                                r.at = at
                            }
                            p.edit_record(r)?;
                        }
                        Ok(id)
                    },
                    move |app, id| {
                        app.dialog.pop();
                        app.session.as_mut().unwrap().profile.drafts.remove(&id);
                        app.options_changed();
                        app.alert(Tone::Good, t("Zapisano rewizję w rejestrze.", "Revision saved to the register."));
                        if new || app.drawers.is_empty() {
                            app.inspect(id)
                        }
                    },
                );
            }
            close
        }))
    }
}

impl App {
    pub(super) fn undo_edit(&mut self) {
        let t = self.tr();
        let en = self.en();
        let Some((revision, previous, what)) = self
            .undo
            .clone()
            .filter(|(rev, _, _)| *rev == self.data().revision)
        else {
            self.alert(
                Tone::Note,
                t(
                    "Brak bieżącej zmiany do cofnięcia. Sprawdź historię lub kopie projektu.",
                    "No current change to undo. Review history or project backups.",
                ),
            );
            return;
        };
        let explanation = format!(
            "{what}\n\n{}",
            t(
                "Przywrócić stan sprzed tej operacji? Zapiszemy oddzielną kopię bieżącej wersji. Uprawnienia i ustawienia lokalne pozostaną bez zmian.",
                "Undo this operation? The current file will be backed up first. Local permissions and settings are unaffected."
            )
        );
        self.confirm(
            t("Cofnij zmianę", "Undo change"),
            &explanation,
            t("Cofnij i zapisz", "Undo and save"),
            move |app| {
                let p = app.data();
                if p.revision != revision {
                    app.alert(
                        Tone::Bad,
                        t(
                            "Dane zmieniły się w tle.",
                            "Data changed in the background.",
                        ),
                    );
                    return;
                }
                let mut f = app.session.as_ref().unwrap().file.clone();
                app.work(
                    Job::Recover,
                    t("Cofanie zmian", "Undoing changes"),
                    false,
                    move |_| {
                        if f.pending(&p) {
                            f.flush(&p, false)?
                        }
                        let copy = f.pin_copy(&p)?;
                        let mut project = (*previous).clone();
                        storage::exchange::retain_protection(&mut project, &p);
                        project.revision = p.revision;
                        project.stamp("undo", project.id);
                        storage::validate(&project, true)?;
                        let index = Index::prepare(&project, en);
                        f.flush(&project, true)?;
                        Ok((Arc::new(project), Arc::new(index), f, copy))
                    },
                    move |app, (project, index, f, copy)| {
                        app.idx = index;
                        app.session.as_mut().unwrap().data = project;
                        app.undo = None;
                        app.clear_layers();
                        app.written(f);
                        app.inventory.selected.clear();
                        app.alert(
                            Tone::Good,
                            format!(
                                "{}  {}",
                                t("Cofnięto zmianę. Kopia", "Change undone. Backup"),
                                copy.display()
                            ),
                        );
                    },
                );
            },
        )
    }
    pub(super) fn history_panel(&mut self, target: Option<Id>) {
        let t = self.tr();
        let p = self.data();
        let history = p
            .history
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, h)| target.is_none_or(|id| id == h.target))
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        self.drawer(Layer::new(
            t("Historia zmian", "Change history"),
            510.,
            move |app, ui| {
                let c = colors(ui);
                if app
                    .undo
                    .as_ref()
                    .is_some_and(|(rev, _, _)| *rev == app.data().revision)
                    && small(
                        ui,
                        I::Undo,
                        t("Cofnij ostatnią operację", "Undo last operation"),
                    )
                    .on_hover_text("Ctrl + Z")
                    .clicked()
                {
                    app.undo_edit()
                }
                if history.is_empty() {
                    message(
                        ui,
                        Tone::Neutral,
                        t("Brak wcześniejszych rewizji.", "No earlier revisions."),
                    )
                }
                let active = app.data().revision == p.revision;
                if !active && link(ui, t("Odśwież historię", "Refresh history")).clicked() {
                    app.history_panel(target);
                    return true;
                }
                ScrollArea::vertical()
                    .id_salt("versions")
                    .max_height((ui.ctx().content_rect().height() - 282.).max(156.))
                    .auto_shrink([false, true])
                    .show_rows(ui, 57., history.len(), |ui, range| {
                        for n in range {
                            let ix = history[n];
                            let h = &p.history[ix];
                            let stamp =
                                format!("{}  /  {}  /  {}", iso(h.time), h.author, h.operation);
                            let name = inspect::item(&p, h.target)
                                .map_or_else(|| short(h.target), |(_, v)| v.to_owned());
                            let b = row(
                                ui,
                                57.,
                                &format!(
                                    "{}  /  {}  /  {}",
                                    t("Wersja", "Revision"),
                                    h.revision,
                                    name
                                ),
                                false,
                            );
                            let rect = b.rect;
                            icon(
                                ui.painter(),
                                I::History,
                                rect.left_center() + vec2(16., 0.),
                                18.,
                                c.accent,
                            );
                            text(
                                ui.painter(),
                                rect.min + vec2(36., 18.),
                                &format!("{}    /    {name}", h.revision),
                                bold(14.5),
                                c.ink,
                                rect.width() - 63.,
                            );
                            text(
                                ui.painter(),
                                rect.min + vec2(36., 39.),
                                &stamp,
                                font(12.5),
                                c.dim,
                                rect.width() - 45.,
                            );
                            if b.on_hover_text(stamp).clicked() && active {
                                app.history_detail(ix)
                            }
                        }
                    });
                false
            },
        ))
    }
    fn history_detail(&mut self, ix: usize) {
        let p = self.data();
        let t = self.tr();
        let en = self.en();
        let Some(stamp) = p.history.get(ix).cloned() else {
            return;
        };
        let id = stamp.target;
        self.drawer(Layer::new(t("Poprzednia wersja", "Prior revision"), 495., move |app, ui| {
            key_value(ui, t("Czas", "Time"), &iso(stamp.time));
            key_value(ui, t("Autor zmiany", "Changed by"), &stamp.author);
            key_value(ui, t("Operacja", "Operation"), &stamp.operation);
            key_value(ui, "UUID", &id.to_string());
            if let Some((_, name)) = inspect::item(&p, id)
                && link(ui, &clip(name, 50)).clicked()
            {
                app.inspect(id)
            }
            let previous = if let Some(a) = stamp.previous_asset.as_ref() {
                p.data
                    .asset(id)
                    .map(|cur| (asset_fields(cur), asset_fields(a), a.author.clone(), a.rev))
            } else if let Some(r) = stamp
                .previous_record
                .as_ref()
                .filter(|r| editable(&r.section))
            {
                p.data.records.get(&id).map(|cur| {
                    (
                        record_fields(cur),
                        record_fields(r),
                        r.author.clone(),
                        r.revision,
                    )
                })
            } else {
                None
            };
            if let Some((current, before, author, rev)) = previous {
                key_value(ui, t("Autor wcześniejszej wersji", "Previous author"), &format!("{author}  /  {rev}"));
                if small(ui, I::Undo, t("Przywróć wersję", "Restore revision")).clicked() {
                    let revision = p.revision;
                    app.confirm(
                        t("Przywróć wersję", "Restore revision"),
                        t(
                            "Zapisać wcześniejsze wartości jako nową rewizję? Bieżące obserwacje i pozyskane dowody pozostaną dostępne.",
                            "Save these prior values as a new revision? Current observations and evidence will be retained.",
                        ),
                        t("Przywróć", "Restore"),
                        move |app| {
                            app.edit(
                                t("Przywracanie", "Restoring"),
                                true,
                                move |p| {
                                    ensure!(p.revision == revision, "Zmienił się rejestr. Odśwież historię.");
                                    catalog::restore_history(p, ix)
                                },
                                move |app, _| {
                                    app.clear_layers();
                                    app.inspect(id);
                                    app.alert(Tone::Good, t("Przywrócono jako nową rewizję.", "Restored as a new revision."));
                                },
                            );
                        },
                    );
                }
                hr(ui);
                compare(ui, &current, &before, en);
            } else {
                hint(ui, t(
                    "Pierwszy wpis lub operacja bez poprzedniego rekordu.",
                    "Initial entry or operation without a previous version.",
                ));
            }
            false
        }))
    }
}
