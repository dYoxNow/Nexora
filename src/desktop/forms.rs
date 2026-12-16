//! Accessible shared controls for fields in registers, sheets and filters.
use super::*;

pub(super) fn select<T: PartialEq + Clone>(
    ui: &mut Ui,
    name: &str,
    current: &mut T,
    value: T,
    caption: &str,
) -> bool {
    let r = ui.selectable_value(current, value, caption);
    control(&r, caption);
    r.on_hover_text(format!("{name}  /  {caption}")).changed()
}
pub(super) fn pick<'a>(
    ui: &mut Ui,
    name: &str,
    current: &mut String,
    choices: impl Iterator<Item = (&'a str, &'a str)>,
    allow_blank: Option<&str>,
    w: f32,
) -> bool {
    let items = choices.collect::<Vec<_>>();
    let visible = items.iter().find(|(k, _)| *k == current).map_or_else(
        || {
            if current.is_empty() {
                allow_blank.unwrap_or("—")
            } else {
                current.as_str()
            }
        },
        |(_, v)| *v,
    );
    let mut changed = false;
    let r = egui::ComboBox::from_id_salt((ui.scope_id(), name))
        .width(w)
        .height(315.)
        .selected_text(clip(visible, 54))
        .truncate()
        .show_ui(ui, |ui| {
            ui.set_max_width(w.max(200.).min(ui.ctx().content_rect().width() - 60.));
            if let Some(blank) = allow_blank {
                changed |= select(ui, name, current, String::new(), blank)
            }
            for (k, v) in items {
                changed |= select(ui, name, current, k.to_owned(), v);
            }
        })
        .response;
    control(&r, name);
    r.on_hover_text(name);
    changed
}
pub(super) fn choose(
    ui: &mut Ui,
    name: &str,
    current: &mut String,
    choices: &[(&str, &str, &str)],
    en: bool,
    blank: bool,
) -> bool {
    let t = language(en);
    let l = label(ui, name, 13.4, true, colors(ui).ink);
    let width = ui.available_width();
    let changed = pick(
        ui,
        name,
        current,
        choices.iter().map(|(k, pl, eng)| (*k, t(pl, eng))),
        blank.then_some("—"),
        width,
    );
    l.on_hover_text(name);
    changed
}
fn calendar(ui: &mut Ui, time: &mut String, en: bool, response: &Response) {
    use time::{Date, Month, OffsetDateTime};
    let t = language(en);
    let c = colors(ui);
    let now = OffsetDateTime::now_utc().date();
    let d = catalog::date(time)
        .and_then(|v| OffsetDateTime::from_unix_timestamp(v / 1000).ok())
        .map_or(now, |v| v.date());
    let id = response.id.with("month");
    let previous = ui.data(|m| m.get_temp::<(i32, u8)>(id));
    let (mut year, mut month) = if response.clicked() {
        (d.year(), d.month() as u8)
    } else {
        previous.unwrap_or((d.year(), d.month() as u8))
    };
    egui::Popup::from_toggle_button_response(response)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .width(265.)
        .show(|ui| {
            ui.set_width(265.);
            ui.spacing_mut().item_spacing = vec2(4., 4.);
            ui.horizontal(|ui| {
                if tiny(ui, I::Left, t("Poprzedni miesiąc", "Previous month")).clicked() {
                    if month == 1 {
                        month = 12;
                        year = (year - 1).max(1)
                    } else {
                        month -= 1
                    }
                }
                let y = ui.add(egui::DragValue::new(&mut year).range(1..=9999).speed(0.1));
                control(&y, t("Rok", "Year"));
                let names = if en {
                    [
                        "January",
                        "February",
                        "March",
                        "April",
                        "May",
                        "June",
                        "July",
                        "August",
                        "September",
                        "October",
                        "November",
                        "December",
                    ]
                } else {
                    [
                        "Styczeń",
                        "Luty",
                        "Marzec",
                        "Kwiecień",
                        "Maj",
                        "Czerwiec",
                        "Lipiec",
                        "Sierpień",
                        "Wrzesień",
                        "Październik",
                        "Listopad",
                        "Grudzień",
                    ]
                };
                label(ui, names[usize::from(month - 1)], 14., true, c.ink);
                end_row(ui, |ui| {
                    if tiny(ui, I::Right, t("Następny miesiąc", "Next month")).clicked() {
                        if month == 12 {
                            month = 1;
                            year = (year + 1).min(9999)
                        } else {
                            month += 1
                        }
                    }
                });
            });
            let month_value = Month::try_from(month).unwrap();
            let start = Date::from_calendar_date(year, month_value, 1)
                .unwrap()
                .weekday()
                .number_days_from_monday() as i32;
            let mut selected = None;
            egui::Grid::new(id)
                .num_columns(7)
                .min_col_width(32.)
                .spacing([5., 3.])
                .show(ui, |ui| {
                    for head in if en {
                        ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"]
                    } else {
                        ["Pn", "Wt", "Śr", "Cz", "Pt", "So", "Nd"]
                    } {
                        ui.add_sized(
                            [32., 22.],
                            egui::Label::new(RichText::new(head).font(bold(12.5)).color(c.dim)),
                        );
                    }
                    ui.end_row();
                    for cell in 0..42 {
                        let ix = cell + 1 - start;
                        if let Ok(date) = Date::from_calendar_date(year, month_value, ix as u8) {
                            let caption = date.to_string();
                            let b = egui::Button::new(
                                RichText::new(ix.to_string()).font(if date == now {
                                    bold(14.)
                                } else {
                                    font(14.)
                                }),
                            )
                            .selected(*time == caption)
                            .frame(*time == caption || date == now);
                            let r = ui.add_sized([32., 27.], b);
                            control(&r, &caption);
                            if r.clicked() {
                                selected = Some(caption)
                            }
                        } else {
                            ui.allocate_space(vec2(32., 27.));
                        }
                        if cell % 7 == 6 {
                            ui.end_row()
                        }
                    }
                });
            ui.horizontal(|ui| {
                if link(ui, t("Dziś (UTC)", "Today (UTC)")).clicked() {
                    selected = Some(now.to_string())
                }
                if link(ui, t("Wyczyść datę", "Clear date")).clicked() {
                    selected = Some(String::new())
                }
            });
            if let Some(v) = selected {
                *time = v;
                ui.close()
            }
            ui.data_mut(|m| m.insert_temp(id, (year, month)));
        });
}
pub(super) fn date_box(ui: &mut Ui, title: &str, v: &mut String, en: bool) -> bool {
    let t = language(en);
    let before = v.clone();
    let l = label(ui, title, 13.4, true, colors(ui).ink);
    ui.horizontal(|ui| {
        let e = egui::TextEdit::singleline(v)
            .hint_text(t("RRRR-MM-DD", "YYYY-MM-DD"))
            .margin(Margin::symmetric(10, 9))
            .desired_width((ui.available_width() - 68.).max(63.))
            .char_limit(20);
        let r = ui.add(e).labelled_by(l.id);
        control(&r, title);
        let b = tool(
            ui,
            I::Calendar,
            &format!("{}  /  {title}", t("Kalendarz", "Calendar")),
        );
        calendar(ui, v, en, &b);
    });
    if !v.is_empty() && catalog::date(v.trim()).is_none() {
        error(
            ui,
            t(
                "Podaj poprawną datę w formacie RRRR-MM-DD.",
                "Enter a valid date in YYYY-MM-DD format.",
            ),
        );
    }
    *v != before
}
const BOOL: &[(&str, &str, &str)] = &[
    ("yes", "Tak", "Yes"),
    ("no", "Nie", "No"),
    ("unknown", "Nie ustalono", "Unknown"),
];
pub(super) const TASKS: &[(&str, &str, &str)] = &[
    ("todo", "Do zrobienia", "To do"),
    ("doing", "W toku", "In progress"),
    ("review", "Do odbioru", "Review"),
    ("done", "Zamknięte", "Done"),
];
pub(super) const RESULT: &[(&str, &str, &str)] = &[
    ("PASS", "Spełnione  •  PASS", "Passed  •  PASS"),
    ("FAIL", "Niespełnione  •  FAIL", "Failed  •  FAIL"),
    ("PARTIAL", "Częściowo  •  PARTIAL", "Partial  •  PARTIAL"),
    (
        "UNKNOWN",
        "Brak danych  •  UNKNOWN",
        "Insufficient data  •  UNKNOWN",
    ),
    (
        "MANUAL_REVIEW",
        "Wymaga weryfikacji  •  MANUAL_REVIEW",
        "Manual verification  •  MANUAL_REVIEW",
    ),
    (
        "NOT_APPLICABLE",
        "Nie dotyczy  •  NOT_APPLICABLE",
        "Not applicable  •  NOT_APPLICABLE",
    ),
];
const PUBLIC: &[(&str, &str, &str)] = &[
    ("assigned", "Przydzielony zakres IP", "Allocated IP range"),
    ("own-domain", "Własna domena", "Own domain"),
    ("wan", "Adres WAN", "WAN address"),
    ("nat", "Wyjście NAT", "NAT egress"),
    (
        "shared",
        "Pula współdzielona operatora",
        "Shared carrier address",
    ),
    ("cloud", "Chmura dostawcy", "Supplier cloud"),
];
pub(super) fn lifecycle(key: &str, en: bool) -> &str {
    catalog::LIFECYCLES
        .iter()
        .find(|(k, _, _)| *k == key)
        .map_or(key, |(_, pl, eng)| language(en)(pl, eng))
}
pub(super) fn display<'a>(section: &str, key: &str, v: &'a str, en: bool) -> &'a str {
    if section == "asset" && key == "role" {
        return catalog::role_label(v, en);
    }
    if section == "asset" && key == "@life" {
        return lifecycle(v, en);
    }
    options(section, key)
        .and_then(|choices| choices.iter().find(|(k, _, _)| *k == v))
        .map_or(v, |(_, pl, eng)| language(en)(pl, eng))
}
fn options(
    section: &str,
    key: &str,
) -> Option<&'static [(&'static str, &'static str, &'static str)]> {
    Some(match (section, key) {
        ("task", "state") => TASKS,
        ("task", "priority") => &[
            ("low", "Niski", "Low"),
            ("normal", "Zwykły", "Normal"),
            ("high", "Wysoki", "High"),
            ("urgent", "Pilny", "Urgent"),
        ],
        (_, "result") => RESULT,
        ("public", "type") => PUBLIC,
        (_, "continuous" | "ha" | "proxy" | "mfa" | "hold" | "confirmation") => BOOL,
        (_, "family_ip") => &[("IPv4", "IPv4", "IPv4"), ("IPv6", "IPv6", "IPv6")],
        _ => return None,
    })
}
pub(super) fn value_box(
    ui: &mut Ui,
    title: &str,
    section: &str,
    key: &str,
    v: &mut String,
    en: bool,
) -> bool {
    let t = language(en);
    let changed = if catalog::date_key(key) {
        date_box(ui, title, v, en)
    } else if matches!(section, "asset" | "catalog") && key == "role" {
        label(ui, title, 13.4, true, colors(ui).ink);
        pick(
            ui,
            title,
            v,
            catalog::ROLES.iter().map(|g| (g.key, g.title(en))),
            Some(t("Nie rozpoznano", "Unidentified")),
            ui.available_width(),
        )
    } else if let Some(choices) = options(section, key) {
        choose(ui, title, v, choices, en, true)
    } else if matches!(
        key,
        "note"
            | "reason"
            | "action"
            | "discrepancy"
            | "excerpt"
            | "criterion"
            | "recommendation"
            | "exception"
            | "required"
            | "consequence"
            | "answer"
            | "description"
    ) || v.contains('\n')
    {
        let l = label(ui, title, 13.4, true, colors(ui).ink);
        let r = ui
            .add(
                egui::TextEdit::multiline(v)
                    .desired_width(f32::INFINITY)
                    .desired_rows(2)
                    .margin(Margin::symmetric(10, 7))
                    .char_limit(32000),
            )
            .labelled_by(l.id);
        control(&r, title);
        r.on_hover_text(catalog::hint(key, en)).changed()
    } else {
        let tip = if matches!(
            key,
            "ip" | "vlan"
                | "mac"
                | "at"
                | "from"
                | "to"
                | "device"
                | "reviewed"
                | "evidence"
                | "cycle_ms"
                | "impact"
                | "probability"
                | "reference"
        ) {
            catalog::hint(key, en)
        } else {
            ""
        };
        input(ui, title, v, tip)
            .on_hover_text(catalog::hint(key, en))
            .changed()
    };
    if !catalog::date_key(key)
        && let Err(e) = catalog::validate_field(key, v, en)
    {
        error(ui, e.to_string());
    }
    changed
}
pub(super) fn key_label(key: &str, en: bool) -> &str {
    let t = language(en);
    match key {
        "@life" => t("Faza", "Lifecycle"),
        "@domain" => t("Domena", "Domain"),
        "@approval" => t("Zatwierdzenie", "Approval"),
        "@change" => t("Zmieniono", "Modified"),
        "@author" => t("Autor", "Author"),
        "@id" => "UUID",
        "@revision" => t("Wersja", "Revision"),
        "@asset" => t("Urządzenie", "Device"),
        "@status" => t("Stan danych", "Data quality"),
        _ => catalog::label(key, en),
    }
}
pub(super) fn scope_default(app: &App) -> String {
    let p = app.data();
    if app.idx.domains.len() == 1 {
        app.idx.domains.first().cloned().unwrap_or_default()
    } else if !app.pref().last_domain.trim().is_empty() {
        app.pref().last_domain.clone()
    } else if p.demo {
        DEMO_DOMAIN.to_owned()
    } else {
        String::new()
    }
}
