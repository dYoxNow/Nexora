//! Preview immutable tabular data, with a separate encoded sample for CSV.
use super::*;

#[derive(Default)]
pub(super) struct Sample {
    sheet: usize,
    start: usize,
    raw: bool,
}

fn columns(width: f32, count: usize, requested: usize) -> std::ops::Range<usize> {
    let visible = (((width - 50.) / 155.).floor() as usize).clamp(1, 6);
    let first = (requested.min(count.saturating_sub(1)) / visible) * visible;
    first..(first + visible).min(count)
}

impl Sample {
    pub(super) fn show(
        &mut self,
        app: &mut App,
        ui: &mut Ui,
        content: &Prepared,
        tables: &[Table],
        format: Format,
        csv: Delimited,
    ) {
        let en = app.en();
        let t = language(en);
        if tables.is_empty() {
            hint(ui, t("Brak tabel w tym zakresie.", "No tables in scope."));
            return;
        }
        if tables.len() > 1 {
            let name = t("Tabela podglądu", "Preview table");
            ui.horizontal_wrapped(|ui| {
                hint(
                    ui,
                    format!(
                        "{}  {}     /     {}  {}",
                        t("Tabele", "Tables"),
                        tables.len(),
                        t("Wiersze", "Rows"),
                        content.table_rows
                    ),
                );
                let w = ui.available_width().clamp(210., 430.);
                let choice = egui::ComboBox::from_id_salt("sample_table")
                    .width(w)
                    .height(250.)
                    .selected_text(&content.titles[self.sheet])
                    .truncate()
                    .show_ui(ui, |ui| {
                        ui.set_max_width(w);
                        for (n, title) in content.titles.iter().enumerate() {
                            if forms::select(ui, name, &mut self.sheet, n, title) {
                                self.start = 0;
                            }
                        }
                    })
                    .response;
                control(&choice, name);
                choice.on_hover_text(name);
            });
        } else {
            hint(
                ui,
                format!(
                    "{}    /    {}  {}    /    {}  {}",
                    tables[0].name,
                    t("Wiersze", "Rows"),
                    tables[0].rows.len(),
                    t("Kolumny", "Columns"),
                    tables[0].keys.len()
                ),
            );
        }
        let table = &tables[self.sheet];
        let range = columns(ui.available_width(), table.keys.len(), self.start);
        self.start = range.start;
        ui.horizontal_wrapped(|ui| {
            if format.csv() {
                let name = t("Widok próbki", "Sample view");
                forms::select(ui, name, &mut self.raw, false, t("Tabela", "Table"));
                forms::select(ui, name, &mut self.raw, true, t("Zapis CSV", "CSV text"));
            }
            if self.raw {
                let delimiter = match csv.delimiter {
                    b'\t' => t("tabulator", "tab"),
                    b';' => t("średnik", "semicolon"),
                    b',' => t("przecinek", "comma"),
                    _ => "|",
                };
                hint(
                    ui,
                    format!(
                        "{}    /    UTF-8{}    /    {}",
                        t("Początek pliku", "Start of file"),
                        if csv.bom { " BOM" } else { "" },
                        delimiter
                    ),
                );
            } else {
                ui.spacing_mut().item_spacing.x = 6.;
                if ui
                    .add_enabled_ui(range.start > 0, |ui| {
                        tiny(ui, I::Left, t("Poprzednie kolumny", "Previous columns"))
                    })
                    .inner
                    .clicked()
                {
                    self.start = range.start.saturating_sub(1)
                }
                hint(
                    ui,
                    format!(
                        "{}  {}–{}  /  {}",
                        t("Kolumny", "Columns"),
                        range.start + 1,
                        range.end,
                        table.keys.len()
                    ),
                );
                if ui
                    .add_enabled_ui(range.end < table.keys.len(), |ui| {
                        tiny(ui, I::Right, t("Następne kolumny", "Next columns"))
                    })
                    .inner
                    .clicked()
                {
                    self.start = range.end;
                }
                if !table.rows.is_empty() {
                    hint(
                        ui,
                        t(
                            "Wybierz wiersz, aby zobaczyć wszystkie pola.",
                            "Select a row to see all fields.",
                        ),
                    );
                }
            }
        });
        if self.raw {
            ScrollArea::both()
                .id_salt(("sample", self.sheet))
                .max_height(136.)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&content.sample[self.sheet]).font(font(13.)),
                        )
                        .extend()
                        .selectable(true),
                    );
                });
        } else {
            self.grid(app, ui, table, range);
        }
    }

    fn grid(&self, app: &mut App, ui: &mut Ui, table: &Table, range: std::ops::Range<usize>) {
        let en = app.en();
        let t = language(en);
        let c = colors(ui);
        let w = ui.available_width();
        let cell = (w - 50.) / range.len().max(1) as f32;
        let x = |rect: Rect, k: usize| rect.left() + 29. + (k - range.start) as f32 * cell;
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            let (header, _) = ui.allocate_exact_size(vec2(w, 32.), Sense::hover());
            ui.painter().rect_filled(header, 6, c.tint);
            for k in range.clone() {
                let name = app.idx.label(&table.keys[k], en);
                text(
                    ui.painter(),
                    pos2(x(header, k), header.center().y),
                    name,
                    bold(13.),
                    c.ink,
                    cell - 10.,
                );
            }
            for (i, values) in table.rows.iter().take(3).enumerate() {
                let title = format!("{} {}", t("Wiersz podglądu", "Preview row"), i + 1);
                let r = row(ui, 32., &title, false);
                let rect = r.rect;
                if !r.hovered() && !r.has_focus() && i % 2 == 1 {
                    ui.painter().rect_filled(rect, 4, c.bg);
                }
                text(
                    ui.painter(),
                    rect.left_center() + vec2(8., 0.),
                    &(i + 1).to_string(),
                    bold(12.),
                    c.dim,
                    18.,
                );
                for k in range.clone() {
                    let v = values[k].as_str();
                    let at = pos2(x(rect, k), rect.center().y);
                    if v.is_empty() {
                        text(ui.painter(), at, "—", font(13.), c.dim, cell - 10.)
                    } else {
                        text(
                            ui.painter(),
                            at,
                            &clip(v, 140),
                            font(13.),
                            c.ink,
                            cell - 10.,
                        )
                    }
                }
                icon(
                    ui.painter(),
                    I::Right,
                    rect.right_center() - vec2(12., 0.),
                    14.,
                    c.dim,
                );
                if r.clicked() {
                    let name = table.name.clone();
                    let fields = table
                        .keys
                        .iter()
                        .zip(values)
                        .map(|(key, v)| (key.clone(), app.idx.label(key, en).to_owned(), v.clone()))
                        .collect::<Vec<_>>();
                    app.popup(Layer::new(
                        t("Wiersz podglądu", "Preview row"),
                        635.,
                        move |_, ui| {
                            heading(ui, format!("{}    /    {}", name, i + 1));
                            for (key, caption, value) in &fields {
                                hr(ui);
                                let title = if key == caption {
                                    caption.clone()
                                } else {
                                    format!("{caption}\n{key}")
                                };
                                key_value(ui, &title, value);
                            }
                            false
                        },
                    ));
                }
            }
        });
        if table.rows.is_empty() {
            hint(
                ui,
                t(
                    "W tym zakresie zapiszą się tylko nagłówki.",
                    "Only column headers will be exported for this range.",
                ),
            );
        }
        gap(ui, 4.);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_column_remains_available_after_resizing_or_changing_the_sheet() {
        for n in [0, 1, 3, 7, 24, 112, 512] {
            for width in [140., 260., 426., 620., 754., 1300.] {
                let mut start = 0;
                let mut seen = vec![];
                loop {
                    let span = columns(width, n, start);
                    assert!(span.end <= n);
                    seen.extend(span.clone());
                    if span.end == n {
                        break;
                    }
                    assert_eq!(columns(width, n, span.end).start, span.end);
                    assert_eq!(columns(width, n, span.end - 1).start, span.start);
                    start = span.end;
                }
                assert_eq!(seen, (0..n).collect::<Vec<_>>());
                assert_eq!(columns(width, n, usize::MAX).end, n);
            }
        }
    }
}
