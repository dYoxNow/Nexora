use super::*;
use egui::{ColorImage, TextureHandle, TextureOptions};
use system::printing::{self, Request, Target};
const MAX_MINIS: usize = 48;
#[derive(Clone, Copy, PartialEq, Default)]
enum Fit {
    #[default]
    Page,
    Width,
    Zoom(f32),
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Raster {
    index: usize,
    milli: u32,
    thumb: bool,
}
#[derive(Default)]
pub(super) struct State {
    index: usize,
    number: String,
    mode: Fit,
    scale: f32,
    hide: bool,
    reset: bool,
    centre: bool,
    pending: BTreeSet<Raster>,
    failed: BTreeSet<Raster>,
    current: Option<(Raster, TextureHandle)>,
    target: Option<Raster>,
    minis: BTreeMap<usize, TextureHandle>,
    term: String,
    query: String,
    busy: bool,
    matches: Vec<usize>,
    position: usize,
}
impl State {
    pub(super) fn go(&mut self, n: usize) {
        self.index = n;
        self.number = (n + 1).to_string();
        self.centre = true;
        self.reset = true;
        if let Ok(k) = self.matches.binary_search(&n) {
            self.position = k;
        }
    }
    fn zoom(&mut self, ratio: f32) {
        let scale = match self.mode {
            Fit::Zoom(v) => v,
            _ => self.scale,
        };
        self.mode = Fit::Zoom((scale * ratio).clamp(0.20, 4.0));
    }
    pub(super) fn keys(&mut self, ctx: &Context, count: usize) {
        if ctx.egui_wants_keyboard_input() || count == 0 {
            return;
        }
        let take = |key| ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, key));
        if take(K::PageUp) || take(K::ArrowLeft) {
            self.go(self.index.saturating_sub(1))
        }
        if take(K::PageDown) || take(K::ArrowRight) {
            self.go((self.index + 1).min(count - 1))
        }
        if take(K::Home) {
            self.go(0)
        }
        if take(K::End) {
            self.go(count - 1)
        }
        if take(K::Minus) {
            self.zoom(0.8)
        }
        if take(K::Plus) || take(K::Equals) {
            self.zoom(1.25)
        }
    }
    fn move_hit(&mut self, forward: bool) {
        if self.matches.is_empty() {
            return;
        }
        let n = self.matches.len();
        let at = if forward {
            self.matches.partition_point(|i| *i <= self.index) % n
        } else {
            (self.matches.partition_point(|i| *i < self.index) + n - 1) % n
        };
        self.go(self.matches[at])
    }
    fn bar(&mut self, ui: &mut Ui, doc: &Edition, t: Lang, focus: bool) {
        let c = colors(ui);
        let total = doc.pages.len();
        let page = self.index + 1;
        if self.number.is_empty() && !ui.ctx().egui_wants_keyboard_input() {
            self.number = page.to_string()
        }
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(4., 4.);
            if tiny(ui, I::Layers, t("Miniatury", "Thumbnails")).clicked() {
                self.hide = !self.hide;
                self.centre = true
            }
            if ui
                .add_enabled_ui(page > 1, |ui| {
                    tiny(ui, I::Left, t("Poprzednia strona", "Previous page"))
                })
                .inner
                .clicked()
            {
                self.go(self.index - 1)
            }
            let e = ui.add(
                egui::TextEdit::singleline(&mut self.number)
                    .char_limit(5)
                    .desired_width(41.)
                    .align(egui::Align2::LEFT_CENTER)
                    .margin(Margin::symmetric(6, 5)),
            );
            let name = t("Numer strony", "Page number");
            control(&e, name);
            if e.lost_focus() {
                if let Ok(n) = self.number.trim().parse::<usize>()
                    && (1..=total).contains(&n)
                {
                    if n != self.index + 1 {
                        self.go(n)
                    }
                } else {
                    self.number = (self.index + 1).to_string()
                }
            }
            e.on_hover_text(name);
            label(ui, format!("/ {total}"), 13.5, true, c.dim);
            if ui
                .add_enabled_ui(page < total, |ui| {
                    tiny(ui, I::Right, t("Następna strona", "Next page"))
                })
                .inner
                .clicked()
            {
                self.go(self.index + 1)
            }
            gap(ui, 5.);
            if tiny(ui, I::ZoomOut, t("Pomniejsz stronę", "Zoom page out")).clicked() {
                self.zoom(0.8)
            }
            let scale = self.scale * 75.;
            let name = format!("{scale:.0}%");
            if link(ui, &name)
                .on_hover_text(t("Rzeczywista skala 100%", "Actual size 100%"))
                .clicked()
            {
                self.mode = Fit::Zoom(4. / 3.)
            }
            if tiny(ui, I::ZoomIn, t("Powiększ stronę", "Zoom page in")).clicked() {
                self.zoom(1.25)
            }
            if tiny(ui, I::Fit, t("Cała strona", "Fit page")).clicked() {
                self.mode = Fit::Page;
                self.reset = true
            }
            if tiny(ui, I::Expand, t("Dopasuj szerokość", "Fit width")).clicked() {
                self.mode = Fit::Width;
                self.reset = true
            }
            gap(ui, 7.);
            let e = search(
                ui,
                &mut self.term,
                t("Szukaj na stronach", "Find on pages"),
                207.,
            );
            if focus {
                e.request_focus()
            }
            if !self.term.is_empty() {
                if self.busy {
                    ui.spinner();
                } else if !self.matches.is_empty() {
                    let n = if self.matches.get(self.position) == Some(&self.index) {
                        (self.position + 1).to_string()
                    } else {
                        "–".to_owned()
                    };
                    hint(ui, format!("{n}/{}", self.matches.len()));
                    if tiny(ui, I::Up, t("Poprzedni wynik", "Previous match")).clicked() {
                        self.move_hit(false)
                    }
                    if tiny(ui, I::Down, t("Następny wynik", "Next match")).clicked()
                        || e.lost_focus() && ui.input(|i| i.key_pressed(K::Enter))
                    {
                        self.move_hit(true)
                    }
                } else if self.query == self.term.trim() {
                    hint(ui, t("Brak wyników", "No matches"));
                }
                if tiny(ui, I::Close, t("Wyczyść wyszukiwanie", "Clear search")).clicked() {
                    self.term.clear()
                }
            }
            let title = &doc.pages[self.index].heading;
            if ui.available_size_before_wrap().x > width(ui, title, bold(13.)) + 34. {
                gap(ui, 12.);
                label(ui, title, 13., true, c.ink);
            }
        });
    }
    fn rail(&mut self, ui: &mut Ui, doc: &Edition, t: Lang, request: &mut Vec<Raster>) {
        let c = colors(ui);
        let step = 158.;
        let y = ui.available_height();
        let mut rail = ScrollArea::vertical()
            .id_salt("doc-rail")
            .auto_shrink([false, false]);
        if std::mem::take(&mut self.centre) {
            rail = rail
                .vertical_scroll_offset((self.index as f32 * step + step * 0.5 - y * 0.5).max(0.))
        }
        ui.spacing_mut().item_spacing.y = 0.;
        let density = ui.ctx().pixels_per_point().clamp(1., 2.);
        rail.show_rows(ui, step, doc.pages.len(), |ui, range| {
            for k in range {
                let pg = &doc.pages[k];
                let title = format!("{} {}", t("Strona", "Page"), k + 1);
                let b = row(ui, step, &title, k == self.index);
                let pen = ui.painter();
                let scale = (113. / pg.width).min(111. / pg.height);
                let rect = Rect::from_center_size(
                    b.rect.center() - vec2(0., 11.),
                    vec2(pg.width, pg.height) * scale,
                );
                pen.rect_filled(rect, 1, C::WHITE);
                if let Some(texture) = self.minis.get(&k) {
                    paint(ui, texture, rect)
                } else {
                    request.push(Raster {
                        index: k,
                        milli: (scale * density * 1000.).ceil() as u32,
                        thumb: true,
                    })
                }
                let hit = self.matches.binary_search(&k).is_ok();
                let stroke = if k == self.index {
                    Stroke::new(1.8_f32, c.accent)
                } else if hit {
                    Stroke::new(1.65_f32, c.note)
                } else {
                    Stroke::new(1.0_f32, c.line)
                };
                pen.rect_stroke(rect.expand(1.), 3, stroke, StrokeKind::Outside);
                pen.text(
                    b.rect.center() + vec2(0., 59.),
                    egui::Align2::CENTER_CENTER,
                    (k + 1).to_string(),
                    bold(13.5),
                    if k == self.index { c.accent } else { c.dim },
                );
                if b.on_hover_text(&pg.heading).clicked() {
                    self.go(k);
                    self.centre = false
                }
            }
        });
    }
    fn canvas(&mut self, ui: &mut Ui, doc: &Edition, t: Lang, request: &mut Vec<Raster>) {
        let pg = &doc.pages[self.index];
        let avail = ui.available_size();
        let width = ((avail.x - 32.) / pg.width).max(0.08);
        let height = ((avail.y - 26.) / pg.height).max(0.08);
        if ui.rect_contains_pointer(ui.max_rect()) {
            let ratio = ui.input(|i| i.zoom_delta());
            if (ratio - 1.).abs() > 0.002 {
                self.zoom(ratio)
            }
        }
        let factor = match self.mode {
            Fit::Page => width.min(height),
            Fit::Width => width,
            Fit::Zoom(v) => v,
        };
        self.scale = factor;
        let size = vec2(pg.width, pg.height) * factor;
        let side = ui.input(|i| i.max_texture_side) as f32;
        let quality = (factor * ui.ctx().pixels_per_point())
            .min(5.)
            .min((side - 2.) / pg.width.max(pg.height))
            .min((16_000_000. / (pg.width * pg.height)).sqrt());
        let key = Raster {
            index: self.index,
            milli: (quality * 1000.).floor().max(60.) as u32,
            thumb: false,
        };
        self.target = Some(key);
        let exact = self.current.as_ref().is_some_and(|(k, _)| *k == key);
        if !exact {
            request.insert(0, key)
        }
        let mut area = ScrollArea::both()
            .id_salt("doc-view")
            .auto_shrink([false, false]);
        if std::mem::take(&mut self.reset) {
            area = area.scroll_offset(egui::Vec2::ZERO)
        }
        area.show(ui, |ui| {
            let box_size = (size + vec2(20., 20.)).max(avail - vec2(1., 1.));
            let (space, _) = ui.allocate_exact_size(box_size, Sense::hover());
            let rect = Rect::from_center_size(space.center(), size);
            let pen = ui.painter();
            pen.rect_filled(
                rect.translate(vec2(1., 3.)).expand(1.),
                4,
                C::from_black_alpha(20),
            );
            pen.rect_filled(rect, 1, C::WHITE);
            if let Some((id, tex)) = &self.current
                && id.index == self.index
            {
                paint(ui, tex, rect)
            } else if let Some(tex) = self.minis.get(&self.index) {
                paint(ui, tex, rect)
            }
            if !exact {
                let ink = theme(false).accent;
                let name = if self.failed.contains(&key) {
                    t("Nie można wyświetlić strony", "Cannot display page")
                } else {
                    t("Przygotowanie podglądu…", "Rendering…")
                };
                let pos = rect.intersect(ui.clip_rect()).center();
                pen.rect_filled(
                    Rect::from_center_size(pos, vec2(202., 38.)),
                    8,
                    C::from_white_alpha(240),
                );
                pen.text(pos, egui::Align2::CENTER_CENTER, name, bold(14.), ink);
            }
        });
    }
}
fn paint(ui: &Ui, tex: &TextureHandle, rect: Rect) {
    ui.painter().image(
        tex.id(),
        rect,
        Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
        C::WHITE,
    );
}

impl App {
    pub(super) fn paper_view(&mut self, ui: &mut Ui, book: &Arc<OpenReport>) {
        let t = self.tr();
        let c = colors(ui);
        let doc = &book.edition;
        let id = book.meta.id;
        let state = &mut self.library.preview;
        let focus = std::mem::take(&mut self.library.focus);
        if state.index >= doc.pages.len() {
            state.go(0)
        }
        Frame::new()
            .fill(c.paper)
            .inner_margin(Margin::symmetric(10, 4))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                state.bar(ui, doc, t, focus);
            });
        let text = state.term.trim();
        if text.is_empty() {
            state.query.clear();
            state.matches.clear()
        }
        let lookup = if text != state.query && !state.busy && self.background < 7 {
            state.busy = true;
            Some(text.to_owned())
        } else {
            None
        };
        let mut tasks = Vec::new();
        let w = ui.available_width();
        let h = ui.available_height().max(95.);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing = vec2(2., 0.);
            if !state.hide && w > 535. {
                ui.allocate_ui_with_layout(vec2(145., h), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(145.);
                    ui.set_height(h);
                    state.rail(ui, doc, t, &mut tasks)
                });
            }
            let w = ui.available_width();
            ui.allocate_ui_with_layout(vec2(w, h), Layout::top_down(Align::Min), |ui| {
                ui.set_width(w);
                ui.set_height(h);
                state.canvas(ui, doc, t, &mut tasks)
            });
        });
        if let Some(q) = lookup {
            let d = doc.clone();
            let lookup = q.clone();
            self.post(
                Lane::Read,
                move || Ok(d.search(&lookup)),
                move |app, result| {
                    if !app.library.active(id) {
                        return;
                    }
                    let s = &mut app.library.preview;
                    s.busy = false;
                    if s.term.trim() != q {
                        return;
                    }
                    match result {
                        Ok(hits) => {
                            s.query = q;
                            s.matches = hits;
                            s.position = 0;
                            if let Some(&first) = s.matches.first() {
                                s.go(first)
                            }
                        }
                        Err(e) => app.fail(e),
                    }
                },
            );
        }
        for task in tasks {
            if self.background >= 7 {
                break;
            }
            let state = &mut self.library.preview;
            if state.failed.contains(&task)
                || state.pending.contains(&task)
                || if task.thumb {
                    state.pending.iter().filter(|v| v.thumb).count() >= 3
                } else {
                    state.pending.iter().any(|v| !v.thumb)
                }
            {
                continue;
            }
            state.pending.insert(task);
            let d = doc.clone();
            self.post(
                Lane::Read,
                move || {
                    let img = d.render(task.index, task.milli as f32 / 1000.)?;
                    Ok(ColorImage::from_rgb(
                        [img.width() as usize, img.height() as usize],
                        img.as_raw(),
                    ))
                },
                move |app, result| {
                    if !app.library.active(id) {
                        return;
                    }
                    let s = &mut app.library.preview;
                    s.pending.remove(&task);
                    if !task.thumb && s.target != Some(task) {
                        return;
                    }
                    let data = match result {
                        Ok(v) => v,
                        Err(e) => {
                            s.failed.insert(task);
                            app.fail(e);
                            return;
                        }
                    };
                    let texture =
                        app.ctx
                            .load_texture("Nexora document", data, TextureOptions::LINEAR);
                    if task.thumb {
                        s.minis.insert(task.index, texture);
                        if s.minis.len() > MAX_MINIS
                            && let Some(&key) =
                                s.minis.keys().max_by_key(|&&k| k.abs_diff(task.index))
                        {
                            s.minis.remove(&key);
                        }
                    } else {
                        s.current = Some((task, texture))
                    }
                },
            );
        }
    }
    pub(super) fn print_report(&mut self, b: Arc<OpenReport>) {
        let t = self.tr();
        let count = b.edition.pages.len();
        let mut first = "1".to_string();
        let mut last = count.to_string();
        let mut grey = false;
        self.popup(Layer::new(t("Drukuj raport", "Print report"), 525., move |app, ui| {
            heading(ui, b.document().title.clone());
            hint(ui, format!("{}   •   {}   {count}", number(&b.meta), t("Strony", "Pages")));
            ui.columns(2, |cols| {
                field_line(&mut cols[0], t("Od strony", "From page"), &mut first);
                field_line(&mut cols[1], t("Do strony", "To page"), &mut last);
            });
            ui.horizontal_wrapped(|ui| {
                if link(ui, t("Wszystkie strony", "All pages")).clicked() {
                    first = "1".into();
                    last = count.to_string()
                }
                if app.library.print && link(ui, t("Bieżąca strona", "Current page")).clicked() {
                    first = (app.library.preview.index + 1).to_string();
                    last = first.clone()
                }
            });
            check(ui, &mut grey, t("Odcienie szarości", "Grayscale"));
            hint(ui, t(
                "Strony zostaną dopasowane do obszaru wydruku. Dla arkusza mapy ustaw w sterowniku papier A3.",
                "Pages fit the printable area. Select A3 in the printer properties for a map sheet.",
            ));
            message(ui, Tone::Note, t(
                "Sterownik drukarki może dopisać do pliku nazwę użytkownika Windows. Oryginał dokumentu zapisz przez Eksportuj raport → PDF.",
                "A printer driver can add the Windows account name to the file. Use Export report → PDF for the original document.",
            ));
            let a = first.trim().parse::<usize>().unwrap_or_default();
            let z = last.trim().parse::<usize>().unwrap_or_default();
            let valid = a > 0 && a <= z && z <= count;
            if !valid {
                error(ui, t("Podaj poprawny zakres stron.", "Enter a valid page range."));
            }
            let route = if let Some(q) = &app.probe {
                (q.script.print_pdf && b.document().demo)
                    .then(|| Target::TrainingPdf(q.path.join("Outputs").join(format!("GDI-{a:03}-{z:03}.pdf"))))
            } else {
                Some(Target::Choose { owner: app.owner })
            };
            let caption = if app.testing() {
                t("Próbny wydruk DEMO", "DEMO test print")
            } else {
                t("Wybierz drukarkę", "Choose printer")
            };
            if ui
                .add_enabled_ui(valid && route.is_some() && app.running.is_none(), |ui| {
                    main_button(ui, I::Print, caption)
                })
                .inner
                .clicked()
                && let Some(target) = route
            {
                let model = b.edition.clone();
                return app.work(
                    Job::Report,
                    t("Drukowanie raportu", "Printing report"),
                    true,
                    move |work| {
                        work.check()?;
                        if let Target::TrainingPdf(f) = &target
                            && let Some(dir) = f.parent()
                        {
                            std::fs::create_dir_all(dir)?
                        }
                        printing::deliver(
                            &model,
                            Request {
                                first: a,
                                last: z,
                                grey,
                                target,
                            },
                            |done, total| {
                                work.check()?;
                                work.set(
                                    t("Drukowanie", "Printing"),
                                    done as f32 / total.max(1) as f32,
                                    done,
                                );
                                Ok(())
                            },
                        )
                    },
                    move |app, result| {
                        if let Some(r) = result {
                            app.alert(
                                Tone::Good,
                                format!("{}  {}–{}   •   #{}", t("Przekazano do kolejki strony", "Queued pages"), r.first, r.last, r.job),
                            );
                        } else {
                            app.alert(Tone::Neutral, t("Anulowano wybór drukarki.", "Printer selection cancelled."))
                        }
                    },
                );
            }
            false
        }))
    }
}
