use super::*;
use egui::{CentralPanel, Modal, Modifiers, Panel};
impl App {
    pub(super) fn shortcuts(&mut self, ctx: &Context) {
        let current = self.prefs.zoom_pct;
        let key = |key| ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, key));
        let next = if key(K::Num0) {
            Some(100)
        } else if key(K::Plus) || key(K::Equals) {
            ZOOM_LEVELS.into_iter().find(|&x| x > current)
        } else if key(K::Minus) {
            let at = current.min((ctx.zoom_factor() * 100.).round() as u16);
            ZOOM_LEVELS.into_iter().rev().find(|&x| x < at)
        } else {
            None
        };
        if let Some(n) = next {
            self.prefs.zoom_pct = n;
            self.options_changed();
        }
        if self.dialog.is_empty() && !egui::Popup::is_any_open(ctx) {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, K::Escape)) {
                if !self.drawers.is_empty() {
                    self.drawers.pop();
                } else if self.view == Page::Map && self.map.present {
                    self.map.present = false;
                    self.map.focus()
                } else if self.view == Page::Settings {
                    self.back()
                } else if self.view == Page::Reports {
                    self.library.close();
                }
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, K::S)) && self.session.is_some()
            {
                self.flush()
            }
            if self.session.is_some()
                && !ctx
                    .memory(|m| m.focused())
                    .is_some_and(|id| egui::TextEdit::load_state(ctx, id).is_some())
                && ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, K::Z))
            {
                self.undo_edit()
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, K::O)) {
                self.browse_open()
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, K::N)) {
                self.create_dialog(false)
            }
            self.report_key(ctx);
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, K::F)) {
                if self.view == Page::Projects {
                    ctx.data_mut(|m| m.insert_temp(UiId::unique("projects-focus"), true));
                } else if self.view == Page::Map && self.drawers.is_empty() {
                    self.map.focus()
                } else if self.view == Page::Reports && self.drawers.is_empty() {
                    self.library.focus()
                } else if self.view == Page::Audits && self.drawers.is_empty() {
                    self.audits.focus()
                } else if self.view == Page::Assets && self.drawers.is_empty() {
                    self.focus_register()
                } else if self.session.is_some() {
                    self.omni()
                }
            }
        }
    }
    pub(super) fn shell(&mut self, root: &mut Ui) {
        let current = root.ctx().clone();
        let ctx = &current;
        let c = theme(ctx.global_style().visuals.dark_mode);
        if self.locked {
            self.lock_screen(root, c);
            return;
        }
        if !self.ready {
            CentralPanel::default().show(root, |ui| {
                let rect = ui.max_rect();
                logo(
                    ui.painter(),
                    Rect::from_center_size(rect.center(), vec2(48., 48.)),
                );
            });
            return;
        }
        let narrow = ctx.content_rect().width() < 700.;
        let present = self.view == Page::Map && self.map.present;
        if !present {
            Panel::top("chrome")
                .exact_size(if narrow { 56. } else { 65. })
                .show_separator_line(false)
                .frame(
                    Frame::new()
                        .fill(c.paper)
                        .inner_margin(Margin::symmetric(if narrow { 12 } else { 22 }, 0)),
                )
                .show(root, |ui| {
                    ui.painter().hline(
                        ui.max_rect().x_range().expand(24.),
                        ui.max_rect().bottom() - 0.5,
                        Stroke::new(1.0_f32, c.line),
                    );
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        self.header(ui, narrow)
                    });
                });
        }
        if self.session.is_some() {
            self.status(root)
        }
        if self
            .alert
            .as_ref()
            .is_some_and(|a| matches!(a.tone, Tone::Bad | Tone::Note) || self.session.is_none())
            && self.dialog.is_empty()
        {
            Panel::top("notice")
                .show_separator_line(false)
                .frame(
                    Frame::new()
                        .fill(c.bg)
                        .inner_margin(Margin::symmetric(14, 6)),
                )
                .show(root, |ui| self.banner(ui));
        }
        if !present && self.session.is_some() && self.view != Page::Projects {
            self.side_nav(root, narrow)
        }
        if !self.drawers.is_empty() {
            self.show_drawer(root)
        }
        CentralPanel::default()
            .frame(Frame::new().fill(c.bg))
            .show(root, |ui| {
                ui.set_clip_rect(ui.max_rect());
                if ui.available_width() < 220. {
                    return;
                }
                match self.view {
                    Page::Projects => self.projects(ui),
                    Page::Settings => self.preferences(ui),
                    Page::Home => self.home(ui),
                    Page::Map => self.map_view(ui),
                    Page::Assets => self.inventory_view(ui),
                    Page::Audits => self.audits_view(ui),
                    Page::Reports => self.report_center(ui),
                    Page::Sources => self.sources_view(ui),
                    Page::Integrations => self.integrations_view(ui),
                }
            });
        if !self.dialog.is_empty() {
            self.show_dialog(ctx)
        }
    }
    fn header(&mut self, ui: &mut Ui, narrow: bool) {
        let t = self.tr();
        let c = colors(ui);
        let w = ui.available_width();
        let own = self.session.is_some() && self.view != Page::Projects;
        if own && narrow {
            if tool(ui, I::Menu, t("Nawigacja", "Navigation")).clicked() {
                self.drawer(Layer::new(t("Nawigacja", "Navigation"), 315., |app, ui| {
                    app.nav_items(ui, false);
                    false
                }))
            }
        } else {
            let (r, _) = ui.allocate_exact_size(vec2(34., 34.), Sense::hover());
            logo(ui.painter(), r);
            if w > 405. {
                label(ui, "Nexora", 23., true, c.ink);
            }
        }
        if own {
            if w > 770. {
                gap(ui, if self.nav_small { 10. } else { 32. });
                let (r, _) = ui.allocate_exact_size(vec2(1., 28.), Sense::hover());
                ui.painter()
                    .vline(r.center().x, r.y_range(), Stroke::new(1.0_f32, c.line));
                gap(ui, 8.);
            }
            let p = self.data();
            let card_w = (w - if w > 770. {
                560.
            } else if narrow {
                180.
            } else {
                332.
            })
            .clamp(90., 300.);
            let (r, res) = ui.allocate_exact_size(vec2(card_w, 42.), Sense::click());
            named(&res, t("Przełącz projekt", "Switch project"));
            focus(&res, c);
            if res.hovered() {
                ui.painter().rect_filled(r, 10, c.hover);
            }
            let icon_pad = if card_w > 160. { 36. } else { 6. };
            if card_w > 160. {
                icon(
                    ui.painter(),
                    I::Folder,
                    r.left_center() + vec2(15., 0.),
                    21.,
                    c.accent,
                )
            }
            text(
                ui.painter(),
                r.min + vec2(icon_pad, 13.),
                &p.name,
                bold(15.),
                c.ink,
                card_w - 23. - icon_pad,
            );
            text(
                ui.painter(),
                r.min + vec2(icon_pad, 31.),
                &p.site,
                font(12.5),
                c.dim,
                card_w - 23. - icon_pad,
            );
            icon(
                ui.painter(),
                I::Down,
                r.right_center() - vec2(13., 0.),
                16.,
                c.dim,
            );
            if res
                .on_hover_text(format!("{}   /   {}", p.name, p.site))
                .clicked()
            {
                self.go(Page::Projects)
            }
            if p.demo && ui.available_width() > 200. {
                badge(ui, Tone::Note, "DEMO");
            }
        } else if w > 590. {
            gap(ui, 8.);
            badge(
                ui,
                Tone::Neutral,
                &format!("v{}", env!("CARGO_PKG_VERSION")),
            );
        }
        end_row(ui, |ui| {
            if !own && tool(ui, I::Settings, t("Ustawienia", "Settings")).clicked() {
                if self.view == Page::Settings {
                    self.back()
                } else {
                    self.go(Page::Settings)
                }
            }
            if ui.available_width() > 55.
                && tool(
                    ui,
                    if ui.visuals().dark_mode {
                        I::Sun
                    } else {
                        I::Moon
                    },
                    t("Zmień motyw", "Switch theme"),
                )
                .clicked()
            {
                self.flip_theme()
            }
            if !own
                && ui.available_width() > 72.
                && chip(ui, false, I::Globe, if self.en() { "EN" } else { "PL" }).clicked()
            {
                self.flip_lang()
            }
            if own {
                if self
                    .session
                    .as_ref()
                    .is_some_and(|s| s.file.key.protected())
                    && ui.available_width() > 120.
                    && tool(ui, I::Lock, t("Zablokuj", "Lock")).clicked()
                {
                    self.lock()
                }
                if ui.available_width() >= 72. {
                    self.job_button(ui)
                }
                if ui.available_width() > 220. {
                    let w = ui.available_width().min(326.);
                    let (r, res) = ui.allocate_exact_size(vec2(w, 36.), Sense::click());
                    let name = t("Wyszukaj w projekcie", "Search project");
                    named(&res, name);
                    focus(&res, c);
                    ui.painter().rect(
                        r,
                        10,
                        c.bg,
                        Stroke::new(1.0_f32, if res.hovered() { c.strong } else { c.line }),
                        StrokeKind::Inside,
                    );
                    icon(
                        ui.painter(),
                        I::Search,
                        r.left_center() + vec2(19., 0.),
                        17.,
                        c.dim,
                    );
                    text(
                        ui.painter(),
                        r.left_center() + vec2(35., 0.),
                        name,
                        font(14.),
                        c.dim,
                        w - 88.,
                    );
                    text(
                        ui.painter(),
                        r.right_center() - vec2(50., 0.),
                        "Ctrl + F",
                        bold(12.),
                        c.dim,
                        49.,
                    );
                    if res.clicked() {
                        self.omni()
                    }
                } else if ui.available_width() > 28.
                    && tool(ui, I::Search, t("Szukaj", "Search")).clicked()
                {
                    self.omni()
                }
            } else if self.running.is_some() && ui.available_width() > 80. {
                self.job_button(ui)
            }
        });
    }
    fn job_button(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let pending = self.running.is_some();
        let (label, i) = if pending {
            (t("Postęp", "Progress").into(), I::Clock)
        } else {
            (
                format!("{}  {}", t("Zadania", "Tasks"), self.idx.tasks),
                I::Task,
            )
        };
        let clicked = if ui.available_width() > 260. {
            chip(ui, pending, i, &label).clicked()
        } else {
            tool(ui, i, &label).clicked()
        };
        if clicked {
            self.busy_detail()
        }
    }
    fn status(&mut self, root: &mut Ui) {
        let current = root.ctx().clone();
        let ctx = &current;
        let t = self.tr();
        let c = theme(ctx.global_style().visuals.dark_mode);
        let s = self.session.as_ref().unwrap();
        let file = &s.file;
        let (tone, label_s) = if !file.error.is_empty() {
            (Tone::Bad, t("Błąd zapisu", "Save error").into())
        } else if self.running.as_ref().is_some_and(|r| r.kind == Job::Save) {
            (Tone::Blue, t("Zapisywanie", "Saving").into())
        } else if file.pending(&s.data) {
            (
                Tone::Note,
                t("Niezapisane zmiany", "Unsaved changes").into(),
            )
        } else {
            (
                Tone::Good,
                format!(
                    "{} {} UTC",
                    t("Zapisano o", "Saved at"),
                    clock(file.saved_at)
                ),
            )
        };
        let secure = file.key.protected();
        let path = file.path.display().to_string();
        Panel::bottom("save-bar")
            .exact_size(35.)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(c.paper)
                    .inner_margin(Margin::symmetric(12, 0)),
            )
            .show(root, |ui| {
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    let (ink, bg) = pair(c, tone);
                    let f = bold(12.5);
                    let w = width(ui, &label_s, f.clone()) + 34.;
                    let (r, res) = ui.allocate_exact_size(vec2(w, 25.), Sense::click());
                    named(&res, &label_s);
                    focus(&res, c);
                    ui.painter().rect_filled(r, 8, bg);
                    icon(
                        ui.painter(),
                        if tone == Tone::Bad {
                            I::Warn
                        } else if secure {
                            I::Lock
                        } else {
                            I::Save
                        },
                        r.left_center() + vec2(14., 0.),
                        14.,
                        ink,
                    );
                    text(
                        ui.painter(),
                        r.left_center() + vec2(26., 0.),
                        &label_s,
                        f,
                        ink,
                        w - 27.,
                    );
                    if res.on_hover_text(&path).clicked() {
                        self.save_problem()
                    }
                    if ui.available_width() > 235. {
                        let w = ui.available_width()
                            - if ui.available_width() > 420. {
                                208.
                            } else {
                                128.
                            };
                        let (r, res) = ui.allocate_exact_size(vec2(w, 24.), Sense::hover());
                        if let Some(alert) = self
                            .alert
                            .as_ref()
                            .filter(|a| matches!(a.tone, Tone::Good | Tone::Blue | Tone::Neutral))
                        {
                            let (ink, bg) = pair(c, alert.tone);
                            let size = (width(ui, &alert.text, bold(13.)) + 33.).min(w);
                            let badge = Rect::from_min_size(r.min, vec2(size, r.height()));
                            ui.painter().rect_filled(badge, 7, bg);
                            icon(
                                ui.painter(),
                                if alert.tone == Tone::Good {
                                    I::Check
                                } else {
                                    I::Info
                                },
                                badge.left_center() + vec2(13., 0.),
                                15.,
                                ink,
                            );
                            text(
                                ui.painter(),
                                badge.left_center() + vec2(25., 0.),
                                &alert.text,
                                bold(13.),
                                ink,
                                size - 29.,
                            );
                            if w > size + 95. {
                                text(
                                    ui.painter(),
                                    r.left_center() + vec2(size + 9., 0.),
                                    &path,
                                    font(12.5),
                                    c.dim,
                                    w - size - 9.,
                                )
                            }
                            res.on_hover_text(format!("{}\n{}", alert.text, path));
                        } else {
                            text(ui.painter(), r.left_center(), &path, font(12.5), c.dim, w);
                            res.on_hover_text(path);
                        }
                    } else if ui.available_width() > 99.
                        && let Some(alert) = self
                            .alert
                            .as_ref()
                            .filter(|a| matches!(a.tone, Tone::Good | Tone::Blue | Tone::Neutral))
                    {
                        let (ink, bg) = pair(c, alert.tone);
                        let (r, b) = ui.allocate_exact_size(vec2(24., 24.), Sense::hover());
                        ui.painter().rect_filled(r, 7, bg);
                        icon(
                            ui.painter(),
                            if alert.tone == Tone::Good {
                                I::Check
                            } else {
                                I::Info
                            },
                            r.center(),
                            15.,
                            ink,
                        );
                        b.on_hover_text(&alert.text);
                    }
                    end_row(ui, |ui| {
                        if tiny(ui, I::Save, t("Zapisz teraz", "Save now")).clicked() {
                            self.flush()
                        }
                        if let Some(run) = &self.running {
                            let p = run.progress().map_or_else(
                                || run.name.clone(),
                                |p| format!("{}%", (p.fraction * 100.) as i32),
                            );
                            if link(ui, &p).clicked() {
                                self.busy_detail()
                            }
                        } else if ui.available_width() > 85. {
                            let d = &self.pref().online;
                            if d.check_enabled {
                                badge(ui, Tone::Note, t("Integracje online", "Online sources"));
                            } else {
                                badge(ui, Tone::Neutral, "Offline");
                            }
                        }
                    });
                });
            });
    }
    fn side_nav(&mut self, root: &mut Ui, narrow: bool) {
        let current = root.ctx().clone();
        let ctx = &current;
        if narrow {
            return;
        }
        let c = theme(ctx.global_style().visuals.dark_mode);
        let small = self.nav_small
            || ctx.content_rect().width() < 1050.
            || !self.drawers.is_empty() && ctx.content_rect().width() < 1350.;
        let w = if small { 68. } else { 196. };
        Panel::left("primary")
            .exact_size(w)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(c.paper)
                    .inner_margin(Margin::symmetric(12, 16)),
            )
            .show(root, |ui| {
                ui.painter().vline(
                    ui.max_rect().right() + 11.5,
                    ui.max_rect().y_range().expand(16.),
                    Stroke::new(1.0_f32, c.line),
                );
                ScrollArea::vertical()
                    .id_salt("left-nav")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.nav_items(ui, small));
            });
    }
    pub(super) fn nav_link(&mut self, ui: &mut Ui, small: bool, i: I, name: &str, page: Page) {
        let c = colors(ui);
        let active = page == self.view;
        let res = row(ui, 43., name, active);
        let r = res.rect;
        let ink = if active || res.hovered() {
            c.accent
        } else {
            c.dim
        };
        icon(
            ui.painter(),
            i,
            if small {
                r.center()
            } else {
                r.left_center() + vec2(22., 0.)
            },
            20.,
            ink,
        );
        if !small {
            text(
                ui.painter(),
                r.left_center() + vec2(43., 0.),
                name,
                bold(14.5),
                ink,
                r.width() - 47.,
            )
        }
        if res.on_hover_text(name).clicked() {
            if page == Page::Reports && active {
                self.library.close();
            }
            self.go(page)
        }
    }
    fn show_drawer(&mut self, root: &mut Ui) {
        let current = root.ctx().clone();
        let ctx = &current;
        let count = self.drawers.len() - 1;
        let mut layer = self.drawers.pop().unwrap();
        let epoch = self.layer_epoch;
        let c = theme(ctx.global_style().visuals.dark_mode);
        let t = self.tr();
        let total = root.available_width();
        let w = if total < layer.width + 390. {
            total
        } else {
            layer.width
        };
        let mut close = false;
        Panel::right("inspect-panel")
            .exact_size(w)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(c.paper)
                    .inner_margin(Margin::symmetric(18, 12)),
            )
            .show(root, |ui| {
                ui.painter().vline(
                    ui.max_rect().left() - 18.,
                    ui.max_rect().y_range().expand(12.),
                    Stroke::new(1.0_f32, c.line),
                );
                ui.horizontal(|ui| {
                    if count > 0 && tiny(ui, I::Back, t("Wróć", "Back")).clicked() {
                        close = true
                    }
                    ui.add_sized(
                        [ui.available_width() - 36., 34.],
                        egui::Label::new(RichText::new(&layer.title).font(bold(18.))).truncate(),
                    )
                    .on_hover_text(&layer.title);
                    end_row(ui, |ui| {
                        if tiny(ui, I::Close, t("Zamknij panel", "Close panel")).clicked() {
                            self.clear_layers();
                            close = true
                        }
                    });
                });
                rule(ui);
                ScrollArea::vertical()
                    .id_salt(layer.key)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        close |= (layer.body)(self, ui);
                        gap(ui, 12.);
                    });
            });
        if !close && epoch == self.layer_epoch {
            self.drawers.insert(count.min(self.drawers.len()), layer)
        }
    }
    fn show_dialog(&mut self, ctx: &Context) {
        let n = self.dialog.len() - 1;
        let mut layer = self.dialog.pop().unwrap();
        let epoch = self.layer_epoch;
        let t = self.tr();
        let rect = ctx.content_rect();
        let width = layer.width.min((rect.width() - 66.).max(200.));
        let c = theme(ctx.global_style().visuals.dark_mode);
        let id = UiId::unique(layer.key);
        let area = Modal::default_area(id)
            .default_size(vec2(width + 42., (rect.height() - 26.).max(156.)));
        let dlg = Modal::new(id)
            .area(area)
            .backdrop_color(C::from_rgba_unmultiplied(5, 15, 34, 120))
            .frame(
                Frame::window(&ctx.global_style())
                    .fill(c.paper)
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                let mut close = false;
                ui.set_width(width);
                ui.set_max_height((rect.height() - 66.).max(115.));
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [width - 38., 32.],
                        egui::Label::new(RichText::new(&layer.title).font(bold(21.))).truncate(),
                    )
                    .on_hover_text(&layer.title);
                    end_row(ui, |ui| {
                        if tiny(ui, I::Close, t("Zamknij okno", "Close dialog")).clicked() {
                            close = true
                        }
                    });
                });
                rule(ui);
                ScrollArea::vertical()
                    .id_salt(layer.key)
                    .max_height((rect.height() - 136.).max(90.))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if self.alert.as_ref().is_some_and(|a| a.tone == Tone::Bad) {
                            self.banner(ui)
                        }
                        close |= (layer.body)(self, ui);
                    });
                close
            });
        if !dlg.inner && !dlg.should_close() && epoch == self.layer_epoch {
            self.dialog.insert(n.min(self.dialog.len()), layer)
        }
    }
    fn banner(&mut self, ui: &mut Ui) {
        if let Some(a) = &self.alert {
            let c = colors(ui);
            let (ink, bg) = pair(c, a.tone);
            let t = self.tr();
            let mut close = false;
            Frame::new()
                .fill(bg)
                .corner_radius(10)
                .inner_margin(Margin::symmetric(10, 4))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(19., 23.), Sense::hover());
                        icon(
                            ui.painter(),
                            match a.tone {
                                Tone::Bad | Tone::Note => I::Warn,
                                Tone::Good => I::Check,
                                _ => I::Info,
                            },
                            r.center(),
                            18.,
                            ink,
                        );
                        ui.allocate_ui_with_layout(
                            vec2((ui.available_width() - 40.).max(100.), 22.),
                            Layout::top_down(Align::Min),
                            |ui| {
                                let alert = ui.add(
                                    egui::Label::new(
                                        RichText::new(&a.text).font(font(13.5)).color(ink),
                                    )
                                    .wrap(),
                                );
                                control(&alert, &a.text);
                            },
                        );
                        end_row(ui, |ui| {
                            if tiny(ui, I::Close, t("Ukryj komunikat", "Dismiss")).clicked() {
                                close = true
                            }
                        });
                    });
                });
            if close {
                self.alert = None
            }
        }
    }
    pub(super) fn confirm(
        &mut self,
        heading: &str,
        reason: &str,
        accept: &str,
        yes: impl FnOnce(&mut App) + 'static,
    ) {
        let mut yes = Some(yes);
        let why = reason.to_owned();
        let ok = accept.to_owned();
        self.popup(Layer::new(heading, 430., move |app, ui| {
            wrap(ui, &why);
            gap(ui, 8.);
            ui.horizontal_wrapped(|ui| {
                if main_button(ui, I::Check, &ok).clicked() {
                    if let Some(action) = yes.take() {
                        action(app)
                    }
                    return true;
                }
                flat(ui, (app.tr())("Anuluj", "Cancel")).clicked()
            })
            .inner
        }))
    }
    fn lock_screen(&mut self, root: &mut Ui, c: Colors) {
        let current = root.ctx().clone();
        let ctx = &current;
        let t = self.tr();
        CentralPanel::default()
            .frame(Frame::new().fill(c.bg))
            .show(root, |ui| {
                ui.vertical_centered(|ui| {
                    gap(ui, (ui.available_height() * 0.22).max(10.));
                    ui.set_width(ui.available_width().min(420.));
                    panel(ui, 20).show(ui, |ui| {
                        heading(ui, t("Projekt zablokowany", "Project locked"));
                        let r = self.lock_phrase.input(
                            ui,
                            t("Hasło projektu", "Project password"),
                            "",
                            t,
                        );
                        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(K::Enter));
                        if self.running.is_none()
                            && ctx.memory(|m| m.focused().is_none())
                            && !ui.input(|i| i.key_pressed(K::Tab))
                        {
                            r.request_focus()
                        }
                        let submit = ui
                            .add_enabled_ui(self.running.is_none(), |ui| {
                                main_button(ui, I::Lock, t("Odblokuj", "Unlock"))
                            })
                            .inner
                            .clicked()
                            || enter;
                        if submit
                            && self.running.is_none()
                            && let Some(s) = &self.session
                        {
                            let key = s.file.key.clone();
                            let pass = self.lock_phrase.take();
                            self.work(
                                Job::Load,
                                t("Sprawdzanie hasła", "Checking password"),
                                false,
                                move |_| key.unlock(pass.expose()),
                                |app, _| {
                                    app.locked = false;
                                    app.last_input = Instant::now();
                                    app.alert = None;
                                },
                            );
                        }
                        let failed_save = self
                            .session
                            .as_ref()
                            .is_some_and(|s| !s.file.error.is_empty());
                        if failed_save {
                            error(
                                ui,
                                t(
                                    "Odblokuj projekt, aby wybrać folder po nieudanym zapisie.",
                                    "Unlock the project to choose a folder after a failed save.",
                                ),
                            );
                        }
                        if self.alert.as_ref().is_some_and(|a| a.tone == Tone::Bad) && !failed_save
                        {
                            error(
                                ui,
                                t(
                                    "Nie udało się odblokować. Sprawdź hasło i ponów.",
                                    "Unable to unlock. Check the password and try again.",
                                ),
                            );
                        }
                        if ui
                            .add_enabled_ui(!failed_save, |ui| {
                                flat(ui, t("Zamknij program", "Close application"))
                            })
                            .inner
                            .clicked()
                        {
                            self.request_exit()
                        }
                    });
                });
            });
    }
}
