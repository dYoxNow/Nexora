use super::super::forms;
use super::*;

fn scene_key(id: Id, s: &Scene) -> String {
    let Some(node) = s.node(id) else {
        return short(id);
    };
    format!(
        "{}   /   {}    •    {}",
        node.name,
        node.domain,
        short(node.id)
    )
}
fn link_name(s: &Scene, index: usize, en: bool) -> String {
    let l = &s.layer.links[index];
    format!(
        "{}    {}    {}    /    {}",
        s.layer.name(l.a),
        if l.directed { "→" } else { "↔" },
        s.layer.name(l.b),
        relation(&l.kind, en)
    )
}
fn full_end(s: &Scene, id: Id, port: &str) -> String {
    let name = s.layer.name(id);
    if port.is_empty() {
        name.into()
    } else {
        format!("{name}    /    {port}")
    }
}
impl App {
    pub(super) fn map_history(&mut self) {
        let t = self.tr();
        let en = self.en();
        self.drawer(Layer::new(t("Mapy historyczne", "Historical maps"), 460., move |app, ui| {
            let p = app.data();
            if btn(ui, I::Map, t("Bieżąca mapa", "Current map")).clicked() {
                app.restore_map(None);
                return true;
            }
            hint(ui, t(
                "Migawki zachowują ówczesne dane i przypięcia. Wybór widoku pozostawia plik bez zmian.",
                "Snapshots keep previous evidence and pins. Viewing does not modify the file.",
            ));
            if p.snapshots.is_empty() {
                message(ui, Tone::Neutral, t("Brak zapisanych audytów.", "No saved audits yet."));
            }
            for s in p.snapshots.iter().rev() {
                hr(ui);
                let name = format!("{:02}   /   {}   /   {}", s.number, iso(s.cutoff), run::snapshot_title(s, en));
                if small(ui, I::History, &name).clicked() {
                    app.restore_map(Some(s.id));
                    return true;
                }
                hint(ui, format!("{}  /  {}", s.site, s.author));
                if s.incomplete {
                    badge(ui, Tone::Note, t("Częściowa", "Partial"));
                }
            }
            false
        }))
    }
    pub(super) fn map_filters(&mut self) {
        let en = self.en();
        let t = self.tr();
        let mut opt = self.map.options.clone();
        let mut labels = self.map.no_labels;
        let Some(s) = self.map.scene.clone() else {
            return;
        };
        self.popup(Layer::new(
            t("Filtry mapy", "Map filters"),
            477.,
            move |app, ui| {
                let all = Some(t("Wszystkie", "All"));
                for (caption, value, options, is_kind) in [
                    (
                        t("Domena obserwacji", "Observation domain"),
                        &mut opt.domain,
                        &s.domains,
                        false,
                    ),
                    (t("Strefa", "Zone"), &mut opt.zone, &s.zones, false),
                    (
                        t("Rodzaj relacji", "Link type"),
                        &mut opt.kind,
                        &s.kinds,
                        true,
                    ),
                ] {
                    overline(ui, caption);
                    forms::pick(
                        ui,
                        caption,
                        value,
                        options
                            .iter()
                            .map(|k| (k.as_str(), if is_kind { relation(k, en) } else { k })),
                        all,
                        ui.available_width(),
                    );
                }
                overline(ui, t("Poziom potwierdzenia", "Evidence level"));
                ui.horizontal_wrapped(|ui| {
                    if tab(ui, opt.confidence.is_none(), t("Wszystkie", "All")).clicked() {
                        opt.confidence = None
                    }
                    for level in LEVELS {
                        if tab(ui, opt.confidence == Some(level), strength(level, en)).clicked() {
                            opt.confidence = Some(level)
                        }
                    }
                });
                check(
                    ui,
                    &mut opt.hide_alone,
                    t(
                        "Ukryj węzły bez relacji w projekcji",
                        "Hide nodes without links in this view",
                    ),
                );
                check(
                    ui,
                    &mut labels,
                    t("Ukryj podpisy relacji", "Hide link labels"),
                );
                if !opt.selected.is_empty()
                    && link(ui, t("Usuń ograniczenie do grupy", "Clear group isolation")).clicked()
                {
                    opt.selected.clear();
                }
                if !opt.zone.is_empty() {
                    hint(
                        ui,
                        t(
                            "Filtr strefy obejmuje wyłącznie powiązania między węzłami tej strefy.",
                            "Zone filtering only includes links within the selected zone.",
                        ),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    if main_button(ui, I::Check, t("Zastosuj filtry", "Apply filters")).clicked() {
                        app.map.options = opt.clone();
                        app.map.no_labels = labels;
                        app.map.fit = true;
                        return true;
                    }
                    if flat(ui, t("Wyczyść", "Clear")).clicked() {
                        app.map.reset();
                        app.map.no_labels = false;
                        return true;
                    }
                    false
                })
                .inner
            },
        ))
    }
    pub(super) fn selection_actions(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let Some(s) = self.map.scene.clone() else {
            return;
        };
        let allowed = s.settings.history.is_none() && self.running.is_none();
        let n = self.map.selection.len();
        ui.horizontal_wrapped(|ui| {
            badge(
                ui,
                Tone::Blue,
                &format!("{}   {n}", t("Wybór", "Selection")),
            );
            if link(ui, t("Pokaż tylko wybór", "Isolate")).clicked() {
                self.map.options.selected = self.map.selected_originals(&s);
                self.map.options.group = GroupBy::None;
                self.map.fit = true
            }
            if n == 1
                && let Some(&id) = self.map.selection.first()
                && small(ui, I::Eye, t("Szczegóły", "Details")).clicked()
            {
                self.show_node(s.clone(), id)
            }
            if s.settings.history.is_none() {
                ui.add_enabled_ui(allowed, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if small(ui, I::Pin, t("Przypnij", "Pin")).clicked() {
                            let pts = self
                                .map
                                .selection
                                .iter()
                                .filter_map(|id| s.positions.get(id).map(|pos| (*id, *pos)))
                                .collect();
                            self.move_nodes(pts, &s)
                        }
                        if self
                            .map
                            .selection
                            .iter()
                            .any(|id| s.marks.pins.contains_key(id))
                            && small(ui, I::Minus, t("Odepnij", "Unpin")).clicked()
                        {
                            let ids = self.map.selection.clone();
                            self.edit(
                                t("Odpinanie", "Unpinning"),
                                false,
                                move |p| {
                                    for id in ids {
                                        p.map.pins.remove(&id);
                                    }
                                    p.stamp("map:unpin", p.id);
                                    Ok(())
                                },
                                |app, _| app.map.fit = true,
                            );
                        }
                        if n == 1 {
                            let id = *self.map.selection.first().unwrap();
                            if small(ui, I::Edit, t("Adnotacja", "Annotation")).clicked() {
                                self.map_note(id)
                            }
                        }
                        if n == 2
                            && small(ui, I::Link, t("Połącz wybrane", "Link selected")).clicked()
                        {
                            self.create_link(None)
                        }
                        if self
                            .undo
                            .as_ref()
                            .is_some_and(|(rev, _, _)| *rev == self.data().revision)
                            && small(ui, I::Undo, t("Cofnij", "Undo")).clicked()
                        {
                            self.undo_edit()
                        }
                    });
                });
            }
            if link(ui, t("Odznacz", "Deselect")).clicked() {
                self.map.selection.clear()
            }
        });
    }
    pub(super) fn move_nodes(&mut self, points: IdMap<[f32; 2]>, s: &Scene) {
        if points.is_empty() || s.settings.history.is_some() {
            return;
        }
        let t = self.tr();
        let expected = s.revision;
        let layout = s.settings.layout.title();
        self.edit(
            t("Przypinanie pozycji", "Pinning positions"),
            false,
            move |p| {
                ensure!(
                    p.revision == expected,
                    "Mapa zmieniła się. Sprawdź najnowsze pozycje."
                );
                p.map.pins.extend(points);
                p.map.layout = layout.into();
                p.stamp("map:pin", p.id);
                Ok(())
            },
            |_, _| {},
        );
    }
    fn map_note(&mut self, id: Id) {
        let t = self.tr();
        let p = self.data();
        let rev = p.revision;
        let mut note = p.map.notes.get(&id).cloned().unwrap_or_default();
        self.popup(Layer::new(
            t("Adnotacja na mapie", "Map annotation"),
            480.,
            move |app, ui| {
                overline(ui, short(id));
                forms::value_box(
                    ui,
                    t("Treść notatki", "Note"),
                    "map",
                    "note",
                    &mut note,
                    app.en(),
                );
                hint(
                    ui,
                    t(
                        "Pusta treść usuwa adnotację. Notatka nie zmienia poziomu potwierdzenia.",
                        "A blank note removes it. A note does not change the evidence level.",
                    ),
                );
                if ui
                    .add_enabled_ui(!catalog::secret_value(&note) && note.len() <= 4096, |ui| {
                        main_button(ui, I::Save, t("Zapisz adnotację", "Save annotation"))
                    })
                    .inner
                    .clicked()
                {
                    let v = note.trim().to_owned();
                    app.edit(
                        t("Adnotacja", "Annotation"),
                        false,
                        move |p| {
                            ensure!(p.revision == rev, "Podczas edycji zmieniono projekt.");
                            if v.is_empty() {
                                p.map.notes.remove(&id);
                            } else {
                                p.map.notes.insert(id, v);
                            }
                            p.stamp("map:note", id);
                            Ok(())
                        },
                        |app, _| {
                            app.dialog.pop();
                        },
                    );
                }
                false
            },
        ))
    }
    pub(super) fn show_node(&mut self, s: Arc<Scene>, id: Id) {
        let t = self.tr();
        let en = self.en();
        let Some(n) = s.node(id) else { return };
        let title = n.name.clone();
        if let Some(members) = s.display.members.get(&id) {
            let members = members.clone();
            let mut search_term = String::new();
            self.drawer(Layer::new(title, 464., move |app, ui| {
                badge(
                    ui,
                    Tone::Blue,
                    &format!("{}    /    {}", t("Grupa widoku", "Display group"), members.len()),
                );
                hint(ui, t(
                    "Grupowanie porządkuje widok. Wszystkie urządzenia i ich dowody pozostają rozdzielone.",
                    "Members and their evidence remain separate.",
                ));
                if let Some(note) = if s.settings.history.is_none() {
                    app.session.as_ref().and_then(|v| v.data.map.notes.get(&id))
                } else {
                    s.marks.notes.get(&id)
                } {
                    message(ui, Tone::Neutral, note);
                }
                ui.horizontal_wrapped(|ui| {
                    if small(ui, I::Layers, t("Rozwiń grupę", "Expand group")).clicked() {
                        app.map.options.expanded.insert(id);
                        app.map.fit = true;
                        app.clear_layers();
                    }
                    if small(ui, I::Fit, t("Pokaż wnętrze", "Isolate group")).clicked() {
                        app.map.options.selected = members.iter().copied().collect();
                        app.map.options.group = GroupBy::None;
                        app.map.fit = true;
                        app.clear_layers();
                    }
                });
                if let Some(inside) = s.display.inside.get(&id)
                    && link(ui, &format!("{}  {}", t("Relacje wewnętrzne", "Internal links"), inside.len())).clicked()
                {
                    app.open_connections(s.clone(), inside.clone())
                }
                if let Some(edges) = s.spatial.incident.get(&id) {
                    let all = edges
                        .iter()
                        .flat_map(|i| {
                            s.display.bundles[&s.display.graph.links[*i].id]
                                .iter()
                                .copied()
                        })
                        .collect::<Vec<_>>();
                    if link(ui, &format!("{}  {}", t("Relacje zewnętrzne", "External links"), all.len())).clicked() {
                        app.open_connections(s.clone(), all)
                    }
                }
                hr(ui);
                search(
                    ui,
                    &mut search_term,
                    t("Szukaj w grupie", "Search group"),
                    ui.available_width(),
                );
                let q = search_term.to_lowercase();
                let rows = members
                    .iter()
                    .copied()
                    .filter(|id| s.matches(id, &q))
                    .collect::<Vec<_>>();
                ScrollArea::vertical()
                    .id_salt("group-members")
                    .max_height((ui.ctx().content_rect().height() - 440.).max(216.))
                    .show_rows(ui, 38., rows.len(), |ui, range| {
                        for i in range {
                            let key = rows[i];
                            let name = scene_key(key, &s);
                            let b = row(ui, 38., &name, false);
                            text(
                                ui.painter(),
                                b.rect.left_center() + vec2(8., 0.),
                                &name,
                                bold(13.5),
                                colors(ui).ink,
                                b.rect.width() - 16.,
                            );
                            if b.on_hover_text(name).clicked() {
                                app.show_node(s.clone(), key)
                            }
                        }
                    });
                false
            }));
            return;
        }
        let ids = s
            .layer
            .links
            .iter()
            .enumerate()
            .filter(|(_, l)| l.a == id || l.b == id)
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        self.drawer(Layer::new(title, 472., move |app, ui| {
            let Some(n) = s.node(id) else { return true };
            let historical = s.settings.history.is_some();
            let p = app.data();
            ui.horizontal_wrapped(|ui| {
                badge(ui, Tone::Blue, relation(&n.role, en));
                if historical {
                    badge(ui, Tone::Note, t("Stan historyczny", "Historical state"));
                }
            });
            key_value(ui, t("Domena", "Domain"), &n.domain);
            if !n.group.is_empty() {
                key_value(ui, t("Lokalizacja", "Location"), &n.group);
            }
            if !n.zone.is_empty() {
                key_value(ui, t("Strefa", "Zone"), &n.zone);
            }
            if !n.detail.is_empty() {
                wrap(ui, &n.detail);
            }
            if let Some(note) = if s.settings.history.is_none() {
                app.session.as_ref().and_then(|v| v.data.map.notes.get(&id))
            } else {
                s.marks.notes.get(&id)
            } {
                message(ui, Tone::Neutral, note);
            }
            if let Some(sid) = s.settings.history
                && let Some(snap) = p.snapshots.iter().find(|x| x.id == sid)
                && let Some(a) = snap.register.asset(id)
            {
                egui::CollapsingHeader::new(t(
                    "Historyczna karta aktywa",
                    "Historical asset record",
                ))
                .show(ui, |ui| {
                    for (k, v) in a.all() {
                        if !v.is_empty() {
                            key_value(ui, catalog::label(&k, en), &v);
                        }
                    }
                });
            }
            if p.data.asset(id).is_some() {
                if btn(
                    ui,
                    I::Assets,
                    if historical {
                        t("Bieżąca karta", "Current record")
                    } else {
                        t("Otwórz kartę aktywa", "Open asset details")
                    },
                )
                .clicked()
                {
                    app.inspect(id)
                }
            } else if matches!(n.role.as_str(), "ARP/NDP" | "peer" | "reference" | "prefix") {
                message(
                    ui,
                    Tone::Neutral,
                    t(
                        "Obserwacja lub odwołanie. Tożsamość urządzenia wymaga osobnego dowodu.",
                        "An observation or reference. Device identity requires separate evidence.",
                    ),
                );
            }
            if !historical && small(ui, I::Edit, t("Adnotacja", "Annotation")).clicked() {
                app.map_note(id)
            }
            hr(ui);
            heading(ui, format!("{}  /  {}", t("Relacje", "Links"), ids.len()));
            if ids.is_empty() {
                hint(
                    ui,
                    t("Brak relacji dla tego wyboru.", "No links in this scope."),
                );
            }
            if ids.len() > 8 && link(ui, t("Pokaż wszystkie", "View all")).clicked() {
                app.open_connections(s.clone(), ids.clone())
            }
            for i in ids.iter().take(8) {
                app.connection_row(ui, &s, *i);
            }
            key_value(ui, "UUID", &id.to_string());
            false
        }))
    }

    pub(super) fn bundle_details(&mut self, s: Arc<Scene>, i: usize) {
        let Some(l) = s.display.graph.links.get(i) else {
            return;
        };
        let Some(indices) = s.display.bundles.get(&l.id) else {
            return;
        };
        if indices.len() == 1 {
            let index = indices[0];
            self.link_details(s, index)
        } else {
            let list = indices.clone();
            self.open_connections(s, list)
        }
    }
    fn connection_row(&mut self, ui: &mut Ui, s: &Arc<Scene>, i: usize) {
        let c = colors(ui);
        let en = self.en();
        let l = &s.layer.links[i];
        let title = link_name(s, i, en);
        let response = row(ui, 54., &title, self.map.chosen_edge == Some(l.id));
        let r = response.rect;
        let (fg, bg) = pair(c, band(l.confidence));
        ui.painter()
            .circle_filled(r.left_center() + vec2(16., 0.), 12., bg);
        icon(
            ui.painter(),
            if l.conflicts.is_empty() {
                I::Link
            } else {
                I::Warn
            },
            r.left_center() + vec2(16., 0.),
            15.,
            fg,
        );
        text(
            ui.painter(),
            r.min + vec2(38., 17.),
            &title,
            bold(13.5),
            c.ink,
            r.width() - 60.,
        );
        let caption = format!(
            "{}  /  {}  /  {}  •  {}",
            l.port_a,
            l.port_b,
            view_title(l.layer, en),
            strength(l.confidence, en)
        );
        text(
            ui.painter(),
            r.min + vec2(38., 37.),
            &caption,
            font(12.5),
            c.dim,
            r.width() - 60.,
        );
        icon(
            ui.painter(),
            I::Right,
            r.right_center() - vec2(12., 0.),
            15.,
            c.dim,
        );
        if response.on_hover_text(title).clicked() {
            self.link_details(s.clone(), i)
        }
    }
    pub(super) fn open_connections(&mut self, s: Arc<Scene>, indices: Vec<usize>) {
        let t = self.tr();
        let mut term = String::new();
        let mut previous = String::new();
        let mut data = indices.clone();
        self.drawer(Layer::new(
            t("Relacje i dowody", "Links and evidence"),
            488.,
            move |app, ui| {
                search(
                    ui,
                    &mut term,
                    t("Szukaj relacji lub portu", "Find link or port"),
                    ui.available_width(),
                );
                let q = term.trim().to_lowercase();
                if previous != q {
                    data.clear();
                    data.extend(
                        indices
                            .iter()
                            .copied()
                            .filter(|&i| matches_index(&s.link_index[i], &q)),
                    );
                    previous = q;
                }
                hint(ui, format!("{}  /  {}", data.len(), indices.len()));
                ScrollArea::vertical()
                    .id_salt("bundle")
                    .max_height((ui.ctx().content_rect().height() - 270.).max(156.))
                    .show_rows(ui, 54., data.len(), |ui, range| {
                        for n in range {
                            app.connection_row(ui, &s, data[n])
                        }
                    });
                false
            },
        ))
    }
    pub(super) fn link_table(&mut self, ui: &mut Ui, s: &Arc<Scene>, height: f32) {
        let en = self.en();
        let t = self.tr();
        let c = colors(ui);
        let term = self.map.search.trim().to_lowercase();
        let key = Some((s.revision, s.settings.clone(), term.clone()));
        if self.map.table_key != key {
            self.map.table_hits = s
                .link_index
                .iter()
                .enumerate()
                .filter(|(_, hay)| matches_index(hay, &term))
                .map(|(i, _)| i)
                .collect();
            self.map.table_nodes = s
                .layer
                .nodes
                .keys()
                .filter(|id| term.is_empty() || s.matches(id, &term))
                .copied()
                .collect();
            self.map.table_key = key;
        }
        let indices = &self.map.table_hits;
        let w = ui.available_width();
        if indices.is_empty() {
            hint(
                ui,
                t(
                    "Brak pasujących relacji. Węzły dostępne poniżej.",
                    "No matching links. See nodes below.",
                ),
            );
        }
        let compact = w < 645.;
        let widths = if compact {
            [0.35, 0.35, 0.3, 0., 0.]
        } else {
            [0.232, 0.232, 0.161, 0.195, 0.18]
        };
        let (r, _) = ui.allocate_exact_size(vec2(w, 33.), Sense::hover());
        ui.painter().rect_filled(r, 8, c.hover);
        let mut x = r.left() + 8.;
        for (caption, f) in [
            t("A  /  Port", "A  /  Port"),
            t("B  /  Port", "B  /  Port"),
            t("Relacja", "Link"),
            t("Dowód", "Evidence"),
            t("Czas UTC", "Time UTC"),
        ]
        .into_iter()
        .zip(widths)
        {
            text(
                ui.painter(),
                pos2(x, r.center().y),
                caption,
                bold(13.),
                c.dim,
                f * w - 13.,
            );
            x += f * w;
        }
        let mut open = None;
        let mut selected = None;
        let nodes = &self.map.table_nodes;
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 1.;
            ScrollArea::vertical()
                .id_salt(("edges", view_title(s.settings.layer, en)))
                .max_height((height - 44.).max(137.))
                .auto_shrink([false, false])
                .show_rows(ui, 47., indices.len() + nodes.len() + 1, |ui, range| {
                    for n in range {
                        if n == indices.len() {
                            let (r, _) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 47.),
                                Sense::hover(),
                            );
                            text(
                                ui.painter(),
                                r.left_center() + vec2(10., 0.),
                                &format!("{}    /    {}", t("Węzły", "Nodes"), nodes.len()),
                                bold(16.),
                                c.ink,
                                r.width() - 20.,
                            );
                        } else if n > indices.len() {
                            let id = nodes[n - indices.len() - 1];
                            let node = &s.layer.nodes[&id];
                            let title = scene_key(id, s);
                            let b = row(ui, 47., &title, false);
                            let r = b.rect;
                            text(
                                ui.painter(),
                                r.left_center() + vec2(8., 0.),
                                &node.name,
                                bold(14.),
                                c.accent,
                                w * widths[0] - 12.,
                            );
                            text(
                                ui.painter(),
                                r.left_center() + vec2(8. + w * widths[0], 0.),
                                relation(&node.role, en),
                                font(13.5),
                                c.ink,
                                w * widths[1] - 16.,
                            );
                            let offset = 8. + w * (widths[0] + widths[1]);
                            text(
                                ui.painter(),
                                r.left_center() + vec2(offset, 0.),
                                &format!("{}  /  {}  /  {}", node.domain, node.group, node.detail),
                                font(13.),
                                c.dim,
                                w - offset - 12.,
                            );
                            if b.on_hover_text(title).clicked() {
                                selected = Some(id)
                            }
                        } else {
                            let i = indices[n];
                            let l = &s.layer.links[i];
                            let title = link_name(s, i, en);
                            let b = row(ui, 47., &title, self.map.chosen_edge == Some(l.id));
                            let r = b.rect;
                            ui.painter().hline(
                                r.x_range(),
                                r.bottom() - 0.5,
                                Stroke::new(1.0_f32, c.line),
                            );
                            let mut x = r.left() + 8.;
                            let mark = strength(l.confidence, en);
                            let stamp = iso(l.at);
                            let timing =
                                stamp.split_once(' ').map_or(("—", ""), |(date, time)| {
                                    (date, time.trim_end_matches(" UTC"))
                                });
                            for (col, ((top, bottom), f)) in [
                                (s.layer.name(l.a), l.port_a.as_str()),
                                (s.layer.name(l.b), l.port_b.as_str()),
                                (relation(&l.kind, en), view_title(l.layer, en)),
                                (mark, l.domain.as_str()),
                                timing,
                            ]
                            .into_iter()
                            .zip(widths)
                            .enumerate()
                            {
                                let color = match col {
                                    0 => c.accent,
                                    3 => pair(c, band(l.confidence)).0,
                                    _ => c.ink,
                                };
                                text(
                                    ui.painter(),
                                    pos2(x, r.top() + 15.),
                                    top,
                                    bold(13.3),
                                    color,
                                    f * w - 17.,
                                );
                                text(
                                    ui.painter(),
                                    pos2(x, r.top() + 33.),
                                    bottom,
                                    font(12.4),
                                    c.dim,
                                    f * w - 17.,
                                );
                                x += f * w;
                                if col == 0 {
                                    icon(
                                        ui.painter(),
                                        if l.directed { I::Right } else { I::Link },
                                        pos2(x - 14., r.center().y),
                                        13.,
                                        c.dim,
                                    )
                                }
                            }
                            if b.on_hover_text(format!("{title}\n{}", l.explanation))
                                .clicked()
                            {
                                open = Some(i)
                            }
                        }
                    }
                });
        });
        if let Some(i) = open {
            self.link_details(s.clone(), i)
        }
        if let Some(id) = selected {
            self.show_node(s.clone(), id)
        }
    }
    pub(super) fn link_details(&mut self, s: Arc<Scene>, index: usize) {
        let t = self.tr();
        let en = self.en();
        self.map.chosen_edge = Some(s.layer.links[index].id);
        self.drawer(Layer::new(t("Dlaczego ten link?", "Why this link?"), 500., move |app, ui| {
            let p = app.data();
            let l = &s.layer.links[index];
            ui.horizontal_wrapped(|ui| {
                badge(ui, band(l.confidence), strength(l.confidence, en));
                badge(ui, Tone::Blue, view_title(l.layer, en));
                badge(ui, Tone::Neutral, relation(&l.kind, en));
            });
            for (side, id, port) in [("A", l.a, &l.port_a), ("B", l.b, &l.port_b)] {
                let caption = format!("{side}    •    {}", full_end(&s, id, port));
                if link(ui, &clip(&caption, 53))
                    .on_hover_text(&caption)
                    .clicked()
                {
                    app.show_node(s.clone(), id)
                }
            }
            let directional = if l.directed {
                t("A do B", "A to B")
            } else {
                t("Bez ustalonego kierunku", "Direction unspecified")
            };
            key_value(ui, t("Kierunek", "Direction"), directional);
            key_value(ui, t("Domena", "Domain"), &l.domain);
            key_value(ui, t("Czas obserwacji", "Observation time"), &iso(l.at));
            hr(ui);
            wrap(ui, &l.explanation);
            for cause in &l.conflicts {
                message(ui, Tone::Bad, cause);
            }
            if !l.is_cable() {
                hint(ui, t(
                    "Ta relacja sama w sobie nie potwierdza fizycznego przebiegu kabla.",
                    "This link alone cannot establish the physical cable path.",
                ));
            }
            if let Some(note) = if s.settings.history.is_none() {
                p.map.notes.get(&l.id)
            } else {
                s.marks.notes.get(&l.id)
            } {
                message(ui, Tone::Neutral, note);
            }
            if s.settings.history.is_none() {
                ui.horizontal_wrapped(|ui| {
                    if l.layer == View::Physical
                        && p.data
                            .records
                            .get(&l.id)
                            .is_some_and(|r| r.section == "cable")
                    {
                        if small(ui, I::Edit, t("Wpis terenowy", "Field record")).clicked() {
                            app.edit_item(l.id)
                        }
                        if small(ui, I::Photo, t("Dodaj zdjęcie", "Attach photo")).clicked() {
                            app.import_files(vec![], Some("attachment"), Some(l.id))
                        }
                    } else if matches!(l.layer, View::L2 | View::Design)
                        && small(ui, I::Link, t("Weryfikacja terenowa", "Field verification")).clicked()
                    {
                        app.create_link(Some(l.clone()))
                    }
                    if small(ui, I::Edit, t("Adnotacja", "Annotation")).clicked() {
                        app.map_note(l.id)
                    }
                });
            } else {
                badge(ui, Tone::Note, t("Dane z migawki", "Historical data"));
            }
            if !l.details.is_empty() {
                hr(ui);
                overline(ui, t("Szczegóły", "Details"));
                for (k, v) in &l.details {
                    if !v.is_empty() && !matches!(k.as_str(), "from" | "to" | "port_a" | "port_b") {
                        key_value(ui, catalog::label(k, en), v);
                    }
                }
            }
            hr(ui);
            heading(ui, t("Dowody źródłowe", "Source evidence"));
            let historical = s
                .settings
                .history
                .and_then(|id| p.snapshots.iter().find(|sn| sn.id == id));
            for id in &l.sources {
                if let Some(snap) = historical {
                    show_historical(ui, snap, *id, en);
                } else if item_exists(&p, *id) {
                    app.item_row(ui, &p, *id);
                } else {
                    hint(ui, format!("{}  /  {}", t("Identyfikator obserwacji systemowej", "System observation ID"), id));
                }
            }
            if matches!(
                l.kind.as_str(),
                "FDB" | "segment" | "FDB path" | "LLDP" | "CDP"
            ) {
                message(
                    ui,
                    Tone::Note,
                    &format!(
                        "{} {} / {}. {}",
                        t("Zweryfikuj przebieg od", "Trace the path from"),
                        s.layer.name(l.a),
                        if l.port_a.is_empty() { "?" } else { &l.port_a },
                        t(
                            "Zapisz oba końce, oznaczenie i datę. Sprawdź urządzenia pośrednie i pasywne.",
                            "Record both ends, labels and date. Check for intermediate and passive devices.",
                        )
                    ),
                );
            }
            key_value(ui, "UUID", &l.id.to_string());
            false
        }))
    }

    pub(super) fn create_link(&mut self, proof: Option<Link>) {
        let t = self.tr();
        let en = self.en();
        let p = self.data();
        let mut ends = [None, None];
        let mut ports = [String::new(), String::new()];
        let mut seed = None;
        if let Some(l) = proof {
            ends = [
                p.data.asset(l.a).map(|a| a.id),
                p.data.asset(l.b).map(|b| b.id),
            ];
            ports = [l.port_a, l.port_b];
            seed = Some(l.id);
        } else if self.map.selection.len() == 2 {
            for (i, &id) in self.map.selection.iter().enumerate() {
                ends[i] = p.data.asset(id).map(|a| a.id)
            }
        }
        let mut terms = [String::new(), String::new()];
        let mut section = match self.map.options.layer {
            View::Serial => "serial",
            View::Design => "design",
            View::Wan => "wan",
            _ => "cable",
        }
        .to_owned();
        let mut label_text = String::new();
        self.popup(Layer::new(t("Udokumentuj relację", "Document a link"), 684., move |app, ui| {
            let p = app.data();
            if p.data.assets.len() < 2 {
                message(ui, Tone::Note, t(
                    "Dodaj co najmniej dwa aktywa. Obserwacje z tablic nie określają tożsamości końców.",
                    "Add at least two assets. System observations do not establish device identity.",
                ));
                if btn(ui, I::Add, t("Dodaj aktywo", "Add asset")).clicked() {
                    app.new_asset()
                }
                return false;
            }
            overline(ui, t("Rodzaj wpisu", "Record type"));
            ui.horizontal_wrapped(|ui| {
                for k in ["cable", "design", "serial", "vpn", "wan"] {
                    if tab(ui, section == k, relation(k, en)).clicked() {
                        section = k.into()
                    }
                }
            });
            let side = |ui: &mut Ui,
                        i: usize,
                        ends: &mut [Option<Id>; 2],
                        ports: &mut [String; 2],
                        terms: &mut [String; 2]| {
                let title = if i == 0 { "A" } else { "B" };
                label(ui, title, 15.5, true, colors(ui).accent);
                transfer::choose_asset(ui, &p, &mut ends[i], en, &mut terms[i]);
                field_line(ui, &format!("Port {title}"), &mut ports[i]);
            };
            if ui.available_width() > 566. {
                ui.columns(2, |cols| {
                    for (i, ui) in cols.iter_mut().enumerate() {
                        side(ui, i, &mut ends, &mut ports, &mut terms)
                    }
                });
            } else {
                for i in 0..2 {
                    ui.push_id(i, |ui| side(ui, i, &mut ends, &mut ports, &mut terms));
                }
            }
            field_line(ui, t("Oznaczenie toru", "Path label"), &mut label_text);
            if section == "cable" {
                hint(ui, t(
                    "W następnym kroku wpisz datę i osobę weryfikującą. Dodaj opis lub wybierz dowód w zakładce Powiązania. Zatwierdzenie wymaga świadomej decyzji.",
                    "Next, record the date and reviewer. Describe the evidence or select it in Links. Approval requires an explicit decision.",
                ));
            }
            let pair = ends[0]
                .and_then(|id| p.data.asset(id))
                .zip(ends[1].and_then(|id| p.data.asset(id)));
            let allowed = if let Some((a, b)) = pair {
                if a.id == b.id {
                    error(ui, t("Wybierz dwa różne aktywa.", "Choose two different assets."));
                    false
                } else if a.domain != b.domain {
                    error(ui, t(
                        "Różne domeny. Udokumentuj odrębne punkty obserwacji i granicę routingu w rejestrze.",
                        "Different domains. Record the observation points and routing boundary separately.",
                    ));
                    false
                } else {
                    true
                }
            } else {
                hint(ui, t(
                    "Wskaż oba końce z rejestru.",
                    "Choose both endpoints from the register.",
                ));
                false
            };
            if ui
                .add_enabled_ui(allowed, |ui| {
                    main_button(ui, I::Right, t("Przejdź do wpisu", "Continue to entry"))
                })
                .inner
                .clicked()
                && let Some((a, b)) = pair
            {
                let caption = if label_text.trim().is_empty() {
                    format!("{}  /  {}", a.name(), b.name())
                } else {
                    label_text.clone()
                };
                let mut r = Record::new(
                    &section,
                    &a.domain,
                    fields([
                        ("name", &caption),
                        ("from", &a.id.to_string()),
                        ("to", &b.id.to_string()),
                        ("port_a", &ports[0]),
                        ("port_b", &ports[1]),
                        ("label", &label_text),
                    ]),
                );
                r.refs.extend([a.id, b.id]);
                if let Some(id) = seed
                    && p.data.records.contains_key(&id)
                {
                    r.refs.insert(id);
                }
                app.record_form(r, true);
                return true;
            }
            false
        }))
    }
    pub(super) fn map_export(&mut self) {
        let Some(s) = self.map.scene.clone() else {
            return;
        };
        let p = self.data();
        let t = self.tr();
        let en = self.en();
        if !s.is_current(&p, &self.map.options, en) {
            self.alert(
                Tone::Note,
                t(
                    "Poczekaj na aktualizację mapy.",
                    "Wait for the map to update.",
                ),
            );
            return;
        }
        if s.layer.nodes.is_empty() {
            self.alert(
                Tone::Note,
                t(
                    "Brak węzłów. Zmień filtr mapy.",
                    "No nodes. Change the map filters.",
                ),
            );
            return;
        }
        let mut ext = "svg";
        let mut selected = false;
        let selection = self.map.selected_originals(&s);
        let mut notes = true;
        self.popup(Layer::new(t("Eksportuj mapę", "Export map"), 527., move |app, ui| {
            let p = app.data();
            overline(ui, view_title(s.settings.layer, en));
            ui.horizontal_wrapped(|ui| {
                for (k, v) in [
                    ("svg", "SVG"),
                    ("png", "PNG"),
                    ("pdf", "PDF"),
                    ("graphml", "GraphML"),
                    ("drawio", "draw.io XML"),
                ] {
                    if tab(ui, k == ext, v).clicked() {
                        ext = k
                    }
                }
            });
            if !selection.is_empty() {
                check(ui, &mut selected, t("Ogranicz do zaznaczonych węzłów", "Only selected nodes"));
            }
            check(ui, &mut notes, t("Dołącz notatki", "Include notes"));
            let nodes = if selected {
                selection.len()
            } else {
                s.layer.nodes.len()
            };
            let edges = if selected {
                s.layer
                    .links
                    .iter()
                    .filter(|l| selection.contains(&l.a) && selection.contains(&l.b))
                    .count()
            } else {
                s.layer.links.len()
            };
            let note = format!(
                "{}   {}    /    {}   {}    /    {}  {}",
                t("Węzły", "Nodes"),
                nodes,
                t("Relacje", "Links"),
                edges,
                t("Domeny", "Domains"),
                s.domains.len()
            );
            wrap(ui, &note);
            hint(ui, t(
                "Eksport obejmuje indywidualne wpisy grup, przypięcia i wybraną warstwę. Może zawierać dane techniczne i identyfikatory źródeł.",
                "The selected layer is exported with expanded groups and pinned positions. It may contain technical data and evidence identifiers.",
            ));
            if main_button(ui, I::Export, t("Wybierz miejsce zapisu", "Choose destination")).clicked() {
                let source = s.clone();
                let keep = selected.then(|| selection.clone());
                let fmt = ext;
                let name = format!(
                    "{}MAP-{}-{}",
                    if p.demo { "DEMO-" } else { "" },
                    day(now()),
                    short(Id::new_v4())
                );
                app.save_document(&name, fmt, note, move |job| {
                    job.check()?;
                    let mut g = (*source.layer).clone();
                    if let Some(set) = &keep {
                        g.nodes.retain(|id, _| set.contains(id));
                        g.links.retain(|l| set.contains(&l.a) && set.contains(&l.b));
                    }
                    let mut marks = reports::vector::Markup {
                        demo: p.demo,
                        ..Default::default()
                    };
                    if notes {
                        for (&id, n) in &g.nodes {
                            if let Some(mark) = source.marks.notes.get(&id) {
                                marks.notes.insert(id, (n.name.clone(), mark.clone()));
                            }
                        }
                        for l in &g.links {
                            if let Some(mark) = source.marks.notes.get(&l.id) {
                                marks.notes.insert(
                                    l.id,
                                    (
                                        format!("{}  /  {}  /  {}", g.name(l.a), g.name(l.b), l.label()),
                                        mark.clone(),
                                    ),
                                );
                            }
                        }
                        for (id, members) in &source.display.members {
                            if members.iter().all(|i| g.nodes.contains_key(i))
                                && let Some(mark) = source.marks.notes.get(id)
                            {
                                marks.notes.insert(
                                    *id,
                                    (
                                        format!("Grupa widoku  /  {}", source.display.graph.name(*id)),
                                        mark.clone(),
                                    ),
                                );
                            }
                        }
                    }
                    let pos = topology::positions(&g, source.settings.layout, &source.marks.pins);
                    job.check()?;
                    job.set("Mapa", 0.55, g.nodes.len());
                    let b = match fmt {
                        "svg" => marks.svg(&g, &pos).into_bytes(),
                        "png" => marks.png(&g, &pos)?,
                        "graphml" => marks.graphml(&g, &pos).into_bytes(),
                        "drawio" => marks.drawio(&g, &pos).into_bytes(),
                        "pdf" => map_pdf(&p, g, pos, &source, &marks)?,
                        _ => bail!("Nieznany format."),
                    };
                    Ok(Arc::new(b))
                });
                return true;
            }
            false
        }))
    }
}
fn item_exists(p: &Project, id: Id) -> bool {
    inspect::item(p, id).is_some()
}
fn show_historical(ui: &mut Ui, snap: &Snapshot, id: Id, en: bool) {
    let t = language(en);
    let r = &snap.register;
    if let Some(rec) = r.records.get(&id) {
        key_value(ui, inspect::category(&rec.section, en), rec.name());
        hint(
            ui,
            format!("{}   /   {}  /  {}", iso(rec.at), rec.author, rec.revision),
        );
        for (k, v) in &rec.data {
            if !v.is_empty() {
                key_value(ui, catalog::label(k, en), v);
            }
        }
    } else if let Some(a) = r.asset(id) {
        key_value(ui, t("Aktywo", "Asset"), a.name());
        hint(ui, &a.domain);
    } else if let Some(source) = r.sources.get(&id) {
        key_value(ui, &source.kind, &source.name);
        hint(ui, iso(source.observed));
        key_value(ui, "SHA-256", &source.sha256);
    } else if let Some(f) = r.files.get(&id) {
        key_value(ui, t("Dowód", "Evidence"), &f.name);
        key_value(ui, "SHA-256", &f.digest);
    } else {
        key_value(
            ui,
            t("Identyfikator obserwacji", "Observation ID"),
            &id.to_string(),
        );
    }
    rule(ui);
}
fn map_pdf(
    p: &Project,
    g: Topology,
    pos: IdMap<[f32; 2]>,
    s: &Scene,
    marks: &reports::vector::Markup,
) -> Result<Vec<u8>> {
    use reports::{Document, Kind, Paper, Section};
    let mut d = Document {
        version: 1,
        kind: Kind::Map,
        number: format!("MAP-{}-{}", short(p.id).to_uppercase(), p.revision),
        title: format!("Mapa i relacje • {}", s.settings.layer.title()),
        class: "Do użytku wewnętrznego".into(),
        date: s.at,
        revision: 1,
        author: p.author.clone(),
        site: p.site.clone(),
        demo: p.demo,
        sheet: Paper::Landscape,
        positions: pos,
        organization: field(&p.data.org, "organization").into(),
        ..Default::default()
    };
    if let Some(blob) = p.blobs.get(field(&p.data.org, "logo")) {
        d.logo = blob.as_ref().clone()
    }
    let mut section = Section::new("Zakres i siła dowodów", [("Zakres", 0.48), ("Liczba", 0.52)])
        .required()
        .explain("Układ prezentacyjny. Relacje pochodzą z dostępnych źródeł i dokumentacji. Rysunek sam nie dowodzi przebiegu kabli ani osiągalności. Zestawienie obejmuje wybrany widok i filtry.");
    section.values(None, &["Węzły", &g.nodes.len().to_string()]);
    section.values(None, &["Relacje", &g.links.len().to_string()]);
    for level in LEVELS {
        section.values(None, &[level.label(), &g.count(level).to_string()])
    }
    d.add(section);
    if !g.links.is_empty() {
        let mut edges = Section::new(
            "Powiązania i ograniczenia",
            [
                ("Od", 0.19),
                ("Do", 0.19),
                ("Relacja", 0.17),
                ("Podstawa", 0.45),
            ],
        );
        for l in &g.links {
            edges.values(
                Some(l.id),
                &[
                    g.name(l.a),
                    g.name(l.b),
                    &l.label(),
                    &format!(
                        "{} • {} • {}",
                        l.confidence.label(),
                        l.explanation,
                        l.conflicts.join(" · ")
                    ),
                ],
            );
        }
        d.add(edges);
    }
    if !marks.notes.is_empty() {
        let mut sec = Section::new("Adnotacje", [("Element", 0.31), ("Treść", 0.69)]);
        for (&id, (caption, body)) in &marks.notes {
            sec.values(Some(id), &[&format!("{caption}  /  {}", short(id)), body]);
        }
        d.add(sec);
    }
    d.graph = Some(g);
    let pages = reports::paginate(&d);
    reports::pdf(&d, &pages)
}
