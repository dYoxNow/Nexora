use super::*;
use std::path::Path;

#[derive(Clone)]
enum Target {
    Page(usize),
    Settings,
    Help,
    Map,
    Reports,
    Options,
    Folder(PathBuf),
    Project(PathBuf),
    Host(Uuid),
    Review(usize),
}
struct Hit {
    label: String,
    group: &'static str,
    target: Target,
}

pub(super) struct Search {
    query: String,
    index: usize,
    focus: bool,
    paths: BTreeMap<PathBuf, bool>,
    pending: Option<crossbeam_channel::Receiver<(PathBuf, bool)>>,
}

fn matches(text: &str, query: &str) -> bool {
    query.split_whitespace().all(|word| text.contains(word))
}

impl Search {
    fn results(&self, app: &App) -> Vec<Hit> {
        use Target::*;
        let q = self.query.to_lowercase();
        let mut hits = Vec::new();
        let mut push = |group, label: String, target| {
            hits.push(Hit {
                group,
                label,
                target,
            })
        };
        for (name, target) in [
            ("Skan", Page(0)),
            ("Sieć · Lista hostów", Page(1)),
            ("Przeglądy", Page(2)),
            ("Opcje skanu", Options),
            ("Ustawienia", Settings),
            ("Pomoc i skróty", Help),
            ("Mapa sieci", Map),
            ("Raporty", Reports),
        ] {
            if matches!(target, Map | Reports) && app.project.reviews.is_empty() {
                continue;
            }
            let aliases = match target {
                Options => "profil porty tcp snmp sterowniki ot opcje dodatkowe",
                Settings => "wygląd motyw folder zapisów logo ustawienia",
                Page(0) => "połączenie interfejs karta sieciowa zakres adresów",
                Page(2) => "porównanie historia przeglądów",
                Help => "klawiatura instrukcja skróty",
                _ => "",
            };
            if matches(&format!("{} {aliases}", name.to_lowercase()), &q) {
                push("Widok", name.to_owned(), target);
            }
        }
        for (path, dir) in &self.paths {
            let relative = path
                .strip_prefix(app.workspace.root.as_deref().unwrap_or(Path::new("")))
                .unwrap_or(path);
            let name = if *dir {
                relative.to_owned()
            } else {
                relative.with_extension("")
            };
            let label = name.display().to_string();
            if matches(&label.to_lowercase(), &q) {
                if *dir {
                    push("Folder", label, Folder(path.clone()));
                } else {
                    push("Projekt", label, Project(path.clone()));
                }
            }
        }
        for row in &app.rows {
            if matches(&row.search, &q) {
                push(
                    "Host",
                    format!("{}  ·  {}", workspace::host_label(row), row.fields[4]),
                    Host(row.h.id),
                );
            }
        }
        for (n, r) in app.project.reviews.iter().enumerate().rev() {
            let label = format!(
                "{}  ·  {}  ·  {} hostów",
                crate::domain::local(r.scan.started),
                r.scan.profile,
                r.hosts.len()
            );
            if matches(&label.to_lowercase(), &q) {
                push("Przegląd", label, Review(n));
            }
        }
        hits
    }
}
impl App {
    pub(super) fn open_search(&mut self) {
        let paths = self
            .workspace
            .pinned
            .iter()
            .chain(&self.workspace.recent)
            .cloned()
            .map(|p| (p, false))
            .collect();
        let pending = self.workspace.root.clone().map(|root| {
            let (send, recv) = crossbeam_channel::bounded(256);
            std::thread::spawn(move || {
                let mut stack = vec![root];
                while let Some(dir) = stack.pop() {
                    let Ok(entries) = workspace::children(&dir) else {
                        continue;
                    };
                    for (path, folder) in entries {
                        if folder {
                            stack.push(path.clone());
                        }
                        if send.send((path, folder)).is_err() {
                            return;
                        }
                    }
                }
            });
            recv
        });
        self.search = Some(Search {
            query: String::new(),
            index: 0,
            focus: true,
            paths,
            pending,
        });
    }
    fn visit_result(&mut self, target: Target) {
        use Target::*;
        match target {
            Page(n) => {
                self.jump(n);
                if n == 1 {
                    self.view = View::L3;
                }
                if n == 2 {
                    self.workspace.reports = false;
                }
            }
            Map => {
                self.jump(1);
                self.view = View::L2;
            }
            Reports => {
                self.jump(2);
                self.workspace.reports = true;
            }
            Options => {
                self.jump(0);
                self.scan_options = true;
            }
            Settings => self.settings = true,
            Help => self.help = true,
            Host(id) => self.navigate((1, Some(id)), true),
            Folder(path) => {
                self.wide = true;
                self.workspace.reveal_folder(path);
            }
            Project(path) => {
                if path == self.project.path {
                    self.jump(usize::from(!self.project.reviews.is_empty()));
                } else if !self.busy() && self.pending.is_none() {
                    self.action(|s| s.switch_project(path));
                } else {
                    self.message = "Zakończ bieżącą pracę przed zmianą projektu.".into();
                }
            }
            Review(n) => {
                self.jump(2);
                self.workspace.reports = false;
                self.review_panel = true;
                let other = if n == self.current {
                    self.previous.unwrap_or(n)
                } else {
                    self.current
                };
                self.select_pair(other, n);
            }
        }
    }
    pub(super) fn search_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut search) = self.search.take() else {
            return;
        };
        if let Some(rx) = &search.pending {
            for _ in 0..512 {
                match rx.try_recv() {
                    Ok((path, dir)) => {
                        search.paths.insert(path, dir);
                    }
                    Err(crossbeam_channel::TryRecvError::Disconnected) => {
                        search.pending = None;
                        break;
                    }
                    Err(_) => break,
                }
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(40));
        }
        let mut target = None;
        let mut close = false;
        let p = self.p;
        let modal = egui::Modal::new(egui::Id::unique("global-search")).show(ctx, |ui| {
            ui.set_width(560.);
            ui.horizontal(|ui| {
                ui.label(Text::new("Szukaj w aplikacji").font(bold(18.)));
                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                    close = chrome::tool(
                        ui,
                        p,
                        chrome::Icon::Close,
                        "Zamknij  ·  Esc",
                        vec2(28., 28.),
                        true,
                    )
                    .clicked();
                });
            });
            let input = ui.add(
                egui::TextEdit::singleline(&mut search.query)
                    .desired_width(f32::INFINITY)
                    .min_size(vec2(0., 36.))
                    .hint_text("Widok, folder, projekt, host, IP, MAC lub przegląd"),
            );
            let opening = std::mem::take(&mut search.focus);
            if opening {
                input.request_focus();
            }
            let hits = search.results(self);
            let mut reveal = input.changed();
            if reveal {
                search.index = 0;
            }
            let last = hits.len().saturating_sub(1);
            search.index = search.index.min(last);
            if !opening && (input.has_focus() || input.lost_focus()) {
                ui.input(|i| {
                    if i.key_pressed(Key::ArrowDown) {
                        search.index = (search.index + 1).min(last);
                        reveal = true;
                    }
                    if i.key_pressed(Key::ArrowUp) {
                        search.index = search.index.saturating_sub(1);
                        reveal = true;
                    }
                    if i.key_pressed(Key::Enter) {
                        target = hits.get(search.index).map(|h| h.target.clone());
                    }
                });
            }
            workspace::list_scroll_style(ui, p);
            ui.spacing_mut().item_spacing.y = 2.;
            if hits.is_empty() {
                ui.label(if search.pending.is_some() {
                    "Wyszukiwanie…"
                } else {
                    "Brak wyników"
                });
            }
            let mut list = egui::ScrollArea::vertical()
                .max_height(322.)
                .id_salt("search-results");
            if reveal {
                list = list.vertical_scroll_offset((search.index.saturating_sub(4) * 36) as f32);
            }
            list.show_rows(ui, 34., hits.len(), |ui, range| {
                for n in range {
                    let h = &hits[n];
                    let (rect, r) = ui
                        .allocate_exact_size(vec2(ui.available_width(), 34.), egui::Sense::click());
                    if n == search.index || r.hovered() || r.has_focus() {
                        ui.painter().rect_filled(rect, 6., p.raised);
                    }
                    ui.painter().text(
                        rect.left_center() + vec2(9., 0.),
                        egui::Align2::LEFT_CENTER,
                        h.group,
                        bold(12.),
                        p.muted,
                    );
                    ui.painter()
                        .with_clip_rect(rect.intersect(ui.clip_rect()))
                        .text(
                            rect.left_center() + vec2(92., 0.),
                            egui::Align2::LEFT_CENTER,
                            &h.label,
                            FontId::proportional(14.),
                            p.text,
                        );
                    if r.clicked() {
                        target = Some(h.target.clone());
                    }
                }
            });
            ui.separator();
            ui.label(
                Text::new("↑ ↓  Wybierz      Enter  Otwórz      Esc  Zamknij")
                    .size(12.)
                    .color(p.muted),
            );
        });
        if close || modal.should_close() {
            return;
        }
        if let Some(target) = target {
            if matches!(target, Target::Folder(_)) {
                self.show_rail(ctx);
            }
            self.visit_result(target);
        } else {
            self.search = Some(search);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_indexes_folders_and_opens_hosts_without_unlocking_files() -> Result<()> {
        let d = tempfile::tempdir()?;
        let dir = d.path().join("Biuro");
        std::fs::create_dir(&dir)?;
        let file = dir.join("Sieć główna.nexora");
        std::fs::write(&file, "Nie czytaj zawartości")?;
        let mut a = App::default();
        a.workspace.root = Some(d.path().to_owned());
        a.show_sample()?;
        a.open_search();
        let mut search = a.search.take().unwrap();
        search.paths.extend(search.pending.take().unwrap().iter());
        search.query = "biuro główna".into();
        assert!(
            search
                .results(&a)
                .iter()
                .any(|h| matches!(&h.target,Target::Project(p) if p==&file))
        );
        assert!(a.workspace.keys.is_empty());
        search.query = "nie czytaj".into();
        assert!(search.results(&a).is_empty());
        search.query = a.rows[0].fields[1].clone();
        let id = a.rows[0].h.id;
        let found = search
            .results(&a)
            .into_iter()
            .find(|h| matches!(h.target,Target::Host(key) if key==id))
            .unwrap();
        a.visit_result(found.target);
        assert!(a.panel_open());
        assert_eq!(a.table_state.selected, Some(id));
        search.query = "przegląd".into();
        assert!(
            search
                .results(&a)
                .iter()
                .any(|h| matches!(h.target, Target::Page(2)))
        );
        Ok(())
    }
}
