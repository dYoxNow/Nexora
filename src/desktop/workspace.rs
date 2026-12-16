use super::*;
use storage::session::save_global;

// Leave time for the worker to commit and rotate a recovery copy within the 30 s period.
const SAVE_AFTER: Duration = Duration::from_secs(27);

fn save_delay(
    first_change: Instant,
    last_change: Instant,
    last_commit: Option<Instant>,
    idle_interval: Duration,
    now: Instant,
) -> Duration {
    let start = last_commit
        .filter(|&t| t <= first_change && first_change.duration_since(t) < idle_interval)
        .unwrap_or(first_change);
    let deadline = SAVE_AFTER.saturating_sub(now.saturating_duration_since(start));
    let idle = idle_interval.saturating_sub(now.saturating_duration_since(last_change));
    idle.min(deadline)
}

impl App {
    pub(super) fn work<R: Send + 'static>(
        &mut self,
        job: Job,
        name: &str,
        cancellable: bool,
        operate: impl FnOnce(Token) -> Result<R> + Send + 'static,
        after: impl FnOnce(&mut App, R) + Send + 'static,
    ) -> bool {
        if self.running.is_some() {
            self.alert(
                Tone::Note,
                (self.tr())(
                    "Dokończ bieżącą operację lub anuluj ją przed rozpoczęciem kolejnej.",
                    "Finish or cancel the current operation before starting another.",
                ),
            );
            return false;
        }
        // An explicit retry owns a fresh result. Background autosave must never
        // erase a warning from another operation or a failed password challenge.
        if job != Job::Save && self.alert.as_ref().is_some_and(|a| a.tone == Tone::Bad) {
            self.alert = None
        }
        let running = Running::new(&self.ctx, job, name, cancellable);
        let token = running.token.clone();
        let result = self.pool.submit(
            Lane::Write,
            move || operate(token),
            move |app, result| {
                app.running = None;
                match result {
                    Ok(data) => after(app, data),
                    Err(e) => {
                        app.fail(e);
                        app.closing = false;
                        app.deferred = None
                    }
                }
            },
        );
        if let Err(e) = result {
            self.fail(e);
            return false;
        }
        self.running = Some(running);
        self.ctx.request_repaint();
        true
    }
    pub(super) fn post<T: Send + 'static>(
        &mut self,
        lane: Lane,
        op: impl FnOnce() -> Result<T> + Send + 'static,
        after: impl FnOnce(&mut App, Result<T>) + Send + 'static,
    ) {
        let serial = self.serial;
        let r = self.pool.submit(lane, op, move |app, result| {
            app.background = app.background.saturating_sub(1);
            if serial == app.serial {
                after(app, result)
            }
        });
        if let Err(e) = r {
            self.fail(e)
        } else {
            self.background += 1
        }
    }
    pub(super) fn bootstrap(&mut self, opening: Option<PathBuf>) {
        let base = self.machine.clone();
        let probe = self.testing();
        self.post(
            Lane::Write,
            move || {
                let defaults = system::downloads().ok();
                Ok((
                    Settings::load(&base),
                    settings::recent(&base, "", 0),
                    defaults,
                ))
            },
            move |app, r| {
                app.ready = true;
                match r {
                    Ok((prefs, recents, downloads)) => {
                        match prefs {
                            Ok(p) => {
                                if !probe {
                                    app.prefs = p
                                } else if let Some(q) = &app.probe
                                    && q.script.restart
                                    && !q.script.workload
                                {
                                    app.prefs = p;
                                    if app
                                        .prefs
                                        .plan
                                        .folder
                                        .as_ref()
                                        .is_none_or(|p| !app.allowed_path(p))
                                    {
                                        app.prefs.plan.folder = Some(q.output.join("Files"));
                                    }
                                }
                                styling(&app.ctx, &app.prefs);
                            }
                            Err(e) => app.fail(e),
                        }
                        app.current_folder = downloads;
                        match recents {
                            Ok((n, v)) => {
                                app.recents.total = n;
                                app.recents.items = v;
                                app.recents.request = Some((String::new(), 0));
                            }
                            Err(e) => app.fail(e),
                        }
                    }
                    Err(e) => app.fail(e),
                }
                app.scan_metadata();
                if let Some(path) = opening {
                    app.open_project(path, false)
                }
            },
        );
    }
    pub(super) fn recent_refresh(&mut self) {
        self.recents.request = None;
        self.ctx.request_repaint()
    }
    pub(super) fn recent_read(&mut self) {
        if self.recents.pending || !self.ready {
            return;
        }
        let target = (self.recents.search.clone(), self.recents.skip);
        if self.recents.request.as_ref() == Some(&target) {
            return;
        }
        self.recents.request = Some(target.clone());
        self.recents.pending = true;
        let base = self.machine.clone();
        self.post(
            Lane::Write,
            move || settings::recent(&base, &target.0, target.1),
            |app, r| {
                app.recents.pending = false;
                match r {
                    Ok((n, l)) => {
                        app.recents.total = n;
                        app.recents.items = l;
                    }
                    Err(e) => app.fail(e),
                }
            },
        );
    }
    pub(super) fn scan_metadata(&mut self) {
        if self.devices.reading {
            return;
        }
        self.devices.reading = true;
        let prof = self
            .session
            .as_ref()
            .map(|s| s.profile.clone())
            .unwrap_or_default();
        self.post(
            Lane::Read,
            move || {
                let (cards, issues) =
                    system::cards().unwrap_or_else(|e| (vec![], vec![e.to_string()]));
                let nmap = system::detect_nmap(prof.nmap.as_deref());
                let watched = prof.watched.as_ref().map(|path| {
                    system::check_local_input(path).is_ok() && std::fs::read_dir(path).is_ok()
                });
                Ok((cards, issues, nmap, watched))
            },
            |app, res| {
                app.devices.reading = false;
                match res {
                    Err(e) => app.fail(e),
                    Ok((cards, issues, nmap, watched)) => {
                        app.devices = DeviceList {
                            adapters: Arc::new(cards),
                            issues,
                            nmap,
                            watched,
                            read_at: now(),
                            reading: false,
                        };
                        app.propose_scope();
                    }
                }
            },
        )
    }
    fn propose_scope(&mut self) {
        if let Some(s) = self.session.as_mut()
            && !s.data.demo
            && s.profile.selection.is_none()
            && !self.devices.adapters.is_empty()
        {
            s.profile.selection = Some(
                self.devices
                    .adapters
                    .iter()
                    .filter(|a| a.active_ethernet())
                    .take(1)
                    .map(|a| a.guid.clone())
                    .collect(),
            );
            self.options_changed();
        }
    }
    pub(super) fn install(&mut self, session: Session, index: Index) {
        self.serial += 1;
        self.map.init(&session.data);
        self.library = Default::default();
        self.audits = Default::default();
        self.inventory = Default::default();
        self.undo = None;
        self.watching = false;
        self.watch_time = Instant::now();
        self.watch_signature.clear();
        self.devices.watched = None;
        self.outcome = None;
        self.session = Some(session);
        self.idx = Arc::new(index);
        self.recents = Recents::default();
        self.options_dirty = None;
        self.options_busy = false;
        self.unsaved_at = None;
        self.last_commit = None;
        self.retry_at = None;
        self.locked = false;
        self.passwords.clear();
        self.lock_phrase.clear();
        self.alert = None;
        self.last_input = Instant::now();
        self.previous = Page::Projects;
        self.go(Page::Home);
        self.devices.reading = false;
        self.scan_metadata();
        self.propose_scope();
        if self
            .session
            .as_ref()
            .is_some_and(|s| !s.file.error.is_empty())
        {
            self.retry_at = Some(Instant::now() + Duration::from_secs(60));
            self.alert(Tone::Bad,(self.tr())("Nie zapisano w folderze docelowym. Sprawdź kopię awaryjną i wskaż inną lokalizację.","Target save failed. Check the recovery copy and choose a different folder."));
            self.save_problem()
        } else if let Some(s) = &self.session
            && !s.file.warning.is_empty()
        {
            self.alert(Tone::Note, s.file.warning_text(self.en()))
        }
    }
    pub(super) fn fresh_index(&mut self) {
        let Some(s) = &self.session else { return };
        let p = s.data.clone();
        let rev = p.revision;
        let en = self.en();
        self.post(
            Lane::Read,
            move || Ok(Index::prepare(&p, en)),
            move |app, r| {
                if let Ok(idx) = r
                    && app.session.as_ref().is_some_and(|s| s.data.revision == rev)
                    && app.en() == en
                {
                    app.idx = Arc::new(idx)
                }
            },
        );
    }
    pub(super) fn modified(&mut self) {
        self.unsaved_at.get_or_insert_with(Instant::now);
        self.last_change = Instant::now();
        self.retry_at = None;
        self.ctx.request_repaint();
    }
    pub(super) fn edit<R: Send + 'static>(
        &mut self,
        title: &str,
        immediate: bool,
        operation: impl FnOnce(&mut Project) -> Result<R> + Send + 'static,
        then: impl FnOnce(&mut Self, R) + Send + 'static,
    ) -> bool {
        if self.session.is_none() {
            return false;
        }
        let original = self.data();
        let en = self.en();
        let prior = original.clone();
        let operation_name = title.to_owned();
        self.work(
            Job::Modify,
            title,
            false,
            move |_| {
                let mut p = (*original).clone();
                let n = p.revision;
                let result = operation(&mut p)?;
                if p.revision == n {
                    p.touch()
                }
                storage::validate(&p, false)?;
                let idx = Index::prepare(&p, en);
                Ok((Arc::new(p), Arc::new(idx), result))
            },
            move |app, (project, idx, result)| {
                app.undo = Some((project.revision, prior, operation_name));
                if let Some(s) = &mut app.session {
                    s.data = project;
                }
                app.idx = idx;
                app.modified();
                then(app, result);
                if immediate {
                    app.flush()
                }
            },
        )
    }
    pub(super) fn options_changed(&mut self) {
        self.options_dirty = Some(Instant::now());
        self.ctx.request_repaint();
    }
    pub(super) fn persist_preferences(&mut self) {
        if self.options_busy || self.options_dirty.is_none() {
            return;
        }
        let base = self.machine.clone();
        let prefs = self.prefs.clone();
        let prof = self
            .session
            .as_ref()
            .map(|s| (s.file.clone(), s.data.id, s.profile.clone()));
        self.options_dirty = None;
        let res = self.pool.submit(
            Lane::Write,
            move || {
                save_global(&base, &prefs)?;
                if let Some((mut f, id, profile)) = prof {
                    f.options(id, &profile)?;
                }
                Ok(())
            },
            |app, result| {
                app.options_busy = false;
                if let Err(e) = result {
                    app.fail(e);
                    app.closing = false;
                    app.deferred = None;
                }
            },
        );
        match res {
            Ok(()) => self.options_busy = true,
            Err(e) => self.fail(e),
        }
    }
    pub(super) fn flush(&mut self) {
        let Some(s) = &self.session else { return };
        if self.running.is_some() {
            self.alert(
                Tone::Note,
                (self.tr())(
                    "Trwa operacja. Zapis zostanie wykonany po jej zakończeniu.",
                    "A task is running. Your changes will be saved afterwards.",
                ),
            );
            self.unsaved_at = Some(Instant::now() - Duration::from_secs(31));
            return;
        }
        let mut f = s.file.clone();
        let p = s.data.clone();
        self.work(
            Job::Save,
            (self.tr())("Zapisywanie", "Saving"),
            false,
            move |_| {
                let _ = f.flush(&p, true);
                Ok(f)
            },
            |app, file| app.written(file),
        );
    }
    pub(super) fn written(&mut self, file: File) {
        let failed = !file.error.is_empty();
        if let Some(s) = &mut self.session {
            s.file = file;
        }
        self.unsaved_at = None;
        if failed {
            self.closing = false;
            self.deferred = None;
            self.retry_at = Some(Instant::now() + Duration::from_secs(60));
            let t = self.tr();
            self.alert(Tone::Bad,t(
                "Zapis docelowy nie powiódł się. Sprawdź kopię awaryjną lub wybierz inny folder.",
                "Save failed. Review the recovery copy or choose another folder.",
            ));
        } else {
            self.last_commit = Some(Instant::now());
            if self.retry_at.is_some() {
                self.alert = None;
            }
            self.retry_at = None;
            if let Some(s) = &self.session
                && !s.file.warning.is_empty()
            {
                self.alert(Tone::Note, s.file.warning_text(self.en()))
            }
        }
        self.recent_refresh()
    }
    pub(super) fn transition(&mut self, action: impl FnOnce(&mut App) + 'static) {
        if self.running.is_some() {
            self.busy_detail();
            return;
        }
        self.deferred = Some(Box::new(action));
        self.advance();
    }
    fn advance(&mut self) {
        if self.running.is_some() || self.options_busy || self.deferred.is_none() {
            return;
        }
        if self.options_dirty.is_some() {
            self.persist_preferences();
            return;
        }
        if let Some(s) = &self.session
            && s.file.pending(&s.data)
        {
            if s.file.error.is_empty() {
                self.flush();
                return;
            }
            self.closing = false;
            self.deferred = None;
            self.save_problem();
            return;
        }
        if let Some(next) = self.deferred.take() {
            next(self)
        }
    }
    pub(super) fn request_exit(&mut self) {
        if self.exit || self.closing {
            return;
        }
        if self.running.is_some() {
            if self.running.as_ref().is_some_and(|r| r.kind == Job::Save) {
                self.closing = true;
                self.deferred = Some(Box::new(|app| app.exit = true));
            } else if self
                .dialog
                .last()
                .is_none_or(|d| d.title != (self.tr())("Zamykanie", "Closing"))
            {
                self.confirm(
                    (self.tr())("Zamykanie", "Closing"),
                    (self.tr())(
                        "Trwa zadanie. Zakończyć pracę po jego zatrzymaniu i zapisaniu danych?",
                        "A task is running. Exit after stopping it and saving?",
                    ),
                    (self.tr())("Zapisz i zamknij", "Save and close"),
                    |app| {
                        if let Some(run) = &app.running
                            && run.cancellable
                        {
                            run.token.control.cancel();
                        }
                        app.closing = true;
                        app.deferred = Some(Box::new(|a| a.exit = true));
                    },
                );
            }
            return;
        }
        if self
            .session
            .as_ref()
            .is_some_and(|s| !s.file.error.is_empty())
        {
            self.save_problem();
            return;
        }
        self.closing = true;
        self.transition(|app| app.exit = true);
    }
    fn tick_persistence(&mut self, ctx: &Context) {
        if let Some(when) = self.options_dirty {
            if when.elapsed() >= Duration::from_millis(330) {
                self.persist_preferences()
            } else {
                ctx.request_repaint_after(Duration::from_millis(340))
            }
        }
        if self.running.is_none() && self.deferred.is_some() {
            self.advance();
            return;
        }
        if self.running.is_none()
            && let Some(s) = &self.session
        {
            if let Some(since) = self.unsaved_at {
                let enabled = s.file.plan.enabled || since.elapsed().as_secs() > 30 && self.closing;
                if enabled {
                    let interval =
                        Duration::from_secs(u64::from(s.file.plan.interval.clamp(1, 30)));
                    let remaining = save_delay(
                        since,
                        self.last_change,
                        self.last_commit,
                        interval,
                        Instant::now(),
                    );
                    if remaining.is_zero() {
                        self.flush()
                    } else {
                        ctx.request_repaint_after(remaining.min(Duration::from_millis(340)))
                    }
                }
            } else if let Some(t) = self.retry_at
                && s.file.plan.enabled
            {
                if Instant::now() >= t {
                    self.flush()
                } else {
                    ctx.request_repaint_after(t.saturating_duration_since(Instant::now()));
                }
            }
        }
    }
    pub(super) fn poll(&mut self, ctx: &Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.exit {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.request_exit();
        }
        let (active, focus) = ctx.input(|i| {
            (
                i.events.iter().any(|e| {
                    matches!(
                        e,
                        egui::Event::Text(_)
                            | egui::Event::Key { .. }
                            | egui::Event::PointerButton { .. }
                            | egui::Event::PointerMoved(_)
                            | egui::Event::MouseWheel { .. }
                    )
                }),
                i.focused,
            )
        });
        // Check expiry before accepting the first event after a suspended PC resumes.
        let protected = !self.locked
            && self
                .session
                .as_ref()
                .is_some_and(|s| s.file.key.protected());
        if protected || !self.lock_phrase.is_empty() || self.passwords.has_input() {
            let ttl = Duration::from_secs(60 * u64::from(self.prefs.lock_minutes.clamp(1, 120)));
            if self.last_input.elapsed() >= ttl {
                if protected {
                    self.lock();
                } else {
                    self.passwords.clear();
                    self.lock_phrase.clear();
                }
            } else {
                ctx.request_repaint_after(ttl.saturating_sub(self.last_input.elapsed()));
            }
        }
        if active && focus {
            self.last_input = Instant::now();
        }
        if !self.locked && focus && !self.focused && self.ready && self.running.is_none() {
            self.scan_metadata()
        }
        self.focused = focus;
        let suspended = self.locked
            && self
                .session
                .as_ref()
                .is_some_and(|s| s.file.key.suspended());
        if !suspended {
            self.tick_persistence(ctx);
            // The cover is immediate. The writer may finish a transaction or
            // save a local recovery file before all clones lose the key.
            if self.locked
                && self.running.is_none()
                && !self.options_busy
                && self.options_dirty.is_none()
                && let Some(s) = &self.session
            {
                if s.file.pending(&s.data) && s.file.error.is_empty() {
                    self.flush()
                } else if !s.file.key.try_lock() {
                    ctx.request_repaint_after(Duration::from_millis(100));
                }
            }
        } else if self.deferred.is_some() && self.running.is_none() {
            self.advance();
        }
        if self.running.is_some() {
            ctx.request_repaint_after(Duration::from_millis(160))
        }
        if self
            .alert
            .as_ref()
            .is_some_and(|a| matches!(a.tone, Tone::Good | Tone::Blue | Tone::Neutral))
        {
            if self
                .alert
                .as_ref()
                .is_some_and(|a| a.since.elapsed() > Duration::from_secs(6))
            {
                self.alert = None
            } else {
                ctx.request_repaint_after(Duration::from_secs(1))
            }
        }
        if self.locked || !self.ready {
            return;
        }
        self.tick_watch(ctx);
        self.shortcuts(ctx);
        if self.session.is_some() && self.dialog.is_empty() {
            let files = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .map(|f| f.path().to_owned())
                    .collect::<Vec<_>>()
            });
            if !files.is_empty() && files.iter().all(|f| self.allowed_path(f)) {
                self.import_dialog(files)
            }
        }
    }
    pub(super) fn lock(&mut self) {
        if !self
            .session
            .as_ref()
            .is_some_and(|s| s.file.key.protected())
        {
            return;
        }
        self.locked = true;
        self.passwords.clear();
        self.lock_phrase.clear();
        self.ctx.memory_mut(|m| {
            if let Some(id) = m.focused() {
                m.surrender_focus(id)
            }
        });
        if self.running.is_none()
            && self
                .session
                .as_ref()
                .is_some_and(|s| s.file.pending(&s.data) && s.file.error.is_empty())
        {
            self.flush()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Instant, save_delay};

    #[test]
    fn idle_and_continuous_edits_use_the_earlier_deadline() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let idle = Duration::from_secs(4);
        assert_eq!(
            save_delay(start, at(2), None, idle, at(4)),
            Duration::from_secs(2)
        );
        assert!(save_delay(start, at(26), None, idle, at(27)).is_zero());
        assert!(save_delay(at(2), at(26), Some(start), idle, at(27)).is_zero());
    }

    #[test]
    fn new_edit_after_inactivity_starts_a_fresh_period() {
        let commit = Instant::now();
        let first = commit + Duration::from_secs(120);
        let idle = Duration::from_secs(4);
        assert_eq!(save_delay(first, first, Some(commit), idle, first), idle);
        assert!(save_delay(first, first, Some(commit), idle, first + idle).is_zero());
    }
}
