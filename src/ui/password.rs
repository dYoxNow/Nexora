use super::*;
use zeroize::Zeroizing;

pub(super) enum Intent {
    Open,
    Change,
    New(Option<PathBuf>),
    Save,
    Copy,
}
pub(super) struct Prompt {
    path: PathBuf,
    action: Intent,
    old: Zeroizing<String>,
    password: Zeroizing<String>,
    repeat: Zeroizing<String>,
    focus: bool,
    error: String,
    pub history: Option<bool>,
    id: Uuid,
}

impl App {
    pub(super) fn prompt(&mut self, path: PathBuf, action: Intent) -> Result<()> {
        if !matches!(action, Intent::Open | Intent::Change) {
            state::check_project_name(&path)?;
            ensure!(
                !path.try_exists()?,
                "Projekt już istnieje. Wybierz inną nazwę."
            );
        }
        self.password = Some(Prompt {
            path,
            action,
            old: Default::default(),
            password: Default::default(),
            repeat: Default::default(),
            focus: true,
            error: String::new(),
            history: None,
            id: Uuid::new_v4(),
        });
        Ok(())
    }

    fn submit_password(&mut self, q: &Prompt) -> Result<()> {
        let path = q.path.clone();
        let password = q.password.as_str();
        if !matches!(q.action, Intent::Open) {
            crate::system::project_crypto::Key::validate_password(password)?;
            ensure!(password == q.repeat.as_str(), "Wpisane hasła różnią się.");
        }
        match &q.action {
            Intent::Open => {
                let db = Store::unlock(&path, password)?;
                let project = Project::read(db, path)?;
                self.unlocked(project, q.history);
                Ok(())
            }
            Intent::Change => {
                ensure!(
                    !self.busy() && self.pending.is_none(),
                    "Poczekaj na zakończenie pracy."
                );
                ensure!(
                    q.old.as_str() != password,
                    "Nowe hasło musi różnić się od obecnego."
                );
                let active = if self.project.path == path {
                    self.project.db.as_mut()
                } else {
                    None
                };
                let key = Store::change_password(&path, &q.old, password, active)?;
                self.workspace.keys.insert(path, key);
                self.message = "Zmieniono hasło projektu.".into();
                Ok(())
            }
            Intent::New(source) => self.create_protected(path, source.clone(), password),
            Intent::Save => self.save_protected(path, password),
            Intent::Copy => self.copy_protected(path, password),
        }
    }

    pub(super) fn password_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut q) = self.password.take() else {
            return;
        };
        let changing = matches!(q.action, Intent::Change);
        let creating = !matches!(q.action, Intent::Open);
        let mut submit = false;
        let mut cancel = false;
        let p = self.p;
        let mut fields = Vec::new();
        let modal=egui::Modal::new(egui::Id::unique(("project-password",q.id))).show(ctx,|ui|{
            ui.set_width(408.);
            ui.label(Text::new(if changing{"Zmień hasło projektu"}else if creating{"Ustaw hasło projektu"}else{"Odblokuj projekt"}).font(bold(19.)));
            ui.add(egui::Label::new(Text::new(q.path.display().to_string()).size(12.).color(p.muted)).wrap());
            ui.add_space(6.);
            let input=|ui:&mut Ui,value:&mut String,hint:&str|{
                ui.add(egui::TextEdit::singleline(value).password(true).hint_text(hint).desired_width(f32::INFINITY).min_size(vec2(0.,32.)))
            };
            let enter=ui.input(|i|i.key_pressed(Key::Enter));
            let old=changing.then(||input(ui,&mut q.old,"Obecne hasło"));
            let first=input(ui,&mut q.password,if changing{"Nowe hasło"}else{"Hasło projektu"});
            if let Some(old)=old{
                fields.push(old.id);
                if std::mem::take(&mut q.focus){old.request_focus();}
                if enter && old.lost_focus(){first.request_focus();}
            }
            fields.push(first.id);
            if std::mem::take(&mut q.focus){first.request_focus();}
            if creating {
                let second=input(ui,&mut q.repeat,"Powtórz hasło");
                fields.push(second.id);
                if enter && first.lost_focus(){second.request_focus();}
                submit=enter && second.lost_focus();
                ui.label(Text::new("Minimum 8 znaków, w tym litera, cyfra i znak specjalny. Bez hasła nie odzyskasz projektu.").size(13.).color(p.muted));
            } else{
                submit=enter && first.lost_focus();
            }
            if !q.error.is_empty(){ui.colored_label(p.bad,&q.error);}
            ui.add_space(6.);
            ui.horizontal(|ui|{
                cancel=ui.add(ghost(&p,"Anuluj")).clicked();
                ui.with_layout(Flow::right_to_left(Align::Center),|ui|{
                    submit|=ui.add(primary(&p,if changing{"Zmień hasło"}else if creating{"Zapisz i zaszyfruj"}else{"Odblokuj"})).clicked();
                });
            });
        });
        cancel |= modal.should_close();
        if cancel || submit {
            ctx.data_mut(|d| {
                for id in fields {
                    d.remove::<egui::text_edit::TextEditState>(id);
                }
            });
        }
        if cancel {
            return;
        }
        if submit {
            match self.submit_password(&q) {
                Ok(()) => return,
                Err(err) => {
                    q.error = format!("{err:#}");
                    q.old = Default::default();
                    q.password = Default::default();
                    q.repeat = Default::default();
                    q.focus = true;
                }
            }
        }
        self.password = Some(q);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_change_preserves_data_and_session() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("Projekt.nexora");
        let mut app = App::default();
        app.show_sample()?;
        let old = "Stare1!x";
        let new = "Żółty1!x";
        for bad in ["Aa1!", "1234567!", "Literki!", "Haslo123", "Haslo12 "] {
            assert!(crate::system::project_crypto::Key::validate_password(bad).is_err());
        }
        app.save_protected(path.clone(), old)?;
        let bytes = std::fs::read(&path)?;
        app.prompt(path.clone(), Intent::Change)?;
        let mut q = app.password.take().unwrap();
        q.password.push_str(new);
        q.repeat.push_str(new);
        q.old.push_str("Błędne1!");
        assert!(app.submit_password(&q).is_err());
        assert_eq!(std::fs::read(&path)?, bytes);
        q.old = Zeroizing::new(old.into());
        app.submit_password(&q)?;
        assert!(Store::unlock(&path, old).is_err());
        assert_eq!(Store::unlock(&path, new)?.scans()?.len(), 2);
        app.project.site = "Nowy opis".into();
        app.touch(|d| d.site = true);
        app.flush()?;
        app.create_protected(d.path().join("Inny.nexora"), None, old)?;
        app.switch_project(path.clone())?;
        assert!(app.password.is_none());
        assert_eq!(app.project.site, "Nowy opis");
        assert!(!app.prefs_json().contains(new));
        let other = d.path().join("Inny.nexora");
        app.prompt(other.clone(), Intent::Change)?;
        let mut inactive = app.password.take().unwrap();
        inactive.old.push_str(old);
        inactive.password.push_str(new);
        inactive.repeat.push_str(new);
        app.submit_password(&inactive)?;
        assert_eq!(app.project.path, path);
        assert!(Store::unlock(&other, old).is_err());
        app.switch_project(other.clone())?;
        assert_eq!(app.project.path, other);
        assert!(app.password.is_none());
        Ok(())
    }

    #[test]
    fn protected_sample_and_password_flow() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("Projekt.nexora");
        let copy = d.path().join("Kopia.nexora");
        let mut a = App::default();
        a.show_sample()?;
        let password = "Testowe hasło do projektu!1";
        a.prompt(path.clone(), Intent::Save)?;
        let mut q = a.password.take().unwrap();
        q.password.push_str(password);
        assert!(a.submit_password(&q).is_err());
        assert!(!path.exists());
        q.repeat.push_str(password);
        a.submit_password(&q)?;
        assert!(!a.prefs_json().contains(password));
        let count = a.rows.len();
        assert!(count > 0);
        let mut b = App::default();
        b.switch_project(path.clone())?;
        let mut q = b.password.take().unwrap();
        assert!(b.rows.is_empty());
        q.password.push_str(password);
        b.submit_password(&q)?;
        assert_eq!(b.rows.len(), count);
        let other = "Druga fraza do kopii!2";
        b.copy_protected(copy.clone(), other)?;
        assert!(Store::unlock(&copy, password).is_err());
        assert_eq!(Store::unlock(&copy, other)?.scans()?.len(), 2);
        assert_eq!(Store::unlock(&path, password)?.scans()?.len(), 2);
        Ok(())
    }
}
