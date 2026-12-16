//! Two CPU workers for projections, parsers and previews. Only the writer
//! consumes operations that can change session data, local settings or files.
use super::{App, Context, Control, Progress};
use anyhow::{Result, bail};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::{
    panic::{self, AssertUnwindSafe},
    sync::{Arc, Mutex},
    thread,
    time::Instant,
};
pub type Return = Box<dyn FnOnce(&mut App) + Send>;
type Task = Box<dyn FnOnce() -> Return + Send>;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Read,
    Write,
}
pub struct Pool {
    cpu: Sender<Task>,
    write: Sender<Task>,
    responses: Receiver<Return>,
}
#[derive(Clone)]
pub struct Token {
    pub control: Control,
    pub progress: Arc<Mutex<Option<Progress>>>,
    pub ctx: Context,
}
impl Token {
    pub fn tick(&self, p: Progress) {
        if let Ok(mut v) = self.progress.lock() {
            *v = Some(p)
        }
        self.ctx.request_repaint()
    }
    pub fn set(&self, name: &str, fraction: f32, count: usize) {
        self.tick(Progress::new(name, fraction, count))
    }
    pub fn check(&self) -> Result<()> {
        self.control.check()
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Load,
    Save,
    Audit,
    Import,
    Export,
    Modify,
    Report,
    Recover,
}
pub struct Running {
    pub kind: Kind,
    pub name: String,
    pub token: Token,
    pub started: Instant,
    pub cancellable: bool,
}
impl Running {
    pub fn new(ctx: &Context, kind: Kind, title: &str, cancellable: bool) -> Self {
        Self {
            kind,
            name: title.into(),
            started: Instant::now(),
            cancellable,
            token: Token {
                ctx: ctx.clone(),
                control: Control::default(),
                progress: Default::default(),
            },
        }
    }
    pub fn progress(&self) -> Option<Progress> {
        self.token.progress.lock().ok().and_then(|v| v.clone())
    }
}
impl Pool {
    pub fn new(ctx: &Context) -> Result<Self> {
        let (cpu, read) = bounded::<Task>(12);
        let (write, writer) = bounded::<Task>(10);
        let (post, responses) = bounded::<Return>(32);
        for (i, tasks) in [writer, read.clone(), read].into_iter().enumerate() {
            let ctx = ctx.clone();
            let post = post.clone();
            thread::Builder::new()
                .name(format!("ot-{i}"))
                .stack_size(6 * 1024 * 1024)
                .spawn(move || {
                    while let Ok(task) = tasks.recv() {
                        let result = task();
                        if post.send(result).is_err() {
                            break;
                        }
                        ctx.request_repaint();
                    }
                })?;
        }
        Ok(Self {
            cpu,
            write,
            responses,
        })
    }
    pub fn next(&self) -> Option<Return> {
        self.responses.try_recv().ok()
    }
    pub fn submit<T: Send + 'static>(
        &self,
        lane: Lane,
        job: impl FnOnce() -> Result<T> + Send + 'static,
        after: impl FnOnce(&mut App, Result<T>) + Send + 'static,
    ) -> Result<()> {
        let task: Task = Box::new(move || {
            let result = panic::catch_unwind(AssertUnwindSafe(job)).unwrap_or_else(|_| {
                Err(anyhow::anyhow!(
                    "Przerwano zadanie. Sprawdź dane, ponów operację i zweryfikuj ostatni zapis."
                ))
            });
            Box::new(move |app| after(app, result))
        });
        if (if lane == Lane::Write {
            &self.write
        } else {
            &self.cpu
        })
        .try_send(task)
        .is_err()
        {
            bail!("Kolejka jest pełna. Poczekaj na zakończenie zadania i ponów.")
        }
        Ok(())
    }
}
