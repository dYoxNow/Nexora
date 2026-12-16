//! The editor sees only a mask. Hand off the one backing allocation to a
//! worker on submit, and invalidate every live form on workstation lock.
use super::{Key, Response, Ui, egui, skin::*};
use crate::{storage::MAX_PASSWORD_BYTES, system::locked::Locked};
use egui::{Event, ImeEvent, TextBuffer, text::CharIndex};
use std::cell::RefCell;
use std::ops::Range;
use std::rc::{Rc, Weak};
use zeroize::Zeroize;

#[derive(Default)]
pub(super) struct Fields(Vec<Weak<RefCell<Secret>>>);

impl Fields {
    pub fn field(&mut self) -> Field {
        self.0.retain(|v| v.strong_count() > 0);
        let field = Field::default();
        self.0.push(Rc::downgrade(&field.0));
        field
    }

    pub fn has_input(&self) -> bool {
        self.0
            .iter()
            .filter_map(Weak::upgrade)
            .any(|field| field.borrow().len != 0)
    }

    pub fn clear(&mut self) {
        self.0.retain(|weak| {
            if let Some(field) = weak.upgrade() {
                field.take();
                true
            } else {
                false
            }
        });
    }
}

#[derive(Default)]
pub(super) struct Field(Rc<RefCell<Secret>>);

impl Field {
    pub fn take(&self) -> Secret {
        self.0.take()
    }

    pub fn clear(&self) {
        self.take();
    }

    pub fn is_empty(&self) -> bool {
        self.0.borrow().len == 0
    }

    pub fn confirms(&self, repeat: &Self) -> bool {
        let first = self.0.borrow();
        let other = repeat.0.borrow();
        Key::valid_new_password(first.expose()) && first.expose() == other.expose()
    }

    pub fn feedback(&self, t: Lang) -> &'static str {
        let field = self.0.borrow();
        let value = field.expose();
        if field.problem.is_some() {
            t("Wprowadź hasło ponownie.", "Enter the password again.")
        } else if value.chars().count() < crate::storage::MIN_NEW_PASSWORD_CHARS {
            t("Użyj co najmniej 15 znaków.", "Use at least 15 characters.")
        } else if !Key::valid_new_password(value) {
            t(
                "Użyj różnych znaków, w tym przynajmniej jednego innego niż spacja.",
                "Use more than one distinct character and include a non-space character.",
            )
        } else {
            t(
                "Oba hasła muszą być identyczne.",
                "The passwords must match.",
            )
        }
    }

    pub fn input(&self, ui: &mut Ui, title: &str, tip: &str, t: Lang) -> Response {
        let mut buffer = self.0.borrow_mut();
        let r = edit_line(ui, title, &mut *buffer, tip, true);
        if r.has_focus() || r.changed() || r.lost_focus() {
            ui.input_mut(|input| {
                erase(&mut input.raw.events);
                erase(&mut input.events);
            });
        }
        if let Some(problem) = buffer.problem {
            let label = match problem {
                Problem::Limit => t(
                    "Wpisz ponownie do 1024 bajtów UTF-8 w jednym wierszu.",
                    "Re-enter up to 1024 UTF-8 bytes on one line.",
                ),
                Problem::Memory => t(
                    "Brak chronionej pamięci. Zamknij zbędne programy i ponów próbę.",
                    "Protected memory unavailable. Close unused applications and try again.",
                ),
            };
            error(ui, label);
        }
        r
    }
}

fn erase(events: &mut [Event]) {
    for event in events {
        match event {
            Event::Text(s)
            | Event::Paste(s)
            | Event::Ime(ImeEvent::Commit(s) | ImeEvent::Preedit { text: s, .. }) => s.zeroize(),
            _ => {}
        }
    }
}

#[derive(Clone, Copy)]
enum Problem {
    Limit,
    Memory,
}

#[derive(Default)]
pub(super) struct Secret {
    bytes: Option<Locked<MAX_PASSWORD_BYTES>>,
    len: usize,
    mask: String,
    problem: Option<Problem>,
}

impl Secret {
    pub fn expose(&self) -> &str {
        match &self.bytes {
            None => "",
            Some(page) => std::str::from_utf8(&page[..self.len])
                .expect("Password edits must retain UTF-8 boundaries"),
        }
    }

    fn offset(&self, position: CharIndex) -> usize {
        self.expose()
            .char_indices()
            .nth(position.0)
            .map_or(self.len, |(index, _)| index)
    }

    fn refresh_mask(&mut self) {
        let count = self.expose().chars().count();
        self.mask = "•".repeat(count);
    }

    fn reject(&mut self, reason: Problem) -> usize {
        *self = Self {
            problem: Some(reason),
            ..Self::default()
        };
        0
    }
}

impl TextBuffer for Secret {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        &self.mask
    }

    fn type_id(&self) -> std::any::TypeId {
        std::any::TypeId::of::<Self>()
    }

    fn insert_text(&mut self, text: &str, index: CharIndex) -> usize {
        if text.is_empty() {
            return 0;
        }
        if text.len() > MAX_PASSWORD_BYTES - self.len || text.chars().any(char::is_control) {
            return self.reject(Problem::Limit);
        }
        let offset = self.offset(index);
        if self.bytes.is_none() {
            self.bytes = Locked::new().ok();
        }
        let Some(page) = self.bytes.as_mut() else {
            return self.reject(Problem::Memory);
        };
        page.copy_within(offset..self.len, offset + text.len());
        page[offset..offset + text.len()].copy_from_slice(text.as_bytes());
        self.len += text.len();
        self.problem = None;
        self.refresh_mask();
        text.chars().count()
    }

    fn delete_char_range(&mut self, range: Range<CharIndex>) {
        let (start, end) = (self.offset(range.start), self.offset(range.end));
        if start >= end {
            return;
        }
        if let Some(page) = self.bytes.as_mut() {
            page.copy_within(end..self.len, start);
            let remaining = self.len - (end - start);
            page[remaining..self.len].zeroize();
            self.len = remaining;
        }
        if self.len == 0 {
            self.clear();
        } else {
            self.refresh_mask();
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    // Undo snapshots contain bullets, never a recoverable password.
    fn replace_with(&mut self, _masked_snapshot: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_edit_and_undo_only_expose_masks() {
        let mut v = Secret::default();
        assert_eq!(v.insert_text("ą文🌤", CharIndex(0)), 3);
        assert_eq!(v.insert_text("Ał", CharIndex(1)), 2);
        assert_eq!(v.expose(), "ąAł文🌤");
        assert_eq!(v.as_str(), "•••••");
        v.delete_char_range(CharIndex(1)..CharIndex(4));
        assert_eq!(v.expose(), "ą🌤");
        assert!(v.bytes.as_ref().unwrap()[v.len..].iter().all(|b| *b == 0));
        v.replace_with("•••••");
        assert_eq!(v.expose(), "ą🌤");
        assert_eq!(v.take(), "••");
        assert!(v.bytes.is_none());
    }

    #[test]
    fn oversized_paste_rejects_the_whole_value() {
        let mut v = Secret::default();
        assert_eq!(v.insert_text(&"ł".repeat(512), CharIndex::ZERO), 512);
        assert_eq!(v.insert_text("x", CharIndex(1)), 0);
        assert!(v.bytes.is_none() && v.expose().is_empty() && v.problem.is_some());
        assert_eq!(v.insert_text("ok", CharIndex(9999)), 2);
        assert_eq!(v.expose(), "ok");
        assert!(v.problem.is_none());
    }

    #[test]
    fn lock_revokes_hidden_fields_without_losing_their_registration() {
        let mut registered = Fields::default();
        let a = registered.field();
        let b = registered.field();
        for _ in 0..2 {
            a.0.borrow_mut().insert_text("A", CharIndex::ZERO);
            b.0.borrow_mut().insert_text("B", CharIndex::ZERO);
            let input = a.take();
            assert!(a.is_empty() && !b.is_empty());
            registered.clear();
            assert!(a.is_empty() && b.is_empty());
            assert_eq!(input.expose(), "A");
        }
        drop(b);
        registered.clear();
        assert_eq!(registered.0.len(), 1);
    }
}
