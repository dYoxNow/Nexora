//! Ustawienia aplikacji zapamiętywane między uruchomieniami w
//! „%APPDATA%\nexora-scan\ustawienia.json” (dawniej „%APPDATA%\Nexora”, przenoszony).
//!
//! Zapytania do sterowników OT i community SNMP nie są
//! zapisywane: po każdym uruchomieniu wracają do bezpiecznych wartości domyślnych.

use super::*;

pub(super) fn path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").filter(|v| !v.is_empty())?;
    let base = PathBuf::from(base);
    let dir = super::state::migrate(&base.join("Nexora"), &base.join("nexora-scan"));
    Some(dir.join("ustawienia.json"))
}

impl App {
    pub(super) fn prefs_json(&self) -> String {
        let mode = match self.mode {
            Mode::Dark => "dark",
            Mode::Light => "light",
            Mode::Contrast => "contrast",
        };
        let scan: serde_json::Value =
            serde_json::from_str(&self.settings_json()).unwrap_or_default();
        serde_json::json!({
            "mode": mode,
            "operator": self.operator,
            "wide": self.wide,
            "verbose": self.term.verbose,
            "columns2": self.table_state.widths,
            "last_dir": self.last_dir.as_ref().map(|d| d.to_string_lossy().into_owned()),
            "card": self.cards.get(self.card).map(|c| c.guid.clone()).or_else(|| self.preferred_card.clone()),
            "scan": scan,
        })
        .to_string()
    }

    /// Wczytuje zapisane ustawienia. Brak pliku albo uszkodzony plik zostawia wartości domyślne.
    pub(super) fn restore_prefs(&mut self, json: &str) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
            return;
        };
        self.mode = match v["mode"].as_str() {
            Some("light") => Mode::Light,
            Some("contrast") => Mode::Contrast,
            _ => Mode::Dark,
        };
        self.p = self.mode.palette();
        if let Ok(widths) = serde_json::from_value::<[f32; 7]>(v["columns2"].clone()) {
            self.table_state.widths = widths.map(|w| w.clamp(super::hosts::MIN_COLUMN, 4096.));
        }
        if let Some(o) = v["operator"].as_str() {
            self.operator = o.to_owned();
        }
        self.wide = v["wide"].as_bool().unwrap_or(true);
        self.term.verbose = v["verbose"].as_bool().unwrap_or(false);
        self.last_dir = v["last_dir"]
            .as_str()
            .map(PathBuf::from)
            .filter(|d| d.is_dir());
        self.preferred_card = v["card"].as_str().map(str::to_owned);
        if v["scan"].is_object() {
            self.restore_settings(&v["scan"].to_string());
        }
        self.saved_prefs = self.prefs_json();
    }

    pub(super) fn load_prefs(&mut self) {
        if let Some(json) = path().and_then(|p| std::fs::read_to_string(p).ok()) {
            self.restore_prefs(&json);
        }
    }

    /// Zapisuje ustawienia, gdy coś się zmieniło. Wywoływane co klatkę; zapis tylko po zmianie.
    pub(super) fn save_prefs(&mut self) {
        let json = self.prefs_json();
        if json == self.saved_prefs {
            return;
        }
        self.saved_prefs = json;
        let Some(path) = path() else {
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        // Zapis przez plik tymczasowy, żeby przerwany zapis nie zostawił połowy pliku.
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &self.saved_prefs).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}
