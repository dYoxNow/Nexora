//! Stable, localised guidance independent of the language of Windows.
use rusqlite::ffi;
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Cause {
    Permission,
    Busy,
    Space,
    Missing,
    Revision,
    Damaged,
    Authentication,
    #[default]
    Other,
}
impl Cause {
    pub(crate) fn from_error(e: &anyhow::Error) -> Self {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            match io.raw_os_error() {
                Some(5 | 19 | 65) => return Self::Permission,
                Some(32 | 33) => return Self::Busy,
                Some(39 | 112 | 1816) => return Self::Space,
                Some(2 | 3 | 15 | 21 | 53 | 55 | 64 | 67 | 1117 | 1167) => return Self::Missing,
                _ => {}
            }
            if io.kind() == std::io::ErrorKind::PermissionDenied {
                return Self::Permission;
            }
        }
        if let Some(code) = e
            .downcast_ref::<rusqlite::Error>()
            .and_then(|e| e.sqlite_error())
            .map(|e| e.extended_code.get() & 255)
        {
            match code {
                ffi::SQLITE_BUSY | ffi::SQLITE_LOCKED => return Self::Busy,
                ffi::SQLITE_READONLY | ffi::SQLITE_PERM | ffi::SQLITE_AUTH => {
                    return Self::Permission;
                }
                ffi::SQLITE_FULL => return Self::Space,
                ffi::SQLITE_CORRUPT | ffi::SQLITE_NOTADB => return Self::Damaged,
                ffi::SQLITE_CANTOPEN | ffi::SQLITE_IOERR => return Self::Missing,
                _ => {}
            }
        }
        let text = e.to_string();
        if text.contains("hasło") || text.contains("klucz projektu") {
            return Self::Authentication;
        }
        if text.contains("na dysku zmienił się")
            || text.contains("Nadpisanie innej kopii")
            || text.contains("lokalną wersję")
            || text.contains("aktywo w tle")
        {
            return Self::Revision;
        }
        if [
            "manifest",
            "Uszkodzony",
            "uszkodzona pozycja",
            "schemat pliku",
            "brakujący element",
            "zmieniony blok",
            "Brakuje danych w projekcie",
            "nagłówka projektu",
        ]
        .iter()
        .any(|k| text.contains(k))
        {
            return Self::Damaged;
        }
        Self::Other
    }
    pub(crate) fn hint(self, en: bool) -> &'static str {
        let (pl, english) = match self {
            Self::Permission => (
                "Windows odmówił dostępu. Sprawdź uprawnienia do pliku i folderu lub wybierz inny folder.",
                "Windows denied access. Check file and folder permissions or choose another folder.",
            ),
            Self::Busy => (
                "Plik jest zajęty. Zamknij drugą sesję lub inne narzędzie korzystające z tego pliku i ponów.",
                "The file is locked. Close any other session or tool using it and retry.",
            ),
            Self::Space => (
                "Brak miejsca na nośniku lub osiągnięto limit pliku. Sprawdź wolne miejsce i wybierz inną lokalizację.",
                "The volume is full or the file size limit was reached. Check the available space and choose another location.",
            ),
            Self::Missing => (
                "Plik lub nośnik jest niedostępny. Sprawdź lokalizację i podłączenie dysku, po czym ponów.",
                "The file or device is unavailable. Check the location and drive connection, then retry.",
            ),
            Self::Revision => (
                "Plik zmienił się od ostatniego odczytu. Zachowaj edycję w osobnym folderze i porównaj wersje.",
                "The file has changed since it was opened. Save your changes in another folder and compare versions.",
            ),
            Self::Damaged => (
                "Nie potwierdzono spójności pliku. Zachowaj bieżące zmiany osobno i otwórz zweryfikowaną kopię.",
                "The file failed its integrity check. Save your changes separately and open a verified backup.",
            ),
            Self::Authentication => (
                "Nie udało się potwierdzić hasła i integralności. Sprawdź hasło oraz wybrany plik.",
                "Password or integrity check failed. Check the password and the selected file.",
            ),
            Self::Other => (
                "Sprawdź dane i uprawnienia. Ponów operację lub wybierz inny folder.",
                "Check the data and your permissions. Retry or choose another folder.",
            ),
        };
        if en { english } else { pl }
    }
}
