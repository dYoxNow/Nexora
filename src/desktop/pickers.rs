//! The normal UI uses the Windows common item dialogs. Acceptance scripts
//! can also supply preselected files inside their isolated working folder.
use super::*;
const IMPORTS: &[&str] = &[
    "xml",
    "xlsx",
    "csv",
    "json",
    "txt",
    "tsv",
    "pcap",
    "pcapng",
    "cap",
    "rsc",
    "conf",
    "ini",
    "uci",
    "cfg",
    "config",
    "nexora",
    "nexora-part",
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "docx",
    "odt",
];
impl App {
    pub(super) fn native_picker(&self) -> bool {
        self.probe.as_ref().is_none_or(|q| q.script.native_dialogs)
    }
    pub(super) fn allowed_path(&self, path: &Path) -> bool {
        let Some(q) = &self.probe else { return true };
        if !path.is_absolute()
            || !path.starts_with(&q.output)
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || system::is_remote(path)
        {
            return false;
        }
        let mut existing = path;
        while !existing.exists() {
            let Some(parent) = existing.parent() else {
                return false;
            };
            existing = parent
        }
        let (Ok(root), Ok(target)) = (q.output.canonicalize(), existing.canonicalize()) else {
            return false;
        };
        target.starts_with(root)
    }
    pub(super) fn dialog_start(&self, title: &str) -> rfd::FileDialog {
        let mut dialog = self.file_picker.clone().set_title(title);
        if let Some(q) = &self.probe {
            dialog = dialog.set_directory(&q.output)
        }
        dialog
    }
    pub(super) fn storage_target(&self) -> Option<PathBuf> {
        let t = self.tr();
        let selected = if let Some(q) = &self.probe
            && !self.native_picker()
        {
            Some(q.output.join("OneDrive test ąę ü №1"))
        } else {
            self.dialog_start(t(
                "Wybierz folder dokumentacji",
                "Choose documentation folder",
            ))
            .pick_folder()
        };
        selected.filter(|p| self.allowed_path(p))
    }
    pub(super) fn downloads_override(&self) -> Option<PathBuf> {
        self.probe.as_ref().map(|q| q.output.join("Files"))
    }
    pub(super) fn choose_input(
        &self,
        label: &str,
        extensions: &[&str],
        fixture: Option<&str>,
    ) -> Option<PathBuf> {
        let selected = if let Some(q) = &self.probe
            && !self.native_picker()
        {
            let dir = q.output.join("Inputs");
            if let Some(file) = fixture {
                Some(dir.join(file))
            } else {
                let mut candidates = std::fs::read_dir(dir)
                    .ok()?
                    .flatten()
                    .map(|v| v.path())
                    .filter(|f| {
                        f.is_file()
                            && f.extension().and_then(|v| v.to_str()).is_some_and(|ext| {
                                extensions.iter().any(|s| ext.eq_ignore_ascii_case(s))
                            })
                    })
                    .collect::<Vec<_>>();
                candidates.sort();
                candidates.into_iter().next()
            }
        } else {
            self.dialog_start(label)
                .add_filter(label, extensions)
                .pick_file()
        };
        selected.filter(|p| self.allowed_path(p))
    }
    pub(super) fn choose_import(&self) -> Option<Vec<PathBuf>> {
        let t = self.tr();
        let name = t("Dokumentacja i źródła", "Documentation and sources");
        let files = if let Some(q) = &self.probe
            && !self.native_picker()
        {
            let mut dir = q.output.join("Inputs");
            if !q.script.import_set.is_empty() {
                dir.push(format!("set-{}", q.script.import_set));
            }
            if !self.allowed_path(&dir) {
                return None;
            }
            let mut list = std::fs::read_dir(dir)
                .ok()?
                .flatten()
                .map(|f| f.path())
                .filter(|p| p.is_file())
                .collect::<Vec<_>>();
            list.sort();
            list
        } else {
            self.dialog_start(name)
                .add_filter(name, IMPORTS)
                .add_filter(t("Wszystkie pliki", "All files"), &["*"])
                .pick_files()?
        };
        files.iter().all(|p| self.allowed_path(p)).then_some(files)
    }
}
