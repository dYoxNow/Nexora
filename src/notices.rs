//! Complete, read-only attributions for this particular Windows target.
//! Compressed separately from project data. No browser, script or network calls.
use crate::domain::hash;
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read, Write},
    path::Path,
    sync::Arc,
};

#[cfg(feature = "glow")]
const ASSET: &[u8] = include_bytes!("../assets/legal/glow.zlib");
#[cfg(all(feature = "dx12", not(feature = "glow")))]
const ASSET: &[u8] = include_bytes!("../assets/legal/dx12.zlib");

#[derive(Deserialize)]
pub struct Notice {
    pub name: String,
    pub sha: String,
    pub url: String,
}
#[derive(Deserialize)]
pub struct Component {
    pub id: String,
    pub name: String,
    pub version: String,
    pub mode: String,
    pub license: String,
    pub source: String,
    pub digest: String,
    pub origin: String,
    pub note: String,
    pub texts: Vec<Notice>,
}
#[derive(Deserialize)]
pub struct Notices {
    version: u32,
    app: String,
    pub backend: String,
    pub lock: String,
    pub components: Vec<Component>,
    pub notices: Arc<str>,
    pub sbom: Arc<str>,
    pub texts: BTreeMap<String, Arc<str>>,
    #[serde(skip)]
    pub display_bom: Arc<str>,
}
impl Notices {
    pub fn read() -> Result<Self> {
        const CAP: u64 = 24 * 1024 * 1024;
        let mut bytes = Vec::new();
        flate2::read::ZlibDecoder::new(ASSET)
            .take(CAP + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= CAP as usize, "License size limit");
        let mut data: Self = serde_json::from_slice(&bytes)?;
        let backend = if cfg!(feature = "glow") {
            "glow"
        } else {
            "dx12"
        };
        ensure!(
            data.version == 1 && data.backend == backend && data.app == env!("CARGO_PKG_VERSION"),
            "License manifest version"
        );
        let sbom: serde_json::Value = serde_json::from_str(&data.sbom)?;
        ensure!(
            sbom["bomFormat"] == "CycloneDX" && sbom["specVersion"] == "1.6",
            "SBOM format"
        );
        let components = sbom["components"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Missing components"))?;
        ensure!(
            !components.is_empty() && components.len() == data.components.len(),
            "SBOM size"
        );
        let mut referenced = BTreeSet::new();
        for (c, m) in data.components.iter().zip(components) {
            ensure!(
                m["name"] == c.name
                    && m["version"] == c.version
                    && m["hashes"][0]["content"] == c.digest
                    && !c.texts.is_empty(),
                "SBOM component"
            );
            for file in &c.texts {
                ensure!(data.texts.contains_key(&file.sha), "Missing license text");
                referenced.insert(file.sha.as_str());
            }
        }
        ensure!(
            referenced.len() == data.texts.len(),
            "Unexpected license text"
        );
        for (name, text) in &data.texts {
            ensure!(hash(text.as_bytes()) == *name, "License digest");
        }
        data.display_bom = serde_json::to_string_pretty(&sbom)?.into();
        Ok(data)
    }
    fn files(&self) -> impl Iterator<Item = (String, &str)> {
        [
            ("THIRD_PARTY_NOTICES.txt".to_owned(), self.notices.as_ref()),
            ("SBOM.cdx.json".to_owned(), self.sbom.as_ref()),
        ]
        .into_iter()
        .chain(
            self.texts
                .iter()
                .map(|(h, v)| (format!("LICENSES/{h}.txt"), v.as_ref())),
        )
    }
    pub fn write_to(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir(dir.join("LICENSES"))?;
        for (file, body) in self.files() {
            let mut f = std::fs::File::create_new(dir.join(file))?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        Ok(())
    }
    pub fn archive(&self, check: impl Fn() -> Result<()>) -> Result<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (path, body) in self.files() {
            check()?;
            zip.start_file(
                path,
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )?;
            zip.write_all(body.as_bytes())?;
        }
        Ok(zip.finish()?.into_inner())
    }
}
#[test]
fn complete_disclosures() -> Result<()> {
    let data = Notices::read()?;
    let mut zip = zip::ZipArchive::new(Cursor::new(data.archive(|| Ok(()))?))?;
    assert_eq!(zip.len(), data.texts.len() + 2);
    for (path, body) in data.files() {
        let mut read = String::new();
        zip.by_name(&path)?.read_to_string(&mut read)?;
        assert_eq!(read, body);
    }
    Ok(())
}
