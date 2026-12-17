//! Offline reports and embedded typefaces.
use serde::{Deserialize, Serialize};
pub mod offline;
pub mod pages;
pub mod pdf;
mod typeface;
pub use pages::{Op, Page, Paper};
pub use pdf::pdf;
// Give the arrays one identity across codegen units. A const byte slice
// alone allowed the linker to keep a full copy for each consumer.
static REGULAR_BYTES: [u8; 656568] = *include_bytes!("../../assets/Lato-Regular.ttf");
static BOLD_BYTES: [u8; 656544] = *include_bytes!("../../assets/Lato-Bold.ttf");
static BACKUP_BYTES: [u8; 3137674] = *include_bytes!("../../assets/unifont-15.0.06.ttf.zlib");
pub const REGULAR: &[u8] = &REGULAR_BYTES;
pub const BOLD: &[u8] = &BOLD_BYTES;
const UNIFONT_ZLIB: &[u8] = &BACKUP_BYTES;
pub(crate) fn fallback_ttf() -> &'static [u8] {
    use std::{io::Read, sync::LazyLock};
    static DATA: LazyLock<Vec<u8>> = LazyLock::new(|| {
        const LEN: usize = 12_452_236;
        let mut bytes = Vec::with_capacity(LEN);
        flate2::read::ZlibDecoder::new(UNIFONT_ZLIB)
            .take(LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .expect("verified embedded Unifont");
        assert_eq!(bytes.len(), LEN);
        bytes
    });
    DATA.as_slice()
}
