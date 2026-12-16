//! Key material is owned once, even when shared between the desktop and its
//! writer. Locking removes the same allocation from all handles. Each file
//! uses its own salt. Format 2 splits the 64 Argon2id bytes into two keys.
use anyhow::{Context, Result, bail, ensure};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand_core::{OsRng, RngCore};
use ring::hmac;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const PROOF: &[u8] = b"unlock/2";
type Material = crate::system::locked::Locked<64>;
pub(crate) const MAX_PASSWORD_BYTES: usize = 1024;
pub(crate) const MIN_NEW_PASSWORD_CHARS: usize = 15;

#[derive(Clone, Default)]
pub struct Key(Option<Arc<Secret>>);
struct Secret {
    active: Mutex<Option<Material>>,
    salt: [u8; 16],
    legacy: bool,
    proof: hmac::Tag,
}
fn auth(bytes: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, &bytes[32..])
}
fn derive_material(pass: &str, salt: &[u8; 16], legacy: bool) -> Result<Material> {
    ensure!(
        !pass.is_empty() && pass.len() <= MAX_PASSWORD_BYTES,
        "Wymagane hasło do projektu."
    );
    let n = if legacy { 32 } else { 64 };
    let params =
        Params::new(65536, 3, 1, Some(n)).map_err(|_| anyhow::anyhow!("Parametry Argon2id."))?;
    let mut scratch = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut out = Material::new()?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            pass.as_bytes(),
            salt,
            &mut out[..n],
            scratch.as_mut_slice(),
        )
        .map_err(|_| anyhow::anyhow!("Nie można wyprowadzić klucza."))?;
    Ok(out)
}
impl Secret {
    fn with<T>(&self, op: impl FnOnce(&[u8; 64]) -> Result<T>) -> Result<T> {
        let guard = self
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("Nie można pobrać klucza."))?;
        let key = guard
            .as_ref()
            .context("Klucz został usunięty z pamięci. Odblokuj projekt.")?;
        op(key)
    }
    fn check(&self, pass: &str) -> Result<Material> {
        ensure!(!self.legacy, "Przenieś dane do nowej wersji projektu.");
        let trial = derive_material(pass, &self.salt, false)?;
        hmac::verify(&auth(&trial[..]), PROOF, self.proof.as_ref())
            .map_err(|_| anyhow::anyhow!("Nieprawidłowe hasło do projektu."))?;
        Ok(trial)
    }
}
impl Key {
    pub fn protected(&self) -> bool {
        self.0.is_some()
    }
    pub fn verify(&self, pass: &str) -> Result<()> {
        self.0
            .as_ref()
            .context("Projekt nie jest zaszyfrowany.")?
            .check(pass)?;
        Ok(())
    }
    /// Called only once the writer has finished, never blocks the GUI.
    pub fn try_lock(&self) -> bool {
        if let Some(s) = &self.0
            && !s.legacy
            && let Ok(mut g) = s.active.try_lock()
        {
            drop(g.take());
            return true;
        }
        false
    }
    pub fn suspended(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|s| s.active.try_lock().is_ok_and(|g| g.is_none()))
    }
    pub fn unlock(&self, pass: &str) -> Result<()> {
        let s = self.0.as_ref().context("Brak szyfrowania.")?;
        let material = s.check(pass)?;
        let mut g = s
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("Nie można odblokować klucza."))?;
        *g = Some(material);
        Ok(())
    }
    pub fn valid_new_password(pass: &str) -> bool {
        let mut symbols = pass.chars();
        let Some(first) = symbols.next() else {
            return false;
        };
        pass.len() <= MAX_PASSWORD_BYTES
            && pass.chars().count() >= MIN_NEW_PASSWORD_CHARS
            && !pass.trim().is_empty()
            && !pass.chars().any(char::is_control)
            && symbols.any(|c| c != first)
    }
    pub fn create(pass: &str) -> Result<Self> {
        ensure!(
            Self::valid_new_password(pass),
            "Użyj frazy od 15 znaków do 1024 bajtów UTF-8. Nie powtarzaj jednego znaku."
        );
        Self::renew(pass)
    }
    pub(super) fn renew(pass: &str) -> Result<Self> {
        let mut salt = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| anyhow::anyhow!("Brak losowości systemowej."))?;
        Self::derive(pass, &salt, false)
    }
    pub(super) fn derive(pass: &str, salt: &[u8], legacy: bool) -> Result<Self> {
        if salt.is_empty() {
            return Ok(Self::default());
        }
        let salt: [u8; 16] = salt
            .try_into()
            .map_err(|_| anyhow::anyhow!("Błędny nagłówek klucza."))?;
        let key = derive_material(pass, &salt, legacy)?;
        let proof = hmac::sign(&auth(&key[..]), PROOF);
        Ok(Self(Some(Arc::new(Secret {
            active: Mutex::new(Some(key)),
            salt,
            legacy,
            proof,
        }))))
    }
    pub(super) fn salt(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], |s| &s.salt)
    }
    pub(super) fn tag(&self, kind: &str, input: &[u8]) -> Result<String> {
        let mut dig = Sha256::new();
        if let Some(k) = &self.0 {
            if !k.legacy {
                return k.with(|bytes| {
                    let mut mac = hmac::Context::with_key(&auth(&bytes[..]));
                    mac.update(b"index/2\0");
                    mac.update(kind.as_bytes());
                    mac.update(&[0]);
                    mac.update(&(input.len() as u64).to_le_bytes());
                    mac.update(input);
                    Ok(crate::domain::hash(mac.sign().as_ref()))
                });
            }
            k.with(|b| {
                dig.update(&b[..32]);
                Ok(())
            })?;
        }
        dig.update(kind.as_bytes());
        dig.update([0]);
        dig.update((input.len() as u64).to_le_bytes());
        dig.update(input);
        Ok(format!("{:x}", dig.finalize()))
    }
    pub(super) fn seal(&self, aad: &str, data: &[u8]) -> Result<Vec<u8>> {
        let Some(secret) = &self.0 else {
            return Ok(data.to_vec());
        };
        ensure!(
            !secret.legacy,
            "Klucz starszego formatu służy wyłącznie do odczytu."
        );
        let mut nonce = [0u8; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| anyhow::anyhow!("Brak losowości systemowej."))?;
        secret.with(|bytes| {
            let cipher = XChaCha20Poly1305::new_from_slice(&bytes[..32])
                .map_err(|_| anyhow::anyhow!("Klucz szyfrowania."))?;
            let enc = cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: data,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("Błąd szyfrowania."))?;
            let mut out = Vec::with_capacity(nonce.len() + enc.len());
            out.extend_from_slice(&nonce);
            out.extend(enc);
            Ok(out)
        })
    }
    pub(super) fn open(&self, aad: &str, data: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
        let Some(secret) = &self.0 else {
            return Ok(Zeroizing::new(data));
        };
        if data.len() < 40 {
            bail!("Ucięty blok danych.")
        }
        secret.with(|bytes| {
            let cipher = XChaCha20Poly1305::new_from_slice(&bytes[..32])
                .map_err(|_| anyhow::anyhow!("Niepoprawny klucz."))?;
            let plain = cipher
                .decrypt(
                    XNonce::from_slice(&data[..24]),
                    Payload {
                        msg: &data[24..],
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("Błędne hasło albo naruszona integralność pliku."))?;
            Ok(Zeroizing::new(plain))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_password_limits_are_checked_in_characters_and_bytes() {
        assert!(!Key::valid_new_password(&"żł".repeat(7)));
        assert!(Key::valid_new_password(&"żł".repeat(8)));
        assert!(!Key::valid_new_password(&" ".repeat(20)));
        assert!(!Key::valid_new_password(&"0".repeat(20)));
        assert!(!Key::valid_new_password("łamana\nlinia tekstu"));
        assert!(Key::valid_new_password(&"żł".repeat(256)));
        assert!(!Key::valid_new_password(&"żł".repeat(257)));
    }

    #[test]
    fn existing_files_with_a_shorter_phrase_still_unlock() {
        let phrase = "krótka próba";
        let key = Key::renew(phrase).unwrap();
        assert!(Key::create(phrase).is_err());
        let observer = key.clone();
        let data = key.seal("case", b"sample").unwrap();
        assert!(observer.try_lock() && key.suspended());
        assert!(key.open("case", data.clone()).is_err());
        assert!(key.unlock("inna fraza").is_err() && observer.suspended());
        key.unlock(phrase).unwrap();
        assert_eq!(&observer.open("case", data).unwrap()[..], b"sample");
    }
}
