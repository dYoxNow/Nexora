//! Separate publisher utility. Reads a 32-byte seed from an already protected
//! binary file. No signing key is generated, logged or shipped by the application.
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use nexora::storage::pack::{self, Envelope, PREFIX, Payload};
use std::path::Path;
use zeroize::Zeroizing;
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "sign-pack <payload.json> <seed.bin> <output.nexora-pack>"
    );
    let input = nexora::sources::bounded_read(Path::new(&args[0]), 2 * 1024 * 1024)?;
    let payload: Payload = serde_json::from_slice(&input)?;
    pack::validate_body(&payload)?;
    let secret = Zeroizing::new(nexora::sources::bounded_read(Path::new(&args[1]), 32)?);
    let key = SigningKey::from_bytes(
        secret
            .as_slice()
            .try_into()
            .context("Klucz podpisujący wymaga 32 bajtów.")?,
    );
    let signature = key.sign(&[PREFIX, input.as_slice()].concat());
    let public = STANDARD.encode(key.verifying_key().as_bytes());
    let signed = Envelope {
        format: "nexora-pack/1".into(),
        key: public.clone(),
        body: STANDARD.encode(input),
        signature: STANDARD.encode(signature.to_bytes()),
    };
    nexora::batch::write_new(Path::new(&args[2]), serde_json::to_vec_pretty(&signed)?)?;
    println!(
        "Public Ed25519 {public}\nSHA-256 {}",
        pack::fingerprint(&public)?
    );
    Ok(())
}
