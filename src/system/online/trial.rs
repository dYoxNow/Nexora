//! Isolated TLS transport over inherited standard streams. No socket, saved
//! preferences, global trust store or user-controlled target in this path.
use super::{OnlinePrefs, client, exchange};
use anyhow::{Result, ensure};
use rustls::{RootCertStore, StreamOwned, pki_types::CertificateDer};
use serde_json::{Value, json};
use std::io::{self, IsTerminal, Read, Write};

struct Pipes;

impl Read for Pipes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::stdin().read(buf)
    }
}
impl Write for Pipes {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::stdout().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

pub(crate) fn run() -> Result<Value> {
    ensure!(
        !io::stdin().is_terminal() && !io::stdout().is_terminal(),
        "Pipe required."
    );
    let mut pipe = Pipes;
    let mut header = [0; 3];
    pipe.read_exact(&mut header)?;
    let size = u16::from_be_bytes([header[0], header[1]]);
    ensure!(
        (128..=8192).contains(&size) && header[2] <= 1,
        "Invalid trial header."
    );
    let mut root = vec![0; usize::from(size)];
    pipe.read_exact(&mut root)?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root))?;
    let profile = OnlinePrefs {
        check_host: "test.invalid".into(),
        check_status: if header[2] == 0 { 204 } else { 200 },
        check_digest: crate::domain::hash(b"accepted"),
        ..OnlinePrefs::default()
    };
    let mut tls = StreamOwned::new(client(&profile.check_host, roots)?, pipe);
    let response = exchange(&profile, &mut tls);
    let protocol = tls.conn.protocol_version().map(|v| format!("{v:?}"));
    let handshake = tls.conn.peer_certificates().is_some() && !tls.conn.is_handshaking();
    Ok(match response {
        Ok((code, state)) => {
            json!({"state":format!("{state:?}"),"code":code,"version":protocol,"tls":handshake})
        }
        Err(_) => json!({"state":"Rejected","version":protocol,"tls":handshake}),
    })
}
