//! One approved HTTPS target, bound to the selected interface.
//! No fallback addresses, cookies, redirection or project payloads.
use crate::{
    audit::{
        Control,
        perimeter::{Check, CheckState, public_ip, valid_host},
    },
    domain::*,
    storage::settings::OnlinePrefs,
};
use anyhow::{Context, Result, bail, ensure};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    os::windows::io::AsRawSocket,
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::*,
};
use zeroize::Zeroizing;

pub const CF_HOST: &str = "one.one.one.one";
pub const CF_V4: &str = "1.1.1.1";
pub const CF_V6: &str = "2606:4700:4700::1111";
pub const PIN: &str = "static";
pub fn cloudflare(profile: &mut OnlinePrefs, v6: bool) {
    profile.check_enabled = false;
    profile.check_approval.clear();
    profile.check_host = CF_HOST.to_string();
    profile.check_addr = if v6 { CF_V6 } else { CF_V4 }.to_string();
    profile.check_status = 200;
    profile.check_digest.clear();
    profile.check_dns = PIN.into();
}
pub fn check_path(profile: &OnlinePrefs) -> &'static str {
    if profile.check_host.eq_ignore_ascii_case(CF_HOST) {
        "/cdn-cgi/trace"
    } else {
        "/"
    }
}
pub fn approval(profile: &OnlinePrefs) -> String {
    hash(format!(
        "v2 GET https://{}{} {} {} {} {} {}",
        profile.check_host,
        check_path(profile),
        profile.check_digest,
        profile.check_addr,
        profile.check_guid,
        profile.check_status,
        profile.check_dns
    ))
}
pub fn target(profile: &OnlinePrefs) -> Result<IpAddr> {
    ensure!(
        valid_host(&profile.check_host),
        "Wymagana publiczna nazwa DNS bez ścieżki, portu i parametrów."
    );
    ensure!(
        profile.check_dns == PIN,
        "Zatwierdź przypięcie nazwy do jednego adresu IP."
    );
    ensure!(
        (200..300).contains(&profile.check_status),
        "Wybierz oczekiwany kod 2xx."
    );
    let ip: IpAddr = profile
        .check_addr
        .parse()
        .context("Podaj jeden adres IP.")?;
    ensure!(
        public_ip(ip),
        "Wybierz zewnętrzny adres zatwierdzonego punktu."
    );
    if profile.check_host.eq_ignore_ascii_case(CF_HOST) {
        ensure!(
            (ip == CF_V4.parse::<IpAddr>()? || ip == CF_V6.parse::<IpAddr>()?)
                && profile.check_status == 200,
            "Dla Cloudflare użyj wskazanego adresu IPv4 lub IPv6 i oczekuj HTTP 200."
        );
    } else if profile.check_status != 204 {
        ensure!(
            profile.check_digest.len() == 64
                && profile.check_digest.bytes().all(|n| n.is_ascii_hexdigit()),
            "Wskaż SHA-256 oczekiwanej treści lub wybierz serwer zwracający 204 bez treści."
        );
    }
    ensure!(
        !profile.check_guid.is_empty(),
        "Wybierz wyjściową kartę Windows."
    );
    Ok(ip)
}
pub fn authorize(profile: &mut OnlinePrefs) -> Result<()> {
    target(profile)?;
    if profile.check_status == 204 || profile.check_host.eq_ignore_ascii_case(CF_HOST) {
        profile.check_digest.clear()
    }
    profile.check_approval = approval(profile);
    profile.check_enabled = true;
    Ok(())
}
fn interface_approval(profile: &OnlinePrefs, c: &Adapter) -> Result<String> {
    let base = approval(profile);
    if !c.vpn_candidate() {
        return Ok(base);
    }
    let metadata = serde_json::to_vec(&(
        base,
        c.luid,
        c.index,
        c.v6_index,
        c.compartment,
        c.if_type,
        &c.ips,
        &c.name,
        &c.description,
        c.vpn.map(|w| (w.binding, w.site)),
    ))?;
    Ok(format!("vpn/{}", hash(metadata)))
}
/// Scope authorisation for the next window, not a VPN client login.
/// Candidate tunnel approvals are never persisted or reused by the GUI.
pub fn authorize_card(profile: &mut OnlinePrefs, cards: &[Adapter]) -> Result<()> {
    let mut next = profile.clone();
    authorize(&mut next)?;
    if let Some(c) = cards.iter().find(|c| c.guid == next.check_guid) {
        next.check_approval = interface_approval(&next, c)?;
    }
    eligible(&next, cards)?.context("Wybierz kartę.")?;
    *profile = next;
    Ok(())
}
pub fn eligible<'a>(
    profile: &OnlinePrefs,
    cards: &'a [Adapter],
) -> Result<Option<(IpAddr, &'a Adapter)>> {
    if !profile.check_enabled {
        return Ok(None);
    }
    let ip = target(profile)?;
    let mut cards = cards
        .iter()
        .filter(|c| c.guid == profile.check_guid && c.active());
    let c = cards
        .next()
        .context("Karta zatwierdzonego celu nie jest w aktywnym zakresie.")?;
    ensure!(
        profile.check_approval == interface_approval(profile, c)?,
        "Cel, karta lub sieć VPN zmieniły się od zatwierdzenia."
    );
    ensure!(
        cards.next().is_none() && c.index != 0 && c.luid != 0 && c.addresses_ok,
        "Brak jednoznacznego interfejsu."
    );
    ensure!(
        !c.vpn_shared(),
        "Wspólna karta nie pozwala przypisać próby do tunelu VPN. Wybierz osobny interfejs."
    );
    ensure!(
        c.has_unicast_family(ip.is_ipv6()),
        "Brak wybranej rodziny na tej karcie."
    );
    Ok(Some((ip, c)))
}
fn raw_address(ip: IpAddr) -> SOCKADDR_INET {
    let mut raw = SOCKADDR_INET::default();
    // Initialise the OS union with the matching address family.
    {
        match ip {
            IpAddr::V4(v) => {
                raw.Ipv4.sin_family = AF_INET;
                raw.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
            }
            IpAddr::V6(v) => {
                raw.Ipv6.sin6_family = AF_INET6;
                raw.Ipv6.sin6_addr.u.Byte = v.octets();
            }
        }
    }
    raw
}
fn route(c: &Adapter, dst: IpAddr) -> Result<IpAddr> {
    let luid = NET_LUID_LH { Value: c.luid };
    let dest = raw_address(dst);
    let mut entry = MIB_IPFORWARD_ROW2::default();
    let mut src = SOCKADDR_INET::default();
    // SAFETY: valid caller-owned, family-tagged buffers. This is a local route lookup.
    let rc = unsafe { GetBestRoute2(&luid, 0, ptr::null(), &dest, 0, &mut entry, &mut src) };
    ensure!(
        rc == 0
            && entry.InterfaceIndex == c.index
            && unsafe { entry.InterfaceLuid.Value } == c.luid,
        "Trasa nie zgadza się z zakresem."
    );
    let s = super::net::addr(&src);
    let ip = s
        .parse::<IpAddr>()
        .context("Brak właściwego adresu źródłowego.")?;
    ensure!(
        ip.is_ipv6() == dst.is_ipv6()
            && c.owns(&s)
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast(),
        "Brak zgodności adresu źródłowego."
    );
    let (adapters, issues) = super::cards()?;
    ensure!(
        issues.is_empty()
            && adapters.iter().filter(|a| a.owns(&s)).count() == 1
            && adapters
                .iter()
                .any(|a| a.active() && a.owns(&s) && c.same_window(a)),
        "Niejednoznaczny adres albo karta uległa zmianie."
    );
    Ok(ip)
}
fn interface(sock: &impl AsRawSocket, c: &Adapter, v6: bool, set: bool) -> Result<()> {
    let raw = sock.as_raw_socket() as usize;
    let (layer, option, index) = if v6 {
        (
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            if c.v6_index != 0 { c.v6_index } else { c.index },
        )
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, c.index.to_be())
    };
    let mut len = 4;
    let mut result = 0_u32;
    // SAFETY: socket remains live. Windows expects a four-byte IF_INDEX, network order for IPv4 only.
    unsafe {
        if set {
            ensure!(
                setsockopt(raw, layer, option, (&index as *const u32).cast(), 4) == 0,
                "Nie można przypiąć karty."
            );
        }
        ensure!(
            getsockopt(
                raw,
                layer,
                option,
                (&mut result as *mut u32).cast(),
                &mut len
            ) == 0
                && len == 4
                && result == index,
            "Nie można zweryfikować przypięcia."
        );
    }
    Ok(())
}

struct Timed {
    stream: TcpStream,
    deadline: Instant,
    ctl: Control,
}
impl Timed {
    fn timeout(&self) -> io::Result<Duration> {
        if self.ctl.cancelled() {
            return Err(io::Error::other("Anulowano."));
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(Duration::from_secs(5)))
    }
}
impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.timeout()?))?;
        self.stream.read(buf)
    }
}
impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.timeout()?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
type Tls = StreamOwned<ClientConnection, Timed>;
fn tls_client(host: &str) -> Result<ClientConnection> {
    ensure!(
        std::env::var_os("SSL_CERT_FILE").is_none() && std::env::var_os("SSL_CERT_DIR").is_none(),
        "Wymagany lokalny magazyn Windows. Wykryto nadpisanie listy certyfikatów."
    );
    let certs = std::panic::catch_unwind(rustls_native_certs::load_native_certs)
        .map_err(|_| anyhow::anyhow!("Brak dostępu do magazynu certyfikatów."))?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs.certs);
    ensure!(added > 0, "Brak zaufanych certyfikatów Windows.");
    client(host, roots)
}

fn client(host: &str, roots: RootCertStore) -> Result<ClientConnection> {
    // This release explicitly supports classical TLS 1.2/1.3, not post-quantum negotiation.
    #[expect(
        deprecated,
        reason = "Pinned ring provider for the reviewed Windows distribution. No post-quantum support."
    )]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(host.to_string())?,
    )?)
}
fn verify_bound(stream: &TcpStream, c: &Adapter, src: IpAddr, dst: SocketAddr) -> Result<()> {
    interface(stream, c, dst.is_ipv6(), false)?;
    ensure!(
        stream.local_addr()?.ip() == src
            && stream.peer_addr()? == dst
            && route(c, dst.ip())? == src,
        "Zmienił się interfejs wyjściowy."
    );
    Ok(())
}
fn socket_tls(host: &str, dst: SocketAddr, c: &Adapter, ctl: &Control) -> Result<Tls> {
    ctl.check()?;
    let tls = tls_client(host)?;
    let sock = Socket::new(
        if dst.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        },
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if dst.is_ipv6() {
        sock.set_only_v6(true)?
    }
    let src = route(c, dst.ip())?;
    interface(&sock, c, dst.is_ipv6(), true)?;
    sock.bind(&SocketAddr::new(src, 0).into())?;
    ensure!(route(c, dst.ip())? == src, "Zmieniona trasa.");
    ctl.check()?;
    sock.connect_timeout(&dst.into(), Duration::from_secs(5))?;
    let stream: TcpStream = sock.into();
    verify_bound(&stream, c, src, dst)?;
    let mut tls = StreamOwned::new(
        tls,
        Timed {
            stream,
            deadline: Instant::now() + Duration::from_secs(12),
            ctl: ctl.clone(),
        },
    );
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    ensure!(
        tls.conn.peer_certificates().is_some(),
        "Nieprawidłowy certyfikat."
    );
    verify_bound(&tls.sock.stream, c, src, dst)?;
    Ok(tls)
}
struct HttpHead {
    status: u16,
    chunked: bool,
    content_length: Option<usize>,
    text_plain: bool,
    has_location: bool,
    body: Vec<u8>,
}
fn http_head(stream: &mut impl Read) -> Result<HttpHead> {
    let mut data = Vec::new();
    let mut next = [0u8; 2048];
    loop {
        ensure!(data.len() < 32 * 1024, "Za duży nagłówek HTTP.");
        let got = stream.read(&mut next)?;
        ensure!(got > 0, "Niepełna odpowiedź HTTPS.");
        data.extend(&next[..got]);
        let mut headers = [httparse::EMPTY_HEADER; 96];
        let mut resp = httparse::Response::new(&mut headers);
        if let httparse::Status::Complete(n) = resp.parse(&data)? {
            ensure!(n <= 32 * 1024, "Za duży nagłówek HTTP.");
            let mut length = None;
            let mut chunked = false;
            let mut media = None;
            let mut has_location = false;
            for h in resp.headers.iter() {
                if h.name.eq_ignore_ascii_case("Content-Type") {
                    ensure!(media.is_none(), "Powtórzony rodzaj odpowiedzi.");
                    media = Some(
                        std::str::from_utf8(h.value)?
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim(),
                    );
                }
                if h.name.eq_ignore_ascii_case("Location") || h.name.eq_ignore_ascii_case("Refresh")
                {
                    has_location = true
                }
                if h.name.eq_ignore_ascii_case("Content-Encoding") {
                    ensure!(
                        h.value.eq_ignore_ascii_case(b"identity"),
                        "Nieobsługiwane kodowanie treści."
                    );
                }
                if h.name.eq_ignore_ascii_case("Content-Length") {
                    ensure!(length.is_none(), "Powtórzony rozmiar.");
                    ensure!(
                        !h.value.is_empty() && h.value.iter().all(u8::is_ascii_digit),
                        "Niepoprawny rozmiar odpowiedzi."
                    );
                    length = Some(std::str::from_utf8(h.value)?.trim().parse::<usize>()?);
                }
                if h.name.eq_ignore_ascii_case("Transfer-Encoding") {
                    ensure!(
                        !chunked && h.value.eq_ignore_ascii_case(b"chunked"),
                        "Nieobsługiwane kodowanie HTTP."
                    );
                    chunked = true;
                }
            }
            ensure!(!chunked || length.is_none(), "Sprzeczne nagłówki HTTP.");
            ensure!(
                length.is_none_or(|v| data.len() - n <= v),
                "Nadmiarowe dane odpowiedzi HTTP."
            );
            return Ok(HttpHead {
                status: resp.code.context("Brak statusu.")?,
                chunked,
                content_length: length,
                text_plain: media.is_some_and(|s| s.eq_ignore_ascii_case("text/plain")),
                has_location,
                body: data[n..].to_vec(),
            });
        }
    }
}
pub fn classify_status(expected: u16, got: u16) -> CheckState {
    if (300..400).contains(&got) {
        CheckState::Redirect
    } else if expected == got && (200..300).contains(&got) {
        CheckState::Matched
    } else {
        CheckState::Unexpected(got)
    }
}
// A 200 login page or captive portal must never count as a matching reply.
// Inspect only protocol fields in memory. An address inside the response is
// not an administrator-approved WAN allocation and never enters a project.
fn trace_matches(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let mut fields = std::collections::BTreeMap::new();
    for line in text.lines().filter(|s| !s.is_empty()) {
        let Some((k, v)) = line.split_once('=') else {
            return false;
        };
        if k.is_empty()
            || !k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || fields.insert(k, v).is_some()
        {
            return false;
        }
    }
    fields
        .get("h")
        .is_some_and(|s| s.eq_ignore_ascii_case(CF_HOST))
        && fields.get("visit_scheme") == Some(&"https")
        && fields
            .get("colo")
            .is_some_and(|s| s.len() == 3 && s.bytes().all(|c| c.is_ascii_uppercase()))
        && matches!(fields.get("tls").copied(), Some("TLSv1.2" | "TLSv1.3"))
}
fn classify_reply(profile: &OnlinePrefs, head: HttpHead, stream: &mut impl Read) -> CheckState {
    let verdict = classify_status(profile.check_status, head.status);
    if verdict != CheckState::Matched {
        return verdict;
    }
    if head.has_location {
        return CheckState::Redirect;
    }
    let cloudflare = profile.check_host.eq_ignore_ascii_case(CF_HOST);
    if cloudflare && (!head.text_plain || head.status != 200) {
        return CheckState::ContentMismatch;
    }
    if head.status == 204 {
        return if head.content_length.unwrap_or(0) == 0 && head.body.is_empty() && !head.chunked {
            CheckState::Matched
        } else {
            CheckState::ContentMismatch
        };
    }
    let Ok(body) = bounded_body(head, stream, 8192) else {
        return CheckState::ContentMismatch;
    };
    let body = Zeroizing::new(body);
    if if cloudflare {
        trace_matches(&body)
    } else {
        hash(body.as_slice()).eq_ignore_ascii_case(&profile.check_digest)
    } {
        CheckState::Matched
    } else {
        CheckState::ContentMismatch
    }
}
pub(crate) fn read_check(
    profile: &OnlinePrefs,
    stream: &mut impl Read,
) -> Result<(u16, CheckState)> {
    let head = http_head(stream)?;
    let code = head.status;
    Ok((code, classify_reply(profile, head, stream)))
}
pub(crate) mod trial;

fn exchange(profile: &OnlinePrefs, stream: &mut (impl Read + Write)) -> Result<(u16, CheckState)> {
    write!(
        stream,
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: */*\r\nAccept-Encoding: identity\r\n\r\n",
        check_path(profile),
        profile.check_host
    )?;
    stream.flush()?;
    read_check(profile, stream)
}

pub fn check(profile: &OnlinePrefs, cards: &[Adapter], ctl: &Control) -> Result<Option<Check>> {
    let Some((ip, c)) = eligible(profile, cards)? else {
        return Ok(None);
    };
    let dst = SocketAddr::new(ip, 443);
    let mut result = Check {
        guid: c.guid.clone(),
        ip,
        at: now(),
        host: profile.check_host.clone(),
        state: CheckState::Blocked,
        verified_interface: false,
        code: 0,
    };
    let request = || -> Result<(u16, CheckState)> {
        let mut stream = socket_tls(&profile.check_host, dst, c, ctl)?;
        let source = stream.sock.stream.local_addr()?.ip();
        verify_bound(&stream.sock.stream, c, source, dst)?;
        ctl.check()?;
        let (code, verdict) = exchange(profile, &mut stream)?;
        verify_bound(&stream.sock.stream, c, source, dst)?;
        Ok((code, verdict))
    };
    match request() {
        Ok((code, verdict)) => {
            result.verified_interface = true;
            result.code = code;
            result.state = verdict;
        }
        Err(e) => {
            if let Some(io) = e.downcast_ref::<io::Error>() {
                result.state = if matches!(
                    io.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) {
                    CheckState::Timeout
                } else {
                    CheckState::TlsError
                }
            }
        }
    }
    result.at = now();
    Ok(Some(result))
}

fn bounded_body(head: HttpHead, stream: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut read = io::Cursor::new(head.body).chain(stream);
    if head.chunked {
        let mut body = Vec::new();
        let mut digit = [0u8; 1];
        for _ in 0..65536 {
            let mut line = Vec::new();
            loop {
                read.read_exact(&mut digit)?;
                line.push(digit[0]);
                ensure!(line.len() < 1024, "Błędny fragment odpowiedzi.");
                if line.ends_with(b"\r\n") {
                    break;
                }
            }
            let digits = std::str::from_utf8(&line[..line.len() - 2])?
                .split(';')
                .next()
                .unwrap_or_default();
            ensure!(
                !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_hexdigit()),
                "Nieprawidłowa długość fragmentu."
            );
            let count = usize::from_str_radix(digits, 16)?;
            if count == 0 {
                let mut end = [0u8; 2];
                read.read_exact(&mut end)?;
                ensure!(end == *b"\r\n", "Nieobsługiwane nagłówki końcowe.");
                return Ok(body);
            }
            let start = body.len();
            let size = start.saturating_add(count);
            ensure!(size <= limit, "Przekroczono limit treści HTTP.");
            body.resize(size, 0);
            read.read_exact(&mut body[start..])?;
            let mut tail = [0u8; 2];
            read.read_exact(&mut tail)?;
            ensure!(tail == *b"\r\n", "Błędna ramka HTTP.");
        }
        bail!("Zbyt wiele fragmentów odpowiedzi HTTP.")
    }
    let mut body = vec![];
    if let Some(len) = head.content_length {
        ensure!(len <= limit, "Za duża odpowiedź HTTP.");
        body.resize(len, 0);
        read.read_exact(&mut body)?;
    } else {
        read.take(limit as u64 + 1).read_to_end(&mut body)?;
        ensure!(body.len() <= limit, "Za duża odpowiedź HTTP.");
    }
    Ok(body)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn input_and_scope() {
        let mut p = OnlinePrefs::default();
        assert!(eligible(&p, &[]).unwrap().is_none());
        assert!(check(&p, &[], &Control::default()).unwrap().is_none());
        let card = Adapter {
            guid: "LAB-A".into(),
            status: 1,
            index: 3,
            luid: 7,
            addresses_ok: true,
            ips: vec!["192.0.2.1/24".into()],
            ..Default::default()
        };
        cloudflare(&mut p, false);
        p.check_guid = card.guid.clone();
        authorize(&mut p).unwrap();
        assert!(eligible(&p, &[]).is_err());
        let cards = [card];
        assert_eq!(eligible(&p, &cards).unwrap().unwrap().0.to_string(), CF_V4);
        p.check_status = 204;
        assert!(eligible(&p, &cards).is_err());
        cloudflare(&mut p, true);
        assert!(!p.check_enabled);
        authorize(&mut p).unwrap();
        assert!(eligible(&p, &cards).is_err());
        p.check_addr = "192.168.3.1".into();
        assert!(authorize(&mut p).is_err());
    }
    #[test]
    fn reject_portal_and_mismatched_target_without_network() {
        let mut profile = OnlinePrefs::default();
        cloudflare(&mut profile, false);
        profile.check_guid = "test".into();
        authorize(&mut profile).unwrap();
        assert_eq!(check_path(&profile), "/cdn-cgi/trace");
        let body = "h=one.one.one.one\nvisit_scheme=https\ncolo=WAW\nhttp=http/1.1\ntls=TLSv1.3\n";
        let reply = |profile: &OnlinePrefs, code: u16, body: &str, headers: &str| {
            let text = format!(
                "HTTP/1.1 {code} Test\r\n{headers}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut reader = text.as_bytes();
            let head = http_head(&mut reader).unwrap();
            classify_reply(profile, head, &mut reader)
        };
        let media = "Content-Type: text/plain; charset=UTF-8";
        assert_eq!(reply(&profile, 200, body, media), CheckState::Matched);
        for bad in [
            body.replace("one.one.one.one", "portal.invalid"),
            format!("{body}h=one.one.one.one\n"),
            body.replace("https", "http"),
            "Login required".into(),
            "<html>ok</html>".into(),
            "x".repeat(8193),
        ] {
            assert_eq!(
                reply(&profile, 200, &bad, media),
                CheckState::ContentMismatch
            );
        }
        assert_eq!(
            reply(&profile, 200, body, "Content-Type: text/html"),
            CheckState::ContentMismatch
        );
        assert_eq!(
            reply(&profile, 200, body, "Location: /login"),
            CheckState::Redirect
        );
        profile.check_host = "probe.cloudflare.com".into();
        assert!(authorize(&mut profile).is_err());
        profile.check_digest = hash(b"ok");
        authorize(&mut profile).unwrap();
        assert_eq!(check_path(&profile), "/");
        assert_eq!(reply(&profile, 200, "ok", media), CheckState::Matched);
        assert_eq!(
            reply(&profile, 200, "unexpected", media),
            CheckState::ContentMismatch
        );
        profile.check_status = 204;
        authorize(&mut profile).unwrap();
        assert_eq!(reply(&profile, 204, "", media), CheckState::Matched);
        assert_eq!(
            reply(&profile, 204, "ok", media),
            CheckState::ContentMismatch
        );
        cloudflare(&mut profile, true);
        profile.check_addr = "1.0.0.1".into();
        assert!(authorize(&mut profile).is_err());
    }
    #[test]
    fn responses_without_network() {
        let mut data = &b"HTTP/1.1 302 Found\r\nLocation: https://redirect.invalid/\r\n\r\n"[..];
        let h = http_head(&mut data).unwrap();
        assert_eq!(classify_status(200, h.status), CheckState::Redirect);
        let mut data=&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntext\r\n3\r\n123\r\n0\r\n\r\n"[..];
        let h = http_head(&mut data).unwrap();
        assert_eq!(bounded_body(h, &mut data, 8192).unwrap(), b"text123");
        let mut data =
            &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nabcd"[..];
        assert!(http_head(&mut data).is_err());
        let mut data = &b"HTTP/1.1 200 OK\r\nContent-Length: 44\r\n\r\nabcd"[..];
        let h = http_head(&mut data).unwrap();
        assert!(bounded_body(h, &mut data, 8192).is_err());
        assert_ne!(classify_status(204, 200), CheckState::Matched);
    }
}
