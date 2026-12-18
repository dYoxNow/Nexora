use super::{ANSWER, Exchange, Found, PAGE, Target, clean, header};
use crate::model::ObservationKey;
use regex::bytes::Regex;
use std::sync::LazyLock;

fn host(t: &Target) -> String {
    match t.ip {
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        v4 => v4.to_string(),
    }
}

pub fn get(t: &Target) -> Vec<u8> {
    format!(
        "GET / HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: NexoraScan\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host(t),
        t.port
    )
    .into_bytes()
}

fn page_done(b: &[u8]) -> bool {
    if b.len() >= PAGE {
        return true;
    }
    let Some(end) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&b[..end]);
    match header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        Some(n) => b.len() >= end + 4 + n.min(PAGE),
        None => b.windows(7).any(|w| w.eq_ignore_ascii_case(b"</title")),
    }
}

pub fn fetch(x: &mut dyn Exchange, t: &Target) -> Vec<u8> {
    let mut page = x.ask(&get(t), ANSWER, &page_done);
    page.truncate(PAGE);
    page
}

static TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.{0,200}?)</title").unwrap());

pub fn summary(page: &[u8]) -> Option<(String, Vec<(ObservationKey, String)>)> {
    if !page.starts_with(b"HTTP/1.") {
        return None;
    }
    let end = page
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(page.len());
    let head = String::from_utf8_lossy(&page[..end]);
    let status = head.lines().next().unwrap_or_default();
    let code = status.split_whitespace().nth(1).unwrap_or_default();
    let mut parts = vec![format!("HTTP {code}")];
    let fields = Vec::new();
    if let Some(server) = header(&head, "server") {
        parts.push(clean(server));
    }
    if let Some(realm) = header(&head, "www-authenticate")
        .and_then(|v| v.split("realm=").nth(1))
        .map(|v| {
            // Tylko nazwa obszaru, bez dalszych parametrów (nonce, qop…).
            let v = v.trim();
            let value = match v.strip_prefix('"') {
                Some(rest) => rest.split('"').next().unwrap_or_default(),
                None => v.split(',').next().unwrap_or_default(),
            };
            clean(value)
        })
    {
        parts.push(format!("logowanie \"{realm}\""));
    }
    if let Some(title) = TITLE
        .captures(page)
        .map(|c| clean(&String::from_utf8_lossy(&c[1])))
        .filter(|t| !t.is_empty())
    {
        parts.push(format!("\"{title}\""));
    }
    Some((parts.join(" · "), fields))
}

fn head_done(b: &[u8]) -> bool {
    b.len() >= PAGE || b.windows(4).any(|w| w == b"\r\n\r\n")
}

pub fn rtsp(x: &mut dyn Exchange, t: &Target) -> Option<Found> {
    let request = format!(
        "OPTIONS rtsp://{}:{}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NexoraScan\r\n\r\n",
        host(t),
        t.port
    );
    let reply = x.ask(request.as_bytes(), ANSWER, &head_done);
    if !reply.starts_with(b"RTSP/1.0 ") {
        return None;
    }
    let head = String::from_utf8_lossy(&reply);
    let code = head.split_whitespace().nth(1).unwrap_or_default();
    let mut found = Found::new("rtsp", format!("RTSP {code}"));
    if let Some(server) = header(&head, "server") {
        found.detail = format!("{} · {}", found.detail, clean(server));
    }
    Some(found)
}

pub fn sip(x: &mut dyn Exchange, t: &Target) -> Option<Found> {
    let request = format!(
        "OPTIONS sip:nexora@{ip} SIP/2.0\r\nVia: SIP/2.0/TCP {src};branch=z9hG4bK-nexora\r\nMax-Forwards: 0\r\nTo: <sip:nexora@{ip}>\r\nFrom: <sip:nexora@{src}>;tag=nexora\r\nCall-ID: nexora@{src}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
        ip = host(t),
        src = t.source
    );
    let reply = x.ask(request.as_bytes(), ANSWER, &head_done);
    if !reply.starts_with(b"SIP/2.0 ") {
        return None;
    }
    let head = String::from_utf8_lossy(&reply);
    let code = head.split_whitespace().nth(1).unwrap_or_default();
    let agent = header(&head, "server").or_else(|| header(&head, "user-agent"));
    let mut found = Found::new("sip", format!("SIP {code}"));
    if let Some(agent) = agent {
        found.detail = format!("{} · {}", found.detail, clean(agent));
    }
    Some(found)
}
