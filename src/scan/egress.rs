use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::api::{Hop, NetApi, TcpOutcome, UdpReply};
use super::probes::dns;
use super::rate::Slot;
use super::tcp;

pub const TCP_TARGETS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];
pub const PATH_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
pub const DNS_NAME: &str = "example.com";
pub const HOPS: u8 = 8;
const TCP_WAIT: Duration = Duration::from_secs(3);
const DNS_WAIT: Duration = Duration::from_secs(2);
const HOP_WAIT: Duration = Duration::from_secs(1);
const DNS_ID: u16 = 0x4e5a;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Egress {
    Open,
    Closed,
    DnsOnly,
    Unknown,
}

impl Egress {
    pub fn label(self) -> &'static str {
        match self {
            Egress::Open => "jest",
            Egress::Closed => "brak",
            Egress::DnsOnly => "tylko DNS",
            Egress::Unknown => "nieustalone",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub result: Egress,
    pub checks: Vec<String>,
}

impl Report {
    pub fn line(&self) -> String {
        format!("Wyjście: {}", self.result.label())
    }

    pub fn value(&self) -> String {
        format!("{} · {}", self.result.label(), self.checks.join(" · "))
    }
}

#[derive(Default)]
struct Seen {
    tcp: bool,
    dns: bool,
    reached: bool,
    unsure: bool,
}

pub struct Station<'a> {
    pub source: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub dns: &'a [IpAddr],
}

pub fn test(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    station: &Station<'_>,
    cancelled: &dyn Fn() -> bool,
) -> Report {
    test_with_progress(api, slot, station, cancelled, |_| {})
}

pub(super) fn test_with_progress(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    station: &Station<'_>,
    cancelled: &dyn Fn() -> bool,
    progress: impl Fn(&str),
) -> Report {
    let mut checks = Vec::new();
    let mut record = |check: String| {
        progress(&check);
        checks.push(check);
    };
    let mut seen = Seen::default();
    let source = IpAddr::V4(station.source);
    match station.gateway {
        Some(gw) => record(format!("trasa: brama {gw}")),
        None => record("trasa: brak bramy domyślnej".into()),
    }
    dns_check(
        api,
        slot,
        source,
        station.dns,
        cancelled,
        &mut seen,
        &mut record,
    );
    if station.gateway.is_some() {
        tcp_check(api, slot, source, cancelled, &mut seen, &mut record);
        path_check(api, slot, station.source, cancelled, &mut seen, &mut record);
    }
    if cancelled() {
        seen.unsure = true;
    }
    let result = if seen.tcp || seen.reached {
        Egress::Open
    } else if seen.dns {
        Egress::DnsOnly
    } else if seen.unsure {
        Egress::Unknown
    } else {
        Egress::Closed
    };
    Report { result, checks }
}

fn dns_check(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    servers: &[IpAddr],
    cancelled: &dyn Fn() -> bool,
    seen: &mut Seen,
    record: &mut dyn FnMut(String),
) {
    let Some(server) = servers.iter().find(|s| s.is_ipv4()).copied() else {
        record("DNS: brak serwera DNS na karcie".into());
        return;
    };
    if cancelled() || !slot.wait(&[Duration::ZERO]) {
        seen.unsure = true;
        return;
    }
    let request = dns::query(DNS_ID, 0x0100, DNS_NAME, dns::A, 1);
    let reply = api.udp_exchange(
        source,
        SocketAddr::new(server, 53),
        &request,
        DNS_WAIT,
        cancelled,
    );
    let text = match reply {
        Ok(UdpReply::Data(data)) => match dns::parse(&data) {
            Some(m) if m.id == DNS_ID && m.flags & 0x8000 != 0 => {
                let code = m.flags & 0x000f;
                if code == 0 && m.records.iter().any(|r| r.kind == dns::A) {
                    seen.dns = true;
                    format!("DNS: {server} rozwiązuje nazwy publiczne")
                } else {
                    format!("DNS: {server} odpowiada bez adresu (kod {code})")
                }
            }
            _ => {
                seen.unsure = true;
                format!("DNS: {server} odpowiedź nieczytelna")
            }
        },
        Ok(UdpReply::Unreachable) => format!("DNS: {server} port zamknięty"),
        Ok(UdpReply::Silent) => format!("DNS: {server} bez odpowiedzi"),
        Err(e) => {
            seen.unsure = true;
            format!("DNS: błąd {e}")
        }
    };
    record(text);
}

fn tcp_check(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    cancelled: &dyn Fn() -> bool,
    seen: &mut Seen,
    record: &mut dyn FnMut(String),
) {
    for ip in TCP_TARGETS {
        let Some(period) = slot.period() else {
            seen.unsure = true;
            return;
        };
        if cancelled() || !slot.wait(&tcp::connect_schedule(period)) {
            seen.unsure = true;
            return;
        }
        let target = SocketAddr::new(IpAddr::V4(ip), 443);
        let text = match api.tcp_connect(source, target, TCP_WAIT, cancelled) {
            Ok(TcpOutcome::Open(conn)) => {
                let _ = slot.wait(&tcp::CLOSE);
                conn.close();
                seen.tcp = true;
                format!("TCP 443 {ip}: połączenie")
            }
            Ok(TcpOutcome::Closed) => format!("TCP 443 {ip}: odrzucone"),
            Ok(TcpOutcome::Filtered) => format!("TCP 443 {ip}: bez odpowiedzi"),
            Err(e) => {
                seen.unsure = true;
                format!("TCP 443 {ip}: błąd {e}")
            }
        };
        record(text);
    }
}

fn path_check(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: Ipv4Addr,
    cancelled: &dyn Fn() -> bool,
    seen: &mut Seen,
    record: &mut dyn FnMut(String),
) {
    let mut routers = Vec::new();
    for ttl in 1..=HOPS {
        if cancelled() || !slot.wait(&[Duration::ZERO]) {
            seen.unsure = true;
            break;
        }
        match api.icmp_hop(source, PATH_TARGET, ttl, HOP_WAIT) {
            Ok(Hop::Router(r)) => routers.push(r.to_string()),
            Ok(Hop::Reached) => {
                seen.reached = true;
                break;
            }
            Ok(Hop::Silent) => routers.push("*".into()),
            Err(e) => {
                seen.unsure = true;
                record(format!("ICMP: błąd {e}"));
                return;
            }
        }
    }
    let path = if routers.is_empty() {
        String::from("-")
    } else {
        routers.join(" > ")
    };
    record(if seen.reached {
        format!("ICMP do {PATH_TARGET}: osiągnięty, trasa {path}")
    } else {
        format!("ICMP do {PATH_TARGET}: nie osiągnięty w {HOPS} skokach, trasa {path}")
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PortState;
    use crate::scan::fake::{FakeHost, FakeNet, Kind, Responder};
    use crate::scan::plan::Profile;
    use crate::scan::rate::SafetyLimits;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use uuid::Uuid;

    fn answer(found: bool) -> Responder {
        Responder::new(move |req| {
            let mut r = req.to_vec();
            r[2] |= 0x80;
            if found {
                r[7] = 1;
                r.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]);
            } else {
                r[3] |= 3;
            }
            Some(r)
        })
    }

    fn lab(dns: Option<bool>, web: bool, route: &[[u8; 4]]) -> FakeNet {
        let mut net = FakeNet::lab();
        if let Some(found) = dns {
            net.hosts
                .get_mut(&IpAddr::from([192, 0, 2, 1]))
                .unwrap()
                .udp
                .insert(53, answer(found));
        }
        if web {
            for ip in TCP_TARGETS {
                let mut h = FakeHost::default();
                h.ports.insert(443, PortState::Open);
                net.hosts.insert(IpAddr::V4(ip), h);
            }
        }
        net.route = route.iter().map(|r| Ipv4Addr::from(*r)).collect();
        net
    }

    fn run(net: &FakeNet, gateway: bool) -> Report {
        let limits = SafetyLimits::new(Profile::OtSafe, Arc::new(AtomicBool::new(false)));
        let slot = limits.try_acquire(Uuid::new_v4()).unwrap();
        let dns = [IpAddr::from([192, 0, 2, 1])];
        let station = Station {
            source: Ipv4Addr::new(192, 0, 2, 50),
            gateway: gateway.then_some(Ipv4Addr::new(192, 0, 2, 1)),
            dns: &dns,
        };
        test(net, &slot, &station, &|| false)
    }

    #[test]
    fn open_egress_is_found_by_tcp_and_the_path() {
        let net = lab(Some(true), true, &[[192, 0, 2, 1], [198, 51, 100, 1]]);
        let r = run(&net, true);
        assert_eq!(r.result, Egress::Open, "{:?}", r.checks);
        assert_eq!(r.line(), "Wyjście: jest");
        assert!(
            r.checks
                .iter()
                .any(|c| c.contains("192.0.2.1 > 198.51.100.1"))
        );
        let packets = net.packets();
        assert!(packets.iter().filter(|p| p.kind == Kind::Icmp).count() <= usize::from(HOPS));
        assert!(
            packets
                .iter()
                .all(|p| p.port == 0 || [53, 443].contains(&p.port))
        );
    }

    #[test]
    fn only_dns_when_tcp_and_icmp_stay_inside() {
        let r = run(&lab(Some(true), false, &[[192, 0, 2, 1]]), true);
        assert_eq!(r.result, Egress::DnsOnly, "{:?}", r.checks);
    }

    #[test]
    fn closed_when_nothing_leaves_the_port() {
        let r = run(&lab(Some(false), false, &[]), true);
        assert_eq!(r.result, Egress::Closed, "{:?}", r.checks);
        assert!(r.checks.iter().any(|c| c.contains("bez adresu (kod 3)")));
    }

    #[test]
    fn no_gateway_sends_only_the_dns_question() {
        let net = lab(None, true, &[]);
        let r = run(&net, false);
        assert_eq!(r.result, Egress::Closed, "{:?}", r.checks);
        assert!(r.checks[0].contains("brak bramy"));
        assert!(net.packets().iter().all(|p| p.port == 53));
    }
}
