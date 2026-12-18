use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::api::{Hop, NetApi, TcpOutcome, UdpReply};
use super::probes::dns;
use super::rate::Slot;
use super::tcp;

pub const TCP_TARGETS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];
pub const PATH_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
pub const DNS_NAME: &str = "example.com";
/// Serwer OpenDNS odpowiada na „myip.opendns.com” adresem, z którego przyszło pytanie.
pub const MYIP_SERVER: Ipv4Addr = Ipv4Addr::new(208, 67, 222, 222);
pub const MYIP_NAME: &str = "myip.opendns.com";
/// Akamai odpowiada na „whoami.akamai.net” adresem resolvera, który pyta w Internecie.
pub const WHOAMI_NAME: &str = "whoami.akamai.net";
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
    /// Publiczny adres, z którego ruch wychodzi do Internetu (jeśli ustalony).
    pub public: Option<String>,
}

impl Report {
    pub fn line(&self) -> String {
        match &self.public {
            Some(ip) => format!("Wyjście: {} · publiczny adres {ip}", self.result.label()),
            None => format!("Wyjście: {}", self.result.label()),
        }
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
    let mut checks_api = Checks {
        api,
        slot,
        source,
        cancelled,
        seen: &mut seen,
        record: &mut record,
    };
    let resolver = station.dns.iter().copied().find(IpAddr::is_ipv4);
    let mut public = None;
    if let Some(server) = resolver {
        checks_api.dns(server, DNS_NAME);
        // Adres, z którego resolver tej sieci wychodzi do Internetu.
        if let Some(ip) = checks_api.dns(server, WHOAMI_NAME).first() {
            (checks_api.record)(format!(
                "DNS wychodzi do Internetu z adresu {ip} (resolver {server})"
            ));
            public = Some(format!("{ip} (DNS)"));
        }
    } else {
        (checks_api.record)("DNS: brak serwera DNS na karcie".into());
    }
    if station.gateway.is_none() {
        for ip in TCP_TARGETS {
            (checks_api.record)(format!(
                "TCP {ip}:443 i DNS {ip}:53: pominięto, brak bramy domyślnej"
            ));
        }
    }
    if station.gateway.is_some() {
        // Publiczny adres tej stacji: OpenDNS odsyła adres nadawcy pytania.
        if let Some(ip) = checks_api.dns(IpAddr::V4(MYIP_SERVER), MYIP_NAME).first() {
            (checks_api.record)(format!("Publiczny adres wyjścia: {ip}"));
            public = Some(ip.to_string());
        }
        for ip in TCP_TARGETS {
            checks_api.tcp(ip, "");
        }
        for ip in TCP_TARGETS {
            checks_api.dns(IpAddr::V4(ip), DNS_NAME);
        }
        for host in ["one.one.one.one", "dns.quad9.net"] {
            let ips = resolver
                .map(|server| checks_api.dns(server, host))
                .unwrap_or_default();
            if ips.is_empty() {
                (checks_api.record)(format!(
                    "TCP 443 {host}: pominięto, brak publicznego adresu IPv4"
                ));
            }
            for ip in ips {
                checks_api.tcp(ip, host);
            }
        }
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
    Report {
        result,
        checks,
        public,
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a != 0
        && a < 224
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            (a, b, c),
            (100, 64..=127, _) | (198, 18..=19, _) | (192, 0, 0) | (192, 88, 99)
        )
}

struct Checks<'a, 'b> {
    api: &'a dyn NetApi,
    slot: &'a Slot<'b>,
    source: IpAddr,
    cancelled: &'a dyn Fn() -> bool,
    seen: &'a mut Seen,
    record: &'a mut dyn FnMut(String),
}

impl Checks<'_, '_> {
    fn dns(&mut self, server: IpAddr, host: &str) -> Vec<Ipv4Addr> {
        if (self.cancelled)() || !self.slot.wait(&[Duration::ZERO]) {
            self.seen.unsure = true;
            return vec![];
        }
        let request = dns::query(DNS_ID, 0x0100, host, dns::A, 1);
        let start = Instant::now();
        let reply = self.api.udp_exchange(
            self.source,
            SocketAddr::new(server, 53),
            &request,
            DNS_WAIT,
            self.cancelled,
        );
        let mut ips = Vec::new();
        let text = match reply {
            Ok(UdpReply::Data(data)) => match dns::parse(&data) {
                Some(m)
                    if m.id == DNS_ID
                        && m.flags & 0x8000 != 0
                        && dns::name(&data, 12)
                            .is_some_and(|(name, _)| name.eq_ignore_ascii_case(host)) =>
                {
                    let code = m.flags & 15;
                    if code == 0 {
                        let count = usize::from(u16::from_be_bytes([data[6], data[7]]));
                        for item in m
                            .records
                            .iter()
                            .take(count)
                            .filter(|r| r.kind == dns::A && r.name.eq_ignore_ascii_case(host))
                        {
                            if let Ok(bytes) = <[u8; 4]>::try_from(item.data) {
                                let ip = Ipv4Addr::from(bytes);
                                if public_v4(ip) && !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                        }
                    }
                    if ips.is_empty() {
                        format!("odpowiada bez adresu (kod {code})")
                    } else {
                        self.seen.dns = true;
                        ips.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                }
                _ => {
                    self.seen.unsure = true;
                    "odpowiedź nieczytelna".into()
                }
            },
            Ok(UdpReply::Unreachable) => "port zamknięty".into(),
            Ok(UdpReply::Silent) => "bez odpowiedzi".into(),
            Err(e) => {
                self.seen.unsure = true;
                format!("błąd {e}")
            }
        };
        (self.record)(format!(
            "DNS {server}:53 {host}: {text} ({} ms)",
            start.elapsed().as_millis()
        ));
        ips
    }
    fn tcp(&mut self, ip: Ipv4Addr, name: &str) {
        let Some(period) = self.slot.period() else {
            self.seen.unsure = true;
            return;
        };
        if (self.cancelled)() || !self.slot.wait(&tcp::connect_schedule(period)) {
            self.seen.unsure = true;
            return;
        }
        let target = SocketAddr::new(IpAddr::V4(ip), 443);
        let start = Instant::now();
        let outcome = self
            .api
            .tcp_connect(self.source, target, TCP_WAIT, self.cancelled);
        let elapsed = start.elapsed().as_millis();
        let text = match outcome {
            Ok(TcpOutcome::Open(conn)) => {
                let _ = self.slot.wait(&tcp::CLOSE);
                conn.close();
                self.seen.tcp = true;
                "połączono".into()
            }
            Ok(TcpOutcome::Closed) => "odrzucone".into(),
            Ok(TcpOutcome::Filtered) => "bez odpowiedzi".into(),
            Err(e) => {
                self.seen.unsure = true;
                format!("błąd {e}")
            }
        };
        let via = if name.is_empty() {
            String::new()
        } else {
            format!(" ({name})")
        };
        (self.record)(format!("TCP {target}{via}: {text} ({elapsed} ms)"));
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
    let start = Instant::now();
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
    let path = format!("{path} ({} ms)", start.elapsed().as_millis());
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
        // Resolver laboratorium odpowiada na każde pytanie, także „whoami”.
        assert_eq!(
            r.line(),
            "Wyjście: jest · publiczny adres 93.184.215.14 (DNS)"
        );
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
    fn public_exit_address_comes_from_opendns() {
        let mut net = lab(Some(false), true, &[]);
        let mut opendns = FakeHost::default();
        opendns.udp.insert(53, answer(true));
        net.hosts.insert(IpAddr::V4(MYIP_SERVER), opendns);
        let r = run(&net, true);
        assert_eq!(r.line(), "Wyjście: jest · publiczny adres 93.184.215.14");
        assert!(
            r.checks
                .iter()
                .any(|c| c == "Publiczny adres wyjścia: 93.184.215.14")
        );
    }

    #[test]
    fn without_a_gateway_the_public_address_is_not_asked() {
        let mut net = lab(Some(false), false, &[]);
        let mut opendns = FakeHost::default();
        opendns.udp.insert(53, answer(true));
        net.hosts.insert(IpAddr::V4(MYIP_SERVER), opendns);
        let r = run(&net, false);
        assert_eq!(r.public, None);
        assert!(
            net.packets()
                .iter()
                .all(|p| p.target != IpAddr::V4(MYIP_SERVER))
        );
        assert!(r.checks.iter().any(|c| c.contains("brak bramy domyślnej")));
    }

    #[test]
    fn distinct_egress_results_are_timed() {
        let mut net = lab(Some(true), true, &[]);
        net.hosts.remove(&IpAddr::V4(TCP_TARGETS[1]));
        net.hosts
            .get_mut(&IpAddr::V4(TCP_TARGETS[0]))
            .unwrap()
            .udp
            .insert(53, answer(true));
        let r = run(&net, true);
        assert_eq!(r.result, Egress::Open);
        for prefix in [
            "TCP 1.1.1.1:443: połączono",
            "TCP 9.9.9.9:443",
            "DNS 1.1.1.1:53",
            "DNS 9.9.9.9:53",
            "(one.one.one.one)",
            "(dns.quad9.net)",
        ] {
            assert!(
                r.checks
                    .iter()
                    .any(|line| line.contains(prefix) && line.ends_with(" ms)")),
                "{:?}",
                r.checks
            );
        }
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
