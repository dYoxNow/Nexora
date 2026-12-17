use super::*;
use crate::model::Scan;
use crate::scan::events::Recorder;
use crate::scan::fake::{FakeHost, FakeNet, Kind, Packet};
use std::time::Instant;

fn card() -> Adapter {
    Adapter {
        guid: "LAB-GUID".into(),
        luid: 7,
        status: 1,
        addresses_ok: true,
        ips: vec!["192.0.2.9/24".into()],
        gateways: vec!["192.0.2.1".into()],
        ..Adapter::default()
    }
}

fn plan(profile: Profile, ranges: &[&str], ports: &[u16]) -> ScanPlan {
    ScanPlan {
        profile,
        ranges: ranges.iter().map(|r| r.to_string()).collect(),
        tcp_ports: ports.to_vec(),
        ..ScanPlan::from_adapter(&card())
    }
}

struct Run {
    status: ScanStatus,
    events: Vec<ScanEvent>,
    net: Arc<FakeNet>,
}

fn run_with(net: FakeNet, plan: &ScanPlan, card: &Adapter, stop_after: Option<Duration>) -> Run {
    let net = Arc::new(net);
    let handle = start(net.clone(), plan, card, &Ipv6Evidence::default()).unwrap();
    let begun = Instant::now();
    let mut events = Vec::new();
    loop {
        if stop_after.is_some_and(|d| begun.elapsed() >= d) {
            handle.stop();
        }
        match handle.events.recv_timeout(Duration::from_millis(20)) {
            Ok(event) => {
                let last = matches!(event, ScanEvent::Finished { .. });
                events.push(event);
                if last {
                    break;
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
        assert!(begun.elapsed() < Duration::from_secs(60), "scan hangs");
    }
    Run {
        status: handle.join(),
        events,
        net,
    }
}

fn run(net: FakeNet, plan: &ScanPlan) -> Run {
    run_with(net, plan, &card(), None)
}

fn record(events: &[ScanEvent]) -> Scan {
    let mut recorder = Recorder::new(Scan::new(0, ScanStatus::Interrupted));
    events.iter().for_each(|e| recorder.push(e));
    recorder.finish().0
}

fn up(events: &[ScanEvent]) -> Vec<(IpAddr, Source)> {
    let mut out: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::HostUp { ip, via, .. } => Some((*ip, *via)),
            _ => None,
        })
        .collect();
    out.sort_by_key(|(ip, _)| *ip);
    out
}

fn open_ports(events: &[ScanEvent]) -> Vec<SocketAddr> {
    let mut out: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Port {
                target,
                state: PortState::Open,
                ..
            } => Some(*target),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

fn warnings(events: &[ScanEvent]) -> Vec<Warning> {
    events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Warning { warning, .. } => Some(warning.clone()),
            _ => None,
        })
        .collect()
}

/// Largest number of packets in any one-second window.
fn peak(packets: &[Packet]) -> usize {
    let times: Vec<Instant> = packets.iter().map(|p| p.at).collect();
    (0..times.len())
        .map(|i| {
            times[i..]
                .iter()
                .take_while(|t| t.duration_since(times[i]) < Duration::from_secs(1))
                .count()
        })
        .max()
        .unwrap_or(0)
}

fn ip(v: [u8; 4]) -> IpAddr {
    IpAddr::from(v)
}

#[test]
fn finds_lab_hosts_on_link_and_behind_the_gateway() {
    let p = plan(
        Profile::ItStandard,
        &["192.0.2.1-192.0.2.40", "198.51.100.20-198.51.100.21"],
        &[22, 80, 102, 502, 554],
    );
    let r = run(FakeNet::lab(), &p);
    assert_eq!(r.status, ScanStatus::Complete);
    assert_eq!(
        up(&r.events),
        [
            (ip([192, 0, 2, 1]), Source::Arp),
            (ip([192, 0, 2, 2]), Source::Arp),
            (ip([192, 0, 2, 10]), Source::Arp),
            (ip([192, 0, 2, 20]), Source::Arp),
            (ip([192, 0, 2, 30]), Source::Arp),
            (ip([198, 51, 100, 20]), Source::Icmp),
        ]
    );
    let open = open_ports(&r.events);
    for (host, port) in [
        ([192, 0, 2, 10], 502),
        ([192, 0, 2, 10], 102),
        ([198, 51, 100, 20], 502),
    ] {
        assert!(
            open.contains(&SocketAddr::new(ip(host), port)),
            "{host:?}:{port}"
        );
    }
    assert_eq!(open.len(), 9);
    // TCP only to live hosts.
    let live: Vec<IpAddr> = up(&r.events).into_iter().map(|(a, _)| a).collect();
    assert!(
        r.net
            .packets()
            .iter()
            .filter(|p| p.kind == Kind::Syn)
            .all(|p| live.contains(&p.target))
    );
    // ICMP only off-link; the gateway was resolved first.
    let icmp: Vec<_> = r
        .net
        .packets()
        .into_iter()
        .filter(|p| p.kind == Kind::Icmp)
        .collect();
    assert!(
        icmp.iter()
            .all(|p| matches!(p.target, IpAddr::V4(v) if v.octets()[0] == 198))
    );
    assert_eq!(icmp.len(), 2);

    let scan = record(&r.events);
    assert_eq!(scan.status, ScanStatus::Complete);
    assert!(
        scan.observations
            .iter()
            .any(|o| o.value == "00:1B:1B:00:00:0A")
    );
    assert_eq!(
        scan.services
            .iter()
            .filter(|s| s.state == PortState::Open)
            .count(),
        9
    );
    let summary = r.events.first().unwrap();
    assert!(matches!(summary, ScanEvent::Started { targets: 41, .. }));
}

#[test]
fn ot_safe_stays_within_20_packets_per_second_and_one_connection_per_host() {
    let p = plan(Profile::OtSafe, &["192.0.2.1-192.0.2.12"], &[80, 102, 502]);
    let r = run(FakeNet::lab(), &p);
    assert_eq!(r.status, ScanStatus::Complete);
    let packets = r.net.packets();
    assert!(packets.len() > 40, "{}", packets.len());
    assert!(peak(&packets) <= 20, "peak {}", peak(&packets));
    assert!(
        r.net.max_active().values().all(|n| *n <= 1),
        "{:?}",
        r.net.max_active()
    );
    // Without OT probes nothing but connect and abort reaches 102 or 502.
    assert!(packets.iter().all(|p| p.payload.is_empty()));
    assert!(
        packets
            .iter()
            .filter(|p| [102, 502].contains(&p.port))
            .all(|p| matches!(p.kind, Kind::Syn | Kind::Ack | Kind::Rst))
    );
}

#[test]
fn it_standard_stays_within_its_limits() {
    let mut net = FakeNet::lab();
    net.latency = Duration::from_millis(5);
    let ports: Vec<u16> = (1..=40).collect();
    let p = plan(Profile::ItStandard, &["192.0.2.1-192.0.2.40"], &ports);
    let r = run(net, &p);
    let packets = r.net.packets();
    assert!(peak(&packets) <= 200, "peak {}", peak(&packets));
    assert!(r.net.max_active().values().all(|n| *n <= 4));
    assert!(r.net.max_active().values().any(|n| *n > 1));
}

#[test]
fn stop_ends_sending_within_one_second_and_keeps_partial_results() {
    let p = plan(Profile::OtSafe, &["192.0.2.0/24"], &[80]);
    let stop = Duration::from_millis(400);
    let begun = Instant::now();
    let r = run_with(FakeNet::lab(), &p, &card(), Some(stop));
    assert_eq!(r.status, ScanStatus::Stopped);
    let last = r.net.packets().last().unwrap().at;
    assert!(last <= begun + stop + Duration::from_secs(1));
    assert!(matches!(
        r.events.last(),
        Some(ScanEvent::Finished {
            status: ScanStatus::Stopped,
            ..
        })
    ));
    assert!(!up(&r.events).is_empty());
    assert_eq!(record(&r.events).status, ScanStatus::Stopped);
}

#[test]
fn unplugged_cable_interrupts_without_switching_cards() {
    let mut net = FakeNet::lab();
    net.unplug_after = Some(3);
    let p = plan(Profile::ItStandard, &["192.0.2.1-192.0.2.200"], &[80]);
    let r = run(net, &p);
    assert_eq!(r.status, ScanStatus::Interrupted);
    assert!(r.net.packets().len() < 200 * 3);
}

#[test]
fn proxy_arp_is_flagged_and_hosts_are_not_merged() {
    let mut net = FakeNet::default();
    for last in 1..=7 {
        net = net.with(
            [192, 0, 2, last],
            FakeHost {
                mac: Some([0, 0x0C, 0x29, 0, 0, 1]),
                ..FakeHost::default()
            },
        );
    }
    let r = run(
        net,
        &plan(Profile::ItStandard, &["192.0.2.1-192.0.2.7"], &[80]),
    );
    assert_eq!(up(&r.events).len(), 7);
    assert!(warnings(&r.events).contains(&Warning::ProxyArp {
        mac: [0, 0x0C, 0x29, 0, 0, 1],
        addresses: 7
    }));
}

#[test]
fn silent_hosts_get_tcp_only_with_assume_up() {
    let silent = FakeHost {
        mac: None,
        ports: [(502, PortState::Open)].into(),
        ..FakeHost::default()
    };
    let target = SocketAddr::new(ip([192, 0, 2, 50]), 502);
    let mut p = plan(Profile::ItStandard, &["192.0.2.50-192.0.2.51"], &[502]);
    let r = run(FakeNet::default().with([192, 0, 2, 50], silent.clone()), &p);
    assert!(r.net.packets().iter().all(|p| p.kind == Kind::Arp));
    assert!(open_ports(&r.events).is_empty());
    p.assume_up = true;
    let r = run(FakeNet::default().with([192, 0, 2, 50], silent), &p);
    assert_eq!(open_ports(&r.events), [target]);
    let scan = record(&r.events);
    // .51 stayed silent: no host invented for it.
    assert_eq!(
        scan.observations
            .iter()
            .map(|o| o.value.as_str())
            .collect::<Vec<_>>(),
        ["192.0.2.50"]
    );
}

#[test]
fn off_link_without_gateway_sends_nothing() {
    let mut isolated = card();
    isolated.gateways.clear();
    let p = ScanPlan {
        ranges: vec!["198.51.100.20-198.51.100.21".into()],
        profile: Profile::ItStandard,
        ..ScanPlan::from_adapter(&isolated)
    };
    let r = run_with(FakeNet::lab(), &p, &isolated, None);
    assert!(r.net.packets().is_empty());
    assert!(warnings(&r.events).contains(&Warning::NoRoute));
    assert_eq!(r.status, ScanStatus::Complete);
}

#[test]
fn tarpit_stops_after_200_open_ports() {
    let host = FakeHost {
        mac: Some([0, 1, 2, 3, 4, 5]),
        ports: (1..=230).map(|p| (p, PortState::Open)).collect(),
        ..FakeHost::default()
    };
    let ports: Vec<u16> = (1..=230).collect();
    let mut net = FakeNet::default().with([192, 0, 2, 77], host);
    net.latency = Duration::ZERO;
    let r = run(
        net,
        &plan(Profile::ItStandard, &["192.0.2.77-192.0.2.78"], &ports),
    );
    let open = open_ports(&r.events).len();
    assert!((200..204).contains(&open), "{open}");
    assert!(warnings(&r.events).contains(&Warning::Tarpit));
}

#[test]
fn passive_profile_sends_nothing() {
    let mut p = plan(Profile::PassiveOnly, &["192.0.2.0/24"], &[]);
    p.ranges.clear();
    let r = run(FakeNet::lab(), &p);
    assert_eq!(r.status, ScanStatus::Complete);
    assert!(r.net.packets().is_empty());
}

#[test]
fn invalid_plan_is_rejected_before_any_packet() {
    let net = Arc::new(FakeNet::lab());
    let p = plan(Profile::OtSafe, &["192.0.0.0/21"], &[80]);
    assert!(start(net.clone(), &p, &card(), &Ipv6Evidence::default()).is_err());
    assert!(net.packets().is_empty());
}
