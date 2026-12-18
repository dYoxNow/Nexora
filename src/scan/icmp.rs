use super::api::{EchoReply, NetApi};
use super::rate::Slot;
use std::{io, net::Ipv4Addr, time::Duration};

pub const TIMEOUT: Duration = Duration::from_secs(1);

pub const SCHEDULE: [Duration; 1] = [Duration::ZERO];

/// Tyle pingów na adres, jak zapytań ARP w sieci lokalnej. Pierwszy ping
/// często ginie, gdy router po drugiej stronie VPN dopiero ustala MAC hosta
/// albo ogranicza ICMP.
pub const ATTEMPTS: u32 = 3;

pub fn probe(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: Ipv4Addr,
    target: Ipv4Addr,
) -> Option<io::Result<Option<EchoReply>>> {
    for attempt in 1..=ATTEMPTS {
        if !slot.wait(&SCHEDULE) {
            return None;
        }
        match api.icmp_echo(source, target, TIMEOUT) {
            Ok(None) if attempt < ATTEMPTS => continue,
            other => return Some(other),
        }
    }
    Some(Ok(None))
}
