use super::api::{EchoReply, NetApi};
use super::rate::Slot;
use std::{io, net::Ipv4Addr, time::Duration};

pub const TIMEOUT: Duration = Duration::from_secs(1);

pub const SCHEDULE: [Duration; 1] = [Duration::ZERO];

pub fn probe(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: Ipv4Addr,
    target: Ipv4Addr,
) -> Option<io::Result<Option<EchoReply>>> {
    slot.wait(&SCHEDULE)
        .then(|| api.icmp_echo(source, target, TIMEOUT))
}
