//! L2 discovery with `ResolveIpNetEntry2` on the selected card only.
use super::api::{Mac, NetApi};
use super::rate::Slot;
use std::{io, net::Ipv4Addr, time::Duration};

/// Windows sends at most this many ARP requests per resolution
/// (`MAX_MULTICAST_SOLICIT`). The call returns as soon as one is answered.
pub const SOLICITS: u32 = 3;

/// Packets Windows may send for one resolution, relative to the call.
pub fn schedule(retransmit: Duration) -> Vec<Duration> {
    let step = retransmit.clamp(Duration::from_millis(100), Duration::from_secs(5));
    (0..SOLICITS).map(|i| step * i).collect()
}

/// One resolution. The operating system's own retransmissions are the
/// retries, so there is no second call: that would double the packets.
pub fn probe(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    luid: u64,
    source: Ipv4Addr,
    target: Ipv4Addr,
) -> Option<io::Result<Option<Mac>>> {
    slot.wait(&schedule(api.arp_retransmit(luid)))
        .then(|| api.resolve_arp(luid, source, target))
}

/// Locally administered (randomised) MAC: unusable for correlation.
pub fn is_random(mac: &Mac) -> bool {
    mac[0] & 0x02 != 0
}

/// VRRP virtual router MAC `00:00:5E:00:01:xx`.
pub fn is_vrrp(mac: &Mac) -> bool {
    mac[..5] == [0x00, 0x00, 0x5E, 0x00, 0x01]
}

pub fn format(mac: &Mac) -> String {
    mac.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_is_three_solicits_at_the_card_interval() {
        assert_eq!(
            schedule(Duration::from_secs(1)),
            [
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(2)
            ]
        );
        assert_eq!(schedule(Duration::ZERO)[1], Duration::from_millis(100));
    }

    #[test]
    fn mac_flags_and_format() {
        let vrrp = [0x00, 0x00, 0x5E, 0x00, 0x01, 0x07];
        assert!(is_vrrp(&vrrp) && !is_random(&vrrp));
        assert!(is_random(&[0x02, 0, 0, 0, 0, 1]));
        assert_eq!(format(&vrrp), "00:00:5E:00:01:07");
    }
}
