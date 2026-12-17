//! The only door from the scan engine to the network. The Windows
//! implementation lives in `crate::system` (the one place with `unsafe`);
//! tests and the offline stub use [`super::fake::FakeNet`].
//!
//! Each method sends at most the packets its caller booked with the rate
//! limiter first.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

pub type Mac = [u8; 6];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EchoReply {
    pub ttl: u8,
    pub rtt_ms: u32,
}

/// The result of one TCP connect attempt.
pub enum TcpOutcome {
    /// Handshake completed. The session must be closed through [`TcpSession`].
    Open(Box<dyn TcpSession>),
    /// The host answered with RST.
    Closed,
    /// No answer before the timeout, or an ICMP error.
    Filtered,
}

impl std::fmt::Debug for TcpOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Open(_) => "Open",
            Self::Closed => "Closed",
            Self::Filtered => "Filtered",
        })
    }
}

/// An established connection with bounded reads and writes.
pub trait TcpSession: Send {
    /// Write all of `data` (one segment for the short requests used here).
    fn send(&mut self, data: &[u8]) -> io::Result<()>;

    /// Wait up to `timeout` for data. `Ok(Some(0))` is an orderly close by
    /// the peer, `Ok(None)` is silence.
    fn recv(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Option<usize>>;

    /// Abortive close: exactly one RST (`SO_LINGER` 0).
    fn close(self: Box<Self>);
}

/// The answer to one UDP datagram.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpReply {
    Data(Vec<u8>),
    /// ICMP port unreachable (Windows reports `WSAECONNRESET`).
    Unreachable,
    /// Nothing before the timeout: open or filtered.
    Silent,
}

/// One hop of an ICMP path probe with a limited TTL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hop {
    /// A router answered "TTL exceeded".
    Router(Ipv4Addr),
    /// The target itself answered.
    Reached,
    Silent,
}

pub trait NetApi: Send + Sync {
    /// Retransmission interval of neighbour solicitations on the card.
    /// Windows sends up to three ARP requests at this spacing per resolution.
    fn arp_retransmit(&self, luid: u64) -> Duration;

    /// Resolve `target` on the card `luid` from `source` (ARP). `Ok(None)`
    /// means no reply. Windows may block for three retransmit intervals.
    fn resolve_arp(&self, luid: u64, source: Ipv4Addr, target: Ipv4Addr)
    -> io::Result<Option<Mac>>;

    /// One ICMP echo request from `source`. `Ok(None)` means no reply.
    fn icmp_echo(
        &self,
        source: Ipv4Addr,
        target: Ipv4Addr,
        timeout: Duration,
    ) -> io::Result<Option<EchoReply>>;

    /// Non-blocking connect bound to `source`, polled in short steps so
    /// `cancelled()` aborts it (closing a half-open socket sends nothing).
    fn tcp_connect(
        &self,
        source: IpAddr,
        target: SocketAddr,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<TcpOutcome>;

    /// One datagram from `source` to `target`, then wait for one reply.
    fn udp_exchange(
        &self,
        source: IpAddr,
        target: SocketAddr,
        payload: &[u8],
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<UdpReply>;

    /// One datagram to a link-local multicast `group` (TTL 1) through the
    /// card's address, then collect unicast replies for `window`.
    fn udp_discover(
        &self,
        source: Ipv4Addr,
        group: SocketAddr,
        payload: &[u8],
        window: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>>;

    /// One ICMP echo with the given TTL, for the egress path test.
    fn icmp_hop(
        &self,
        source: Ipv4Addr,
        target: Ipv4Addr,
        ttl: u8,
        timeout: Duration,
    ) -> io::Result<Hop>;

    /// `false` once the card is down or gone, e.g. cable unplugged.
    fn link_up(&self, luid: u64) -> bool;
}
