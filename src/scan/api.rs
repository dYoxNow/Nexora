//! The only door from the scan engine to the network. The Windows
//! implementation lives in `crate::system` (the one place with `unsafe`);
//! tests and the offline stub use [`super::fake::FakeNet`].
//!
//! Each method sends at most the packets listed in its `*_SCHEDULE` doc, and
//! the runner books exactly that schedule with the rate limiter first.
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

/// An established connection. Step 4 only closes it; identification probes
/// extend this trait with bounded reads and writes.
pub trait TcpSession: Send {
    /// Abortive close: exactly one RST (`SO_LINGER` 0).
    fn close(self: Box<Self>);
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

    /// `false` once the card is down or gone, e.g. cable unplugged.
    fn link_up(&self, luid: u64) -> bool;
}
