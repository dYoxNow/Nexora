//! Windows implementation of the scan engine's `NetApi`. No administrator
//! rights, no driver, no raw sockets: IP Helper for ARP and ICMP, Winsock
//! (through `socket2`) for TCP connect. Every call is bound to the card
//! selected for the scan.
use crate::scan::api::{EchoReply, Mac, NetApi, TcpOutcome, TcpSession};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6},
    os::windows::io::AsRawSocket,
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BAD_NET_NAME, ERROR_GEN_FAILURE, INVALID_HANDLE_VALUE,
    },
    NetworkManagement::{
        IpHelper::{
            GetIfEntry2, GetIpInterfaceEntry, ICMP_ECHO_REPLY, IP_SUCCESS, IcmpCloseHandle,
            IcmpCreateFile, IcmpSendEcho2Ex, InitializeIpInterfaceEntry, MIB_IF_ROW2,
            MIB_IPINTERFACE_ROW, MIB_IPNET_ROW2, ResolveIpNetEntry2, SendARP,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, NlnsIncomplete, NlnsUnreachable, POLLERR, POLLHUP, POLLWRNORM,
        SOCKADDR_IN, SOCKADDR_INET, WSAPOLLFD, WSAPoll,
    },
};

/// Cancellation and the link are checked at least this often while a
/// connect is pending.
const POLL_STEP: Duration = Duration::from_millis(50);
const WSAECONNREFUSED: i32 = 10061;
const WSAEWOULDBLOCK: i32 = 10035;
/// The same 32 bytes as Windows `ping`.
const ECHO_DATA: &[u8; 32] = b"abcdefghijklmnopqrstuvwabcdefghi";

#[derive(Default)]
pub struct WindowsNet;

fn v4(ip: Ipv4Addr) -> u32 {
    // IPAddr is in network byte order.
    u32::from_ne_bytes(ip.octets())
}

fn sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 { S_addr: v4(ip) },
            },
            sin_zero: [0; 8],
        },
    }
}

fn mac(bytes: &[u8]) -> Option<Mac> {
    let mac: Mac = bytes.get(..6)?.try_into().ok()?;
    (mac != [0; 6]).then_some(mac)
}

impl WindowsNet {
    /// Fallback when the stack refuses `ResolveIpNetEntry2` to this user.
    fn send_arp(&self, source: Ipv4Addr, target: Ipv4Addr) -> io::Result<Option<Mac>> {
        let mut buffer = [0u8; 8];
        let mut len = buffer.len() as u32;
        // SAFETY: the buffer outlives the call and `len` holds its size.
        let rc = unsafe { SendARP(v4(target), v4(source), buffer.as_mut_ptr().cast(), &mut len) };
        match rc {
            0 if len == 6 => Ok(mac(&buffer)),
            0 | ERROR_BAD_NET_NAME | ERROR_GEN_FAILURE => Ok(None),
            rc => Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }
}

struct Connection(Socket);

impl TcpSession for Connection {
    fn close(self: Box<Self>) {
        // SO_LINGER 0: one RST, the device's connection slot is freed now.
        let _ = self.0.set_linger(Some(Duration::ZERO));
    }
}

impl NetApi for WindowsNet {
    fn arp_retransmit(&self, luid: u64) -> Duration {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: plain out-structure owned by this frame.
        let rc = unsafe {
            InitializeIpInterfaceEntry(&mut row);
            row.Family = AF_INET;
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            GetIpInterfaceEntry(&mut row)
        };
        if rc == 0 && row.RetransmitTime > 0 {
            Duration::from_millis(u64::from(row.RetransmitTime))
        } else {
            Duration::from_secs(1)
        }
    }

    fn resolve_arp(
        &self,
        luid: u64,
        source: Ipv4Addr,
        target: Ipv4Addr,
    ) -> io::Result<Option<Mac>> {
        let mut row = MIB_IPNET_ROW2 {
            Address: sockaddr_v4(target),
            InterfaceLuid: NET_LUID_LH { Value: luid },
            ..Default::default()
        };
        let src = sockaddr_v4(source);
        // SAFETY: both structures live for the whole call.
        let rc = unsafe { ResolveIpNetEntry2(&mut row, &src) };
        match rc {
            0 => {
                if row.State == NlnsUnreachable
                    || row.State == NlnsIncomplete
                    || row.PhysicalAddressLength != 6
                {
                    return Ok(None);
                }
                Ok(mac(&row.PhysicalAddress))
            }
            ERROR_BAD_NET_NAME => Ok(None),
            ERROR_ACCESS_DENIED => self.send_arp(source, target),
            rc => Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }

    fn icmp_echo(
        &self,
        source: Ipv4Addr,
        target: Ipv4Addr,
        timeout: Duration,
    ) -> io::Result<Option<EchoReply>> {
        // SAFETY: the handle is closed below on every path.
        let handle = unsafe { IcmpCreateFile() };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // Reply, request copy, 8 bytes of ICMP error data and an
        // IO_STATUS_BLOCK, rounded up generously and 8-byte aligned.
        let mut reply = vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + ECHO_DATA.len() + 64) / 8 + 1];
        let size = (reply.len() * 8) as u32;
        let ms = timeout.as_millis().clamp(1, 5000) as u32;
        // SAFETY: synchronous call (no event, no APC); buffers outlive it.
        let count = unsafe {
            IcmpSendEcho2Ex(
                handle,
                ptr::null_mut(),
                None,
                ptr::null(),
                v4(source),
                v4(target),
                ECHO_DATA.as_ptr().cast(),
                ECHO_DATA.len() as u16,
                ptr::null(),
                reply.as_mut_ptr().cast(),
                size,
                ms,
            )
        };
        let error = io::Error::last_os_error();
        // SAFETY: handle came from IcmpCreateFile.
        unsafe { IcmpCloseHandle(handle) };
        if count == 0 {
            // Timeouts and ICMP errors are "no reply"; only API failures
            // are reported.
            return match error.raw_os_error() {
                Some(0 | 11000..=11050) | None => Ok(None),
                Some(_) => Err(error),
            };
        }
        // SAFETY: on success the buffer starts with an ICMP_ECHO_REPLY.
        let echo = unsafe { ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        if echo.Status != IP_SUCCESS || echo.Address != v4(target) {
            return Ok(None);
        }
        Ok(Some(EchoReply {
            ttl: echo.Options.Ttl,
            rtt_ms: echo.RoundTripTime,
        }))
    }

    fn tcp_connect(
        &self,
        source: IpAddr,
        target: SocketAddr,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<TcpOutcome> {
        let socket = Socket::new(
            Domain::for_address(target),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        socket.set_nonblocking(true)?;
        let local = match (source, target) {
            (IpAddr::V6(src), SocketAddr::V6(dst)) if src.is_unicast_link_local() => {
                SocketAddr::V6(SocketAddrV6::new(src, 0, 0, dst.scope_id()))
            }
            (src, _) => SocketAddr::new(src, 0),
        };
        // Bound to the card's address: no traffic through another card.
        socket.bind(&SockAddr::from(local))?;
        match socket.connect(&SockAddr::from(target)) {
            Ok(()) => return Ok(TcpOutcome::Open(Box::new(Connection(socket)))),
            Err(e) if e.raw_os_error() == Some(WSAEWOULDBLOCK) => {}
            Err(e) if e.raw_os_error() == Some(WSAECONNREFUSED) => return Ok(TcpOutcome::Closed),
            Err(e) => return Err(e),
        }
        let deadline = Instant::now() + timeout;
        loop {
            // Dropping a socket in SYN_SENT sends nothing.
            if cancelled() {
                return Ok(TcpOutcome::Filtered);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(TcpOutcome::Filtered);
            }
            let mut fd = WSAPOLLFD {
                fd: socket.as_raw_socket() as usize,
                events: POLLWRNORM,
                revents: 0,
            };
            let step = left.min(POLL_STEP).as_millis().max(1) as i32;
            // SAFETY: one valid descriptor for the duration of the call.
            let ready = unsafe { WSAPoll(&mut fd, 1, step) };
            if ready < 0 {
                return Err(io::Error::last_os_error());
            }
            if ready == 0 {
                continue;
            }
            if fd.revents & (POLLERR | POLLHUP) != 0 {
                let error = socket.take_error()?;
                return Ok(match error.and_then(|e| e.raw_os_error()) {
                    Some(WSAECONNREFUSED) => TcpOutcome::Closed,
                    _ => TcpOutcome::Filtered,
                });
            }
            if fd.revents & POLLWRNORM != 0 {
                return Ok(match socket.take_error()? {
                    None => TcpOutcome::Open(Box::new(Connection(socket))),
                    Some(e) if e.raw_os_error() == Some(WSAECONNREFUSED) => TcpOutcome::Closed,
                    Some(_) => TcpOutcome::Filtered,
                });
            }
        }
    }

    fn link_up(&self, luid: u64) -> bool {
        let mut row = MIB_IF_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: luid },
            ..Default::default()
        };
        // SAFETY: plain out-structure owned by this frame.
        unsafe { GetIfEntry2(&mut row) == 0 && row.OperStatus == IfOperStatusUp }
    }
}
