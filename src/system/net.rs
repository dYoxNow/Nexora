use crate::domain::*;
use anyhow::{Result, bail, ensure};
use std::{
    ffi::c_void,
    net::{Ipv4Addr, Ipv6Addr},
    ptr, slice,
};
use windows_sys::{
    Win32::{
        NetworkManagement::IpHelper::*,
        Networking::WinSock::*,
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    },
    core::GUID,
};

fn guid(g: &GUID) -> String {
    Id::from_fields(g.data1, g.data2, g.data3, &g.data4).to_string()
}
fn utf16(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|v| *v == 0).unwrap_or(s.len())])
}
fn v6(bytes: [u8; 16], zone: u32) -> String {
    let ip = Ipv6Addr::from(bytes);
    if zone != 0 && (ip.is_unicast_link_local() || ip.is_multicast()) {
        format!("{ip}%{zone}")
    } else {
        ip.to_string()
    }
}
pub(super) fn addr(ip: &SOCKADDR_INET) -> String {
    // SAFETY: IP Helper sets the family discriminator of SOCKADDR_INET.
    unsafe {
        match ip.si_family {
            AF_INET => Ipv4Addr::from(ip.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).to_string(),
            AF_INET6 => v6(ip.Ipv6.sin6_addr.u.Byte, ip.Ipv6.Anonymous.sin6_scope_id),
            _ => String::new(),
        }
    }
}
fn raw_address(a: &SOCKET_ADDRESS) -> Option<String> {
    if a.lpSockaddr.is_null() || a.iSockaddrLength < 2 {
        return None;
    }
    // SAFETY: check discriminator and byte size prior to reading the matching address type.
    unsafe {
        let p = a.lpSockaddr;
        let size = a.iSockaddrLength as usize;
        match (*p).sa_family {
            AF_INET if size >= size_of::<SOCKADDR_IN>() => Some(
                Ipv4Addr::from(
                    (*p.cast::<SOCKADDR_IN>())
                        .sin_addr
                        .S_un
                        .S_addr
                        .to_ne_bytes(),
                )
                .to_string(),
            ),
            AF_INET6 if size >= size_of::<SOCKADDR_IN6>() => {
                let a = &*p.cast::<SOCKADDR_IN6>();
                Some(v6(a.sin6_addr.u.Byte, a.Anonymous.sin6_scope_id))
            }
            _ => None,
        }
    }
}
fn ncsi(index: u32) -> Option<i32> {
    type Hint = unsafe extern "system" fn(u32, *mut NL_NETWORK_CONNECTIVITY_HINT) -> u32;
    // SAFETY: dynamically resolved on Windows versions where IP Helper exposes this routine.
    unsafe {
        let lib = GetModuleHandleW(super::wide("iphlpapi.dll").as_ptr());
        if lib.is_null() {
            return None;
        }
        let f = GetProcAddress(
            lib,
            c"GetNetworkConnectivityHintForInterface".as_ptr().cast(),
        )?;
        let f: Hint = std::mem::transmute(f);
        let mut hint = NL_NETWORK_CONNECTIVITY_HINT::default();
        (f(index, &mut hint) == 0).then_some(hint.ConnectivityLevel)
    }
}
struct Mib(*const c_void);
impl Drop for Mib {
    fn drop(&mut self) {
        // SAFETY: created only for successful system-owned tables.
        unsafe { FreeMibTable(self.0) }
    }
}
// Copy into owned rows before FreeMibTable. Table has flexible tail, with platform-specific alignment.
macro_rules! table {
    ($t:ty,$api:ident $(,$arg:expr)*)=>{{
        let mut p: *mut $t=ptr::null_mut();
        // SAFETY: the OS allocates a contiguous set of NumEntries records. Use the actual field offset.
        unsafe{
            let rc=$api($($arg,)* &mut p);
            ensure!(rc==0&&!p.is_null(),"{} • kod Windows {}",stringify!($api),rc);
            let _guard=Mib(p.cast());
            let n=(*p).NumEntries as usize;
            ensure!(n<2_000_000,"Tabela systemowa przekracza limit.");
            let data=ptr::addr_of!((*p).Table).cast::<_>();
            slice::from_raw_parts(data,n).to_vec()
        }
    }}
}
fn list_interfaces() -> Result<Vec<MIB_IF_ROW2>> {
    Ok(table!(MIB_IF_TABLE2, GetIfTable2))
}
fn list_neighbors() -> Result<Vec<MIB_IPNET_ROW2>> {
    Ok(table!(MIB_IPNET_TABLE2, GetIpNetTable2, AF_UNSPEC))
}
fn list_routes() -> Result<Vec<MIB_IPFORWARD_ROW2>> {
    Ok(table!(MIB_IPFORWARD_TABLE2, GetIpForwardTable2, AF_UNSPEC))
}
fn kind(t: u32, hardware: bool, desc: &str) -> &'static str {
    let s = desc.to_lowercase();
    match t {
        24 => "Loopback",
        _ if crate::vpn::hint(t, desc).is_some() && !hardware => "VPN / Tunnel",
        131 => "Tunnel",

        _ if s.contains("hyper-v") || s.contains("vethernet") => "Hyper-V",
        _ if !hardware => "Virtual",
        6 | 62 | 117 => "Ethernet",
        71 => "Wi-Fi",
        243 | 244 => "WWAN",
        _ => "Other",
    }
}
fn speed(v: u64) -> u64 {
    if v == u64::MAX { 0 } else { v }
}
fn enrich(out: &mut Vec<Adapter>) -> Result<()> {
    let mut size = 16384u32;
    for _ in 0..5 {
        ensure!(size <= 32 * 1024 * 1024, "Za duża lista kart.");
        let mut arena = vec![0u64; (size as usize).div_ceil(8)];
        let head = arena.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
            | GAA_FLAG_INCLUDE_PREFIX
            | GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST;
        // SAFETY: aligned, initialized backing allocation stays alive for the complete traversal.
        unsafe {
            let rc =
                GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, ptr::null(), head, &mut size);
            if rc == 111 {
                continue;
            }
            if rc == 232 {
                return Ok(());
            }
            ensure!(rc == 0, "GetAdaptersAddresses • kod Windows {rc}");
            let mut cursor = head;
            while let Some(row) = cursor.as_ref() {
                cursor = row.Next;
                let luid = row.Luid.Value;
                let i = if let Some(i) = out.iter().position(|a| a.luid == luid) {
                    i
                } else {
                    let mut g = GUID::default();
                    if ConvertInterfaceLuidToGuid(&row.Luid, &mut g) != 0 {
                        continue;
                    }
                    let copy_text = |p: *const u16| {
                        if p.is_null() {
                            return String::new();
                        }
                        let mut n = 0;
                        while n < 256 && *p.add(n) != 0 {
                            n += 1;
                        }
                        utf16(slice::from_raw_parts(p, n))
                    };
                    let name = copy_text(row.FriendlyName);
                    let description = copy_text(row.Description);
                    let kind = kind(row.IfType, false, &format!("{name} {description}")).into();

                    out.push(Adapter {
                        guid: guid(&g),
                        luid,
                        index: row.Anonymous1.Anonymous.IfIndex,
                        name,
                        description,
                        kind,
                        if_type: row.IfType,
                        status: row.OperStatus as u32,
                        mtu: row.Mtu,
                        speed: speed(row.ReceiveLinkSpeed),
                        tx_speed: speed(row.TransmitLinkSpeed),
                        mac: mac(
                            &row.PhysicalAddress[..(row.PhysicalAddressLength as usize).min(8)]
                        ),
                        mac_len: row.PhysicalAddressLength,
                        at: now(),
                        ..Default::default()
                    });
                    out.len() - 1
                };
                let card = &mut out[i];
                card.addresses_ok = true;
                card.v6_index = row.Ipv6IfIndex;
                card.metric4 = row.Ipv4Metric;
                card.metric6 = row.Ipv6Metric;
                card.compartment = row.CompartmentId;
                let mut p = row.FirstUnicastAddress;
                while let Some(a) = p.as_ref() {
                    if let Some(ip) = raw_address(&a.Address) {
                        card.ips.push(format!("{ip}/{}", a.OnLinkPrefixLength))
                    }
                    p = a.Next;
                }
                let mut p = row.FirstGatewayAddress;
                while let Some(a) = p.as_ref() {
                    if let Some(ip) = raw_address(&a.Address) {
                        card.gateways.push(ip)
                    }
                    p = a.Next;
                }
                let mut p = row.FirstDnsServerAddress;
                while let Some(a) = p.as_ref() {
                    if let Some(ip) = raw_address(&a.Address) {
                        card.dns.push(ip)
                    }
                    p = a.Next;
                }
            }
        }
        return Ok(());
    }
    bail!("Windows zmieniał listę adresów. Odśwież karty.")
}
pub fn cards() -> Result<(Vec<Adapter>, Vec<String>)> {
    let mut out = Vec::new();
    let mut issues = Vec::new();
    let t = now();
    match list_interfaces() {
        Ok(rows) => {
            for r in rows {
                let hardware = r.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
                let name = utf16(&r.Alias);
                let description = utf16(&r.Description);
                let kind = kind(r.Type, hardware, &format!("{name} {description}")).to_owned();
                out.push(Adapter {
                    guid: guid(&r.InterfaceGuid),
                    // SAFETY: Value is the integral representation of NET_LUID.
                    luid: unsafe { r.InterfaceLuid.Value },
                    index: r.InterfaceIndex,
                    name,
                    description,
                    kind,
                    if_type: r.Type,
                    physical: hardware,
                    status: r.OperStatus as u32,
                    media: r.MediaConnectState,
                    speed: speed(r.ReceiveLinkSpeed),
                    tx_speed: speed(r.TransmitLinkSpeed),
                    mtu: r.Mtu,
                    mac: mac(&r.PhysicalAddress[..(r.PhysicalAddressLength as usize).min(32)]),
                    mac_len: r.PhysicalAddressLength,
                    at: t,
                    ..Default::default()
                });
            }
        }
        Err(e) => issues.push(e.to_string()),
    }
    if let Err(e) = enrich(&mut out) {
        issues.push(e.to_string())
    }
    ensure!(
        !out.is_empty() || issues.is_empty(),
        "Nie odczytano interfejsów. {}",
        issues.join(" · ")
    );
    for a in &mut out {
        a.ips.sort();
        a.ips.dedup();
        a.gateways.sort();
        a.gateways.dedup()
    }
    out.sort_by_key(|a| (!a.active_ethernet(), !a.active(), !a.physical, a.index));
    Ok((out, issues))
}
pub fn counter(a: &Adapter, ms: u64) -> Result<Counter> {
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid.Value = a.luid;
    // SAFETY: initialized MIB_IF_ROW2, query by LUID, then validate identity against frozen GUID.
    let rc = unsafe { GetIfEntry2(&mut row) };
    ensure!(
        rc == 0
            && a.key_matches(&guid(&row.InterfaceGuid), row.InterfaceIndex, unsafe {
                row.InterfaceLuid.Value
            }),
        "GetIfEntry2 • karta niedostępna lub zmieniona ({rc})"
    );
    Ok(Counter {
        ms,
        rx: row.InOctets,
        tx: row.OutOctets,
        rx_packets: row.InUcastPkts.saturating_add(row.InNUcastPkts),
        tx_packets: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
        drops: row.InDiscards.saturating_add(row.OutDiscards),
        errors: row.InErrors.saturating_add(row.OutErrors),
        nonunicast: row.InNUcastPkts.saturating_add(row.OutNUcastPkts),
        speed: speed(row.ReceiveLinkSpeed),
        up: row.OperStatus == 1,
    })
}
fn socket_table<T: Copy>(tcp: bool, family: u16) -> Result<Vec<T>> {
    let mut size = 65536u32;
    for _ in 0..5 {
        ensure!(size < 64 * 1024 * 1024, "Przekroczono limit tabeli gniazd.");
        let mut b = vec![0u32; (size as usize).div_ceil(4)];
        let p = b.as_mut_ptr().cast();
        // SAFETY: four owner-PID tables consist of a DWORD count followed by 4-byte aligned rows.
        let rc = unsafe {
            if tcp {
                GetExtendedTcpTable(p, &mut size, 0, family as u32, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(p, &mut size, 0, family as u32, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if rc == 122 {
            continue;
        }
        if rc == 232 {
            return Ok(vec![]);
        }
        ensure!(rc == 0 && !b.is_empty(), "IP Helper • gniazda ({rc})");
        let n = b[0] as usize;
        ensure!(
            align_of::<T>() <= 4 && n <= ((b.len() - 1) * 4) / size_of::<T>(),
            "Nieprawidłowa tabela gniazd."
        );
        // SAFETY: length verified against capacity, T is one of the Win32 POD owner-PID rows.
        return Ok(unsafe { slice::from_raw_parts(b.as_ptr().add(1).cast::<T>(), n) }.to_vec());
    }
    bail!("Windows zmieniał listę gniazd. Powtórz odczyt.")
}
fn socket(ip: String, p: u32, peer: Option<(String, u32, u32)>, at: Time) -> Socket {
    let mut s = Socket {
        ip,
        at,
        port: u16::from_be(p as u16),
        proto: "UDP".into(),
        state: "Endpoint".into(),
        ..Default::default()
    };
    if let Some((addr, port, state)) = peer {
        s.proto = "TCP".into();
        s.state = [
            "Unknown",
            "Closed",
            "Listen",
            "SynSent",
            "SynReceived",
            "Established",
            "FinWait1",
            "FinWait2",
            "CloseWait",
            "Closing",
            "LastAck",
            "TimeWait",
            "DeleteTcb",
        ]
        .get(state as usize)
        .unwrap_or(&"Unknown")
        .to_string();
        if state != 2 && addr != "0.0.0.0" && addr != "::" {
            s.remote = Some(addr);
            s.remote_port = Some(u16::from_be(port as u16))
        }
    }
    s
}
fn local_v6(bytes: [u8; 16], zone: u32, cards: &[Adapter]) -> String {
    // The documented network byte order differs from what some Windows builds return.
    // Accept a zone only if a single interpretation matches an actual local address.
    if !Ipv6Addr::from(bytes).is_unicast_link_local() {
        return v6(bytes, u32::from_be(zone));
    }
    let mut matched = None;
    for z in [u32::from_be(zone), zone] {
        let text = v6(bytes, z);
        if cards.iter().any(|a| a.owns(&text)) {
            if matched.as_ref().is_some_and(|s| s != &text) {
                return String::new();
            }
            matched = Some(text)
        }
    }
    matched.unwrap_or_default()
}
fn sockets(issues: &mut Vec<String>, cards: &[Adapter]) -> Vec<Socket> {
    let mut rows = Vec::new();
    let t = now();
    let v4 = |ip: u32| Ipv4Addr::from(ip.to_ne_bytes()).to_string();
    macro_rules! read {
        ($ty:ty,$tcp:expr,$family:expr,$f:expr) => {
            match socket_table::<$ty>($tcp, $family) {
                Ok(table) => rows.extend(table.into_iter().map($f)),
                Err(e) => issues.push(format!("{} • {e}", stringify!($ty))),
            }
        };
    }
    read!(MIB_TCPROW_OWNER_PID, true, AF_INET, |r| socket(
        v4(r.dwLocalAddr),
        r.dwLocalPort,
        Some((v4(r.dwRemoteAddr), r.dwRemotePort, r.dwState)),
        t
    ));
    read!(MIB_TCP6ROW_OWNER_PID, true, AF_INET6, |r| socket(
        local_v6(r.ucLocalAddr, r.dwLocalScopeId, cards),
        r.dwLocalPort,
        Some((
            v6(r.ucRemoteAddr, u32::from_be(r.dwRemoteScopeId)),
            r.dwRemotePort,
            r.dwState
        )),
        t
    ));
    read!(MIB_UDPROW_OWNER_PID, false, AF_INET, |r| socket(
        v4(r.dwLocalAddr),
        r.dwLocalPort,
        None,
        t
    ));
    read!(MIB_UDP6ROW_OWNER_PID, false, AF_INET6, |r| socket(
        local_v6(r.ucLocalAddr, r.dwLocalScopeId, cards),
        r.dwLocalPort,
        None,
        t
    ));
    rows
}
pub fn read_tables(frozen: &[Adapter]) -> Result<Local> {
    ensure!(
        !frozen.is_empty(),
        "Najpierw wybierz co najmniej jedną kartę."
    );
    let mut out = Local {
        start: now(),
        ..Default::default()
    };
    let (all, issues) = cards()?;
    out.issues = issues;
    let scope = super::scope::TableScope::resolve(frozen, &all, &mut out)?;
    for a in &mut out.cards {
        a.ncsi = ncsi(a.index);
    }
    let at = now();
    match list_neighbors() {
        Ok(rows) => {
            for row in rows {
                // SAFETY: integral identifier within the owned row.
                let key = (unsafe { row.InterfaceLuid.Value }, row.InterfaceIndex);
                if scope.contains(key) {
                    let state = [
                        "Unreachable",
                        "Incomplete",
                        "Probe",
                        "Delay",
                        "Stale",
                        "Reachable",
                        "Permanent",
                    ]
                    .get(row.State as usize)
                    .unwrap_or(&"Unknown");
                    scope.neighbor(
                        &mut out,
                        key,
                        Neighbor {
                            guid: String::new(),
                            ip: addr(&row.Address),
                            mac: mac(&row.PhysicalAddress
                                [..(row.PhysicalAddressLength as usize).min(32)]),
                            mac_len: row.PhysicalAddressLength,
                            state: state.to_string(),
                            at,
                        },
                    )
                }
            }
        }
        Err(e) => out.issues.push(e.to_string()),
    }
    match list_routes() {
        Ok(rows) => {
            for row in rows {
                // SAFETY: integral identifier within the owned row.
                let key = (unsafe { row.InterfaceLuid.Value }, row.InterfaceIndex);
                if scope.contains(key) {
                    scope.route(
                        &mut out,
                        key,
                        Route {
                            guid: String::new(),
                            prefix: format!(
                                "{}/{}",
                                addr(&row.DestinationPrefix.Prefix),
                                row.DestinationPrefix.PrefixLength
                            ),
                            next_hop: addr(&row.NextHop),
                            metric: row.Metric,
                            protocol: row.Protocol,
                            origin: row.Origin,
                            age: row.Age,
                            at,
                        },
                    );
                }
            }
        }
        Err(e) => out.issues.push(e.to_string()),
    }
    let rows = sockets(&mut out.issues, &all);
    scope.sockets(rows, &mut out);
    out.end = now();
    out.incomplete = !out.lost.is_empty() || !out.issues.is_empty();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_is_strict() {
        let a = Adapter {
            guid: "a".into(),
            ips: vec!["10.1.1.1/24".into(), "10.0.0.1/24".into()],
            ..Default::default()
        };
        let b = Adapter {
            guid: "b".into(),
            ips: vec!["10.1.1.1/24".into(), "10.9.9.9/24".into()],
            ..Default::default()
        };
        let mut local = Local {
            cards: vec![a.clone()],
            ..Default::default()
        };
        super::super::select_sockets(
            &[a, b],
            ["10.1.1.1", "10.9.9.9", "10.0.0.1", "::"]
                .map(|ip| socket(ip.into(), 80u16.to_be() as u32, None, 0))
                .to_vec(),
            &mut local,
        );
        assert_eq!(
            (local.sockets.len(), local.review.len(), local.unassigned),
            (1, 1, 1)
        );
        assert_eq!(local.sockets[0].port, 80);
        assert!(local.sockets[0].remote.is_none());
        assert!(!serde_json::to_string(&local).unwrap().contains("10.9.9.9"))
    }
}

#[cfg(test)]
mod native_validation {
    use super::*;
    #[test]

    fn compare_scopes() {
        let mut a = vec![Adapter {
            ips: vec!["fe80::12%3/64".into()],
            ..Default::default()
        }];
        let ip = "fe80::12".parse::<Ipv6Addr>().unwrap().octets();
        for x in [3u32, u32::to_be(3)] {
            assert_eq!(local_v6(ip, x, &a), "fe80::12%3");
        }
        assert!(local_v6(ip, 1, &a).is_empty());
        a.push(Adapter {
            ips: vec![format!("fe80::12%{}/64", u32::to_be(3))],
            ..Default::default()
        });
        assert!(local_v6(ip, 3, &a).is_empty());
    }
}
