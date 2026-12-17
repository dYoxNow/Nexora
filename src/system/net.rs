use crate::domain::{Adapter, mac, now};
use anyhow::{Result, bail, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr, slice,
};
use windows_sys::{
    Win32::{
        NetworkManagement::IpHelper::{
            ConvertInterfaceLuidToGuid, FreeMibTable, GAA_FLAG_INCLUDE_ALL_INTERFACES,
            GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST,
            GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIpNetTable2, IP_ADAPTER_ADDRESSES_LH,
            MIB_IPNET_TABLE2,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, NlnsIncomplete, NlnsUnreachable, SOCKADDR_IN,
            SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ADDRESS,
        },
    },
    core::GUID,
};

fn guid(g: &GUID) -> String {
    uuid::Uuid::from_fields(g.data1, g.data2, g.data3, &g.data4).to_string()
}

fn text(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    // SAFETY: IP Helper strings are NUL-terminated; the scan is bounded.
    unsafe {
        while n < 512 && *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(slice::from_raw_parts(p, n))
    }
}

fn socket_ip(a: &SOCKET_ADDRESS) -> Option<IpAddr> {
    if a.lpSockaddr.is_null() {
        return None;
    }
    let size = a.iSockaddrLength as usize;
    // SAFETY: the family and length are checked before the matching read.
    unsafe {
        match (*a.lpSockaddr).sa_family {
            AF_INET if size >= size_of::<SOCKADDR_IN>() => {
                let s = &*a.lpSockaddr.cast::<SOCKADDR_IN>();
                Some(IpAddr::V4(Ipv4Addr::from(
                    s.sin_addr.S_un.S_addr.to_ne_bytes(),
                )))
            }
            AF_INET6 if size >= size_of::<SOCKADDR_IN6>() => {
                let s = &*a.lpSockaddr.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(s.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

fn inet_ip(a: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family tag selects the union member.
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn kind(if_type: u32, label: &str) -> &'static str {
    let label = label.to_lowercase();
    match if_type {
        24 => "Loopback",
        131 => "Tunel",
        _ if label.contains("hyper-v")
            || label.contains("vethernet")
            || label.contains("virtualbox")
            || label.contains("vmware") =>
        {
            "Wirtualna"
        }
        _ if label.contains("vpn")
            || label.contains("wireguard")
            || label.contains("tap-")
            || label.contains("openvpn")
            || label.contains("fortinet")
            || label.contains("anyconnect") =>
        {
            "VPN"
        }
        6 | 62 | 117 => "Ethernet",
        71 => "Wi-Fi",
        243 | 244 => "Komórkowa",
        _ => "Inna",
    }
}

pub fn cards() -> Result<Vec<Adapter>> {
    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_INCLUDE_PREFIX
        | GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 32 * 1024u32;
    for _ in 0..5 {
        ensure!(size <= 32 * 1024 * 1024, "Za duża lista kart sieciowych.");
        let mut arena = vec![0u64; (size as usize).div_ceil(8)];
        let head = arena.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: the aligned arena stays alive for the whole traversal.
        let rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, ptr::null(), head, &mut size)
        };
        if rc == 111 {
            continue;
        }
        if rc == 232 {
            return Ok(Vec::new());
        }
        ensure!(rc == 0, "Nie odczytano kart sieciowych (kod Windows {rc}).");
        let mut out = Vec::new();
        let mut cursor = head.cast_const();
        // SAFETY: linked list owned by the arena above.
        while let Some(row) = unsafe { cursor.as_ref() } {
            cursor = row.Next;
            let mut g = GUID::default();
            // SAFETY: plain value conversion.
            if unsafe { ConvertInterfaceLuidToGuid(&row.Luid, &mut g) } != 0 {
                continue;
            }
            let name = text(row.FriendlyName);
            let description = text(row.Description);
            let kind = kind(row.IfType, &format!("{name} {description}"));
            let len = (row.PhysicalAddressLength as usize).min(8);
            let mut card = Adapter {
                guid: guid(&g),
                // SAFETY: Value is the integral form of NET_LUID.
                luid: unsafe { row.Luid.Value },
                // SAFETY: the union holds the IPv4 interface index.
                index: unsafe { row.Anonymous1.Anonymous.IfIndex },
                v6_index: row.Ipv6IfIndex,
                physical: matches!(kind, "Ethernet" | "Wi-Fi" | "Komórkowa"),
                kind: kind.into(),
                name,
                description,
                if_type: row.IfType,
                status: row.OperStatus as u32,
                mtu: row.Mtu,
                speed: if row.ReceiveLinkSpeed == u64::MAX {
                    0
                } else {
                    row.ReceiveLinkSpeed
                },
                mac: mac(&row.PhysicalAddress[..len]),
                mac_len: row.PhysicalAddressLength,
                addresses_ok: true,
                at: now(),
                ..Default::default()
            };
            let mut p = row.FirstUnicastAddress.cast_const();
            // SAFETY: lists owned by the arena.
            while let Some(a) = unsafe { p.as_ref() } {
                if let Some(ip) = socket_ip(&a.Address) {
                    card.ips.push(format!("{ip}/{}", a.OnLinkPrefixLength));
                }
                p = a.Next;
            }
            let mut p = row.FirstGatewayAddress.cast_const();
            while let Some(a) = unsafe { p.as_ref() } {
                if let Some(ip) = socket_ip(&a.Address) {
                    card.gateways.push(ip.to_string());
                }
                p = a.Next;
            }
            let mut p = row.FirstDnsServerAddress.cast_const();
            while let Some(a) = unsafe { p.as_ref() } {
                if let Some(ip) = socket_ip(&a.Address) {
                    card.dns.push(ip.to_string());
                }
                p = a.Next;
            }
            card.ips.dedup();
            card.gateways.dedup();
            out.push(card);
        }
        out.sort_by_key(|a| {
            (
                !(a.active() && a.kind == "Ethernet"),
                !a.active(),
                !a.physical,
                a.index,
            )
        });
        return Ok(out);
    }
    bail!("Windows zmieniał listę kart. Odśwież listę.")
}

pub fn neighbors(luid: u64) -> Result<Vec<(IpAddr, Option<[u8; 6]>)>> {
    let mut table: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
    // SAFETY: the table is copied and freed before returning.
    unsafe {
        let rc = GetIpNetTable2(AF_UNSPEC, &mut table);
        ensure!(
            rc == 0 && !table.is_null(),
            "Nie odczytano tablicy ARP ({rc})."
        );
        let n = ((*table).NumEntries as usize).min(1_000_000);
        let rows = slice::from_raw_parts(
            ptr::addr_of!((*table).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPNET_ROW2>(),
            n,
        );
        let mut out = Vec::new();
        for row in rows {
            if row.InterfaceLuid.Value != luid
                || row.State == NlnsUnreachable
                || row.State == NlnsIncomplete
            {
                continue;
            }
            let Some(ip) = inet_ip(&row.Address) else {
                continue;
            };
            if ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            let mac: Option<[u8; 6]> = (row.PhysicalAddressLength == 6)
                .then(|| row.PhysicalAddress[..6].try_into().ok())
                .flatten()
                .filter(|m: &[u8; 6]| *m != [0; 6] && m[0] & 1 == 0);
            if mac.is_some() {
                out.push((ip, mac));
            }
        }
        FreeMibTable(table.cast());
        Ok(out)
    }
}
