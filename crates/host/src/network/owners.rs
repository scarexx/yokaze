//! Read-only Windows socket attribution. Ambiguity is a route input, never a guess.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    ptr::null_mut,
};

use serde::Serialize;
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Attribution {
    Known { pid: u32 },
    Missing,
    Ambiguous,
}

pub fn lookup_tcp(source: SocketAddr, destination: SocketAddr) -> io::Result<Attribution> {
    let (source, destination) = (canonical(source), canonical(destination));
    if source.is_ipv4() != destination.is_ipv4() {
        return Ok(Attribution::Missing);
    }
    let family = if source.is_ipv4() { AF_INET } else { AF_INET6 };
    let query = |out, length| unsafe {
        GetExtendedTcpTable(out, length, 0, family.into(), TCP_TABLE_OWNER_PID_ALL, 0)
    };
    let table = table(query)?;
    if source.is_ipv4() {
        attributed(rows::<MIB_TCPROW_OWNER_PID>(&table)?.filter_map(|row| {
            let local = v4(row.dwLocalAddr, row.dwLocalPort);
            let remote = v4(row.dwRemoteAddr, row.dwRemotePort);
            (source == local && destination == remote).then_some(row.dwOwningPid)
        }))
    } else {
        attributed(rows::<MIB_TCP6ROW_OWNER_PID>(&table)?.filter_map(|row| {
            let local = v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
            let remote = v6(row.ucRemoteAddr, row.dwRemoteScopeId, row.dwRemotePort);
            (source == local && destination == remote).then_some(row.dwOwningPid)
        }))
    }
}

pub fn lookup_udp(source: SocketAddr) -> io::Result<Attribution> {
    let source = canonical(source);
    let family = if source.is_ipv4() { AF_INET } else { AF_INET6 };
    let query = |out, length| unsafe {
        GetExtendedUdpTable(out, length, 0, family.into(), UDP_TABLE_OWNER_PID, 0)
    };
    let table = table(query)?;
    if source.is_ipv4() {
        attributed(rows::<MIB_UDPROW_OWNER_PID>(&table)?.filter_map(|row| {
            let local = v4(row.dwLocalAddr, row.dwLocalPort);
            matches_udp(source, local).then_some(row.dwOwningPid)
        }))
    } else {
        attributed(rows::<MIB_UDP6ROW_OWNER_PID>(&table)?.filter_map(|row| {
            let local = v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
            matches_udp(source, local).then_some(row.dwOwningPid)
        }))
    }
}

fn matches_udp(source: SocketAddr, local: SocketAddr) -> bool {
    source.port() == local.port() && (source == local || local.ip().is_unspecified())
}

fn attributed(pids: impl Iterator<Item = u32>) -> io::Result<Attribution> {
    let mut found = None;
    for pid in pids.filter(|pid| *pid != 0) {
        if found.is_some_and(|known| known != pid) {
            return Ok(Attribution::Ambiguous);
        }
        found = Some(pid);
    }
    Ok(found.map_or(Attribution::Missing, |pid| Attribution::Known { pid }))
}

fn table(query: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> io::Result<Vec<u32>> {
    let mut size = 0;
    let signal = query(null_mut(), &mut size);
    if signal != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(signal as i32));
    }
    for _ in 0..4 {
        if !(4..=16 * 1024 * 1024).contains(&size) {
            return Err(io::Error::other("invalid socket table size"));
        }
        let mut words = vec![0u32; (size as usize).div_ceil(4)];
        match query(words.as_mut_ptr().cast(), &mut size) {
            0 => return Ok(words),
            ERROR_INSUFFICIENT_BUFFER => {}
            error => return Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
    Err(io::Error::other("socket table changed during sampling"))
}

fn rows<Row: Copy>(table: &[u32]) -> io::Result<impl Iterator<Item = Row> + '_> {
    let count = table[0] as usize;
    let bytes = (table.len() - 1) * size_of::<u32>();
    if size_of::<Row>() == 0 || count > bytes / size_of::<Row>() {
        return Err(io::Error::other("truncated socket table"));
    }
    // SAFETY: Each wrapper uses the corresponding repr(C) table row made entirely of integers.
    let start = unsafe { table.as_ptr().add(1).cast::<u8>() };
    Ok((0..count).map(move |index| unsafe {
        start
            .add(index * size_of::<Row>())
            .cast::<Row>()
            .read_unaligned()
    }))
}

fn canonical(socket: SocketAddr) -> SocketAddr {
    match socket {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(socket, |ip| (ip, v6.port()).into()),
        _ => socket,
    }
}

fn v4(address: u32, port: u32) -> SocketAddr {
    (
        Ipv4Addr::from(address.to_ne_bytes()),
        u16::from_be(port as u16),
    )
        .into()
}
fn v6(address: [u8; 16], scope: u32, port: u32) -> SocketAddr {
    SocketAddrV6::new(Ipv6Addr::from(address), u16::from_be(port as u16), 0, scope).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_owners_of_real_tcp_and_udp_loopback_sockets() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let _accepted = tcp.accept().unwrap();
        let expected = Attribution::Known {
            pid: std::process::id(),
        };
        assert_eq!(
            lookup_tcp(client.local_addr().unwrap(), tcp.local_addr().unwrap()).unwrap(),
            expected
        );
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(lookup_udp(udp.local_addr().unwrap()).unwrap(), expected);
    }

    #[test]
    fn a_shared_udp_endpoint_does_not_get_an_arbitrary_owner() {
        assert_eq!(
            attributed([101, 102].into_iter()).unwrap(),
            Attribution::Ambiguous
        );
    }
}
