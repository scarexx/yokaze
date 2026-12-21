//! Read-only Windows socket attribution. Ambiguity is a route input, never a guess.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    ptr::null_mut,
    sync::{Mutex, OnceLock, RwLock},
    time::{Duration, Instant},
};

use serde::Serialize;
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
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

const INITIAL_TABLE_WORDS: usize = 16 * 1024; // 64 KiB reusable scratch buffer

type TcpSnapshot = (
    Option<Instant>,
    HashMap<(SocketAddr, SocketAddr), Attribution>,
);

struct TcpCache {
    snapshot: RwLock<TcpSnapshot>,
    refresh: Mutex<Vec<u32>>,
}

impl TcpCache {
    fn new() -> Self {
        Self {
            snapshot: RwLock::new((None, HashMap::new())),
            refresh: Mutex::new(Vec::with_capacity(INITIAL_TABLE_WORDS)),
        }
    }

    fn fast_hit(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        max_age: Duration,
    ) -> Option<Attribution> {
        let guard = self.snapshot.read().ok()?;
        let refreshed = guard.0?;
        if refreshed.elapsed() > max_age {
            return None;
        }
        guard.1.get(&(source, destination)).copied()
    }

    fn lookup_cached(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        ipv4: bool,
        max_age: Duration,
    ) -> io::Result<Attribution> {
        if let Some(hit) = self.fast_hit(source, destination, max_age) {
            return Ok(hit);
        }
        let mut buf = self.refresh.lock().unwrap_or_else(|e| e.into_inner());
        // Single-flight check: another thread may have refreshed while we waited for the lock.
        if let Some(hit) = self.fast_hit(source, destination, max_age) {
            return Ok(hit);
        }
        let family = if ipv4 { AF_INET } else { AF_INET6 };
        let query = |out, length| unsafe {
            GetExtendedTcpTable(
                out,
                length,
                0,
                family.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        table_into(&mut buf, query)?;
        let mut next = HashMap::new();
        if ipv4 {
            let iter = rows::<MIB_TCPROW_OWNER_PID>(&buf)?;
            next.reserve(iter.size_hint().0);
            for row in iter {
                if row.dwOwningPid == 0 {
                    continue;
                }
                let key = (
                    v4(row.dwLocalAddr, row.dwLocalPort),
                    v4(row.dwRemoteAddr, row.dwRemotePort),
                );
                merge_attribution(&mut next, key, row.dwOwningPid);
            }
        } else {
            let iter = rows::<MIB_TCP6ROW_OWNER_PID>(&buf)?;
            next.reserve(iter.size_hint().0);
            for row in iter {
                if row.dwOwningPid == 0 {
                    continue;
                }
                insert_tcp_v6(
                    &mut next,
                    v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort),
                    v6(row.ucRemoteAddr, row.dwRemoteScopeId, row.dwRemotePort),
                    row.dwOwningPid,
                );
            }
        }
        let result = resolve_tcp_from_map(&next, source, destination);
        let mut guard = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        *guard = (Some(Instant::now()), next);
        Ok(result)
    }
}

type UdpSnapshot = (Option<Instant>, HashMap<u16, Vec<(SocketAddr, u32)>>);

struct UdpCache {
    // Keyed by local port -> list of (local SocketAddr, pid) across both AF_INET and AF_INET6
    // so IPv4 packets can match dual-stack AF_INET6 sockets and cross-family ambiguity stays exact.
    snapshot: RwLock<UdpSnapshot>,
    refresh: Mutex<Vec<u32>>,
}

impl UdpCache {
    fn new() -> Self {
        Self {
            snapshot: RwLock::new((None, HashMap::new())),
            refresh: Mutex::new(Vec::with_capacity(INITIAL_TABLE_WORDS / 2)),
        }
    }

    fn resolve_from_map(
        map: &HashMap<u16, Vec<(SocketAddr, u32)>>,
        source: SocketAddr,
    ) -> Attribution {
        let source = canonical(source);
        let Some(candidates) = map.get(&source.port()) else {
            return Attribution::Missing;
        };
        attributed(
            candidates
                .iter()
                .filter_map(|&(local, pid)| matches_udp(source, local).then_some(pid)),
        )
        .unwrap_or(Attribution::Missing)
    }

    fn fast_hit(&self, source: SocketAddr, max_age: Duration) -> Option<Attribution> {
        let guard = self.snapshot.read().ok()?;
        let refreshed = guard.0?;
        if refreshed.elapsed() > max_age {
            return None;
        }
        let attr = Self::resolve_from_map(&guard.1, source);
        (!matches!(attr, Attribution::Missing)).then_some(attr)
    }

    fn lookup_cached(&self, source: SocketAddr, max_age: Duration) -> io::Result<Attribution> {
        if let Some(hit) = self.fast_hit(source, max_age) {
            return Ok(hit);
        }
        let mut buf = self.refresh.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = self.fast_hit(source, max_age) {
            return Ok(hit);
        }
        let query_v4 = |out, length| unsafe {
            GetExtendedUdpTable(out, length, 0, AF_INET.into(), UDP_TABLE_OWNER_PID, 0)
        };
        let query_v6 = |out, length| unsafe {
            GetExtendedUdpTable(out, length, 0, AF_INET6.into(), UDP_TABLE_OWNER_PID, 0)
        };
        let mut next: HashMap<u16, Vec<(SocketAddr, u32)>> = HashMap::new();
        match table_into(&mut buf, query_v4) {
            Ok(()) => {
                for row in rows::<MIB_UDPROW_OWNER_PID>(&buf)? {
                    if row.dwOwningPid == 0 {
                        continue;
                    }
                    let local = v4(row.dwLocalAddr, row.dwLocalPort);
                    next.entry(local.port())
                        .or_default()
                        .push((local, row.dwOwningPid));
                }
            }
            Err(err) if source.is_ipv4() => return Err(err),
            Err(_) => {}
        }
        match table_into(&mut buf, query_v6) {
            Ok(()) => {
                for row in rows::<MIB_UDP6ROW_OWNER_PID>(&buf)? {
                    if row.dwOwningPid == 0 {
                        continue;
                    }
                    let local = v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
                    next.entry(local.port())
                        .or_default()
                        .push((local, row.dwOwningPid));
                }
            }
            Err(err) if source.is_ipv6() => return Err(err),
            Err(_) => {}
        }
        let result = Self::resolve_from_map(&next, source);
        let mut guard = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        *guard = (Some(Instant::now()), next);
        Ok(result)
    }
}

fn tcp_cache(ipv4: bool) -> &'static TcpCache {
    static V4: OnceLock<TcpCache> = OnceLock::new();
    static V6: OnceLock<TcpCache> = OnceLock::new();
    if ipv4 {
        V4.get_or_init(TcpCache::new)
    } else {
        V6.get_or_init(TcpCache::new)
    }
}

fn udp_cache() -> &'static UdpCache {
    static CACHE: OnceLock<UdpCache> = OnceLock::new();
    CACHE.get_or_init(UdpCache::new)
}

fn merge_attribution(
    map: &mut HashMap<(SocketAddr, SocketAddr), Attribution>,
    key: (SocketAddr, SocketAddr),
    pid: u32,
) {
    map.entry(key)
        .and_modify(|existing| match *existing {
            Attribution::Known { pid: prev } if prev != pid => *existing = Attribution::Ambiguous,
            _ => {}
        })
        .or_insert(Attribution::Known { pid });
}

fn insert_tcp_v6(
    map: &mut HashMap<(SocketAddr, SocketAddr), Attribution>,
    local: SocketAddr,
    remote: SocketAddr,
    pid: u32,
) {
    if pid == 0 {
        return;
    }
    let local = canonical(local);
    let remote = canonical(remote);
    merge_attribution(map, (local, remote), pid);
    let local_zero = zero_scope(local);
    let remote_zero = zero_scope(remote);
    if local_zero != local {
        merge_attribution(map, (local_zero, remote), pid);
    }
    if remote_zero != remote {
        merge_attribution(map, (local, remote_zero), pid);
    }
    if local_zero != local && remote_zero != remote {
        merge_attribution(map, (local_zero, remote_zero), pid);
    }
}

fn resolve_tcp_from_map(
    map: &HashMap<(SocketAddr, SocketAddr), Attribution>,
    source: SocketAddr,
    destination: SocketAddr,
) -> Attribution {
    let (source, destination) = (canonical(source), canonical(destination));
    map.get(&(source, destination))
        .copied()
        .unwrap_or(Attribution::Missing)
}

/// Non-blocking cache probe suitable for calling directly on an async worker thread.
pub fn lookup_tcp_fast_hit(
    source: SocketAddr,
    destination: SocketAddr,
    max_age: Duration,
) -> Option<Attribution> {
    let (source, destination) = (canonical(source), canonical(destination));
    if source.is_ipv4() != destination.is_ipv4() {
        return Some(Attribution::Missing);
    }
    tcp_cache(source.is_ipv4()).fast_hit(source, destination, max_age)
}

/// Single-flight cached TCP owner lookup; refreshes immediately on cache miss or stale snapshot.
pub fn lookup_tcp_cached(
    source: SocketAddr,
    destination: SocketAddr,
    max_age: Duration,
) -> io::Result<Attribution> {
    let (source, destination) = (canonical(source), canonical(destination));
    if source.is_ipv4() != destination.is_ipv4() {
        return Ok(Attribution::Missing);
    }
    tcp_cache(source.is_ipv4()).lookup_cached(source, destination, source.is_ipv4(), max_age)
}

/// Non-blocking UDP cache probe suitable for calling directly on an async worker thread.
pub fn lookup_udp_fast_hit(source: SocketAddr, max_age: Duration) -> Option<Attribution> {
    let source = canonical(source);
    udp_cache().fast_hit(source, max_age)
}

/// Single-flight cached UDP owner lookup; refreshes immediately on cache miss or stale snapshot.
pub fn lookup_udp_cached(source: SocketAddr, max_age: Duration) -> io::Result<Attribution> {
    let source = canonical(source);
    udp_cache().lookup_cached(source, max_age)
}

pub fn lookup_tcp(source: SocketAddr, destination: SocketAddr) -> io::Result<Attribution> {
    let (source, destination) = (canonical(source), canonical(destination));
    if source.is_ipv4() != destination.is_ipv4() {
        return Ok(Attribution::Missing);
    }
    let family = if source.is_ipv4() { AF_INET } else { AF_INET6 };
    let query = |out, length| unsafe {
        GetExtendedTcpTable(
            out,
            length,
            0,
            family.into(),
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    let mut buf = Vec::with_capacity(INITIAL_TABLE_WORDS);
    table_into(&mut buf, query)?;
    if source.is_ipv4() {
        attributed(rows::<MIB_TCPROW_OWNER_PID>(&buf)?.filter_map(|row| {
            let local = v4(row.dwLocalAddr, row.dwLocalPort);
            let remote = v4(row.dwRemoteAddr, row.dwRemotePort);
            (source == local && destination == remote).then_some(row.dwOwningPid)
        }))
    } else {
        attributed(rows::<MIB_TCP6ROW_OWNER_PID>(&buf)?.filter_map(|row| {
            let local = v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
            let remote = v6(row.ucRemoteAddr, row.dwRemoteScopeId, row.dwRemotePort);
            (matches_socket(source, local) && matches_socket(destination, remote))
                .then_some(row.dwOwningPid)
        }))
    }
}

pub fn lookup_udp(source: SocketAddr) -> io::Result<Attribution> {
    let source = canonical(source);
    let mut buf = Vec::with_capacity(INITIAL_TABLE_WORDS / 2);
    if source.is_ipv4() {
        let query_v4 = |out, length| unsafe {
            GetExtendedUdpTable(out, length, 0, AF_INET.into(), UDP_TABLE_OWNER_PID, 0)
        };
        table_into(&mut buf, query_v4)?;
        let mut pids = Vec::new();
        for row in rows::<MIB_UDPROW_OWNER_PID>(&buf)? {
            let local = v4(row.dwLocalAddr, row.dwLocalPort);
            if matches_udp(source, local) && row.dwOwningPid != 0 {
                pids.push(row.dwOwningPid);
            }
        }
        let query_v6 = |out, length| unsafe {
            GetExtendedUdpTable(out, length, 0, AF_INET6.into(), UDP_TABLE_OWNER_PID, 0)
        };
        if table_into(&mut buf, query_v6).is_ok() {
            for row in rows::<MIB_UDP6ROW_OWNER_PID>(&buf)? {
                let local = v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
                if matches_udp(source, local) && row.dwOwningPid != 0 {
                    pids.push(row.dwOwningPid);
                }
            }
        }
        attributed(pids.into_iter())
    } else {
        let query_v6 = |out, length| unsafe {
            GetExtendedUdpTable(out, length, 0, AF_INET6.into(), UDP_TABLE_OWNER_PID, 0)
        };
        table_into(&mut buf, query_v6)?;
        attributed(rows::<MIB_UDP6ROW_OWNER_PID>(&buf)?.filter_map(|row| {
            let local = v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
            matches_udp(source, local).then_some(row.dwOwningPid)
        }))
    }
}

fn is_link_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn normalize_v6(addr: SocketAddrV6) -> SocketAddrV6 {
    let scope = if is_link_local_v6(*addr.ip()) {
        addr.scope_id()
    } else {
        0
    };
    SocketAddrV6::new(*addr.ip(), addr.port(), 0, scope)
}

fn zero_scope(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0).into(),
    }
}

fn matches_socket(query: SocketAddr, row: SocketAddr) -> bool {
    match (query, row) {
        (SocketAddr::V4(q), SocketAddr::V4(r)) => q == r,
        (SocketAddr::V6(q), SocketAddr::V6(r)) => {
            q.port() == r.port()
                && q.ip() == r.ip()
                && (!is_link_local_v6(*q.ip()) || q.scope_id() == 0 || q.scope_id() == r.scope_id())
        }
        _ => false,
    }
}

fn matches_udp(source: SocketAddr, local: SocketAddr) -> bool {
    let source = canonical(source);
    if source.port() != local.port() {
        return false;
    }
    match (source, local) {
        (SocketAddr::V4(src), SocketAddr::V4(loc)) => {
            src.ip() == loc.ip() || loc.ip().is_unspecified()
        }
        (SocketAddr::V4(src), SocketAddr::V6(loc)) => {
            loc.ip().is_unspecified()
                || loc
                    .ip()
                    .to_ipv4_mapped()
                    .is_some_and(|ip| ip == *src.ip() || ip.is_unspecified())
        }
        (SocketAddr::V6(_), SocketAddr::V6(loc)) => {
            loc.ip().is_unspecified() || matches_socket(source, local)
        }
        (SocketAddr::V6(_), SocketAddr::V4(_)) => false,
    }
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

/// Queries a Windows IP Helper table into a reusable scratch buffer, skipping the
/// initial size-probe syscall whenever the existing buffer capacity is large enough.
fn table_into(
    words: &mut Vec<u32>,
    query: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32,
) -> io::Result<()> {
    let initial_words = words.capacity().max(INITIAL_TABLE_WORDS);
    if words.len() < initial_words {
        words.resize(initial_words, 0);
    }
    words[0] = 0;
    let mut size = u32::try_from(words.len().saturating_mul(4)).unwrap_or(u32::MAX);
    for _ in 0..4 {
        match query(words.as_mut_ptr().cast(), &mut size) {
            0 => return Ok(()),
            ERROR_INSUFFICIENT_BUFFER => {
                if !(4..=16 * 1024 * 1024).contains(&size) {
                    return Err(io::Error::other("invalid socket table size"));
                }
                // Add a small headroom margin so burst growth doesn't immediately retry.
                let needed = (size as usize).div_ceil(4).saturating_add(1024);
                words.resize(needed, 0);
                size = u32::try_from(words.len().saturating_mul(4)).unwrap_or(u32::MAX);
            }
            error => return Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
    // Fallback to explicit size probe if the table grew repeatedly.
    let mut probe = 0u32;
    let signal = query(null_mut(), &mut probe);
    if signal != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(signal as i32));
    }
    if !(4..=16 * 1024 * 1024).contains(&probe) {
        return Err(io::Error::other("invalid socket table size"));
    }
    words.resize((probe as usize).div_ceil(4), 0);
    size = probe;
    match query(words.as_mut_ptr().cast(), &mut size) {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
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
            .map_or_else(|| normalize_v6(v6).into(), |ip| (ip, v6.port()).into()),
        SocketAddr::V4(_) => socket,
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
        assert_eq!(
            lookup_tcp_cached(
                client.local_addr().unwrap(),
                tcp.local_addr().unwrap(),
                Duration::from_millis(20),
            )
            .unwrap(),
            expected
        );
        assert_eq!(
            lookup_tcp_fast_hit(
                client.local_addr().unwrap(),
                tcp.local_addr().unwrap(),
                Duration::from_millis(20),
            ),
            Some(expected)
        );
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(lookup_udp(udp.local_addr().unwrap()).unwrap(), expected);
        assert_eq!(
            lookup_udp_cached(udp.local_addr().unwrap(), Duration::from_millis(20)).unwrap(),
            expected
        );
    }

    #[test]
    fn a_shared_udp_endpoint_does_not_get_an_arbitrary_owner() {
        assert_eq!(
            attributed([101, 102].into_iter()).unwrap(),
            Attribution::Ambiguous
        );
    }

    #[test]
    fn ipv4_udp_matches_dual_stack_v6_wildcard_and_ipv4_mapped_sockets() {
        let mut map: HashMap<u16, Vec<(SocketAddr, u32)>> = HashMap::new();
        map.insert(53000, vec![("[::]:53000".parse().unwrap(), 4242)]);
        map.insert(
            54000,
            vec![
                ("[::ffff:192.168.1.10]:54000".parse().unwrap(), 5151),
                ("[::ffff:192.168.1.11]:54000".parse().unwrap(), 6161),
            ],
        );
        map.insert(55000, vec![("[2001:db8::1]:55000".parse().unwrap(), 7171)]);

        let v4_wildcard_src: SocketAddr = "192.168.1.10:53000".parse().unwrap();
        assert!(matches_udp(v4_wildcard_src, "[::]:53000".parse().unwrap()));
        assert_eq!(
            UdpCache::resolve_from_map(&map, v4_wildcard_src),
            Attribution::Known { pid: 4242 }
        );

        let v4_mapped_src: SocketAddr = "192.168.1.10:54000".parse().unwrap();
        assert!(matches_udp(
            v4_mapped_src,
            "[::ffff:192.168.1.10]:54000".parse().unwrap()
        ));
        assert!(!matches_udp(
            v4_mapped_src,
            "[::ffff:192.168.1.11]:54000".parse().unwrap()
        ));
        assert_eq!(
            UdpCache::resolve_from_map(&map, v4_mapped_src),
            Attribution::Known { pid: 5151 }
        );

        // Non-mapped IPv6 socket does not match an IPv4 packet.
        assert_eq!(
            UdpCache::resolve_from_map(&map, "192.168.1.10:55000".parse().unwrap()),
            Attribution::Missing
        );
    }

    #[test]
    fn cross_family_udp_ambiguity_returns_ambiguous_and_same_pid_stays_known() {
        let mut map: HashMap<u16, Vec<(SocketAddr, u32)>> = HashMap::new();
        map.insert(
            6000,
            vec![
                ("0.0.0.0:6000".parse().unwrap(), 101),
                ("[::]:6000".parse().unwrap(), 202),
            ],
        );
        map.insert(
            6001,
            vec![
                ("0.0.0.0:6001".parse().unwrap(), 303),
                ("[::]:6001".parse().unwrap(), 303),
            ],
        );

        let v4_conflict: SocketAddr = "192.168.1.10:6000".parse().unwrap();
        assert_eq!(
            UdpCache::resolve_from_map(&map, v4_conflict),
            Attribution::Ambiguous
        );

        // Native IPv6 packet only matches the AF_INET6 socket, never 0.0.0.0.
        let v6_native: SocketAddr = "[2001:db8::1]:6000".parse().unwrap();
        assert_eq!(
            UdpCache::resolve_from_map(&map, v6_native),
            Attribution::Known { pid: 202 }
        );

        let v4_same_pid: SocketAddr = "192.168.1.10:6001".parse().unwrap();
        assert_eq!(
            UdpCache::resolve_from_map(&map, v4_same_pid),
            Attribution::Known { pid: 303 }
        );
    }

    #[test]
    fn ipv6_packet_with_zero_scope_id_matches_nonzero_windows_table_scope_id() {
        // Global IPv6 address with non-zero Windows dwLocalScopeId / dwRemoteScopeId.
        let global_local_row: SocketAddr =
            SocketAddrV6::new("2001:db8::1".parse().unwrap(), 51000, 0, 7).into();
        let global_remote_row: SocketAddr =
            SocketAddrV6::new("2606:4700::1".parse().unwrap(), 443, 0, 3).into();
        let global_local_tun: SocketAddr =
            SocketAddrV6::new("2001:db8::1".parse().unwrap(), 51000, 0, 0).into();
        let global_remote_tun: SocketAddr =
            SocketAddrV6::new("2606:4700::1".parse().unwrap(), 443, 0, 0).into();

        assert!(matches_socket(global_local_tun, global_local_row));
        assert!(matches_socket(global_remote_tun, global_remote_row));
        assert!(matches_udp(global_local_tun, global_local_row));

        let mut tcp_map = HashMap::new();
        insert_tcp_v6(&mut tcp_map, global_local_row, global_remote_row, 8080);
        assert_eq!(
            resolve_tcp_from_map(&tcp_map, global_local_tun, global_remote_tun),
            Attribution::Known { pid: 8080 }
        );

        let mut udp_map: HashMap<u16, Vec<(SocketAddr, u32)>> = HashMap::new();
        udp_map.insert(51000, vec![(global_local_row, 8080)]);
        assert_eq!(
            UdpCache::resolve_from_map(&udp_map, global_local_tun),
            Attribution::Known { pid: 8080 }
        );

        // Link-local IPv6 row with non-zero scope_id matches TUN packet (scope_id == 0)
        // and exact scope_id, while rejecting a mismatched non-zero scope_id.
        let ll_local_if12: SocketAddr =
            SocketAddrV6::new("fe80::1".parse().unwrap(), 52000, 0, 12).into();
        let ll_remote_if12: SocketAddr =
            SocketAddrV6::new("fe80::2".parse().unwrap(), 443, 0, 12).into();
        let ll_local_if13: SocketAddr =
            SocketAddrV6::new("fe80::1".parse().unwrap(), 52000, 0, 13).into();
        let ll_remote_if13: SocketAddr =
            SocketAddrV6::new("fe80::2".parse().unwrap(), 443, 0, 13).into();
        let ll_local_tun: SocketAddr =
            SocketAddrV6::new("fe80::1".parse().unwrap(), 52000, 0, 0).into();
        let ll_remote_tun: SocketAddr =
            SocketAddrV6::new("fe80::2".parse().unwrap(), 443, 0, 0).into();

        assert!(matches_socket(ll_local_tun, ll_local_if12));
        assert!(matches_socket(ll_local_if12, ll_local_if12));
        assert!(!matches_socket(ll_local_if13, ll_local_if12));
        assert!(matches_udp(ll_local_tun, ll_local_if12));
        assert!(!matches_udp(ll_local_if13, ll_local_if12));

        let mut ll_tcp_map = HashMap::new();
        insert_tcp_v6(&mut ll_tcp_map, ll_local_if12, ll_remote_if12, 9001);
        assert_eq!(
            resolve_tcp_from_map(&ll_tcp_map, ll_local_tun, ll_remote_tun),
            Attribution::Known { pid: 9001 }
        );
        assert_eq!(
            resolve_tcp_from_map(&ll_tcp_map, ll_local_if12, ll_remote_if12),
            Attribution::Known { pid: 9001 }
        );
        assert_eq!(
            resolve_tcp_from_map(&ll_tcp_map, ll_local_if13, ll_remote_if13),
            Attribution::Missing
        );

        // Two link-local rows on different scopes with different PIDs are ambiguous for scope_id == 0.
        insert_tcp_v6(&mut ll_tcp_map, ll_local_if13, ll_remote_if13, 9002);
        assert_eq!(
            resolve_tcp_from_map(&ll_tcp_map, ll_local_tun, ll_remote_tun),
            Attribution::Ambiguous
        );
        assert_eq!(
            resolve_tcp_from_map(&ll_tcp_map, ll_local_if12, ll_remote_if12),
            Attribution::Known { pid: 9001 }
        );
    }
}
