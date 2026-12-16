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
                let key = (
                    v6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort),
                    v6(row.ucRemoteAddr, row.dwRemoteScopeId, row.dwRemotePort),
                );
                merge_attribution(&mut next, key, row.dwOwningPid);
            }
        }
        let result = next
            .get(&(source, destination))
            .copied()
            .unwrap_or(Attribution::Missing);
        let mut guard = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        *guard = (Some(Instant::now()), next);
        Ok(result)
    }
}

type UdpSnapshot = (Option<Instant>, HashMap<u16, Vec<(SocketAddr, u32)>>);

struct UdpCache {
    // Keyed by local port -> list of (local SocketAddr, pid) so wildcard matching stays exact.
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

    fn lookup_cached(
        &self,
        source: SocketAddr,
        ipv4: bool,
        max_age: Duration,
    ) -> io::Result<Attribution> {
        if let Some(hit) = self.fast_hit(source, max_age) {
            return Ok(hit);
        }
        let mut buf = self.refresh.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = self.fast_hit(source, max_age) {
            return Ok(hit);
        }
        let family = if ipv4 { AF_INET } else { AF_INET6 };
        let query = |out, length| unsafe {
            GetExtendedUdpTable(out, length, 0, family.into(), UDP_TABLE_OWNER_PID, 0)
        };
        table_into(&mut buf, query)?;
        let mut next: HashMap<u16, Vec<(SocketAddr, u32)>> = HashMap::new();
        if ipv4 {
            for row in rows::<MIB_UDPROW_OWNER_PID>(&buf)? {
                if row.dwOwningPid == 0 {
                    continue;
                }
                let local = v4(row.dwLocalAddr, row.dwLocalPort);
                next.entry(local.port())
                    .or_default()
                    .push((local, row.dwOwningPid));
            }
        } else {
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

fn udp_cache(ipv4: bool) -> &'static UdpCache {
    static V4: OnceLock<UdpCache> = OnceLock::new();
    static V6: OnceLock<UdpCache> = OnceLock::new();
    if ipv4 {
        V4.get_or_init(UdpCache::new)
    } else {
        V6.get_or_init(UdpCache::new)
    }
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
    udp_cache(source.is_ipv4()).fast_hit(source, max_age)
}

/// Single-flight cached UDP owner lookup; refreshes immediately on cache miss or stale snapshot.
pub fn lookup_udp_cached(source: SocketAddr, max_age: Duration) -> io::Result<Attribution> {
    let source = canonical(source);
    udp_cache(source.is_ipv4()).lookup_cached(source, source.is_ipv4(), max_age)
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
    let mut buf = Vec::with_capacity(INITIAL_TABLE_WORDS / 2);
    table_into(&mut buf, query)?;
    if source.is_ipv4() {
        attributed(rows::<MIB_UDPROW_OWNER_PID>(&buf)?.filter_map(|row| {
            let local = v4(row.dwLocalAddr, row.dwLocalPort);
            matches_udp(source, local).then_some(row.dwOwningPid)
        }))
    } else {
        attributed(rows::<MIB_UDP6ROW_OWNER_PID>(&buf)?.filter_map(|row| {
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
}
