//! `/32` & `/128` Kernel Route Offload for 100% hardware NIC speed on DIRECT flows.
//!
//! When a flow or service resolves to `DIRECT` in `Full TUN` mode (e.g. Steam, Epic, Battle.net,
//! Riot CDNs, game library folders, or direct regional services), `KernelOffloadManager` installs
//! an exact host route (`/32` IPv4 or `/128` IPv6) directly onto the physical uplink gateway
//! (`Protocol = MIB_IPPROTO_NETMGMT`, `Metric = 3`). Subsequent TCP/UDP packets bypass Wintun and
//! userspace `smoltcp` completely, retaining hardware NIC LSO/RSC offload at `0.0%` service CPU
//! while preserving LAN, WSL2, Docker, Tailscale, Radmin VPN, Fake-IP, and active VPN endpoints.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use ipnet::IpNet;

use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS},
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, DeleteIpForwardEntry2, GetIpForwardEntry2,
            InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    },
};

pub const OFFLOAD_METRIC: u32 = 3;
pub const MAX_OFFLOAD_ROUTES: usize = 512;

/// Returns `true` strictly for public/global unicast WAN addresses safe for `/32` or `/128`
/// physical gateway offload.
pub fn is_offload_eligible(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_offload_eligible_v4(v4),
        IpAddr::V6(v6) => is_offload_eligible_v6(v6),
    }
}

fn is_offload_eligible_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    !(a == 0
        || a == 10
        || a == 25
        || a == 26
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

fn is_offload_eligible_v6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || v6.to_ipv4_mapped().is_some()
    {
        return false;
    }
    let segs = v6.segments();
    !(segs[0] == 0
        || (segs[0] == 0x0064 && segs[1] == 0xff9b)
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80)
}

pub trait OffloadBackend: Send + Sync {
    fn upsert_host_route(&self, ip: IpAddr, uplink_luid: u64, next_hop: IpAddr) -> io::Result<()>;
    fn remove_host_route(&self, ip: IpAddr, uplink_luid: u64, next_hop: IpAddr) -> io::Result<()>;
}

// Wrap MIB_IPFORWARD_ROW2 in MaybeUninit because windows-sys maps Win32 `BOOLEAN`
// fields (`Loopback`, `AutoconfigureAddress`, `Publish`, `Immortal`) to Rust `bool`,
// while `InitializeIpForwardEntry` and `GetIpForwardEntry2` write `0xFF` into them.
// Materializing a Rust `MIB_IPFORWARD_ROW2` by value is instant UB and corrupts
// `Result<MIB_IPFORWARD_ROW2, io::Error>` enum niche optimization.
#[derive(Clone, Copy)]
struct RawForwardRow(MaybeUninit<MIB_IPFORWARD_ROW2>);

impl RawForwardRow {
    fn as_ptr(&self) -> *const MIB_IPFORWARD_ROW2 {
        self.0.as_ptr()
    }

    fn as_mut_ptr(&mut self) -> *mut MIB_IPFORWARD_ROW2 {
        self.0.as_mut_ptr()
    }

    fn is_owned_offload(&self) -> bool {
        // SAFETY: Only reads initialized scalar `Protocol` and `Metric` fields through
        // raw pointer projections without touching any `bool`-typed `BOOLEAN` fields.
        unsafe {
            let ptr = self.0.as_ptr();
            (*ptr).Protocol == MIB_IPPROTO_NETMGMT && (*ptr).Metric == OFFLOAD_METRIC
        }
    }
}

pub struct WindowsOffloadBackend;

impl WindowsOffloadBackend {
    fn build_row(ip: IpAddr, uplink_luid: u64, next_hop: IpAddr) -> io::Result<RawForwardRow> {
        if uplink_luid == 0 || ip.is_ipv4() != next_hop.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mismatched offload route family or missing uplink LUID",
            ));
        }
        let mut row = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
        // SAFETY: Initializes default route lifetimes and writes only via raw pointer
        // projections, never materializing `MIB_IPFORWARD_ROW2` as a Rust value.
        unsafe {
            let ptr = row.as_mut_ptr();
            InitializeIpForwardEntry(ptr);
            (*ptr).InterfaceLuid = NET_LUID_LH { Value: uplink_luid };
            (*ptr).DestinationPrefix.Prefix = sockaddr(ip);
            (*ptr).DestinationPrefix.PrefixLength = if ip.is_ipv4() { 32 } else { 128 };
            (*ptr).NextHop = sockaddr(next_hop);
            (*ptr).Metric = OFFLOAD_METRIC;
            (*ptr).Protocol = MIB_IPPROTO_NETMGMT;
        }
        Ok(RawForwardRow(row))
    }
}

impl OffloadBackend for WindowsOffloadBackend {
    fn upsert_host_route(&self, ip: IpAddr, uplink_luid: u64, next_hop: IpAddr) -> io::Result<()> {
        let row = Self::build_row(ip, uplink_luid, next_hop)?;
        let mut current = row;
        let query = unsafe { GetIpForwardEntry2(current.as_mut_ptr()) };
        match query {
            0 => {
                if current.is_owned_offload() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "refusing to overwrite foreign host route",
                    ))
                }
            }
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => {
                let status = unsafe { CreateIpForwardEntry2(row.as_ptr()) };
                if status == 0 {
                    return Ok(());
                }
                if status == ERROR_OBJECT_ALREADY_EXISTS {
                    let mut check = row;
                    if unsafe { GetIpForwardEntry2(check.as_mut_ptr()) } == 0
                        && check.is_owned_offload()
                    {
                        return Ok(());
                    }
                }
                Err(io::Error::from_raw_os_error(status as i32))
            }
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn remove_host_route(&self, ip: IpAddr, uplink_luid: u64, next_hop: IpAddr) -> io::Result<()> {
        let row = Self::build_row(ip, uplink_luid, next_hop)?;
        let mut current = row;
        let query = unsafe { GetIpForwardEntry2(current.as_mut_ptr()) };
        match query {
            0 => {
                if current.is_owned_offload() {
                    let status = unsafe { DeleteIpForwardEntry2(current.as_ptr()) };
                    if matches!(status, 0 | ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND) {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(status as i32))
                    }
                } else {
                    Ok(())
                }
            }
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MockOffloadBackend {
    routes: Mutex<BTreeMap<IpAddr, (u64, IpAddr)>>,
    pub upserts: AtomicUsize,
    pub removals: AtomicUsize,
}

#[cfg(test)]
impl MockOffloadBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> BTreeMap<IpAddr, (u64, IpAddr)> {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[cfg(test)]
impl OffloadBackend for MockOffloadBackend {
    fn upsert_host_route(&self, ip: IpAddr, uplink_luid: u64, next_hop: IpAddr) -> io::Result<()> {
        if uplink_luid == 0 || ip.is_ipv4() != next_hop.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid mock offload route",
            ));
        }
        self.upserts.fetch_add(1, Ordering::Relaxed);
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ip, (uplink_luid, next_hop));
        Ok(())
    }

    fn remove_host_route(&self, ip: IpAddr, uplink_luid: u64, next_hop: IpAddr) -> io::Result<()> {
        self.removals.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if guard.get(&ip) == Some(&(uplink_luid, next_hop)) {
            guard.remove(&ip);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ActiveRoute {
    seq: u64,
    luid: u64,
    next_hop: IpAddr,
    last_used: Instant,
}

struct OffloadState {
    v4_uplink: Option<(u64, IpAddr)>,
    v6_uplink: Option<(u64, IpAddr)>,
    excluded: HashSet<IpAddr>,
    excluded_cidrs: Vec<IpNet>,
    next_seq: u64,
    active: HashMap<IpAddr, ActiveRoute>,
    lru: BTreeMap<u64, IpAddr>,
}

impl OffloadState {
    fn new(
        v4: Option<(u64, IpAddr)>,
        v6: Option<(u64, IpAddr)>,
        excluded: HashSet<IpAddr>,
        excluded_cidrs: Vec<IpNet>,
    ) -> Self {
        Self {
            v4_uplink: sanitize_uplink(v4, true),
            v6_uplink: sanitize_uplink(v6, false),
            excluded,
            excluded_cidrs,
            next_seq: 1,
            active: HashMap::new(),
            lru: BTreeMap::new(),
        }
    }

    fn bump_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }
}

fn sanitize_uplink(uplink: Option<(u64, IpAddr)>, expect_ipv4: bool) -> Option<(u64, IpAddr)> {
    uplink.filter(|(luid, hop)| *luid != 0 && hop.is_ipv4() == expect_ipv4)
}

/// Bounded (`<= 512` entries) LRU manager for `/32` and `/128` physical-gateway kernel routes.
/// Automatically removes every owned host route when cleared or dropped.
pub struct KernelOffloadManager {
    backend: Arc<dyn OffloadBackend>,
    state: Mutex<OffloadState>,
    active_count: AtomicUsize,
}

impl KernelOffloadManager {
    pub fn new(
        v4: Option<(u64, IpAddr)>,
        v6: Option<(u64, IpAddr)>,
        excluded: HashSet<IpAddr>,
    ) -> Self {
        Self::with_backend(Arc::new(WindowsOffloadBackend), v4, v6, excluded)
    }

    pub fn with_backend(
        backend: Arc<dyn OffloadBackend>,
        v4: Option<(u64, IpAddr)>,
        v6: Option<(u64, IpAddr)>,
        excluded: HashSet<IpAddr>,
    ) -> Self {
        Self {
            backend,
            state: Mutex::new(OffloadState::new(v4, v6, excluded, Vec::new())),
            active_count: AtomicUsize::new(0),
        }
    }

    /// Excludes custom CIDR ranges (such as user-configured Fake-IP pools) from `/32` / `/128` offload.
    pub fn with_excluded_cidrs(self, cidrs: Vec<IpNet>) -> Self {
        if !cidrs.is_empty() {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.excluded_cidrs.extend(cidrs);
        }
        self
    }

    /// Installs or refreshes LRU host routes for eligible public WAN addresses in `ips`.
    pub fn offload_ips(&self, ips: &[IpAddr]) -> usize {
        self.offload_ips_at(ips, Instant::now())
    }

    fn offload_ips_at(&self, ips: &[IpAddr], now: Instant) -> usize {
        if ips.is_empty() {
            return 0;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut offloaded = 0;

        for &ip in ips {
            if !is_offload_eligible(ip)
                || guard.excluded.contains(&ip)
                || guard.excluded_cidrs.iter().any(|net| net.contains(&ip))
            {
                continue;
            }
            if let Some(existing) = guard.active.get(&ip).copied() {
                guard.lru.remove(&existing.seq);
                let seq = guard.bump_seq();
                if let Some(slot) = guard.active.get_mut(&ip) {
                    slot.seq = seq;
                    slot.last_used = now;
                }
                guard.lru.insert(seq, ip);
                offloaded += 1;
                continue;
            }

            let uplink = if ip.is_ipv4() {
                guard.v4_uplink
            } else {
                guard.v6_uplink
            };
            let Some((luid, next_hop)) = uplink else {
                continue;
            };

            if guard.active.len() >= MAX_OFFLOAD_ROUTES
                && let Some((_, oldest_ip)) = guard.lru.pop_first()
                && let Some(evicted) = guard.active.remove(&oldest_ip)
            {
                let _ = self
                    .backend
                    .remove_host_route(oldest_ip, evicted.luid, evicted.next_hop);
            }

            if self.backend.upsert_host_route(ip, luid, next_hop).is_ok() {
                let seq = guard.bump_seq();
                guard.active.insert(
                    ip,
                    ActiveRoute {
                        seq,
                        luid,
                        next_hop,
                        last_used: now,
                    },
                );
                guard.lru.insert(seq, ip);
                offloaded += 1;
            }
        }

        self.active_count
            .store(guard.active.len(), Ordering::Release);
        offloaded
    }

    /// Removes host routes that have been idle for at least `max_idle`.
    pub fn prune_stale(&self, max_idle: Duration) -> usize {
        self.prune_stale_at(Instant::now(), max_idle)
    }

    /// Deterministic variant of [`Self::prune_stale`] using a caller-supplied timestamp.
    pub fn prune_stale_at(&self, now: Instant, max_idle: Duration) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let stale: Vec<(IpAddr, ActiveRoute)> = guard
            .active
            .iter()
            .filter(|(_, route)| now.saturating_duration_since(route.last_used) >= max_idle)
            .map(|(&ip, &route)| (ip, route))
            .collect();
        if stale.is_empty() {
            return 0;
        }
        let mut removed = 0;
        for (ip, route) in stale {
            guard.active.remove(&ip);
            guard.lru.remove(&route.seq);
            let _ = self
                .backend
                .remove_host_route(ip, route.luid, route.next_hop);
            removed += 1;
        }
        self.active_count
            .store(guard.active.len(), Ordering::Release);
        removed
    }

    pub fn count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Cheap read-only count of currently installed `/32` and `/128` offload routes.
    pub fn active_count(&self) -> usize {
        self.count()
    }

    #[cfg(test)]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .contains_key(&ip)
    }

    /// Migrates all active offloaded host routes when the physical uplink changes (e.g. Ethernet -> Wi-Fi).
    pub fn rebind_uplink(&self, v4: Option<(u64, IpAddr)>, v6: Option<(u64, IpAddr)>) {
        let next_v4 = sanitize_uplink(v4, true);
        let next_v6 = sanitize_uplink(v6, false);

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.v4_uplink = next_v4;
        guard.v6_uplink = next_v6;

        let entries: Vec<(IpAddr, ActiveRoute)> =
            guard.active.iter().map(|(&ip, &r)| (ip, r)).collect();

        for (ip, route) in entries {
            let target = if ip.is_ipv4() { next_v4 } else { next_v6 };
            if target == Some((route.luid, route.next_hop)) {
                continue;
            }
            let _ = self
                .backend
                .remove_host_route(ip, route.luid, route.next_hop);
            match target {
                Some((new_luid, new_hop))
                    if self
                        .backend
                        .upsert_host_route(ip, new_luid, new_hop)
                        .is_ok() =>
                {
                    if let Some(slot) = guard.active.get_mut(&ip) {
                        slot.luid = new_luid;
                        slot.next_hop = new_hop;
                    }
                }
                _ => {
                    guard.active.remove(&ip);
                    guard.lru.remove(&route.seq);
                }
            }
        }
        self.active_count
            .store(guard.active.len(), Ordering::Release);
    }

    pub fn clear_all(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (&ip, route) in &guard.active {
            let _ = self
                .backend
                .remove_host_route(ip, route.luid, route.next_hop);
        }
        guard.active.clear();
        guard.lru.clear();
        self.active_count.store(0, Ordering::Release);
    }
}

impl Drop for KernelOffloadManager {
    fn drop(&mut self) {
        self.clear_all();
    }
}

fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(address) => {
            let mut socket = SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            };
            socket.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
            SOCKADDR_INET { Ipv4: socket }
        }
        IpAddr::V6(address) => {
            let mut socket = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            socket.sin6_addr.u.Byte = address.octets();
            SOCKADDR_INET { Ipv6: socket }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_lan_fakeip_tailscale_radmin_and_excluded_vpn_endpoints() {
        let blocked = [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.10.20",
            "100.64.0.1",
            "100.100.100.100",
            "25.10.20.30",
            "26.142.55.19",
            "198.18.0.1",
            "198.19.255.254",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1234",
            "fd00::1",
            "fe80::1",
            "ff02::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_offload_eligible(ip), "must NOT offload {raw}");
        }

        let vpn_endpoint: IpAddr = "185.199.108.153".parse().unwrap();
        let steam_cdn: IpAddr = "155.133.248.10".parse().unwrap();
        let mut excluded = HashSet::new();
        excluded.insert(vpn_endpoint);

        let mock = Arc::new(MockOffloadBackend::new());
        let custom_fake_ip: IpAddr = "11.22.33.44".parse().unwrap();
        let mgr = KernelOffloadManager::with_backend(
            mock.clone(),
            Some((10, "192.168.1.1".parse().unwrap())),
            None,
            excluded,
        )
        .with_excluded_cidrs(vec!["11.22.0.0/16".parse().unwrap()]);
        assert_eq!(
            mgr.offload_ips(&[vpn_endpoint, custom_fake_ip, steam_cdn]),
            1
        );
        assert!(!mgr.contains(vpn_endpoint));
        assert!(!mgr.contains(custom_fake_ip));
        assert!(mgr.contains(steam_cdn));
        assert_eq!(mgr.count(), 1);
        assert_eq!(mgr.active_count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_build_row_survives_initialize_ip_forward_entry_sentinels() {
        let luid = 0x0006_0080_0100_0000u64;
        let v4 = WindowsOffloadBackend::build_row(
            "155.133.248.10".parse().unwrap(),
            luid,
            "192.168.1.1".parse().unwrap(),
        )
        .expect("IPv4 build_row must return Ok without bool UB");
        unsafe {
            let ptr = v4.as_ptr();
            assert_eq!((*ptr).InterfaceLuid.Value, luid);
            assert_eq!((*ptr).DestinationPrefix.PrefixLength, 32);
            assert_eq!((*ptr).Metric, OFFLOAD_METRIC);
            assert_eq!((*ptr).Protocol, MIB_IPPROTO_NETMGMT);
        }
        assert!(v4.is_owned_offload());

        let v6 = WindowsOffloadBackend::build_row(
            "2606:4700:4700::1111".parse().unwrap(),
            luid,
            "fe80::1".parse().unwrap(),
        )
        .expect("IPv6 build_row must return Ok without bool UB");
        unsafe {
            let ptr = v6.as_ptr();
            assert_eq!((*ptr).InterfaceLuid.Value, luid);
            assert_eq!((*ptr).DestinationPrefix.PrefixLength, 128);
            assert_eq!((*ptr).Metric, OFFLOAD_METRIC);
            assert_eq!((*ptr).Protocol, MIB_IPPROTO_NETMGMT);
        }
        assert!(v6.is_owned_offload());

        assert!(
            WindowsOffloadBackend::build_row(
                "155.133.248.10".parse().unwrap(),
                0,
                "192.168.1.1".parse().unwrap(),
            )
            .is_err()
        );
        assert!(
            WindowsOffloadBackend::build_row(
                "155.133.248.10".parse().unwrap(),
                luid,
                "fe80::1".parse().unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_512_lru_rebinds_uplink_and_cleans_on_drop() {
        let mock = Arc::new(MockOffloadBackend::new());
        let gw_eth: IpAddr = "192.168.1.1".parse().unwrap();
        let gw_wifi: IpAddr = "192.168.88.1".parse().unwrap();
        let mgr = KernelOffloadManager::with_backend(
            mock.clone(),
            Some((100, gw_eth)),
            None,
            HashSet::new(),
        );
        let ip_for = |i: usize| IpAddr::V4(Ipv4Addr::new(155, 133, (i >> 8) as u8, i as u8));
        for i in 1..=MAX_OFFLOAD_ROUTES {
            assert_eq!(mgr.offload_ips(&[ip_for(i)]), 1);
        }
        assert_eq!(mgr.offload_ips(&[ip_for(1)]), 1);
        assert_eq!(mgr.offload_ips(&[ip_for(MAX_OFFLOAD_ROUTES + 1)]), 1);
        assert!(mgr.contains(ip_for(1)));
        assert!(!mgr.contains(ip_for(2)));
        assert!(mgr.contains(ip_for(MAX_OFFLOAD_ROUTES + 1)));
        assert_eq!(mgr.count(), MAX_OFFLOAD_ROUTES);

        mgr.rebind_uplink(Some((200, gw_wifi)), None);
        assert!(
            mock.snapshot()
                .values()
                .all(|&(luid, hop)| luid == 200 && hop == gw_wifi)
        );
        drop(mgr);
        assert!(mock.snapshot().is_empty());
    }

    #[test]
    fn prune_stale_removes_idle_routes_and_keeps_recently_refreshed_ones() {
        let mock = Arc::new(MockOffloadBackend::new());
        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        let mgr =
            KernelOffloadManager::with_backend(mock.clone(), Some((100, gw)), None, HashSet::new());
        let ip1: IpAddr = "155.133.1.1".parse().unwrap();
        let ip2: IpAddr = "155.133.1.2".parse().unwrap();
        let ip3: IpAddr = "155.133.1.3".parse().unwrap();
        let ttl = Duration::from_secs(900);
        let t0 = Instant::now();

        assert_eq!(mgr.offload_ips_at(&[ip1, ip2, ip3], t0), 3);
        assert_eq!(mgr.count(), 3);

        // Refresh ip2 at t0 + 600s; ip1 and ip3 remain idle since t0.
        assert_eq!(mgr.offload_ips_at(&[ip2], t0 + Duration::from_secs(600)), 1);

        // At t0 + 900s, ip1 and ip3 hit the 900s idle TTL while ip2 is only 300s idle.
        assert_eq!(mgr.prune_stale_at(t0 + Duration::from_secs(900), ttl), 2);
        assert!(!mgr.contains(ip1));
        assert!(mgr.contains(ip2));
        assert!(!mgr.contains(ip3));
        assert_eq!(mgr.count(), 1);
        assert_eq!(mgr.active_count(), 1);
        assert_eq!(mock.removals.load(Ordering::Relaxed), 2);
        assert_eq!(mock.snapshot().len(), 1);
        assert!(mock.snapshot().contains_key(&ip2));

        // Just before ip2 expires (t0 + 1499s), nothing is pruned.
        assert_eq!(mgr.prune_stale_at(t0 + Duration::from_secs(1499), ttl), 0);
        assert!(mgr.contains(ip2));
        assert_eq!(mgr.count(), 1);
        assert_eq!(mgr.active_count(), 1);

        // At t0 + 1500s, ip2 has been idle for 900s and is pruned cleanly.
        assert_eq!(mgr.prune_stale_at(t0 + Duration::from_secs(1500), ttl), 1);
        assert!(!mgr.contains(ip2));
        assert_eq!(mgr.count(), 0);
        assert_eq!(mock.removals.load(Ordering::Relaxed), 3);
        assert!(mock.snapshot().is_empty());
    }
}
