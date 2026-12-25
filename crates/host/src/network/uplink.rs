use std::{
    ffi::c_void,
    io,
    mem::MaybeUninit,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::Notify;
use vpn_vless::{SocketHandle, SocketProtector};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::{
                CancelMibChangeNotify2, ConvertInterfaceGuidToLuid, ConvertInterfaceIndexToLuid,
                ConvertInterfaceLuidToGuid, FreeMibTable, GetIfEntry2, GetIpForwardTable2,
                GetIpInterfaceEntry, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2,
                MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
                MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MibInitialNotification,
                NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
            },
            Ndis::{IfOperStatusUp, NET_LUID_LH},
        },
        Networking::WinSock::{
            ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IP_MULTICAST_IF, IP_UNICAST_IF,
            IPPROTO_IP, IPPROTO_IPV6, IPV6_MULTICAST_IF, IPV6_UNICAST_IF, SO_PROTOCOL_INFOW,
            SOCK_DGRAM, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW, getsockopt,
            setsockopt,
        },
    },
    core::GUID,
};

const OBSERVATION_TTL: Duration = Duration::from_millis(500);
pub const NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_millis(150);
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;

#[derive(Clone, Copy, Default)]
struct Observation {
    ipv4: Option<u32>,
    ipv6: Option<u32>,
}

pub type PhysicalGateway = (u64, std::net::IpAddr);

#[derive(PartialEq, Eq, Clone, Debug)]
struct PathSample {
    indices: (Option<u32>, Option<u32>),
    gateways: (Option<PhysicalGateway>, Option<PhysicalGateway>),
    addresses: Vec<std::net::IpAddr>,
}
fn changed(last: &mut Option<PathSample>, now: PathSample) -> bool {
    let different = last.as_ref().is_some_and(|prior| prior != &now);
    *last = Some(now);
    different
}

fn addresses(obs: Observation) -> Option<Vec<std::net::IpAddr>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    if unsafe { GetUnicastIpAddressTable(0, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let mut out = Vec::new();
    // Windows owns the variable-size table until FreeMibTable. Read only initialized fields.
    unsafe {
        let start = (&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
        for n in 0..(*table).NumEntries as usize {
            let row = start.add(n);
            if let Some(ip) = sockaddr_inet_to_ip(&(*row).Address)
                && Some((*row).InterfaceIndex) == if ip.is_ipv4() { obs.ipv4 } else { obs.ipv6 }
            {
                out.push(ip);
            }
        }
        FreeMibTable(table.cast());
    }
    out.sort_unstable();
    Some(out)
}

pub struct PhysicalEgress {
    approved: Vec<GUID>,
    virtual_luid: u64,
    observation: Mutex<Option<(Instant, u64, Observation)>>,
    generation: AtomicU64,
    last_path: Mutex<Option<PathSample>>,
    sampled_at: Mutex<Instant>,
}

impl PhysicalEgress {
    pub fn new(index: u32, fallback: &[u32], virtual_luid: u64) -> io::Result<Self> {
        if fallback.len() > 32 {
            return Err(io::Error::other("too many approved uplinks"));
        }
        if index == 0 {
            return Err(io::Error::other(
                "uplink cannot identify the Yokaze adapter",
            ));
        }
        let mut approved = Vec::new();
        for (pos, candidate) in std::iter::once(index)
            .chain(fallback.iter().copied())
            .enumerate()
        {
            if candidate == 0 {
                if pos == 0 {
                    return Err(io::Error::other(
                        "uplink cannot identify the Yokaze adapter",
                    ));
                }
                continue;
            }
            let mut luid = NET_LUID_LH::default();
            let status = unsafe { ConvertInterfaceIndexToLuid(candidate, &mut luid) };
            if status != 0 {
                if pos == 0 {
                    return Err(io::Error::from_raw_os_error(status as i32));
                }
                continue;
            }
            if unsafe { luid.Value } == virtual_luid {
                if pos == 0 {
                    return Err(io::Error::other(
                        "uplink cannot identify the Yokaze adapter",
                    ));
                }
                continue;
            }
            let mut guid = GUID::default();
            let status = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
            if status != 0 {
                if pos == 0 {
                    return Err(io::Error::from_raw_os_error(status as i32));
                }
                continue;
            }
            if !approved.iter().any(|g| same_guid(g, &guid)) {
                approved.push(guid);
            }
        }
        Ok(Self {
            approved,
            virtual_luid,
            observation: Mutex::new(None),
            generation: AtomicU64::new(1),
            last_path: Mutex::new(None),
            sampled_at: Mutex::new(Instant::now()),
        })
    }

    /// Force immediate re-discovery of the active physical uplink (e.g. on power resume or route change).
    pub fn invalidate(&self) -> Option<u32> {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.observation.lock() {
            *guard = None;
        }
        if let Ok(mut last) = self.last_path.lock() {
            *last = None;
        }
        self.current_index()
    }

    /// Re-evaluate the path at most once per observation window, including same-NIC DHCP and IPv6.
    pub fn poll_roam(&self) -> Option<u32> {
        let mut last = self.last_path.lock().ok()?;
        if last.is_some() && self.sampled_at.lock().ok()?.elapsed() < Duration::from_secs(1) {
            return None;
        }
        *self.sampled_at.lock().ok()? = Instant::now();
        let obs = self.observe();
        let sample = PathSample {
            indices: (obs.ipv4, obs.ipv6),
            gateways: self.active_gateways(),
            addresses: addresses(obs)?,
        };
        changed(&mut last, sample)
            .then_some(obs.ipv4.or(obs.ipv6))
            .flatten()
    }

    /// Re-evaluate the active physical path immediately in response to a native OS
    /// interface/address/route change callback, bypassing the 1s poll throttle and cache TTL.
    pub fn poll_roam_immediate(&self) -> Option<u32> {
        if let Ok(mut guard) = self.observation.lock() {
            *guard = None;
        }
        let mut last = self.last_path.lock().ok()?;
        if let Ok(mut sampled) = self.sampled_at.lock() {
            *sampled = Instant::now();
        }
        let obs = self.observe();
        let sample = PathSample {
            indices: (obs.ipv4, obs.ipv6),
            gateways: self.active_gateways(),
            addresses: addresses(obs)?,
        };
        changed(&mut last, sample)
            .then_some(obs.ipv4.or(obs.ipv6))
            .flatten()
    }

    /// Queries the current physical uplink interface MTU (`MIB_IF_ROW2.Mtu`) via `GetIfEntry2`.
    pub fn current_mtu(&self) -> Option<u32> {
        let index = self.current_index()?;
        let mut row = MIB_IF_ROW2::default();
        if unsafe { ConvertInterfaceIndexToLuid(index, &mut row.InterfaceLuid) } != 0
            || unsafe { row.InterfaceLuid.Value } == self.virtual_luid
            || unsafe { GetIfEntry2(&mut row) } != 0
        {
            return None;
        }
        (row.Mtu >= 576).then_some(row.Mtu)
    }

    fn observe(&self) -> Observation {
        let now_gen = self.generation.load(Ordering::Acquire);
        if let Ok(guard) = self.observation.lock()
            && let Some((at, seen_gen, obs)) = *guard
            && seen_gen == now_gen
            && at.elapsed() < OBSERVATION_TTL
        {
            return obs;
        }
        let approved_up = self.first_approved_up();
        let ipv4 =
            best_default_route_uplink(AF_INET, self.virtual_luid, &self.approved).or(approved_up);
        let ipv6 = best_default_route_uplink(AF_INET6, self.virtual_luid, &self.approved).or(ipv4);
        let obs = Observation { ipv4, ipv6 };
        if let Ok(mut guard) = self.observation.lock() {
            *guard = Some((Instant::now(), now_gen, obs));
        }
        obs
    }

    fn first_approved_up(&self) -> Option<u32> {
        self.approved.iter().find_map(|guid| {
            let mut row = MIB_IF_ROW2::default();
            if unsafe { ConvertInterfaceGuidToLuid(guid, &mut row.InterfaceLuid) } != 0
                || unsafe { GetIfEntry2(&mut row) } != 0
                || is_yokaze_or_virtual_row(&row, self.virtual_luid)
            {
                return None;
            }
            Some(row.InterfaceIndex)
        })
    }

    pub fn current_index(&self) -> Option<u32> {
        let obs = self.observe();
        obs.ipv4.or(obs.ipv6)
    }

    /// Returns the active physical `(InterfaceLuid, NextHopIp)` gateways for IPv4 and IPv6
    /// default routes so `KernelOffloadManager` can install `/32` and `/128` host routes
    /// directly onto the hardware NIC.
    pub fn active_gateways(&self) -> (Option<PhysicalGateway>, Option<PhysicalGateway>) {
        (
            best_default_route_gateway(AF_INET, self.virtual_luid, &self.approved),
            best_default_route_gateway(AF_INET6, self.virtual_luid, &self.approved),
        )
    }

    fn protect_raw(&self, raw_socket: usize) -> io::Result<()> {
        let obs = self.observe();
        let mut info = WSAPROTOCOL_INFOW::default();
        let mut size = size_of::<WSAPROTOCOL_INFOW>() as i32;
        if unsafe {
            getsockopt(
                raw_socket,
                SOL_SOCKET,
                SO_PROTOCOL_INFOW,
                (&raw mut info).cast(),
                &mut size,
            )
        } == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        let (level, unicast_opt, multicast_opt, bytes) = match info.iAddressFamily {
            family if family == i32::from(AF_INET) => {
                let index = obs
                    .ipv4
                    .or(obs.ipv6)
                    .ok_or_else(|| io::Error::other("no approved uplink is available"))?;
                (
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    IP_MULTICAST_IF,
                    index.to_be_bytes(),
                )
            }
            family if family == i32::from(AF_INET6) => {
                let index = obs
                    .ipv6
                    .or(obs.ipv4)
                    .ok_or_else(|| io::Error::other("no approved uplink is available"))?;
                (
                    IPPROTO_IPV6,
                    IPV6_UNICAST_IF,
                    IPV6_MULTICAST_IF,
                    index.to_ne_bytes(),
                )
            }
            _ => {
                return Err(io::Error::other(
                    "socket family cannot be bound to the uplink",
                ));
            }
        };
        if unsafe {
            setsockopt(
                raw_socket,
                level,
                unicast_opt,
                bytes.as_ptr(),
                bytes.len() as i32,
            )
        } == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        // On Windows Winsock, IP_UNICAST_IF / IPV6_UNICAST_IF only govern unicast
        // datagrams. Also pin IP_MULTICAST_IF / IPV6_MULTICAST_IF on UDP sockets so
        // multicast packets can never route back into a lower-metric Wintun adapter.
        if info.iSocketType == SOCK_DGRAM
            && unsafe {
                setsockopt(
                    raw_socket,
                    level,
                    multicast_opt,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                )
            } == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

fn is_benchmark_or_tun_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        // RFC 2544 (`198.18.0.0/15`) is used by Clash/Mihomo (`Meta`), sing-box,
        // and Yokaze as a Fake-IP / TUN gateway subnet, never a real physical ISP gateway.
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }
        std::net::IpAddr::V6(_) => false,
    }
}

fn is_virtual_or_vpn_label(raw: &str) -> bool {
    let s = raw.to_ascii_lowercase();
    const BLOCKED_SUBSTRINGS: &[&str] = &[
        "wintun",
        "yokaze",
        "nexus",
        "wireguard",
        "amnezia",
        "tailscale",
        "radmin",
        "openvpn",
        "tap-windows",
        "tap-win",
        "zerotier",
        "hamachi",
        "mihomo",
        "clash",
        "meta tunnel",
        "sing-box",
        "singbox",
        "hiddify",
        "happ",
        "nekoray",
        "nekobox",
        "vethernet",
        "hyper-v",
        "virtualbox",
        "vmware",
        "npcap",
        "loopback",
        "teredo",
        "isatap",
        "6to4",
        "tunnel",
        "vpn",
    ];
    BLOCKED_SUBSTRINGS.iter().any(|needle| s.contains(needle)) || s.trim() == "meta"
}

fn is_virtual_or_vpn_interface(
    if_type: u32,
    hardware_interface: bool,
    alias: &str,
    desc: &str,
) -> bool {
    if matches!(
        if_type,
        IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
    ) {
        return true;
    }
    // Foreign VPN/virtual Ethernet adapters (Meta/Mihomo, Tailscale, Radmin,
    // Hyper-V vEthernet, TAP-Windows) report `HardwareInterface == false`.
    // Keep `IF_TYPE_PPP` (23) eligible for real residential PPPoE dial-up uplinks,
    // subject to the VPN keyword filter below.
    if !hardware_interface && if_type != IF_TYPE_PPP {
        return true;
    }
    is_virtual_or_vpn_label(alias) || is_virtual_or_vpn_label(desc)
}

fn is_yokaze_or_virtual_row(row: &MIB_IF_ROW2, virtual_luid: u64) -> bool {
    if unsafe { row.InterfaceLuid.Value } == virtual_luid
        || row.InterfaceIndex == 0
        || row.OperStatus != IfOperStatusUp
    {
        return true;
    }
    let hardware_interface = row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
    let len = row
        .Alias
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(row.Alias.len());
    let alias = String::from_utf16_lossy(&row.Alias[..len]);
    let dlen = row
        .Description
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(row.Description.len());
    let desc = String::from_utf16_lossy(&row.Description[..dlen]);
    is_virtual_or_vpn_interface(row.Type, hardware_interface, &alias, &desc)
}

/// Discovers the lowest-metric active physical default-route (`0.0.0.0/0` or `::/0`) interface.
/// Because Full TUN installs split `/1` routes rather than `/0`, the OS physical `/0` route remains
/// visible across Ethernet <-> Wi-Fi <-> USB tether transitions even while Full TUN is active.
fn best_default_route_uplink(
    family: ADDRESS_FAMILY,
    virtual_luid: u64,
    approved: &[GUID],
) -> Option<u32> {
    struct ForwardTable(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for ForwardTable {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FreeMibTable(self.0.cast()) };
            }
        }
    }
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let table = ForwardTable(table);
    let entries: &[MaybeUninit<MIB_IPFORWARD_ROW2>] = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.0).Table).cast(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut best: Option<((u64, bool), u32)> = None;
    for route in entries {
        let (prefix_len, route_luid, route_metric, next_hop) = unsafe {
            let ptr = route.as_ptr();
            (
                (*ptr).DestinationPrefix.PrefixLength,
                (*ptr).InterfaceLuid,
                (*ptr).Metric,
                sockaddr_inet_to_ip(&(*ptr).NextHop),
            )
        };
        if prefix_len != 0 || next_hop.is_some_and(is_benchmark_or_tun_ip) {
            continue;
        }
        let luid = unsafe { route_luid.Value };
        if luid == 0 || luid == virtual_luid {
            continue;
        }
        let mut if_row = MIB_IF_ROW2 {
            InterfaceLuid: route_luid,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut if_row) } != 0
            || is_yokaze_or_virtual_row(&if_row, virtual_luid)
        {
            continue;
        }
        let mut ip_iface = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        unsafe {
            let ptr = ip_iface.as_mut_ptr();
            (*ptr).Family = family;
            (*ptr).InterfaceLuid = route_luid;
        }
        let iface_metric = if unsafe { GetIpInterfaceEntry(ip_iface.as_mut_ptr()) } == 0 {
            u64::from(unsafe { (*ip_iface.as_ptr()).Metric })
        } else {
            0
        };
        let total_metric = u64::from(route_metric).saturating_add(iface_metric);
        let is_approved = approved.iter().any(|g| same_guid(g, &if_row.InterfaceGuid));
        // Lower metric wins; on equal metric, prefer an explicitly approved interface (`!is_approved` == false < true).
        let rank = (total_metric, !is_approved);
        if best.is_none_or(|(best_rank, _)| rank < best_rank) {
            best = Some((rank, if_row.InterfaceIndex));
        }
    }
    best.map(|(_, idx)| idx)
}

fn sockaddr_inet_to_ip(
    addr: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<std::net::IpAddr> {
    unsafe {
        match addr.si_family {
            f if f == AF_INET => {
                let bytes = addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                let ip = std::net::Ipv4Addr::from(bytes);
                (!ip.is_unspecified()).then_some(std::net::IpAddr::V4(ip))
            }
            f if f == AF_INET6 => {
                let ip = std::net::Ipv6Addr::from(addr.Ipv6.sin6_addr.u.Byte);
                (!ip.is_unspecified()).then_some(std::net::IpAddr::V6(ip))
            }
            _ => None,
        }
    }
}

fn best_default_route_gateway(
    family: ADDRESS_FAMILY,
    virtual_luid: u64,
    approved: &[GUID],
) -> Option<(u64, std::net::IpAddr)> {
    struct ForwardTable(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for ForwardTable {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FreeMibTable(self.0.cast()) };
            }
        }
    }
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let table = ForwardTable(table);
    let entries: &[MaybeUninit<MIB_IPFORWARD_ROW2>] = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.0).Table).cast(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut best: Option<((u64, bool), (u64, std::net::IpAddr))> = None;
    for route in entries {
        let (prefix_len, route_luid, route_metric, next_hop) = unsafe {
            let ptr = route.as_ptr();
            (
                (*ptr).DestinationPrefix.PrefixLength,
                (*ptr).InterfaceLuid,
                (*ptr).Metric,
                sockaddr_inet_to_ip(&(*ptr).NextHop),
            )
        };
        let Some(hop_ip) = next_hop else {
            continue;
        };
        if prefix_len != 0 || is_benchmark_or_tun_ip(hop_ip) {
            continue;
        }
        let luid = unsafe { route_luid.Value };
        if luid == 0 || luid == virtual_luid {
            continue;
        }
        let mut if_row = MIB_IF_ROW2 {
            InterfaceLuid: route_luid,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut if_row) } != 0
            || is_yokaze_or_virtual_row(&if_row, virtual_luid)
        {
            continue;
        }
        let mut ip_iface = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        unsafe {
            let ptr = ip_iface.as_mut_ptr();
            (*ptr).Family = family;
            (*ptr).InterfaceLuid = route_luid;
        }
        let iface_metric = if unsafe { GetIpInterfaceEntry(ip_iface.as_mut_ptr()) } == 0 {
            u64::from(unsafe { (*ip_iface.as_ptr()).Metric })
        } else {
            0
        };
        let total_metric = u64::from(route_metric).saturating_add(iface_metric);
        let is_approved = approved.iter().any(|g| same_guid(g, &if_row.InterfaceGuid));
        let rank = (total_metric, !is_approved);
        if best.is_none_or(|(best_rank, _)| rank < best_rank) {
            best = Some((rank, (luid, hop_ip)));
        }
    }
    best.map(|(_, pair)| pair)
}

impl SocketProtector for PhysicalEgress {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        self.protect_raw(socket.raw() as usize)
    }
}

struct WatcherContext {
    notify: Notify,
    events: AtomicU64,
}

impl WatcherContext {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            events: AtomicU64::new(0),
        }
    }

    #[inline]
    fn signal(&self) {
        self.events.fetch_add(1, Ordering::Release);
        self.notify.notify_one();
    }
}

struct NotifyHandle(HANDLE);

// SAFETY: IpHelper notification handles are opaque kernel registration tokens
// that may be cancelled from any thread via `CancelMibChangeNotify2`.
unsafe impl Send for NotifyHandle {}
unsafe impl Sync for NotifyHandle {}

/// RAII wrapper around native Win32 IpHelper network change notifications
/// (`NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange`, `NotifyRouteChange2`).
///
/// `Drop` cancels every registered handle via `CancelMibChangeNotify2` (which synchronizes
/// with any in-flight OS callback) *before* dropping `ctx`, guaranteeing zero use-after-free.
pub struct NetworkChangeWatcher {
    handles: Vec<NotifyHandle>,
    // Kept strictly after `handles` and explicitly kept alive until every handle is cancelled
    // in `Drop::drop`.
    ctx: Arc<WatcherContext>,
}

impl NetworkChangeWatcher {
    /// Registers native Win32 network change callbacks.
    /// Returns `None` if all registrations fail (e.g. restricted sandbox) so the caller can
    /// transparently fall back to periodic polling.
    pub fn start() -> Option<Self> {
        let ctx = Arc::new(WatcherContext::new());
        let ctx_ptr = Arc::as_ptr(&ctx) as *const c_void;
        let mut handles = Vec::with_capacity(3);

        let mut iface_handle: HANDLE = std::ptr::null_mut();
        if unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_ip_interface_change),
                ctx_ptr,
                false,
                &mut iface_handle,
            )
        } == 0
            && !iface_handle.is_null()
        {
            handles.push(NotifyHandle(iface_handle));
        }

        let mut addr_handle: HANDLE = std::ptr::null_mut();
        if unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(on_unicast_ip_change),
                ctx_ptr,
                false,
                &mut addr_handle,
            )
        } == 0
            && !addr_handle.is_null()
        {
            handles.push(NotifyHandle(addr_handle));
        }

        let mut route_handle: HANDLE = std::ptr::null_mut();
        if unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                ctx_ptr,
                false,
                &mut route_handle,
            )
        } == 0
            && !route_handle.is_null()
        {
            handles.push(NotifyHandle(route_handle));
        }

        if handles.is_empty() {
            return None;
        }
        Some(Self { handles, ctx })
    }

    pub fn registered_count(&self) -> usize {
        self.handles.len()
    }

    #[cfg(test)]
    pub fn event_count(&self) -> u64 {
        self.ctx.events.load(Ordering::Acquire)
    }

    /// Waits for a single OS network change notification.
    pub async fn changed(&self) {
        self.ctx.notify.notified().await;
    }

    /// Waits for an OS network change notification and coalesces any burst arriving within
    /// `debounce` into a single wakeup.
    #[allow(dead_code)]
    pub async fn wait_debounced(&self, debounce: Duration) {
        wait_debounced(&self.ctx.notify, debounce).await;
    }
}

impl Drop for NetworkChangeWatcher {
    fn drop(&mut self) {
        // Cancel every OS callback FIRST; `CancelMibChangeNotify2` blocks until any in-flight
        // callback finishes, guaranteeing `self.ctx` can be safely dropped afterward.
        for handle in self.handles.drain(..) {
            if !handle.0.is_null() {
                unsafe {
                    CancelMibChangeNotify2(handle.0);
                }
            }
        }
    }
}

unsafe extern "system" fn on_ip_interface_change(
    caller_context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    if notification_type == MibInitialNotification || caller_context.is_null() {
        return;
    }
    let ctx = unsafe { &*(caller_context as *const WatcherContext) };
    ctx.signal();
}

unsafe extern "system" fn on_unicast_ip_change(
    caller_context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    if notification_type == MibInitialNotification || caller_context.is_null() {
        return;
    }
    let ctx = unsafe { &*(caller_context as *const WatcherContext) };
    ctx.signal();
}

unsafe extern "system" fn on_route_change(
    caller_context: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    if notification_type == MibInitialNotification || caller_context.is_null() {
        return;
    }
    let ctx = unsafe { &*(caller_context as *const WatcherContext) };
    ctx.signal();
}

/// Awaits one notification on `notify`, then drains any follow-up burst arriving within
/// `debounce` so rapid DHCP/interface/route storms coalesce into one roam pass.
pub async fn wait_debounced(notify: &Notify, debounce: Duration) {
    notify.notified().await;
    if debounce.is_zero() {
        return;
    }
    let timer = tokio::time::sleep(debounce);
    tokio::pin!(timer);
    loop {
        tokio::select! {
            biased;
            _ = &mut timer => break,
            _ = notify.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dhcp_and_ipv6_changes_without_repeating_events() {
        let mut last = None;
        let mut now = PathSample {
            indices: (Some(1), None),
            gateways: (None, None),
            addresses: vec![],
        };
        assert!(!changed(&mut last, now.clone()));
        now.addresses.push("192.0.2.1".parse().unwrap());
        assert!(changed(&mut last, now.clone()));
        assert!(!changed(&mut last, now.clone()));
        now.indices.1 = Some(3);
        assert!(changed(&mut last, now));
    }
    #[test]
    fn rejects_zero_index_and_filters_loopback_and_foreign_vpn_tunnels() {
        assert!(PhysicalEgress::new(0, &[], 12345).is_err());
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: 1,
            OperStatus: IfOperStatusUp,
            Type: IF_TYPE_SOFTWARE_LOOPBACK,
            ..Default::default()
        };
        assert!(is_yokaze_or_virtual_row(&row, 999));

        // Hardware Ethernet passes, while same interface matching our own virtual LUID is rejected.
        row.Type = 6; // IF_TYPE_ETHERNET_CSMACD
        row.InterfaceAndOperStatusFlags._bitfield = 1; // HardwareInterface = true
        assert!(!is_yokaze_or_virtual_row(&row, 999));
        row.InterfaceLuid.Value = 999;
        assert!(is_yokaze_or_virtual_row(&row, 999));

        // Foreign VPN & virtual TUN adapters must never be selected as physical uplinks.
        assert!(is_virtual_or_vpn_interface(
            IF_TYPE_PROP_VIRTUAL,
            false,
            "Meta",
            "Meta Tunnel"
        ));
        assert!(is_virtual_or_vpn_interface(
            IF_TYPE_PROP_VIRTUAL,
            false,
            "Tailscale",
            "Tailscale Tunnel"
        ));
        assert!(is_virtual_or_vpn_interface(
            6,
            false,
            "Radmin VPN",
            "Famatech Radmin VPN Ethernet Adapter"
        ));
        assert!(is_virtual_or_vpn_interface(
            6,
            false,
            "vEthernet (Default Switch)",
            "Hyper-V Virtual Ethernet Adapter"
        ));
        assert!(is_virtual_or_vpn_interface(
            6,
            false,
            "Ethernet 2",
            "TAP-Windows Adapter V9"
        ));

        // Real hardware NICs and residential PPPoE dial-up remain eligible.
        assert!(!is_virtual_or_vpn_interface(
            6,
            true,
            "Ethernet",
            "Realtek Gaming GbE Family Controller"
        ));
        assert!(!is_virtual_or_vpn_interface(
            71,
            true,
            "Wi-Fi",
            "Intel(R) Wi-Fi 6E AX210"
        ));
        assert!(!is_virtual_or_vpn_interface(
            IF_TYPE_PPP,
            false,
            "Broadband Connection",
            "WAN Miniport (PPPOE)"
        ));

        // RFC 2544 (`198.18.0.0/15`) Fake-IP/TUN gateways are rejected, normal ISP gateways pass.
        assert!(is_benchmark_or_tun_ip("198.18.0.2".parse().unwrap()));
        assert!(is_benchmark_or_tun_ip("198.19.254.1".parse().unwrap()));
        assert!(!is_benchmark_or_tun_ip("192.168.3.1".parse().unwrap()));
        assert!(!is_benchmark_or_tun_ip("100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn protects_ipv4_and_ipv6_udp_sockets_with_multicast_if() {
        use std::net::{TcpListener, UdpSocket};
        use std::os::windows::io::AsRawSocket;

        let Some(index) = best_default_route_uplink(AF_INET, 0, &[]) else {
            return;
        };
        let egress = PhysicalEgress::new(index, &[], u64::MAX).expect("valid physical uplink");

        let udp4 = UdpSocket::bind("0.0.0.0:0").unwrap();
        egress
            .protect_raw(udp4.as_raw_socket() as usize)
            .expect("IPv4 UDP protect should set both IP_UNICAST_IF and IP_MULTICAST_IF");

        if let Ok(udp6) = UdpSocket::bind("[::]:0") {
            egress
                .protect_raw(udp6.as_raw_socket() as usize)
                .expect("IPv6 UDP protect should set both IPV6_UNICAST_IF and IPV6_MULTICAST_IF");
        }

        let tcp4 = TcpListener::bind("127.0.0.1:0").unwrap();
        egress
            .protect_raw(tcp4.as_raw_socket() as usize)
            .expect("IPv4 TCP protect should set IP_UNICAST_IF without failing on multicast opt");
    }

    #[tokio::test(start_paused = true)]
    async fn wait_debounced_coalesces_rapid_burst_into_single_wakeup() {
        let notify = Arc::new(Notify::new());
        let wakeups = Arc::new(AtomicU64::new(0));
        let n_task = notify.clone();
        let w_task = wakeups.clone();
        let handle = tokio::spawn(async move {
            for _ in 0..3 {
                wait_debounced(&n_task, NETWORK_CHANGE_DEBOUNCE).await;
                w_task.fetch_add(1, Ordering::AcqRel);
            }
        });

        tokio::task::yield_now().await;
        // Fire a burst of 8 notifications over 70ms (well within the 150ms debounce window).
        for _ in 0..8 {
            notify.notify_one();
            tokio::time::advance(Duration::from_millis(10)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(
            wakeups.load(Ordering::Acquire),
            0,
            "must not wake before debounce window elapses"
        );
        // Advance past the 150ms debounce window so the single coalesced wakeup completes.
        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(
            wakeups.load(Ordering::Acquire),
            1,
            "rapid burst must coalesce into exactly one wakeup"
        );

        // A later distinct event triggers a second wakeup cleanly after another debounce window.
        notify.notify_one();
        tokio::task::yield_now().await;
        tokio::time::advance(NETWORK_CHANGE_DEBOUNCE + Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(wakeups.load(Ordering::Acquire), 2);

        handle.abort();
        let _ = handle.await;
    }

    #[test]
    fn network_change_watcher_creates_and_drops_cleanly_without_mutating_host() {
        let watcher = NetworkChangeWatcher::start();
        if let Some(watcher) = watcher {
            assert!(watcher.registered_count() >= 1);
            assert_eq!(watcher.event_count(), 0);
            drop(watcher);
        }
    }
}
