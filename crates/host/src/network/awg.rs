//! Single-peer raw IP mode. No local proxy or second network adapter.
#[path = "egress_queue.rs"]
mod egress_queue;

// Inline netstack allocates a unique local port per flow. Only order the
// current ready batch. Never await new traffic to fill it.
fn egress_flow(pkt: &[u8]) -> egress_queue::FlowId {
    let (version, proto, offset) = match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 28 && pkt[0] == 0x45 && pkt[6] & 0x3f == 0 && pkt[7] == 0 => {
            (4u64, pkt[9], 20)
        }
        Some(6) if pkt.len() >= 48 => (6, pkt[6], 40),
        _ => return egress_queue::FlowId(0),
    };
    if !matches!(proto, 6 | 17) {
        return egress_queue::FlowId(0);
    }
    let port = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
    egress_queue::FlowId((version << 24) | (u64::from(proto) << 16) | u64::from(port))
}

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use blake2::{
    Blake2s256, Blake2sMac, Digest,
    digest::{Mac, consts::U16},
};
use boringtun::noise::{Tunn, TunnResult, amnezia::AmneziaConfig};
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use rand::Rng;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{Notify, mpsc, watch},
};
use vpn_subscription::awg::{Field, Standalone};
use vpn_vless::SocketProtector;
use xray_core_rs::{
    CoreError, ExternalOutbound, ExternalUdpSession,
    xray_wireguard::{self, FlowLimits, Netstack},
};
use xray_routing::{DomainHostIndex, Target, TargetAddr};
use xray_transport::{
    BoxedTransportStream, CachingDnsResolver, ConfiguredDnsResolver, DnsQueryMetadata,
    DnsQueryStrategy, DnsQueryTransport, DnsQueryTransportKind, DnsResolver, NameServer,
    TransportDialer, TransportError, dns_response_matches_query,
};

use super::journal::Configuration;

#[derive(Default)]
pub(super) struct Traffic {
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

impl Traffic {
    fn total(&self) -> u64 {
        self.sent
            .load(Ordering::Relaxed)
            .saturating_add(self.received.load(Ordering::Relaxed))
    }
}

const DEFAULT_PORT_HOP_INTERVAL: Duration = Duration::from_secs(30);
const AWG_RX_BATCH_LIMIT: usize = 32;
const AWG_TX_BATCH_LIMIT: usize = 32;
const AWG_INBOUND_SLAB_BYTES: usize = 64 * 1024;
// Match msquic/quinn-udp's MAXUSHORT (65535) cap so coalesced datagrams always fit
// cleanly within our 64 KiB `wire` buffer without triggering WSAEINVAL or WSAEMSGSIZE.
const AWG_GRO_MAX_COALESCED_BYTES: u32 = u16::MAX as u32;
const AWG_GSO_MAX_BATCH_BYTES: usize = u16::MAX as usize;
const AWG_GSO_MAX_SEGMENTS: usize = 44;
const AWG_CMSG_SEND_LEN: usize = 64;
const AWG_CMSG_RECV_LEN: usize = 128;

struct PortHopper {
    ranges: Vec<(u16, u16)>,
    interval: Duration,
    next_hop: tokio::time::Instant,
}

impl PortHopper {
    fn new(ranges: Vec<(u16, u16)>, interval: Duration) -> Option<Self> {
        let ranges: Vec<(u16, u16)> = ranges
            .into_iter()
            .filter(|&(start, end)| start != 0 && start <= end)
            .collect();
        let total: u64 = ranges
            .iter()
            .map(|&(start, end)| u64::from(end) - u64::from(start) + 1)
            .sum();
        if total < 2 || interval.is_zero() {
            return None;
        }
        let next_hop = tokio::time::Instant::now() + Self::jittered_interval(interval);
        Some(Self {
            ranges,
            interval,
            next_hop,
        })
    }

    fn jittered_interval(base: Duration) -> Duration {
        let base_ms = base.as_millis().clamp(100, 86_400_000) as u64;
        let spread = (base_ms / 5).max(1);
        let min_ms = base_ms.saturating_sub(spread).max(50);
        let max_ms = base_ms.saturating_add(spread);
        Duration::from_millis(rand::rng().random_range(min_ms..=max_ms))
    }

    fn pick_port(&self, current: u16) -> u16 {
        let total: u64 = self
            .ranges
            .iter()
            .map(|&(start, end)| u64::from(end) - u64::from(start) + 1)
            .sum();
        let mut rng = rand::rng();
        for _ in 0..4 {
            let mut offset = rng.random_range(0..total);
            for &(start, end) in &self.ranges {
                let span = u64::from(end) - u64::from(start) + 1;
                if offset < span {
                    let port = start + offset as u16;
                    if port != current {
                        return port;
                    }
                    break;
                }
                offset -= span;
            }
        }
        for &(start, end) in &self.ranges {
            if start != current {
                return start;
            }
            if end != current {
                return end;
            }
        }
        current
    }

    fn due(&self, now: tokio::time::Instant) -> bool {
        now >= self.next_hop
    }

    fn advance(&mut self, now: tokio::time::Instant) {
        self.next_hop = now + Self::jittered_interval(self.interval);
    }
}

fn parse_endpoint_ports(endpoint: &str) -> io::Result<(&str, Vec<(u16, u16)>)> {
    let (host, raw_ports) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| io::Error::other("invalid AWG endpoint"))?;
    let host = host.trim_matches(['[', ']']);
    if host.is_empty() || raw_ports.is_empty() {
        return Err(io::Error::other("invalid AWG endpoint"));
    }
    let mut ranges = Vec::new();
    for part in raw_ports.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(io::Error::other("invalid AWG endpoint port"));
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u16 = start
                .trim()
                .parse()
                .map_err(|_| io::Error::other("invalid AWG endpoint port"))?;
            let end: u16 = end
                .trim()
                .parse()
                .map_err(|_| io::Error::other("invalid AWG endpoint port"))?;
            if start == 0 || start > end {
                return Err(io::Error::other("invalid AWG endpoint port range"));
            }
            ranges.push((start, end));
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| io::Error::other("invalid AWG endpoint port"))?;
            if port == 0 {
                return Err(io::Error::other("invalid AWG endpoint port"));
            }
            ranges.push((port, port));
        }
    }
    Ok((host, ranges))
}

fn next_timer_interval() -> Duration {
    // Jitter timer ticks (80..=140 ms) to break fixed-cadence keepalive/rekey timing fingerprints.
    Duration::from_millis(rand::rng().random_range(80..=140))
}

#[derive(Clone, Copy)]
enum DrainMode {
    None,
    Decapsulate,
    Timers,
}

#[derive(Default)]
struct RebindRequest {
    pending: AtomicBool,
    wake: Notify,
}

impl RebindRequest {
    fn request(&self) -> bool {
        if !self.pending.swap(true, Ordering::AcqRel) {
            self.wake.notify_one();
        }
        true
    }

    async fn wait(&self) {
        loop {
            if self.pending.swap(false, Ordering::AcqRel) {
                return;
            }
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.pending.swap(false, Ordering::AcqRel) {
                return;
            }
            notified.await;
        }
    }
}

pub(super) struct Peer {
    socket: UdpSocket,
    offload: UdpOffload,
    endpoint: SocketAddr,
    hopper: Option<PortHopper>,
    tunnel: Tunn,
    prelude: Option<Prelude>,
    protector: Option<Arc<dyn SocketProtector>>,
    pub mtu: u16,
    allowed: Vec<IpNet>,
    local: Vec<IpAddr>,
    pub traffic: Arc<Traffic>,
    fair: bool,
}

struct Prelude {
    key: [u8; 32],
    offset: usize,
    signatures: Vec<Vec<Field>>,
    junk: [u16; 3],
}

impl Prelude {
    fn new(c: &mut Standalone) -> Option<Self> {
        if c.signatures.is_empty() {
            return None;
        }
        let mut hash = Blake2s256::new();
        Digest::update(&mut hash, b"mac1----");
        Digest::update(&mut hash, c.public);
        Some(Self {
            key: hash.finalize().into(),
            offset: c.padding[0] as usize,
            signatures: std::mem::take(&mut c.signatures),
            junk: c.junk,
        })
    }

    // The pinned Rust API returns untyped UDP bytes. Verify MAC1 in addition
    // to length to avoid a false hit on data with a wide H1 range or padding.
    fn initiation(&self, packet: &[u8]) -> bool {
        if packet.len() != 148 + self.offset {
            return false;
        }
        let msg = &packet[self.offset..];
        let mut mac = Blake2sMac::<U16>::new_from_slice(&self.key).expect("32-byte MAC key");
        mac.update(&msg[..116]);
        mac.verify_slice(&msg[116..132]).is_ok()
    }
    fn render(fields: &[Field]) -> Vec<u8> {
        let mut result = Vec::new();
        let mut rng = rand::rng();
        for f in fields {
            match f {
                Field::Timestamp => {
                    let t = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    result.extend(t.to_be_bytes());
                }
                Field::Literal(bytes) => result.extend_from_slice(bytes),
                Field::Bytes(n) => result.extend((0..*n).map(|_| rng.random::<u8>())),
                Field::Digits(n) => result.extend((0..*n).map(|_| rng.random_range(b'0'..=b'9'))),
                Field::Letters(n) => result.extend((0..*n).map(|_| {
                    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[rng.random_range(0..52)]
                })),
            }
        }
        result
    }

    async fn send(&self, socket: &UdpSocket) -> io::Result<()> {
        for fields in &self.signatures {
            socket.send(&Self::render(fields)).await?;
        }
        let [jc, min, max] = self.junk;
        for _ in 0..jc {
            let n = rand::random_range(min..=max);
            let mut datagram = vec![0; n as usize];
            rand::rng().fill(datagram.as_mut_slice());
            socket.send(&datagram).await?;
        }
        Ok(())
    }
}

fn tunnel(c: &Standalone) -> io::Result<Tunn> {
    let [(a, b), (d, e), (f, g), (h, i)] = c.headers;
    let [s1, s2, s3, s4] = c.padding;
    // I1-I5 precede Jc, including timed retries and rekeys.
    let [count, min, max] = if c.signatures.is_empty() {
        c.junk
    } else {
        [0; 3]
    };
    let settings = AmneziaConfig::new(s1, s2, s3, s4).with_pre_handshake_junk(count, min, max, 0);
    Tunn::new_with_amnezia(
        c.private.into(),
        c.public.into(),
        c.psk,
        c.keepalive,
        rand::random::<u32>() >> 8,
        None,
        a,
        b,
        d,
        e,
        f,
        g,
        h,
        i,
        settings,
    )
    .map_err(|_| io::Error::other("invalid AWG peer parameters"))
}

/// Generate a lease from the same parsed peer the service will consume.
/// Use host prefixes so a local assignment doesn't capture adjacent addresses.
pub fn awg_routes(bytes: &[u8], journal: &std::path::Path) -> io::Result<serde_json::Value> {
    let mut c = vpn_subscription::awg::from_bytes(bytes)?;
    if c.addresses.iter().any(IpAddr::is_ipv6) && (576..1280).contains(&c.mtu) {
        c.mtu = 1280;
    }
    tunnel(&c)?;
    let allowed = c
        .allowed
        .iter()
        .map(|s| {
            s.parse::<IpNet>()
                .map_err(|_| io::Error::other("invalid allowed IP"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let allowed = IpNet::aggregate(&allowed);
    let v4 = c.addresses.iter().any(IpAddr::is_ipv4);
    let v6 = c.addresses.iter().any(IpAddr::is_ipv6);
    let full_v4 = allowed
        .iter()
        .any(|net| net.prefix_len() == 0 && net.addr().is_ipv4());
    let full_v6 = allowed
        .iter()
        .any(|net| net.prefix_len() == 0 && net.addr().is_ipv6());
    if !v4 || (full_v6 && v6 && !full_v4) || (full_v4 && v6 && !full_v6) {
        return Err(io::Error::other("unsupported AWG route families"));
    }
    let full_tun = full_v4 && full_v6 && v6;
    let full_ipv4 = full_v4 && !v6;
    let addresses = c
        .addresses
        .iter()
        .map(|ip| IpNet::from(*ip).to_string())
        .collect::<Vec<_>>();
    let routes = allowed
        .iter()
        .filter(|n| n.prefix_len() != 0 && (v6 || n.addr().is_ipv4()))
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let value = serde_json::json!({"journal":journal,"addresses":addresses,"routes":routes,"dns_ipv4":c.dns,"full_tun":full_tun,"full_ipv4":full_ipv4});
    let config: Configuration =
        serde_json::from_value(value.clone()).map_err(|_| io::Error::other("expected IPv4 DNS"))?;
    config.validate()?;
    validate(&c, &config)?;
    Ok(value)
}

fn validate(c: &Standalone, lease: &Configuration) -> io::Result<Vec<IpNet>> {
    let bad =
        || io::Error::other("AWG addresses, DNS or allowed IPs do not match the Wintun lease");
    let nets = |values: &[String]| {
        values
            .iter()
            .map(|n| n.parse::<IpNet>().map_err(|_| bad()))
            .collect::<io::Result<Vec<_>>>()
    };
    let allowed = IpNet::aggregate(&nets(&c.allowed)?);
    let addrs = nets(&lease.addresses)?;
    if addrs.is_empty()
        || addrs.iter().any(|net| !c.addresses.contains(&net.addr()))
        || (lease.full_ipv4
            && !allowed
                .iter()
                .any(|n| n.addr().is_ipv4() && n.prefix_len() == 0))
        || (lease.full_tun && allowed.iter().filter(|n| n.prefix_len() == 0).count() != 2)
        || nets(&lease.routes)?
            .iter()
            .any(|route| !allowed.iter().any(|n| n.contains(route)))
        || lease.dns_ipv4.iter().any(|ip| {
            !allowed.iter().any(|n| n.contains(&IpAddr::V4(*ip))) || !lease.captures((*ip).into())
        })
        || (!c.dns.is_empty()
            && c.dns
                != lease
                    .dns_ipv4
                    .iter()
                    .copied()
                    .map(IpAddr::V4)
                    .collect::<Vec<_>>())
        || (addrs.iter().any(|n| n.addr().is_ipv6()) && c.mtu < 1280)
    {
        return Err(bad());
    }
    Ok(allowed)
}

impl Peer {
    pub async fn connect(
        mut c: Standalone,
        lease: &Configuration,
        protector: &dyn SocketProtector,
    ) -> io::Result<Self> {
        if c.addresses.iter().any(IpAddr::is_ipv6) && (576..1280).contains(&c.mtu) {
            c.mtu = 1280;
        }
        let allowed = validate(&c, lease)?;
        let tunnel = tunnel(&c)?;
        let (host, port_ranges) = parse_endpoint_ports(&c.endpoint)?;
        let initial_port = port_ranges[0].0;
        let endpoint = tokio::net::lookup_host((host, initial_port))
            .await?
            .next()
            .ok_or_else(|| io::Error::other("AWG endpoint unavailable"))?;
        let hopper = PortHopper::new(port_ranges, DEFAULT_PORT_HOP_INTERVAL);
        let socket = std::net::UdpSocket::bind((
            if endpoint.is_ipv4() { "0.0.0.0" } else { "::" },
            c.listen_port,
        ))?;
        xray_transport::protect_std_udp_socket(&socket, Some(protector))
            .map_err(|_| io::Error::other("AWG physical binding failed"))?;
        tune_udp_buffers(&socket);
        socket.set_nonblocking(true)?;
        socket.connect(endpoint)?;
        let offload = UdpOffload::probe(&socket);
        let mut peer = Self {
            socket: UdpSocket::from_std(socket)?,
            offload,
            endpoint,
            hopper,
            tunnel,
            prelude: Prelude::new(&mut c),
            protector: None,
            mtu: c.mtu,
            allowed,
            local: c.addresses,
            traffic: Arc::default(),
            fair: false,
        };
        // Authenticate before publishing a route or reporting connected.
        peer.drive(None, None, None).await?;
        Ok(peer)
    }

    pub async fn connect_inline(
        mut c: Standalone,
        allowed: Vec<IpNet>,
        endpoint: SocketAddr,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> io::Result<Self> {
        let tunnel = tunnel(&c)?;
        let hopper = parse_endpoint_ports(&c.endpoint)
            .ok()
            .and_then(|(_, ranges)| PortHopper::new(ranges, DEFAULT_PORT_HOP_INTERVAL));
        let socket = std::net::UdpSocket::bind((
            if endpoint.is_ipv4() { "0.0.0.0" } else { "::" },
            c.listen_port,
        ))?;
        if let Some(protector) = protector.as_deref() {
            xray_transport::protect_std_udp_socket(&socket, Some(protector))
                .map_err(|_| io::Error::other("AWG physical binding failed"))?;
        }
        tune_udp_buffers(&socket);
        socket.set_nonblocking(true)?;
        socket.connect(endpoint)?;
        let offload = UdpOffload::probe(&socket);
        let mut peer = Self {
            socket: UdpSocket::from_std(socket)?,
            offload,
            endpoint,
            hopper,
            tunnel,
            prelude: Prelude::new(&mut c),
            protector,
            mtu: c.mtu,
            allowed,
            local: c.addresses,
            traffic: Arc::default(),
            fair: false,
        };
        tokio::time::timeout(Duration::from_secs(8), peer.drive(None, None, None))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "AWG handshake timed out"))??;
        Ok(peer)
    }

    pub async fn run(mut self, rx: mpsc::Receiver<Bytes>, tx: mpsc::Sender<Bytes>) {
        let _ = self.drive(Some((rx, tx)), None, None).await;
    }

    async fn run_until(
        mut self,
        rx: mpsc::Receiver<Bytes>,
        tx: mpsc::Sender<Bytes>,
        stop: watch::Receiver<bool>,
        rebind: Arc<RebindRequest>,
    ) {
        let _ = self.drive(Some((rx, tx)), Some(stop), Some(rebind)).await;
    }

    /// Creates and protects a fresh carrier UDP socket on the current physical
    /// uplink before connecting or sending any packet. Fails closed on error so
    /// the peer never silently falls back to a stale or unprotected socket.
    fn rebind_socket(&mut self) -> io::Result<()> {
        let bind_addr = if self.endpoint.is_ipv4() {
            "0.0.0.0"
        } else {
            "::"
        };
        let socket = std::net::UdpSocket::bind((bind_addr, 0))?;
        if let Some(protector) = self.protector.as_deref() {
            xray_transport::protect_std_udp_socket(&socket, Some(protector))
                .map_err(|_| io::Error::other("AWG rebind physical binding failed"))?;
        }
        tune_udp_buffers(&socket);
        socket.set_nonblocking(true)?;
        socket.connect(self.endpoint)?;
        let offload = UdpOffload::probe(&socket);
        self.socket = UdpSocket::from_std(socket)?;
        self.offload = offload;
        Ok(())
    }

    async fn maybe_hop_port(&mut self) {
        let Some(hopper) = self.hopper.as_mut() else {
            return;
        };
        let now = tokio::time::Instant::now();
        if !hopper.due(now) {
            return;
        }
        hopper.advance(now);
        let next_port = hopper.pick_port(self.endpoint.port());
        if next_port == self.endpoint.port() {
            return;
        }
        let mut next_endpoint = self.endpoint;
        next_endpoint.set_port(next_port);
        if self.socket.connect(next_endpoint).await.is_ok() {
            self.endpoint = next_endpoint;
        }
    }

    async fn send_wire(&self, bytes: &[u8]) -> io::Result<()> {
        match self.socket.try_send(bytes) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                self.socket.send(bytes).await?;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn try_send_gso(&self, bytes: &[u8], segment_size: usize) -> io::Result<()> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SOCKET_ERROR, WSABUF, WSAEINVAL, WSAEOPNOTSUPP, WSAGetLastError, WSAMSG,
        };

        let Some(wsa_sendmsg) = self.offload.wsa_sendmsg else {
            return Err(io::Error::from_raw_os_error(WSAEOPNOTSUPP));
        };
        if segment_size == 0 || bytes.len() <= segment_size {
            return self.socket.try_send(bytes).map(|_| ());
        }
        let Ok(buf_len) = u32::try_from(bytes.len()) else {
            return Err(io::Error::from_raw_os_error(WSAEINVAL));
        };
        let Ok(seg_u32) = u32::try_from(segment_size) else {
            return Err(io::Error::from_raw_os_error(WSAEINVAL));
        };
        let raw = self.socket.as_raw_socket() as usize;
        self.socket.try_io(tokio::io::Interest::WRITABLE, || {
            let mut ctrl_buf = AlignedCmsgBuf([0u8; AWG_CMSG_SEND_LEN]);
            let ctrl_len = encode_gso_cmsg(&mut ctrl_buf, seg_u32);
            let mut data = WSABUF {
                len: buf_len,
                buf: bytes.as_ptr().cast_mut(),
            };
            let ctrl = WSABUF {
                len: ctrl_len as u32,
                buf: ctrl_buf.0.as_mut_ptr(),
            };
            let wsa_msg = WSAMSG {
                name: std::ptr::null_mut(),
                namelen: 0,
                lpBuffers: &mut data,
                dwBufferCount: 1,
                Control: ctrl,
                dwFlags: 0,
            };
            let mut sent: u32 = 0;
            // SAFETY: `raw` is the live connected UDP socket owned by `self.socket`.
            // `wsa_msg` points to valid stack-allocated `WSABUF` and 8-byte-aligned
            // `UDP_SEND_MSG_SIZE` control data; `WSASendMsg` only reads from `bytes`.
            // `lpOverlapped = null_mut()` and `lpCompletionRoutine = None` perform a
            // synchronous non-blocking send.
            let rc =
                unsafe { wsa_sendmsg(raw, &wsa_msg, 0, &mut sent, std::ptr::null_mut(), None) };
            if rc == SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            Ok(())
        })
    }

    async fn send_wire_segments(&self, bytes: &[u8], segment_size: usize) -> io::Result<()> {
        for pkt in gro_datagram_chunks(bytes, segment_size) {
            self.send_wire(pkt).await?;
        }
        Ok(())
    }

    async fn send_wire_gso(&mut self, bytes: &[u8], segment_size: usize) -> io::Result<()> {
        if !self.offload.gso_enabled {
            return self.send_wire_segments(bytes, segment_size).await;
        }
        loop {
            match self.try_send_gso(bytes, segment_size) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    self.socket.writable().await?;
                }
                Err(err) if is_offload_unsupported_error(&err) => {
                    self.offload.gso_enabled = false;
                    return self.send_wire_segments(bytes, segment_size).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn flush_gso_batch(&mut self, gso: &mut GsoBatch) -> io::Result<()> {
        if gso.is_empty() {
            return Ok(());
        }
        let result = match gso.pending() {
            None => Ok(()),
            Some(GsoDispatch::Single(bytes)) => self.send_wire(bytes).await,
            Some(GsoDispatch::Coalesced {
                payload,
                segment_size,
            }) => self.send_wire_gso(payload, segment_size).await,
        };
        gso.clear();
        result
    }

    fn try_recv_gro(&self, buf: &mut [u8]) -> io::Result<(usize, usize)> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SOCKET_ERROR, WSABUF, WSAGetLastError, WSAMSG,
        };

        let Some(wsa_recvmsg) = self.offload.wsa_recvmsg else {
            return self.socket.try_recv(buf).map(|n| (n, 0));
        };
        let raw = self.socket.as_raw_socket() as usize;
        self.socket.try_io(tokio::io::Interest::READABLE, || {
            let mut ctrl_buf = AlignedCmsgBuf([0u8; AWG_CMSG_RECV_LEN]);
            let mut data = WSABUF {
                len: buf.len().min(u32::MAX as usize) as u32,
                buf: buf.as_mut_ptr(),
            };
            let ctrl = WSABUF {
                len: ctrl_buf.0.len() as u32,
                buf: ctrl_buf.0.as_mut_ptr(),
            };
            let mut wsa_msg = WSAMSG {
                name: std::ptr::null_mut(),
                namelen: 0,
                lpBuffers: &mut data,
                dwBufferCount: 1,
                Control: ctrl,
                dwFlags: 0,
            };
            let mut received: u32 = 0;
            // SAFETY: `raw` is the live connected UDP socket owned by `self.socket`.
            // `wsa_msg` references valid stack-allocated `WSABUF` and 8-byte-aligned
            // control buffer, and `lpOverlapped = null_mut()` + `lpCompletionRoutine = None`
            // performs a synchronous non-blocking read.
            let rc = unsafe {
                wsa_recvmsg(raw, &mut wsa_msg, &mut received, std::ptr::null_mut(), None)
            };
            if rc == SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            let total_len = (received as usize).min(buf.len());
            let ctrl_len = (wsa_msg.Control.len as usize).min(ctrl_buf.0.len());
            let segment_size = decode_gro_segment_size(&ctrl_buf.0[..ctrl_len]);
            Ok((total_len, segment_size))
        })
    }

    fn disable_gro(&mut self) {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IPPROTO_UDP, UDP_RECV_MAX_COALESCED_SIZE, setsockopt,
        };

        self.offload.gro_enabled = false;
        let disable: u32 = 0;
        let raw = self.socket.as_raw_socket() as usize;
        unsafe {
            let _ = setsockopt(
                raw,
                IPPROTO_UDP,
                UDP_RECV_MAX_COALESCED_SIZE,
                (&raw const disable).cast(),
                size_of::<u32>() as i32,
            );
        }
    }

    fn try_recv_wire(&mut self, buf: &mut [u8]) -> io::Result<(usize, usize)> {
        if !self.offload.gro_enabled {
            return self.socket.try_recv(buf).map(|n| (n, 0));
        }
        match self.try_recv_gro(buf) {
            Ok(result) => Ok(result),
            Err(err) if is_offload_unsupported_error(&err) => {
                self.disable_gro();
                self.socket.try_recv(buf).map(|n| (n, 0))
            }
            Err(err) => Err(err),
        }
    }

    async fn recv_wire(&mut self, buf: &mut [u8]) -> io::Result<(usize, usize)> {
        if !self.offload.gro_enabled {
            return self.socket.recv(buf).await.map(|n| (n, 0));
        }
        loop {
            self.socket.readable().await?;
            match self.try_recv_wire(buf) {
                Ok(result) => return Ok(result),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }

    async fn handle_step(
        &mut self,
        first: impl for<'a> FnOnce(&mut Tunn, &'a mut [u8]) -> TunnResult<'a>,
        out: &mut [u8],
        inbound_slab: &mut BytesMut,
        drain_mode: DrainMode,
        channels: &Option<(mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>)>,
    ) -> io::Result<bool> {
        enum Next {
            Done,
            Closed,
            Drain,
        }
        let mut next = {
            let action = first(&mut self.tunnel, out);
            match action {
                TunnResult::WriteToNetwork(bytes) => {
                    if let Some(prelude) = &self.prelude
                        && prelude.initiation(bytes)
                    {
                        prelude.send(&self.socket).await?;
                    }
                    self.send_wire(bytes).await?;
                    match drain_mode {
                        DrainMode::None => Next::Done,
                        DrainMode::Decapsulate | DrainMode::Timers => Next::Drain,
                    }
                }
                TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                    if self.deliver_inbound(packet, inbound_slab, channels).await {
                        Next::Done
                    } else {
                        Next::Closed
                    }
                }
                TunnResult::Err(_) if self.tunnel.is_expired() => {
                    return Err(io::Error::other("AWG peer expired"));
                }
                TunnResult::Done | TunnResult::Err(_) => Next::Done,
            }
        };
        let mut drained = 0usize;
        while matches!(next, Next::Drain) && drained < 132 {
            drained += 1;
            let followup = match drain_mode {
                DrainMode::None => break,
                DrainMode::Decapsulate => self.tunnel.decapsulate(None, &[], out),
                DrainMode::Timers => self.tunnel.update_timers(out),
            };
            next = match followup {
                TunnResult::WriteToNetwork(bytes) => {
                    if let Some(prelude) = &self.prelude
                        && prelude.initiation(bytes)
                    {
                        prelude.send(&self.socket).await?;
                    }
                    self.send_wire(bytes).await?;
                    Next::Drain
                }
                TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                    if self.deliver_inbound(packet, inbound_slab, channels).await {
                        Next::Done
                    } else {
                        Next::Closed
                    }
                }
                TunnResult::Err(_) if self.tunnel.is_expired() => {
                    return Err(io::Error::other("AWG peer expired"));
                }
                TunnResult::Done | TunnResult::Err(_) => Next::Done,
            };
        }
        Ok(!matches!(next, Next::Closed))
    }

    #[cfg(test)]
    async fn drain_rx_batch(
        &mut self,
        wire: &mut [u8],
        first_len: usize,
        out: &mut [u8],
        inbound_slab: &mut BytesMut,
        channels: &Option<(mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>)>,
    ) -> io::Result<(bool, usize)> {
        self.drain_rx_batch_coalesced(wire, first_len, 0, out, inbound_slab, channels)
            .await
    }

    async fn drain_rx_batch_coalesced(
        &mut self,
        wire: &mut [u8],
        first_len: usize,
        first_segment_size: usize,
        out: &mut [u8],
        inbound_slab: &mut BytesMut,
        channels: &Option<(mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>)>,
    ) -> io::Result<(bool, usize)> {
        let endpoint = self.endpoint;
        let mut len = first_len;
        let mut segment_size = first_segment_size;
        let mut processed = 0usize;
        let mut reads = 0usize;
        loop {
            reads += 1;
            for pkt in gro_datagram_chunks(&wire[..len], segment_size) {
                if !self
                    .handle_step(
                        |tunnel, buf| tunnel.decapsulate_from(Some(endpoint), pkt, buf),
                        out,
                        inbound_slab,
                        DrainMode::Decapsulate,
                        channels,
                    )
                    .await?
                {
                    return Ok((false, processed));
                }
                processed += 1;
            }
            if processed >= AWG_RX_BATCH_LIMIT || reads >= AWG_RX_BATCH_LIMIT {
                break;
            }
            match self.try_recv_wire(wire) {
                Ok((n, next_segment_size)) => {
                    len = n;
                    segment_size = next_segment_size;
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(err) => return Err(err),
            }
        }
        Ok((true, processed))
    }

    async fn deliver_inbound(
        &self,
        packet: &[u8],
        inbound_slab: &mut BytesMut,
        channels: &Option<(mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>)>,
    ) -> bool {
        let source = match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 => {
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap())
            }
            Some(6) if packet.len() >= 40 => {
                IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap())
            }
            _ => return true,
        };
        if self.allowed.iter().any(|n| n.contains(&source))
            && Tunn::dst_address(packet).is_some_and(|dst| self.local.contains(&dst))
            && let Some((_, tx)) = channels
        {
            let len = packet.len() as u64;
            if inbound_slab.capacity() < packet.len() {
                inbound_slab.reserve(packet.len().max(AWG_INBOUND_SLAB_BYTES));
            }
            inbound_slab.extend_from_slice(packet);
            let payload = inbound_slab.split().freeze();
            match tx.try_send(payload) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(payload)) => {
                    if tx.send(payload).await.is_err() {
                        return false;
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
            }
            self.traffic.received.fetch_add(len, Ordering::Relaxed);
        }
        true
    }

    async fn drive(
        &mut self,
        mut channels: Option<(mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>)>,
        mut stop: Option<watch::Receiver<bool>>,
        rebind: Option<Arc<RebindRequest>>,
    ) -> io::Result<()> {
        let timer = tokio::time::sleep(next_timer_interval());
        tokio::pin!(timer);
        let mut wire = vec![0; 65536];
        let mut out = vec![0; 65536];
        let mut inbound_slab = BytesMut::with_capacity(AWG_INBOUND_SLAB_BYTES);
        let mut gso_batch = GsoBatch::new(
            AWG_GSO_MAX_BATCH_BYTES,
            AWG_GSO_MAX_SEGMENTS,
            self.offload.gso_enabled,
        );
        let mut initiate = channels.is_none();
        loop {
            if stop.as_ref().is_some_and(|s| *s.borrow()) {
                return Ok(());
            }
            enum Trigger {
                Stop,
                Rebind,
                Timer,
                Wire(usize, usize),
                Ignore,
                Outbound(Bytes),
                Closed,
            }
            let trigger = if initiate {
                initiate = false;
                if !self
                    .handle_step(
                        |tunnel, buf| tunnel.format_handshake_initiation(buf, false),
                        &mut out,
                        &mut inbound_slab,
                        DrainMode::Timers,
                        &channels,
                    )
                    .await?
                {
                    return Ok(());
                }
                if channels.is_none() && self.tunnel.stats().0.is_some() {
                    return Ok(());
                }
                continue;
            } else {
                // Fair polling between inbound UDP and outbound tunnel packets prevents
                // continuous downloads from starving outgoing TCP ACKs (and vice versa).
                tokio::select! {
                    _ = async {
                        match stop.as_mut() {
                            Some(s) => { let _ = s.wait_for(|v| *v).await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => Trigger::Stop,
                    _ = async {
                        match rebind.as_ref() {
                            Some(r) => r.wait().await,
                            None => std::future::pending::<()>().await,
                        }
                    } => Trigger::Rebind,
                    _ = &mut timer => Trigger::Timer,
                    wire_recv = self.recv_wire(&mut wire) => match wire_recv {
                        Ok((n, segment_size)) => Trigger::Wire(n, segment_size),
                        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => Trigger::Ignore,
                        Err(err) => return Err(err),
                    },
                    packet = async { match channels.as_mut(){Some((rx,_))=>rx.recv().await,None=>std::future::pending().await} } => {
                        match packet {
                            Some(p) => Trigger::Outbound(p),
                            None => Trigger::Closed,
                        }
                    }
                }
            };
            match trigger {
                Trigger::Stop | Trigger::Closed => return Ok(()),
                Trigger::Ignore => {}
                Trigger::Rebind => {
                    self.rebind_socket()?;
                    if !self
                        .handle_step(
                            |tunnel, buf| tunnel.format_handshake_initiation(buf, true),
                            &mut out,
                            &mut inbound_slab,
                            DrainMode::Timers,
                            &channels,
                        )
                        .await?
                    {
                        return Ok(());
                    }
                }
                Trigger::Timer => {
                    timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + next_timer_interval());
                    self.maybe_hop_port().await;
                    if !self
                        .handle_step(
                            |tunnel, buf| tunnel.update_timers(buf),
                            &mut out,
                            &mut inbound_slab,
                            DrainMode::Timers,
                            &channels,
                        )
                        .await?
                    {
                        return Ok(());
                    }
                }
                Trigger::Wire(first_len, first_segment_size) => {
                    let (keep_going, _) = self
                        .drain_rx_batch_coalesced(
                            &mut wire,
                            first_len,
                            first_segment_size,
                            &mut out,
                            &mut inbound_slab,
                            &channels,
                        )
                        .await?;
                    if !keep_going {
                        return Ok(());
                    }
                }
                Trigger::Outbound(first_packet) => {
                    // Inline only. Use existing ready credits, never wait for
                    // a full batch or run a second producer/consumer channel.
                    let mut disconnected = false;
                    let (mut packet, mut batch) = if self.fair {
                        let second = match channels.as_mut() {
                            Some((rx, _)) => match rx.try_recv() {
                                Ok(next) => Some(next),
                                Err(mpsc::error::TryRecvError::Empty) => None,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    disconnected = true;
                                    None
                                }
                            },
                            None => None,
                        };
                        if let Some(second_packet) = second {
                            use egress_queue::{EgressQueue, Policy};
                            let mut q = EgressQueue::new(9000, Policy::FairByBytes).unwrap();
                            let mut push = |pkt: Bytes| {
                                let flow = egress_flow(&pkt);
                                if flow == egress_queue::FlowId(0) {
                                    q.preserve_order();
                                }
                                q.offer(flow, pkt)
                                    .map_err(|_| io::Error::other("invalid AWG batch"))
                            };
                            push(first_packet)?;
                            push(second_packet)?;
                            if let Some((rx, _)) = channels.as_mut() {
                                for _ in 2..AWG_TX_BATCH_LIMIT {
                                    match rx.try_recv() {
                                        Ok(next) => push(next)?,
                                        Err(mpsc::error::TryRecvError::Empty) => break,
                                        Err(mpsc::error::TryRecvError::Disconnected) => {
                                            disconnected = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            q.finish_input();
                            (q.take().expect("first packet admitted").1, Some(q))
                        } else {
                            (first_packet, None)
                        }
                    } else {
                        (first_packet, None)
                    };
                    for i in 0..AWG_TX_BATCH_LIMIT {
                        if Tunn::dst_address(&packet)
                            .is_some_and(|dst| self.allowed.iter().any(|n| n.contains(&dst)))
                        {
                            self.traffic
                                .sent
                                .fetch_add(packet.len() as u64, Ordering::Relaxed);
                            let pkt = &packet[..];
                            if !self.offload.gso_enabled {
                                if !self
                                    .handle_step(
                                        |tunnel, buf| tunnel.encapsulate(pkt, buf),
                                        &mut out,
                                        &mut inbound_slab,
                                        DrainMode::None,
                                        &channels,
                                    )
                                    .await?
                                {
                                    return Ok(());
                                }
                            } else {
                                let tx_before = self.tunnel.stats().1;
                                match self.tunnel.encapsulate(pkt, &mut out) {
                                    TunnResult::WriteToNetwork(bytes) => {
                                        let is_data_packet = self.tunnel.stats().1 != tx_before;
                                        let needs_prelude = self
                                            .prelude
                                            .as_ref()
                                            .is_some_and(|prelude| prelude.initiation(bytes));
                                        if !is_data_packet || needs_prelude {
                                            self.flush_gso_batch(&mut gso_batch).await?;
                                            if needs_prelude && let Some(prelude) = &self.prelude {
                                                prelude.send(&self.socket).await?;
                                            }
                                            self.send_wire(bytes).await?;
                                        } else if gso_batch.can_append(bytes.len()) {
                                            gso_batch.push(bytes);
                                            if gso_batch.is_sealed() {
                                                self.flush_gso_batch(&mut gso_batch).await?;
                                            }
                                        } else {
                                            self.flush_gso_batch(&mut gso_batch).await?;
                                            if self.offload.gso_enabled
                                                && gso_batch.can_append(bytes.len())
                                            {
                                                gso_batch.push(bytes);
                                                if gso_batch.is_sealed() {
                                                    self.flush_gso_batch(&mut gso_batch).await?;
                                                }
                                            } else {
                                                self.send_wire(bytes).await?;
                                            }
                                        }
                                    }
                                    TunnResult::WriteToTunnelV4(inner, _)
                                    | TunnResult::WriteToTunnelV6(inner, _) => {
                                        self.flush_gso_batch(&mut gso_batch).await?;
                                        if !self
                                            .deliver_inbound(inner, &mut inbound_slab, &channels)
                                            .await
                                        {
                                            return Ok(());
                                        }
                                    }
                                    TunnResult::Err(_) if self.tunnel.is_expired() => {
                                        self.flush_gso_batch(&mut gso_batch).await?;
                                        return Err(io::Error::other("AWG peer expired"));
                                    }
                                    TunnResult::Done | TunnResult::Err(_) => {}
                                }
                            }
                        }
                        if i + 1 == AWG_TX_BATCH_LIMIT {
                            break;
                        }
                        if let Some(q) = &mut batch {
                            let Some((_, next)) = q.take() else { break };
                            packet = next;
                            continue;
                        }
                        if self.fair || disconnected {
                            break;
                        }
                        let Some((rx, _)) = channels.as_mut() else {
                            break;
                        };
                        match rx.try_recv() {
                            Ok(next) => packet = next,
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                disconnected = true;
                                break;
                            }
                        }
                    }
                    self.flush_gso_batch(&mut gso_batch).await?;
                    if disconnected {
                        return Ok(());
                    }
                }
            }
            if channels.is_none() && self.tunnel.stats().0.is_some() {
                return Ok(());
            }
        }
    }
}

#[repr(C, align(8))]
struct AlignedCmsgBuf<const N: usize>([u8; N]);

const fn cmsghdr_align(length: usize) -> usize {
    let align = align_of::<windows_sys::Win32::Networking::WinSock::CMSGHDR>();
    (length + align - 1) & !(align - 1)
}

const fn cmsgdata_align(length: usize) -> usize {
    let align = align_of::<usize>();
    (length + align - 1) & !(align - 1)
}

const fn cmsg_len(payload_len: usize) -> usize {
    cmsgdata_align(size_of::<windows_sys::Win32::Networking::WinSock::CMSGHDR>()) + payload_len
}

const fn cmsg_space(payload_len: usize) -> usize {
    cmsgdata_align(
        size_of::<windows_sys::Win32::Networking::WinSock::CMSGHDR>() + cmsghdr_align(payload_len),
    )
}

const _: () = {
    use windows_sys::Win32::Networking::WinSock::CMSGHDR;
    assert!(align_of::<CMSGHDR>() <= align_of::<AlignedCmsgBuf<8>>());
    assert!(align_of::<u32>() <= align_of::<CMSGHDR>());
    assert!(AWG_CMSG_SEND_LEN >= cmsg_space(size_of::<u32>()));
    assert!(AWG_CMSG_RECV_LEN >= cmsg_space(size_of::<u32>()));
};

fn encode_gso_cmsg(buf: &mut AlignedCmsgBuf<AWG_CMSG_SEND_LEN>, segment_size: u32) -> usize {
    use windows_sys::Win32::Networking::WinSock::{CMSGHDR, IPPROTO_UDP, UDP_SEND_MSG_SIZE};

    buf.0.fill(0);
    let hdr = CMSGHDR {
        cmsg_len: cmsg_len(size_of::<u32>()),
        cmsg_level: IPPROTO_UDP,
        cmsg_type: UDP_SEND_MSG_SIZE,
    };
    let data_offset = cmsgdata_align(size_of::<CMSGHDR>());
    // SAFETY: `AlignedCmsgBuf` is 8-byte aligned (>= align_of::<CMSGHDR>()) and
    // compile-time assertions guarantee `buf.0.len() >= cmsg_space(size_of::<u32>())`.
    unsafe {
        buf.0.as_mut_ptr().cast::<CMSGHDR>().write(hdr);
    }
    buf.0[data_offset..data_offset + size_of::<u32>()].copy_from_slice(&segment_size.to_ne_bytes());
    cmsg_space(size_of::<u32>())
}

fn decode_gro_segment_size(ctrl: &[u8]) -> usize {
    use windows_sys::Win32::Networking::WinSock::{CMSGHDR, IPPROTO_UDP, UDP_COALESCED_INFO};

    let hdr_size = size_of::<CMSGHDR>();
    let data_rel = cmsgdata_align(hdr_size);
    let mut offset = 0usize;
    while offset + hdr_size <= ctrl.len() {
        // SAFETY: `offset + hdr_size <= ctrl.len()`, and `read_unaligned` avoids
        // any alignment requirement on arbitrary control slices.
        let hdr = unsafe { ctrl.as_ptr().add(offset).cast::<CMSGHDR>().read_unaligned() };
        if hdr.cmsg_len < hdr_size {
            break;
        }
        let Some(end) = offset.checked_add(hdr.cmsg_len) else {
            break;
        };
        if end > ctrl.len() {
            break;
        }
        let data_start = offset + data_rel;
        if hdr.cmsg_level == IPPROTO_UDP
            && hdr.cmsg_type == UDP_COALESCED_INFO as i32
            && data_start + size_of::<u32>() <= end
        {
            let bytes: [u8; 4] = ctrl[data_start..data_start + 4].try_into().unwrap();
            return u32::from_ne_bytes(bytes) as usize;
        }
        let step = cmsghdr_align(hdr.cmsg_len);
        if step == 0 {
            break;
        }
        let Some(next) = offset.checked_add(step) else {
            break;
        };
        offset = next;
    }
    0
}

/// Splits a coalesced UDP payload into individual datagrams using Windows'
/// `UDP_COALESCED_INFO` / `UDP_SEND_MSG_SIZE` invariant: every segment has length
/// `segment_size` except possibly the final segment (`<= segment_size`).
fn gro_datagram_chunks(buf: &[u8], segment_size: usize) -> std::slice::Chunks<'_, u8> {
    if buf.is_empty() {
        buf.chunks(1)
    } else if segment_size > 0 && segment_size < buf.len() {
        buf.chunks(segment_size)
    } else {
        buf.chunks(buf.len())
    }
}

fn is_offload_unsupported_error(err: &io::Error) -> bool {
    use windows_sys::Win32::Networking::WinSock::{
        WSAEINVAL, WSAEMSGSIZE, WSAENOPROTOOPT, WSAEOPNOTSUPP,
    };

    matches!(
        err.raw_os_error(),
        Some(code)
            if code == WSAEINVAL
                || code == WSAEOPNOTSUPP
                || code == WSAENOPROTOOPT
                || code == WSAEMSGSIZE
    )
}

#[derive(Clone, Copy, Default)]
struct UdpOffload {
    wsa_sendmsg: windows_sys::Win32::Networking::WinSock::LPFN_WSASENDMSG,
    wsa_recvmsg: windows_sys::Win32::Networking::WinSock::LPFN_WSARECVMSG,
    gso_enabled: bool,
    gro_enabled: bool,
}

impl UdpOffload {
    fn probe(socket: &std::net::UdpSocket) -> Self {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IPPROTO_UDP, LPFN_WSARECVMSG, LPFN_WSASENDMSG, SIO_GET_EXTENSION_FUNCTION_POINTER,
            UDP_RECV_MAX_COALESCED_SIZE, UDP_SEND_MSG_SIZE, WSAID_WSARECVMSG, WSAID_WSASENDMSG,
            WSAIoctl, getsockopt, setsockopt,
        };

        let raw = socket.as_raw_socket() as usize;

        let mut wsa_sendmsg: LPFN_WSASENDMSG = None;
        let mut returned: u32 = 0;
        let send_guid = WSAID_WSASENDMSG;
        let send_rc = unsafe {
            WSAIoctl(
                raw,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&raw const send_guid).cast(),
                size_of::<windows_sys::core::GUID>() as u32,
                (&raw mut wsa_sendmsg).cast(),
                size_of::<LPFN_WSASENDMSG>() as u32,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if send_rc != 0 || returned as usize != size_of::<LPFN_WSASENDMSG>() {
            wsa_sendmsg = None;
        }

        let mut wsa_recvmsg: LPFN_WSARECVMSG = None;
        let mut returned: u32 = 0;
        let recv_guid = WSAID_WSARECVMSG;
        let recv_rc = unsafe {
            WSAIoctl(
                raw,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&raw const recv_guid).cast(),
                size_of::<windows_sys::core::GUID>() as u32,
                (&raw mut wsa_recvmsg).cast(),
                size_of::<LPFN_WSARECVMSG>() as u32,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if recv_rc != 0 || returned as usize != size_of::<LPFN_WSARECVMSG>() {
            wsa_recvmsg = None;
        }

        // Probe Windows UDP GSO (`UDP_SEND_MSG_SIZE`) safely via getsockopt +
        // setsockopt(1500) (mirroring quinn-udp), then immediately restore 0 so
        // plain single-packet send()/try_send() calls never inherit socket-level GSO.
        let gso_enabled = if wsa_sendmsg.is_some() {
            let mut current: u32 = 0;
            let mut optlen: i32 = size_of::<u32>() as i32;
            let probe_size: u32 = 1500;
            let disable: u32 = 0;
            let get_ok = unsafe {
                getsockopt(
                    raw,
                    IPPROTO_UDP,
                    UDP_SEND_MSG_SIZE,
                    (&raw mut current).cast(),
                    &mut optlen,
                ) == 0
            };
            let set_ok = get_ok
                && unsafe {
                    setsockopt(
                        raw,
                        IPPROTO_UDP,
                        UDP_SEND_MSG_SIZE,
                        (&raw const probe_size).cast(),
                        size_of::<u32>() as i32,
                    ) == 0
                };
            if set_ok {
                unsafe {
                    setsockopt(
                        raw,
                        IPPROTO_UDP,
                        UDP_SEND_MSG_SIZE,
                        (&raw const disable).cast(),
                        size_of::<u32>() as i32,
                    ) == 0
                }
            } else {
                false
            }
        } else {
            false
        };

        // Enable Windows UDP GRO (`UDP_RECV_MAX_COALESCED_SIZE`) only when BOTH
        // WSARecvMsg resolved and setsockopt succeeds on this socket.
        let gro_enabled = if wsa_recvmsg.is_some() {
            let max_coalesced = AWG_GRO_MAX_COALESCED_BYTES;
            unsafe {
                setsockopt(
                    raw,
                    IPPROTO_UDP,
                    UDP_RECV_MAX_COALESCED_SIZE,
                    (&raw const max_coalesced).cast(),
                    size_of::<u32>() as i32,
                ) == 0
            }
        } else {
            false
        };

        Self {
            wsa_sendmsg,
            wsa_recvmsg,
            gso_enabled,
            gro_enabled,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GsoDispatch<'a> {
    Single(&'a [u8]),
    Coalesced {
        payload: &'a [u8],
        segment_size: usize,
    },
}

struct GsoBatch {
    buf: Vec<u8>,
    segment_size: usize,
    packets: usize,
    has_short_tail: bool,
    max_batch_bytes: usize,
    max_segments: usize,
}

impl GsoBatch {
    fn new(max_batch_bytes: usize, max_segments: usize, preallocate: bool) -> Self {
        Self {
            buf: Vec::with_capacity(if preallocate { max_batch_bytes } else { 0 }),
            segment_size: 0,
            packets: 0,
            has_short_tail: false,
            max_batch_bytes,
            max_segments,
        }
    }

    fn is_empty(&self) -> bool {
        self.packets == 0
    }

    fn effective_max_bytes(&self) -> usize {
        self.max_batch_bytes
            .min(self.segment_size.saturating_mul(self.max_segments))
    }

    fn can_append(&self, frame_len: usize) -> bool {
        if frame_len == 0 || frame_len > self.max_batch_bytes || self.max_segments == 0 {
            return false;
        }
        if self.packets == 0 {
            return true;
        }
        if self.has_short_tail || frame_len > self.segment_size || self.packets >= self.max_segments
        {
            return false;
        }
        self.buf.len().saturating_add(frame_len) <= self.effective_max_bytes()
    }

    fn push(&mut self, frame: &[u8]) {
        debug_assert!(self.can_append(frame.len()));
        if self.buf.capacity() < self.max_batch_bytes {
            self.buf.reserve(self.max_batch_bytes - self.buf.len());
        }
        if self.packets == 0 {
            self.segment_size = frame.len();
        } else if frame.len() < self.segment_size {
            self.has_short_tail = true;
        }
        self.buf.extend_from_slice(frame);
        self.packets += 1;
    }

    fn is_sealed(&self) -> bool {
        if self.packets == 0 {
            return false;
        }
        self.has_short_tail
            || self.packets >= self.max_segments
            || self.buf.len() >= self.effective_max_bytes()
    }

    fn pending(&self) -> Option<GsoDispatch<'_>> {
        match self.packets {
            0 => None,
            1 => Some(GsoDispatch::Single(&self.buf)),
            _ => Some(GsoDispatch::Coalesced {
                payload: &self.buf,
                segment_size: self.segment_size,
            }),
        }
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.segment_size = 0;
        self.packets = 0;
        self.has_short_tail = false;
    }
}

fn tune_udp_buffers(socket: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        SIO_UDP_CONNRESET, SO_RCVBUF, SO_SNDBUF, SOL_SOCKET, WSAIoctl, setsockopt,
    };
    // 4 MiB socket buffers prevent Windows's 64 KiB default UDP queue from dropping
    // bursts during high-throughput AmneziaWG downloads/uploads.
    let size: i32 = 4 * 1024 * 1024;
    let raw = socket.as_raw_socket() as usize;
    let enable_connreset: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = setsockopt(
            raw,
            SOL_SOCKET,
            SO_RCVBUF,
            (&raw const size).cast(),
            size_of::<i32>() as i32,
        );
        let _ = setsockopt(
            raw,
            SOL_SOCKET,
            SO_SNDBUF,
            (&raw const size).cast(),
            size_of::<i32>() as i32,
        );
        // Disable WSAECONNRESET on ICMP Port Unreachable so transient router/NAT
        // errors or port-hop transitions never kill the AWG UDP receive loop.
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&raw const enable_connreset).cast(),
            size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

const AWG_IDLE_CLOSE: Duration = Duration::from_secs(300);

struct NoLocalFallback;

#[async_trait]
impl DnsResolver for NoLocalFallback {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        Err(TransportError::DnsNoData(domain.to_owned(), port))
    }
}

struct AwgTunnelDns(Netstack);

#[async_trait]
impl DnsQueryTransport for AwgTunnelDns {
    async fn exchange(
        &self,
        server: &NameServer,
        transport: DnsQueryTransportKind,
        _metadata: DnsQueryMetadata<'_>,
        query: &[u8],
    ) -> io::Result<Vec<u8>> {
        let NameServer::Socket(server) = server else {
            return Err(io::Error::other("AWG remote DNS must be an IP literal"));
        };
        match transport {
            DnsQueryTransportKind::Udp => {
                let session = self.0.open_udp(*server).await.map_err(io::Error::other)?;
                session.send(query).await.map_err(io::Error::other)?;
                let mut resend = tokio::time::interval(Duration::from_secs(1));
                resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                resend.tick().await;
                let mut unrelated = 0usize;
                while unrelated < 32 {
                    tokio::select! {
                        reply = session.recv() => {
                            let reply = reply.map_err(io::Error::other)?;
                            if dns_response_matches_query(query, &reply) {
                                return Ok(reply.to_vec());
                            }
                            unrelated += 1;
                        }
                        _ = resend.tick() => {
                            session.send(query).await.map_err(io::Error::other)?;
                        }
                    }
                }
                Err(io::Error::other(
                    "too many unrelated AWG tunnel DNS replies",
                ))
            }
            DnsQueryTransportKind::Tcp => {
                let length = u16::try_from(query.len())
                    .map_err(|_| io::Error::other("DNS query exceeds TCP framing limit"))?;
                let mut stream = self.0.connect(*server).await.map_err(io::Error::other)?;
                stream.write_u16(length).await?;
                stream.write_all(query).await?;
                stream.flush().await?;
                let length = usize::from(stream.read_u16().await?);
                let mut reply = vec![0; length];
                stream.read_exact(&mut reply).await?;
                Ok(reply)
            }
            _ => Err(io::Error::other("unsupported AWG tunnel DNS transport")),
        }
    }
}

fn tunnel_dns_resolver(stack: Netstack, servers: &[IpAddr]) -> Arc<dyn DnsResolver> {
    let resolver = ConfiguredDnsResolver::new(
        DomainHostIndex::default(),
        servers
            .iter()
            .map(|ip| NameServer::Socket(SocketAddr::new(*ip, 53)))
            .collect(),
        Arc::new(NoLocalFallback),
    )
    .with_query_transport(Arc::new(AwgTunnelDns(stack)))
    .with_resolution_timeout(Duration::from_secs(8));
    Arc::new(CachingDnsResolver::with_ttl(
        Arc::new(resolver),
        Duration::from_secs(300),
    ))
}

struct AwgUdpSession(xray_wireguard::UdpSession);

#[async_trait]
impl ExternalUdpSession for AwgUdpSession {
    fn peer_addr(&self) -> SocketAddr {
        self.0.peer_addr()
    }

    fn max_payload(&self) -> usize {
        self.0.max_payload()
    }

    async fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.0.send(payload).await.map_err(io::Error::other)
    }

    async fn recv(&self) -> io::Result<Bytes> {
        self.0.recv().await.map_err(io::Error::other)
    }

    fn datagram_payload(&self, payload: Bytes) -> Vec<u8> {
        // Netstack delivers a fresh Bytes::copy_from_slice of the accepted
        // UDP payload. Take ownership instead of copying it a second time.
        if payload.is_empty() {
            Vec::new()
        } else {
            payload.into()
        }
    }
}

struct AwgSession {
    netstack: Netstack,
    dns: Arc<dyn DnsResolver>,
    stop: watch::Sender<bool>,
    rebind: Arc<RebindRequest>,
    traffic: Arc<Traffic>,
    last_traffic: u64,
    id: u64,
    last_used: tokio::time::Instant,
}

impl Drop for AwgSession {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.netstack.close();
    }
}

struct AwgOwner {
    experiments: vpn_ipc::AwgExperiments,
    config: Standalone,
    allowed: Vec<IpNet>,
    remote_dns: Vec<IpAddr>,
    default_protector: Option<Arc<dyn SocketProtector>>,
    session: Mutex<Option<AwgSession>>,
    connecting: tokio::sync::Mutex<()>,
    closed: watch::Sender<bool>,
    sessions: AtomicU64,
    network_generation: AtomicU64,
}

/// Inline AmneziaWG outbound backed by boringtun + xray-wireguard's userspace Netstack.
/// Works identically in both System Proxy and Full TUN modes for TCP and UDP.
pub struct AwgNetstackOutbound(Arc<AwgOwner>);

impl AwgNetstackOutbound {
    #[cfg(test)]
    pub fn new(
        config: Standalone,
        default_protector: Option<Arc<dyn SocketProtector>>,
    ) -> io::Result<Self> {
        Self::with_experiments(config, default_protector, Default::default())
    }

    pub(crate) fn experiments(&self) -> vpn_ipc::AwgExperiments {
        self.0.experiments
    }

    pub(crate) fn with_experiments(
        config: Standalone,
        default_protector: Option<Arc<dyn SocketProtector>>,
        experiments: vpn_ipc::AwgExperiments,
    ) -> io::Result<Self> {
        tunnel(&config)?;
        let allowed = config
            .allowed
            .iter()
            .map(|s| {
                s.parse::<IpNet>()
                    .map_err(|_| io::Error::other("invalid AWG allowed IP"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let allowed = IpNet::aggregate(&allowed);
        if config.addresses.is_empty()
            || config.addresses.iter().filter(|ip| ip.is_ipv4()).count() > 1
            || config.addresses.iter().filter(|ip| ip.is_ipv6()).count() > 1
        {
            return Err(io::Error::other("invalid AWG local addresses"));
        }
        let remote_dns = if !config.dns.is_empty() {
            config.dns.clone()
        } else if config.remote_dns_resolve {
            vec![
                IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
            ]
        } else {
            Vec::new()
        };
        Ok(Self(Arc::new(AwgOwner {
            experiments,
            config,
            allowed,
            remote_dns,
            default_protector,
            session: Mutex::new(None),
            connecting: tokio::sync::Mutex::new(()),
            closed: watch::channel(false).0,
            sessions: AtomicU64::new(0),
            network_generation: AtomicU64::new(0),
        })))
    }

    fn routable(&self, ip: IpAddr) -> bool {
        self.0
            .config
            .addresses
            .iter()
            .any(|local| local.is_ipv4() == ip.is_ipv4())
            && self.0.allowed.iter().any(|net| net.contains(&ip))
    }

    fn has_routable_remote_dns(&self) -> bool {
        self.0.remote_dns.iter().any(|ip| self.routable(*ip))
    }

    async fn resolve_endpoint(&self, bootstrap: &dyn DnsResolver) -> Result<SocketAddr, CoreError> {
        if let Ok(addr) = self.0.config.endpoint.parse::<SocketAddr>() {
            return Ok(addr);
        }
        let (host, ranges) = parse_endpoint_ports(&self.0.config.endpoint)?;
        let port = ranges[0].0;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let lookup = bootstrap
            .resolve_all(host, port)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        lookup
            .socket_addrs()
            .first()
            .copied()
            .ok_or_else(|| io::Error::other("AWG endpoint unavailable").into())
    }

    async fn ensure_session(
        &self,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<(Netstack, Arc<dyn DnsResolver>), CoreError> {
        if *self.0.closed.borrow() {
            return Err(xray_wireguard::Error::Closed.into());
        }
        {
            let mut slot = self.0.session.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = slot.as_mut().filter(|s| s.netstack.is_live()) {
                cached.last_used = tokio::time::Instant::now();
                return Ok((cached.netstack.clone(), cached.dns.clone()));
            }
        }
        let _guard = self.0.connecting.lock().await;
        if *self.0.closed.borrow() {
            return Err(xray_wireguard::Error::Closed.into());
        }
        {
            let mut slot = self.0.session.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = slot.as_mut().filter(|s| s.netstack.is_live()) {
                cached.last_used = tokio::time::Instant::now();
                return Ok((cached.netstack.clone(), cached.dns.clone()));
            }
            slot.take();
        }
        let generation = self.0.network_generation.load(Ordering::Acquire);
        let endpoint = self.resolve_endpoint(bootstrap).await?;
        let protector = dialer
            .socket_protector_arc()
            .or_else(|| self.0.default_protector.clone());
        let mut peer = Peer::connect_inline(
            self.0.config.clone(),
            self.0.allowed.clone(),
            endpoint,
            protector,
        )
        .await?;
        peer.fair = self.0.experiments.fair;
        let traffic = Arc::clone(&peer.traffic);
        let last_traffic = traffic.total();
        let mtu = self.0.config.mtu.clamp(1280, 9000);
        let (netstack, packets) =
            Netstack::start_with_limits(self.0.config.addresses.clone(), mtu, FlowLimits::DESKTOP)?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let rebind = Arc::new(RebindRequest::default());
        let peer_rebind = Arc::clone(&rebind);
        let stack_for_peer = netstack.clone();
        tokio::spawn(async move {
            peer.run_until(packets.outgoing, packets.incoming, stop_rx, peer_rebind)
                .await;
            stack_for_peer.close();
        });
        let dns = tunnel_dns_resolver(netstack.clone(), &self.0.remote_dns);
        let id = self.0.sessions.fetch_add(1, Ordering::Relaxed);
        let mut slot = self.0.session.lock().unwrap_or_else(|e| e.into_inner());
        if *self.0.closed.borrow() {
            let _ = stop_tx.send(true);
            netstack.close();
            return Err(xray_wireguard::Error::Closed.into());
        }
        // Recheck under the publication lock. A concurrent rebind either increments
        // the generation before this load or observes the newly published session.
        if self.0.network_generation.load(Ordering::Acquire) != generation {
            rebind.request();
        }
        *slot = Some(AwgSession {
            netstack: netstack.clone(),
            dns: dns.clone(),
            stop: stop_tx,
            rebind,
            traffic,
            last_traffic,
            id,
            last_used: tokio::time::Instant::now(),
        });
        if self.0.config.keepalive.is_none() {
            tokio::spawn(close_awg_when_idle_after(
                Arc::downgrade(&self.0),
                id,
                AWG_IDLE_CLOSE,
            ));
        }
        Ok((netstack, dns))
    }

    async fn resolve_destinations(
        &self,
        target: &Target,
        tunnel_dns: &dyn DnsResolver,
        caller_dns: &dyn DnsResolver,
    ) -> Result<Vec<SocketAddr>, CoreError> {
        let has_ipv6 = self.0.config.addresses.iter().any(IpAddr::is_ipv6);
        let strategy = if !has_ipv6 {
            DnsQueryStrategy::UseIpv4
        } else if self.0.config.addresses.iter().all(IpAddr::is_ipv6) {
            DnsQueryStrategy::UseIpv6
        } else {
            DnsQueryStrategy::UseIp
        };
        let resolver = if self.has_routable_remote_dns() {
            tunnel_dns
        } else {
            caller_dns
        };
        let mut candidates = match &target.addr {
            TargetAddr::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
            TargetAddr::Domain(domain) => match domain.parse::<IpAddr>() {
                Ok(ip) => vec![SocketAddr::new(ip, target.port)],
                Err(_) => resolver
                    .resolve_all_with_strategy(domain, target.port, strategy)
                    .await?
                    .socket_addrs()
                    .to_vec(),
            },
        };
        candidates.retain(|addr| self.routable(addr.ip()));
        if has_ipv6 {
            candidates.sort_by_key(SocketAddr::is_ipv4);
        }
        candidates.truncate(8);
        if candidates.is_empty() {
            return Err(xray_wireguard::Error::NoRoute.into());
        }
        Ok(candidates)
    }

    async fn bounded<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, CoreError>>,
    ) -> Result<T, CoreError> {
        let mut closed = self.0.closed.subscribe();
        if *closed.borrow() {
            return Err(xray_wireguard::Error::Closed.into());
        }
        tokio::select! {
            biased;
            _ = closed.changed() => Err(xray_wireguard::Error::Closed.into()),
            result = tokio::time::timeout(Duration::from_secs(12), operation) => {
                result.map_err(|_| CoreError::from(xray_wireguard::Error::Timeout))?
            }
        }
    }
}

async fn close_awg_when_idle_after(owner: Weak<AwgOwner>, id: u64, idle: Duration) {
    let mut deadline = tokio::time::Instant::now() + idle;
    loop {
        tokio::time::sleep_until(deadline).await;
        let Some(owner) = owner.upgrade() else {
            return;
        };
        let mut slot = owner.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cached) = slot.as_mut().filter(|s| s.id == id) else {
            return;
        };
        let now = tokio::time::Instant::now();
        let current_traffic = cached.traffic.total();
        if current_traffic != cached.last_traffic || cached.netstack.open_flows() > 0 {
            cached.last_traffic = current_traffic;
            cached.last_used = now;
            deadline = now + idle;
            continue;
        }
        let next = cached.last_used + idle;
        if next > now {
            deadline = next;
            continue;
        }
        slot.take();
        return;
    }
}

#[async_trait]
impl ExternalOutbound for AwgNetstackOutbound {
    fn protocol_label(&self) -> &'static str {
        "amneziawg"
    }

    async fn open_tcp(
        &self,
        target: &Target,
        destination: &dyn DnsResolver,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        self.bounded(async {
            let (netstack, tunnel_dns) = self.ensure_session(bootstrap, dialer).await?;
            let addresses = self
                .resolve_destinations(target, tunnel_dns.as_ref(), destination)
                .await?;
            let mut last_error: CoreError = xray_wireguard::Error::NoRoute.into();
            let last = addresses.len() - 1;
            for (idx, addr) in addresses.into_iter().enumerate() {
                let slot = netstack.tcp_slot().await?;
                let attempt = if idx == last { 8 } else { 3 };
                match tokio::time::timeout(
                    Duration::from_secs(attempt),
                    netstack.connect_with_slot(slot, addr),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(Box::new(stream) as BoxedTransportStream),
                    Ok(Err(err)) => last_error = err.into(),
                    Err(_) => last_error = xray_wireguard::Error::Timeout.into(),
                }
            }
            Err(last_error)
        })
        .await
    }

    async fn open_udp(
        &self,
        target: &Target,
        destination: &dyn DnsResolver,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<Box<dyn ExternalUdpSession>, CoreError> {
        self.bounded(async {
            let (netstack, tunnel_dns) = self.ensure_session(bootstrap, dialer).await?;
            let addresses = self
                .resolve_destinations(target, tunnel_dns.as_ref(), destination)
                .await?;
            let addr = addresses[0];
            // The chosen path is immutable per session. Never retry a send on
            // the other implementation: once submitted it could be duplicated.
            let session = if self.0.experiments.tx {
                netstack.open_udp_direct_tx(addr).await?
            } else {
                netstack.open_udp(addr).await?
            };
            Ok(Box::new(AwgUdpSession(session)) as Box<dyn ExternalUdpSession>)
        })
        .await
    }

    fn rebind(&self) -> bool {
        self.0.network_generation.fetch_add(1, Ordering::AcqRel);
        if *self.0.closed.borrow() {
            return false;
        }
        let slot = self.0.session.lock().unwrap_or_else(|e| e.into_inner());
        slot.as_ref()
            .filter(|s| s.netstack.is_live())
            .is_some_and(|s| s.rebind.request())
    }

    fn close(&self) {
        let _ = self.0.closed.send(true);
        self.0
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

#[cfg(test)]
#[path = "awg_rebind_lab.rs"]
mod rebind_lab;

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::x25519::{PublicKey, StaticSecret};
    use tokio::time::timeout;

    pub(super) fn config(key: u8, peer: u8, ip: &str) -> Standalone {
        Standalone {
            private: [key; 32],
            public: PublicKey::from(&StaticSecret::from([peer; 32])).to_bytes(),
            psk: Some([7; 32]),
            endpoint: "127.0.0.1:51820".into(),
            addresses: vec![ip.parse().unwrap()],
            allowed: vec!["198.18.0.0/16".into()],
            keepalive: None,
            listen_port: 0,
            mtu: 1400,
            headers: [(100, 110), (200, 210), (300, 310), (400, 410)],
            padding: [11, 13, 7, 9],
            junk: [2, 32, 64],
            dns: vec![],
            remote_dns_resolve: false,
            signatures: vec![],
        }
    }

    pub(super) async fn pair(mut c: Standalone, socket: UdpSocket, endpoint: SocketAddr) -> Peer {
        socket.connect(endpoint).await.unwrap();
        Peer {
            socket,
            offload: UdpOffload::default(),
            endpoint,
            hopper: None,
            tunnel: tunnel(&c).unwrap(),
            prelude: Prelude::new(&mut c),
            protector: None,
            mtu: c.mtu,
            allowed: vec!["198.18.0.0/16".parse().unwrap()],
            local: c.addresses,
            traffic: Arc::default(),
            fair: false,
        }
    }

    /// Independent RFC 1071 checksum over software-generated raw packets.
    /// No driver, endpoint or host network state required.
    #[tokio::test]
    async fn awg_runtime_direct_tx_preserves_udp_boundaries_and_checksums() {
        fn sum(bytes: &[u8]) -> u16 {
            let mut s = bytes
                .chunks(2)
                .map(|p| u16::from_be_bytes([p[0], p.get(1).copied().unwrap_or(0)]) as u32)
                .sum::<u32>();
            while s > 65535 {
                s = (s & 65535) + (s >> 16);
            }
            s as u16
        }
        let (stack, mut packets) = Netstack::start(
            vec!["198.18.0.2".parse().unwrap(), "fd00::2".parse().unwrap()],
            1280,
        )
        .unwrap();
        for destination in ["198.18.0.3:5353", "[fd00::3]:5353"] {
            let addr: SocketAddr = destination.parse().unwrap();
            let session = stack.open_udp_direct_tx(addr).await.unwrap();
            let header = if addr.is_ipv4() { 20 } else { 40 };
            let max = 1280 - header - 8;
            assert_eq!(session.max_payload(), max);
            assert!(matches!(
                session.send(&vec![1; max + 1]).await,
                Err(xray_wireguard::Error::PacketTooLarge)
            ));
            let mut src_port = None;
            for n in [0, 1, 7, 128, max - 1, max] {
                let payload = vec![n as u8; n];
                session.send(&payload).await.unwrap();
                let frame = timeout(Duration::from_secs(2), packets.outgoing.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(frame.len(), header + 8 + n);
                let mut pseudo = if addr.is_ipv4() {
                    assert_eq!(frame[0], 0x45);
                    assert_eq!(frame[9], 17);
                    assert_eq!(sum(&frame[..20]), 65535);
                    assert_eq!(&frame[16..20], &[198, 18, 0, 3]);
                    let mut p = frame[12..20].to_vec();
                    p.extend([0, 17]);
                    p.extend(((n + 8) as u16).to_be_bytes());
                    p
                } else {
                    assert_eq!(frame[0] >> 4, 6);
                    assert_eq!(frame[6], 17);
                    assert_eq!(
                        &frame[24..40],
                        &"fd00::3".parse::<std::net::Ipv6Addr>().unwrap().octets()
                    );
                    let mut p = frame[8..40].to_vec();
                    p.extend(((n + 8) as u32).to_be_bytes());
                    p.extend([0, 0, 0, 17]);
                    p
                };
                let udp = &frame[header..];
                let port = u16::from_be_bytes([udp[0], udp[1]]);
                assert_ne!(port, 0);
                assert_eq!(*src_port.get_or_insert(port), port);
                assert_eq!(&udp[2..4], &5353u16.to_be_bytes());
                assert_eq!(&udp[4..6], &((n + 8) as u16).to_be_bytes());
                assert_ne!(&udp[6..8], &[0, 0]);
                assert_eq!(&udp[8..], payload.as_slice());
                pseudo.extend_from_slice(udp);
                assert_eq!(sum(&pseudo), 65535);
            }
            assert!(matches!(
                packets.outgoing.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
        stack.shutdown().await;
    }

    #[test]
    fn awg_runtime_classifies_only_known_inner_packets_and_preserves_opaque_batch_order() {
        use egress_queue::{EgressQueue, FlowId, Policy};
        let mut a = [0u8; 28];
        a[0] = 0x45;
        a[9] = 17;
        a[20..22].copy_from_slice(&1234u16.to_be_bytes());
        let mut b = a;
        b[9] = 6;
        let mut c = [0u8; 48];
        c[0] = 0x60;
        c[6] = 17;
        c[40..42].copy_from_slice(&1234u16.to_be_bytes());
        assert_ne!(egress_flow(&a), FlowId(0));
        assert_ne!(egress_flow(&a), egress_flow(&b));
        assert_ne!(egress_flow(&a), egress_flow(&c));
        let mut q = EgressQueue::new(1400, Policy::FairByBytes).unwrap();
        q.offer(egress_flow(&c), c.to_vec()).unwrap();
        q.offer(egress_flow(&a), a.to_vec()).unwrap();
        b[6] = 0x20;
        assert_eq!(egress_flow(&b), FlowId(0));
        q.preserve_order();
        assert_eq!(q.take().unwrap().1, c);
        assert_eq!(q.take().unwrap().1, a);
        c[6] = 44;
        assert_eq!(egress_flow(&c), FlowId(0));
    }

    #[test]
    fn generator_distinguishes_dual_stack_ipv4_and_scoped_routes() {
        let folder = tempfile::tempdir().unwrap();
        let lease = folder.path().join("lease.json");
        let fixture = |ip: &str, allowed: &str, dns: &str| {
            let profile = format!(
                "[Interface]\nAddress={ip}\nPrivateKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nDNS={dns}\nMTU=1400\n[Peer]\nPublicKey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint=fixture.test:51820\nAllowedIPs={allowed}"
            );
            awg_routes(profile.as_bytes(), &lease)
        };
        let v4 = fixture("192.0.2.1/24", "0.0.0.0/0", "192.0.2.10").unwrap();
        assert_eq!(v4["full_ipv4"], true);
        assert_eq!(v4["full_tun"], false);
        assert_eq!(v4["addresses"][0], "192.0.2.1/32");
        let both = fixture("192.0.2.1,fd00::1", "0.0.0.0/0,::/0", "192.0.2.10").unwrap();
        assert_eq!(both["full_tun"], true);
        assert_eq!(both["full_ipv4"], false);
        let scoped = fixture("192.0.2.1", "198.18.0.0/24", "198.18.0.101").unwrap();
        assert_eq!(scoped["routes"][0], "198.18.0.0/24");
        assert!(fixture("192.0.2.1", "198.18.0.0/24", "192.0.2.10").is_err());
        assert!(fixture("192.0.2.1", "0.0.0.0/0", "").is_err());
        assert!(!lease.exists());
    }

    // Wall-clock scheduling jitter can move the intermediate assertion past
    // the second idle deadline. Exercise the same timer on Tokio's virtual clock.
    #[tokio::test(start_paused = true)]
    async fn ordered_signatures_precede_junk_and_real_initiation() {
        let mut a = config(1, 2, "198.18.0.2");
        a.signatures = vec![
            vec![Field::Literal(vec![1, 2])],
            vec![Field::Digits(5), Field::Letters(6), Field::Timestamp],
        ];
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut peer = pair(
            a,
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            sink.local_addr().unwrap(),
        )
        .await;
        let mut buf = [0; 512];
        let test = async {
            for i in 0..5 {
                let n = sink.recv(&mut buf).await.unwrap();
                match i {
                    0 => assert_eq!(&buf[..n], &[1, 2]),
                    1 => {
                        assert_eq!(n, 15);
                        assert!(buf[..5].iter().all(u8::is_ascii_digit));
                        assert!(buf[5..11].iter().all(u8::is_ascii_alphabetic));
                    }
                    2 | 3 => assert!((32..=64).contains(&n)),
                    _ => assert_eq!(n, 148 + 11),
                }
            }
        };
        tokio::select! {
            _ = peer.drive(None, None, None) => panic!("unexpected handshake completion"),
            result=timeout(Duration::from_secs(2),test)=>result.unwrap(),
        }
    }

    // Wall-clock scheduling jitter can move the intermediate assertion past
    // the second idle deadline. Exercise the same timer on Tokio's virtual clock.
    #[tokio::test(start_paused = true)]
    async fn authenticated_loopback_transfers_ip_and_rejects_mismatched_routes() {
        let mut a = config(1, 2, "198.18.0.2");
        let b = config(2, 1, "198.18.0.3");
        let lease = Configuration {
            journal: "unused".into(),
            addresses: vec!["198.18.0.2/32".into()],
            routes: vec!["203.0.113.0/24".into()],
            full_tun: false,
            full_ipv4: false,
            dns_ipv4: vec![],
            dns_ipv6: vec![],
        };
        assert!(validate(&a, &lease).is_err());
        a.allowed.push("203.0.113.0/24".into());
        validate(&a, &lease).unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = first.local_addr().unwrap();
        let mut a = pair(a, first, second.local_addr().unwrap()).await;
        let b = pair(b, second, addr).await;
        let (_hold, rx) = mpsc::channel(1);
        let (tx, mut received) = mpsc::channel(1);
        let responder = tokio::spawn(b.run(rx, tx));
        timeout(Duration::from_secs(3), a.drive(None, None, None))
            .await
            .unwrap()
            .unwrap();
        let (send, rx) = mpsc::channel(1);
        let (tx, _hold) = mpsc::channel(1);
        let initiator = tokio::spawn(a.run(rx, tx));
        let packet =
            super::super::tests::udp_packet([198, 18, 0, 3], 31234, 4567, b"authenticated payload");
        send.send(packet.clone()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap()
                .unwrap(),
            packet
        );
        initiator.abort();
        responder.abort();
    }

    // Wall-clock scheduling jitter can move the intermediate assertion past
    // the second idle deadline. Exercise the same timer on Tokio's virtual clock.
    #[tokio::test(start_paused = true)]
    async fn inline_awg_netstack_outbound_relays_udp_over_loopback() {
        for tx in [false, true] {
            for fair in [false, true] {
                assert_inline_loopback(vpn_ipc::AwgExperiments { tx, fair }).await;
            }
        }
    }

    async fn assert_inline_loopback(experiments: vpn_ipc::AwgExperiments) {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let mut client_cfg = config(1, 2, "198.18.0.2");
        client_cfg.endpoint = server_addr.to_string();
        let server_cfg = config(2, 1, "198.18.0.3");

        let (server_send, server_rx) = mpsc::channel(16);
        let (server_tx, mut server_received) = mpsc::channel(16);
        let responder = tokio::spawn(async move {
            let mut peek = [0u8; 2048];
            let (_, client_addr) = server_sock.peek_from(&mut peek).await.unwrap();
            let server_peer = pair(server_cfg, server_sock, client_addr).await;
            let _ = server_peer.run(server_rx, server_tx).await;
        });

        // Echo every IPv4 UDP packet received by the server peer back to the client!
        let echo_task = tokio::spawn(async move {
            while let Some(pkt) = server_received.recv().await {
                if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
                    continue;
                }
                let ihl = usize::from(pkt[0] & 0x0f) * 4;
                if pkt.len() < ihl + 8 {
                    continue;
                }
                let mut reply = pkt.to_vec();
                // Swap IPv4 src/dst and UDP src/dst ports, zero UDP checksum (valid in IPv4), recompute IPv4 checksum.
                reply[12..16].copy_from_slice(&pkt[16..20]);
                reply[16..20].copy_from_slice(&pkt[12..16]);
                reply[ihl..ihl + 2].copy_from_slice(&pkt[ihl + 2..ihl + 4]);
                reply[ihl + 2..ihl + 4].copy_from_slice(&pkt[ihl..ihl + 2]);
                reply[ihl + 6..ihl + 8].copy_from_slice(&[0, 0]);
                reply[10..12].copy_from_slice(&[0, 0]);
                let mut sum: u32 = 0;
                for &chunk in reply[..ihl].as_chunks::<2>().0 {
                    sum += u32::from(u16::from_be_bytes(chunk));
                }
                while (sum >> 16) != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                let csum = !(sum as u16);
                reply[10..12].copy_from_slice(&csum.to_be_bytes());
                let _ = server_send.send(Bytes::from(reply)).await;
            }
        });

        let outbound =
            AwgNetstackOutbound::with_experiments(client_cfg, None, experiments).unwrap();
        assert_eq!(outbound.experiments(), experiments);
        let dialer = TransportDialer::system().unwrap();
        let target = Target::new(
            TargetAddr::Ip(IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 3))),
            5353,
            xray_routing::Network::Udp,
        );
        let session = timeout(
            Duration::from_secs(5),
            outbound.open_udp(
                &target,
                &xray_transport::SystemDnsResolver,
                &xray_transport::SystemDnsResolver,
                &dialer,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let max_payload = session.max_payload();
        assert_eq!(max_payload, 1400 - 20 - 8);
        for size in [0, 1, 64, 128, 512, 1200, max_payload] {
            let payload = (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            session.send(&payload).await.unwrap();
            let echoed = timeout(Duration::from_secs(5), session.recv())
                .await
                .unwrap()
                .unwrap();
            let backing = echoed.as_ptr();
            let echoed = session.datagram_payload(echoed);
            assert_eq!(echoed, payload);
            if size != 0 {
                assert_eq!(
                    echoed.as_ptr(),
                    backing,
                    "second heap buffer for {size} bytes"
                );
            }
        }
        let oversized = session.send(&vec![0; max_payload + 1]).await.unwrap_err();
        assert!(matches!(
            oversized
                .get_ref()
                .and_then(|e| e.downcast_ref::<xray_wireguard::Error>()),
            Some(xray_wireguard::Error::PacketTooLarge)
        ));
        assert_eq!(session.peer_addr().port(), 5353);

        outbound.close();
        assert!(
            timeout(Duration::from_secs(2), session.recv())
                .await
                .unwrap()
                .is_err()
        );
        echo_task.abort();
        responder.abort();
    }

    // Wall-clock scheduling jitter can move the intermediate assertion past
    // the second idle deadline. Exercise the same timer on Tokio's virtual clock.
    #[tokio::test(start_paused = true)]
    async fn port_hopper_switches_ports_with_jittered_interval_and_rekey_reemits_signatures() {
        let (host, ranges) = parse_endpoint_ports("127.0.0.1:20000-20010,51820").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(ranges, vec![(20000, 20010), (51820, 51820)]);

        let hopper = PortHopper::new(ranges, Duration::from_secs(30)).unwrap();
        let next = hopper.pick_port(20000);
        assert_ne!(next, 20000);
        assert!((20000..=20010).contains(&next) || next == 51820);

        // Verify UDP buffer tuning + SIO_UDP_CONNRESET disable succeeds on a real socket.
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tune_udp_buffers(&std_sock);

        // Verify forced rekey / retry initiation re-emits I1 signatures + Jc junk before initiation.
        let mut a = config(1, 2, "198.18.0.2");
        a.signatures = vec![vec![Field::Literal(vec![0xde, 0xad])]];
        a.junk = [1, 32, 48];
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut peer = pair(
            a,
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            sink.local_addr().unwrap(),
        )
        .await;
        let mut out = vec![0u8; 4096];
        let mut slab = BytesMut::new();
        assert!(
            peer.handle_step(
                |tunnel, buf| tunnel.format_handshake_initiation(buf, true),
                &mut out,
                &mut slab,
                DrainMode::Timers,
                &None,
            )
            .await
            .unwrap()
        );
        let mut buf = [0u8; 512];
        let n0 = timeout(Duration::from_secs(2), sink.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n0], &[0xde, 0xad]);
        let n1 = timeout(Duration::from_secs(2), sink.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!((32..=48).contains(&n1));
        let n2 = timeout(Duration::from_secs(2), sink.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n2, 148 + 11);
    }

    // Wall-clock scheduling jitter can move the intermediate assertion past
    // the second idle deadline. Exercise the same timer on Tokio's virtual clock.
    #[tokio::test(start_paused = true)]
    async fn idle_closer_preserves_session_with_active_flow_or_traffic_and_closes_when_idle() {
        let cfg = config(3, 4, "198.18.0.2");
        let outbound = AwgNetstackOutbound::new(cfg, None).unwrap();
        let (netstack, _packets) = Netstack::start_with_limits(
            vec!["198.18.0.2".parse().unwrap()],
            1400,
            FlowLimits::DESKTOP,
        )
        .unwrap();
        let (stop_tx, _stop_rx) = watch::channel(false);
        let traffic = Arc::new(Traffic::default());
        let dns = tunnel_dns_resolver(netstack.clone(), &[]);
        {
            let mut slot = outbound.0.session.lock().unwrap();
            *slot = Some(AwgSession {
                netstack: netstack.clone(),
                dns,
                stop: stop_tx,
                rebind: Arc::default(),
                traffic: Arc::clone(&traffic),
                last_traffic: 0,
                id: 1,
                last_used: tokio::time::Instant::now(),
            });
        }
        let closer = tokio::spawn(close_awg_when_idle_after(
            Arc::downgrade(&outbound.0),
            1,
            Duration::from_millis(40),
        ));

        // Hold an open UDP flow across multiple idle intervals: session must stay alive.
        let udp = netstack
            .open_udp("198.18.0.10:19324".parse().unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(outbound.0.session.lock().unwrap().is_some());
        drop(udp);

        // Observe the traffic refresh at the next tick, before the following
        // deadline. At 160 ms the idle closer is entitled to close the session.
        traffic.received.fetch_add(1200, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            outbound
                .0
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .last_traffic,
            1200
        );

        // Once both open_flows == 0 and traffic stops advancing, session closes cleanly.
        timeout(Duration::from_secs(2), closer)
            .await
            .unwrap()
            .unwrap();
        assert!(outbound.0.session.lock().unwrap().is_none());
    }

    // Wall-clock scheduling jitter can move the intermediate assertion past
    // the second idle deadline. Exercise the same timer on Tokio's virtual clock.
    #[tokio::test(start_paused = true)]
    async fn inline_awg_netstack_delivers_64_packet_video_keyframe_burst_without_drops() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let mut client_cfg = config(1, 2, "198.18.0.2");
        client_cfg.endpoint = server_addr.to_string();
        let server_cfg = config(2, 1, "198.18.0.3");

        let (server_send, server_rx) = mpsc::channel(128);
        let (server_tx, mut server_received) = mpsc::channel(128);
        let responder = tokio::spawn(async move {
            let mut peek = [0u8; 2048];
            let (_, client_addr) = server_sock.peek_from(&mut peek).await.unwrap();
            let server_peer = pair(server_cfg, server_sock, client_addr).await;
            let _ = server_peer.run(server_rx, server_tx).await;
        });

        // On receiving the client's first UDP probe, blast 64 back-to-back 1200-byte
        // RTP-sized datagrams simulating a 1080p60 screen-share keyframe burst.
        const BURST: usize = 64;
        let burst_task = tokio::spawn(async move {
            while let Some(pkt) = server_received.recv().await {
                if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
                    continue;
                }
                let ihl = usize::from(pkt[0] & 0x0f) * 4;
                if pkt.len() < ihl + 8 {
                    continue;
                }
                let src_ip = &pkt[16..20];
                let dst_ip = &pkt[12..16];
                let src_port = &pkt[ihl + 2..ihl + 4];
                let dst_port = &pkt[ihl..ihl + 2];
                for seq in 0..BURST {
                    let payload_len = 1200usize;
                    let total_len = (20 + 8 + payload_len) as u16;
                    let udp_len = (8 + payload_len) as u16;
                    let mut reply = vec![0u8; usize::from(total_len)];
                    reply[0] = 0x45;
                    reply[2..4].copy_from_slice(&total_len.to_be_bytes());
                    reply[8] = 64;
                    reply[9] = 17;
                    reply[12..16].copy_from_slice(src_ip);
                    reply[16..20].copy_from_slice(dst_ip);
                    let mut sum: u32 = 0;
                    for &chunk in reply[..20].as_chunks::<2>().0 {
                        sum += u32::from(u16::from_be_bytes(chunk));
                    }
                    while (sum >> 16) != 0 {
                        sum = (sum & 0xffff) + (sum >> 16);
                    }
                    reply[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                    reply[20..22].copy_from_slice(src_port);
                    reply[22..24].copy_from_slice(dst_port);
                    reply[24..26].copy_from_slice(&udp_len.to_be_bytes());
                    reply[28..32].copy_from_slice(&(seq as u32).to_be_bytes());
                    let _ = server_send.send(Bytes::from(reply)).await;
                }
                break;
            }
        });

        let outbound = AwgNetstackOutbound::new(client_cfg, None).unwrap();
        let dialer = TransportDialer::system().unwrap();
        let target = Target::new(
            TargetAddr::Ip(IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 3))),
            19324,
            xray_routing::Network::Udp,
        );
        let session = timeout(
            Duration::from_secs(5),
            outbound.open_udp(&target, &NoLocalFallback, &NoLocalFallback, &dialer),
        )
        .await
        .unwrap()
        .unwrap();
        session.send(b"start").await.unwrap();

        let mut seen = [false; BURST];
        for i in 0..BURST {
            let pkt = timeout(Duration::from_secs(5), session.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for burst packet {i}/{BURST}"))
                .unwrap();
            assert_eq!(pkt.len(), 1200);
            let seq = u32::from_be_bytes(pkt[..4].try_into().unwrap()) as usize;
            assert!(seq < BURST && !seen[seq], "unexpected/duplicate seq {seq}");
            seen[seq] = true;
        }

        outbound.close();
        burst_task.abort();
        responder.abort();
    }

    struct CountingProtector {
        calls: AtomicU64,
        fail_after: AtomicU64,
    }

    impl SocketProtector for CountingProtector {
        fn protect(&self, _socket: vpn_vless::SocketHandle) -> io::Result<()> {
            let seen = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
            if seen > self.fail_after.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected socket protection failure",
                ));
            }
            Ok(())
        }
    }

    /// Minimal roaming AWG responder: remembers the client's latest source
    /// address on every authenticated WireGuard/AWG packet and echoes inner IPv4 UDP.
    async fn run_roaming_echo_server(
        server_sock: UdpSocket,
        mut server_cfg: Standalone,
        observed_ports: Arc<Mutex<Vec<u16>>>,
    ) {
        let mut tunn = tunnel(&server_cfg).unwrap();
        let _prelude = Prelude::new(&mut server_cfg);
        let mut wire = vec![0u8; 65536];
        let mut out = vec![0u8; 65536];
        loop {
            let Ok((n, from)) = server_sock.recv_from(&mut wire).await else {
                return;
            };
            let mut action = tunn.decapsulate_from(Some(from), &wire[..n], &mut out);
            let mut drained = 0;
            loop {
                match action {
                    TunnResult::WriteToNetwork(bytes) => {
                        {
                            let mut ports = observed_ports.lock().unwrap();
                            if ports.last().copied() != Some(from.port()) {
                                ports.push(from.port());
                            }
                        }
                        let _ = server_sock.send_to(bytes, from).await;
                    }
                    TunnResult::WriteToTunnelV4(pkt, _) => {
                        {
                            let mut ports = observed_ports.lock().unwrap();
                            if ports.last().copied() != Some(from.port()) {
                                ports.push(from.port());
                            }
                        }
                        if pkt.len() >= 28 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                            let ihl = usize::from(pkt[0] & 0x0f) * 4;
                            if pkt.len() >= ihl + 8 {
                                let mut reply = pkt.to_vec();
                                reply[12..16].copy_from_slice(&pkt[16..20]);
                                reply[16..20].copy_from_slice(&pkt[12..16]);
                                reply[ihl..ihl + 2].copy_from_slice(&pkt[ihl + 2..ihl + 4]);
                                reply[ihl + 2..ihl + 4].copy_from_slice(&pkt[ihl..ihl + 2]);
                                reply[ihl + 6..ihl + 8].copy_from_slice(&[0, 0]);
                                reply[10..12].copy_from_slice(&[0, 0]);
                                let mut sum: u32 = 0;
                                for &chunk in reply[..ihl].as_chunks::<2>().0 {
                                    sum += u32::from(u16::from_be_bytes(chunk));
                                }
                                while (sum >> 16) != 0 {
                                    sum = (sum & 0xffff) + (sum >> 16);
                                }
                                reply[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                                let mut enc = vec![0u8; 65536];
                                if let TunnResult::WriteToNetwork(bytes) =
                                    tunn.encapsulate(&reply, &mut enc)
                                {
                                    let _ = server_sock.send_to(bytes, from).await;
                                }
                            }
                        }
                    }
                    _ => break,
                }
                drained += 1;
                if drained >= 32 {
                    break;
                }
                action = tunn.decapsulate(None, &[], &mut out);
            }
        }
    }

    // Wall-clock scheduling jitter can move the intermediate assertion past
    // the second idle deadline. Exercise the same timer on Tokio's virtual clock.
    #[tokio::test(start_paused = true)]
    async fn inline_awg_rebind_replaces_protected_socket_and_fails_closed_on_protect_error() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let observed_ports = Arc::new(Mutex::new(Vec::<u16>::new()));
        let server_task = tokio::spawn(run_roaming_echo_server(
            server_sock,
            config(2, 1, "198.18.0.3"),
            Arc::clone(&observed_ports),
        ));

        let protector = Arc::new(CountingProtector {
            calls: AtomicU64::new(0),
            fail_after: AtomicU64::new(2),
        });
        let mut client_cfg = config(1, 2, "198.18.0.2");
        client_cfg.endpoint = server_addr.to_string();
        let outbound = AwgNetstackOutbound::new(client_cfg, Some(protector.clone())).unwrap();
        let dialer = TransportDialer::system().unwrap();
        let target = Target::new(
            TargetAddr::Ip(IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 3))),
            5353,
            xray_routing::Network::Udp,
        );

        let session = timeout(
            Duration::from_secs(5),
            outbound.open_udp(&target, &NoLocalFallback, &NoLocalFallback, &dialer),
        )
        .await
        .unwrap()
        .unwrap();
        session.send(b"before-rebind").await.unwrap();
        assert_eq!(
            &timeout(Duration::from_secs(5), session.recv())
                .await
                .unwrap()
                .unwrap()[..],
            b"before-rebind"
        );
        assert_eq!(protector.calls.load(Ordering::Acquire), 1);

        // Trigger a live network-change rebind: carrier binds & protects a fresh socket
        // while keeping the existing inner UDP session alive.
        assert!(outbound.rebind());
        timeout(Duration::from_secs(5), async {
            while protector.calls.load(Ordering::Acquire) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        session.send(b"after-rebind").await.unwrap();
        assert_eq!(
            &timeout(Duration::from_secs(5), session.recv())
                .await
                .unwrap()
                .unwrap()[..],
            b"after-rebind"
        );
        assert!(
            observed_ports.lock().unwrap().len() >= 2,
            "server should observe a fresh client UDP port after rebind"
        );

        // Next rebind hits injected protection failure: peer must fail closed and
        // terminate the inner session instead of continuing on the stale socket.
        assert!(outbound.rebind());
        assert!(
            timeout(Duration::from_secs(5), session.recv())
                .await
                .unwrap()
                .is_err(),
            "session must close fail-closed when rebind protection fails"
        );
        assert_eq!(protector.calls.load(Ordering::Acquire), 3);

        outbound.close();
        server_task.abort();
    }

    #[tokio::test]
    async fn bounded_rx_batch_drain_processes_burst_in_chunks_without_dropping_or_starving() {
        let client_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tune_udp_buffers(&client_std);
        tune_udp_buffers(&server_std);
        client_std.set_nonblocking(true).unwrap();
        server_std.set_nonblocking(true).unwrap();
        let client_sock = UdpSocket::from_std(client_std).unwrap();
        let server_sock = UdpSocket::from_std(server_std).unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let mut client_cfg = config(1, 2, "198.18.0.2");
        client_cfg.junk = [0, 0, 0];
        let mut server_cfg = config(2, 1, "198.18.0.3");
        server_cfg.junk = [0, 0, 0];

        let mut client = pair(client_cfg, client_sock, server_addr).await;
        let mut server = pair(server_cfg, server_sock, client_addr).await;

        let mut wire = vec![0u8; 65536];
        let mut out = vec![0u8; 65536];
        let mut slab = BytesMut::with_capacity(AWG_INBOUND_SLAB_BYTES);

        // Complete Noise handshake: initiation -> response -> confirming keepalive.
        assert!(
            client
                .handle_step(
                    |t, buf| t.format_handshake_initiation(buf, false),
                    &mut out,
                    &mut slab,
                    DrainMode::Timers,
                    &None,
                )
                .await
                .unwrap()
        );
        let n = timeout(Duration::from_secs(2), server.socket.recv(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert!(
            server
                .handle_step(
                    |t, buf| t.decapsulate_from(Some(client_addr), &wire[..n], buf),
                    &mut out,
                    &mut slab,
                    DrainMode::Decapsulate,
                    &None,
                )
                .await
                .unwrap()
        );
        let n = timeout(Duration::from_secs(2), client.socket.recv(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert!(
            client
                .handle_step(
                    |t, buf| t.decapsulate_from(Some(server_addr), &wire[..n], buf),
                    &mut out,
                    &mut slab,
                    DrainMode::Decapsulate,
                    &None,
                )
                .await
                .unwrap()
        );
        let n = timeout(Duration::from_secs(2), server.socket.recv(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert!(
            server
                .handle_step(
                    |t, buf| t.decapsulate_from(Some(client_addr), &wire[..n], buf),
                    &mut out,
                    &mut slab,
                    DrainMode::Decapsulate,
                    &None,
                )
                .await
                .unwrap()
        );

        let build_packet = |seq: u32| -> Vec<u8> {
            let mut pkt = vec![0u8; 32];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&32u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[198, 18, 0, 3]);
            pkt[16..20].copy_from_slice(&[198, 18, 0, 2]);
            pkt[20..22].copy_from_slice(&5000u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&5001u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&12u16.to_be_bytes());
            pkt[28..32].copy_from_slice(&seq.to_be_bytes());
            pkt
        };

        // Pre-queue a burst larger than 2x AWG_RX_BATCH_LIMIT on client's UDP socket.
        const TOTAL: usize = AWG_RX_BATCH_LIMIT * 2 + 10;
        let mut enc_buf = vec![0u8; 2048];
        for seq in 0..TOTAL {
            let inner = build_packet(seq as u32);
            match server.tunnel.encapsulate(&inner, &mut enc_buf) {
                TunnResult::WriteToNetwork(bytes) => server.send_wire(bytes).await.unwrap(),
                other => panic!("expected WriteToNetwork, got {other:?}"),
            }
        }

        let (_unused_tx, unused_rx) = mpsc::channel(1);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(TOTAL + 16);
        let channels = Some((unused_rx, inbound_tx));

        let mut chunks = Vec::new();
        let mut total_drained = 0usize;
        while total_drained < TOTAL {
            let first_len = timeout(Duration::from_secs(2), client.socket.recv(&mut wire))
                .await
                .unwrap()
                .unwrap();
            let (keep_going, count) = client
                .drain_rx_batch(&mut wire, first_len, &mut out, &mut slab, &channels)
                .await
                .unwrap();
            assert!(keep_going);
            assert!(count >= 1 && count <= AWG_RX_BATCH_LIMIT);
            chunks.push(count);
            total_drained += count;
        }
        assert_eq!(total_drained, TOTAL);
        assert!(
            chunks.len() >= 3,
            "burst of {TOTAL} packets must drain in bounded chunks of <= {AWG_RX_BATCH_LIMIT}, got {chunks:?}"
        );
        assert!(chunks.iter().all(|&c| c <= AWG_RX_BATCH_LIMIT));

        let mut seen = [false; TOTAL];
        for _ in 0..TOTAL {
            let pkt = inbound_rx.try_recv().expect("missing burst packet");
            let seq = u32::from_be_bytes(pkt[28..32].try_into().unwrap()) as usize;
            assert!(seq < TOTAL && !seen[seq], "unexpected/duplicate seq {seq}");
            seen[seq] = true;
        }
        assert!(inbound_rx.try_recv().is_err());

        // Single gaming/voice packet drains immediately with count == 1 and zero delay.
        let single = build_packet(9999);
        match server.tunnel.encapsulate(&single, &mut enc_buf) {
            TunnResult::WriteToNetwork(bytes) => server.send_wire(bytes).await.unwrap(),
            other => panic!("expected WriteToNetwork, got {other:?}"),
        }
        let first_len = timeout(Duration::from_secs(2), client.socket.recv(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let (keep_going, count) = client
            .drain_rx_batch(&mut wire, first_len, &mut out, &mut slab, &channels)
            .await
            .unwrap();
        assert!(keep_going);
        assert_eq!(count, 1);
        let pkt = inbound_rx.try_recv().expect("missing single packet");
        assert_eq!(u32::from_be_bytes(pkt[28..32].try_into().unwrap()), 9999);
    }

    #[derive(Debug, PartialEq, Eq)]
    enum RecordedGsoSend {
        Single(Vec<u8>),
        Coalesced {
            payload: Vec<u8>,
            segment_size: usize,
        },
    }

    fn flush_recorded(batch: &mut GsoBatch, out: &mut Vec<RecordedGsoSend>) {
        match batch.pending() {
            None => {}
            Some(GsoDispatch::Single(bytes)) => {
                out.push(RecordedGsoSend::Single(bytes.to_vec()));
            }
            Some(GsoDispatch::Coalesced {
                payload,
                segment_size,
            }) => {
                out.push(RecordedGsoSend::Coalesced {
                    payload: payload.to_vec(),
                    segment_size,
                });
            }
        }
        batch.clear();
    }

    fn run_gso_state_machine(batch: &mut GsoBatch, frames: &[Vec<u8>]) -> Vec<RecordedGsoSend> {
        let mut sent = Vec::new();
        for frame in frames {
            if batch.can_append(frame.len()) {
                batch.push(frame);
                if batch.is_sealed() {
                    flush_recorded(batch, &mut sent);
                }
            } else {
                flush_recorded(batch, &mut sent);
                if batch.can_append(frame.len()) {
                    batch.push(frame);
                    if batch.is_sealed() {
                        flush_recorded(batch, &mut sent);
                    }
                } else {
                    sent.push(RecordedGsoSend::Single(frame.clone()));
                }
            }
        }
        flush_recorded(batch, &mut sent);
        sent
    }

    fn pattern_frame(len: usize, tag: u8) -> Vec<u8> {
        (0..len)
            .map(|i| tag.wrapping_add((i % 251) as u8))
            .collect()
    }

    #[test]
    fn gso_batch_coalesces_equal_frames_attaches_shorter_tail_and_flushes() {
        let frames = vec![
            pattern_frame(1200, 1),
            pattern_frame(1200, 2),
            pattern_frame(1200, 3),
            pattern_frame(450, 4),
            pattern_frame(1200, 5),
            pattern_frame(1200, 6),
        ];
        let mut batch = GsoBatch::new(AWG_GSO_MAX_BATCH_BYTES, AWG_GSO_MAX_SEGMENTS, true);
        let sent = run_gso_state_machine(&mut batch, &frames);

        assert_eq!(sent.len(), 2);
        match &sent[0] {
            RecordedGsoSend::Coalesced {
                payload,
                segment_size,
            } => {
                assert_eq!(*segment_size, 1200);
                assert_eq!(payload.len(), 1200 * 3 + 450);
                let chunks: Vec<&[u8]> = gro_datagram_chunks(payload, *segment_size).collect();
                assert_eq!(chunks.len(), 4);
                assert_eq!(chunks[0], frames[0].as_slice());
                assert_eq!(chunks[1], frames[1].as_slice());
                assert_eq!(chunks[2], frames[2].as_slice());
                assert_eq!(chunks[3], frames[3].as_slice());
            }
            other => panic!("expected first send to be Coalesced, got {other:?}"),
        }
        match &sent[1] {
            RecordedGsoSend::Coalesced {
                payload,
                segment_size,
            } => {
                assert_eq!(*segment_size, 1200);
                assert_eq!(payload.len(), 1200 * 2);
                let chunks: Vec<&[u8]> = gro_datagram_chunks(payload, *segment_size).collect();
                assert_eq!(chunks.len(), 2);
                assert_eq!(chunks[0], frames[4].as_slice());
                assert_eq!(chunks[1], frames[5].as_slice());
            }
            other => panic!("expected second send to be Coalesced, got {other:?}"),
        }
        assert!(batch.is_empty());
    }

    #[test]
    fn gso_batch_flushes_on_larger_frame_and_bypasses_gso_for_single_packets() {
        let mut batch = GsoBatch::new(AWG_GSO_MAX_BATCH_BYTES, AWG_GSO_MAX_SEGMENTS, true);

        // Single packet never invokes GSO.
        let single = vec![pattern_frame(64, 10)];
        assert_eq!(
            run_gso_state_machine(&mut batch, &single),
            vec![RecordedGsoSend::Single(single[0].clone())]
        );

        // Larger second frame forces immediate single-packet flush before starting fresh batch.
        let growing = vec![pattern_frame(400, 11), pattern_frame(1200, 12)];
        assert_eq!(
            run_gso_state_machine(&mut batch, &growing),
            vec![
                RecordedGsoSend::Single(growing[0].clone()),
                RecordedGsoSend::Single(growing[1].clone()),
            ]
        );

        // A packet following a short tail cannot append to the sealed batch.
        let after_short_tail = vec![
            pattern_frame(1000, 21),
            pattern_frame(300, 22),
            pattern_frame(300, 23),
        ];
        let sent = run_gso_state_machine(&mut batch, &after_short_tail);
        assert_eq!(sent.len(), 2);
        match &sent[0] {
            RecordedGsoSend::Coalesced {
                payload,
                segment_size,
            } => {
                assert_eq!(*segment_size, 1000);
                let chunks: Vec<&[u8]> = gro_datagram_chunks(payload, *segment_size).collect();
                assert_eq!(
                    chunks,
                    vec![
                        after_short_tail[0].as_slice(),
                        after_short_tail[1].as_slice()
                    ]
                );
            }
            other => panic!("expected Coalesced for [1000, 300], got {other:?}"),
        }
        assert_eq!(
            sent[1],
            RecordedGsoSend::Single(after_short_tail[2].clone())
        );
    }

    #[test]
    fn gso_batch_enforces_caps_and_fallback_emits_exact_individual_frames() {
        use windows_sys::Win32::Networking::WinSock::{
            WSAECONNRESET, WSAEINVAL, WSAEMSGSIZE, WSAENOPROTOOPT, WSAEOPNOTSUPP, WSAEWOULDBLOCK,
        };

        // Max-bytes cap flushes before appending a frame that would overflow.
        let mut capped = GsoBatch::new(3000, 44, true);
        let three_1200 = vec![
            pattern_frame(1200, 1),
            pattern_frame(1200, 2),
            pattern_frame(1200, 3),
        ];
        let sent = run_gso_state_machine(&mut capped, &three_1200);
        assert_eq!(sent.len(), 2);
        match &sent[0] {
            RecordedGsoSend::Coalesced {
                payload,
                segment_size,
            } => {
                assert_eq!(*segment_size, 1200);
                assert_eq!(payload.len(), 2400);
            }
            other => panic!("expected 2-packet Coalesced batch, got {other:?}"),
        }
        assert_eq!(sent[1], RecordedGsoSend::Single(three_1200[2].clone()));

        // A shorter tail that lands exactly on max_batch_bytes still coalesces.
        let exact_fit = vec![
            pattern_frame(1200, 4),
            pattern_frame(1200, 5),
            pattern_frame(600, 6),
        ];
        let sent = run_gso_state_machine(&mut capped, &exact_fit);
        assert_eq!(sent.len(), 1);
        match &sent[0] {
            RecordedGsoSend::Coalesced {
                payload,
                segment_size,
            } => {
                assert_eq!(*segment_size, 1200);
                assert_eq!(payload.len(), 3000);
            }
            other => panic!("expected exact-fit 3-packet Coalesced batch, got {other:?}"),
        }

        // Max-segments cap forces flush at the segment limit.
        let mut seg_capped = GsoBatch::new(65535, 3, true);
        let five_small: Vec<Vec<u8>> = (0..5).map(|i| pattern_frame(100, i as u8)).collect();
        let sent = run_gso_state_machine(&mut seg_capped, &five_small);
        assert_eq!(sent.len(), 2);
        match (&sent[0], &sent[1]) {
            (
                RecordedGsoSend::Coalesced {
                    payload: p0,
                    segment_size: s0,
                },
                RecordedGsoSend::Coalesced {
                    payload: p1,
                    segment_size: s1,
                },
            ) => {
                assert_eq!((*s0, p0.len()), (100, 300));
                assert_eq!((*s1, p1.len()), (100, 200));
            }
            other => panic!("expected 3 + 2 Coalesced batches, got {other:?}"),
        }

        // Oversized frame flushes pending batch and bypasses GSO directly.
        let mixed = vec![pattern_frame(500, 7), pattern_frame(3500, 8)];
        let sent = run_gso_state_machine(&mut capped, &mixed);
        assert_eq!(
            sent,
            vec![
                RecordedGsoSend::Single(mixed[0].clone()),
                RecordedGsoSend::Single(mixed[1].clone()),
            ]
        );

        // Runtime auto-disable error classification + lossless per-frame fallback slicing.
        for code in [WSAEINVAL, WSAEOPNOTSUPP, WSAENOPROTOOPT, WSAEMSGSIZE] {
            assert!(is_offload_unsupported_error(&io::Error::from_raw_os_error(
                code
            )));
        }
        for code in [WSAEWOULDBLOCK, WSAECONNRESET] {
            assert!(!is_offload_unsupported_error(
                &io::Error::from_raw_os_error(code)
            ));
        }
        assert!(!is_offload_unsupported_error(&io::Error::other("other")));

        let mut gso_enabled = true;
        let burst = vec![
            pattern_frame(1400, 31),
            pattern_frame(1400, 32),
            pattern_frame(517, 33),
        ];
        let mut batch = GsoBatch::new(AWG_GSO_MAX_BATCH_BYTES, AWG_GSO_MAX_SEGMENTS, false);
        let dispatches = run_gso_state_machine(&mut batch, &burst);
        assert_eq!(dispatches.len(), 1);
        let mut emitted = Vec::new();
        if let RecordedGsoSend::Coalesced {
            payload,
            segment_size,
        } = &dispatches[0]
        {
            let simulated_err = io::Error::from_raw_os_error(WSAEOPNOTSUPP);
            if is_offload_unsupported_error(&simulated_err) {
                gso_enabled = false;
                for pkt in gro_datagram_chunks(payload, *segment_size) {
                    emitted.push(pkt.to_vec());
                }
            }
        }
        assert!(!gso_enabled);
        assert_eq!(emitted, burst);
    }

    #[test]
    fn gro_slicing_and_cmsg_codec_handle_coalesced_tail_and_single_datagrams() {
        use windows_sys::Win32::Networking::WinSock::{
            CMSGHDR, IPPROTO_UDP, SOL_SOCKET, UDP_COALESCED_INFO, UDP_SEND_MSG_SIZE,
        };

        // Exact multiple of segment_size.
        let mut exact = Vec::new();
        let a = pattern_frame(1200, 1);
        let b = pattern_frame(1200, 2);
        let c = pattern_frame(1200, 3);
        exact.extend_from_slice(&a);
        exact.extend_from_slice(&b);
        exact.extend_from_slice(&c);
        let slices: Vec<&[u8]> = gro_datagram_chunks(&exact, 1200).collect();
        assert_eq!(slices, vec![a.as_slice(), b.as_slice(), c.as_slice()]);

        // Shorter final chunk.
        let mut with_tail = Vec::new();
        let tail = pattern_frame(333, 4);
        with_tail.extend_from_slice(&a);
        with_tail.extend_from_slice(&b);
        with_tail.extend_from_slice(&tail);
        let slices: Vec<&[u8]> = gro_datagram_chunks(&with_tail, 1200).collect();
        assert_eq!(slices, vec![a.as_slice(), b.as_slice(), tail.as_slice()]);

        // Zero / missing / >= total_len segment_size treated as a single datagram.
        let single = pattern_frame(777, 9);
        assert_eq!(
            gro_datagram_chunks(&single, 0).collect::<Vec<_>>(),
            vec![single.as_slice()]
        );
        assert_eq!(
            gro_datagram_chunks(&single, 777).collect::<Vec<_>>(),
            vec![single.as_slice()]
        );
        assert_eq!(
            gro_datagram_chunks(&single, 1500).collect::<Vec<_>>(),
            vec![single.as_slice()]
        );
        assert!(gro_datagram_chunks(&[], 0).next().is_none());
        assert!(gro_datagram_chunks(&[], 1200).next().is_none());

        // Verify GSO cmsg encoding layout against WinSock CMSGHDR ABI.
        let mut send_ctrl = AlignedCmsgBuf([0xAAu8; AWG_CMSG_SEND_LEN]);
        let used = encode_gso_cmsg(&mut send_ctrl, 1380);
        assert_eq!(used, cmsg_space(size_of::<u32>()));
        let encoded_hdr = unsafe { send_ctrl.0.as_ptr().cast::<CMSGHDR>().read() };
        assert_eq!(encoded_hdr.cmsg_level, IPPROTO_UDP);
        assert_eq!(encoded_hdr.cmsg_type, UDP_SEND_MSG_SIZE);
        assert_eq!(encoded_hdr.cmsg_len, cmsg_len(size_of::<u32>()));
        let data_off = cmsgdata_align(size_of::<CMSGHDR>());
        assert_eq!(
            u32::from_ne_bytes(send_ctrl.0[data_off..data_off + 4].try_into().unwrap()),
            1380
        );

        // Verify GRO cmsg decoding skips unrelated control messages and handles malformed buffers.
        let mut recv_ctrl = AlignedCmsgBuf([0u8; AWG_CMSG_RECV_LEN]);
        let first_space = cmsg_space(size_of::<u32>());
        let second_space = cmsg_space(size_of::<u32>());
        let dummy_hdr = CMSGHDR {
            cmsg_len: cmsg_len(size_of::<u32>()),
            cmsg_level: SOL_SOCKET,
            cmsg_type: 1,
        };
        let gro_hdr = CMSGHDR {
            cmsg_len: cmsg_len(size_of::<u32>()),
            cmsg_level: IPPROTO_UDP,
            cmsg_type: UDP_COALESCED_INFO as i32,
        };
        unsafe {
            recv_ctrl.0.as_mut_ptr().cast::<CMSGHDR>().write(dummy_hdr);
            recv_ctrl
                .0
                .as_mut_ptr()
                .add(first_space)
                .cast::<CMSGHDR>()
                .write(gro_hdr);
        }
        recv_ctrl.0[first_space + data_off..first_space + data_off + 4]
            .copy_from_slice(&1380u32.to_ne_bytes());
        assert_eq!(
            decode_gro_segment_size(&recv_ctrl.0[..first_space + second_space]),
            1380
        );
        assert_eq!(decode_gro_segment_size(&recv_ctrl.0[..first_space]), 0);
        assert_eq!(decode_gro_segment_size(&[]), 0);
        assert_eq!(decode_gro_segment_size(&[0u8; 4]), 0);
        assert_eq!(decode_gro_segment_size(&[0u8; 32]), 0);
    }

    #[test]
    fn udp_offload_probe_is_fail_safe_and_restores_socket_gso_default() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{IPPROTO_UDP, UDP_SEND_MSG_SIZE, getsockopt};

        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tune_udp_buffers(&sock);
        let offload = UdpOffload::probe(&sock);
        if offload.gso_enabled {
            assert!(offload.wsa_sendmsg.is_some());
            let mut val: u32 = 9999;
            let mut optlen: i32 = size_of::<u32>() as i32;
            let rc = unsafe {
                getsockopt(
                    sock.as_raw_socket() as usize,
                    IPPROTO_UDP,
                    UDP_SEND_MSG_SIZE,
                    (&raw mut val).cast(),
                    &mut optlen,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(
                val, 0,
                "GSO probe must restore socket UDP_SEND_MSG_SIZE to 0"
            );
        }
        if offload.gro_enabled {
            assert!(offload.wsa_recvmsg.is_some());
        }
    }
}
