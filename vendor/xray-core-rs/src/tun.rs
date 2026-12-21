mod admission;
mod blackhole;
mod datagram;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant as StdInstant;

use bytes::{Bytes, BytesMut};
use futures_util::FutureExt as _;
use smoltcp::iface::{
    Config as InterfaceConfig, Interface, PollIngressSingleResult, PollResult, SocketHandle,
    SocketSet,
};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpEndpoint};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinError, JoinSet};
use tokio::time::{sleep, Duration, Instant as TokioInstant};
use xray_config::{CoreConfig, DnsServerConfig, DomainStrategy, InboundSniffingConfig};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};
use xray_transport::{
    dns_response_matches_query, protect_udp_socket, BoxedTransportStream, DnsLookup,
    DnsQueryStrategy as TransportDnsQueryStrategy, DnsQueryTransport, DnsResolver, TlsConnector,
    TransportDialer, TransportError,
};
use xray_tun::{
    TunEndpoint, TunError, TunTcpBufferState, TunTcpFlowSummaryEvent, TunTcpOpenErrorEvent,
    TunTcpRemoteWriteSlowEvent, TunTcpSlowFlowEvent, TunTcpSlowFlowKind, TunUdpResponseGapEvent,
    TunUdpSlowFlowEvent,
};

use crate::connection::{
    wait_for_connection_close, ConnectionLease, ConnectionRegistry, ConnectionTraffic,
};
use crate::dns_outbound_runtime::{FakeIpTargetProvenance, RestoredClientTarget};
use crate::fake_dns::FakeIpMapper;
use crate::outbound::{
    absorb_udp_datagrams_until, final_rules, open_tcp_stream_with_resolvers_and_dialer,
    open_vless_udp_stream_with_resolver_dialer_and_options, proxy_protocol, DnsOutbound,
    DomainStrategyResolver, FreedomOutbound, InboundSource, OutboundNodeId, TcpOutbound,
    TcpSessionOutbound, UdpOutbound, UdpSessionOutbound, VlessTcpOutbound, VlessUdpFraming,
    VlessUdpOpenOptions,
};
use crate::policy::{effective_policy_for_level, EffectivePolicy};
use crate::udp_ingress::{sniff_udp_flow, QueuedBytes, QueuedDatagram, UdpIngress};
use crate::{
    OutboundRouter, RuntimeLogger, TunAdmissionPolicy, TunRuntimeOptions, TunRuntimeProfile,
};
use xray_proxy::vless::{
    encode_udp_packet, encode_xudp_keep_packet, encode_xudp_new_packet, UdpResponseReader,
};

const DEFAULT_RANDOM_SEED: u64 = 0x7872_6179_7275_7374;
const ICMPV4_PROTOCOL: u8 = 1;
const ICMPV6_PROTOCOL: u8 = 58;
const TCP_PROTOCOL: u8 = 6;
const UDP_PROTOCOL: u8 = 17;
pub(crate) const DNS_PORT: u16 = 53;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const DNS_RCODE_NOERROR: u16 = 0;
const DNS_RCODE_SERVFAIL: u16 = 2;
pub(crate) const TUN_DNS_ANCHOR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub(crate) const TUN_CLIENT_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const TCP_BUFFER_SIZE: usize = 32 * 1024;
const DESKTOP_TCP_BUFFER_SIZE: usize = 512 * 1024;
/// Tier-2 promoted TCP socket buffer size on Desktop/Throughput profiles for
/// sustained hot flows (`>= DESKTOP_HOT_TCP_PROMOTE_BYTES` transferred),
/// bounded globally by [`DESKTOP_HOT_BUFFER_GLOBAL_BUDGET`].
const DESKTOP_HOT_TCP_BUFFER_SIZE: usize = 2 * 1024 * 1024;
/// Tier-3 promoted TCP socket buffer size on Desktop/Throughput profiles for
/// sustained bulk flows (`>= DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES` transferred),
/// bounded globally by [`DESKTOP_HOT_BUFFER_GLOBAL_BUDGET`].
const DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE: usize = 4 * 1024 * 1024;
/// Strict global extra-RAM cap across all promoted hot TCP flows' `send_buffer`
/// and `recv_buffer` allocations above each flow's base `tcp_buffer_size`.
const DESKTOP_HOT_BUFFER_GLOBAL_BUDGET: usize = 32 * 1024 * 1024;
/// Cumulative per-direction bytes a Desktop/Throughput flow must transfer
/// before qualifying for Tier-2 (`2 MiB`) buffer promotion.
const DESKTOP_HOT_TCP_PROMOTE_BYTES: u64 = 1024 * 1024;
/// Cumulative per-direction bytes a Desktop/Throughput flow must transfer
/// before qualifying for Tier-3 (`4 MiB`) buffer promotion.
const DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES: u64 = 4 * 1024 * 1024;
/// Compact non-zero idle receive window floor (`32 KiB`; scaled up to
/// `4 * MSS` at jumbo MTUs via [`tcp_idle_rx_buffer_size`]). Never 0, so a
/// waking keepalive peer never encounters a TCP Zero Window stall.
const TCP_IDLE_RX_BUFFER_SIZE: usize = TCP_BUFFER_SIZE;
/// Minimum upload chunk size eligible for slab allocation from
/// `FlowBudgetState::scratch_upload_arena`. Smaller interactive chunks keep
/// exact-sized `Bytes` so a slow outbound never pins a full 64 KiB slab.
const TCP_UPLOAD_ARENA_MIN_SLICE: usize = 512;
/// Reusable slab size for `FlowBudgetState::scratch_upload_arena`.
const TCP_UPLOAD_ARENA_SLAB_BYTES: usize = 64 * 1024;
/// Receive buffer a TUN TCP socket starts with on compact profiles, until its
/// bridge takes the client's data: room for a TLS ClientHello or an HTTP
/// request. The send buffer starts empty, until the remote's first data.
const TCP_INITIAL_RX_BUFFER_SIZE: usize = 8 * 1024;
/// Pre-open receive window advertised in SYN-ACK on Desktop/Throughput
/// profiles so large ClientHello or initial HTTP/2 frames do not stall behind
/// an 8 KiB window while the outbound is opening.
const DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE: usize = 32 * 1024;
/// IPv4 and TCP headers without options: the largest MSS a link MTU admits.
const TCP_IPV4_HEADERS_LEN: usize = 40;
const STACK_EVENT_CHANNEL_DEPTH: usize = 64;
const DESKTOP_STACK_CONTROL_CHANNEL_DEPTH: usize = 128;
const DESKTOP_STACK_BULK_DATA_CHANNEL_DEPTH: usize = 256;
const STACK_CONTROL_DRAIN_PER_TICK: usize = 64;
const STACK_BULK_DATA_DRAIN_PER_TICK: usize = 64;
/// Tighter bulk chunk budget per tick while UDP flows are active so inbound
/// gaming/voice packets are polled 2-3x more frequently without starving TCP.
const STACK_BULK_DATA_DRAIN_UDP_ACTIVE: usize = 24;
const TCP_BRIDGE_CHANNEL_DEPTH: usize = 256;
const MOBILE_TCP_BRIDGE_CHANNEL_DEPTH: usize = 128;
const LOW_MEMORY_TCP_BRIDGE_CHANNEL_DEPTH: usize = 64;
const PACKET_TRANSPORT_UPLOAD_QUEUE_PACKETS: usize = 8;
const PACKET_TRANSPORT_UPLOAD_BATCH_BYTES: usize = 64 * 1024;
// Burst-heavy UDP (DNS fan-out, QUIC fallback retries) overflows a 64-deep
// channel and surfaces as udp_channel_dropped_packets. The profile's byte
// limits (`UdpFlowBudgetPolicy`) bound the same queues by size.
const UDP_BRIDGE_CHANNEL_DEPTH: usize = 256;
/// What one UDP flow's queue may hold on the mobile profiles: the whole
/// channel of datagrams from a 1500-byte MTU (1,472 payload bytes each over
/// IPv4), so the byte limit takes away none of the burst the queue absorbs
/// there. The runtime-wide limit is what bounds memory.
const UDP_FLOW_QUEUE_BYTES: usize = 384 * 1024;
/// What every UDP flow may queue whatever the other flows hold: a few
/// datagrams, so flows that fill the runtime-wide limit do not starve the
/// rest. An empty queue also takes one datagram larger than this.
const UDP_FLOW_QUEUE_FLOOR_BYTES: usize = 8 * 1024;
const BRIDGE_READ_BUFFER_SIZE: usize = 16 * 1024;
const DESKTOP_BRIDGE_READ_BUFFER_SIZE: usize = 64 * 1024;
// A small pipeline hides stack/task scheduling latency without allowing an
// unread application to fill a multi-megabyte queue for every TCP flow.
const TCP_DOWNLOAD_CHUNK_SIZE: usize = 64 * 1024;
const TCP_REMOTE_PREFETCH_LIMIT: usize = 4 * TCP_DOWNLOAD_CHUNK_SIZE;
const DESKTOP_TCP_REMOTE_PREFETCH_LIMIT: usize = 8 * TCP_DOWNLOAD_CHUNK_SIZE;
const TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES: usize = TCP_BRIDGE_CHANNEL_DEPTH + 1;
const MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES: usize = MOBILE_TCP_BRIDGE_CHANNEL_DEPTH + 1;
const LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES: usize =
    LOW_MEMORY_TCP_BRIDGE_CHANNEL_DEPTH + 1;
const TCP_BRIDGE_WRITE_BATCH_MAX_BYTES: usize = 2 * 1024 * 1024;
const MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES: usize = 1024 * 1024;
const LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES: usize = 256 * 1024;
// Bytes one TCP flow may hold between smoltcp and its outbound, including the
// batch being written. Outbounds carry their own bandwidth-delay buffering
// (kernel socket, QUIC/H2 windows, XHTTP pipes); a deeper TUN queue only holds
// memory while a slow outbound drains. The message-count limit alone allowed
// 8 MiB per flow, which XHTTP packet-up uploads filled.
const TCP_BRIDGE_FLOW_MAX_BYTES: usize = 1024 * 1024;
const MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES: usize = 256 * 1024;
const LOW_MEMORY_TCP_BRIDGE_FLOW_MAX_BYTES: usize = 128 * 1024;
// Upload chunks are coalesced into writes of at most this many bytes.
const TCP_BRIDGE_COALESCE_BYTES: usize = 64 * 1024;
/// Small TCP segments at or below this payload size (pure ACKs/SYNs/FINs,
/// interactive SSH/RPC/gaming TCP frames) are classified as latency-sensitive
/// during inbound TUN batch dispatch while strictly preserving per-flow order.
const INTERACTIVE_TCP_PAYLOAD_MAX_BYTES: usize = 128;
/// Flows whose queued upload backlog stays at or below this threshold are
/// treated as interactive and keep full immediate headroom under contention.
const UPLOAD_PACER_INTERACTIVE_FLOW_BYTES: usize = 8 * 1024;
/// Global upload utilization threshold (50%) above which bulk flows are paced.
const UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_NUM: usize = 1;
const UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_DEN: usize = 2;
/// Per-flow upload backlog ratio (50%) used with CoDel sojourn checks to detect
/// a standing queue on a single bulk flow.
const UPLOAD_PACER_BULK_FLOW_WATERMARK_NUM: usize = 1;
const UPLOAD_PACER_BULK_FLOW_WATERMARK_DEN: usize = 2;
/// CoDel-style target queue sojourn delay for bulk TCP upload chunks.
const UPLOAD_PACER_CODEL_TARGET: Duration = Duration::from_millis(20);
/// Severe CoDel-style queue sojourn delay that tightens bulk bursts further.
const UPLOAD_PACER_CODEL_SEVERE: Duration = Duration::from_millis(80);
/// Graceful coalescing ceiling under moderate upload contention.
const UPLOAD_PACER_MODERATE_COALESCE_BYTES: usize = 32 * 1024;
/// Minimum coalescing ceiling under severe upload contention.
const UPLOAD_PACER_MIN_COALESCE_BYTES: usize = 16 * 1024;
/// Maximum batch size for a paced bulk flow under moderate contention.
const UPLOAD_PACER_MODERATE_BATCH_BYTES: usize = 256 * 1024;
/// Maximum batch size for a paced bulk flow under severe contention.
const UPLOAD_PACER_MIN_BATCH_BYTES: usize = 64 * 1024;
/// Token-bucket refill rate used to smooth consecutive paced bulk writes.
const UPLOAD_PACER_REFILL_BYTES_PER_SEC: usize = 4 * 1024 * 1024;
/// Per-tick stack read cap for a bulk flow while global upload is contended.
const UPLOAD_PACER_CONTENDED_STACK_READ_BYTES: usize = 32 * 1024;
/// How long a TCP flow's upload may be quiet before its bridge gives back
/// the buffer it coalesces chunks in.
const TCP_BRIDGE_COALESCE_BUFFER_IDLE: Duration = Duration::from_secs(1);
const MAX_TUN_INBOUND_DRAIN_PER_TICK: usize = 256;
const MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK: usize = 64;
const MAX_UDP_TASK_COMPLETIONS_PER_TICK: usize = MAX_TUN_INBOUND_DRAIN_PER_TICK + 1;
const MAX_DNS_UDP_TASKS: usize = 64;
const MAX_DNS_TCP_FLOWS: usize = 32;
const TCP_REMOTE_DRAIN_MAX_PASSES_PER_TICK: usize = 4;
const TCP_REMOTE_DRAIN_MAX_BYTES_PER_TICK: usize = 4 * 1024 * 1024;
/// Shorter TCP drain quantum when UDP flows are active (games/voice) so the
/// stack event loop returns quickly to service inbound UDP/control traffic.
const TCP_REMOTE_DRAIN_UDP_ACTIVE_MAX_PASSES: usize = 2;
const TCP_REMOTE_DRAIN_UDP_ACTIVE_MAX_BYTES: usize = 512 * 1024;
/// The least time between two housekeeping turns of the TUN loop: the
/// close-wait sweep, the DNS connection pool prune and the buffer statistics.
/// It is not a tick: see [`TunHousekeeping`].
const TUN_FLOW_STATS_INTERVAL: Duration = Duration::from_secs(1);
/// How long a TCP flow's send buffer must sit empty, with nothing from the
/// remote waiting for it, before the socket gives the buffer back, counted from
/// the first housekeeping turn that finds it so. That turn runs at most a
/// second after the flow's last activity, so the buffer goes four to five
/// seconds after it: a flow that pauses between bursts keeps it.
const TCP_SEND_BUFFER_IDLE: Duration = Duration::from_secs(4);
/// How long an expanded TCP receive window must sit idle (`recv_queue() == 0`
/// and no pending upload bytes) before housekeeping tightens its receive-window
/// limit down to the compact non-zero idle window ([`tcp_idle_rx_buffer_size`]).
const TCP_RECV_BUFFER_IDLE: Duration = Duration::from_secs(8);
/// Maximum time an unconsumed passive TCP listener may remain in `Listen`
/// state before housekeeping removes it and frees its receive buffer.
const TCP_LISTENER_IDLE_TTL: Duration = Duration::from_secs(15);
/// Maximum time a half-open TCP socket may remain in `SynReceived` without
/// completing the 3-way handshake before housekeeping aborts and reclaims it.
const TCP_LISTEN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard cap on simultaneously tracked passive TCP listeners awaiting a SYN.
const MAX_IDLE_TCP_LISTENERS: usize = 64;
/// Minimum slab size for `PacketDevice`'s reusable outbound packet arena.
const PACKET_TX_ARENA_MIN: usize = 64 * 1024;
const TUN_BACKPRESSURE_RETRY_INTERVAL: Duration = Duration::from_millis(25);
/// How long a TUN TCP socket whose side is closed waits for the app to close
/// its own, as Xray-core's `tcpLinger`.
const TUN_TCP_LINGER: Duration = Duration::from_secs(30);
/// How long a TUN TCP socket whose bridge is gone may keep what the app does
/// not take: data it does not read, or a FIN it does not acknowledge. Four
/// minutes, the time Xray-core gives a segment the system does not
/// acknowledge (`tcpGiveUpTicks`).
const TUN_TCP_GIVE_UP: Duration = Duration::from_secs(4 * 60);
const TCP_SLOW_FLOW_THRESHOLD_MS: u64 = 500;
const TCP_REMOTE_WRITE_SLOW_THRESHOLD_MS: u64 = 500;
const TCP_FLOW_SUMMARY_64KIB_BYTES: u64 = 64 * 1024;
const TCP_FLOW_SUMMARY_128KIB_BYTES: u64 = 128 * 1024;
const TCP_FLOW_SUMMARY_256KIB_BYTES: u64 = 256 * 1024;
const TCP_FLOW_SUMMARY_MIN_BYTES: u64 = 512 * 1024;
const TCP_FLOW_SUMMARY_MILESTONE_BYTES: u64 = 1024 * 1024;
const UDP_SLOW_FLOW_THRESHOLD_MS: u64 = 500;
const UDP_RESPONSE_GAP_THRESHOLD_MS: u64 = 500;
const UDP_SHORT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_ACTIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(180);

/// Selects a per-flow UDP idle timeout based on observed bidirectional packet
/// activity:
/// - sustained bidirectional sessions (`tx >= 16 && rx >= 16`, e.g. voice/game)
///   keep their mapping for 180s;
/// - one-shot or unanswered probes (`tx + rx < 4` or `rx == 0 && tx < 8`) reap
///   in 30s to avoid pinning NAT/FD slots;
/// - all other UDP flows use the standard 60s timeout.
/// Any explicit `cap` (such as DNS outbound `conn_idle_timeout`) clamps the
/// result from above.
fn adaptive_udp_idle_timeout(tx_packets: u64, rx_packets: u64, cap: Option<Duration>) -> Duration {
    let base = if tx_packets >= 16 && rx_packets >= 16 {
        UDP_ACTIVE_IDLE_TIMEOUT
    } else if tx_packets.saturating_add(rx_packets) < 4 || (rx_packets == 0 && tx_packets < 8) {
        UDP_SHORT_IDLE_TIMEOUT
    } else {
        UDP_IDLE_TIMEOUT
    };
    match cap {
        Some(max) => base.min(max),
        None => base,
    }
}

#[cfg(test)]
#[path = "tun_backpressure_tests.rs"]
mod backpressure_tests;

#[cfg(test)]
#[path = "tun_idle_tests.rs"]
mod idle_tests;

#[path = "tun_download.rs"]
mod download;
use download::{
    read_remote_batch, send_remote_data, DownloadDelivery, PendingDownload, RemoteReadEnd,
};

#[path = "tun_dns.rs"]
mod dns_proxy;
use dns_proxy::{DnsTcpAction, DnsUdpAction, TunDnsMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpRemoteBufferPolicy {
    normal_per_flow_bytes: usize,
    pressure_per_flow_bytes: usize,
    pressure_start_total_bytes: usize,
    pressure_release_total_bytes: usize,
    hard_total_bytes: usize,
}

const MOBILE_TCP_REMOTE_BUFFER_POLICY: TcpRemoteBufferPolicy = TcpRemoteBufferPolicy {
    // Per-flow ceiling matches desktop so a single bulk stream (speedtest) is
    // not capped early; totals stay inside NetworkExtension memory limits.
    normal_per_flow_bytes: 4 * 1024 * 1024,
    pressure_per_flow_bytes: 2 * 1024 * 1024,
    pressure_start_total_bytes: 24 * 1024 * 1024,
    pressure_release_total_bytes: 16 * 1024 * 1024,
    hard_total_bytes: 40 * 1024 * 1024,
};

const DESKTOP_TCP_REMOTE_BUFFER_POLICY: TcpRemoteBufferPolicy = TcpRemoteBufferPolicy {
    normal_per_flow_bytes: 4 * 1024 * 1024,
    pressure_per_flow_bytes: 2 * 1024 * 1024,
    pressure_start_total_bytes: 96 * 1024 * 1024,
    pressure_release_total_bytes: 64 * 1024 * 1024,
    hard_total_bytes: 160 * 1024 * 1024,
};

const MOBILE_PLUS_TCP_REMOTE_BUFFER_POLICY: TcpRemoteBufferPolicy = TcpRemoteBufferPolicy {
    normal_per_flow_bytes: MOBILE_TCP_REMOTE_BUFFER_POLICY.normal_per_flow_bytes,
    pressure_per_flow_bytes: MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_per_flow_bytes,
    pressure_start_total_bytes: 30 * 1024 * 1024,
    pressure_release_total_bytes: 20 * 1024 * 1024,
    hard_total_bytes: MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UdpFlowBudgetPolicy {
    max_active_flows: usize,
    /// Payload bytes one flow's queue to its bridge may hold.
    max_queued_bytes_per_flow: usize,
    /// Payload bytes the queues of all flows may hold together, except what
    /// each flow may hold below [`UDP_FLOW_QUEUE_FLOOR_BYTES`]. A datagram
    /// over a limit is dropped like one that finds its queue full.
    max_queued_bytes_total: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpFlowBudgetPolicy {
    max_active_flows: usize,
    max_pending_opens: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpHotBufferPolicy {
    hot_buffer_size: usize,
    ultra_hot_buffer_size: usize,
    global_extra_budget_bytes: usize,
}

const DISABLED_TCP_HOT_BUFFER_POLICY: TcpHotBufferPolicy = TcpHotBufferPolicy {
    hot_buffer_size: 0,
    ultra_hot_buffer_size: 0,
    global_extra_budget_bytes: 0,
};

const DESKTOP_TCP_HOT_BUFFER_POLICY: TcpHotBufferPolicy = TcpHotBufferPolicy {
    hot_buffer_size: DESKTOP_HOT_TCP_BUFFER_SIZE,
    ultra_hot_buffer_size: DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE,
    global_extra_budget_bytes: DESKTOP_HOT_BUFFER_GLOBAL_BUDGET,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlowBudgetPolicy {
    tcp_remote: TcpRemoteBufferPolicy,
    tcp: TcpFlowBudgetPolicy,
    udp: UdpFlowBudgetPolicy,
    tcp_buffer_size: usize,
    tcp_initial_rx_buffer_size: usize,
    tcp_remote_prefetch_limit: usize,
    tcp_hot: TcpHotBufferPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpUploadBridgePolicy {
    channel_depth: usize,
    max_batch_messages: usize,
    max_batch_bytes: usize,
    max_flow_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TunRuntimePolicy {
    flows: FlowBudgetPolicy,
    tcp_upload: TcpUploadBridgePolicy,
    bridge_read_buffer_size: usize,
    stack_control_channel_depth: usize,
    stack_bulk_data_channel_depth: usize,
}

const MOBILE_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: MOBILE_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        // Every smoltcp TCP flow owns a 32 KiB send buffer and a receive
        // buffer of max(32 KiB, 4 × MSS). Pending opens also retain TLS
        // state, so bound both dimensions independently.
        max_active_flows: 256,
        max_pending_opens: 64,
    },
    udp: UdpFlowBudgetPolicy {
        // Speedtests and DNS-heavy bursts easily exceed 256 concurrent UDP
        // flows; dropping fresh flows shows up as failed probes.
        max_active_flows: 512,
        // 512 full queues would hold 192 MiB.
        max_queued_bytes_per_flow: UDP_FLOW_QUEUE_BYTES,
        max_queued_bytes_total: 4 * 1024 * 1024,
    },
    tcp_buffer_size: TCP_BUFFER_SIZE,
    tcp_initial_rx_buffer_size: TCP_INITIAL_RX_BUFFER_SIZE,
    tcp_remote_prefetch_limit: TCP_REMOTE_PREFETCH_LIMIT,
    tcp_hot: DISABLED_TCP_HOT_BUFFER_POLICY,
};

const MOBILE_PLUS_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: MOBILE_PLUS_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 384,
        max_pending_opens: 96,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 512,
        max_queued_bytes_per_flow: UDP_FLOW_QUEUE_BYTES,
        max_queued_bytes_total: 8 * 1024 * 1024,
    },
    tcp_buffer_size: TCP_BUFFER_SIZE,
    tcp_initial_rx_buffer_size: TCP_INITIAL_RX_BUFFER_SIZE,
    tcp_remote_prefetch_limit: TCP_REMOTE_PREFETCH_LIMIT,
    tcp_hot: DISABLED_TCP_HOT_BUFFER_POLICY,
};

const DESKTOP_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: DESKTOP_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 2048,
        max_pending_opens: 512,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 1024,
        max_queued_bytes_per_flow: 512 * 1024,
        max_queued_bytes_total: 64 * 1024 * 1024,
    },
    tcp_buffer_size: DESKTOP_TCP_BUFFER_SIZE,
    tcp_initial_rx_buffer_size: DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
    tcp_remote_prefetch_limit: DESKTOP_TCP_REMOTE_PREFETCH_LIMIT,
    tcp_hot: DESKTOP_TCP_HOT_BUFFER_POLICY,
};

const LOW_MEMORY_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: TcpRemoteBufferPolicy {
        normal_per_flow_bytes: 1024 * 1024,
        pressure_per_flow_bytes: 512 * 1024,
        pressure_start_total_bytes: 12 * 1024 * 1024,
        pressure_release_total_bytes: 8 * 1024 * 1024,
        hard_total_bytes: 20 * 1024 * 1024,
    },
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 128,
        max_pending_opens: 32,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 128,
        max_queued_bytes_per_flow: UDP_FLOW_QUEUE_BYTES,
        max_queued_bytes_total: 2 * 1024 * 1024,
    },
    tcp_buffer_size: TCP_BUFFER_SIZE,
    tcp_initial_rx_buffer_size: TCP_INITIAL_RX_BUFFER_SIZE,
    tcp_remote_prefetch_limit: TCP_REMOTE_PREFETCH_LIMIT,
    tcp_hot: DISABLED_TCP_HOT_BUFFER_POLICY,
};

const THROUGHPUT_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: DESKTOP_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 4096,
        max_pending_opens: 1024,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 2048,
        max_queued_bytes_per_flow: 1024 * 1024,
        max_queued_bytes_total: 128 * 1024 * 1024,
    },
    tcp_buffer_size: DESKTOP_TCP_BUFFER_SIZE,
    tcp_initial_rx_buffer_size: DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
    tcp_remote_prefetch_limit: DESKTOP_TCP_REMOTE_PREFETCH_LIMIT,
    tcp_hot: DESKTOP_TCP_HOT_BUFFER_POLICY,
};

const DEFAULT_TCP_UPLOAD_BRIDGE_POLICY: TcpUploadBridgePolicy = TcpUploadBridgePolicy {
    channel_depth: TCP_BRIDGE_CHANNEL_DEPTH,
    max_batch_messages: TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES,
    max_batch_bytes: TCP_BRIDGE_WRITE_BATCH_MAX_BYTES,
    max_flow_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
};

const MOBILE_TCP_UPLOAD_BRIDGE_POLICY: TcpUploadBridgePolicy = TcpUploadBridgePolicy {
    channel_depth: MOBILE_TCP_BRIDGE_CHANNEL_DEPTH,
    max_batch_messages: MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES,
    max_batch_bytes: MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES,
    max_flow_bytes: MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES,
};

const LOW_MEMORY_TCP_UPLOAD_BRIDGE_POLICY: TcpUploadBridgePolicy = TcpUploadBridgePolicy {
    channel_depth: LOW_MEMORY_TCP_BRIDGE_CHANNEL_DEPTH,
    max_batch_messages: LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES,
    max_batch_bytes: LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES,
    max_flow_bytes: LOW_MEMORY_TCP_BRIDGE_FLOW_MAX_BYTES,
};

const MOBILE_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: MOBILE_FLOW_BUDGET_POLICY,
    tcp_upload: MOBILE_TCP_UPLOAD_BRIDGE_POLICY,
    bridge_read_buffer_size: BRIDGE_READ_BUFFER_SIZE,
    stack_control_channel_depth: STACK_EVENT_CHANNEL_DEPTH,
    stack_bulk_data_channel_depth: STACK_EVENT_CHANNEL_DEPTH,
};

const MOBILE_PLUS_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: MOBILE_PLUS_FLOW_BUDGET_POLICY,
    tcp_upload: MOBILE_TCP_UPLOAD_BRIDGE_POLICY,
    bridge_read_buffer_size: BRIDGE_READ_BUFFER_SIZE,
    stack_control_channel_depth: STACK_EVENT_CHANNEL_DEPTH,
    stack_bulk_data_channel_depth: STACK_EVENT_CHANNEL_DEPTH,
};

const DESKTOP_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: DESKTOP_FLOW_BUDGET_POLICY,
    tcp_upload: DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
    bridge_read_buffer_size: DESKTOP_BRIDGE_READ_BUFFER_SIZE,
    stack_control_channel_depth: DESKTOP_STACK_CONTROL_CHANNEL_DEPTH,
    stack_bulk_data_channel_depth: DESKTOP_STACK_BULK_DATA_CHANNEL_DEPTH,
};

const LOW_MEMORY_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: LOW_MEMORY_FLOW_BUDGET_POLICY,
    tcp_upload: LOW_MEMORY_TCP_UPLOAD_BRIDGE_POLICY,
    bridge_read_buffer_size: BRIDGE_READ_BUFFER_SIZE,
    stack_control_channel_depth: STACK_EVENT_CHANNEL_DEPTH,
    stack_bulk_data_channel_depth: STACK_EVENT_CHANNEL_DEPTH,
};

const THROUGHPUT_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: THROUGHPUT_FLOW_BUDGET_POLICY,
    tcp_upload: DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
    bridge_read_buffer_size: DESKTOP_BRIDGE_READ_BUFFER_SIZE,
    stack_control_channel_depth: DESKTOP_STACK_CONTROL_CHANNEL_DEPTH,
    stack_bulk_data_channel_depth: DESKTOP_STACK_BULK_DATA_CHANNEL_DEPTH,
};

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const TUN_RUNTIME_POLICY: TunRuntimePolicy = MOBILE_TUN_RUNTIME_POLICY;

#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
)))]
const TUN_RUNTIME_POLICY: TunRuntimePolicy = DESKTOP_TUN_RUNTIME_POLICY;

/// How many TCP flows of a TUN with this profile may wait for their
/// outbound's open at once; past that, a new one is refused.
pub(crate) fn tcp_pending_open_limit(profile: TunRuntimeProfile) -> usize {
    tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile))
        .flows
        .tcp
        .max_pending_opens
}

fn tun_runtime_policy_for_options(options: TunRuntimeOptions) -> TunRuntimePolicy {
    match options.profile {
        TunRuntimeProfile::Default => TUN_RUNTIME_POLICY,
        TunRuntimeProfile::Mobile => MOBILE_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::MobilePlus => MOBILE_PLUS_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::Desktop => DESKTOP_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::LowMemory => LOW_MEMORY_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::Throughput => THROUGHPUT_TUN_RUNTIME_POLICY,
    }
}

#[derive(Debug)]
struct TcpRemoteBufferState {
    policy: TcpRemoteBufferPolicy,
    pending_total_bytes: usize,
    pending_flow_count: usize,
    pressure_active: bool,
}

impl TcpRemoteBufferState {
    fn new(policy: TcpRemoteBufferPolicy) -> Self {
        Self {
            policy,
            pending_total_bytes: 0,
            pending_flow_count: 0,
            pressure_active: false,
        }
    }

    #[cfg(test)]
    fn can_enqueue_remote_data(&self, flow_pending_bytes: usize, data_len: usize) -> bool {
        let next_total_bytes = self.pending_total_bytes.saturating_add(data_len);
        if next_total_bytes > self.policy.hard_total_bytes {
            return false;
        }

        flow_pending_bytes.saturating_add(data_len) <= self.per_flow_limit()
    }

    fn record_pending_remote_enqueue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        if data_len == 0 {
            return;
        }

        self.pending_total_bytes = self.pending_total_bytes.saturating_add(data_len);
        if flow_pending_bytes == 0 {
            self.pending_flow_count = self.pending_flow_count.saturating_add(1);
        }
        self.refresh_pressure_state();
    }

    fn record_pending_remote_dequeue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        let removed_bytes = data_len.min(flow_pending_bytes);
        if removed_bytes == 0 {
            return;
        }

        self.pending_total_bytes = self.pending_total_bytes.saturating_sub(removed_bytes);
        if removed_bytes == flow_pending_bytes {
            self.pending_flow_count = self.pending_flow_count.saturating_sub(1);
        }
        self.refresh_pressure_state();
    }

    fn record_pending_remote_remove_flow(&mut self, flow_pending_bytes: usize) {
        if flow_pending_bytes == 0 {
            return;
        }

        self.pending_total_bytes = self.pending_total_bytes.saturating_sub(flow_pending_bytes);
        self.pending_flow_count = self.pending_flow_count.saturating_sub(1);
        self.refresh_pressure_state();
    }

    fn pending_total_bytes(&self) -> usize {
        self.pending_total_bytes
    }

    fn pending_flow_count(&self) -> usize {
        self.pending_flow_count
    }

    fn per_flow_limit(&self) -> usize {
        if self.pressure_active {
            self.policy.pressure_per_flow_bytes
        } else {
            self.policy.normal_per_flow_bytes
        }
    }

    fn pressure_active(&self) -> bool {
        self.pressure_active
    }

    fn refresh_pressure_state(&mut self) {
        self.refresh_pressure_state_for_total(self.pending_total_bytes);
    }

    fn refresh_pressure_state_for_total(&mut self, pending_total_bytes: usize) {
        if self.pressure_active {
            if pending_total_bytes <= self.policy.pressure_release_total_bytes {
                self.pressure_active = false;
            }
        } else if pending_total_bytes >= self.policy.pressure_start_total_bytes {
            self.pressure_active = true;
        }
    }
}

#[derive(Debug, Default)]
struct TcpUploadBufferState {
    pending_bytes: AtomicUsize,
    pending_max_bytes: AtomicUsize,
    hard_total_bytes: usize,
    capacity_waiting: AtomicBool,
    capacity_available: tokio::sync::Notify,
}

impl TcpUploadBufferState {
    fn with_hard_limit(hard_total_bytes: usize) -> Self {
        Self {
            hard_total_bytes,
            ..Self::default()
        }
    }

    fn hard_total_bytes(&self) -> usize {
        self.hard_total_bytes
    }

    fn reserve(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }

        let pending = self
            .pending_bytes
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        self.pending_max_bytes.fetch_max(pending, Ordering::Relaxed);
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }

        let _ = self
            .pending_bytes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |pending| {
                Some(pending.saturating_sub(bytes))
            });
        // Only wake a stack that encountered backpressure. Normal traffic
        // must not schedule a second actor turn for every released packet.
        if self.capacity_waiting.swap(false, Ordering::SeqCst) {
            self.capacity_available.notify_one();
        }
    }

    fn pending_bytes(&self) -> usize {
        self.pending_bytes.load(Ordering::SeqCst)
    }

    fn pending_max_bytes(&self) -> usize {
        self.pending_max_bytes.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
struct TcpUploadReservation {
    state: Arc<TcpUploadBufferState>,
    flow: Option<Arc<AtomicUsize>>,
    bytes: usize,
}

impl TcpUploadReservation {
    #[cfg(test)]
    fn new(state: Arc<TcpUploadBufferState>, bytes: usize) -> Self {
        Self::for_flow(state, None, bytes)
    }

    fn for_flow(
        state: Arc<TcpUploadBufferState>,
        flow: Option<Arc<AtomicUsize>>,
        bytes: usize,
    ) -> Self {
        if let Some(flow) = &flow {
            flow.fetch_add(bytes, Ordering::SeqCst);
        }
        state.reserve(bytes);
        Self { state, flow, bytes }
    }
}

impl Drop for TcpUploadReservation {
    fn drop(&mut self) {
        // Lower the flow's count before the global release, which may wake the
        // stack: the woken stack must already see this flow's freed room.
        if let Some(flow) = &self.flow {
            flow.fetch_sub(self.bytes, Ordering::SeqCst);
        }
        self.state.release(self.bytes);
    }
}

#[derive(Debug)]
struct StackToRemoteData {
    data: Bytes,
    reservation: Option<TcpUploadReservation>,
    enqueued_at: StdInstant,
}

impl StackToRemoteData {
    fn tracked(data: Bytes, reservation: TcpUploadReservation) -> Self {
        Self {
            data,
            reservation: Some(reservation),
            enqueued_at: StdInstant::now(),
        }
    }

    #[cfg(test)]
    fn tracked_at(data: Bytes, reservation: TcpUploadReservation, enqueued_at: StdInstant) -> Self {
        Self {
            data,
            reservation: Some(reservation),
            enqueued_at,
        }
    }

    #[cfg(test)]
    fn untracked(data: Bytes) -> Self {
        Self {
            data,
            reservation: None,
            enqueued_at: StdInstant::now(),
        }
    }

    fn len(&self) -> usize {
        self.data.len()
    }
}

/// Output of [`UploadPacer::evaluate`]: effective upload write coalescing and
/// batch limits for the next bridge write turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UploadPacerDecision {
    coalesce_bytes: usize,
    max_batch_bytes: usize,
    paced: bool,
}

/// Anti-bufferbloat upload pacer combining a token bucket with a CoDel-style
/// queue sojourn check.
///
/// Uncontended flows and small interactive flows (`<= 8 KiB` pending) always
/// retain full `TCP_BRIDGE_COALESCE_BYTES` and `policy.max_batch_bytes` so
/// peak single-flow throughput is never artificially capped. When global upload
/// pressure rises past 50%, a single flow dominates the global budget (> 25%),
/// or standing-queue sojourn exceeds the CoDel target (`20 ms` / `80 ms`), bulk
/// write bursts step down gracefully (`64 -> 32 -> 16 KiB` coalesce and
/// `2 MiB -> 256 -> 64 KiB` batch, smoothed by the token bucket) so interactive
/// TCP flows and UDP datagrams keep immediate low-latency headroom.
#[derive(Debug, Clone, Copy)]
struct UploadPacer {
    last_refill: StdInstant,
    tokens_bytes: usize,
    burst_cap_bytes: usize,
    refill_bytes_per_sec: usize,
    sojourn_streak: u32,
}

impl UploadPacer {
    fn new(now: StdInstant) -> Self {
        Self {
            last_refill: now,
            tokens_bytes: UPLOAD_PACER_MODERATE_BATCH_BYTES,
            burst_cap_bytes: UPLOAD_PACER_MODERATE_BATCH_BYTES,
            refill_bytes_per_sec: UPLOAD_PACER_REFILL_BYTES_PER_SEC,
            sojourn_streak: 0,
        }
    }

    fn evaluate(
        &mut self,
        now: StdInstant,
        policy: TcpUploadBridgePolicy,
        global_pending_bytes: usize,
        global_hard_limit_bytes: usize,
        flow_pending_bytes: usize,
        chunk_sojourn: Duration,
    ) -> UploadPacerDecision {
        let elapsed = now.saturating_duration_since(self.last_refill);
        if !elapsed.is_zero() {
            let added = ((elapsed.as_nanos() * (self.refill_bytes_per_sec as u128))
                / 1_000_000_000u128)
                .min(self.burst_cap_bytes as u128) as usize;
            self.tokens_bytes = self
                .tokens_bytes
                .saturating_add(added)
                .min(self.burst_cap_bytes);
            self.last_refill = now;
        }

        // Small interactive TCP flows always retain full immediate headroom.
        if flow_pending_bytes <= UPLOAD_PACER_INTERACTIVE_FLOW_BYTES {
            self.sojourn_streak = 0;
            return UploadPacerDecision {
                coalesce_bytes: TCP_BRIDGE_COALESCE_BYTES,
                max_batch_bytes: policy.max_batch_bytes,
                paced: false,
            };
        }

        let global_high = global_hard_limit_bytes > 0
            && global_pending_bytes.saturating_mul(UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_DEN)
                > global_hard_limit_bytes.saturating_mul(UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_NUM);
        let global_severe = global_hard_limit_bytes > 0
            && global_pending_bytes.saturating_mul(4) > global_hard_limit_bytes.saturating_mul(3);
        let dominant_flow = global_hard_limit_bytes > 0
            && flow_pending_bytes.saturating_mul(4) > global_hard_limit_bytes;
        let flow_backlog_high = flow_pending_bytes
            .saturating_mul(UPLOAD_PACER_BULK_FLOW_WATERMARK_DEN)
            > policy
                .max_flow_bytes
                .saturating_mul(UPLOAD_PACER_BULK_FLOW_WATERMARK_NUM);

        let sojourn_elevated = flow_backlog_high && chunk_sojourn >= UPLOAD_PACER_CODEL_TARGET;
        let sojourn_severe = flow_backlog_high && chunk_sojourn >= UPLOAD_PACER_CODEL_SEVERE;

        if sojourn_elevated {
            self.sojourn_streak = self.sojourn_streak.saturating_add(1);
        } else if chunk_sojourn < UPLOAD_PACER_CODEL_TARGET / 2 && !global_high && !dominant_flow {
            self.sojourn_streak = 0;
        }

        if !global_high && !dominant_flow && !sojourn_elevated {
            // Uncontended link: preserve full single-flow peak coalescing and batch size.
            self.tokens_bytes = self.burst_cap_bytes;
            return UploadPacerDecision {
                coalesce_bytes: TCP_BRIDGE_COALESCE_BYTES,
                max_batch_bytes: policy.max_batch_bytes,
                paced: false,
            };
        }

        let severe = global_severe || sojourn_severe || self.sojourn_streak >= 3;
        let coalesce_bytes = if severe {
            UPLOAD_PACER_MIN_COALESCE_BYTES
        } else {
            UPLOAD_PACER_MODERATE_COALESCE_BYTES
        };
        let tier_batch_cap = if severe {
            UPLOAD_PACER_MIN_BATCH_BYTES
        } else {
            UPLOAD_PACER_MODERATE_BATCH_BYTES
        };
        let token_bounded = self.tokens_bytes.max(coalesce_bytes);
        let max_batch_bytes = policy
            .max_batch_bytes
            .min(tier_batch_cap)
            .min(token_bounded)
            .max(coalesce_bytes.min(policy.max_batch_bytes));

        UploadPacerDecision {
            coalesce_bytes,
            max_batch_bytes,
            paced: true,
        }
    }

    fn record_written(&mut self, bytes: usize, paced: bool) {
        if paced {
            self.tokens_bytes = self.tokens_bytes.saturating_sub(bytes);
        }
    }
}

/// Canonical TCP 4-tuple used by [`InboundPacketBatch`] to ensure packets
/// belonging to the same TCP flow are never reordered during interactive-first
/// classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TcpFlowTuple {
    V4 {
        src: [u8; 4],
        src_port: u16,
        dst: [u8; 4],
        dst_port: u16,
    },
    V6 {
        src: [u8; 16],
        src_port: u16,
        dst: [u8; 16],
        dst_port: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundPacketKind {
    /// Latency-sensitive non-TCP traffic (UDP, DNS/53, ICMP/ICMPv6).
    Interactive,
    /// Small/control/DNS TCP segment eligible for interactive dispatch unless
    /// an earlier bulk segment for the same 4-tuple is already queued in this
    /// tick's bulk list.
    TcpInteractive(TcpFlowTuple),
    /// Bulk TCP payload segment (> `INTERACTIVE_TCP_PAYLOAD_MAX_BYTES`).
    TcpBulk(TcpFlowTuple),
    /// Fragmented, malformed, or other non-interactive traffic.
    BulkOther,
}

fn classify_inbound_packet(packet: &[u8]) -> InboundPacketKind {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return InboundPacketKind::BulkOther;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff;
            if header_len < 20
                || total_len < header_len
                || packet.len() < total_len
                || fragment != 0
            {
                return InboundPacketKind::BulkOther;
            }
            match packet[9] {
                UDP_PROTOCOL | ICMPV4_PROTOCOL => InboundPacketKind::Interactive,
                TCP_PROTOCOL if total_len >= header_len + 20 => {
                    let tcp = &packet[header_len..total_len];
                    let data_offset = usize::from(tcp[12] >> 4) * 4;
                    if data_offset < 20 || tcp.len() < data_offset {
                        return InboundPacketKind::BulkOther;
                    }
                    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
                    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
                    let tuple = TcpFlowTuple::V4 {
                        src: [packet[12], packet[13], packet[14], packet[15]],
                        src_port,
                        dst: [packet[16], packet[17], packet[18], packet[19]],
                        dst_port,
                    };
                    let tcp_payload_len = tcp.len() - data_offset;
                    if dst_port == DNS_PORT
                        || src_port == DNS_PORT
                        || tcp_payload_len <= INTERACTIVE_TCP_PAYLOAD_MAX_BYTES
                    {
                        InboundPacketKind::TcpInteractive(tuple)
                    } else {
                        InboundPacketKind::TcpBulk(tuple)
                    }
                }
                _ => InboundPacketKind::BulkOther,
            }
        }
        Some(6) => {
            if packet.len() < 40 {
                return InboundPacketKind::BulkOther;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if packet.len() < 40 + payload_len {
                return InboundPacketKind::BulkOther;
            }
            match packet[6] {
                UDP_PROTOCOL | ICMPV6_PROTOCOL => InboundPacketKind::Interactive,
                TCP_PROTOCOL if payload_len >= 20 => {
                    let tcp = &packet[40..40 + payload_len];
                    let data_offset = usize::from(tcp[12] >> 4) * 4;
                    if data_offset < 20 || tcp.len() < data_offset {
                        return InboundPacketKind::BulkOther;
                    }
                    let Ok(src): Result<[u8; 16], _> = packet[8..24].try_into() else {
                        return InboundPacketKind::BulkOther;
                    };
                    let Ok(dst): Result<[u8; 16], _> = packet[24..40].try_into() else {
                        return InboundPacketKind::BulkOther;
                    };
                    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
                    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
                    let tuple = TcpFlowTuple::V6 {
                        src,
                        src_port,
                        dst,
                        dst_port,
                    };
                    let tcp_payload_len = tcp.len() - data_offset;
                    if dst_port == DNS_PORT
                        || src_port == DNS_PORT
                        || tcp_payload_len <= INTERACTIVE_TCP_PAYLOAD_MAX_BYTES
                    {
                        InboundPacketKind::TcpInteractive(tuple)
                    } else {
                        InboundPacketKind::TcpBulk(tuple)
                    }
                }
                _ => InboundPacketKind::BulkOther,
            }
        }
        _ => InboundPacketKind::BulkOther,
    }
}

/// Reusable per-tick inbound TUN packet classifier that dispatches UDP, DNS,
/// ICMP, and small interactive TCP flows ahead of bulk TCP upload segments
/// while strictly preserving segment order within every TCP 4-tuple.
#[derive(Default)]
struct InboundPacketBatch {
    interactive: Vec<Bytes>,
    bulk: Vec<Bytes>,
    bulk_tcp_flows: HashSet<TcpFlowTuple>,
}

impl InboundPacketBatch {
    fn push(&mut self, packet: Bytes) {
        match classify_inbound_packet(&packet) {
            InboundPacketKind::Interactive => self.interactive.push(packet),
            InboundPacketKind::TcpInteractive(tuple) => {
                if self.bulk_tcp_flows.contains(&tuple) {
                    self.bulk.push(packet);
                } else {
                    self.interactive.push(packet);
                }
            }
            InboundPacketKind::TcpBulk(tuple) => {
                self.bulk_tcp_flows.insert(tuple);
                self.bulk.push(packet);
            }
            InboundPacketKind::BulkOther => self.bulk.push(packet),
        }
    }

    fn is_empty(&self) -> bool {
        self.interactive.is_empty() && self.bulk.is_empty()
    }

    fn clear(&mut self) {
        self.interactive.clear();
        self.bulk.clear();
        self.bulk_tcp_flows.clear();
    }

    fn drain_prioritized(&mut self) -> impl Iterator<Item = Bytes> + '_ {
        self.bulk_tcp_flows.clear();
        self.interactive.drain(..).chain(self.bulk.drain(..))
    }
}

#[derive(Debug)]
struct FlowBudgetState {
    policy: FlowBudgetPolicy,
    tcp_remote: TcpRemoteBufferState,
    tcp_upload: Arc<TcpUploadBufferState>,
    udp_sequence: u64,
    udp_budget_drops: u64,
    udp_evicted_flows: u64,
    udp_channel_dropped_packets: u64,
    /// Payload bytes queued to the bridges of all UDP flows.
    udp_queued_bytes: Arc<AtomicUsize>,
    /// Set by the latest remote write pass when a closed remote's FIN waits
    /// for the client's handshake ACK.
    tcp_fin_waits_for_handshake: bool,
    /// Extra bytes above base `tcp_buffer_size` currently held by promoted hot
    /// TCP flows across both `send_buffer` and `recv_buffer`.
    hot_buffer_used_bytes: usize,
    /// Reusable scratch queues for per-tick TCP socket handle scheduling and
    /// closed-flow sweeps so steady-state ticks avoid temporary `Vec` allocs.
    scratch_interactive_handles: Vec<SocketHandle>,
    scratch_bulk_handles: Vec<SocketHandle>,
    scratch_closed_handles: Vec<SocketHandle>,
    /// Reusable slab arena for TCP upload chunks read from smoltcp.
    scratch_upload_arena: BytesMut,
}

impl FakeIpMapper {
    fn fake_dns_response(
        &mut self,
        query: &[u8],
        respond_nodata_for_unsupported: bool,
    ) -> Option<Bytes> {
        let question = parse_dns_question(query)?;
        if question.domain == "." {
            return Some(build_dns_response(
                query,
                &question,
                None,
                self.ttl(),
                DNS_RCODE_NOERROR,
            ));
        }
        if question.qtype == DNS_TYPE_A && question.qclass == DNS_CLASS_IN {
            if !self.answers(false) {
                return Some(build_dns_response(
                    query,
                    &question,
                    None,
                    self.ttl(),
                    DNS_RCODE_NOERROR,
                ));
            }
            let Some(ip) = self.allocate_ipv4(&question.domain) else {
                return Some(build_dns_response(
                    query,
                    &question,
                    None,
                    self.ttl(),
                    DNS_RCODE_SERVFAIL,
                ));
            };
            return Some(build_dns_response(
                query,
                &question,
                Some(IpAddr::V4(ip)),
                self.ttl(),
                DNS_RCODE_NOERROR,
            ));
        }
        if question.qtype == DNS_TYPE_AAAA
            && question.qclass == DNS_CLASS_IN
            && self.has_ipv6_pool()
        {
            if !self.answers(true) {
                return Some(build_dns_response(
                    query,
                    &question,
                    None,
                    self.ttl(),
                    DNS_RCODE_NOERROR,
                ));
            }
            let Some(ip) = self.allocate_ipv6(&question.domain) else {
                return Some(build_dns_response(
                    query,
                    &question,
                    None,
                    self.ttl(),
                    DNS_RCODE_SERVFAIL,
                ));
            };
            return Some(build_dns_response(
                query,
                &question,
                Some(IpAddr::V6(ip)),
                self.ttl(),
                DNS_RCODE_NOERROR,
            ));
        }

        if matches!(question.qtype, DNS_TYPE_A | DNS_TYPE_AAAA) || respond_nodata_for_unsupported {
            return Some(build_dns_response(
                query,
                &question,
                None,
                self.ttl(),
                DNS_RCODE_NOERROR,
            ));
        }

        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsQuestion {
    domain: String,
    question_end: usize,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug)]
enum UdpFlowAdmission {
    Existing,
    /// `permit` is the task permit of the flow evicted to make room, taken
    /// out of the table with it: the new flow holds it from here on, and the
    /// pool is never asked in between.
    Admit {
        sequence: u64,
        permit: Option<OwnedSemaphorePermit>,
    },
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TunWaitPlan {
    /// How long the loop may sleep before something is due; `None` when
    /// nothing is, and only packets, events or tasks wake it.
    duration: Option<Duration>,
    drive_tcp_stack_on_expiry: bool,
}

/// How long the TUN loop sleeps: until the earliest of the housekeeping turn
/// `housekeeping_wait` away, smoltcp's next timer and the retry of stalled
/// work, with no periodic tick.
fn tun_wait_plan(
    smoltcp_deadline: Option<Instant>,
    now: Instant,
    housekeeping_wait: Option<Duration>,
    has_delayed_stack_events: bool,
    has_pending_outbound: bool,
) -> TunWaitPlan {
    let mut plan = TunWaitPlan {
        duration: housekeeping_wait,
        drive_tcp_stack_on_expiry: false,
    };

    if has_pending_outbound {
        plan.duration = Some(
            plan.duration
                .map_or(TUN_BACKPRESSURE_RETRY_INTERVAL, |duration| {
                    duration.min(TUN_BACKPRESSURE_RETRY_INTERVAL)
                }),
        );
        return plan;
    }

    if let Some(deadline) = smoltcp_deadline {
        let micros = deadline
            .total_micros()
            .saturating_sub(now.total_micros())
            .max(0) as u64;
        let wait = Duration::from_micros(micros);
        if plan.duration.is_none_or(|duration| wait <= duration) {
            plan.duration = Some(wait);
            plan.drive_tcp_stack_on_expiry = true;
        }
    }

    if has_delayed_stack_events
        && plan
            .duration
            .is_none_or(|duration| TUN_BACKPRESSURE_RETRY_INTERVAL <= duration)
    {
        plan.duration = Some(TUN_BACKPRESSURE_RETRY_INTERVAL);
        plan.drive_tcp_stack_on_expiry = true;
    }

    plan
}

/// When the TUN loop runs its housekeeping turn: the close-wait sweep, the
/// DNS TCP connection pool prune and the buffer statistics.
///
/// A turn runs at most once per [`TUN_FLOW_STATS_INTERVAL`], on whichever
/// wakeup finds one due. The loop sets a timer for one only while something
/// needs it: activity since the last turn, which the next one must see; upload
/// bytes buffered towards an outbound, whose release does not wake the loop;
/// or the earliest close-wait, pooled-connection expiry or idle send buffer
/// release the last turn left.
/// An idle TUN, with no flows or with idle ones, is not woken at all.
#[derive(Debug, Clone, Copy)]
struct TunHousekeeping {
    last_run: TokioInstant,
    /// The loop did something since the last turn that no turn has seen.
    pending: bool,
    /// The earliest close-wait, pooled-connection expiry or idle send buffer
    /// release the last turn left.
    deadline: Option<TokioInstant>,
}

impl TunHousekeeping {
    fn new(now: TokioInstant) -> Self {
        Self {
            last_run: now,
            pending: false,
            deadline: None,
        }
    }

    fn is_due(&self, now: TokioInstant) -> bool {
        now.saturating_duration_since(self.last_run) >= TUN_FLOW_STATS_INTERVAL
    }

    /// When the next turn is to run, if anything needs one. `buffered`: TCP
    /// upload bytes wait for their outbound.
    fn next_run(&self, buffered: bool) -> Option<TokioInstant> {
        let earliest = self.last_run + TUN_FLOW_STATS_INTERVAL;
        if self.pending || buffered {
            return Some(earliest);
        }
        self.deadline.map(|deadline| deadline.max(earliest))
    }

    /// Records the turn that ran at `now` and left `deadline`.
    fn ran(&mut self, now: TokioInstant, deadline: Option<TokioInstant>) {
        self.last_run = now;
        self.pending = false;
        self.deadline = deadline;
    }

    /// Records that the loop did something, after any turn in the same
    /// iteration: the turn may have run before it.
    fn record_activity(&mut self) {
        self.pending = true;
    }
}

impl FlowBudgetState {
    fn new(policy: FlowBudgetPolicy) -> Self {
        Self {
            policy,
            tcp_remote: TcpRemoteBufferState::new(policy.tcp_remote),
            tcp_upload: Arc::new(TcpUploadBufferState::with_hard_limit(
                policy.tcp_remote.hard_total_bytes,
            )),
            udp_sequence: 0,
            udp_budget_drops: 0,
            udp_evicted_flows: 0,
            udp_channel_dropped_packets: 0,
            udp_queued_bytes: Arc::new(AtomicUsize::new(0)),
            tcp_fin_waits_for_handshake: false,
            hot_buffer_used_bytes: 0,
            scratch_interactive_handles: Vec::new(),
            scratch_bulk_handles: Vec::new(),
            scratch_closed_handles: Vec::new(),
            scratch_upload_arena: BytesMut::new(),
        }
    }

    fn can_enqueue_remote_data(&mut self, flow_pending_bytes: usize, data_len: usize) -> bool {
        self.refresh_tcp_pressure_state();
        if self.pending_tcp_buffer_bytes().saturating_add(data_len)
            > self.policy.tcp_remote.hard_total_bytes
        {
            return false;
        }

        flow_pending_bytes.saturating_add(data_len) <= self.per_flow_limit()
    }

    fn record_pending_remote_enqueue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        self.tcp_remote
            .record_pending_remote_enqueue(flow_pending_bytes, data_len);
        self.refresh_tcp_pressure_state();
    }

    fn record_pending_remote_dequeue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        self.tcp_remote
            .record_pending_remote_dequeue(flow_pending_bytes, data_len);
        self.refresh_tcp_pressure_state();
    }

    fn record_pending_remote_remove_flow(&mut self, flow_pending_bytes: usize) {
        self.tcp_remote
            .record_pending_remote_remove_flow(flow_pending_bytes);
        self.refresh_tcp_pressure_state();
    }

    #[cfg(test)]
    fn try_reserve_pending_upload(&mut self, data_len: usize) -> bool {
        if !self.can_reserve_pending_upload(data_len) {
            return false;
        }

        self.tcp_upload.reserve(data_len);
        self.refresh_tcp_pressure_state();
        true
    }

    fn reserve_pending_upload(
        &mut self,
        data_len: usize,
        flow: Option<Arc<AtomicUsize>>,
    ) -> Option<TcpUploadReservation> {
        if !self.can_reserve_pending_upload(data_len) {
            return None;
        }

        let reservation = TcpUploadReservation::for_flow(self.tcp_upload.clone(), flow, data_len);
        self.refresh_tcp_pressure_state();
        Some(reservation)
    }

    fn can_reserve_pending_upload(&mut self, data_len: usize) -> bool {
        self.refresh_tcp_pressure_state();
        self.pending_tcp_buffer_bytes().saturating_add(data_len)
            <= self.policy.tcp_remote.hard_total_bytes
    }

    #[cfg(test)]
    fn record_pending_upload_dequeue(&mut self, data_len: usize) {
        self.tcp_upload.release(data_len);
        self.refresh_tcp_pressure_state();
    }

    fn pending_total_bytes(&self) -> usize {
        self.tcp_remote.pending_total_bytes()
    }

    fn pending_upload_bytes(&self) -> usize {
        self.tcp_upload.pending_bytes()
    }

    fn tcp_buffer_size(&self) -> usize {
        self.policy.tcp_buffer_size
    }

    fn tcp_remote_prefetch_limit(&self) -> usize {
        self.policy.tcp_remote_prefetch_limit
    }

    #[cfg(test)]
    fn hot_buffer_budget_bytes(&self) -> usize {
        self.policy.tcp_hot.global_extra_budget_bytes
    }

    #[cfg(test)]
    fn hot_buffer_used_bytes(&self) -> usize {
        self.hot_buffer_used_bytes
    }

    fn hot_buffer_available_bytes(&self) -> usize {
        self.policy
            .tcp_hot
            .global_extra_budget_bytes
            .saturating_sub(self.hot_buffer_used_bytes)
    }

    /// Computes the desired TCP socket buffer tier for a direction given its
    /// base size and cumulative transferred bytes, independent of remaining
    /// global hot budget. Returns `base_size` when hot autotuning is disabled.
    fn desired_hot_tcp_buffer_size(&self, base_size: usize, transferred_bytes: u64) -> usize {
        let hot = self.policy.tcp_hot;
        if hot.global_extra_budget_bytes == 0 {
            return base_size;
        }
        if transferred_bytes >= DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES
            && hot.ultra_hot_buffer_size > base_size
        {
            hot.ultra_hot_buffer_size
        } else if transferred_bytes >= DESKTOP_HOT_TCP_PROMOTE_BYTES
            && hot.hot_buffer_size > base_size
        {
            hot.hot_buffer_size
        } else {
            base_size
        }
    }

    /// Attempts to reserve additional global hot-buffer budget so a flow
    /// holding `current_extra` bytes above `base_size` can grow to the highest
    /// qualifying tier that fits within the remaining global cap.
    ///
    /// Returns `(effective_target_size, new_extra_reserved)` and never
    /// downgrades an already-held reservation.
    fn resolve_hot_tcp_buffer_target(
        &mut self,
        base_size: usize,
        current_extra: usize,
        transferred_bytes: u64,
    ) -> (usize, usize) {
        let hot = self.policy.tcp_hot;
        let current_target = base_size.saturating_add(current_extra);
        if hot.global_extra_budget_bytes == 0 {
            return (current_target, current_extra);
        }
        let desired = self.desired_hot_tcp_buffer_size(base_size, transferred_bytes);
        if desired <= current_target {
            return (current_target, current_extra);
        }

        for candidate in [desired, hot.hot_buffer_size.min(desired)] {
            if candidate <= current_target {
                continue;
            }
            let target_extra = candidate.saturating_sub(base_size);
            let delta = target_extra.saturating_sub(current_extra);
            if delta <= self.hot_buffer_available_bytes() {
                self.hot_buffer_used_bytes = self.hot_buffer_used_bytes.saturating_add(delta);
                return (candidate, target_extra);
            }
        }
        (current_target, current_extra)
    }

    fn release_hot_buffer(&mut self, extra_bytes: usize) {
        self.hot_buffer_used_bytes = self.hot_buffer_used_bytes.saturating_sub(extra_bytes);
    }

    fn release_idle_scratch(&mut self) {
        self.scratch_interactive_handles = Vec::new();
        self.scratch_bulk_handles = Vec::new();
        self.scratch_closed_handles = Vec::new();
        self.scratch_upload_arena = BytesMut::new();
    }

    fn pending_upload_max_bytes(&self) -> usize {
        self.tcp_upload.pending_max_bytes()
    }

    fn pending_tcp_buffer_bytes(&self) -> usize {
        self.tcp_remote
            .pending_total_bytes()
            .saturating_add(self.tcp_upload.pending_bytes())
    }

    fn pending_flow_count(&self) -> usize {
        self.tcp_remote.pending_flow_count()
    }

    fn per_flow_limit(&self) -> usize {
        self.tcp_remote.per_flow_limit()
    }

    fn pressure_active(&self) -> bool {
        self.tcp_remote.pressure_active()
    }

    fn hard_total_bytes(&self) -> usize {
        self.policy.tcp_remote.hard_total_bytes
    }

    fn available_upload_bytes(&self) -> usize {
        self.policy
            .tcp_remote
            .hard_total_bytes
            .saturating_sub(self.pending_tcp_buffer_bytes())
    }

    fn is_upload_contended(&self) -> bool {
        let hard = self.policy.tcp_remote.hard_total_bytes;
        hard > 0
            && (self
                .pending_upload_bytes()
                .saturating_mul(UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_DEN)
                > hard.saturating_mul(UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_NUM)
                || self
                    .pending_tcp_buffer_bytes()
                    .saturating_mul(UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_DEN)
                    > hard.saturating_mul(UPLOAD_PACER_GLOBAL_HIGH_WATERMARK_NUM))
    }

    fn refresh_tcp_pressure_state(&mut self) {
        self.tcp_remote
            .refresh_pressure_state_for_total(self.pending_tcp_buffer_bytes());
    }

    fn udp_flow_limit(&self) -> usize {
        self.policy.udp.max_active_flows
    }

    fn udp_budget_drops(&self) -> u64 {
        self.udp_budget_drops
    }

    fn udp_evicted_flows(&self) -> u64 {
        self.udp_evicted_flows
    }

    fn udp_channel_dropped_packets(&self) -> u64 {
        self.udp_channel_dropped_packets
    }

    fn admit_udp_flow(
        &mut self,
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        key: UdpFlowKey,
    ) -> UdpFlowAdmission {
        let sequence = self.next_udp_sequence();
        if let Some(flow) = flows.get_mut(&key) {
            flow.last_used_sequence = sequence;
            return UdpFlowAdmission::Existing;
        }

        let limit = self.policy.udp.max_active_flows;
        if limit == 0 {
            self.udp_budget_drops = self.udp_budget_drops.saturating_add(1);
            return UdpFlowAdmission::Drop;
        }

        let mut permit = None;
        if flows.len() >= limit {
            if let Some(oldest_key) = flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_used_sequence)
                .map(|(key, _)| *key)
            {
                permit = flows
                    .remove(&oldest_key)
                    .and_then(|mut evicted| evicted.permit.take());
                self.udp_evicted_flows = self.udp_evicted_flows.saturating_add(1);
            }
        }

        if flows.len() >= limit {
            self.udp_budget_drops = self.udp_budget_drops.saturating_add(1);
            return UdpFlowAdmission::Drop;
        }

        UdpFlowAdmission::Admit { sequence, permit }
    }

    fn record_udp_channel_drop(&mut self) {
        self.udp_channel_dropped_packets = self.udp_channel_dropped_packets.saturating_add(1);
    }

    /// The byte count of a new flow's datagram queue, in this runtime's total.
    fn udp_queued_bytes_for_new_flow(&self) -> Arc<QueuedBytes> {
        Arc::new(QueuedBytes::new(Arc::clone(&self.udp_queued_bytes)))
    }

    /// Whether `len` more payload bytes fit in a flow's queue that holds
    /// `queued`. The flow's own limit always applies. Below it, the queue
    /// may fill to [`UDP_FLOW_QUEUE_FLOOR_BYTES`], and an empty one take a
    /// datagram, whatever the other flows hold; past that, the queues of all
    /// flows share the runtime-wide limit. A few flows that fill it, such as
    /// a bulk QUIC upload to a slow outbound, so leave the others a queue.
    fn udp_queue_has_room(&self, queued: &QueuedBytes, len: usize) -> bool {
        let policy = self.policy.udp;
        let flow = queued.flow();
        let after = flow.saturating_add(len);
        after <= policy.max_queued_bytes_per_flow
            && (flow == 0
                || after <= UDP_FLOW_QUEUE_FLOOR_BYTES
                || queued.total().saturating_add(len) <= policy.max_queued_bytes_total)
    }

    fn record_udp_budget_drop(&mut self) {
        self.udp_budget_drops = self.udp_budget_drops.saturating_add(1);
    }

    fn next_udp_sequence(&mut self) -> u64 {
        self.udp_sequence = self.udp_sequence.saturating_add(1);
        self.udp_sequence
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunPacketOutcome {
    Continue { tcp_stack_dirty: bool },
    QueueClosed,
}

impl TunPacketOutcome {
    fn tcp_stack_dirty(self) -> Option<bool> {
        match self {
            Self::Continue { tcp_stack_dirty } => Some(tcp_stack_dirty),
            Self::QueueClosed => None,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "TUN runtime task receives shared dependencies explicitly"
)]
pub(crate) async fn serve_tun_endpoint(
    tun: Arc<TunEndpoint>,
    inbound_tag: Option<String>,
    sniffing: Option<InboundSniffingConfig>,
    inbound_policy: EffectivePolicy,
    config: Arc<CoreConfig>,
    outbound_router: Arc<OutboundRouter>,
    dns_resolver: Arc<dyn DnsResolver>,
    dns_bootstrap_resolver: Option<Arc<dyn DnsResolver>>,
    dns_outbound_runtime: Arc<crate::dns_outbound_runtime::DnsOutboundRuntime>,
    dns_query_transport: Option<Arc<dyn DnsQueryTransport>>,
    transport_dialer: Arc<TransportDialer>,
    connection_registry: Arc<ConnectionRegistry>,
    tun_runtime_options: TunRuntimeOptions,
    tun_admission: Option<TunAdmissionPolicy>,
    tun_router: Option<Arc<dyn crate::TunFlowRouter>>,
    tun_mss_clamp: Arc<TunMssClamp>,
    runtime_logger: RuntimeLogger,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut device = PacketDevice::new_with_mss_clamp(tun.mtu(), tun_mss_clamp);
    let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
    iface_config.random_seed = DEFAULT_RANDOM_SEED;
    let mut iface = Interface::new(iface_config, &mut device, Instant::now());
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp_listeners = HashMap::new();
    let mut tcp_flows = HashMap::new();
    let mut bridge_tasks = JoinSet::new();
    let mut udp_tasks = JoinSet::new();
    let runtime_policy = tun_runtime_policy_for_options(tun_runtime_options);
    let tcp_pending_open_permits =
        Arc::new(Semaphore::new(runtime_policy.flows.tcp.max_pending_opens));
    let dns_tcp_flow_permits = Arc::new(Semaphore::new(dns_tcp_flow_limit(
        runtime_policy.flows.tcp.max_active_flows,
    )));
    let dns_tcp_connection_pool = Arc::new(dns_proxy::DnsTcpConnectionPool::new(
        tun_runtime_options.profile,
    ));
    let tcp_flow_generation = Arc::new(AtomicU64::new(0));
    let udp_task_limit = runtime_policy.flows.udp.max_active_flows;
    let udp_task_permits = Arc::new(Semaphore::new(udp_task_pool_size(udp_task_limit)));
    let dns_udp_task_permits = Arc::new(Semaphore::new(dns_udp_task_limit(udp_task_limit)));
    let mut flow_budget_state = FlowBudgetState::new(runtime_policy.flows);
    let upload_capacity = Arc::clone(&flow_budget_state.tcp_upload);
    let mut udp_flows = HashMap::new();
    let mut udp_admission = tun_admission
        .clone()
        .map(|policy| admission::UdpAdmission::new(policy, udp_task_limit));
    let mut delayed_stack_events = VecDeque::new();
    let mut tcp_close_waits = HashMap::new();
    let (stack_tx, mut stack_rx) = mpsc::channel(runtime_policy.stack_control_channel_depth);
    let (bulk_data_tx, mut bulk_data_rx) =
        mpsc::channel(runtime_policy.stack_bulk_data_channel_depth);
    let fake_ip_mapper = dns_outbound_runtime.fake_ip_mapper();
    let dns_mode = TunDnsMode::from_config(config.as_ref(), fake_ip_mapper);
    let dns_tls_connector = TlsConnector::system()
        .map(Arc::new)
        .map_err(|error| Arc::<str>::from(error.to_string()));
    let runtime_context = TunRuntimeContext {
        inbound_tag,
        sniffing,
        inbound_policy,
        config,
        outbound_router,
        dns_resolver,
        dns_bootstrap_resolver,
        dns_outbound_runtime,
        dns_query_transport,
        dns_tls_connector,
        transport_dialer,
        connection_registry,
        stack_tx,
        bulk_data_tx,
        tcp_download_serial: Arc::new(tokio::sync::Mutex::new(())),
        tun: Arc::clone(&tun),
        tun_runtime_options,
        tun_admission,
        tun_router,
        runtime_policy,
        tcp_pending_open_permits,
        dns_tcp_flow_permits,
        dns_tcp_connection_pool,
        tcp_flow_generation,
        udp_task_permits,
        dns_udp_task_permits,
        dns_mode,
        runtime_logger,
    };
    let mut housekeeping = TunHousekeeping::new(TokioInstant::now());
    let mut next_smoltcp_deadline = None;
    let mut tcp_stack_dirty = false;
    let mut inbound_batch = InboundPacketBatch::default();
    // Statistics start out right, the UDP flow limit among them, without a
    // first turn.
    record_flow_budget_stats(tun.as_ref(), &mut flow_budget_state, &tcp_flows, 0);

    'runtime: loop {
        let now = TokioInstant::now();
        let housekeeping_wait = housekeeping
            .next_run(flow_budget_state.pending_upload_bytes() > 0)
            .map(|at| at.saturating_duration_since(now));
        let sleep_for = tun_wait_plan(
            next_smoltcp_deadline,
            Instant::now(),
            housekeeping_wait,
            !delayed_stack_events.is_empty(),
            device.has_pending_outbound(),
        );
        let mut timer_expired = false;
        let mut tcp_stack_driven = false;
        inbound_batch.clear();

        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            event = stack_rx.recv() => {
                if let Some(event) = event {
                    tcp_stack_dirty |= apply_or_delay_stack_event(
                        event,
                        &mut delayed_stack_events,
                        &mut tcp_flows,
                        &mut flow_budget_state,
                        &mut udp_flows,
                        &mut device,
                        Some(tun.as_ref()),
                    );
                }
            }
            packet = tun.poll_inbound() => {
                match packet {
                    Ok(packet) => {
                        inbound_batch.push(packet);
                    }
                    Err(TunError::QueueClosed) => break,
                    Err(_) => {}
                }
            }
            event = bulk_data_rx.recv() => {
                if let Some(event) = event {
                    tcp_stack_dirty |= apply_or_delay_stack_event(
                        event,
                        &mut delayed_stack_events,
                        &mut tcp_flows,
                        &mut flow_budget_state,
                        &mut udp_flows,
                        &mut device,
                        Some(tun.as_ref()),
                    );
                }
            }
            completion = async {
                match udp_admission.as_mut() {
                    Some(state) if !state.tasks.is_empty() => state.tasks.join_next().await,
                    _ => std::future::pending().await,
                }
            } => {
                if let (Some(state), Some(completion)) = (udp_admission.as_mut(), completion) {
                    state.complete(completion);
                }
            }
            () = upload_capacity.capacity_available.notified() => {
                tcp_stack_dirty = true;
            }
            joined = bridge_tasks.join_next(), if !bridge_tasks.is_empty() => {
                if let Some(result) = joined {
                    log_bridge_task_result(result, &runtime_context.runtime_logger);
                }
            }
            joined = udp_tasks.join_next(), if !udp_tasks.is_empty() => {
                if let Some(result) = joined {
                    log_bridge_task_result(result, &runtime_context.runtime_logger);
                }
            }
            () = sleep(sleep_for.duration.unwrap_or_default()), if sleep_for.duration.is_some() => {
                timer_expired = true;
            }
        }
        #[cfg(test)]
        idle_tests::count_loop_turn();
        let mut activity = !timer_expired;
        activity |= drain_completed_tasks(
            &mut bridge_tasks,
            &runtime_context.runtime_logger,
            MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK,
        ) > 0;
        activity |= drain_completed_tasks(
            &mut udp_tasks,
            &runtime_context.runtime_logger,
            MAX_UDP_TASK_COMPLETIONS_PER_TICK,
        ) > 0;

        for _ in 0..MAX_TUN_INBOUND_DRAIN_PER_TICK {
            let packet = match udp_admission
                .as_mut()
                .and_then(admission::UdpAdmission::pop_ready)
            {
                Some(packet) => Ok(Some(packet)),
                None => tun.try_poll_inbound().await,
            };
            match packet {
                Ok(Some(packet)) => {
                    inbound_batch.push(packet);
                }
                Ok(None) => break,
                Err(TunError::QueueClosed) => break 'runtime,
                Err(_) => {}
            }
        }

        if !inbound_batch.is_empty() {
            activity = true;
            for packet in inbound_batch.drain_prioritized() {
                match process_tun_packet(
                    packet,
                    &tun,
                    &mut iface,
                    &mut sockets,
                    &mut tcp_listeners,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut udp_admission,
                    &mut flow_budget_state,
                    &runtime_context,
                    shutdown.clone(),
                    &mut bridge_tasks,
                    &mut udp_tasks,
                    &mut device,
                )
                .await
                .tcp_stack_dirty()
                {
                    Some(dirty) => tcp_stack_dirty |= dirty,
                    None => break 'runtime,
                }
            }
        }

        let udp_active = !udp_flows.is_empty();
        tcp_stack_dirty |= drain_split_stack_events_with_budget(
            &mut stack_rx,
            &mut bulk_data_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            Some(tun.as_ref()),
            if udp_active {
                STACK_BULK_DATA_DRAIN_UDP_ACTIVE
            } else {
                STACK_BULK_DATA_DRAIN_PER_TICK
            },
        );
        if matches!(
            flush_priority_outbound(&tun, &mut device).await,
            TunOutboundFlush::QueueClosed
        ) {
            break;
        }
        let housekeeping_now = TokioInstant::now();
        let housekeeping_due = housekeeping.is_due(housekeeping_now);
        if housekeeping_due {
            tcp_stack_dirty |= abort_stalled_closed_tcp_flows(
                &mut sockets,
                &tcp_flows,
                &mut tcp_close_waits,
                housekeeping_now,
            );
        }
        activity |= tcp_stack_dirty;
        let outbound_backpressured = match flush_tun_outbound(&tun, &mut device).await {
            TunOutboundFlush::Complete => false,
            TunOutboundFlush::Backpressured => true,
            TunOutboundFlush::QueueClosed => break,
        };
        if !outbound_backpressured
            && (tcp_stack_dirty || (timer_expired && sleep_for.drive_tcp_stack_on_expiry))
        {
            let udp_active = !udp_flows.is_empty();
            drive_tun_tcp_stack(
                &tun,
                &mut iface,
                &mut device,
                &mut sockets,
                &mut tcp_listeners,
                &mut tcp_flows,
                &mut flow_budget_state,
                &runtime_context,
                shutdown.clone(),
                &mut bridge_tasks,
                tcp_stack_dirty,
                udp_active,
            );
            tcp_stack_driven = true;
            tcp_stack_dirty = false;

            let post_bulk_budget = if !udp_flows.is_empty() {
                STACK_BULK_DATA_DRAIN_UDP_ACTIVE
            } else {
                STACK_BULK_DATA_DRAIN_PER_TICK
            };
            if drain_split_stack_events_with_budget(
                &mut stack_rx,
                &mut bulk_data_rx,
                &mut delayed_stack_events,
                &mut tcp_flows,
                &mut flow_budget_state,
                &mut udp_flows,
                &mut device,
                Some(tun.as_ref()),
                post_bulk_budget,
            ) {
                if matches!(
                    flush_priority_outbound(&tun, &mut device).await,
                    TunOutboundFlush::QueueClosed
                ) {
                    break;
                }
                let udp_active = !udp_flows.is_empty();
                drive_tun_tcp_stack(
                    &tun,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_listeners,
                    &mut tcp_flows,
                    &mut flow_budget_state,
                    &runtime_context,
                    shutdown.clone(),
                    &mut bridge_tasks,
                    true,
                    udp_active,
                );
                tcp_stack_driven = true;
            } else if matches!(
                flush_priority_outbound(&tun, &mut device).await,
                TunOutboundFlush::QueueClosed
            ) {
                break;
            }
        }
        if tcp_stack_driven {
            activity = true;
            let now = Instant::now();
            next_smoltcp_deadline = iface.poll_at(now, &sockets);
        }

        let active_udp_tasks = udp_task_pool_size(udp_task_limit)
            .saturating_sub(runtime_context.udp_task_permits.available_permits());
        record_flow_counts(
            tun.as_ref(),
            &flow_budget_state,
            tcp_flows.len(),
            active_udp_tasks,
        );
        if housekeeping_due {
            let pool = &runtime_context.dns_tcp_connection_pool;
            pool.prune_expired(TokioInstant::now());
            let send_buffer_release = release_idle_tcp_send_buffers_with_budget(
                &mut sockets,
                &mut tcp_flows,
                Some(&mut flow_budget_state),
                housekeeping_now,
            );
            let recv_buffer_release = release_idle_tcp_recv_buffers(
                &mut sockets,
                &mut tcp_flows,
                tun.mtu(),
                housekeeping_now,
            );
            if tcp_flows.is_empty() {
                flow_budget_state.release_idle_scratch();
            }
            let listener_expiry =
                prune_idle_tcp_listeners(&mut sockets, &mut tcp_listeners, housekeeping_now);
            record_flow_budget_stats(
                tun.as_ref(),
                &mut flow_budget_state,
                &tcp_flows,
                active_udp_tasks,
            );
            let deadline = [
                close_wait_deadline(&tcp_close_waits),
                pool.next_expiry(),
                send_buffer_release,
                recv_buffer_release,
                listener_expiry,
            ]
            .into_iter()
            .flatten()
            .min();
            housekeeping.ran(housekeeping_now, deadline);
        }
        if activity {
            housekeeping.record_activity();
        }

        if matches!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::QueueClosed
        ) {
            break;
        }
    }

    bridge_tasks.abort_all();
    udp_tasks.abort_all();
    while bridge_tasks.join_next().await.is_some() {}
    while udp_tasks.join_next().await.is_some() {}
}

fn log_bridge_task_result(result: Result<(), JoinError>, runtime_logger: &RuntimeLogger) {
    if let Err(error) = result {
        if error.is_cancelled() {
            return;
        }
        runtime_logger.error(|| "Debug tunBridgeTask failed error=<redacted>".to_owned());
    }
}

fn drain_completed_tasks(
    tasks: &mut JoinSet<()>,
    runtime_logger: &RuntimeLogger,
    max_completions: usize,
) -> usize {
    let mut drained = 0usize;
    for _ in 0..max_completions {
        let Some(result) = tasks.try_join_next() else {
            break;
        };
        log_bridge_task_result(result, runtime_logger);
        drained += 1;
    }
    drained
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunOutboundFlush {
    Complete,
    Backpressured,
    QueueClosed,
}

/// Flushes only latency-sensitive priority outbound packets (UDP/ICMP) ahead
/// of heavy TCP stack polling so replies leave immediately.
async fn flush_priority_outbound(tun: &TunEndpoint, device: &mut PacketDevice) -> TunOutboundFlush {
    while let Some(packet) = device.front_priority_outbound().cloned() {
        match tun.push_outbound(packet).await {
            Ok(()) => {
                device.pop_priority_outbound();
            }
            Err(TunError::QueueFull) => return TunOutboundFlush::Backpressured,
            Err(TunError::QueueClosed) => return TunOutboundFlush::QueueClosed,
            Err(TunError::PacketTooLarge { .. }) => {
                device.pop_priority_outbound();
            }
        }
    }
    TunOutboundFlush::Complete
}

async fn flush_tun_outbound(tun: &TunEndpoint, device: &mut PacketDevice) -> TunOutboundFlush {
    while let Some(packet) = device.front_outbound().cloned() {
        match tun.push_outbound(packet).await {
            Ok(()) => {
                device.pop_outbound();
            }
            Err(TunError::QueueFull) => return TunOutboundFlush::Backpressured,
            Err(TunError::QueueClosed) => return TunOutboundFlush::QueueClosed,
            Err(TunError::PacketTooLarge { .. }) => {
                device.pop_outbound();
            }
        }
    }
    TunOutboundFlush::Complete
}

#[expect(
    clippy::too_many_arguments,
    reason = "TUN stack drive owns the mutable packet-stack state"
)]
fn drive_tun_tcp_stack(
    tun: &TunEndpoint,
    iface: &mut Interface,
    device: &mut PacketDevice,
    sockets: &mut SocketSet<'static>,
    tcp_listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    bridge_tasks: &mut JoinSet<()>,
    tcp_state_dirty: bool,
    udp_active: bool,
) {
    if tcp_state_dirty || flow_budget_state.pending_total_bytes() > 0 {
        let (max_passes, max_bytes) = if udp_active {
            (
                TCP_REMOTE_DRAIN_UDP_ACTIVE_MAX_PASSES,
                TCP_REMOTE_DRAIN_UDP_ACTIVE_MAX_BYTES,
            )
        } else {
            (
                TCP_REMOTE_DRAIN_MAX_PASSES_PER_TICK,
                TCP_REMOTE_DRAIN_MAX_BYTES_PER_TICK,
            )
        };
        drain_tcp_remote_data_to_sockets_with_quantum(
            iface,
            device,
            sockets,
            tcp_flows,
            flow_budget_state,
            max_passes,
            max_bytes,
        );
    }

    // Split `Interface::poll` around the socket reads. Egress builds the ACKs
    // for the segments ingress just accepted; built before the reads, they
    // advertise the receive window still holding that data. A kernel sender
    // does not put a partial segment into a window below one MSS, so it would
    // wait for the window update of a later turn, which tokio's millisecond
    // timer delays by up to 1 ms for every full-window burst.
    let now = Instant::now();
    iface.poll_maintenance(now);
    while iface.poll_ingress_single(now, device, sockets) != PollIngressSingleResult::None {}
    open_ready_tcp_flows(
        sockets,
        tcp_listeners,
        tcp_flows,
        context,
        shutdown,
        bridge_tasks,
    );
    read_socket_data_to_remote(tun, sockets, tcp_flows, flow_budget_state);
    while iface.poll_egress(now, device, sockets) != PollResult::None {}
    cleanup_closed_tcp_flows(sockets, tcp_flows, flow_budget_state);
}

#[allow(clippy::too_many_arguments)]
async fn process_tun_packet(
    packet: Bytes,
    tun: &TunEndpoint,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    tcp_listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    udp_admission: &mut Option<admission::UdpAdmission>,
    flow_budget_state: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    bridge_tasks: &mut JoinSet<()>,
    udp_tasks: &mut JoinSet<()>,
    device: &mut PacketDevice,
) -> TunPacketOutcome {
    if !valid_tun_ip_packet(&packet) || is_non_routable_tun_packet(&packet) {
        return TunPacketOutcome::Continue {
            tcp_stack_dirty: false,
        };
    }
    if context.tun_admission.is_some() && !admission::supported_packet(&packet) {
        return TunPacketOutcome::Continue {
            tcp_stack_dirty: false,
        };
    }
    if let Some(reply) = icmp_echo_reply(&packet) {
        return match tun.push_outbound(reply).await {
            Err(TunError::QueueClosed) => TunPacketOutcome::QueueClosed,
            Ok(()) | Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {
                TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                }
            }
        };
    }
    if let Some(udp_packet) = parse_udp_packet(&packet) {
        if let Some(state) = udp_admission.as_mut() {
            if !state.allow(
                &udp_packet,
                &packet,
                udp_flows,
                &context.tcp_flow_generation,
                shutdown.clone(),
            ) {
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
        }
        let dns_selection = match context
            .selected_dns_outbound_with_resolver(
                udp_packet.target,
                RoutingNetwork::Udp,
                Some(endpoint_socket_addr(udp_packet.client)),
            )
            .await
        {
            Ok(outbound) => outbound,
            Err(_) => {
                if let Some(reply) =
                    dns_proxy::dns_error_reply_packet(&udp_packet, DNS_RCODE_SERVFAIL)
                {
                    let _ = tun.push_outbound(reply).await;
                }
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
        };
        let dns_outbound = dns_selection.as_ref().map(|(outbound, _)| outbound.clone());
        let action = if let Some(reply) =
            dns_proxy::ipv6_disabled_aaaa_udp_reply(context, &udp_packet, dns_outbound.is_some())
        {
            DnsUdpAction::Reply(reply)
        } else if dns_outbound.is_none()
            && matches!(context.dns_mode, TunDnsMode::FakeIp(_))
            && udp_packet.target.port == 53
            && dns_proxy::real_question(context, &udp_packet.payload).is_some()
        {
            DnsUdpAction::Proxy(None)
        } else {
            dns_proxy::udp_action(&context.dns_mode, &udp_packet, dns_outbound)
        };
        match action {
            DnsUdpAction::Drop => {
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
            DnsUdpAction::Reply(reply) => {
                return match tun.push_outbound(reply).await {
                    Err(TunError::QueueClosed) => TunPacketOutcome::QueueClosed,
                    Ok(()) | Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {
                        TunPacketOutcome::Continue {
                            tcp_stack_dirty: false,
                        }
                    }
                };
            }
            DnsUdpAction::Proxy(plan) => {
                let Some((dns_permit, global_permit)) = try_acquire_dns_udp_task_permits(
                    &context.dns_udp_task_permits,
                    &context.udp_task_permits,
                ) else {
                    flow_budget_state.record_udp_budget_drop();
                    if let Some(reply) =
                        dns_proxy::dns_error_reply_packet(&udp_packet, DNS_RCODE_SERVFAIL)
                    {
                        let _ = tun.push_outbound(reply).await;
                    }
                    return TunPacketOutcome::Continue {
                        tcp_stack_dirty: false,
                    };
                };
                udp_tasks.spawn(dns_proxy::bridge_udp_query(
                    plan,
                    udp_packet.detached(),
                    context.clone(),
                    shutdown,
                    global_permit,
                    dns_permit,
                ));
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
            DnsUdpAction::Outbound { outbound, decision } => {
                let Some((_, client_target)) = dns_selection else {
                    return TunPacketOutcome::Continue {
                        tcp_stack_dirty: false,
                    };
                };
                let Some((dns_permit, global_permit)) = try_acquire_dns_udp_task_permits(
                    &context.dns_udp_task_permits,
                    &context.udp_task_permits,
                ) else {
                    flow_budget_state.record_udp_budget_drop();
                    if let Some(reply) =
                        dns_proxy::dns_error_reply_packet(&udp_packet, DNS_RCODE_SERVFAIL)
                    {
                        let _ = tun.push_outbound(reply).await;
                    }
                    return TunPacketOutcome::Continue {
                        tcp_stack_dirty: false,
                    };
                };
                udp_tasks.spawn(dns_proxy::bridge_dns_outbound_udp_query(
                    outbound,
                    decision,
                    client_target,
                    udp_packet.detached(),
                    context.clone(),
                    shutdown,
                    global_permit,
                    dns_permit,
                ));
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
            DnsUdpAction::Pass => {}
        }
        let admission_key = UdpFlowKey::new(udp_packet.client, udp_packet.target);
        handle_udp_packet(
            udp_packet,
            packet,
            udp_flows,
            flow_budget_state,
            context,
            shutdown,
            udp_tasks,
        );
        if let Some(state) = udp_admission.as_mut() {
            state.bind(admission_key, udp_flows);
        }
        return TunPacketOutcome::Continue {
            tcp_stack_dirty: false,
        };
    }
    if let Some(endpoint) = tcp_syn_destination(&packet) {
        admit_tcp_listener(sockets, tcp_listeners, tcp_flows.len(), endpoint, context);
        device.push_inbound(packet);
        iface.poll(Instant::now(), device, sockets);
        open_ready_tcp_flows(
            sockets,
            tcp_listeners,
            tcp_flows,
            context,
            shutdown,
            bridge_tasks,
        );
        // If smoltcp did not consume the SYN into the listener (for example,
        // a retransmitted SYN matched an existing 4-tuple or the segment was
        // invalid), immediately reclaim the unconsumed listener so it cannot
        // pin its receive buffer or flow-table slot.
        if let Some(listener) = tcp_listeners.get(&endpoint) {
            if sockets.get::<tcp::Socket>(listener.handle).is_listening() {
                if let Some(listener) = tcp_listeners.remove(&endpoint) {
                    sockets.remove(listener.handle);
                }
            }
        }
        return TunPacketOutcome::Continue {
            tcp_stack_dirty: true,
        };
    }
    device.push_inbound(packet);
    TunPacketOutcome::Continue {
        tcp_stack_dirty: true,
    }
}

fn is_non_routable_tun_packet(packet: &[u8]) -> bool {
    const IGMP_PROTOCOL: u8 = 2;
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            if packet[9] == IGMP_PROTOCOL {
                return true;
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            src.is_multicast()
                || src.is_broadcast()
                || src.is_unspecified()
                || dst.is_multicast()
                || dst.is_broadcast()
                || dst.octets()[0] == 0
                || dst.is_link_local()
        }
        Some(6) if packet.len() >= 40 => {
            let Ok(src_bytes): Result<[u8; 16], _> = packet[8..24].try_into() else {
                return true;
            };
            let Ok(dst_bytes): Result<[u8; 16], _> = packet[24..40].try_into() else {
                return true;
            };
            let src = Ipv6Addr::from(src_bytes);
            let dst = Ipv6Addr::from(dst_bytes);
            src.is_multicast()
                || src.is_unspecified()
                || dst.is_multicast()
                || (dst.segments()[0] & 0xffc0) == 0xfe80
                || dst.is_unspecified()
        }
        _ => true,
    }
}

fn valid_tun_ip_packet(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return false;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len {
                return false;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            total_len >= header_len
                && packet.len() >= total_len
                && internet_checksum(&packet[..header_len]) == 0
        }
        Some(6) => {
            if packet.len() < 40 {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            packet.len() >= 40 + payload_len
        }
        _ => false,
    }
}

#[derive(Clone)]
struct TunRuntimeContext {
    inbound_tag: Option<String>,
    sniffing: Option<InboundSniffingConfig>,
    inbound_policy: EffectivePolicy,
    config: Arc<CoreConfig>,
    outbound_router: Arc<OutboundRouter>,
    dns_resolver: Arc<dyn DnsResolver>,
    dns_bootstrap_resolver: Option<Arc<dyn DnsResolver>>,
    dns_outbound_runtime: Arc<crate::dns_outbound_runtime::DnsOutboundRuntime>,
    dns_query_transport: Option<Arc<dyn DnsQueryTransport>>,
    dns_tls_connector: Result<Arc<TlsConnector>, Arc<str>>,
    transport_dialer: Arc<TransportDialer>,
    connection_registry: Arc<ConnectionRegistry>,
    stack_tx: mpsc::Sender<StackEvent>,
    bulk_data_tx: mpsc::Sender<StackEvent>,
    tcp_download_serial: Arc<tokio::sync::Mutex<()>>,
    tun: Arc<TunEndpoint>,
    tun_runtime_options: TunRuntimeOptions,
    tun_admission: Option<TunAdmissionPolicy>,
    tun_router: Option<Arc<dyn crate::TunFlowRouter>>,
    runtime_policy: TunRuntimePolicy,
    tcp_pending_open_permits: Arc<Semaphore>,
    dns_tcp_flow_permits: Arc<Semaphore>,
    dns_tcp_connection_pool: Arc<dns_proxy::DnsTcpConnectionPool>,
    tcp_flow_generation: Arc<AtomicU64>,
    udp_task_permits: Arc<Semaphore>,
    dns_udp_task_permits: Arc<Semaphore>,
    dns_mode: TunDnsMode,
    runtime_logger: RuntimeLogger,
}

fn dns_udp_task_limit(global_udp_task_limit: usize) -> usize {
    if global_udp_task_limit == 0 {
        return 0;
    }
    (global_udp_task_limit / 4).clamp(1, MAX_DNS_UDP_TASKS)
}

/// The size of `udp_task_permits`: a full flow table and every DNS query task
/// at once. Each flow in the table holds a permit and hands it over on
/// eviction, so a pool of the flow limit alone stays empty while the table is
/// full and no DNS query gets a permit; and a DNS task that borrowed from
/// such a pool takes the permit of a flow the table still has room for.
fn udp_task_pool_size(udp_flow_limit: usize) -> usize {
    udp_flow_limit.saturating_add(dns_udp_task_limit(udp_flow_limit))
}

/// The two permits a DNS query task holds: one of its own pool, which bounds
/// the queries, and one of the pool it shares with the UDP flows.
fn try_acquire_dns_udp_task_permits(
    dns_permits: &Arc<Semaphore>,
    task_permits: &Arc<Semaphore>,
) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    let dns_permit = Arc::clone(dns_permits).try_acquire_owned().ok()?;
    let task_permit = Arc::clone(task_permits).try_acquire_owned().ok()?;
    Some((dns_permit, task_permit))
}

fn dns_tcp_flow_limit(global_tcp_flow_limit: usize) -> usize {
    if global_tcp_flow_limit == 0 {
        return 0;
    }
    (global_tcp_flow_limit / 8).clamp(1, MAX_DNS_TCP_FLOWS)
}

impl TunRuntimeContext {
    /// Sends priority DNS-over-TCP response frames on the control/UDP/DNS
    /// channel so DNS replies are never stalled behind bulk TCP downloads.
    /// Direct UDP reply fast-lane: builds the IP/UDP datagram and pushes it
    /// straight to `TunEndpoint` without waiting behind bulk TCP ticks in
    /// `serve_tun_endpoint`. Preserves best-effort UDP semantics on `QueueFull`
    /// and returns `false` only when the TUN endpoint has closed.
    pub(super) async fn send_udp_reply_direct(
        &self,
        source: IpEndpoint,
        client: IpEndpoint,
        payload: &[u8],
    ) -> bool {
        let Some(packet) = build_udp_packet(source, client, payload) else {
            return true;
        };
        match self.tun.push_outbound(packet).await {
            Ok(()) => true,
            Err(TunError::QueueFull) => {
                self.tun.record_tun_fd_outbound_drops(1);
                true
            }
            Err(TunError::PacketTooLarge { .. }) => true,
            Err(TunError::QueueClosed) => false,
        }
    }

    /// Sends TCP download data over the priority control channel (used by DNS-over-TCP)
    async fn send_remote_data(
        &self,
        handle: SocketHandle,
        generation: u64,
        data: Bytes,
    ) -> Result<(), ()> {
        send_remote_data(
            &self.stack_tx,
            &self.tcp_download_serial,
            handle,
            generation,
            data,
        )
        .await
    }

    /// Sends bulk TCP stream download chunks on the dedicated `bulk_data_tx`
    /// channel, keeping `stack_tx` clear for TCP lifecycle, UDP, and DNS events.
    async fn send_bulk_remote_data(
        &self,
        handle: SocketHandle,
        generation: u64,
        data: Bytes,
    ) -> Result<(), ()> {
        send_remote_data(
            &self.bulk_data_tx,
            &self.tcp_download_serial,
            handle,
            generation,
            data,
        )
        .await
    }

    fn bootstrap_dns_resolver(&self) -> &dyn DnsResolver {
        self.dns_bootstrap_resolver
            .as_deref()
            .unwrap_or(self.dns_resolver.as_ref())
    }

    fn target_from_endpoint(
        &self,
        endpoint: IpEndpoint,
        network: RoutingNetwork,
    ) -> Option<Target> {
        self.restored_target_from_endpoint(endpoint, network)
            .map(|restored| restored.target)
    }

    fn restored_target_from_endpoint(
        &self,
        endpoint: IpEndpoint,
        network: RoutingNetwork,
    ) -> Option<RestoredClientTarget> {
        let target = target_from_endpoint_with_network(endpoint, network)?;
        Some(self.dns_outbound_runtime.restore_client_target(&target))
    }

    /// The route of an app's flow: the TUN inbound and the app's address.
    fn app_route(&self, client: Option<SocketAddr>) -> xray_config::RouteContext<'_> {
        xray_config::RouteContext {
            source: client,
            ..xray_config::RouteContext::inbound(self.inbound_tag.as_deref())
        }
    }

    fn selected_dns_outbound(
        &self,
        endpoint: IpEndpoint,
        network: RoutingNetwork,
        client: Option<SocketAddr>,
    ) -> Result<Option<(DnsOutbound, Target)>, crate::CoreError> {
        let Some(target) = self.target_from_endpoint(endpoint, network) else {
            return Ok(None);
        };
        self.outbound_router
            .select_dns_outbound_for_route(&self.app_route(client), &target)
            .map(|outbound| outbound.map(|outbound| (outbound, target)))
    }

    async fn selected_dns_outbound_with_resolver(
        &self,
        endpoint: IpEndpoint,
        network: RoutingNetwork,
        client: Option<SocketAddr>,
    ) -> Result<Option<(DnsOutbound, Target)>, crate::CoreError> {
        let Some(target) = self.target_from_endpoint(endpoint, network) else {
            return Ok(None);
        };
        self.outbound_router
            .select_dns_outbound_for_route_with_resolver(
                &self.app_route(client),
                &target,
                &target,
                self.dns_resolver.as_ref(),
            )
            .await
            .map(|outbound| outbound.map(|outbound| (outbound, target)))
    }
}

#[derive(Debug)]
struct TcpFlow {
    generation: u64,
    to_remote: Option<mpsc::Sender<StackToRemoteData>>,
    task: Option<AbortHandle>,
    remote_open: bool,
    upload_queue_packets: Option<usize>,
    /// Bytes read from smoltcp whose upload reservation is still live.
    upload_pending: Arc<AtomicUsize>,
    upload_max_bytes: usize,
    pending_remote: VecDeque<Bytes>,
    pending_remote_bytes: usize,
    has_deferred_remote_data: bool,
    pending_remote_delivery: Option<DownloadDelivery>,
    remote_closed: bool,
    remote_aborted: bool,
    /// The housekeeping turn that first found this flow's send buffer idle
    /// since the remote last had data for it.
    send_buffer_idle_since: Option<TokioInstant>,
    /// The housekeeping turn that first found this flow's expanded receive
    /// window idle since the client last sent upload data.
    recv_buffer_idle_since: Option<TokioInstant>,
    /// Cumulative bytes transferred remote -> TUN socket (downloads).
    tx_bytes: u64,
    /// Cumulative bytes transferred TUN socket -> remote (uploads).
    rx_bytes: u64,
    /// Extra bytes above base `tcp_buffer_size` currently reserved from the
    /// global hot-buffer budget for this flow's `send_buffer`.
    hot_send_extra: usize,
    /// Extra bytes above base `tcp_buffer_size` currently reserved from the
    /// global hot-buffer budget for this flow's `recv_buffer`.
    hot_recv_extra: usize,
    /// Active receive-window limit applied to this socket (0 until expanded
    /// beyond the pre-open / compact idle window).
    recv_window_limit: usize,
}

impl TcpFlow {
    /// Bytes this flow may still read from smoltcp toward its outbound.
    fn upload_room(&self) -> usize {
        self.upload_max_bytes
            .saturating_sub(self.upload_pending.load(Ordering::SeqCst))
    }

    fn upload_queue_full(&self) -> bool {
        self.to_remote.as_ref().is_some_and(|sender| {
            self.upload_queue_packets.is_some_and(|limit| {
                !sender.is_closed() && sender.max_capacity() - sender.capacity() >= limit
            })
        })
    }
}

impl Drop for TcpFlow {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

struct TcpListenerState {
    handle: SocketHandle,
    created_at: TokioInstant,
}

#[derive(Clone)]
enum TcpBridgeDestination {
    Standard {
        /// The target dialed, and what it was before fake-IP restoration.
        restored: RestoredClientTarget,
        /// The sniffed domain routing sees in place of the dialed target,
        /// when `routeOnly` keeps an IP address dialed.
        route_target: Option<Target>,
    },
    DnsProxy {
        client_target: Target,
        plan: Arc<dns_proxy::DnsProxyPlan>,
    },
    DnsOutbound {
        client_target: Target,
        outbound: DnsOutbound,
    },
}

enum ReadyTcpFlow {
    Bridge(TcpBridgeDestination),
    FakeDns(Arc<Mutex<FakeIpMapper>>),
    Reject(&'static str),
    Closed,
}

enum AdmittedTcpFlow {
    Bridge {
        destination: TcpBridgeDestination,
        permits: TcpBridgePermits,
    },
    FakeDns {
        mapper: Arc<Mutex<FakeIpMapper>>,
        permit: OwnedSemaphorePermit,
    },
}

struct TcpBridgePermits {
    pending_open: OwnedSemaphorePermit,
    dns_flow: Option<OwnedSemaphorePermit>,
}

struct TcpDialCandidate {
    target: Target,
    /// What routing sees, when it is not `target`.
    route_target: Option<Target>,
    dns_upstream: Option<dns_proxy::DnsProxyUpstream>,
}

impl TcpBridgeDestination {
    fn standard(restored: RestoredClientTarget) -> Self {
        Self::Standard {
            restored,
            route_target: None,
        }
    }

    fn client_target(&self) -> &Target {
        match self {
            Self::Standard { restored, .. } => &restored.target,
            Self::DnsProxy {
                client_target: target,
                ..
            }
            | Self::DnsOutbound {
                client_target: target,
                ..
            } => target,
        }
    }

    fn dial_candidates(&self) -> Vec<TcpDialCandidate> {
        match self {
            Self::Standard {
                restored,
                route_target,
            } => vec![TcpDialCandidate {
                target: restored.target.clone(),
                route_target: route_target.clone(),
                dns_upstream: None,
            }],
            Self::DnsProxy { plan, .. } => plan
                .upstreams()
                .iter()
                .map(|upstream| TcpDialCandidate {
                    target: upstream.target(RoutingNetwork::Tcp),
                    route_target: None,
                    dns_upstream: Some(upstream.clone()),
                })
                .collect(),
            Self::DnsOutbound { .. } => Vec::new(),
        }
    }

    fn is_dns_proxy(&self) -> bool {
        matches!(self, Self::DnsProxy { .. } | Self::DnsOutbound { .. })
    }
}

struct TcpBridgeCloseGuard {
    handle: SocketHandle,
    generation: u64,
    stack_tx: mpsc::Sender<StackEvent>,
    armed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TcpBridgeTermination {
    Graceful,
    HostClosed,
}

impl TcpBridgeCloseGuard {
    fn new(handle: SocketHandle, generation: u64, stack_tx: mpsc::Sender<StackEvent>) -> Self {
        Self {
            handle,
            generation,
            stack_tx,
            armed: true,
        }
    }

    async fn close(&mut self) {
        if !self.armed {
            return;
        }
        let _ = self
            .stack_tx
            .send(StackEvent::RemoteClosed {
                handle: self.handle,
                generation: self.generation,
            })
            .await;
        self.armed = false;
    }

    async fn abort(&mut self) {
        if !self.armed {
            return;
        }
        let _ = self
            .stack_tx
            .send(StackEvent::RemoteAborted {
                handle: self.handle,
                generation: self.generation,
            })
            .await;
        self.armed = false;
    }
}

impl Drop for TcpBridgeCloseGuard {
    fn drop(&mut self) {
        if self.armed {
            let event = StackEvent::RemoteAborted {
                handle: self.handle,
                generation: self.generation,
            };
            match self.stack_tx.try_send(event) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                Err(mpsc::error::TrySendError::Full(event)) => {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let tx = self.stack_tx.clone();
                        handle.spawn(async move {
                            let _ = tx.send(event).await;
                        });
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct UdpFlow {
    to_remote: mpsc::Sender<QueuedDatagram>,
    /// The payload bytes waiting in `to_remote`.
    queued: Arc<QueuedBytes>,
    generation: u64,
    last_used_sequence: u64,
    task: Option<AbortHandle>,
    /// One of `udp_task_permits`, held for as long as the flow is in the
    /// table: removing the flow frees its capacity at once, and an eviction
    /// hands it to the flow that takes the place. Only a flow that a test
    /// puts into the table by hand has none.
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    client: EndpointKey,
    target: EndpointKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EndpointKey {
    addr: IpAddr,
    port: u16,
}

impl UdpFlowKey {
    fn new(client: IpEndpoint, target: IpEndpoint) -> Self {
        Self {
            client: EndpointKey::from_endpoint(client),
            target: EndpointKey::from_endpoint(target),
        }
    }
}

impl EndpointKey {
    fn from_endpoint(endpoint: IpEndpoint) -> Self {
        Self {
            addr: match endpoint.addr {
                IpAddress::Ipv4(ip) => IpAddr::V4(ip),
                IpAddress::Ipv6(ip) => IpAddr::V6(ip),
            },
            port: endpoint.port,
        }
    }

    fn into_endpoint(self) -> IpEndpoint {
        IpEndpoint::new(IpAddress::from(self.addr), self.port)
    }

    fn socket_addr(self) -> SocketAddr {
        SocketAddr::new(self.addr, self.port)
    }
}

fn endpoint_socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    EndpointKey::from_endpoint(endpoint).socket_addr()
}

#[derive(Debug)]
struct UdpTunPacket {
    client: IpEndpoint,
    target: IpEndpoint,
    payload: Bytes,
}

impl UdpTunPacket {
    /// The packet with a payload of its own. A packet read from a TUN
    /// descriptor shares one read buffer with the packets around it (64 KiB
    /// on Darwin and Linux), and a payload kept past the packet's turn would
    /// keep all of it alive.
    fn detached(self) -> Self {
        Self {
            payload: Bytes::copy_from_slice(&self.payload),
            ..self
        }
    }
}

#[derive(Debug)]
enum StackEvent {
    RemoteOpened {
        handle: SocketHandle,
        generation: u64,
        upload_queue_packets: Option<usize>,
    },
    RemoteData {
        handle: SocketHandle,
        generation: u64,
        data: Bytes,
        delivery: DownloadDelivery,
    },
    RemoteClosed {
        handle: SocketHandle,
        generation: u64,
    },
    RemoteAborted {
        handle: SocketHandle,
        generation: u64,
    },
    UdpDatagram {
        client: IpEndpoint,
        source: IpEndpoint,
        payload: Bytes,
    },
    UdpClosed {
        key: UdpFlowKey,
        generation: u64,
    },
}

fn open_ready_tcp_flows(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    bridge_tasks: &mut JoinSet<()>,
) {
    if listeners.is_empty() {
        return;
    }
    let ready = listeners
        .iter()
        .filter_map(|(endpoint, listener)| {
            let socket = sockets.get::<tcp::Socket>(listener.handle);
            if socket.is_listening() || flows.contains_key(&listener.handle) {
                return None;
            }
            let Some(local_endpoint) = socket.local_endpoint() else {
                return Some((*endpoint, ReadyTcpFlow::Closed));
            };
            let client = socket.remote_endpoint().map(endpoint_socket_addr);
            let dns_selection =
                context.selected_dns_outbound(local_endpoint, RoutingNetwork::Tcp, client);
            let ready = match dns_selection {
                Err(_) => ReadyTcpFlow::Reject("TUN DNS outbound selection failed"),
                Ok(dns_selection) => {
                    let dns_outbound = dns_selection.as_ref().map(|(outbound, _)| outbound.clone());
                    match dns_proxy::tcp_action(&context.dns_mode, local_endpoint, dns_outbound) {
                        DnsTcpAction::Pass => context
                            .restored_target_from_endpoint(local_endpoint, RoutingNetwork::Tcp)
                            .map(TcpBridgeDestination::standard)
                            .map(ReadyTcpFlow::Bridge)
                            .unwrap_or(ReadyTcpFlow::Reject(
                                "TUN TCP target mapping is unavailable",
                            )),
                        DnsTcpAction::Proxy(plan) => {
                            match target_from_endpoint_with_network(
                                local_endpoint,
                                RoutingNetwork::Tcp,
                            ) {
                                Some(client_target) => {
                                    ReadyTcpFlow::Bridge(TcpBridgeDestination::DnsProxy {
                                        client_target,
                                        plan,
                                    })
                                }
                                None => ReadyTcpFlow::Reject("TUN DNS TCP target is invalid"),
                            }
                        }
                        DnsTcpAction::Outbound(outbound) => {
                            match dns_selection.map(|(_, target)| target) {
                                Some(client_target) => {
                                    ReadyTcpFlow::Bridge(TcpBridgeDestination::DnsOutbound {
                                        client_target,
                                        outbound,
                                    })
                                }
                                None => ReadyTcpFlow::Reject("TUN DNS TCP target is invalid"),
                            }
                        }
                        DnsTcpAction::FakeIp(mapper) => ReadyTcpFlow::FakeDns(mapper),
                        DnsTcpAction::Reject => {
                            ReadyTcpFlow::Reject("TUN DNS TCP proxy is unavailable")
                        }
                    }
                }
            };
            Some((*endpoint, ready))
        })
        .collect::<Vec<_>>();

    for (endpoint, ready) in ready {
        let Some(listener) = listeners.remove(&endpoint) else {
            continue;
        };
        let handle = listener.handle;
        let generation = context.tcp_flow_generation.fetch_add(1, Ordering::Relaxed);
        let admitted = match ready {
            ReadyTcpFlow::Bridge(destination) => {
                let dns_flow_permit = if destination.is_dns_proxy() {
                    match Arc::clone(&context.dns_tcp_flow_permits).try_acquire_owned() {
                        Ok(permit) => Some(permit),
                        Err(_) => {
                            record_tcp_admission_rejection(
                                context,
                                endpoint,
                                "TUN DNS TCP flow limit reached",
                            );
                            insert_aborted_tcp_flow(handle, generation, flows);
                            continue;
                        }
                    }
                } else {
                    None
                };
                let pending_open_permit =
                    match Arc::clone(&context.tcp_pending_open_permits).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            record_tcp_admission_rejection(
                                context,
                                endpoint,
                                "TUN TCP pending-open limit reached",
                            );
                            insert_aborted_tcp_flow(handle, generation, flows);
                            continue;
                        }
                    };
                AdmittedTcpFlow::Bridge {
                    destination,
                    permits: TcpBridgePermits {
                        pending_open: pending_open_permit,
                        dns_flow: dns_flow_permit,
                    },
                }
            }
            ReadyTcpFlow::FakeDns(mapper) => {
                let permit = match Arc::clone(&context.dns_tcp_flow_permits).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        record_tcp_admission_rejection(
                            context,
                            endpoint,
                            "TUN fake DNS TCP flow limit reached",
                        );
                        insert_aborted_tcp_flow(handle, generation, flows);
                        continue;
                    }
                };
                AdmittedTcpFlow::FakeDns { mapper, permit }
            }
            ReadyTcpFlow::Reject(reason) => {
                record_tcp_endpoint_rejection(context, endpoint, reason);
                insert_aborted_tcp_flow(handle, generation, flows);
                continue;
            }
            ReadyTcpFlow::Closed => {
                sockets.remove(handle);
                continue;
            }
        };
        let (to_remote, from_stack) =
            mpsc::channel(context.runtime_policy.tcp_upload.channel_depth);
        // Clones within this flow (including parallel DNS lookups) share the
        // serial gate; unrelated TCP flows must never share it.
        let context = TunRuntimeContext {
            tcp_download_serial: Arc::new(tokio::sync::Mutex::new(())),
            ..context.clone()
        };
        flows.insert(
            handle,
            TcpFlow {
                generation,
                to_remote: Some(to_remote),
                task: None,
                remote_open: false,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: context.runtime_policy.tcp_upload.max_flow_bytes,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        let raw_tuple = context.tun_admission.as_ref().and_then(|_| {
            sockets
                .get::<tcp::Socket>(handle)
                .remote_endpoint()
                .map(|source| admission::raw_flow(generation, TCP_PROTOCOL, source, endpoint))
        });
        let task = match admitted {
            AdmittedTcpFlow::Bridge {
                destination,
                permits,
            } => match destination {
                TcpBridgeDestination::DnsProxy {
                    client_target,
                    plan,
                } => {
                    let TcpBridgePermits {
                        pending_open,
                        dns_flow,
                    } = permits;
                    spawn_admitted_tcp_bridge(
                        bridge_tasks,
                        &context,
                        raw_tuple,
                        shutdown.clone(),
                        handle,
                        generation,
                        dns_proxy::bridge_raw_dns_tcp_flow(
                            handle,
                            generation,
                            client_target,
                            plan,
                            context.clone(),
                            from_stack,
                            shutdown.clone(),
                            pending_open,
                            dns_flow,
                        ),
                    )
                }
                TcpBridgeDestination::DnsOutbound {
                    client_target,
                    outbound,
                } => {
                    let TcpBridgePermits {
                        pending_open,
                        dns_flow,
                    } = permits;
                    spawn_admitted_tcp_bridge(
                        bridge_tasks,
                        &context,
                        raw_tuple,
                        shutdown.clone(),
                        handle,
                        generation,
                        dns_proxy::bridge_dns_outbound_tcp_flow(
                            handle,
                            generation,
                            client_target,
                            outbound,
                            context.clone(),
                            from_stack,
                            shutdown.clone(),
                            Some(pending_open),
                            dns_flow,
                            false,
                            VecDeque::new(),
                        ),
                    )
                }
                destination => {
                    let client = sockets
                        .get::<tcp::Socket>(handle)
                        .remote_endpoint()
                        .map(endpoint_socket_addr);
                    spawn_admitted_tcp_bridge(
                        bridge_tasks,
                        &context,
                        raw_tuple,
                        shutdown.clone(),
                        handle,
                        generation,
                        bridge_tcp_flow(
                            handle,
                            generation,
                            destination,
                            context.clone(),
                            from_stack,
                            shutdown.clone(),
                            permits,
                            client,
                            endpoint_socket_addr(endpoint),
                        ),
                    )
                }
            },
            AdmittedTcpFlow::FakeDns { mapper, permit } => spawn_admitted_tcp_bridge(
                bridge_tasks,
                &context,
                raw_tuple,
                shutdown.clone(),
                handle,
                generation,
                dns_proxy::bridge_fake_ip_tcp_flow(
                    handle,
                    generation,
                    mapper,
                    context.clone(),
                    from_stack,
                    shutdown.clone(),
                    permit,
                ),
            ),
        };
        if let Some(flow) = flows.get_mut(&handle) {
            flow.task = Some(task);
        } else {
            task.abort();
        }
    }
}

// Keep the original concrete bridge future on the disabled path. Combining
// all DNS/standard bridge futures into one async match would enlarge every TCP
// task to the largest DNS variant, even when no admission callback is installed.
fn spawn_admitted_tcp_bridge<F>(
    tasks: &mut JoinSet<()>,
    context: &TunRuntimeContext,
    flow: Option<crate::TunFlow>,
    shutdown: watch::Receiver<bool>,
    handle: SocketHandle,
    generation: u64,
    bridge: F,
) -> AbortHandle
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(policy) = context.tun_admission.clone() else {
        return tasks.spawn(bridge);
    };
    let stack_tx = context.stack_tx.clone();
    tasks.spawn(async move {
        let mut guard = TcpBridgeCloseGuard::new(handle, generation, stack_tx);
        let allowed = match flow {
            Some(flow) => policy.admit(flow, shutdown).await,
            None => false,
        };
        if !allowed {
            guard.abort().await;
            return;
        }
        guard.armed = false;
        bridge.await;
    })
}

fn insert_aborted_tcp_flow(
    handle: SocketHandle,
    generation: u64,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
) {
    let (to_remote, from_stack) = mpsc::channel(1);
    drop(from_stack);
    flows.insert(
        handle,
        TcpFlow {
            generation,
            to_remote: Some(to_remote),
            task: None,
            remote_open: false,
            upload_queue_packets: None,
            upload_pending: Arc::default(),
            upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
            pending_remote: VecDeque::new(),
            pending_remote_bytes: 0,
            has_deferred_remote_data: false,
            pending_remote_delivery: None,
            remote_closed: false,
            remote_aborted: true,
            send_buffer_idle_since: None,
            recv_buffer_idle_since: None,
            tx_bytes: 0,
            rx_bytes: 0,
            hot_send_extra: 0,
            hot_recv_extra: 0,
            recv_window_limit: 0,
        },
    );
}

fn target_from_endpoint_with_network(
    endpoint: IpEndpoint,
    network: RoutingNetwork,
) -> Option<Target> {
    let ip = match endpoint.addr {
        IpAddress::Ipv4(ip) => IpAddr::V4(ip),
        IpAddress::Ipv6(ip) => IpAddr::V6(ip),
    };
    Some(Target::new(
        RoutingTargetAddr::Ip(ip),
        endpoint.port,
        network,
    ))
}

fn normalize_dns_domain(domain: &str) -> Option<String> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}

fn parse_dns_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    if question_count != 1 {
        return None;
    }

    let mut offset = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(offset)?);
        offset += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let label_end = offset.checked_add(len)?;
        let label = std::str::from_utf8(packet.get(offset..label_end)?).ok()?;
        labels.push(label.to_owned());
        offset = label_end;
    }

    let qtype = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
    let qclass = u16::from_be_bytes([*packet.get(offset + 2)?, *packet.get(offset + 3)?]);
    let joined = labels.join(".");
    let domain = if joined.is_empty() {
        ".".to_owned()
    } else {
        normalize_dns_domain(&joined)?
    };

    Some(DnsQuestion {
        domain,
        question_end: offset + 4,
        qtype,
        qclass,
    })
}

fn build_dns_response(
    query: &[u8],
    question: &DnsQuestion,
    answer: Option<IpAddr>,
    ttl: u32,
    rcode: u16,
) -> Bytes {
    let has_answer =
        rcode == DNS_RCODE_NOERROR && answer.is_some() && question.qclass == DNS_CLASS_IN;
    let request_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = 0x8000 | (request_flags & 0x0100) | 0x0080 | (rcode & 0x000f);
    let mut response = Vec::with_capacity(question.question_end + 28);
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&response_flags.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&(has_answer as u16).to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..question.question_end]);

    if let Some(ip) = answer.filter(|_| has_answer) {
        response.extend_from_slice(&[0xc0, 0x0c]);
        match ip {
            IpAddr::V4(v4) => {
                response.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
                response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                response.extend_from_slice(&ttl.to_be_bytes());
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                response.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
                response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                response.extend_from_slice(&ttl.to_be_bytes());
                response.extend_from_slice(&16_u16.to_be_bytes());
                response.extend_from_slice(&v6.octets());
            }
        }
    }

    Bytes::from(response)
}

#[cfg(test)]
fn drain_stack_events(
    stack_rx: &mut mpsc::Receiver<StackEvent>,
    delayed_stack_events: &mut VecDeque<StackEvent>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
    tun: Option<&TunEndpoint>,
) -> bool {
    let (_unused_bulk_tx, mut empty_bulk_rx) = mpsc::channel(1);
    drain_split_stack_events(
        stack_rx,
        &mut empty_bulk_rx,
        delayed_stack_events,
        tcp_flows,
        flow_budget_state,
        udp_flows,
        device,
        tun,
    )
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors split event drain state"
)]
fn drain_split_stack_events(
    control_rx: &mut mpsc::Receiver<StackEvent>,
    bulk_data_rx: &mut mpsc::Receiver<StackEvent>,
    delayed_stack_events: &mut VecDeque<StackEvent>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
    tun: Option<&TunEndpoint>,
) -> bool {
    drain_split_stack_events_with_budget(
        control_rx,
        bulk_data_rx,
        delayed_stack_events,
        tcp_flows,
        flow_budget_state,
        udp_flows,
        device,
        tun,
        STACK_BULK_DATA_DRAIN_PER_TICK,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "split event drain operates on control, bulk, and stack state together"
)]
fn drain_split_stack_events_with_budget(
    control_rx: &mut mpsc::Receiver<StackEvent>,
    bulk_data_rx: &mut mpsc::Receiver<StackEvent>,
    delayed_stack_events: &mut VecDeque<StackEvent>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
    tun: Option<&TunEndpoint>,
    bulk_limit: usize,
) -> bool {
    let mut tcp_stack_dirty = false;

    // 1. Always service priority control/UDP/DNS events first, bounded per tick
    //    so heavy UDP/control load can never starve bulk downloads below.
    for _ in 0..STACK_CONTROL_DRAIN_PER_TICK {
        let Ok(event) = control_rx.try_recv() else {
            break;
        };
        tcp_stack_dirty |= apply_or_delay_stack_event(
            event,
            delayed_stack_events,
            tcp_flows,
            flow_budget_state,
            udp_flows,
            device,
            tun,
        );
    }

    // 2. Retry each deferred bulk event once. A blocked flow goes to the back
    //    instead of preventing delivery to every other flow.
    for _ in 0..delayed_stack_events.len() {
        let event = delayed_stack_events.pop_front().expect("deferred event");
        tcp_stack_dirty |= apply_or_delay_stack_event(
            event,
            delayed_stack_events,
            tcp_flows,
            flow_budget_state,
            udp_flows,
            device,
            tun,
        );
    }

    // 3. Drain a bounded burst of bulk TCP `RemoteData` chunks so bulk streams
    //    make steady progress every tick without blocking priority events.
    for _ in 0..bulk_limit {
        let Ok(event) = bulk_data_rx.try_recv() else {
            break;
        };
        tcp_stack_dirty |= apply_or_delay_stack_event(
            event,
            delayed_stack_events,
            tcp_flows,
            flow_budget_state,
            udp_flows,
            device,
            tun,
        );
    }

    tcp_stack_dirty
}

fn apply_or_delay_stack_event(
    event: StackEvent,
    delayed_stack_events: &mut VecDeque<StackEvent>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
    tun: Option<&TunEndpoint>,
) -> bool {
    let tcp_stack_dirty = !matches!(
        &event,
        StackEvent::UdpDatagram { .. } | StackEvent::UdpClosed { .. }
    );
    match try_apply_stack_event(event, tcp_flows, flow_budget_state, udp_flows, device) {
        Ok(()) => {}
        Err(event) => {
            if let Some(tun) = tun {
                tun.record_tcp_remote_to_stack_backpressure();
            }
            delayed_stack_events.push_back(event);
        }
    }
    tcp_stack_dirty
}

fn try_apply_stack_event(
    event: StackEvent,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
) -> Result<(), StackEvent> {
    match event {
        StackEvent::RemoteOpened {
            handle,
            generation,
            upload_queue_packets,
        } => {
            if let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            {
                flow.remote_open = true;
                flow.upload_queue_packets = upload_queue_packets;
            }
        }
        StackEvent::RemoteData {
            handle,
            generation,
            data,
            delivery,
        } => {
            let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            else {
                return Ok(());
            };
            if flow.remote_aborted {
                flow.has_deferred_remote_data = false;
                return Ok(());
            }
            if !flow_budget_state.can_enqueue_remote_data(flow.pending_remote_bytes, data.len()) {
                flow.has_deferred_remote_data = true;
                return Err(StackEvent::RemoteData {
                    handle,
                    generation,
                    data,
                    delivery,
                });
            }
            flow.has_deferred_remote_data = false;
            let pending_before = flow.pending_remote_bytes;
            let next_pending_bytes = pending_before.saturating_add(data.len());
            flow.pending_remote_bytes = next_pending_bytes;
            flow_budget_state.record_pending_remote_enqueue(pending_before, data.len());
            flow.pending_remote.push_back(data);
            debug_assert!(flow.pending_remote_delivery.is_none());
            flow.pending_remote_delivery = Some(delivery);
            acknowledge_remote_data_with_limit(flow, flow_budget_state.tcp_remote_prefetch_limit());
        }
        StackEvent::RemoteClosed { handle, generation } => {
            if let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            {
                flow.remote_closed = true;
            }
        }
        StackEvent::RemoteAborted { handle, generation } => {
            if let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            {
                flow.remote_aborted = true;
            }
        }
        StackEvent::UdpDatagram {
            client,
            source,
            payload,
        } => {
            if let Some(packet) = build_udp_packet(source, client, &payload) {
                device.push_priority_outbound(packet);
            }
        }
        StackEvent::UdpClosed { key, generation } => {
            remove_udp_flow_generation(udp_flows, key, generation);
        }
    }
    Ok(())
}

fn remove_udp_flow_generation(
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    key: UdpFlowKey,
    generation: u64,
) -> bool {
    if udp_flows
        .get(&key)
        .is_none_or(|flow| flow.generation != generation)
    {
        return false;
    }
    udp_flows.remove(&key);
    true
}

fn record_flow_budget_stats(
    tun: &TunEndpoint,
    flow_budget_state: &mut FlowBudgetState,
    flows: &HashMap<SocketHandle, TcpFlow>,
    active_udp_tasks: usize,
) {
    flow_budget_state.refresh_tcp_pressure_state();
    let mut max_pending_bytes = 0usize;

    for flow in flows.values() {
        if flow.pending_remote_bytes > 0 {
            max_pending_bytes = max_pending_bytes.max(flow.pending_remote_bytes);
        }
    }

    tun.record_tcp_buffer_state(TunTcpBufferState {
        remote_bytes: flow_budget_state.pending_total_bytes(),
        remote_flows: flow_budget_state.pending_flow_count(),
        remote_max_bytes: max_pending_bytes,
        upload_bytes: flow_budget_state.pending_upload_bytes(),
        upload_max_bytes: flow_budget_state.pending_upload_max_bytes(),
        total_bytes: flow_budget_state.pending_tcp_buffer_bytes(),
        per_flow_limit_bytes: flow_budget_state.per_flow_limit(),
        hard_limit_bytes: flow_budget_state.hard_total_bytes(),
        pressure_active: flow_budget_state.pressure_active(),
    });
    record_flow_counts(tun, flow_budget_state, flows.len(), active_udp_tasks);
}

fn record_flow_counts(
    tun: &TunEndpoint,
    flow_budget_state: &FlowBudgetState,
    tcp_flows: usize,
    udp_flows: usize,
) {
    tun.record_flow_budget(
        tcp_flows,
        udp_flows,
        flow_budget_state.udp_flow_limit(),
        flow_budget_state.udp_budget_drops(),
        flow_budget_state.udp_evicted_flows(),
        flow_budget_state.udp_channel_dropped_packets(),
    );
}

#[cfg(test)]
fn drain_tcp_remote_data_to_sockets(
    iface: &mut Interface,
    device: &mut PacketDevice,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) {
    drain_tcp_remote_data_to_sockets_with_quantum(
        iface,
        device,
        sockets,
        flows,
        flow_budget_state,
        TCP_REMOTE_DRAIN_MAX_PASSES_PER_TICK,
        TCP_REMOTE_DRAIN_MAX_BYTES_PER_TICK,
    );
}

fn drain_tcp_remote_data_to_sockets_with_quantum(
    iface: &mut Interface,
    device: &mut PacketDevice,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    max_passes: usize,
    max_bytes: usize,
) {
    let mut drained_bytes = 0usize;
    let mut polled_after_stall = false;

    for _ in 0..max_passes {
        let written = write_remote_data_to_sockets(sockets, flows, flow_budget_state);
        drained_bytes = drained_bytes.saturating_add(written);

        // A remote that closed before the client's handshake ACK (such as a
        // blackhole) waits like pending data: this pass ran before the stack
        // processed that ACK, so poll and retry instead of stalling an idle
        // client until its next segment.
        let has_pending_remote_data = flow_budget_state.pending_total_bytes() > 0
            || flow_budget_state.tcp_fin_waits_for_handshake;
        if written == 0 && !has_pending_remote_data {
            break;
        }
        if written == 0 && polled_after_stall {
            break;
        }

        iface.poll(Instant::now(), device, sockets);

        if drained_bytes >= max_bytes {
            break;
        }
        polled_after_stall = written == 0;
    }
}

fn write_remote_data_to_sockets(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) -> usize {
    let mut written_bytes = 0usize;
    flow_budget_state.tcp_fin_waits_for_handshake = false;

    let target_send_buffer = flow_budget_state.tcp_buffer_size();
    let prefetch_limit = flow_budget_state.tcp_remote_prefetch_limit();
    for (handle, flow) in flows {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        if flow.remote_aborted {
            socket.abort();
            continue;
        }
        if !flow.pending_remote.is_empty() {
            flow.send_buffer_idle_since = None;
            promote_tcp_send_buffer(socket, flow, flow_budget_state, target_send_buffer);
        }
        while socket.can_send() {
            let Some(front) = flow.pending_remote.front_mut() else {
                break;
            };
            let written = match socket.send_slice(front) {
                Ok(written) => written,
                Err(_) => {
                    socket.abort();
                    break;
                }
            };
            if written == 0 {
                break;
            }
            written_bytes = written_bytes.saturating_add(written);
            flow.tx_bytes = flow.tx_bytes.saturating_add(written as u64);
            let pending_before = flow.pending_remote_bytes;
            if written == front.len() {
                flow.pending_remote_bytes = flow.pending_remote_bytes.saturating_sub(front.len());
                flow_budget_state.record_pending_remote_dequeue(pending_before, front.len());
                flow.pending_remote.pop_front();
                if !flow.pending_remote.is_empty() && !socket.can_send() {
                    promote_tcp_send_buffer(socket, flow, flow_budget_state, target_send_buffer);
                }
            } else {
                *front = front.slice(written..);
                flow.pending_remote_bytes = flow.pending_remote_bytes.saturating_sub(written);
                flow_budget_state.record_pending_remote_dequeue(pending_before, written);
                promote_tcp_send_buffer(socket, flow, flow_budget_state, target_send_buffer);
                if !socket.can_send() {
                    break;
                }
            }
        }
        acknowledge_remote_data_with_limit(flow, prefetch_limit);
        if flow.remote_closed && flow.pending_remote.is_empty() && !flow.has_deferred_remote_data {
            if socket.may_send() {
                socket.close();
            } else if socket.state() == tcp::State::SynReceived {
                // smoltcp cannot send FIN while its SYN is unacknowledged.
                flow_budget_state.tcp_fin_waits_for_handshake = true;
            }
        }
    }

    written_bytes
}

#[cfg(test)]
fn acknowledge_remote_data(flow: &mut TcpFlow) {
    acknowledge_remote_data_with_limit(flow, TCP_REMOTE_PREFETCH_LIMIT);
}

fn acknowledge_remote_data_with_limit(flow: &mut TcpFlow, prefetch_limit: usize) {
    // Reserve room for the next maximum-size chunk before letting its producer
    // read again. A deferred chunk and admitted data share this per-flow bound.
    if flow.pending_remote_bytes <= prefetch_limit.saturating_sub(TCP_DOWNLOAD_CHUNK_SIZE) {
        if let Some(delivery) = flow.pending_remote_delivery.take() {
            delivery.complete();
        }
    }
}

fn read_socket_data_to_remote(
    tun: &TunEndpoint,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) {
    let rx_buffer_size =
        tcp_rx_buffer_size_for_target(tun.mtu(), flow_budget_state.tcp_buffer_size());
    flow_budget_state
        .tcp_upload
        .capacity_waiting
        .store(false, Ordering::SeqCst);
    let upload_contended = flow_budget_state.is_upload_contended();

    if flows.len() <= 1 {
        for (&handle, flow) in flows.iter_mut() {
            read_single_socket_data_to_remote(
                handle,
                flow,
                tun,
                sockets,
                flow_budget_state,
                rx_buffer_size,
                upload_contended,
            );
        }
        return;
    }

    // Service small/interactive TCP flows before bulk uploaders so low-backlog
    // interactive requests never lose global upload budget to bulk streams.
    // Reuse scratch handle vectors across ticks to avoid per-tick allocations.
    let mut interactive_handles =
        std::mem::take(&mut flow_budget_state.scratch_interactive_handles);
    let mut bulk_handles = std::mem::take(&mut flow_budget_state.scratch_bulk_handles);
    interactive_handles.clear();
    bulk_handles.clear();
    for (&handle, flow) in flows.iter() {
        if !flow.remote_open || flow.to_remote.is_none() {
            continue;
        }
        let socket = sockets.get::<tcp::Socket>(handle);
        let is_interactive = flow.upload_pending.load(Ordering::Relaxed)
            <= UPLOAD_PACER_INTERACTIVE_FLOW_BYTES
            && socket.recv_queue() <= UPLOAD_PACER_INTERACTIVE_FLOW_BYTES;
        if is_interactive {
            interactive_handles.push(handle);
        } else {
            bulk_handles.push(handle);
        }
    }

    for handle in interactive_handles.drain(..).chain(bulk_handles.drain(..)) {
        if let Some(flow) = flows.get_mut(&handle) {
            let contended = upload_contended || flow_budget_state.is_upload_contended();
            read_single_socket_data_to_remote(
                handle,
                flow,
                tun,
                sockets,
                flow_budget_state,
                rx_buffer_size,
                contended,
            );
        }
    }
    flow_budget_state.scratch_interactive_handles = interactive_handles;
    flow_budget_state.scratch_bulk_handles = bulk_handles;
}

fn read_single_socket_data_to_remote(
    handle: SocketHandle,
    flow: &mut TcpFlow,
    tun: &TunEndpoint,
    sockets: &mut SocketSet<'static>,
    flow_budget_state: &mut FlowBudgetState,
    rx_buffer_size: usize,
    upload_contended: bool,
) {
    // Until the remote stream exists, leave client data in smoltcp's fixed
    // receive window instead of growing the bridge upload queues.
    if !flow.remote_open || flow.to_remote.is_none() {
        return;
    }
    let socket = sockets.get_mut::<tcp::Socket>(handle);
    if socket.can_recv() {
        flow.recv_buffer_idle_since = None;
        promote_tcp_recv_buffer(socket, flow, flow_budget_state, rx_buffer_size);
    }
    let Some(to_remote) = flow.to_remote.as_ref() else {
        return;
    };
    let effective_rx_limit = rx_buffer_size.max(flow.recv_window_limit);
    let is_interactive = flow.upload_pending.load(Ordering::Relaxed)
        <= UPLOAD_PACER_INTERACTIVE_FLOW_BYTES
        && socket.recv_queue() <= UPLOAD_PACER_INTERACTIVE_FLOW_BYTES;
    let tick_bulk_cap =
        (upload_contended && !is_interactive).then_some(UPLOAD_PACER_CONTENDED_STACK_READ_BYTES);
    let mut tick_read_bytes = 0usize;

    while socket.can_recv() {
        if let Some(cap) = tick_bulk_cap {
            if tick_read_bytes >= cap {
                // Arm capacity wakeup so releasing the chunk we just queued
                // immediately schedules the next stack turn without stalling.
                flow_budget_state
                    .tcp_upload
                    .capacity_waiting
                    .store(true, Ordering::SeqCst);
                break;
            }
        }
        if flow.upload_queue_full() {
            flow_budget_state
                .tcp_upload
                .capacity_waiting
                .store(true, Ordering::SeqCst);
            if flow.upload_queue_full() {
                tun.record_tcp_stack_to_remote_backpressure();
                break;
            }
        }
        let tick_limit = tick_bulk_cap.map_or(effective_rx_limit, |cap| {
            cap.saturating_sub(tick_read_bytes).min(effective_rx_limit)
        });
        let mut max_read = flow_budget_state
            .available_upload_bytes()
            .min(tick_limit)
            .min(flow.upload_room());
        if max_read == 0 {
            flow_budget_state
                .tcp_upload
                .capacity_waiting
                .store(true, Ordering::SeqCst);
            // Release can race with arming the wakeup. Check again after
            // registration so already-freed capacity cannot be missed.
            max_read = flow_budget_state
                .available_upload_bytes()
                .min(tick_limit)
                .min(flow.upload_room());
        }
        if max_read == 0 {
            tun.record_tcp_stack_to_remote_backpressure();
            break;
        }
        let read_len = socket.recv_queue().min(max_read);
        if read_len == 0 {
            break;
        }
        let permit = match to_remote.try_reserve().or_else(|error| {
            if matches!(error, mpsc::error::TrySendError::Full(_)) {
                flow_budget_state
                    .tcp_upload
                    .capacity_waiting
                    .store(true, Ordering::SeqCst);
                to_remote.try_reserve()
            } else {
                Err(error)
            }
        }) {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => {
                tun.record_tcp_stack_to_remote_backpressure();
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                socket.abort();
                break;
            }
        };
        let data = if (TCP_UPLOAD_ARENA_MIN_SLICE..=TCP_UPLOAD_ARENA_SLAB_BYTES).contains(&read_len)
        {
            let arena = &mut flow_budget_state.scratch_upload_arena;
            arena.clear();
            if arena.capacity() < read_len && !arena.try_reclaim(read_len) {
                *arena = BytesMut::with_capacity(TCP_UPLOAD_ARENA_SLAB_BYTES);
            }
            arena.resize(read_len, 0);
            match socket.recv_slice(&mut arena[..read_len]) {
                Ok(n) => {
                    arena.truncate(n);
                    arena.split_to(n).freeze()
                }
                Err(_) => {
                    arena.clear();
                    socket.abort();
                    break;
                }
            }
        } else if read_len > TCP_UPLOAD_ARENA_SLAB_BYTES {
            let mut buf = vec![0u8; read_len];
            match socket.recv_slice(&mut buf) {
                Ok(n) => {
                    buf.truncate(n);
                    Bytes::from(buf)
                }
                Err(_) => {
                    socket.abort();
                    break;
                }
            }
        } else {
            match socket.recv(|data| {
                let len = data.len().min(read_len);
                (len, Bytes::copy_from_slice(&data[..len]))
            }) {
                Ok(data) => data,
                Err(_) => {
                    socket.abort();
                    break;
                }
            }
        };
        if data.is_empty() {
            break;
        }
        let Some(reservation) = flow_budget_state
            .reserve_pending_upload(data.len(), Some(Arc::clone(&flow.upload_pending)))
        else {
            tun.record_tcp_stack_to_remote_backpressure();
            socket.abort();
            break;
        };
        tick_read_bytes = tick_read_bytes.saturating_add(data.len());
        tun.record_tcp_stack_to_remote(data.len());
        permit.send(StackToRemoteData::tracked(data, reservation));
    }
    if tick_read_bytes > 0 {
        flow.recv_buffer_idle_since = None;
        flow.rx_bytes = flow.rx_bytes.saturating_add(tick_read_bytes as u64);
        if flow_budget_state.desired_hot_tcp_buffer_size(rx_buffer_size, flow.rx_bytes)
            > socket.recv_capacity()
        {
            promote_tcp_recv_buffer(socket, flow, flow_budget_state, rx_buffer_size);
        }
    }
    // may_recv remains true while bytes preceding FIN are buffered. Drop
    // the sole sender only after draining them, including under pressure;
    // the bridge then consumes the queued tail before shutting down upload.
    if !socket.may_recv()
        && matches!(
            socket.state(),
            tcp::State::CloseWait
                | tcp::State::Closing
                | tcp::State::LastAck
                | tcp::State::TimeWait
        )
    {
        flow.to_remote = None;
    }
}

fn cleanup_closed_tcp_flows(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) {
    let mut closed = std::mem::take(&mut flow_budget_state.scratch_closed_handles);
    closed.clear();
    closed.extend(
        flows
            .keys()
            .copied()
            .filter(|handle| !sockets.get::<tcp::Socket>(*handle).is_open()),
    );

    for handle in closed.drain(..) {
        if let Some(flow) = flows.remove(&handle) {
            flow_budget_state.record_pending_remote_remove_flow(flow.pending_remote_bytes);
            flow_budget_state
                .release_hot_buffer(flow.hot_send_extra.saturating_add(flow.hot_recv_extra));
        }
        sockets.remove(handle);
    }
    flow_budget_state.scratch_closed_handles = closed;
}

/// Since when a TUN TCP flow whose bridge is gone has come no closer to its
/// end.
#[derive(Debug, Clone, Copy)]
struct TcpCloseWait {
    /// A socket handle is used again, by a flow of another generation.
    generation: u64,
    state: tcp::State,
    /// The bytes of the remote the app has not acknowledged yet.
    undelivered: usize,
    since: TokioInstant,
}

impl TcpCloseWait {
    /// How long a flow may wait in `state`: see
    /// [`abort_stalled_closed_tcp_flows`].
    fn bound(state: tcp::State) -> Duration {
        match state {
            tcp::State::SynReceived => TCP_LISTEN_HANDSHAKE_TIMEOUT,
            tcp::State::FinWait2 => TUN_TCP_LINGER,
            _ => TUN_TCP_GIVE_UP,
        }
    }

    fn deadline(&self) -> TokioInstant {
        self.since + Self::bound(self.state)
    }
}

/// When the first of `waits` runs out, if any flow waits: the TUN loop has a
/// turn then, as nothing else may wake it.
fn close_wait_deadline(waits: &HashMap<SocketHandle, TcpCloseWait>) -> Option<TokioInstant> {
    waits.values().map(TcpCloseWait::deadline).min()
}

/// Aborts the sockets of the flows whose bridge is gone and that the app does
/// not let end, as well as half-open `SynReceived` sockets whose 3-way
/// handshake never completes: smoltcp has no timer for them, and each would
/// keep its buffers and its place under the flow limit indefinitely.
///
/// In SYN-RECEIVED the handshake is given `TCP_LISTEN_HANDSHAKE_TIMEOUT`.
/// In FIN-WAIT-2 everything is delivered and nothing more goes either way,
/// and the socket is given `TUN_TCP_LINGER`. Before that the app still has
/// data to read or a FIN to acknowledge, and the socket is given
/// `TUN_TCP_GIVE_UP` since it last took any of it. `waits` holds since when
/// each one waits. True when a socket was aborted and the stack has a reset
/// to send.
fn abort_stalled_closed_tcp_flows(
    sockets: &mut SocketSet<'static>,
    flows: &HashMap<SocketHandle, TcpFlow>,
    waits: &mut HashMap<SocketHandle, TcpCloseWait>,
    now: TokioInstant,
) -> bool {
    waits.retain(|handle, _| flows.contains_key(handle));
    let mut aborted = false;
    for (handle, flow) in flows {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        let state = socket.state();
        let stalled_handshake = state == tcp::State::SynReceived;
        if !stalled_handshake
            && state != tcp::State::FinWait2
            && !(flow.remote_closed && socket.is_open())
        {
            waits.remove(handle);
            continue;
        }
        let undelivered = if stalled_handshake {
            0
        } else {
            flow.pending_remote_bytes
                .saturating_add(socket.send_queue())
        };
        let wait = waits.entry(*handle).or_insert(TcpCloseWait {
            generation: flow.generation,
            state,
            undelivered,
            since: now,
        });
        if (wait.generation, wait.state, wait.undelivered) != (flow.generation, state, undelivered)
        {
            *wait = TcpCloseWait {
                generation: flow.generation,
                state,
                undelivered,
                since: now,
            };
        }
        if now >= wait.deadline() {
            socket.abort();
            waits.remove(handle);
            aborted = true;
        }
    }
    aborted
}

fn elapsed_ms_since(start: &StdInstant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn open_tcp_bridge_stream(
    outbound: &TcpOutbound,
    target: &Target,
    dns_upstream: Option<&dns_proxy::DnsProxyUpstream>,
    context: &TunRuntimeContext,
    source: Option<InboundSource>,
) -> Result<BoxedTransportStream, crate::CoreError> {
    if let Some(upstream) = dns_upstream {
        if matches!(
            upstream.transport(),
            xray_config::DnsServerTransport::HttpsRouted
                | xray_config::DnsServerTransport::HttpsLocal
                | xray_config::DnsServerTransport::QuicLocal
                | xray_config::DnsServerTransport::System
        ) {
            return dns_proxy::open_managed_dns_tcp_bridge(upstream, context);
        }
        if upstream.is_local() {
            let candidates = dns_proxy::resolve_freedom_dns_upstreams(upstream, context).await?;
            let stream = crate::dns::open_local_dns_tcp_stream(
                context.transport_dialer.as_ref(),
                target,
                &candidates,
            )
            .await?;
            return dns_proxy::wrap_dns_tls_stream_if_needed(stream, upstream, context).await;
        }
        match outbound {
            TcpOutbound::Freedom(_) => {
                let candidates =
                    dns_proxy::resolve_freedom_dns_upstreams(upstream, context).await?;
                let stream = crate::dns::open_routed_freedom_dns_tcp_stream(
                    &outbound.freedom_dialer(&context.transport_dialer),
                    target,
                    &candidates,
                    outbound.freedom_happy_eyeballs(),
                )
                .await?;
                return dns_proxy::wrap_dns_tls_stream_if_needed(stream, upstream, context).await;
            }
            TcpOutbound::Trojan(_)
            | TcpOutbound::Socks(_)
            | TcpOutbound::Http(_)
            | TcpOutbound::Vmess(_)
            | TcpOutbound::Shadowsocks2022(_)
            | TcpOutbound::Vless(_)
            | TcpOutbound::Hysteria(_)
            | TcpOutbound::Wireguard(_)
            | TcpOutbound::External(_)
                if upstream
                    .socket_addr()
                    .is_some_and(socket_addr_has_nonzero_scope) =>
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "scoped IPv6 DNS upstream cannot be encoded in a VLESS target",
                )
                .into());
            }
            TcpOutbound::Trojan(_)
            | TcpOutbound::Socks(_)
            | TcpOutbound::Http(_)
            | TcpOutbound::Vmess(_)
            | TcpOutbound::Shadowsocks2022(_)
            | TcpOutbound::Vless(_)
            | TcpOutbound::Hysteria(_)
            | TcpOutbound::Wireguard(_)
            | TcpOutbound::Masque(_)
            | TcpOutbound::External(_) => {}
            TcpOutbound::Chained { .. } => {
                if matches!(
                    outbound.primary(),
                    TcpOutbound::Vless(_)
                        | TcpOutbound::Trojan(_)
                        | TcpOutbound::Socks(_)
                        | TcpOutbound::Http(_)
                        | TcpOutbound::Vmess(_)
                        | TcpOutbound::Shadowsocks2022(_)
                ) && upstream
                    .socket_addr()
                    .is_some_and(socket_addr_has_nonzero_scope)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "scoped IPv6 DNS upstream cannot be encoded in a VLESS target",
                    )
                    .into());
                }
            }
        }
    }
    let destination_resolver = match outbound.primary() {
        TcpOutbound::Freedom(_) => context.dns_resolver.as_ref(),
        TcpOutbound::Trojan(_)
        | TcpOutbound::Socks(_)
        | TcpOutbound::Http(_)
        | TcpOutbound::Vmess(_)
        | TcpOutbound::Shadowsocks2022(_)
        | TcpOutbound::Vless(_)
        | TcpOutbound::Hysteria(_)
        // MASQUE resolves destinations through its tunnel.
        | TcpOutbound::Masque(_) => context.bootstrap_dns_resolver(),
        TcpOutbound::Wireguard(_) | TcpOutbound::External(_) => context.dns_resolver.as_ref(),
        TcpOutbound::Chained { .. } => unreachable!("primary outbound is never a chain wrapper"),
    };
    let stream = open_tcp_stream_with_resolvers_and_dialer(
        outbound,
        target,
        destination_resolver,
        context.bootstrap_dns_resolver(),
        &context.transport_dialer,
        source.as_ref(),
    )
    .await?;
    if let Some(upstream) = dns_upstream {
        dns_proxy::wrap_dns_tls_stream_if_needed(stream, upstream, context).await
    } else {
        Ok(stream)
    }
}

fn socket_addr_has_nonzero_scope(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(addr) if addr.scope_id() != 0)
}

#[expect(
    clippy::too_many_arguments,
    reason = "a TUN TCP flow receives its identity and shared runtime state explicitly"
)]
async fn bridge_tcp_flow(
    handle: SocketHandle,
    generation: u64,
    mut destination: TcpBridgeDestination,
    context: TunRuntimeContext,
    mut from_stack: mpsc::Receiver<StackToRemoteData>,
    mut shutdown: watch::Receiver<bool>,
    permits: TcpBridgePermits,
    client: Option<SocketAddr>,
    original_destination: SocketAddr,
) {
    let mut client_already_opened = false;
    let mut initial_upload = VecDeque::new();
    let mut protocol = None;
    let mut attributes = None;
    if let TcpBridgeDestination::Standard { restored, .. } = &destination {
        let provenance = restored.provenance;
        let sniffed_routing = context.outbound_router.sniffed_routing();
        let sniffing_config = context
            .sniffing
            .as_ref()
            .filter(|config| should_sniff_tun_tcp(Some(config), provenance, sniffed_routing.tcp()));
        if let Some(sniffing_config) = sniffing_config {
            let opened = tokio::select! {
                biased;
                () = wait_for_tun_shutdown(&mut shutdown) => false,
                result = tokio::time::timeout(
                    context.inbound_policy.handshake,
                    context.stack_tx.send(StackEvent::RemoteOpened { handle, generation, upload_queue_packets: None }),
                ) => matches!(result, Ok(Ok(()))),
            };
            if !opened {
                return;
            }
            client_already_opened = true;
            let Some((upload, sniffed)) = read_tun_tcp_sniff_payload(
                &mut from_stack,
                &mut shutdown,
                sniffing_config,
                &restored.target,
                sniffed_routing.attributes,
            )
            .await
            else {
                let mut close_guard =
                    TcpBridgeCloseGuard::new(handle, generation, context.stack_tx.clone());
                close_guard.close().await;
                return;
            };
            initial_upload = upload;
            attributes = sniffed.attributes;
            if let Some(sniffed) = sniffed.sniffed {
                protocol = Some(sniffed.protocol);
                if let Some(sniffed) = sniffed
                    .target
                    .and_then(|target| sniffed_tun_tcp_destination(restored, target))
                {
                    destination = sniffed;
                }
            }
        }
        if context.tun_router.is_some()
            && provenance == FakeIpTargetProvenance::InPoolUnmapped
            && matches!(
                &destination,
                TcpBridgeDestination::Standard { restored, .. }
                    if matches!(restored.target.addr, RoutingTargetAddr::Ip(_))
            )
        {
            let mut close_guard =
                TcpBridgeCloseGuard::new(handle, generation, context.stack_tx.clone());
            close_guard.abort().await;
            return;
        }
        protocol = crate::sniffing::routing_protocol(
            protocol,
            provenance == FakeIpTargetProvenance::Mapped,
            context.sniffing.as_ref(),
        );
    }

    if let TcpBridgeDestination::Standard {
        restored,
        route_target,
    } = &destination
    {
        let client_target = &restored.target;
        let route = xray_config::RouteContext {
            protocol: protocol.map(crate::sniffing::SniffedProtocol::name),
            attributes: attributes.as_ref(),
            ..context.app_route(client)
        };
        let selected_dns_outbound = tokio::select! {
            biased;
            () = wait_for_tun_shutdown(&mut shutdown) => return,
            result = context
                .outbound_router
                .select_dns_outbound_for_route_with_resolver(
                    &route,
                    route_target.as_ref().unwrap_or(client_target),
                    client_target,
                    context.dns_resolver.as_ref(),
                ) => result,
        };
        match selected_dns_outbound {
            Ok(Some(outbound)) => {
                let TcpBridgePermits {
                    pending_open,
                    dns_flow,
                } = permits;
                debug_assert!(dns_flow.is_none());
                let dns_flow = match Arc::clone(&context.dns_tcp_flow_permits).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        record_tcp_target_rejection(
                            &context,
                            client_target,
                            "TUN DNS TCP flow limit reached",
                        );
                        let mut close_guard =
                            TcpBridgeCloseGuard::new(handle, generation, context.stack_tx.clone());
                        close_guard.abort().await;
                        return;
                    }
                };
                dns_proxy::bridge_dns_outbound_tcp_flow(
                    handle,
                    generation,
                    client_target.clone(),
                    outbound,
                    context,
                    from_stack,
                    shutdown,
                    Some(pending_open),
                    Some(dns_flow),
                    client_already_opened,
                    initial_upload,
                )
                .await;
                return;
            }
            Ok(None) => {}
            Err(_) => {
                record_tcp_target_rejection(
                    &context,
                    client_target,
                    "TUN DNS outbound selection failed",
                );
                let mut close_guard =
                    TcpBridgeCloseGuard::new(handle, generation, context.stack_tx.clone());
                close_guard.abort().await;
                return;
            }
        }
    }
    let mut outbound_override = None;
    if let (
        Some(router),
        TcpBridgeDestination::Standard {
            restored,
            route_target,
        },
    ) = (&context.tun_router, &mut destination)
    {
        let target = route_target.as_ref().unwrap_or(&restored.target).clone();
        let real_ip = (restored.provenance == FakeIpTargetProvenance::Outside)
            .then_some(original_destination.ip());
        outbound_override = tokio::select! {
            biased;
            () = wait_for_tun_shutdown(&mut shutdown) => return,
            tag = crate::tun_route::select(
                router.as_ref(),
                client,
                original_destination,
                &target,
                &mut restored.target,
                real_ip,
                protocol.map(crate::sniffing::SniffedProtocol::name),
                context.dns_resolver.as_ref(),
            ) => tag,
        };
        if outbound_override.is_none() {
            let mut close_guard =
                TcpBridgeCloseGuard::new(handle, generation, context.stack_tx.clone());
            close_guard.abort().await;
            return;
        }
    }
    let TcpBridgePermits {
        pending_open,
        dns_flow: dns_flow_permit,
    } = permits;
    let close_guard = TcpBridgeCloseGuard::new(handle, generation, context.stack_tx.clone());
    bridge_tcp_flow_inner(
        handle,
        generation,
        destination,
        context,
        from_stack,
        shutdown,
        Some(pending_open),
        dns_flow_permit,
        close_guard,
        client_already_opened,
        true,
        None,
        None,
        initial_upload,
        client.map(InboundSource::tcp),
        protocol,
        attributes,
        outbound_override,
    )
    .await;
}

/// TUN opens a TCP flow before routing to sniff it, as Xray-core's
/// dispatcher sniffs every flow: for `destOverride` whatever its destination,
/// unless it is a fake IP whose domain the fake DNS knows, and for its
/// protocol and attributes when routing asks for them.
fn should_sniff_tun_tcp(
    config: Option<&InboundSniffingConfig>,
    provenance: FakeIpTargetProvenance,
    routes_by_sniffing: bool,
) -> bool {
    (crate::socks::fake_ip_allows_content_sniffing(provenance) || routes_by_sniffing)
        && crate::sniffing::should_sniff_tcp(config, routes_by_sniffing)
}

/// The destination a TCP flow takes from the domain sniffing named, or
/// `None` to keep its own. As in Xray-core, the sniffed domain routes the
/// flow and is dialed unless `routeOnly` keeps the original. A fake IP whose
/// domain the fake DNS knows keeps that domain, and one it does not know
/// dials the sniffed domain even under `routeOnly`, its address leading
/// nowhere.
fn sniffed_tun_tcp_destination(
    restored: &RestoredClientTarget,
    sniffed: crate::sniffing::SniffedTarget,
) -> Option<TcpBridgeDestination> {
    let provenance = restored.provenance;
    if !crate::socks::fake_ip_allows_content_sniffing(provenance) {
        return None;
    }
    let sniffed = crate::socks::apply_fake_ip_sniffed_dial_precedence(provenance, sniffed);
    let route_target =
        (sniffed.route_target != sniffed.dial_target).then_some(sniffed.route_target);
    Some(TcpBridgeDestination::Standard {
        restored: RestoredClientTarget {
            target: sniffed.dial_target,
            provenance,
        },
        route_target,
    })
}

async fn read_tun_tcp_sniff_payload(
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    shutdown: &mut watch::Receiver<bool>,
    config: &InboundSniffingConfig,
    target: &Target,
    record_attributes: bool,
) -> Option<(VecDeque<StackToRemoteData>, crate::sniffing::TcpSniffed)> {
    let mut initial_upload = VecDeque::new();
    let mut sniff_buffer = BytesMut::with_capacity(crate::sniffing::TCP_SNIFF_BUFFER_SIZE);
    let timeout = sleep(crate::sniffing::TCP_SNIFF_WAIT);
    tokio::pin!(timeout);

    loop {
        let data = tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return None;
                        }
                        continue;
                    }
        () = &mut timeout => {
                        let sniffed = crate::sniffing::sniff_tcp_initial_payload(
                            config,
                            target,
                            &sniff_buffer,
                            true,
                            record_attributes,
                        )
                        .done();
                        return Some((initial_upload, sniffed));
                    }
                    data = from_stack.recv() => match data {
                        Some(data) => data,
                        // The client closed before the sniffer had enough:
                        // what it sent still goes to the destination, which
                        // then sees the close. With nothing sent there is
                        // nothing to carry.
                        None if initial_upload.is_empty() => return None,
                        None => {
                            let sniffed = crate::sniffing::sniff_tcp_initial_payload(
                                config,
                                target,
                                &sniff_buffer,
                                true,
                                record_attributes,
                            )
                            .done();
                            return Some((initial_upload, sniffed));
                        }
                    },
                };
        let full = crate::sniffing::append_tcp_sniff_segment(&mut sniff_buffer, &data.data);
        initial_upload.push_back(data);
        if let crate::sniffing::TcpSniff::Done(sniffed) = crate::sniffing::sniff_tcp_initial_payload(
            config,
            target,
            &sniff_buffer,
            full,
            record_attributes,
        ) {
            return Some((initial_upload, sniffed));
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "transparent DNS fallback transfers already-open client state into the generic bridge"
)]
async fn bridge_preopened_dns_tcp_flow(
    handle: SocketHandle,
    generation: u64,
    client_target: Target,
    plan: Arc<dns_proxy::DnsProxyPlan>,
    context: TunRuntimeContext,
    from_stack: mpsc::Receiver<StackToRemoteData>,
    shutdown: watch::Receiver<bool>,
    dns_flow_permit: Option<OwnedSemaphorePermit>,
    close_guard: TcpBridgeCloseGuard,
    initial_upload: VecDeque<StackToRemoteData>,
    client_upload_allowed: bool,
    idle_timeout_override: Option<Duration>,
    operation_timeout_override: Option<Duration>,
) {
    bridge_tcp_flow_inner(
        handle,
        generation,
        TcpBridgeDestination::DnsProxy {
            client_target,
            plan,
        },
        context,
        from_stack,
        shutdown,
        None,
        dns_flow_permit,
        close_guard,
        true,
        client_upload_allowed,
        idle_timeout_override,
        operation_timeout_override,
        initial_upload,
        None,
        None,
        None,
        None,
    )
    .await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "generic bridge state is shared with the pre-opened transparent DNS handoff"
)]
async fn bridge_tcp_flow_inner(
    handle: SocketHandle,
    generation: u64,
    destination: TcpBridgeDestination,
    context: TunRuntimeContext,
    from_stack: mpsc::Receiver<StackToRemoteData>,
    mut shutdown: watch::Receiver<bool>,
    pending_open: Option<OwnedSemaphorePermit>,
    _dns_flow_permit: Option<OwnedSemaphorePermit>,
    mut close_guard: TcpBridgeCloseGuard,
    client_already_opened: bool,
    client_upload_allowed: bool,
    idle_timeout_override: Option<Duration>,
    operation_timeout_override: Option<Duration>,
    mut initial_upload: VecDeque<StackToRemoteData>,
    source: Option<InboundSource>,
    protocol: Option<crate::sniffing::SniffedProtocol>,
    attributes: Option<xray_config::ContentAttributes>,
    outbound_override: Option<String>,
) {
    let collect_tcp_timings = context.tun_runtime_options.collect_tcp_timings;
    let tcp_timing_start = collect_tcp_timings.then(StdInstant::now);
    let client_target = destination.client_target().clone();
    let is_dns_proxy = destination.is_dns_proxy();
    let is_tcp443 = client_target.port == 443;
    let dns_operation_timeout =
        operation_timeout_override.unwrap_or(dns_proxy::DNS_TCP_PROXY_TOTAL_TIMEOUT);
    let dns_deadline = is_dns_proxy.then(|| TokioInstant::now() + dns_operation_timeout);
    let mut opened = None;
    let mut last_failure = None;
    let mut last_failure_reason: &'static str = "core_error";

    let dial_candidates = destination.dial_candidates();
    let dial_candidate_count = dial_candidates.len();
    for (candidate_index, candidate) in dial_candidates.into_iter().enumerate() {
        let dial_target = candidate.target;
        let route_target = candidate.route_target;
        let dns_upstream = candidate.dns_upstream;
        let routing_inbound_tag = dns_upstream
            .as_ref()
            .map(dns_proxy::DnsProxyUpstream::inbound_tag)
            .or(context.inbound_tag.as_deref());
        // A query sent on to a configured DNS server is the built-in DNS's
        // own, with no app behind it.
        let route = xray_config::RouteContext {
            source: source
                .filter(|_| dns_upstream.is_none())
                .map(|source| source.addr),
            protocol: protocol
                .filter(|_| dns_upstream.is_none())
                .map(crate::sniffing::SniffedProtocol::name),
            attributes: attributes.as_ref().filter(|_| dns_upstream.is_none()),
            ..xray_config::RouteContext::inbound(routing_inbound_tag)
        };
        let candidate_deadline = dns_deadline.map(|total_deadline| {
            let now = TokioInstant::now();
            let remaining = total_deadline.saturating_duration_since(now);
            let remaining_candidate_count = dial_candidate_count.saturating_sub(candidate_index);
            let divisor = u32::try_from(remaining_candidate_count.max(1)).unwrap_or(u32::MAX);
            now + (remaining / divisor).min(dns_proxy::DNS_TCP_PROXY_ATTEMPT_TIMEOUT)
        });
        let selection_remaining = candidate_deadline
            .map(|deadline| deadline.saturating_duration_since(TokioInstant::now()));
        if selection_remaining.is_some_and(|remaining| remaining.is_zero()) {
            last_failure = Some(("DNS TCP proxy deadline elapsed".to_owned(), None));
            break;
        }
        let outbound_result = if dns_upstream
            .as_ref()
            .is_some_and(dns_proxy::DnsProxyUpstream::is_local)
        {
            Ok((
                TcpSessionOutbound::Transport(TcpOutbound::Freedom(FreedomOutbound::default())),
                None,
                None,
            ))
        } else {
            tokio::select! {
                biased;
                () = wait_for_tun_shutdown(&mut shutdown) => return,
                result = async {
                    let select = async {
                        if let Some(tag) = outbound_override.as_deref() {
                            context.outbound_router.tun_tcp_outbound(tag).map(|selection| {
                                (selection.outbound, selection.tag, Some(selection.node))
                            })
                        } else if is_dns_proxy {
                            let selected = match (&context.tun_router, routing_inbound_tag) {
                                (Some(router), Some(tag)) => match router.dns_outbound_tag(tag) {
                                    Some(outbound_tag) => context
                                        .outbound_router
                                        .select_tcp_outbound_for_tag(&outbound_tag),
                                    None => context
                                        .outbound_router
                                        .select_tcp_outbound_for_session_with_tag(
                                            &route,
                                            &dial_target,
                                            true,
                                        ),
                                },
                                _ => context
                                    .outbound_router
                                    .select_tcp_outbound_for_session_with_tag(
                                        &route,
                                        &dial_target,
                                        true,
                                    ),
                            };
                            selected.map(|selection| {
                                (
                                    TcpSessionOutbound::Transport(selection.outbound),
                                    selection.tag,
                                    Some(selection.node),
                                )
                            })
                        } else {
                            context.outbound_router
                                .select_tcp_session_outbound_with_tag_and_resolver(
                                    &route,
                                    route_target.as_ref().unwrap_or(&dial_target),
                                    &dial_target,
                                    true,
                                    context.dns_resolver.as_ref(),
                                )
                                .await
                                .map(|selection| {
                                    (selection.outbound, selection.tag, Some(selection.node))
                                })
                        }
                    };
                    if let Some(remaining) = selection_remaining {
                        tokio::time::timeout(remaining, select)
                            .await
                            .map_err(|_| "DNS TCP route selection timed out".to_owned())?
                            .map_err(|error| error.to_string())
                    } else {
                        select.await.map_err(|error| error.to_string())
                    }
                } => result,
            }
        };
        let (outbound, outbound_tag, outbound_node) = match outbound_result {
            Ok((TcpSessionOutbound::Transport(outbound), tag, node)) => (outbound, tag, node),
            Ok((TcpSessionOutbound::Blackhole(blackhole), outbound_tag, _)) => {
                drop(pending_open);
                blackhole::finish_blackholed_tcp_flow(
                    blackhole::BlackholedTcpFlow {
                        handle,
                        generation,
                        blackhole,
                        outbound_tag,
                        client_target: &client_target,
                        routing_inbound_tag,
                        client_already_opened,
                    },
                    &context,
                    from_stack,
                    shutdown,
                    close_guard,
                )
                .await;
                return;
            }
            // A DNS handler is not a byte-stream transport for this flow.
            Ok((TcpSessionOutbound::Dns(_), _, _)) => {
                last_failure_reason = "no_outbound";
                last_failure = Some((crate::CoreError::NoSupportedOutbound.to_string(), None));
                continue;
            }
            Err(error) => {
                last_failure_reason = if is_dns_proxy {
                    "dns_timeout"
                } else {
                    "route_error"
                };
                last_failure = Some((error, None));
                continue;
            }
        };
        let connection = context.connection_registry.register(
            context.inbound_tag.clone(),
            outbound_tag.clone(),
            client_target.clone(),
        );
        let mut connection_close = connection.close_receiver();
        let policy_timeout = match outbound.primary() {
            TcpOutbound::Hysteria(_) | TcpOutbound::Wireguard(_) | TcpOutbound::External(_) => {
                effective_policy_for_level(&context.config, Some(0)).handshake
            }
            TcpOutbound::Masque(_) => crate::outbound::masque::open_timeout(
                effective_policy_for_level(&context.config, Some(0)).handshake,
            ),
            TcpOutbound::Freedom(_) => context.inbound_policy.handshake,
            TcpOutbound::Trojan(outbound) => {
                effective_policy_for_level(&context.config, Some(outbound.level())).handshake
            }
            TcpOutbound::Socks(outbound) => {
                effective_policy_for_level(&context.config, Some(outbound.level())).handshake
            }
            TcpOutbound::Http(outbound) => {
                effective_policy_for_level(&context.config, Some(outbound.level())).handshake
            }
            TcpOutbound::Vmess(outbound) => {
                effective_policy_for_level(&context.config, Some(outbound.level())).handshake
            }
            TcpOutbound::Shadowsocks2022(outbound) => {
                effective_policy_for_level(&context.config, Some(outbound.level())).handshake
            }
            TcpOutbound::Vless(outbound) => {
                effective_policy_for_level(&context.config, Some(outbound.user().level)).handshake
            }
            TcpOutbound::Chained { .. } => {
                unreachable!("primary outbound is never a chain wrapper")
            }
        };
        let open_timeout = match candidate_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(TokioInstant::now());
                if remaining.is_zero() {
                    last_failure_reason = "dns_timeout";
                    last_failure = Some((
                        "DNS TCP proxy candidate deadline elapsed".to_owned(),
                        outbound_tag,
                    ));
                    if dns_deadline.is_some_and(|total_deadline| {
                        total_deadline
                            .saturating_duration_since(TokioInstant::now())
                            .is_zero()
                    }) {
                        break;
                    }
                    continue;
                }
                policy_timeout
                    .min(dns_proxy::DNS_TCP_PROXY_ATTEMPT_TIMEOUT)
                    .min(remaining)
            }
            None => policy_timeout,
        };
        let open_result = tokio::select! {
            biased;
            () = wait_for_tun_shutdown(&mut shutdown) => return,
            () = wait_for_connection_close(&mut connection_close) => return,
            result = tokio::time::timeout(
                open_timeout,
                open_tcp_bridge_stream(
                    &outbound,
                    &dial_target,
                    dns_upstream.as_ref(),
                    &context,
                    source,
                ),
            ) => result,
        };
        match open_result {
            Ok(Ok(stream)) => {
                opened = Some((
                    stream,
                    outbound,
                    outbound_tag,
                    dial_target,
                    route_target,
                    routing_inbound_tag.map(ToOwned::to_owned),
                    connection,
                    connection_close,
                ));
                break;
            }
            Ok(Err(error)) => {
                if let Some(node) = outbound_node {
                    context.outbound_router.report_open_error(node, &error);
                }
                last_failure_reason = crate::connection::classify_core_error(&error);
                last_failure = Some((error.to_string(), outbound_tag));
            }
            Err(_) => {
                // A DNS upstream's share of the query deadline can be shorter
                // than the outbound's handshake, and says nothing about it.
                if let (Some(node), None) = (outbound_node, candidate_deadline) {
                    context.outbound_router.report_open_timeout(node);
                }
                last_failure_reason = if is_dns_proxy {
                    "dns_timeout"
                } else {
                    "timeout"
                };
                last_failure = Some((
                    format!(
                        "outbound open timed out after {} ms",
                        open_timeout.as_millis()
                    ),
                    outbound_tag,
                ));
            }
        }
    }
    drop(pending_open);
    let Some((
        stream,
        outbound,
        outbound_tag,
        dial_target,
        route_target,
        routing_inbound_tag,
        connection,
        mut connection_close,
    )) = opened
    else {
        let (error, outbound_tag) = last_failure
            .unwrap_or_else(|| ("no usable DNS TCP upstream configured".to_owned(), None));
        if context.runtime_logger.is_enabled() {
            let outbound_log_label = if outbound_tag.is_some() {
                "<configured>"
            } else {
                "untagged"
            };
            crate::debug_log::log_access_rejected(
                &context.runtime_logger,
                "tun",
                &client_target,
                &error,
            );
            context.runtime_logger.error(|| {
                format!(
                    "Debug tcpOpenError target={} outbound={outbound_log_label} error=<redacted>",
                    crate::debug_log::target_label(&client_target)
                )
            });
        }
        context.tun.record_tcp_open_error();
        record_tcp_open_error_event(
            context.tun.as_ref(),
            &client_target,
            outbound_tag.as_deref(),
            &error,
        );
        context.connection_registry.record_failure(
            true,
            if is_dns_proxy { "dns" } else { "dial" },
            last_failure_reason,
            outbound_tag.clone(),
            Some(client_target.port),
        );
        if is_dns_proxy {
            let _ =
                tokio::time::timeout(dns_proxy::DNS_TCP_PROXY_TOTAL_TIMEOUT, close_guard.abort())
                    .await;
        } else {
            close_guard.close().await;
        }
        return;
    };
    let bridge_idle_timeout = idle_timeout_override.unwrap_or_else(|| match outbound.primary() {
        // Freedom's own timer runs at its level beside the inbound's.
        TcpOutbound::Freedom(freedom) => context
            .inbound_policy
            .conn_idle
            .min(effective_policy_for_level(&context.config, Some(freedom.level())).conn_idle),
        _ => context.inbound_policy.conn_idle,
    });
    let bridge_operation_timeout =
        is_dns_proxy.then_some(bridge_idle_timeout.min(dns_operation_timeout));
    connection.mark_active();
    let packet_transport = matches!(
        outbound.primary(),
        TcpOutbound::Hysteria(_) | TcpOutbound::Wireguard(_) | TcpOutbound::External(_)
    );
    // QUIC and the WireGuard TCP stack already have send windows. A short
    // bridge queue feeds them without keeping another 8 MiB per flow in TUN.
    let upload_queue_packets = packet_transport.then_some(PACKET_TRANSPORT_UPLOAD_QUEUE_PACKETS);
    if (!client_already_opened || packet_transport)
        && !matches!(
            tokio::select! {
                biased;
                () = wait_for_connection_close(&mut connection_close) => None,
                result = await_with_optional_timeout(
                    bridge_operation_timeout,
                    context
                        .stack_tx
                        .send(StackEvent::RemoteOpened { handle, generation, upload_queue_packets }),
                ) => result,
            },
            Some(Ok(()))
        )
    {
        return;
    }
    if context.runtime_logger.is_enabled() {
        let outbound_label = outbound_tag
            .as_deref()
            .unwrap_or_else(|| crate::debug_log::tcp_outbound_label(&outbound));
        crate::debug_log::log_route_decision(
            &context.runtime_logger,
            crate::debug_log::RouteDecisionLog {
                inbound_tag: routing_inbound_tag.as_deref(),
                network: client_target.network,
                original_target: &client_target,
                sniffed_protocol: None,
                route_target: route_target.as_ref().unwrap_or(&dial_target),
                dial_target: &dial_target,
                selected_outbound: outbound_label,
            },
        );
        crate::debug_log::log_access_accepted(
            &context.runtime_logger,
            "tun",
            &client_target,
            outbound_label,
        );
    }
    let tcp_open_duration_ms = if let Some(start) = tcp_timing_start.as_ref() {
        let duration_ms = elapsed_ms_since(start);
        context.tun.record_tcp_open_timing(duration_ms, is_tcp443);
        record_tcp_slow_flow_event(
            context.tun.as_ref(),
            &client_target,
            TunTcpSlowFlowKind::Open,
            duration_ms,
            0,
        );
        Some(duration_ms)
    } else {
        None
    };
    let connection_traffic = connection.traffic();
    let (mut remote_reader, mut remote_writer) = tokio::io::split(stream);
    if !initial_upload.is_empty()
        && !matches!(
            tokio::select! {
                biased;
                () = wait_for_connection_close(&mut connection_close) => None,
                result = await_with_optional_timeout(
                    bridge_operation_timeout,
                    write_prebuffered_stack_data(
                        &mut remote_writer,
                        &dial_target,
                        outbound_tag.as_deref(),
                        &mut initial_upload,
                        context.tun.as_ref(),
                        connection_traffic.as_ref(),
                    ),
                ) => result,
            },
            Some(Ok(()))
        )
    {
        context.tun.record_tcp_remote_write_error();
        let _ = await_with_optional_timeout(bridge_operation_timeout, close_guard.close()).await;
        return;
    }
    let mut context = context;
    if packet_transport {
        // These transports already buffer and packetize writes. Multi-megabyte
        // bridge batches only duplicate their queued data and retain large
        // allocations until the last packet is acknowledged.
        context.runtime_policy.tcp_upload.max_batch_bytes = context
            .runtime_policy
            .tcp_upload
            .max_batch_bytes
            .min(PACKET_TRANSPORT_UPLOAD_BATCH_BYTES);
    }
    let termination;
    if let (Some(start), Some(open_duration_ms)) = (tcp_timing_start, tcp_open_duration_ms) {
        let mut timing = TcpFirstByteTimingEnabled::new(
            start,
            is_tcp443,
            open_duration_ms,
            outbound_tag.clone(),
        );
        termination = bridge_tcp_flow_loop(
            handle,
            generation,
            &client_target,
            context,
            from_stack,
            shutdown,
            &mut remote_reader,
            &mut remote_writer,
            outbound_tag.as_deref(),
            &mut timing,
            bridge_idle_timeout,
            bridge_operation_timeout,
            client_upload_allowed,
            connection_close,
            Arc::clone(&connection_traffic),
        )
        .await;
    } else {
        let mut timing = TcpFirstByteTimingDisabled;
        termination = bridge_tcp_flow_loop(
            handle,
            generation,
            &client_target,
            context,
            from_stack,
            shutdown,
            &mut remote_reader,
            &mut remote_writer,
            outbound_tag.as_deref(),
            &mut timing,
            bridge_idle_timeout,
            bridge_operation_timeout,
            client_upload_allowed,
            connection_close,
            Arc::clone(&connection_traffic),
        )
        .await;
    }
    match termination {
        TcpBridgeTermination::Graceful => {
            let _ =
                await_with_optional_timeout(bridge_operation_timeout, close_guard.close()).await;
        }
        TcpBridgeTermination::HostClosed => {
            let _ =
                await_with_optional_timeout(bridge_operation_timeout, close_guard.abort()).await;
        }
    }
    connection.finish();
}

async fn wait_for_tun_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

async fn await_with_optional_timeout<F>(timeout: Option<Duration>, future: F) -> Option<F::Output>
where
    F: std::future::Future,
{
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, future).await.ok(),
        None => Some(future.await),
    }
}

async fn write_prebuffered_stack_data<W>(
    remote_writer: &mut W,
    target: &Target,
    outbound_tag: Option<&str>,
    initial_upload: &mut VecDeque<StackToRemoteData>,
    tun: &TunEndpoint,
    traffic: &ConnectionTraffic,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let write_start = StdInstant::now();
    let mut bytes = 0usize;
    let mut messages = 0usize;
    let mut reservations = Vec::with_capacity(initial_upload.len());
    while let Some(mut data) = initial_upload.pop_front() {
        remote_writer.write_all(&data.data).await?;
        bytes = bytes.saturating_add(data.len());
        messages = messages.saturating_add(1);
        if let Some(reservation) = data.reservation.take() {
            reservations.push(reservation);
        }
    }
    let write_duration_ms = elapsed_ms_since(&write_start);
    tun.record_tcp_remote_write_wait(write_duration_ms);
    record_tcp_remote_write_slow_event(
        tun,
        target,
        outbound_tag,
        write_duration_ms,
        bytes,
        messages,
    );
    tun.record_tcp_remote_written(bytes);
    traffic.record_uplink(bytes as u64);
    let flush_start = StdInstant::now();
    remote_writer.flush().await?;
    tun.record_tcp_remote_flush_wait(elapsed_ms_since(&flush_start));
    tun.record_tcp_remote_write_batch(messages, bytes);
    drop(reservations);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn bridge_tcp_flow_loop<R, W, T>(
    handle: SocketHandle,
    generation: u64,
    target: &Target,
    context: TunRuntimeContext,
    mut from_stack: mpsc::Receiver<StackToRemoteData>,
    mut shutdown: watch::Receiver<bool>,
    remote_reader: &mut R,
    remote_writer: &mut W,
    outbound_tag: Option<&str>,
    timing: &mut T,
    idle_timeout: Duration,
    operation_timeout: Option<Duration>,
    client_upload_allowed: bool,
    mut connection_close: watch::Receiver<bool>,
    traffic: Arc<ConnectionTraffic>,
) -> TcpBridgeTermination
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: TcpFirstByteTiming,
{
    let mut pending_download: Option<PendingDownload<'_>> = None;
    let mut remote_read_end = None;
    let mut upload_open = true;
    let mut active_idle_timeout = idle_timeout;
    let upload_policy = context.runtime_policy.tcp_upload;
    let mut upload_batch = BytesMut::new();
    let mut upload_reservations = Vec::new();
    let mut upload_pacer = UploadPacer::new(StdInstant::now());
    // Keep the current upload batch alive across download/cancellation polls,
    // but return to select after each completed batch. An unbounded upload
    // loop consumes the task's cooperative budget before download can run.
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    let termination = 'bridge: loop {
        let upload = async {
            let Some(data) = recv_stack_upload(&mut from_stack, &mut upload_batch).await else {
                // Half-close the transport after its queued upload drains. Keep
                // reading: a server may generate its response only after EOF.
                return match await_with_optional_timeout(
                    operation_timeout,
                    remote_writer.shutdown(),
                )
                .await
                {
                    Some(Ok(())) => Ok(false),
                    Some(Err(err)) => {
                        context.tun.record_tcp_remote_write_error();
                        context.connection_registry.record_failure(
                            true,
                            "relay",
                            crate::connection::classify_io_error(&err),
                            outbound_tag.map(str::to_owned),
                            Some(target.port),
                        );
                        Err(())
                    }
                    None => {
                        context.tun.record_tcp_remote_write_error();
                        context.connection_registry.record_failure(
                            true,
                            "relay",
                            "timeout",
                            outbound_tag.map(str::to_owned),
                            Some(target.port),
                        );
                        Err(())
                    }
                };
            };
            if !client_upload_allowed {
                return Err(());
            }
            let write = await_with_optional_timeout(
                operation_timeout,
                write_stack_batch_to_remote_with_pacer(
                    remote_writer,
                    target,
                    outbound_tag,
                    data,
                    &mut from_stack,
                    context.tun.as_ref(),
                    upload_policy,
                    &mut upload_batch,
                    &mut upload_reservations,
                    Some(traffic.as_ref()),
                    Some(&mut upload_pacer),
                ),
            )
            .await;
            match write {
                Some(Ok(())) => {}
                Some(Err(err)) => {
                    context.tun.record_tcp_remote_write_error();
                    context.connection_registry.record_failure(
                        true,
                        "relay",
                        crate::connection::classify_io_error(&err),
                        outbound_tag.map(str::to_owned),
                        Some(target.port),
                    );
                    return Err(());
                }
                None => {
                    context.tun.record_tcp_remote_write_error();
                    context.connection_registry.record_failure(
                        true,
                        "relay",
                        "timeout",
                        outbound_tag.map(str::to_owned),
                        Some(target.port),
                    );
                    return Err(());
                }
            }
            Ok(true)
        };
        tokio::pin!(upload);
        loop {
            if pending_download.is_none() {
                if let Some(end) = remote_read_end.take() {
                    match end {
                        RemoteReadEnd::Closed => context.tun.record_tcp_remote_closed(),
                        RemoteReadEnd::Failed(reason) => {
                            context.tun.record_tcp_remote_read_error();
                            context.connection_registry.record_failure(
                                true,
                                "relay",
                                reason,
                                outbound_tag.map(str::to_owned),
                                Some(target.port),
                            );
                        }
                    }
                    break 'bridge TcpBridgeTermination::Graceful;
                }
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break 'bridge TcpBridgeTermination::Graceful;
                    }
                }
                () = wait_for_connection_close(&mut connection_close) => {
                    break 'bridge TcpBridgeTermination::HostClosed;
                }
                () = &mut idle_sleep => break 'bridge TcpBridgeTermination::Graceful,
                wrote = &mut upload, if upload_open => {
                    match wrote {
                        Ok(true) => {},
                        Ok(false) => {
                            upload_open = false;
                            // Packet-up transports may leave their independent
                            // download open after upload EOF. Apply the configured
                            // one-direction inactivity bound, refreshed by replies.
                            active_idle_timeout = idle_timeout.min(context.inbound_policy.downlink_only);
                        },
                        Err(()) => break 'bridge TcpBridgeTermination::Graceful,
                    }
                    idle_sleep.as_mut().reset(TokioInstant::now() + active_idle_timeout);
                    break;
                }
                delivered = async { pending_download.as_mut().expect("pending download").await }, if pending_download.is_some() => {
                    pending_download = None;
                    if !matches!(delivered, Some(Ok(()))) {
                        break 'bridge TcpBridgeTermination::Graceful;
                    }
                    idle_sleep.as_mut().reset(TokioInstant::now() + active_idle_timeout);
                }
                (data, end) = read_remote_batch(remote_reader, TCP_DOWNLOAD_CHUNK_SIZE), if pending_download.is_none() => {
                    remote_read_end = end;
                    let read = data.len();
                    if read == 0 {
                        continue;
                    }
                    timing.record_first_byte(context.tun.as_ref(), target);
                    context.tun.record_tcp_remote_read(read);
                    traffic.record_downlink(read as u64);
                    timing.record_remote_read(context.tun.as_ref(), target, read);
                    pending_download = Some(Box::pin(await_with_optional_timeout(
                        operation_timeout,
                        context.send_bulk_remote_data(handle, generation, data),
                    )));
                    idle_sleep
                        .as_mut()
                        .reset(TokioInstant::now() + active_idle_timeout);
                }
            }
        }
    };

    timing.record_flow_summary(context.tun.as_ref(), target, true);
    termination
}

fn record_tcp_open_error_event(
    tun: &TunEndpoint,
    target: &Target,
    outbound_tag: Option<&str>,
    error: impl std::fmt::Display,
) {
    tun.record_tcp_open_error_event(TunTcpOpenErrorEvent {
        target: slow_flow_target_label(target),
        outbound_tag: outbound_tag.map(ToOwned::to_owned),
        error: error.to_string(),
    });
}

fn record_tcp_slow_flow_event(
    tun: &TunEndpoint,
    target: &Target,
    kind: TunTcpSlowFlowKind,
    open_duration_ms: u64,
    first_byte_duration_ms: u64,
) {
    let measured_duration_ms = match kind {
        TunTcpSlowFlowKind::Open => open_duration_ms,
        TunTcpSlowFlowKind::FirstByte => first_byte_duration_ms,
    };
    if measured_duration_ms <= TCP_SLOW_FLOW_THRESHOLD_MS {
        return;
    }

    tun.record_tcp_slow_flow_event(TunTcpSlowFlowEvent {
        kind,
        target: slow_flow_target_label(target),
        open_duration_ms,
        first_byte_duration_ms,
    });
}

fn record_tcp_remote_write_slow_event(
    tun: &TunEndpoint,
    target: &Target,
    outbound_tag: Option<&str>,
    duration_ms: u64,
    bytes: usize,
    messages: usize,
) {
    if duration_ms <= TCP_REMOTE_WRITE_SLOW_THRESHOLD_MS {
        return;
    }

    tun.record_tcp_remote_write_slow_event(TunTcpRemoteWriteSlowEvent {
        target: slow_flow_target_label(target),
        outbound_tag: outbound_tag.map(ToOwned::to_owned),
        duration_ms,
        bytes: bytes as u64,
        messages: messages as u64,
    });
}

#[allow(clippy::too_many_arguments)]
fn record_tcp_flow_summary_event(
    tun: &TunEndpoint,
    target: &Target,
    outbound_tag: Option<&str>,
    closed: bool,
    duration_ms: u64,
    open_duration_ms: u64,
    first_byte_duration_ms: u64,
    remote_read_bytes: u64,
    ms_to_64kib: u64,
    ms_to_128kib: u64,
    ms_to_256kib: u64,
    ms_to_512kib: u64,
    ms_to_1mib: u64,
) {
    if remote_read_bytes < TCP_FLOW_SUMMARY_MIN_BYTES {
        return;
    }

    tun.record_tcp_flow_summary_event(TunTcpFlowSummaryEvent {
        target: slow_flow_target_label(target),
        outbound_tag: outbound_tag.map(ToOwned::to_owned),
        closed,
        duration_ms,
        open_duration_ms,
        first_byte_duration_ms,
        remote_read_bytes,
        ms_to_64kib,
        ms_to_128kib,
        ms_to_256kib,
        ms_to_512kib,
        ms_to_1mib,
    });
}

fn record_udp_slow_flow_event(
    tun: &TunEndpoint,
    target: &Target,
    first_response_duration_ms: u64,
    written_bytes: u64,
    read_bytes: u64,
) {
    if target.port != 443 {
        return;
    }
    if first_response_duration_ms <= UDP_SLOW_FLOW_THRESHOLD_MS {
        return;
    }

    tun.record_udp_slow_flow_event(TunUdpSlowFlowEvent {
        target: slow_flow_target_label(target),
        first_response_duration_ms,
        written_bytes,
        read_bytes,
    });
}

fn record_udp_response_gap_event(
    tun: &TunEndpoint,
    target: &Target,
    response_gap_duration_ms: u64,
    written_bytes: u64,
    read_bytes: u64,
) {
    if target.port != 443 {
        return;
    }
    if response_gap_duration_ms <= UDP_RESPONSE_GAP_THRESHOLD_MS {
        return;
    }

    tun.record_udp_response_gap_event(TunUdpResponseGapEvent {
        target: slow_flow_target_label(target),
        response_gap_duration_ms,
        written_bytes,
        read_bytes,
    });
}

fn slow_flow_target_label(target: &Target) -> String {
    match &target.addr {
        RoutingTargetAddr::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", target.port),
        RoutingTargetAddr::Ip(ip) => format!("{ip}:{}", target.port),
        RoutingTargetAddr::Domain(domain) => format!("{domain}:{}", target.port),
    }
}

trait TcpFirstByteTiming {
    fn record_first_byte(&mut self, tun: &TunEndpoint, target: &Target);
    fn record_remote_read(&mut self, tun: &TunEndpoint, target: &Target, bytes: usize);
    fn record_flow_summary(&mut self, tun: &TunEndpoint, target: &Target, closed: bool);
}

struct TcpFirstByteTimingDisabled;

impl TcpFirstByteTiming for TcpFirstByteTimingDisabled {
    #[inline]
    fn record_first_byte(&mut self, _tun: &TunEndpoint, _target: &Target) {}

    #[inline]
    fn record_remote_read(&mut self, _tun: &TunEndpoint, _target: &Target, _bytes: usize) {}

    #[inline]
    fn record_flow_summary(&mut self, _tun: &TunEndpoint, _target: &Target, _closed: bool) {}
}

struct TcpFirstByteTimingEnabled {
    start: StdInstant,
    is_tcp443: bool,
    outbound_tag: Option<String>,
    open_duration_ms: u64,
    first_byte_duration_ms: u64,
    remote_read_bytes: u64,
    ms_to_64kib: u64,
    ms_to_128kib: u64,
    ms_to_256kib: u64,
    ms_to_512kib: u64,
    ms_to_1mib: u64,
    recorded: bool,
    milestone_512kib_recorded: bool,
    milestone_1mib_recorded: bool,
}

impl TcpFirstByteTimingEnabled {
    fn new(
        start: StdInstant,
        is_tcp443: bool,
        open_duration_ms: u64,
        outbound_tag: Option<String>,
    ) -> Self {
        Self {
            start,
            is_tcp443,
            outbound_tag,
            open_duration_ms,
            first_byte_duration_ms: 0,
            remote_read_bytes: 0,
            ms_to_64kib: 0,
            ms_to_128kib: 0,
            ms_to_256kib: 0,
            ms_to_512kib: 0,
            ms_to_1mib: 0,
            recorded: false,
            milestone_512kib_recorded: false,
            milestone_1mib_recorded: false,
        }
    }
}

impl TcpFirstByteTiming for TcpFirstByteTimingEnabled {
    #[inline]
    fn record_first_byte(&mut self, tun: &TunEndpoint, target: &Target) {
        if self.recorded {
            return;
        }
        let first_byte_duration_ms = elapsed_ms_since(&self.start);
        self.first_byte_duration_ms = first_byte_duration_ms;
        tun.record_tcp_first_byte_timing(first_byte_duration_ms, self.is_tcp443);
        record_tcp_slow_flow_event(
            tun,
            target,
            TunTcpSlowFlowKind::FirstByte,
            self.open_duration_ms,
            first_byte_duration_ms,
        );
        self.recorded = true;
    }

    #[inline]
    fn record_remote_read(&mut self, tun: &TunEndpoint, target: &Target, bytes: usize) {
        let previous_read_bytes = self.remote_read_bytes;
        let read_bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.remote_read_bytes = self.remote_read_bytes.saturating_add(read_bytes);

        if self.ms_to_64kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_64KIB_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_64KIB_BYTES
        {
            self.ms_to_64kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_128kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_128KIB_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_128KIB_BYTES
        {
            self.ms_to_128kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_256kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_256KIB_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_256KIB_BYTES
        {
            self.ms_to_256kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_512kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_MIN_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MIN_BYTES
        {
            self.ms_to_512kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_1mib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_MILESTONE_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MILESTONE_BYTES
        {
            self.ms_to_1mib = elapsed_ms_since(&self.start);
        }

        if !self.milestone_512kib_recorded && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MIN_BYTES {
            self.milestone_512kib_recorded = true;
            self.record_flow_summary(tun, target, false);
        }
        if !self.milestone_1mib_recorded
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MILESTONE_BYTES
        {
            self.milestone_1mib_recorded = true;
            self.record_flow_summary(tun, target, false);
        }
    }

    #[inline]
    fn record_flow_summary(&mut self, tun: &TunEndpoint, target: &Target, closed: bool) {
        record_tcp_flow_summary_event(
            tun,
            target,
            self.outbound_tag.as_deref(),
            closed,
            elapsed_ms_since(&self.start),
            self.open_duration_ms,
            self.first_byte_duration_ms,
            self.remote_read_bytes,
            self.ms_to_64kib,
            self.ms_to_128kib,
            self.ms_to_256kib,
            self.ms_to_512kib,
            self.ms_to_1mib,
        );
    }
}

trait UdpFirstResponseTiming {
    fn record_written(&mut self, bytes: usize);
    fn record_first_response(&mut self, tun: &TunEndpoint, target: &Target, read_bytes: usize);
}

struct UdpFirstResponseTimingDisabled;

impl UdpFirstResponseTiming for UdpFirstResponseTimingDisabled {
    #[inline]
    fn record_written(&mut self, _bytes: usize) {}

    #[inline]
    fn record_first_response(&mut self, _tun: &TunEndpoint, _target: &Target, _read_bytes: usize) {}
}

struct UdpFirstResponseTimingEnabled {
    start: StdInstant,
    written_bytes: u64,
    pending_gap_start: Option<StdInstant>,
    pending_gap_written_bytes: u64,
    recorded: bool,
}

impl UdpFirstResponseTimingEnabled {
    fn new(start: StdInstant) -> Self {
        Self {
            start,
            written_bytes: 0,
            pending_gap_start: None,
            pending_gap_written_bytes: 0,
            recorded: false,
        }
    }
}

impl UdpFirstResponseTiming for UdpFirstResponseTimingEnabled {
    #[inline]
    fn record_written(&mut self, bytes: usize) {
        if !self.recorded {
            self.written_bytes = self.written_bytes.saturating_add(bytes as u64);
            return;
        }
        if self.pending_gap_start.is_none() {
            self.pending_gap_start = Some(StdInstant::now());
        }
        self.pending_gap_written_bytes =
            self.pending_gap_written_bytes.saturating_add(bytes as u64);
    }

    #[inline]
    fn record_first_response(&mut self, tun: &TunEndpoint, target: &Target, read_bytes: usize) {
        if !self.recorded {
            self.recorded = true;
            record_udp_slow_flow_event(
                tun,
                target,
                elapsed_ms_since(&self.start),
                self.written_bytes,
                read_bytes as u64,
            );
            return;
        }

        let Some(gap_start) = self.pending_gap_start.take() else {
            return;
        };
        let written_bytes = self.pending_gap_written_bytes;
        self.pending_gap_written_bytes = 0;
        record_udp_response_gap_event(
            tun,
            target,
            elapsed_ms_since(&gap_start),
            written_bytes,
            read_bytes as u64,
        );
    }
}

/// The client's next upload chunk. The buffer `batch` coalesces chunks in is
/// kept while chunks keep coming, and given back once none has come for
/// [`TCP_BRIDGE_COALESCE_BUFFER_IDLE`] or the upload ends, so a flow whose
/// upload is idle holds none.
async fn recv_stack_upload(
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    batch: &mut BytesMut,
) -> Option<StackToRemoteData> {
    if batch.capacity() > 0 {
        // `recv` is cancel safe: a chunk is never lost to the timeout.
        if let Ok(Some(data)) =
            tokio::time::timeout(TCP_BRIDGE_COALESCE_BUFFER_IDLE, from_stack.recv()).await
        {
            return Some(data);
        }
        *batch = BytesMut::new();
    }
    from_stack.recv().await
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "upload batching keeps reusable scratch state and diagnostics explicit"
)]
async fn write_stack_batch_to_remote<W>(
    remote_writer: &mut W,
    target: &Target,
    outbound_tag: Option<&str>,
    first: StackToRemoteData,
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    tun: &TunEndpoint,
    policy: TcpUploadBridgePolicy,
    batch: &mut BytesMut,
    reservations: &mut Vec<TcpUploadReservation>,
    traffic: Option<&ConnectionTraffic>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_stack_batch_to_remote_with_pacer(
        remote_writer,
        target,
        outbound_tag,
        first,
        from_stack,
        tun,
        policy,
        batch,
        reservations,
        traffic,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "upload batching keeps reusable scratch state and diagnostics explicit"
)]
async fn write_stack_batch_to_remote_with_pacer<W>(
    remote_writer: &mut W,
    target: &Target,
    outbound_tag: Option<&str>,
    first: StackToRemoteData,
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    tun: &TunEndpoint,
    policy: TcpUploadBridgePolicy,
    batch: &mut BytesMut,
    reservations: &mut Vec<TcpUploadReservation>,
    traffic: Option<&ConnectionTraffic>,
    mut pacer: Option<&mut UploadPacer>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    batch.clear();
    reservations.clear();

    let decision = match (&mut pacer, &first.reservation) {
        (Some(pacer), Some(reservation)) => {
            let now = StdInstant::now();
            let flow_pending = reservation
                .flow
                .as_ref()
                .map_or(first.len(), |pending| pending.load(Ordering::Relaxed));
            let sojourn = now.saturating_duration_since(first.enqueued_at);
            pacer.evaluate(
                now,
                policy,
                reservation.state.pending_bytes(),
                reservation.state.hard_total_bytes(),
                flow_pending,
                sojourn,
            )
        }
        _ => UploadPacerDecision {
            coalesce_bytes: TCP_BRIDGE_COALESCE_BYTES,
            max_batch_bytes: policy.max_batch_bytes,
            paced: false,
        },
    };
    let coalesce_bytes = decision.coalesce_bytes;
    let effective_max_batch_bytes = decision.max_batch_bytes;

    let can_batch_more = policy.max_batch_messages > 1 && first.len() < effective_max_batch_bytes;
    let second = can_batch_more.then(|| from_stack.try_recv().ok()).flatten();

    if second.is_none() {
        let batch_bytes = first.len();
        let write_start = StdInstant::now();
        let write_result = remote_writer.write_all(&first.data).await;
        let write_duration_ms = elapsed_ms_since(&write_start);
        tun.record_tcp_remote_write_wait(write_duration_ms);
        record_tcp_remote_write_slow_event(
            tun,
            target,
            outbound_tag,
            write_duration_ms,
            batch_bytes,
            1,
        );
        write_result?;
        tun.record_tcp_remote_written(batch_bytes);
        if let Some(traffic) = traffic {
            traffic.record_uplink(batch_bytes as u64);
        }
        let flush_start = StdInstant::now();
        let flush_result = remote_writer.flush().await;
        tun.record_tcp_remote_flush_wait(elapsed_ms_since(&flush_start));
        flush_result?;
        tun.record_tcp_remote_write_batch(1, batch_bytes);
        if let Some(pacer) = pacer {
            pacer.record_written(batch_bytes, decision.paced);
        }
        return Ok(());
    }

    let mut batch_messages = 0usize;
    let mut batch_bytes = 0usize;
    let write_start = StdInstant::now();
    let mut write_result = Ok(());
    let mut queued = second;
    let mut next = Some(first);
    while let Some(mut item) = next.take() {
        if let Some(reservation) = item.reservation.take() {
            reservations.push(reservation);
        }
        batch_messages = batch_messages.saturating_add(1);
        batch_bytes = batch_bytes.saturating_add(item.data.len());
        // Coalesce chunks into writes of up to `coalesce_bytes` (`<=
        // TCP_BRIDGE_COALESCE_BYTES`). The copy buffer never grows past that,
        // so it is reused rather than reallocated as fresh pages for every batch.
        if batch.len() + item.data.len() > coalesce_bytes && !batch.is_empty() {
            write_result = remote_writer.write_all(batch).await;
            batch.clear();
            if write_result.is_err() {
                break;
            }
        }
        if item.data.len() > coalesce_bytes {
            write_result = remote_writer.write_all(&item.data).await;
            if write_result.is_err() {
                break;
            }
        } else {
            batch.extend_from_slice(&item.data);
        }
        if batch_messages >= policy.max_batch_messages || batch_bytes >= effective_max_batch_bytes {
            break;
        }
        next = queued.take().or_else(|| from_stack.try_recv().ok());
    }
    if write_result.is_ok() && !batch.is_empty() {
        write_result = remote_writer.write_all(batch).await;
    }
    batch.clear();
    let write_duration_ms = elapsed_ms_since(&write_start);
    tun.record_tcp_remote_write_wait(write_duration_ms);
    record_tcp_remote_write_slow_event(
        tun,
        target,
        outbound_tag,
        write_duration_ms,
        batch_bytes,
        batch_messages,
    );
    write_result?;
    tun.record_tcp_remote_written(batch_bytes);
    if let Some(traffic) = traffic {
        traffic.record_uplink(batch_bytes as u64);
    }
    let flush_start = StdInstant::now();
    let flush_result = remote_writer.flush().await;
    tun.record_tcp_remote_flush_wait(elapsed_ms_since(&flush_start));
    flush_result?;
    tun.record_tcp_remote_write_batch(batch_messages, batch_bytes);
    if let Some(pacer) = pacer {
        pacer.record_written(batch_bytes, decision.paced);
    }
    // The written bytes no longer occupy the flow's upload budget. Holding the
    // reservations until the next batch would stall a stack that waits for
    // this flow's room before reading the data which starts that batch.
    reservations.clear();
    Ok(())
}

fn handle_udp_packet(
    packet: UdpTunPacket,
    original_packet: Bytes,
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    udp_tasks: &mut JoinSet<()>,
) {
    let key = UdpFlowKey::new(packet.client, packet.target);

    match flow_budget_state.admit_udp_flow(flows, key) {
        UdpFlowAdmission::Existing => {}
        UdpFlowAdmission::Admit { sequence, permit } => {
            let Some(restored_target) =
                context.restored_target_from_endpoint(packet.target, RoutingNetwork::Udp)
            else {
                return;
            };
            let provenance = restored_target.provenance;
            let target = restored_target.target;
            let udp_timing_start = context
                .tun_runtime_options
                .collect_tcp_timings
                .then(StdInstant::now);
            // Kept for an ICMP reply until the flow is routed; see
            // `UdpTunPacket::detached`.
            let original_packet = Bytes::copy_from_slice(&original_packet);
            let opened = open_udp_flow(
                flows,
                key,
                sequence,
                permit,
                &context.udp_task_permits,
                flow_budget_state,
                udp_tasks,
                &context.stack_tx,
                |from_stack| {
                    bridge_udp_flow(
                        key,
                        sequence,
                        target,
                        provenance,
                        original_packet,
                        context.clone(),
                        from_stack,
                        shutdown,
                        udp_timing_start,
                    )
                },
            );
            if !opened {
                return;
            }
        }
        UdpFlowAdmission::Drop => return,
    }

    forward_udp_payload(flows, key, packet.payload, flow_budget_state);
}

/// Puts an admitted flow into the table and starts its bridge on the queue
/// the flow's datagrams go to. The flow holds `evicted_permit`, the permit of
/// the flow it takes the place of, or else one of `task_permits`; false when
/// there is neither, and the datagram that asked for the flow is dropped.
#[expect(
    clippy::too_many_arguments,
    reason = "the flow table, its permit pool and its task set are separate borrows of the TUN loop"
)]
fn open_udp_flow<B>(
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    key: UdpFlowKey,
    generation: u64,
    evicted_permit: Option<OwnedSemaphorePermit>,
    task_permits: &Arc<Semaphore>,
    flow_budget_state: &mut FlowBudgetState,
    udp_tasks: &mut JoinSet<()>,
    stack_tx: &mpsc::Sender<StackEvent>,
    bridge: impl FnOnce(UdpIngress) -> B,
) -> bool
where
    B: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(permit) =
        evicted_permit.or_else(|| try_acquire_udp_task_permit(task_permits, flow_budget_state))
    else {
        return false;
    };
    let (to_remote, from_stack) = mpsc::channel(UDP_BRIDGE_CHANNEL_DEPTH);
    let task = udp_tasks.spawn(close_udp_flow_after(
        stack_tx.clone(),
        key,
        generation,
        bridge(from_stack.into()),
    ));
    flows.insert(
        key,
        UdpFlow {
            to_remote,
            queued: flow_budget_state.udp_queued_bytes_for_new_flow(),
            generation,
            last_used_sequence: generation,
            task: Some(task),
            permit: Some(permit),
        },
    );
    true
}

/// Queues one datagram for an admitted flow. A full queue, by datagrams or
/// by the profile's byte limits, drops only this datagram and keeps the flow,
/// as Xray's TUN packet queue does; a closed queue means the bridge task
/// ended, so the flow is forgotten.
fn forward_udp_payload(
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    key: UdpFlowKey,
    payload: Bytes,
    flow_budget_state: &mut FlowBudgetState,
) {
    let Some(flow) = flows.get(&key) else {
        return;
    };
    if !flow_budget_state.udp_queue_has_room(&flow.queued, payload.len()) {
        flow_budget_state.record_udp_channel_drop();
        return;
    }
    // The queue may hold the datagram for a while: give it its own
    // allocation instead of a share of the TUN read buffer.
    let datagram = QueuedDatagram::new(Bytes::copy_from_slice(&payload), Arc::clone(&flow.queued));
    match flow.to_remote.try_send(datagram) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => flow_budget_state.record_udp_channel_drop(),
        Err(mpsc::error::TrySendError::Closed(_)) => {
            flow_budget_state.record_udp_channel_drop();
            flows.remove(&key);
        }
    }
}

fn try_acquire_udp_task_permit(
    permits: &Arc<Semaphore>,
    flow_budget_state: &mut FlowBudgetState,
) -> Option<OwnedSemaphorePermit> {
    match Arc::clone(permits).try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            flow_budget_state.record_udp_budget_drop();
            None
        }
    }
}

/// Ends a UDP flow once its bridge is over, whichever way: returned with or
/// without a close of its own, or panicked. The flow would otherwise keep its
/// place in the table, and its task permit, until the next datagram found the
/// queue closed and was dropped for it. A close sent twice is harmless: the
/// table no longer has the generation.
async fn close_udp_flow_after(
    stack_tx: mpsc::Sender<StackEvent>,
    key: UdpFlowKey,
    generation: u64,
    bridge: impl std::future::Future<Output = ()>,
) {
    // The bridge is not polled again after a panic and is dropped here, so no
    // state it left half-changed is seen. The panic goes on to the task's
    // `JoinError` once the flow is closed.
    let outcome = AssertUnwindSafe(bridge).catch_unwind().await;
    let _ = stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP bridge owns flow identity, routing, cancellation, and timing state"
)]
async fn bridge_udp_flow(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    provenance: FakeIpTargetProvenance,
    first_packet: Bytes,
    mut context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    udp_timing_start: Option<StdInstant>,
) {
    let Some(first_payload) = read_first_tun_udp_payload(&mut from_stack, &mut shutdown).await
    else {
        return;
    };
    let (sniffed_target, from_stack) = sniff_tun_udp_target(
        &context,
        &target,
        provenance,
        &first_payload,
        from_stack,
        &mut shutdown,
    )
    .await;
    let sniffed_protocol = sniffed_target.sniffed_protocol;
    let route_target = sniffed_target.route_target;
    let mut dial_target = sniffed_target.dial_target;
    if context.tun_router.is_some()
        && provenance == FakeIpTargetProvenance::InPoolUnmapped
        && matches!(dial_target.addr, RoutingTargetAddr::Ip(_))
    {
        return;
    }
    let route = xray_config::RouteContext {
        source: Some(key.client.socket_addr()),
        protocol: sniffed_target
            .protocol
            .map(crate::sniffing::SniffedProtocol::name),
        ..xray_config::RouteContext::inbound(context.inbound_tag.as_deref())
    };
    let selection = if let Some(router) = &context.tun_router {
        let real_ip = (provenance == FakeIpTargetProvenance::Outside).then_some(key.target.addr);
        let chosen = tokio::select! {
            biased;
            () = wait_for_tun_shutdown(&mut shutdown) => return,
            tag = crate::tun_route::select(
                router.as_ref(),
                Some(key.client.socket_addr()),
                key.target.socket_addr(),
                &route_target,
                &mut dial_target,
                real_ip,
                route.protocol,
                context.dns_resolver.as_ref(),
            ) => tag,
        };
        let Some(tag) = chosen else { return };
        context.outbound_router.tun_udp_outbound(&tag)
    } else {
        context
            .outbound_router
            .select_udp_session_outbound_with_tag_and_resolver(
                &route,
                &route_target,
                &dial_target,
                true,
                context.dns_resolver.as_ref(),
            )
            .await
    };
    let selected = match selection {
        Ok(outbound) => outbound,
        Err(_) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &route_target,
                    "udp outbound selection failed",
                );
            }
            context.tun.record_udp_open_error();
            return;
        }
    };

    if context.runtime_logger.is_enabled() {
        let selected_outbound =
            selected
                .tag
                .as_deref()
                .unwrap_or_else(|| match &selected.outbound {
                    UdpSessionOutbound::Transport(outbound) => {
                        crate::debug_log::udp_outbound_label(outbound)
                    }
                    UdpSessionOutbound::Dns(_) => "dns",
                    UdpSessionOutbound::Blackhole(_) => "blackhole",
                });
        crate::debug_log::log_route_decision(
            &context.runtime_logger,
            crate::debug_log::RouteDecisionLog {
                inbound_tag: context.inbound_tag.as_deref(),
                network: target.network,
                original_target: &target,
                sniffed_protocol,
                route_target: &route_target,
                dial_target: &dial_target,
                selected_outbound,
            },
        );
    }

    let connection = context.connection_registry.register(
        context.inbound_tag.clone(),
        selected.tag.clone(),
        dial_target.clone(),
    );
    let connection_close = connection.close_receiver();
    let outbound = match selected.outbound {
        UdpSessionOutbound::Transport(outbound) => outbound,
        UdpSessionOutbound::Dns(outbound) => {
            drop(first_packet);
            let Ok(dns_permit) = Arc::clone(&context.dns_udp_task_permits).try_acquire_owned()
            else {
                return;
            };
            bridge_udp_dns_outbound_flow(
                key,
                generation,
                dial_target,
                outbound,
                context,
                from_stack,
                shutdown,
                first_payload,
                dns_permit,
                connection,
                connection_close,
            )
            .await;
            return;
        }
        UdpSessionOutbound::Blackhole(blackhole) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_accepted(
                    &context.runtime_logger,
                    "tun",
                    &dial_target,
                    "blackhole",
                );
            }
            drop(first_payload);
            drop(first_packet);
            blackhole::absorb_blackholed_udp_flow(
                key, generation, blackhole, &context, from_stack, shutdown, connection,
            )
            .await;
            return;
        }
    };

    // A chain's outbound opens through its hops, with this flow's dialer.
    let outbound = match outbound
        .into_flow(
            &dial_target,
            context.bootstrap_dns_resolver(),
            &context.transport_dialer,
            // The flow's client, as the TCP path names its own.
            Some(InboundSource::udp(key.client.socket_addr())),
        )
        .await
    {
        Ok((outbound, None)) => outbound,
        Ok((outbound, Some(chained))) => {
            context.transport_dialer = Arc::new(chained);
            outbound
        }
        Err(error) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &dial_target,
                    error,
                );
            }
            context.tun.record_udp_open_error();
            return;
        }
    };
    if dial_target.port == 443 {
        if let UdpOutbound::Vless(outbound) = &outbound {
            if outbound.blocks_udp443() && !outbound.udp_uses_mux(&dial_target) {
                if let Some(reply) = icmp_port_unreachable_reply(&first_packet) {
                    let _ = context.tun.push_outbound(reply).await;
                }
                if context.runtime_logger.is_enabled() {
                    crate::debug_log::log_access_rejected(
                        &context.runtime_logger,
                        "tun",
                        &dial_target,
                        crate::CoreError::VisionUdp443Rejected,
                    );
                    context.runtime_logger.error(|| {
                        format!(
                            "Debug udpVisionUDP443Rejected target={} outbound=vless",
                            crate::debug_log::target_label(&dial_target)
                        )
                    });
                }
                context.tun.record_udp_vision_udp443_rejection();
                return;
            }
        }
    }
    // Only the rejection above answers the first packet; the flow may last
    // for minutes.
    drop(first_packet);

    match outbound {
        UdpOutbound::Freedom(freedom) => {
            let domain_strategy = freedom.domain_strategy().for_original_ip(key.target.addr);
            // Replies still come from the flow's own destination.
            let dial_target = freedom.redirect(&dial_target).unwrap_or(dial_target);
            bridge_udp_freedom_flow(
                key,
                generation,
                dial_target,
                domain_strategy,
                freedom,
                context,
                from_stack,
                shutdown,
                udp_timing_start,
                first_payload,
                connection,
                connection_close,
            )
            .await;
        }
        UdpOutbound::Vless(outbound) if !outbound.udp_uses_mux(&dial_target) => {
            bridge_udp_vless_flow(
                key,
                generation,
                dial_target,
                provenance,
                outbound,
                selected.node,
                context,
                from_stack,
                shutdown,
                udp_timing_start,
                first_payload,
                connection,
                connection_close,
            )
            .await;
        }
        // Trojan, SOCKS, VMess, Shadowsocks, Hysteria, WireGuard, and VLESS
        // flows owned by its Mux pool share the datagram relay.
        outbound => {
            datagram::bridge(
                key,
                generation,
                dial_target,
                outbound,
                selected.node,
                context,
                from_stack,
                shutdown,
                first_payload,
                connection,
                connection_close,
            )
            .await
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "TUN DNS UDP flow owns flow identity, routing, shutdown, and admission"
)]
async fn bridge_udp_dns_outbound_flow(
    key: UdpFlowKey,
    generation: u64,
    routed_target: Target,
    outbound: DnsOutbound,
    context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    first_payload: Bytes,
    _dns_permit: OwnedSemaphorePermit,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
) {
    let client = key.client.into_endpoint();
    let response_source = key.target.into_endpoint();
    let path_payload_cap = dns_proxy::dns_udp_path_payload_cap(context.tun.mtu(), response_source);
    let idle_cap = outbound.conn_idle_timeout();
    let mut tx_packets: u64 = 0;
    let mut rx_packets: u64 = 0;
    let mut pending_payload = Some(first_payload);
    let traffic = connection.traffic();
    connection.mark_active();

    loop {
        let payload = match pending_payload.take() {
            Some(payload) => payload,
            None => {
                let idle_timeout =
                    adaptive_udp_idle_timeout(tx_packets, rx_packets, Some(idle_cap));
                tokio::select! {
                    biased;
                    () = wait_for_connection_close(&mut connection_close) => break,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    () = sleep(idle_timeout) => break,
                    payload = from_stack.recv() => {
                        let Some(payload) = payload else {
                            break;
                        };
                        payload
                    }
                }
            }
        };

        let payload_len = payload.len();
        let outcome = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => break,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            outcome = context.dns_outbound_runtime.execute_message(
                &outbound,
                &routed_target,
                payload,
                crate::dns_outbound_runtime::DnsClientTransport::Udp { path_payload_cap },
            ) => outcome,
        };
        tx_packets = tx_packets.saturating_add(1);
        traffic.record_uplink(payload_len as u64);
        let crate::dns_outbound_runtime::DnsMessageOutcome::Reply(response) = outcome else {
            continue;
        };
        rx_packets = rx_packets.saturating_add(1);
        traffic.record_downlink(response.len() as u64);
        let sent = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => false,
            changed = shutdown.changed() => changed.is_ok() && !*shutdown.borrow(),
            sent = context.send_udp_reply_direct(response_source, client, &response) => sent,
        };
        if !sent {
            break;
        }
    }

    let _ = context
        .stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    connection.finish();
}

async fn read_first_tun_udp_payload(
    from_stack: &mut UdpIngress,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<Bytes> {
    tokio::select! {
        changed = shutdown.changed() => {
            if changed.is_err() || *shutdown.borrow() {
                None
            } else {
                from_stack.recv().await
            }
        }
        payload = from_stack.recv() => payload,
    }
}

struct TunUdpSniffedTarget {
    route_target: Target,
    dial_target: Target,
    sniffed_protocol: Option<xray_config::SniffingDestination>,
    /// The protocol routing sees.
    protocol: Option<crate::sniffing::SniffedProtocol>,
}

impl TunUdpSniffedTarget {
    fn original(target: &Target) -> Self {
        Self {
            route_target: target.clone(),
            dial_target: target.clone(),
            sniffed_protocol: None,
            protocol: None,
        }
    }

    fn from_sniffed(
        target: &Target,
        provenance: FakeIpTargetProvenance,
        sniffed: Option<crate::sniffing::Sniffed>,
    ) -> Self {
        let protocol = sniffed.as_ref().map(|sniffed| sniffed.protocol);
        let Some(mut sniffed) = sniffed
            .and_then(|sniffed| sniffed.target)
            .filter(|_| provenance != FakeIpTargetProvenance::Mapped)
        else {
            return Self {
                protocol,
                ..Self::original(target)
            };
        };
        if provenance == FakeIpTargetProvenance::InPoolUnmapped {
            sniffed.dial_target = sniffed.route_target.clone();
        }
        let sniffed_protocol = Some(sniffed.protocol);
        Self {
            route_target: sniffed.route_target,
            dial_target: sniffed.dial_target,
            sniffed_protocol,
            protocol,
        }
    }
}

async fn sniff_tun_udp_target(
    context: &TunRuntimeContext,
    target: &Target,
    provenance: FakeIpTargetProvenance,
    first_payload: &[u8],
    from_stack: UdpIngress,
    shutdown: &mut watch::Receiver<bool>,
) -> (TunUdpSniffedTarget, UdpIngress) {
    let routes_by_protocol = context.outbound_router.sniffed_routing().protocol;
    let mapped = provenance == FakeIpTargetProvenance::Mapped;
    let config = context
        .sniffing
        .as_ref()
        .filter(|_| !mapped || routes_by_protocol)
        .filter(|config| crate::sniffing::should_sniff_udp(Some(config), routes_by_protocol));
    let (sniffed, from_stack) = match config {
        Some(config) => sniff_udp_flow(config, target, first_payload, from_stack, shutdown).await,
        None => (None, from_stack),
    };
    let mut sniffed = TunUdpSniffedTarget::from_sniffed(target, provenance, sniffed);
    sniffed.protocol =
        crate::sniffing::routing_protocol(sniffed.protocol, mapped, context.sniffing.as_ref());
    (sniffed, from_stack)
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP freedom bridge receives bounded per-flow runtime state explicitly"
)]
async fn bridge_udp_freedom_flow(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    domain_strategy: DomainStrategy,
    freedom: FreedomOutbound,
    context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    udp_timing_start: Option<StdInstant>,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
) {
    let resolver = DomainStrategyResolver::new(context.dns_resolver.as_ref(), domain_strategy);
    let rules = freedom.final_rules();
    let resolved = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = final_rules::resolve_udp_destination(&target, &resolver, rules) => result,
    };
    let (target_addr, addresses) = match resolved {
        Ok(resolved) => resolved,
        Err(_) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &target,
                    "udp target resolution failed",
                );
            }
            context.tun.record_udp_open_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    if let Some(rule) = final_rules::blocking_rule(rules, xray_config::Network::Udp, addresses) {
        // Xray-core holds the blocked flow, discarding its datagrams, so they
        // are not dispatched again until the block delay passes.
        let deadline = TokioInstant::now() + final_rules::block_delay(rule);
        drop(first_payload);
        connection.mark_active();
        absorb_udp_datagrams_until(
            &mut from_stack,
            &mut shutdown,
            &mut connection_close,
            UDP_IDLE_TIMEOUT,
            Some(deadline),
        )
        .await;
        let _ = context
            .stack_tx
            .send(StackEvent::UdpClosed { key, generation })
            .await;
        connection.finish();
        return;
    }
    let bind_addr = match target_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = match tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = UdpSocket::bind(bind_addr) => result,
    } {
        Ok(socket) => socket,
        Err(_) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &target,
                    "udp socket bind failed",
                );
            }
            context.tun.record_udp_open_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    // The socket takes freedom's socket options, as Xray-core's does.
    let dialer = freedom.dialer(&context.transport_dialer);
    if protect_udp_socket(&socket, dialer.socket_protector()).is_err() {
        if context.runtime_logger.is_enabled() {
            crate::debug_log::log_access_rejected(
                &context.runtime_logger,
                "tun",
                &target,
                "udp socket protect failed",
            );
        }
        context.tun.record_udp_open_error();
        let _ = context
            .stack_tx
            .send(StackEvent::UdpClosed { key, generation })
            .await;
        return;
    }
    // Under `finalmask.udp`, every datagram of the flow, the PROXY header
    // and the noises included, goes through the masks.
    let masked = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = freedom.udp_socket(socket, target_addr, dialer.socket_protector_arc()) => result,
    };
    let socket = match masked {
        Ok(socket) => socket,
        Err(_) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &target,
                    "udp masks failed to open",
                );
            }
            context.tun.record_udp_open_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    if let Some(version) = freedom.proxy_protocol() {
        // Xray-core writes the header as a datagram of its own.
        let header = proxy_protocol::header(
            version,
            Some(InboundSource::udp(key.client.socket_addr())),
            RoutingNetwork::Udp,
            target_addr,
        );
        let sent = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => return,
            result = socket.send_to(&header, target_addr) => result,
        };
        if sent.is_err() {
            context.tun.record_udp_remote_write_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    }
    // Xray-core's noise writer goes after the header, before the payload.
    let noise_sent = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = freedom.send_udp_noises(&socket, target_addr) => result,
    };
    let Ok(noise_len) = noise_sent else {
        context.tun.record_udp_remote_write_error();
        let _ = context
            .stack_tx
            .send(StackEvent::UdpClosed { key, generation })
            .await;
        return;
    };
    connection.mark_active();
    let traffic = connection.traffic();
    traffic.record_uplink(noise_len);
    context.tun.record_udp_remote_open(target.port == 443);
    if context.runtime_logger.is_enabled() {
        crate::debug_log::log_access_accepted(&context.runtime_logger, "tun", &target, "freedom");
    }
    if let Some(start) = udp_timing_start {
        let mut timing = UdpFirstResponseTimingEnabled::new(start);
        bridge_udp_freedom_flow_loop(
            key,
            generation,
            target,
            target_addr,
            socket,
            rules,
            context,
            from_stack,
            shutdown,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    } else {
        let mut timing = UdpFirstResponseTimingDisabled;
        bridge_udp_freedom_flow_loop(
            key,
            generation,
            target,
            target_addr,
            socket,
            rules,
            context,
            from_stack,
            shutdown,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn bridge_udp_freedom_flow_loop<T>(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    target_addr: SocketAddr,
    socket: crate::outbound::FreedomUdpSocket,
    rules: &[xray_config::FreedomFinalRule],
    context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    timing: &mut T,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
    traffic: Arc<ConnectionTraffic>,
) where
    T: UdpFirstResponseTiming,
{
    let client = key.client.into_endpoint();
    let response_source = key.target.into_endpoint();
    let mut masked_buffer = Vec::new();
    let first_payload_len = first_payload.len();
    let first_sent = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = socket.send_to(&first_payload, target_addr) => result,
    };
    if first_sent.is_err() {
        context.tun.record_udp_remote_write_error();
        let _ = context
            .stack_tx
            .send(StackEvent::UdpClosed { key, generation })
            .await;
        return;
    }
    context.tun.record_udp_remote_written(first_payload_len);
    traffic.record_uplink(first_payload_len as u64);
    timing.record_written(first_payload_len);
    let mut tx_packets: u64 = 1;
    let mut rx_packets: u64 = 0;

    loop {
        let idle_timeout = adaptive_udp_idle_timeout(tx_packets, rx_packets, None);
        tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => break,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = sleep(idle_timeout) => {
                break;
            }
            payload = from_stack.recv() => {
                let Some(payload) = payload else {
                    break;
                };
                let payload_len = payload.len();
                if socket.send_to(&payload, target_addr).await.is_err() {
                    context.tun.record_udp_remote_write_error();
                    break;
                }
                tx_packets = tx_packets.saturating_add(1);
                context.tun.record_udp_remote_written(payload_len);
                traffic.record_uplink(payload_len as u64);
                timing.record_written(payload_len);
            }
            received = recv_freedom_udp_datagram(
                &socket,
                &mut masked_buffer,
                context.runtime_policy.bridge_read_buffer_size,
            ) => {
                let Ok((payload, source)) = received else {
                    context.tun.record_udp_remote_read_error();
                    break;
                };
                let len = payload.len();
                if final_rules::blocks(rules, xray_config::Network::Udp, source) {
                    continue;
                }
                rx_packets = rx_packets.saturating_add(1);
                timing.record_first_response(context.tun.as_ref(), &target, len);
                context.tun.record_udp_remote_read(len);
                traffic.record_downlink(len as u64);
                if !context
                    .send_udp_reply_direct(response_source, client, &payload)
                    .await
                {
                    break;
                }
            }
        }
    }

    let _ = context
        .stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    connection.finish();
}

async fn recv_freedom_udp_datagram(
    socket: &crate::outbound::FreedomUdpSocket,
    masked_buffer: &mut Vec<u8>,
    read_buffer_size: usize,
) -> std::io::Result<(Bytes, SocketAddr)> {
    if read_buffer_size >= DESKTOP_BRIDGE_READ_BUFFER_SIZE {
        socket
            .recv_datagram::<DESKTOP_BRIDGE_READ_BUFFER_SIZE>(masked_buffer)
            .await
    } else {
        socket
            .recv_datagram::<BRIDGE_READ_BUFFER_SIZE>(masked_buffer)
            .await
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "flow bridge task receives shared runtime state explicitly"
)]
async fn bridge_udp_vless_flow(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    provenance: FakeIpTargetProvenance,
    outbound: Box<VlessTcpOutbound>,
    node: OutboundNodeId,
    context: TunRuntimeContext,
    from_stack: UdpIngress,
    shutdown: watch::Receiver<bool>,
    udp_timing_start: Option<StdInstant>,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
) {
    // Regular xtls-rprx-vision cannot carry UDP/443 (QUIC); reject it
    // unconditionally as upstream xray-core does. xtls-rprx-vision-udp443 still
    // allows it. This is the backstop for any packet that reaches VLESS opening
    // without the flow-level ICMP rejection running first.
    let options = VlessUdpOpenOptions::default();
    let open_timeout =
        effective_policy_for_level(&context.config, Some(outbound.user().level)).handshake;
    let opened = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = crate::outbound::datagram::within_handshake(
            open_timeout,
            open_vless_udp_stream_with_resolver_dialer_and_options(
                &outbound,
                &target,
                context.bootstrap_dns_resolver(),
                &context.transport_dialer,
                options,
            ),
        ) => result,
    };
    let (stream, framing) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            context.outbound_router.report_open_error(node, &error);
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &target,
                    &error,
                );
                context.runtime_logger.error(|| {
                    format!(
                        "Debug udpOpenError target={} outbound=vless error=<redacted>",
                        crate::debug_log::target_label(&target)
                    )
                });
            }
            context.tun.record_udp_open_error();
            context.connection_registry.record_failure(
                false,
                "dial",
                crate::connection::classify_core_error(&error),
                None,
                Some(target.port),
            );
            if matches!(error, crate::CoreError::VisionUdp443Rejected) {
                context.tun.record_udp_vision_udp443_rejection();
            }
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    connection.mark_active();
    let traffic = connection.traffic();
    context.tun.record_udp_remote_open(target.port == 443);
    if context.runtime_logger.is_enabled() {
        crate::debug_log::log_access_accepted(&context.runtime_logger, "tun", &target, "vless");
    }

    let (mut remote_reader, mut remote_writer) = tokio::io::split(stream);
    if let Some(start) = udp_timing_start {
        let mut timing = UdpFirstResponseTimingEnabled::new(start);
        bridge_udp_vless_flow_loop(
            key,
            generation,
            target,
            provenance,
            context,
            from_stack,
            shutdown,
            framing,
            &mut remote_reader,
            &mut remote_writer,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    } else {
        let mut timing = UdpFirstResponseTimingDisabled;
        bridge_udp_vless_flow_loop(
            key,
            generation,
            target,
            provenance,
            context,
            from_stack,
            shutdown,
            framing,
            &mut remote_reader,
            &mut remote_writer,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    }
}

/// The largest datagram a VLESS UDP stream relays intact. Xray servers read
/// one into an 8 KiB buffer: a larger XUDP frame ends the stream
/// (`common/mux/reader.go`), and a larger length-prefixed one leaves the
/// server as several datagrams (`proxy/vless/encoding/addons.go`).
pub(crate) const VLESS_UDP_MAX_PAYLOAD: usize = xray_proxy::mux::MAX_PAYLOAD;

/// Drops one datagram that its outbound path cannot carry, as a router would,
/// and sends the host the path MTU so a sender that sets DF (QUIC, PMTU
/// discovery) shrinks its datagrams; the flow stays up.
async fn reject_oversize_udp_datagram(
    context: &TunRuntimeContext,
    key: UdpFlowKey,
    payload: &[u8],
    max_payload: usize,
) {
    context.tun.record_udp_oversize_datagram();
    crate::outbound::datagram::log_oversize_udp_datagram(
        &context.runtime_logger,
        "tun",
        payload.len(),
        max_payload,
    );
    if let Some(reply) = icmp_packet_too_big_reply(
        key.client.into_endpoint(),
        key.target.into_endpoint(),
        payload,
        max_payload,
    ) {
        let _ = context.tun.push_outbound(reply).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn bridge_udp_vless_flow_loop<R, W, T>(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    provenance: FakeIpTargetProvenance,
    context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    framing: VlessUdpFraming,
    remote_reader: &mut R,
    remote_writer: &mut W,
    timing: &mut T,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
    traffic: Arc<ConnectionTraffic>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: UdpFirstResponseTiming,
{
    let fallback_source = key.target.into_endpoint();
    let client = key.client.into_endpoint();
    let global_id = udp_flow_global_id(key);
    let mut sent_xudp_new = false;
    let first_payload_len = first_payload.len();
    // An oversize first datagram is dropped like any later one; the stream
    // then opens with the next datagram that fits.
    let frame = if first_payload_len > VLESS_UDP_MAX_PAYLOAD {
        reject_oversize_udp_datagram(&context, key, &first_payload, VLESS_UDP_MAX_PAYLOAD).await;
        None
    } else {
        let frame = match framing {
            VlessUdpFraming::LengthPrefixed => encode_udp_packet(&first_payload),
            VlessUdpFraming::Xudp => {
                sent_xudp_new = true;
                encode_xudp_new_packet(&target, &first_payload, global_id)
            }
        };
        let Ok(frame) = frame else {
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        };
        Some(frame)
    };
    let mut initial_tx_packets: u64 = 0;
    if let Some(frame) = frame {
        let first_write = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => return,
            result = remote_writer.write_all(&frame) => result,
        };
        if first_write.is_err() {
            context.tun.record_udp_remote_write_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
        let first_flush = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => return,
            result = remote_writer.flush() => result,
        };
        if first_flush.is_err() {
            context.tun.record_udp_remote_write_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
        initial_tx_packets = 1;
        context.tun.record_udp_remote_written(first_payload_len);
        traffic.record_uplink(first_payload_len as u64);
        timing.record_written(first_payload_len);
    }

    // Run uplink writes and downlink reads concurrently so a stalled XHTTP/TLS
    // flush never blocks incoming real-time UDP responses (voice/video/games).
    let loop_start = TokioInstant::now();
    let last_activity_ms = AtomicU64::new(0);
    let tx_packets = AtomicU64::new(initial_tx_packets);
    let rx_packets = AtomicU64::new(0);
    let touch_activity = || {
        let elapsed = loop_start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        last_activity_ms.store(elapsed, Ordering::Relaxed);
    };
    let timing = std::sync::Mutex::new(timing);

    let uplink = async {
        const MAX_BURST_PACKETS: usize = 16;
        const MAX_BURST_BYTES: usize = 32 * 1024;
        let mut batch = Vec::with_capacity(4096);
        while let Some(first) = from_stack.recv().await {
            batch.clear();
            let mut batch_payload_bytes = 0usize;
            let mut batch_count = 0usize;
            let mut current = Some(first);
            while let Some(payload) = current.take() {
                let payload_len = payload.len();
                if payload_len > VLESS_UDP_MAX_PAYLOAD {
                    reject_oversize_udp_datagram(&context, key, &payload, VLESS_UDP_MAX_PAYLOAD)
                        .await;
                } else {
                    let frame = match framing {
                        VlessUdpFraming::LengthPrefixed => encode_udp_packet(&payload),
                        VlessUdpFraming::Xudp => {
                            if sent_xudp_new {
                                encode_xudp_keep_packet(Some(&target), &payload)
                            } else {
                                sent_xudp_new = true;
                                encode_xudp_new_packet(&target, &payload, global_id)
                            }
                        }
                    };
                    let Ok(frame) = frame else {
                        return;
                    };
                    batch.extend_from_slice(&frame);
                    batch_payload_bytes = batch_payload_bytes.saturating_add(payload_len);
                    batch_count += 1;
                }
                if batch_count >= MAX_BURST_PACKETS || batch.len() >= MAX_BURST_BYTES {
                    break;
                }
                current = from_stack.try_recv();
            }
            if batch.is_empty() {
                continue;
            }
            if remote_writer.write_all(&batch).await.is_err() {
                context.tun.record_udp_remote_write_error();
                return;
            }
            if remote_writer.flush().await.is_err() {
                context.tun.record_udp_remote_write_error();
                return;
            }
            tx_packets.fetch_add(batch_count as u64, Ordering::Relaxed);
            touch_activity();
            context.tun.record_udp_remote_written(batch_payload_bytes);
            traffic.record_uplink(batch_payload_bytes as u64);
            timing
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_written(batch_payload_bytes);
        }
    };

    let downlink = async {
        let mut responses = UdpResponseReader::default();
        loop {
            let packet = read_vless_udp_response(
                &mut responses,
                remote_reader,
                framing,
                fallback_source,
                client,
                provenance,
                &target,
            )
            .await;
            let (source, payload) = match packet {
                Ok(packet) => packet,
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::UnexpectedEof {
                        context.tun.record_udp_remote_closed();
                    } else {
                        context.tun.record_udp_remote_read_error();
                    }
                    return;
                }
            };
            rx_packets.fetch_add(1, Ordering::Relaxed);
            touch_activity();
            timing
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_first_response(context.tun.as_ref(), &target, payload.len());
            context.tun.record_udp_remote_read(payload.len());
            traffic.record_downlink(payload.len() as u64);
            if !context
                .send_udp_reply_direct(source, client, &payload)
                .await
            {
                return;
            }
        }
    };

    let idle_watch = async {
        let mut deadline = loop_start
            + adaptive_udp_idle_timeout(
                tx_packets.load(Ordering::Relaxed),
                rx_packets.load(Ordering::Relaxed),
                None,
            );
        loop {
            tokio::time::sleep_until(deadline).await;
            let last = loop_start + Duration::from_millis(last_activity_ms.load(Ordering::Relaxed));
            let timeout = adaptive_udp_idle_timeout(
                tx_packets.load(Ordering::Relaxed),
                rx_packets.load(Ordering::Relaxed),
                None,
            );
            let next = last + timeout;
            if next > TokioInstant::now() {
                deadline = next;
                continue;
            }
            return;
        }
    };

    tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => {}
        () = wait_for_tun_shutdown(&mut shutdown) => {}
        () = idle_watch => {}
        () = uplink => {}
        () = downlink => {}
    }

    let _ = context
        .stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    connection.finish();
}

fn admit_tcp_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    active_flow_count: usize,
    endpoint: IpEndpoint,
    context: &TunRuntimeContext,
) {
    let now = TokioInstant::now();
    if let Some(listener) = listeners.get_mut(&endpoint) {
        if sockets.get::<tcp::Socket>(listener.handle).is_listening() {
            listener.created_at = now;
        }
        return;
    }

    if listeners.len() >= MAX_IDLE_TCP_LISTENERS
        || !tcp_listener_capacity_available(
            context.runtime_policy.flows.tcp,
            active_flow_count,
            listeners.len(),
        )
    {
        prune_idle_tcp_listeners(sockets, listeners, now);
    }
    if listeners.len() >= MAX_IDLE_TCP_LISTENERS {
        evict_oldest_idle_tcp_listener(sockets, listeners);
    }

    if !tcp_listener_capacity_available(
        context.runtime_policy.flows.tcp,
        active_flow_count,
        listeners.len(),
    ) {
        record_tcp_admission_rejection(context, endpoint, "TUN TCP flow limit reached");
        return;
    }

    add_tcp_listener_with_target(
        sockets,
        listeners,
        endpoint,
        context.tun.mtu(),
        context.runtime_policy.flows.tcp_buffer_size,
        context.runtime_policy.flows.tcp_initial_rx_buffer_size,
    );
}

fn prune_idle_tcp_listeners(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    now: TokioInstant,
) -> Option<TokioInstant> {
    let mut next_expiry: Option<TokioInstant> = None;
    let mut expired = Vec::new();
    for (endpoint, listener) in listeners.iter() {
        let socket = sockets.get::<tcp::Socket>(listener.handle);
        let ttl = match socket.state() {
            tcp::State::Listen => TCP_LISTENER_IDLE_TTL,
            tcp::State::SynReceived => TCP_LISTEN_HANDSHAKE_TIMEOUT,
            tcp::State::Closed | tcp::State::TimeWait => {
                expired.push((*endpoint, listener.handle));
                continue;
            }
            _ => continue,
        };
        let due = listener.created_at + ttl;
        if now >= due {
            expired.push((*endpoint, listener.handle));
        } else {
            next_expiry = Some(next_expiry.map_or(due, |next| next.min(due)));
        }
    }
    for (endpoint, handle) in expired {
        listeners.remove(&endpoint);
        sockets.remove(handle);
    }
    next_expiry
}

fn evict_oldest_idle_tcp_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
) {
    let oldest = listeners
        .iter()
        .filter(|(_, listener)| {
            matches!(
                sockets.get::<tcp::Socket>(listener.handle).state(),
                tcp::State::Listen | tcp::State::SynReceived
            )
        })
        .min_by_key(|(_, listener)| {
            (
                sockets.get::<tcp::Socket>(listener.handle).state() != tcp::State::Listen,
                listener.created_at,
            )
        })
        .map(|(endpoint, listener)| (*endpoint, listener.handle));
    if let Some((endpoint, handle)) = oldest {
        listeners.remove(&endpoint);
        sockets.remove(handle);
    }
}

/// Receive buffer of a TUN TCP socket. Linux, Android and Darwin senders put
/// only whole segments into the advertised window, so a window smaller than a
/// few MSS stalls them on every burst; 32 KiB covers that up to MTU ~8232.
#[cfg(test)]
fn tcp_rx_buffer_size(mtu: usize) -> usize {
    tcp_rx_buffer_size_for_target(mtu, TCP_BUFFER_SIZE)
}

fn tcp_rx_buffer_size_for_target(mtu: usize, target_buffer_size: usize) -> usize {
    target_buffer_size.max(4 * mtu.saturating_sub(TCP_IPV4_HEADERS_LEN))
}

/// Compact non-zero receive-window floor used when tightening an idle
/// Desktop/Throughput TCP flow: at least 32 KiB and always at least 4 full
/// segments even at jumbo MTUs, never 0.
fn tcp_idle_rx_buffer_size(mtu: usize) -> usize {
    tcp_rx_buffer_size_for_target(mtu, TCP_IDLE_RX_BUFFER_SIZE)
}

/// Receive buffer a TUN TCP socket starts with: two segments at least. The
/// SYN fixes the window scale from the buffer's size, so a socket whose full
/// buffer needs a scale starts with all of it.
#[cfg(test)]
fn tcp_initial_rx_buffer_size(mtu: usize) -> usize {
    tcp_initial_rx_buffer_size_for_target(mtu, TCP_BUFFER_SIZE, TCP_INITIAL_RX_BUFFER_SIZE)
}

fn tcp_initial_rx_buffer_size_for_target(
    mtu: usize,
    target_buffer_size: usize,
    initial_rx_window: usize,
) -> usize {
    let full = tcp_rx_buffer_size_for_target(mtu, target_buffer_size);
    if full > usize::from(u16::MAX) {
        return full;
    }
    initial_rx_window
        .max(2 * mtu.saturating_sub(TCP_IPV4_HEADERS_LEN))
        .min(full)
}

/// Gives a socket its full receive buffer once its bridge reads the client's
/// first data. A flow whose client has sent nothing, such as a SYN that is
/// never completed, keeps the initial one. The larger window goes out as a
/// window update.
fn grow_tcp_recv_buffer(socket: &mut tcp::Socket<'static>, size: usize) {
    if socket.recv_capacity() < size {
        socket.grow_recv_buffer(vec![0; size]);
    }
    socket.set_receive_window_limit(size);
}

/// Gives a socket its send buffer once the remote has data for it.
fn grow_tcp_send_buffer(socket: &mut tcp::Socket<'static>, target_buffer_size: usize) {
    if socket.send_capacity() < target_buffer_size {
        socket.grow_send_buffer(vec![0; target_buffer_size]);
    }
}

/// Grows a socket's send buffer to its base tier (`512 KiB` on Desktop, `32 KiB`
/// on compact profiles) and promotes sustained active Desktop/Throughput flows
/// across `512 KiB -> 2 MiB -> 4 MiB` within [`DESKTOP_HOT_BUFFER_GLOBAL_BUDGET`].
fn promote_tcp_send_buffer(
    socket: &mut tcp::Socket<'static>,
    flow: &mut TcpFlow,
    flow_budget_state: &mut FlowBudgetState,
    base_send_buffer: usize,
) {
    let current_cap = socket.send_capacity();
    let send_active = flow.pending_remote_bytes >= TCP_DOWNLOAD_CHUNK_SIZE
        || socket.send_queue() > 0
        || current_cap >= base_send_buffer;
    if send_active {
        let desired =
            flow_budget_state.desired_hot_tcp_buffer_size(base_send_buffer, flow.tx_bytes);
        if desired > current_cap && desired > base_send_buffer {
            let prev_extra = flow.hot_send_extra;
            let (target, new_extra) = flow_budget_state.resolve_hot_tcp_buffer_target(
                base_send_buffer,
                prev_extra,
                flow.tx_bytes,
            );
            let delta = new_extra.saturating_sub(prev_extra);
            if target > current_cap && socket.grow_send_buffer(vec![0; target]) {
                flow.hot_send_extra = new_extra;
                return;
            }
            if delta > 0 {
                flow_budget_state.release_hot_buffer(delta);
            }
        }
    }
    grow_tcp_send_buffer(socket, base_send_buffer);
}

/// Opens a socket's receive window to its base tier (`512 KiB` on Desktop,
/// `max(32 KiB, 4 * MSS)` on compact profiles) and promotes sustained Desktop/
/// Throughput upload flows across `512 KiB -> 2 MiB -> 4 MiB` within
/// [`DESKTOP_HOT_BUFFER_GLOBAL_BUDGET`].
fn promote_tcp_recv_buffer(
    socket: &mut tcp::Socket<'static>,
    flow: &mut TcpFlow,
    flow_budget_state: &mut FlowBudgetState,
    base_rx_buffer: usize,
) {
    let current_cap = socket.recv_capacity();
    let desired = flow_budget_state.desired_hot_tcp_buffer_size(base_rx_buffer, flow.rx_bytes);
    let mut target = base_rx_buffer.saturating_add(flow.hot_recv_extra);

    if desired > current_cap && desired > base_rx_buffer {
        let prev_extra = flow.hot_recv_extra;
        let (candidate, new_extra) = flow_budget_state.resolve_hot_tcp_buffer_target(
            base_rx_buffer,
            prev_extra,
            flow.rx_bytes,
        );
        let delta = new_extra.saturating_sub(prev_extra);
        if candidate > current_cap && socket.grow_recv_buffer(vec![0; candidate]) {
            flow.hot_recv_extra = new_extra;
            target = candidate;
        } else if delta > 0 {
            flow_budget_state.release_hot_buffer(delta);
        }
    }

    grow_tcp_recv_buffer(socket, target);
    flow.recv_window_limit = target;
}

/// Gives back the send buffer of each flow whose remote has had nothing for
/// it for [`TCP_SEND_BUFFER_IDLE`] and whose bytes the app has all
/// acknowledged, on the housekeeping turn at `now`. A long-lived quiet flow (a
/// push channel, a keep-alive connection) otherwise holds its buffer until it
/// closes; [`promote_tcp_send_buffer`] gives it a new one with the remote's next
/// bytes. When a promoted hot flow releases its send buffer, its `hot_send_extra`
/// reservation is immediately returned to `flow_budget_state`.
///
/// Returns when the earliest buffer still held by an idle flow is due, for the
/// housekeeping turn that gives it back: the TUN loop has no periodic tick,
/// so a quiet flow is otherwise never looked at again.
#[cfg(test)]
fn release_idle_tcp_send_buffers(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    now: TokioInstant,
) -> Option<TokioInstant> {
    release_idle_tcp_send_buffers_with_budget(sockets, flows, None, now)
}

fn release_idle_tcp_send_buffers_with_budget(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    mut flow_budget_state: Option<&mut FlowBudgetState>,
    now: TokioInstant,
) -> Option<TokioInstant> {
    let mut next_release: Option<TokioInstant> = None;
    for (handle, flow) in flows {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        if socket.send_capacity() == 0 {
            if flow.hot_send_extra > 0 {
                if let Some(budget) = flow_budget_state.as_deref_mut() {
                    budget.release_hot_buffer(flow.hot_send_extra);
                }
                flow.hot_send_extra = 0;
            }
            flow.send_buffer_idle_since = None;
            continue;
        }
        if !flow.pending_remote.is_empty()
            || flow.has_deferred_remote_data
            || socket.send_queue() > 0
        {
            flow.send_buffer_idle_since = None;
            continue;
        }
        let idle_since = *flow.send_buffer_idle_since.get_or_insert(now);
        let due = idle_since + TCP_SEND_BUFFER_IDLE;
        if now < due {
            next_release = Some(next_release.map_or(due, |next| next.min(due)));
            continue;
        }
        // The send queue is empty, so smoltcp takes the empty buffer.
        if socket.shrink_send_buffer(Vec::new()) {
            if flow.hot_send_extra > 0 {
                if let Some(budget) = flow_budget_state.as_deref_mut() {
                    budget.release_hot_buffer(flow.hot_send_extra);
                }
                flow.hot_send_extra = 0;
            }
            flow.send_buffer_idle_since = None;
        }
    }
    next_release
}

/// Tightens the receive-window limit of each established TCP flow whose window
/// was expanded above [`tcp_idle_rx_buffer_size`] and whose upload path has sat
/// idle (`recv_queue() == 0` and no pending upload bytes) for
/// [`TCP_RECV_BUFFER_IDLE`].
///
/// Never sets the receive window to 0 bytes (avoiding TCP Zero Window stalls on
/// waking keepalive peers). `xray-smoltcp` v0.14.1 does not expose a
/// `shrink_recv_buffer` API to reallocate `rx_buffer`'s backing storage in
/// place, so `Socket::set_receive_window_limit(idle_target)` caps advertised
/// credit safely without violating RFC 7323 right-edge monotonicity while
/// `hot_recv_extra` remains accounted against the global hot-buffer cap until
/// the socket closes and frees its backing `Vec<u8>`.
fn release_idle_tcp_recv_buffers(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    mtu: usize,
    now: TokioInstant,
) -> Option<TokioInstant> {
    let idle_target = tcp_idle_rx_buffer_size(mtu);
    let mut next_release: Option<TokioInstant> = None;
    for (handle, flow) in flows {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        if flow.recv_window_limit <= idle_target {
            flow.recv_buffer_idle_since = None;
            continue;
        }
        if socket.state() != tcp::State::Established
            || socket.recv_queue() > 0
            || flow.upload_pending.load(Ordering::Relaxed) > 0
        {
            flow.recv_buffer_idle_since = None;
            continue;
        }
        let idle_since = *flow.recv_buffer_idle_since.get_or_insert(now);
        let due = idle_since + TCP_RECV_BUFFER_IDLE;
        if now < due {
            next_release = Some(next_release.map_or(due, |next| next.min(due)));
            continue;
        }
        socket.set_receive_window_limit(idle_target);
        flow.recv_window_limit = idle_target;
        flow.recv_buffer_idle_since = None;
    }
    next_release
}

fn tcp_listener_capacity_available(
    policy: TcpFlowBudgetPolicy,
    active_flow_count: usize,
    listener_count: usize,
) -> bool {
    active_flow_count.saturating_add(listener_count) < policy.max_active_flows
}

#[cfg(test)]
fn add_tcp_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    endpoint: IpEndpoint,
    mtu: usize,
) {
    add_tcp_listener_with_target(
        sockets,
        listeners,
        endpoint,
        mtu,
        TCP_BUFFER_SIZE,
        TCP_INITIAL_RX_BUFFER_SIZE,
    );
}

fn add_tcp_listener_with_target(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    endpoint: IpEndpoint,
    mtu: usize,
    target_buffer_size: usize,
    initial_rx_window: usize,
) {
    // A socket takes its full buffers only when it carries data: a SYN that
    // is never completed, or a flow whose outbound does not connect, holds
    // a few KiB instead of two full buffers. When `target_buffer_size`
    // requires RFC 1323 window scaling (> 64 KiB, such as Desktop's 512 KiB),
    // the backing RX buffer starts at full capacity so smoltcp negotiates the
    // window scale on SYN-ACK while `set_receive_window_limit` caps pre-open
    // advertised credit to `initial_rx_window` until the flow carries data.
    let initial_rx =
        tcp_initial_rx_buffer_size_for_target(mtu, target_buffer_size, initial_rx_window);
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; initial_rx]),
        tcp::SocketBuffer::new(Vec::new()),
    );
    let pre_open_window = initial_rx_window
        .max(2 * mtu.saturating_sub(TCP_IPV4_HEADERS_LEN))
        .min(initial_rx);
    if pre_open_window < initial_rx {
        socket.set_receive_window_limit(pre_open_window);
    }
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    // This socket terminates the host's local TUN link. Keep its existing
    // policy explicit when WireGuard enables smoltcp's Internet TCP features.
    // It asks for none of the loss recovery, the shorter retransmission timer
    // and the ACK without delay in a gap the assembler dropped that the
    // WireGuard and MASQUE stacks set on their sockets.
    socket.set_congestion_control(tcp::CongestionControl::None);
    if socket.listen(endpoint).is_ok() {
        listeners.insert(
            endpoint,
            TcpListenerState {
                handle: sockets.add(socket),
                created_at: TokioInstant::now(),
            },
        );
    }
}

fn record_tcp_admission_rejection(
    context: &TunRuntimeContext,
    endpoint: IpEndpoint,
    reason: &'static str,
) {
    let Some(target) = context.target_from_endpoint(endpoint, RoutingNetwork::Tcp) else {
        return;
    };

    record_tcp_target_rejection(context, &target, reason);
}

fn record_tcp_endpoint_rejection(
    context: &TunRuntimeContext,
    endpoint: IpEndpoint,
    reason: &'static str,
) {
    let Some(target) = target_from_endpoint_with_network(endpoint, RoutingNetwork::Tcp) else {
        return;
    };

    record_tcp_target_rejection(context, &target, reason);
}

fn record_tcp_target_rejection(context: &TunRuntimeContext, target: &Target, reason: &'static str) {
    context.tun.record_tcp_open_error();
    record_tcp_open_error_event(context.tun.as_ref(), target, None, reason);
    if context.runtime_logger.is_enabled() {
        crate::debug_log::log_access_rejected(&context.runtime_logger, "tun", target, reason);
        context.runtime_logger.error(|| {
            format!(
                "Debug tcpOpenError target={} outbound=unselected error=<redacted>",
                crate::debug_log::target_label(target)
            )
        });
    }
}

#[cfg(test)]
fn ipv4_udp_payload_for_destination(packet: &Bytes, destination_port: u16) -> Option<Bytes> {
    let parsed = parse_ipv4_udp_packet(packet)?;
    (parsed.target.port == destination_port).then_some(parsed.payload)
}

fn parse_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    match packet.first()? >> 4 {
        4 => parse_ipv4_udp_packet(packet),
        6 => parse_ipv6_udp_packet(packet),
        _ => None,
    }
}

fn parse_ipv4_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    let bytes = packet.as_ref();
    if bytes.len() < 28 {
        return None;
    }

    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    if header_len < 20 || bytes.len() < header_len + 8 || bytes[9] != UDP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < header_len + 8 || bytes.len() < total_len {
        return None;
    }

    let udp = &bytes[header_len..total_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }

    let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    let checksum = u16::from_be_bytes([udp[6], udp[7]]);
    if checksum != 0 && ipv4_udp_checksum(source, destination, &udp[..udp_len]) != 0 {
        return None;
    }

    Some(UdpTunPacket {
        client: IpEndpoint::new(
            IpAddress::Ipv4(source),
            u16::from_be_bytes([udp[0], udp[1]]),
        ),
        target: IpEndpoint::new(
            IpAddress::Ipv4(destination),
            u16::from_be_bytes([udp[2], udp[3]]),
        ),
        payload: packet.slice(header_len + 8..header_len + udp_len),
    })
}

fn parse_ipv6_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    let bytes = packet.as_ref();
    if bytes.len() < 48 || bytes[6] != UDP_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if payload_len < 8 || bytes.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&bytes[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&bytes[24..40]).ok()?;
    let udp = &bytes[40..40 + payload_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }
    if ipv6_transport_checksum(source, destination, UDP_PROTOCOL, &udp[..udp_len]) != 0 {
        return None;
    }

    Some(UdpTunPacket {
        client: IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Addr::from(source)),
            u16::from_be_bytes([udp[0], udp[1]]),
        ),
        target: IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Addr::from(destination)),
            u16::from_be_bytes([udp[2], udp[3]]),
        ),
        payload: packet.slice(48..40 + udp_len),
    })
}

fn build_udp_packet(source: IpEndpoint, destination: IpEndpoint, payload: &[u8]) -> Option<Bytes> {
    match (source.addr, destination.addr) {
        (IpAddress::Ipv4(source_addr), IpAddress::Ipv4(destination_addr)) => build_ipv4_udp_packet(
            source_addr,
            source.port,
            destination_addr,
            destination.port,
            payload,
        ),
        (IpAddress::Ipv6(source_addr), IpAddress::Ipv6(destination_addr)) => build_ipv6_udp_packet(
            source_addr,
            source.port,
            destination_addr,
            destination.port,
            payload,
        ),
        _ => None,
    }
}

fn endpoint_matches_client_family(source: IpEndpoint, client: IpEndpoint) -> bool {
    matches!(
        (source.addr, client.addr),
        (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) | (IpAddress::Ipv6(_), IpAddress::Ipv6(_))
    )
}

async fn read_vless_udp_response<R>(
    responses: &mut UdpResponseReader,
    reader: &mut R,
    framing: VlessUdpFraming,
    fallback_source: IpEndpoint,
    client: IpEndpoint,
    provenance: FakeIpTargetProvenance,
    target: &Target,
) -> std::io::Result<(IpEndpoint, Bytes)>
where
    R: AsyncRead + Unpin,
{
    match framing {
        VlessUdpFraming::LengthPrefixed => {
            let payload = responses.read_udp_packet(reader).await?;
            Ok((fallback_source, payload))
        }
        VlessUdpFraming::Xudp => {
            let packet = responses.read_xudp_packet(reader).await?;
            let force_fallback = provenance != FakeIpTargetProvenance::Outside
                || matches!(target.addr, RoutingTargetAddr::Domain(_));
            let source = if force_fallback {
                fallback_source
            } else {
                packet
                    .source
                    .as_ref()
                    .and_then(target_to_endpoint)
                    .filter(|source| endpoint_matches_client_family(*source, client))
                    .unwrap_or(fallback_source)
            };
            Ok((source, packet.payload))
        }
    }
}

fn target_to_endpoint(target: &Target) -> Option<IpEndpoint> {
    let addr = match &target.addr {
        RoutingTargetAddr::Ip(ip) => IpAddress::from(*ip),
        RoutingTargetAddr::Domain(_) => return None,
    };
    Some(IpEndpoint::new(addr, target.port))
}

fn build_ipv4_udp_packet(
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Bytes> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    let total_len = u16::try_from(total_len).ok()?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;

    let mut packet = vec![0; usize::from(total_len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = UDP_PROTOCOL;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let ip_checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let udp = &mut packet[20..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = nonzero_udp_checksum(ipv4_udp_checksum(source, destination, udp));
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(packet))
}

fn build_ipv6_udp_packet(
    source: Ipv6Addr,
    source_port: u16,
    destination: Ipv6Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Bytes> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;
    let mut packet = vec![0; 40 + udp_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    packet[6] = UDP_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    let udp = &mut packet[40..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = nonzero_udp_checksum(ipv6_transport_checksum(
        source.octets(),
        destination.octets(),
        UDP_PROTOCOL,
        udp,
    ));
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(packet))
}

fn tcp_syn_destination(packet: &[u8]) -> Option<IpEndpoint> {
    match packet.first()? >> 4 {
        4 => ipv4_tcp_syn_destination(packet),
        6 => ipv6_tcp_syn_destination(packet),
        _ => None,
    }
}

fn ipv4_tcp_syn_destination(packet: &[u8]) -> Option<IpEndpoint> {
    if packet.len() < 40 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 20 {
        return None;
    }
    if packet[9] != TCP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let tcp = &packet[header_len..];
    if !is_initial_tcp_syn(tcp) {
        return None;
    }

    let dst_addr = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some(IpEndpoint::new(IpAddress::Ipv4(dst_addr), dst_port))
}

fn ipv6_tcp_syn_destination(packet: &[u8]) -> Option<IpEndpoint> {
    if packet.len() < 60 || packet[6] != TCP_PROTOCOL {
        return None;
    }

    let tcp = &packet[40..];
    if !is_initial_tcp_syn(tcp) {
        return None;
    }

    let dst_addr = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some(IpEndpoint::new(IpAddress::Ipv6(dst_addr), dst_port))
}

fn is_initial_tcp_syn(tcp: &[u8]) -> bool {
    if tcp.len() < 20 {
        return false;
    }
    let flags = tcp[13];
    flags & 0x02 != 0 && flags & 0x10 == 0
}

fn icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    match packet.first()? >> 4 {
        4 => ipv4_icmp_echo_reply(packet),
        6 => ipv6_icmp_echo_reply(packet),
        _ => None,
    }
}

fn icmp_port_unreachable_reply(packet: &[u8]) -> Option<Bytes> {
    match packet.first()? >> 4 {
        4 => ipv4_icmp_udp_error(packet, IcmpUdpError::PortUnreachable),
        6 => ipv6_icmp_udp_error(packet, IcmpUdpError::PortUnreachable),
        _ => None,
    }
}

/// An ICMP error about a UDP datagram the host sent into the TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcmpUdpError {
    PortUnreachable,
    /// IPv4 "fragmentation needed" or IPv6 "packet too big" carrying the
    /// largest IP packet the path admits.
    PacketTooBig {
        mtu: u32,
    },
}

const IPV4_UDP_HEADERS_LEN: usize = 28;
const IPV6_UDP_HEADERS_LEN: usize = 48;
/// IPv6 hosts ignore a "packet too big" below the minimum link MTU (RFC 8021).
const IPV6_MIN_MTU: u32 = 1280;
/// The IPv4 minimum Linux keeps as a path MTU (`min_pmtu`).
const IPV4_MIN_PMTU: u32 = 552;

/// Rebuilds the datagram `client` sent to `target` and answers it with the
/// path MTU that `max_payload` leaves. `None` when no host would honour it,
/// and the datagram is still dropped.
fn icmp_packet_too_big_reply(
    client: IpEndpoint,
    target: IpEndpoint,
    payload: &[u8],
    max_payload: usize,
) -> Option<Bytes> {
    let original = build_udp_packet(client, target, payload)?;
    match client.addr {
        IpAddress::Ipv4(_) => {
            let mtu = u32::try_from(max_payload.checked_add(IPV4_UDP_HEADERS_LEN)?)
                .ok()?
                .min(u32::from(u16::MAX));
            (mtu >= IPV4_MIN_PMTU)
                .then(|| ipv4_icmp_udp_error(&original, IcmpUdpError::PacketTooBig { mtu }))?
        }
        IpAddress::Ipv6(_) => {
            let mtu = u32::try_from(max_payload.checked_add(IPV6_UDP_HEADERS_LEN)?).ok()?;
            (mtu >= IPV6_MIN_MTU)
                .then(|| ipv6_icmp_udp_error(&original, IcmpUdpError::PacketTooBig { mtu }))?
        }
    }
}

fn ipv4_icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    if packet.len() < 28 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 8 {
        return None;
    }
    if packet[9] != ICMPV4_PROTOCOL {
        return None;
    }
    if internet_checksum(&packet[..header_len]) != 0 {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len + 8 || packet.len() < total_len {
        return None;
    }

    let icmp = &packet[header_len..total_len];
    if icmp[0] != 8 || icmp[1] != 0 || internet_checksum(icmp) != 0 {
        return None;
    }

    let icmp_len = icmp.len();
    let total_len = 20 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    reply[8] = 64;
    reply[9] = ICMPV4_PROTOCOL;
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);

    reply[20..].copy_from_slice(icmp);
    reply[20] = 0;
    reply[22] = 0;
    reply[23] = 0;
    let icmp_checksum = internet_checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    let ip_checksum = internet_checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv6_icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    if packet.len() < 48 || packet[6] != ICMPV6_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < 8 || packet.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
    let icmp = &packet[40..40 + payload_len];
    if icmp[0] != 128
        || icmp[1] != 0
        || ipv6_transport_checksum(source, destination, ICMPV6_PROTOCOL, icmp) != 0
    {
        return None;
    }

    let total_len = 40 + payload_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x60;
    reply[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    reply[6] = ICMPV6_PROTOCOL;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&destination);
    reply[24..40].copy_from_slice(&source);

    reply[40..].copy_from_slice(icmp);
    reply[40] = 129;
    reply[42] = 0;
    reply[43] = 0;
    let checksum = ipv6_transport_checksum(destination, source, ICMPV6_PROTOCOL, &reply[40..]);
    reply[42..44].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv4_icmp_udp_error(packet: &[u8], error: IcmpUdpError) -> Option<Bytes> {
    if packet.len() < 28 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 8 || packet[9] != UDP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let original_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if original_len < header_len + 8 || packet.len() < original_len {
        return None;
    }

    let quote_len = (header_len + 8).min(original_len);
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    reply[8] = 64;
    reply[9] = ICMPV4_PROTOCOL;
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);

    {
        let icmp = &mut reply[20..];
        icmp[0] = 3;
        match error {
            IcmpUdpError::PortUnreachable => icmp[1] = 3,
            IcmpUdpError::PacketTooBig { mtu } => {
                icmp[1] = 4;
                icmp[6..8].copy_from_slice(&(mtu as u16).to_be_bytes());
            }
        }
        icmp[8..].copy_from_slice(&packet[..quote_len]);
        let checksum = internet_checksum(icmp);
        icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    }

    let ip_checksum = internet_checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv6_icmp_udp_error(packet: &[u8], error: IcmpUdpError) -> Option<Bytes> {
    if packet.len() < 48 || packet[6] != UDP_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < 8 || packet.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
    let original_len = 40 + payload_len;
    let quote_len = original_len.min(1232);
    let icmp_len = 8 + quote_len;
    let total_len = 40 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x60;
    reply[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    reply[6] = ICMPV6_PROTOCOL;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&destination);
    reply[24..40].copy_from_slice(&source);

    {
        let icmp = &mut reply[40..];
        match error {
            IcmpUdpError::PortUnreachable => {
                icmp[0] = 1;
                icmp[1] = 4;
            }
            IcmpUdpError::PacketTooBig { mtu } => {
                icmp[0] = 2;
                icmp[4..8].copy_from_slice(&mtu.to_be_bytes());
            }
        }
        icmp[8..].copy_from_slice(&packet[..quote_len]);
    }

    let checksum = ipv6_transport_checksum(destination, source, ICMPV6_PROTOCOL, &reply[40..]);
    reply[42..44].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn internet_checksum(data: &[u8]) -> u16 {
    internet_checksum_slices([data])
}

fn internet_checksum_slices<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> u16 {
    let mut sum = 0u64;
    let mut odd_byte = None;

    for mut part in parts {
        if let Some(high) = odd_byte.take() {
            let Some((&low, rest)) = part.split_first() else {
                odd_byte = Some(high);
                continue;
            };
            sum += u64::from(u16::from_be_bytes([high, low]));
            part = rest;
        }

        let mut chunks = part.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u64::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(&byte) = chunks.remainder().first() {
            odd_byte = Some(byte);
        }
    }

    if let Some(byte) = odd_byte {
        sum += u64::from(byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    let source = source.octets();
    let destination = destination.octets();
    let protocol = [0, UDP_PROTOCOL];
    let udp_len = (udp.len() as u16).to_be_bytes();
    internet_checksum_slices([
        source.as_slice(),
        destination.as_slice(),
        protocol.as_slice(),
        udp_len.as_slice(),
        udp,
    ])
}

fn nonzero_udp_checksum(checksum: u16) -> u16 {
    if checksum == 0 {
        u16::MAX
    } else {
        checksum
    }
}

fn xudp_boot_salt() -> u64 {
    static SALT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SALT.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let pid = u64::from(std::process::id());
        let addr_entropy = (&SALT as *const _ as usize) as u64;
        0xcbf2_9ce4_8422_2325u64
            ^ nanos.rotate_left(17)
            ^ pid.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ addr_entropy
    })
}

/// Xray XUDP Full-Cone NAT invariant: `GlobalID` depends ONLY on the client source
/// endpoint (`src_ip:src_port`) plus a per-process boot salt — never on `key.target` —
/// so STUN and P2P game/voice packets from the same local UDP socket share one
/// external NAT mapping on the proxy server.
fn udp_flow_global_id(key: UdpFlowKey) -> [u8; 8] {
    let mut hash = xudp_boot_salt();
    hash_endpoint(&mut hash, key.client);
    hash.to_be_bytes()
}

fn hash_endpoint(hash: &mut u64, endpoint: EndpointKey) {
    match endpoint.addr {
        IpAddr::V4(ip) => {
            for byte in ip.octets() {
                hash_byte(hash, byte);
            }
        }
        IpAddr::V6(ip) => {
            for byte in ip.octets() {
                hash_byte(hash, byte);
            }
        }
    }
    for byte in endpoint.port.to_be_bytes() {
        hash_byte(hash, byte);
    }
}

fn hash_byte(hash: &mut u64, byte: u8) {
    *hash ^= u64::from(byte);
    *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
}

fn ipv6_transport_checksum(
    source: [u8; 16],
    destination: [u8; 16],
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let payload_len = (payload.len() as u32).to_be_bytes();
    let protocol = [0, 0, 0, next_header];
    internet_checksum_slices([
        source.as_slice(),
        destination.as_slice(),
        payload_len.as_slice(),
        protocol.as_slice(),
        payload,
    ])
}

/// Lock-free runtime TCP MSS clamping state shared between [`crate::Core`] and
/// the TUN [`PacketDevice`].
///
/// Packed into one `AtomicU32`:
/// - `0`: unset (fall back to TUN link MTU default)
/// - `(1 << 16) | pmtu`: effective PMTU in bytes (IPv4 MSS = `pmtu - 40`, IPv6 MSS = `pmtu - 60`)
/// - `(2 << 16) | mss`: explicit TCP MSS cap in bytes
#[derive(Debug, Default)]
pub(crate) struct TunMssClamp {
    state: AtomicU32,
}

impl TunMssClamp {
    const MODE_NONE: u32 = 0;
    const MODE_PMTU: u32 = 1;
    const MODE_MSS: u32 = 2;
    const MIN_EFFECTIVE_TCP_MSS: u16 = 536;

    pub(crate) fn set_effective_tcp_mss(&self, mss: u16) {
        let packed = if mss == 0 {
            Self::MODE_NONE
        } else {
            (Self::MODE_MSS << 16) | u32::from(mss)
        };
        self.state.store(packed, Ordering::Relaxed);
    }

    pub(crate) fn effective_tcp_mss(&self) -> u16 {
        let packed = self.state.load(Ordering::Relaxed);
        let mode = packed >> 16;
        let val = (packed & 0xffff) as u16;
        match mode {
            Self::MODE_MSS => val,
            Self::MODE_PMTU => val.saturating_sub(40),
            _ => 0,
        }
    }

    pub(crate) fn set_effective_pmtu(&self, pmtu: u16) {
        let packed = if pmtu == 0 {
            Self::MODE_NONE
        } else {
            (Self::MODE_PMTU << 16) | u32::from(pmtu)
        };
        self.state.store(packed, Ordering::Relaxed);
    }

    pub(crate) fn effective_pmtu(&self) -> u16 {
        let packed = self.state.load(Ordering::Relaxed);
        if (packed >> 16) == Self::MODE_PMTU {
            (packed & 0xffff) as u16
        } else {
            0
        }
    }

    fn runtime_max_mss_for_family(&self, is_ipv6: bool) -> Option<u16> {
        let packed = self.state.load(Ordering::Relaxed);
        let mode = packed >> 16;
        let val = (packed & 0xffff) as u16;
        let mss = match mode {
            Self::MODE_MSS => val,
            Self::MODE_PMTU => val.saturating_sub(if is_ipv6 { 60 } else { 40 }),
            _ => return None,
        };
        (mss >= Self::MIN_EFFECTIVE_TCP_MSS).then_some(mss)
    }

    fn link_max_mss_for_family(link_mtu: usize, is_ipv6: bool) -> Option<u16> {
        let hdr = if is_ipv6 { 60 } else { 40 };
        link_mtu
            .checked_sub(hdr)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&v| v >= Self::MIN_EFFECTIVE_TCP_MSS)
    }

    fn inbound_max_mss(&self, packet: &[u8], link_mtu: usize) -> Option<u16> {
        let is_ipv6 = match packet.first().map(|b| b >> 4) {
            Some(4) => false,
            Some(6) => true,
            _ => return None,
        };
        let link = Self::link_max_mss_for_family(link_mtu, is_ipv6);
        let runtime = self.runtime_max_mss_for_family(is_ipv6);
        match (link, runtime) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn outbound_max_mss(&self, packet: &[u8], link_mtu: usize) -> Option<u16> {
        let is_ipv6 = match packet.first().map(|b| b >> 4) {
            Some(4) => false,
            Some(6) => true,
            _ => return None,
        };
        let runtime = self.runtime_max_mss_for_family(is_ipv6)?;
        Some(Self::link_max_mss_for_family(link_mtu, is_ipv6).map_or(runtime, |l| l.min(runtime)))
    }
}

#[derive(Debug)]
pub(crate) struct PacketDevice {
    mtu: usize,
    mss_clamp: Arc<TunMssClamp>,
    inbound: VecDeque<Bytes>,
    priority_outbound: VecDeque<Bytes>,
    outbound: VecDeque<Bytes>,
    tx_arena: BytesMut,
}

fn is_tcp_syn_packet(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    let tcp_offset = match first >> 4 {
        4 => {
            if packet.len() < 40 || packet[9] != TCP_PROTOCOL {
                return false;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 20 {
                return false;
            }
            ihl
        }
        6 => {
            if packet.len() < 60 || packet[6] != TCP_PROTOCOL {
                return false;
            }
            40usize
        }
        _ => return false,
    };
    (packet[tcp_offset + 13] & 0x02) != 0
}

/// Clamps the TCP MSS option (Kind=2, Len=4) in-place on IPv4 or IPv6 TCP
/// `SYN` / `SYN-ACK` packets when the advertised MSS exceeds `max_mss`,
/// updating the 16-bit TCP checksum incrementally per RFC 1624 in O(1).
///
/// Returns `true` if the packet was modified, or `false` on non-SYN packets,
/// fragmented IPv4, missing/smaller MSS options, `max_mss == 0`, or malformed /
/// truncated headers and option lists.
pub(crate) fn clamp_tcp_syn_mss(packet: &mut [u8], max_mss: u16) -> bool {
    if max_mss == 0 {
        return false;
    }
    let Some(&first) = packet.first() else {
        return false;
    };
    let (tcp_offset, ip_end) = match first >> 4 {
        4 => {
            if packet.len() < 40 || packet[9] != TCP_PROTOCOL {
                return false;
            }
            // Skip fragmented IPv4 packets (`MF` or non-zero fragment offset).
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if (frag & 0x3fff) != 0 {
                return false;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if ihl < 20 || total_len < ihl + 20 || packet.len() < total_len {
                return false;
            }
            (ihl, total_len)
        }
        6 => {
            if packet.len() < 60 || packet[6] != TCP_PROTOCOL {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let ip_end = 40usize.saturating_add(payload_len);
            if payload_len < 20 || packet.len() < ip_end {
                return false;
            }
            (40usize, ip_end)
        }
        _ => return false,
    };
    let flags = packet[tcp_offset + 13];
    if (flags & 0x02) == 0 {
        return false;
    }
    let data_offset = usize::from(packet[tcp_offset + 12] >> 4) * 4;
    let opts_end = tcp_offset.saturating_add(data_offset);
    if data_offset <= 20 || opts_end > ip_end {
        return false;
    }
    let mut idx = tcp_offset + 20;
    while idx < opts_end {
        match packet[idx] {
            0 => break,
            1 => idx += 1,
            kind => {
                if idx + 1 >= opts_end {
                    break;
                }
                let opt_len = usize::from(packet[idx + 1]);
                if opt_len < 2 || idx + opt_len > opts_end {
                    break;
                }
                if kind == 2 && opt_len == 4 {
                    let val_off = idx + 2;
                    let cur_mss = u16::from_be_bytes([packet[val_off], packet[val_off + 1]]);
                    if cur_mss <= max_mss {
                        return false;
                    }
                    packet[val_off..val_off + 2].copy_from_slice(&max_mss.to_be_bytes());
                    // RFC 1624 Eq. 3 incremental 16-bit one's complement checksum update.
                    // Handle odd-aligned MSS option (e.g. preceded by a single NOP) cleanly.
                    let (old_word, new_word) = if (val_off - tcp_offset) % 2 == 0 {
                        (cur_mss, max_mss)
                    } else {
                        (cur_mss.swap_bytes(), max_mss.swap_bytes())
                    };
                    let csum_off = tcp_offset + 16;
                    let old_csum = u16::from_be_bytes([packet[csum_off], packet[csum_off + 1]]);
                    let mut sum = u32::from(!old_csum) + u32::from(!old_word) + u32::from(new_word);
                    while (sum >> 16) != 0 {
                        sum = (sum & 0xffff) + (sum >> 16);
                    }
                    let new_csum = !(sum as u16);
                    packet[csum_off..csum_off + 2].copy_from_slice(&new_csum.to_be_bytes());
                    return true;
                }
                idx += opt_len;
            }
        }
    }
    false
}

fn clamp_tcp_syn_mss_bytes(packet: Bytes, max_mss: u16) -> Bytes {
    if !is_tcp_syn_packet(&packet) {
        return packet;
    }
    let mut buf = packet.to_vec();
    if clamp_tcp_syn_mss(&mut buf, max_mss) {
        Bytes::from(buf)
    } else {
        packet
    }
}

impl PacketDevice {
    #[cfg(test)]
    pub(crate) fn new(mtu: usize) -> Self {
        Self::new_with_mss_clamp(mtu, Arc::new(TunMssClamp::default()))
    }

    pub(crate) fn new_with_mss_clamp(mtu: usize, mss_clamp: Arc<TunMssClamp>) -> Self {
        Self {
            mtu,
            mss_clamp,
            inbound: VecDeque::new(),
            priority_outbound: VecDeque::new(),
            outbound: VecDeque::new(),
            tx_arena: BytesMut::new(),
        }
    }

    pub(crate) fn push_inbound(&mut self, packet: Bytes) {
        let packet = match self.mss_clamp.inbound_max_mss(&packet, self.mtu) {
            Some(max_mss) => clamp_tcp_syn_mss_bytes(packet, max_mss),
            None => packet,
        };
        self.inbound.push_back(packet);
    }

    /// Queues a non-TCP latency-sensitive reply (UDP/ICMP) ahead of bulk TCP
    /// download segments without reordering packets within any TCP flow.
    pub(crate) fn push_priority_outbound(&mut self, packet: Bytes) {
        self.priority_outbound.push_back(packet);
    }

    #[cfg(test)]
    pub(crate) fn push_outbound(&mut self, packet: Bytes) {
        self.outbound.push_back(packet);
    }

    fn front_priority_outbound(&self) -> Option<&Bytes> {
        self.priority_outbound.front()
    }

    fn pop_priority_outbound(&mut self) -> Option<Bytes> {
        self.priority_outbound.pop_front()
    }

    fn front_outbound(&self) -> Option<&Bytes> {
        self.priority_outbound
            .front()
            .or_else(|| self.outbound.front())
    }

    fn has_pending_outbound(&self) -> bool {
        !self.priority_outbound.is_empty() || !self.outbound.is_empty()
    }

    pub(crate) fn pop_outbound(&mut self) -> Option<Bytes> {
        self.priority_outbound
            .pop_front()
            .or_else(|| self.outbound.pop_front())
    }
}

impl Device for PacketDevice {
    type RxToken<'a>
        = PacketRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = PacketTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((
            PacketRxToken { packet },
            PacketTxToken {
                mtu: self.mtu,
                mss_clamp: &self.mss_clamp,
                outbound: &mut self.outbound,
                tx_arena: &mut self.tx_arena,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(PacketTxToken {
            mtu: self.mtu,
            mss_clamp: &self.mss_clamp,
            outbound: &mut self.outbound,
            tx_arena: &mut self.tx_arena,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = None;
        capabilities.checksum = packet_device_checksums();
        capabilities
    }
}

/// Checksums the TUN stack computes for what it sends and does not verify
/// again for what it receives. Packets come from the host's own network
/// stack, which computed them, through memory; `valid_tun_ip_packet` has
/// checked the IPv4 header checksum before a packet reaches the stack, and
/// verifying TCP or UDP checksums again would cost a pass over every uploaded
/// byte while TX checksum generation for Windows stays enabled.
/// Xray-core's TUN inbound verifies neither; a host that writes packets
/// other devices sent it must rely on their links to have checked them
/// (docs/ffi.md, "Packet APIs").
fn packet_device_checksums() -> ChecksumCapabilities {
    let mut checksums = ChecksumCapabilities::default();
    checksums.ipv4 = Checksum::Tx;
    checksums.tcp = Checksum::Tx;
    checksums.udp = Checksum::Tx;
    checksums
}

#[derive(Debug)]
pub(crate) struct PacketRxToken {
    packet: Bytes,
}

impl RxToken for PacketRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

#[derive(Debug)]
pub(crate) struct PacketTxToken<'a> {
    mtu: usize,
    mss_clamp: &'a TunMssClamp,
    outbound: &'a mut VecDeque<Bytes>,
    tx_arena: &'a mut BytesMut,
}

impl TxToken for PacketTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let packet_len = len.min(self.mtu);
        self.tx_arena.clear();
        if self.tx_arena.capacity() < packet_len && !self.tx_arena.try_reclaim(packet_len) {
            *self.tx_arena = BytesMut::with_capacity(self.mtu.max(PACKET_TX_ARENA_MIN));
        }
        self.tx_arena.resize(packet_len, 0);
        let result = f(&mut self.tx_arena[..packet_len]);
        if let Some(max_mss) = self
            .mss_clamp
            .outbound_max_mss(&self.tx_arena[..packet_len], self.mtu)
        {
            clamp_tcp_syn_mss(&mut self.tx_arena[..packet_len], max_mss);
        }
        let packet = self.tx_arena.split_to(packet_len).freeze();
        self.outbound.push_back(packet);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;
    use xray_config::DnsQueryStrategy as ConfigDnsQueryStrategy;

    const NORMAL_TCP_REMOTE_PENDING_LIMIT: usize = 4 * 1024 * 1024;
    const PRESSURE_TCP_REMOTE_PENDING_LIMIT: usize = 2 * 1024 * 1024;

    fn test_fake_ip_mapper(
        network: Ipv4Addr,
        prefix: u8,
        pool_size: u32,
        ttl: u32,
        query_strategy: ConfigDnsQueryStrategy,
    ) -> FakeIpMapper {
        let config = xray_config::DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: xray_config::IpCidr::new(IpAddr::V4(network), prefix).unwrap(),
            pool_size,
            ttl,
        };
        FakeIpMapper::from_config_with_start(
            &config,
            query_strategy,
            &[TUN_DNS_ANCHOR, TUN_CLIENT_IPV4],
            0,
        )
        .unwrap()
    }

    #[derive(Debug, Default)]
    struct CountingWrite {
        written: Vec<u8>,
        writes: usize,
        flushes: usize,
    }

    impl AsyncWrite for CountingWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            self.written.extend_from_slice(input);
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn mobile_tcp_flow_budget_state() -> TcpRemoteBufferState {
        TcpRemoteBufferState::new(MOBILE_TCP_REMOTE_BUFFER_POLICY)
    }

    fn test_tcp443_target() -> Target {
        Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        )
    }

    fn stack_to_remote_data(data: Bytes) -> StackToRemoteData {
        StackToRemoteData::untracked(data)
    }

    #[tokio::test]
    async fn optional_bridge_operation_timeout_bounds_pending_dns_io() {
        assert_eq!(
            await_with_optional_timeout(None, std::future::ready(7_u8)).await,
            Some(7)
        );
        assert!(await_with_optional_timeout(
            Some(Duration::from_millis(10)),
            std::future::pending::<()>(),
        )
        .await
        .is_none());
    }

    #[test]
    fn tcp_slow_flow_event_records_slow_tcp_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let tcp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Tcp,
        );

        record_tcp_slow_flow_event(
            &tun,
            &tcp443,
            TunTcpSlowFlowKind::Open,
            TCP_SLOW_FLOW_THRESHOLD_MS,
            0,
        );
        record_tcp_slow_flow_event(
            &tun,
            &tcp8443,
            TunTcpSlowFlowKind::Open,
            TCP_SLOW_FLOW_THRESHOLD_MS + 1,
            0,
        );
        record_tcp_slow_flow_event(
            &tun,
            &tcp443,
            TunTcpSlowFlowKind::FirstByte,
            450,
            TCP_SLOW_FLOW_THRESHOLD_MS + 1,
        );

        assert_eq!(
            tun.poll_tcp_slow_flow_event(),
            Some(TunTcpSlowFlowEvent {
                kind: TunTcpSlowFlowKind::Open,
                target: "speedtest.example:8443".to_owned(),
                open_duration_ms: TCP_SLOW_FLOW_THRESHOLD_MS + 1,
                first_byte_duration_ms: 0,
            })
        );
        assert_eq!(
            tun.poll_tcp_slow_flow_event(),
            Some(TunTcpSlowFlowEvent {
                kind: TunTcpSlowFlowKind::FirstByte,
                target: "speedtest.example:443".to_owned(),
                open_duration_ms: 450,
                first_byte_duration_ms: TCP_SLOW_FLOW_THRESHOLD_MS + 1,
            })
        );
        assert_eq!(tun.poll_tcp_slow_flow_event(), None);
    }

    #[test]
    fn tcp_open_error_event_records_target_outbound_and_error() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = Target::new(
            RoutingTargetAddr::Domain("youtube.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );

        record_tcp_open_error_event(
            &tun,
            &target,
            Some("proxy"),
            "tcp connect failed: Network is unreachable",
        );

        assert_eq!(
            tun.poll_tcp_open_error_event(),
            Some(xray_tun::TunTcpOpenErrorEvent {
                target: "youtube.example:443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                error: "tcp connect failed: Network is unreachable".to_owned(),
            })
        );
        assert_eq!(tun.poll_tcp_open_error_event(), None);
    }

    #[test]
    fn tcp_slow_flow_event_uses_500ms_threshold_for_tcp_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );

        record_tcp_slow_flow_event(&tun, &tcp443, TunTcpSlowFlowKind::Open, 500, 0);
        assert_eq!(tun.poll_tcp_slow_flow_event(), None);

        record_tcp_slow_flow_event(&tun, &tcp443, TunTcpSlowFlowKind::Open, 501, 0);
        assert_eq!(
            tun.poll_tcp_slow_flow_event(),
            Some(TunTcpSlowFlowEvent {
                kind: TunTcpSlowFlowKind::Open,
                target: "speedtest.example:443".to_owned(),
                open_duration_ms: 501,
                first_byte_duration_ms: 0,
            })
        );
        assert_eq!(tun.poll_tcp_slow_flow_event(), None);
    }

    #[test]
    fn tcp_remote_write_slow_event_uses_500ms_threshold_for_tcp_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let tcp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Tcp,
        );

        record_tcp_remote_write_slow_event(&tun, &tcp443, Some("proxy"), 500, 2_048, 2);
        record_tcp_remote_write_slow_event(&tun, &tcp8443, Some("proxy"), 501, 2_048, 2);
        assert_eq!(
            tun.poll_tcp_remote_write_slow_event(),
            Some(TunTcpRemoteWriteSlowEvent {
                target: "speedtest.example:8443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                duration_ms: 501,
                bytes: 2_048,
                messages: 2,
            })
        );

        record_tcp_remote_write_slow_event(&tun, &tcp443, Some("proxy"), 501, 2 * 1024 * 1024, 257);
        assert_eq!(
            tun.poll_tcp_remote_write_slow_event(),
            Some(TunTcpRemoteWriteSlowEvent {
                target: "speedtest.example:443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                duration_ms: 501,
                bytes: 2 * 1024 * 1024,
                messages: 257,
            })
        );
        assert_eq!(tun.poll_tcp_remote_write_slow_event(), None);
    }

    #[test]
    fn tcp_flow_summary_event_records_large_tcp_flows() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let tcp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Tcp,
        );

        record_tcp_flow_summary_event(
            &tun,
            &tcp8443,
            Some("proxy"),
            true,
            3_000,
            300,
            500,
            TCP_FLOW_SUMMARY_MIN_BYTES,
            700,
            750,
            800,
            900,
            0,
        );
        record_tcp_flow_summary_event(
            &tun,
            &tcp443,
            Some("proxy"),
            true,
            3_000,
            300,
            500,
            TCP_FLOW_SUMMARY_MIN_BYTES - 1,
            700,
            750,
            800,
            900,
            0,
        );
        record_tcp_flow_summary_event(
            &tun,
            &tcp443,
            Some("proxy"),
            true,
            3_288,
            320,
            650,
            TCP_FLOW_SUMMARY_MIN_BYTES,
            850,
            1_050,
            1_400,
            1_900,
            0,
        );

        assert_eq!(
            tun.poll_tcp_flow_summary_event(),
            Some(TunTcpFlowSummaryEvent {
                target: "speedtest.example:8443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                closed: true,
                duration_ms: 3_000,
                open_duration_ms: 300,
                first_byte_duration_ms: 500,
                remote_read_bytes: TCP_FLOW_SUMMARY_MIN_BYTES,
                ms_to_64kib: 700,
                ms_to_128kib: 750,
                ms_to_256kib: 800,
                ms_to_512kib: 900,
                ms_to_1mib: 0,
            })
        );
        assert_eq!(
            tun.poll_tcp_flow_summary_event(),
            Some(TunTcpFlowSummaryEvent {
                target: "speedtest.example:443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                closed: true,
                duration_ms: 3_288,
                open_duration_ms: 320,
                first_byte_duration_ms: 650,
                remote_read_bytes: TCP_FLOW_SUMMARY_MIN_BYTES,
                ms_to_64kib: 850,
                ms_to_128kib: 1_050,
                ms_to_256kib: 1_400,
                ms_to_512kib: 1_900,
                ms_to_1mib: 0,
            })
        );
        assert_eq!(tun.poll_tcp_flow_summary_event(), None);
    }

    #[test]
    fn tcp_flow_summary_timing_records_early_thresholds_and_outbound_tag() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let start = StdInstant::now() - Duration::from_millis(100);
        let mut timing = TcpFirstByteTimingEnabled::new(start, true, 30, Some("proxy".to_owned()));

        timing.record_first_byte(&tun, &target);
        timing.record_remote_read(&tun, &target, TCP_FLOW_SUMMARY_64KIB_BYTES as usize);
        timing.record_remote_read(&tun, &target, TCP_FLOW_SUMMARY_64KIB_BYTES as usize);
        timing.record_remote_read(
            &tun,
            &target,
            (TCP_FLOW_SUMMARY_MIN_BYTES - TCP_FLOW_SUMMARY_128KIB_BYTES) as usize,
        );

        let Some(summary) = tun.poll_tcp_flow_summary_event() else {
            panic!("expected TCP flow summary after crossing 512KiB");
        };
        assert_eq!(summary.target, "speedtest.example:443");
        assert_eq!(summary.outbound_tag.as_deref(), Some("proxy"));
        assert!(!summary.closed);
        assert_eq!(summary.remote_read_bytes, TCP_FLOW_SUMMARY_MIN_BYTES);
        assert!(summary.ms_to_64kib >= 100);
        assert!(summary.ms_to_128kib >= 100);
        assert!(summary.ms_to_256kib >= 100);
        assert!(summary.ms_to_512kib >= 100);
        assert_eq!(summary.ms_to_1mib, 0);
        assert_eq!(tun.poll_tcp_flow_summary_event(), None);
    }

    #[test]
    fn udp_slow_flow_event_records_only_slow_udp443_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let udp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Udp,
        );
        let udp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Udp,
        );

        record_udp_slow_flow_event(&tun, &udp443, UDP_SLOW_FLOW_THRESHOLD_MS, 1_200, 900);
        record_udp_slow_flow_event(&tun, &udp8443, UDP_SLOW_FLOW_THRESHOLD_MS + 1, 1_200, 900);
        record_udp_slow_flow_event(&tun, &udp443, UDP_SLOW_FLOW_THRESHOLD_MS + 1, 2_400, 1_400);

        assert_eq!(
            tun.poll_udp_slow_flow_event(),
            Some(TunUdpSlowFlowEvent {
                target: "speedtest.example:443".to_owned(),
                first_response_duration_ms: UDP_SLOW_FLOW_THRESHOLD_MS + 1,
                written_bytes: 2_400,
                read_bytes: 1_400,
            })
        );
        assert_eq!(tun.poll_udp_slow_flow_event(), None);
    }

    #[test]
    fn udp_response_gap_event_records_only_slow_udp443_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let udp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Udp,
        );
        let udp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Udp,
        );

        record_udp_response_gap_event(&tun, &udp443, UDP_RESPONSE_GAP_THRESHOLD_MS, 1_200, 900);
        record_udp_response_gap_event(
            &tun,
            &udp8443,
            UDP_RESPONSE_GAP_THRESHOLD_MS + 1,
            1_200,
            900,
        );
        record_udp_response_gap_event(
            &tun,
            &udp443,
            UDP_RESPONSE_GAP_THRESHOLD_MS + 1,
            2_400,
            1_400,
        );

        assert_eq!(
            tun.poll_udp_response_gap_event(),
            Some(TunUdpResponseGapEvent {
                target: "speedtest.example:443".to_owned(),
                response_gap_duration_ms: UDP_RESPONSE_GAP_THRESHOLD_MS + 1,
                written_bytes: 2_400,
                read_bytes: 1_400,
            })
        );
        assert_eq!(tun.poll_udp_response_gap_event(), None);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batches_queued_chunks_before_flushing() {
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        tx.try_send(stack_to_remote_data(Bytes::from_static(b"two")))
            .unwrap();
        tx.try_send(stack_to_remote_data(Bytes::from_static(b"three")))
            .unwrap();
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(b"one")),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        assert_eq!(writer.written, b"onetwothree");
        assert_eq!(writer.writes, 1);
        assert_eq!(writer.flushes, 1);
        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_written_bytes, b"onetwothree".len() as u64);
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_messages, 3);
        assert_eq!(stats.tcp_remote_write_batch_max_messages, 3);
        assert_eq!(
            stats.tcp_remote_write_batch_max_bytes,
            b"onetwothree".len() as u64
        );
        assert_eq!(stats.tcp_remote_write_wait_events, 1);
        assert_eq!(stats.tcp_remote_flush_wait_events, 1);
    }

    #[tokio::test]
    async fn stack_to_remote_single_chunk_avoids_batch_copy_buffer() {
        let (_tx, mut rx) = mpsc::channel(1);
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(b"one")),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        assert_eq!(batch.capacity(), 0);
    }

    #[tokio::test]
    async fn stack_to_remote_batch_reuses_copy_buffer() {
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();
        let mut allocated_capacity = None;

        for _ in 0..2 {
            let (tx, mut rx) = mpsc::channel(1);
            tx.try_send(stack_to_remote_data(Bytes::from_static(b"two")))
                .unwrap();
            write_stack_batch_to_remote(
                &mut writer,
                &target,
                Some("proxy"),
                stack_to_remote_data(Bytes::from_static(b"one")),
                &mut rx,
                &tun,
                DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
                &mut batch,
                &mut reservations,
                None,
            )
            .await
            .unwrap();
            allocated_capacity.get_or_insert(batch.capacity());
        }

        assert_eq!(Some(batch.capacity()), allocated_capacity);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_uses_low_memory_upload_byte_limit() {
        let chunk = Bytes::from_static(&[0x5a; 16 * 1024]);
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ))
        .tcp_upload;
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        for _ in 0..TCP_BRIDGE_CHANNEL_DEPTH {
            tx.try_send(stack_to_remote_data(chunk.clone())).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk),
            &mut rx,
            &tun,
            policy,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_max_messages, 16);
        assert_eq!(stats.tcp_remote_write_batch_max_bytes, 256 * 1024);
        assert_eq!(writer.written.len(), 256 * 1024);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_drains_a_full_channel_before_flushing() {
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        for _ in 0..TCP_BRIDGE_CHANNEL_DEPTH {
            tx.try_send(stack_to_remote_data(Bytes::from_static(&[0x5a; 1024])))
                .unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(&[0x7b; 1024])),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(
            stats.tcp_remote_write_batch_messages,
            TCP_BRIDGE_CHANNEL_DEPTH as u64 + 1
        );
        assert_eq!(
            stats.tcp_remote_write_batch_max_bytes,
            ((TCP_BRIDGE_CHANNEL_DEPTH + 1) * 1024) as u64
        );
        assert_eq!(writer.flushes, 1);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_drains_larger_tcp_upload_burst_before_flushing() {
        let expected_queued_messages = 256usize;
        let (tx, mut rx) = mpsc::channel(expected_queued_messages);
        for _ in 0..expected_queued_messages {
            tx.try_send(stack_to_remote_data(Bytes::from_static(&[0x5a; 1024])))
                .unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(&[0x7b; 1024])),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_messages, 257);
        assert_eq!(stats.tcp_remote_write_batch_max_bytes, 257 * 1024);
        assert_eq!(writer.flushes, 1);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_allows_two_mib_before_flushing() {
        let chunk = Bytes::from_static(&[0x5a; 16 * 1024]);
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        for _ in 0..TCP_BRIDGE_CHANNEL_DEPTH {
            tx.try_send(stack_to_remote_data(chunk.clone())).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_messages, 128);
        assert_eq!(stats.tcp_remote_write_batch_max_bytes, 2 * 1024 * 1024);
        assert_eq!(writer.flushes, 1);
    }

    #[test]
    fn packet_device_receives_queued_inbound_packet() {
        let mut device = PacketDevice::new(1500);
        device.push_inbound(Bytes::from_static(&[0x45, 0x00, 0x00, 0x14]));

        let (rx, _) = device.receive(Instant::from_millis(0)).unwrap();

        rx.consume(|packet| assert_eq!(packet, &[0x45, 0x00, 0x00, 0x14]));
    }

    #[test]
    fn tun_tcp_stack_trusts_host_checksums_and_computes_its_own() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), 443);
        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);

        let mut syn =
            build_ipv4_tcp_packet(client_ip, 49_152, server_ip, 443, 1_000, 0, TCP_SYN, &[]);
        // Not the TCP checksum the SYN needs; the IPv4 header stays valid.
        syn[36] ^= 0xff;
        assert!(valid_tun_ip_packet(&syn));
        device.push_inbound(Bytes::from(syn));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let syn_ack = device.pop_outbound().expect("the SYN is answered");
        assert_eq!(internet_checksum(&syn_ack[..20]), 0, "IPv4 header checksum");
        let tcp = ipv4_tcp_header_and_payload(&syn_ack).unwrap();
        assert_eq!(
            ipv4_tcp_checksum(server_ip, client_ip, tcp),
            0,
            "TCP checksum"
        );
    }

    #[test]
    fn packet_device_transmits_outbound_packet() {
        let mut device = PacketDevice::new(1500);

        let tx = device.transmit(Instant::from_millis(0)).unwrap();
        tx.consume(4, |packet| {
            packet.copy_from_slice(&[0x45, 0x00, 0x00, 0x14])
        });

        assert_eq!(
            device.pop_outbound(),
            Some(Bytes::from_static(&[0x45, 0x00, 0x00, 0x14]))
        );
    }

    #[test]
    fn mobile_remote_buffer_policy_uses_4mib_normal_with_memory_pressure_budgets() {
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.normal_per_flow_bytes,
            NORMAL_TCP_REMOTE_PENDING_LIMIT
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_per_flow_bytes,
            PRESSURE_TCP_REMOTE_PENDING_LIMIT
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes,
            24 * 1024 * 1024
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_release_total_bytes,
            16 * 1024 * 1024
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes,
            40 * 1024 * 1024
        );
    }

    #[test]
    fn flow_budget_state_uses_hysteresis_for_memory_pressure() {
        let mut state = mobile_tcp_flow_budget_state();

        assert_eq!(state.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);

        state.record_pending_remote_enqueue(0, 24 * 1024 * 1024);
        assert_eq!(state.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        state.record_pending_remote_dequeue(24 * 1024 * 1024, 8 * 1024 * 1024 - 1);
        assert_eq!(state.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        state.record_pending_remote_dequeue(16 * 1024 * 1024 + 1, 1);
        assert_eq!(state.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);
    }

    #[test]
    fn flow_budget_state_rejects_data_over_hard_total_budget() {
        let mut state = mobile_tcp_flow_budget_state();
        state.record_pending_remote_enqueue(0, MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);

        assert!(!state.can_enqueue_remote_data(0, 1));
    }

    #[test]
    fn flow_budget_state_applies_pressure_limit_after_soft_budget() {
        let mut state = mobile_tcp_flow_budget_state();
        state.record_pending_remote_enqueue(
            0,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes,
        );

        assert!(!state.can_enqueue_remote_data(PRESSURE_TCP_REMOTE_PENDING_LIMIT, 1));
        assert!(state.can_enqueue_remote_data(PRESSURE_TCP_REMOTE_PENDING_LIMIT - 1, 1));
    }

    #[test]
    fn flow_budget_state_allows_full_per_flow_budget_below_soft_budget() {
        let state = mobile_tcp_flow_budget_state();

        assert!(state.can_enqueue_remote_data(1024 * 1024, 1024 * 1024));
        assert!(!state.can_enqueue_remote_data(NORMAL_TCP_REMOTE_PENDING_LIMIT, 1));
    }

    #[test]
    fn flow_budget_state_tracks_total_pending_bytes_without_flow_scans() {
        let mut state = mobile_tcp_flow_budget_state();

        state.record_pending_remote_enqueue(0, 4096);
        state.record_pending_remote_enqueue(4096, 2048);
        state.record_pending_remote_dequeue(6144, 1024);

        assert_eq!(state.pending_total_bytes(), 5120);
        assert_eq!(state.pending_flow_count(), 1);
    }

    #[test]
    fn flow_budget_state_removes_pending_bytes_when_flow_is_cleaned_up() {
        let mut state = mobile_tcp_flow_budget_state();

        state.record_pending_remote_enqueue(0, 4096);
        state.record_pending_remote_remove_flow(4096);

        assert_eq!(state.pending_total_bytes(), 0);
        assert_eq!(state.pending_flow_count(), 0);
        assert_eq!(state.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);
    }

    #[test]
    fn low_memory_tcp_flow_budget_caps_active_flows_and_pending_opens() {
        let policy = LOW_MEMORY_FLOW_BUDGET_POLICY.tcp;

        assert_eq!(policy.max_active_flows, 128);
        assert_eq!(policy.max_pending_opens, 32);
        assert!(tcp_listener_capacity_available(policy, 127, 0));
        assert!(!tcp_listener_capacity_available(policy, 127, 1));
        assert!(!tcp_listener_capacity_available(policy, 128, 0));
    }

    #[test]
    fn dns_udp_task_limit_reserves_capacity_for_ordinary_udp_flows() {
        assert_eq!(dns_udp_task_limit(0), 0);
        assert_eq!(dns_udp_task_limit(1), 1);
        assert_eq!(
            dns_udp_task_limit(LOW_MEMORY_FLOW_BUDGET_POLICY.udp.max_active_flows),
            32
        );
        assert_eq!(
            dns_udp_task_limit(MOBILE_FLOW_BUDGET_POLICY.udp.max_active_flows),
            64
        );
        assert_eq!(
            dns_udp_task_limit(THROUGHPUT_FLOW_BUDGET_POLICY.udp.max_active_flows),
            64
        );
    }

    fn test_flow_budget(max_active_udp_flows: usize) -> FlowBudgetState {
        FlowBudgetState::new(FlowBudgetPolicy {
            udp: UdpFlowBudgetPolicy {
                max_active_flows: max_active_udp_flows,
                ..MOBILE_FLOW_BUDGET_POLICY.udp
            },
            ..MOBILE_FLOW_BUDGET_POLICY
        })
    }

    fn test_udp_key(octet: u8) -> UdpFlowKey {
        UdpFlowKey {
            client: EndpointKey {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)),
                port: 40_000 + u16::from(octet),
            },
            target: EndpointKey {
                addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, octet)),
                port: 443,
            },
        }
    }

    fn insert_udp_flow(
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        key: UdpFlowKey,
        last_used_sequence: u64,
    ) {
        let (to_remote, _from_stack) = mpsc::channel(1);
        flows.insert(
            key,
            UdpFlow {
                to_remote,
                queued: Arc::new(QueuedBytes::new(Arc::default())),
                generation: last_used_sequence,
                last_used_sequence,
                task: None,
                permit: None,
            },
        );
    }

    #[test]
    fn idle_wait_plan_sets_no_timer() {
        let now = Instant::from_millis(1_000);

        let plan = tun_wait_plan(None, now, None, false, false);

        assert_eq!(
            plan,
            TunWaitPlan {
                duration: None,
                drive_tcp_stack_on_expiry: false,
            }
        );
    }

    #[test]
    fn housekeeping_wait_defers_stack_drive_until_smoltcp_deadline() {
        let now = Instant::from_millis(1_000);

        let plan = tun_wait_plan(None, now, Some(TUN_FLOW_STATS_INTERVAL), false, false);

        assert_eq!(
            plan,
            TunWaitPlan {
                duration: Some(TUN_FLOW_STATS_INTERVAL),
                drive_tcp_stack_on_expiry: false,
            }
        );
    }

    #[test]
    fn distant_smoltcp_deadline_is_waited_for_without_a_tick() {
        let now = Instant::from_millis(1_000);
        // A retransmission backed off to three seconds, past any
        // housekeeping turn, and with no turn needed at all.
        let deadline = Instant::from_millis(4_000);

        for housekeeping_wait in [None, Some(Duration::from_secs(5))] {
            assert_eq!(
                tun_wait_plan(Some(deadline), now, housekeeping_wait, false, false),
                TunWaitPlan {
                    duration: Some(Duration::from_secs(3)),
                    drive_tcp_stack_on_expiry: true,
                }
            );
        }
        assert_eq!(
            tun_wait_plan(
                Some(deadline),
                now,
                Some(TUN_FLOW_STATS_INTERVAL),
                false,
                false
            ),
            TunWaitPlan {
                duration: Some(TUN_FLOW_STATS_INTERVAL),
                drive_tcp_stack_on_expiry: false,
            }
        );
    }

    #[test]
    fn smoltcp_deadline_schedules_stack_drive_without_fixed_polling() {
        let now = Instant::from_millis(1_000);

        let plan = tun_wait_plan(
            Some(Instant::from_millis(1_010)),
            now,
            Some(TUN_FLOW_STATS_INTERVAL),
            false,
            false,
        );

        assert_eq!(
            plan,
            TunWaitPlan {
                duration: Some(Duration::from_millis(10)),
                drive_tcp_stack_on_expiry: true,
            }
        );
    }

    #[test]
    fn outbound_backpressure_defers_tcp_drive_until_queued_packets_are_flushed() {
        let now = Instant::from_millis(1_000);

        for housekeeping_wait in [None, Some(TUN_FLOW_STATS_INTERVAL)] {
            let plan = tun_wait_plan(
                Some(Instant::from_millis(0)),
                now,
                housekeeping_wait,
                false,
                true,
            );

            assert_eq!(
                plan,
                TunWaitPlan {
                    duration: Some(TUN_BACKPRESSURE_RETRY_INTERVAL),
                    drive_tcp_stack_on_expiry: false,
                }
            );
        }
    }

    #[tokio::test]
    async fn outbound_backpressure_preserves_packet_order_for_retry() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let filler = Bytes::from_static(b"filler");
        let first = Bytes::from_static(b"first");
        let second = Bytes::from_static(b"second");
        tun.push_outbound(filler.clone()).await.unwrap();
        let mut device = PacketDevice::new(1500);
        device.push_outbound(first.clone());
        device.push_outbound(second.clone());

        assert_eq!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::Backpressured
        );
        assert_eq!(device.front_outbound(), Some(&first));
        assert_eq!(tun.poll_outbound().await.unwrap(), filler);

        assert_eq!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::Backpressured
        );
        assert_eq!(device.front_outbound(), Some(&second));
        assert_eq!(tun.poll_outbound().await.unwrap(), first);

        assert_eq!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::Complete
        );
        assert!(!device.has_pending_outbound());
        assert_eq!(tun.poll_outbound().await.unwrap(), second);
    }

    #[tokio::test]
    async fn completed_bridge_task_drain_is_bounded_per_tick() {
        let mut tasks = JoinSet::new();
        let completed = Arc::new(AtomicUsize::new(0));
        let task_count = MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK + 3;
        for _ in 0..task_count {
            let completed = Arc::clone(&completed);
            tasks.spawn(async move {
                completed.fetch_add(1, Ordering::Release);
            });
        }
        while completed.load(Ordering::Acquire) < task_count {
            tokio::task::yield_now().await;
        }

        let drained = drain_completed_tasks(
            &mut tasks,
            &RuntimeLogger::disabled(),
            MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK,
        );

        assert_eq!(drained, MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK);
    }

    #[tokio::test]
    async fn completed_udp_task_drain_covers_maximum_spawn_burst() {
        let mut tasks = JoinSet::new();
        let completed = Arc::new(AtomicUsize::new(0));
        for _ in 0..MAX_UDP_TASK_COMPLETIONS_PER_TICK {
            let completed = Arc::clone(&completed);
            tasks.spawn(async move {
                completed.fetch_add(1, Ordering::Release);
            });
        }
        while completed.load(Ordering::Acquire) < MAX_UDP_TASK_COMPLETIONS_PER_TICK {
            tokio::task::yield_now().await;
        }

        let drained = drain_completed_tasks(
            &mut tasks,
            &RuntimeLogger::disabled(),
            MAX_UDP_TASK_COMPLETIONS_PER_TICK,
        );

        assert_eq!(drained, MAX_UDP_TASK_COMPLETIONS_PER_TICK);
        assert!(tasks.is_empty());
    }

    #[tokio::test]
    async fn udp_flow_eviction_aborts_owned_bridge_task() {
        let mut tasks = JoinSet::<()>::new();
        let task = tasks.spawn(std::future::pending::<()>());
        let oldest_key = test_udp_key(1);
        let mut flows = HashMap::new();
        let (to_remote, _from_stack) = mpsc::channel(1);
        flows.insert(
            oldest_key,
            UdpFlow {
                to_remote,
                queued: Arc::new(QueuedBytes::new(Arc::default())),
                generation: 1,
                last_used_sequence: 1,
                task: Some(task),
                permit: None,
            },
        );
        let mut budget = test_flow_budget(1);

        let _ = budget.admit_udp_flow(&mut flows, test_udp_key(2));
        let joined = tokio::time::timeout(Duration::from_secs(1), tasks.join_next())
            .await
            .unwrap()
            .unwrap();

        assert!(joined.unwrap_err().is_cancelled());
    }

    #[test]
    fn udp_flow_eviction_hands_its_task_permit_to_the_new_flow() {
        let permits = Arc::new(Semaphore::new(1));
        let mut budget = test_flow_budget(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, test_udp_key(1), 1);
        flows.get_mut(&test_udp_key(1)).unwrap().permit =
            Some(Arc::clone(&permits).try_acquire_owned().unwrap());

        let UdpFlowAdmission::Admit { permit, .. } =
            budget.admit_udp_flow(&mut flows, test_udp_key(2))
        else {
            panic!("a full table admits the new flow in place of the oldest");
        };

        // The pool is still empty: the evicted flow's bridge task has not
        // been dropped yet, and nothing else could have been acquired.
        assert_eq!(permits.available_permits(), 0);
        assert!(
            permit.is_some(),
            "the new flow must take the evicted flow's permit over"
        );
        assert_eq!(budget.udp_budget_drops(), 0);
        drop(permit);
        assert_eq!(permits.available_permits(), 1);
    }

    #[test]
    fn removing_a_udp_flow_frees_its_task_permit_at_once() {
        let permits = Arc::new(Semaphore::new(1));
        let key = test_udp_key(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, key, 1);
        flows.get_mut(&key).unwrap().permit =
            Some(Arc::clone(&permits).try_acquire_owned().unwrap());

        assert!(remove_udp_flow_generation(&mut flows, key, 1));

        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn a_udp_bridge_that_returns_without_a_close_still_ends_its_flow() {
        let key = test_udp_key(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, key, 7);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);

        // As the bridges that return on the host's close of the connection.
        close_udp_flow_after(stack_tx, key, 7, async {}).await;

        let event = stack_rx.try_recv().expect("the flow was not closed");
        let mut tcp_flows = HashMap::new();
        let mut budget = test_flow_budget(1);
        let mut device = PacketDevice::new(1500);
        assert!(
            try_apply_stack_event(event, &mut tcp_flows, &mut budget, &mut flows, &mut device)
                .is_ok()
        );
        assert!(flows.is_empty(), "the ended flow kept its place");
    }

    #[tokio::test]
    async fn a_udp_bridge_that_panics_still_ends_its_flow() {
        let key = test_udp_key(1);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);

        let joined = tokio::spawn(close_udp_flow_after(stack_tx, key, 7, async {
            panic!("the bridge failed");
        }))
        .await;

        assert!(joined.unwrap_err().is_panic(), "the panic was swallowed");
        assert!(matches!(
            stack_rx.try_recv(),
            Ok(StackEvent::UdpClosed { key: closed, generation: 7 }) if closed == key
        ));
    }

    /// The flow table of a TUN loop with the pools its tasks draw from, and
    /// bridges that hand the first datagram of their flow to `first_payloads`.
    struct UdpFlowTable {
        flows: HashMap<UdpFlowKey, UdpFlow>,
        budget: FlowBudgetState,
        task_permits: Arc<Semaphore>,
        dns_permits: Arc<Semaphore>,
        udp_tasks: JoinSet<()>,
        stack_tx: mpsc::Sender<StackEvent>,
        first_payloads_tx: mpsc::Sender<Bytes>,
        first_payloads: mpsc::Receiver<Bytes>,
    }

    impl UdpFlowTable {
        fn new(flow_limit: usize, task_permits: usize) -> Self {
            let (stack_tx, _stack_rx) = mpsc::channel(1);
            let (first_payloads_tx, first_payloads) = mpsc::channel(flow_limit.max(1));
            Self {
                flows: HashMap::new(),
                budget: test_flow_budget(flow_limit),
                task_permits: Arc::new(Semaphore::new(task_permits)),
                dns_permits: Arc::new(Semaphore::new(dns_udp_task_limit(flow_limit))),
                udp_tasks: JoinSet::new(),
                stack_tx,
                first_payloads_tx,
                first_payloads,
            }
        }

        /// A datagram from the TUN, as `handle_udp_packet` takes it once it
        /// has the target of a new flow.
        fn datagram(&mut self, key: UdpFlowKey, payload: &'static [u8]) {
            match self.budget.admit_udp_flow(&mut self.flows, key) {
                UdpFlowAdmission::Existing => {}
                UdpFlowAdmission::Admit { sequence, permit } => {
                    let first_payloads = self.first_payloads_tx.clone();
                    let opened = open_udp_flow(
                        &mut self.flows,
                        key,
                        sequence,
                        permit,
                        &self.task_permits,
                        &mut self.budget,
                        &mut self.udp_tasks,
                        &self.stack_tx,
                        |mut from_stack| async move {
                            if let Some(payload) = from_stack.recv().await {
                                let _ = first_payloads.send(payload).await;
                            }
                            std::future::pending::<()>().await;
                        },
                    );
                    if !opened {
                        return;
                    }
                }
                UdpFlowAdmission::Drop => return,
            }
            forward_udp_payload(
                &mut self.flows,
                key,
                Bytes::from_static(payload),
                &mut self.budget,
            );
        }

        /// The first datagram of a flow, once its bridge has taken it; none
        /// when no bridge takes one.
        async fn first_payload(&mut self) -> Option<Bytes> {
            tokio::time::timeout(Duration::from_secs(5), self.first_payloads.recv())
                .await
                .ok()
                .flatten()
        }

        fn dns_query(&self) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
            try_acquire_dns_udp_task_permits(&self.dns_permits, &self.task_permits)
        }
    }

    #[tokio::test]
    async fn a_udp_flow_that_evicts_another_keeps_its_first_datagram() {
        // One permit: the new flow has it from the evicted one or not at all.
        let mut table = UdpFlowTable::new(1, 1);
        table.datagram(test_udp_key(1), b"first flow");
        assert_eq!(table.first_payload().await.unwrap(), "first flow");

        table.datagram(test_udp_key(2), b"second flow");

        assert_eq!(table.flows.len(), 1);
        assert!(
            table.flows[&test_udp_key(2)].permit.is_some(),
            "the new flow must hold the evicted flow's permit"
        );
        assert_eq!(table.task_permits.available_permits(), 0);
        assert_eq!(table.budget.udp_budget_drops(), 0);
        assert_eq!(table.first_payload().await.unwrap(), "second flow");
    }

    #[tokio::test]
    async fn a_full_udp_flow_table_leaves_permits_for_dns_queries() {
        const FLOW_LIMIT: usize = 8;
        let mut table = UdpFlowTable::new(FLOW_LIMIT, udp_task_pool_size(FLOW_LIMIT));
        for octet in 1..=FLOW_LIMIT as u8 {
            table.datagram(test_udp_key(octet), b"flow");
        }
        assert_eq!(table.flows.len(), FLOW_LIMIT);

        let queries: Vec<_> = (0..dns_udp_task_limit(FLOW_LIMIT))
            .map(|_| table.dns_query())
            .collect();

        assert!(
            queries.iter().all(Option::is_some),
            "a full flow table must not take the permits of the DNS queries"
        );
        assert!(
            table.dns_query().is_none(),
            "the queries have their own limit"
        );
    }

    #[tokio::test]
    async fn dns_queries_in_flight_take_no_room_from_udp_flows() {
        const FLOW_LIMIT: usize = 8;
        let mut table = UdpFlowTable::new(FLOW_LIMIT, udp_task_pool_size(FLOW_LIMIT));
        let queries: Vec<_> = (0..dns_udp_task_limit(FLOW_LIMIT))
            .map(|_| table.dns_query())
            .collect();
        assert!(queries.iter().all(Option::is_some));

        // The table has room up to its limit, so no flow is evicted for the
        // next one, and each needs a permit of the pool.
        for octet in 1..=FLOW_LIMIT as u8 {
            table.datagram(test_udp_key(octet), b"flow");
            assert!(
                table.flows.contains_key(&test_udp_key(octet)),
                "flow {octet} found no permit while the table had room"
            );
            assert_eq!(table.first_payload().await.unwrap(), "flow");
        }

        assert_eq!(table.flows.len(), FLOW_LIMIT);
        assert_eq!(table.budget.udp_budget_drops(), 0);
        assert_eq!(table.budget.udp_evicted_flows(), 0);
    }

    #[test]
    fn udp_task_permit_caps_pending_and_active_bridges() {
        let permits = Arc::new(Semaphore::new(1));
        let mut budget = test_flow_budget(1);
        let _first = try_acquire_udp_task_permit(&permits, &mut budget).unwrap();

        let second = try_acquire_udp_task_permit(&permits, &mut budget);

        assert!(second.is_none() && budget.udp_budget_drops() == 1);
    }

    #[test]
    fn stale_udp_close_does_not_remove_replacement_generation() {
        let key = test_udp_key(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, key, 2);

        let removed = remove_udp_flow_generation(&mut flows, key, 1);

        assert!(!removed && flows.contains_key(&key));
    }

    #[test]
    fn mobile_flow_budget_keeps_udp_capacity_high_but_bounded() {
        assert_eq!(MOBILE_FLOW_BUDGET_POLICY.udp.max_active_flows, 512);
        assert_eq!(DESKTOP_FLOW_BUDGET_POLICY.udp.max_active_flows, 1024);
    }

    #[test]
    fn low_memory_profile_reduces_tun_flow_budgets() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ));

        assert_eq!(policy.flows.udp.max_active_flows, 128);
        assert_eq!(policy.flows.tcp_remote.normal_per_flow_bytes, 1024 * 1024);
        assert_eq!(policy.flows.tcp_remote.hard_total_bytes, 20 * 1024 * 1024);
    }

    #[test]
    fn low_memory_profile_reduces_tcp_upload_bridge_limits() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ));

        assert_eq!(policy.tcp_upload.channel_depth, 64);
        assert_eq!(policy.tcp_upload.max_batch_messages, 65);
        assert_eq!(policy.tcp_upload.max_batch_bytes, 256 * 1024);
        assert_eq!(policy.tcp_upload.max_flow_bytes, 128 * 1024);
    }

    #[test]
    fn mobile_profiles_use_reduced_tcp_upload_bridge_limits() {
        for profile in [TunRuntimeProfile::Mobile, TunRuntimeProfile::MobilePlus] {
            let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile));

            assert_eq!(policy.tcp_upload.channel_depth, 128);
            assert_eq!(policy.tcp_upload.max_batch_messages, 129);
            assert_eq!(policy.tcp_upload.max_batch_bytes, 1024 * 1024);
            assert_eq!(policy.tcp_upload.max_flow_bytes, 256 * 1024);
        }
    }

    #[test]
    fn every_profile_bounds_queued_upload_bytes_per_flow() {
        for profile in [
            TunRuntimeProfile::Default,
            TunRuntimeProfile::Mobile,
            TunRuntimeProfile::MobilePlus,
            TunRuntimeProfile::Desktop,
            TunRuntimeProfile::LowMemory,
            TunRuntimeProfile::Throughput,
        ] {
            let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile));
            // The message-count bound alone admits channel_depth × tcp_buffer_size.
            assert!(
                policy.tcp_upload.max_flow_bytes <= TCP_BRIDGE_FLOW_MAX_BYTES,
                "{profile:?}"
            );
            if matches!(
                profile,
                TunRuntimeProfile::Mobile
                    | TunRuntimeProfile::MobilePlus
                    | TunRuntimeProfile::LowMemory
            ) {
                assert!(
                    policy.tcp_upload.max_flow_bytes <= MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES,
                    "{profile:?}"
                );
            }
            assert!(
                policy.tcp_upload.max_flow_bytes
                    < policy.tcp_upload.channel_depth * policy.flows.tcp_buffer_size,
                "{profile:?}"
            );
        }
    }

    #[test]
    fn every_profile_bounds_queued_udp_bytes() {
        let mut last = None;
        for profile in [
            TunRuntimeProfile::LowMemory,
            TunRuntimeProfile::Mobile,
            TunRuntimeProfile::MobilePlus,
            TunRuntimeProfile::Desktop,
            TunRuntimeProfile::Throughput,
        ] {
            let udp = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile))
                .flows
                .udp;
            // A flow's queue holds a full channel of datagrams from a
            // 1500-byte MTU, as it did before it was bounded in bytes.
            assert!(
                udp.max_queued_bytes_per_flow >= UDP_BRIDGE_CHANNEL_DEPTH * (1500 - 28),
                "{profile:?}"
            );
            assert!(
                udp.max_queued_bytes_per_flow < UDP_BRIDGE_CHANNEL_DEPTH * 64 * 1024,
                "{profile:?}"
            );
            assert!(
                UDP_FLOW_QUEUE_FLOOR_BYTES < udp.max_queued_bytes_per_flow,
                "{profile:?}"
            );
            // The total binds well before every flow fills its queue.
            assert!(
                udp.max_queued_bytes_total < udp.max_active_flows * udp.max_queued_bytes_per_flow,
                "{profile:?}"
            );
            if let Some((per_flow, total)) = last {
                assert!(udp.max_queued_bytes_per_flow >= per_flow, "{profile:?}");
                assert!(udp.max_queued_bytes_total >= total, "{profile:?}");
            }
            last = Some((udp.max_queued_bytes_per_flow, udp.max_queued_bytes_total));
        }
        // With every flow holding its floor beside the total, inside the
        // 50 MB an iOS Network Extension may use (at a 1500-byte MTU; an
        // empty queue may take one datagram larger than the floor).
        const fn most_queued(udp: UdpFlowBudgetPolicy) -> usize {
            udp.max_queued_bytes_total + udp.max_active_flows * UDP_FLOW_QUEUE_FLOOR_BYTES
        }
        const {
            assert!(most_queued(MOBILE_TUN_RUNTIME_POLICY.flows.udp) <= 8 * 1024 * 1024);
            assert!(most_queued(MOBILE_PLUS_TUN_RUNTIME_POLICY.flows.udp) <= 12 * 1024 * 1024);
        }
    }

    #[test]
    fn flow_upload_reservations_free_the_flow_before_the_shared_budget() {
        let mut budget = test_flow_budget(256);
        let pending = Arc::new(AtomicUsize::new(0));
        let flow_room = |pending: &Arc<AtomicUsize>| {
            (64 * 1024usize).saturating_sub(pending.load(Ordering::SeqCst))
        };

        let first = budget
            .reserve_pending_upload(32 * 1024, Some(Arc::clone(&pending)))
            .unwrap();
        let second = budget
            .reserve_pending_upload(32 * 1024, Some(Arc::clone(&pending)))
            .unwrap();
        assert_eq!(flow_room(&pending), 0);
        assert_eq!(budget.pending_upload_bytes(), 64 * 1024);

        drop(first);
        assert_eq!(flow_room(&pending), 32 * 1024);
        assert_eq!(budget.pending_upload_bytes(), 32 * 1024);
        drop(second);
        assert_eq!(pending.load(Ordering::SeqCst), 0);
        assert_eq!(budget.pending_upload_bytes(), 0);
    }

    #[tokio::test]
    async fn stack_to_remote_batch_releases_flow_room_after_writing() {
        let state = Arc::new(TcpUploadBufferState::default());
        let pending = Arc::new(AtomicUsize::new(0));
        let tracked = |len: usize| {
            StackToRemoteData::tracked(
                Bytes::from(vec![0x5a; len]),
                TcpUploadReservation::for_flow(Arc::clone(&state), Some(Arc::clone(&pending)), len),
            )
        };
        let (tx, mut rx) = mpsc::channel(4);
        for _ in 0..3 {
            tx.try_send(tracked(32 * 1024)).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &test_tcp443_target(),
            Some("proxy"),
            tracked(32 * 1024),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        assert_eq!(writer.written.len(), 128 * 1024);
        // A stack waiting for this flow's room must not wait for another batch.
        assert_eq!(pending.load(Ordering::SeqCst), 0);
        assert_eq!(state.pending_bytes(), 0);
        assert!(reservations.is_empty());
        // Coalesced writes never grow the reused copy buffer past their size.
        assert!(batch.is_empty());
        assert!(batch.capacity() <= 2 * TCP_BRIDGE_COALESCE_BYTES);
        assert_eq!(writer.writes, 2);
    }

    #[tokio::test]
    async fn stack_to_remote_writes_large_bursts_as_bounded_coalesced_writes() {
        let policy = LOW_MEMORY_TCP_UPLOAD_BRIDGE_POLICY;
        let chunk = Bytes::from_static(&[0x5a; 32 * 1024]);
        let (tx, mut rx) = mpsc::channel(16);
        for _ in 0..11 {
            tx.try_send(stack_to_remote_data(chunk.clone())).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();
        let target = test_tcp443_target();

        // The 256 KiB batch limit ends the first batch after eight chunks,
        // written as four 64 KiB writes and one flush.
        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk.clone()),
            &mut rx,
            &tun,
            policy,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();
        assert_eq!(writer.written.len(), 8 * 32 * 1024);
        assert_eq!(writer.writes, 4);
        assert_eq!(writer.flushes, 1);
        let capacity = batch.capacity();
        assert!(capacity > 0);
        assert!(capacity <= 2 * TCP_BRIDGE_COALESCE_BYTES);

        // The next batch reuses the same buffer, also when it empties the
        // queue: a steady upload does not allocate it again for every batch.
        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk),
            &mut rx,
            &tun,
            policy,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();
        assert!(rx.is_empty());
        assert_eq!(batch.capacity(), capacity);
        assert_eq!(writer.written.len(), 13 * 32 * 1024);
    }

    #[cfg(any())]
    #[tokio::test(start_paused = true)]
    async fn an_idle_upload_gives_back_its_coalescing_buffer() {
        let (tx, mut rx) = mpsc::channel(4);
        let mut batch = BytesMut::with_capacity(TCP_BRIDGE_COALESCE_BYTES);

        // A chunk that comes within the idle time keeps the buffer.
        let sender = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(TCP_BRIDGE_COALESCE_BUFFER_IDLE / 2).await;
            sender
                .send(stack_to_remote_data(Bytes::from_static(b"soon")))
                .await
                .unwrap();
        });
        let data = recv_stack_upload(&mut rx, &mut batch).await.unwrap();
        assert_eq!(data.data.as_ref(), b"soon");
        assert!(batch.capacity() >= TCP_BRIDGE_COALESCE_BYTES);

        // A quiet upload gives it back and still takes the next chunk.
        let sender = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(TCP_BRIDGE_COALESCE_BUFFER_IDLE * 3).await;
            sender
                .send(stack_to_remote_data(Bytes::from_static(b"later")))
                .await
                .unwrap();
        });
        let started = tokio::time::Instant::now();
        let data = recv_stack_upload(&mut rx, &mut batch).await.unwrap();
        assert_eq!(data.data.as_ref(), b"later");
        assert_eq!(started.elapsed(), TCP_BRIDGE_COALESCE_BUFFER_IDLE * 3);
        assert_eq!(batch.capacity(), 0);

        // So does an upload that ends.
        let mut batch = BytesMut::with_capacity(TCP_BRIDGE_COALESCE_BYTES);
        drop(tx);
        assert!(recv_stack_upload(&mut rx, &mut batch).await.is_none());
        assert_eq!(batch.capacity(), 0);
    }

    #[test]
    fn low_memory_runtime_policy_groups_tun_budgets() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ));

        assert_eq!(policy.flows.udp.max_active_flows, 128);
        assert_eq!(policy.flows.tcp_remote.normal_per_flow_bytes, 1024 * 1024);
        assert_eq!(policy.tcp_upload.channel_depth, 64);
        assert_eq!(policy.tcp_upload.max_batch_bytes, 256 * 1024);
    }

    #[test]
    fn mobile_plus_profile_uses_mobile_total_budget_with_larger_pressure_window() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::MobilePlus,
        ));

        assert_eq!(
            policy.flows.tcp_remote.normal_per_flow_bytes,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.normal_per_flow_bytes
        );
        assert_eq!(
            policy.flows.tcp_remote.pressure_per_flow_bytes,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_per_flow_bytes
        );
        assert_eq!(
            policy.flows.tcp_remote.pressure_start_total_bytes,
            30 * 1024 * 1024
        );
        assert_eq!(
            policy.flows.tcp_remote.pressure_release_total_bytes,
            20 * 1024 * 1024
        );
        assert_eq!(policy.flows.tcp_remote.hard_total_bytes, 40 * 1024 * 1024);
        assert_eq!(policy.flows.udp.max_active_flows, 512);
        assert_eq!(policy.tcp_upload, MOBILE_TCP_UPLOAD_BRIDGE_POLICY);
    }

    #[test]
    fn flow_budget_accepts_existing_udp_flow_without_eviction() {
        let mut budget = test_flow_budget(1);
        let mut flows = HashMap::new();
        let key = test_udp_key(1);
        let UdpFlowAdmission::Admit { sequence, .. } = budget.admit_udp_flow(&mut flows, key)
        else {
            panic!("first packet should admit a new UDP flow");
        };
        insert_udp_flow(&mut flows, key, sequence);

        let admission = budget.admit_udp_flow(&mut flows, key);

        assert!(matches!(admission, UdpFlowAdmission::Existing));
        assert_eq!(flows.len(), 1);
        assert_eq!(budget.udp_budget_drops(), 0);
        assert_eq!(budget.udp_evicted_flows(), 0);
    }

    #[test]
    fn flow_budget_evicts_oldest_udp_flow_when_limit_is_full() {
        let mut budget = test_flow_budget(2);
        let mut flows = HashMap::new();
        let oldest = test_udp_key(1);
        let newest = test_udp_key(2);
        insert_udp_flow(&mut flows, oldest, 1);
        insert_udp_flow(&mut flows, newest, 2);

        let admitted = budget.admit_udp_flow(&mut flows, test_udp_key(3));

        assert!(matches!(admitted, UdpFlowAdmission::Admit { .. }));
        assert!(!flows.contains_key(&oldest));
        assert!(flows.contains_key(&newest));
        assert_eq!(budget.udp_evicted_flows(), 1);
        assert_eq!(budget.udp_budget_drops(), 0);
    }

    #[test]
    fn flow_budget_drops_new_udp_flow_when_limit_is_zero() {
        let mut budget = test_flow_budget(0);
        let mut flows = HashMap::new();

        let admitted = budget.admit_udp_flow(&mut flows, test_udp_key(1));

        assert!(matches!(admitted, UdpFlowAdmission::Drop));
        assert!(flows.is_empty());
        assert_eq!(budget.udp_budget_drops(), 1);
        assert_eq!(budget.udp_evicted_flows(), 0);
    }

    #[test]
    fn flow_budget_counts_upload_bytes_against_tcp_hard_budget() {
        let mut budget = test_flow_budget(256);

        assert!(budget.try_reserve_pending_upload(MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes));
        assert!(!budget.can_enqueue_remote_data(0, 1));

        budget.record_pending_upload_dequeue(MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);

        assert!(budget.can_enqueue_remote_data(0, 1));
    }

    #[test]
    fn flow_budget_counts_upload_bytes_for_pressure_hysteresis() {
        let mut budget = test_flow_budget(256);

        assert_eq!(budget.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);

        assert!(budget.try_reserve_pending_upload(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes
        ));
        assert_eq!(budget.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        budget.record_pending_upload_dequeue(8 * 1024 * 1024 - 1);
        assert_eq!(budget.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        budget.record_pending_upload_dequeue(1);
        assert_eq!(budget.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);
    }

    #[test]
    fn tcp_listener_socket_keeps_the_local_link_policy() {
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(Ipv4Addr::new(203, 0, 113, 7)), 443);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let socket = sockets.get::<tcp::Socket>(listeners.get(&endpoint).unwrap().handle);
        // The tunnels' stacks turn these on for a lossy path; the host's
        // own link keeps what it had.
        assert_eq!(socket.congestion_control(), tcp::CongestionControl::None);
        assert!(!socket.loss_recovery());
        assert!(!socket.quick_ack());
    }

    #[tokio::test]
    async fn upload_tcp_data_stops_at_the_flow_byte_limit_and_resumes_after_writing() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;
        let packet = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
            Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                client_port,
                server_ip,
                server_port,
                seq,
                ack,
                flags,
                data,
            ))
        };
        device.push_inbound(packet(client_seq, 0, TCP_SYN, &[]));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let server_seq = ipv4_tcp_sequence(&device.pop_outbound().unwrap()).unwrap();
        device.push_inbound(packet(client_seq + 1, server_seq + 1, TCP_ACK, &[]));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        while device.pop_outbound().is_some() {}
        device.push_inbound(packet(client_seq + 1, server_seq + 1, TCP_ACK, &payload));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let (to_remote, mut from_stack) = mpsc::channel(8);
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: 400,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );

        let mut received = Vec::new();
        for expected in [400, 400, 224] {
            read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);
            let message = from_stack.try_recv().unwrap();
            assert_eq!(message.data.len(), expected);
            assert!(
                from_stack.try_recv().is_err(),
                "the flow limit admits no second message"
            );
            assert_eq!(
                tcp_flows[&handle].upload_pending.load(Ordering::SeqCst),
                expected
            );
            received.extend_from_slice(&message.data);
            // Writing the message releases its reservation and the flow's room.
            drop(message);
            assert_eq!(tcp_flows[&handle].upload_pending.load(Ordering::SeqCst), 0);
        }
        assert_eq!(received, payload);
        assert!(!sockets.get::<tcp::Socket>(handle).can_recv());
        assert_eq!(flow_budget_state.pending_upload_bytes(), 0);
        assert!(tun.stats().await.tcp_stack_to_remote_backpressure_events >= 2);
    }

    #[tokio::test]
    async fn upload_tcp_data_and_fin_backpressure_when_combined_budget_is_full() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let payload = [0x5a; 1024];
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let syn_ack = device.pop_outbound().unwrap();
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        while device.pop_outbound().is_some() {}

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK | 0x01,
            &payload,
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let (to_remote, mut from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state
            .record_pending_remote_enqueue(0, MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );

        read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);

        assert!(from_stack.try_recv().is_err());
        assert_eq!(flow_budget_state.pending_upload_bytes(), 0);
        let stats = tun.stats().await;
        assert_eq!(stats.tcp_stack_to_remote_bytes, 0);
        assert_eq!(stats.tcp_stack_to_remote_backpressure_events, 1);
        assert!(tcp_flows[&handle].to_remote.is_some());
        assert!(sockets.get::<tcp::Socket>(handle).can_recv());
        flow_budget_state
            .record_pending_remote_remove_flow(MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);
        read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);
        assert!(tcp_flows[&handle].to_remote.is_none());
        assert_eq!(from_stack.recv().await.unwrap().data.as_ref(), &payload);
        assert!(
            from_stack.recv().await.is_none(),
            "EOF must follow the queued tail"
        );
        assert_eq!(flow_budget_state.pending_upload_bytes(), 0);
    }

    #[test]
    fn remote_tcp_data_is_deferred_when_pending_flow_buffer_is_full() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(0, NORMAL_TCP_REMOTE_PENDING_LIMIT);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: NORMAL_TCP_REMOTE_PENDING_LIMIT,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow.pending_remote_bytes, NORMAL_TCP_REMOTE_PENDING_LIMIT);
        assert_eq!(delayed_stack_events.len(), 1);
    }

    #[test]
    fn an_idle_flow_gives_back_its_send_buffer() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: None,
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        let send_capacity =
            |sockets: &SocketSet<'static>| sockets.get::<tcp::Socket>(handle).send_capacity();

        let start = TokioInstant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);

        // The first turn that finds the flow idle starts the wait and asks for
        // the turn that gives the buffer back.
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(0)),
            Some(at(0) + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(1)),
            Some(at(0) + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(send_capacity(&sockets), TCP_BUFFER_SIZE);

        // Data from the remote starts the wait again.
        tcp_flows.get_mut(&handle).unwrap().has_deferred_remote_data = true;
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(3)),
            None
        );
        assert_eq!(tcp_flows[&handle].send_buffer_idle_since, None);
        tcp_flows.get_mut(&handle).unwrap().has_deferred_remote_data = false;
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(5)),
            Some(at(5) + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(send_capacity(&sockets), TCP_BUFFER_SIZE);
        assert_eq!(
            release_idle_tcp_send_buffers(
                &mut sockets,
                &mut tcp_flows,
                at(5) + TCP_SEND_BUFFER_IDLE
            ),
            None
        );
        assert_eq!(send_capacity(&sockets), 0);
        assert_eq!(tcp_flows[&handle].send_buffer_idle_since, None);

        // A flow without a send buffer asks for no turn.
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(60)),
            None
        );

        // The remote's next bytes give the socket a buffer again.
        let flow = tcp_flows.get_mut(&handle).unwrap();
        flow.pending_remote
            .push_back(Bytes::from_static(&[1, 2, 3, 4]));
        flow.pending_remote_bytes = 4;
        flow_budget_state.record_pending_remote_enqueue(0, 4);
        write_remote_data_to_sockets(&mut sockets, &mut tcp_flows, &mut flow_budget_state);
        assert_eq!(send_capacity(&sockets), TCP_BUFFER_SIZE);
    }

    #[test]
    fn deferred_remote_tcp_data_is_applied_after_pending_flow_buffer_has_room() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (_stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::from([StackEvent::RemoteData {
            handle,
            generation: 1,
            data: Bytes::from_static(&[1, 2, 3, 4]),
            delivery: DownloadDelivery::test(),
        }]);

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert_eq!(flow.pending_remote.len(), 1);
        assert_eq!(flow.pending_remote_bytes, 4);
        assert!(delayed_stack_events.is_empty());
    }

    #[test]
    fn stale_tcp_events_do_not_mutate_a_reused_socket_handle() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut tcp_flows = HashMap::from([(
            handle,
            TcpFlow {
                generation: 2,
                to_remote: Some(to_remote),
                task: None,
                remote_open: false,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        )]);
        let mut flow_budget_state = test_flow_budget(256);
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);

        for event in [
            StackEvent::RemoteOpened {
                handle,
                generation: 1,
                upload_queue_packets: Some(8),
            },
            StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(b"stale"),
                delivery: DownloadDelivery::test(),
            },
            StackEvent::RemoteClosed {
                handle,
                generation: 1,
            },
            StackEvent::RemoteAborted {
                handle,
                generation: 1,
            },
        ] {
            try_apply_stack_event(
                event,
                &mut tcp_flows,
                &mut flow_budget_state,
                &mut udp_flows,
                &mut device,
            )
            .unwrap();
        }

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(!flow.remote_open);
        assert_eq!(flow.upload_queue_packets, None);
        assert!(!flow.remote_closed);
        assert!(!flow.remote_aborted);
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow_budget_state.pending_total_bytes(), 0);
    }

    #[tokio::test]
    async fn dropping_tcp_flow_aborts_task_and_releases_pending_open_permit() {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let mut tasks = JoinSet::new();
        let task = tasks.spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        });
        let (to_remote, _from_stack) = mpsc::channel(1);
        let flow = TcpFlow {
            generation: 1,
            to_remote: Some(to_remote),
            task: Some(task),
            remote_open: false,
            upload_queue_packets: None,
            upload_pending: Arc::default(),
            upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
            pending_remote: VecDeque::new(),
            pending_remote_bytes: 0,
            has_deferred_remote_data: false,
            pending_remote_delivery: None,
            remote_closed: false,
            remote_aborted: false,
            send_buffer_idle_since: None,
            recv_buffer_idle_since: None,
            tx_bytes: 0,
            rx_bytes: 0,
            hot_send_extra: 0,
            hot_recv_extra: 0,
            recv_window_limit: 0,
        };

        drop(flow);

        let reacquired = tokio::time::timeout(
            Duration::from_millis(100),
            Arc::clone(&semaphore).acquire_owned(),
        )
        .await
        .expect("aborted bridge task should release its permit")
        .unwrap();
        drop(reacquired);
        assert!(tasks.join_next().await.unwrap().unwrap_err().is_cancelled());
    }

    #[test]
    fn scoped_ipv6_dns_upstreams_are_detected_before_vless_encoding() {
        assert!(socket_addr_has_nonzero_scope(
            "[fe80::53%2]:5353".parse().unwrap()
        ));
        assert!(!socket_addr_has_nonzero_scope(
            "[2001:db8::53]:5353".parse().unwrap()
        ));
        assert!(!socket_addr_has_nonzero_scope(
            "192.0.2.53:5353".parse().unwrap()
        ));
    }

    #[test]
    fn remote_tcp_data_can_exceed_1mib_below_soft_budget() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(0, 1024 * 1024);
        let mut pending_remote = VecDeque::new();
        pending_remote.push_back(Bytes::from(vec![0; 1024 * 1024]));
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote,
                pending_remote_bytes: 1024 * 1024,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert_eq!(flow.pending_remote.len(), 2);
        assert_eq!(flow.pending_remote_bytes, 1024 * 1024 + 4);
        assert!(delayed_stack_events.is_empty());
    }

    #[test]
    fn remote_tcp_data_is_deferred_when_hard_total_budget_is_full() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state
            .record_pending_remote_enqueue(0, MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow.pending_remote_bytes, 0);
        assert_eq!(delayed_stack_events.len(), 1);
    }

    #[test]
    fn remote_tcp_data_is_deferred_for_large_flow_while_pressure_is_active() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(
            0,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes,
        );
        let mut pending_remote = VecDeque::new();
        pending_remote.push_back(Bytes::from(vec![0; PRESSURE_TCP_REMOTE_PENDING_LIMIT]));
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote,
                pending_remote_bytes: PRESSURE_TCP_REMOTE_PENDING_LIMIT,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert_eq!(flow.pending_remote.len(), 1);
        assert_eq!(flow.pending_remote_bytes, PRESSURE_TCP_REMOTE_PENDING_LIMIT);
        assert_eq!(delayed_stack_events.len(), 1);
    }

    #[test]
    fn remote_tcp_drain_polls_queued_ack_after_send_buffer_stalls() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let syn_ack = device.pop_outbound().unwrap();
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        while device.pop_outbound().is_some() {}

        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut pending_remote = VecDeque::new();
        pending_remote.push_back(Bytes::from(vec![0x5a; TCP_BUFFER_SIZE]));
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(0, TCP_BUFFER_SIZE);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote,
                pending_remote_bytes: TCP_BUFFER_SIZE,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );

        assert_eq!(
            write_remote_data_to_sockets(&mut sockets, &mut tcp_flows, &mut flow_budget_state),
            TCP_BUFFER_SIZE
        );
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let mut sent_payload_bytes = 0usize;
        while let Some(packet) = device.pop_outbound() {
            sent_payload_bytes += ipv4_tcp_payload_len(&packet).unwrap_or(0);
        }
        assert!(sent_payload_bytes >= 1024);

        {
            let flow = tcp_flows.get_mut(&handle).unwrap();
            flow.pending_remote.push_back(Bytes::from(vec![0x7b; 1024]));
            flow.pending_remote_bytes = 1024;
        }
        flow_budget_state.record_pending_remote_enqueue(0, 1024);
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1 + sent_payload_bytes as u32,
            TCP_ACK,
            &[],
        )));

        drain_tcp_remote_data_to_sockets(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut tcp_flows,
            &mut flow_budget_state,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow.pending_remote_bytes, 0);
        assert_eq!(flow_budget_state.pending_total_bytes(), 0);
    }

    #[test]
    fn remote_tcp_drain_closes_after_queued_handshake_ack() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let syn_ack = device.pop_outbound().unwrap();
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        // The remote closed with nothing to send (for example a blackhole)
        // before the client's handshake ACK arrived.
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: false,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: true,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        );
        assert_eq!(
            write_remote_data_to_sockets(&mut sockets, &mut tcp_flows, &mut flow_budget_state),
            0
        );
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::SynReceived
        );

        // As in process_tun_packet, the ACK is queued and first polled by the
        // drain, after its initial write pass.
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        drain_tcp_remote_data_to_sockets(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut tcp_flows,
            &mut flow_budget_state,
        );
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::FinWait1
        );
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let mut sent_fin = false;
        while let Some(packet) = device.pop_outbound() {
            sent_fin |= ipv4_tcp_header_and_payload(&packet).is_some_and(|tcp| tcp[13] & 0x01 != 0);
        }
        assert!(
            sent_fin,
            "the closed remote did not reach the client as FIN"
        );
    }

    /// A TUN TCP flow the app opened with a real smoltcp handshake, and the
    /// app's side of it.
    struct TcpCloseHarness {
        device: PacketDevice,
        iface: Interface,
        sockets: SocketSet<'static>,
        tcp_flows: HashMap<SocketHandle, TcpFlow>,
        flow_budget_state: FlowBudgetState,
        handle: SocketHandle,
        /// The next sequence number of the app, which sends no data.
        client_seq: u32,
        /// The sequence number of the stack's SYN.
        server_seq: u32,
    }

    impl TcpCloseHarness {
        const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);
        const SERVER_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
        const CLIENT_PORT: u16 = 49_152;
        const SERVER_PORT: u16 = 443;
        const GENERATION: u64 = 1;

        fn established() -> Self {
            let endpoint = IpEndpoint::new(IpAddress::Ipv4(Self::SERVER_IP), Self::SERVER_PORT);
            let mut device = PacketDevice::new(1500);
            let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
            iface_config.random_seed = DEFAULT_RANDOM_SEED;
            let mut iface = Interface::new(iface_config, &mut device, Instant::now());
            iface.set_any_ip(true);
            let mut sockets = SocketSet::new(Vec::new());
            let mut listeners = HashMap::new();
            add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
            let handle = listeners.get(&endpoint).unwrap().handle;

            let (to_remote, _from_stack) = mpsc::channel(1);
            let tcp_flows = HashMap::from([(
                handle,
                TcpFlow {
                    generation: Self::GENERATION,
                    to_remote: Some(to_remote),
                    task: None,
                    remote_open: false,
                    upload_queue_packets: None,
                    upload_pending: Arc::default(),
                    upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                    pending_remote: VecDeque::new(),
                    pending_remote_bytes: 0,
                    has_deferred_remote_data: false,
                    pending_remote_delivery: None,
                    remote_closed: false,
                    remote_aborted: false,
                    send_buffer_idle_since: None,
                    recv_buffer_idle_since: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    hot_send_extra: 0,
                    hot_recv_extra: 0,
                    recv_window_limit: 0,
                },
            )]);
            let mut harness = Self {
                device,
                iface,
                sockets,
                tcp_flows,
                flow_budget_state: test_flow_budget(256),
                handle,
                client_seq: 1_000,
                server_seq: 0,
            };

            harness.client_sends(0, TCP_SYN);
            harness.client_seq += 1;
            harness.server_seq =
                ipv4_tcp_sequence(&harness.device.pop_outbound().unwrap()).unwrap();
            harness.client_acknowledges(1);
            harness
        }

        fn client_sends(&mut self, acknowledgement: u32, flags: u8) {
            self.device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                Self::CLIENT_IP,
                Self::CLIENT_PORT,
                Self::SERVER_IP,
                Self::SERVER_PORT,
                self.client_seq,
                acknowledgement,
                flags,
                &[],
            )));
            self.iface
                .poll(Instant::now(), &mut self.device, &mut self.sockets);
        }

        /// The app acknowledges the first `sequence_space` of what the stack
        /// sent: its SYN, then the remote's bytes, then its FIN.
        fn client_acknowledges(&mut self, sequence_space: u32) {
            self.client_sends(self.server_seq + sequence_space, TCP_ACK);
        }

        /// The bridge ended after the remote sent `data`.
        fn remote_closes_after(&mut self, data: &'static [u8]) {
            let flow = self.tcp_flows.get_mut(&self.handle).unwrap();
            if !data.is_empty() {
                self.flow_budget_state
                    .record_pending_remote_enqueue(0, data.len());
                flow.pending_remote.push_back(Bytes::from_static(data));
                flow.pending_remote_bytes = data.len();
            }
            flow.remote_closed = true;
            write_remote_data_to_sockets(
                &mut self.sockets,
                &mut self.tcp_flows,
                &mut self.flow_budget_state,
            );
            self.iface
                .poll(Instant::now(), &mut self.device, &mut self.sockets);
            while self.device.pop_outbound().is_some() {}
        }

        fn state(&self) -> tcp::State {
            self.sockets.get::<tcp::Socket>(self.handle).state()
        }

        fn sweep(
            &mut self,
            waits: &mut HashMap<SocketHandle, TcpCloseWait>,
            now: TokioInstant,
        ) -> bool {
            abort_stalled_closed_tcp_flows(&mut self.sockets, &self.tcp_flows, waits, now)
        }

        /// What the stack does after a sweep aborted the socket: true when
        /// it told the app with a reset and forgot the flow.
        fn resets_and_forgets_the_flow(&mut self) -> bool {
            self.iface
                .poll(Instant::now(), &mut self.device, &mut self.sockets);
            let mut sent_reset = false;
            while let Some(packet) = self.device.pop_outbound() {
                sent_reset |=
                    ipv4_tcp_header_and_payload(&packet).is_some_and(|tcp| tcp[13] & 0x04 != 0);
            }
            cleanup_closed_tcp_flows(
                &mut self.sockets,
                &mut self.tcp_flows,
                &mut self.flow_budget_state,
            );
            sent_reset && self.tcp_flows.is_empty()
        }
    }

    #[test]
    fn a_closed_tcp_flow_the_app_keeps_open_is_reset_after_the_linger() {
        let mut harness = TcpCloseHarness::established();
        // The remote closed and the bridge ended; the app acknowledges the
        // FIN and keeps its own side open.
        harness.remote_closes_after(b"");
        harness.client_acknowledges(2);
        assert_eq!(harness.state(), tcp::State::FinWait2);

        let mut waits = HashMap::new();
        let start = TokioInstant::now();
        assert!(!harness.sweep(&mut waits, start));
        // Nothing else wakes the TUN loop for it: the sweep is due then.
        assert_eq!(close_wait_deadline(&waits), Some(start + TUN_TCP_LINGER));
        assert!(!harness.sweep(&mut waits, start + TUN_TCP_LINGER - Duration::from_secs(1)));
        assert_eq!(harness.state(), tcp::State::FinWait2);

        assert!(harness.sweep(&mut waits, start + TUN_TCP_LINGER));
        assert_eq!(close_wait_deadline(&waits), None);
        assert!(
            harness.resets_and_forgets_the_flow(),
            "the app was not told the connection is gone, or the flow kept its place"
        );
    }

    #[test]
    fn a_closed_tcp_flow_the_app_stops_taking_is_reset_after_the_give_up() {
        const RESPONSE: &[u8] = b"response";
        let mut harness = TcpCloseHarness::established();
        // The bridge ended with data and a FIN on the way to an app that
        // acknowledges neither, as one that is frozen with a full buffer.
        harness.remote_closes_after(RESPONSE);
        assert_eq!(harness.state(), tcp::State::FinWait1);

        let mut waits = HashMap::new();
        let start = TokioInstant::now();
        assert!(!harness.sweep(&mut waits, start));
        assert_eq!(close_wait_deadline(&waits), Some(start + TUN_TCP_GIVE_UP));
        assert!(
            !harness.sweep(&mut waits, start + TUN_TCP_LINGER),
            "the linger is for a flow that has delivered everything"
        );

        // The app takes the data, not the FIN: the wait starts again.
        let progress = start + TUN_TCP_GIVE_UP - Duration::from_secs(1);
        harness.client_acknowledges(1 + RESPONSE.len() as u32);
        assert_eq!(harness.state(), tcp::State::FinWait1);
        assert!(!harness.sweep(&mut waits, progress));
        assert_eq!(
            close_wait_deadline(&waits),
            Some(progress + TUN_TCP_GIVE_UP)
        );
        assert!(!harness.sweep(&mut waits, start + TUN_TCP_GIVE_UP));
        assert!(!harness.sweep(
            &mut waits,
            progress + TUN_TCP_GIVE_UP - Duration::from_secs(1)
        ));
        assert!(harness.sweep(&mut waits, progress + TUN_TCP_GIVE_UP));
        assert!(
            harness.resets_and_forgets_the_flow(),
            "the app was not told the connection is gone, or the flow kept its place"
        );
    }

    #[test]
    fn a_closed_tcp_flow_does_not_inherit_the_wait_of_its_handle() {
        let mut harness = TcpCloseHarness::established();
        harness.remote_closes_after(b"");
        harness.client_acknowledges(2);
        assert_eq!(harness.state(), tcp::State::FinWait2);
        // The flow that had this handle before waited in the same state, and
        // no sweep ran between its end and this one.
        let start = TokioInstant::now();
        let mut waits = HashMap::from([(
            harness.handle,
            TcpCloseWait {
                generation: TcpCloseHarness::GENERATION - 1,
                state: tcp::State::FinWait2,
                undelivered: 0,
                since: start,
            },
        )]);

        let reused = start + 2 * TUN_TCP_LINGER;
        assert!(
            !harness.sweep(&mut waits, reused),
            "the flow was reset for the time another one waited"
        );
        assert_eq!(harness.state(), tcp::State::FinWait2);
        assert!(!harness.sweep(&mut waits, reused + TUN_TCP_LINGER - Duration::from_secs(1)));
        assert!(harness.sweep(&mut waits, reused + TUN_TCP_LINGER));
    }

    #[test]
    fn an_open_tcp_flow_is_never_reset_for_waiting() {
        let mut harness = TcpCloseHarness::established();
        let mut waits = HashMap::new();
        let start = TokioInstant::now();

        assert!(!harness.sweep(&mut waits, start));
        assert!(!harness.sweep(&mut waits, start + 2 * TUN_TCP_GIVE_UP));

        assert!(waits.is_empty());
        assert_eq!(close_wait_deadline(&waits), None);
        assert_eq!(harness.state(), tcp::State::Established);
    }

    #[test]
    fn fake_ip_mapper_allocates_stable_ipv4_and_restores_domain_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            60,
            ConfigDnsQueryStrategy::UseIp,
        );

        let first = mapper.allocate_ipv4("Example.COM").unwrap();
        let second = mapper.allocate_ipv4("example.com").unwrap();
        let domain = mapper.domain_for_ipv4(first).unwrap();

        assert_eq!(first, Ipv4Addr::new(198, 18, 0, 3));
        assert_eq!(second, first);
        assert_eq!(domain.as_ref(), "example.com");
    }

    fn tun_udp_sniffed_target(original: &Target, domain: &str) -> crate::sniffing::SniffedTarget {
        let route_target = Target::new(
            RoutingTargetAddr::Domain(domain.to_owned()),
            original.port,
            RoutingNetwork::Udp,
        );
        crate::sniffing::SniffedTarget {
            route_target,
            dial_target: original.clone(),
            protocol: xray_config::SniffingDestination::Quic,
        }
    }

    #[test]
    fn mapped_fake_ip_keeps_tun_udp_target_a_over_sniffed_target_b() {
        let mapped = Target::new(
            RoutingTargetAddr::Domain("mapped-a.example".to_owned()),
            443,
            RoutingNetwork::Udp,
        );
        let result = TunUdpSniffedTarget::from_sniffed(
            &mapped,
            FakeIpTargetProvenance::Mapped,
            Some(crate::sniffing::Sniffed {
                protocol: crate::sniffing::SniffedProtocol::Quic,
                target: Some(tun_udp_sniffed_target(&mapped, "sniffed-b.example")),
            }),
        );

        assert_eq!(result.route_target, mapped);
        assert_eq!(result.dial_target, mapped);
        assert_eq!(result.sniffed_protocol, None);
        assert_eq!(
            result.protocol,
            Some(crate::sniffing::SniffedProtocol::Quic)
        );
    }

    /// A client that sends a few bytes and closes before the sniffer has
    /// seen enough of them: the bytes are kept for the destination rather
    /// than dropped with the flow. One that closes having sent nothing has
    /// nothing to carry.
    #[tokio::test]
    async fn a_close_during_the_sniff_wait_keeps_what_the_client_sent() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Http],
            ..Default::default()
        };
        let (_shutdown_tx, mut shutdown) = watch::channel(false);

        let (to_remote, mut from_stack) = mpsc::channel(4);
        to_remote
            .send(stack_to_remote_data(Bytes::from_static(b"QUIT\r\n")))
            .await
            .unwrap();
        drop(to_remote);
        let (upload, _) = tokio::time::timeout(
            Duration::from_secs(5),
            read_tun_tcp_sniff_payload(
                &mut from_stack,
                &mut shutdown,
                &config,
                &test_tcp443_target(),
                false,
            ),
        )
        .await
        .unwrap()
        .expect("the bytes sent before the close are kept");
        let sent: Vec<&[u8]> = upload.iter().map(|chunk| chunk.data.as_ref()).collect();
        assert_eq!(sent, [b"QUIT\r\n"]);

        let (to_remote, mut from_stack) = mpsc::channel::<StackToRemoteData>(4);
        drop(to_remote);
        assert!(read_tun_tcp_sniff_payload(
            &mut from_stack,
            &mut shutdown,
            &config,
            &test_tcp443_target(),
            false,
        )
        .await
        .is_none());
    }

    /// A client whose server speaks first sends nothing: its flow waits
    /// Xray-core's 200 ms for first bytes, then goes on with nothing named.
    #[tokio::test]
    async fn a_silent_client_waits_xray_cores_200_ms() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![
                xray_config::SniffingDestination::Http,
                xray_config::SniffingDestination::Tls,
            ],
            ..Default::default()
        };
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let (_to_remote, mut from_stack) = mpsc::channel::<StackToRemoteData>(4);

        let started = tokio::time::Instant::now();
        let (upload, sniffed) = read_tun_tcp_sniff_payload(
            &mut from_stack,
            &mut shutdown,
            &config,
            &test_tcp443_target(),
            false,
        )
        .await
        .expect("an open flow that sent nothing still goes on");
        assert!(started.elapsed() >= Duration::from_millis(180));
        assert!(upload.is_empty());
        assert_eq!(sniffed.sniffed, None);
    }

    #[test]
    fn mapped_fake_ip_suppresses_tun_tcp_content_sniffing() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Http],
            metadata_only: false,
            route_only: false,
            ..Default::default()
        };

        assert!(!should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::Mapped,
            false,
        ));
        assert!(should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::InPoolUnmapped,
            false,
        ));
        // Routing by protocol opens any flow to sniff its protocol.
        assert!(should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::Outside,
            true,
        ));
    }

    #[test]
    fn tun_tcp_flows_to_ip_addresses_are_sniffed_for_dest_override() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Tls],
            ..Default::default()
        };
        // As Xray-core's dispatcher sniffs every flow, not only fake IPs.
        assert!(should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        // Without an HTTP or TLS override, or with `metadataOnly`, a flow
        // routing does not ask about is not held for its first bytes.
        let quic_only = InboundSniffingConfig {
            dest_override: vec![xray_config::SniffingDestination::Quic],
            ..config.clone()
        };
        assert!(!should_sniff_tun_tcp(
            Some(&quic_only),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        let metadata_only = InboundSniffingConfig {
            metadata_only: true,
            ..config.clone()
        };
        assert!(!should_sniff_tun_tcp(
            Some(&metadata_only),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        let disabled = InboundSniffingConfig {
            enabled: false,
            ..config
        };
        assert!(!should_sniff_tun_tcp(
            Some(&disabled),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        assert!(!should_sniff_tun_tcp(
            None,
            FakeIpTargetProvenance::Outside,
            false,
        ));
    }

    /// The destination a TUN TCP flow to `original` takes from an HTTP
    /// request for `routed.example`, sniffed with `config`.
    fn sniffed_tun_tcp_flow(
        config: &InboundSniffingConfig,
        original: &Target,
        provenance: FakeIpTargetProvenance,
    ) -> Option<(Target, Option<Target>)> {
        let sniffed = crate::sniffing::sniff_tcp_initial_payload(
            config,
            original,
            b"GET / HTTP/1.1\r\nHost: routed.example\r\n\r\n",
            false,
            false,
        )
        .done()
        .sniffed?;
        assert_eq!(sniffed.protocol, crate::sniffing::SniffedProtocol::Http1);
        let restored = RestoredClientTarget {
            target: original.clone(),
            provenance,
        };
        match sniffed_tun_tcp_destination(&restored, sniffed.target?)? {
            TcpBridgeDestination::Standard {
                restored: dialed,
                route_target,
            } => {
                assert_eq!(dialed.provenance, provenance);
                Some((dialed.target, route_target))
            }
            _ => unreachable!("a sniffed TUN TCP flow stays a standard flow"),
        }
    }

    #[test]
    fn tun_tcp_flows_to_ip_addresses_take_the_sniffed_domain() {
        let ip = Target::new(
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            80,
            RoutingNetwork::Tcp,
        );
        let domain = Target::new(
            RoutingTargetAddr::Domain("routed.example".to_owned()),
            80,
            RoutingNetwork::Tcp,
        );
        let sniffing = |route_only| InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Http],
            route_only,
            ..Default::default()
        };

        // The domain routes the flow, and is dialed unless `routeOnly`
        // keeps the address.
        assert_eq!(
            sniffed_tun_tcp_flow(&sniffing(false), &ip, FakeIpTargetProvenance::Outside),
            Some((domain.clone(), None))
        );
        assert_eq!(
            sniffed_tun_tcp_flow(&sniffing(true), &ip, FakeIpTargetProvenance::Outside),
            Some((ip.clone(), Some(domain.clone())))
        );

        // An unknown fake IP dials the domain even under `routeOnly`, and a
        // known one keeps the domain the fake DNS gave it.
        let fake = Target::new(
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(198, 18, 1, 7))),
            80,
            RoutingNetwork::Tcp,
        );
        assert_eq!(
            sniffed_tun_tcp_flow(
                &sniffing(true),
                &fake,
                FakeIpTargetProvenance::InPoolUnmapped
            ),
            Some((domain.clone(), None))
        );
        let mapped = Target::new(
            RoutingTargetAddr::Domain("mapped.example".to_owned()),
            80,
            RoutingNetwork::Tcp,
        );
        assert_eq!(
            sniffed_tun_tcp_flow(&sniffing(false), &mapped, FakeIpTargetProvenance::Mapped),
            None
        );

        // `ipsExcluded` and `domainsExcluded` keep the original destination.
        let mut ips_excluded = xray_config::IpMatcherSet::builder();
        ips_excluded.insert_ip("192.0.2.10".parse().unwrap(), false);
        let excluding_ip = InboundSniffingConfig {
            ips_excluded: ips_excluded.build(),
            ..sniffing(true)
        };
        assert_eq!(
            sniffed_tun_tcp_flow(&excluding_ip, &ip, FakeIpTargetProvenance::Outside),
            None
        );
        let excluding_domain = InboundSniffingConfig {
            domains_excluded: xray_config::compile_domain_matchers(&[
                xray_config::DomainMatcher::Full("routed.example".to_owned()),
            ])
            .unwrap(),
            ..sniffing(false)
        };
        assert_eq!(
            sniffed_tun_tcp_flow(&excluding_domain, &ip, FakeIpTargetProvenance::Outside),
            None
        );
    }

    #[test]
    fn in_pool_unmapped_route_only_uses_sniffed_domain_for_tun_udp_dialing() {
        let raw = Target::new(
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(198, 18, 1, 7))),
            443,
            RoutingNetwork::Udp,
        );
        let result = TunUdpSniffedTarget::from_sniffed(
            &raw,
            FakeIpTargetProvenance::InPoolUnmapped,
            Some(crate::sniffing::Sniffed {
                protocol: crate::sniffing::SniffedProtocol::Quic,
                target: Some(tun_udp_sniffed_target(&raw, "sniffed.example")),
            }),
        );

        assert_eq!(result.dial_target, result.route_target);
        assert_eq!(
            result.route_target.addr,
            RoutingTargetAddr::Domain("sniffed.example".to_owned())
        );
    }

    #[test]
    fn fake_dns_response_answers_a_query_and_records_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_a_query(0x1203, "www.example.com");

        let response = mapper.fake_dns_response(&query, false).unwrap();
        let fake_ip = mapper.domain_for_ipv4(Ipv4Addr::new(198, 18, 0, 3));

        assert_eq!(dns_response_id(&response), Some(0x1203));
        assert_eq!(
            dns_response_answer_ipv4(&response),
            Some(Ipv4Addr::new(198, 18, 0, 3))
        );
        assert_eq!(fake_ip.as_deref(), Some("www.example.com"));
    }

    #[test]
    fn fake_dns_response_use_ipv6_returns_nodata_without_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIpv6,
        );
        let query = build_dns_a_query(0x1207, "www.example.com");

        let response = mapper.fake_dns_response(&query, false).unwrap();

        assert_eq!(dns_response_id(&response), Some(0x1207));
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(mapper.mapping_count(), 0);
    }

    #[test]
    fn fake_dns_response_returns_nodata_for_https_query_without_recording_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1204, "www.example.com", 65, DNS_CLASS_IN);

        let response = mapper.fake_dns_response(&query, true).unwrap();

        assert_eq!(u16::from_be_bytes([response[2], response[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(mapper.mapping_count(), 0);
    }

    #[test]
    fn fake_dns_response_returns_nodata_for_aaaa_query() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1205, "www.example.com", DNS_TYPE_AAAA, DNS_CLASS_IN);

        let response = mapper.fake_dns_response(&query, false).unwrap();

        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }

    #[test]
    fn fake_dns_response_does_not_allocate_mapping_for_non_in_a_query() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1206, "www.example.com", DNS_TYPE_A, 3);

        let response = mapper.fake_dns_response(&query, false).unwrap();

        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(mapper.mapping_count(), 0);
    }

    #[test]
    fn fake_dns_response_leaves_unsupported_query_unhandled_without_local_anchor() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1207, "www.example.com", 65, DNS_CLASS_IN);

        let response = mapper.fake_dns_response(&query, false);

        assert!(response.is_none());
    }

    #[test]
    fn fake_dns_response_refuses_to_reassign_single_entry_pool_before_ttl() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 19, 0, 1),
            32,
            1,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let first_query = build_dns_a_query(0x1208, "first.example.com");
        let second_query = build_dns_a_query(0x1209, "second.example.com");
        mapper.fake_dns_response(&first_query, false).unwrap();

        let response = mapper.fake_dns_response(&second_query, false).unwrap();

        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 2);
        assert_eq!(dns_response_answer_ipv4(&response), None);
        assert_eq!(
            mapper
                .domain_for_ipv4(Ipv4Addr::new(198, 19, 0, 1))
                .as_deref(),
            Some("first.example.com")
        );
    }

    #[test]
    fn fake_dns_udp_packet_builds_tun_reply_packet() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            60,
            ConfigDnsQueryStrategy::UseIp,
        );
        let request = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            53_000,
            Ipv4Addr::new(1, 1, 1, 1),
            DNS_PORT,
            &build_dns_a_query(0x1203, "www.example.com"),
        )
        .unwrap();
        let parsed = parse_udp_packet(&request).unwrap();
        let response = mapper.fake_dns_response(&parsed.payload, false).unwrap();
        let reply = build_udp_packet(parsed.target, parsed.client, &response).unwrap();

        assert_eq!(
            ipv4_udp_payload_for_destination(&reply, 53_000)
                .as_deref()
                .and_then(dns_response_answer_ipv4),
            Some(Ipv4Addr::new(198, 18, 0, 3))
        );
    }

    #[test]
    fn ipv4_udp_parser_borrows_payload_from_packet_storage() {
        let packet = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            40_000,
            Ipv4Addr::new(203, 0, 113, 2),
            443,
            b"payload",
        )
        .unwrap();
        let payload_ptr = packet[28..].as_ptr();

        let parsed = parse_udp_packet(&packet).unwrap();

        assert_eq!(parsed.payload.as_ptr(), payload_ptr);
    }

    #[test]
    fn ipv6_udp_parser_borrows_payload_from_packet_storage() {
        let packet = build_ipv6_udp_packet(
            Ipv6Addr::LOCALHOST,
            40_000,
            "2001:db8::1".parse().unwrap(),
            443,
            b"payload",
        )
        .unwrap();
        let payload_ptr = packet[48..].as_ptr();

        let parsed = parse_udp_packet(&packet).unwrap();

        assert_eq!(parsed.payload.as_ptr(), payload_ptr);
    }

    #[test]
    fn incremental_checksum_matches_known_value_across_odd_slices() {
        let packet = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];

        let checksum =
            internet_checksum_slices([&packet[..1], &packet[1..4], &packet[4..7], &packet[7..]]);

        assert_eq!(checksum, 0x220d);
    }

    fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
        build_dns_query(id, domain, DNS_TYPE_A, DNS_CLASS_IN)
    }

    fn build_dns_query(id: u16, domain: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0x0100_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        for label in domain.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&qclass.to_be_bytes());
        packet
    }

    fn dns_response_id(packet: &[u8]) -> Option<u16> {
        Some(u16::from_be_bytes([*packet.first()?, *packet.get(1)?]))
    }

    fn dns_response_answer_ipv4(packet: &[u8]) -> Option<Ipv4Addr> {
        if packet.len() < 16 {
            return None;
        }
        let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
        if answer_count == 0 {
            return None;
        }
        let mut offset = 12usize;
        loop {
            let len = *packet.get(offset)? as usize;
            offset += 1;
            if len == 0 {
                break;
            }
            offset = offset.checked_add(len)?;
            if offset > packet.len() {
                return None;
            }
        }
        offset = offset.checked_add(4)?;
        if packet.get(offset)? & 0xc0 != 0xc0 {
            return None;
        }
        offset = offset.checked_add(2 + 2 + 2 + 4)?;
        let rdlen = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
        offset += 2;
        if rdlen != 4 {
            return None;
        }
        Some(Ipv4Addr::new(
            *packet.get(offset)?,
            *packet.get(offset + 1)?,
            *packet.get(offset + 2)?,
            *packet.get(offset + 3)?,
        ))
    }

    const TCP_SYN: u8 = 0x02;
    const TCP_ACK: u8 = 0x10;

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_ipv4_tcp_packet(
        source: Ipv4Addr,
        source_port: u16,
        destination: Ipv4Addr,
        destination_port: u16,
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let total_len = 20 + tcp_len;
        let mut packet = vec![0; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = TCP_PROTOCOL;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());

        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&destination_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        tcp[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let tcp_checksum = ipv4_tcp_checksum(source, destination, tcp);
        tcp[16..18].copy_from_slice(&tcp_checksum.to_be_bytes());

        let ip_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        packet
    }

    fn ipv4_tcp_checksum(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&source.octets());
        pseudo.extend_from_slice(&destination.octets());
        pseudo.extend_from_slice(&[0, TCP_PROTOCOL]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        internet_checksum(&pseudo)
    }

    pub(super) fn ipv4_tcp_sequence(packet: &[u8]) -> Option<u32> {
        let tcp = ipv4_tcp_header_and_payload(packet)?;
        Some(u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]))
    }

    fn ipv4_tcp_payload_len(packet: &[u8]) -> Option<usize> {
        let tcp = ipv4_tcp_header_and_payload(packet)?;
        let header_len = usize::from(tcp[12] >> 4) * 4;
        if header_len < 20 || tcp.len() < header_len {
            return None;
        }
        Some(tcp.len() - header_len)
    }

    fn ipv4_tcp_header_and_payload(packet: &[u8]) -> Option<&[u8]> {
        if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != TCP_PROTOCOL {
            return None;
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if header_len < 20 || total_len < header_len + 20 || packet.len() < total_len {
            return None;
        }
        Some(&packet[header_len..total_len])
    }

    #[test]
    fn tcp_syn_destination_extracts_ipv4_destination() {
        let packet = [
            0x45,
            0x00,
            0x00,
            0x28,
            0x00,
            0x00,
            0x00,
            0x00,
            64,
            TCP_PROTOCOL,
            0x00,
            0x00,
            10,
            10,
            0,
            2,
            127,
            0,
            0,
            1,
            0xc0,
            0x00,
            0x1f,
            0x90,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x50,
            0x02,
            0x04,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];

        let endpoint = tcp_syn_destination(&packet).unwrap();

        assert_eq!(endpoint.addr, IpAddress::Ipv4(Ipv4Addr::LOCALHOST));
        assert_eq!(endpoint.port, 8080);
    }

    #[test]
    fn tcp_rx_buffer_holds_four_full_segments_at_every_mtu() {
        assert_eq!(tcp_rx_buffer_size(1500), TCP_BUFFER_SIZE);
        // 32 KiB alone covers four segments up to MTU 8232.
        assert_eq!(tcp_rx_buffer_size(8232), TCP_BUFFER_SIZE);
        assert_eq!(tcp_rx_buffer_size(9000), 4 * 8960);
        for mtu in crate::TunMtu::MIN..=crate::TunMtu::MAX {
            let mtu = mtu as usize;
            let rx = tcp_rx_buffer_size(mtu);
            assert!(rx >= TCP_BUFFER_SIZE);
            assert!(rx >= 4 * (mtu - TCP_IPV4_HEADERS_LEN), "{mtu}");
        }
    }

    #[test]
    fn jumbo_mtu_rx_growth_stays_inside_the_phone_memory_budget() {
        let jumbo = TunRuntimeOptions {
            mtu: crate::TunMtu::new(crate::TunMtu::MAX).unwrap(),
            ..TunRuntimeOptions::default()
        };
        let growth = tcp_rx_buffer_size(jumbo.mtu.get()) - TCP_BUFFER_SIZE;
        for (profile, budget) in [
            (TunRuntimeProfile::LowMemory, 512 * 1024),
            (TunRuntimeProfile::Mobile, 1024 * 1024),
            (TunRuntimeProfile::MobilePlus, 1536 * 1024),
        ] {
            let policy = tun_runtime_policy_for_options(TunRuntimeOptions { profile, ..jumbo });
            let worst = policy.flows.tcp.max_active_flows * growth;
            assert!(worst <= budget, "{profile:?}: {worst}");
        }
    }

    fn assert_quotes_udp_datagram(quote: &[u8], client: IpEndpoint, target: IpEndpoint) {
        let original = build_udp_packet(client, target, &[0; 8]).unwrap();
        let header_len = if quote[0] >> 4 == 4 { 20 } else { 40 };
        // Source/destination addresses and both ports identify the socket.
        assert_eq!(quote[0] >> 4, original[0] >> 4);
        let (addrs, ports) = if header_len == 20 {
            (12..20, 20..24)
        } else {
            (8..40, 40..44)
        };
        assert_eq!(quote[addrs.clone()], original[addrs]);
        assert_eq!(quote[ports.clone()], original[ports]);
    }

    #[test]
    fn oversize_ipv4_datagram_gets_fragmentation_needed_with_the_path_mtu() {
        use smoltcp::wire::{Icmpv4Packet, Ipv4Packet};
        let client = IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 50_000);
        let target = IpEndpoint::new(IpAddress::v4(203, 0, 113, 9), 443);
        let reply = icmp_packet_too_big_reply(client, target, &[7; 1393], 1392).unwrap();

        let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(ip.dst_addr(), Ipv4Addr::new(198, 18, 0, 2));
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert!(icmp.verify_checksum());
        assert_eq!((icmp.msg_type(), icmp.msg_code()), (3.into(), 4));
        assert_eq!(&ip.payload()[6..8], &1420u16.to_be_bytes());
        assert_eq!(icmp.data().len(), 28);
        assert_quotes_udp_datagram(icmp.data(), client, target);
    }

    #[test]
    fn oversize_ipv6_datagram_gets_packet_too_big_unless_below_the_minimum_mtu() {
        use smoltcp::wire::{Icmpv6Packet, Ipv6Packet};
        let client = IpEndpoint::new(IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 2), 50_000);
        let target = IpEndpoint::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9), 443);
        let reply = icmp_packet_too_big_reply(client, target, &[7; 8192], 8152).unwrap();

        let ip = Ipv6Packet::new_checked(&reply[..]).unwrap();
        let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
        assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
        assert_eq!((icmp.msg_type(), icmp.msg_code()), (2.into(), 0));
        assert_eq!(icmp.pkt_too_big_mtu(), 8200);
        // The quote is capped so the reply fits the IPv6 minimum MTU.
        assert_eq!(reply.len(), 1280);
        assert_quotes_udp_datagram(icmp.payload(), client, target);

        assert!(icmp_packet_too_big_reply(client, target, &[7; 1300], 1231).is_none());
        assert!(icmp_packet_too_big_reply(client, target, &[7; 1300], 1232).is_some());
    }

    #[test]
    fn icmp_reply_is_skipped_for_a_mixed_family_flow() {
        let client = IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 50_000);
        let target = IpEndpoint::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9), 443);
        assert!(icmp_packet_too_big_reply(client, target, &[7; 1400], 1392).is_none());
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedTunRoute {
        network: RoutingNetwork,
        destination: SocketAddr,
        domain: Option<String>,
        ip: Option<IpAddr>,
    }

    struct RecordingTunFlowRouter {
        routes: Mutex<Vec<RecordedTunRoute>>,
        outbound_tag: String,
        disable_ipv6: bool,
        real_dns_domain: Option<String>,
    }

    #[async_trait::async_trait]
    impl crate::TunFlowRouter for RecordingTunFlowRouter {
        fn real_dns(&self, domain: &str) -> bool {
            self.real_dns_domain
                .as_deref()
                .is_some_and(|expected| expected.eq_ignore_ascii_case(domain))
        }

        fn fake_ip_ipv6_pool(&self) -> Option<(Ipv6Addr, u8)> {
            Some(("fc00::".parse().unwrap(), 18))
        }

        fn disable_ipv6_dns(&self) -> bool {
            self.disable_ipv6
        }

        async fn route(&self, input: crate::TunRouteInput<'_>) -> crate::TunRouteAction {
            self.routes.lock().unwrap().push(RecordedTunRoute {
                network: input.network,
                destination: input.destination,
                domain: input.domain.map(ToOwned::to_owned),
                ip: input.ip,
            });
            crate::TunRouteAction::Outbound(self.outbound_tag.clone())
        }
    }

    struct TestDuplexConnector {
        streams: Mutex<Vec<tokio::io::DuplexStream>>,
        targets: Mutex<Vec<Target>>,
    }

    #[async_trait::async_trait]
    impl xray_transport::ResolvedTcpConnector for TestDuplexConnector {
        async fn connect_resolved(
            &self,
            original_target: &Target,
            _candidates: &[SocketAddr],
            _happy_eyeballs: Option<&xray_transport::HappyEyeballsConfig>,
        ) -> Result<BoxedTransportStream, TransportError> {
            self.targets.lock().unwrap().push(original_target.clone());
            let stream = self.streams.lock().unwrap().pop().ok_or_else(|| {
                TransportError::Tcp(io::Error::from(io::ErrorKind::ConnectionRefused))
            })?;
            Ok(Box::new(stream))
        }
    }

    #[tokio::test]
    async fn tun_raw_ip_tls_sniffing_passes_domain_and_real_ip_to_tun_router_and_forwards_intact() {
        let (outbound_stream, mut peer) = tokio::io::duplex(64 * 1024);
        let connector = Arc::new(TestDuplexConnector {
            streams: Mutex::new(vec![outbound_stream]),
            targets: Mutex::new(Vec::new()),
        });
        let dialer = Arc::new(
            TransportDialer::system()
                .unwrap()
                .with_resolved_tcp_connector(
                    Arc::clone(&connector) as Arc<dyn xray_transport::ResolvedTcpConnector>
                ),
        );
        // Sniffing is omitted on purpose so Core::start enables default sniffing when TunFlowRouter is set.
        let raw = r#"{
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }"#;
        let config = xray_config::parse_xray_json(raw).unwrap().config;
        let mut core = crate::Core::with_transport_dialer_and_tun_options(
            config,
            dialer,
            TunRuntimeOptions::default(),
        )
        .unwrap()
        .with_fake_ip_store(crate::FakeIpStore::new());
        let router = Arc::new(RecordingTunFlowRouter {
            routes: Mutex::new(Vec::new()),
            outbound_tag: "direct".to_owned(),
            disable_ipv6: false,
            real_dns_domain: None,
        });
        core.set_tun_router(Arc::clone(&router) as Arc<dyn crate::TunFlowRouter>)
            .unwrap();
        core.start().await.unwrap();

        let client_ip = Ipv4Addr::new(198, 18, 0, 2);
        let real_ip = Ipv4Addr::new(198, 51, 100, 42);
        let client_port = 51_234;
        let server_port = 443;
        let client_seq = 10_000_u32;

        core.tun()
            .push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                client_port,
                real_ip,
                server_port,
                client_seq,
                0,
                TCP_SYN,
                &[],
            )))
            .await
            .unwrap();
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), core.tun().poll_outbound())
            .await
            .unwrap()
            .unwrap();
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        let mut payload = crate::sniffing::tests::tls_client_hello_with_sni("sni.telegram.example");
        payload.extend_from_slice(b"-app-payload-after-client-hello");

        core.tun()
            .push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                client_port,
                real_ip,
                server_port,
                client_seq + 1,
                server_seq + 1,
                TCP_ACK,
                &[],
            )))
            .await
            .unwrap();
        core.tun()
            .push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                client_port,
                real_ip,
                server_port,
                client_seq + 1,
                server_seq + 1,
                TCP_ACK | 0x08,
                &payload,
            )))
            .await
            .unwrap();

        let mut received = vec![0_u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut received))
            .await
            .expect("outbound receives sniffed TLS bytes")
            .unwrap();
        assert_eq!(received, payload);

        let routes = router.routes.lock().unwrap().clone();
        assert_eq!(
            routes,
            vec![RecordedTunRoute {
                network: RoutingNetwork::Tcp,
                destination: SocketAddr::new(IpAddr::V4(real_ip), server_port),
                domain: Some("sni.telegram.example".to_owned()),
                ip: Some(IpAddr::V4(real_ip)),
            }]
        );
        // Preserves IP-pinned TLS destination under routeOnly while matching domain rules.
        let dialed = connector.targets.lock().unwrap().clone();
        assert_eq!(
            dialed,
            vec![Target::new(
                RoutingTargetAddr::Ip(IpAddr::V4(real_ip)),
                server_port,
                RoutingNetwork::Tcp,
            )]
        );

        core.stop().await.unwrap();
    }

    #[tokio::test]
    async fn tun_raw_ip_quic_initial_sniffing_passes_domain_and_real_ip_to_tun_router_and_forwards_intact(
    ) {
        let (outbound_stream, mut peer) = tokio::io::duplex(64 * 1024);
        let connector = Arc::new(TestDuplexConnector {
            streams: Mutex::new(vec![outbound_stream]),
            targets: Mutex::new(Vec::new()),
        });
        let dialer = Arc::new(
            TransportDialer::system()
                .unwrap()
                .with_resolved_tcp_connector(
                    Arc::clone(&connector) as Arc<dyn xray_transport::ResolvedTcpConnector>
                ),
        );
        let raw = r#"{
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [{
                "tag": "vless-out",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": 443,
                        "users": [{"id": "00010203-0405-0607-0809-0a0b0c0d0e0f", "encryption": "none"}]
                    }]
                }
            }]
        }"#;
        let config = xray_config::parse_xray_json(raw).unwrap().config;
        let mut core = crate::Core::with_transport_dialer_and_tun_options(
            config,
            dialer,
            TunRuntimeOptions::default(),
        )
        .unwrap()
        .with_fake_ip_store(crate::FakeIpStore::new());
        let router = Arc::new(RecordingTunFlowRouter {
            routes: Mutex::new(Vec::new()),
            outbound_tag: "vless-out".to_owned(),
            disable_ipv6: false,
            real_dns_domain: None,
        });
        core.set_tun_router(Arc::clone(&router) as Arc<dyn crate::TunFlowRouter>)
            .unwrap();
        core.start().await.unwrap();

        let client_ip = Ipv4Addr::new(198, 18, 0, 2);
        let real_ip = Ipv4Addr::new(198, 51, 100, 77);
        let client_port = 53_000;
        let server_port = 443;
        let quic_initial =
            crate::sniffing::tests::quic_initial_packet_with_sni("quic.cloudflare.example");
        let second_datagram = b"quic-followup-datagram";

        core.tun()
            .push_inbound(
                build_ipv4_udp_packet(client_ip, client_port, real_ip, server_port, &quic_initial)
                    .unwrap(),
            )
            .await
            .unwrap();
        core.tun()
            .push_inbound(
                build_ipv4_udp_packet(
                    client_ip,
                    client_port,
                    real_ip,
                    server_port,
                    second_datagram,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        let user_id = uuid::Uuid::parse_str("00010203-0405-0607-0809-0a0b0c0d0e0f").unwrap();
        let expected_header =
            xray_proxy::vless::encode_request_header(&xray_proxy::vless::VlessRequest {
                user_id,
                command: xray_proxy::vless::VlessCommand::Udp,
                target: Target::new(
                    RoutingTargetAddr::Ip(IpAddr::V4(real_ip)),
                    server_port,
                    RoutingNetwork::Udp,
                ),
                flow: None,
            })
            .unwrap();
        let frame1 = xray_proxy::vless::encode_udp_packet(&quic_initial).unwrap();
        let frame2 = xray_proxy::vless::encode_udp_packet(second_datagram).unwrap();
        let mut expected = expected_header;
        expected.extend_from_slice(&frame1);
        expected.extend_from_slice(&frame2);

        let mut received = vec![0_u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut received))
            .await
            .expect("VLESS outbound receives intact QUIC datagrams")
            .unwrap();
        assert_eq!(received, expected);

        let routes = router.routes.lock().unwrap().clone();
        assert_eq!(
            routes,
            vec![RecordedTunRoute {
                network: RoutingNetwork::Udp,
                destination: SocketAddr::new(IpAddr::V4(real_ip), server_port),
                domain: Some("quic.cloudflare.example".to_owned()),
                ip: Some(IpAddr::V4(real_ip)),
            }]
        );

        core.stop().await.unwrap();
    }

    #[tokio::test]
    async fn tun_disable_ipv6_dns_returns_instant_rfc4074_noerror_for_aaaa_and_resolves_a() {
        struct CountingIpv4OnlyDns {
            ipv4_calls: AtomicUsize,
            ipv6_calls: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl DnsResolver for CountingIpv4OnlyDns {
            async fn resolve(
                &self,
                _domain: &str,
                port: u16,
            ) -> Result<SocketAddr, TransportError> {
                self.ipv4_calls.fetch_add(1, Ordering::SeqCst);
                Ok(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
                    port,
                ))
            }

            async fn resolve_all_with_strategy(
                &self,
                domain: &str,
                port: u16,
                strategy: xray_transport::DnsQueryStrategy,
            ) -> Result<xray_transport::DnsLookup, TransportError> {
                if strategy == xray_transport::DnsQueryStrategy::UseIpv6 {
                    self.ipv6_calls.fetch_add(1, Ordering::SeqCst);
                    return Err(TransportError::DnsNoData(domain.to_owned(), port));
                }
                self.ipv4_calls.fetch_add(1, Ordering::SeqCst);
                Ok(xray_transport::DnsLookup::new(
                    vec![SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
                        port,
                    )],
                    Some(Duration::from_secs(60)),
                ))
            }
        }

        let dns = Arc::new(CountingIpv4OnlyDns {
            ipv4_calls: AtomicUsize::new(0),
            ipv6_calls: AtomicUsize::new(0),
        });
        let raw = r#"{
            "dns": {
                "fakeIp": {
                    "enabled": true,
                    "ipv4Pool": "198.18.0.0/15",
                    "poolSize": 64,
                    "ttl": 60
                }
            },
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }"#;
        let config = xray_config::parse_xray_json(raw).unwrap().config;
        let mut core = crate::Core::with_runtime_dependencies(
            config,
            Arc::clone(&dns) as Arc<dyn DnsResolver>,
            Arc::new(TransportDialer::system().unwrap()),
        )
        .unwrap()
        .with_fake_ip_store(crate::FakeIpStore::new());
        let router = Arc::new(RecordingTunFlowRouter {
            routes: Mutex::new(Vec::new()),
            outbound_tag: "direct".to_owned(),
            disable_ipv6: true,
            real_dns_domain: Some("real.example".to_owned()),
        });
        core.set_tun_router(router).unwrap();
        core.start().await.unwrap();

        let client_ip = Ipv4Addr::new(198, 18, 0, 2);
        for (id, domain) in [(0x1111_u16, "app.example"), (0x2222_u16, "real.example")] {
            let query = build_dns_query(id, domain, DNS_TYPE_AAAA, DNS_CLASS_IN);
            core.tun()
                .push_inbound(
                    build_ipv4_udp_packet(client_ip, 54_321, TUN_DNS_ANCHOR, 53, &query).unwrap(),
                )
                .await
                .unwrap();
            let reply_pkt =
                tokio::time::timeout(Duration::from_secs(1), core.tun().poll_outbound())
                    .await
                    .unwrap()
                    .unwrap();
            let dns_payload = ipv4_udp_payload_for_destination(&reply_pkt, 54_321).unwrap();
            assert_eq!(u16::from_be_bytes([dns_payload[0], dns_payload[1]]), id);
            let flags = u16::from_be_bytes([dns_payload[2], dns_payload[3]]);
            // QR == 1 and RCODE == 0 (NOERROR), ANCOUNT == 0 (RFC 4074 empty answer).
            assert_ne!(flags & 0x8000, 0);
            assert_eq!(flags & 0x000f, DNS_RCODE_NOERROR);
            assert_eq!(u16::from_be_bytes([dns_payload[6], dns_payload[7]]), 0);
        }
        assert_eq!(dns.ipv6_calls.load(Ordering::SeqCst), 0);

        // A queries still resolve normally for both Fake-IP and real_dns domains.
        for (id, domain, expect_fake) in [
            (0x3333_u16, "app.example", true),
            (0x4444_u16, "real.example", false),
        ] {
            let query = build_dns_query(id, domain, DNS_TYPE_A, DNS_CLASS_IN);
            core.tun()
                .push_inbound(
                    build_ipv4_udp_packet(client_ip, 54_322, TUN_DNS_ANCHOR, 53, &query).unwrap(),
                )
                .await
                .unwrap();
            let reply_pkt =
                tokio::time::timeout(Duration::from_secs(1), core.tun().poll_outbound())
                    .await
                    .unwrap()
                    .unwrap();
            let dns_payload = ipv4_udp_payload_for_destination(&reply_pkt, 54_322).unwrap();
            let flags = u16::from_be_bytes([dns_payload[2], dns_payload[3]]);
            assert_eq!(flags & 0x000f, DNS_RCODE_NOERROR);
            assert_eq!(u16::from_be_bytes([dns_payload[6], dns_payload[7]]), 1);
            let ip = Ipv4Addr::new(
                dns_payload[dns_payload.len() - 4],
                dns_payload[dns_payload.len() - 3],
                dns_payload[dns_payload.len() - 2],
                dns_payload[dns_payload.len() - 1],
            );
            if expect_fake {
                assert_eq!(ip.octets()[0], 198);
            } else {
                assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 55));
            }
        }
        assert_eq!(dns.ipv4_calls.load(Ordering::SeqCst), 1);

        core.stop().await.unwrap();
    }

    #[test]
    fn desktop_tun_profile_scales_tcp_window_and_bridge_buffers_while_mobile_stays_compact() {
        let desktop = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::Desktop,
        ));
        assert_eq!(desktop.flows.tcp_buffer_size, 512 * 1024);
        assert_eq!(desktop.flows.tcp_initial_rx_buffer_size, 32 * 1024);
        assert_eq!(desktop.flows.tcp_remote_prefetch_limit, 512 * 1024);
        assert_eq!(desktop.bridge_read_buffer_size, 64 * 1024);
        assert_eq!(desktop.tcp_upload.max_flow_bytes, 1024 * 1024);

        let mobile = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::Mobile,
        ));
        assert_eq!(mobile.flows.tcp_buffer_size, 32 * 1024);
        assert_eq!(mobile.flows.tcp_initial_rx_buffer_size, 8 * 1024);
        assert_eq!(mobile.flows.tcp_remote_prefetch_limit, 256 * 1024);
        assert_eq!(mobile.bridge_read_buffer_size, 16 * 1024);
        assert_eq!(mobile.tcp_upload.max_flow_bytes, 256 * 1024);

        let low_mem = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ));
        assert_eq!(low_mem.flows.tcp_buffer_size, 32 * 1024);
        assert_eq!(low_mem.flows.tcp_initial_rx_buffer_size, 8 * 1024);
        assert_eq!(low_mem.flows.tcp_remote_prefetch_limit, 256 * 1024);
        assert_eq!(low_mem.bridge_read_buffer_size, 16 * 1024);
        assert_eq!(low_mem.tcp_upload.max_flow_bytes, 128 * 1024);

        // Verify smoltcp SYN-ACK negotiates RFC 1323 WS=4 and advertises scaled 512 KiB window once active.
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 16,
        });
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(192, 0, 2, 10);
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), 443);
        let mut device = PacketDevice::new(1500);
        let mut iface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener_with_target(
            &mut sockets,
            &mut listeners,
            endpoint,
            1500,
            DESKTOP_TCP_BUFFER_SIZE,
            DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
        );
        let handle = listeners[&endpoint].handle;

        // Build a SYN with RFC 1323 Window Scale option (kind=3, len=3, shift=8, nop).
        let mut syn =
            build_ipv4_tcp_packet(client_ip, 49_152, server_ip, 443, 1_000, 0, TCP_SYN, &[]);
        syn.extend_from_slice(&[3, 3, 8, 1]);
        let total_len = (syn.len() as u16).to_be_bytes();
        syn[2] = total_len[0];
        syn[3] = total_len[1];
        syn[32] = 6 << 4; // 24-byte TCP header (20 + 4 option bytes)
        syn[10] = 0;
        syn[11] = 0;
        let ip_csum = !internet_checksum(&syn[..20]);
        syn[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        device.push_inbound(Bytes::from(syn));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let syn_ack = device.pop_outbound().expect("SYN-ACK");
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();
        let syn_ack_hdr_len = usize::from((syn_ack[32] >> 4) * 4);
        let options = &syn_ack[40..20 + syn_ack_hdr_len];
        // Parse TCP options in SYN-ACK to verify Window Scale option = 4.
        let mut idx = 0;
        let mut advertised_ws = None;
        while idx < options.len() {
            match options[idx] {
                0 => break,
                1 => idx += 1,
                kind => {
                    let len = usize::from(options[idx + 1]);
                    if kind == 3 && len == 3 {
                        advertised_ws = Some(options[idx + 2]);
                    }
                    idx += len;
                }
            }
        }
        assert_eq!(
            advertised_ws,
            Some(4),
            "Desktop 512 KiB RX buffer must negotiate WS=4"
        );
        // Pre-open window in SYN-ACK is capped to DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE (32 KiB).
        let syn_ack_win = u16::from_be_bytes([syn_ack[34], syn_ack[35]]);
        assert_eq!(usize::from(syn_ack_win), DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE);

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            49_152,
            server_ip,
            443,
            1_001,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let (to_remote, mut from_stack) = mpsc::channel(4);
        let mut flows = HashMap::from([(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: desktop.tcp_upload.max_flow_bytes,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        )]);
        let mut budget = FlowBudgetState::new(DESKTOP_FLOW_BUDGET_POLICY);

        while device.pop_outbound().is_some() {}
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            49_152,
            server_ip,
            443,
            1_001,
            server_seq + 1,
            TCP_ACK | 0x08,
            b"hello",
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(from_stack.try_recv().unwrap().data.as_ref(), b"hello");
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let ack_pkt = std::iter::from_fn(|| device.pop_outbound())
            .last()
            .expect("ACK after opening full desktop window");
        let raw_window = usize::from(u16::from_be_bytes([ack_pkt[34], ack_pkt[35]]));
        let scaled_window = raw_window << 4;
        assert_eq!(scaled_window, 512 * 1024);

        let flow = flows.get_mut(&handle).unwrap();
        flow.pending_remote
            .push_back(Bytes::from_static(b"desktop-downlink"));
        flow.pending_remote_bytes = 16;
        budget.record_pending_remote_enqueue(0, 16);
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).send_capacity(),
            512 * 1024
        );
    }

    #[tokio::test]
    async fn desktop_tcp_prefetch_and_idle_release_stay_distinct_and_bounded() {
        use std::future::Future;
        use std::task::{Context, Waker};

        for profile in [
            TunRuntimeProfile::LowMemory,
            TunRuntimeProfile::Mobile,
            TunRuntimeProfile::MobilePlus,
            TunRuntimeProfile::Desktop,
            TunRuntimeProfile::Throughput,
        ] {
            let flows =
                tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile)).flows;
            assert!(flows.tcp_remote_prefetch_limit >= TCP_DOWNLOAD_CHUNK_SIZE);
            assert!(flows.tcp_remote_prefetch_limit <= flows.tcp_remote.normal_per_flow_bytes);
            assert!(flows.tcp_initial_rx_buffer_size <= flows.tcp_buffer_size);
            if matches!(
                profile,
                TunRuntimeProfile::Desktop | TunRuntimeProfile::Throughput
            ) {
                assert_eq!(flows.tcp_buffer_size, DESKTOP_TCP_BUFFER_SIZE);
                assert_eq!(
                    flows.tcp_initial_rx_buffer_size,
                    DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE
                );
                assert_eq!(
                    flows.tcp_remote_prefetch_limit,
                    DESKTOP_TCP_REMOTE_PREFETCH_LIMIT
                );
            } else {
                assert_eq!(flows.tcp_buffer_size, TCP_BUFFER_SIZE);
                assert_eq!(flows.tcp_initial_rx_buffer_size, TCP_INITIAL_RX_BUFFER_SIZE);
                assert_eq!(flows.tcp_remote_prefetch_limit, TCP_REMOTE_PREFETCH_LIMIT);
            }
        }

        // Verify Desktop remote prefetch stops at 512 KiB (8 chunks) and resumes on progress.
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; DESKTOP_TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; DESKTOP_TCP_BUFFER_SIZE]),
        ));
        let mut flows = HashMap::from([(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: None,
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        )]);
        let mut budget = FlowBudgetState::new(DESKTOP_FLOW_BUDGET_POLICY);
        let serial = Arc::new(tokio::sync::Mutex::new(()));
        let (tx, mut rx) = mpsc::channel(16);
        let mut delayed = VecDeque::new();
        let mut udp = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let mut sender = Box::pin(send_remote_data(
            &tx,
            &serial,
            handle,
            1,
            Bytes::from(vec![0x5a; 9 * TCP_DOWNLOAD_CHUNK_SIZE]),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..8 {
            assert!(sender.as_mut().poll(&mut cx).is_pending());
            drain_stack_events(
                &mut rx,
                &mut delayed,
                &mut flows,
                &mut budget,
                &mut udp,
                &mut device,
                None,
            );
        }
        assert_eq!(
            flows[&handle].pending_remote_bytes,
            DESKTOP_TCP_REMOTE_PREFETCH_LIMIT
        );
        assert!(sender.as_mut().poll(&mut cx).is_pending());
        assert!(
            rx.try_recv().is_err(),
            "a ninth chunk must stay at the producer under desktop 512 KiB prefetch limit"
        );

        let flow = flows.get_mut(&handle).unwrap();
        let consumed = flow.pending_remote.pop_front().unwrap();
        budget.record_pending_remote_dequeue(flow.pending_remote_bytes, consumed.len());
        flow.pending_remote_bytes -= consumed.len();
        acknowledge_remote_data_with_limit(flow, budget.tcp_remote_prefetch_limit());
        assert!(sender.as_mut().poll(&mut cx).is_pending());
        drain_stack_events(
            &mut rx,
            &mut delayed,
            &mut flows,
            &mut budget,
            &mut udp,
            &mut device,
            None,
        );
        assert_eq!(
            flows[&handle].pending_remote_bytes,
            DESKTOP_TCP_REMOTE_PREFETCH_LIMIT
        );

        // Drain pending data and verify idle send buffer release still shrinks the 512 KiB buffer.
        let flow = flows.get_mut(&handle).unwrap();
        flow.pending_remote.clear();
        flow.pending_remote_bytes = 0;
        let t0 = TokioInstant::now();
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut flows, t0),
            Some(t0 + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).send_capacity(),
            DESKTOP_TCP_BUFFER_SIZE
        );
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut flows, t0 + TCP_SEND_BUFFER_IDLE),
            None
        );
        assert_eq!(sockets.get::<tcp::Socket>(handle).send_capacity(), 0);
    }

    #[test]
    fn non_routable_tun_packet_filter_drops_multicast_broadcast_link_local_and_igmp() {
        let mut mdns = vec![0u8; 20];
        mdns[0] = 0x45;
        mdns[3] = 20;
        mdns[9] = UDP_PROTOCOL;
        mdns[12..16].copy_from_slice(&[198, 19, 254, 2]);
        mdns[16..20].copy_from_slice(&[224, 0, 0, 251]);
        assert!(is_non_routable_tun_packet(&mdns));

        let mut ssdp = mdns.clone();
        ssdp[16..20].copy_from_slice(&[239, 255, 255, 250]);
        assert!(is_non_routable_tun_packet(&ssdp));

        let mut broadcast = mdns.clone();
        broadcast[16..20].copy_from_slice(&[255, 255, 255, 255]);
        assert!(is_non_routable_tun_packet(&broadcast));

        let mut link_local4 = mdns.clone();
        link_local4[16..20].copy_from_slice(&[169, 254, 10, 1]);
        assert!(is_non_routable_tun_packet(&link_local4));

        let mut igmp = mdns.clone();
        igmp[9] = 2;
        igmp[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert!(is_non_routable_tun_packet(&igmp));

        let mut unicast4 = mdns.clone();
        unicast4[16..20].copy_from_slice(&[104, 29, 144, 34]);
        assert!(!is_non_routable_tun_packet(&unicast4));

        // Synthetic loopback targets remain allowed for unit/local TUN tests.
        let mut loopback4 = mdns.clone();
        loopback4[16..20].copy_from_slice(&[127, 0, 0, 1]);
        assert!(!is_non_routable_tun_packet(&loopback4));

        let mut llmnr6 = vec![0u8; 40];
        llmnr6[0] = 0x60;
        llmnr6[6] = UDP_PROTOCOL;
        llmnr6[8..24].copy_from_slice(&"fd32:4::2".parse::<Ipv6Addr>().unwrap().octets());
        llmnr6[24..40].copy_from_slice(&"ff02::1:3".parse::<Ipv6Addr>().unwrap().octets());
        assert!(is_non_routable_tun_packet(&llmnr6));

        let mut link_local6 = llmnr6.clone();
        link_local6[24..40].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        assert!(is_non_routable_tun_packet(&link_local6));

        let mut unicast6 = llmnr6.clone();
        unicast6[24..40]
            .copy_from_slice(&"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        assert!(!is_non_routable_tun_packet(&unicast6));
    }

    #[test]
    fn packet_device_checksums_enable_tx_only_for_ipv4_tcp_and_udp() {
        let checksums = packet_device_checksums();
        assert!(matches!(checksums.ipv4, Checksum::Tx));
        assert!(matches!(checksums.tcp, Checksum::Tx));
        assert!(matches!(checksums.udp, Checksum::Tx));
    }

    fn build_ipv4_tcp_with_options(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        flags: u8,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let tcp_header_len = 20 + options.len();
        let total_len = 20 + tcp_header_len + payload.len();
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = TCP_PROTOCOL;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&51_234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        tcp[12] = ((tcp_header_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65_535u16.to_be_bytes());
        tcp[20..20 + options.len()].copy_from_slice(options);
        tcp[tcp_header_len..].copy_from_slice(payload);
        let tcp_csum = ipv4_tcp_checksum(src, dst, tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        packet
    }

    fn build_ipv6_tcp_with_options(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        flags: u8,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let tcp_header_len = 20 + options.len();
        let tcp_len = tcp_header_len + payload.len();
        let mut packet = vec![0u8; 40 + tcp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        packet[6] = TCP_PROTOCOL;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());

        let tcp = &mut packet[40..];
        tcp[0..2].copy_from_slice(&443u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&51_234u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0xdead_beefu32.to_be_bytes());
        tcp[8..12].copy_from_slice(&0x1234_5679u32.to_be_bytes());
        tcp[12] = ((tcp_header_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65_535u16.to_be_bytes());
        tcp[20..20 + options.len()].copy_from_slice(options);
        tcp[tcp_header_len..].copy_from_slice(payload);
        let tcp_csum = ipv6_transport_checksum(src.octets(), dst.octets(), TCP_PROTOCOL, tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        packet
    }

    #[test]
    fn clamp_tcp_syn_mss_ipv4_syn_and_ipv6_syn_ack_preserve_valid_checksums() {
        let src4 = Ipv4Addr::new(198, 18, 0, 2);
        let dst4 = Ipv4Addr::new(93, 184, 216, 34);
        let opts_v4 = [2, 4, 0x05, 0xb4, 1, 3, 3, 7]; // MSS=1460, NOP, WS=7
        let mut syn4 = build_ipv4_tcp_with_options(src4, dst4, 0x02, &opts_v4, b"hello");
        assert_eq!(ipv4_tcp_checksum(src4, dst4, &syn4[20..]), 0);

        assert!(clamp_tcp_syn_mss(&mut syn4, 1340));
        assert_eq!(u16::from_be_bytes([syn4[42], syn4[43]]), 1340);
        assert_eq!(
            ipv4_tcp_checksum(src4, dst4, &syn4[20..]),
            0,
            "RFC 1624 incremental update must leave full IPv4 TCP checksum valid"
        );

        // Odd-aligned MSS option (preceded by a single NOP) must also update cleanly.
        let opts_odd = [1, 2, 4, 0x05, 0xb4, 1, 1, 0];
        let mut syn4_odd = build_ipv4_tcp_with_options(src4, dst4, 0x02, &opts_odd, &[]);
        assert_eq!(ipv4_tcp_checksum(src4, dst4, &syn4_odd[20..]), 0);
        assert!(clamp_tcp_syn_mss(&mut syn4_odd, 1280));
        assert_eq!(u16::from_be_bytes([syn4_odd[43], syn4_odd[44]]), 1280);
        assert_eq!(ipv4_tcp_checksum(src4, dst4, &syn4_odd[20..]), 0);

        // IPv6 SYN-ACK clamping.
        let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst6: Ipv6Addr = "fc00::2".parse().unwrap();
        let opts_v6 = [2, 4, 0x05, 0xa0]; // MSS=1440
        let mut synack6 = build_ipv6_tcp_with_options(src6, dst6, 0x12, &opts_v6, &[]);
        assert_eq!(
            ipv6_transport_checksum(src6.octets(), dst6.octets(), TCP_PROTOCOL, &synack6[40..]),
            0
        );
        assert!(clamp_tcp_syn_mss(&mut synack6, 1320));
        assert_eq!(u16::from_be_bytes([synack6[62], synack6[63]]), 1320);
        assert_eq!(
            ipv6_transport_checksum(src6.octets(), dst6.octets(), TCP_PROTOCOL, &synack6[40..]),
            0,
            "RFC 1624 incremental update must leave full IPv6 TCP checksum valid"
        );
    }

    #[test]
    fn clamp_tcp_syn_mss_ignores_smaller_non_syn_fragmented_and_malformed_packets() {
        let src4 = Ipv4Addr::new(198, 18, 0, 2);
        let dst4 = Ipv4Addr::new(1, 1, 1, 1);

        // Smaller MSS left untouched.
        let mut smaller = build_ipv4_tcp_with_options(src4, dst4, 0x02, &[2, 4, 0x04, 0xb0], &[]);
        let before = smaller.clone();
        assert!(!clamp_tcp_syn_mss(&mut smaller, 1340));
        assert_eq!(smaller, before);

        // Equal MSS left untouched.
        let mut equal = build_ipv4_tcp_with_options(src4, dst4, 0x02, &[2, 4, 0x05, 0x3c], &[]);
        let before = equal.clone();
        assert!(!clamp_tcp_syn_mss(&mut equal, 1340));
        assert_eq!(equal, before);

        // Non-SYN (ACK only) left untouched.
        let mut ack = build_ipv4_tcp_with_options(src4, dst4, 0x10, &[2, 4, 0x05, 0xb4], &[]);
        let before = ack.clone();
        assert!(!clamp_tcp_syn_mss(&mut ack, 1200));
        assert_eq!(ack, before);

        // Missing MSS option left untouched.
        let mut no_mss = build_ipv4_tcp_with_options(src4, dst4, 0x02, &[1, 3, 3, 7], &[]);
        let before = no_mss.clone();
        assert!(!clamp_tcp_syn_mss(&mut no_mss, 1200));
        assert_eq!(no_mss, before);

        // Fragmented IPv4 left untouched.
        let mut frag = build_ipv4_tcp_with_options(src4, dst4, 0x02, &[2, 4, 0x05, 0xb4], &[]);
        frag[6] = 0x20; // MF bit set
        let before = frag.clone();
        assert!(!clamp_tcp_syn_mss(&mut frag, 1200));
        assert_eq!(frag, before);

        // Zero-length option (bad option) safely stops without infinite loop.
        let mut bad_opt = build_ipv4_tcp_with_options(src4, dst4, 0x02, &[8, 0, 2, 4], &[]);
        assert!(!clamp_tcp_syn_mss(&mut bad_opt, 1200));

        // Truncated packet safely ignored.
        let mut truncated = vec![0x45, 0, 0, 44, 0, 0, 0, 0, 64, TCP_PROTOCOL];
        assert!(!clamp_tcp_syn_mss(&mut truncated, 1200));

        // max_mss == 0 safely ignored.
        let mut syn = build_ipv4_tcp_with_options(src4, dst4, 0x02, &[2, 4, 0x05, 0xb4], &[]);
        assert!(!clamp_tcp_syn_mss(&mut syn, 0));
    }

    #[test]
    fn packet_device_clamps_inbound_syn_and_outbound_syn_ack_from_effective_pmtu() {
        let clamp = Arc::new(TunMssClamp::default());
        assert_eq!(clamp.effective_pmtu(), 0);
        assert_eq!(clamp.effective_tcp_mss(), 0);
        clamp.set_effective_pmtu(1380);
        assert_eq!(clamp.effective_pmtu(), 1380);
        assert_eq!(clamp.effective_tcp_mss(), 1340);

        let mut device = PacketDevice::new_with_mss_clamp(1500, Arc::clone(&clamp));

        // Inbound IPv4 SYN (MSS 1460) -> clamped to 1380 - 40 = 1340.
        let src4 = Ipv4Addr::new(198, 18, 0, 2);
        let dst4 = Ipv4Addr::new(93, 184, 216, 34);
        let syn4 = build_ipv4_tcp_with_options(src4, dst4, 0x02, &[2, 4, 0x05, 0xb4], &[]);
        device.push_inbound(Bytes::from(syn4));
        let (rx, tx) = device.receive(Instant::from_millis(0)).unwrap();
        rx.consume(|bytes| {
            assert_eq!(u16::from_be_bytes([bytes[42], bytes[43]]), 1340);
            assert_eq!(ipv4_tcp_checksum(src4, dst4, &bytes[20..]), 0);
        });

        // Outbound IPv6 SYN-ACK (MSS 1440) -> clamped to 1380 - 60 = 1320.
        let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst6: Ipv6Addr = "fc00::2".parse().unwrap();
        let synack6 = build_ipv6_tcp_with_options(src6, dst6, 0x12, &[2, 4, 0x05, 0xa0], &[]);
        tx.consume(synack6.len(), |buf| {
            buf.copy_from_slice(&synack6);
        });
        let emitted = device.pop_outbound().unwrap();
        assert_eq!(u16::from_be_bytes([emitted[62], emitted[63]]), 1320);
        assert_eq!(
            ipv6_transport_checksum(src6.octets(), dst6.octets(), TCP_PROTOCOL, &emitted[40..]),
            0
        );

        // Explicit MSS override clamps both families directly.
        clamp.set_effective_tcp_mss(1220);
        assert_eq!(clamp.effective_tcp_mss(), 1220);
        assert_eq!(clamp.effective_pmtu(), 0);
        let tx2 = device.transmit(Instant::from_millis(1)).unwrap();
        let synack4 = build_ipv4_tcp_with_options(dst4, src4, 0x12, &[2, 4, 0x05, 0xb4], &[]);
        tx2.consume(synack4.len(), |buf| {
            buf.copy_from_slice(&synack4);
        });
        let emitted4 = device.pop_outbound().unwrap();
        assert_eq!(u16::from_be_bytes([emitted4[42], emitted4[43]]), 1220);
        assert_eq!(ipv4_tcp_checksum(dst4, src4, &emitted4[20..]), 0);
    }

    #[test]
    fn adaptive_udp_idle_timeout_covers_all_tiers_and_cap() {
        // Short tier: one-shot / low-count or unanswered probes (< 8 tx with 0 rx).
        assert_eq!(
            adaptive_udp_idle_timeout(0, 0, None),
            UDP_SHORT_IDLE_TIMEOUT
        );
        assert_eq!(
            adaptive_udp_idle_timeout(1, 0, None),
            UDP_SHORT_IDLE_TIMEOUT
        );
        assert_eq!(
            adaptive_udp_idle_timeout(1, 1, None),
            UDP_SHORT_IDLE_TIMEOUT
        );
        assert_eq!(
            adaptive_udp_idle_timeout(2, 1, None),
            UDP_SHORT_IDLE_TIMEOUT
        );
        assert_eq!(
            adaptive_udp_idle_timeout(7, 0, None),
            UDP_SHORT_IDLE_TIMEOUT
        );

        // Default tier: moderate activity or one-sided streams >= 8 tx.
        assert_eq!(adaptive_udp_idle_timeout(2, 2, None), UDP_IDLE_TIMEOUT);
        assert_eq!(adaptive_udp_idle_timeout(8, 0, None), UDP_IDLE_TIMEOUT);
        assert_eq!(adaptive_udp_idle_timeout(16, 15, None), UDP_IDLE_TIMEOUT);
        assert_eq!(adaptive_udp_idle_timeout(15, 16, None), UDP_IDLE_TIMEOUT);

        // Active bidirectional tier: sustained voice/game session.
        assert_eq!(
            adaptive_udp_idle_timeout(16, 16, None),
            UDP_ACTIVE_IDLE_TIMEOUT
        );
        assert_eq!(
            adaptive_udp_idle_timeout(200, 180, None),
            UDP_ACTIVE_IDLE_TIMEOUT
        );

        // Explicit cap clamps every tier from above.
        assert_eq!(
            adaptive_udp_idle_timeout(1, 0, Some(Duration::from_secs(10))),
            Duration::from_secs(10)
        );
        assert_eq!(
            adaptive_udp_idle_timeout(4, 4, Some(Duration::from_secs(45))),
            Duration::from_secs(45)
        );
        assert_eq!(
            adaptive_udp_idle_timeout(32, 32, Some(Duration::from_secs(90))),
            Duration::from_secs(90)
        );
        assert_eq!(
            adaptive_udp_idle_timeout(1, 0, Some(Duration::from_secs(120))),
            UDP_SHORT_IDLE_TIMEOUT
        );
    }

    fn establish_scaled_tcp_socket(
        iface: &mut Interface,
        device: &mut PacketDevice,
        sockets: &mut SocketSet<'static>,
        client_ip: Ipv4Addr,
        client_port: u16,
        server_ip: Ipv4Addr,
        server_port: u16,
        mtu: usize,
        target_buffer_size: usize,
        initial_rx_window: usize,
    ) -> (SocketHandle, u32, u32) {
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);
        let mut listeners = HashMap::new();
        add_tcp_listener_with_target(
            sockets,
            &mut listeners,
            endpoint,
            mtu,
            target_buffer_size,
            initial_rx_window,
        );
        let handle = listeners[&endpoint].handle;

        let mut syn = build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            1_000,
            0,
            TCP_SYN,
            &[],
        );
        syn.extend_from_slice(&[3, 3, 8, 1]); // RFC 1323 WS=8 + NOP
        let total_len = (syn.len() as u16).to_be_bytes();
        syn[2] = total_len[0];
        syn[3] = total_len[1];
        syn[32] = 6 << 4;
        syn[10] = 0;
        syn[11] = 0;
        let ip_csum = !internet_checksum(&syn[..20]);
        syn[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        while device.pop_outbound().is_some() {}
        device.push_inbound(Bytes::from(syn));
        iface.poll(Instant::now(), device, sockets);
        let syn_ack = std::iter::from_fn(|| device.pop_outbound())
            .find(|pkt| {
                pkt.len() >= 40
                    && u16::from_be_bytes([pkt[22], pkt[23]]) == client_port
                    && (pkt[33] & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
            })
            .expect("SYN-ACK");
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            1_001,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        iface.poll(Instant::now(), device, sockets);
        while device.pop_outbound().is_some() {}
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );
        (handle, 1_001, server_seq + 1)
    }

    fn test_tcp_flow(
        generation: u64,
        to_remote: Option<mpsc::Sender<StackToRemoteData>>,
    ) -> TcpFlow {
        TcpFlow {
            generation,
            to_remote,
            task: None,
            remote_open: true,
            upload_queue_packets: None,
            upload_pending: Arc::default(),
            upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
            pending_remote: VecDeque::new(),
            pending_remote_bytes: 0,
            has_deferred_remote_data: false,
            pending_remote_delivery: None,
            remote_closed: false,
            remote_aborted: false,
            send_buffer_idle_since: None,
            recv_buffer_idle_since: None,
            tx_bytes: 0,
            rx_bytes: 0,
            hot_send_extra: 0,
            hot_recv_extra: 0,
            recv_window_limit: 0,
        }
    }

    #[test]
    fn desktop_hot_flow_promotes_send_and_recv_buffers_within_global_budget_and_reclaims_on_idle_or_close(
    ) {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 16,
        });
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(192, 0, 2, 77);
        let mut device = PacketDevice::new(1500);
        let mut iface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut budget = FlowBudgetState::new(DESKTOP_FLOW_BUDGET_POLICY);
        assert_eq!(
            budget.hot_buffer_budget_bytes(),
            DESKTOP_HOT_BUFFER_GLOBAL_BUDGET
        );
        assert_eq!(budget.hot_buffer_used_bytes(), 0);

        let hot_extra = DESKTOP_HOT_TCP_BUFFER_SIZE - DESKTOP_TCP_BUFFER_SIZE;
        let ultra_extra = DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE - DESKTOP_TCP_BUFFER_SIZE;

        // Flow A: download promotion 0 -> 512 KiB -> 2 MiB -> 4 MiB.
        let (dl_handle, dl_cseq, mut dl_sseq) = establish_scaled_tcp_socket(
            &mut iface,
            &mut device,
            &mut sockets,
            client_ip,
            50_001,
            server_ip,
            443,
            1500,
            DESKTOP_TCP_BUFFER_SIZE,
            DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
        );
        let mut flows = HashMap::from([(dl_handle, test_tcp_flow(1, None))]);

        let enqueue_dl = |flows: &mut HashMap<SocketHandle, TcpFlow>,
                          budget: &mut FlowBudgetState,
                          handle: SocketHandle,
                          len: usize| {
            let flow = flows.get_mut(&handle).unwrap();
            let pending_before = flow.pending_remote_bytes;
            flow.pending_remote.push_back(Bytes::from(vec![0xab; len]));
            flow.pending_remote_bytes = pending_before + len;
            budget.record_pending_remote_enqueue(pending_before, len);
        };

        // Below 1 MiB threshold -> stays at base 512 KiB, 0 hot budget used.
        enqueue_dl(&mut flows, &mut budget, dl_handle, TCP_DOWNLOAD_CHUNK_SIZE);
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        assert_eq!(
            sockets.get::<tcp::Socket>(dl_handle).send_capacity(),
            DESKTOP_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&dl_handle].hot_send_extra, 0);
        assert_eq!(budget.hot_buffer_used_bytes(), 0);

        // At >= 1 MiB downloaded -> promotes send_buffer to 2 MiB.
        flows.get_mut(&dl_handle).unwrap().tx_bytes = DESKTOP_HOT_TCP_PROMOTE_BYTES;
        enqueue_dl(&mut flows, &mut budget, dl_handle, TCP_DOWNLOAD_CHUNK_SIZE);
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        assert_eq!(
            sockets.get::<tcp::Socket>(dl_handle).send_capacity(),
            DESKTOP_HOT_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&dl_handle].hot_send_extra, hot_extra);
        assert_eq!(budget.hot_buffer_used_bytes(), hot_extra);

        // At >= 4 MiB downloaded -> promotes send_buffer to 4 MiB.
        flows.get_mut(&dl_handle).unwrap().tx_bytes = DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES;
        enqueue_dl(&mut flows, &mut budget, dl_handle, TCP_DOWNLOAD_CHUNK_SIZE);
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        assert_eq!(
            sockets.get::<tcp::Socket>(dl_handle).send_capacity(),
            DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&dl_handle].hot_send_extra, ultra_extra);
        assert_eq!(budget.hot_buffer_used_bytes(), ultra_extra);

        // Acknowledge Flow A's queued bytes so its send_queue empties for idle reclaim later.
        while sockets.get::<tcp::Socket>(dl_handle).send_queue() > 0 {
            iface.poll(Instant::now(), &mut device, &mut sockets);
            let mut acked = 0u32;
            while let Some(pkt) = device.pop_outbound() {
                acked = acked.wrapping_add(ipv4_tcp_payload_len(&pkt).unwrap_or(0) as u32);
            }
            if acked == 0 {
                break;
            }
            dl_sseq = dl_sseq.wrapping_add(acked);
            device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                50_001,
                server_ip,
                443,
                dl_cseq,
                dl_sseq,
                TCP_ACK,
                &[],
            )));
            iface.poll(Instant::now(), &mut device, &mut sockets);
        }
        assert_eq!(sockets.get::<tcp::Socket>(dl_handle).send_queue(), 0);

        // Flow B: upload promotion 512 KiB -> 2 MiB -> 4 MiB.
        let (ul_handle, mut ul_cseq, ul_sseq) = establish_scaled_tcp_socket(
            &mut iface,
            &mut device,
            &mut sockets,
            client_ip,
            50_002,
            server_ip,
            443,
            1500,
            DESKTOP_TCP_BUFFER_SIZE,
            DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
        );
        let (ul_tx, mut ul_rx) = mpsc::channel(16);
        flows.insert(ul_handle, test_tcp_flow(2, Some(ul_tx)));

        let send_ul_chunk = |iface: &mut Interface,
                             device: &mut PacketDevice,
                             sockets: &mut SocketSet<'static>,
                             cseq: &mut u32,
                             payload: &[u8]| {
            device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                50_002,
                server_ip,
                443,
                *cseq,
                ul_sseq,
                TCP_ACK | 0x08,
                payload,
            )));
            *cseq = cseq.wrapping_add(payload.len() as u32);
            iface.poll(Instant::now(), device, sockets);
        };

        send_ul_chunk(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut ul_cseq,
            &[1u8; 1024],
        );
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(ul_rx.try_recv().unwrap().data.len(), 1024);
        assert_eq!(
            sockets.get::<tcp::Socket>(ul_handle).recv_capacity(),
            DESKTOP_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&ul_handle].hot_recv_extra, 0);

        flows.get_mut(&ul_handle).unwrap().rx_bytes = DESKTOP_HOT_TCP_PROMOTE_BYTES;
        send_ul_chunk(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut ul_cseq,
            &[2u8; 1024],
        );
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(ul_rx.try_recv().unwrap().data.len(), 1024);
        assert_eq!(
            sockets.get::<tcp::Socket>(ul_handle).recv_capacity(),
            DESKTOP_HOT_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&ul_handle].hot_recv_extra, hot_extra);
        assert_eq!(budget.hot_buffer_used_bytes(), ultra_extra + hot_extra);

        flows.get_mut(&ul_handle).unwrap().rx_bytes = DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES;
        while device.pop_outbound().is_some() {}
        send_ul_chunk(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut ul_cseq,
            &[3u8; 1024],
        );
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(ul_rx.try_recv().unwrap().data.len(), 1024);
        assert_eq!(
            sockets.get::<tcp::Socket>(ul_handle).recv_capacity(),
            DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&ul_handle].hot_recv_extra, ultra_extra);
        assert_eq!(budget.hot_buffer_used_bytes(), 2 * ultra_extra);

        // Advertised scaled receive window hits the full WS=4 ceiling (2x base 512 KiB).
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let ack_pkt = std::iter::from_fn(|| device.pop_outbound())
            .last()
            .expect("ACK after upload promotion");
        let raw_window = usize::from(u16::from_be_bytes([ack_pkt[34], ack_pkt[35]]));
        assert_eq!(raw_window << 4, usize::from(u16::MAX) << 4);

        // Fill remaining global hot budget: 7 more ultra-hot download flows =>
        // 9 total * 3.5 MiB = 31.5 MiB used out of 32 MiB (only 512 KiB left).
        let mut extra_handles = Vec::new();
        for idx in 0..7u16 {
            let (h, _, _) = establish_scaled_tcp_socket(
                &mut iface,
                &mut device,
                &mut sockets,
                client_ip,
                51_000 + idx,
                server_ip,
                443,
                1500,
                DESKTOP_TCP_BUFFER_SIZE,
                DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
            );
            let mut flow = test_tcp_flow(10 + u64::from(idx), None);
            flow.tx_bytes = DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES;
            flows.insert(h, flow);
            enqueue_dl(&mut flows, &mut budget, h, TCP_DOWNLOAD_CHUNK_SIZE);
            extra_handles.push(h);
        }
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        for &h in &extra_handles {
            assert_eq!(
                sockets.get::<tcp::Socket>(h).send_capacity(),
                DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE
            );
        }
        assert_eq!(budget.hot_buffer_used_bytes(), 9 * ultra_extra);
        assert!(budget.hot_buffer_used_bytes() <= DESKTOP_HOT_BUFFER_GLOBAL_BUDGET);

        // A 10th qualifying flow MUST stay capped at base 512 KiB once budget is full.
        let (capped_handle, _, _) = establish_scaled_tcp_socket(
            &mut iface,
            &mut device,
            &mut sockets,
            client_ip,
            52_000,
            server_ip,
            443,
            1500,
            DESKTOP_TCP_BUFFER_SIZE,
            DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
        );
        let mut capped_flow = test_tcp_flow(99, None);
        capped_flow.tx_bytes = DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES;
        flows.insert(capped_handle, capped_flow);
        enqueue_dl(
            &mut flows,
            &mut budget,
            capped_handle,
            TCP_DOWNLOAD_CHUNK_SIZE,
        );
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        assert_eq!(
            sockets.get::<tcp::Socket>(capped_handle).send_capacity(),
            DESKTOP_TCP_BUFFER_SIZE,
            "extra hot flow must stay capped at 512 KiB when 32 MiB global budget is full"
        );
        assert_eq!(flows[&capped_handle].hot_send_extra, 0);
        assert_eq!(budget.hot_buffer_used_bytes(), 9 * ultra_extra);

        // Idle send shrink on Flow A immediately reclaims 3.5 MiB so the capped flow can promote.
        let t0 = TokioInstant::now();
        assert_eq!(
            release_idle_tcp_send_buffers_with_budget(
                &mut sockets,
                &mut flows,
                Some(&mut budget),
                t0,
            ),
            Some(t0 + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(
            release_idle_tcp_send_buffers_with_budget(
                &mut sockets,
                &mut flows,
                Some(&mut budget),
                t0 + TCP_SEND_BUFFER_IDLE,
            ),
            None
        );
        assert_eq!(sockets.get::<tcp::Socket>(dl_handle).send_capacity(), 0);
        assert_eq!(flows[&dl_handle].hot_send_extra, 0);
        assert_eq!(budget.hot_buffer_used_bytes(), 8 * ultra_extra);

        // A tiny keepalive ping on idle-shrunk Flow A only restores 512 KiB (no hot re-allocation).
        enqueue_dl(&mut flows, &mut budget, dl_handle, 64);
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        assert_eq!(
            sockets.get::<tcp::Socket>(dl_handle).send_capacity(),
            DESKTOP_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&dl_handle].hot_send_extra, 0);

        // The previously capped 10th flow now promotes cleanly to 4 MiB using the freed budget.
        enqueue_dl(
            &mut flows,
            &mut budget,
            capped_handle,
            TCP_DOWNLOAD_CHUNK_SIZE,
        );
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
        assert_eq!(
            sockets.get::<tcp::Socket>(capped_handle).send_capacity(),
            DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE
        );
        assert_eq!(flows[&capped_handle].hot_send_extra, ultra_extra);
        assert_eq!(budget.hot_buffer_used_bytes(), 9 * ultra_extra);

        // Closing all flows immediately releases both hot_send_extra and hot_recv_extra back to 0.
        for &h in flows.keys() {
            sockets.get_mut::<tcp::Socket>(h).abort();
        }
        cleanup_closed_tcp_flows(&mut sockets, &mut flows, &mut budget);
        assert!(flows.is_empty());
        assert_eq!(budget.hot_buffer_used_bytes(), 0);
    }

    #[test]
    fn idle_desktop_flow_tightens_recv_window_to_compact_nonzero_floor_and_regrows_on_wakeup() {
        assert_eq!(tcp_idle_rx_buffer_size(1500), TCP_IDLE_RX_BUFFER_SIZE);
        assert_eq!(
            tcp_idle_rx_buffer_size(9000),
            4 * (9000 - TCP_IPV4_HEADERS_LEN)
        );
        assert!(tcp_idle_rx_buffer_size(1500) > 0);

        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 16,
        });
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(192, 0, 2, 88);
        let mut device = PacketDevice::new(1500);
        let mut iface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut budget = FlowBudgetState::new(DESKTOP_FLOW_BUDGET_POLICY);

        let (handle, mut cseq, sseq) = establish_scaled_tcp_socket(
            &mut iface,
            &mut device,
            &mut sockets,
            client_ip,
            53_001,
            server_ip,
            443,
            1500,
            DESKTOP_TCP_BUFFER_SIZE,
            DESKTOP_TCP_INITIAL_RX_BUFFER_SIZE,
        );
        let (to_remote, mut from_stack) = mpsc::channel(8);
        let mut flows = HashMap::from([(handle, test_tcp_flow(1, Some(to_remote)))]);
        let t0 = TokioInstant::now();

        // A flow whose receive window was never expanded past pre-open schedules no idle turn.
        assert_eq!(
            release_idle_tcp_recv_buffers(&mut sockets, &mut flows, 1500, t0),
            None
        );

        // Client uploads data -> opens full 512 KiB Desktop receive window.
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            53_001,
            server_ip,
            443,
            cseq,
            sseq,
            TCP_ACK | 0x08,
            b"hello",
        )));
        cseq += 5;
        iface.poll(Instant::now(), &mut device, &mut sockets);
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(flows[&handle].recv_window_limit, DESKTOP_TCP_BUFFER_SIZE);

        // Pending upload reservation holds the window open without starting the idle timer.
        assert_eq!(
            release_idle_tcp_recv_buffers(&mut sockets, &mut flows, 1500, t0),
            None
        );
        assert_eq!(flows[&handle].recv_buffer_idle_since, None);
        assert_eq!(from_stack.try_recv().unwrap().data.as_ref(), b"hello");
        assert_eq!(flows[&handle].upload_pending.load(Ordering::SeqCst), 0);

        // Once drained and idle, housekeeping schedules tightening at t0 + TCP_RECV_BUFFER_IDLE.
        assert_eq!(
            release_idle_tcp_recv_buffers(&mut sockets, &mut flows, 1500, t0),
            Some(t0 + TCP_RECV_BUFFER_IDLE)
        );
        assert_eq!(
            release_idle_tcp_recv_buffers(
                &mut sockets,
                &mut flows,
                1500,
                t0 + Duration::from_secs(3),
            ),
            Some(t0 + TCP_RECV_BUFFER_IDLE)
        );
        assert_eq!(flows[&handle].recv_window_limit, DESKTOP_TCP_BUFFER_SIZE);

        // At deadline, receive window tightens to compact non-zero 32 KiB floor (never 0).
        assert_eq!(
            release_idle_tcp_recv_buffers(
                &mut sockets,
                &mut flows,
                1500,
                t0 + TCP_RECV_BUFFER_IDLE,
            ),
            None
        );
        assert_eq!(flows[&handle].recv_window_limit, TCP_IDLE_RX_BUFFER_SIZE);
        assert_eq!(flows[&handle].recv_buffer_idle_since, None);

        // Subsequent idle turns schedule no wakeups at all.
        assert_eq!(
            release_idle_tcp_recv_buffers(
                &mut sockets,
                &mut flows,
                1500,
                t0 + Duration::from_secs(60),
            ),
            None
        );

        // Traffic resumes on the quiet keepalive flow -> seamlessly restores full 512 KiB window.
        while device.pop_outbound().is_some() {}
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            53_001,
            server_ip,
            443,
            cseq,
            sseq,
            TCP_ACK | 0x08,
            b"wake-up",
        )));
        cseq += 7;
        iface.poll(Instant::now(), &mut device, &mut sockets);
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(from_stack.try_recv().unwrap().data.as_ref(), b"wake-up");
        assert_eq!(flows[&handle].recv_window_limit, DESKTOP_TCP_BUFFER_SIZE);
        assert_eq!(flows[&handle].recv_buffer_idle_since, None);
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let ack_pkt = std::iter::from_fn(|| device.pop_outbound())
            .last()
            .expect("ACK restoring desktop window");
        let raw_window = usize::from(u16::from_be_bytes([ack_pkt[34], ack_pkt[35]]));
        assert_eq!(raw_window << 4, DESKTOP_TCP_BUFFER_SIZE);

        // Hot-promoted upload flow tightens window on idle, keeps backing hot_recv_extra
        // accounted until socket close, restores 4 MiB window on wakeup, and frees on close.
        flows.get_mut(&handle).unwrap().rx_bytes = DESKTOP_ULTRA_HOT_TCP_PROMOTE_BYTES;
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            53_001,
            server_ip,
            443,
            cseq,
            sseq,
            TCP_ACK | 0x08,
            b"bulk",
        )));
        cseq += 4;
        iface.poll(Instant::now(), &mut device, &mut sockets);
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(from_stack.try_recv().unwrap().data.as_ref(), b"bulk");
        let ultra_extra = DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE - DESKTOP_TCP_BUFFER_SIZE;
        assert_eq!(flows[&handle].hot_recv_extra, ultra_extra);
        assert_eq!(budget.hot_buffer_used_bytes(), ultra_extra);

        let t1 = t0 + Duration::from_secs(100);
        assert_eq!(
            release_idle_tcp_recv_buffers(&mut sockets, &mut flows, 1500, t1),
            Some(t1 + TCP_RECV_BUFFER_IDLE)
        );
        assert_eq!(
            release_idle_tcp_recv_buffers(
                &mut sockets,
                &mut flows,
                1500,
                t1 + TCP_RECV_BUFFER_IDLE,
            ),
            None
        );
        assert_eq!(flows[&handle].recv_window_limit, TCP_IDLE_RX_BUFFER_SIZE);
        assert_eq!(budget.hot_buffer_used_bytes(), ultra_extra);

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            53_001,
            server_ip,
            443,
            cseq,
            sseq,
            TCP_ACK | 0x08,
            b"more",
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
        assert_eq!(from_stack.try_recv().unwrap().data.as_ref(), b"more");
        assert_eq!(
            flows[&handle].recv_window_limit,
            DESKTOP_ULTRA_HOT_TCP_BUFFER_SIZE
        );

        sockets.get_mut::<tcp::Socket>(handle).abort();
        cleanup_closed_tcp_flows(&mut sockets, &mut flows, &mut budget);
        assert_eq!(budget.hot_buffer_used_bytes(), 0);
    }

    #[test]
    fn mobile_and_low_memory_profiles_never_promote_hot_buffers_or_schedule_idle_recv_shrink() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 16,
        });
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(192, 0, 2, 99);

        for profile in [
            TunRuntimeProfile::Mobile,
            TunRuntimeProfile::MobilePlus,
            TunRuntimeProfile::LowMemory,
        ] {
            let policy =
                tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile)).flows;
            let mut budget = FlowBudgetState::new(policy);
            assert_eq!(policy.tcp_buffer_size, TCP_BUFFER_SIZE);
            assert_eq!(budget.hot_buffer_budget_bytes(), 0);

            let mut device = PacketDevice::new(1500);
            let mut iface = Interface::new(
                InterfaceConfig::new(HardwareAddress::Ip),
                &mut device,
                Instant::now(),
            );
            iface.set_any_ip(true);
            let mut sockets = SocketSet::new(Vec::new());
            let (handle, cseq, sseq) = establish_scaled_tcp_socket(
                &mut iface,
                &mut device,
                &mut sockets,
                client_ip,
                54_001,
                server_ip,
                443,
                1500,
                policy.tcp_buffer_size,
                policy.tcp_initial_rx_buffer_size,
            );
            let (to_remote, mut from_stack) = mpsc::channel(8);
            let mut flow = test_tcp_flow(1, Some(to_remote));
            flow.tx_bytes = 10 * 1024 * 1024;
            flow.rx_bytes = 10 * 1024 * 1024;
            flow.pending_remote
                .push_back(Bytes::from(vec![0x5a; TCP_BUFFER_SIZE]));
            flow.pending_remote_bytes = TCP_BUFFER_SIZE;
            budget.record_pending_remote_enqueue(0, TCP_BUFFER_SIZE);
            let mut flows = HashMap::from([(handle, flow)]);

            write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
            assert_eq!(
                sockets.get::<tcp::Socket>(handle).send_capacity(),
                TCP_BUFFER_SIZE,
                "{profile:?} must never promote send_buffer"
            );

            device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                54_001,
                server_ip,
                443,
                cseq,
                sseq,
                TCP_ACK | 0x08,
                &[0x3c; 1024],
            )));
            iface.poll(Instant::now(), &mut device, &mut sockets);
            read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
            assert_eq!(from_stack.try_recv().unwrap().data.len(), 1024);
            assert_eq!(
                sockets.get::<tcp::Socket>(handle).recv_capacity(),
                TCP_BUFFER_SIZE,
                "{profile:?} must never promote recv_buffer"
            );
            assert_eq!(flows[&handle].hot_send_extra, 0);
            assert_eq!(flows[&handle].hot_recv_extra, 0);
            assert_eq!(budget.hot_buffer_used_bytes(), 0);
            assert_eq!(
                release_idle_tcp_recv_buffers(&mut sockets, &mut flows, 1500, TokioInstant::now()),
                None,
                "{profile:?} must never schedule idle recv tightening"
            );
        }
    }

    #[test]
    fn upload_arena_and_scratch_handles_reuse_allocations_across_ticks_and_release_when_idle() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 16,
        });
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(192, 0, 2, 101);
        let mut device = PacketDevice::new(1500);
        let mut iface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut budget = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);

        // Two compact (32 KiB) flows exercise both multi-flow handle scratch reuse
        // and smoltcp rx_buffer wrap-around coalescing through scratch_upload_arena.
        let (h1, mut cseq1, sseq1) = establish_scaled_tcp_socket(
            &mut iface,
            &mut device,
            &mut sockets,
            client_ip,
            55_001,
            server_ip,
            443,
            1500,
            TCP_BUFFER_SIZE,
            TCP_INITIAL_RX_BUFFER_SIZE,
        );
        let (h2, mut cseq2, sseq2) = establish_scaled_tcp_socket(
            &mut iface,
            &mut device,
            &mut sockets,
            client_ip,
            55_002,
            server_ip,
            443,
            1500,
            TCP_BUFFER_SIZE,
            TCP_INITIAL_RX_BUFFER_SIZE,
        );
        let (tx1, mut rx1) = mpsc::channel(32);
        let (tx2, mut rx2) = mpsc::channel(32);
        let mut flows = HashMap::from([
            (h1, test_tcp_flow(1, Some(tx1))),
            (h2, test_tcp_flow(2, Some(tx2))),
        ]);

        // Pump 40 KiB (> 32 KiB rx_buffer capacity) across ticks so the ring buffer wraps
        // and scratch_upload_arena reclaims & reuses its single 64 KiB slab cleanly.
        let mut sent_h1 = Vec::new();
        let mut got_h1 = Vec::new();
        for round in 0..30u8 {
            let chunk = vec![round.wrapping_add(1); 1400];
            sent_h1.extend_from_slice(&chunk);
            device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                55_001,
                server_ip,
                443,
                cseq1,
                sseq1,
                TCP_ACK | 0x08,
                &chunk,
            )));
            cseq1 += chunk.len() as u32;
            // Small interactive frame on flow 2 exercises the interactive scratch queue.
            device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                55_002,
                server_ip,
                443,
                cseq2,
                sseq2,
                TCP_ACK | 0x08,
                b"ping",
            )));
            cseq2 += 4;
            iface.poll(Instant::now(), &mut device, &mut sockets);
            read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
            while let Ok(msg) = rx1.try_recv() {
                got_h1.extend_from_slice(&msg.data);
            }
            assert_eq!(rx2.try_recv().unwrap().data.as_ref(), b"ping");
        }
        assert_eq!(got_h1, sent_h1);
        assert!(budget.scratch_interactive_handles.capacity() >= 1);
        assert!(budget.scratch_upload_arena.capacity() > 0);

        // Reclaiming idle scratch drops all scratch allocations back to 0.
        budget.release_idle_scratch();
        assert_eq!(budget.scratch_interactive_handles.capacity(), 0);
        assert_eq!(budget.scratch_bulk_handles.capacity(), 0);
        assert_eq!(budget.scratch_closed_handles.capacity(), 0);
        assert_eq!(budget.scratch_upload_arena.capacity(), 0);
    }

    #[tokio::test]
    async fn tcp_bridge_close_guard_drop_delivers_remote_aborted_when_channel_is_full() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(Vec::new()),
            tcp::SocketBuffer::new(Vec::new()),
        ));
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        stack_tx
            .try_send(StackEvent::RemoteOpened {
                handle,
                generation: 1,
                upload_queue_packets: None,
            })
            .expect("fill bounded stack_tx channel");

        let guard = TcpBridgeCloseGuard::new(handle, 7, stack_tx);
        drop(guard);

        assert!(matches!(
            stack_rx.recv().await,
            Some(StackEvent::RemoteOpened {
                handle: opened_handle,
                generation: 1,
                ..
            }) if opened_handle == handle
        ));
        let aborted = tokio::time::timeout(Duration::from_secs(2), stack_rx.recv())
            .await
            .expect("spawned fallback must deliver RemoteAborted once channel drains");
        assert!(matches!(
            aborted,
            Some(StackEvent::RemoteAborted {
                handle: aborted_handle,
                generation: 7,
            }) if aborted_handle == handle
        ));
    }

    #[test]
    fn stale_listen_and_syn_received_tcp_listeners_are_reclaimed_after_timeout() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let listen_ip = Ipv4Addr::new(203, 0, 113, 30);
        let syn_ip = Ipv4Addr::new(203, 0, 113, 31);
        let listen_ep = IpEndpoint::new(IpAddress::Ipv4(listen_ip), 443);
        let syn_ep = IpEndpoint::new(IpAddress::Ipv4(syn_ip), 443);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();

        add_tcp_listener(&mut sockets, &mut listeners, listen_ep, 1500);
        add_tcp_listener(&mut sockets, &mut listeners, syn_ep, 1500);
        let syn_handle = listeners[&syn_ep].handle;

        // Transition syn_ep to State::SynReceived (half-open handshake).
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            51_000,
            syn_ip,
            443,
            1_000,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        assert_eq!(
            sockets
                .get::<tcp::Socket>(listeners[&listen_ep].handle)
                .state(),
            tcp::State::Listen
        );
        assert_eq!(
            sockets.get::<tcp::Socket>(syn_handle).state(),
            tcp::State::SynReceived
        );

        let base = listeners[&listen_ep]
            .created_at
            .max(listeners[&syn_ep].created_at);
        assert!(prune_idle_tcp_listeners(&mut sockets, &mut listeners, base).is_some());
        assert_eq!(listeners.len(), 2);
        assert_eq!(sockets.iter().count(), 2);

        let after_listen_ttl = base + TCP_LISTENER_IDLE_TTL + Duration::from_secs(1);
        let next = prune_idle_tcp_listeners(&mut sockets, &mut listeners, after_listen_ttl);
        assert!(!listeners.contains_key(&listen_ep));
        assert!(listeners.contains_key(&syn_ep));
        assert_eq!(sockets.iter().count(), 1);
        assert!(next.is_some());

        let after_handshake_timeout = base + TCP_LISTEN_HANDSHAKE_TIMEOUT + Duration::from_secs(1);
        assert_eq!(
            prune_idle_tcp_listeners(&mut sockets, &mut listeners, after_handshake_timeout),
            None
        );
        assert!(listeners.is_empty());
        assert_eq!(sockets.iter().count(), 0);
    }

    #[test]
    fn stalled_syn_received_tcp_flow_is_aborted_after_handshake_timeout() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 32);
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), 443);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.remove(&endpoint).unwrap().handle;

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            51_001,
            server_ip,
            443,
            2_000,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::SynReceived
        );

        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flows = HashMap::from([(handle, test_tcp_flow(1, Some(to_remote)))]);
        let mut budget = test_flow_budget(256);
        let mut waits = HashMap::new();
        let start = TokioInstant::now();

        assert!(!abort_stalled_closed_tcp_flows(
            &mut sockets,
            &flows,
            &mut waits,
            start
        ));
        assert_eq!(
            close_wait_deadline(&waits),
            Some(start + TCP_LISTEN_HANDSHAKE_TIMEOUT)
        );
        assert!(!abort_stalled_closed_tcp_flows(
            &mut sockets,
            &flows,
            &mut waits,
            start + TCP_LISTEN_HANDSHAKE_TIMEOUT - Duration::from_secs(1),
        ));
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::SynReceived
        );

        assert!(abort_stalled_closed_tcp_flows(
            &mut sockets,
            &flows,
            &mut waits,
            start + TCP_LISTEN_HANDSHAKE_TIMEOUT,
        ));
        assert_eq!(close_wait_deadline(&waits), None);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Closed
        );
        cleanup_closed_tcp_flows(&mut sockets, &mut flows, &mut budget);
        assert!(flows.is_empty());
        assert_eq!(sockets.iter().count(), 0);
    }
}
