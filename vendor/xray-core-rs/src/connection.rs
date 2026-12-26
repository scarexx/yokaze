use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;
use tokio::sync::watch;
use xray_routing::{Network, Target};
use xray_transport::TransportError;

pub const MAX_FLOW_FAILURES: usize = 32;

/// Bounded, privacy-safe record of a recent flow failure kept inside
/// [`ConnectionRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowFailureRecord {
    pub unix_seconds: u64,
    pub tcp: bool,
    pub stage: &'static str,
    pub reason: &'static str,
    pub outbound_tag: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(u64);

impl ConnectionId {
    pub const fn from_raw(value: u64) -> Option<Self> {
        if value == 0 {
            None
        } else {
            Some(Self(value))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Opening,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub id: ConnectionId,
    pub state: ConnectionState,
    pub inbound_tag: Option<String>,
    pub outbound_tag: Option<String>,
    pub network: Network,
    pub target: Target,
    pub started_unix_ms: u64,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    pub revision: u64,
    pub connections: Vec<ConnectionInfo>,
}

/// Per-outbound connection and payload byte accounting.
///
/// Byte counters count relayed application payload: uplink flows from the
/// inbound client toward the target, downlink flows back. Transport framing,
/// encryption and handshake overhead are not included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccounting {
    pub outbound_tag: Option<String>,
    pub opened_connections: u64,
    pub completed_connections: u64,
    pub host_closed_connections: u64,
    /// Payload bytes of completed connections only. A connection adds its
    /// bytes here once, when it leaves the active inventory.
    pub uplink_bytes: u64,
    /// Downlink counterpart of `uplink_bytes`.
    pub downlink_bytes: u64,
    /// Payload bytes relayed so far by the connections that are still opening
    /// or active, read when the snapshot is taken. When such a connection
    /// completes, its bytes move from here to `uplink_bytes`, so
    /// `uplink_bytes + active_uplink_bytes` never decreases between snapshots.
    pub active_uplink_bytes: u64,
    /// Downlink counterpart of `active_uplink_bytes`.
    pub active_downlink_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccountingSnapshot {
    /// The registry revision shared with [`ConnectionSnapshot`]. It advances
    /// when a connection opens, becomes active, is asked to close, or
    /// completes; relayed bytes alone do not advance it, so active byte
    /// counters can differ between snapshots with the same revision.
    pub revision: u64,
    pub outbounds: Vec<OutboundAccounting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectionCloseError {
    #[error("connection {0} was not found")]
    NotFound(u64),
}

#[derive(Debug)]
struct ConnectionEntry {
    info: ConnectionInfo,
    close: watch::Sender<bool>,
    host_close_requested: bool,
    traffic: Arc<ConnectionTraffic>,
}

#[derive(Debug, Default)]
pub(crate) struct ConnectionTraffic {
    pub(crate) uplink_bytes: AtomicU64,
    pub(crate) downlink_bytes: AtomicU64,
}

impl ConnectionTraffic {
    pub(crate) fn record_uplink(&self, bytes: u64) {
        self.uplink_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_downlink(&self, bytes: u64) {
        self.downlink_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
struct ConnectionRegistryState {
    revision: u64,
    active: BTreeMap<ConnectionId, ConnectionEntry>,
    accounting: BTreeMap<Option<String>, OutboundAccounting>,
    flow_failures: VecDeque<FlowFailureRecord>,
}

#[derive(Debug, Default)]
pub struct ConnectionRegistry {
    next_id: AtomicU64,
    state: Mutex<ConnectionRegistryState>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(ConnectionRegistryState::default()),
        }
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        self.page(0, usize::MAX)
    }

    pub(crate) fn page(&self, after: u64, limit: usize) -> ConnectionSnapshot {
        use std::ops::Bound::{Excluded, Unbounded};
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ConnectionSnapshot {
            revision: state.revision,
            connections: state
                .active
                .range((Excluded(ConnectionId(after)), Unbounded))
                .take(limit)
                .map(|(_, entry)| ConnectionInfo {
                    sent: entry.traffic.uplink_bytes.load(Ordering::Acquire),
                    received: entry.traffic.downlink_bytes.load(Ordering::Acquire),
                    ..entry.info.clone()
                })
                .collect(),
        }
    }

    pub fn accounting_snapshot(&self) -> OutboundAccountingSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Completed totals and live counters are read under the same lock that
        // `finish` holds while it moves a connection's bytes into the totals,
        // so a snapshot counts every byte exactly once. `outbounds` keeps the
        // map's key order, and `register` creates an outbound's entry before
        // its first connection, so every active tag is found.
        let mut outbounds = state.accounting.values().cloned().collect::<Vec<_>>();
        for entry in state.active.values() {
            let tag = entry.info.outbound_tag.as_deref();
            let Ok(index) = outbounds
                .binary_search_by(|accounting| accounting.outbound_tag.as_deref().cmp(&tag))
            else {
                continue;
            };
            let accounting = &mut outbounds[index];
            accounting.active_uplink_bytes = accounting
                .active_uplink_bytes
                .saturating_add(entry.traffic.uplink_bytes.load(Ordering::Acquire));
            accounting.active_downlink_bytes = accounting
                .active_downlink_bytes
                .saturating_add(entry.traffic.downlink_bytes.load(Ordering::Acquire));
        }
        OutboundAccountingSnapshot {
            revision: state.revision,
            outbounds,
        }
    }

    pub fn close(&self, id: ConnectionId) -> Result<u64, ConnectionCloseError> {
        let close = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = state.active.get_mut(&id) else {
                return Err(ConnectionCloseError::NotFound(id.get()));
            };
            entry.host_close_requested = true;
            let close = entry.close.clone();
            state.revision = state.revision.saturating_add(1);
            (close, state.revision)
        };
        let _ = close.0.send(true);
        Ok(close.1)
    }

    pub fn record_failure(
        &self,
        tcp: bool,
        stage: &'static str,
        reason: &'static str,
        outbound_tag: Option<String>,
        port: Option<u16>,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while state.flow_failures.len() >= MAX_FLOW_FAILURES {
            state.flow_failures.pop_front();
        }
        state.flow_failures.push_back(FlowFailureRecord {
            unix_seconds: unix_seconds(),
            tcp,
            stage,
            reason,
            outbound_tag,
            port,
        });
    }

    /// Returns up to `limit` most recent failure records in chronological order
    /// (oldest first, newest last).
    pub fn recent_failures(&self, limit: usize) -> Vec<FlowFailureRecord> {
        if limit == 0 {
            return Vec::new();
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let skip = state.flow_failures.len().saturating_sub(limit);
        state.flow_failures.iter().skip(skip).cloned().collect()
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        inbound_tag: Option<String>,
        outbound_tag: Option<String>,
        target: Target,
    ) -> ConnectionLease {
        let id = loop {
            let value = self.next_id.fetch_add(1, Ordering::Relaxed);
            if let Some(id) = ConnectionId::from_raw(value) {
                break id;
            }
        };
        let (close, close_receiver) = watch::channel(false);
        let traffic = Arc::new(ConnectionTraffic::default());
        let info = ConnectionInfo {
            sent: 0,
            received: 0,
            id,
            state: ConnectionState::Opening,
            inbound_tag,
            outbound_tag: outbound_tag.clone(),
            network: target.network,
            target,
            started_unix_ms: unix_millis(),
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active.insert(
            id,
            ConnectionEntry {
                info,
                close,
                host_close_requested: false,
                traffic: Arc::clone(&traffic),
            },
        );
        let accounting = state
            .accounting
            .entry(outbound_tag.clone())
            .or_insert_with(|| OutboundAccounting {
                outbound_tag,
                opened_connections: 0,
                completed_connections: 0,
                host_closed_connections: 0,
                uplink_bytes: 0,
                downlink_bytes: 0,
                active_uplink_bytes: 0,
                active_downlink_bytes: 0,
            });
        accounting.opened_connections = accounting.opened_connections.saturating_add(1);
        state.revision = state.revision.saturating_add(1);
        drop(state);
        ConnectionLease {
            id,
            registry: Arc::downgrade(self),
            close_receiver,
            traffic,
            finished: false,
        }
    }

    fn mark_active(&self, id: ConnectionId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = state.active.get_mut(&id) else {
            return;
        };
        if entry.info.state != ConnectionState::Active {
            entry.info.state = ConnectionState::Active;
            state.revision = state.revision.saturating_add(1);
        }
    }

    fn finish(&self, id: ConnectionId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = state.active.remove(&id) else {
            return;
        };
        let uplink_bytes = entry.traffic.uplink_bytes.load(Ordering::Acquire);
        let downlink_bytes = entry.traffic.downlink_bytes.load(Ordering::Acquire);
        if let Some(accounting) = state.accounting.get_mut(&entry.info.outbound_tag) {
            accounting.completed_connections = accounting.completed_connections.saturating_add(1);
            accounting.host_closed_connections = accounting
                .host_closed_connections
                .saturating_add(u64::from(entry.host_close_requested));
            accounting.uplink_bytes = accounting.uplink_bytes.saturating_add(uplink_bytes);
            accounting.downlink_bytes = accounting.downlink_bytes.saturating_add(downlink_bytes);
        }
        state.revision = state.revision.saturating_add(1);
    }
}

pub(crate) struct ConnectionLease {
    id: ConnectionId,
    registry: Weak<ConnectionRegistry>,
    close_receiver: watch::Receiver<bool>,
    traffic: Arc<ConnectionTraffic>,
    finished: bool,
}

impl ConnectionLease {
    pub(crate) fn close_receiver(&self) -> watch::Receiver<bool> {
        self.close_receiver.clone()
    }

    pub(crate) fn traffic(&self) -> Arc<ConnectionTraffic> {
        Arc::clone(&self.traffic)
    }

    pub(crate) fn mark_active(&self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.mark_active(self.id);
        }
    }

    pub(crate) fn finish(mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.finish(self.id);
        }
        self.finished = true;
    }
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Some(registry) = self.registry.upgrade() {
            registry.finish(self.id);
        }
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn classify_h2_specific(lower: &str) -> Option<&'static str> {
    if lower.contains("stall watchdog") || lower.contains("h2_stall_timeout") {
        Some("h2_stall_timeout")
    } else if lower.contains("goaway") || lower.contains("go_away") {
        Some("h2_goaway")
    } else {
        None
    }
}

/// Classifies an I/O error into a privacy-safe static diagnostic category.
pub fn classify_io_error(err: &io::Error) -> &'static str {
    let lower = err.to_string().to_ascii_lowercase();
    match err.kind() {
        io::ErrorKind::TimedOut => classify_h2_specific(&lower).unwrap_or("timeout"),
        io::ErrorKind::ConnectionRefused => "conn_refused",
        io::ErrorKind::BrokenPipe => "broken_pipe",
        io::ErrorKind::UnexpectedEof => {
            if let Some(h2) = classify_h2_specific(&lower) {
                h2
            } else if lower.contains("xhttp") {
                "xhttp_eof"
            } else if lower.contains("http/2") || lower.contains("h2") {
                "h2_reset"
            } else if lower.contains("tls") || lower.contains("close_notify") {
                "tls_eof"
            } else {
                "unexpected_eof"
            }
        }
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => {
            if let Some(h2) = classify_h2_specific(&lower) {
                h2
            } else if lower.contains("http/2")
                || lower.contains("h2")
                || lower.contains("rst_stream")
            {
                "h2_reset"
            } else if lower.contains("xhttp") {
                "xhttp_eof"
            } else if lower.contains("tls") || lower.contains("close_notify") {
                "tls_eof"
            } else {
                "conn_reset"
            }
        }
        io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NetworkDown
        | io::ErrorKind::AddrNotAvailable => "unreachable",
        _ => {
            if let Some(h2) = classify_h2_specific(&lower) {
                h2
            } else if lower.contains("xhttp")
                && (lower.contains("eof")
                    || lower.contains("closed")
                    || lower.contains("reset")
                    || lower.contains("stopped"))
            {
                "xhttp_eof"
            } else if lower.contains("http/2")
                || lower.contains("h2")
                || lower.contains("rst_stream")
            {
                "h2_reset"
            } else if lower.contains("tls")
                && (lower.contains("eof")
                    || lower.contains("close_notify")
                    || lower.contains("closed"))
            {
                "tls_eof"
            } else if lower.contains("timed out") || lower.contains("timeout") {
                "timeout"
            } else if lower.contains("connection reset") {
                "conn_reset"
            } else if lower.contains("connection refused") {
                "conn_refused"
            } else if lower.contains("broken pipe") {
                "broken_pipe"
            } else if lower.contains("unexpected eof") || lower.contains("eof") {
                "unexpected_eof"
            } else if lower.contains("unreachable") || lower.contains("network down") {
                "unreachable"
            } else {
                "io_error"
            }
        }
    }
}

fn classify_message(lower: &str, default: &'static str) -> &'static str {
    if let Some(h2) = classify_h2_specific(lower) {
        h2
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "timeout"
    } else if lower.contains("xhttp")
        && (lower.contains("eof")
            || lower.contains("closed")
            || lower.contains("stopped")
            || lower.contains("unexpected"))
    {
        "xhttp_eof"
    } else if lower.contains("http/2") || lower.contains("h2") || lower.contains("rst_stream") {
        "h2_reset"
    } else if lower.contains("tls")
        && (lower.contains("eof") || lower.contains("close_notify") || lower.contains("closed"))
    {
        "tls_eof"
    } else if lower.contains("connection reset") || lower.contains("reset") {
        "conn_reset"
    } else if lower.contains("connection refused") || lower.contains("refused") {
        "conn_refused"
    } else if lower.contains("broken pipe") {
        "broken_pipe"
    } else if lower.contains("unexpected eof") || lower.contains("eof") {
        "unexpected_eof"
    } else if lower.contains("unreachable") || lower.contains("network down") {
        "unreachable"
    } else {
        default
    }
}

/// Classifies a [`crate::CoreError`] into a privacy-safe static diagnostic
/// category without retaining destinations, hostnames, IPs, or raw messages.
pub fn classify_core_error(err: &crate::CoreError) -> &'static str {
    match err {
        crate::CoreError::Io(io_err) => classify_io_error(io_err),
        crate::CoreError::Transport(transport_err) => match transport_err {
            TransportError::Dns { source, .. } => {
                if source.kind() == io::ErrorKind::TimedOut {
                    "dns_timeout"
                } else {
                    let lower = source.to_string().to_ascii_lowercase();
                    if lower.contains("timed out") || lower.contains("timeout") {
                        "dns_timeout"
                    } else {
                        "transport_error"
                    }
                }
            }
            TransportError::Tcp(io_err)
            | TransportError::Kcp(io_err)
            | TransportError::RealmSocket(io_err)
            | TransportError::SocketProtection(io_err) => classify_io_error(io_err),
            TransportError::Tls(io_err) => match io_err.kind() {
                io::ErrorKind::TimedOut => "timeout",
                io::ErrorKind::UnexpectedEof => "tls_eof",
                _ => {
                    let classified = classify_io_error(io_err);
                    if classified == "io_error" {
                        "tls_eof"
                    } else {
                        classified
                    }
                }
            },
            TransportError::Xhttp(msg) => {
                let lower = msg.to_ascii_lowercase();
                if let Some(h2) = classify_h2_specific(&lower) {
                    h2
                } else if lower.contains("timed out") || lower.contains("timeout") {
                    "timeout"
                } else if lower.contains("eof")
                    || lower.contains("closed")
                    || lower.contains("stopped")
                {
                    "xhttp_eof"
                } else if lower.contains("rst_stream")
                    || lower.contains("http/2")
                    || lower.contains("h2")
                    || lower.contains("reset")
                {
                    "h2_reset"
                } else if lower.contains("refused") {
                    "conn_refused"
                } else if lower.contains("unreachable") {
                    "unreachable"
                } else {
                    "xhttp_eof"
                }
            }
            TransportError::Http2Connect(inner) => {
                classify_message(&inner.to_string().to_ascii_lowercase(), "h2_reset")
            }
            TransportError::Grpc(msg) => {
                classify_message(&msg.to_ascii_lowercase(), "transport_error")
            }
            TransportError::Reality(inner) => {
                classify_message(&inner.to_string().to_ascii_lowercase(), "transport_error")
            }
            _ => "transport_error",
        },
        crate::CoreError::Wireguard(inner) => {
            classify_message(&inner.to_string().to_ascii_lowercase(), "transport_error")
        }
        crate::CoreError::Hysteria(inner) => {
            classify_message(&inner.to_string().to_ascii_lowercase(), "transport_error")
        }
        crate::CoreError::Masque(inner) => {
            classify_message(&inner.to_string().to_ascii_lowercase(), "transport_error")
        }
        crate::CoreError::Trojan(inner) => {
            classify_message(&inner.to_string().to_ascii_lowercase(), "transport_error")
        }
        crate::CoreError::Socks(inner) => {
            classify_message(&inner.to_string().to_ascii_lowercase(), "transport_error")
        }
        crate::CoreError::Http(inner) => {
            classify_message(&inner.to_string().to_ascii_lowercase(), "transport_error")
        }
        crate::CoreError::VlessHeader(inner) => {
            classify_message(&inner.to_string().to_ascii_lowercase(), "core_error")
        }
        _ => "core_error",
    }
}

pub(crate) async fn wait_for_connection_close(close: &mut watch::Receiver<bool>) {
    if *close.borrow() {
        return;
    }
    while close.changed().await.is_ok() {
        if *close.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use xray_routing::{Network, Target, TargetAddr};

    use super::{ConnectionCloseError, ConnectionRegistry, ConnectionState};

    fn target() -> Target {
        Target::new(
            TargetAddr::Domain("example.test".to_owned()),
            443,
            Network::Tcp,
        )
    }

    #[test]
    fn snapshot_close_and_accounting_share_one_revisioned_registry() {
        let registry = Arc::new(ConnectionRegistry::new());
        let lease = registry.register(
            Some("http-in".to_owned()),
            Some("proxy-a".to_owned()),
            target(),
        );
        let id = lease.id;
        lease.mark_active();

        let snapshot = registry.snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].id, id);
        assert_eq!(snapshot.connections[0].state, ConnectionState::Active);

        let close = lease.close_receiver();
        registry.close(id).unwrap();
        assert!(close.has_changed().unwrap());
        lease.traffic.uplink_bytes.store(128, Ordering::Release);
        lease.traffic.downlink_bytes.store(256, Ordering::Release);
        lease.finish();

        assert!(registry.snapshot().connections.is_empty());
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds.len(), 1);
        assert_eq!(accounting.outbounds[0].opened_connections, 1);
        assert_eq!(accounting.outbounds[0].completed_connections, 1);
        assert_eq!(accounting.outbounds[0].host_closed_connections, 1);
        assert_eq!(accounting.outbounds[0].uplink_bytes, 128);
        assert_eq!(accounting.outbounds[0].downlink_bytes, 256);
        assert_eq!(accounting.outbounds[0].active_uplink_bytes, 0);
        assert_eq!(accounting.outbounds[0].active_downlink_bytes, 0);
        assert_eq!(
            registry.close(id),
            Err(ConnectionCloseError::NotFound(id.get()))
        );
    }

    #[test]
    fn dropping_a_lease_removes_it_and_completes_zero_byte_accounting() {
        let registry = Arc::new(ConnectionRegistry::new());
        let lease = registry.register(None, None, target());
        drop(lease);

        assert!(registry.snapshot().connections.is_empty());
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds[0].opened_connections, 1);
        assert_eq!(accounting.outbounds[0].completed_connections, 1);
        assert_eq!(accounting.outbounds[0].uplink_bytes, 0);
    }

    #[test]
    fn accounting_reports_live_bytes_of_active_connections_per_outbound() {
        let registry = Arc::new(ConnectionRegistry::new());
        let first = registry.register(None, Some("proxy".to_owned()), target());
        let second = registry.register(None, Some("proxy".to_owned()), target());
        let direct = registry.register(None, Some("direct".to_owned()), target());
        let untagged = registry.register(None, None, target());
        first.mark_active();
        let revision = registry.accounting_snapshot().revision;

        first.traffic.record_uplink(10);
        first.traffic.record_downlink(100);
        second.traffic.record_uplink(1);
        direct.traffic.record_downlink(7);
        untagged.traffic.record_uplink(3);

        let live = registry.accounting_snapshot();
        assert_eq!(
            live.revision, revision,
            "relayed bytes must not advance the revision"
        );
        let tags = live
            .outbounds
            .iter()
            .map(|accounting| accounting.outbound_tag.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(tags, [None, Some("direct"), Some("proxy")]);
        let totals = live
            .outbounds
            .iter()
            .map(|accounting| {
                (
                    accounting.uplink_bytes,
                    accounting.downlink_bytes,
                    accounting.active_uplink_bytes,
                    accounting.active_downlink_bytes,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(totals, [(0, 0, 3, 0), (0, 0, 0, 7), (0, 0, 11, 100)]);

        first.traffic.record_downlink(20);
        first.finish();
        let after_first = registry.accounting_snapshot();
        let proxy = &after_first.outbounds[2];
        assert_eq!(proxy.completed_connections, 1);
        assert_eq!((proxy.uplink_bytes, proxy.downlink_bytes), (10, 120));
        assert_eq!(
            (proxy.active_uplink_bytes, proxy.active_downlink_bytes),
            (1, 0)
        );
        assert!(
            proxy.uplink_bytes + proxy.active_uplink_bytes
                >= live.outbounds[2].uplink_bytes + live.outbounds[2].active_uplink_bytes
        );

        drop(second);
        drop(direct);
        drop(untagged);
        let closed = registry.accounting_snapshot();
        let totals = closed
            .outbounds
            .iter()
            .map(|accounting| {
                (
                    accounting.uplink_bytes,
                    accounting.downlink_bytes,
                    accounting.active_uplink_bytes,
                    accounting.active_downlink_bytes,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(totals, [(3, 0, 0, 0), (0, 7, 0, 0), (11, 120, 0, 0)]);
    }

    #[test]
    fn flow_failure_ring_buffer_caps_at_32_preserves_order_and_honors_limit() {
        let registry = ConnectionRegistry::new();
        assert!(registry.recent_failures(10).is_empty());

        for index in 1..=40u16 {
            registry.record_failure(
                index % 2 == 0,
                if index % 2 == 0 { "relay" } else { "dial" },
                "xhttp_eof",
                Some(format!("node-{index}")),
                Some(index),
            );
        }

        let all = registry.recent_failures(100);
        assert_eq!(all.len(), super::MAX_FLOW_FAILURES);
        assert_eq!(all.first().and_then(|r| r.port), Some(9));
        assert_eq!(all.last().and_then(|r| r.port), Some(40));

        let limited = registry.recent_failures(5);
        assert_eq!(limited.len(), 5);
        let ports: Vec<Option<u16>> = limited.iter().map(|r| r.port).collect();
        assert_eq!(
            ports,
            vec![Some(36), Some(37), Some(38), Some(39), Some(40)]
        );
        assert!(registry.recent_failures(0).is_empty());
    }

    #[test]
    fn classify_core_error_returns_privacy_safe_static_categories() {
        use std::io;
        use xray_transport::TransportError;

        assert_eq!(
            super::classify_core_error(&crate::CoreError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "secret.internal:443 timed out"
            ))),
            "timeout"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::Dns {
                domain: "private.example".to_owned(),
                port: 443,
                source: io::Error::new(io::ErrorKind::TimedOut, "dns timed out"),
            })),
            "dns_timeout"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::Xhttp(
                "XHTTP packet worker stopped unexpectedly (eof)".to_owned()
            ))),
            "xhttp_eof"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::Xhttp(
                "HTTP/2 GOAWAY from peer".to_owned()
            ))),
            "h2_goaway"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::Xhttp(
                "HTTP/2 stall watchdog timeout (response HEADERS failed): broken pipe".to_owned()
            ))),
            "h2_stall_timeout"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::Xhttp(
                "HTTP/2 response HEADERS failed: RST_STREAM".to_owned()
            ))),
            "h2_reset"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::Xhttp(
                "HTTP/2 connect timed out".to_owned()
            ))),
            "timeout"
        );
        assert_eq!(
            super::classify_io_error(&io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP/2 stall watchdog timeout (response DATA failed): broken pipe"
            )),
            "h2_stall_timeout"
        );
        assert_eq!(
            super::classify_io_error(&io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP/2 GOAWAY (response DATA failed): connection error received: enhancing your calm"
            )),
            "h2_goaway"
        );
        assert_eq!(
            super::classify_io_error(&io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP/2 response DATA failed: stream no longer needed"
            )),
            "h2_reset"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::Tls(
                io::Error::new(io::ErrorKind::UnexpectedEof, "tls eof")
            ))),
            "tls_eof"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Io(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "reset by peer"
            ))),
            "conn_reset"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Io(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "refused"
            ))),
            "conn_refused"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "broken pipe"
            ))),
            "broken_pipe"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short read"
            ))),
            "unexpected_eof"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Io(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "no route"
            ))),
            "unreachable"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Io(io::Error::other(
                "opaque low-level failure"
            ))),
            "io_error"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::Transport(TransportError::TlsConfig(
                "bad cert".to_owned()
            ))),
            "transport_error"
        );
        assert_eq!(
            super::classify_core_error(&crate::CoreError::BlackholeOutbound),
            "core_error"
        );
    }
}
