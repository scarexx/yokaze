//! Hysteresis-protected live node auto-failover (`NET-05`).
//!
//! Observes bounded [`FlowFailureRecord`] snapshots from `xray-core-rs`, counts
//! failures per active proxy outbound across user-selectable (`select`) groups
//! inside a sliding 30-second window, and requests non-blocking backup
//! verification once the failure threshold is crossed.
//!
//! Safety invariants:
//! - Single spikes or fewer than 4 failures within 30s never trigger failover.
//! - Failures on `DIRECT`, `REJECT`, or inactive outbounds never trigger failover.
//! - A 60-second cooldown suppresses flapping after any automatic switch or
//!   all-candidates-failed probe pass.
//! - Manual switches, reconnects, and disconnects reset tracking immediately and
//!   always win over any in-flight failover probe.
//! - Auto-failover never falls back to `DIRECT` or `REJECT`.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{Duration, Instant},
};

use xray_core_rs::FlowFailureRecord;

use super::tun_policy;

pub(crate) use crate::policy::FailoverCandidate;

pub(crate) const FAILOVER_WINDOW: Duration = Duration::from_secs(30);
pub(crate) const FAILOVER_THRESHOLD: usize = 4;
pub(crate) const FAILOVER_COOLDOWN: Duration = Duration::from_secs(60);
pub(crate) const MAX_PROBE_CANDIDATES: usize = 3;
pub(crate) const FAILOVER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FailoverProbeOutcome {
    pub session: u64,
    pub group: String,
    pub from_node: String,
    pub selected: Option<FailoverCandidate>,
    pub probed_count: usize,
}

#[derive(Debug)]
pub(crate) struct FailoverTracker {
    window: Duration,
    threshold: usize,
    cooldown: Duration,
    last_snapshot: Vec<FlowFailureRecord>,
    recent_failures_by_node: BTreeMap<String, VecDeque<Instant>>,
    cooldown_until: Option<Instant>,
    in_flight: bool,
}

impl Default for FailoverTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FailoverTracker {
    pub(crate) fn new() -> Self {
        Self {
            window: FAILOVER_WINDOW,
            threshold: FAILOVER_THRESHOLD,
            cooldown: FAILOVER_COOLDOWN,
            last_snapshot: Vec::new(),
            recent_failures_by_node: BTreeMap::new(),
            cooldown_until: None,
            in_flight: false,
        }
    }

    pub(crate) fn is_non_proxy_outbound(tag: &str) -> bool {
        tag.eq_ignore_ascii_case("DIRECT")
            || tag.eq_ignore_ascii_case("REJECT")
            || tag.eq_ignore_ascii_case("REJECT-DROP")
    }

    /// Ingests the latest chronological slice from `core.recent_flow_failures(32)`
    /// and returns `true` when the active primary proxy node has reached the
    /// failure threshold and is eligible to start a backup probe pass.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn observe(
        &mut self,
        active_primary: Option<&str>,
        recent_failures: &[FlowFailureRecord],
        now: Instant,
    ) -> bool {
        let active: Vec<String> = active_primary.map(str::to_owned).into_iter().collect();
        self.observe_active(&active, recent_failures, now).is_some()
    }

    /// Ingests the latest chronological slice from `core.recent_flow_failures(32)`
    /// across all currently active `select`-group proxy exit nodes (priority-ordered)
    /// and returns the first active proxy node that crossed the failure threshold.
    pub(crate) fn observe_active(
        &mut self,
        active_nodes: &[String],
        recent_failures: &[FlowFailureRecord],
        now: Instant,
    ) -> Option<String> {
        let overlap = suffix_prefix_overlap(&self.last_snapshot, recent_failures);
        let new_records = &recent_failures[overlap..];
        self.last_snapshot.clear();
        self.last_snapshot.extend_from_slice(recent_failures);

        let eligible: Vec<&str> = active_nodes
            .iter()
            .map(String::as_str)
            .filter(|name| !name.is_empty() && !Self::is_non_proxy_outbound(name))
            .collect();
        let eligible_set: BTreeSet<&str> = eligible.iter().copied().collect();
        self.recent_failures_by_node
            .retain(|node, _| eligible_set.contains(node.as_str()));

        for stamps in self.recent_failures_by_node.values_mut() {
            while let Some(&front) = stamps.front() {
                if now.saturating_duration_since(front) > self.window {
                    stamps.pop_front();
                } else {
                    break;
                }
            }
        }
        self.recent_failures_by_node
            .retain(|_, stamps| !stamps.is_empty());

        if let Some(until) = self.cooldown_until {
            if now < until {
                self.recent_failures_by_node.clear();
                return None;
            }
            self.cooldown_until = None;
        }

        if self.in_flight || eligible.is_empty() {
            return None;
        }

        for record in new_records {
            let Some(cleaned) = tun_policy::clean_outbound_tag(record.outbound_tag.clone()) else {
                continue;
            };
            if Self::is_non_proxy_outbound(&cleaned) || !eligible_set.contains(cleaned.as_str()) {
                continue;
            }
            self.recent_failures_by_node
                .entry(cleaned)
                .or_default()
                .push_back(now);
        }

        eligible
            .into_iter()
            .find(|node| {
                self.recent_failures_by_node
                    .get(*node)
                    .is_some_and(|stamps| stamps.len() >= self.threshold)
            })
            .map(str::to_owned)
    }

    pub(crate) fn mark_probe_started(&mut self) {
        self.in_flight = true;
    }

    pub(crate) fn mark_probe_finished(&mut self) {
        self.in_flight = false;
    }

    pub(crate) fn enter_cooldown(&mut self, now: Instant, snapshot: &[FlowFailureRecord]) {
        self.in_flight = false;
        self.recent_failures_by_node.clear();
        self.cooldown_until = Some(now + self.cooldown);
        self.last_snapshot.clear();
        self.last_snapshot.extend_from_slice(snapshot);
    }

    pub(crate) fn on_auto_failover_committed(
        &mut self,
        now: Instant,
        _new_primary: &str,
        snapshot: &[FlowFailureRecord],
    ) {
        self.in_flight = false;
        self.recent_failures_by_node.clear();
        self.cooldown_until = Some(now + self.cooldown);
        self.last_snapshot.clear();
        self.last_snapshot.extend_from_slice(snapshot);
    }

    pub(crate) fn reset_on_manual_switch(&mut self, snapshot: &[FlowFailureRecord]) {
        self.in_flight = false;
        self.recent_failures_by_node.clear();
        self.cooldown_until = None;
        self.last_snapshot.clear();
        self.last_snapshot.extend_from_slice(snapshot);
    }

    pub(crate) fn reset_session(&mut self) {
        self.in_flight = false;
        self.recent_failures_by_node.clear();
        self.cooldown_until = None;
        self.last_snapshot.clear();
    }

    #[cfg(test)]
    pub(crate) fn recent_failure_count(&self) -> usize {
        self.recent_failures_by_node
            .values()
            .map(VecDeque::len)
            .max()
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn in_cooldown(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| now < until)
    }
}

/// Computes the longest suffix of `previous` that equals a prefix of `current`.
/// This handles repeated identical records within the same second as well as
/// ring-buffer eviction when more records arrive between polls.
fn suffix_prefix_overlap(previous: &[FlowFailureRecord], current: &[FlowFailureRecord]) -> usize {
    let max_overlap = previous.len().min(current.len());
    for len in (1..=max_overlap).rev() {
        if previous[previous.len() - len..] == current[..len] {
            return len;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Arc};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use vpn_ipc::Operation;
    use vpn_subscription::groups::RoutingSource;

    use super::*;
    use crate::{
        http,
        network::{NetworkLifecycle, offload},
        policy::LivePolicy,
    };

    fn failure(unix_seconds: u64, outbound: Option<&str>, port: u16) -> FlowFailureRecord {
        FlowFailureRecord {
            unix_seconds,
            tcp: true,
            stage: "dial",
            reason: "timeout",
            outbound_tag: outbound.map(str::to_owned),
            port: Some(port),
        }
    }

    #[test]
    fn below_threshold_and_expired_window_never_trigger_failover() {
        let mut tracker = FailoverTracker::new();
        let t0 = Instant::now();

        // Single failure does not trigger.
        let mut log = vec![failure(100, Some("yokaze-node:NL-01"), 443)];
        assert!(!tracker.observe(Some("NL-01"), &log, t0));
        assert_eq!(tracker.recent_failure_count(), 1);

        // Re-observing the same snapshot does not double-count.
        assert!(!tracker.observe(Some("NL-01"), &log, t0 + Duration::from_secs(1)));
        assert_eq!(tracker.recent_failure_count(), 1);

        // Up to 3 failures within 30s stays below threshold.
        log.push(failure(102, Some("yokaze-node:NL-01"), 443));
        log.push(failure(103, Some("yokaze-node:NL-01"), 443));
        assert!(!tracker.observe(Some("NL-01"), &log, t0 + Duration::from_secs(3)));
        assert_eq!(tracker.recent_failure_count(), 3);

        // After 31s, previous 3 failures expire out of the 30s sliding window.
        let t_later = t0 + Duration::from_secs(35);
        log.push(failure(135, Some("yokaze-node:NL-01"), 443));
        log.push(failure(136, Some("yokaze-node:NL-01"), 443));
        log.push(failure(137, Some("yokaze-node:NL-01"), 443));
        assert!(!tracker.observe(Some("NL-01"), &log, t_later));
        assert_eq!(tracker.recent_failure_count(), 3);
    }

    #[test]
    fn four_failures_on_active_primary_within_window_triggers_and_ranks_candidates() {
        let mut tracker = FailoverTracker::new();
        let t0 = Instant::now();

        // 4 identical failures inside the same second are all counted accurately.
        let mut log = vec![
            failure(200, Some("yokaze-node:NL-01"), 443),
            failure(200, Some("yokaze-node:NL-01"), 443),
        ];
        assert!(!tracker.observe(Some("NL-01"), &log, t0));
        assert_eq!(tracker.recent_failure_count(), 2);

        log.push(failure(200, Some("yokaze-node:NL-01"), 443));
        log.push(failure(200, Some("yokaze-node:NL-01"), 443));
        assert!(tracker.observe(Some("NL-01"), &log, t0 + Duration::from_secs(1)));
        assert_eq!(tracker.recent_failure_count(), 4);

        // Verify candidate ranking: lowest delay first, then group order;
        // excludes active node, DIRECT, REJECT, and custom direct/reject nodes.
        let id = uuid::Uuid::new_v4();
        let yaml = format!(
            r#"
proxies:
  - {{name: NL-01, type: vless, server: 127.0.0.1, port: 19001, uuid: {id}, udp: true}}
  - {{name: US-01, type: vless, server: 127.0.0.1, port: 19002, uuid: {id}, udp: true}}
  - {{name: DE-01, type: vless, server: 127.0.0.1, port: 19003, uuid: {id}, udp: true}}
  - {{name: FI-01, type: vless, server: 127.0.0.1, port: 19004, uuid: {id}, udp: true}}
  - {{name: JP-01, type: vless, server: 127.0.0.1, port: 19005, uuid: {id}, udp: true}}
  - {{name: direct-local, type: direct}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [DIRECT, REJECT, direct-local, NL-01, US-01, DE-01, FI-01, JP-01]}}
rules:
  - MATCH,PROXY
"#
        );
        let source = RoutingSource::from_bytes(yaml.as_bytes()).unwrap();
        let live = LivePolicy::bootstrap(&source, None).unwrap();
        live.select("PROXY", "NL-01").unwrap();
        assert_eq!(
            live.primary_select_node(None),
            Some(("PROXY".into(), "NL-01".into()))
        );

        live.set_group_health_for_test(
            "PROXY",
            BTreeMap::from([("US-01".into(), 95), ("DE-01".into(), 22)]),
        );

        let candidates = live.failover_candidates("PROXY", "NL-01", MAX_PROBE_CANDIDATES);
        let nodes: Vec<&str> = candidates.iter().map(|c| c.node.as_str()).collect();
        // DE-01 (22ms), US-01 (95ms), then unmeasured FI-01 by group order (capped at 3).
        assert_eq!(nodes, vec!["DE-01", "US-01", "FI-01"]);
        assert!(candidates.iter().all(|c| c.node != "NL-01"
            && c.node != "DIRECT"
            && c.node != "REJECT"
            && c.node != "direct-local"));
    }

    #[test]
    fn cooldown_hysteresis_suppresses_flapping_for_60s_and_manual_switch_resets() {
        let mut tracker = FailoverTracker::new();
        let t0 = Instant::now();
        let mut log = vec![
            failure(300, Some("yokaze-node:NL-01"), 443),
            failure(301, Some("yokaze-node:NL-01"), 443),
            failure(302, Some("yokaze-node:NL-01"), 443),
            failure(303, Some("yokaze-node:NL-01"), 443),
        ];
        assert!(tracker.observe(Some("NL-01"), &log, t0));
        tracker.mark_probe_started();

        // While probe is in flight, additional failures do not re-trigger.
        log.push(failure(304, Some("yokaze-node:NL-01"), 443));
        assert!(!tracker.observe(Some("NL-01"), &log, t0 + Duration::from_secs(1)));

        // Commit failover to DE-01 at t0 + 2s -> 60s cooldown begins.
        let t_commit = t0 + Duration::from_secs(2);
        tracker.on_auto_failover_committed(t_commit, "DE-01", &log);
        assert!(tracker.in_cooldown(t_commit + Duration::from_secs(59)));

        // Even 5 failures on DE-01 during cooldown are suppressed.
        for s in 310..315 {
            log.push(failure(s, Some("yokaze-node:DE-01"), 443));
        }
        assert!(!tracker.observe(Some("DE-01"), &log, t_commit + Duration::from_secs(30)));
        assert!(!tracker.observe(Some("DE-01"), &log, t_commit + Duration::from_secs(59)));

        // Once 60s expires, failures during cooldown were consumed, so 4 fresh failures are required.
        let t_after = t_commit + FAILOVER_COOLDOWN;
        assert!(!tracker.in_cooldown(t_after));
        assert!(!tracker.observe(Some("DE-01"), &log, t_after));
        for s in 370..373 {
            log.push(failure(s, Some("yokaze-node:DE-01"), 443));
        }
        assert!(!tracker.observe(Some("DE-01"), &log, t_after + Duration::from_secs(2)));
        log.push(failure(373, Some("yokaze-node:DE-01"), 443));
        assert!(tracker.observe(Some("DE-01"), &log, t_after + Duration::from_secs(3)));

        // Manual switch clears cooldown and failure window immediately.
        tracker.on_auto_failover_committed(t_after + Duration::from_secs(4), "FI-01", &log);
        assert!(tracker.in_cooldown(t_after + Duration::from_secs(10)));
        tracker.reset_on_manual_switch(&log);
        assert!(!tracker.in_cooldown(t_after + Duration::from_secs(10)));
        assert_eq!(tracker.recent_failure_count(), 0);
    }

    #[test]
    fn direct_reject_and_non_primary_failures_never_trigger_failover() {
        let mut tracker = FailoverTracker::new();
        let t0 = Instant::now();
        let mut log = Vec::new();
        for i in 0..8 {
            log.push(failure(400 + i, Some("yokaze-direct"), 443));
            log.push(failure(400 + i, Some("DIRECT"), 443));
            log.push(failure(400 + i, Some("REJECT"), 443));
            log.push(failure(400 + i, Some("yokaze-node:DE-01"), 443));
            log.push(failure(400 + i, None, 443));
        }
        assert!(!tracker.observe(Some("NL-01"), &log, t0));
        assert_eq!(tracker.recent_failure_count(), 0);

        // Even when active primary itself is reported as DIRECT, never trigger.
        assert!(!tracker.observe(Some("DIRECT"), &log, t0 + Duration::from_secs(1)));
        assert_eq!(tracker.recent_failure_count(), 0);
    }

    #[tokio::test]
    async fn apply_failover_outcome_enforces_stale_session_manual_override_all_failed_and_commit() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0,"tag":"http"}],"outbounds":[{"protocol":"freedom","tag":"default"}]}"#,
        )
        .unwrap();
        let id = uuid::Uuid::new_v4();
        std::fs::write(
            &remnawave_profile,
            format!(
                r#"
proxies:
  - {{name: NL-01, type: vless, server: 127.0.0.1, port: 19101, uuid: {id}, udp: true}}
  - {{name: DE-01, type: vless, server: 127.0.0.1, port: 19102, uuid: {id}, udp: true}}
  - {{name: FI-01, type: vless, server: 127.0.0.1, port: 19103, uuid: {id}, udp: true}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [NL-01, DE-01, FI-01, DIRECT]}}
rules:
  - MATCH,PROXY
"#
            ),
        )
        .unwrap();

        let mut manager = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "selector": "PROXY",
                "health_url": "http://127.0.0.1:80/generate_204",
                "remnawave": {"profile": remnawave_profile},
            }))
            .unwrap(),
        )
        .unwrap();
        manager.connect(None).await.unwrap();

        // Install a mock offload route so we can verify Proxy -> Proxy failover preserves offload.
        let mock_offload = Arc::new(offload::MockOffloadBackend::new());
        let offload_mgr = Arc::new(offload::KernelOffloadManager::with_backend(
            mock_offload.clone(),
            Some((
                42,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            )),
            None,
            Default::default(),
        ));
        offload_mgr.offload_ips(&[std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))]);
        assert_eq!(offload_mgr.count(), 1);
        manager.kernel_offload = Some(offload_mgr.clone());

        // Populate warm flow_meta entry to confirm failover does not wipe flow_meta.
        manager.flow_meta.record(
            true,
            "warm.example",
            443,
            tun_policy::FlowMeta {
                process: Some("game.exe".into()),
                rule_line: Some(1),
                rule: Some("DOMAIN".into()),
                target: Some("DIRECT".into()),
            },
        );

        let session = manager.session;
        let now = Instant::now();

        // 1. Stale session outcome is discarded without mutating selection or switch count.
        let stale = FailoverProbeOutcome {
            session: session.wrapping_add(1),
            group: "PROXY".into(),
            from_node: "NL-01".into(),
            selected: Some(FailoverCandidate {
                member: "DE-01".into(),
                node: "DE-01".into(),
                delay_ms: Some(15),
            }),
            probed_count: 1,
        };
        assert!(!manager.apply_failover_outcome(stale, now));
        assert_eq!(
            manager
                .live
                .as_ref()
                .unwrap()
                .primary_node(false)
                .as_deref(),
            Some("NL-01")
        );
        assert_eq!(manager.counts.switches, 0);

        // 2. All candidates failed keeps current node, stays connected, never picks DIRECT, enters cooldown.
        let all_failed = FailoverProbeOutcome {
            session,
            group: "PROXY".into(),
            from_node: "NL-01".into(),
            selected: None,
            probed_count: 2,
        };
        assert!(!manager.apply_failover_outcome(all_failed, now));
        assert!(manager.connected());
        assert_eq!(
            manager
                .live
                .as_ref()
                .unwrap()
                .primary_node(false)
                .as_deref(),
            Some("NL-01")
        );
        assert!(manager.failover.in_cooldown(now + Duration::from_secs(10)));
        assert_eq!(manager.counts.switches, 0);

        // 3. Attempting to commit DIRECT is rejected by defense-in-depth guard.
        let direct_attempt = FailoverProbeOutcome {
            session,
            group: "PROXY".into(),
            from_node: "NL-01".into(),
            selected: Some(FailoverCandidate {
                member: "DIRECT".into(),
                node: "DIRECT".into(),
                delay_ms: Some(1),
            }),
            probed_count: 1,
        };
        assert!(!manager.apply_failover_outcome(direct_attempt, now));
        assert_eq!(
            manager
                .live
                .as_ref()
                .unwrap()
                .primary_node(false)
                .as_deref(),
            Some("NL-01")
        );

        // 4. Manual node change wins over late probe outcome for NL-01.
        manager
            .live
            .as_ref()
            .unwrap()
            .select("PROXY", "FI-01")
            .unwrap();
        let late_after_manual = FailoverProbeOutcome {
            session,
            group: "PROXY".into(),
            from_node: "NL-01".into(),
            selected: Some(FailoverCandidate {
                member: "DE-01".into(),
                node: "DE-01".into(),
                delay_ms: Some(12),
            }),
            probed_count: 1,
        };
        assert!(!manager.apply_failover_outcome(late_after_manual, now));
        assert_eq!(
            manager
                .live
                .as_ref()
                .unwrap()
                .primary_node(false)
                .as_deref(),
            Some("FI-01")
        );
        assert_eq!(manager.counts.switches, 0);

        // 5. Valid failover from FI-01 -> DE-01 commits cleanly, preserves offload & flow_meta,
        //    updates selected/switches, and records an auto_failover Switch event.
        let valid = FailoverProbeOutcome {
            session,
            group: "PROXY".into(),
            from_node: "FI-01".into(),
            selected: Some(FailoverCandidate {
                member: "DE-01".into(),
                node: "DE-01".into(),
                delay_ms: Some(18),
            }),
            probed_count: 2,
        };
        let t_commit = now + Duration::from_secs(70);
        assert!(manager.apply_failover_outcome(valid, t_commit));
        assert_eq!(
            manager
                .live
                .as_ref()
                .unwrap()
                .primary_node(false)
                .as_deref(),
            Some("DE-01")
        );
        assert_eq!(manager.selected.as_deref(), Some("DE-01"));
        assert_eq!(manager.counts.switches, 1);
        assert_eq!(offload_mgr.count(), 1);
        assert_eq!(
            mock_offload
                .removals
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert!(
            manager
                .flow_meta
                .lookup(true, "warm.example", 443)
                .is_some()
        );
        assert!(
            manager
                .failover
                .in_cooldown(t_commit + Duration::from_secs(30))
        );
        let last_event = manager.events.back().expect("auto_failover event recorded");
        assert!(matches!(last_event.operation, Operation::Switch));
        assert!(last_event.success);
        assert_eq!(last_event.reason.as_deref(), Some("auto_failover"));

        manager.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn live_policy_probe_node_verifies_backup_vless_and_rejects_direct() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alive_port = listener.local_addr().unwrap().port();
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);

        let id = uuid::Uuid::new_v4();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 26];
            socket.read_exact(&mut header).await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 256];
            loop {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            socket
                .write_all(
                    b"\x00\x00HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let yaml = format!(
            r#"
proxies:
  - {{name: primary-dead, type: vless, server: 127.0.0.1, port: {dead_port}, uuid: {id}, udp: true}}
  - {{name: backup-dead, type: vless, server: 127.0.0.1, port: {dead_port}, uuid: {id}, udp: true}}
  - {{name: backup-alive, type: vless, server: 127.0.0.1, port: {alive_port}, uuid: {id}, udp: true}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [primary-dead, backup-dead, backup-alive, DIRECT]}}
rules:
  - MATCH,PROXY
"#
        );
        let source = RoutingSource::from_bytes(yaml.as_bytes()).unwrap();
        let live = LivePolicy::bootstrap(&source, None).unwrap();
        let url = http::parse_url("http://127.0.0.1:80/generate_204").unwrap();

        assert!(
            live.probe_node("DIRECT", &url, Duration::from_secs(2))
                .await
                .is_none()
        );
        assert!(
            live.probe_node("backup-dead", &url, Duration::from_secs(2))
                .await
                .is_none()
        );
        assert!(
            live.probe_node("backup-alive", &url, Duration::from_secs(2))
                .await
                .is_some()
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn non_primary_active_select_group_node_triggers_failover_and_switches_root_groups() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0,"tag":"http"}],"outbounds":[{"protocol":"freedom","tag":"default"}]}"#,
        )
        .unwrap();
        let id = uuid::Uuid::new_v4();
        std::fs::write(
            &remnawave_profile,
            format!(
                r#"
proxies:
  - {{name: RU-01, type: vless, server: 127.0.0.1, port: 19201, uuid: {id}, udp: true}}
  - {{name: NL-MAIN, type: vless, server: 127.0.0.1, port: 19202, uuid: {id}, udp: true}}
  - {{name: NL-BACKUP, type: vless, server: 127.0.0.1, port: 19203, uuid: {id}, udp: true}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [RU-01, NL-MAIN, NL-BACKUP]}}
  - {{name: BLOCKED, type: select, proxies: [NL-MAIN, NL-BACKUP, DIRECT]}}
  - {{name: OTHER, type: select, proxies: [NL-MAIN, NL-BACKUP, DIRECT]}}
  - {{name: TELEGRAM, type: select, proxies: [BLOCKED, NL-MAIN, NL-BACKUP, DIRECT]}}
  - {{name: CHATGPT, type: select, proxies: [NL-BACKUP, NL-MAIN]}}
rules:
  - MATCH,OTHER
"#
            ),
        )
        .unwrap();

        let mut manager = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "selector": "PROXY",
                "health_url": "http://127.0.0.1:80/generate_204",
                "remnawave": {"profile": remnawave_profile},
            }))
            .unwrap(),
        )
        .unwrap();
        manager.connect(None).await.unwrap();

        let live = manager.live.as_ref().unwrap();
        // PROXY is on healthy RU-01, while BLOCKED/OTHER/TELEGRAM resolve to failing NL-MAIN.
        let active_nodes = live.active_select_nodes(Some("PROXY"));
        assert_eq!(active_nodes, vec!["RU-01", "NL-MAIN", "NL-BACKUP"]);

        let mut tracker = FailoverTracker::new();
        let t0 = Instant::now();
        let failures = vec![
            failure(500, Some("yokaze-node:NL-MAIN"), 443),
            failure(501, Some("yokaze-node:NL-MAIN"), 443),
            failure(502, Some("yokaze-node:NL-MAIN"), 80),
            failure(503, Some("yokaze-node:NL-MAIN"), 443),
        ];
        assert_eq!(
            tracker.observe_active(&active_nodes, &failures, t0),
            Some("NL-MAIN".into())
        );

        // Root select groups for NL-MAIN are BLOCKED and OTHER (not child TELEGRAM which delegates to BLOCKED).
        let roots = live.select_groups_for_node("NL-MAIN", Some("PROXY"));
        assert_eq!(roots, vec!["BLOCKED", "OTHER"]);

        let outcome = FailoverProbeOutcome {
            session: manager.session,
            group: "BLOCKED".into(),
            from_node: "NL-MAIN".into(),
            selected: Some(FailoverCandidate {
                member: "NL-BACKUP".into(),
                node: "NL-BACKUP".into(),
                delay_ms: Some(32),
            }),
            probed_count: 1,
        };
        assert!(manager.apply_failover_outcome(outcome, t0 + Duration::from_secs(1)));

        let live = manager.live.as_ref().unwrap();
        // Both root groups switched to NL-BACKUP, child TELEGRAM followed automatically, PROXY stayed on RU-01.
        assert_eq!(
            live.resolve_target("BLOCKED", false).as_deref(),
            Some("NL-BACKUP")
        );
        assert_eq!(
            live.resolve_target("OTHER", false).as_deref(),
            Some("NL-BACKUP")
        );
        assert_eq!(
            live.resolve_target("TELEGRAM", false).as_deref(),
            Some("NL-BACKUP")
        );
        assert_eq!(
            live.resolve_target("PROXY", false).as_deref(),
            Some("RU-01")
        );
        assert_eq!(manager.counts.switches, 1);

        manager.disconnect().await.unwrap();
    }
}
