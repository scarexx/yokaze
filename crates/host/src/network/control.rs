use super::*;
use std::sync::atomic::Ordering;
use vpn_ipc::{Connection, Details, Metrics};
use xray_core_rs::{ConnectionId, ConnectionState};
use xray_routing::{Network, TargetAddr};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub profile: Option<String>,
    pub gaming: bool,
    pub auto_connect: bool,
    #[serde(default)]
    pub mode: Option<vpn_ipc::BackendMode>,
    #[serde(default)]
    pub route_mode: vpn_ipc::RouteMode,
    #[serde(default)]
    pub domain_rules: Option<Vec<vpn_ipc::DomainRule>>,
    #[serde(default)]
    pub app_rules: Option<Vec<vpn_ipc::AppRule>>,
}

// RC1 parses the primary preferences with deny_unknown_fields. Keep them
// byte-compatible for rollback, never fail service startup on a broken opt-in.
fn awg_path(settings: &Path) -> PathBuf {
    let mut name = settings.as_os_str().to_owned();
    name.push(".awg-experiments-v1.json");
    PathBuf::from(name)
}

pub(super) fn read_awg_settings(settings: Option<&Path>) -> Option<vpn_ipc::AwgExperiments> {
    let path = awg_path(settings?);
    match path.try_exists() {
        Ok(false) => Some(Default::default()),
        Ok(true) => read_json(&path, 1024).ok(),
        Err(_) => None,
    }
}

impl NetworkLifecycle {
    pub(super) fn save_awg_settings(
        &mut self,
        session: u64,
        expected: vpn_ipc::AwgExperiments,
        desired: vpn_ipc::AwgExperiments,
    ) -> Result<(), &'static str> {
        if self.rollback_pending || self.startup_recovery_error.is_some() {
            return Err("recovery pending");
        }
        let path = self
            .config
            .settings
            .as_deref()
            .ok_or("preferences unavailable")?;
        if session != self.session || self.awg_desired != Some(expected) {
            return Err("stale AWG preferences");
        }
        if desired != expected {
            let bytes = serde_json::to_vec(&desired).map_err(|_| "invalid AWG preferences")?;
            crate::providers::write_atomic(&awg_path(path), &bytes)
                .map_err(|_| "could not persist AWG preferences")?;
            self.awg_desired = Some(desired);
        }
        Ok(())
    }

    fn awg_status(&self) -> Option<vpn_ipc::AwgExperimentStatus> {
        if self.rollback_pending || self.startup_recovery_error.is_some() {
            return None;
        }
        let desired = self.awg_desired?;
        let live = self.live.as_ref().filter(|_| self.connected());
        let applied = live.and_then(|policy| {
            let name = policy.primary_node(true)?;
            Some(policy.awg_outbounds().get(&name)?.experiments())
        });
        Some(vpn_ipc::AwgExperimentStatus {
            desired,
            applied,
            applicable: applied.is_some(),
            pending_reconnect: live.is_some_and(|p| !p.awg_outbounds().is_empty())
                && desired != self.awg_applied,
        })
    }

    pub(super) fn record(&mut self, operation: Operation, success: bool) {
        self.record_with_reason(operation, success, None);
    }

    pub(super) fn record_with_reason(
        &mut self,
        operation: Operation,
        success: bool,
        reason: Option<&'static str>,
    ) {
        if self.events.len() == 64 {
            self.events.pop_front();
        }
        self.events.push_back(vpn_ipc::DiagnosticEvent {
            unix_seconds: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            operation,
            success,
            network: self.network_state(),
            rollback_pending: self.rollback_pending,
            reason: reason.map(str::to_owned),
        });
    }

    pub(super) fn save(
        &mut self,
        profile: String,
        gaming: bool,
        auto_connect: bool,
        route_mode: vpn_ipc::RouteMode,
    ) -> Result<(), &'static str> {
        if gaming
            && self.uses_wintun()
            && !self
                .config
                .remnawave
                .as_ref()
                .is_some_and(|p| !p.gaming_apps.is_empty())
        {
            return Err("configure gaming_apps for Wintun");
        }
        let settings = Settings {
            profile: Some(profile.clone()),
            gaming,
            auto_connect,
            mode: self.can_switch_mode().then(|| self.backend_mode()),
            route_mode,
            domain_rules: Some(
                self.domain_rules
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
            app_rules: Some(
                self.app_rules
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
        };
        if let Some(path) = &self.config.settings {
            crate::providers::write_atomic(
                path,
                &serde_json::to_vec(&settings).map_err(|_| "invalid preferences")?,
            )
            .map_err(|_| "could not persist preferences")?;
        }
        self.selected_profile = profile;
        self.gaming.store(gaming, Ordering::Release);
        self.auto_connect = auto_connect;
        self.route_mode
            .store(route_mode_to_u8(route_mode), Ordering::Release);
        Ok(())
    }

    pub(super) fn start_refresh(&mut self) -> Result<(), &'static str> {
        if !self.refresh.is_empty() {
            return Err("refresh already running");
        }
        let options = self.config.remnawave.clone().ok_or("no subscription")?;
        let source = options
            .subscription_source
            .clone()
            .ok_or("no subscription source")?;
        let profile = self.profile.clone().ok_or("no core profile")?;
        self.refresh.spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(90),
                subscription_refresh::refresh(&options, profile, &source),
            )
            .await
            .ok()
            .and_then(|v| v.ok())
            .map(|outcome| outcome.changed)
        });
        self.refresh_state = "running";
        Ok(())
    }

    pub(super) fn finish_refresh(&mut self, outcome: Option<bool>) {
        let success = outcome.is_some();
        self.record(Operation::Refresh, success);
        match outcome {
            Some(true) => {
                self.refresh_state = "published";
                self.last_refresh = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs());
                if self.connected() && self.selected_profile == "default" {
                    self.refresh_pending = true;
                }
            }
            Some(false) => {
                self.refresh_state = "up_to_date";
                self.last_refresh = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs());
            }
            None => {
                self.refresh_state = "failed";
            }
        }
    }

    pub(super) fn close_flow(&self, session: u64, id: u64) -> Result<(), &'static str> {
        if session != self.session || self.rollback_pending {
            return Err("stale network session");
        }
        let id = ConnectionId::from_raw(id).ok_or("invalid connection")?;
        self.active
            .as_ref()
            .ok_or("no connection registry")?
            .close_connection(id)
            .map(drop)
            .map_err(|_| "connection no longer active")
    }

    /// Selectively closes live (`Active` and `Opening`) connections whose matched routing
    /// target belongs to one of `affected_groups`, so switching a proxy group or failing over
    /// migrates its traffic immediately without dropping unrelated games, voice calls, or
    /// direct flows.
    pub(super) fn close_connections_for_groups(
        &self,
        affected_groups: &std::collections::BTreeSet<String>,
    ) -> usize {
        if affected_groups.is_empty() {
            return 0;
        }
        let Some(core) = self.active.as_ref() else {
            return 0;
        };
        let mut cursor = 0u64;
        let mut to_close = Vec::new();
        let mut active_ids = std::collections::HashSet::new();
        for _ in 0..128 {
            let page = core.connection_page(cursor, 64);
            if page.connections.is_empty() {
                break;
            }
            for conn in &page.connections {
                cursor = cursor.max(conn.id.get());
                if !matches!(
                    conn.state,
                    ConnectionState::Active | ConnectionState::Opening
                ) {
                    continue;
                }
                active_ids.insert(conn.id.get());
                let tcp = conn.network == Network::Tcp;
                let destination = match &conn.target.addr {
                    TargetAddr::Ip(ip) => ip.to_string(),
                    TargetAddr::Domain(host) => host.chars().take(253).collect(),
                };
                if let Some(meta) = self.flow_meta.lookup_or_pin(
                    conn.id.get(),
                    true,
                    tcp,
                    &destination,
                    conn.target.port,
                    conn.started_unix_ms,
                ) && meta
                    .target
                    .as_deref()
                    .is_some_and(|t| affected_groups.contains(t))
                {
                    to_close.push(conn.id);
                }
            }
            if page.connections.len() < 64 {
                break;
            }
        }
        self.flow_meta.retain_pinned_ids(&active_ids);
        let mut closed = 0usize;
        for id in to_close {
            if core.close_connection(id).is_ok() {
                closed += 1;
            }
        }
        closed
    }

    pub(super) fn details(
        &self,
        after: Option<u64>,
        offset: Option<usize>,
        route_explanation: Option<vpn_ipc::RouteDecision>,
    ) -> Box<Details> {
        let mut metrics = Metrics {
            connects: self.counts.connects,
            disconnects: self.counts.disconnects,
            switches: self.counts.switches,
            rule_revision: self.live.as_ref().and_then(|p| p.revision()),
            ..Default::default()
        };
        let mut connections = Vec::new();
        if let Some(core) = &self.active {
            for row in core.outbound_accounting_snapshot().outbounds {
                metrics.sent = metrics
                    .sent
                    .saturating_add(row.uplink_bytes)
                    .saturating_add(row.active_uplink_bytes);
                metrics.received = metrics
                    .received
                    .saturating_add(row.downlink_bytes)
                    .saturating_add(row.active_downlink_bytes);
                metrics.opened += row.opened_connections;
                metrics.completed += row.completed_connections;
            }
            if let Some(after) = after {
                connections = core
                    .connection_page(after, 17)
                    .connections
                    .into_iter()
                    .map(|c| {
                        let tcp = c.network == Network::Tcp;
                        let destination = match c.target.addr {
                            TargetAddr::Ip(ip) => ip.to_string(),
                            TargetAddr::Domain(host) => host.chars().take(253).collect(),
                        };
                        let port = c.target.port;
                        let active = c.state == ConnectionState::Active;
                        let meta = self.flow_meta.lookup_or_pin(
                            c.id.get(),
                            active,
                            tcp,
                            &destination,
                            port,
                            c.started_unix_ms,
                        );
                        Connection {
                            id: c.id.get(),
                            active,
                            tcp,
                            destination,
                            port,
                            outbound: tun_policy::clean_outbound_tag(c.outbound_tag),
                            process: meta.as_ref().and_then(|m| m.process.clone()),
                            rule_line: meta.as_ref().and_then(|m| m.rule_line),
                            rule: meta.as_ref().and_then(|m| m.rule.clone()),
                            target: meta.as_ref().and_then(|m| m.target.clone()),
                            started_unix_ms: c.started_unix_ms,
                            sent: c.sent,
                            received: c.received,
                        }
                    })
                    .collect();
            }
        }
        if let Some(awg) = &self.awg {
            metrics.sent = awg.sent.load(Ordering::Relaxed);
            metrics.received = awg.received.load(Ordering::Relaxed);
        }
        let flow_failures = self
            .active
            .as_ref()
            .map(|core| {
                core.recent_flow_failures(20)
                    .into_iter()
                    .map(|record| vpn_ipc::FlowFailure {
                        unix_seconds: record.unix_seconds,
                        tcp: record.tcp,
                        stage: record.stage.to_owned(),
                        reason: record.reason.to_owned(),
                        outbound: tun_policy::clean_outbound_tag(record.outbound_tag),
                        port: record.port,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut members = offset
            .and_then(|n| self.live.as_ref().map(|p| p.members(n)))
            .unwrap_or_default();
        let more = members.len() > 16 || connections.len() > 16;
        members.truncate(16);
        connections.truncate(16);
        Box::new(Details {
            awg_experiments: self.awg_status(),
            events: self.events.iter().cloned().collect(),
            flow_failures,
            session: self.session,
            connected_seconds: self.connected_since.map(|start| start.elapsed().as_secs()),
            backend: if self.config.awg_profile.is_some() {
                "awg"
            } else if self.uses_wintun() {
                "wintun"
            } else {
                "system_proxy"
            }
            .into(),
            full_tun: matches!(&self.config.backend,Backend::Wintun{routes:Some(lease),..} if lease.full_tun),
            gaming: self.gaming.load(Ordering::Acquire),
            supports_gaming: !self.uses_wintun()
                || self
                    .config
                    .remnawave
                    .as_ref()
                    .is_some_and(|p| !p.gaming_apps.is_empty()),
            has_selector: self.config.selector.is_some(),
            gaming_path: if self.uses_wintun() {
                "direct_inside_tun"
            } else {
                "only_clients_ignoring_proxy_bypass"
            }
            .into(),
            auto_connect: self.auto_connect,
            persistent_settings: self.config.settings.is_some(),
            subscription: self.refresh_state.into(),
            last_refresh_unix: self.last_refresh,
            refresh_pending_reconnect: self.refresh_pending,
            can_switch_mode: self.can_switch_mode(),
            route_mode: self.route_mode(),
            last_error: self
                .startup_recovery_error
                .or(self.last_error)
                .map(str::to_owned),
            import_dns: self.config.remnawave.as_ref().is_some_and(|p| p.import_dns),
            route_explanation,
            app_rules: self
                .app_rules
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            kernel_offload_routes: self.kernel_offload.as_ref().map_or(0, |o| o.active_count()),
            effective_pmtu: self.connected().then_some(self.effective_pmtu).flatten(),
            offload_routes: self
                .connected()
                .then(|| {
                    self.kernel_offload
                        .as_ref()
                        .map(|o| o.active_count() as u32)
                })
                .flatten(),
            failover_switches: (self.connected() && self.active.is_some() && self.live.is_some())
                .then_some(self.failover_switches),
            metrics,
            connections,
            members,
            more,
        })
    }
}
