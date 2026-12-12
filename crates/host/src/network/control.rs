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
}

impl NetworkLifecycle {
    pub(super) fn record(&mut self, operation: Operation, success: bool) {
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
        });
    }
    pub(super) fn save(
        &mut self,
        profile: String,
        gaming: bool,
        auto_connect: bool,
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
            .is_ok_and(|v| v.is_ok())
        });
        self.refresh_state = "running";
        Ok(())
    }

    pub(super) fn finish_refresh(&mut self, success: bool) {
        self.record(Operation::Refresh, success);
        self.refresh_state = if success { "published" } else { "failed" };
        if success {
            self.last_refresh = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs());
            self.refresh_pending = self.connected() && self.selected_profile == "default";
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

    pub(super) fn details(&self, after: Option<u64>, offset: Option<usize>) -> Box<Details> {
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
                    .map(|c| Connection {
                        id: c.id.get(),
                        active: c.state == ConnectionState::Active,
                        tcp: c.network == Network::Tcp,
                        destination: match c.target.addr {
                            TargetAddr::Ip(ip) => ip.to_string(),
                            TargetAddr::Domain(host) => host.chars().take(253).collect(),
                        },
                        port: c.target.port,
                        outbound: c.outbound_tag.map(|s| s.chars().take(256).collect()),
                        started_unix_ms: c.started_unix_ms,
                        sent: c.sent,
                        received: c.received,
                    })
                    .collect();
            }
        }
        if let Some(awg) = &self.awg {
            metrics.sent = awg.sent.load(Ordering::Relaxed);
            metrics.received = awg.received.load(Ordering::Relaxed);
        }
        let mut members = offset
            .and_then(|n| self.live.as_ref().map(|p| p.members(n)))
            .unwrap_or_default();
        let more = members.len() > 16 || connections.len() > 16;
        members.truncate(16);
        connections.truncate(16);
        Box::new(Details {
            events: self.events.iter().cloned().collect(),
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
            metrics,
            connections,
            members,
            more,
        })
    }
}
