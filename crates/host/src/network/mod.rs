//! The transport configuration and the Windows packet device have separate lifetimes.

use std::{
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::watch;
use vpn_ipc::NetworkState;
use xray_config::{CoreConfig, InboundProtocol};
use xray_core_rs::{Core, OutboundProbeOutcome, StartupProbeOptions};

mod filters;
pub mod journal;
pub mod owners;
mod uplink;
mod wintun;

use self::wintun::{PacketBridge, PersistentAdapter};

#[derive(Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Backend {
    Wintun {
        dll: PathBuf,
        #[serde(default)]
        routes: Option<journal::Configuration>,
        #[serde(default)]
        guard_apps: Vec<PathBuf>,
        uplink_index: Option<u32>,
    },
    SystemProxy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub backend: Backend,
    pub core_profile: PathBuf,
    pub control: Option<PathBuf>,
    pub selector: Option<String>,
    pub health_url: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub connected: bool,
    pub outbound: Option<String>,
}

#[derive(Default, Debug, Serialize)]
pub struct TransitionCounts {
    pub connects: u64,
    pub disconnects: u64,
    pub switches: u64,
}

pub struct NetworkLifecycle {
    config: NetworkConfig,
    profile: CoreConfig,
    adapter: Option<PersistentAdapter>,
    active: Option<Core>,
    bridge: Option<PacketBridge>,
    routes: Option<journal::RouteLease>,
    guard: Option<filters::AppGuard>,
    selected: Option<String>,
    rollback_pending: bool,
    pub counts: TransitionCounts,
}

impl NetworkLifecycle {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        Self::new(read_json(path, 64 * 1024)?)
    }

    pub fn new(config: NetworkConfig) -> io::Result<Self> {
        let json = read_text(&config.core_profile, 1024 * 1024)?;
        let parsed = xray_config::parse_xray_json(&json)
            .map_err(|_| io::Error::other("invalid Xray Rust core profile"))?;
        if !parsed.diagnostics.is_empty() || parsed.config.inbounds.len() != 1 {
            return Err(io::Error::other(
                "expected exactly one supported core inbound without warnings",
            ));
        }
        let inbound = &parsed.config.inbounds[0];
        match (&config.backend, &inbound.protocol) {
            (Backend::Wintun { .. }, InboundProtocol::Tun) => {}
            (Backend::SystemProxy, InboundProtocol::Http(_))
                if inbound
                    .listen
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()) => {}
            _ => {
                return Err(io::Error::other(
                    "core inbound does not match the backend or is not local",
                ));
            }
        }
        if config.selector.is_some() != config.health_url.is_some() {
            return Err(io::Error::other(
                "switching requires a selector and a health URL",
            ));
        }
        if let Some(url) = &config.health_url {
            crate::http::parse_url(url)?;
        }
        if let Backend::Wintun {
            routes: Some(routes),
            ..
        } = &config.backend
            && !routes.journal.is_absolute()
        {
            return Err(io::Error::other(
                "network journal requires an absolute path",
            ));
        }
        Ok(Self {
            config,
            profile: parsed.config,
            adapter: None,
            active: None,
            bridge: None,
            routes: None,
            guard: None,
            selected: None,
            rollback_pending: false,
            counts: TransitionCounts::default(),
        })
    }

    pub async fn connect(&mut self, candidate: Option<&str>) -> io::Result<()> {
        if self.rollback_pending {
            self.disconnect().await?;
        }
        if self.active.is_some() {
            return Ok(());
        }
        let mut core = if let Backend::Wintun {
            dll,
            routes,
            uplink_index,
            ..
        } = &self.config.backend
        {
            if routes.is_some() && uplink_index.is_none() {
                return Err(io::Error::other(
                    "routing traffic into Wintun requires an explicit physical uplink",
                ));
            }
            if self.adapter.is_none() {
                self.adapter = Some(PersistentAdapter::open_or_create(dll)?);
            }
            let luid = self.adapter.as_ref().unwrap().luid();
            if let Some(config) = routes {
                journal::recover(config, luid)?;
            }
            if let Some(index) = uplink_index {
                let socket = uplink::PhysicalEgress::new(*index, luid)?;
                let dialer = xray_transport::TransportDialer::system_with_socket_protector(Some(
                    std::sync::Arc::new(socket),
                ))
                .map_err(core_error)?;
                Core::with_transport_dialer_and_tun_options(
                    self.profile.clone(),
                    std::sync::Arc::new(dialer),
                    xray_core_rs::TunRuntimeOptions::default(),
                )
                .map_err(core_error)?
            } else {
                Core::new(self.profile.clone()).map_err(core_error)?
            }
        } else {
            Core::new(self.profile.clone()).map_err(core_error)?
        };
        core.start().await.map_err(core_error)?;
        let result = async {
            if let Some(candidate) = candidate {
                Self::check_and_switch(&self.config, &core, candidate).await?;
            }
            if let Some(adapter) = &self.adapter {
                self.bridge = Some(PacketBridge::start(adapter, core.tun_handle())?);
                if let Backend::Wintun {
                    routes, guard_apps, ..
                } = &self.config.backend
                {
                    self.guard = filters::AppGuard::install(adapter.luid(), guard_apps)?;
                    if let Some(config) = routes {
                        let lease = self
                            .routes
                            .insert(journal::RouteLease::new(config, adapter.luid())?);
                        lease.install(config)?;
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            self.active = Some(core);
            self.rollback_pending = true;
            self.disconnect().await?;
            return Err(error);
        }
        self.active = Some(core);
        self.selected = candidate.map(str::to_owned);
        self.counts.connects += 1;
        Ok(())
    }

    pub async fn switch(&mut self, outbound: &str) -> io::Result<()> {
        if self.rollback_pending {
            return Err(io::Error::other(
                "network configuration rollback is pending",
            ));
        }
        let core = self
            .active
            .as_ref()
            .ok_or_else(|| io::Error::other("network is disconnected"))?;
        if self.selected.as_deref() != Some(outbound) {
            Self::check_and_switch(&self.config, core, outbound).await?;
            self.selected = Some(outbound.into());
            self.counts.switches += 1;
        }
        Ok(())
    }

    async fn check_and_switch(
        config: &NetworkConfig,
        core: &Core,
        outbound: &str,
    ) -> io::Result<()> {
        let selector = config
            .selector
            .as_deref()
            .ok_or_else(|| io::Error::other("no outbound selector configured"))?;
        let url = config
            .health_url
            .clone()
            .ok_or_else(|| io::Error::other("no outbound health URL configured"))?;
        let result = core
            .probe_outbound_url(StartupProbeOptions {
                url,
                timeout: Duration::from_secs(8),
                outbound_tag: Some(outbound.into()),
            })
            .await
            .map_err(core_error)?;
        if !matches!(result, OutboundProbeOutcome::Reachable { .. }) {
            return Err(io::Error::other("candidate transport health check failed"));
        }
        core.set_outbound_selector_override(selector, outbound)
            .map_err(core_error)?;
        Ok(())
    }

    pub async fn disconnect(&mut self) -> io::Result<()> {
        if let Some(routes) = &mut self.routes {
            routes.restore()?;
            self.routes = None;
        }
        self.guard = None;
        let bridge_result = if let Some(bridge) = self.bridge.take() {
            bridge.stop().await
        } else {
            Ok(())
        };
        if let Some(mut core) = self.active.take() {
            core.stop().await.map_err(core_error)?;
            if !self.rollback_pending {
                self.counts.disconnects += 1;
            }
        }
        self.rollback_pending = false;
        self.selected = None;
        bridge_result
    }

    pub fn proxy_address(&self) -> Option<SocketAddr> {
        self.active
            .as_ref()?
            .inbound_addr(self.profile.inbounds[0].tag.as_deref())
    }

    pub async fn run(
        mut self,
        mut stop: watch::Receiver<bool>,
        mut status: impl FnMut(NetworkState),
    ) -> io::Result<()> {
        if let Backend::Wintun {
            dll,
            routes: Some(routes),
            ..
        } = &self.config.backend
            && routes.journal.try_exists()?
        {
            // Recover on service startup even when the last intent was to stay disconnected.
            let adapter = PersistentAdapter::open_or_create(dll)?;
            journal::recover(routes, adapter.luid())?;
            self.adapter = Some(adapter);
        }
        let mut applied = None;
        let mut failed = None;
        let mut ticks = tokio::time::interval(Duration::from_millis(250));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => break,
                _ = ticks.tick() => {}
            }
            if let Some(bridge) = &self.bridge
                && bridge.failed()
            {
                status(NetworkState::Stopping);
                self.disconnect().await?;
                return Err(io::Error::other("Wintun packet bridge stopped"));
            }
            let next = match &self.config.control {
                Some(path) => match read_json(path, 16 * 1024) {
                    Ok(intent) => intent,
                    Err(_) => continue,
                },
                None => Intent {
                    connected: true,
                    outbound: None,
                },
            };
            if applied.as_ref() == Some(&next) {
                continue;
            }
            if failed.as_ref().is_some_and(|(previous, retry)| {
                previous == &next && std::time::Instant::now() < *retry
            }) {
                continue;
            }
            let result = if !next.connected {
                if self.active.is_some() {
                    status(NetworkState::Stopping);
                }
                self.disconnect().await
            } else if self.active.is_none() || self.rollback_pending {
                status(NetworkState::Connecting);
                self.connect(next.outbound.as_deref()).await
            } else if let Some(outbound) = &next.outbound {
                self.switch(outbound).await
            } else {
                Ok(())
            };
            status(match (self.active.is_some(), self.rollback_pending) {
                (true, true) => NetworkState::Stopping,
                (true, false) => NetworkState::Connected,
                (false, _) => NetworkState::Disconnected,
            });
            if let Err(error) = result {
                if self.config.control.is_none() && !self.rollback_pending {
                    return Err(error);
                }
                eprintln!("Network intent could not be applied: {error}");
                failed = Some((next, std::time::Instant::now() + Duration::from_secs(5)));
                continue;
            }
            failed = None;
            applied = Some(next);
            if self.active.is_some()
                && let Some(address) = self.proxy_address()
            {
                println!("SYSTEM_PROXY_READY {address}");
            }
        }
        status(NetworkState::Stopping);
        self.disconnect().await?;
        status(NetworkState::Disconnected);
        Ok(())
    }
}

pub fn verify_wintun(path: &Path) -> io::Result<()> {
    wintun::verify(path)
}

pub(super) fn read_json<T: DeserializeOwned>(path: &Path, max: u64) -> io::Result<T> {
    serde_json::from_str(&read_text(path, max)?)
        .map_err(|_| io::Error::other("invalid network JSON"))
}

fn read_text(path: &Path, max: u64) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other("network configuration is too large"));
    }
    String::from_utf8(bytes).map_err(|_| io::Error::other("network configuration is not UTF-8"))
}

fn core_error(_: impl std::fmt::Display) -> io::Error {
    io::Error::other("Xray Rust could not apply the network operation")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{net::UdpSocket, time::timeout};

    #[tokio::test]
    async fn raw_packet_boundary_roundtrips_udp_via_a_real_local_peer() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let mut buffer = [0; 128];
            let (len, from) = echo.recv_from(&mut buffer).await.unwrap();
            echo.send_to(&buffer[..len], from).await.unwrap();
        });
        let parsed = xray_config::parse_xray_json(
            r#"{
          "inbounds":[{"protocol":"tun","tag":"tun"}],
          "outbounds":[{"protocol":"freedom","settings":{"finalRules":[
            {"action":"allow","network":"udp","ip":["127.0.0.1/32"]} ]}}]
        }"#,
        )
        .unwrap();
        let mut core = Core::new(parsed.config).unwrap();
        core.start().await.unwrap();
        let payload = b"nexus-packet-boundary";
        let mut data = vec![0u8; 28 + payload.len()];
        data[0] = 0x45;
        let total = data.len() as u16;
        data[2..4].copy_from_slice(&total.to_be_bytes());
        data[8] = 64;
        data[9] = 17;
        data[12..16].copy_from_slice(&[198, 18, 0, 2]);
        data[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let sum: u32 = data[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum();
        let sum = (sum & 0xffff) + (sum >> 16);
        data[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        data[20..22].copy_from_slice(&45080u16.to_be_bytes());
        data[22..24].copy_from_slice(&port.to_be_bytes());
        data[24..26].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
        data[28..].copy_from_slice(payload);
        core.tun()
            .push_inbound(bytes::Bytes::from(data))
            .await
            .unwrap();
        let answer = timeout(Duration::from_secs(4), core.tun().poll_outbound()).await;
        core.stop().await.unwrap();
        let answer = answer.unwrap().unwrap();
        assert_eq!(&answer[12..20], &[127, 0, 0, 1, 198, 18, 0, 2]);
        assert_eq!(&answer[28..], payload);
        peer.await.unwrap();
    }
}
