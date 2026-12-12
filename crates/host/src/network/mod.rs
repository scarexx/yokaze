//! The transport configuration and the Windows packet device have separate lifetimes.

use std::{
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
};
use vpn_ipc::{Control, ControlStatus, NetworkState, Operation, ProtectionState};
use vpn_vless::SocketProtector;
use xray_config::{CoreConfig, InboundProtocol};
use xray_core_rs::{Core, OutboundProbeOutcome, StartupProbeOptions};

mod awg;
pub use awg::awg_routes;
mod control;
mod filters;
pub mod journal;
pub mod owners;
mod subscription_refresh;
pub use subscription_refresh::{normalize_profile, standalone_vless};
mod tun_policy;
mod uplink;
mod wintun;

use self::wintun::{PacketBridge, PersistentAdapter};

#[derive(Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Backend {
    Wintun {
        dll: PathBuf,
        #[serde(default)]
        routes: Option<Box<journal::Configuration>>,
        #[serde(default)]
        guard_apps: Vec<PathBuf>,
        #[serde(default)]
        #[serde(alias = "kill_switch")]
        persistent_guard_lab: bool,
        uplink_index: Option<u32>,
        #[serde(default)]
        uplink_candidates: Vec<u32>,
    },
    SystemProxy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub backend: Backend,
    pub core_profile: Option<PathBuf>,
    pub awg_profile: Option<PathBuf>,
    pub settings: Option<PathBuf>,
    pub control: Option<PathBuf>,
    pub selector: Option<String>,
    pub health_url: Option<String>,
    pub remnawave: Option<tun_policy::TunPolicyConfig>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub connected: bool,
    pub outbound: Option<String>,
}

pub struct ControlRequest {
    pub command: Control,
    pub reply: oneshot::Sender<Result<ControlStatus, &'static str>>,
}

#[derive(Default, Debug, Serialize)]
pub struct TransitionCounts {
    pub connects: u64,
    pub disconnects: u64,
    pub switches: u64,
}

#[derive(Serialize)]
pub struct WintunPreflight {
    dll_verified: bool,
    pub scoped_routes: bool,
    pub full_tun: bool,
    physical_binding_configured: bool,
    pub approved_uplink_up: bool,
    remnawave_configured: bool,
}

pub struct NetworkLifecycle {
    config: NetworkConfig,
    profile: Option<CoreConfig>,
    awg: Option<Arc<awg::Traffic>>,
    adapter: Option<PersistentAdapter>,
    physical: Option<Arc<uplink::PhysicalEgress>>,
    active: Option<Core>,
    bridge: Option<PacketBridge>,
    routes: Option<journal::RouteLease>,
    guard: Option<filters::AppGuard>,
    #[cfg(feature = "experimental-persistent-guard")]
    persistent_guard: Option<filters::persistent::PersistentGuard>,
    live: Option<Arc<crate::policy::LivePolicy>>,
    maintenance: JoinSet<()>,
    selected: Option<String>,
    selected_profile: String,
    session: u64,
    connected_since: Option<std::time::Instant>,
    gaming: Arc<std::sync::atomic::AtomicBool>,
    auto_connect: bool,
    refresh: JoinSet<bool>,
    refresh_state: &'static str,
    refresh_pending: bool,
    last_refresh: Option<u64>,
    events: std::collections::VecDeque<vpn_ipc::DiagnosticEvent>,
    rollback_pending: bool,
    pub counts: TransitionCounts,
}

impl NetworkLifecycle {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        Self::new(read_json(path, 64 * 1024)?)
    }

    pub fn new(config: NetworkConfig) -> io::Result<Self> {
        let profile = if let Some(path) = &config.core_profile {
            if config.awg_profile.is_some() {
                return Err(io::Error::other("choose core_profile or awg_profile"));
            }
            let json = read_text(path, 1024 * 1024)?;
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
            Some(parsed.config)
        } else {
            if config.awg_profile.is_none()
                || config.remnawave.is_some()
                || config.selector.is_some()
                || !matches!(
                    &config.backend,
                    Backend::Wintun {
                        routes: Some(_),
                        uplink_index: Some(_),
                        ..
                    }
                )
            {
                return Err(io::Error::other(
                    "standalone AWG requires Wintun, routes and an uplink",
                ));
            }
            None
        };
        if config.selector.is_some() && config.health_url.is_none() {
            return Err(io::Error::other(
                "switching requires a selector and a health URL",
            ));
        }
        if let Some(url) = &config.health_url {
            crate::http::parse_url(url)?;
        }
        if config.remnawave.is_some()
            && !matches!(
                &config.backend,
                Backend::SystemProxy
                    | Backend::Wintun {
                        uplink_index: Some(_),
                        ..
                    }
            )
        {
            return Err(io::Error::other(
                "the Remnawave TUN profile requires a Wintun uplink",
            ));
        }
        if let Some(policy) = &config.remnawave
            && (policy.profiles.len() > 32
                || policy
                    .profiles
                    .keys()
                    .any(|name| name == "default" || !valid_name(name)))
        {
            return Err(io::Error::other("invalid Remnawave profile catalog"));
        }
        if let Backend::Wintun {
            routes,
            uplink_index,
            uplink_candidates,
            guard_apps,
            persistent_guard_lab,
            ..
        } = &config.backend
        {
            if *persistent_guard_lab
                && (!cfg!(feature = "experimental-persistent-guard")
                    || guard_apps.is_empty()
                    || routes.is_none())
            {
                return Err(io::Error::other(
                    "persistent guard requires guard support, routes and explicit apps",
                ));
            }
            if let Some(routes) = routes {
                routes.validate()?;
                if routes.full_ipv4 && config.awg_profile.is_none() {
                    return Err(io::Error::other(
                        "IPv4-only default routing requires standalone AWG",
                    ));
                }
                if uplink_index.is_none() {
                    return Err(io::Error::other(
                        "routing traffic into Wintun requires an explicit physical uplink",
                    ));
                }
            }
            if uplink_candidates.len() > 8
                || uplink_candidates.contains(&0)
                || *uplink_index == Some(0)
                || (uplink_index.is_none() && !uplink_candidates.is_empty())
            {
                return Err(io::Error::other("invalid Wintun uplink configuration"));
            }
        }
        let settings: control::Settings = match config.settings.as_ref() {
            Some(path) if !path.is_absolute() => {
                return Err(io::Error::other("settings must be an absolute path"));
            }
            Some(path) if path.try_exists()? => read_json(path, 4096)?,
            _ => Default::default(),
        };
        let selected_profile = settings.profile.unwrap_or_else(|| "default".into());
        if selected_profile != "default"
            && !config
                .remnawave
                .as_ref()
                .is_some_and(|p| p.profiles.contains_key(&selected_profile))
        {
            return Err(io::Error::other("saved profile unavailable"));
        }
        let source = config
            .remnawave
            .as_ref()
            .and_then(|p| p.subscription_source.as_ref());
        if let Some(policy) = &config.remnawave
            && (policy
                .refresh_seconds
                .is_some_and(|n| source.is_none() || !(60..=2592000).contains(&n))
                || source.is_some_and(|p| !p.is_absolute())
                || policy.gaming_apps.iter().any(|p| !p.is_absolute())
                || policy.services.len() > 32
                || policy
                    .services
                    .iter()
                    .any(|(name, target)| !valid_name(name) || !valid_name(target)))
        {
            return Err(io::Error::other(
                "invalid Remnawave refresh or application policy",
            ));
        }
        Ok(Self {
            refresh_state: if source.is_some() { "idle" } else { "disabled" },
            refresh_pending: false,
            last_refresh: None,
            events: Default::default(),
            refresh: JoinSet::new(),
            auto_connect: settings.auto_connect,
            gaming: Arc::new(settings.gaming.into()),
            session: 0,
            connected_since: None,
            config,
            profile,
            awg: None,
            adapter: None,
            physical: None,
            active: None,
            bridge: None,
            routes: None,
            guard: None,
            #[cfg(feature = "experimental-persistent-guard")]
            persistent_guard: None,
            live: None,
            maintenance: JoinSet::new(),
            selected: None,
            selected_profile,
            rollback_pending: false,
            counts: TransitionCounts::default(),
        })
    }

    pub fn wintun_preflight(&self) -> io::Result<WintunPreflight> {
        let Backend::Wintun {
            dll,
            routes,
            uplink_index,
            uplink_candidates,
            ..
        } = &self.config.backend
        else {
            return Err(io::Error::other(
                "preflight requires a Wintun configuration",
            ));
        };
        verify_wintun(dll)?;
        let existing_luid = wintun::existing_luid()?.unwrap_or_default();
        let approved_uplink_up = if let Some(index) = uplink_index {
            uplink::PhysicalEgress::new(*index, uplink_candidates, existing_luid)?
                .current_index()
                .is_some()
        } else {
            false
        };
        Ok(WintunPreflight {
            dll_verified: true,
            scoped_routes: routes.as_ref().is_some_and(|r| !r.full_tun && !r.full_ipv4),
            full_tun: routes.as_ref().is_some_and(|r| r.full_tun),
            physical_binding_configured: uplink_index.is_some(),
            approved_uplink_up,
            remnawave_configured: self.config.remnawave.is_some(),
        })
    }

    pub fn uses_wintun(&self) -> bool {
        matches!(&self.config.backend, Backend::Wintun { .. })
    }

    pub fn adapter_luid(&self) -> Option<u64> {
        self.adapter.as_ref().map(PersistentAdapter::luid)
    }

    pub fn captures_address(&self, ip: std::net::IpAddr) -> bool {
        matches!(&self.config.backend, Backend::Wintun { routes: Some(routes), .. } if routes.captures(ip))
    }

    pub async fn refresh_subscription(
        &self,
        source: &Path,
    ) -> io::Result<vpn_subscription::Preview> {
        let options = self
            .config
            .remnawave
            .as_ref()
            .ok_or_else(|| io::Error::other("no Remnawave profile configured"))?;
        subscription_refresh::refresh(
            options,
            self.profile
                .clone()
                .ok_or_else(|| io::Error::other("no core profile"))?,
            source,
        )
        .await
    }

    fn connected(&self) -> bool {
        self.active.is_some() || self.awg.is_some()
    }

    pub async fn connect(&mut self, candidate: Option<&str>) -> io::Result<()> {
        // Keep this large future out of the service event loop and IPC command frames.
        Box::pin(self.connect_inner(candidate)).await
    }

    async fn connect_inner(&mut self, candidate: Option<&str>) -> io::Result<()> {
        if self.rollback_pending {
            self.disconnect().await?;
        }
        if self.connected() {
            return Ok(());
        }
        let protection: Option<Arc<dyn SocketProtector>> = if let Backend::Wintun {
            dll,
            routes,
            uplink_index,
            uplink_candidates,
            ..
        } = &self.config.backend
        {
            if self.adapter.is_none() {
                self.adapter = Some(PersistentAdapter::open_or_create(
                    dll,
                    routes.as_ref().map(|config| config.journal.as_path()),
                )?);
            }
            let luid = self.adapter.as_ref().unwrap().luid();
            if let Some(config) = routes {
                journal::recover(config, Some(luid))?;
            }
            if let Some(index) = uplink_index {
                if self.physical.is_none() {
                    self.physical = Some(Arc::new(uplink::PhysicalEgress::new(
                        *index,
                        uplink_candidates,
                        luid,
                    )?));
                }
                if self
                    .physical
                    .as_ref()
                    .and_then(|uplink| uplink.current_index())
                    .is_none()
                {
                    return Err(io::Error::other("no approved uplink is available"));
                }
                self.physical
                    .clone()
                    .map(|uplink| uplink as Arc<dyn SocketProtector>)
            } else {
                None
            }
        } else {
            None
        };
        let mut awg_mtu = None;
        let (live, providers, endpoint) = if let Some(path) = &self.config.awg_profile {
            if candidate.is_some() {
                return Err(io::Error::other("standalone AWG has no selector"));
            }
            let Backend::Wintun {
                routes: Some(routes),
                ..
            } = &self.config.backend
            else {
                unreachable!()
            };
            let peer = tokio::time::timeout(
                Duration::from_secs(12),
                awg::Peer::connect(
                    vpn_subscription::awg::load(path)?,
                    routes,
                    protection.as_deref().unwrap(),
                ),
            )
            .await
            .map_err(|_| io::Error::other("AWG handshake deadline"))??;
            awg_mtu = Some(peer.mtu);
            self.awg = Some(peer.traffic.clone());
            (None, None, wintun::Endpoint::Awg(Box::new(peer)))
        } else {
            let mut profile = self.profile.clone().unwrap();
            let (live, providers) = if let Some(policy) = &self.config.remnawave {
                let (live, providers) = tun_policy::prepare(
                    policy,
                    &self.selected_profile,
                    &mut profile,
                    protection.clone(),
                )
                .await?;
                (Some(live), providers)
            } else {
                (None, None)
            };
            let mut core = if protection.is_some()
                || live.as_ref().is_some_and(|p| !p.bootstrap.is_empty())
            {
                let dialer =
                    xray_transport::TransportDialer::system_with_socket_protector(protection)
                        .map_err(core_error)?;
                let bootstrap = live
                    .as_ref()
                    .map(|p| p.bootstrap.as_slice())
                    .unwrap_or_default();
                let full_tun = matches!(&self.config.backend,Backend::Wintun{routes:Some(lease),..} if lease.full_tun);
                if !bootstrap.is_empty() || full_tun {
                    Core::with_bootstrap_servers(profile, Arc::new(dialer), bootstrap)
                } else {
                    Core::with_transport_dialer_and_tun_options(
                        profile,
                        Arc::new(dialer),
                        Default::default(),
                    )
                }
                .map_err(core_error)?
            } else {
                Core::new(profile).map_err(core_error)?
            };
            if let Some(live) = &live {
                core.set_tun_router(Arc::new(
                    tun_policy::TunPolicy::new(live.clone())
                        .applications(self.config.remnawave.as_ref().unwrap(), self.gaming.clone()),
                ))
                .map_err(core_error)?;
            }
            Box::pin(core.start()).await.map_err(core_error)?;

            if let Some(candidate) = candidate
                && let Err(error) =
                    Self::check_and_switch(&self.config, &core, live.as_deref(), candidate).await
            {
                let _ = core.stop().await;
                return Err(error);
            }

            let endpoint = wintun::Endpoint::Core(core.tun_handle());
            self.active = Some(core);
            (live, providers, endpoint)
        };
        let result = async {
            if let Some(adapter) = &self.adapter {
                self.bridge = Some(PacketBridge::start(adapter, endpoint)?);
                if let Backend::Wintun {
                    routes,
                    guard_apps,
                    persistent_guard_lab,
                    ..
                } = &self.config.backend
                {
                    if !persistent_guard_lab {
                        self.guard = filters::AppGuard::install(adapter.luid(), guard_apps)?;
                    }
                    #[cfg(feature = "experimental-persistent-guard")]
                    if *persistent_guard_lab {
                        let guard = self.persistent_guard.insert(
                            filters::persistent::PersistentGuard::install(
                                adapter.luid(),
                                guard_apps,
                            )?,
                        );
                        if !guard.ready() {
                            return Err(io::Error::other(
                                "persistent guard temporary permit could not be installed",
                            ));
                        }
                    }
                    if let Some(config) = routes {
                        let lease = self
                            .routes
                            .insert(journal::RouteLease::new(config, adapter.luid())?);
                        if let Some(mtu) = awg_mtu {
                            lease.install_mtu(config, mtu)?;
                        }
                        lease.install(config)?;
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            self.rollback_pending = true;
            self.disconnect().await?;
            return Err(error);
        }
        if let Some(live) = &live {
            let live = live.clone();
            self.maintenance.spawn(async move {
                let (_keep_open, stop) = watch::channel(false);
                live.check_groups(stop).await;
            });
        }
        if let Some(providers) = providers {
            self.maintenance.spawn(async move {
                let (_keep_open, stop) = watch::channel(false);
                providers.run(stop).await;
            });
        }
        self.live = live;
        self.selected = candidate.map(str::to_owned);
        self.session = rand::random();
        self.connected_since = Some(std::time::Instant::now());
        self.refresh_pending = false;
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
            Self::check_and_switch(&self.config, core, self.live.as_deref(), outbound).await?;
            self.selected = Some(outbound.into());
            self.counts.switches += 1;
        }
        Ok(())
    }

    async fn check_and_switch(
        config: &NetworkConfig,
        core: &Core,
        live: Option<&crate::policy::LivePolicy>,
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
        let tag = if let Some(live) = live {
            tun_policy::node_tag(&live.resolve_member(selector, outbound)?)
        } else {
            outbound.into()
        };
        Self::probe(core, url, tag).await?;
        if let Some(live) = live {
            live.select(selector, outbound)?;
        } else {
            core.set_outbound_selector_override(selector, outbound)
                .map_err(core_error)?;
        }
        Ok(())
    }

    async fn probe(core: &Core, url: String, tag: String) -> io::Result<()> {
        let result = core
            .probe_outbound_url(StartupProbeOptions {
                url,
                timeout: Duration::from_secs(8),
                outbound_tag: Some(tag),
            })
            .await
            .map_err(core_error)?;
        if !matches!(result, OutboundProbeOutcome::Reachable { .. }) {
            return Err(io::Error::other("candidate transport health check failed"));
        }
        Ok(())
    }

    pub async fn disconnect(&mut self) -> io::Result<()> {
        if let Some(routes) = &mut self.routes {
            if let Err(error) = routes.restore() {
                self.rollback_pending = true;
                return Err(error);
            }
            self.routes = None;
        }
        self.guard = None;
        #[cfg(feature = "experimental-persistent-guard")]
        if let Some(guard) = &mut self.persistent_guard {
            if let Err(error) = guard.remove() {
                self.rollback_pending = true;
                return Err(error);
            }
            self.persistent_guard = None;
        }
        self.connected_since = None;
        self.maintenance.shutdown().await;
        self.live = None;
        let bridge_result = if let Some(bridge) = self.bridge.take() {
            bridge.stop().await
        } else {
            Ok(())
        };
        if self.awg.take().is_some() && !self.rollback_pending {
            self.counts.disconnects += 1;
        }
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
            .inbound_addr(self.profile.as_ref()?.inbounds[0].tag.as_deref())
    }

    pub async fn run(
        mut self,
        mut stop: watch::Receiver<bool>,
        mut controller: Option<mpsc::Receiver<ControlRequest>>,
        mut status: impl FnMut(NetworkState),
    ) -> io::Result<()> {
        let manual = controller.is_some();
        if manual && self.config.control.is_some() {
            return Err(io::Error::other("select a single network control source"));
        }
        if let Backend::Wintun {
            routes: Some(routes),
            ..
        } = &self.config.backend
            && routes.journal.try_exists()?
        {
            // Recover on service startup even when the last intent was to stay disconnected.
            let _lock = wintun::acquire_management_lock()?;
            journal::recover(routes, wintun::existing_luid()?)?;
        }
        if manual && self.auto_connect {
            status(NetworkState::Connecting);
            let success = self.connect(None).await.is_ok();
            self.record(Operation::AutoConnect, success);
            status(self.network_state());
        }
        let cadence = self
            .config
            .remnawave
            .as_ref()
            .and_then(|p| p.refresh_seconds);
        let mut next_refresh = tokio::time::Instant::now();
        let mut applied = None;
        let mut failed = None;
        let mut ticks = tokio::time::interval(Duration::from_millis(250));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => break,
                outcome=self.refresh.join_next(),if !self.refresh.is_empty()=>self.finish_refresh(matches!(outcome,Some(Ok(true)))),
                request = receive_control(&mut controller) => {
                    match request {
                        Some(request) if !request.reply.is_closed() => {
                            let operation=match &request.command{
                                Control::Connect{..}=>Some(Operation::Connect),
                                Control::Disconnect=>Some(Operation::Disconnect),
                                Control::Select{..}|Control::SelectGroup{..}=>Some(Operation::Switch),
                                Control::Preferences{..}=>Some(Operation::Preferences),
                                Control::UseProfile{..}=>Some(Operation::UseProfile),
                                Control::CloseConnection{..}=>Some(Operation::CloseConnection),
                                _=>None,
                            };
                            let answer = Box::pin(self.apply_control(request.command, &mut status)).await;
                            if let Some(operation)=operation{self.record(operation,answer.is_ok());}
                            let _ = request.reply.send(answer);
                        }
                        Some(_) => {},
                        None => controller = None,
                    }
                }
                _ = ticks.tick() => {}
            }
            if let Some(bridge) = &self.bridge
                && bridge.failed()
            {
                status(NetworkState::Stopping);
                // Revoke the temporary permit but keep the committed WFP blocks on
                // unexpected failure. Only explicit disconnect or recovery disarms.
                #[cfg(feature = "experimental-persistent-guard")]
                drop(self.persistent_guard.take());
                self.disconnect().await?;
                return Err(io::Error::other("Wintun packet bridge stopped"));
            }
            if let Some(seconds) = cadence
                && tokio::time::Instant::now() >= next_refresh
            {
                let _ = self.start_refresh();
                next_refresh = tokio::time::Instant::now() + Duration::from_secs(seconds);
            }
            if manual {
                continue;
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
                if self.connected() {
                    status(NetworkState::Stopping);
                }
                self.disconnect().await
            } else if !self.connected() || self.rollback_pending {
                status(NetworkState::Connecting);
                self.connect(next.outbound.as_deref()).await
            } else if let Some(outbound) = &next.outbound {
                self.switch(outbound).await
            } else {
                Ok(())
            };
            self.record(
                if !next.connected {
                    Operation::Disconnect
                } else if applied
                    .as_ref()
                    .is_some_and(|intent: &Intent| intent.connected)
                {
                    Operation::Switch
                } else {
                    Operation::Connect
                },
                result.is_ok(),
            );
            status(match (self.connected(), self.rollback_pending) {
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
            if self.connected()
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

    fn protection_state(&self) -> ProtectionState {
        #[cfg(feature = "experimental-persistent-guard")]
        if self.persistent_guard.is_some() {
            return ProtectionState::Persistent;
        }
        // A previous process may have left permanent filters. Do not infer
        // removal from an absent handle in this process.
        #[cfg(feature = "experimental-persistent-guard")]
        if matches!(
            self.config.backend,
            Backend::Wintun {
                persistent_guard_lab: true,
                ..
            }
        ) {
            return match filters::persistent::inspect() {
                Ok(0) => ProtectionState::Inactive,
                Ok(_) => ProtectionState::Persistent,
                Err(_) => ProtectionState::Unknown,
            };
        }
        if self.guard.is_some() {
            ProtectionState::Dynamic
        } else {
            ProtectionState::Inactive
        }
    }

    fn network_state(&self) -> NetworkState {
        match (self.connected(), self.rollback_pending) {
            (_, true) => NetworkState::Stopping,
            (true, false) => NetworkState::Connected,
            (false, false) => NetworkState::Disconnected,
        }
    }
    async fn apply_control(
        &mut self,
        command: Control,
        status: &mut impl FnMut(NetworkState),
    ) -> Result<ControlStatus, &'static str> {
        let mut after = None;
        let mut offset = None;
        let answer = match command {
            Control::Connections { after: cursor } => {
                after = Some(cursor);
                Ok(())
            }
            Control::Groups { offset: index } => {
                offset = Some(index);
                Ok(())
            }
            Control::CloseConnection { session, id } => self.close_flow(session, id),
            Control::Preferences {
                gaming,
                auto_connect,
            } => self.save(self.selected_profile.clone(), gaming, auto_connect),
            Control::RefreshSubscription => self.start_refresh(),
            Control::SelectGroup { group, member } => {
                let live = self
                    .live
                    .as_ref()
                    .filter(|_| !self.rollback_pending)
                    .ok_or("no live policy")?;
                let node = live
                    .resolve_member(&group, &member)
                    .map_err(|_| "ineligible group member")?;
                let core = self.active.as_ref().ok_or("network unavailable")?;
                let url = self
                    .config
                    .health_url
                    .clone()
                    .ok_or("group selection requires health_url")?;
                Self::probe(core, url, tun_policy::node_tag(&node))
                    .await
                    .map_err(|_| "candidate probe failed")?;
                live.select(&group, &member)
                    .map_err(|_| "could not select member")?;
                if self.config.selector.as_ref() == Some(&group) {
                    self.selected = Some(member);
                }
                self.counts.switches += 1;
                Ok(())
            }
            Control::Connect { outbound } => {
                if outbound.as_deref().is_some_and(|name| !valid_name(name)) {
                    return Err("invalid outbound name");
                }
                if !self.connected() || self.rollback_pending {
                    status(NetworkState::Connecting);
                    self.connect(outbound.as_deref())
                        .await
                        .map_err(|_| "connection failed")
                } else if let Some(outbound) = &outbound {
                    self.switch(outbound)
                        .await
                        .map_err(|_| "outbound selection failed")
                } else {
                    Ok(())
                }
            }
            Control::Disconnect => {
                status(NetworkState::Stopping);
                self.disconnect()
                    .await
                    .map_err(|_| "disconnect or network rollback failed")
            }
            Control::Select { outbound } => {
                if !valid_name(&outbound) {
                    return Err("invalid outbound name");
                }
                self.switch(&outbound)
                    .await
                    .map_err(|_| "outbound selection failed")
            }
            Control::UseProfile { profile } => {
                if self.connected() {
                    return Err("disconnect before changing the profile");
                }
                if profile != "default"
                    && !self
                        .config
                        .remnawave
                        .as_ref()
                        .is_some_and(|config| config.profiles.contains_key(&profile))
                {
                    return Err("unknown profile");
                }
                self.save(
                    profile,
                    self.gaming.load(std::sync::atomic::Ordering::Acquire),
                    self.auto_connect,
                )
            }
            Control::Profiles | Control::Diagnostics => Ok(()),
        };
        let network = self.network_state();
        status(network);
        answer?;
        let mut profiles = vec!["default".into()];
        if let Some(policy) = &self.config.remnawave {
            profiles.extend(policy.profiles.keys().cloned());
        }
        Ok(ControlStatus {
            details: Some(self.details(after, offset)),
            network,
            profile: self.selected_profile.clone(),
            profiles,
            outbound: self.selected.clone(),
            rollback_pending: self.rollback_pending,
            proxy_address: self.proxy_address(),
            protection: self.protection_state(),
            persistent_guard_lab: {
                #[cfg(feature = "experimental-persistent-guard")]
                {
                    self.persistent_guard.as_ref().map(|_| true)
                }
                #[cfg(not(feature = "experimental-persistent-guard"))]
                {
                    None
                }
            },
            uplink_index: self
                .physical
                .as_ref()
                .and_then(|uplink| uplink.current_index()),
        })
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}

async fn receive_control(
    receiver: &mut Option<mpsc::Receiver<ControlRequest>>,
) -> Option<ControlRequest> {
    match receiver {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

pub fn verify_wintun(path: &Path) -> io::Result<()> {
    wintun::verify(path)
}

/// Recover this backend's journal while no Yokaze process manages the adapter.
pub fn recover_network(config: &Path) -> io::Result<()> {
    let config: NetworkConfig = read_json(config, 64 * 1024)?;
    let Backend::Wintun {
        routes: Some(routes),
        ..
    } = config.backend
    else {
        return Err(io::Error::other(
            "network recovery requires the original Wintun lease config",
        ));
    };
    let _lock = wintun::acquire_management_lock()?;
    journal::recover(&routes, wintun::existing_luid()?)
}

#[cfg(feature = "experimental-persistent-guard")]
pub fn recover_persistent_guard() -> io::Result<usize> {
    let _lock = wintun::acquire_management_lock()?;
    filters::persistent::recover()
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
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
        time::timeout,
    };

    #[tokio::test]
    async fn fake_ip_filter_uses_policy_upstream_instead_of_default() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("dns.yaml");
        std::fs::write(
            &profile,
            format!(
                r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter: ['+.example']
  default-nameserver: ['127.0.0.1:9']
  nameserver: ['127.0.0.1:9']
  nameserver-policy:
    '+.example': ['{}']
rules: ['MATCH,REJECT']
"#,
                server.local_addr().unwrap()
            ),
        )
        .unwrap();
        let options =
            serde_json::from_value(serde_json::json!({"profile":profile,"import_dns":true}))
                .unwrap();
        let mut profile=xray_config::parse_xray_json(r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"]}]}}]}"#).unwrap().config;
        let (live, _) = tun_policy::prepare(&options, "default", &mut profile, None)
            .await
            .unwrap();
        assert_eq!(live.bootstrap.len(), 1);
        let mut core = Core::new(profile).unwrap();
        core.set_tun_router(Arc::new(tun_policy::TunPolicy::new(live)))
            .unwrap();
        core.start().await.unwrap();
        let query = b"\x05\x0f\x01\0\0\x01\0\0\0\0\0\0\x05route\x07example\0\0\x01\0\x01";
        let peer = tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (_, from) = server.recv_from(&mut buffer).await.unwrap();
            let mut response = query.to_vec();
            response[..2].copy_from_slice(&buffer[..2]);
            response[2..4].copy_from_slice(&[0x81, 0x80]);
            response[7] = 1;
            response.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 99]);
            server.send_to(&response, from).await.unwrap();
        });
        core.tun()
            .push_inbound(udp_packet([198, 18, 0, 1], 45081, 53, query))
            .await
            .unwrap();
        let answer = timeout(Duration::from_secs(4), core.tun().poll_outbound())
            .await
            .unwrap()
            .unwrap();
        assert!(answer.ends_with(&[203, 0, 113, 99]));
        peer.await.unwrap();
        core.stop().await.unwrap();
    }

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
        let data = udp_packet([127, 0, 0, 1], 45080, port, payload);
        core.tun().push_inbound(data).await.unwrap();
        let answer = timeout(Duration::from_secs(4), core.tun().poll_outbound()).await;
        core.stop().await.unwrap();
        let answer = answer.unwrap().unwrap();
        assert_eq!(&answer[12..20], &[127, 0, 0, 1, 198, 18, 0, 2]);
        assert_eq!(&answer[28..], payload);
        peer.await.unwrap();
    }

    pub(super) fn udp_packet(
        destination: [u8; 4],
        source_port: u16,
        port: u16,
        payload: &[u8],
    ) -> bytes::Bytes {
        let mut data = vec![0u8; 28 + payload.len()];
        data[0] = 0x45;
        let total = data.len() as u16;
        data[2..4].copy_from_slice(&total.to_be_bytes());
        data[8] = 64;
        data[9] = 17;
        data[12..16].copy_from_slice(&[198, 18, 0, 2]);
        data[16..20].copy_from_slice(&destination);
        let sum: u32 = data[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum();
        let sum = (sum & 0xffff) + (sum >> 16);
        data[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        data[20..22].copy_from_slice(&source_port.to_be_bytes());
        data[22..24].copy_from_slice(&port.to_be_bytes());
        data[24..26].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
        data[28..].copy_from_slice(payload);
        bytes::Bytes::from(data)
    }

    fn tcp_packet(
        destination: [u8; 4],
        sequence: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> bytes::Bytes {
        fn checksum(data: &[u8]) -> u16 {
            let (words, tail) = data.as_chunks::<2>();
            let mut sum = words
                .iter()
                .map(|word| u32::from(u16::from_be_bytes(*word)))
                .sum::<u32>();
            if let Some(byte) = tail.first() {
                sum += u32::from(*byte) << 8;
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        }
        let length = 40 + payload.len();
        let mut data = vec![0; length];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        data[8..10].copy_from_slice(&[64, 6]);
        data[12..16].copy_from_slice(&[198, 18, 0, 2]);
        data[16..20].copy_from_slice(&destination);
        let header_checksum = checksum(&data[..20]);
        data[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        data[20..22].copy_from_slice(&45084u16.to_be_bytes());
        data[22..24].copy_from_slice(&0x3456u16.to_be_bytes());
        data[24..28].copy_from_slice(&sequence.to_be_bytes());
        data[28..32].copy_from_slice(&ack.to_be_bytes());
        data[32..36].copy_from_slice(&[0x50, flags, 0xff, 0xff]);
        data[40..].copy_from_slice(payload);
        let mut pseudo = data[12..20].to_vec();
        pseudo.extend([0, 6]);
        pseudo.extend(((length - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&data[20..]);
        data[36..38].copy_from_slice(&checksum(&pseudo).to_be_bytes());
        bytes::Bytes::from(data)
    }

    #[tokio::test]
    async fn tun_recovers_a_fake_domain_and_routes_tcp_and_xudp_to_the_live_vless_peer() {
        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id = uuid::Uuid::new_v4();
        let port = endpoint.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = endpoint.accept().await.unwrap();
            let mut request = [0; 19];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request[0], 0);
            assert_eq!(&request[1..17], id.as_bytes());
            assert_eq!(&request[17..], &[0, 3]);
            assert_eq!(socket.read_u16().await.unwrap(), 30);
            let mut metadata = [0; 30];
            socket.read_exact(&mut metadata).await.unwrap();
            assert_eq!(&metadata[..9], &[0, 0, 1, 1, 2, 0x34, 0x56, 2, 13]);
            assert_eq!(&metadata[9..22], b"route.example");
            let size = socket.read_u16().await.unwrap();
            let mut payload = vec![0; usize::from(size)];
            socket.read_exact(&mut payload).await.unwrap();
            socket.write_all(&[0, 0, 0, 4, 0, 0, 2, 1]).await.unwrap();
            socket.write_u16(size).await.unwrap();
            socket.write_all(&payload).await.unwrap();
            drop(socket);

            let (mut socket, _) = endpoint.accept().await.unwrap();
            let mut header = [0; 36];
            socket.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[1..17], id.as_bytes());
            assert_eq!(&header[17..23], &[0, 1, 0x34, 0x56, 2, 13]);
            assert_eq!(&header[23..], b"route.example");
            let mut data = [0; 16];
            socket.read_exact(&mut data).await.unwrap();
            socket.write_all(&[0, 0]).await.unwrap();
            socket.write_all(&data).await.unwrap();
        });
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path().join("profile.yaml");
        std::fs::write(
            &profile,
            format!(
                r#"
proxies:
  - {{name: local, type: vless, server: 127.0.0.1, port: {port}, uuid: {id}, udp: true}}
proxy-groups: [{{name: group, type: select, proxies: [local]}}]
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:9']
rules: ['DOMAIN,route.example,group', 'MATCH,REJECT']
"#
            ),
        )
        .unwrap();
        let options = tun_policy::TunPolicyConfig {
            profile,
            profiles: Default::default(),
            selections: None,
            provider_cache: None,
            mrs: Default::default(),
            import_dns: true,
            subscription_source: None,
            refresh_seconds: None,
            gaming_apps: vec![],
            services: Default::default(),
        };
        let mut config = xray_config::parse_xray_json(
            r#"{
            "inbounds":[{"protocol":"tun","tag":"tun"}],
            "outbounds":[{"protocol":"blackhole","tag":"default"}] }"#,
        )
        .unwrap()
        .config;
        let (live, _) = tun_policy::prepare(&options, "default", &mut config, None)
            .await
            .unwrap();
        let mut core = Core::new(config).unwrap();
        core.set_tun_router(Arc::new(tun_policy::TunPolicy::new(live)))
            .unwrap();
        core.start().await.unwrap();
        let query = b"\x05\x0f\x01\0\0\x01\0\0\0\0\0\0\x05route\x07example\0\0\x01\0\x01";
        let tun = core.tun();
        tun.push_inbound(udp_packet([192, 0, 2, 53], 45081, 53, query))
            .await
            .unwrap();
        let answer = timeout(Duration::from_secs(4), tun.poll_outbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&answer[28..30], &[5, 15]);
        let fake: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
        assert_eq!(&fake[..2], &[198, 18]);
        let mut unknown = fake;
        unknown[2] ^= 1;
        tun.push_inbound(udp_packet(unknown, 45083, 0x3456, b"reject"))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(250), tun.poll_outbound())
                .await
                .is_err()
        );
        tun.push_inbound(udp_packet(fake, 45082, 0x3456, b"packet via VLESS"))
            .await
            .unwrap();
        let answer = timeout(Duration::from_secs(4), tun.poll_outbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&answer[12..16], &fake);
        assert_eq!(&answer[28..], b"packet via VLESS");
        tun.push_inbound(tcp_packet(fake, 100, 0, 2, &[]))
            .await
            .unwrap();
        let syn_ack = timeout(Duration::from_secs(4), tun.poll_outbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(syn_ack[33] & 0x12, 0x12);
        let seq = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
        tun.push_inbound(tcp_packet(
            fake,
            101,
            seq.wrapping_add(1),
            0x18,
            b"stream via VLESS",
        ))
        .await
        .unwrap();
        let reply = timeout(Duration::from_secs(4), async {
            loop {
                let packet = tun.poll_outbound().await.unwrap();
                if packet.ends_with(b"stream via VLESS") {
                    break packet;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(&reply[12..16], &fake);
        peer.await.unwrap();
        core.stop().await.unwrap();
    }
}
