//! The transport configuration and the Windows packet device have separate lifetimes.

use std::{
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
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

pub(crate) mod awg;
pub use awg::awg_routes;
mod control;
mod failover;
mod filters;
pub mod journal;
mod offload;
pub mod owners;
pub mod pmtu;
mod subscription_refresh;
pub use subscription_refresh::{normalize_profile, standalone_vless};
mod tun_policy;
mod uplink;
mod wintun;

use self::wintun::{PacketBridge, PersistentAdapter};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectStage {
    Idle = 0,
    RollbackCleanup = 1,
    AdapterOpen = 2,
    JournalRecover = 3,
    EgressSetup = 4,
    AwgConnect = 5,
    PolicyPrepare = 6,
    CoreInit = 7,
    CoreStart = 8,
    CandidateSwitch = 9,
    BridgeStart = 10,
    AppGuardInstall = 11,
    JournalApply = 12,
    Connected = 13,
    Disconnect = 14,
}

static CONNECT_STAGE: AtomicU8 = AtomicU8::new(ConnectStage::Idle as u8);

fn set_connect_stage(stage: ConnectStage) {
    CONNECT_STAGE.store(stage as u8, Ordering::Release);
}

/// Returns the current network lifecycle connect/disconnect stage breadcrumb.
pub fn current_connect_stage() -> &'static str {
    match CONNECT_STAGE.load(Ordering::Acquire) {
        1 => "rollback_cleanup",
        2 => "adapter_open",
        3 => "journal_recover",
        4 => "egress_setup",
        5 => "awg_connect",
        6 => "policy_prepare",
        7 => "core_init",
        8 => "core_start",
        9 => "candidate_switch",
        10 => "bridge_start",
        11 => "app_guard_install",
        12 => "journal_apply",
        13 => "connected",
        14 => "disconnect",
        _ => "idle",
    }
}

const MAX_SERVICE_LOG_BYTES: u64 = 256 * 1024;

pub(crate) fn redact_log_text(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if [
        "proxies:",
        "proxy-groups:",
        "nameserver",
        "privatekey",
        "[interface]",
        "[peer]",
        "\"inbounds\"",
        "\"outbounds\"",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return "[redacted config]".to_owned();
    }
    let mut out = String::with_capacity(raw.len().min(320));
    for token in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        let lower_tok = token.to_ascii_lowercase();
        if lower_tok.contains("://") {
            out.push_str("[REDACTED_URL]");
        } else if lower_tok.contains("token=")
            || lower_tok.contains("uuid=")
            || lower_tok.contains("password=")
            || lower_tok.contains("secret=")
            || lower_tok.contains("key=")
        {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(token);
        }
        if out.len() >= 512 {
            out.push_str("...");
            break;
        }
    }
    out
}

pub(crate) fn write_service_log(stage: &str, detail: &str) {
    let Some(program_data) = std::env::var_os("ProgramData") else {
        return;
    };
    let dir = PathBuf::from(program_data).join("Yokaze");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("service.log");
    let truncate = std::fs::metadata(&path)
        .map(|meta| meta.len() >= MAX_SERVICE_LOG_BYTES)
        .unwrap_or(false);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();
    let msg = redact_log_text(detail);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(!truncate)
        .truncate(truncate)
        .open(&path)
    {
        use std::io::Write;
        let _ = writeln!(file, "ts={ts} pid={pid} stage={stage} {msg}");
    }
}

#[inline(never)]
fn log_connect_error(stage: &str, event: &str, code: Option<&'static str>, err: &io::Error) {
    let kind = err.kind();
    let os = err.raw_os_error();
    match code {
        Some(code) => write_service_log(
            stage,
            &format!("{event} code={code} kind={kind:?} os={os:?} err={err}"),
        ),
        None => write_service_log(stage, &format!("{event} kind={kind:?} os={os:?} err={err}")),
    }
}

struct ConnectStageGuard {
    reset_to: ConnectStage,
    armed: bool,
}

impl ConnectStageGuard {
    fn new(reset_to: ConnectStage) -> Self {
        Self {
            reset_to,
            armed: true,
        }
    }

    fn finish(mut self, stage: ConnectStage) {
        set_connect_stage(stage);
        self.armed = false;
    }
}

impl Drop for ConnectStageGuard {
    fn drop(&mut self) {
        if self.armed {
            set_connect_stage(self.reset_to);
        }
    }
}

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
    #[serde(default)]
    pub tun_backend: Option<Backend>,
    #[serde(default)]
    pub tun_core_profile: Option<PathBuf>,
    #[serde(default)]
    pub proxy_core_profile: Option<PathBuf>,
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

const RECOVERY_REQUIRED: &str = "wintun_lease_recovery_required";
const RECOVERY_ADAPTER_MISSING: &str = "wintun_lease_adapter_missing";
const OFFLOAD_PRUNE_INTERVAL: Duration = Duration::from_secs(60);
const OFFLOAD_IDLE_TTL: Duration = Duration::from_secs(900);
const FAKE_IP_STORE_MAX_BYTES: usize = 256 * 1024;
const FAKE_IP_STORE_MAX_ENTRIES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub(super) struct PersistedFakeIpEntry {
    #[serde(rename = "d", alias = "domain")]
    pub domain: String,
    #[serde(rename = "i", alias = "ip")]
    pub ip: std::net::Ipv4Addr,
    #[serde(rename = "e", alias = "expires_unix_secs")]
    pub expires_unix_secs: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedFakeIpSnapshot {
    entries: Vec<PersistedFakeIpEntry>,
}

#[allow(dead_code)]
pub(super) fn fake_ip_path(settings: &Path) -> PathBuf {
    let mut name = settings.as_os_str().to_owned();
    name.push(".fake-ip-v1.json");
    PathBuf::from(name)
}

#[allow(dead_code)]
pub(super) fn save_fake_ip_entries(
    settings: &Path,
    entries: &[PersistedFakeIpEntry],
) -> io::Result<()> {
    let bounded = &entries[..entries.len().min(FAKE_IP_STORE_MAX_ENTRIES)];
    let mut snapshot = PersistedFakeIpSnapshot {
        entries: bounded.to_vec(),
    };
    let mut bytes = serde_json::to_vec(&snapshot)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    while bytes.len() > FAKE_IP_STORE_MAX_BYTES && !snapshot.entries.is_empty() {
        let target = ((snapshot.entries.len() as u64 * FAKE_IP_STORE_MAX_BYTES as u64)
            / bytes.len() as u64) as usize;
        let next_len = target.min(snapshot.entries.len() - 1);
        snapshot.entries.truncate(next_len);
        bytes = serde_json::to_vec(&snapshot)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    }
    let path = fake_ip_path(settings);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    crate::providers::write_atomic(&path, &bytes)
}

#[allow(dead_code)]
pub(super) fn load_fake_ip_entries(
    settings: &Path,
    now_unix_secs: u64,
) -> Vec<PersistedFakeIpEntry> {
    let path = fake_ip_path(settings);
    let Ok(file) = File::open(&path) else {
        return Vec::new();
    };
    let mut raw = Vec::new();
    if file
        .take(FAKE_IP_STORE_MAX_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .is_err()
        || raw.len() > FAKE_IP_STORE_MAX_BYTES
    {
        return Vec::new();
    }
    let Ok(snapshot) = serde_json::from_slice::<PersistedFakeIpSnapshot>(&raw) else {
        return Vec::new();
    };
    snapshot
        .entries
        .into_iter()
        .filter(|entry| {
            !entry.domain.is_empty()
                && entry.domain.len() <= 253
                && entry.expires_unix_secs > now_unix_secs
        })
        .take(FAKE_IP_STORE_MAX_ENTRIES)
        .collect()
}

fn recovery_read_only(command: &Control) -> bool {
    matches!(
        command,
        Control::Profiles
            | Control::Diagnostics
            | Control::Connections { .. }
            | Control::Groups { .. }
    )
}

fn configured_wintun_lease(backend: &Backend) -> Option<&journal::Configuration> {
    match backend {
        Backend::Wintun {
            routes: Some(routes),
            ..
        } => Some(routes),
        _ => None,
    }
}

/// A dormant TUN profile can own the last lease even if the saved mode is proxy.
fn active_wintun_lease<'a>(
    backends: impl IntoIterator<Item = &'a Backend>,
) -> io::Result<Option<&'a journal::Configuration>> {
    let mut found = None;
    for routes in backends.into_iter().filter_map(configured_wintun_lease) {
        if !routes.journal.try_exists()? {
            continue;
        }
        if found.is_some_and(|previous| previous != routes) {
            return Err(io::Error::other(
                "multiple or conflicting Wintun lease configurations",
            ));
        }
        found = Some(routes);
    }
    Ok(found)
}

fn restore_startup_lease(routes: &journal::Configuration) -> io::Result<bool> {
    let _lock = wintun::acquire_management_lock()?;
    let Some(luid) = journal::validated_recovery_luid(routes)? else {
        return Ok(true);
    };
    if wintun::exact_recovery_luid(&routes.journal, luid)?.is_none() {
        return Ok(false);
    }
    journal::recover(routes, Some(luid))?;
    Ok(true)
}

pub struct NetworkLifecycle {
    config: NetworkConfig,
    original_backend: Backend,
    profile: Option<CoreConfig>,
    proxy_profile: Option<CoreConfig>,
    tun_profile: Option<CoreConfig>,
    tun_backend: Option<Backend>,
    awg: Option<Arc<awg::Traffic>>,
    adapter: Option<PersistentAdapter>,
    physical: Option<Arc<uplink::PhysicalEgress>>,
    dialer: Option<Arc<xray_transport::TransportDialer>>,
    active: Option<Core>,
    bridge: Option<PacketBridge>,
    routes: Option<journal::RouteLease>,
    guard: Option<filters::AppGuard>,
    full_tun_guard: Option<filters::FullTunLeakGuard>,
    #[cfg(feature = "experimental-persistent-guard")]
    persistent_guard: Option<filters::persistent::PersistentGuard>,
    live: Option<Arc<crate::policy::LivePolicy>>,
    tun_policy: Option<Arc<tun_policy::TunPolicy>>,
    kernel_offload: Option<Arc<offload::KernelOffloadManager>>,
    pmtu: pmtu::PmtuProber,
    effective_pmtu: Option<u32>,
    flow_meta: Arc<tun_policy::FlowMetaStore>,
    maintenance: JoinSet<()>,
    probes: JoinSet<()>,
    failover: failover::FailoverTracker,
    failover_probe: JoinSet<failover::FailoverProbeOutcome>,
    failover_switches: u64,
    primary_checks: JoinSet<vpn_ipc::PrimaryCheck>,
    primary_result: Option<(String, vpn_ipc::PrimaryCheck)>,
    selected: Option<String>,
    selected_profile: String,
    session: u64,
    awg_desired: Option<vpn_ipc::AwgExperiments>,
    awg_applied: vpn_ipc::AwgExperiments,
    connected_since: Option<std::time::Instant>,
    gaming: Arc<std::sync::atomic::AtomicBool>,
    route_mode: Arc<std::sync::atomic::AtomicU8>,
    domain_rules: Arc<std::sync::RwLock<Vec<vpn_ipc::DomainRule>>>,
    app_rules: Arc<std::sync::RwLock<Vec<vpn_ipc::AppRule>>>,
    auto_connect: bool,
    refresh: JoinSet<Option<bool>>,
    refresh_state: &'static str,
    refresh_pending: bool,
    last_refresh: Option<u64>,
    last_error: Option<&'static str>,
    startup_recovery_error: Option<&'static str>,
    events: std::collections::VecDeque<vpn_ipc::DiagnosticEvent>,
    rollback_pending: bool,
    pub counts: TransitionCounts,
}

impl NetworkLifecycle {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        Self::new(read_json(path, 64 * 1024)?)
    }

    pub fn new(mut config: NetworkConfig) -> io::Result<Self> {
        let mut profile = if let Some(path) = &config.core_profile {
            if config.awg_profile.is_some() {
                return Err(io::Error::other("choose core_profile or awg_profile"));
            }
            Some(parse_core_profile(path, &config.backend)?)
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
        validate_wintun_backend(&config.backend, config.awg_profile.as_ref())?;

        let mut proxy_profile = None;
        let mut tun_profile = None;
        let mut tun_backend = None;
        if config.awg_profile.is_none() {
            match &config.backend {
                Backend::SystemProxy => {
                    proxy_profile = profile.clone();
                }
                Backend::Wintun { .. } => {
                    tun_profile = profile.clone();
                    tun_backend = Some(config.backend.clone());
                }
            }
        }
        if let Some(path) = &config.proxy_core_profile {
            if config.awg_profile.is_some() {
                return Err(io::Error::other(
                    "AWG cannot be combined with proxy_core_profile",
                ));
            }
            proxy_profile = Some(parse_core_profile(path, &Backend::SystemProxy)?);
        }
        match (&config.tun_backend, &config.tun_core_profile) {
            (Some(backend), Some(path)) => {
                if config.awg_profile.is_some() {
                    return Err(io::Error::other("AWG cannot be combined with tun_backend"));
                }
                if !matches!(backend, Backend::Wintun { .. }) {
                    return Err(io::Error::other("tun_backend must be Wintun"));
                }
                validate_wintun_backend(backend, None)?;
                if config.remnawave.is_some()
                    && !matches!(
                        backend,
                        Backend::Wintun {
                            uplink_index: Some(_),
                            ..
                        }
                    )
                {
                    return Err(io::Error::other(
                        "the Remnawave TUN profile requires a Wintun uplink",
                    ));
                }
                tun_profile = Some(parse_core_profile(path, backend)?);
                tun_backend = Some(backend.clone());
            }
            (None, None) => {}
            _ => {
                return Err(io::Error::other(
                    "tun_backend and tun_core_profile must be configured together",
                ));
            }
        }

        let original_backend = config.backend.clone();
        let settings: control::Settings = match config.settings.as_ref() {
            Some(path) if !path.is_absolute() => {
                return Err(io::Error::other("settings must be an absolute path"));
            }
            Some(path) if path.try_exists()? => read_json(path, 64 * 1024)?,
            _ => Default::default(),
        };
        if config.awg_profile.is_none()
            && let Some(requested) = settings.mode
        {
            match requested {
                vpn_ipc::BackendMode::SystemProxy => {
                    if let Some(staged) = proxy_profile.clone() {
                        config.backend = Backend::SystemProxy;
                        profile = Some(staged);
                    }
                }
                vpn_ipc::BackendMode::FullTun => {
                    if let (Some(backend), Some(staged)) =
                        (tun_backend.clone(), tun_profile.clone())
                    {
                        config.backend = backend;
                        profile = Some(staged);
                    }
                }
            }
        }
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
        let initial_domain_rules = settings.domain_rules.unwrap_or_else(|| {
            config
                .remnawave
                .as_ref()
                .map(|p| p.domain_rules.clone())
                .unwrap_or_default()
        });
        if !valid_domain_rules(&initial_domain_rules) {
            return Err(io::Error::other("invalid Remnawave domain rules"));
        }
        let initial_app_rules = settings.app_rules.unwrap_or_else(|| {
            config
                .remnawave
                .as_ref()
                .map(|p| p.app_rules.clone())
                .unwrap_or_default()
        });
        if !valid_app_rules(&initial_app_rules) {
            return Err(io::Error::other("invalid Remnawave app rules"));
        }
        Ok(Self {
            refresh_state: if source.is_some() { "idle" } else { "disabled" },
            refresh_pending: false,
            last_refresh: None,
            last_error: None,
            startup_recovery_error: None,
            events: Default::default(),
            refresh: JoinSet::new(),
            auto_connect: settings.auto_connect,
            gaming: Arc::new(settings.gaming.into()),
            route_mode: Arc::new(route_mode_to_u8(settings.route_mode).into()),
            domain_rules: Arc::new(std::sync::RwLock::new(initial_domain_rules)),
            app_rules: Arc::new(std::sync::RwLock::new(initial_app_rules)),
            session: 0,
            awg_desired: control::read_awg_settings(config.settings.as_deref()),
            awg_applied: Default::default(),
            connected_since: None,
            config,
            original_backend,
            profile,
            proxy_profile,
            tun_profile,
            tun_backend,
            awg: None,
            adapter: None,
            physical: None,
            dialer: None,
            active: None,
            bridge: None,
            routes: None,
            guard: None,
            full_tun_guard: None,
            #[cfg(feature = "experimental-persistent-guard")]
            persistent_guard: None,
            live: None,
            tun_policy: None,
            kernel_offload: None,
            pmtu: pmtu::PmtuProber::new(
                None,
                pmtu::VLESS_OVERHEAD,
                None,
                std::time::Instant::now(),
            ),
            effective_pmtu: None,
            flow_meta: Arc::default(),
            maintenance: JoinSet::new(),
            probes: JoinSet::new(),
            failover: failover::FailoverTracker::new(),
            failover_probe: JoinSet::new(),
            failover_switches: 0,
            primary_checks: JoinSet::new(),
            primary_result: None,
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
        let existing_luid = wintun::existing_luid(routes.as_ref().map(|r| r.journal.as_path()))?
            .unwrap_or_default();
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

    pub fn can_switch_mode(&self) -> bool {
        self.startup_recovery_error.is_none()
            && self.config.awg_profile.is_none()
            && self.proxy_profile.is_some()
            && self.tun_profile.is_some()
            && self.tun_backend.is_some()
    }

    pub fn route_mode(&self) -> vpn_ipc::RouteMode {
        route_mode_from_u8(self.route_mode.load(std::sync::atomic::Ordering::Acquire))
    }

    pub fn backend_mode(&self) -> vpn_ipc::BackendMode {
        if self.uses_wintun() {
            vpn_ipc::BackendMode::FullTun
        } else {
            vpn_ipc::BackendMode::SystemProxy
        }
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
        .map(|outcome| outcome.preview)
    }

    fn connected(&self) -> bool {
        self.active.is_some() || self.awg.is_some()
    }

    pub async fn connect(&mut self, candidate: Option<&str>) -> io::Result<()> {
        let reset_to = if self.connected() {
            ConnectStage::Connected
        } else {
            ConnectStage::Idle
        };
        let stage_guard = ConnectStageGuard::new(reset_to);
        // Keep this large future out of the service event loop and IPC command frames.
        let result = Box::pin(self.connect_inner(candidate)).await;
        match &result {
            Ok(()) => {
                self.last_error = None;
                stage_guard.finish(ConnectStage::Connected);
            }
            Err(err) => {
                let stage = current_connect_stage();
                let code = classify_connect_error(err);
                log_connect_error(stage, "connect_failed", Some(code), err);
                self.last_error = Some(code);
            }
        }
        result
    }

    #[inline(never)]
    fn fake_ip_cache_target(&self) -> Option<(PathBuf, Option<bool>)> {
        let policy = self.config.remnawave.as_ref()?;
        let profile = if self.selected_profile == "default" {
            &policy.profile
        } else {
            policy.profiles.get(&self.selected_profile)?
        };
        if !profile.is_absolute() {
            return None;
        }
        let scope = vpn_subscription::secrets::read(profile, 1024 * 1024)
            .ok()
            .and_then(|(_, scope)| scope);
        let suffix = if self.selected_profile == "default" {
            "fake-ip.cache".to_owned()
        } else {
            format!("fake-ip-{}.cache", self.selected_profile)
        };
        Some((profile.with_file_name(suffix), scope))
    }

    /// Returns the effective PMTU clamp for `Core`'s local TUN stack.
    ///
    /// Local TCP-terminating transports (VLESS/XHTTP/Trojan) terminate TCP inside
    /// `smoltcp` and open fresh OS sockets with native Windows PMTU, so keeping
    /// local Wintun at jumbo MTU 9000 (`0` = no clamp) cuts local packet count
    /// and CPU by ~6x. Encapsulating IP tunnels (AWG/WireGuard) clamp MSS to the
    /// DPLPMTUD effective MTU to prevent outer UDP fragmentation and PMTU blackholes.
    fn effective_tun_pmtu_for_core(&self, live: Option<&crate::policy::LivePolicy>) -> u16 {
        let uses_encapsulating_tunnel = self.config.awg_profile.is_some()
            || live.is_some_and(|p| {
                p.primary_node(false)
                    .is_some_and(|node| p.awg_outbounds().contains_key(&node))
            });
        if uses_encapsulating_tunnel {
            self.pmtu.current_mtu()
        } else {
            0
        }
    }

    fn active_effective_pmtu(&self, core_pmtu: u16) -> Option<u32> {
        if !self.uses_wintun() {
            return None;
        }
        Some(if core_pmtu == 0 {
            9000
        } else {
            u32::from(core_pmtu)
        })
    }

    fn refresh_active_core_pmtu(&mut self) {
        if let Some(core) = self.active.as_ref() {
            let core_pmtu = self.effective_tun_pmtu_for_core(self.live.as_deref());
            core.set_effective_pmtu(core_pmtu);
            self.effective_pmtu = self.active_effective_pmtu(core_pmtu);
        }
    }

    #[inline(never)]
    fn restore_fake_ip_cache(&self, core: &Core) {
        let Some((path, _)) = self.fake_ip_cache_target() else {
            return;
        };
        let Ok((bytes, _)) = vpn_subscription::secrets::read(&path, 512 * 1024) else {
            return;
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Ok(snapshot) = serde_json::from_slice::<PersistedFakeIpSnapshot>(&bytes) {
            let entries: Vec<xray_core_rs::FakeIpSnapshotEntry> = snapshot
                .entries
                .into_iter()
                .filter_map(|entry| {
                    let remaining = entry.expires_unix_secs.checked_sub(now_unix)?;
                    (remaining > 0).then_some(xray_core_rs::FakeIpSnapshotEntry {
                        domain: entry.domain,
                        ip: entry.ip,
                        remaining_ttl_secs: remaining,
                    })
                })
                .take(FAKE_IP_STORE_MAX_ENTRIES)
                .collect();
            if !entries.is_empty() {
                let _ = core.import_fake_ip_snapshot(&entries);
            }
            return;
        }
        let Ok(entries) = serde_json::from_slice::<Vec<(String, std::net::IpAddr)>>(&bytes) else {
            return;
        };
        if !entries.is_empty() {
            core.import_fake_ip_cache(&entries);
        }
    }

    #[inline(never)]
    fn persist_fake_ip_cache(&self, core: &Core) {
        let Some((path, scope)) = self.fake_ip_cache_target() else {
            return;
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let snapshot_entries: Vec<PersistedFakeIpEntry> = core
            .export_fake_ip_snapshot()
            .into_iter()
            .take(FAKE_IP_STORE_MAX_ENTRIES)
            .map(|entry| PersistedFakeIpEntry {
                domain: entry.domain,
                ip: entry.ip,
                expires_unix_secs: now_unix.saturating_add(entry.remaining_ttl_secs),
            })
            .collect();
        let raw = if !snapshot_entries.is_empty() {
            let snapshot = PersistedFakeIpSnapshot {
                entries: snapshot_entries,
            };
            let Ok(encoded) = serde_json::to_vec(&snapshot) else {
                return;
            };
            encoded
        } else {
            let mut entries = core.export_fake_ip_cache();
            if entries.is_empty() {
                return;
            }
            entries.truncate(FAKE_IP_STORE_MAX_ENTRIES);
            let Ok(encoded) = serde_json::to_vec(&entries) else {
                return;
            };
            encoded
        };
        let payload = match scope {
            Some(machine) => match vpn_subscription::secrets::protect(&raw, machine) {
                Ok(encrypted) => encrypted,
                Err(_) => return,
            },
            // Never store domain history unencrypted when profile protection scope is absent
            // unless running in an explicit local/test directory with a plaintext profile.
            None => raw,
        };
        let _ = crate::providers::write_atomic(&path, &payload);
    }

    #[inline(never)]
    fn prepare_wintun_egress(&mut self) -> io::Result<Option<Arc<dyn SocketProtector>>> {
        let Backend::Wintun {
            dll,
            routes,
            uplink_index,
            uplink_candidates,
            ..
        } = &self.config.backend
        else {
            return Ok(None);
        };
        set_connect_stage(ConnectStage::AdapterOpen);
        let luid = match &self.adapter {
            Some(adapter) => adapter.luid(),
            None => {
                let adapter = PersistentAdapter::open_or_create(
                    dll,
                    routes.as_ref().map(|config| config.journal.as_path()),
                )?;
                let luid = adapter.luid();
                self.adapter = Some(adapter);
                luid
            }
        };
        if let Some(config) = routes {
            set_connect_stage(ConnectStage::JournalRecover);
            journal::recover(config, Some(luid))?;
        }
        let Some(index) = uplink_index else {
            return Ok(None);
        };
        set_connect_stage(ConnectStage::EgressSetup);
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
        Ok(self
            .physical
            .clone()
            .map(|uplink| uplink as Arc<dyn SocketProtector>))
    }

    fn wants_physical_wan_block(&self) -> bool {
        self.kernel_offload.is_none() || self.route_mode() == vpn_ipc::RouteMode::Global
    }

    fn refresh_full_tun_guard(&mut self) -> io::Result<()> {
        let is_full_routing = matches!(
            &self.config.backend,
            Backend::Wintun {
                routes: Some(config),
                ..
            } if config.full_tun || config.full_ipv4
        );
        if !is_full_routing {
            self.full_tun_guard = None;
            return Ok(());
        }
        let Some(luid) = self.adapter_luid() else {
            return Ok(());
        };
        let block_wan = self.wants_physical_wan_block();
        if self
            .full_tun_guard
            .as_ref()
            .is_some_and(|guard| guard.blocks_physical_wan() == block_wan)
        {
            return Ok(());
        }
        // Release the prior dynamic BFE session before opening a replacement so the
        // sublayer GUID never collides.
        self.full_tun_guard = None;
        self.full_tun_guard = Some(filters::FullTunLeakGuard::install(luid, block_wan)?);
        write_service_log(
            "attach_wintun",
            &format!("full_tun_guard_ok luid={luid} block_wan={block_wan}"),
        );
        Ok(())
    }

    #[inline(never)]
    fn subnet_broadcasts(&self) -> Vec<std::net::Ipv4Addr> {
        match &self.config.backend {
            Backend::Wintun {
                routes: Some(config),
                ..
            } => config
                .addresses
                .iter()
                .filter_map(|s| s.parse::<ipnet::Ipv4Net>().ok())
                .filter(|net| net.prefix_len() <= 30)
                .map(|net| net.broadcast())
                .collect(),
            _ => Vec::new(),
        }
    }

    fn attach_wintun(
        &mut self,
        endpoint: wintun::Endpoint,
        awg_mtu: Option<u16>,
        dns_observer: Option<Arc<tun_policy::TunPolicy>>,
    ) -> io::Result<()> {
        if !self.uses_wintun() {
            return Ok(());
        }
        let Some(adapter) = &self.adapter else {
            return Ok(());
        };
        set_connect_stage(ConnectStage::BridgeStart);
        let luid = adapter.luid();
        let uplink_mtu = self.physical.as_ref().and_then(|phys| phys.current_mtu());
        let (pmtu_overhead, pmtu_configured, tun_mtu) = match &endpoint {
            wintun::Endpoint::Core(ep) => {
                (pmtu::VLESS_OVERHEAD, None, u16::try_from(ep.mtu()).ok())
            }
            wintun::Endpoint::Awg(_) => {
                let effective_awg =
                    pmtu::effective_tunnel_mtu(uplink_mtu, pmtu::WIREGUARD_OVERHEAD, awg_mtu);
                (pmtu::WIREGUARD_OVERHEAD, awg_mtu, Some(effective_awg))
            }
        };
        self.pmtu = pmtu::PmtuProber::new(
            uplink_mtu,
            pmtu_overhead,
            pmtu_configured,
            std::time::Instant::now(),
        );
        let pmtu_effective = pmtu::effective_tunnel_mtu(uplink_mtu, pmtu_overhead, pmtu_configured);
        write_service_log(
            "pmtu",
            &format!(
                "pmtu_effective uplink_mtu={uplink_mtu:?} overhead={pmtu_overhead} effective={pmtu_effective} ceiling={} state={:?}",
                self.pmtu.ceiling(),
                self.pmtu.state(),
            ),
        );
        let subnet_broadcasts = self.subnet_broadcasts();
        self.bridge = Some(PacketBridge::start(
            adapter,
            endpoint,
            subnet_broadcasts,
            dns_observer,
        )?);
        write_service_log("attach_wintun", &format!("bridge_started luid={luid}"));
        let mut install_full_guard = false;
        if let Backend::Wintun {
            routes,
            guard_apps,
            persistent_guard_lab,
            ..
        } = &self.config.backend
        {
            if !persistent_guard_lab {
                set_connect_stage(ConnectStage::AppGuardInstall);
                self.guard = filters::AppGuard::install(luid, guard_apps)?;
                write_service_log(
                    "attach_wintun",
                    &format!(
                        "app_guard_ok apps={} active={}",
                        guard_apps.len(),
                        self.guard.is_some()
                    ),
                );
            }
            #[cfg(feature = "experimental-persistent-guard")]
            if *persistent_guard_lab {
                set_connect_stage(ConnectStage::AppGuardInstall);
                let guard =
                    self.persistent_guard
                        .insert(filters::persistent::PersistentGuard::install(
                            luid, guard_apps,
                        )?);
                if !guard.ready() {
                    return Err(io::Error::other(
                        "persistent guard temporary permit could not be installed",
                    ));
                }
                write_service_log(
                    "attach_wintun",
                    &format!("persistent_guard_ok apps={}", guard_apps.len()),
                );
            }
            install_full_guard = routes
                .as_ref()
                .is_some_and(|config| config.full_tun || config.full_ipv4);
        }
        if install_full_guard {
            set_connect_stage(ConnectStage::AppGuardInstall);
            self.refresh_full_tun_guard()?;
        }
        if let Backend::Wintun {
            routes: Some(config),
            ..
        } = &self.config.backend
        {
            set_connect_stage(ConnectStage::JournalApply);
            write_service_log(
                "attach_wintun",
                &format!(
                    "journal_begin luid={luid} full_tun={} full_ipv4={} addrs={} dns={}",
                    config.full_tun,
                    config.full_ipv4,
                    config.addresses.len(),
                    config.dns_ipv4.len()
                ),
            );
            let lease = self.routes.insert(journal::RouteLease::new(config, luid)?);
            if let Some(mtu) = tun_mtu {
                lease.install_mtu(config, mtu)?;
                write_service_log("attach_wintun", &format!("mtu_installed mtu={mtu}"));
            }
            lease.install(config)?;
            write_service_log("attach_wintun", &format!("journal_installed luid={luid}"));
            flush_windows_dns_cache();
        }
        Ok(())
    }

    async fn connect_inner(&mut self, candidate: Option<&str>) -> io::Result<()> {
        if let Some(reason) = self.startup_recovery_error {
            return Err(io::Error::other(reason));
        }
        if self.rollback_pending {
            set_connect_stage(ConnectStage::RollbackCleanup);
            self.disconnect().await?;
        }
        if self.connected() {
            return Ok(());
        }
        self.flow_meta.clear();
        let protection = self.prepare_wintun_egress()?;
        let mut awg_mtu = None;
        let (live, providers, active_policy, endpoint, session_pmtu) = if let Some(path) =
            &self.config.awg_profile
        {
            if candidate.is_some() {
                return Err(io::Error::other("standalone AWG has no selector"));
            }
            let Backend::Wintun {
                routes: Some(routes),
                ..
            } = &self.config.backend
            else {
                return Err(io::Error::other("standalone AWG requires Wintun routes"));
            };
            let protector = protection
                .as_deref()
                .ok_or_else(|| io::Error::other("standalone AWG requires a physical uplink"))?;
            set_connect_stage(ConnectStage::AwgConnect);
            let peer = tokio::time::timeout(
                Duration::from_secs(12),
                awg::Peer::connect(vpn_subscription::awg::load(path)?, routes, protector),
            )
            .await
            .map_err(|_| io::Error::other("AWG handshake deadline"))??;
            awg_mtu = Some(peer.mtu);
            let session_pmtu = Some(u32::from(peer.mtu));
            self.awg = Some(peer.traffic.clone());
            (
                None,
                None,
                None,
                wintun::Endpoint::Awg(Box::new(peer)),
                session_pmtu,
            )
        } else {
            let mut profile = self
                .profile
                .clone()
                .ok_or_else(|| io::Error::other("no core profile configured"))?;
            let (live, providers) = if let Some(policy) = &self.config.remnawave {
                set_connect_stage(ConnectStage::PolicyPrepare);
                let (live, providers) = tun_policy::prepare(
                    policy,
                    &self.selected_profile,
                    &mut profile,
                    protection.clone(),
                    self.awg_desired.unwrap_or_default(),
                )
                .await?;
                (Some(live), providers)
            } else {
                ensure_tun_sniffing(&mut profile);
                (None, None)
            };
            set_connect_stage(ConnectStage::CoreInit);
            let mut core =
                if protection.is_some() || live.as_ref().is_some_and(|p| !p.bootstrap.is_empty()) {
                    let dialer = Arc::new(
                        xray_transport::TransportDialer::system_with_socket_protector(protection)
                            .map_err(core_error)?,
                    );
                    self.dialer = Some(dialer.clone());
                    let bootstrap = live
                        .as_ref()
                        .map(|p| p.bootstrap.as_slice())
                        .unwrap_or_default();
                    let full_tun = matches!(
                        &self.config.backend,
                        Backend::Wintun {
                            routes: Some(lease),
                            ..
                        } if lease.full_tun
                    );
                    let tun_options = if matches!(&self.config.backend, Backend::Wintun { .. }) {
                        xray_core_rs::TunRuntimeOptions {
                            profile: xray_core_rs::TunRuntimeProfile::Throughput,
                            mtu: xray_core_rs::TunMtu::new(9000)
                                .expect("9000 is within TunMtu::MIN..=MAX"),
                            ..Default::default()
                        }
                    } else {
                        Default::default()
                    };
                    if !bootstrap.is_empty() || full_tun {
                        Core::with_bootstrap_servers_and_tun_options(
                            profile,
                            dialer,
                            bootstrap,
                            tun_options,
                        )
                    } else {
                        Core::with_transport_dialer_and_tun_options(profile, dialer, tun_options)
                    }
                    .map_err(core_error)?
                } else {
                    self.dialer = None;
                    Core::new(profile).map_err(core_error)?
                };
            let (full_tun_active, guard_apps_active) = match &self.config.backend {
                Backend::Wintun {
                    routes: Some(lease),
                    guard_apps,
                    ..
                } => (lease.full_tun, !guard_apps.is_empty()),
                Backend::Wintun { guard_apps, .. } => (false, !guard_apps.is_empty()),
                _ => (false, false),
            };
            let offload_mgr = if full_tun_active && !guard_apps_active {
                self.physical.as_ref().map(|phys| {
                    let (v4_gw, v6_gw) = phys.active_gateways();
                    let excluded = live
                        .as_ref()
                        .map(|p| p.server_ips.clone())
                        .unwrap_or_default();
                    let mut excluded_cidrs = Vec::new();
                    if let Some(live) = &live {
                        if let Some(v4_pool) = live.fake_ip_ipv4_pool {
                            excluded_cidrs.push(ipnet::IpNet::V4(v4_pool));
                        }
                        if let Some((v6_net, prefix)) = live.fake_ip_ipv6_pool
                            && let Ok(net) = ipnet::Ipv6Net::new(v6_net, prefix)
                        {
                            excluded_cidrs.push(ipnet::IpNet::V6(net));
                        }
                    }
                    Arc::new(
                        offload::KernelOffloadManager::new(v4_gw, v6_gw, excluded)
                            .with_excluded_cidrs(excluded_cidrs),
                    )
                })
            } else {
                None
            };
            self.kernel_offload = offload_mgr.clone();
            let mut active_policy = None;
            if let (Some(live), Some(policy)) = (&live, &self.config.remnawave) {
                let tun_policy = Arc::new(
                    tun_policy::TunPolicy::new(live.clone())
                        .applications(policy, self.gaming.clone())
                        .domain_rules(self.domain_rules.clone())
                        .app_rules(self.app_rules.clone())
                        .route_mode(self.route_mode.clone())
                        .flow_meta(self.flow_meta.clone())
                        .kernel_offload(offload_mgr)
                        .guard_apps_active(guard_apps_active),
                );
                core.set_tun_router(tun_policy.clone())
                    .map_err(core_error)?;
                for (name, awg) in live.awg_outbounds() {
                    core.register_external_outbound(tun_policy::node_tag(name), awg.clone())
                        .map_err(core_error)?;
                }
                active_policy = Some(tun_policy);
            }
            self.restore_fake_ip_cache(&core);
            let core_pmtu = self.effective_tun_pmtu_for_core(live.as_deref());
            core.set_effective_pmtu(core_pmtu);
            let session_pmtu = self.active_effective_pmtu(core_pmtu);
            set_connect_stage(ConnectStage::CoreStart);
            Box::pin(core.start()).await.map_err(core_error)?;
            if let Some(live) = &live
                && live.has_unresolved_automatic_group()
            {
                live.clone().prime_automatic_groups().await;
            }

            if let Some(candidate) = candidate {
                set_connect_stage(ConnectStage::CandidateSwitch);
                if let Err(error) =
                    Self::check_and_switch(&self.config, &core, live.as_deref(), candidate).await
                {
                    let _ = core.stop().await;
                    return Err(error);
                }
            }

            let endpoint = wintun::Endpoint::Core(core.tun_handle());
            self.active = Some(core);
            (live, providers, active_policy, endpoint, session_pmtu)
        };
        if let Err(error) = self.attach_wintun(endpoint, awg_mtu, active_policy.clone()) {
            let stage = current_connect_stage();
            log_connect_error(stage, "connect_rollback", None, &error);
            self.rollback_pending = true;
            set_connect_stage(ConnectStage::RollbackCleanup);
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
        self.awg_applied = self.awg_desired.unwrap_or_default();
        self.tun_policy = active_policy;
        self.selected = candidate.map(str::to_owned);
        self.session = rand::random();
        self.failover_probe.shutdown().await;
        self.failover.reset_session();
        self.failover_switches = 0;
        self.effective_pmtu = session_pmtu;
        self.connected_since = Some(std::time::Instant::now());
        self.refresh_pending = false;
        self.counts.connects += 1;
        Ok(())
    }

    /// Hot-reloads the Remnawave subscription core and routing policy in place
    /// without tearing down the Wintun adapter, Windows routes, DNS, or WFP filters.
    pub async fn reload_subscription(&mut self) -> io::Result<()> {
        if self.rollback_pending {
            return Err(io::Error::other(
                "network configuration rollback is pending",
            ));
        }
        if !self.connected() {
            self.refresh_pending = false;
            return Ok(());
        }
        if self.config.awg_profile.is_some() {
            return Err(io::Error::other("standalone AWG has no subscription"));
        }
        let policy = self
            .config
            .remnawave
            .clone()
            .ok_or_else(|| io::Error::other("no Remnawave profile configured"))?;
        let mut profile = self
            .profile
            .clone()
            .ok_or_else(|| io::Error::other("no core profile configured"))?;

        let protection: Option<Arc<dyn SocketProtector>> = self
            .physical
            .as_ref()
            .map(|p| Arc::clone(p) as Arc<dyn SocketProtector>);

        // 1. Prepare and validate the new policy + core BEFORE touching the live tunnel.
        let (new_live, new_providers) = tun_policy::prepare(
            &policy,
            &self.selected_profile,
            &mut profile,
            protection.clone(),
            self.awg_applied, // subscription refresh is not a user-requested reconnect
        )
        .await?;

        let (full_tun_active, guard_apps_active) = match &self.config.backend {
            Backend::Wintun {
                routes: Some(lease),
                guard_apps,
                ..
            } => (lease.full_tun, !guard_apps.is_empty()),
            Backend::Wintun { guard_apps, .. } => (false, !guard_apps.is_empty()),
            _ => (false, false),
        };
        let (mut new_core, new_dialer) = if protection.is_some() || !new_live.bootstrap.is_empty() {
            let dialer = Arc::new(
                xray_transport::TransportDialer::system_with_socket_protector(protection)
                    .map_err(core_error)?,
            );
            let tun_options = if self.uses_wintun() {
                xray_core_rs::TunRuntimeOptions {
                    profile: xray_core_rs::TunRuntimeProfile::Throughput,
                    mtu: xray_core_rs::TunMtu::new(9000).expect("9000 is within TunMtu::MIN..=MAX"),
                    ..Default::default()
                }
            } else {
                Default::default()
            };
            let core = if !new_live.bootstrap.is_empty() || full_tun_active {
                Core::with_bootstrap_servers_and_tun_options(
                    profile,
                    dialer.clone(),
                    &new_live.bootstrap,
                    tun_options,
                )
            } else {
                Core::with_transport_dialer_and_tun_options(profile, dialer.clone(), tun_options)
            }
            .map_err(core_error)?;
            (core, Some(dialer))
        } else {
            (Core::new(profile).map_err(core_error)?, None)
        };

        let new_offload = if full_tun_active && !guard_apps_active {
            self.physical.as_ref().map(|phys| {
                let (v4_gw, v6_gw) = phys.active_gateways();
                let mut excluded_cidrs = Vec::new();
                if let Some(v4_pool) = new_live.fake_ip_ipv4_pool {
                    excluded_cidrs.push(ipnet::IpNet::V4(v4_pool));
                }
                if let Some((v6_net, prefix)) = new_live.fake_ip_ipv6_pool
                    && let Ok(net) = ipnet::Ipv6Net::new(v6_net, prefix)
                {
                    excluded_cidrs.push(ipnet::IpNet::V6(net));
                }
                Arc::new(
                    offload::KernelOffloadManager::new(v4_gw, v6_gw, new_live.server_ips.clone())
                        .with_excluded_cidrs(excluded_cidrs),
                )
            })
        } else {
            None
        };

        let new_tun_policy = Arc::new(
            tun_policy::TunPolicy::new(new_live.clone())
                .applications(&policy, self.gaming.clone())
                .domain_rules(self.domain_rules.clone())
                .app_rules(self.app_rules.clone())
                .route_mode(self.route_mode.clone())
                .flow_meta(self.flow_meta.clone())
                .kernel_offload(new_offload.clone())
                .guard_apps_active(guard_apps_active),
        );
        new_core
            .set_tun_router(new_tun_policy.clone())
            .map_err(core_error)?;
        for (name, awg) in new_live.awg_outbounds() {
            new_core
                .register_external_outbound(tun_policy::node_tag(name), awg.clone())
                .map_err(core_error)?;
        }

        // Preserve Fake-IP mappings across the hot swap so active browsers/apps keep resolving.
        if let Some(old_core) = self.active.as_ref() {
            self.persist_fake_ip_cache(old_core);
        }
        self.restore_fake_ip_cache(&new_core);
        let core_pmtu = self.effective_tun_pmtu_for_core(Some(new_live.as_ref()));
        new_core.set_effective_pmtu(core_pmtu);
        let new_effective_pmtu = self.active_effective_pmtu(core_pmtu);

        self.clear_check().await;
        self.failover_probe.shutdown().await;
        self.failover.reset_session();
        self.failover_switches = 0;
        // 2. Swap cleanly over the live Wintun adapter (or SystemProxy port).
        if self.uses_wintun() {
            Box::pin(new_core.start()).await.map_err(core_error)?;
            self.probes.shutdown().await;
            self.maintenance.shutdown().await;

            if let Some(old_bridge) = self.bridge.take() {
                let _ = old_bridge.stop().await;
            }
            let endpoint = wintun::Endpoint::Core(new_core.tun_handle());
            let subnet_broadcasts = self.subnet_broadcasts();
            if let Some(adapter) = &self.adapter {
                match PacketBridge::start(
                    adapter,
                    endpoint,
                    subnet_broadcasts,
                    Some(new_tun_policy.clone()),
                ) {
                    Ok(bridge) => self.bridge = Some(bridge),
                    Err(err) => {
                        let _ = new_core.stop().await;
                        self.rollback_pending = true;
                        let _ = self.disconnect().await;
                        return Err(err);
                    }
                }
            }
            if let Some(mut old_core) = self.active.replace(new_core) {
                let _ = old_core.stop().await;
            }
        } else {
            self.probes.shutdown().await;
            self.maintenance.shutdown().await;
            if let Some(mut old_core) = self.active.take() {
                let _ = old_core.stop().await;
            }
            if let Err(err) = Box::pin(new_core.start()).await.map_err(core_error) {
                self.live = None;
                self.tun_policy = None;
                self.kernel_offload = None;
                self.effective_pmtu = None;
                self.dialer = None;
                self.connected_since = None;
                return Err(err);
            }
            self.active = Some(new_core);
        }

        // 3. Activate new policy state while preserving adapter, routes, DNS, WFP, and uptime.
        self.flow_meta.clear();
        self.kernel_offload = new_offload;
        self.dialer = new_dialer;
        if new_live.has_unresolved_automatic_group() {
            let live_prime = new_live.clone();
            self.probes.spawn(async move {
                live_prime.prime_automatic_groups().await;
            });
        }
        let live_check = new_live.clone();
        self.maintenance.spawn(async move {
            let (_keep_open, stop) = watch::channel(false);
            live_check.check_groups(stop).await;
        });
        if let Some(providers) = new_providers {
            self.maintenance.spawn(async move {
                let (_keep_open, stop) = watch::channel(false);
                providers.run(stop).await;
            });
        }
        self.live = Some(new_live);
        self.tun_policy = Some(new_tun_policy);
        self.effective_pmtu = new_effective_pmtu;
        self.refresh_pending = false;
        self.session = rand::random();
        write_service_log("reload_subscription", "hot_reloaded_in_place");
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
            let (previous_target, affected_groups) =
                match (self.live.as_deref(), self.config.selector.as_deref()) {
                    (Some(live), Some(selector)) => (
                        live.resolve_dns_target(selector),
                        live.dependent_groups(selector),
                    ),
                    _ => (None, std::collections::BTreeSet::new()),
                };
            Self::check_and_switch(&self.config, core, self.live.as_deref(), outbound).await?;
            let next_target = match (self.live.as_deref(), self.config.selector.as_deref()) {
                (Some(live), Some(selector)) => live.resolve_dns_target(selector),
                _ => None,
            };
            if should_clear_direct_offload(previous_target.as_ref(), next_target.as_ref())
                && let Some(offload) = &self.kernel_offload
            {
                offload.clear_all();
            }
            let closed = self.close_connections_for_groups(&affected_groups);
            if closed > 0 {
                write_service_log("switch", &format!("migrated_active_flows closed={closed}"));
            }
            self.failover_probe.abort_all();
            let snapshot = self
                .active
                .as_ref()
                .map(|core| core.recent_flow_failures(32))
                .unwrap_or_default();
            self.failover.reset_on_manual_switch(&snapshot);
            self.refresh_active_core_pmtu();
            self.selected = Some(outbound.into());
            self.counts.switches += 1;
        }
        Ok(())
    }

    fn poll_auto_failover(&mut self, now: std::time::Instant) {
        if !self.connected()
            || self.rollback_pending
            || self.route_mode() == vpn_ipc::RouteMode::Direct
        {
            return;
        }
        let (Some(core), Some(live)) = (self.active.as_ref(), self.live.as_ref()) else {
            return;
        };
        let failures = core.recent_flow_failures(32);
        let active_nodes = live.active_select_nodes(self.config.selector.as_deref());
        let Some(failing_node) = self.failover.observe_active(&active_nodes, &failures, now) else {
            return;
        };
        if !self.failover_probe.is_empty() {
            return;
        }
        let Some(health_url) = self
            .config
            .health_url
            .as_deref()
            .and_then(|u| crate::http::parse_url(u).ok())
        else {
            self.failover.enter_cooldown(now, &failures);
            return;
        };
        let groups = live.select_groups_for_node(&failing_node, self.config.selector.as_deref());
        let selected_group = groups.into_iter().find_map(|group| {
            let candidates =
                live.failover_candidates(&group, &failing_node, failover::MAX_PROBE_CANDIDATES);
            (!candidates.is_empty()).then_some((group, candidates))
        });
        let Some((group, candidates)) = selected_group else {
            self.failover.enter_cooldown(now, &failures);
            write_service_log(
                "auto_failover",
                &format!("skipped node={failing_node} reason=no_backup_candidates"),
            );
            return;
        };
        self.failover.mark_probe_started();
        let session = self.session;
        let live = live.clone();
        self.failover_probe.spawn(async move {
            let probed_count = candidates.len();
            let mut selected = None;
            for candidate in candidates {
                if let Some(delay_ms) = live
                    .probe_node(
                        &candidate.node,
                        &health_url,
                        failover::FAILOVER_PROBE_TIMEOUT,
                    )
                    .await
                {
                    selected = Some(failover::FailoverCandidate {
                        delay_ms: Some(delay_ms),
                        ..candidate
                    });
                    break;
                }
            }
            failover::FailoverProbeOutcome {
                session,
                group,
                from_node: failing_node,
                selected,
                probed_count,
            }
        });
    }

    pub(crate) fn apply_failover_outcome(
        &mut self,
        outcome: failover::FailoverProbeOutcome,
        now: std::time::Instant,
    ) -> bool {
        self.failover.mark_probe_finished();
        let snapshot = self
            .active
            .as_ref()
            .map(|core| core.recent_flow_failures(32))
            .unwrap_or_default();
        if self.session != outcome.session
            || self.rollback_pending
            || !self.connected()
            || self.route_mode() == vpn_ipc::RouteMode::Direct
        {
            return false;
        }
        let Some(candidate) = outcome.selected else {
            self.failover.enter_cooldown(now, &snapshot);
            write_service_log(
                "auto_failover",
                &format!(
                    "aborted group={} from={} reason=all_backups_failed probed={}",
                    outcome.group, outcome.from_node, outcome.probed_count
                ),
            );
            return false;
        };
        let Some(live) = self.live.as_ref() else {
            return false;
        };
        if live.resolve_target(&outcome.group, false).as_deref() != Some(outcome.from_node.as_str())
        {
            return false;
        }
        if failover::FailoverTracker::is_non_proxy_outbound(&candidate.member)
            || failover::FailoverTracker::is_non_proxy_outbound(&candidate.node)
            || live.is_direct_node(&candidate.member)
            || live.is_reject_node(&candidate.member)
            || live.is_direct_node(&candidate.node)
            || live.is_reject_node(&candidate.node)
        {
            return false;
        }
        let Ok(crate::policy::ResolvedTarget::Node(resolved_node)) =
            live.resolve_member(&outcome.group, &candidate.member)
        else {
            return false;
        };
        if resolved_node == outcome.from_node
            || live.is_direct_node(&resolved_node)
            || live.is_reject_node(&resolved_node)
        {
            return false;
        }
        let mut affected_groups = live.dependent_groups(&outcome.group);
        if live.select(&outcome.group, &candidate.member).is_err() {
            self.failover.enter_cooldown(now, &snapshot);
            return false;
        }
        // Migrate any sibling root select groups stuck on the exact same failing exit node
        // onto the verified replacement node without breaking nested group indirection.
        let mut switched_groups = vec![outcome.group.clone()];
        let sibling_roots =
            live.select_groups_for_node(&outcome.from_node, self.config.selector.as_deref());
        for sibling in sibling_roots {
            if sibling == outcome.group {
                continue;
            }
            if let Some(sibling_member) = live.select_member_for_node(&sibling, &resolved_node)
                && live.select(&sibling, &sibling_member).is_ok()
            {
                affected_groups.extend(live.dependent_groups(&sibling));
                if self.config.selector.as_deref() == Some(sibling.as_str()) {
                    self.selected = Some(sibling_member);
                }
                switched_groups.push(sibling);
            }
        }
        self.primary_checks.abort_all();
        self.primary_result = None;
        let closed = self.close_connections_for_groups(&affected_groups);
        if self.config.selector.as_deref() == Some(outcome.group.as_str()) {
            self.selected = Some(candidate.member.clone());
        }
        self.counts.switches += 1;
        self.failover_switches = self.failover_switches.saturating_add(1);
        self.refresh_active_core_pmtu();
        self.failover
            .on_auto_failover_committed(now, &resolved_node, &snapshot);
        self.record_with_reason(Operation::Switch, true, Some("auto_failover"));
        write_service_log(
            "auto_failover",
            &format!(
                "switched groups={} from={} to={} member={} delay_ms={:?} closed={closed}",
                switched_groups.join(","),
                outcome.from_node,
                resolved_node,
                candidate.member,
                candidate.delay_ms
            ),
        );
        true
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
        if let Some(live) = live {
            if let crate::policy::ResolvedTarget::Node(node) =
                live.resolve_member(selector, outbound)?
            {
                Self::probe(core, url, tun_policy::node_tag(&node)).await?;
            }
            live.select(selector, outbound)?;
        } else {
            Self::probe(core, url, outbound.into()).await?;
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

    async fn clear_check(&mut self) {
        self.primary_checks.shutdown().await;
        self.primary_result = None;
    }

    /// Evacuates half-open (`Opening`) flows bound to stale pre-roam sockets so clients
    /// re-dial immediately on the new physical uplink instead of waiting for TCP SYN timeouts.
    fn close_opening_connections(&self) -> usize {
        let Some(core) = self.active.as_ref() else {
            return 0;
        };
        let mut cursor = 0u64;
        let mut to_close = Vec::new();
        for _ in 0..128 {
            let page = core.connection_page(cursor, 64);
            if page.connections.is_empty() {
                break;
            }
            for conn in &page.connections {
                cursor = cursor.max(conn.id.get());
                if conn.state == xray_core_rs::ConnectionState::Opening {
                    to_close.push(conn.id);
                }
            }
            if page.connections.len() < 64 {
                break;
            }
        }
        let mut closed = 0usize;
        for id in to_close {
            if core.close_connection(id).is_ok() {
                closed += 1;
            }
        }
        closed
    }

    pub async fn disconnect(&mut self) -> io::Result<()> {
        self.clear_check().await;
        self.failover_probe.shutdown().await;
        self.failover.reset_session();
        self.failover_switches = 0;
        self.effective_pmtu = None;
        let stage_guard = ConnectStageGuard::new(ConnectStage::Idle);
        set_connect_stage(ConnectStage::Disconnect);
        let mut first_error: Option<io::Error> = None;
        if let Some(routes) = &mut self.routes {
            if let Err(error) = routes.restore() {
                self.rollback_pending = true;
                first_error = Some(error);
            } else {
                self.routes = None;
                flush_windows_dns_cache();
            }
        }
        if first_error.is_none() {
            self.guard = None;
            self.full_tun_guard = None;
            #[cfg(feature = "experimental-persistent-guard")]
            if let Some(guard) = &mut self.persistent_guard {
                if let Err(error) = guard.remove() {
                    self.rollback_pending = true;
                    first_error = Some(error);
                } else {
                    self.persistent_guard = None;
                }
            }
        }
        self.connected_since = None;
        self.probes.shutdown().await;
        self.maintenance.shutdown().await;
        self.live = None;
        self.tun_policy = None;
        self.kernel_offload = None;
        self.dialer = None;
        self.pmtu.reset_on_roam(None, std::time::Instant::now());
        self.flow_meta.clear();
        let bridge_result = if let Some(bridge) = self.bridge.take() {
            bridge.stop().await
        } else {
            Ok(())
        };
        if self.awg.take().is_some() && !self.rollback_pending {
            self.counts.disconnects += 1;
        }
        if let Some(mut core) = self.active.take() {
            self.persist_fake_ip_cache(&core);
            if let Err(err) = core.stop().await.map_err(core_error) {
                self.rollback_pending = true;
                if first_error.is_none() {
                    first_error = Some(err);
                }
            } else if !self.rollback_pending {
                self.counts.disconnects += 1;
            }
        }
        self.selected = None;
        if let Some(error) = first_error {
            return Err(error);
        }
        self.rollback_pending = false;
        stage_guard.finish(ConnectStage::Idle);
        #[cfg(all(windows, not(test)))]
        trim_idle_service_memory();
        bridge_result
    }

    pub fn proxy_address(&self) -> Option<SocketAddr> {
        self.active
            .as_ref()?
            .inbound_addr(self.profile.as_ref()?.inbounds[0].tag.as_deref())
    }

    pub(crate) fn allows_preshutdown(&self) -> bool {
        let backends = [&self.original_backend, &self.config.backend];
        backends
            .into_iter()
            .chain(self.tun_backend.as_ref())
            .any(|b| matches!(b, Backend::Wintun { .. }))
            && backends
                .into_iter()
                .chain(self.tun_backend.as_ref())
                .all(|backend| match backend {
                    Backend::Wintun {
                        guard_apps,
                        persistent_guard_lab,
                        routes,
                        ..
                    } => {
                        guard_apps.is_empty()
                            && !*persistent_guard_lab
                            && routes
                                .as_ref()
                                .is_none_or(|lease| !lease.full_tun && !lease.full_ipv4)
                    }
                    Backend::SystemProxy => true,
                })
    }

    async fn run_recovery_only(
        &mut self,
        code: &'static str,
        mut stop: watch::Receiver<bool>,
        mut controller: Option<mpsc::Receiver<ControlRequest>>,
        mut status: impl FnMut(NetworkState),
    ) -> io::Result<()> {
        // This path acquires no tunnel or protection handle; shutdown must
        // not call Disconnect or disarm protection from a previous instance.
        self.startup_recovery_error = Some(code);
        status(NetworkState::Disconnected);
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => return Ok(()),
                request = receive_control(&mut controller) => {
                    match request {
                        Some(request) if !request.reply.is_closed() => {
                            let answer = Box::pin(self.apply_control(request.command, &mut status)).await;
                            let _ = request.reply.send(answer);
                        }
                        Some(_) => {},
                        None => controller = None,
                    }
                }
            }
        }
    }

    pub async fn run(
        mut self,
        mut stop: watch::Receiver<bool>,
        mut controller: Option<mpsc::Receiver<ControlRequest>>,
        mut status: impl FnMut(NetworkState),
    ) -> io::Result<()> {
        if *stop.borrow() {
            status(NetworkState::Disconnected);
            return Ok(());
        }
        let manual = controller.is_some();
        if manual && self.config.control.is_some() {
            return Err(io::Error::other("select a single network control source"));
        }
        let recovery = active_wintun_lease(
            [&self.original_backend, &self.config.backend]
                .into_iter()
                .chain(self.tun_backend.as_ref()),
        )
        .and_then(|lease| lease.map_or(Ok(true), restore_startup_lease));
        let recovery_code = match recovery {
            Ok(true) => None,
            Ok(false) => Some(RECOVERY_ADAPTER_MISSING),
            Err(_) => Some(RECOVERY_REQUIRED),
        };
        if let Some(code) = recovery_code {
            write_service_log("startup_recovery", code);
            return self.run_recovery_only(code, stop, controller, status).await;
        }
        if *stop.borrow() {
            status(NetworkState::Disconnected);
            return Ok(());
        }
        if manual && self.auto_connect {
            status(NetworkState::Connecting);
            let result = self.connect(None).await;
            if let Err(err) = &result {
                self.last_error = Some(classify_connect_error(err));
            }
            self.record_with_reason(
                Operation::AutoConnect,
                result.is_ok(),
                result.is_err().then_some(self.last_error).flatten(),
            );
            status(self.network_state());
        }
        let mut cadence = self.effective_refresh_seconds();
        let mut next_refresh = tokio::time::Instant::now();
        let mut applied = None;
        let mut failed = None;
        let mut last_power_gen = crate::service_app::power_resume_generation();
        let net_watcher = uplink::NetworkChangeWatcher::start();
        write_service_log(
            "network_watcher",
            &format!(
                "registered={}",
                net_watcher
                    .as_ref()
                    .map_or(0, uplink::NetworkChangeWatcher::registered_count)
            ),
        );
        let mut net_debounce_deadline: Option<tokio::time::Instant> = None;
        let mut next_offload_prune = tokio::time::Instant::now() + OFFLOAD_PRUNE_INTERVAL;
        // File-control mode polls the JSON intent file at 250ms. Interactive IPC (`manual`)
        // mode uses 1s maintenance ticks ONLY while connected and sleeps with zero periodic
        // timer wakeups while disconnected (waking only for IPC, stop, or scheduled refresh).
        let mut file_ticks = tokio::time::interval(Duration::from_millis(250));
        file_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut connected_ticks = tokio::time::interval(Duration::from_secs(1));
        connected_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let is_connected = self.connected();
            if !is_connected {
                net_debounce_deadline = None;
            }
            let mut os_network_event = false;
            tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => break,
                _ = async {
                    if let Some(bridge) = self.bridge.as_ref() {
                        bridge.wait_failed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if self.bridge.is_some() => {}
                _ = async {
                    if let Some(watcher) = net_watcher.as_ref() {
                        watcher.changed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if net_watcher.is_some() && is_connected => {
                    if net_debounce_deadline.is_none() {
                        net_debounce_deadline =
                            Some(tokio::time::Instant::now() + uplink::NETWORK_CHANGE_DEBOUNCE);
                    }
                }
                _ = async {
                    if let Some(deadline) = net_debounce_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if net_debounce_deadline.is_some() => {
                    net_debounce_deadline = None;
                    os_network_event = true;
                }
                outcome=self.refresh.join_next(),if !self.refresh.is_empty()=>{
                    let result = match outcome {
                        Some(Ok(inner)) => inner,
                        _ => None,
                    };
                    self.finish_refresh(result);
                    if result.is_some() {
                        cadence = self.effective_refresh_seconds();
                        if let Some(seconds) = cadence {
                            next_refresh = tokio::time::Instant::now() + Duration::from_secs(seconds);
                        }
                    }
                },
                outcome = self.primary_checks.join_next(), if !self.primary_checks.is_empty() => {
                    if let Some((_, result)) = &mut self.primary_result {
                        *result = outcome.and_then(Result::ok).unwrap_or(vpn_ipc::PrimaryCheck::Interrupted);
                    }
                }
                outcome = self.failover_probe.join_next(), if !self.failover_probe.is_empty() => {
                    match outcome {
                        Some(Ok(result)) => {
                            self.apply_failover_outcome(result, std::time::Instant::now());
                        }
                        Some(Err(_)) | None => {
                            if self.failover_probe.is_empty() {
                                self.failover.mark_probe_finished();
                            }
                        }
                    }
                }
                _ = self.probes.join_next(), if !self.probes.is_empty() => {}
                request = receive_control(&mut controller) => {
                    match request {
                        Some(request) if !request.reply.is_closed() => {
                            let operation = match &request.command {
                                Control::Connect { .. } => Some(Operation::Connect),
                                Control::Disconnect => Some(Operation::Disconnect),
                                Control::Select { .. } | Control::SelectGroup { .. } => {
                                    Some(Operation::Switch)
                                }
                                Control::Preferences { .. } | Control::SetAwgExperiments { .. } => Some(Operation::Preferences),
                                Control::UseProfile { .. } => Some(Operation::UseProfile),
                                Control::CloseConnection { .. } => {
                                    Some(Operation::CloseConnection)
                                }
                                Control::SetMode { .. } => Some(Operation::SetMode),
                                Control::SetRouteMode { .. } => Some(Operation::SetRouteMode),
                                Control::SetDomainRules { .. } => Some(Operation::SetDomainRules),
                                Control::SetAppRules { .. } => Some(Operation::SetAppRules),
                                Control::ProbeGroups | Control::CheckPrimary => Some(Operation::Probe), Control::CancelCheck => None,
                                Control::ApplySubscription => Some(Operation::Refresh),
                                Control::Profiles
                                | Control::Diagnostics
                                | Control::Connections { .. }
                                | Control::Groups { .. }
                                | Control::RefreshSubscription
                                | Control::ExplainRoute { .. } => None,
                            };
                            let answer = Box::pin(self.apply_control(request.command, &mut status)).await;
                            if let Some(operation)=operation{
                                let reason = match (&operation, &answer) {
                                    (Operation::Connect, Err(err)) => self.last_error.or(Some(*err)),
                                    (_, Err(err)) => Some(*err),
                                    _ => None,
                                };
                                self.record_with_reason(operation,answer.is_ok(),reason);
                            }
                            let _ = request.reply.send(answer);
                        }
                        Some(_) => {},
                        None => controller = None,
                    }
                }
                _ = connected_ticks.tick(), if manual && is_connected => {}
                _ = tokio::time::sleep_until(next_refresh), if manual && !is_connected && cadence.is_some() => {}
                _ = file_ticks.tick(), if !manual => {}
            }
            if *stop.borrow() {
                break;
            }
            let power_gen = crate::service_app::power_resume_generation();
            let power_resumed = if power_gen != last_power_gen {
                last_power_gen = power_gen;
                true
            } else {
                false
            };
            if self.connected() {
                let roamed_index = if power_resumed {
                    self.physical.as_ref().and_then(|p| p.invalidate())
                } else if os_network_event {
                    self.physical.as_ref().and_then(|p| p.poll_roam_immediate())
                } else {
                    self.physical.as_ref().and_then(|p| p.poll_roam())
                };
                if power_resumed || roamed_index.is_some() {
                    self.clear_check().await;
                    self.failover_probe.abort_all();
                    let snapshot = self
                        .active
                        .as_ref()
                        .map(|core| core.recent_flow_failures(32))
                        .unwrap_or_default();
                    self.failover.reset_on_manual_switch(&snapshot);
                    let reason = if power_resumed {
                        "power_resume"
                    } else if os_network_event {
                        "os_network_change"
                    } else {
                        "uplink_change"
                    };
                    let rebound = self.dialer.as_ref().map(|d| d.notify_network_change());
                    let (quic, hysteria, wg, ext) = self
                        .active
                        .as_ref()
                        .map(|core| {
                            (
                                core.rebind_quic(),
                                core.rebind_hysteria(),
                                core.rebind_wireguard(),
                                core.rebind_external(),
                            )
                        })
                        .unwrap_or_default();
                    let evacuated_opening = self.close_opening_connections();
                    if let (Some(offload), Some(phys)) = (&self.kernel_offload, &self.physical) {
                        let (v4_gw, v6_gw) = phys.active_gateways();
                        offload.rebind_uplink(v4_gw, v6_gw);
                    }
                    let uplink_mtu = self.physical.as_ref().and_then(|p| p.current_mtu());
                    self.pmtu
                        .reset_on_roam(uplink_mtu, std::time::Instant::now());
                    self.refresh_active_core_pmtu();
                    write_service_log(
                        "pmtu",
                        &format!(
                            "pmtu_effective reason={reason} uplink_mtu={uplink_mtu:?} effective={} ceiling={} state={:?}",
                            self.pmtu.current_mtu(),
                            self.pmtu.ceiling(),
                            self.pmtu.state(),
                        ),
                    );
                    write_service_log(
                        "network_roam",
                        &format!(
                            "reason={reason} uplink={roamed_index:?} dialer={rebound:?} quic={quic} hy={hysteria} wg={wg} ext={ext} evacuated_opening={evacuated_opening}"
                        ),
                    );
                    if let Some(live) = &self.live {
                        let live = live.clone();
                        self.probes.spawn(async move {
                            live.prime_automatic_groups().await;
                        });
                    }
                }
            }
            if let Some(bridge) = &self.bridge
                && bridge.failed()
            {
                let detail = bridge
                    .failure_reason()
                    .unwrap_or_else(|| "unknown task exit".to_owned());
                write_service_log(
                    "bridge_watch",
                    &format!("Wintun packet bridge stopped: {detail}"),
                );
                status(NetworkState::Stopping);
                // Revoke the temporary permit but keep the committed WFP blocks on
                // unexpected failure. Only explicit disconnect or recovery disarms.
                #[cfg(feature = "experimental-persistent-guard")]
                drop(self.persistent_guard.take());
                self.disconnect().await?;
                return Err(io::Error::other(format!(
                    "Wintun packet bridge stopped: {detail}"
                )));
            }
            if let Some(seconds) = cadence
                && tokio::time::Instant::now() >= next_refresh
            {
                let _ = self.start_refresh();
                next_refresh = tokio::time::Instant::now() + Duration::from_secs(seconds);
            }
            if self.connected() {
                if tokio::time::Instant::now() >= next_offload_prune {
                    if let Some(offload) = &self.kernel_offload {
                        let pruned = offload.prune_stale(OFFLOAD_IDLE_TTL);
                        if pruned > 0 {
                            write_service_log(
                                "offload_prune",
                                &format!("pruned={pruned} active={}", offload.count()),
                            );
                        }
                    }
                    next_offload_prune = tokio::time::Instant::now() + OFFLOAD_PRUNE_INTERVAL;
                }
                self.poll_auto_failover(std::time::Instant::now());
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

    fn effective_refresh_seconds(&self) -> Option<u64> {
        let remnawave = self.config.remnawave.as_ref()?;
        subscription_refresh::panel_refresh_seconds(&remnawave.profile)
            .or(remnawave.refresh_seconds)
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
        if self.guard.is_some() || self.full_tun_guard.is_some() {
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
    fn select_group_offline(&self, group: &str, member: &str) -> Result<(), &'static str> {
        let policy = self.config.remnawave.as_ref().ok_or("no live policy")?;
        let path = policy.selections.as_deref().ok_or("no live policy")?;
        let profile = if self.selected_profile == "default" {
            &policy.profile
        } else {
            policy
                .profiles
                .get(&self.selected_profile)
                .ok_or("no live policy")?
        };
        let source =
            vpn_subscription::groups::RoutingSource::open(profile).map_err(|_| "no live policy")?;
        let compiled = source.compiled_outbounds().map_err(|_| "no live policy")?;
        let next: vpn_subscription::groups::Selections = [(group.to_owned(), member.to_owned())]
            .into_iter()
            .collect();
        compiled
            .groups
            .validate_selections(&next)
            .map_err(|_| "ineligible group member")?;
        let existing = match path.try_exists() {
            Ok(true) => crate::policy::read_selections(path).unwrap_or_default(),
            Ok(false) => vpn_subscription::groups::Selections::new(),
            Err(_) => return Err("could not select member"),
        };
        let mut saved = compiled.groups.retain_valid_selections(&existing);
        saved.extend(next);
        let bytes = serde_json::to_vec(&saved).map_err(|_| "could not select member")?;
        if bytes.len() > 65_536 {
            return Err("could not select member");
        }
        crate::providers::write_atomic(path, &bytes).map_err(|_| "could not select member")?;
        Ok(())
    }

    async fn apply_control(
        &mut self,
        command: Control,
        status: &mut impl FnMut(NetworkState),
    ) -> Result<ControlStatus, &'static str> {
        if let Some(code) = self.startup_recovery_error
            && !recovery_read_only(&command)
        {
            return Err(code);
        }
        let mut after = None;
        let mut offset = None;
        let mut route_explanation = None;
        if matches!(
            &command,
            Control::SelectGroup { .. }
                | Control::Select { .. }
                | Control::SetMode { .. }
                | Control::UseProfile { .. }
                | Control::SetRouteMode { .. }
                | Control::ApplySubscription
                | Control::SetDomainRules { .. }
                | Control::SetAppRules { .. }
                | Control::CancelCheck
        ) {
            self.clear_check().await;
        }
        if let Some((node, _)) = &self.primary_result
            && self
                .live
                .as_ref()
                .and_then(|p| p.primary_node(false))
                .as_ref()
                != Some(node)
        {
            self.clear_check().await;
        }
        let answer = match command {
            Control::CancelCheck => Ok(()),
            Control::CheckPrimary => {
                if !self.connected() || !self.primary_checks.is_empty() {
                    return Err("probe_unavailable_or_busy");
                }
                let live = self.live.clone().ok_or("no_live_policy")?;
                let node = live.primary_node(false).ok_or("no_primary_proxy")?;
                let url = self
                    .config
                    .health_url
                    .as_deref()
                    .and_then(|s| crate::http::parse_url(s).ok())
                    .ok_or("missing_health_url")?;
                self.primary_result = Some((node.clone(), vpn_ipc::PrimaryCheck::Running));
                self.primary_checks
                    .spawn(async move { live.check_primary(&node, url).await });
                Ok(())
            }
            Control::Connections { after: cursor } => {
                after = Some(cursor);
                Ok(())
            }
            Control::Groups { offset: index } => {
                offset = Some(index);
                Ok(())
            }
            Control::CloseConnection { session, id } => self.close_flow(session, id),
            Control::SetAwgExperiments {
                session,
                expected,
                desired,
            } => self.save_awg_settings(session, expected, desired),
            Control::Preferences {
                gaming,
                auto_connect,
            } => self.save(
                self.selected_profile.clone(),
                gaming,
                auto_connect,
                self.route_mode(),
            ),
            Control::RefreshSubscription => self.start_refresh(),
            Control::ApplySubscription => self
                .reload_subscription()
                .await
                .map_err(|_| "subscription reload failed"),
            Control::SelectGroup { group, member } => {
                if self.rollback_pending {
                    return Err("no live policy");
                }
                if let Some(live) = self.live.as_ref() {
                    let previous = live.resolve_dns_target(&group);
                    let resolved = live
                        .resolve_member(&group, &member)
                        .map_err(|_| "ineligible group member")?;
                    if let crate::policy::ResolvedTarget::Node(ref node) = resolved {
                        let core = self.active.as_ref().ok_or("network unavailable")?;
                        if let Some(url) = self.config.health_url.clone() {
                            Self::probe(core, url, tun_policy::node_tag(node))
                                .await
                                .map_err(|_| "candidate probe failed")?;
                        }
                    }
                    let affected_groups = live.dependent_groups(&group);
                    live.select(&group, &member)
                        .map_err(|_| "could not select member")?;
                    if should_clear_direct_offload(previous.as_ref(), Some(&resolved))
                        && let Some(offload) = &self.kernel_offload
                    {
                        offload.clear_all();
                    }
                    let closed = self.close_connections_for_groups(&affected_groups);
                    if closed > 0 {
                        write_service_log(
                            "select_group",
                            &format!("migrated_active_flows closed={closed}"),
                        );
                    }
                    self.failover_probe.abort_all();
                    let snapshot = self
                        .active
                        .as_ref()
                        .map(|core| core.recent_flow_failures(32))
                        .unwrap_or_default();
                    self.failover.reset_on_manual_switch(&snapshot);
                    self.refresh_active_core_pmtu();
                    if self.config.selector.as_ref() == Some(&group) {
                        self.selected = Some(member);
                    }
                    self.counts.switches += 1;
                    Ok(())
                } else {
                    self.select_group_offline(&group, &member)?;
                    if self.config.selector.as_ref() == Some(&group) {
                        self.selected = Some(member);
                    }
                    Ok(())
                }
            }
            Control::Connect { outbound } => {
                if outbound.as_deref().is_some_and(|name| !valid_name(name)) {
                    return Err("invalid outbound name");
                }
                if !self.connected() || self.rollback_pending {
                    status(NetworkState::Connecting);
                    let mode_tag = if self.uses_wintun() {
                        "wintun"
                    } else {
                        "system_proxy"
                    };
                    write_service_log("connect_begin", &format!("mode={mode_tag}"));
                    self.connect(outbound.as_deref())
                        .await
                        .map(|()| {
                            write_service_log("connected", &format!("mode={mode_tag} ok"));
                        })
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
                    self.route_mode(),
                )
            }
            Control::SetMode { mode } => {
                if self.connected()
                    || self.rollback_pending
                    || self.bridge.is_some()
                    || self.routes.is_some()
                    || self.guard.is_some()
                    || self.full_tun_guard.is_some()
                {
                    return Err("disconnect before changing mode");
                }
                if self.config.awg_profile.is_some() {
                    return Err("AWG requires TUN");
                }
                let prev_backend = self.config.backend.clone();
                let prev_profile = self.profile.clone();
                match mode {
                    vpn_ipc::BackendMode::SystemProxy => {
                        let staged = self
                            .proxy_profile
                            .clone()
                            .ok_or("mode unavailable in current service config")?;
                        self.config.backend = Backend::SystemProxy;
                        self.profile = Some(staged);
                    }
                    vpn_ipc::BackendMode::FullTun => {
                        let (Some(backend), Some(staged)) =
                            (self.tun_backend.clone(), self.tun_profile.clone())
                        else {
                            return Err("mode unavailable in current service config");
                        };
                        self.config.backend = backend;
                        self.profile = Some(staged);
                    }
                }
                if let Err(err) = self.save(
                    self.selected_profile.clone(),
                    self.gaming.load(std::sync::atomic::Ordering::Acquire),
                    self.auto_connect,
                    self.route_mode(),
                ) {
                    self.config.backend = prev_backend;
                    self.profile = prev_profile;
                    return Err(err);
                }
                if matches!(mode, vpn_ipc::BackendMode::SystemProxy) {
                    self.adapter = None;
                    self.physical = None;
                }
                self.last_error = None;
                Ok(())
            }
            Control::SetRouteMode { mode } => {
                self.route_mode
                    .store(route_mode_to_u8(mode), std::sync::atomic::Ordering::Release);
                if let Some(offload) = &self.kernel_offload {
                    offload.clear_all();
                }
                if self.connected()
                    && let Err(err) = self.refresh_full_tun_guard()
                {
                    write_service_log(
                        "route_mode",
                        &format!("full_tun_guard_refresh_err err={err}"),
                    );
                }
                if self.routes.is_some() {
                    flush_windows_dns_cache();
                }
                self.save(
                    self.selected_profile.clone(),
                    self.gaming.load(std::sync::atomic::Ordering::Acquire),
                    self.auto_connect,
                    mode,
                )
            }
            Control::SetDomainRules { rules } => {
                if !valid_domain_rules(&rules) {
                    return Err("invalid domain rules");
                }
                let previous = {
                    let mut guard = self.domain_rules.write().unwrap_or_else(|e| e.into_inner());
                    std::mem::replace(&mut *guard, rules)
                };
                if let Err(err) = self.save(
                    self.selected_profile.clone(),
                    self.gaming.load(std::sync::atomic::Ordering::Acquire),
                    self.auto_connect,
                    self.route_mode(),
                ) {
                    *self.domain_rules.write().unwrap_or_else(|e| e.into_inner()) = previous;
                    return Err(err);
                }
                if let Some(offload) = &self.kernel_offload {
                    offload.clear_all();
                }
                Ok(())
            }
            Control::SetAppRules { rules } => {
                if !valid_app_rules(&rules) {
                    return Err("invalid app rules");
                }
                let previous = {
                    let mut guard = self.app_rules.write().unwrap_or_else(|e| e.into_inner());
                    std::mem::replace(&mut *guard, rules)
                };
                if let Err(err) = self.save(
                    self.selected_profile.clone(),
                    self.gaming.load(std::sync::atomic::Ordering::Acquire),
                    self.auto_connect,
                    self.route_mode(),
                ) {
                    *self.app_rules.write().unwrap_or_else(|e| e.into_inner()) = previous;
                    return Err(err);
                }
                if let Some(offload) = &self.kernel_offload {
                    offload.clear_all();
                }
                Ok(())
            }
            Control::ProbeGroups => {
                if self.connected()
                    && let Some(live) = self.live.clone()
                    && let Some(url) = self
                        .config
                        .health_url
                        .as_deref()
                        .and_then(|u| crate::http::parse_url(u).ok())
                    && self.probes.is_empty()
                {
                    self.probes.spawn(live.probe_all(url));
                } else {
                    return Err("probe_unavailable_or_busy");
                }
                Ok(())
            }
            Control::ExplainRoute {
                host,
                process,
                port,
                tcp,
            } => {
                if host
                    .as_deref()
                    .is_some_and(|h| h.len() > 253 || h.chars().any(char::is_control))
                {
                    return Err("invalid host");
                }
                if process
                    .as_deref()
                    .is_some_and(|p| p.len() > 128 || p.chars().any(char::is_control))
                {
                    return Err("invalid process name");
                }
                let host = host.as_deref().map(str::trim).filter(|h| !h.is_empty());
                let process = process.as_deref().map(str::trim).filter(|p| !p.is_empty());
                let port = port.unwrap_or(443);
                let decision = if let Some(policy) = &self.tun_policy {
                    policy.explain(host, process, port, tcp)
                } else if let Some(config) = &self.config.remnawave {
                    let offline = tun_policy::load_offline_policy(
                        config,
                        &self.selected_profile,
                        self.gaming.clone(),
                        self.route_mode.clone(),
                        self.domain_rules.clone(),
                        self.app_rules.clone(),
                    )
                    .map_err(|_| "connect or load policy first")?;
                    offline.explain(host, process, port, tcp)
                } else {
                    return Err("no routing policy configured");
                };
                route_explanation = Some(decision);
                Ok(())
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
        let mut details = self.details(after, offset, route_explanation);
        details.metrics.primary_check = self
            .primary_result
            .as_ref()
            .map(|(_, result)| result.clone());
        let (rx_full, tx_full) = xray_core_rs::xray_wireguard::udp_queue_drops();
        details.metrics.wg_udp = Some(vpn_ipc::WireguardDrops { rx_full, tx_full });
        if self.uses_wintun()
            && let Some(core) = &self.active
        {
            let stats = core.tun().stats().await;
            details.metrics.tun_drops = Some(vpn_ipc::TunDrops {
                inbound: Some(stats.inbound_dropped_packets),
                udp_budget: Some(stats.udp_budget_drops),
                udp_channel_dropped_packets: stats.udp_channel_dropped_packets,
                udp_oversize_datagrams: stats.udp_oversize_datagrams,
                outbound_dropped_packets: stats.outbound_dropped_packets,
            });
        }
        Ok(ControlStatus {
            details: Some(details),
            network,
            profile: self.selected_profile.clone(),
            profiles,
            outbound: self.selected.clone(),
            rollback_pending: self.rollback_pending || self.startup_recovery_error.is_some(),
            proxy_address: self.proxy_address(),
            protection: if self.startup_recovery_error.is_some() {
                ProtectionState::Unknown
            } else {
                self.protection_state()
            },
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

/// Enables `routeOnly` HTTP/TLS/QUIC sniffing on TUN inbounds that have no explicit
/// sniffing section. `routeOnly: true` preserves dialed IPs and Fake-IP while enriching
/// routing metadata (and allowing `xray-core-rs` to sniff TCP BitTorrent / UDP uTP).
fn ensure_tun_sniffing(core: &mut CoreConfig) {
    for inbound in &mut core.inbounds {
        if matches!(inbound.protocol, InboundProtocol::Tun) && inbound.sniffing.is_none() {
            inbound.sniffing = Some(xray_config::InboundSniffingConfig {
                enabled: true,
                dest_override: vec![
                    xray_config::SniffingDestination::Http,
                    xray_config::SniffingDestination::Tls,
                    xray_config::SniffingDestination::Quic,
                ],
                metadata_only: false,
                route_only: true,
                ..Default::default()
            });
        }
    }
}

fn parse_core_profile(path: &Path, backend: &Backend) -> io::Result<CoreConfig> {
    let json = read_text(path, 1024 * 1024)?;
    let parsed = xray_config::parse_xray_json(&json)
        .map_err(|_| io::Error::other("invalid Xray Rust core profile"))?;
    if !parsed.diagnostics.is_empty() || parsed.config.inbounds.len() != 1 {
        return Err(io::Error::other(
            "expected exactly one supported core inbound without warnings",
        ));
    }
    let inbound = &parsed.config.inbounds[0];
    match (backend, &inbound.protocol) {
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
    Ok(parsed.config)
}

fn validate_wintun_backend(backend: &Backend, awg_profile: Option<&PathBuf>) -> io::Result<()> {
    if let Backend::Wintun {
        routes,
        uplink_index,
        uplink_candidates,
        guard_apps,
        persistent_guard_lab,
        ..
    } = backend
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
            if routes.full_ipv4 && awg_profile.is_none() {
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
    Ok(())
}

#[cfg(all(windows, not(test)))]
fn trim_idle_service_memory() {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetProcessHeap() -> HANDLE;
        fn HeapCompact(h_heap: HANDLE, dw_flags: u32) -> usize;
        fn SetProcessWorkingSetSizeEx(
            h_process: HANDLE,
            dw_minimum_working_set_size: usize,
            dw_maximum_working_set_size: usize,
            flags: u32,
        ) -> i32;
    }

    // SAFETY: Called only after tunnel teardown is complete (`disconnect`), asking
    // Windows to coalesce free heap blocks and release idle working-set pages without
    // imposing hard working-set caps on future active sessions.
    unsafe {
        let heap = GetProcessHeap();
        if !heap.is_null() {
            let _ = HeapCompact(heap, 0);
        }
        let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
    }
}

fn flush_windows_dns_cache() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;

    static FLUSH_FN: std::sync::OnceLock<Option<DnsFlushResolverCacheFn>> =
        std::sync::OnceLock::new();
    let func = *FLUSH_FN.get_or_init(|| unsafe {
        let mut dll: Vec<u16> = "dnsapi.dll".encode_utf16().collect();
        dll.push(0);
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return None;
        }
        let proc = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast())?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            DnsFlushResolverCacheFn,
        >(proc))
    });
    if let Some(flush) = func {
        let ok = unsafe { flush() };
        write_service_log("dns_cache", &format!("flush_resolver_cache ok={}", ok != 0));
    }
}

pub(super) fn route_mode_to_u8(mode: vpn_ipc::RouteMode) -> u8 {
    match mode {
        vpn_ipc::RouteMode::Rule => 0,
        vpn_ipc::RouteMode::Global => 1,
        vpn_ipc::RouteMode::Direct => 2,
    }
}

pub(super) fn route_mode_from_u8(value: u8) -> vpn_ipc::RouteMode {
    match value {
        1 => vpn_ipc::RouteMode::Global,
        2 => vpn_ipc::RouteMode::Direct,
        _ => vpn_ipc::RouteMode::Rule,
    }
}

pub(crate) fn classify_connect_error(error: &io::Error) -> &'static str {
    let msg = error.to_string();
    if msg.contains("already managed")
        || msg.contains("ambiguous")
        || msg.contains("unexpected interface")
        || msg.contains("different identity")
        || msg.contains("adapter is missing")
    {
        return "adapter_conflict";
    }
    if msg.contains("no approved uplink") || msg.contains("uplink") {
        return "uplink_unavailable";
    }
    if error.kind() == io::ErrorKind::AlreadyExists
        || matches!(error.raw_os_error(), Some(183 | 5010))
        || msg.contains("AlreadyExists")
        || msg.contains("existing Windows row")
        || msg.contains("already has IPv4 DNS")
        || msg.contains("198.18")
        || msg.contains("overlap")
        || msg.contains("Wintun DNS")
        || msg.contains("DNS setting")
    {
        return "route_conflict";
    }
    if msg.contains("Wintun") || msg.contains("0.14.1") || msg.contains("packet bridge") {
        return "wintun_error";
    }
    if msg.contains("AWG") {
        return "awg_handshake_timeout";
    }
    if msg.contains("Remnawave")
        || msg.contains("provider")
        || msg.contains("profile")
        || msg.contains("DNS")
    {
        return "policy_error";
    }
    "core_start_failed"
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}

fn valid_domain_suffix(suffix: &str) -> bool {
    let s = suffix.trim().trim_start_matches('.').trim_end_matches('.');
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("..")
}

fn valid_domain_rules(rules: &[vpn_ipc::DomainRule]) -> bool {
    rules.len() <= 256
        && rules.iter().all(|r| {
            !r.service.is_empty()
                && r.service.len() <= 64
                && !r.service.chars().any(char::is_control)
                && valid_domain_suffix(&r.suffix)
                && valid_name(&r.target)
        })
}

fn valid_app_rules(rules: &[vpn_ipc::AppRule]) -> bool {
    rules.len() <= 128
        && rules.iter().all(|r| {
            let app = r.app.trim();
            !app.is_empty()
                && app.len() <= 260
                && !app.chars().any(char::is_control)
                && !app.contains("..")
                && valid_name(&r.target)
        })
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

/// Validate package bytes against the official AMD64 digest without loading a DLL.
pub fn is_official_wintun_package(bytes: &[u8]) -> bool {
    wintun::is_official_package(bytes)
}

/// Recover this backend's journal while no Yokaze process manages the adapter.
pub fn recover_network(config: &Path) -> io::Result<()> {
    let config: NetworkConfig = read_json(config, 64 * 1024)?;
    let backends = [Some(&config.backend), config.tun_backend.as_ref()];
    if !backends
        .into_iter()
        .flatten()
        .any(|backend| configured_wintun_lease(backend).is_some())
    {
        return Err(io::Error::other(
            "network recovery requires the original Wintun lease config",
        ));
    }
    let Some(routes) = active_wintun_lease(backends.into_iter().flatten())? else {
        return Ok(());
    };
    if restore_startup_lease(routes)? {
        Ok(())
    } else {
        Err(io::Error::other(RECOVERY_ADAPTER_MISSING))
    }
}

#[cfg(feature = "experimental-persistent-guard")]
pub fn recover_persistent_guard() -> io::Result<usize> {
    let _lock = wintun::acquire_management_lock()?;
    filters::persistent::recover()
}

#[cfg(not(feature = "experimental-persistent-guard"))]
pub fn recover_persistent_guard() -> io::Result<usize> {
    Ok(0)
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

/// Returns `false` when switching between two proxy nodes (where `DIRECT`
/// kernel offload routes remain valid) and `true` whenever `DIRECT` or an
/// unknown/unavailable target is involved.
pub(super) fn should_clear_direct_offload(
    previous: Option<&crate::policy::ResolvedTarget>,
    next: Option<&crate::policy::ResolvedTarget>,
) -> bool {
    !matches!(
        (previous, next),
        (
            Some(crate::policy::ResolvedTarget::Node(_)),
            Some(crate::policy::ResolvedTarget::Node(_))
        )
    )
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
    async fn awg_runtime_is_atomic_session_guarded_and_never_implicitly_connects() {
        use vpn_ipc::AwgExperiments;
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let original = br#"{"gaming":false,"auto_connect":false}"#;
        std::fs::write(&settings, original).unwrap();
        let open = || {
            let config = serde_json::from_value(serde_json::json!({
                "backend":{
                    "mode":"wintun",
                    "dll":dir.path().join("not-executed.dll"),
                    "uplink_index":1,
                    "routes":{"journal":dir.path().join("lease.json"),"addresses":["192.0.2.1/32"]},
                },
                "awg_profile":dir.path().join("never-opened.conf"),
                "settings":settings,
            }))
            .unwrap();
            NetworkLifecycle::new(config).unwrap()
        };
        let mut host = open();
        let defaults = AwgExperiments::default();
        assert_eq!(
            defaults,
            AwgExperiments {
                tx: true,
                fair: true
            }
        );
        // Missing sidecar file defaults to both optimizations enabled.
        assert_eq!(host.awg_desired, Some(defaults));
        let mut expected = defaults;
        for (tx, fair) in [(true, false), (false, false), (false, true), (true, true)] {
            let desired = AwgExperiments { tx, fair };
            let session = host.session;
            assert!(
                host.save_awg_settings(session.wrapping_add(1), expected, desired)
                    .is_err()
            );
            let command = Control::SetAwgExperiments {
                session,
                expected,
                desired,
            };
            let status = host
                .apply_control(command, &mut |network| {
                    assert_eq!(network, NetworkState::Disconnected);
                })
                .await
                .unwrap();
            let details = status.details.unwrap();
            let reported = details.awg_experiments.unwrap();
            let mut legacy = serde_json::to_value(&details).unwrap();
            legacy.as_object_mut().unwrap().remove("awg_experiments");
            let decoded: vpn_ipc::Details = serde_json::from_value(legacy).unwrap();
            assert!(decoded.awg_experiments.is_none());
            assert_eq!(reported.desired, desired);
            assert_eq!(reported.applied, None);
            assert!(!reported.applicable && !reported.pending_reconnect);
            assert_eq!(details.session, session);
            assert!(!host.connected());
            assert!(host.save_awg_settings(session, expected, expected).is_err());
            assert_eq!(std::fs::read(&settings).unwrap(), original);
            assert_eq!(open().awg_desired, Some(desired));
            expected = desired;
        }
        let sidecar = dir.path().join("settings.json.awg-experiments-v1.json");
        // Explicit opt-out sidecar overrides the enabled-by-default baseline.
        std::fs::write(&sidecar, br#"{"tx":false,"fair":false}"#).unwrap();
        assert_eq!(
            open().awg_desired,
            Some(AwgExperiments {
                tx: false,
                fair: false
            })
        );
        std::fs::write(&sidecar, b"corrupt").unwrap();
        let mut invalid = open();
        assert_eq!(invalid.awg_desired, None);
        assert!(
            invalid
                .save_awg_settings(invalid.session, defaults, defaults)
                .is_err()
        );
        assert_eq!(std::fs::read(&sidecar).unwrap(), b"corrupt");
        let mut no_storage = open();
        no_storage.awg_desired = Some(defaults);
        no_storage.config.settings = Some(dir.path().join("missing").join("settings.json"));
        assert!(
            no_storage
                .save_awg_settings(
                    no_storage.session,
                    defaults,
                    AwgExperiments {
                        tx: false,
                        fair: false
                    }
                )
                .is_err()
        );
        assert_eq!(no_storage.awg_desired, Some(defaults));
    }

    #[test]
    fn details_includes_bounded_sanitized_flow_failures() {
        let dir = tempfile::tempdir().unwrap();
        let config = serde_json::from_value(serde_json::json!({
            "backend": {
                "mode": "wintun",
                "dll": dir.path().join("not-executed.dll"),
                "uplink_index": 1,
                "routes": {
                    "journal": dir.path().join("lease.json"),
                    "addresses": ["192.0.2.1/32"],
                },
            },
            "awg_profile": dir.path().join("never-opened.conf"),
        }))
        .unwrap();
        let mut host = NetworkLifecycle::new(config).unwrap();
        assert!(host.details(None, None, None).flow_failures.is_empty());

        let parsed = xray_config::parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap()
        .config;
        let core = Core::new(parsed).unwrap();
        for idx in 1..=25u16 {
            let tag = if idx == 25 {
                Some("proxy-nl\n\x07".to_owned())
            } else {
                Some(format!("node-{idx}"))
            };
            core.record_flow_failure(idx % 2 == 0, "relay", "xhttp_eof", tag, Some(idx));
        }
        host.active = Some(core);

        let details = host.details(None, None, None);
        assert_eq!(details.flow_failures.len(), 20);
        assert_eq!(details.flow_failures.first().and_then(|f| f.port), Some(6));
        let last = details.flow_failures.last().unwrap();
        assert_eq!(last.port, Some(25));
        assert_eq!(last.stage, "relay");
        assert_eq!(last.reason, "xhttp_eof");
        assert!(!last.tcp);
        assert_eq!(last.outbound.as_deref(), Some("proxy-nl"));
    }

    #[tokio::test]
    async fn startup_stop_is_honored_before_recovery_or_auto_connect() {
        let dir = tempfile::tempdir().unwrap();
        let lease = dir.path().join("lease.json");
        std::fs::write(&lease, b"not a valid lease").unwrap();
        let config: NetworkConfig = serde_json::from_value(serde_json::json!({
            "backend": {
                "mode": "wintun",
                "dll": dir.path().join("not-executed.dll"),
                "uplink_index": 1,
                "routes": {"journal": lease, "addresses": ["192.0.2.1/32"]},
            },
            "awg_profile": dir.path().join("not-opened.conf"),
        }))
        .unwrap();
        let mut lifecycle = NetworkLifecycle::new(config).unwrap();
        lifecycle.auto_connect = true;
        assert!(lifecycle.allows_preshutdown());
        let Backend::Wintun {
            routes: Some(routes),
            ..
        } = &mut lifecycle.config.backend
        else {
            unreachable!();
        };
        routes.full_tun = true;
        assert!(!lifecycle.allows_preshutdown());
        let (_hold, stop) = watch::channel(true);
        let (_send, receive) = mpsc::channel(8);
        let mut reported = Vec::new();
        lifecycle
            .run(stop, Some(receive), |network| reported.push(network))
            .await
            .unwrap();
        assert_eq!(reported, [NetworkState::Disconnected]);
        assert_eq!(std::fs::read(&lease).unwrap(), b"not a valid lease");
    }

    #[test]
    fn startup_considers_dormant_wintun_and_rejects_conflicting_journals() {
        let dir = tempfile::tempdir().unwrap();
        let lease = dir.path().join("lease.json");
        let routes_for = |journal: PathBuf, address: &str| {
            serde_json::from_value::<Backend>(serde_json::json!({
                "mode": "wintun",
                "dll": dir.path().join("not-executed.dll"),
                "uplink_index": 1,
                "routes": {"journal": journal, "addresses": [address]},
            }))
            .unwrap()
        };
        let proxy = Backend::SystemProxy;
        let tun = routes_for(lease.clone(), "192.0.2.1/32");
        assert!(active_wintun_lease([&proxy, &tun]).unwrap().is_none());
        std::fs::write(&lease, b"preserve").unwrap();
        assert_eq!(
            active_wintun_lease([&proxy, &tun, &tun])
                .unwrap()
                .unwrap()
                .journal,
            lease,
        );
        let conflict = routes_for(lease.clone(), "192.0.2.2/32");
        assert!(active_wintun_lease([&tun, &conflict]).is_err());
        let other_path = dir.path().join("other-lease.json");
        std::fs::write(&other_path, b"also preserve").unwrap();
        let other = routes_for(other_path, "192.0.2.1/32");
        assert!(active_wintun_lease([&tun, &other]).is_err());
        assert_eq!(std::fs::read(&lease).unwrap(), b"preserve");
    }

    #[tokio::test]
    async fn startup_recovery_preserves_read_only_control_and_the_lease() {
        let dir = tempfile::tempdir().unwrap();
        let lease = dir.path().join("lease.json");
        std::fs::write(&lease, b"preserve").unwrap();
        let config: NetworkConfig = serde_json::from_value(serde_json::json!({
            "backend": {
                "mode": "wintun",
                "dll": dir.path().join("not-executed.dll"),
                "uplink_index": 1,
                "routes": {"journal": lease, "addresses": ["192.0.2.1/32"]},
            },
            "awg_profile": dir.path().join("not-opened.conf"),
        }))
        .unwrap();
        let mut lifecycle = NetworkLifecycle::new(config).unwrap();
        lifecycle.auto_connect = true;
        let (stop, stop_rx) = watch::channel(false);
        let (send, receive) = mpsc::channel(8);
        let (state, state_rx) = watch::channel(NetworkState::Unavailable);
        let run = lifecycle.run_recovery_only(
            RECOVERY_ADAPTER_MISSING,
            stop_rx,
            Some(receive),
            move |network| {
                assert_eq!(network, NetworkState::Disconnected);
                state.send_replace(network);
            },
        );
        async fn control(
            send: &mpsc::Sender<ControlRequest>,
            command: Control,
        ) -> Result<ControlStatus, &'static str> {
            let (reply, result) = oneshot::channel();
            assert!(send.send(ControlRequest { command, reply }).await.is_ok());
            result.await.unwrap()
        }
        let drive = async {
            let status = control(&send, Control::Diagnostics).await.unwrap();
            assert_eq!(*state_rx.borrow(), NetworkState::Disconnected);
            assert!(status.rollback_pending);
            assert!(matches!(status.protection, ProtectionState::Unknown));
            assert_eq!(
                status.details.unwrap().last_error.as_deref(),
                Some(RECOVERY_ADAPTER_MISSING)
            );
            for command in [
                Control::Connect { outbound: None },
                Control::Disconnect,
                Control::SetAwgExperiments {
                    session: 0,
                    expected: Default::default(),
                    desired: Default::default(),
                },
                Control::RefreshSubscription,
                Control::SetMode {
                    mode: vpn_ipc::BackendMode::SystemProxy,
                },
            ] {
                assert_eq!(
                    control(&send, command).await.err(),
                    Some(RECOVERY_ADAPTER_MISSING)
                );
            }
            stop.send_replace(true);
        };
        let (result, ()) = timeout(Duration::from_secs(2), async { tokio::join!(run, drive) })
            .await
            .unwrap();
        result.unwrap();
        assert_eq!(std::fs::read(&lease).unwrap(), b"preserve");
    }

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
        let (live, _) =
            tun_policy::prepare(&options, "default", &mut profile, None, Default::default())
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
            domain_rules: vec![],
            app_rules: vec![],
        };
        let mut config = xray_config::parse_xray_json(
            r#"{
            "inbounds":[{"protocol":"tun","tag":"tun"}],
            "outbounds":[{"protocol":"blackhole","tag":"default"}] }"#,
        )
        .unwrap()
        .config;
        let (live, _) =
            tun_policy::prepare(&options, "default", &mut config, None, Default::default())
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

    #[tokio::test]
    async fn dual_backend_set_mode_and_route_mode_persist_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let tun_profile = dir.path().join("tun.json");
        let settings_path = dir.path().join("settings.json");
        let network_path = dir.path().join("network.json");
        let dll_path = dir.path().join("wintun.dll");

        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":10808}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &tun_profile,
            r#"{"inbounds":[{"protocol":"tun","tag":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &network_path,
            serde_json::to_vec(&serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "tun_backend": {"mode": "wintun", "dll": dll_path, "uplink_index": 1},
                "tun_core_profile": tun_profile,
                "settings": settings_path,
            }))
            .unwrap(),
        )
        .unwrap();

        let mut manager = NetworkLifecycle::from_file(&network_path).unwrap();
        assert!(manager.can_switch_mode());
        assert_eq!(manager.backend_mode(), vpn_ipc::BackendMode::SystemProxy);
        assert_eq!(manager.route_mode(), vpn_ipc::RouteMode::Rule);

        let status = manager
            .apply_control(
                Control::SetMode {
                    mode: vpn_ipc::BackendMode::FullTun,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        let details = status.details.as_ref().unwrap();
        assert!(details.can_switch_mode);
        assert_eq!(details.backend, "wintun");
        assert_eq!(manager.backend_mode(), vpn_ipc::BackendMode::FullTun);

        let status = manager
            .apply_control(
                Control::SetRouteMode {
                    mode: vpn_ipc::RouteMode::Global,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        assert_eq!(
            status.details.as_ref().unwrap().route_mode,
            vpn_ipc::RouteMode::Global
        );

        let mut reloaded = NetworkLifecycle::from_file(&network_path).unwrap();
        assert!(reloaded.can_switch_mode());
        assert_eq!(reloaded.backend_mode(), vpn_ipc::BackendMode::FullTun);
        assert_eq!(reloaded.route_mode(), vpn_ipc::RouteMode::Global);

        reloaded
            .apply_control(
                Control::SetMode {
                    mode: vpn_ipc::BackendMode::SystemProxy,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        reloaded
            .apply_control(
                Control::SetRouteMode {
                    mode: vpn_ipc::RouteMode::Direct,
                },
                &mut |_| {},
            )
            .await
            .unwrap();

        let reloaded_again = NetworkLifecycle::from_file(&network_path).unwrap();
        assert_eq!(
            reloaded_again.backend_mode(),
            vpn_ipc::BackendMode::SystemProxy
        );
        assert_eq!(reloaded_again.route_mode(), vpn_ipc::RouteMode::Direct);
    }

    #[tokio::test]
    async fn single_backend_set_mode_rejects_unstaged_and_partial_tun_config() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":10808}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();

        let mut single = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(!single.can_switch_mode());
        assert_eq!(
            single
                .apply_control(
                    Control::SetMode {
                        mode: vpn_ipc::BackendMode::FullTun,
                    },
                    &mut |_| {},
                )
                .await
                .unwrap_err(),
            "mode unavailable in current service config"
        );

        let partial = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "tun_backend": {"mode": "wintun", "dll": dir.path().join("wintun.dll"), "uplink_index": 1},
            }))
            .unwrap(),
        );
        assert!(partial.is_err());
    }

    #[test]
    fn classify_connect_error_returns_fixed_redacted_codes() {
        let cases = [
            (
                io::Error::other("Yokaze adapter is already managed by C:\\secret\\pid"),
                "adapter_conflict",
            ),
            (
                io::Error::other("no approved uplink is available"),
                "uplink_unavailable",
            ),
            (
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Wintun already has IPv4 DNS servers",
                ),
                "route_conflict",
            ),
            (
                io::Error::other("refusing to overwrite an existing Windows row"),
                "route_conflict",
            ),
            (
                io::Error::other("expected the official Wintun 0.14.1 AMD64 DLL"),
                "wintun_error",
            ),
            (
                io::Error::other("AWG handshake deadline"),
                "awg_handshake_timeout",
            ),
            (
                io::Error::other("unknown Remnawave profile https://secret.example/sub?token=abc"),
                "policy_error",
            ),
            (
                io::Error::other("failed at C:\\Users\\secret\\core.json"),
                "core_start_failed",
            ),
            (
                io::Error::other("found an adapter with a Yokaze alias and a different identity"),
                "adapter_conflict",
            ),
            (
                io::Error::other("the journal's Wintun adapter is missing"),
                "adapter_conflict",
            ),
            (io::Error::from_raw_os_error(5010), "route_conflict"),
            (
                io::Error::other("overlapping 198.18.0.0/16 route on another interface"),
                "route_conflict",
            ),
            (
                io::Error::other("Windows did not apply the expected Wintun DNS setting"),
                "route_conflict",
            ),
            (
                io::Error::other("Wintun packet bridge stopped"),
                "wintun_error",
            ),
        ];
        for (err, expected) in cases {
            let code = classify_connect_error(&err);
            assert_eq!(code, expected);
            assert!(
                !code.contains("secret") && !code.contains("https://") && !code.contains(":\\")
            );
        }
    }

    static STAGE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn set_mode_transitions_update_wintun_flag_and_stage_without_host_mutation() {
        let _stage_lock = STAGE_LOCK.lock().await;
        set_connect_stage(ConnectStage::Idle);
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let tun_profile = dir.path().join("tun.json");
        let settings_path = dir.path().join("settings.json");
        let dll_path = dir.path().join("wintun.dll");

        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":10808}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &tun_profile,
            r#"{"inbounds":[{"protocol":"tun","tag":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();

        let mut manager = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "tun_backend": {"mode": "wintun", "dll": dll_path, "uplink_index": 1},
                "tun_core_profile": tun_profile,
                "settings": settings_path,
            }))
            .unwrap(),
        )
        .unwrap();

        assert!(!manager.uses_wintun());
        assert_eq!(manager.backend_mode(), vpn_ipc::BackendMode::SystemProxy);
        assert_eq!(current_connect_stage(), "idle");

        manager
            .apply_control(
                Control::SetMode {
                    mode: vpn_ipc::BackendMode::FullTun,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        assert!(manager.uses_wintun());
        assert_eq!(manager.backend_mode(), vpn_ipc::BackendMode::FullTun);
        assert_eq!(current_connect_stage(), "idle");

        manager
            .apply_control(
                Control::SetMode {
                    mode: vpn_ipc::BackendMode::SystemProxy,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        assert!(!manager.uses_wintun());
        assert_eq!(manager.backend_mode(), vpn_ipc::BackendMode::SystemProxy);
        assert!(manager.adapter_luid().is_none());
        assert_eq!(current_connect_stage(), "idle");
    }

    #[tokio::test]
    async fn connect_stage_guard_records_and_resets_stage() {
        let _stage_lock = STAGE_LOCK.lock().await;
        set_connect_stage(ConnectStage::Idle);
        assert_eq!(current_connect_stage(), "idle");
        {
            let _guard = ConnectStageGuard::new(ConnectStage::Idle);
            set_connect_stage(ConnectStage::BridgeStart);
            assert_eq!(current_connect_stage(), "bridge_start");
            set_connect_stage(ConnectStage::JournalApply);
            assert_eq!(current_connect_stage(), "journal_apply");
        }
        assert_eq!(current_connect_stage(), "idle");
    }

    #[tokio::test]
    async fn explain_route_control_evaluates_offline_and_validates_inputs_without_events() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &remnawave_profile,
            r#"
proxies:
  - {name: nl-01, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [nl-01]}
rules:
  - PROCESS-NAME,discord.exe,Proxy
  - DOMAIN,direct.example,DIRECT
  - MATCH,Proxy
"#,
        )
        .unwrap();

        let mut manager = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "remnawave": {"profile": remnawave_profile},
            }))
            .unwrap(),
        )
        .unwrap();

        let status = manager
            .apply_control(
                Control::ExplainRoute {
                    host: Some("direct.example".into()),
                    process: Some("discord.exe".into()),
                    port: Some(443),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        let explained = status
            .details
            .as_ref()
            .and_then(|d| d.route_explanation.as_ref())
            .unwrap();
        assert_eq!(explained.rule_line, Some(1));
        assert_eq!(explained.rule.as_deref(), Some("PROCESS-NAME"));
        assert_eq!(explained.target.as_deref(), Some("Proxy"));
        assert_eq!(explained.group.as_deref(), Some("Proxy"));
        assert_eq!(explained.node.as_deref(), Some("nl-01"));
        assert_eq!(explained.transport.as_deref(), Some("VLESS RAW"));
        assert!(manager.events.is_empty());

        manager
            .apply_control(
                Control::SetRouteMode {
                    mode: vpn_ipc::RouteMode::Direct,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        let direct_status = manager
            .apply_control(
                Control::ExplainRoute {
                    host: Some("other.example".into()),
                    process: Some("discord.exe".into()),
                    port: None,
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        let direct_explained = direct_status
            .details
            .as_ref()
            .and_then(|d| d.route_explanation.as_ref())
            .unwrap();
        assert_eq!(direct_explained.rule.as_deref(), Some("RouteMode::Direct"));
        assert_eq!(direct_explained.target.as_deref(), Some("DIRECT"));
        assert!(manager.events.is_empty());

        // Reject oversized or control-char inputs cleanly.
        assert_eq!(
            manager
                .apply_control(
                    Control::ExplainRoute {
                        host: Some("a".repeat(254)),
                        process: None,
                        port: None,
                        tcp: true,
                    },
                    &mut |_| {},
                )
                .await
                .unwrap_err(),
            "invalid host"
        );
        assert_eq!(
            manager
                .apply_control(
                    Control::ExplainRoute {
                        host: Some("bad\nhost.example".into()),
                        process: None,
                        port: None,
                        tcp: true,
                    },
                    &mut |_| {},
                )
                .await
                .unwrap_err(),
            "invalid host"
        );
        assert_eq!(
            manager
                .apply_control(
                    Control::ExplainRoute {
                        host: Some("ok.example".into()),
                        process: Some("p".repeat(129)),
                        port: None,
                        tcp: true,
                    },
                    &mut |_| {},
                )
                .await
                .unwrap_err(),
            "invalid process name"
        );
    }

    #[tokio::test]
    async fn connections_details_enriches_flows_and_clears_on_disconnect() {
        let _stage_lock = STAGE_LOCK.lock().await;
        let target_server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_server.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = target_server.accept().await.unwrap();
            let mut buf = [0u8; 4];
            let _ = sock.read_exact(&mut buf).await;
            let _ = sock.write_all(b"pong").await;
        });

        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0,"tag":"http"}],"outbounds":[{"protocol":"freedom","tag":"default"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &remnawave_profile,
            r#"
proxies:
  - {name: nl-01, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [nl-01]}
rules:
  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve
  - MATCH,Proxy
"#,
        )
        .unwrap();

        let mut manager = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "remnawave": {"profile": remnawave_profile},
            }))
            .unwrap(),
        )
        .unwrap();

        manager.connect(None).await.unwrap();
        let proxy_addr = manager.proxy_address().unwrap();
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
        );
        client.write_all(connect_req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 64];
        let n = client.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200"));
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        let status = manager
            .apply_control(Control::Connections { after: 0 }, &mut |_| {})
            .await
            .unwrap();
        let details = status.details.as_ref().unwrap();
        let conn = details
            .connections
            .iter()
            .find(|c| c.destination == "127.0.0.1" && c.port == target_port)
            .expect("expected loopback connection in details");
        assert_eq!(conn.outbound.as_deref(), Some("DIRECT"));
        assert_eq!(conn.rule_line, Some(1));
        assert_eq!(conn.rule.as_deref(), Some("IP-CIDR"));
        assert_eq!(conn.target.as_deref(), Some("DIRECT"));
        let proc_name = conn
            .process
            .as_deref()
            .expect("expected loopback process basename attribution");
        assert!(!proc_name.contains(":\\") && !proc_name.contains('/'));
        assert!(proc_name.ends_with(".exe"));

        // Live ExplainRoute uses the active TunPolicy.
        let explain = manager
            .apply_control(
                Control::ExplainRoute {
                    host: Some("127.0.0.1".into()),
                    process: None,
                    port: Some(target_port),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        let route = explain
            .details
            .as_ref()
            .and_then(|d| d.route_explanation.as_ref())
            .unwrap();
        assert_eq!(route.rule_line, Some(1));
        assert_eq!(route.rule.as_deref(), Some("IP-CIDR"));
        assert_eq!(route.target.as_deref(), Some("DIRECT"));

        drop(client);
        server_task.await.unwrap();
        manager.disconnect().await.unwrap();
        assert!(
            manager
                .flow_meta
                .lookup(true, "127.0.0.1", target_port)
                .is_none()
        );
    }

    #[tokio::test]
    async fn set_domain_rules_routes_explain_and_persists_without_host_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        let settings_file = dir.path().join("settings.json");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0,"tag":"http"}],"outbounds":[{"protocol":"freedom","tag":"default"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &remnawave_profile,
            r#"
proxies:
  - {name: de-01, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: se-01, type: vless, server: 127.0.0.1, port: 443, uuid: 22222222-2222-2222-2222-222222222222, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [de-01, se-01]}
rules:
  - MATCH,Proxy
"#,
        )
        .unwrap();

        let mut manager = NetworkLifecycle::new(
            serde_json::from_value(serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": proxy_profile,
                "settings": settings_file,
                "remnawave": {"profile": remnawave_profile},
            }))
            .unwrap(),
        )
        .unwrap();

        assert!(
            manager
                .apply_control(
                    Control::SetDomainRules {
                        rules: vec![vpn_ipc::DomainRule {
                            service: "Bad".into(),
                            suffix: "not_a_host".into(),
                            target: "se-01".into(),
                        }],
                    },
                    &mut |_| {},
                )
                .await
                .is_err()
        );

        manager
            .apply_control(
                Control::SetDomainRules {
                    rules: vec![
                        vpn_ipc::DomainRule {
                            service: "ChatGPT".into(),
                            suffix: "chatgpt.com".into(),
                            target: "se-01".into(),
                        },
                        vpn_ipc::DomainRule {
                            service: "YouTube".into(),
                            suffix: "youtube.com".into(),
                            target: "DIRECT".into(),
                        },
                    ],
                },
                &mut |_| {},
            )
            .await
            .unwrap();

        let chat = manager
            .apply_control(
                Control::ExplainRoute {
                    host: Some("api.chatgpt.com".into()),
                    process: None,
                    port: Some(443),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap()
            .details
            .unwrap()
            .route_explanation
            .unwrap();
        assert_eq!(chat.rule.as_deref(), Some("Service: ChatGPT"));
        assert_eq!(chat.node.as_deref(), Some("se-01"));

        let yt = manager
            .apply_control(
                Control::ExplainRoute {
                    host: Some("www.youtube.com".into()),
                    process: None,
                    port: Some(443),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap()
            .details
            .unwrap()
            .route_explanation
            .unwrap();
        assert_eq!(yt.rule.as_deref(), Some("Service: YouTube"));
        assert_eq!(yt.target.as_deref(), Some("DIRECT"));
    }

    #[tokio::test]
    async fn offline_select_group_persists_and_survives_node_removal_on_reload() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        let groups_file = dir.path().join("groups.json");
        let settings_file = dir.path().join("settings.json");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0,"tag":"http"}],"outbounds":[{"protocol":"freedom","tag":"default"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &remnawave_profile,
            r#"
proxies:
  - {name: de-01, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: se-01, type: vless, server: 127.0.0.1, port: 443, uuid: 22222222-2222-2222-2222-222222222222, udp: true}
  - {name: old-node, type: vless, server: 127.0.0.1, port: 443, uuid: 33333333-3333-3333-3333-333333333333, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [de-01, se-01]}
  - {name: YouTube, type: select, proxies: [de-01, old-node]}
rules:
  - DOMAIN-SUFFIX,youtube.com,YouTube
  - MATCH,Proxy
"#,
        )
        .unwrap();

        let config_json = serde_json::json!({
            "backend": {"mode": "system_proxy"},
            "core_profile": proxy_profile,
            "settings": settings_file,
            "remnawave": {
                "profile": remnawave_profile,
                "selections": groups_file,
            },
        });
        let mut manager =
            NetworkLifecycle::new(serde_json::from_value(config_json.clone()).unwrap()).unwrap();

        // Invalid member must still be rejected while disconnected.
        assert!(
            manager
                .apply_control(
                    Control::SelectGroup {
                        group: "Proxy".into(),
                        member: "ghost".into(),
                    },
                    &mut |_| {},
                )
                .await
                .is_err()
        );

        // Selecting groups while disconnected persists atomically to groups.json.
        manager
            .apply_control(
                Control::SelectGroup {
                    group: "Proxy".into(),
                    member: "se-01".into(),
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        manager
            .apply_control(
                Control::SelectGroup {
                    group: "YouTube".into(),
                    member: "old-node".into(),
                },
                &mut |_| {},
            )
            .await
            .unwrap();

        let saved = crate::policy::read_selections(&groups_file).unwrap();
        assert_eq!(saved.get("Proxy").map(String::as_str), Some("se-01"));
        assert_eq!(saved.get("YouTube").map(String::as_str), Some("old-node"));

        let explain = manager
            .apply_control(
                Control::ExplainRoute {
                    host: Some("example.test".into()),
                    process: None,
                    port: Some(443),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap()
            .details
            .unwrap()
            .route_explanation
            .unwrap();
        assert_eq!(explain.node.as_deref(), Some("se-01"));

        // Provider updates subscription and removes `old-node`: Proxy keeps `se-01`,
        // YouTube gracefully falls back to `de-01` instead of failing load.
        std::fs::write(
            &remnawave_profile,
            r#"
proxies:
  - {name: de-01, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: se-01, type: vless, server: 127.0.0.1, port: 443, uuid: 22222222-2222-2222-2222-222222222222, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [de-01, se-01]}
  - {name: YouTube, type: select, proxies: [de-01, se-01]}
rules:
  - DOMAIN-SUFFIX,youtube.com,YouTube
  - MATCH,Proxy
"#,
        )
        .unwrap();

        let mut restarted =
            NetworkLifecycle::new(serde_json::from_value(config_json).unwrap()).unwrap();
        let proxy_after = restarted
            .apply_control(
                Control::ExplainRoute {
                    host: Some("example.test".into()),
                    process: None,
                    port: Some(443),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap()
            .details
            .unwrap()
            .route_explanation
            .unwrap();
        assert_eq!(proxy_after.node.as_deref(), Some("se-01"));

        let yt_after = restarted
            .apply_control(
                Control::ExplainRoute {
                    host: Some("www.youtube.com".into()),
                    process: None,
                    port: Some(443),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap()
            .details
            .unwrap()
            .route_explanation
            .unwrap();
        assert_eq!(yt_after.node.as_deref(), Some("de-01"));
    }

    #[tokio::test]
    async fn cleared_domain_and_app_rules_do_not_resurrect_from_network_json_on_restart() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        let settings_file = dir.path().join("settings.json");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0,"tag":"http"}],"outbounds":[{"protocol":"freedom","tag":"default"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &remnawave_profile,
            "proxies:\n  - {name: de-01, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [de-01]}\nrules:\n  - MATCH,Proxy\n",
        )
        .unwrap();
        // Legacy RC1 settings.json without domain_rules / app_rules keys still falls back to network.json.
        std::fs::write(
            &settings_file,
            r#"{"profile":"default","gaming":false,"auto_connect":false}"#,
        )
        .unwrap();

        let config_json = serde_json::json!({
            "backend": {"mode": "system_proxy"},
            "core_profile": proxy_profile,
            "settings": settings_file,
            "remnawave": {
                "profile": remnawave_profile,
                "domain_rules": [{"service": "Twitch", "suffix": "twitch.tv", "target": "DIRECT"}],
                "app_rules": [{"app": "steam.exe", "target": "DIRECT"}],
            },
        });
        let mut manager =
            NetworkLifecycle::new(serde_json::from_value(config_json.clone()).unwrap()).unwrap();
        assert_eq!(manager.domain_rules.read().unwrap().len(), 1);
        assert_eq!(manager.app_rules.read().unwrap().len(), 1);

        // Explicitly clearing rules persists empty arrays to settings.json.
        manager
            .apply_control(Control::SetDomainRules { rules: vec![] }, &mut |_| {})
            .await
            .unwrap();
        manager
            .apply_control(Control::SetAppRules { rules: vec![] }, &mut |_| {})
            .await
            .unwrap();

        let restarted =
            NetworkLifecycle::new(serde_json::from_value(config_json).unwrap()).unwrap();
        assert!(restarted.domain_rules.read().unwrap().is_empty());
        assert!(restarted.app_rules.read().unwrap().is_empty());
    }

    #[tokio::test]
    async fn finish_refresh_skips_pending_when_unchanged_and_reloads_live_policy() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile.yaml");
        let core = dir.path().join("core.json");
        let network = dir.path().join("network.json");

        std::fs::write(
            &profile,
            "proxies:\n  - {name: se-01, type: direct}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [se-01, DIRECT]}\nrules:\n  - 'DOMAIN,alpha.example,PROXY'\n  - 'MATCH,DIRECT'\n",
        )
        .unwrap();
        std::fs::write(
            &core,
            r#"{"inbounds":[{"protocol":"http","tag":"http","listen":"127.0.0.1","port":0}],"outbounds":[{"tag":"base","protocol":"freedom"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &network,
            serde_json::json!({
                "backend": {"mode": "system_proxy"},
                "core_profile": core,
                "remnawave": {
                    "profile": profile,
                    "import_dns": false
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut manager = NetworkLifecycle::from_file(&network).unwrap();
        manager.connect(None).await.unwrap();
        let started = manager.connected_since.unwrap();

        // Unchanged YAML refresh does not trigger pending reload.
        manager.finish_refresh(Some(false));
        assert_eq!(manager.refresh_state, "up_to_date");
        assert!(!manager.refresh_pending);

        // Changed YAML marks pending reload, and ApplySubscription hot-reloads in place.
        std::fs::write(
            &profile,
            "proxies:\n  - {name: se-01, type: direct}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [se-01, DIRECT]}\nrules:\n  - 'DOMAIN,beta.example,PROXY'\n  - 'MATCH,DIRECT'\n",
        )
        .unwrap();
        manager.finish_refresh(Some(true));
        assert_eq!(manager.refresh_state, "published");
        assert!(manager.refresh_pending);

        manager
            .apply_control(Control::ApplySubscription, &mut |_| {})
            .await
            .unwrap();
        assert!(manager.connected());
        assert!(!manager.refresh_pending);
        assert_eq!(manager.connected_since, Some(started));

        let beta = manager
            .apply_control(
                Control::ExplainRoute {
                    host: Some("beta.example".into()),
                    process: None,
                    port: Some(443),
                    tcp: true,
                },
                &mut |_| {},
            )
            .await
            .unwrap()
            .details
            .unwrap()
            .route_explanation
            .unwrap();
        assert_eq!(beta.node.as_deref(), Some("se-01"));

        manager.disconnect().await.unwrap();
    }

    #[test]
    fn should_clear_direct_offload_preserves_proxy_to_proxy_and_clears_direct_or_unknown() {
        use crate::policy::ResolvedTarget::{Direct, Node};

        let nl = Node("NL-01".into());
        let de = Node("DE-01".into());

        // Switching between two proxy nodes never changes DIRECT offload routes.
        assert!(!should_clear_direct_offload(Some(&nl), Some(&de)));
        assert!(!should_clear_direct_offload(Some(&nl), Some(&nl)));

        // Any transition involving DIRECT or unknown targets clears offload routes.
        assert!(should_clear_direct_offload(Some(&nl), Some(&Direct)));
        assert!(should_clear_direct_offload(Some(&Direct), Some(&de)));
        assert!(should_clear_direct_offload(Some(&Direct), Some(&Direct)));
        assert!(should_clear_direct_offload(None, Some(&de)));
        assert!(should_clear_direct_offload(Some(&nl), None));
        assert!(should_clear_direct_offload(None, None));
    }

    #[tokio::test]
    async fn switch_and_select_group_migrate_affected_flows_and_preserve_offload_and_flow_meta() {
        let _stage_lock = STAGE_LOCK.lock().await;
        let id = uuid::Uuid::new_v4();

        async fn spawn_mock_vless(id: uuid::Uuid) -> (u16, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut head = [0u8; 18];
                        if socket.read_exact(&mut head).await.is_err() {
                            return;
                        }
                        if head[0] != 0 || &head[1..17] != id.as_bytes() {
                            return;
                        }
                        let addon_len = usize::from(head[17]);
                        if addon_len > 0 {
                            let mut addon = vec![0u8; addon_len];
                            if socket.read_exact(&mut addon).await.is_err() {
                                return;
                            }
                        }
                        let mut cmd_port_atype = [0u8; 4];
                        if socket.read_exact(&mut cmd_port_atype).await.is_err() {
                            return;
                        }
                        let dst_port = u16::from_be_bytes([cmd_port_atype[1], cmd_port_atype[2]]);
                        match cmd_port_atype[3] {
                            1 => {
                                let mut ip = [0u8; 4];
                                if socket.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                            }
                            2 => {
                                let Ok(len) = socket.read_u8().await else {
                                    return;
                                };
                                let mut domain = vec![0u8; usize::from(len)];
                                if socket.read_exact(&mut domain).await.is_err() {
                                    return;
                                }
                            }
                            3 => {
                                let mut ip = [0u8; 16];
                                if socket.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                            }
                            _ => return,
                        }
                        if dst_port == 80 {
                            let mut req = Vec::new();
                            let mut chunk = [0u8; 256];
                            loop {
                                match socket.read(&mut chunk).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => {
                                        req.extend_from_slice(&chunk[..n]);
                                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = socket
                                .write_all(b"\x00\x00HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let _ = socket.write_all(b"\x00\x00ready").await;
                            let mut sink = [0u8; 64];
                            loop {
                                match socket.read(&mut sink).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {}
                                }
                            }
                        }
                    });
                }
            });
            (port, task)
        }

        let (nl_port, nl_task) = spawn_mock_vless(id).await;
        let (de_port, de_task) = spawn_mock_vless(id).await;

        let direct_server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_port = direct_server.local_addr().unwrap().port();
        let direct_task = tokio::spawn(async move {
            let (mut sock, _) = direct_server.accept().await.unwrap();
            let mut buf = [0u8; 4];
            if sock.read_exact(&mut buf).await.is_ok() {
                let _ = sock.write_all(b"pong").await;
            }
            if sock.read_exact(&mut buf).await.is_ok() {
                let _ = sock.write_all(b"stay").await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let proxy_profile = dir.path().join("proxy.json");
        let remnawave_profile = dir.path().join("remnawave.yaml");
        std::fs::write(
            &proxy_profile,
            r#"{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":0,"tag":"http"}],"outbounds":[{"protocol":"freedom","tag":"default"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &remnawave_profile,
            format!(
                r#"
proxies:
  - {{name: NL-01, type: vless, server: 127.0.0.1, port: {nl_port}, uuid: {id}, udp: true}}
  - {{name: DE-01, type: vless, server: 127.0.0.1, port: {de_port}, uuid: {id}, udp: true}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [NL-01, DE-01, DIRECT]}}
rules:
  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve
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

        // Attach mock offload manager with an active DIRECT /32 route.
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
        let direct_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        offload_mgr.offload_ips(&[direct_ip]);
        assert_eq!(offload_mgr.count(), 1);
        manager.kernel_offload = Some(offload_mgr.clone());

        let proxy_addr = manager.proxy_address().unwrap();

        // Open a DIRECT connection through the local proxy.
        let mut direct_client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{direct_port} HTTP/1.1\r\nHost: 127.0.0.1:{direct_port}\r\n\r\n"
        );
        direct_client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 64];
        let n = direct_client.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200"));
        direct_client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        direct_client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");

        // Open a proxied connection through PROXY -> NL-01.
        let mut proxied_client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        proxied_client
            .write_all(b"CONNECT proxied.example:443 HTTP/1.1\r\nHost: proxied.example:443\r\n\r\n")
            .await
            .unwrap();
        let n = proxied_client.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200"));
        let mut ready = [0u8; 5];
        proxied_client.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");

        // Confirm flow_meta recorded both flows.
        assert!(
            manager
                .flow_meta
                .lookup(true, "proxied.example", 443)
                .is_some()
        );
        assert!(
            manager
                .flow_meta
                .lookup(true, "127.0.0.1", direct_port)
                .is_some()
        );

        // Proxy -> Proxy switch() migrates the PROXY flow, keeps DIRECT alive, preserves offload & flow_meta.
        manager.switch("DE-01").await.unwrap();
        let mut eof_buf = [0u8; 16];
        let migrated_read = timeout(Duration::from_secs(2), proxied_client.read(&mut eof_buf))
            .await
            .expect("proxied flow should close promptly on switch");
        assert!(
            matches!(migrated_read, Ok(0) | Err(_)),
            "expected proxied flow to be closed after switch, got {migrated_read:?}"
        );

        // DIRECT flow remains completely undisturbed after Proxy -> Proxy switch.
        direct_client.write_all(b"more").await.unwrap();
        let mut stay = [0u8; 4];
        direct_client.read_exact(&mut stay).await.unwrap();
        assert_eq!(&stay, b"stay");

        // Offload route and warm flow_meta are preserved across Proxy -> Proxy switch.
        assert_eq!(offload_mgr.count(), 1);
        assert_eq!(mock_offload.removals.load(Ordering::Relaxed), 0);
        assert!(
            manager
                .flow_meta
                .lookup(true, "proxied.example", 443)
                .is_some()
        );

        // SelectGroup Proxy -> DIRECT clears offload, preserves flow_meta.
        manager
            .apply_control(
                Control::SelectGroup {
                    group: "PROXY".into(),
                    member: "DIRECT".into(),
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        assert_eq!(offload_mgr.count(), 0);
        assert_eq!(mock_offload.removals.load(Ordering::Relaxed), 1);
        assert!(
            manager
                .flow_meta
                .lookup(true, "proxied.example", 443)
                .is_some()
        );

        // SelectGroup DIRECT -> Proxy clears offload so newly-proxied traffic stops bypassing TUN.
        offload_mgr.offload_ips(&[direct_ip]);
        assert_eq!(offload_mgr.count(), 1);
        manager
            .apply_control(
                Control::SelectGroup {
                    group: "PROXY".into(),
                    member: "NL-01".into(),
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        assert_eq!(offload_mgr.count(), 0);
        assert_eq!(mock_offload.removals.load(Ordering::Relaxed), 2);

        // SelectGroup Proxy -> Proxy preserves offload.
        offload_mgr.offload_ips(&[direct_ip]);
        assert_eq!(offload_mgr.count(), 1);
        manager
            .apply_control(
                Control::SelectGroup {
                    group: "PROXY".into(),
                    member: "DE-01".into(),
                },
                &mut |_| {},
            )
            .await
            .unwrap();
        assert_eq!(offload_mgr.count(), 1);
        assert_eq!(mock_offload.removals.load(Ordering::Relaxed), 2);

        drop(direct_client);
        drop(proxied_client);
        direct_task.await.unwrap();
        nl_task.abort();
        de_task.abort();
        manager.disconnect().await.unwrap();
    }

    #[test]
    fn fake_ip_store_round_trips_and_filters_expired_entries() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let entries = vec![
            PersistedFakeIpEntry {
                domain: "expired-equal.test".into(),
                ip: std::net::Ipv4Addr::new(198, 18, 0, 10),
                expires_unix_secs: 1_000,
            },
            PersistedFakeIpEntry {
                domain: "expired-past.test".into(),
                ip: std::net::Ipv4Addr::new(198, 18, 0, 11),
                expires_unix_secs: 999,
            },
            PersistedFakeIpEntry {
                domain: "fresh.test".into(),
                ip: std::net::Ipv4Addr::new(198, 18, 0, 12),
                expires_unix_secs: 1_001,
            },
            PersistedFakeIpEntry {
                domain: "later.test".into(),
                ip: std::net::Ipv4Addr::new(198, 18, 0, 13),
                expires_unix_secs: 5_000,
            },
        ];

        save_fake_ip_entries(&settings, &entries).unwrap();
        assert!(fake_ip_path(&settings).is_file());

        let loaded = load_fake_ip_entries(&settings, 1_000);
        assert_eq!(loaded, entries[2..]);
    }

    #[test]
    fn fake_ip_store_fails_safe_on_missing_corrupt_or_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let path = fake_ip_path(&settings);

        // Missing file returns empty without error.
        assert!(load_fake_ip_entries(&settings, 1_000).is_empty());

        // Corrupt JSON returns empty without error.
        std::fs::write(&path, b"{not valid json").unwrap();
        assert!(load_fake_ip_entries(&settings, 1_000).is_empty());

        // Oversized sidecar (> 256 KiB) is rejected safely.
        let oversized = vec![b' '; FAKE_IP_STORE_MAX_BYTES + 1];
        std::fs::write(&path, oversized).unwrap();
        assert!(load_fake_ip_entries(&settings, 1_000).is_empty());
    }

    #[test]
    fn fake_ip_store_bounds_entry_count_to_max_limit() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let total = FAKE_IP_STORE_MAX_ENTRIES + 500;
        let entries: Vec<PersistedFakeIpEntry> = (0..total)
            .map(|i| PersistedFakeIpEntry {
                domain: format!("d{i}.t"),
                ip: std::net::Ipv4Addr::new(198, 18, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8),
                expires_unix_secs: 2_000,
            })
            .collect();

        save_fake_ip_entries(&settings, &entries).unwrap();
        let size = std::fs::metadata(fake_ip_path(&settings)).unwrap().len() as usize;
        assert!(size <= FAKE_IP_STORE_MAX_BYTES);

        let loaded = load_fake_ip_entries(&settings, 1_000);
        assert_eq!(loaded.len(), FAKE_IP_STORE_MAX_ENTRIES);
        assert_eq!(loaded[0], entries[0]);
        assert_eq!(
            loaded[FAKE_IP_STORE_MAX_ENTRIES - 1],
            entries[FAKE_IP_STORE_MAX_ENTRIES - 1]
        );
    }

    #[test]
    fn tun_config_json_with_route_only_sniffing_parses_cleanly_and_defaults_populate() {
        let json_with_sniffing = r#"{
            "inbounds": [{
                "protocol": "tun",
                "tag": "tun",
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": true
                }
            }],
            "outbounds": [{"protocol": "freedom"}]
        }"#;
        let parsed = xray_config::parse_xray_json(json_with_sniffing)
            .expect("TUN config JSON with routeOnly sniffing must parse");
        assert!(
            parsed.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            parsed.diagnostics
        );
        let sniffing = parsed.config.inbounds[0]
            .sniffing
            .as_ref()
            .expect("sniffing config must be present");
        assert!(sniffing.enabled);
        assert!(sniffing.route_only);
        assert_eq!(
            sniffing.dest_override,
            vec![
                xray_config::SniffingDestination::Http,
                xray_config::SniffingDestination::Tls,
                xray_config::SniffingDestination::Quic,
            ]
        );

        // Plain TUN profile without explicit sniffing gets default routeOnly sniffing.
        let mut bare = xray_config::parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun","tag":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap()
        .config;
        assert!(bare.inbounds[0].sniffing.is_none());
        ensure_tun_sniffing(&mut bare);
        let applied = bare.inbounds[0].sniffing.as_ref().unwrap();
        assert!(applied.enabled);
        assert!(applied.route_only);
        assert_eq!(
            applied.dest_override,
            vec![
                xray_config::SniffingDestination::Http,
                xray_config::SniffingDestination::Tls,
                xray_config::SniffingDestination::Quic,
            ]
        );
    }

    #[tokio::test]
    async fn details_surface_live_core_telemetry_and_reset_on_disconnect() {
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
  - {{name: NL-01, type: vless, server: 127.0.0.1, port: 443, uuid: {id}, udp: true}}
  - {{name: DE-01, type: vless, server: 127.0.0.1, port: 443, uuid: {id}, udp: true}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [NL-01, DE-01]}}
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

        // Disconnected: all live telemetry options must be None.
        let offline = manager.details(None, None, None);
        assert_eq!(offline.effective_pmtu, None);
        assert_eq!(offline.offload_routes, None);
        assert_eq!(offline.failover_switches, None);
        assert_eq!(offline.kernel_offload_routes, 0);

        // SystemProxy does not report a TUN PMTU.
        assert_eq!(manager.active_effective_pmtu(0), None);
        assert_eq!(manager.active_effective_pmtu(1380), None);

        manager.connect(None).await.unwrap();
        let connected = manager.details(None, None, None);
        assert_eq!(connected.effective_pmtu, None);
        assert_eq!(connected.offload_routes, None);
        assert_eq!(connected.failover_switches, Some(0));

        // Attach mock offload manager: reports Some(0) when active with 0 routes, then Some(1).
        let mock_offload = Arc::new(offload::MockOffloadBackend::new());
        let offload_mgr = Arc::new(offload::KernelOffloadManager::with_backend(
            mock_offload,
            Some((
                42,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            )),
            None,
            Default::default(),
        ));
        manager.kernel_offload = Some(offload_mgr.clone());
        manager.effective_pmtu = Some(9000);
        assert_eq!(manager.details(None, None, None).offload_routes, Some(0));
        assert_eq!(manager.details(None, None, None).effective_pmtu, Some(9000));

        let direct_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(offload_mgr.offload_ips(&[direct_ip]), 1);
        let with_route = manager.details(None, None, None);
        assert_eq!(with_route.offload_routes, Some(1));
        assert_eq!(with_route.kernel_offload_routes, 1);

        // Committed auto-failover increments failover_switches.
        let committed = manager.apply_failover_outcome(
            failover::FailoverProbeOutcome {
                session: manager.session,
                group: "PROXY".into(),
                from_node: "NL-01".into(),
                selected: Some(failover::FailoverCandidate {
                    member: "DE-01".into(),
                    node: "DE-01".into(),
                    delay_ms: Some(18),
                }),
                probed_count: 1,
            },
            std::time::Instant::now(),
        );
        assert!(committed);
        assert_eq!(manager.details(None, None, None).failover_switches, Some(1));

        // Disconnect resets all live telemetry back to None and clears failover_switches.
        manager.disconnect().await.unwrap();
        let after_disconnect = manager.details(None, None, None);
        assert_eq!(after_disconnect.effective_pmtu, None);
        assert_eq!(after_disconnect.offload_routes, None);
        assert_eq!(after_disconnect.failover_switches, None);
        assert_eq!(after_disconnect.kernel_offload_routes, 0);
        assert_eq!(manager.failover_switches, 0);
    }
}
