use clap::{Args as ClapArgs, Parser, Subcommand};
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};
use vpn_host::{
    identity::ProcessIdentity,
    network::owners::{Attribution, lookup_tcp, lookup_udp},
};
use vpn_ipc::{
    Command, Control,
    pipe::{Client, DEFAULT_PIPE},
};
use vpn_subscription::rules::{RouteInput, RoutePolicy};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = DEFAULT_PIPE)]
    pipe: String,
    /// Trusted foreground service PID. The default pipe otherwise uses the SCM.
    #[arg(long)]
    server_pid: Option<u32>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    Status,
    Watch,
    Connect {
        #[arg(long)]
        outbound: Option<String>,
    },
    Disconnect,
    Select {
        outbound: String,
    },
    Profiles,
    UseProfile {
        profile: String,
    },
    Diagnostics,
    /// Lease the current user's LAN proxy while the verified service remains connected.
    SystemProxy {
        journal: PathBuf,
    },
    RecoverProxy {
        journal: PathBuf,
    },
    Service {
        #[command(subcommand)]
        command: Scm,
    },
    ExportDiagnostics {
        file: PathBuf,
    },
    Connections {
        #[arg(long, default_value_t = 0)]
        after: u64,
    },
    CloseConnection {
        session: u64,
        id: u64,
    },
    Groups {
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    SelectGroup {
        group: String,
        member: String,
    },
    RefreshSubscription,
    Preferences {
        #[arg(long,action=clap::ArgAction::Set)]
        gaming: bool,
        #[arg(long,action=clap::ArgAction::Set)]
        auto_connect: bool,
    },
    SetMode {
        #[arg(value_enum)]
        mode: CliBackendMode,
    },
    RouteMode {
        #[arg(value_enum)]
        mode: CliRouteMode,
    },
    Probe,
    /// Summarize an existing network journal without editing network settings.
    JournalStatus {
        file: PathBuf,
    },
    /// Validate a local Wintun configuration without applying it.
    WintunPreflight {
        file: PathBuf,
    },
    /// Recover only verified Yokaze address, route and DNS rows with the service stopped.
    RecoverNetwork {
        file: PathBuf,
    },
    /// Remove verified Yokaze lab guard filters with the service stopped.
    #[cfg(feature = "experimental-persistent-guard")]
    GuardRecover {
        #[arg(long, required = true)]
        isolated_lab: bool,
    },
    /// Validate the shape and preview a local Mihomo YAML without applying it.
    PreviewProfile {
        file: PathBuf,
    },
    /// Validate AWG fields in a local Mihomo profile or native .conf without printing credentials.
    PreviewAwg {
        file: PathBuf,
    },
    /// Fetch and validate a subscription using credentials from a local JSON file.
    RefreshProfile {
        config: PathBuf,
        source: PathBuf,
    },
    /// Run a loopback browser proxy with one working VLESS node from local YAML.
    BrowserProxy {
        file: PathBuf,
    },
    /// Evaluate an ordered local rule list without routing traffic or querying DNS.
    ExplainRoute(ExplainRoute),
    /// Ask Windows for the owner of a TCP tuple or UDP local endpoint.
    FlowOwner {
        #[arg(long)]
        local: SocketAddr,
        /// When present, query TCP using the complete tuple.
        #[arg(long)]
        remote: Option<SocketAddr>,
    },
}

fn service_pid() -> io::Result<u32> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    for service in ["Yokaze", "NexusVpn"] {
        match manager.open_service(service, ServiceAccess::QUERY_STATUS) {
            Ok(service) => {
                let info = service.query_status().map_err(io::Error::other)?;
                if info.current_state == ServiceState::Running
                    && let Some(pid) = info.process_id.filter(|&pid| pid != 0)
                {
                    return Ok(pid);
                }
            }
            Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(1060) => {}
            Err(error) => return Err(io::Error::other(error)),
        }
    }
    Err(io::Error::other(
        "no trusted running Yokaze service found in SCM",
    ))
}

#[derive(ClapArgs)]
struct ExplainRoute {
    file: PathBuf,
    #[arg(long, required_unless_present = "ip")]
    host: Option<String>,
    #[arg(long, required_unless_present = "host")]
    ip: Option<IpAddr>,
    #[arg(long)]
    process_name: Option<String>,
    #[arg(long)]
    process_path: Option<String>,
    #[arg(long, value_enum)]
    network: Option<FlowNetwork>,
    #[arg(long)]
    destination_port: Option<u16>,
    /// Map a rule provider name to a local cache file. Repeat for each provider.
    #[arg(long, value_parser = parse_provider, value_name = "NAME=PATH")]
    mrs: Vec<(String, PathBuf)>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum FlowNetwork {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum CliBackendMode {
    #[value(alias = "system_proxy")]
    SystemProxy,
    #[value(alias = "full_tun")]
    FullTun,
}

impl From<CliBackendMode> for vpn_ipc::BackendMode {
    fn from(mode: CliBackendMode) -> Self {
        match mode {
            CliBackendMode::SystemProxy => Self::SystemProxy,
            CliBackendMode::FullTun => Self::FullTun,
        }
    }
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum CliRouteMode {
    Rule,
    Global,
    Direct,
}

impl From<CliRouteMode> for vpn_ipc::RouteMode {
    fn from(mode: CliRouteMode) -> Self {
        match mode {
            CliRouteMode::Rule => Self::Rule,
            CliRouteMode::Global => Self::Global,
            CliRouteMode::Direct => Self::Direct,
        }
    }
}

fn parse_provider(value: &str) -> Result<(String, PathBuf), &'static str> {
    let (name, path) = value.split_once('=').ok_or("expected NAME=PATH")?;
    if name.is_empty() || path.is_empty() {
        return Err("provider name and path must be nonempty");
    }
    Ok((name.into(), path.into()))
}

fn explain(options: ExplainRoute) -> Result<(), Box<dyn std::error::Error>> {
    let mut providers = BTreeMap::new();
    for (name, path) in options.mrs {
        if providers.insert(name, path).is_some() {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "duplicate provider mapping").into(),
            );
        }
    }
    let policy = RoutePolicy::load(&options.file, &providers)?;
    let result = policy.decide(RouteInput {
        host: options.host.as_deref(),
        ip: options.ip,
        process_name: options.process_name.as_deref(),
        process_path: options.process_path.as_deref(),
        network: options.network.map(|network| match network {
            FlowNetwork::Tcp => vpn_subscription::rules::Network::Tcp,
            FlowNetwork::Udp => vpn_subscription::rules::Network::Udp,
        }),
        destination_port: options.destination_port,
        process_resolved: false,
    });
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Args {
        pipe,
        action,
        server_pid,
    } = Args::parse();
    match action {
        Action::Service { command } => manage_service(command)?,
        Action::RecoverProxy { journal } => vpn_host::system_proxy::recover(&journal)?,
        Action::Status => {
            let mut client = Client::connect(&pipe).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.request(Command::GetStatus).await?)?
            );
        }
        Action::Watch => {
            let mut client = Client::connect(&pipe).await?;
            println!(
                "{}",
                serde_json::to_string(&client.request(Command::Subscribe).await?)?
            );
            loop {
                println!("{}", serde_json::to_string(&client.next_event().await?)?);
            }
        }
        Action::PreviewProfile { file } => {
            let report = vpn_subscription::preview_file(&file)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Action::PreviewAwg { file } => {
            let report = vpn_subscription::awg::preview_file(&file)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Action::RefreshProfile { config, source } => {
            let manager = vpn_host::network::NetworkLifecycle::from_file(&config)?;
            let report = manager.refresh_subscription(&source).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Action::BrowserProxy { file } => vpn_host::browser_proxy::run(&file).await?,
        Action::ExplainRoute(options) => return explain(options),
        Action::JournalStatus { file } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&vpn_host::network::journal::inspect(&file)?)?
            );
        }
        Action::WintunPreflight { file } => {
            let report =
                vpn_host::network::NetworkLifecycle::from_file(&file)?.wintun_preflight()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Action::RecoverNetwork { file } => {
            vpn_host::network::recover_network(&file)?;
            println!("{}", serde_json::json!({"lease_clear": true}));
        }
        #[cfg(feature = "experimental-persistent-guard")]
        Action::GuardRecover { isolated_lab: true } => {
            let removed = vpn_host::network::recover_persistent_guard()?;
            println!("{}", serde_json::json!({"filters_removed": removed}));
        }
        #[cfg(feature = "experimental-persistent-guard")]
        Action::GuardRecover {
            isolated_lab: false,
        } => return Err("isolated lab authorization required".into()),
        Action::FlowOwner { local, remote } => {
            let owner = if let Some(remote) = remote {
                lookup_tcp(local, remote)?
            } else {
                lookup_udp(local)?
            };
            let identity = match owner {
                Attribution::Known { pid } => ProcessIdentity::from_pid(pid.into()),
                _ => ProcessIdentity::default(),
            };
            println!(
                "{}",
                serde_json::json!({"owner": owner, "process": identity.name(), "process_path": identity.image})
            );
        }
        network => {
            let mut lease = None;
            let mut export = None;
            let command = match network {
                Action::SystemProxy { journal } => {
                    lease = Some(journal);
                    Control::Diagnostics
                }
                Action::ExportDiagnostics { file } => {
                    export = Some(file);
                    Control::Diagnostics
                }
                Action::Connections { after } => Control::Connections { after },
                Action::CloseConnection { session, id } => Control::CloseConnection { session, id },
                Action::Groups { offset } => Control::Groups { offset },
                Action::SelectGroup { group, member } => Control::SelectGroup { group, member },
                Action::RefreshSubscription => Control::RefreshSubscription,
                Action::Preferences {
                    gaming,
                    auto_connect,
                } => Control::Preferences {
                    gaming,
                    auto_connect,
                },
                Action::Connect { outbound } => Control::Connect { outbound },
                Action::Disconnect => Control::Disconnect,
                Action::Select { outbound } => Control::Select { outbound },
                Action::Profiles => Control::Profiles,
                Action::UseProfile { profile } => Control::UseProfile { profile },
                Action::Diagnostics => Control::Diagnostics,
                Action::SetMode { mode } => Control::SetMode { mode: mode.into() },
                Action::RouteMode { mode } => Control::SetRouteMode { mode: mode.into() },
                Action::Probe => Control::ProbeGroups,
                _ => unreachable!(),
            };
            let pid = match server_pid {
                Some(pid) => pid,
                None if pipe == DEFAULT_PIPE => service_pid()?,
                None => {
                    return Err(
                        io::Error::other("a custom pipe requires a trusted --server-pid").into(),
                    );
                }
            };
            let mut client = Client::connect_verified(&pipe, pid).await?;
            let status = client.control(command).await?;
            if let Some(journal) = lease {
                let endpoint = status
                    .proxy_address
                    .filter(|_| status.network == vpn_ipc::NetworkState::Connected)
                    .ok_or("connect a local System Proxy profile first")?;
                let session = status.details.as_ref().ok_or("upgrade service")?.session;
                vpn_host::system_proxy::activate(&journal, endpoint)?;
                loop {
                    tokio::select! {
                        _=tokio::signal::ctrl_c()=>break,
                        _=tokio::time::sleep(std::time::Duration::from_secs(2))=>{}
                    }
                    let Ok(mut monitor) = Client::connect_verified(&pipe, pid).await else {
                        break;
                    };
                    let Ok(next) = monitor.control(Control::Diagnostics).await else {
                        break;
                    };
                    if !journal.exists()
                        || !vpn_host::system_proxy::matches_endpoint(endpoint).unwrap_or(false)
                        || next.network != vpn_ipc::NetworkState::Connected
                        || next.proxy_address != Some(endpoint)
                        || !next.details.is_some_and(|d| d.session == session)
                    {
                        break;
                    }
                }
                vpn_host::system_proxy::recover(&journal)?;
            } else if let Some(path) = export {
                let file = std::fs::File::create_new(path)?;
                serde_json::to_writer_pretty(&file, &diagnostic_report(&status))?;
                file.sync_all()?;
            } else {
                println!("{}", serde_json::to_string_pretty(&status)?);
            }
        }
    }
    Ok(())
}

fn diagnostic_report(status: &vpn_ipc::ControlStatus) -> serde_json::Value {
    let data = status.details.as_deref();
    let mut report = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "network": status.network,
        "protection": status.protection,
        "rollback_pending": status.rollback_pending,
        "full_tun": data.map(|d| d.full_tun),
        "gaming": data.map(|d| d.gaming),
        "last_refresh_unix": data.and_then(|d| d.last_refresh_unix),
        "events": data.map(|d| &d.events),
        "metrics": data.map(|d| &d.metrics),
    });
    if let Some(map) = report.as_object_mut() {
        if let Some(pmtu) = data.and_then(|d| d.effective_pmtu) {
            map.insert("effective_pmtu".to_owned(), serde_json::json!(pmtu));
        }
        if let Some(routes) = data.and_then(|d| d.offload_routes) {
            map.insert("offload_routes".to_owned(), serde_json::json!(routes));
        }
        if let Some(switches) = data.and_then(|d| d.failover_switches) {
            map.insert("failover_switches".to_owned(), serde_json::json!(switches));
        }
    }
    if let Some(failures) = data.map(|d| &d.flow_failures).filter(|f| !f.is_empty()) {
        // Export concise, redacted flow failure summaries without user-supplied outbound labels.
        let redacted = failures
            .iter()
            .map(|f| {
                serde_json::json!({
                    "unix_seconds": f.unix_seconds,
                    "tcp": f.tcp,
                    "stage": f.stage,
                    "reason": f.reason,
                    "port": f.port,
                })
            })
            .collect();
        if let Some(map) = report.as_object_mut() {
            map.insert(
                "flow_failures".to_owned(),
                serde_json::Value::Array(redacted),
            );
        }
    }
    report
}

#[derive(Subcommand)]
enum Scm {
    Install {
        config: PathBuf,
        control_sid: String,
        #[arg(long)]
        auto: bool,
    },
    Start,
    Stop,
    Status,
    Autostart {
        #[arg(action=clap::ArgAction::Set)]
        enabled: bool,
    },
    Uninstall,
}

fn manage_service(command: Scm) -> Result<(), Box<dyn std::error::Error>> {
    use std::ptr::{null, null_mut};
    use windows_service::service::{
        ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, SERVICE_AUTO_START, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
    };
    let mut access = ServiceManagerAccess::CONNECT;
    if matches!(command, Scm::Install { .. }) {
        access |= ServiceManagerAccess::CREATE_SERVICE;
    }
    let scm = ServiceManager::local_computer(None::<&str>, access)?;
    let rights = match command {
        Scm::Install {
            config,
            control_sid,
            auto,
        } => {
            if !config.is_absolute()
                || !control_sid.strip_prefix("S-1-").is_some_and(|tail| {
                    tail.split('-')
                        .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
                })
                || control_sid.len() > 184
            {
                return Err("expected absolute local config and canonical control SID".into());
            }
            vpn_host::network::NetworkLifecycle::from_file(&config)?;
            let executable_path = std::env::current_exe()?.with_file_name("yokaze-service.exe");
            if !executable_path.is_file() {
                return Err("service executable missing".into());
            }
            let info = ServiceInfo {
                name: "Yokaze".into(),
                display_name: "Yokaze".into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: if auto {
                    ServiceStartType::AutoStart
                } else {
                    ServiceStartType::OnDemand
                },
                error_control: ServiceErrorControl::Normal,
                executable_path,
                launch_arguments: vec![
                    "--network-config".into(),
                    config.into_os_string(),
                    "--control-sid".into(),
                    control_sid.into(),
                ],
                dependencies: vec![],
                account_name: None,
                account_password: None,
            };
            scm.create_service(&info, ServiceAccess::QUERY_STATUS)?;
            return Ok(());
        }
        Scm::Start => ServiceAccess::START,
        Scm::Stop => ServiceAccess::STOP,
        Scm::Status => ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        Scm::Autostart { .. } => ServiceAccess::CHANGE_CONFIG,
        Scm::Uninstall => ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    };
    let service = scm.open_service("Yokaze", rights)?;
    match command {
        Scm::Start => service.start::<&str>(&[])?,
        Scm::Stop => {
            service.stop()?;
        }
        Scm::Status => println!(
            "{}",
            serde_json::json!({"state":format!("{:?}",service.query_status()?.current_state),"autostart":service.query_config()?.start_type==ServiceStartType::AutoStart})
        ),
        Scm::Autostart { enabled } => {
            let mode = if enabled {
                SERVICE_AUTO_START
            } else {
                SERVICE_DEMAND_START
            };
            // SAFETY: the SCM handle is borrowed, all unchanged pointer arguments are null.
            if unsafe {
                ChangeServiceConfigW(
                    service.raw_handle().cast(),
                    SERVICE_NO_CHANGE,
                    mode,
                    SERVICE_NO_CHANGE,
                    null(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    null(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        Scm::Uninstall => {
            if service.query_status()?.current_state != ServiceState::Stopped {
                return Err("stop Yokaze before unregistering it".into());
            }
            service.delete()?;
        }
        Scm::Install { .. } => unreachable!(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn report_does_not_export_user_supplied_labels() {
        let status: vpn_ipc::ControlStatus = serde_json::from_value(serde_json::json!({
            "network":"connected","profile":"secret","profiles":["secret"],"outbound":"secret",
            "rollback_pending":false,"uplink_index":null,"proxy_address":"127.0.0.1:8080","protection":"inactive"
        })).unwrap();
        let report = super::diagnostic_report(&status);
        let text = report.to_string();
        assert!(!text.contains("secret") && !text.contains("127.0.0.1"));
        assert!(report.get("flow_failures").is_none());
        assert!(report.get("effective_pmtu").is_none());
        assert!(report.get("offload_routes").is_none());
        assert!(report.get("failover_switches").is_none());
    }

    #[test]
    fn report_includes_live_telemetry_counters_only_when_present() {
        let status: vpn_ipc::ControlStatus = serde_json::from_value(serde_json::json!({
            "network": "connected",
            "profile": "secret",
            "profiles": ["secret"],
            "outbound": "secret",
            "rollback_pending": false,
            "uplink_index": 7,
            "proxy_address": null,
            "protection": "dynamic",
            "details": {
                "events": [],
                "session": 9,
                "backend": "wintun",
                "full_tun": true,
                "gaming": false,
                "gaming_path": "direct_inside_tun",
                "auto_connect": false,
                "persistent_settings": true,
                "subscription": "idle",
                "last_refresh_unix": null,
                "refresh_pending_reconnect": false,
                "effective_pmtu": 9000,
                "offload_routes": 12,
                "failover_switches": 1,
                "metrics": {
                    "sent": 0, "received": 0, "opened": 0, "completed": 0,
                    "connects": 0, "disconnects": 0, "switches": 0, "rule_revision": null
                },
                "connections": [],
                "members": [],
                "more": false
            }
        }))
        .unwrap();
        let report = super::diagnostic_report(&status);
        assert!(!report.to_string().contains("secret"));
        assert_eq!(report["effective_pmtu"], 9000);
        assert_eq!(report["offload_routes"], 12);
        assert_eq!(report["failover_switches"], 1);
    }

    #[test]
    fn report_includes_redacted_flow_failures_when_non_empty() {
        let status: vpn_ipc::ControlStatus = serde_json::from_value(serde_json::json!({
            "network": "connected",
            "profile": "secret",
            "profiles": ["secret"],
            "outbound": "secret",
            "rollback_pending": false,
            "uplink_index": null,
            "proxy_address": null,
            "protection": "dynamic",
            "details": {
                "events": [],
                "flow_failures": [{
                    "unix_seconds": 1_797_700_000,
                    "tcp": true,
                    "stage": "relay",
                    "reason": "xhttp_eof",
                    "outbound": "secret-node",
                    "port": 443
                }],
                "session": 1,
                "backend": "wintun",
                "full_tun": true,
                "gaming": false,
                "gaming_path": "direct_inside_tun",
                "auto_connect": false,
                "persistent_settings": true,
                "subscription": "idle",
                "last_refresh_unix": null,
                "refresh_pending_reconnect": false,
                "metrics": {
                    "sent": 0, "received": 0, "opened": 0, "completed": 0,
                    "connects": 0, "disconnects": 0, "switches": 0, "rule_revision": null
                },
                "connections": [],
                "members": [],
                "more": false
            }
        }))
        .unwrap();
        let report = super::diagnostic_report(&status);
        let text = report.to_string();
        assert!(!text.contains("secret"));
        let failures = report["flow_failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["stage"], "relay");
        assert_eq!(failures[0]["reason"], "xhttp_eof");
        assert_eq!(failures[0]["port"], 443);
        assert!(failures[0].get("outbound").is_none());
    }
}
