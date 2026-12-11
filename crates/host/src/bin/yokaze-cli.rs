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
            let command = match network {
                Action::Connect { outbound } => Control::Connect { outbound },
                Action::Disconnect => Control::Disconnect,
                Action::Select { outbound } => Control::Select { outbound },
                Action::Profiles => Control::Profiles,
                Action::UseProfile { profile } => Control::UseProfile { profile },
                Action::Diagnostics => Control::Diagnostics,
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
            println!(
                "{}",
                serde_json::to_string_pretty(&client.control(command).await?)?
            );
        }
    }
    Ok(())
}
