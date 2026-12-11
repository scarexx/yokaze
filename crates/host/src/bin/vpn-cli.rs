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
    Command,
    pipe::{Client, DEFAULT_PIPE},
};
use vpn_subscription::rules::{RouteInput, RoutePolicy};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = DEFAULT_PIPE)]
    pipe: String,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    Status,
    Watch,
    /// Validate the shape and preview a local Mihomo YAML without applying it.
    PreviewProfile {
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
    /// Map a rule provider name to a local cache file. Repeat for each provider.
    #[arg(long, value_parser = parse_provider, value_name = "NAME=PATH")]
    mrs: Vec<(String, PathBuf)>,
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
    });
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Args { pipe, action } = Args::parse();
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
        Action::ExplainRoute(options) => return explain(options),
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
    }
    Ok(())
}
