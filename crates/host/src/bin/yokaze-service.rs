use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::Parser;
use tokio::{
    net::windows::named_pipe::NamedPipeServer,
    sync::{Semaphore, mpsc, oneshot, watch},
};
use vpn_host::{
    flows::FlowJournal,
    identity::pipe_sid,
    network::{ControlRequest, NetworkLifecycle, verify_wintun},
};
use vpn_ipc::{
    CONTROL_VERSION, Command, Control, NetworkState, Reply, Request, ServiceMode, Snapshot,
    VERSION, deadline,
    pipe::{DEFAULT_PIPE, LEGACY_PIPE, listen, local_client_pid},
    receive, send,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
#[cfg(feature = "experimental-wfp-redirect")]
use {
    clap::Args as ClapArgs,
    std::{collections::BTreeMap, net::SocketAddr},
    vpn_host::redirect::RedirectListener,
};

const SERVICE_NAME: &str = "Yokaze";
const LEGACY_SERVICE_NAME: &str = "NexusVpn";
const MAX_CLIENTS: usize = 16;
static SCM_OPTIONS: OnceLock<Args> = OnceLock::new();

#[derive(Parser)]
struct Args {
    /// Run under the current user for development and IPC diagnostics.
    #[arg(long)]
    foreground: bool,
    #[arg(long, default_value = DEFAULT_PIPE, requires = "foreground")]
    pipe: String,
    /// Settings for the Wintun or System Proxy backend.
    #[arg(long)]
    network_config: Option<PathBuf>,
    /// Tokio network workers. One retains the compact single-thread scheduler.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=16))]
    io_workers: u32,
    /// Delegate managed network operations to one Windows user SID.
    #[arg(long, requires = "network_config", value_parser = control_sid)]
    control_sid: Option<String>,
    /// Validate and load the official DLL without creating a network adapter.
    #[arg(long)]
    verify_wintun: Option<PathBuf>,
    #[cfg(feature = "experimental-wfp-redirect")]
    #[command(flatten)]
    redirect: RedirectOptions,
}

fn control_sid(value: &str) -> Result<String, &'static str> {
    let tail = value
        .strip_prefix("S-1-")
        .ok_or("expected a canonical SID")?;
    if value.len() > 184
        || tail
            .split('-')
            .any(|part| part.is_empty() || !part.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err("expected a canonical SID");
    }
    Ok(value.into())
}

#[cfg(feature = "experimental-wfp-redirect")]
#[derive(ClapArgs)]
struct RedirectOptions {
    /// Local, operator-controlled Mihomo profile for the WFP TCP relay.
    #[arg(long, requires = "redirect_listen")]
    redirect_profile: Option<PathBuf>,
    /// Inline VLESS RAW node to use for redirected TCP connections.
    #[arg(long, requires = "redirect_profile")]
    redirect_node: Option<String>,
    /// Loopback address targeted by the WFP callout.
    #[arg(long, requires = "redirect_profile")]
    redirect_listen: Option<SocketAddr>,
    /// Local MRS provider cache entry (NAME=PATH). Repeat for each provider.
    #[arg(long, requires = "redirect_profile", conflicts_with = "redirect_node")]
    redirect_mrs: Vec<String>,
    /// Saved JSON choices for select groups.
    #[arg(long, requires = "redirect_profile", conflicts_with = "redirect_node")]
    redirect_selections: Option<PathBuf>,
    /// Directory for automatic HTTP MRS provider updates.
    #[arg(long, requires = "redirect_profile", conflicts_with = "redirect_node")]
    redirect_provider_cache: Option<PathBuf>,
}

#[cfg(feature = "experimental-wfp-redirect")]
impl RedirectOptions {
    async fn prepare(&self) -> io::Result<Option<RedirectListener>> {
        match (&self.redirect_profile, self.redirect_listen) {
            (Some(profile), Some(address)) => {
                let mut mrs = BTreeMap::new();
                for spec in &self.redirect_mrs {
                    let (name, path) = spec
                        .split_once('=')
                        .filter(|(name, path)| !name.is_empty() && !path.is_empty())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "expected provider NAME=PATH",
                            )
                        })?;
                    if mrs.insert(name.into(), path.into()).is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "duplicate provider mapping",
                        ));
                    }
                }
                RedirectListener::bind(
                    profile,
                    self.redirect_node.as_deref(),
                    address,
                    &mrs,
                    self.redirect_selections.as_deref(),
                    self.redirect_provider_cache.as_deref(),
                )
                .await
                .map(Some)
            }
            _ => Ok(None),
        }
    }
}

enum ServiceNetwork {
    Idle,
    Managed(Box<NetworkLifecycle>),
    #[cfg(feature = "experimental-wfp-redirect")]
    Experimental(Box<RedirectListener>),
}

impl ServiceNetwork {
    async fn prepare(options: &Args) -> io::Result<Self> {
        #[cfg(feature = "experimental-wfp-redirect")]
        if options.redirect.redirect_profile.is_some() {
            if options.network_config.is_some() {
                return Err(io::Error::other("choose one network backend"));
            }
            if let Some(listener) = options.redirect.prepare().await? {
                return Ok(Self::Experimental(Box::new(listener)));
            }
        }
        options
            .network_config
            .as_deref()
            .map_or(Ok(Self::Idle), |path| {
                Ok(Self::Managed(Box::new(NetworkLifecycle::from_file(path)?)))
            })
    }

    fn announce(&self) -> io::Result<()> {
        #[cfg(feature = "experimental-wfp-redirect")]
        if let Self::Experimental(listener) = self {
            println!("REDIRECT_READY {}", listener.local_addr()?);
        }
        Ok(())
    }
}

define_windows_service!(ffi_service_main, service_main);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Some(path) = &args.verify_wintun {
        verify_wintun(path)?;
        println!("WINTUN_PACKAGE_VERIFIED");
        return Ok(());
    }
    if args.foreground {
        let (shutdown, stop) = watch::channel(false);
        runtime(args.io_workers)?.block_on(async {
            let listener = listen(&args.pipe, true)?;
            let network = ServiceNetwork::prepare(&args).await?;
            let shutdown_task = tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    shutdown.send_replace(true);
                }
            });
            println!("IPC_READY");
            network.announce()?;
            let result = run(
                args.pipe,
                listener,
                ServiceMode::Foreground,
                stop,
                network,
                args.control_sid,
                None,
            )
            .await;
            shutdown_task.abort();
            result
        })?;
    } else {
        SCM_OPTIONS
            .set(args)
            .map_err(|_| io::Error::other("service configuration already initialized"))?;
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    }
    Ok(())
}

fn runtime(workers: u32) -> io::Result<tokio::runtime::Runtime> {
    let mut builder = if workers == 1 {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .worker_threads(workers as usize)
            .thread_stack_size(8 * 1024 * 1024)
            .thread_name("yokaze-io");
        builder
    };
    builder.enable_all().build()
}

fn service_main(args: Vec<OsString>) {
    let name = match args.first().and_then(|name| name.to_str()) {
        Some(name) if name.eq_ignore_ascii_case(LEGACY_SERVICE_NAME) => LEGACY_SERVICE_NAME,
        _ => SERVICE_NAME,
    };
    let _ = run_as_service(name);
}

fn run_as_service(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let (shutdown, stop) = watch::channel(false);
    let state = service_control_handler::register(name, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            shutdown.send_replace(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |current_state, controls_accepted, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    state.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
    ))?;
    let workers = SCM_OPTIONS.get().map_or(1, |options| options.io_workers);
    let result = runtime(workers).and_then(|runtime| {
        runtime.block_on(async {
            let listener = listen(DEFAULT_PIPE, true)?;
            let legacy = listen(LEGACY_PIPE, true)?;
            let network = match SCM_OPTIONS.get() {
                Some(options) => ServiceNetwork::prepare(options).await?,
                None => ServiceNetwork::Idle,
            };
            state
                .set_service_status(status(
                    ServiceState::Running,
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    0,
                ))
                .map_err(io::Error::other)?;
            run(
                DEFAULT_PIPE.into(),
                listener,
                ServiceMode::WindowsService,
                stop,
                network,
                SCM_OPTIONS
                    .get()
                    .and_then(|options| options.control_sid.clone()),
                Some(legacy),
            )
            .await
        })
    });
    if result.is_err() {
        eprintln!("service stopped with a listener or configuration error");
    }
    state.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        if result.is_ok() { 0 } else { 1064 },
    ))?;
    result.map_err(Into::into)
}

async fn run(
    pipe_name: String,
    listener: NamedPipeServer,
    service_mode: ServiceMode,
    mut stop: watch::Receiver<bool>,
    network: ServiceNetwork,
    control_sid: Option<String>,
    legacy: Option<NamedPipeServer>,
) -> io::Result<()> {
    let journal = Arc::new(FlowJournal::default());
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let (state, _) = watch::channel(Snapshot {
        instance: format!("{}-{started}", std::process::id()),
        sequence: 1,
        service_mode,
        network: if matches!(network, ServiceNetwork::Managed(_)) {
            NetworkState::Disconnected
        } else {
            NetworkState::Unavailable
        },
        flows: Vec::new(),
    });
    if matches!(network, ServiceNetwork::Idle) {
        return run_pipes(pipe_name, listener, legacy, state, stop, journal, None).await;
    }
    let (control, commands) = if let Some(sid) = control_sid {
        let (sender, receiver) = mpsc::channel(8);
        (Some(Arc::new(Controller { sid, sender })), Some(receiver))
    } else {
        (None, None)
    };
    let (shutdown, backend_stop) = watch::channel(false);
    let shutdown_from_parent = shutdown.clone();
    let parent = tokio::spawn(async move {
        let _ = stop.wait_for(|requested| *requested).await;
        shutdown_from_parent.send_replace(true);
    });
    let (pipe, backend) = tokio::join!(
        async {
            let result = run_pipes(
                pipe_name,
                listener,
                legacy,
                state.clone(),
                backend_stop.clone(),
                journal.clone(),
                control,
            )
            .await;
            shutdown.send_replace(true);
            result
        },
        async {
            let result = match network {
                ServiceNetwork::Managed(manager) => {
                    manager
                        .run(backend_stop.clone(), commands, |network| {
                            publish_network(&state, network)
                        })
                        .await
                }
                #[cfg(feature = "experimental-wfp-redirect")]
                ServiceNetwork::Experimental(listener) => {
                    listener.run(backend_stop.clone(), journal.clone()).await
                }
                ServiceNetwork::Idle => Ok(()),
            };
            shutdown.send_replace(true);
            result
        }
    );
    parent.abort();
    pipe.and(backend)
}

async fn run_pipes(
    name: String,
    listener: NamedPipeServer,
    legacy: Option<NamedPipeServer>,
    state: watch::Sender<Snapshot>,
    stop: watch::Receiver<bool>,
    journal: Arc<FlowJournal>,
    control: Option<Arc<Controller>>,
) -> io::Result<()> {
    if let Some(legacy) = legacy {
        tokio::try_join!(
            run_pipe(
                name,
                listener,
                state.clone(),
                stop.clone(),
                journal.clone(),
                control.clone()
            ),
            run_pipe(LEGACY_PIPE.into(), legacy, state, stop, journal, control),
        )?;
        Ok(())
    } else {
        run_pipe(name, listener, state, stop, journal, control).await
    }
}

struct Controller {
    sid: String,
    sender: mpsc::Sender<ControlRequest>,
}

impl Controller {
    fn authorized(&self, sid: &str, operation: &Control) -> bool {
        match operation {
            Control::Connect { .. }
            | Control::Disconnect
            | Control::Select { .. }
            | Control::Profiles
            | Control::UseProfile { .. }
            | Control::Connections { .. }
            | Control::CloseConnection { .. }
            | Control::Groups { .. }
            | Control::SelectGroup { .. }
            | Control::Preferences { .. }
            | Control::RefreshSubscription
            | Control::Diagnostics => sid == self.sid,
        }
    }
}

fn publish_network(state: &watch::Sender<Snapshot>, network: NetworkState) {
    state.send_if_modified(|snapshot| {
        if snapshot.network == network {
            return false;
        }
        snapshot.sequence += 1;
        snapshot.network = network;
        true
    });
}

async fn run_pipe(
    pipe_name: String,
    mut listener: NamedPipeServer,
    state: watch::Sender<Snapshot>,
    mut stop: watch::Receiver<bool>,
    journal: Arc<FlowJournal>,
    control: Option<Arc<Controller>>,
) -> io::Result<()> {
    let snapshots = state.subscribe();
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = async { let _ = stop.wait_for(|requested| *requested).await; } => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            permit = Arc::clone(&clients).acquire_owned() => {
                let permit = permit.map_err(io::Error::other)?;
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    result = listener.connect() => result?,
                }
                let pipe = std::mem::replace(&mut listener, listen(&pipe_name, false)?);
                let snapshots = snapshots.clone();
                let journal = journal.clone();
                let control = control.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = handle(pipe, snapshots, journal, control).await;
                });
            }
        }
    }
    publish_network(&state, NetworkState::Stopping);
    drop(state);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn handle(
    mut pipe: NamedPipeServer,
    mut state: watch::Receiver<Snapshot>,
    journal: Arc<FlowJournal>,
    control: Option<Arc<Controller>>,
) -> io::Result<()> {
    local_client_pid(&pipe)?;
    let first = deadline(receive(&mut pipe)).await?;
    match first {
        Request::Hello { version: VERSION } => {
            deadline(send(&mut pipe, &Reply::Hello { version: VERSION })).await?
        }
        Request::Hello {
            version: CONTROL_VERSION,
        } => {
            deadline(send(
                &mut pipe,
                &Reply::Hello {
                    version: CONTROL_VERSION,
                },
            ))
            .await?;
            return handle_control(&mut pipe, control.as_deref()).await;
        }
        Request::Hello { .. } => {
            return deadline(send(&mut pipe, &Reply::Incompatible { supported: VERSION })).await;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "version handshake required",
            ));
        }
    }
    let Request::Query { id, command } = deadline(receive(&mut pipe)).await? else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "query required"));
    };
    let sid = pipe_sid(&pipe).ok();
    let mut changes = journal.subscribe();
    let mut snapshot = state.borrow_and_update().clone();
    snapshot.flows = journal.for_user(sid.as_deref());
    deadline(send(
        &mut pipe,
        &Reply::Status {
            id,
            snapshot: snapshot.clone(),
        },
    ))
    .await?;
    if matches!(command, Command::Subscribe) {
        loop {
            tokio::select! {
                changed = state.changed() => {
                    if changed.is_err() { break; }
                }
                _ = changes.changed() => {},
                _ = receive::<Request>(&mut pipe) => break,
            }
            let mut next = state.borrow_and_update().clone();
            next.sequence = snapshot.sequence;
            next.flows = journal.for_user(sid.as_deref());
            if next != snapshot {
                next.sequence += 1;
                deadline(send(
                    &mut pipe,
                    &Reply::Event {
                        snapshot: next.clone(),
                    },
                ))
                .await?;
                snapshot = next;
            }
        }
    }
    Ok(())
}

async fn handle_control(
    pipe: &mut NamedPipeServer,
    controller: Option<&Controller>,
) -> io::Result<()> {
    let Request::Control { id, command } = deadline(receive(pipe)).await? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control request required",
        ));
    };
    let sid = pipe_sid(pipe);
    let result = async {
        let controller = controller.ok_or("network control is disabled")?;
        let sid = sid.map_err(|_| "client identity could not be verified")?;
        if !controller.authorized(&sid, &command) {
            return Err("operation is not authorized for this Windows user");
        }
        let (reply, result) = oneshot::channel();
        controller
            .sender
            .try_send(ControlRequest { command, reply })
            .map_err(|_| "network controller unavailable or busy")?;
        tokio::time::timeout(Duration::from_secs(28), result)
            .await
            .map_err(|_| "operation did not complete before the response deadline")?
            .map_err(|_| "network controller stopped")?
    }
    .await;
    let reply = match result {
        Ok(status) => Reply::Controlled { id, status },
        Err(reason) => Reply::Denied {
            id,
            reason: reason.into(),
        },
    };
    deadline(send(pipe, &reply)).await
}
