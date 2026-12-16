use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use vpn_ipc::{FlowEvent, FlowState};
use vpn_vless::{SocketProtector, TcpRelay, connect_direct};

use crate::{
    flows::FlowJournal,
    identity::ProcessIdentity,
    policy::{Egress, FlowPolicy, LivePolicy},
    providers::ProviderManager,
    wfp::TcpRedirect,
};
use vpn_driver_contract::RedirectContext;
use vpn_subscription::groups::RoutingSource;

const MAX_ACTIVE_FLOWS: usize = 16_384;
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct RedirectListener {
    listener: TcpListener,
    policy: Arc<FlowPolicy>,
    providers: Option<ProviderManager>,
}

impl RedirectListener {
    pub async fn bind(
        profile: &Path,
        node: Option<&str>,
        address: SocketAddr,
        mrs: &BTreeMap<String, PathBuf>,
        selections: Option<&Path>,
        provider_cache: Option<&Path>,
    ) -> io::Result<Self> {
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "redirect listener requires a loopback address",
            ));
        }
        let mut providers = None;
        let policy = if let Some(node) = node {
            let outbound = vpn_subscription::vless_tcp_outbound_file(profile, node)?;
            let relay = TcpRelay::from_outbound(&outbound).map_err(io::Error::other)?;
            relay.require_dedicated_tcp().map_err(io::Error::other)?;
            FlowPolicy::Fixed(node.into(), Arc::new(relay))
        } else if let Some(cache) = provider_cache {
            let source = RoutingSource::open(profile)?;
            let live = Arc::new(LivePolicy::bootstrap(&source, selections)?);
            providers = Some(ProviderManager::prepare(source, live.clone(), mrs, cache).await?);
            FlowPolicy::Live(live)
        } else {
            FlowPolicy::Live(Arc::new(LivePolicy::load(profile, mrs, selections, 1)?))
        };
        Ok(Self {
            listener: TcpListener::bind(address).await?,
            policy: Arc::new(policy),
            providers,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(
        self,
        mut stop: watch::Receiver<bool>,
        journal: Arc<FlowJournal>,
    ) -> io::Result<()> {
        let mut maintenance = JoinSet::new();
        if let FlowPolicy::Live(policy) = &*self.policy {
            maintenance.spawn(policy.clone().check_groups(stop.clone()));
        }
        if let Some(providers) = self.providers {
            maintenance.spawn(providers.run(stop.clone()));
        }
        let mut flows = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = async { let _ = stop.wait_for(|requested| *requested).await; } => break,
                Some(_) = flows.join_next(), if !flows.is_empty() => {},
                inbound = self.listener.accept(), if flows.len() < MAX_ACTIVE_FLOWS => {
                    let (stream, _) = match inbound {
                        Ok(accepted) => accepted,
                        Err(error) if matches!(error.kind(),
                            io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                        ) => continue,
                        Err(error) => return Err(error),
                    };
                    let Ok(flow) = TcpRedirect::from_accepted_socket(&stream) else {
                        continue;
                    };
                    let context = flow.context();
                    if context.application_pid == u64::from(std::process::id()) {
                        continue;
                    }
                    let policy = self.policy.clone();
                    let journal = journal.clone();
                    let flow_stop = stop.clone();
                    flows.spawn(async move {
                        let process = ProcessIdentity::from_pid(context.application_pid);
                        run_flow(stream, context, flow, &policy, process, &journal, flow_stop).await;
                    });
                }
            }
        }
        if timeout(Duration::from_secs(2), async {
            while flows.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            flows.shutdown().await;
        }
        maintenance.shutdown().await;
        Ok(())
    }
}

async fn run_flow(
    mut client: TcpStream,
    context: RedirectContext,
    protection: impl SocketProtector + 'static,
    policy: &FlowPolicy,
    process: ProcessIdentity,
    journal: &FlowJournal,
    mut stop: watch::Receiver<bool>,
) {
    let start = Instant::now();
    let destination = context.original_destination;
    let plan = policy.plan(
        destination,
        vpn_subscription::rules::Network::Tcp,
        None,
        None,
        process.name(),
        process.image.as_deref(),
    );
    let mut event = FlowEvent {
        id: journal.next_id(),
        pid: context.application_pid,
        process: process.name().map(str::to_owned),
        process_path: process.image,
        destination,
        domain: None,
        route: plan.decision,
        state: FlowState::Dialing,
        sent: 0,
        received: 0,
        duration_ms: 0,
        error: None,
    };
    if let Egress::Reject(reason) = plan.egress {
        event.state = FlowState::Rejected;
        event.error = Some(reason.into());
        journal.publish(process.sid.as_deref(), &event);
        return;
    }
    journal.publish(process.sid.as_deref(), &event);
    let open = async {
        match plan.egress {
            Egress::Direct => connect_direct(destination, &protection).await,
            Egress::Vless(relay) => relay.connect_protected_ip(destination, protection).await,
            Egress::Dns(_) => Err(vpn_vless::Error::SharedCarrier),
            Egress::Reject(_) => unreachable!(),
        }
    };
    let result = tokio::select! {
        biased;
        _ = stop.wait_for(|requested| *requested) => {
            event.state = FlowState::Cancelled;
            event.error = Some("service_stopping".into());
            None
        },
        result = timeout(OPEN_TIMEOUT, open) => Some(result),
    };
    match result {
        Some(Ok(Ok(mut outbound))) => {
            event.state = FlowState::Open;
            journal.publish(process.sid.as_deref(), &event);
            tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => {
                    event.state = FlowState::Cancelled;
                    event.error = Some("service_stopping".into());
                },
                result = tokio::io::copy_bidirectional(&mut client, &mut outbound) => {
                    match result {
                        Ok((sent, received)) => {
                            event.state = FlowState::Closed;
                            event.sent = sent;
                            event.received = received;
                        }
                        Err(_) => {
                            event.state = FlowState::Failed;
                            event.error = Some("relay_io".into());
                        }
                    }
                },
            }
        }
        Some(result) => {
            event.state = FlowState::Failed;
            event.error = Some(if result.is_err() {
                "dial_timeout".into()
            } else {
                "dial_error".into()
            });
        }
        None => (),
    }
    event.duration_ms = start.elapsed().as_millis() as u64;
    journal.publish(process.sid.as_deref(), &event);
}

#[cfg(test)]
async fn forward(
    mut client: TcpStream,
    relay: &TcpRelay,
    destination: SocketAddr,
    protector: impl SocketProtector + 'static,
) -> io::Result<()> {
    let mut outbound = timeout(
        OPEN_TIMEOUT,
        relay.connect_protected_ip(destination, protector),
    )
    .await?
    .map_err(io::Error::other)?;
    tokio::io::copy_bidirectional(&mut client, &mut outbound).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vpn_vless::SocketHandle;
    use windows_sys::Win32::Networking::WinSock::{
        SOCKADDR_STORAGE, SOCKET_ERROR, WSAENOTCONN, WSAGetLastError, getpeername,
    };

    use super::*;

    struct VerifyBeforeConnect {
        calls: Arc<AtomicUsize>,
        reject: bool,
    }

    impl SocketProtector for VerifyBeforeConnect {
        fn protect(&self, socket: SocketHandle) -> io::Result<()> {
            let mut address = SOCKADDR_STORAGE::default();
            let mut size = size_of::<SOCKADDR_STORAGE>() as i32;
            // SAFETY: The transport owns this socket, and the output buffer is writable.
            unsafe {
                assert_eq!(
                    getpeername(socket.raw() as usize, (&raw mut address).cast(), &mut size),
                    SOCKET_ERROR
                );
                assert_eq!(WSAGetLastError(), WSAENOTCONN);
            }
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.reject {
                Err(io::Error::other("test socket setup rejected"))
            } else {
                Ok(())
            }
        }
    }

    fn relay_for(server: SocketAddr) -> TcpRelay {
        TcpRelay::from_outbound(&serde_json::json!({
            "protocol": "vless",
            "settings": {
                "address": server.ip().to_string(), "port": server.port(),
                "id": uuid::Uuid::new_v4().to_string(), "encryption": "none"
            },
            "streamSettings": {"network": "raw", "security": "none"}
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn relay_protects_the_carrier_before_connect_and_forwards_both_directions() {
        timeout(Duration::from_secs(8), async {
            let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let relay = relay_for(peer.local_addr().unwrap());
            let peer_task = tokio::spawn(async move {
                let (mut peer, _) = peer.accept().await.unwrap();
                let mut header = [0; 26];
                peer.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[17..], &[0, 1, 0x1f, 0x90, 1, 192, 0, 2, 33]);
                let mut payload = Vec::new();
                peer.read_to_end(&mut payload).await.unwrap();
                peer.write_all(&[0, 0]).await.unwrap();
                peer.write_all(&payload).await.unwrap();
                peer.shutdown().await.unwrap();
            });
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut app = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let protector = VerifyBeforeConnect {
                calls: calls.clone(),
                reject: false,
            };
            let runner = tokio::spawn(async move {
                forward(
                    accepted,
                    &relay,
                    "192.0.2.33:8080".parse().unwrap(),
                    protector,
                )
                .await
                .unwrap();
            });
            let payload: Vec<u8> = (0..8192).map(|offset| (offset % 251) as u8).collect();
            app.write_all(&payload).await.unwrap();
            app.shutdown().await.unwrap();
            let mut received = Vec::new();
            app.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            runner.await.unwrap();
            peer_task.await.unwrap();
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn socket_setup_error_prevents_the_outbound_connection() {
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let relay = relay_for(peer.local_addr().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let protector = VerifyBeforeConnect {
            calls: calls.clone(),
            reject: true,
        };
        assert!(
            relay
                .connect_protected_ip("192.0.2.33:8080".parse().unwrap(), protector)
                .await
                .is_err()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(
            timeout(Duration::from_millis(100), peer.accept())
                .await
                .is_err()
        );
    }
}
