//! NET-04 loopback experiments, test-only. No physical interface changes.
//! Echo proves the fixture address, never a live VPN or a production rebind.

use super::{
    tests::{config, pair},
    *,
};
use tokio::time::timeout;
use xray_transport::NetworkChanges;

const LIMIT: Duration = Duration::from_secs(2);
const LOOPBACK: &str = "127.0.0.1:0";

#[tokio::test]
async fn net04_live_inline_awg_does_not_follow_the_existing_network_signal() {
    let server = UdpSocket::bind(LOOPBACK).await.unwrap();
    let mut client_config = config(1, 2, "198.18.0.2");
    client_config.endpoint = server.local_addr().unwrap().to_string();
    let server_config = config(2, 1, "198.18.0.3");
    let (_keep, incoming) = mpsc::channel(1);
    let (out, _unused) = mpsc::channel(1);
    let peer = tokio::spawn(async move {
        let (_, source) = server.peek_from(&mut [0u8; 2048]).await.unwrap();
        assert!(source.ip().is_loopback());
        pair(server_config, server, source)
            .await
            .run(incoming, out)
            .await;
    });
    let outbound = AwgNetstackOutbound::new(client_config, None).unwrap();
    let dialer = TransportDialer::system().unwrap();
    let (first, _) = timeout(LIMIT, outbound.ensure_session(&NoLocalFallback, &dialer))
        .await
        .unwrap()
        .unwrap();
    let session_id = outbound.0.session.lock().unwrap().as_ref().unwrap().id;
    let mut observer = dialer.network_changes().observe();
    for _ in 0..3 {
        assert_eq!(
            dialer.notify_network_change(),
            0,
            "no carrier following this dialer"
        );
    }
    timeout(LIMIT, observer.changed()).await.unwrap().unwrap();
    assert_eq!(*observer.borrow_and_update(), dialer.network_generation());
    let (cached, _) = timeout(LIMIT, outbound.ensure_session(&NoLocalFallback, &dialer))
        .await
        .unwrap()
        .unwrap();
    assert!(first.is_live() && cached.is_live());
    assert_eq!(
        outbound.0.session.lock().unwrap().as_ref().unwrap().id,
        session_id
    );
    assert_eq!(outbound.0.sessions.load(Ordering::Acquire), 1);
    outbound.close();
    assert!(!first.is_live());
    assert!(!cached.is_live());
    dialer.notify_network_change();
    assert!(
        outbound
            .ensure_session(&NoLocalFallback, &dialer)
            .await
            .is_err()
    );
    peer.abort();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rejected {
    Cancelled,
    Stale,
    NoReply,
    WrongEcho,
    Io,
}

// No user traffic method: this fixture only stages and validates candidates.
struct CheckedSocket {
    epoch: u64,
    socket: UdpSocket,
}
struct Gate {
    epoch: u64,
    approved: Option<CheckedSocket>,
}
impl Gate {
    fn new(network: &NetworkChanges) -> Self {
        Self {
            epoch: network.generation(),
            approved: None,
        }
    }
    fn update(&mut self, network: &NetworkChanges) -> u64 {
        // The atomic generation is authoritative; a watch wake is just a hint.
        let current = network.generation();
        if self.epoch != current {
            self.epoch = current;
            self.approved = None;
        }
        current
    }
    fn publish(
        &mut self,
        network: &NetworkChanges,
        cancelled: &watch::Receiver<bool>,
        candidate: CheckedSocket,
    ) -> Result<SocketAddr, Rejected> {
        self.update(network);
        if *cancelled.borrow() || cancelled.has_changed().is_err() {
            self.approved = None;
            return Err(Rejected::Cancelled);
        }
        if candidate.epoch != self.epoch {
            return Err(Rejected::Stale);
        }
        let address = candidate.socket.local_addr().map_err(|_| Rejected::Io)?;
        self.approved = Some(candidate);
        Ok(address)
    }
}

async fn checked_echo(
    epoch: u64,
    peer: SocketAddr,
    cancelled: &mut watch::Receiver<bool>,
) -> Result<CheckedSocket, Rejected> {
    checked_echo_until(epoch, peer, cancelled, LIMIT).await
}

async fn checked_echo_until(
    epoch: u64,
    peer: SocketAddr,
    cancelled: &mut watch::Receiver<bool>,
    deadline: Duration,
) -> Result<CheckedSocket, Rejected> {
    if *cancelled.borrow() {
        return Err(Rejected::Cancelled);
    }
    assert!(peer.ip().is_loopback());
    let setup = async {
        let socket = UdpSocket::bind(LOOPBACK).await.map_err(|_| Rejected::Io)?;
        socket.connect(peer).await.map_err(|_| Rejected::Io)?;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(b"N04L");
        nonce[4..].copy_from_slice(&epoch.to_be_bytes());
        if socket.send(&nonce).await.map_err(|_| Rejected::Io)? != nonce.len() {
            return Err(Rejected::Io);
        }
        let mut response = [0u8; 32];
        let n = socket.recv(&mut response).await.map_err(|_| Rejected::Io)?;
        if response[..n] != nonce {
            return Err(Rejected::WrongEcho);
        }
        Ok(CheckedSocket { epoch, socket })
    };
    tokio::select! { biased;
        _ = cancelled.wait_for(|requested| *requested) => Err(Rejected::Cancelled),
        result = timeout(deadline, setup) => result.map_err(|_| Rejected::NoReply)?,
    }
}

async fn respond(peer: &UdpSocket, corrupt: bool) -> (u64, SocketAddr) {
    let mut bytes = [0; 32];
    let (n, from) = timeout(LIMIT, peer.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(from.ip().is_loopback());
    assert_eq!(n, 12);
    assert_eq!(&bytes[..4], b"N04L");
    let epoch = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
    if corrupt {
        bytes[0] ^= 1;
    }
    assert_eq!(peer.send_to(&bytes[..n], from).await.unwrap(), n);
    (epoch, from)
}

#[tokio::test]
async fn net04_local_candidate_supersedes_stale_result_with_latest_epoch_only() {
    let peer = UdpSocket::bind(LOOPBACK).await.unwrap();
    let address = peer.local_addr().unwrap();
    let network = NetworkChanges::default();
    let mut observe = network.observe();
    let (_live, mut stop) = watch::channel(false);
    let mut gate = Gate::new(&network);

    let (checked, (seen, old_address)) =
        tokio::join!(checked_echo(0, address, &mut stop), respond(&peer, false));
    assert_eq!(seen, 0);
    assert_eq!(
        gate.publish(&network, &stop, checked.unwrap()),
        Ok(old_address)
    );

    for _ in 0..4 {
        assert_eq!(network.notify(), 0);
    }
    timeout(LIMIT, observe.changed()).await.unwrap().unwrap();
    assert_eq!(*observe.borrow_and_update(), 4);
    let wanted = gate.update(&network);
    assert_eq!(wanted, 4);
    assert!(gate.approved.is_none());

    let (late, (seen, _)) = tokio::join!(
        checked_echo(wanted, address, &mut stop),
        respond(&peer, false)
    );
    assert_eq!(seen, 4);
    network.notify();
    network.notify();
    assert_eq!(
        gate.publish(&network, &stop, late.unwrap()),
        Err(Rejected::Stale)
    );
    assert!(gate.approved.is_none());

    let latest = gate.update(&network);
    assert_eq!(latest, 6);
    let (fresh, (seen, new_address)) = tokio::join!(
        checked_echo(latest, address, &mut stop),
        respond(&peer, false)
    );
    assert_eq!(seen, latest);
    assert_eq!(
        gate.publish(&network, &stop, fresh.unwrap()),
        Ok(new_address)
    );
    assert_eq!(gate.approved.as_ref().unwrap().epoch, latest);
}

#[tokio::test]
async fn net04_local_failed_validation_keeps_no_old_socket_fallback() {
    let peer = UdpSocket::bind(LOOPBACK).await.unwrap();
    let address = peer.local_addr().unwrap();
    let network = NetworkChanges::default();
    let (_live, mut stop) = watch::channel(false);
    let mut gate = Gate::new(&network);
    let (old, _) = tokio::join!(checked_echo(0, address, &mut stop), respond(&peer, false));
    assert!(gate.publish(&network, &stop, old.unwrap()).is_ok());

    network.notify();
    let epoch = gate.update(&network);
    let (new, (observed, _)) = tokio::join!(
        checked_echo(epoch, address, &mut stop),
        respond(&peer, true)
    );
    assert_eq!(observed, epoch);
    assert!(matches!(new, Err(Rejected::WrongEcho)));
    assert!(gate.approved.is_none());

    // Keep the fake peer bound but receive no echo. A deadline is not recovery.
    network.notify();
    let silent = checked_echo_until(
        gate.update(&network),
        address,
        &mut stop,
        Duration::from_millis(60),
    )
    .await;
    assert!(matches!(silent, Err(Rejected::NoReply)));
    assert!(gate.approved.is_none());
}

#[tokio::test]
async fn net04_local_stop_cancels_pending_validation_and_rejects_late_publish() {
    let peer = UdpSocket::bind(LOOPBACK).await.unwrap();
    let address = peer.local_addr().unwrap();
    let network = NetworkChanges::default();
    network.notify();
    let mut gate = Gate::new(&network);
    let (stop_tx, mut stop) = watch::channel(false);
    let (checked, _) = tokio::join!(checked_echo(1, address, &mut stop), respond(&peer, false));
    let suspended = async {
        let (n, from) = timeout(LIMIT, peer.recv_from(&mut [0u8; 32]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 12);
        assert!(from.ip().is_loopback());
        stop_tx.send_replace(true); // Peer withholds the echo after seeing the probe.
    };
    let (pending, ()) = tokio::join!(checked_echo(1, address, &mut stop), suspended);
    assert!(matches!(pending, Err(Rejected::Cancelled)));
    assert_eq!(
        gate.publish(&network, &stop, checked.unwrap()),
        Err(Rejected::Cancelled)
    );
    assert!(gate.approved.is_none());
    assert!(matches!(
        checked_echo(1, address, &mut stop).await,
        Err(Rejected::Cancelled)
    ));
}
