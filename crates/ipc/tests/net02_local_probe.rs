//! NET-02 regression fixture, not a Windows/VPN/DNS configuration checker.
//! Every bound or dialled endpoint below is literal IPv4/IPv6 loopback.

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
    time::timeout,
};
use vpn_ipc::probe::{Observation, ProbeEvidence, TransportChecks};

const DEADLINE: Duration = Duration::from_secs(2);
const ECHO: &[u8] = b"yokaze-net02-local-0001";
const DNS_QUERY: &[u8] = &[
    0x6e, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, b'n', b'e', b't', b'0', b'2', 4, b't', b'e', b's',
    b't', 0, 0, 1, 0, 1,
];

fn dns_fixture_response() -> Vec<u8> {
    let mut response = DNS_QUERY.to_vec();
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    // Single A answer for net02.test. Fixed reply; neither resolver nor parser.
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1]);
    response
}

enum UdpReply<'a> {
    Echo,
    Dns(&'a [u8]),
    Invalid,
}

fn unsupported_v6(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::AddrNotAvailable
    ) || matches!(err.raw_os_error(), Some(10043 | 10047 | 10049))
}

async fn measure(
    stop: &mut watch::Receiver<bool>,
    deadline: Duration,
    operation: impl Future<Output = io::Result<()>>,
) -> Observation {
    if *stop.borrow() {
        return Observation::Cancelled;
    }
    let start = Instant::now();
    tokio::select! {
        biased;
        _ = stop.wait_for(|cancelled| *cancelled) => Observation::Cancelled,
        result = timeout(deadline, operation) => match result {
            Ok(Ok(())) => Observation::Confirmed {
                round_trip_us: u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
            },
            Ok(Err(e)) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof) => {
                Observation::UnexpectedReply
            }
            Ok(Err(_)) => Observation::TargetUnavailable,
            Err(_) => Observation::TimedOut,
        },
    }
}

async fn tcp_loopback(ip: IpAddr, stop: &mut watch::Receiver<bool>) -> Observation {
    let listener = match TcpListener::bind(SocketAddr::new(ip, 0)).await {
        Ok(listener) => listener,
        Err(e) if ip.is_ipv6() && unsupported_v6(&e) => {
            return Observation::AddressFamilyUnavailable;
        }
        Err(_) => return Observation::TargetUnavailable,
    };
    let target = listener.local_addr().unwrap();
    assert!(target.ip().is_loopback());
    let server = async {
        let (mut tcp, from) = listener.accept().await?;
        assert!(from.ip().is_loopback());
        let mut input = [0; ECHO.len()];
        tcp.read_exact(&mut input).await?;
        if input != ECHO {
            return Err(io::ErrorKind::InvalidData.into());
        }
        tcp.write_all(&input).await
    };
    let client = async {
        let mut tcp = TcpStream::connect(target).await?;
        tcp.write_all(ECHO).await?;
        let mut got = [0; ECHO.len()];
        tcp.read_exact(&mut got).await?;
        if got != ECHO {
            Err(io::ErrorKind::InvalidData.into())
        } else {
            Ok(())
        }
    };
    let (client, server) = tokio::join!(measure(stop, DEADLINE, client), timeout(DEADLINE, server));
    if matches!(client, Observation::Confirmed { .. }) {
        assert!(matches!(server, Ok(Ok(()))));
    }
    client
}

async fn bind_udp() -> UdpSocket {
    UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0))
        .await
        .unwrap()
}

async fn udp_exchange(
    socket: &UdpSocket,
    target: SocketAddr,
    frame: &[u8],
    expect: &[u8],
) -> io::Result<()> {
    assert!(target.ip().is_loopback());
    socket.connect(target).await?;
    if socket.send(frame).await? != frame.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    let mut recv = [0; 256];
    let len = socket.recv(&mut recv).await?;
    if &recv[..len] != expect {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

async fn udp_loopback(
    frame: &[u8],
    expect: &[u8],
    mode: UdpReply<'_>,
    stop: &mut watch::Receiver<bool>,
) -> Observation {
    let client = bind_udp().await;
    let peer = bind_udp().await;
    let target = peer.local_addr().unwrap();
    let echo = async {
        let mut bytes = [0; 256];
        let (n, address) = peer.recv_from(&mut bytes).await.unwrap();
        assert!(address.ip().is_loopback());
        assert_eq!(&bytes[..n], frame);
        let response = match mode {
            UdpReply::Echo => &bytes[..n],
            UdpReply::Dns(reply) => reply,
            UdpReply::Invalid => b"not-the-payload",
        };
        assert_eq!(
            peer.send_to(response, address).await.unwrap(),
            response.len()
        );
    };
    let (measured, completed) = tokio::join!(
        measure(stop, DEADLINE, udp_exchange(&client, target, frame, expect)),
        timeout(DEADLINE, echo),
    );
    assert!(completed.is_ok());
    measured
}

#[tokio::test]
async fn independent_loopback_checks_are_never_a_selected_policy_report() {
    let (_guard, mut stop) = watch::channel(false);
    let dns_reply = dns_fixture_response();
    // These four observations are independent; e.g. TCP cannot set UDP or DNS.
    let dns = udp_loopback(DNS_QUERY, &dns_reply, UdpReply::Dns(&dns_reply), &mut stop).await;
    let ipv4 = tcp_loopback(Ipv4Addr::LOCALHOST.into(), &mut stop).await;
    let ipv6 = tcp_loopback(Ipv6Addr::LOCALHOST.into(), &mut stop).await;
    let udp = udp_loopback(ECHO, ECHO, UdpReply::Echo, &mut stop).await;
    for observation in [dns, ipv4, udp] {
        assert!(matches!(observation, Observation::Confirmed { .. }));
    }
    assert!(matches!(
        ipv6,
        Observation::Confirmed { .. } | Observation::AddressFamilyUnavailable
    ));
    let checks = TransportChecks {
        dns,
        ipv4,
        ipv6,
        udp,
    };
    let report = ProbeEvidence::LocalFixture { checks };
    assert_eq!(report.current_selected_policy(None), None);
    assert_eq!(
        serde_json::to_value(report).unwrap()["scope"],
        "local_fixture"
    );
    println!("{}", serde_json::to_string(&report).unwrap());
}

#[tokio::test]
async fn bad_dns_payload_does_not_promote_valid_tcp_or_udp_into_dns_success() {
    let (_guard, mut stop) = watch::channel(false);
    let mut wrong_dns = dns_fixture_response();
    wrong_dns[1] ^= 1; // Wrong transaction ID even though the message is well sized.
    let dns_reply = dns_fixture_response();
    let checked = udp_loopback(DNS_QUERY, &dns_reply, UdpReply::Dns(&wrong_dns), &mut stop).await;
    assert_eq!(checked, Observation::UnexpectedReply);
    let udp = udp_loopback(ECHO, ECHO, UdpReply::Invalid, &mut stop).await;
    assert_eq!(udp, Observation::UnexpectedReply);
    let ipv4 = tcp_loopback(Ipv4Addr::LOCALHOST.into(), &mut stop).await;
    assert!(matches!(ipv4, Observation::Confirmed { .. }));
}

#[tokio::test]
async fn local_silent_peer_times_out_separately_from_cancellation() {
    for cancel in [false, true] {
        let sender = bind_udp().await;
        let peer = bind_udp().await;
        let target = peer.local_addr().unwrap();
        let (stopper, mut stop) = watch::channel(false);
        let gate = async {
            let mut input = [0; 256];
            let (n, from) = timeout(DEADLINE, peer.recv_from(&mut input))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&input[..n], ECHO);
            assert!(from.ip().is_loopback());
            if cancel {
                stopper.send_replace(true);
            }
            // Don't echo. The socket remains bound so this cannot be a port error.
        };
        let limit = if cancel {
            DEADLINE
        } else {
            Duration::from_millis(60)
        };
        let (result, ()) = tokio::join!(
            measure(&mut stop, limit, udp_exchange(&sender, target, ECHO, ECHO)),
            gate,
        );
        assert_eq!(
            result,
            if cancel {
                Observation::Cancelled
            } else {
                Observation::TimedOut
            }
        );
    }
}

#[tokio::test]
async fn pre_cancel_never_polls_network_and_unavailable_is_never_confirmed() {
    let (_guard, mut stop) = watch::channel(true);
    let cancelled = measure(&mut stop, DEADLINE, async {
        panic!("operation polled after cancel")
    })
    .await;
    assert_eq!(cancelled, Observation::Cancelled);
    let (_guard, mut stop) = watch::channel(false);
    let unavailable = measure(&mut stop, DEADLINE, async {
        Err(io::ErrorKind::ConnectionRefused.into())
    })
    .await;
    assert_eq!(unavailable, Observation::TargetUnavailable);
}

#[tokio::test]
async fn rejects_old_control_version_before_network_action() {
    use vpn_ipc::{CONTROL_VERSION, Reply, Request, VERSION, pipe, receive, send};

    // Unique in-process test pipe; never use DEFAULT_PIPE or LEGACY_PIPE.
    let name = format!("yokaze-net02-fixture-legacy-{}", std::process::id());
    let mut peer = pipe::listen(&name, true).unwrap();
    let old_service = async {
        peer.connect().await.unwrap();
        assert!(matches!(
            receive::<Request>(&mut peer).await.unwrap(),
            Request::Hello {
                version: CONTROL_VERSION
            },
        ));
        send(&mut peer, &Reply::Incompatible { supported: VERSION })
            .await
            .unwrap();
        assert!(
            receive::<Request>(&mut peer).await.is_err(),
            "no control is sent"
        );
    };
    let request = async {
        match pipe::Client::connect_verified(&name, std::process::id()).await {
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
            Err(e) => panic!("local fixture IPC failed before legacy negotiation: {e:?}"),
            Ok(_) => panic!("legacy control should be declined"),
        }
    };
    let (client, server) = tokio::join!(timeout(DEADLINE, request), timeout(DEADLINE, old_service));
    assert!(client.is_ok(), "legacy fixture client did not complete");
    assert!(server.is_ok(), "legacy fixture peer did not complete");
}

#[tokio::test]
async fn connected_service_ack_is_not_a_completed_http_or_selected_policy_probe() {
    use vpn_ipc::{
        CONTROL_VERSION, Control, ControlStatus, NetworkState, ProtectionState, Reply, Request,
        pipe, receive, send,
    };

    let name = format!("yokaze-net02-fixture-ack-{}", std::process::id());
    let mut peer = pipe::listen(&name, true).unwrap();
    let no_op_service = async {
        peer.connect().await.unwrap();
        assert!(matches!(
            receive::<Request>(&mut peer).await.unwrap(),
            Request::Hello {
                version: CONTROL_VERSION
            },
        ));
        send(
            &mut peer,
            &Reply::Hello {
                version: CONTROL_VERSION,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            receive::<Request>(&mut peer).await.unwrap(),
            Request::Control {
                id: 1,
                command: Control::ProbeGroups
            },
        ));
        // Connected state plus an immediate ACK, without invoking a probe.
        let status = ControlStatus {
            details: None,
            network: NetworkState::Connected,
            profile: "fixture".into(),
            profiles: vec![],
            outbound: None,
            rollback_pending: false,
            uplink_index: None,
            proxy_address: None,
            protection: ProtectionState::Unknown,
            persistent_guard_lab: None,
        };
        send(&mut peer, &Reply::Controlled { id: 1, status })
            .await
            .unwrap();
    };
    let request = async {
        let mut handle = pipe::Client::connect_verified(&name, std::process::id())
            .await
            .expect("local fixture IPC failed before ACK");
        handle.control(Control::ProbeGroups).await.unwrap()
    };
    let (acked, server) =
        tokio::join!(timeout(DEADLINE, request), timeout(DEADLINE, no_op_service));
    assert!(server.is_ok());
    let acknowledged = acked.unwrap();
    assert_eq!(acknowledged.network, NetworkState::Connected);
    assert!(acknowledged.details.is_none());
    let parsed = serde_json::to_value(acknowledged).unwrap();
    assert!(
        parsed.get("probe_evidence").is_none(),
        "legacy ACK has no measurements"
    );
}
