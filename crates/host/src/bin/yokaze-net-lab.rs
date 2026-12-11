use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::Parser;
use serde::Serialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};
use vpn_host::network::NetworkLifecycle;

#[derive(Parser)]
struct Args {
    /// Settings for the lifecycle under test.
    #[arg(required_unless_present_any = ["observe_ms", "serve"], conflicts_with_all = ["observe_ms", "serve"])]
    config: Option<PathBuf>,
    #[arg(requires = "config", required_unless_present_any = ["observe_ms", "serve"])]
    first: Option<String>,
    #[arg(requires = "config", required_unless_present_any = ["observe_ms", "serve"])]
    second: Option<String>,
    /// Authorize scoped Wintun changes on an isolated Windows test host.
    #[arg(long, requires_all = ["config", "tcp_peer", "udp_peer", "dns_peer", "windows_dns_suffix"])]
    isolated_wintun: bool,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
    cycles: u32,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
    switches: u32,
    /// Keep probes alive while another process changes the network.
    #[arg(long, conflicts_with = "serve", value_parser = clap::value_parser!(u64).range(250..=300_000))]
    observe_ms: Option<u64>,
    /// Run controlled TCP, UDP and DNS responders on a peer in the test network.
    #[arg(long, conflicts_with_all = ["tcp_peer", "udp_peer", "dns_peer"])]
    serve: Option<IpAddr>,
    #[arg(long, requires_all = ["udp_peer", "dns_peer"])]
    tcp_peer: Option<SocketAddr>,
    #[arg(long, requires = "tcp_peer")]
    udp_peer: Option<SocketAddr>,
    #[arg(long, requires = "tcp_peer")]
    dns_peer: Option<SocketAddr>,
    /// Resolve unique names below a controlled wildcard zone with Windows' resolver.
    #[arg(long, requires = "windows_dns_ip", conflicts_with = "serve")]
    windows_dns_suffix: Option<String>,
    #[arg(long, requires = "windows_dns_suffix")]
    windows_dns_ip: Option<IpAddr>,
}

#[derive(Default, Serialize)]
struct Samples {
    sent: u64,
    received: u64,
    lost: u64,
    max_rtt_ms: f64,
    max_reply_gap_ms: f64,
    #[serde(skip)]
    last_reply: Option<Instant>,
}

impl Samples {
    fn finish(&mut self, start: Instant, ok: bool) {
        self.sent += 1;
        if ok {
            self.received += 1;
            let now = Instant::now();
            self.max_rtt_ms = self.max_rtt_ms.max((now - start).as_secs_f64() * 1000.0);
            self.observe_gap(now);
            self.last_reply = Some(now);
        } else {
            self.lost += 1;
        }
    }

    fn observe_gap(&mut self, now: Instant) {
        if let Some(last) = self.last_reply {
            self.max_reply_gap_ms = self
                .max_reply_gap_ms
                .max((now - last).as_secs_f64() * 1000.0);
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Some(address) = args.serve {
        return Ok(serve(address).await?);
    }
    if let Some(suffix) = &args.windows_dns_suffix
        && (suffix.len() > 200
            || suffix.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
    {
        return Err(io::Error::other("invalid controlled Windows DNS suffix").into());
    }
    let mut lifecycle = args
        .config
        .as_deref()
        .map(NetworkLifecycle::from_file)
        .transpose()?;
    let wintun = lifecycle
        .as_ref()
        .is_some_and(NetworkLifecycle::uses_wintun);
    if wintun != args.isolated_wintun {
        return Err(
            io::Error::other("Wintun tests require --isolated-wintun and external peers").into(),
        );
    }
    if wintun {
        let lifecycle = lifecycle.as_ref().expect("Wintun configuration");
        if [args.tcp_peer, args.udp_peer, args.dns_peer]
            .into_iter()
            .flatten()
            .any(|peer| {
                peer.ip().is_loopback()
                    || peer.ip().is_unspecified()
                    || peer.ip().is_multicast()
                    || lifecycle.captures_address(peer.ip())
            })
        {
            return Err(io::Error::other(
                "Wintun tests require unicast peers outside loopback and capture prefixes",
            )
            .into());
        }
        let report = lifecycle.wintun_preflight()?;
        if !report.scoped_routes || !report.approved_uplink_up {
            return Err(io::Error::other(
                "Wintun tests require scoped routes and a live approved uplink",
            )
            .into());
        }
    }
    let started = Instant::now();
    let (stop, ending) = watch::channel(false);
    let mut peers = JoinSet::new();
    let (client, udp, dns, scope) = match (args.tcp_peer, args.udp_peer, args.dns_peer) {
        (Some(tcp), Some(udp), Some(dns)) => (
            TcpStream::connect(tcp).await?,
            connect_udp(udp).await?,
            connect_udp(dns).await?,
            if [tcp, udp, dns].iter().all(|peer| peer.ip().is_loopback()) {
                "loopback_peer_flows"
            } else {
                "configured_peer_flows"
            },
        ),
        _ => {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let client = TcpStream::connect(tcp.local_addr()?).await?;
            peers.spawn(respond_tcp(tcp));
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let udp_client = connect_udp(udp.local_addr()?).await?;
            let dns_client = connect_udp(dns.local_addr()?).await?;
            peers.spawn(respond_udp(udp, false));
            peers.spawn(respond_udp(dns, true));
            (client, udp_client, dns_client, "loopback_direct_flows")
        }
    };
    let tcp = tokio::spawn(tcp_probe(client, ending.clone()));
    let udp = tokio::spawn(datagram_probe(udp, false, ending.clone()));
    let system_dns = args
        .windows_dns_suffix
        .zip(args.windows_dns_ip)
        .map(|(suffix, ip)| tokio::spawn(windows_dns_probe(suffix, ip, ending.clone())));
    let dns = tokio::spawn(datagram_probe(dns, true, ending));
    tokio::time::sleep(Duration::from_millis(32)).await;

    let mut completed = 0;
    let mut adapter = None;
    let operations: io::Result<()> = if let Some(lifecycle) = &mut lifecycle {
        let first = args.first.as_deref().expect("first carrier");
        let second = args.second.as_deref().expect("second carrier");
        let result = async {
            for _ in 0..args.cycles {
                lifecycle.connect(Some(first)).await?;
                if wintun {
                    let current = lifecycle
                        .adapter_luid()
                        .ok_or_else(|| io::Error::other("Wintun reported no adapter"))?;
                    if *adapter.get_or_insert(current) != current {
                        return Err(io::Error::other(
                            "Wintun adapter changed between connections",
                        ));
                    }
                }
                tokio::time::sleep(Duration::from_millis(8)).await;
                lifecycle.disconnect().await?;
                completed += 1;
                tokio::time::sleep(Duration::from_millis(8)).await;
            }
            lifecycle.connect(Some(first)).await?;
            let proxy = lifecycle.proxy_address();
            for index in 0..args.switches {
                lifecycle
                    .switch(if index % 2 == 0 { second } else { first })
                    .await?;
                if lifecycle.proxy_address() != proxy
                    || (wintun && lifecycle.adapter_luid() != adapter)
                {
                    return Err(io::Error::other(
                        "managed listener changed across a transport switch",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(8)).await;
            }
            if lifecycle.switch("nexus-lab-missing-outbound").await.is_ok()
                || lifecycle.proxy_address() != proxy
            {
                return Err(io::Error::other(
                    "invalid candidate changed the active listener",
                ));
            }
            Ok(())
        }
        .await;
        result.and(lifecycle.disconnect().await)
    } else {
        println!("MONITOR_READY");
        tokio::time::sleep(Duration::from_millis(
            args.observe_ms.expect("observer duration"),
        ))
        .await;
        Ok(())
    };
    stop.send_replace(true);
    let (mut tcp, mut udp, mut dns) = (tcp.await?, udp.await?, dns.await?);
    let mut system_dns = match system_dns {
        Some(task) => Some(task.await?),
        None => None,
    };
    let ended = Instant::now();
    for report in [&mut tcp, &mut udp, &mut dns] {
        report.observe_gap(ended);
    }
    if let Some(report) = &mut system_dns {
        report.observe_gap(ended);
    }
    peers.shutdown().await;
    println!(
        "{}",
        serde_json::json!({
            "scope": scope,
            "backend": if wintun { "wintun" } else if lifecycle.is_some() { "system_proxy" } else { "observer" },
            "wintun_adapter_reused": wintun.then_some(adapter.is_some() && operations.is_ok()),
            "cycle_pairs": completed,
            "transitions": lifecycle.as_ref().map(|manager| &manager.counts),
            "duration_ms": started.elapsed().as_millis() as u64,
            "tcp": tcp, "udp": udp, "dns": dns,
            "windows_dns": system_dns,
        })
    );
    operations?;
    if [tcp, udp, dns]
        .into_iter()
        .chain(system_dns)
        .any(|samples| samples.sent == 0 || samples.lost != 0)
    {
        return Err(
            io::Error::other("continuity check recorded missing samples or lost traffic").into(),
        );
    }
    Ok(())
}

async fn windows_dns_probe(
    suffix: String,
    expected: IpAddr,
    mut stop: watch::Receiver<bool>,
) -> Samples {
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut ticks = interval(Duration::from_millis(250));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut samples = Samples::default();
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|requested| *requested) => return samples,
            _ = ticks.tick() => {},
        }
        let started = Instant::now();
        let name = format!("y{epoch:x}-{}.{suffix}.", samples.sent);
        let ok = match timeout(Duration::from_secs(2), tokio::net::lookup_host((name, 0))).await {
            Ok(Ok(mut sockets)) => sockets.any(|socket| socket.ip() == expected),
            _ => false,
        };
        samples.finish(started, ok);
    }
}

fn cadence() -> tokio::time::Interval {
    let mut ticks = interval(Duration::from_millis(8));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticks
}

async fn tcp_probe(mut socket: TcpStream, mut stop: watch::Receiver<bool>) -> Samples {
    let mut ticks = cadence();
    let mut report = Samples::default();
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|requested| *requested) => return report,
            _ = ticks.tick() => {}
        }
        let at = Instant::now();
        let payload = report.sent.to_be_bytes();
        let ok = matches!(
            timeout(Duration::from_secs(1), async {
                socket.write_all(&payload).await?;
                let mut answer = [0; 8];
                socket.read_exact(&mut answer).await?;
                Ok::<_, io::Error>(answer == payload)
            })
            .await,
            Ok(Ok(true))
        );
        report.finish(at, ok);
        // Never reconnect. An absent sample on this stream marks it as interrupted.
        if !ok {
            return report;
        }
    }
}

async fn serve(address: IpAddr) -> io::Result<()> {
    let tcp = TcpListener::bind((address, 0)).await?;
    let udp = UdpSocket::bind((address, 0)).await?;
    let dns = UdpSocket::bind((address, 0)).await?;
    println!(
        "{}",
        serde_json::json!({"tcp": tcp.local_addr()?, "udp": udp.local_addr()?, "dns": dns.local_addr()?})
    );
    tokio::select! {
        _ = respond_tcp(tcp) => {},
        _ = respond_udp(udp, false) => {},
        _ = respond_udp(dns, true) => {},
        result = tokio::signal::ctrl_c() => return result,
    }
    Err(io::Error::other("probe responder stopped"))
}

async fn respond_tcp(listener: TcpListener) {
    while let Ok((peer, _)) = listener.accept().await {
        let (mut read, mut write) = peer.into_split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    }
}

async fn connect_udp(peer: SocketAddr) -> io::Result<UdpSocket> {
    let local: IpAddr = if peer.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let client = UdpSocket::bind((local, 0)).await?;
    client.connect(peer).await?;
    Ok(client)
}

async fn respond_udp(server: UdpSocket, dns: bool) {
    let mut buffer = [0; 512];
    let query = dns_query(0);
    while let Ok((count, from)) = server.recv_from(&mut buffer).await {
        if dns {
            if count != query.len() || buffer[2..count] != query[2..] {
                continue;
            }
            let answer = dns_answer(&buffer[..count]);
            let _ = server.send_to(&answer, from).await;
        } else if count == 8 {
            let _ = server.send_to(&buffer[..count], from).await;
        }
    }
}

async fn datagram_probe(socket: UdpSocket, dns: bool, mut stop: watch::Receiver<bool>) -> Samples {
    let mut ticks = cadence();
    let mut report = Samples::default();
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|requested| *requested) => return report,
            _ = ticks.tick() => {}
        }
        let payload = if dns {
            dns_query(report.sent as u16)
        } else {
            report.sent.to_be_bytes().to_vec()
        };
        let expected = if dns {
            dns_answer(&payload)
        } else {
            payload.clone()
        };
        let at = Instant::now();
        let ok = matches!(
            timeout(Duration::from_millis(250), async {
                socket.send(&payload).await?;
                let mut reply = [0; 512];
                loop {
                    let length = socket.recv(&mut reply).await?;
                    if reply[..length] == expected {
                        return Ok::<_, io::Error>(());
                    }
                }
            })
            .await,
            Ok(Ok(()))
        );
        report.finish(at, ok);
    }
}

fn dns_query(id: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(
        b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05nexus\x04test\x00\x00\x01\x00\x01",
    );
    query
}

fn dns_answer(query: &[u8]) -> Vec<u8> {
    let mut answer = query.to_vec();
    answer[2..4].copy_from_slice(b"\x81\x80");
    answer[7] = 1;
    answer.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01");
    answer
}
