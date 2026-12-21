//! Real WAN chaos resilience & cold-vs-warm TTFB integration tests through production
//! `xray_core_rs::Core` (Desktop TUN MTU 9000) + in-process VLESS (TCP + XUDP) relay on loopback.
//!
//! Zero host network mutations (routes, DNS, WFP untouched).

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::sleep,
};
use xray_core_rs::{
    Core, TunMtu, TunRuntimeOptions, TunRuntimeProfile,
    xray_wireguard::{FlowLimits, Netstack},
};

const TUN_CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Deterministic xorshift64* PRNG for reproducible WAN chaos injection.
struct SeededRng(u64);

impl SeededRng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[derive(Default)]
struct ChaosStats {
    total_packets: AtomicU64,
    loss_injected: AtomicU64,
    reordered: AtomicU64,
    wan_stalls_injected: AtomicU64,
}

#[derive(Clone, Copy)]
struct ChaosLinkConfig {
    seed: u64,
    one_way_delay: Duration,
    /// Numerator over 1000 for packet drop probability on this direction.
    loss_per_mille: u64,
    /// Numerator over 1000 for adjacent packet reordering probability on this direction.
    reorder_per_mille: u64,
}

#[derive(Eq, PartialEq)]
struct QueuedPacket {
    deliver_at: Instant,
    order_key: u64,
    seq: u64,
    payload: Bytes,
}

impl Ord for QueuedPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at
            .cmp(&other.deliver_at)
            .then_with(|| self.order_key.cmp(&other.order_key))
    }
}

impl PartialOrd for QueuedPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn parse_vless_addr(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    if buf.len() < 3 {
        return None;
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    match buf[2] {
        1 => {
            if buf.len() < 7 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), 7))
        }
        3 => {
            if buf.len() < 19 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[3..19]);
            Some((
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port),
                19,
            ))
        }
        2 => {
            if buf.len() < 4 {
                return None;
            }
            let len = buf[3] as usize;
            if buf.len() < 4 + len {
                return None;
            }
            let host = std::str::from_utf8(&buf[4..4 + len]).ok()?;
            let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            Some((SocketAddr::new(ip, port), 4 + len))
        }
        _ => None,
    }
}

/// Real in-process VLESS (TCP + XUDP) server on loopback with optional simulated
/// server handshake delay (emulating real WAN TCP+TLS RTT).
async fn spawn_vless_relay(
    uuid: uuid::Uuid,
    stop: Arc<AtomicBool>,
    handshake_delay: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_id = *uuid.as_bytes();

    let handle = tokio::spawn(async move {
        while !stop.load(Ordering::Relaxed) {
            let Ok(Ok((mut socket, _))) =
                tokio::time::timeout(Duration::from_millis(100), listener.accept()).await
            else {
                continue;
            };
            let _ = socket.set_nodelay(true);
            let stop_conn = Arc::clone(&stop);
            tokio::spawn(async move {
                if !handshake_delay.is_zero() {
                    sleep(handshake_delay).await;
                }
                let mut head = [0u8; 18];
                if socket.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head[0] != 0 || head[1..17] != expected_id {
                    return;
                }
                let addons_len = head[17] as usize;
                if addons_len > 0 {
                    let mut addons = vec![0u8; addons_len];
                    if socket.read_exact(&mut addons).await.is_err() {
                        return;
                    }
                }
                let Ok(cmd) = socket.read_u8().await else {
                    return;
                };

                match cmd {
                    // VLESS TCP
                    1 => {
                        let Ok(port) = socket.read_u16().await else {
                            return;
                        };
                        let Ok(atype) = socket.read_u8().await else {
                            return;
                        };
                        let dst = match atype {
                            1 => {
                                let mut ip = [0u8; 4];
                                if socket.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)
                            }
                            3 => {
                                let mut ip = [0u8; 16];
                                if socket.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)
                            }
                            2 => {
                                let Ok(len) = socket.read_u8().await else {
                                    return;
                                };
                                let mut dom = vec![0u8; len as usize];
                                if socket.read_exact(&mut dom).await.is_err() {
                                    return;
                                }
                                let ip = std::str::from_utf8(&dom)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                                SocketAddr::new(ip, port)
                            }
                            _ => return,
                        };
                        let Ok(mut upstream) = TcpStream::connect(dst).await else {
                            return;
                        };
                        let _ = upstream.set_nodelay(true);
                        if socket.write_all(&[0u8, 0u8]).await.is_err() {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                    }
                    // VLESS XUDP
                    3 => {
                        if socket.write_all(&[0u8, 0u8]).await.is_err() {
                            return;
                        }
                        let (mut rd, mut wr) = socket.into_split();
                        let (reply_tx, mut reply_rx) = mpsc::channel::<(u16, Vec<u8>)>(512);
                        let writer = tokio::spawn(async move {
                            while let Some((sid, payload)) = reply_rx.recv().await {
                                let mut frame = Vec::with_capacity(8 + payload.len());
                                frame.extend_from_slice(&4u16.to_be_bytes());
                                frame.extend_from_slice(&sid.to_be_bytes());
                                frame.push(2); // Keep
                                frame.push(1); // HasData
                                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                                frame.extend_from_slice(&payload);
                                if wr.write_all(&frame).await.is_err() {
                                    break;
                                }
                            }
                        });

                        let mut sessions: HashMap<
                            u16,
                            (Arc<UdpSocket>, SocketAddr, tokio::task::JoinHandle<()>),
                        > = HashMap::new();

                        while !stop_conn.load(Ordering::Relaxed) {
                            let Ok(meta_len) = rd.read_u16().await else {
                                break;
                            };
                            if meta_len < 4 {
                                break;
                            }
                            let mut meta = vec![0u8; meta_len as usize];
                            if rd.read_exact(&mut meta).await.is_err() {
                                break;
                            }
                            let sid = u16::from_be_bytes([meta[0], meta[1]]);
                            let status = meta[2];
                            let opt = meta[3];
                            let mut dst_override = None;
                            if (status == 1 || status == 2)
                                && meta.len() >= 8
                                && let Some((addr, _)) = parse_vless_addr(&meta[5..])
                            {
                                dst_override = Some(addr);
                            }
                            let payload = if (opt & 1) != 0 {
                                let Ok(plen) = rd.read_u16().await else {
                                    break;
                                };
                                let mut p = vec![0u8; plen as usize];
                                if rd.read_exact(&mut p).await.is_err() {
                                    break;
                                }
                                Some(p)
                            } else {
                                None
                            };

                            if status == 3 {
                                if let Some((_, _, task)) = sessions.remove(&sid) {
                                    task.abort();
                                }
                                continue;
                            }

                            if let Some(dst) = dst_override
                                && !sessions.contains_key(&sid)
                                && let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await
                            {
                                let udp = Arc::new(udp);
                                let udp_rx = Arc::clone(&udp);
                                let tx = reply_tx.clone();
                                let task = tokio::spawn(async move {
                                    let mut buf = [0u8; 4096];
                                    while let Ok((n, _)) = udp_rx.recv_from(&mut buf).await {
                                        if tx.send((sid, buf[..n].to_vec())).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                sessions.insert(sid, (udp, dst, task));
                            }

                            if let (Some(data), Some((udp, dst, _))) = (payload, sessions.get(&sid))
                            {
                                let _ = udp.send_to(&data, *dst).await;
                            }
                        }

                        for (_, (_, _, task)) in sessions {
                            task.abort();
                        }
                        drop(reply_tx);
                        let _ = writer.await;
                    }
                    _ => {}
                }
            });
        }
    });

    (addr, handle)
}

async fn boot_vless_tun_core(vless_addr: SocketAddr, vless_id: uuid::Uuid) -> Core {
    let cfg_json = format!(
        r#"{{
            "inbounds": [{{"protocol": "tun", "settings": {{"mtu": 9000}}}}],
            "outbounds": [{{
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {},
                        "users": [{{"id": "{vless_id}", "encryption": "none"}}]
                    }}]
                }},
                "streamSettings": {{"network": "raw", "security": "none"}}
            }}]
        }}"#,
        vless_addr.port()
    );
    let cfg = xray_config::parse_xray_json(&cfg_json).unwrap().config;
    let mut core = Core::with_tun_runtime_options(
        cfg,
        TunRuntimeOptions {
            profile: TunRuntimeProfile::Desktop,
            mtu: TunMtu::new(9000).expect("9000 is within TunMtu::MIN..=MAX"),
            ..Default::default()
        },
    )
    .unwrap();
    core.set_effective_pmtu(0); // Jumbo Wintun mode for VLESS/XHTTP
    core.start().await.unwrap();
    core
}

/// Deterministic delay-line WAN chaos pipe injecting seeded packet loss,
/// controlled adjacent-packet reordering, and baseline one-way propagation delay.
fn spawn_chaos_pipe(
    mut rx: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Bytes>,
    cfg: ChaosLinkConfig,
    stats: Arc<ChaosStats>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rng = SeededRng::new(cfg.seed);
        let mut heap: BinaryHeap<Reverse<QueuedPacket>> = BinaryHeap::new();
        let mut held: Option<(u64, Instant, Bytes)> = None;
        let mut next_seq: u64 = 1;
        let mut next_order: u64 = 1;
        let mut max_delivered_seq: u64 = 0;
        let mut upstream_closed = false;

        let enqueue = |pkt: Bytes,
                       rng: &mut SeededRng,
                       heap: &mut BinaryHeap<Reverse<QueuedPacket>>,
                       held: &mut Option<(u64, Instant, Bytes)>,
                       next_seq: &mut u64,
                       next_order: &mut u64,
                       stats: &ChaosStats| {
            stats.total_packets.fetch_add(1, Ordering::Relaxed);
            let seq = *next_seq;
            *next_seq += 1;

            // Keep initial handshake packets intact so deterministic runs do not
            // stall on RFC 6298 initial SYN RTO.
            if seq > 2 && (rng.next_u64() % 1000) < cfg.loss_per_mille {
                stats.loss_injected.fetch_add(1, Ordering::Relaxed);
                return;
            }

            let due = Instant::now() + cfg.one_way_delay;
            if let Some((held_seq, held_due, held_pkt)) = held.take() {
                // Deliver the newer packet first and the previously held packet right
                // behind it, creating deterministic controlled packet reordering.
                let first_due = due.max(held_due);
                let ord_first = *next_order;
                *next_order += 1;
                let ord_second = *next_order;
                *next_order += 1;
                heap.push(Reverse(QueuedPacket {
                    deliver_at: first_due,
                    order_key: ord_first,
                    seq,
                    payload: pkt,
                }));
                heap.push(Reverse(QueuedPacket {
                    deliver_at: first_due + Duration::from_millis(1),
                    order_key: ord_second,
                    seq: held_seq,
                    payload: held_pkt,
                }));
                return;
            }

            if seq > 2 && (rng.next_u64() % 1000) < cfg.reorder_per_mille {
                *held = Some((seq, due, pkt));
                return;
            }

            let ord = *next_order;
            *next_order += 1;
            heap.push(Reverse(QueuedPacket {
                deliver_at: due,
                order_key: ord,
                seq,
                payload: pkt,
            }));
        };

        loop {
            let now = Instant::now();
            // Never strand a held packet when the stream pauses or closes.
            if held.as_ref().is_some_and(|(_, held_due, _)| {
                upstream_closed || now >= *held_due + Duration::from_millis(4)
            }) && let Some((seq, deliver_at, payload)) = held.take()
            {
                let ord = next_order;
                next_order += 1;
                heap.push(Reverse(QueuedPacket {
                    deliver_at,
                    order_key: ord,
                    seq,
                    payload,
                }));
            }

            while let Some(Reverse(head)) = heap.peek() {
                if head.deliver_at <= now {
                    let Reverse(item) = heap.pop().unwrap();
                    if item.seq < max_delivered_seq {
                        stats.reordered.fetch_add(1, Ordering::Relaxed);
                    } else {
                        max_delivered_seq = item.seq;
                    }
                    if tx.send(item.payload).await.is_err() {
                        return;
                    }
                } else {
                    break;
                }
            }

            if upstream_closed && heap.is_empty() && held.is_none() {
                break;
            }

            let next_wake = match (
                heap.peek().map(|Reverse(p)| p.deliver_at),
                held.as_ref()
                    .map(|(_, due, _)| *due + Duration::from_millis(4)),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            match next_wake {
                Some(deadline) if !upstream_closed => {
                    tokio::select! {
                        biased;
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
                        maybe_pkt = rx.recv() => {
                            match maybe_pkt {
                                Some(pkt) => {
                                    enqueue(
                                        pkt,
                                        &mut rng,
                                        &mut heap,
                                        &mut held,
                                        &mut next_seq,
                                        &mut next_order,
                                        &stats,
                                    );
                                    for _ in 0..64 {
                                        match rx.try_recv() {
                                            Ok(extra) => enqueue(
                                                extra,
                                                &mut rng,
                                                &mut heap,
                                                &mut held,
                                                &mut next_seq,
                                                &mut next_order,
                                                &stats,
                                            ),
                                            Err(_) => break,
                                        }
                                    }
                                }
                                None => upstream_closed = true,
                            }
                        }
                    }
                }
                Some(deadline) => {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                }
                None => match rx.recv().await {
                    Some(pkt) => {
                        enqueue(
                            pkt,
                            &mut rng,
                            &mut heap,
                            &mut held,
                            &mut next_seq,
                            &mut next_order,
                            &stats,
                        );
                        for _ in 0..64 {
                            match rx.try_recv() {
                                Ok(extra) => enqueue(
                                    extra,
                                    &mut rng,
                                    &mut heap,
                                    &mut held,
                                    &mut next_seq,
                                    &mut next_order,
                                    &stats,
                                ),
                                Err(_) => break,
                            }
                        }
                    }
                    None => break,
                },
            }
        }
    })
}

fn deterministic_byte(offset: usize) -> u8 {
    let x = (offset as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0xD1B5_4A32_D192_ED03);
    ((x >> 24) ^ (x >> 40) ^ x) as u8
}

/// Deterministic outer-WAN TCP carrier proxy emulating real Internet ISP conditions
/// between `Core` and the VLESS server: 30ms RTT (15ms each way), jitter, small-segment
/// chunking, and a deterministic mid-transfer carrier pause (retransmission stall).
async fn spawn_wan_tcp_chaos_proxy(
    upstream_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    one_way_delay: Duration,
    stall_after_bytes: usize,
    stall_duration: Duration,
    stats: Arc<ChaosStats>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        let mut conn_idx = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let Ok(Ok((client_sock, _))) =
                tokio::time::timeout(Duration::from_millis(100), listener.accept()).await
            else {
                continue;
            };
            conn_idx += 1;
            let _ = client_sock.set_nodelay(true);
            let stats_conn = Arc::clone(&stats);
            let seed = 0x51A1_1EED_u64.wrapping_add(conn_idx.wrapping_mul(0x9E37));
            tokio::spawn(async move {
                // Emulate 1-RTT WAN TCP connect handshake.
                if !one_way_delay.is_zero() {
                    sleep(one_way_delay * 2).await;
                }
                let Ok(upstream_sock) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                let _ = upstream_sock.set_nodelay(true);
                let (c_rd, c_wr) = client_sock.into_split();
                let (u_rd, u_wr) = upstream_sock.into_split();

                let delay_pump = |mut rd: tokio::net::tcp::OwnedReadHalf,
                                  mut wr: tokio::net::tcp::OwnedWriteHalf,
                                  dir_seed: u64,
                                  inject_stall: bool,
                                  stats_dir: Arc<ChaosStats>| async move {
                    let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(512);
                    let reader = tokio::spawn(async move {
                        let mut rng = SeededRng::new(dir_seed);
                        let mut total_bytes = 0usize;
                        let mut stalled = false;
                        // Realistic WAN segment sizes (1.4–8 KiB).
                        let mut buf = vec![0u8; 8192];
                        while let Ok(n) = rd.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            total_bytes += n;
                            let mut extra = Duration::from_millis(rng.next_u64() % 5);
                            if inject_stall
                                && !stalled
                                && stall_after_bytes > 0
                                && total_bytes >= stall_after_bytes
                            {
                                stalled = true;
                                stats_dir
                                    .wan_stalls_injected
                                    .fetch_add(1, Ordering::Relaxed);
                                extra += stall_duration;
                            }
                            let due = Instant::now() + one_way_delay + extra;
                            if tx.send((due, buf[..n].to_vec())).await.is_err() {
                                break;
                            }
                        }
                    });
                    let writer = tokio::spawn(async move {
                        let mut next_allowed = Instant::now();
                        while let Some((due, chunk)) = rx.recv().await {
                            // Preserve TCP stream ordering while honoring injected stalls.
                            let deliver = due.max(next_allowed);
                            let now = Instant::now();
                            if deliver > now {
                                sleep(deliver - now).await;
                            }
                            next_allowed = deliver;
                            if wr.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = wr.shutdown().await;
                    });
                    let _ = tokio::join!(reader, writer);
                };

                let c2u = delay_pump(c_rd, u_wr, seed ^ 1, false, Arc::clone(&stats_conn));
                let u2c = delay_pump(u_rd, c_wr, seed ^ 2, true, stats_conn);
                let _ = tokio::join!(c2u, u2c);
            });
        }
    });

    (addr, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wan_loss_and_reordering_chaos_resilience() {
    let stop = Arc::new(AtomicBool::new(false));
    let vless_id = uuid::Uuid::new_v4();
    let (vless_raw_addr, vless_task) =
        spawn_vless_relay(vless_id, Arc::clone(&stop), Duration::ZERO).await;

    let transfer_bytes: usize = if cfg!(debug_assertions) {
        2 * 1024 * 1024
    } else {
        8 * 1024 * 1024
    };

    let stats = Arc::new(ChaosStats::default());
    // Outer WAN TCP carrier proxy: 30ms RTT (15ms each way), jitter, and a 150ms
    // mid-transfer retransmission pause between Core and the VLESS server.
    let (vless_wan_addr, wan_proxy_task) = spawn_wan_tcp_chaos_proxy(
        vless_raw_addr,
        Arc::clone(&stop),
        Duration::from_millis(15),
        transfer_bytes / 3,
        Duration::from_millis(150),
        Arc::clone(&stats),
    )
    .await;

    // Deterministic bulk TCP source server sending verifiable byte patterns,
    // followed by a bidirectional completion handshake proving zero post-chaos stall.
    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let stop_tcp = Arc::clone(&stop);
    let tcp_server = tokio::spawn(async move {
        while !stop_tcp.load(Ordering::Relaxed) {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_millis(100), tcp_listener.accept()).await
            else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let mut sent = 0usize;
                let mut chunk = vec![0u8; 32 * 1024];
                while sent < transfer_bytes {
                    let take = (transfer_bytes - sent).min(chunk.len());
                    for (i, slot) in chunk[..take].iter_mut().enumerate() {
                        *slot = deterministic_byte(sent + i);
                    }
                    if stream.write_all(&chunk[..take]).await.is_err() {
                        break;
                    }
                    sent += take;
                }
                let mut ack = [0u8; 8];
                if stream.read_exact(&mut ack).await.is_ok() && &ack == b"DONE-ACK" {
                    let _ = stream.write_all(b"DONE-OK!").await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    // 60Hz Game UDP echo server behind deterministic WAN UDP chaos:
    // 2% real packet loss, 5% adjacent-packet reordering, and 30ms RTT on the WAN UDP leg.
    let game_udp = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let game_addr = game_udp.local_addr().unwrap();
    let (udp_in_tx, udp_in_rx) = mpsc::channel::<Bytes>(512);
    let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<Bytes>(512);
    let udp_chaos_task = spawn_chaos_pipe(
        udp_in_rx,
        udp_out_tx,
        ChaosLinkConfig {
            seed: 0xC0DE_5EED_0003,
            one_way_delay: Duration::from_millis(15),
            loss_per_mille: 20,
            reorder_per_mille: 80,
        },
        Arc::clone(&stats),
    );
    let stop_game = Arc::clone(&stop);
    let game_udp_rx = Arc::clone(&game_udp);
    let peer_slot = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
    let peer_rx = Arc::clone(&peer_slot);
    let game_server = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while !stop_game.load(Ordering::Relaxed) {
            if let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(100), game_udp_rx.recv_from(&mut buf))
                    .await
            {
                *peer_rx.lock().unwrap_or_else(|e| e.into_inner()) = Some(from);
                if udp_in_tx
                    .send(Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    let game_udp_tx = Arc::clone(&game_udp);
    let peer_tx = Arc::clone(&peer_slot);
    let game_reply_task = tokio::spawn(async move {
        while let Some(pkt) = udp_out_rx.recv().await {
            let peer = *peer_tx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(peer) = peer {
                let _ = game_udp_tx.send_to(&pkt, peer).await;
            }
        }
    });

    let mut core = boot_vless_tun_core(vless_wan_addr, vless_id).await;
    let tun = core.tun_handle();

    let (client, mut client_packets) =
        Netstack::start_with_limits(vec![IpAddr::V4(TUN_CLIENT)], 9000, FlowLimits::DESKTOP)
            .unwrap();

    // Local Wintun shared-memory ring (lossless & ordered, matching real Windows Wintun);
    // WAN RTT, jitter, carrier stall, UDP loss, and reordering are injected on the outer WAN legs.
    let tun_in = tun.clone();
    let c2t_sink = tokio::spawn(async move {
        while let Some(pkt) = client_packets.outgoing.recv().await {
            if tun_in.push_inbound(pkt).await.is_err() {
                break;
            }
        }
    });
    let tun_out = tun.clone();
    let t2c_src = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(128);
        while tun_out
            .poll_outbound_batch_into(128, &mut batch)
            .await
            .is_ok()
        {
            for pkt in batch.drain(..) {
                if client_packets.incoming.send(pkt).await.is_err() {
                    return;
                }
            }
        }
    });

    // Run bulk TCP download AND 60Hz Game XUDP echo probes simultaneously.
    let tcp_client = client.clone();
    let tcp_task = tokio::spawn(async move {
        let start = Instant::now();
        let mut stream =
            tokio::time::timeout(Duration::from_secs(10), tcp_client.connect(tcp_addr))
                .await
                .expect("TCP connect under WAN chaos timed out")
                .expect("TCP connect under WAN chaos failed");
        let mut buf = vec![0u8; 64 * 1024];
        let mut received = 0usize;
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        while received < transfer_bytes {
            let remaining = transfer_bytes - received;
            let to_read = remaining.min(buf.len());
            let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut buf[..to_read]))
                .await
                .expect("TCP read stalled/deadlocked under WAN chaos")
                .expect("TCP read error under WAN chaos");
            assert!(
                n > 0,
                "unexpected TCP EOF at {received}/{transfer_bytes} under WAN chaos"
            );
            for (i, &b) in buf[..n].iter().enumerate() {
                let expected = deterministic_byte(received + i);
                assert_eq!(
                    b,
                    expected,
                    "byte mismatch at offset {} under WAN chaos",
                    received + i
                );
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
            }
            received += n;
        }
        stream
            .write_all(b"DONE-ACK")
            .await
            .expect("post-chaos TCP trailer write failed");
        let mut trailer = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut trailer))
            .await
            .expect("post-chaos TCP trailer read timed out")
            .expect("post-chaos TCP trailer read failed");
        assert_eq!(&trailer, b"DONE-OK!");
        (received, hash, start.elapsed())
    });

    let game_probes: usize = if cfg!(debug_assertions) { 60 } else { 120 };
    let udp_client = client.clone();
    let udp_task = tokio::spawn(async move {
        let session = Arc::new(
            udp_client
                .open_udp(game_addr)
                .await
                .expect("open game XUDP session"),
        );
        let sent_at = Arc::new(std::sync::Mutex::new(
            HashMap::<u64, Instant>::with_capacity(game_probes),
        ));

        let rx_session = Arc::clone(&session);
        let rx_sent = Arc::clone(&sent_at);
        let done_sending = Arc::new(AtomicBool::new(false));
        let rx_done = Arc::clone(&done_sending);
        let recv_task = tokio::spawn(async move {
            let mut rtts_ms = Vec::with_capacity(game_probes);
            let mut seen = std::collections::HashSet::with_capacity(game_probes);
            let mut grace_deadline: Option<Instant> = None;
            loop {
                if seen.len() >= game_probes {
                    break;
                }
                if rx_done.load(Ordering::Acquire) {
                    let deadline = *grace_deadline
                        .get_or_insert_with(|| Instant::now() + Duration::from_millis(500));
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                match tokio::time::timeout(Duration::from_millis(50), rx_session.recv()).await {
                    Ok(Ok(reply)) if reply.len() == 64 => {
                        let seq = u64::from_be_bytes(reply[..8].try_into().unwrap());
                        let expected_tag = (seq as u8).wrapping_mul(31).wrapping_add(7);
                        assert_eq!(reply[8], expected_tag, "corrupted XUDP probe payload");
                        if seen.insert(seq)
                            && let Some(t0) = rx_sent
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&seq)
                                .copied()
                        {
                            rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
            rtts_ms
        });

        let mut tick = tokio::time::interval(Duration::from_millis(16));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        for seq in 0..game_probes as u64 {
            tick.tick().await;
            let mut pkt = [0u8; 64];
            pkt[..8].copy_from_slice(&seq.to_be_bytes());
            pkt[8] = (seq as u8).wrapping_mul(31).wrapping_add(7);
            sent_at
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(seq, Instant::now());
            let _ = session.send(&pkt).await;
        }
        done_sending.store(true, Ordering::Release);
        recv_task.await.unwrap()
    });

    let (tcp_res, udp_res) = tokio::join!(tcp_task, udp_task);
    let (received, observed_hash, tcp_elapsed) = tcp_res.unwrap();
    let mut game_rtts = udp_res.unwrap();

    // Compute independent reference FNV-1a checksum over the exact payload size.
    let mut expected_hash: u64 = 0xcbf2_9ce4_8422_2325;
    for offset in 0..transfer_bytes {
        expected_hash ^= u64::from(deterministic_byte(offset));
        expected_hash = expected_hash.wrapping_mul(0x0000_0100_0000_01B3);
    }

    game_rtts.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(&game_rtts, 0.50);
    let p95 = percentile(&game_rtts, 0.95);
    let mbps = (received as f64 * 8.0) / (tcp_elapsed.as_secs_f64().max(1e-6) * 1_000_000.0);
    let loss_injected = stats.loss_injected.load(Ordering::Relaxed);
    let reordered = stats.reordered.load(Ordering::Relaxed);
    let wan_stalls = stats.wan_stalls_injected.load(Ordering::Relaxed);
    let game_delivered = game_rtts.len();
    let delivery_pct = (game_delivered as f64 / game_probes as f64) * 100.0;
    let tun_stats = tun.stats().await;

    println!(
        "[WAN_CHAOS_RESILIENCE] bytes={:.1}MiB Mbps={mbps:.2} wan_stalls={wan_stalls} udp_loss_injected={loss_injected} udp_reordered={reordered} game_delivered={game_delivered}/{game_probes} ({delivery_pct:.1}%) p50={p50:.2}ms p95={p95:.2}ms tun_drops={}/{}",
        received as f64 / (1024.0 * 1024.0),
        tun_stats.udp_channel_dropped_packets,
        tun_stats.outbound_dropped_packets,
    );

    assert_eq!(
        received, transfer_bytes,
        "incomplete TCP payload under WAN chaos"
    );
    assert_eq!(
        observed_hash, expected_hash,
        "TCP payload checksum mismatch under WAN chaos"
    );
    assert!(
        wan_stalls > 0,
        "outer WAN TCP carrier proxy must inject at least one mid-stream retransmission pause"
    );
    assert!(
        loss_injected > 0,
        "WAN UDP chaos interceptor must inject real packet loss"
    );
    assert!(
        reordered > 0,
        "WAN UDP chaos interceptor must actually reorder packets on the wire"
    );
    assert!(
        game_delivered * 100 >= game_probes * 85,
        "game XUDP delivery {game_delivered}/{game_probes} ({delivery_pct:.1}%) below 85% floor"
    );
    assert_eq!(tun_stats.udp_channel_dropped_packets, 0);
    assert_eq!(tun_stats.outbound_dropped_packets, 0);

    stop.store(true, Ordering::Relaxed);
    drop(client);
    c2t_sink.abort();
    t2c_src.abort();
    udp_chaos_task.abort();
    game_reply_task.abort();
    let _ = core.stop().await;
    let _ = wan_proxy_task.await;
    let _ = vless_task.await;
    let _ = tcp_server.await;
    let _ = game_server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_tun_vless_cold_vs_warm_ttfb_report() {
    let stop = Arc::new(AtomicBool::new(false));
    let vless_id = uuid::Uuid::new_v4();
    let (vless_addr, vless_task) =
        spawn_vless_relay(vless_id, Arc::clone(&stop), Duration::from_millis(40)).await;

    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let stop_echo = Arc::clone(&stop);
    let echo_server = tokio::spawn(async move {
        while !stop_echo.load(Ordering::Relaxed) {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_millis(100), echo_listener.accept()).await
            else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut core = boot_vless_tun_core(vless_addr, vless_id).await;
    let tun = core.tun_handle();
    let (client, mut client_packets) =
        Netstack::start_with_limits(vec![IpAddr::V4(TUN_CLIENT)], 9000, FlowLimits::DESKTOP)
            .unwrap();

    let tun_in = tun.clone();
    let pump_c2t = tokio::spawn(async move {
        while let Some(pkt) = client_packets.outgoing.recv().await {
            if tun_in.push_inbound(pkt).await.is_err() {
                break;
            }
        }
    });
    let tun_out = tun.clone();
    let pump_t2c = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(128);
        while tun_out
            .poll_outbound_batch_into(128, &mut batch)
            .await
            .is_ok()
        {
            for pkt in batch.drain(..) {
                if client_packets.incoming.send(pkt).await.is_err() {
                    return;
                }
            }
        }
    });

    let measure_interactive_ttfb = |label: &'static str, idx: usize| {
        let client = client.clone();
        async move {
            let t0 = Instant::now();
            let mut stream =
                tokio::time::timeout(Duration::from_secs(5), client.connect(echo_addr))
                    .await
                    .expect("interactive TCP connect timed out")
                    .expect("interactive TCP connect failed");
            let req = format!("GET /{label}/{idx:02} HTTP/1.1\r\nHost: probe.test\r\n\r\n");
            stream
                .write_all(req.as_bytes())
                .await
                .expect("interactive TCP write failed");
            let mut resp = vec![0u8; req.len()];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut resp))
                .await
                .expect("interactive TCP read timed out")
                .expect("interactive TCP read failed");
            assert_eq!(resp, req.as_bytes(), "interactive echo mismatch");
            t0.elapsed().as_secs_f64() * 1000.0
        }
    };

    // 1 cold flow followed by 8 sequential warm interactive TCP requests spaced by a
    // realistic 60ms browsing think-time so background pre-warmed carriers complete
    // their simulated 40ms WAN handshake while parked in WarmCarrierPool.
    let cold_ms = measure_interactive_ttfb("cold", 0).await;
    let mut warm_ttfbs = Vec::with_capacity(8);
    for i in 1..=8 {
        sleep(Duration::from_millis(60)).await;
        warm_ttfbs.push(measure_interactive_ttfb("warm", i).await);
    }

    warm_ttfbs.sort_by(|a, b| a.total_cmp(b));
    let warm_min_ms = warm_ttfbs.first().copied().unwrap_or(0.0);
    let warm_p50_ms = percentile(&warm_ttfbs, 0.50);
    let warm_p95_ms = percentile(&warm_ttfbs, 0.95);

    println!(
        "[VLESS_FULL_TUN_TTFB] cold_ms={cold_ms:.2} warm_min_ms={warm_min_ms:.2} warm_p50_ms={warm_p50_ms:.2} warm_p95_ms={warm_p95_ms:.2} ok=9/9 errors=0"
    );

    assert_eq!(warm_ttfbs.len(), 8);
    assert!(
        cold_ms >= 35.0,
        "cold TTFB {cold_ms:.2}ms unexpectedly bypassed 40ms simulated handshake delay"
    );
    assert!(
        warm_p50_ms < cold_ms * 0.5,
        "expected WarmCarrierPool to cut Full-TUN warm TTFB p50 ({warm_p50_ms:.2}ms) well below cold ({cold_ms:.2}ms)"
    );
    assert!(
        warm_p95_ms < 2000.0,
        "warm TTFB p95 unexpectedly high: {warm_p95_ms:.2}ms"
    );

    stop.store(true, Ordering::Relaxed);
    drop(client);
    pump_c2t.abort();
    pump_t2c.abort();
    let _ = core.stop().await;
    let _ = vless_task.await;
    let _ = echo_server.await;
}
