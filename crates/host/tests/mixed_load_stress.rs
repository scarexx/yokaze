//! Mixed-load stress test: simulates Steam multi-stream TCP download/upload +
//! Discord UDP media bursts + 60Hz low-latency Game UDP echo simultaneously
//! through the production `xray_core_rs::Core` TUN stack (zero host mutation).

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::sleep,
};
use xray_core_rs::{
    Core, TunRuntimeOptions, TunRuntimeProfile,
    xray_wireguard::{FlowLimits, Netstack},
};

const TUN_CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize_rtt(label: &str, samples_ms: &mut [f64]) -> (f64, f64, f64, f64) {
    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(samples_ms, 0.50);
    let p95 = percentile(samples_ms, 0.95);
    let p99 = percentile(samples_ms, 0.99);
    let max = samples_ms.last().copied().unwrap_or(0.0);
    println!(
        "[{label}] n={} p50={p50:.2}ms p95={p95:.2}ms p99={p99:.2}ms max={max:.2}ms",
        samples_ms.len()
    );
    (p50, p95, p99, max)
}

async fn run_game_echo_probes(
    client: &Netstack,
    peer: SocketAddr,
    count: usize,
    interval: Duration,
) -> (Vec<f64>, usize) {
    let session = client.open_udp(peer).await.expect("open game udp");
    let mut rtts_ms = Vec::with_capacity(count);
    let mut lost = 0usize;
    for seq in 0..count {
        let mut buf = [0u8; 64];
        buf[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let t0 = Instant::now();
        if session.send(&buf).await.is_err() {
            lost += 1;
            continue;
        }
        let probe_timeout = if cfg!(debug_assertions) {
            Duration::from_millis(1500)
        } else {
            Duration::from_millis(500)
        };
        match tokio::time::timeout(probe_timeout, session.recv()).await {
            Ok(Ok(reply)) if reply.len() == 64 && reply[..8] == buf[..8] => {
                rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            _ => {
                lost += 1;
            }
        }
        sleep(interval).await;
    }
    (rtts_ms, lost)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn steam_tcp_plus_discord_and_game_udp_stress_report() {
    // 1. Local TCP Steam-like bulk download server (sends continuous 64 KiB chunks)
    let dl_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dl_addr = dl_listener.local_addr().unwrap();
    let stop_servers = Arc::new(AtomicBool::new(false));
    let stop_dl = Arc::clone(&stop_servers);
    let dl_task = tokio::spawn(async move {
        let chunk = vec![0x5Au8; 64 * 1024];
        while !stop_dl.load(Ordering::Relaxed) {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_millis(100), dl_listener.accept()).await
            else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let data = chunk.clone();
            let stop_inner = Arc::clone(&stop_dl);
            tokio::spawn(async move {
                while !stop_inner.load(Ordering::Relaxed) {
                    if stream.write_all(&data).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Local TCP Upload sink server (drains client uploads as fast as possible)
    let ul_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ul_addr = ul_listener.local_addr().unwrap();
    let ul_bytes = Arc::new(AtomicU64::new(0));
    let stop_ul = Arc::clone(&stop_servers);
    let ul_bytes_srv = Arc::clone(&ul_bytes);
    let ul_task = tokio::spawn(async move {
        while !stop_ul.load(Ordering::Relaxed) {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_millis(100), ul_listener.accept()).await
            else {
                continue;
            };
            let stop_inner = Arc::clone(&stop_ul);
            let counter = Arc::clone(&ul_bytes_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while !stop_inner.load(Ordering::Relaxed) {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            counter.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });

    // 3. Local Game UDP echo server (low-latency 64B ping responder)
    let game_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let game_addr = game_udp.local_addr().unwrap();
    let stop_game = Arc::clone(&stop_servers);
    let game_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while !stop_game.load(Ordering::Relaxed) {
            if let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(100), game_udp.recv_from(&mut buf)).await
            {
                let _ = game_udp.send_to(&buf[..n], from).await;
            }
        }
    });

    // 4. Local Discord UDP sink/echo server (counts 60fps 1100B media bursts)
    let discord_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let discord_addr = discord_udp.local_addr().unwrap();
    let discord_rx_count = Arc::new(AtomicU64::new(0));
    let stop_disc = Arc::clone(&stop_servers);
    let disc_counter = Arc::clone(&discord_rx_count);
    let disc_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while !stop_disc.load(Ordering::Relaxed) {
            if let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(100), discord_udp.recv_from(&mut buf))
                    .await
            {
                disc_counter.fetch_add(1, Ordering::Relaxed);
                let _ = discord_udp.send_to(&buf[..n.min(160)], from).await;
            }
        }
    });

    // 5. Boot production Core with Desktop TUN profile (allow loopback in freedom for test)
    let cfg = xray_config::parse_xray_json(
        r#"{
            "inbounds": [{"protocol": "tun", "settings": {"mtu": 1500}}],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {
                    "finalRules": [
                        {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"]},
                        {"action": "allow", "network": "udp", "ip": ["127.0.0.1/32"]}
                    ]
                }
            }]
        }"#,
    )
    .unwrap()
    .config;

    let mut core = Core::with_tun_runtime_options(
        cfg,
        TunRuntimeOptions {
            profile: TunRuntimeProfile::Desktop,
            ..Default::default()
        },
    )
    .unwrap();
    core.set_effective_pmtu(1400);
    core.start().await.unwrap();
    let tun = core.tun_handle();

    // 6. Boot client-side Netstack and bridge its IP packets directly to Core::tun()
    let (client, mut client_packets) =
        Netstack::start_with_limits(vec![IpAddr::V4(TUN_CLIENT)], 1500, FlowLimits::DESKTOP)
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
        while let Ok(batch) = tun_out.poll_outbound_batch(128).await {
            for pkt in batch {
                if client_packets.incoming.send(pkt).await.is_err() {
                    return;
                }
            }
        }
    });

    // === PHASE 1: Idle Control Baseline ===
    let (mut idle_rtts, idle_lost) =
        run_game_echo_probes(&client, game_addr, 40, Duration::from_millis(16)).await;
    let (_idle_p50, idle_p95, _idle_p99, _idle_max) =
        summarize_rtt("IDLE_GAME_UDP", &mut idle_rtts);
    assert_eq!(idle_lost, 0, "idle game UDP should have 0 packet loss");

    // === PHASE 2: Steam 16-stream TCP Download + Discord 60fps Video/Voice UDP + Game 60Hz UDP ===
    let dl_stop = Arc::new(AtomicBool::new(false));
    let dl_total = Arc::new(AtomicU64::new(0));
    let mut dl_workers = Vec::new();
    for _ in 0..16 {
        let stop = Arc::clone(&dl_stop);
        let counter = Arc::clone(&dl_total);
        let c = client.clone();
        dl_workers.push(tokio::spawn(async move {
            let Ok(mut stream) = c.connect(dl_addr).await else {
                return;
            };
            let mut buf = vec![0u8; 64 * 1024];
            while !stop.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        counter.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(_) => {}
                }
            }
        }));
    }

    // Discord 60fps UDP burst stream (3 packets x 1100B every 16ms = ~1.6 Mbps media burst)
    let disc_stop = Arc::clone(&dl_stop);
    let disc_sent = Arc::new(AtomicU64::new(0));
    let disc_c = client.clone();
    let disc_sent_c = Arc::clone(&disc_sent);
    let disc_worker = tokio::spawn(async move {
        let Ok(session) = disc_c.open_udp(discord_addr).await else {
            return;
        };
        let frame = Bytes::from(vec![0xD1u8; 1100]);
        while !disc_stop.load(Ordering::Relaxed) {
            for _ in 0..3 {
                if session.send(&frame).await.is_ok() {
                    disc_sent_c.fetch_add(1, Ordering::Relaxed);
                }
            }
            sleep(Duration::from_millis(16)).await;
        }
    });

    // Warm up TCP streams briefly then measure 60Hz Game UDP under full load
    sleep(Duration::from_millis(300)).await;
    let dl_start_bytes = dl_total.load(Ordering::Relaxed);
    let dl_t0 = Instant::now();
    let (mut dl_load_rtts, dl_load_lost) =
        run_game_echo_probes(&client, game_addr, 80, Duration::from_millis(16)).await;
    let dl_elapsed = dl_t0.elapsed().as_secs_f64();
    let dl_bytes = dl_total.load(Ordering::Relaxed) - dl_start_bytes;
    let dl_mbps = (dl_bytes as f64 * 8.0) / (dl_elapsed * 1_000_000.0);

    dl_stop.store(true, Ordering::Relaxed);
    for w in dl_workers {
        let _ = w.await;
    }
    let _ = disc_worker.await;
    sleep(Duration::from_millis(100)).await;

    let (_dl_p50, dl_p95, _dl_p99, _dl_max) =
        summarize_rtt("STEAM_16x_DL+DISCORD_GAME_UDP", &mut dl_load_rtts);
    let d_sent = disc_sent.load(Ordering::Relaxed);
    let d_recv = discord_rx_count.load(Ordering::Relaxed);
    println!(
        "[STEAM_16x_DL] throughput={dl_mbps:.1} Mbps ({:.1} MiB in {dl_elapsed:.2}s) game_lost={dl_load_lost} discord_udp={d_recv}/{d_sent}",
        dl_bytes as f64 / (1024.0 * 1024.0)
    );

    // === PHASE 3: Heavy 8-stream TCP Upload + Game 60Hz UDP ===
    let ul_stop = Arc::new(AtomicBool::new(false));
    let mut ul_workers = Vec::new();
    for _ in 0..8 {
        let stop = Arc::clone(&ul_stop);
        let c = client.clone();
        ul_workers.push(tokio::spawn(async move {
            let Ok(mut stream) = c.connect(ul_addr).await else {
                return;
            };
            let chunk = vec![0xA5u8; 64 * 1024];
            while !stop.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(200), stream.write_all(&chunk))
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        }));
    }

    sleep(Duration::from_millis(300)).await;
    let ul_start_bytes = ul_bytes.load(Ordering::Relaxed);
    let ul_t0 = Instant::now();
    let (mut ul_load_rtts, ul_load_lost) =
        run_game_echo_probes(&client, game_addr, 80, Duration::from_millis(16)).await;
    let ul_elapsed = ul_t0.elapsed().as_secs_f64();
    let ul_sent_bytes = ul_bytes.load(Ordering::Relaxed) - ul_start_bytes;
    let ul_mbps = (ul_sent_bytes as f64 * 8.0) / (ul_elapsed * 1_000_000.0);

    ul_stop.store(true, Ordering::Relaxed);
    for w in ul_workers {
        let _ = w.await;
    }

    let (_ul_p50, ul_p95, _ul_p99, _ul_max) =
        summarize_rtt("HEAVY_8x_UL_GAME_UDP", &mut ul_load_rtts);
    println!(
        "[HEAVY_8x_UL] throughput={ul_mbps:.1} Mbps ({:.1} MiB in {ul_elapsed:.2}s) game_lost={ul_load_lost}",
        ul_sent_bytes as f64 / (1024.0 * 1024.0)
    );

    // === PHASE 4: Full-Duplex 32x TCP DL + 8x TCP UL + Discord 60fps + Game 60Hz ===
    let dup_stop = Arc::new(AtomicBool::new(false));
    let dup_dl_total = Arc::new(AtomicU64::new(0));
    let mut dup_workers = Vec::new();
    for _ in 0..32 {
        let stop = Arc::clone(&dup_stop);
        let counter = Arc::clone(&dup_dl_total);
        let c = client.clone();
        dup_workers.push(tokio::spawn(async move {
            let Ok(mut stream) = c.connect(dl_addr).await else {
                return;
            };
            let mut buf = vec![0u8; 64 * 1024];
            while !stop.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        counter.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(_) => {}
                }
            }
        }));
    }
    for _ in 0..8 {
        let stop = Arc::clone(&dup_stop);
        let c = client.clone();
        dup_workers.push(tokio::spawn(async move {
            let Ok(mut stream) = c.connect(ul_addr).await else {
                return;
            };
            let chunk = vec![0xA5u8; 64 * 1024];
            while !stop.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(200), stream.write_all(&chunk))
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        }));
    }
    let dup_disc_sent = Arc::new(AtomicU64::new(0));
    let dup_disc_start_rx = discord_rx_count.load(Ordering::Relaxed);
    {
        let stop = Arc::clone(&dup_stop);
        let sent = Arc::clone(&dup_disc_sent);
        let c = client.clone();
        dup_workers.push(tokio::spawn(async move {
            let Ok(session) = c.open_udp(discord_addr).await else {
                return;
            };
            let frame = Bytes::from(vec![0xD2u8; 1100]);
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..3 {
                    if session.send(&frame).await.is_ok() {
                        sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                sleep(Duration::from_millis(16)).await;
            }
        }));
    }

    sleep(Duration::from_millis(300)).await;
    let dup_dl_start = dup_dl_total.load(Ordering::Relaxed);
    let dup_ul_start = ul_bytes.load(Ordering::Relaxed);
    let dup_t0 = Instant::now();
    let (mut dup_rtts, dup_lost) =
        run_game_echo_probes(&client, game_addr, 80, Duration::from_millis(16)).await;
    let dup_elapsed = dup_t0.elapsed().as_secs_f64();
    let dup_dl_mbps = ((dup_dl_total.load(Ordering::Relaxed) - dup_dl_start) as f64 * 8.0)
        / (dup_elapsed * 1_000_000.0);
    let dup_ul_mbps = ((ul_bytes.load(Ordering::Relaxed) - dup_ul_start) as f64 * 8.0)
        / (dup_elapsed * 1_000_000.0);

    dup_stop.store(true, Ordering::Relaxed);
    for w in dup_workers {
        let _ = w.await;
    }
    sleep(Duration::from_millis(100)).await;

    let (_dup_p50, dup_p95, _dup_p99, _dup_max) =
        summarize_rtt("FULL_DUPLEX_32DL+8UL+DISCORD_GAME_UDP", &mut dup_rtts);
    let dup_d_sent = dup_disc_sent.load(Ordering::Relaxed);
    let dup_d_recv = discord_rx_count.load(Ordering::Relaxed) - dup_disc_start_rx;
    println!(
        "[FULL_DUPLEX] dl={dup_dl_mbps:.1} Mbps ul={dup_ul_mbps:.1} Mbps game_lost={dup_lost} discord_udp={dup_d_recv}/{dup_d_sent}"
    );

    let drops = tun.stats().await;
    println!(
        "[TUN_DROPS] udp_channel_dropped={} udp_oversize={} outbound_dropped={}",
        drops.udp_channel_dropped_packets,
        drops.udp_oversize_datagrams,
        drops.outbound_dropped_packets
    );

    // Sanity assertions (debug builds are ~10x slower than release)
    let min_mbps = if cfg!(debug_assertions) { 5.0 } else { 50.0 };
    let max_p95_delta = if cfg!(debug_assertions) { 250.0 } else { 80.0 };
    assert!(
        dl_mbps > min_mbps,
        "16-stream TCP DL too slow: {dl_mbps:.1} Mbps"
    );
    assert!(
        ul_mbps > min_mbps,
        "8-stream TCP UL too slow: {ul_mbps:.1} Mbps"
    );
    assert_eq!(dl_load_lost, 0, "game UDP lost packets under 16x TCP DL");
    assert_eq!(ul_load_lost, 0, "game UDP lost packets under 8x TCP UL");
    assert_eq!(dup_lost, 0, "game UDP lost packets under 32DL+8UL duplex");
    assert!(
        dl_p95 < (idle_p95 + max_p95_delta),
        "game UDP p95 bloated excessively under DL: idle={idle_p95:.2}ms load={dl_p95:.2}ms"
    );
    assert!(
        ul_p95 < (idle_p95 + max_p95_delta),
        "game UDP p95 bloated excessively under UL: idle={idle_p95:.2}ms load={ul_p95:.2}ms"
    );
    assert!(
        dup_p95 < (idle_p95 + max_p95_delta),
        "game UDP p95 bloated excessively under duplex: idle={idle_p95:.2}ms load={dup_p95:.2}ms"
    );

    // Shutdown cleanly
    stop_servers.store(true, Ordering::Relaxed);
    drop(client);
    pump_c2t.abort();
    pump_t2c.abort();
    let _ = core.stop().await;
    let _ = dl_task.await;
    let _ = ul_task.await;
    let _ = game_task.await;
    let _ = disc_task.await;
}
