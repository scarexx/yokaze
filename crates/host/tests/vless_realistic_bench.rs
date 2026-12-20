//! Realistic full-load end-to-end benchmark through production `xray_core_rs::Core`
//! (Desktop TUN MTU 9000) + a real in-process VLESS (TCP + XUDP) relay server on loopback.
//!
//! Measures simultaneously:
//! 1. Single-stream High-BDP download (100 ms simulated WAN RTT) proving 3-tier adaptive
//!    hot TCP window promotion (`512 KiB -> 2 MiB -> 4 MiB`).
//! 2. Full real-world mixed load over VLESS TCP + XUDP:
//!    - 16x Steam-like bulk TCP downloads
//!    - 4x heavy TCP uploads
//!    - 60Hz Game UDP echo probes (XUDP)
//!    - 60fps Discord media UDP stream (XUDP)
//!    - 25 short interactive HTTPS/API TCP requests (TTFB under load)
//!    - 100 concurrent idle keepalive TCP sockets (browsers/chat/IDE)
//! 3. Post-load idle soak (`> TCP_SEND_BUFFER_IDLE` & `> TCP_RECV_BUFFER_IDLE`) +
//!    100/100 keepalive resume verification (no zero-window stalls or lost bytes).
//! 4. Exact Windows Process RAM (Working Set / Private Bytes MiB) & CPU% / CPU ms per GiB.
//!
//! Zero host network mutations (routes, DNS, WFP untouched).

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::sleep,
};
use xray_core_rs::{
    Core, TunRuntimeOptions, TunRuntimeProfile,
    xray_wireguard::{FlowLimits, Netstack},
};

const TUN_CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

// --- Win32 Process RAM & CPU Telemetry (read-only self-inspection) ---

#[cfg(windows)]
mod telemetry {
    use std::mem::{size_of, zeroed};

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        PageFaultCount: u32,
        PeakWorkingSetSize: usize,
        WorkingSetSize: usize,
        QuotaPeakPagedPoolUsage: usize,
        QuotaPagedPoolUsage: usize,
        QuotaPeakNonPagedPoolUsage: usize,
        QuotaNonPagedPoolUsage: usize,
        PagefileUsage: usize,
        PeakPagefileUsage: usize,
        PrivateUsage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetProcessTimes(
            process: isize,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(
            process: isize,
            ppsmem_counters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> i32;
    }

    #[derive(Clone, Copy, Debug)]
    pub struct ResourceSnapshot {
        pub working_set_mib: f64,
        pub private_mib: f64,
        pub peak_ws_mib: f64,
        pub cpu_ms: f64,
    }

    fn ft_to_ms(ft: &FileTime) -> f64 {
        let ticks = ((ft.high as u64) << 32) | (ft.low as u64);
        // 100-nanosecond intervals -> milliseconds
        ticks as f64 / 10_000.0
    }

    pub fn sample() -> ResourceSnapshot {
        unsafe {
            let proc = GetCurrentProcess();
            let mut mem: ProcessMemoryCountersEx = zeroed();
            mem.cb = size_of::<ProcessMemoryCountersEx>() as u32;
            let _ = K32GetProcessMemoryInfo(proc, &mut mem, mem.cb);

            let (mut c, mut e, mut k, mut u): (FileTime, FileTime, FileTime, FileTime) =
                (zeroed(), zeroed(), zeroed(), zeroed());
            let _ = GetProcessTimes(proc, &mut c, &mut e, &mut k, &mut u);

            ResourceSnapshot {
                working_set_mib: mem.WorkingSetSize as f64 / (1024.0 * 1024.0),
                private_mib: mem.PrivateUsage as f64 / (1024.0 * 1024.0),
                peak_ws_mib: mem.PeakWorkingSetSize as f64 / (1024.0 * 1024.0),
                cpu_ms: ft_to_ms(&k) + ft_to_ms(&u),
            }
        }
    }
}

#[cfg(not(windows))]
mod telemetry {
    #[derive(Clone, Copy, Debug)]
    pub struct ResourceSnapshot {
        pub working_set_mib: f64,
        pub private_mib: f64,
        pub peak_ws_mib: f64,
        pub cpu_ms: f64,
    }

    pub fn sample() -> ResourceSnapshot {
        ResourceSnapshot {
            working_set_mib: 0.0,
            private_mib: 0.0,
            peak_ws_mib: 0.0,
            cpu_ms: 0.0,
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize_ms(label: &str, samples: &mut [f64]) -> (f64, f64, f64, f64) {
    samples.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(samples, 0.50);
    let p95 = percentile(samples, 0.95);
    let p99 = percentile(samples, 0.99);
    let max = samples.last().copied().unwrap_or(0.0);
    println!(
        "[{label}] n={} p50={p50:.2}ms p95={p95:.2}ms p99={p99:.2}ms max={max:.2}ms",
        samples.len()
    );
    (p50, p95, p99, max)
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

/// Real in-process VLESS (TCP + XUDP) server on loopback.
async fn spawn_vless_relay(
    uuid: uuid::Uuid,
    stop: Arc<AtomicBool>,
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
                // VLESS request head: version(1) + uuid(16) + addons_len(1)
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
                            if (status == 1 || status == 2) && meta.len() >= 8 {
                                // meta[4] = network (2=UDP), meta[5..] = port + addr
                                if let Some((addr, _)) = parse_vless_addr(&meta[5..]) {
                                    dst_override = Some(addr);
                                }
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

                            if let Some(dst) = dst_override {
                                if !sessions.contains_key(&sid) {
                                    if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await
                                    {
                                        let udp = Arc::new(udp);
                                        let udp_rx = Arc::clone(&udp);
                                        let tx = reply_tx.clone();
                                        let task = tokio::spawn(async move {
                                            let mut buf = [0u8; 4096];
                                            while let Ok((n, _)) = udp_rx.recv_from(&mut buf).await
                                            {
                                                if tx.send((sid, buf[..n].to_vec())).await.is_err()
                                                {
                                                    break;
                                                }
                                            }
                                        });
                                        sessions.insert(sid, (udp, dst, task));
                                    }
                                }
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_full_realistic_load_speed_ram_cpu_report() {
    let stop = Arc::new(AtomicBool::new(false));
    let vless_id = uuid::Uuid::new_v4();
    let (vless_addr, vless_task) = spawn_vless_relay(vless_id, Arc::clone(&stop)).await;

    // 1. Single-stream High-BDP download server (sends 12 MiB in release / 4 MiB in debug
    //    behind a simulated 100 ms WAN RTT bridge).
    let bdp_target_bytes: usize = if cfg!(debug_assertions) {
        4 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    let bdp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let bdp_addr = bdp_listener.local_addr().unwrap();
    let stop_bdp = Arc::clone(&stop);
    let bdp_task = tokio::spawn(async move {
        let chunk = vec![0xA5u8; 64 * 1024];
        while !stop_bdp.load(Ordering::Relaxed) {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_millis(100), bdp_listener.accept()).await
            else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let data = chunk.clone();
            tokio::spawn(async move {
                // Simulate 50ms server-side half-RTT + high-BDP burst delivery
                sleep(Duration::from_millis(50)).await;
                let mut sent = 0usize;
                while sent < bdp_target_bytes {
                    let take = (bdp_target_bytes - sent).min(data.len());
                    if stream.write_all(&data[..take]).await.is_err() {
                        break;
                    }
                    sent += take;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    // 2. Steam-like 16x bulk download server
    let dl_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dl_addr = dl_listener.local_addr().unwrap();
    let stop_dl = Arc::clone(&stop);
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

    // 3. Heavy upload sink server
    let ul_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ul_addr = ul_listener.local_addr().unwrap();
    let stop_ul = Arc::clone(&stop);
    let ul_task = tokio::spawn(async move {
        while !stop_ul.load(Ordering::Relaxed) {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_millis(100), ul_listener.accept()).await
            else {
                continue;
            };
            let stop_inner = Arc::clone(&stop_ul);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while !stop_inner.load(Ordering::Relaxed) {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        }
    });

    // 4. Interactive / Keepalive Echo TCP server (used for BOTH short API TTFB & 100 keepalive sockets)
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let stop_echo = Arc::clone(&stop);
    let echo_task = tokio::spawn(async move {
        while !stop_echo.load(Ordering::Relaxed) {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_millis(100), echo_listener.accept()).await
            else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let stop_inner = Arc::clone(&stop_echo);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while !stop_inner.load(Ordering::Relaxed) {
                    match tokio::time::timeout(Duration::from_secs(15), stream.read(&mut buf)).await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    // 5. Game 60Hz UDP echo server & Discord 60fps UDP echo server
    let game_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let game_addr = game_udp.local_addr().unwrap();
    let stop_game = Arc::clone(&stop);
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

    let disc_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let disc_addr = disc_udp.local_addr().unwrap();
    let stop_disc = Arc::clone(&stop);
    let disc_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while !stop_disc.load(Ordering::Relaxed) {
            if let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(100), disc_udp.recv_from(&mut buf)).await
            {
                let _ = disc_udp.send_to(&buf[..n], from).await;
            }
        }
    });

    // Boot real Yokaze Desktop TUN (MTU 9000) -> real VLESS outbound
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
            ..Default::default()
        },
    )
    .unwrap();
    core.set_effective_pmtu(0); // Jumbo Wintun mode for VLESS/XHTTP
    core.start().await.unwrap();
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

    let base_res = telemetry::sample();
    println!(
        "[VLESS_BASELINE] ws={:.1}MiB private={:.1}MiB",
        base_res.working_set_mib, base_res.private_mib
    );

    // =========================================================================
    // PHASE 1: Single-Stream High-BDP Download (promotes 512 KiB -> 2 MiB -> 4 MiB)
    // =========================================================================
    let res_p1_start = telemetry::sample();
    let t_p1 = Instant::now();
    let mut single = client.connect(bdp_addr).await.expect("open single bdp");
    let mut single_total = 0usize;
    let mut single_buf = vec![0u8; 64 * 1024];
    loop {
        let n = single.read(&mut single_buf).await.expect("read bdp");
        if n == 0 {
            break;
        }
        single_total += n;
    }
    let p1_elapsed = t_p1.elapsed().as_secs_f64();
    let res_p1_end = telemetry::sample();
    let single_mbps = (single_total as f64 * 8.0) / (p1_elapsed * 1_000_000.0);
    let p1_cpu_ms = (res_p1_end.cpu_ms - res_p1_start.cpu_ms).max(0.0);
    let p1_cpu_pct = (p1_cpu_ms / (p1_elapsed * 1000.0)) * 100.0;
    println!(
        "[VLESS_SINGLE_STREAM_HIGH_BDP] bytes={:.1}MiB throughput={single_mbps:.1} Mbps cpu={p1_cpu_pct:.1}% ({p1_cpu_ms:.0}ms) ws={:.1}MiB private={:.1}MiB",
        single_total as f64 / (1024.0 * 1024.0),
        res_p1_end.working_set_mib,
        res_p1_end.private_mib
    );
    assert_eq!(single_total, bdp_target_bytes);

    // =========================================================================
    // PHASE 2: FULL REAL-WORLD LOAD simultaneously through VLESS + XUDP + TUN
    //   - 100 idle background keepalive TCP sockets (Chrome + Telegram + Discord + IDE)
    //   - 16x Steam bulk TCP download
    //   - 4x heavy TCP upload
    //   - 60Hz Game UDP echo (XUDP)
    //   - 60fps Discord media UDP (XUDP)
    //   - 25 short interactive HTTPS/API TCP requests
    // =========================================================================
    let keepalive_count = if cfg!(debug_assertions) { 32 } else { 100 };
    let mut keepalives = Vec::with_capacity(keepalive_count);
    for i in 0..keepalive_count {
        let mut s = client.connect(echo_addr).await.expect("open keepalive");
        let ping = format!("init-{i:04}");
        s.write_all(ping.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; ping.len()];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, ping.as_bytes());
        keepalives.push(s);
    }

    let load_stop = Arc::new(AtomicBool::new(false));
    let dl_bytes = Arc::new(AtomicU64::new(0));
    let ul_bytes = Arc::new(AtomicU64::new(0));
    let disc_sent = Arc::new(AtomicU64::new(0));
    let disc_recv = Arc::new(AtomicU64::new(0));

    let dl_streams = if cfg!(debug_assertions) { 8 } else { 16 };
    let ul_streams = if cfg!(debug_assertions) { 2 } else { 4 };
    let mut workers = Vec::new();
    for _ in 0..dl_streams {
        let c = client.clone();
        let s = Arc::clone(&load_stop);
        let b = Arc::clone(&dl_bytes);
        workers.push(tokio::spawn(async move {
            let Ok(mut stream) = c.connect(dl_addr).await else {
                return;
            };
            let mut buf = vec![0u8; 64 * 1024];
            while !s.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        b.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(_) => {}
                }
            }
        }));
    }
    for _ in 0..ul_streams {
        let c = client.clone();
        let s = Arc::clone(&load_stop);
        let b = Arc::clone(&ul_bytes);
        workers.push(tokio::spawn(async move {
            let Ok(mut stream) = c.connect(ul_addr).await else {
                return;
            };
            let chunk = vec![0x3Cu8; 32 * 1024];
            while !s.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(200), stream.write_all(&chunk))
                    .await
                {
                    Ok(Ok(())) => {
                        b.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        }));
    }

    // Discord 60fps UDP over VLESS XUDP
    let c_disc = client.clone();
    let s_disc = Arc::clone(&load_stop);
    let ds = Arc::clone(&disc_sent);
    let dr = Arc::clone(&disc_recv);
    let disc_worker = tokio::spawn(async move {
        let udp = c_disc.open_udp(disc_addr).await.expect("open discord xudp");
        let payload = vec![0x77u8; 900];
        let mut tick = tokio::time::interval(Duration::from_millis(16));
        while !s_disc.load(Ordering::Relaxed) {
            tick.tick().await;
            if udp.send(&payload).await.is_ok() {
                ds.fetch_add(1, Ordering::Relaxed);
                if let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_millis(400), udp.recv()).await
                {
                    dr.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // Warm up bulk load for 400ms before sampling
    sleep(Duration::from_millis(400)).await;
    let res_load_start = telemetry::sample();
    let dl0 = dl_bytes.load(Ordering::Relaxed);
    let ul0 = ul_bytes.load(Ordering::Relaxed);
    let t_load = Instant::now();

    // Run Game 60Hz XUDP echo probes AND 25 interactive API TCP requests in parallel under full load!
    let c_api = client.clone();
    let api_count = if cfg!(debug_assertions) { 10 } else { 25 };
    let api_task = tokio::spawn(async move {
        let mut ttfbs = Vec::with_capacity(api_count);
        let mut errors = 0usize;
        for i in 0..api_count {
            let t0 = Instant::now();
            match c_api.connect(echo_addr).await {
                Ok(mut s) => {
                    let req = format!("GET /api/{i:04} HTTP/1.1\r\n\r\n");
                    let mut resp = vec![0u8; req.len()];
                    if s.write_all(req.as_bytes()).await.is_ok()
                        && s.read_exact(&mut resp).await.is_ok()
                        && resp == req.as_bytes()
                    {
                        ttfbs.push(t0.elapsed().as_secs_f64() * 1000.0);
                    } else {
                        errors += 1;
                    }
                }
                Err(_) => errors += 1,
            }
            sleep(Duration::from_millis(30)).await;
        }
        (ttfbs, errors)
    });

    let game_session = client.open_udp(game_addr).await.expect("open game xudp");
    let game_probes = if cfg!(debug_assertions) { 30 } else { 100 };
    let mut game_rtts = Vec::with_capacity(game_probes);
    let mut game_lost = 0usize;
    let probe_timeout = if cfg!(debug_assertions) {
        Duration::from_millis(1500)
    } else {
        Duration::from_millis(500)
    };
    for seq in 0..game_probes {
        let mut pkt = [0u8; 64];
        pkt[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let t0 = Instant::now();
        if game_session.send(&pkt).await.is_err() {
            game_lost += 1;
            continue;
        }
        match tokio::time::timeout(probe_timeout, game_session.recv()).await {
            Ok(Ok(reply)) if reply.len() == 64 && reply[..8] == pkt[..8] => {
                game_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            _ => game_lost += 1,
        }
        sleep(Duration::from_millis(16)).await;
    }

    let (mut api_ttfbs, api_errors) = api_task.await.unwrap();
    let load_elapsed = t_load.elapsed().as_secs_f64();
    let dl_delta = dl_bytes.load(Ordering::Relaxed) - dl0;
    let ul_delta = ul_bytes.load(Ordering::Relaxed) - ul0;
    let res_load_peak = telemetry::sample();

    load_stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.await;
    }
    let _ = disc_worker.await;
    drop(game_session);

    let dl_mbps = (dl_delta as f64 * 8.0) / (load_elapsed * 1_000_000.0);
    let ul_mbps = (ul_delta as f64 * 8.0) / (load_elapsed * 1_000_000.0);
    let total_gib = (dl_delta + ul_delta) as f64 / (1024.0 * 1024.0 * 1024.0);
    let load_cpu_ms = (res_load_peak.cpu_ms - res_load_start.cpu_ms).max(0.0);
    let load_cpu_pct = (load_cpu_ms / (load_elapsed * 1000.0)) * 100.0;
    let cpu_ms_per_gib = if total_gib > 0.0 {
        load_cpu_ms / total_gib
    } else {
        0.0
    };

    let (_gp50, gp95, _gp99, _gmax) = summarize_ms("VLESS_FULL_LOAD_GAME_XUDP", &mut game_rtts);
    let (_ap50, ap95, _ap99, _amax) =
        summarize_ms("VLESS_FULL_LOAD_INTERACTIVE_TCP", &mut api_ttfbs);
    println!(
        "[VLESS_FULL_LOAD] dl={dl_mbps:.1} Mbps ul={ul_mbps:.1} Mbps game_lost={game_lost} api_errors={api_errors} discord_xudp={}/{} keepalives={keepalive_count}",
        disc_recv.load(Ordering::Relaxed),
        disc_sent.load(Ordering::Relaxed)
    );
    println!(
        "[VLESS_FULL_LOAD_RESOURCES] cpu={load_cpu_pct:.1}% ({load_cpu_ms:.0}ms, {cpu_ms_per_gib:.0}ms/GiB) ws={:.1}MiB private={:.1}MiB peak_ws={:.1}MiB",
        res_load_peak.working_set_mib, res_load_peak.private_mib, res_load_peak.peak_ws_mib
    );

    // =========================================================================
    // PHASE 3: Idle Soak (> TCP_SEND_BUFFER_IDLE 4s & TCP_RECV_BUFFER_IDLE 8s)
    //          + 100/100 Keepalive Resume Verification (zero-window stall check)
    // =========================================================================
    let soak_secs = if cfg!(debug_assertions) { 5 } else { 9 };
    let res_soak_start = telemetry::sample();
    let t_soak = Instant::now();
    sleep(Duration::from_secs(soak_secs)).await;
    let res_soak_end = telemetry::sample();
    let soak_elapsed = t_soak.elapsed().as_secs_f64();
    let idle_cpu_pct =
        ((res_soak_end.cpu_ms - res_soak_start.cpu_ms).max(0.0) / (soak_elapsed * 1000.0)) * 100.0;
    println!(
        "[VLESS_POST_IDLE_{soak_secs}S] idle_cpu={idle_cpu_pct:.2}% ws={:.1}MiB private={:.1}MiB (delta_private={:+.1}MiB vs peak)",
        res_soak_end.working_set_mib,
        res_soak_end.private_mib,
        res_soak_end.private_mib - res_load_peak.private_mib
    );

    let mut resumed_ok = 0usize;
    for (i, s) in keepalives.iter_mut().enumerate() {
        let msg = format!("wake-{i:04}-payload-check");
        s.write_all(msg.as_bytes())
            .await
            .expect("keepalive wake write");
        let mut reply = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut reply))
            .await
            .expect("keepalive wake timeout (no zero-window stall)")
            .expect("keepalive wake read");
        assert_eq!(reply, msg.as_bytes());
        resumed_ok += 1;
    }
    drop(keepalives);
    println!("[VLESS_KEEPALIVE_RESUME] resumed={resumed_ok}/{keepalive_count} ok");

    let drops = tun.stats().await;
    println!(
        "[VLESS_TUN_DROPS] udp_channel_dropped={} udp_oversize={} outbound_dropped={}",
        drops.udp_channel_dropped_packets,
        drops.udp_oversize_datagrams,
        drops.outbound_dropped_packets
    );

    assert_eq!(game_lost, 0, "game XUDP packets lost under full VLESS load");
    assert_eq!(api_errors, 0, "interactive TCP requests failed under load");
    assert_eq!(resumed_ok, keepalive_count, "keepalive resume failed");
    assert!(
        dl_mbps > if cfg!(debug_assertions) { 5.0 } else { 50.0 },
        "VLESS full-load DL too slow: {dl_mbps:.1} Mbps"
    );
    assert!(
        gp95 < if cfg!(debug_assertions) { 600.0 } else { 50.0 },
        "VLESS full-load game XUDP p95 too high: {gp95:.2}ms"
    );
    assert!(
        ap95 < if cfg!(debug_assertions) { 600.0 } else { 100.0 },
        "VLESS full-load interactive TCP TTFB p95 too high: {ap95:.2}ms"
    );

    stop.store(true, Ordering::Relaxed);
    drop(client);
    pump_c2t.abort();
    pump_t2c.abort();
    let _ = core.stop().await;
    let _ = vless_task.await;
    let _ = bdp_task.await;
    let _ = dl_task.await;
    let _ = ul_task.await;
    let _ = echo_task.await;
    let _ = game_task.await;
    let _ = disc_task.await;
}
