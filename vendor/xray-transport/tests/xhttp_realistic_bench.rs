//! Realistic full-load XHTTP HTTP/2 (XMUX 3-slot + Interactive/Bulk Isolation +
//! active stall watchdog + 1/16 WINDOW_UPDATE + BDP estimator) benchmark over real
//! loopback TCP sockets (`TransportDialer::system()` -> `SIO_TCP_INITIAL_RTO` +
//! `TCP_NODELAY` + OS keepalive) against a real `h2::server`.
//!
//! Simultaneously runs:
//! - 8x heavy bulk download streams (triggering XMUX bulk-slot isolation)
//! - 4x heavy bulk upload streams
//! - 60 short interactive request-response streams (measuring TTFB under full bulk saturation)
//!
//! Reports throughput (Mbps), interactive TTFB (`p50/p95/p99/max`), `0` errors / resets,
//! and exact Windows Process RAM (MiB) & CPU% / CPU ms per GiB.

use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::sleep,
};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::{
    stream::{
        xhttp_transport_test_only::XhttpDial, XhttpConfig, XhttpConfigInput, XhttpEndpoint,
        XhttpHttpVersion, XhttpModeSelection, XhttpScheme, XhttpTransport, XhttpXmuxPolicy,
    },
    ConnectorConfig, TransportDialer,
};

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
    extern "system" {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xhttp_h2_xmux_full_load_isolation_ram_cpu_report() {
    let stop = Arc::new(AtomicBool::new(false));
    let server_conns = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    // Real HTTP/2 XHTTP stream-one server on loopback:
    // Client sends 1-byte command:
    //   b'D' -> server streams continuous 64 KiB bulk download DATA frames until stop/close
    //   b'U' -> server drains bulk upload DATA frames and sends 4-byte ack on FIN
    //   b'I' + 255B -> server echoes 512B interactive API response immediately and closes
    let stop_srv = Arc::clone(&stop);
    let conns_srv = Arc::clone(&server_conns);
    let server_task = tokio::spawn(async move {
        let bulk_chunk = Bytes::from(vec![0x5Au8; 64 * 1024]);
        let api_reply = Bytes::from(vec![0x42u8; 512]);
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok(Ok((socket, _))) =
                tokio::time::timeout(Duration::from_millis(100), listener.accept()).await
            else {
                continue;
            };
            let _ = socket.set_nodelay(true);
            conns_srv.fetch_add(1, Ordering::Relaxed);
            let stop_c = Arc::clone(&stop_srv);
            let chunk_c = bulk_chunk.clone();
            let reply_c = api_reply.clone();
            tokio::spawn(async move {
                let mut builder = h2::server::Builder::new();
                builder
                    .initial_window_size(4 * 1024 * 1024)
                    .initial_connection_window_size(16 * 1024 * 1024)
                    .max_concurrent_streams(256);
                let Ok(mut conn) = builder.handshake(socket).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let mut recv = req.into_body();
                    let stop_s = Arc::clone(&stop_c);
                    let chunk_s = chunk_c.clone();
                    let reply_s = reply_c.clone();
                    tokio::spawn(async move {
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .body(())
                            .unwrap();
                        let Ok(mut send) = respond.send_response(resp, false) else {
                            return;
                        };
                        let first = match recv.data().await {
                            Some(Ok(b)) if !b.is_empty() => {
                                let _ = recv.flow_control().release_capacity(b.len());
                                b
                            }
                            _ => return,
                        };
                        match first[0] {
                            b'D' => {
                                while !stop_s.load(Ordering::Relaxed) {
                                    send.reserve_capacity(chunk_s.len());
                                    match futures_util::future::poll_fn(|cx| send.poll_capacity(cx))
                                        .await
                                    {
                                        Some(Ok(cap)) if cap > 0 => {
                                            let take = cap.min(chunk_s.len());
                                            if send.send_data(chunk_s.slice(..take), false).is_err()
                                            {
                                                break;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                                let _ = send.send_data(Bytes::new(), true);
                            }
                            b'U' => {
                                while let Some(Ok(data)) = recv.data().await {
                                    let _ = recv.flow_control().release_capacity(data.len());
                                }
                                let _ = send.send_data(Bytes::from_static(b"OK!!"), true);
                            }
                            b'I' => {
                                let mut got = first.len();
                                while got < 256 {
                                    match recv.data().await {
                                        Some(Ok(data)) => {
                                            got += data.len();
                                            let _ =
                                                recv.flow_control().release_capacity(data.len());
                                        }
                                        _ => break,
                                    }
                                }
                                let _ = send.send_data(reply_s, true);
                            }
                            _ => {}
                        }
                    });
                }
            });
        }
    });

    // Real XHTTP H2 transport with default XMUX (3 parallel H2 slots + interactive/bulk isolation)
    let config = XhttpConfig::normalize(XhttpConfigInput {
        mode: XhttpModeSelection::StreamOne,
        ..XhttpConfigInput::default()
    })
    .expect("xhttp config");
    let endpoint = XhttpEndpoint::new(XhttpScheme::Https, "xhttp.bench.local").expect("endpoint");
    let transport = Arc::new(
        XhttpTransport::new(
            config,
            endpoint,
            XhttpHttpVersion::Http2,
            XhttpXmuxPolicy::default(),
        )
        .expect("xhttp transport"),
    );

    let dialer = Arc::new(TransportDialer::system().expect("system dialer"));
    let target = Target::new(
        TargetAddr::Ip(server_addr.ip()),
        server_addr.port(),
        Network::Tcp,
    );
    let dial: XhttpDial = Arc::new(move || {
        let d = Arc::clone(&dialer);
        let t = target.clone();
        Box::pin(async move { d.connect(&ConnectorConfig::Tcp, &t).await })
    });

    let base_res = telemetry::sample();
    println!(
        "[XHTTP_H2_BASELINE] ws={:.1}MiB private={:.1}MiB",
        base_res.working_set_mib, base_res.private_mib
    );

    let load_stop = Arc::new(AtomicBool::new(false));
    let dl_bytes = Arc::new(AtomicU64::new(0));
    let ul_bytes = Arc::new(AtomicU64::new(0));
    let stream_errors = Arc::new(AtomicUsize::new(0));

    let dl_count = if cfg!(debug_assertions) { 4 } else { 8 };
    let ul_count = if cfg!(debug_assertions) { 2 } else { 4 };
    let mut bulk_workers = Vec::new();

    for _ in 0..dl_count {
        let tr = Arc::clone(&transport);
        let d = Arc::clone(&dial);
        let st = Arc::clone(&load_stop);
        let bytes = Arc::clone(&dl_bytes);
        let errs = Arc::clone(&stream_errors);
        bulk_workers.push(tokio::spawn(async move {
            let Ok(mut stream) = tr.open_stream_with_dial(d).await else {
                errs.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if stream.write_all(b"D").await.is_err() {
                errs.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let mut buf = vec![0u8; 64 * 1024];
            while !st.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf)).await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Ok(Err(_)) => {
                        if !st.load(Ordering::Relaxed) {
                            errs.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                    Err(_) => {}
                }
            }
        }));
    }

    for _ in 0..ul_count {
        let tr = Arc::clone(&transport);
        let d = Arc::clone(&dial);
        let st = Arc::clone(&load_stop);
        let bytes = Arc::clone(&ul_bytes);
        let errs = Arc::clone(&stream_errors);
        bulk_workers.push(tokio::spawn(async move {
            let Ok(mut stream) = tr.open_stream_with_dial(d).await else {
                errs.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let mut chunk = vec![0x33u8; 32 * 1024];
            chunk[0] = b'U';
            if stream.write_all(&chunk).await.is_err() {
                errs.fetch_add(1, Ordering::Relaxed);
                return;
            }
            bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            while !st.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(250), stream.write_all(&chunk))
                    .await
                {
                    Ok(Ok(())) => {
                        bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                    Ok(Err(_)) => {
                        if !st.load(Ordering::Relaxed) {
                            errs.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                    Err(_) => {}
                }
            }
            let _ = stream.shutdown().await;
            let mut ack = [0u8; 4];
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack)).await;
        }));
    }

    // Wait 350ms so bulk streams surpass 256 KiB and trigger XMUX bulk-slot isolation
    sleep(Duration::from_millis(350)).await;
    let res_start = telemetry::sample();
    let dl0 = dl_bytes.load(Ordering::Relaxed);
    let ul0 = ul_bytes.load(Ordering::Relaxed);
    let t0 = Instant::now();

    // Run 60 interactive short HTTPS/API request-response streams under FULL bulk XHTTP H2 load
    let api_count = if cfg!(debug_assertions) { 20 } else { 60 };
    let mut ttfbs = Vec::with_capacity(api_count);
    let mut api_errors = 0usize;
    let mut req_payload = vec![0x49u8; 256];
    req_payload[0] = b'I';
    for _ in 0..api_count {
        let req_t0 = Instant::now();
        match transport.open_stream_with_dial(Arc::clone(&dial)).await {
            Ok(mut stream) => {
                let mut resp = vec![0u8; 512];
                if stream.write_all(&req_payload).await.is_ok()
                    && stream.shutdown().await.is_ok()
                    && stream.read_exact(&mut resp).await.is_ok()
                    && resp.iter().all(|&b| b == 0x42)
                {
                    ttfbs.push(req_t0.elapsed().as_secs_f64() * 1000.0);
                } else {
                    api_errors += 1;
                }
            }
            Err(_) => api_errors += 1,
        }
        sleep(Duration::from_millis(20)).await;
    }

    let elapsed = t0.elapsed().as_secs_f64();
    let dl_delta = dl_bytes.load(Ordering::Relaxed) - dl0;
    let ul_delta = ul_bytes.load(Ordering::Relaxed) - ul0;
    let res_peak = telemetry::sample();
    let xmux_clients = transport.xmux_client_count().await;

    load_stop.store(true, Ordering::Relaxed);
    for w in bulk_workers {
        let _ = w.await;
    }

    let dl_mbps = (dl_delta as f64 * 8.0) / (elapsed * 1_000_000.0);
    let ul_mbps = (ul_delta as f64 * 8.0) / (elapsed * 1_000_000.0);
    let total_gib = (dl_delta + ul_delta) as f64 / (1024.0 * 1024.0 * 1024.0);
    let cpu_ms = (res_peak.cpu_ms - res_start.cpu_ms).max(0.0);
    let cpu_pct = (cpu_ms / (elapsed * 1000.0)) * 100.0;
    let cpu_ms_per_gib = if total_gib > 0.0 {
        cpu_ms / total_gib
    } else {
        0.0
    };

    ttfbs.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(&ttfbs, 0.50);
    let p95 = percentile(&ttfbs, 0.95);
    let p99 = percentile(&ttfbs, 0.99);
    let max = ttfbs.last().copied().unwrap_or(0.0);

    println!(
        "[XHTTP_H2_INTERACTIVE_UNDER_BULK] n={} p50={p50:.2}ms p95={p95:.2}ms p99={p99:.2}ms max={max:.2}ms errors={api_errors}",
        ttfbs.len()
    );
    println!(
        "[XHTTP_H2_FULL_LOAD] dl={dl_mbps:.1} Mbps ul={ul_mbps:.1} Mbps xmux_slots={xmux_clients} tcp_conns={} bulk_errors={}",
        server_conns.load(Ordering::Relaxed),
        stream_errors.load(Ordering::Relaxed)
    );
    println!(
        "[XHTTP_H2_RESOURCES] cpu={cpu_pct:.1}% ({cpu_ms:.0}ms, {cpu_ms_per_gib:.0}ms/GiB) ws={:.1}MiB private={:.1}MiB peak_ws={:.1}MiB",
        res_peak.working_set_mib, res_peak.private_mib, res_peak.peak_ws_mib
    );

    assert_eq!(
        api_errors, 0,
        "interactive XHTTP H2 API calls failed under bulk load"
    );
    assert_eq!(
        stream_errors.load(Ordering::Relaxed),
        0,
        "bulk XHTTP H2 streams failed"
    );
    assert!(
        dl_mbps > if cfg!(debug_assertions) { 10.0 } else { 200.0 },
        "XHTTP H2 DL too slow: {dl_mbps:.1} Mbps"
    );
    assert!(
        p95 < if cfg!(debug_assertions) { 500.0 } else { 50.0 },
        "XHTTP H2 interactive TTFB p95 bloated under bulk load: {p95:.2}ms"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = server_task.await;
}
