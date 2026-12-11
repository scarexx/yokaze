# Performance evidence

The loopback run used Windows build 26300, Ryzen 5 5600X, Rust 1.100.1 debug binaries and Go Xray 26.11.9. The Rust client loaded one node from a synthetic Mihomo YAML. The local HTTP fixture deliberately delayed the final body chunk by 260 ms.

| Carrier | Headers for the 8 KiB request | Last body bytes | Payload | Cases complete |
|---|---:|---:|---:|---:|
| VLESS RAW | 1.37 ms | 270.37 ms | 8192 B | 9/9 |
| VLESS RAW + REALITY/Vision | 6.43 ms | 268.20 ms | 8192 B | 9/9 |
| XHTTP stream-one + REALITY | 1.38 ms | 263.89 ms | 8192 B | 9/9 |
| XHTTP stream-up + REALITY | 1.62 ms | 270.26 ms | 8192 B | 9/9 |
| XHTTP packet-up + REALITY | 3.30 ms | 268.93 ms | 8192 B | 9/9 |
| XHTTP packet-up + REALITY, 120 ms deadline | 4.22 ms | 4.23 ms | 4096 B | 0/9, all timed out |

These are individual measurements on loopback with an intentional delay. Reproduce the JSON report using the [Windows test plan](TEST_PLAN.md).

## Direct-flow continuity

System Proxy mode used VLESS RAW and XHTTP `stream-one` with REALITY against Go Xray 26.11.9. Direct probes used Windows loopback. `yokaze-net-lab` held the original TCP connection open and measured echoed TCP samples, UDP sequence numbers and DNS replies.

| Scenario | Duration | TCP replies | UDP replies | DNS replies | Longest reply gap |
|---|---:|---:|---:|---:|---:|
| 100 Connect/Disconnect pairs and 100 transport switches | 4.794 s | 306/306 | 306/306 | 306/306 | 35.46 ms |
| Forced GUI exit, forced service exit and service restart | 12.061 s | 769/769 | 769/769 | 769/769 | 19.42 ms |

The switch run made one additional connection for switching and kept one listener address throughout. A candidate with an unknown outbound tag failed. The crash run verified a proxy response after the GUI exited and another after the service restarted. A separate IPv4 loopback responder test confirmed that shutting down the responder produces nonzero loss for all three protocols and a failing exit status. These measurements cover the loopback fixture. The physical-interface run and Wintun routing and DNS timings are pending. [Reproduction steps](TEST_PLAN.md)

This Windows host denied a TCP connection to `::1` with `WSAEACCES` in both the Rust peer test and an independent Python socket check. IPv6 TCP acceptance remains pending.

Phase 3 repeated the 100+100 System Proxy baseline and separately held the first 16,384 bytes of a 524,288-byte HTTP response on a VLESS RAW tunnel. The test switched to XHTTP `stream-one` with REALITY, verified the transport of a second connection in Go Xray's access log, then completed the first response and sent another request on its original TCP socket. Both complete bodies matched the expected SHA-256. [Phase 3 report](../artifacts/network-continuity-phase3.json)

## Release benchmarking

Phase 4 compared DIRECT, Go Xray, Mihomo and Yokaze on Windows loopback. The three proxies used the same TCP VLESS peer and a local HTTP CONNECT listener. All four completed the 24-second comparison with HTTP/1.1 and HTTP/2 bodies from 256 KiB to 4 MiB, WSS, and held and fresh TCP probes. Load memory, CPU, handles, threads, established sockets, percentiles and per-response throughput are in the JSON. DIRECT has no corresponding VPN process. The UDP and resolver probes use system routes. [Comparison report](../artifacts/phase4-release-comparison.json)

An independent 600-second release Yokaze run completed 108 HTTPS bodies with matching SHA-256, 529 heartbeats each over the held TCP and WebSocket connections, and 529 fresh TCP probes. All six post-idle HTTP checks passed after a requested 60-second pause. The client had zero forced reconnects in both held channels. Yokaze RSS rose by 272 KiB from the first to last loaded sample, and the handle count went from 161 to 158. This is a short loopback observation of one service build. [10-minute report](../artifacts/phase4-yokaze-soak-10m.json)

Run the local fixture and the comparison in separate terminals. The fixture generates a temporary TLS certificate used only by the test client.

```powershell
py -3 -m pip install -r tests/requirements-soak.txt
py -3 -B tests/soak_fixture.py --folder C:\lab\soak
```

```powershell
py -3 -B tests/benchmark_windows.py --xray C:\lab\xray.exe --mihomo C:\lab\mihomo.exe `
  --bin-dir target/release --ca C:\lab\soak\soak.pem --seconds 24 --every 3 --idle 4 `
  --report C:\lab\comparison.local.json
```

Use `--duration 10m` with the default batch and idle intervals for the longer run. Available presets are `10m`, `30m`, `2h`, `8h` and `24h`. For a managed VPN test, `tests/soak_windows.py --help` describes the HTTPS, WSS, TCP, native UDP and system resolver inputs plus the optional service PID. Remote endpoints require `--authorize-remote`. A failed probe span uses failed sample timestamps. The surrounding successful probe times bound the observation when both exist. Cadence limits detection of shorter pauses. `response_mbps` measures individual HTTP responses with several downloads in flight.

Native UDP throughput, XUDP performance, memory per flow at scale, sustained high concurrency, and comparison with Happ are unverified.

The separate Phase 4 CDN loopback fixture returned 45/45 bodies per implementation for Go Xray and Yokaze across RAW, RAW + REALITY/Vision and all three tested XHTTP modes. An intentional 120 ms deadline cut off the Yokaze `packet-up` requests when the origin waited 260 ms before the tail. The report includes first and last byte and the observed tail interval. The real Yandex CDN route remains untested. [CDN fixture report](../artifacts/phase4-cdn-loopback.json)

Measure the release build on fixed Windows hardware with signed Wintun and WFP User Mode. Collect TCP setup and forwarding latency, throughput, service CPU and private working set under 10,000 simultaneous connections and 1,000 new connections per second. Vary payload sizes, include separate TCP and UDP runs, and repeat with a realistic Remnawave rule corpus. Record timeout and tail-integrity rates per carrier. For GPUI, measure frame pacing and CPU in foreground, minimized and tray modes separately.

The throughput, connection scale and GUI frame pacing targets are unverified.

## Phase 4.5

The release matrix uses the same Go Xray VLESS RAW peer and TLS fixture for each client. It runs five rotated repetitions, two warmup batches and five recorded batches per client. During each recorded batch six objects are downloaded concurrently, with SHA-256 verification. Reported rates include request setup and transfer. TCP connection latency ends at the first successful echo. Rates and latency below are medians across the five rounds of each round’s reported statistic. [Matrix JSON](../artifacts/phase45-native-matrix.json)

| Client | HTTP/1.1 4 MiB, Mbit/s | HTTP/2 4 MiB, Mbit/s | p95 TCP connect + echo, ms |
|---|---:|---:|---:|
| DIRECT | 632.3 | 271.3 | 25.4 |
| Go Xray | 978.6 | 378.6 | 35.7 |
| Mihomo | 932.3 | 383.4 | 31.8 |
| Yokaze, 1 worker | 960.2 | 360.9 | 46.0 |
| Yokaze, 2 workers | 914.5 | 375.7 | 37.4 |
| Yokaze, 4 workers | 952.8 | 377.2 | 35.1 |

The four-worker configuration reduced the 100-connection p95 by 24% in this workload. Its median sampled memory per held connection was 23.0 KiB versus 20.6 KiB for one worker. The HTTPS measurement window used 5.1% of one core versus 3.1%, with batch gaps included. The default stays at one worker. Windows rejected WPR CPU profile start with `0xc5585011`. Reports contain process CPU and I/O deltas and sampled thread CPU times. Function-level CPU, lock contention, allocation, Wintun bridge costs and flamegraphs remain unmeasured. [WPR documentation](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options)

The original short test had five regular 4 MiB observations per protocol for Yokaze. The 10-minute test had 17. They used different spacing, process order and idle windows. In a separate same-binary 5-batch replay, the 3-second spacing yielded 929.6/366.3 Mbit/s for HTTP/1.1 and HTTP/2. The 30-second spacing yielded 647.2/305.3 Mbit/s. This reversed the direction of the original discrepancy. The original measurements do not identify a single cause. [3-second replay](../artifacts/phase45-cadence-3s.json) · [30-second replay](../artifacts/phase45-cadence-30s.json)

The first 1,000-connection ramp had failures in later repetitions. Immediately afterward, 15,765 of the host’s 16,384 IPv4 ephemeral TCP ports were occupied. The runner now checks the budget before a case and waits for ports to become available. One synthetic VLESS echo run held 100, 1,000, 5,000 and 10,000 sockets with four workers and zero failed echo checks. At the final point Yokaze used 220.6 MiB RSS, approximately 20.0 KiB per held flow above baseline. The scale peer echoes within the same connection. It does not open a second outbound socket for every flow. The scale test uses explicit loopback client ports and preserves a reserve of ephemeral ports. [First ramp](../artifacts/phase45-native-ramp.json) · [10,000-socket JSON](../artifacts/phase45-native-10000.json)

With the port budget enforced, all 15 cases in the five-repeat, three-configuration ramp reached 1,000 connections through the Go Xray peer with zero failed held checks. The median round p95 for connect plus first echo was 61.1 ms with one worker, 57.7 ms with two and 44.5 ms with four. [Guarded ramp](../artifacts/phase45-native-ramp-guarded.json)

The direct IPv4 UDP control ran five 512-packet rounds with zero loss and about 210–218 Mbit/s of returned 1,200-byte payloads. HTTP CONNECT has no UDP path in this test. Physical TUN, proxied UDP/XUDP throughput and Happ in an equivalent managed configuration remain unmeasured. [UDP JSON](../artifacts/phase45-native-udp.json)

```powershell
py -3 -B tests/native_perf_windows.py --xray C:\lab\xray.exe --mihomo C:\lab\mihomo.exe `
  --bin-dir target/release --ca C:\lab\soak\soak.pem --connections 100 `
  --repeat 5 --report C:\lab\native-matrix.local.json
```

For the standalone TCP scale case select `--cases yokaze-4 --scale-only --connections 100 1000 5000 10000 --repeat 1`. The loopback results are separate from physical Wintun and remote throughput.
