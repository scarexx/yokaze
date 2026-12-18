[Windows 0.2.0 RC1 · Установка и обновления](docs/RC1.md) · [Приватные релизы](https://github.com/scarexx/yokaze/releases) · [План сети](docs/NETWORK_ROADMAP.md)

[RC2: local candidate, integration map and test gates](docs/RC2.md)

# yokaze (夜風)

Windows 11 x64 workspace for a native GPUI VPN client. The service supports SCM, foreground mode and an embedded Rust network core. The network backend is selected with a local service configuration.

## Phase 5 alpha

[Windows setup, constraints and recovery](docs/PHASE5_ALPHA.md) · [IPC v2](docs/IPC.md) · [Roadmap](docs/ROADMAP.md)

The CLI and service now expose active connections, payload counters, protected group changes, profile preferences, scheduled HTTPS refresh, redacted diagnostic events and SCM controls. Both loopback HTTP and TUN can run the Remnawave policy. Dual-stack split defaults, the per-user Windows proxy lease, app-scoped persistent WFP blocking and standalone AmneziaWG are experimental. A real Windows cutover and acceptance of the private panel profile remain unverified. The [GPUI client](docs/DESIGN.md) imports local profiles and subscriptions, edits an installation draft and controls the verified Windows service. Service state, network state, WFP protection and Windows proxy confirmation are displayed separately.

## Native Windows test build

Place the official Wintun 0.14.1 AMD64 DLL and its license in `target/release` as `wintun.dll` and `WINTUN-LICENSE.txt`. Run `py -3 tests/build_windows_bundle.py` from the workspace. It checks Wintun without creating an adapter, binds the GUI installer to the compiled service SHA-256 and produces `target/release/yokaze-windows-x64.zip`. A standalone Cargo build without `YOKAZE_SERVICE_SHA256` cannot install the service.

Extract the whole archive and open `yokaze.exe`. Select a mode and add a profile. Choose the server group, then review the installation settings. Installation and service administration require Windows elevation. Keep network-changing tests on an isolated Windows host. For UI checks, `py -3 tests/phase6_ui.py target/screens target/release` uses temporary preferences and a separate observer pipe.

## Earlier development evidence

- The Rust network lifecycle manager integrates the official Wintun adapter, WFP User Mode filtering, and the packet interface from `xray-rust`. It checks a candidate outbound before switching and journals its own addresses, routes, and IPv4 DNS changes.
- The System Proxy backend runs a local HTTP listener without Wintun. Its loopback tests completed 100 connect/disconnect cycles and 100 transport switches with zero lost direct TCP, UDP, or DNS probes. A separate loopback run covered forced GUI and service exits and service restart. [Continuity report](artifacts/network-continuity.json)
- VLESS RAW, REALITY/Vision, and the three XHTTP modes were tested against Go Xray on loopback. Remnawave-style profiles and Mihomo `.mrs` rules can be inspected offline. [Transport reports](artifacts/vless-interop.json) · [Compatibility](docs/COMPATIBILITY.md)
- The TUN integration uses live Remnawave policy and restores Fake-IP mappings before selecting an outbound. A packet-level test verifies TCP and XUDP against a local VLESS peer. [Architecture](docs/ARCHITECTURE.md)
- A separate System Proxy test kept an active HTTP tunnel on VLESS RAW while a new tunnel used XHTTP with REALITY. The reference server confirmed both transports and both complete response bodies matched the expected SHA-256. [Phase 3 report](artifacts/network-continuity-phase3.json)
- End-to-end Wintun, physical-network continuity, Full TUN, crash-resistant WFP enforcement, AWG and gaming acceptance remain open. [Roadmap](docs/ROADMAP.md) · [Windows acceptance](docs/NETWORK_RELIABILITY.md)
- Phase 4 adds Wintun preflight, an isolated-host acceptance runner, atomic subscription refresh for supported profiles, and a gated persistent WFP lab guard with independent recovery. The 10-minute System Proxy soak verified HTTPS over HTTP/1.1 and HTTP/2, WSS, fresh and held TCP, and complete payload hashes on loopback. [Phase 4 acceptance](docs/PHASE4_ACCEPTANCE.md) · [Performance](docs/PERFORMANCE.md)
- Phase 4.5 adds an independent route journal recovery command, YAML and text rule providers, and a measured `--io-workers` setting. System acceptance remains gated on a verified rollback and physical egress. [Phase 4.5 acceptance](docs/PHASE45_ACCEPTANCE.md)

## Build and run

```powershell
cargo build --workspace --locked
target\debug\yokaze-service.exe --foreground
target\debug\yokaze-cli.exe status
target\debug\yokaze.exe
```

In the GUI, use Tab and Enter to navigate, or press `Ctrl+1` for Overview and `Ctrl+2` for Diagnostics. `--lang en` enables English. Network backend configuration currently uses the service CLI.

`yokaze-cli preview-profile PATH` counts nodes, groups, rule providers and supported rule shapes in a local Mihomo YAML. It reports no profile credentials and does not apply the file. `py -3 tests/smoke_windows.py` runs the local IPC and CDN checks. Add `--screenshots artifacts` for a desktop run with Pillow.

## Network modes

Start the service with `--foreground --network-config C:\lab\network.json` and one of these backends.

- `{"mode":"system_proxy"}` runs the HTTP inbound from `core_profile` on a loopback address. Use the `SYSTEM_PROXY_READY` address to configure an individual client. Windows LAN settings change only through the explicit user-session `system-proxy` command.
- `{"mode":"wintun","dll":"C:\\lab\\wintun.dll","uplink_index":12}` uses the official Wintun 0.14.1 AMD64 DLL and a `tun` inbound. An isolated Windows admin environment is required for adapter and route tests. The test plan describes the scoped `routes` configuration. [Wintun distribution](https://www.wintun.net/)

For example, `network.json` for the HTTP listener can contain `{"backend":{"mode":"system_proxy"},"core_profile":"C:\\lab\\core.json"}`. Supply a local Xray Rust profile with exactly one matching inbound. To change the outbound while the backend is running, configure `selector`, `health_url` and a `control` file. Write `{"connected":true,"outbound":"node-a"}` to the control file, using an outbound present in the profile. Write `{"connected":false}` to disconnect. Use a health URL reachable over every eligible outbound. Store the configuration in a directory writable only by the service operator.

Verify a DLL package independently of adapter creation with `yokaze-service.exe --verify-wintun C:\lab\wintun.dll`. [Architecture](docs/ARCHITECTURE.md) · [Test plan](docs/TEST_PLAN.md)

Use `--control-sid` to start the service in IPC-managed mode. `yokaze-cli` can connect, disconnect, select an outbound, list and select configured profiles, and report diagnostics. A foreground service requires its trusted PID when issuing control commands. [IPC](docs/IPC.md)

The optional top-level `remnawave` object accepts the path of a local YAML `profile`, optional named `profiles`, local `mrs` mappings, a `provider_cache` directory, a saved `selections` file, and `import_dns`. In this mode `selector` identifies a Remnawave select group. The Wintun backend uses `uplink_index` and optionally `uplink_candidates` to identify approved uplinks when the adapter session is configured. [TUN routing](docs/ARCHITECTURE.md#маршрутизация-tun)

## Experimental TCP redirect listener

```powershell
cargo build -p vpn-host --features experimental-wfp-redirect --locked
target\debug\yokaze-service.exe --foreground --redirect-profile C:\lab\mihomo.yaml --redirect-node test-raw --redirect-listen 127.0.0.1:17871
```

This opt-in listener requires a valid WFP redirect context from the experimental callout. It supports a fixed outbound or per-flow routing from an operator-controlled Remnawave profile. Live redirect acceptance requires a separately built callout in a WDK test VM.

## Route diagnosis

```powershell
target\debug\yokaze-cli.exe explain-route C:\lab\mihomo.yaml --host example.com --mrs 'geosite-private=C:\lab\geosite-private.mrs'
```

The command evaluates ordered rules with the metadata you provide and reports the matched rule or the first missing input. It supports inline domain and IP providers and cached Mihomo `.mrs` files. Supply an already known address with `--ip` or process details with `--process-name` and `--process-path`. The command runs offline. The service applies the live Remnawave policy to TUN and HTTP listener traffic. `yokaze-cli flow-owner --local ADDRESS:PORT --remote ADDRESS:PORT` looks up a TCP owner in Windows. Omit `--remote` for a UDP owner lookup.

## CDN laboratory

```powershell
target\debug\yokaze-cdn-lab.exe serve --bind 127.0.0.1:8090 --tail-delay-ms 250
target\debug\yokaze-cdn-lab.exe probe --origin http://127.0.0.1:8090/ --label local --attempts 2 --idle-ms 500
```

Use the same fixture behind an authorized origin and CDN. Run one case per client, route, XHTTP mode and carrier. `--proxy` accepts an explicit HTTP or SOCKS5 proxy URL. To use the native VLESS path with an HTTP fixture, pass `--vless-profile PATH --node NAME` instead. It compiles one inline node from a local Mihomo YAML and opens the origin stream in process.

Each case emits JSON lines with timings for response headers and first and last body bytes, size, SHA-256, and outcome. Failures produce a nonzero exit status. DNS, TCP and TLS phase times and inner XHTTP ALPN still require transport instrumentation. Keep credentials and real profiles outside the repository.

[Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Compatibility](docs/COMPATIBILITY.md) · [Design](docs/DESIGN.md) · [Test plan](docs/TEST_PLAN.md)
