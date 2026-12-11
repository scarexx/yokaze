# yokaze (夜風)

Windows 11 x64 workspace for a native GPUI VPN client. The service supports SCM, foreground mode and an embedded Rust network core. The network backend is selected with a local service configuration.

## Development status

- The Rust network lifecycle manager integrates the official Wintun adapter, WFP User Mode filtering, and the packet interface from `xray-rust`. It checks a candidate outbound before switching and journals its own addresses, routes, and IPv4 DNS changes.
- The System Proxy backend runs a local HTTP listener without Wintun. Its loopback tests completed 100 connect/disconnect cycles and 100 transport switches with zero lost direct TCP, UDP, or DNS probes. A separate loopback run covered forced GUI and service exits and service restart. [Continuity report](artifacts/network-continuity.json)
- VLESS RAW, REALITY/Vision, and the three XHTTP modes were tested against Go Xray on loopback. Remnawave-style profiles and Mihomo `.mrs` rules can be inspected offline. [Transport reports](artifacts/vless-interop.json) · [Compatibility](docs/COMPATIBILITY.md)
- End-to-end Wintun and WFP acceptance, physical-interface continuity, per-app routing, live Remnawave policy on TUN, AWG, XUDP, and gaming compatibility remain open. [Roadmap](docs/ROADMAP.md) · [Test plan](docs/TEST_PLAN.md)

## Build and run

```powershell
cargo build --workspace --locked
target\debug\vpn-service.exe --foreground
target\debug\vpn-cli.exe status
target\debug\vpn.exe
```

In the GUI, use Tab and Enter to navigate, or press `Ctrl+1` for Overview and `Ctrl+2` for Diagnostics. `--lang en` enables English. Network backend configuration currently uses the service CLI.

`vpn-cli preview-profile PATH` counts nodes, groups, rule providers and supported rule shapes in a local Mihomo YAML. It reports no profile credentials and does not apply the file. `py -3 tests/smoke_windows.py` runs the local IPC and CDN checks. Add `--screenshots artifacts` for a desktop run with Pillow.

## Network modes

Start the service with `--foreground --network-config C:\lab\network.json` and one of these backends.

- `{"mode":"system_proxy"}` runs the HTTP inbound from `core_profile` on a loopback address. Use the `SYSTEM_PROXY_READY` address to configure an individual client. yokaze leaves the Windows proxy setting alone.
- `{"mode":"wintun","dll":"C:\\lab\\wintun.dll","uplink_index":12}` uses the official Wintun 0.14.1 AMD64 DLL and a `tun` inbound. An isolated Windows admin environment is required for adapter and route tests. The test plan describes the scoped `routes` configuration. [Wintun distribution](https://www.wintun.net/)

For example, `network.json` for the HTTP listener can contain `{"backend":{"mode":"system_proxy"},"core_profile":"C:\\lab\\core.json"}`. Supply a local Xray Rust profile with exactly one matching inbound. To change the outbound while the backend is running, configure `selector`, `health_url` and a `control` file. Write `{"connected":true,"outbound":"node-a"}` to the control file, using an outbound present in the profile. Write `{"connected":false}` to disconnect. Use a health URL reachable over every eligible outbound. Store the configuration in a directory writable only by the service operator.

Verify a DLL package independently of adapter creation with `vpn-service.exe --verify-wintun C:\lab\wintun.dll`. [Architecture](docs/ARCHITECTURE.md) · [Test plan](docs/TEST_PLAN.md)

## Experimental TCP redirect listener

```powershell
cargo build -p vpn-host --features experimental-wfp-redirect --locked
target\debug\vpn-service.exe --foreground --redirect-profile C:\lab\mihomo.yaml --redirect-node test-raw --redirect-listen 127.0.0.1:17871
```

This opt-in listener requires a valid WFP redirect context from the experimental callout. It supports a fixed outbound or per-flow routing from an operator-controlled Remnawave profile. Live redirect acceptance requires a separately built callout in a WDK test VM.

## Route diagnosis

```powershell
target\debug\vpn-cli.exe explain-route C:\lab\mihomo.yaml --host example.com --mrs 'geosite-private=C:\lab\geosite-private.mrs'
```

The command evaluates ordered rules with the metadata you provide and reports the matched rule or the first missing input. It supports inline domain and IP providers and cached Mihomo `.mrs` files. Supply an already known address with `--ip` or process details with `--process-name` and `--process-path`. The command runs offline. The live Remnawave policy is currently used by the experimental TCP redirect backend. `vpn-cli flow-owner --local ADDRESS:PORT --remote ADDRESS:PORT` looks up a TCP owner in Windows. Omit `--remote` for a UDP owner lookup.

## CDN laboratory

```powershell
target\debug\cdn-lab.exe serve --bind 127.0.0.1:8090 --tail-delay-ms 250
target\debug\cdn-lab.exe probe --origin http://127.0.0.1:8090/ --label local --attempts 2 --idle-ms 500
```

Use the same fixture behind an authorized origin and CDN. Run one case per client, route, XHTTP mode and carrier. `--proxy` accepts an explicit HTTP or SOCKS5 proxy URL. To use the native VLESS path with an HTTP fixture, pass `--vless-profile PATH --node NAME` instead. It compiles one inline node from a local Mihomo YAML and opens the origin stream in process.

Each case emits JSON lines with timings for response headers and first and last body bytes, size, SHA-256, and outcome. Failures produce a nonzero exit status. DNS, TCP and TLS phase times and inner XHTTP ALPN still require transport instrumentation. Keep credentials and real profiles outside the repository.

[Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Compatibility](docs/COMPATIBILITY.md) · [Design](docs/DESIGN.md) · [Test plan](docs/TEST_PLAN.md)
