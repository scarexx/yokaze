# Windows test plan

```powershell
cargo fmt --all -- --check
cargo build --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
py -3 -B tests/smoke_windows.py
```

In an interactive desktop session with Pillow, add `--screenshots artifacts` to the smoke test. It exercises native keyboard navigation and rechecks the service after closing the GUI. Inspect the captured Overview, Diagnostics, offline state and focused tab.

For VLESS interoperability, pass the independently supplied Go Xray v26.11.9 server executable. The harness generates temporary keys, runs every endpoint on loopback and allows forwarding only to its own HTTP fixture. The reference server is distributed by XTLS. [Reference release](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)

```powershell
py -3 -B tests/vless_interop_windows.py --xray C:\lab\xray.exe
```

Use an existing output folder with `--report FILE` to save the timings and integrity results. The harness checks five carriers across nine body sizes and checks that the delayed tail is reported as a timeout with partial payload.

See the recorded [loopback measurements](PERFORMANCE.md).

## Rules comparison

```powershell
py -3 -B tests/rules_interop_windows.py --mihomo C:\lab\mihomo.exe
```

The harness uses Mihomo v1.19.34 to build domain and IP `.mrs` files and compare the selected rules against its own local rule-mode proxy. It uses only a local HTTP fixture and checks IPv6 CIDR lookup separately. A `no-resolve` rule uses an already known IP and leaves an unknown host unresolved.

## Continuity baseline

```powershell
py -3 -B tests/network_continuity_windows.py --xray C:\lab\xray.exe --crash-check --report artifacts/network-continuity.json
```

This command runs 100 Connect/Disconnect pairs and 100 switches between VLESS RAW and XHTTP `stream-one` with REALITY in System Proxy mode. The Rust probe keeps one TCP stream, one UDP socket and one DNS socket active from before the first change to after the final change. Every successful sample receives and validates its response. TCP reconnects are disabled. `--crash-check` also terminates its own GUI and service processes, verifies a real proxy request after killing the GUI and restarts the service. This option requires an interactive desktop. The report identifies the saved scope as loopback.

## Wintun acceptance in an isolated Windows lab

1. Use the official AMD64 binary and check its publisher and package digest. `yokaze-service.exe --verify-wintun C:\lab\wintun.dll` loads the verified DLL independently of adapter creation. The Wintun backend uses the official driver and Windows WFP User Mode APIs. [Wintun distribution](https://www.wintun.net/)
2. Select the lab's physical `uplink_index`, a local core `tun` inbound and dedicated test address and destination prefixes. Set `backend.routes` to `{"journal":"C:\\lab\\network-lease.json","addresses":["198.18.0.2/30"],"routes":["198.19.0.0/24"]}` with addresses reserved for the lab. Declare `dns_ipv4` in the same object only if the lab has a DNS server reachable at the listed address. Configure `guard_apps` with an explicit test executable. Run the default binaries with Windows protections enabled.
3. Use a second test host as the probe peer. On it, run `yokaze-net-lab.exe --serve PEER_IP`. Pass the three printed socket addresses as `--tcp-peer`, `--udp-peer` and `--dns-peer`. For automated cycles, pass `network.json node-a node-b --cycles 100 --switches 100` before the peer flags. For independent process failures, run with `--observe-ms 120000` and the peer flags while controlling yokaze from another process. Use a peer outside the captured prefixes and confirm the physical egress from that host or by observing the Windows interface. Monitor Windows resolver queries separately from the dedicated DNS test socket.
4. Record route/address/DNS state before and after each run. Include duplicate or foreign settings, failed candidate checks, a service exit after an applied write and an exit between the journal intent and confirmation. Confirm the adapter identity is stable across 100 pairs within the same service process. Check captured IPv4 and IPv6 traffic, plus unchanged direct traffic. Preserve report JSON and timestamps for each scenario.
5. Test server moves, transport changes, GUI exit, service exit/restart, uplink loss/recovery, physical interface changes and subscription updates. Compare active connections, loss, maximum gap between replies and foreign network settings. Rerun a baseline without yokaze on the same host and paths. Capture both cases in which the source IP remains usable and cases in which it disappears.

For gaming acceptance, run a native session for each of Ricochet, Vanguard, FACEIT AC, EAC and BattlEye with the game and anti-cheat installed as usual. Compare the game process's egress with yokaze off, System Proxy with the game outside the proxy and the intended Wintun split configuration. Record the title, anti-cheat version, Windows build, route and latency. Test a service exit while the game is on the physical route. Keep each result separate.

## Experimental WFP Redirect VM handoff

Run the opt-in listener with one VLESS RAW node and an explicit loopback port. Configure the test callout to use the listener address and the actual service PID. The driver needs to exclude the service's own outbound connects and recognize reauthorization with its redirect handle. Verify the app flow, original address and PID, then observe transfer through an authorized VLESS peer. Check failure on missing records, driver removal and service stop. The host smoke test covers the missing-records case without modifying WFP state. [TCP redirect contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection)

## Pending acceptance

- Confirm SCM installation and a non-admin GUI. For production, verify Wintun/WFP on both IP families with the isolated Windows checklist. Separately accept the experimental redirect record attachment in a WDK VM.
- Confirm IPv6 behavior, recursion prevention for service egress, restoration on disable or uninstall, and the behavior of protection when the service exits.
- Compare ordered routing decisions, `no-resolve`, DNS behavior and `.mrs` against Mihomo using the same actual Remnawave profile.
- Run all three XHTTP modes against the authorized origin and CDN. Collect timing, HTTP version and exact byte counts from both sides of the CDN.
- Verify AWG handshake, sustained TCP/UDP, network changes and MTU behavior against the intended peer version.
