# Compatibility evidence

| Item | Result |
|---|---|
| GPUI 0.3.0, Windows x64 | Actual product window and foreground service exchanged IPC state. Tab focus and Enter navigation were exercised. Closing the window left the service responsive. |
| `xray-rust v0.11.0` on Rust 1.96.0 | Earlier Windows run passed 37 XHTTP transport tests. The 5 focused VLESS unit tests were run on Rust 1.99.1. |
| `xray-rust v0.11.0` on Rust 1.100.1 | An upstream standalone check with `-D warnings` rejects deprecated `Atomic::fetch_update`. Cargo caps lint levels for Git dependencies. yokaze builds the pinned code with one Windows feature enabled for the transitive `xray-gotatun` crate. |
| Embedded VLESS vs Go Xray 26.11.9 | Five loopback cases returned 9/9 complete responses each with matching SHA-256. Cases covered RAW, RAW + REALITY/Vision, and XHTTP `stream-one`, `stream-up` and `packet-up` over REALITY. A separate `packet-up` round timed out on 9/9 requests with a 120 ms deadline and a 260 ms origin tail delay. Plain HTTP was used inside the tunnel. |
| `meow-rs v0.31.0` | Public Remnawave template with cached `.mrs` accepted a synthetic `stream-one` node. `packet-up` was rejected. Parser source also rejects `stream-up` and `amnezia-wg-option`. |
| yokaze rules vs Mihomo v1.19.34 | Both reached the same targets in 7 loopback HTTP cases covering MRS and an `AND` rule with network and port. Additional checks validated IPv6, `no-resolve`, missing cache files and behavior mismatches. The live MRS refresh test applies a changed fixture and preserves its last working revision on an invalid reply. [JSON report](../artifacts/phase4-rules-interop.json) · [Reference release](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34) |
| Public Remnawave template | The default template selected `DIRECT` via its inline provider for `10.42.0.5` and `fc00::5`, `DIRECT` via its domain `.mrs` for `localhost`, and the Remnawave group for `example.com`. [Pinned template](https://github.com/remnawave/templates/blob/0355d871b18a2d36e6c908214ee8f3bec4d79538/remnawave-default/subscription-templates/mihomo.yaml) · [Pinned .mrs](https://github.com/MetaCubeX/meta-rules-dat/blob/3acd6e891eec507cd083bcc0753b16fb78f130c7/geo/geosite/private.mrs) |
| AmneziaWG-RS `51579a7` | Earlier Windows library check with `amnezia` passed. Four config unit tests passed. Live peer interoperability remains unverified. |
| Wintun 0.14.1 AMD64 | Verified the official archive hash and the DLL Authenticode signature from WireGuard LLC. Verified opening the DLL and a separate UDP round trip through the Rust packet boundary. Adapter, route, DNS, uplink and WFP acceptance require an isolated Windows host with admin access. [Wintun distribution](https://www.wintun.net/) |
| System Proxy lifecycle | The local 100-cycle and 100-switch run completed with zero lost direct TCP, UDP and DNS probes. A separate local run also checked forced GUI and service exits and service restart. [Test plan](TEST_PLAN.md) |
| TCP/UDP owner lookup | Windows loopback sockets matched the expected owning process. Attribution for shared sockets and service hosts still needs a separate event source and acceptance. |
| Experimental WFP Redirect | The service rejects ordinary sockets without the Windows redirect metadata. Live callout acceptance requires a WDK VM. |
| Ricochet, Vanguard, FACEIT AC, EAC, BattlEye | All five are pending an isolated test with installed games and the normal security settings. |
| Real Remnawave / Yandex CDN / AWG | A local Remnawave profile was inventoried without publishing its contents. Full TUN acceptance of that profile, the authorized Yandex CDN route and AWG traffic through Yokaze remain open. [Phase 4 acceptance](PHASE4_ACCEPTANCE.md) |

[Xray PR #7159](https://github.com/XTLS/Xray-core/pull/7159) was open when inspected. It proposes negotiated packet-down framing and downlink keepalive for body inactivity. The deployment's delayed or missing terminal bytes still need a separate CDN run.

## Phase 5 alpha · 2026-12-12

The Windows x64 workspace was built with Rust 1.100.1 in debug and release. The formatting check, locked workspace test run (33 tests), and locked all-target workspace Clippy with warnings denied passed. The release Wintun DLL matched the pinned SHA-256 and Windows reported a valid WireGuard LLC signature.

- The new packet tests exercised a real UDP DNS answer for a Fake-IP exclusion using a policy-specific loopback resolver. The default nameserver was deliberately unavailable.
- The standalone AWG loopback test authenticated two instances of the same pinned WireSock BoringTun library, with non-default padding and header ranges, and compared the full inner IPv4 packet. This does not establish independent peer compatibility.
- The lease model covered dual-stack split defaults, ownership checks and restoration. The WFP model covered transactions and recovery filter identity. The WinINet model preserved an external edit.
- The short HTTP CONNECT smoke in tests/alpha_ipc_windows.py passed against both debug and release. It verified a VLESS request and response, group resolution, inspection, live byte counters, preferences, close and a redacted diagnostic file.

No physical adapter, route, Windows DNS, WinINet, WFP or SCM mutation was exercised. The private subscription, external CDN, real AWG server and games remain unverified. Earlier reports above describe their respective builds.
