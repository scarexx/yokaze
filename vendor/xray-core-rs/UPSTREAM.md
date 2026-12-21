# xray-core-rs 0.11.0

The library source is from [xray-rust at fbe58be](https://github.com/aimalygin/xray-rust/tree/fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb/crates/xray-core-rs). Its license and upstream notices are included. The local Cargo manifest resolves the sibling crates from the same upstream Git revision. The application links the Rust library in-process through Cargo's source patch.

The integration adds the `tun_route` module, a setter on core construction, a callback at the TCP and UDP TUN bridge entry points, and a tag lookup through the existing outbound factory. DNS, Fake-IP tables, protocol parsing, stream and datagram forwarding, and outbound caching use the upstream implementations. `TunFlowAdmission` remains available for its original pre-routing admission role.

Run the application packet-boundary tests with `cargo test -p vpn-host --locked --lib tun_recovers_a_fake_domain`. They send raw IP packets to `TunEndpoint` and verify the actual remote VLESS headers and TCP and XUDP payloads.

Phase 5 extends the host hook to HTTP forwarding and CONNECT, including the listener address for owner lookup. The live policy can request managed A/AAAA lookups before Fake-IP allocation, select a separately cached DNS policy and build protected bootstrap stages. The connection registry exposes bounded ID pages and reads the existing live traffic counters. Windows builds exclude a Unix-only constant and use the Rust 1.100 atomic method name.

Phase 6 adds `ExternalOutbound`/`ExternalUdpSession` registration on `Core` and `OutboundFactory` (used for inline AmneziaWG tunnels without adding crate dependencies to `xray-core-rs`), extends `TunFlowRouter` with `dns_rcode` (for Mihomo `rcode://` policies), `dns_outbound_tag` (for per-server `#<group>` DoH/DNS outbound routing), and `fake_ip_ipv6_pool` (for dual-stack IPv6 AAAA Fake-IP synthesis and reverse domain recovery paired 1:1 with the IPv4 slot), enables `TCP_NODELAY` on accepted HTTP/SOCKS inbound sockets, and optimizes TCP bidirectional relay (`TcpStream::split`, lazy idle-deadline checks without per-chunk timer resets, and flush-free direct TCP downlink writes).

Upstream 0.12.0 backports (Wave 1):
- **Full TLS ClientHello SNI sniffing up to 16 KiB (`d24b7c63`, `33c9429e`):** `sniffing.rs`, `socks.rs`, and `tun.rs` dynamically expand the TLS sniff buffer from 8 KiB up to `5 + record_len` (max 16 KiB plaintext) when a major-3 TLS handshake record header is seen, supporting post-quantum `X25519MLKEM768` + ECH ClientHellos without regressing non-TLS traffic.
- **`xray-smoltcp` `0.14.1` -> `0.14.3` (`PR #403`, `PR #445`, `b2900eb8`):** Switched `smoltcp` dependency in `vendor/xray-core-rs` and `vendor/xray-wireguard` to published `xray-smoltcp = "=0.14.3"` (32 out-of-order TCP reassembly ranges, `Socket::set_quick_ack` enabled on WireGuard TCP sockets, lost-FIN retransmission fix, ICMPv6 Parameter Problem pointer fix).
- **Linux test/build parity fixes:** Updated Linux-only `policy/splice.rs` to use `ActivityClock` matching `policy.rs`, and qualified `std::time::Instant` in the Unix-only `runtime_log.rs` test.
- **REALITY + UDP/DNS over `dialerProxy` chains (`PR #422`, `PR #424`, `PR #426`, `PR #451`):** Added `outbound/server_udp.rs` and enabled REALITY on any hop of a `dialerProxy` chain, stream-carried UDP/DNS chaining (VLESS/Trojan/VMess/Mux/XUDP), native UDP chaining (Shadowsocks/SOCKS5), preflight rejection of unsupported hops before DNS resolution, and validated reply-source pinning for named chained relays.
- **DNS & TUN reliability hardening (`PR #468` + audit fixes):** Added `Drop for Core` (`unconfigured_records.set(None)` to break the `Arc` cycle on preflight drop), routed raw TCP/UDP DNS proxy (`tun_dns.rs` + `tun.rs` `is_dns_proxy`) through `TunFlowRouter::dns_outbound_tag`, enforced IPv4-only downgrade in `PolicyDns` when `disable_ipv6_dns()` is active, added `NetworkChanges` eviction to `DirectDnsTcpSessionPool`, bounded half-open `State::Listen`/`SynReceived` TCP handshake lifetime to 30s, and guaranteed `TcpBridgeCloseGuard::drop` delivery when `stack_tx` is full.



