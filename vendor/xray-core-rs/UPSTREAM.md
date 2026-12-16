# xray-core-rs 0.11.0

The library source is from [xray-rust at fbe58be](https://github.com/aimalygin/xray-rust/tree/fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb/crates/xray-core-rs). Its license and upstream notices are included. The local Cargo manifest resolves the sibling crates from the same upstream Git revision. The application links the Rust library in-process through Cargo's source patch.

The integration adds the `tun_route` module, a setter on core construction, a callback at the TCP and UDP TUN bridge entry points, and a tag lookup through the existing outbound factory. DNS, Fake-IP tables, protocol parsing, stream and datagram forwarding, and outbound caching use the upstream implementations. `TunFlowAdmission` remains available for its original pre-routing admission role.

Run the application packet-boundary tests with `cargo test -p vpn-host --locked --lib tun_recovers_a_fake_domain`. They send raw IP packets to `TunEndpoint` and verify the actual remote VLESS headers and TCP and XUDP payloads.

Phase 5 extends the host hook to HTTP forwarding and CONNECT, including the listener address for owner lookup. The live policy can request managed A/AAAA lookups before Fake-IP allocation, select a separately cached DNS policy and build protected bootstrap stages. The connection registry exposes bounded ID pages and reads the existing live traffic counters. Windows builds exclude a Unix-only constant and use the Rust 1.100 atomic method name.

Phase 6 adds `ExternalOutbound`/`ExternalUdpSession` registration on `Core` and `OutboundFactory` (used for inline AmneziaWG tunnels without adding crate dependencies to `xray-core-rs`), extends `TunFlowRouter` with `dns_rcode` (for Mihomo `rcode://` policies), `dns_outbound_tag` (for per-server `#<group>` DoH/DNS outbound routing), and `fake_ip_ipv6_pool` (for dual-stack IPv6 AAAA Fake-IP synthesis and reverse domain recovery paired 1:1 with the IPv4 slot), enables `TCP_NODELAY` on accepted HTTP/SOCKS inbound sockets, and optimizes TCP bidirectional relay (`TcpStream::split`, lazy idle-deadline checks without per-chunk timer resets, and flush-free direct TCP downlink writes).
