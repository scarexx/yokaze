# xray-core-rs 0.11.0

The library source is from [xray-rust at fbe58be](https://github.com/aimalygin/xray-rust/tree/fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb/crates/xray-core-rs). Its license and upstream notices are included. The local Cargo manifest resolves the sibling crates from the same upstream Git revision. The application links the Rust library in-process through Cargo's source patch.

The integration adds the `tun_route` module, a setter on core construction, a callback at the TCP and UDP TUN bridge entry points, and a tag lookup through the existing outbound factory. DNS, Fake-IP tables, protocol parsing, stream and datagram forwarding, and outbound caching use the upstream implementations. `TunFlowAdmission` remains available for its original pre-routing admission role.

Run the application packet-boundary tests with `cargo test -p vpn-host --locked --lib tun_recovers_a_fake_domain`. They send raw IP packets to `TunEndpoint` and verify the actual remote VLESS headers and TCP and XUDP payloads.
