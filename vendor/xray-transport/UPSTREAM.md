# xray-transport 0.11.0

The library source is from [xray-rust at fbe58be](https://github.com/aimalygin/xray-rust/tree/fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb/crates/xray-transport). Its license and upstream notices are included. The local Cargo manifest resolves the sibling crates from the same upstream Git revision. The application links the patched library in-process through Cargo's source patch.

## Local patches

1. **XHTTP H2 bodyless packet-up (`uplinkDataPlacement: "header" | "cookie"`):** In `src/stream/xhttp/transport.rs` (`send_h2_packet_inner`), when the packet body is empty (payload placed in headers or cookies, e.g. `uplinkHTTPMethod: "GET"` with `uplinkDataPlacement: "header"`), open the HTTP/2 stream via `start_fixed(request, Bytes::new())` so `END_STREAM` is set on the `HEADERS` frame instead of calling `start_streaming` + `send_owned(Bytes::new())`, which previously skipped the non-empty loop, left `SendPhase::Open`, and sent `RST_STREAM(CANCEL)` when `H2Upload` dropped. As defense-in-depth, `H2Upload::send_owned` in `src/stream/xhttp/h2.rs` also sends an empty `END_STREAM` DATA frame if called with an empty body while still open.
2. **Rust 1.100 compatibility:** Uses `Atomic*::try_update` instead of deprecated `fetch_update` in `src/hysteria/udp.rs` and `src/reality_spider.rs`.
3. **DNS pooled retry resilience (`66bf0662`, PR #472):** `dns_pool.rs`, `dns.rs`, and `system_records.rs` keep fresh racing DoH/DoQ retries alive when a stalled pooled connection returns a malformed, truncated, or server-error late reply, and return immediately when a fresh server reply arrives.
4. **Coalesced TLS/REALITY reads (`PR #418`: `e8e0184e`, `9b7036fc`, `61e2b632`, `c7f1a19d`):** `tls_stream.rs` and `penetrating_tls.rs` coalesce already-ready TLS records up to 64 KiB once record alignment is released (preserving single-record reads while Vision is active).
5. **XHTTP `packet-up` zero-idle-buffer pipe (`PR #398`, `PR #412`):** Added `src/stream/xhttp/uplink_pipe.rs` and replaced `tokio::io::duplex(scMaxEachPostBytes)` in `src/stream/xhttp/transport.rs` so idle/post-upload flows keep no 1 MiB POST buffer and hand off chunks without double copying, while preserving local `yokaze` H2 stall watchdog, GOAWAY/pre-warm, H3->H2 fallback cache, and bodyless `start_fixed` paths.
6. **Chained REALITY & datagram hops (`PR #422`, `PR #424`, `PR #426`):** Added `ResolvedTcpConnector::lookup_server`, `TransportDialer::{with_datagram_hop, datagram_hop, lookup_chained_server}`, and preconnected-stream REALITY handshake support in `dialer.rs` and `lib.rs`.


