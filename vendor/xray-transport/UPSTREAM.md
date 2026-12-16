# xray-transport 0.11.0

The library source is from [xray-rust at fbe58be](https://github.com/aimalygin/xray-rust/tree/fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb/crates/xray-transport). Its license and upstream notices are included. The local Cargo manifest resolves the sibling crates from the same upstream Git revision. The application links the patched library in-process through Cargo's source patch.

## Local patches

1. **XHTTP H2 bodyless packet-up (`uplinkDataPlacement: "header" | "cookie"`):** In `src/stream/xhttp/transport.rs` (`send_h2_packet_inner`), when the packet body is empty (payload placed in headers or cookies, e.g. `uplinkHTTPMethod: "GET"` with `uplinkDataPlacement: "header"`), open the HTTP/2 stream via `start_fixed(request, Bytes::new())` so `END_STREAM` is set on the `HEADERS` frame instead of calling `start_streaming` + `send_owned(Bytes::new())`, which previously skipped the non-empty loop, left `SendPhase::Open`, and sent `RST_STREAM(CANCEL)` when `H2Upload` dropped. As defense-in-depth, `H2Upload::send_owned` in `src/stream/xhttp/h2.rs` also sends an empty `END_STREAM` DATA frame if called with an empty body while still open.
2. **Rust 1.100 compatibility:** Uses `Atomic*::try_update` instead of deprecated `fetch_update` in `src/hysteria/udp.rs` and `src/reality_spider.rs`.
