# Third-party components

yokaze itself is licensed under the Mozilla Public License Version 2.0 ([`LICENSE`](../LICENSE)). The locked dependency graph is recorded in `Cargo.lock`. Product builds use the following components and their transitive dependencies.

| Component | Role | License source |
|---|---|---|
| WireSock BoringTun 0.10.0 | In-process AWG packet library, no device or FFI features | [BSD-3-Clause at 93ee37d](https://github.com/Wiresock-Foundation/wiresock-boringtun/blob/93ee37da7f4a25a6813aace9d46c287b77cfce43/LICENSE.md) |
| GPUI 0.3.0 | Native user interface | [GPUI crate](https://crates.io/crates/gpui/0.3.0) |
| xray-rust v0.11.0 | Embedded core used by the service and laboratory | [Local patch and provenance](../vendor/xray-core-rs/UPSTREAM.md) · [Upstream MPL-2.0 metadata](https://github.com/aimalygin/xray-rust/blob/fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb/Cargo.toml) |
| Wintun 0.14.1 AMD64 | External signed Windows DLL and adapter | [Upstream distribution and license](https://www.wintun.net/) |
| meow-rules and meow-common 0.31.0 | Embedded rule and `.mrs` parser | [Upstream MIT metadata](https://github.com/meow-rs/meow-rs/blob/138f378247d03de950b658116ed35011e7a4f424/Cargo.toml) |
| Mihomo 1.19.34 | Independent rules reference in the laboratory | [Reference repository](https://github.com/MetaCubeX/mihomo/tree/v1.19.34) |
| Go Xray 26.11.9 | Independent laboratory server | [Reference repository](https://github.com/XTLS/Xray-core/tree/v26.11.9) |

Release packages distribute the unmodified official signed `wintun.dll` (Wintun 0.14.1 AMD64, pinned by SHA-256 and Authenticode-checked during packaging) alongside `WINTUN-LICENSE.txt` and this `THIRD_PARTY.md` notice file. Modified vendored `xray-rust` crates (`vendor/xray-core-rs`, `vendor/xray-transport`, `vendor/xray-config`, `vendor/xray-proxy`, `vendor/xray-wireguard`) are distributed in full source form under MPL-2.0 in this repository with patch provenance recorded in [`vendor/xray-core-rs/UPSTREAM.md`](../vendor/xray-core-rs/UPSTREAM.md).
