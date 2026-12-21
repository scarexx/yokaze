# xray-config 0.11.0

The library source is from [xray-rust at fbe58be](https://github.com/aimalygin/xray-rust/tree/fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb/crates/xray-config). Its license and upstream notices are included. The local Cargo manifest resolves the sibling crates from the same upstream Git revision. The application links the patched library in-process through Cargo's source patch.

## Local patches

1. **REALITY in `dialerProxy` / `proxySettings` chains (`PR #422` / `PR #426` `da99b1f5`):** Removes the parser refusal for `outbound chaining over REALITY is unsupported` in `src/parser.rs` (and updates `src/parser/fragment.rs` and `src/surface.rs`), allowing REALITY at the entry, middle, or exit hop of a chain.
2. **Self-contained fixture paths:** Copies the 7 canonical config fixture JSONs used by `src/tooling.rs` into `fixtures/configs/` and disables the upstream oracle vector unit tests in `src/parser/xdns/tests.rs` and `src/parser/masque/warp.rs` that depend on repo-root `tests/fixtures/`.
