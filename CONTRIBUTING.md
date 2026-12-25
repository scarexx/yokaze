# Contributing to yokaze

Thank you for your interest in contributing to **yokaze (夜風)**.

## Environment & Toolchain

- **Target OS:** Windows 11 x64
- **Rust toolchain:** Pinned via [`rust-toolchain.toml`](rust-toolchain.toml) (`1.100.1` with `rustfmt` and `clippy`)
- **Python 3:** Required for packaging checks and local verification harnesses

## Workspace Layout

| Path | Responsibility |
| --- | --- |
| `crates/gui` | Native GPUI desktop client (`yokaze.exe`), tray integration, settings, routing & diagnostics views |
| `crates/host` | Windows SCM/foreground service (`yokaze-service.exe`), CLI (`yokaze-cli.exe`), Wintun TUN, System Proxy, WFP User Mode guards, route journal |
| `crates/ipc` | Versioned local Named Pipe IPC v2 protocol, SID/PID access checks, shared state types |
| `crates/subscription` | Remnawave / Mihomo YAML parser, `.mrs` rule loading, rule engine & subscription refresh |
| `crates/vless` | Inline VLESS / REALITY / XHTTP config compilation and transport adapters |
| `crates/updater` | Signed release manifest verification (Ed25519), GitHub release client, `yokaze-sign` CLI |
| `crates/driver-contract` | Shared contract definitions for experimental driver/redirect boundaries |
| `crates/cdn-lab` | Local CDN & origin continuity probe harness (`yokaze-cdn-lab.exe`) |
| `vendor/` | Patched vendored crates (`xray-core-rs`, `xray-transport`, `xray-config`, `xray-proxy`, `xray-wireguard`, `shaped-rustls`) |
| `packaging/` | WiX MSI definition (`windows.wxs`), release builder (`release.py`), and offline packaging tests |

## Mandatory Local Checks

Run these checks before opening a pull request:

```powershell
cargo fmt --all -- --check
cargo build --workspace --locked
cargo test --workspace --locked
python -B packaging/release.py --check-project
python -B -m unittest discover -s packaging
```

Keep `Cargo.lock` unchanged unless your PR intentionally updates dependencies.

## Safety & Privacy Rules

1. **Never mutate host networking in unit or GUI tests.** Unit tests and GUI tests must never modify Windows routes, DNS servers, Wintun adapters, WinINet proxy settings, or WFP filters on the developer's machine. Run live route/DNS/WFP integration tests only on an isolated Windows test host.
2. **Keep state layers separate.** Maintain strict separation between Windows service state, tunnel state, WFP protection state, and System Proxy state. Share only OS/runtime-confirmed state over IPC.
3. **Never commit real credentials or profiles.** Do not commit real subscription URLs, VLESS UUIDs, REALITY/AmneziaWG private keys, raw panel YAML files, or personal filesystem paths. Use synthetic fixtures in tests.
4. **Stay within production transport boundaries.** Production uses the official signed Wintun 0.14.1 AMD64 DLL and Windows WFP User Mode APIs. Keep legacy/experimental callout code behind opt-in Cargo features and out of default builds.

## Pull Requests

- Keep each PR focused on a single area (UI, core/service, or packaging/tooling).
- Document the exact commands and tests you ran, along with any unverified Windows host gates.
- Review [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/ROADMAP.md`](docs/ROADMAP.md), and [`docs/SECURITY.md`](docs/SECURITY.md) when changing cross-component contracts.

## Licensing

yokaze is licensed under the Mozilla Public License Version 2.0 ([`LICENSE`](LICENSE)). By contributing, you agree that your contributions will be licensed under MPL-2.0. See [`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md) for third-party and vendored component notices.
