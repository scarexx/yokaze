# yokaze workspace

- Use Rust 1.100.1. Production uses the official signed Wintun and WFP User Mode. Keep the legacy callout experiment out of default builds. Run integration that changes routes, DNS, or WFP filters on an isolated Windows test host.
- Run `cargo fmt --all -- --check`, `cargo build --workspace --locked`, and `cargo test --workspace --locked` before claiming the corresponding checks pass. Use the local RTK convention on shells that provide it.
- Keep the service, tunnel and protection states separate. Share only confirmed state over IPC. Never change host network state from GUI tests.
- Consult the skills in `.agents/skills` for work on the corresponding subsystem. See [the roadmap](docs/ROADMAP.md) for integration gates.
