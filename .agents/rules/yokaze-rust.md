---
trigger: glob
globs: "crates/host/**/*.rs, crates/host/src/*.rs, crates/ipc/src/*.rs, crates/subscription/src/*.rs, crates/vless/src/*.rs, crates/gui/src/worker.rs, crates/gui/src/setup.rs"
---

For behavior changes in the Rust core, follow .agents/skills/yokaze-core/SKILL.md. Use `rtk proxy python tools/yk.py brief ipc` with the applicable topic. Before editing identify the state owner, a legal transition, the failure case and a test that would catch the defect. For a new cross-component abstraction, name the concrete consumers, the lifetime and what happens on cancellation. Prefer the existing boundary when it fits.

Keep Windows integration isolated. Check one adjacent invariant after the fix. Report the exact scope of evidence, especially when only a model or loopback test ran. Avoid writing a second routing implementation in GUI code.
