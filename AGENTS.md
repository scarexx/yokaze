# yokaze workspace

- Use Rust 1.100.1. Production uses the official signed Wintun and WFP User Mode. Keep the legacy callout experiment out of default builds. Run integration that changes routes, DNS, or WFP filters on an isolated Windows test host.
- Run `cargo fmt --all -- --check`, `cargo build --workspace --locked`, and `cargo test --workspace --locked` before claiming the corresponding checks pass. Use the local RTK convention on shells that provide it.
- Keep the service, tunnel and protection states separate. Share only confirmed state over IPC. Never change host network state from GUI tests.
- Consult the skills in `.agents/skills` for work on the corresponding subsystem. See [the roadmap](docs/ROADMAP.md) for integration gates.

## yokaze · Project skills

Choose the relevant entry in `.agents/skills/<name>/SKILL.md` before editing. Load only the references needed for the task. Use the actual checkout and its locked dependencies. Older notes may use the former name Nexus.

- Rust bug, feature or test selection → `yokaze-core`. For IPC, reconnect and rollback use `yokaze-lifecycle`. Routing and profile changes use `yokaze-policy`. For Tokio, queues or performance use `yokaze-async`.
- Visual or UX changes → `yokaze-design`. Open the closest real reference in `yokaze-screens/assets` and compare the resulting native window with `yokaze-screens` when available. For transitions use `yokaze-motion`.
- Windows packaging → `yokaze-bundle`. Independent patch review → `yokaze-review`.
- Report actual checks and gaps. Do not equate an offline preview with a working tunnel, or a zero-test run with a regression check.

For implementation tasks, get a short, checkout-specific map with `rtk proxy python tools/yk.py brief TOPIC`. Use `home` or `servers` for UI, `ipc`, `policy`, `rollback` or `stream` for core work. For a before/after comparison use `start TOPIC` before editing, then `finish ID` with its printed ID. See [topics and limits](tools/YOKAZE.md). The same Git HEAD may have different local designs. For current UI goals use the yokaze-design references over older visual specifications. Verify behavior in the actual checkout.

## Branches and worktrees

Before editing, run `git status -sb` and `git worktree list`. Work in the checkout for the requested area. Never switch branches under another running agent or move dirty files automatically.

- `codex/ui` — GUI, interaction, visual specs and UI tests.
- `codex/core` — service, IPC, transports, profiles, routing and vendored components.
- `codex/tooling` — skills, agent rules, build automation, packaging and CI.
- `codex/integration` — combine reviewed changes or coordinate a genuinely coupled change. Keep main for releases.

Use one area per commit and stage explicit paths. For parallel tasks in the same area use separate topic branches such as `codex/ui-server-picker`. See [the workflow](docs/BRANCHES.md).

Read the relevant [decision](docs/decisions/README.md) for a cross-component change. Record a new decision when changing a contract. Keep superseded reasoning linked.

## Independent tasks

For a fresh implementation task in a shared lane or integration checkout, use `rtk proxy python tools/flow.py new LANE SLUG` and work in the printed worktree. Attach it to the conversation when supported. Reuse an existing task checkout when continuing its task. Respect explicit checkout instructions. Avoid creating worktrees for read-only answers. For a completed branch use [the review workflow](docs/WORKFLOW.md) with a different reviewer before local integration. Never invent approvals or publish a branch automatically.
