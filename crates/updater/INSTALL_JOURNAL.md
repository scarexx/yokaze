# Update journal v1: pre-test contract

This isolated module is not wired into the updater, GUI or service. It contains
no Windows APIs and no production storage backend. No unsigned test package,
UAC update, SCM action, Wintun, route, DNS, WFP, credential or release operation
is enabled by this change. C's verified staging and the existing offline port
remain separate.

## Ownership and record format

One journal belongs to one transaction and one already authenticated installation
of a fixed package kind. The helper supplies a fresh transaction identifier,
digest of the independently resolved installation identity, exact verified manifest
digest, same package kind throughout, and strictly increasing canonical SemVer.
GUI paths, tokens and instructions are not accepted. The installation digest
must describe the actual, authorized installation family, scope and predecessor
identity, including the service relationship; it is not just the executable
name. Resolve the real target from Windows local state, not the update GUI.

The helper needs one private, non-reparse transaction root and one held,
cross-session exclusion/maintenance scope. It must prevent a parallel installer
and reject new explicit and automatic tunnel work until commit/rollback. Confirm
a disconnected, healthy service through authenticated SCM/IPC; stopped, missing,
unverified, or recovery-pending is **not** known offline. An old service that
cannot supply the guard remains unsupported for seamless installation. Do not
reuse Wintun's adapter mutex or invoke the current GUI's elevated setup.

Each immutable record occupies one of five slots. Production storage maps the
slots to fixed names underneath a previously authenticated protected directory.
The v1 frame is an 8-byte magic, canonical compact JSON payload, and SHA-256 of
the exact magic and payload. The read limit is 2048 bytes per record. Each
noninitial record binds the prior record digest and exact transaction identity.
Hashing detects damaged or inconsistent bytes; it does not authenticate a writer,
and cannot detect the loss of a durable suffix or an entirely rewritten valid
chain. Only verified ACL/owner, exclusive writers and proven native publication
can make this journal an authority. A required external ownership anchor must
also reject substituting one transaction directory for another.

JournalIo::publish must refuse a present destination and publish a complete file
only after authenticated, same-volume candidate creation, exact bounded write,
flush, no-replace publication, and filesystem-specific durability checks.
Keep the transport and install/SCM state guarded during recovery as well.
Atomic namespace visibility is not the same as surviving actual power loss.
An error is ambiguous; never mutate next based on it. Reconcile under the same
locks, retry reads within bounded deadlines, and keep evidence; an unexpected
gap, invalid record, failed validation or unknown physical state blocks the
workflow. Scan all finite slots, never trust an earlier valid prefix when a
later slot is corrupt. If the directory primitive cannot guarantee durability
against torn/lost last records, do not enable apply. Nothing in this module
claims those guarantees for NTFS or any other filesystem.

## Stages and evidence

| Checkpoint | Constraint |
|---|---|
| Staged | Manifest and target intent logged; installed files unchanged. |
| BackupVerified | Verify ownership and actual backup files/configuration independently. Record size and digest of the bounded canonical escrow descriptor (1–64 KiB including all referenced blob sizes/hashes). |
| NoMutation | Only before replacement, e.g. explicit refusal of UAC. No restore is necessary or allowed. |
| ReplacementStarted | Confirm UAC independently, then persist before changing anything. Treat this published checkpoint as requiring reconciliation even if the following operation reported that it did nothing. |
| AwaitingHealth | The uncommitted replacement has happened. Keep verified backup and both locks. |
| Committed | Publish only after authenticated client and actual SCM service both match target version, exact verified package/target binding, query IPC 1 and verified control IPC 2. Require disconnected/not recovery pending. No silent downgrade. |
| Restored | Only after re-verifying the exact old escrow descriptor and independent readback of restored owned state. Permit bound to live incomplete transaction tail, never to just a pathname. |

NoMutation is available from Staged or BackupVerified. Restore is available from
ReplacementStarted or AwaitingHealth; the exact verified original target and
escrow descriptor must match before it can even be planned. Re-validate each
backup file and trust anchor from protected handles before restoration, compare
canonical actual readback against the sealed descriptor, and only then record
Restored. Separate file replacement from installing an MSI: a WiX MajorUpgrade
that blocks a direct downgrade cannot be treated as a portable directory swap.
Health evidence must be independently measured, not declared by the GUI, a
manifest or installer exit status. Preserving backup files, profiles, DPAPI
state, settings and installation kind is the helper's responsibility. The
updater journal is not a network lease or a replacement for its recovery.

## Checks and rollout boundary

Tests use private temporary directories or an in-memory fault store: no-replace
visibility, each staged outcome, cancellation before mutation, interrupted
publication before/after, partial record/lost middle slot, wrong chain, stale
writer/proof, wrong snapshot and readback, bad client/service/IPC/identity,
bounds, wrong kind and downgrade. The temporary file fixture verifies lexical
data and no-replace behavior with ordinary same-volume hard links. It does not
prove Windows ACLs, privileged directory durability, install locking or reboot.
No new dependencies: ring, semver, serde, serde_json and tempfile are already
in the updater. After explicit integration of the module, run
`cargo test --locked --offline -p vpn-updater install_journal_` and independently
verify the complete candidate. These tests are in addition to C's updater tests.

Before enabling a Windows helper: authenticate installed helper and publisher,
provision production public trust pins, prove source/target resolution and
service maintenance lock, exact package structure and immutable staging,
cancellation before change, unattended restart safety, only authorized token
scope, preserved service/DNS/WFP state, MSI and portable rollback, and real
interruption at each checkpoint on an approved isolated Windows test host.
Only A/C should wire module and backend together after these boundaries are
reviewed. Until then retain fail-closed behavior.
