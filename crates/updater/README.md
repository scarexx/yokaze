# Yokaze updater — offline contract v1

This crate is deliberately not an installer. It cannot authorize on GitHub, fetch
assets, extract a ZIP, run commands, elevate, replace a service or apply a rollback.
The GUI starts at `Unavailable` with all actions disabled. `UpdateSettings` is a
serializable preference model, not evidence that a worker is running.

## Inputs and trust boundary

Updates default to **anonymous public GitHub Releases** on the pinned repository
(`scarexx/yokaze`) without requiring users to sign in to GitHub. Optional GitHub
App OAuth Device Flow (`YOKAZE_UPDATE_APP_CLIENT_ID`) remains supported for
higher API rate limits or private repository fallback (an unauthenticated `404`
on `/releases` or `/releases/assets/{id}` maps to `SourceError::AuthRequired`).

Any authenticated worker must keep tokens out of this API and out of logs,
request only repository release read access, and separate anonymous vs
account-specific caches (switching between anonymous and authenticated, or
between tokens, always clears ETags and binding state). Do not send credentials
across redirects. List all release pages, not only latest. Cache ETags per
session binding and page; invalidate them on logout and only reuse a 304 with a
matching complete cache. The version filter excludes drafts, inconsistent
prerelease flags, malformed tags, build metadata, same-version replays and
downgrades. The prerelease channel accepts newer stable releases. A candidate is
not yet a trusted package.

The two exact assets are `update-manifest.json` (UTF-8 without BOM, at most
32 KiB) and `update-manifest.sig` (raw 64-byte Ed25519 signature over the exact
JSON bytes). Do not normalize whitespace, key order or line endings. Sign only
after obtaining the numeric ID of the intended release; never use a tag or
workflow run number as its ID. Schema v1:

- `schema`: 1; `repository`: scarexx/yokaze; `release_id`: positive integer.
- `key_id`: 1–64 ASCII letters, digits, underscores or hyphens, matching the
  embedded key that verified the signature. Only public keys belong here.
- `version`: SemVer without a leading v; `channel`: stable or prerelease;
  `min_version`: the minimum installed SemVer allowed to upgrade.
- `platform`: windows; `arch`: x64; `compatibility`: object with `client` and
  `service` matching the target version, and `ipc` equal to 1 (not CONTROL_VERSION).
- `packages`: exactly two objects, one per kind (`msi`, `portable`).
  Each has `kind`, `name`, `size` (1 through 536870912 bytes) and `sha256`
  (64 lowercase hexadecimal characters). Names are
  `yokaze-{version}-windows-x64.msi` and `yokaze-{version}-windows-x64-portable.zip`.
  No arbitrary commands, URLs or destination paths. Unknown fields are rejected.

The trusted key list is **empty** in this revision. Without a trusted key the
public API always returns `NoTrustedKeys`; never bypass it. Unit tests use only
test fixture keys. Rotation requires provisioning the new pin alongside the old
one in a separately trusted client first, then switching the signer, then
retiring the old pin with another trusted client update. Keep key IDs unique.
Never import verification keys from a manifest, user profile or GUI command.

## Helper gate (not an execution path)

Select the installed format only. Check space for the staged bytes plus a
separate, conservative expanded-set and backup budget. Stream length, digest
and container magic are necessary but insufficient; magic does not validate
MSI architecture, ZIP members, signing identity or service compatibility.
A successful assessment can return only `NeedTrustedHelper`, not approval.

Before implementing application, require a trusted helper with a private
staging area, explicit package identity/architecture and protected handles.
Reject reparse points, traversal, collisions and unbounded expansion. Validate
the signed manifest, current version, package and service state again at the
actual write boundary, with an exclusive installation lock. Never let the GUI
issue arbitrary paths or commands to privileged code. Defer on active, unknown
or recovery-pending VPN state. No hidden disconnect.

Persist the last verified complete backup before writes. Journal replacement
intent before the first change. Don't delete the previous set before confirming
new GUI, service, and IPC health together. A failed launch, mismatched versions,
cancellation or interrupted replacement requires a verified rollback or explicit
manual recovery. The recovery functions model decisions, not durable I/O.
Portable updates must preserve profiles and must not silently switch to MSI.

## Validation scope

After integration run `cargo test --locked --offline -p vpn-updater`. Fixtures
exercise policy, ephemeral byte streams and metadata only. They are **not**
installation, UAC, GitHub, tunnel or recovery tests. RC1 itself has no updater:
its bootstrap to RC2 remains manual. Before enabling automatic installation
the owner must configure access, trust, signing, protected staging and a tested
installer path on a separate Windows host.