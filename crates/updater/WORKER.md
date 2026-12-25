# Updater worker v2

The shipping entry point `release_update_port()` passes no configuration and returns
`OfflineUpdatePort`. The default build cannot make requests or apply a
download. The optional `github-https` feature compiles an adapter; building
that feature does not activate the port.

## Wiring after owner provisioning

1. **Default public GitHub Releases (no sign-in required):** provision
   compile-time trusted Ed25519 public key pins (`YOKAZE_UPDATE_TRUSTED_KEYS`).
   The updater queries the pinned `scarexx/yokaze` GitHub Releases API
   anonymously (sending `X-GitHub-Api-Version` and `Accept` with no
   `Authorization` header), verifies the signed Ed25519 manifest and SHA-256
   package digest, and downloads assets through the same pinned CDN allowlist.
   If the repository is private and GitHub returns `404` for an unauthenticated
   `/releases` or `/releases/assets/{id}` request, `GitHubHttps` maps it to
   `SourceError::AuthRequired` so OAuth fallback still prompts cleanly.
   **Optional GitHub App OAuth Device Flow:** to support higher API rate limits
   or private repository fallback, also register a GitHub App, enable Device
   Flow with Contents read permission on `scarexx/yokaze`, and compile in its
   public App client ID via `YOKAZE_UPDATE_APP_CLIENT_ID`. Without a compiled
   client ID, `actions.connect` is disabled and Credential Manager is untouched.
   No app PEM, personal token, OAuth client secret, release signing secret, or
   shared credentials belong in the client. Tests use synthetic IDs and payloads.
2. Run `ReleaseDriver` (`GitHubDevice<GitHubHttps>` plus `UpdateSession`) on a dedicated
   blocking worker. Issue a new operation ID for each command; schedule the
   first poll according to the response interval, honor slow_down, expiration
   and cancellation; suppress late results after cancel/disconnect. The HTTPS
   adapter does not open a browser. The UI can display only the verified
   GitHub URL and user code. The optional transport pins API and auth origins,
   allows only one CDN redirect, then removes all credentials and cookies.
3. When optional OAuth is compiled in, `WindowsTokenVault` provides user-scoped
   Credential Manager persistence, not config or service IPC. Current
   credentials expire; rotate the device-flow access/refresh pair together, or
   clear stale tokens and fall back cleanly to anonymous public releases (while
   propagating transient network/cancellation errors). Anonymous sessions skip
   `/user` login lookup and isolate their ETag cache under a fixed anonymous
   binding distinct from any bearer hash. Clear local state on disconnect and
   return to `NeverChecked` so public updates remain available; server grant
   revocation is a separate owner action on GitHub.
4. Schedule checking and download separately from installation. Use
   `next_poll` for retries and account-specific ETags. The transport caps
   response sizes and duration. No auto/next-start install behavior is enabled
   by the serialized preference defaults. Use an externally cancellable
   progress callback to stop a live transfer at a read boundary.
5. The signed manifest schema remains v1; see [README.md](README.md).
   Provision trusted Ed25519 public pins in the shipped client from an
   independently authenticated release process. The empty keyring is a hard
   failure, never a fallback to raw package hashes. Signing/private keys and the
   credential vault are outside this pipeline. A signed manifest ties two
   package names, source release, version, sizes, digests and IPC compatibility.
6. Only a **new native helper** may activate installation later. It must
   obtain its own protected immutable copy, verify exact signer bytes and
   the package again without trusting the GUI, check actual installed target,
   architecture and package internals, and verify publisher / installed
   helper identity before UAC. The MSI family UpgradeCode is
   D24C65B3-B540-442C-8E1B-4AFAFC19FF8A, x64, per-machine; RC1/RC2 MSI feature
   ordering is 0.2.1 / 0.2.2 while crate SemVer remains 0.2.0-rc.1 / rc.2.
   MSI must remain MSI, portable must remain portable. Do not execute arbitrary
   tools or manifest-supplied commands. Consider service/profiles separately from
   MSI payload; the package does not register SCM services itself.
7. Stage checks signed length/hash/container magic and does not unpack.
   `ApplyBackend` is an in-process trust boundary, not a local service endpoint.
   The future backend must acquire an OS-global install lock, hold a service
   guard, and keep a durable, flushed journal and verified backup. Nothing runs
   when a VPN is active, unknown or recovery-pending; there is no disconnect
   override. Validate native package structure and bounded extraction
   independently. Confirm GUI, service, and IPC before committing. A rejected
   UAC, failure, or interruption is recoverable only after an isolated native
   test; the current code tests a model, not privileged execution.

## Official protocol references

- [GitHub App user access tokens and Device Flow](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app)
- [GitHub App token refresh mechanics](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens)
- [GitHub REST release assets; Contents read and 200/302](https://docs.github.com/en/rest/releases/assets?apiVersion=2026-03-10)

No private GitHub endpoint, credential write, installer, package, service or
real tunnel was invoked while preparing this code. Compile the feature with
`cargo test -p vpn-updater --locked --offline --features github-https --no-run`.
Run the named synthetic cases only when approval includes testing.

## Background port contract

`Provisioning::release()` requires compile-time verified Ed25519 public pins
(`YOKAZE_UPDATE_TRUSTED_KEYS`); the GitHub App client ID
(`YOKAZE_UPDATE_APP_CLIENT_ID`) is optional and enables GitHub OAuth Device Flow
when present. Default development builds have no trusted pins and stay offline.
`QueuedUpdatePort` implements the
same `UpdatePort` shape and hands I/O off to a dedicated thread. `dispatch`
returns an intent acknowledgement; subsequent `snapshot` calls observe latest
confirmed results. The bounded mailbox keeps one intent, newer Cancel or
Disconnect supersedes cancellable work, and late results cannot overwrite
the newer operation ID. The driver checks the stop token before commits
and at streaming progress boundaries; active requests still end by the
configured I/O deadline. Drop signals stop without joining on the UI thread;
a host that owns shutdown can call `stop` and join elsewhere.

`BackgroundPolicy` defaults off and must separately opt into checks and
downloads, in addition to the user's settings and confirmed capabilities.
The scheduler supports slow Device Flow polling and a bounded retry delay,
but never schedules an installation, even when the future install-on-start
preference is saved. The shipping factory remains offline: a native driver
must be attached after owner provisioning and cannot implement UAC/replace
until an authorized isolated acceptance pass of the native helper. An explicit
UAC denial known to be pre-mutation records `NoMutation` and does not restore
over the current installation. The case where bytes may have changed must
follow durable rollback instead.


## Concrete checking/download driver

`release_update_port_with_config(Some(config))` can construct an operational
worker only with `github-https` on Windows, non-empty reviewed Ed25519 public
pins (`YOKAZE_UPDATE_TRUSTED_KEYS`), and explicit app-owned configuration (plus
an optional `YOKAZE_UPDATE_APP_CLIENT_ID` for GitHub OAuth sign-in).
Default dev builds have no pins provisioned and stay offline. `ReleasePortConfig::foreground` has no background opt-in or
download provider by default. A future host may inject an independently
verified private staging directory and disk reserve through `ProtectedStaging`;
otherwise check (and connect when OAuth is compiled in) can be exposed while
Download is not advertised. The worker owns the vault/HTTPS client and no test
invokes either.

Access and refresh tokens are stored as one opaque per-user Credential Manager
record. A successful rotation replaces both. A revoked credential or failed
durable replacement requires user authorization again. No OAuth secrets,
personal tokens, signed URLs or request bodies are printed or stored in config.
Clock recency, single-actor ownership and request cancellation are checked
before sensitive commits; an in-flight HTTP read is still bounded by its deadline.

The concrete driver cannot install anything regardless of the incoming command
or saved preference. It publishes only verified staged state and explicitly
removes the Install capability. Privileged application code and trusted staging
of actual user release packages still require separate isolated acceptance.


## Release identity and credential writer exclusivity

Check resolves a verified identity before advertising a release: exact
release ID, selected asset ID, and SHA-256 of the precise signed manifest
bytes. That identity is not a displayed version string; tag reuse, even with
the same version and signer, does not transfer a prior download decision.
The driver checks again before download and the session compares the identity
again before asking for package bytes. An observed change disables automated
download and requires a new explicit Check before the new package is offered.

On Windows the credential vault holds a non-inheritable global named kernel
handle for the whole worker lifetime. It uses object *existence*, not thread
ownership: only a newly created object is admitted. The deterministic name
is derived from the canonical credential target, never a secret. An existing
object, ACL denial, collision, or any uncertain result blocks the worker
before WinCred access or requests. A pre-created name can deny updates; the
updater does not open it as a valid lease or fall back to another name. This
conservatively serializes the same App target across Windows sessions (even
different accounts for that App); it does not try to defend a user's WinCred
against another application already running under that same user's authority.
Production provisioning remains disabled; two-process native ACL/lease
checks are still required before enabling it. Follow the
[Win32 named mutex contract](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-createmutexw)
and [global kernel namespace contract](https://learn.microsoft.com/en-us/windows/win32/termserv/kernel-object-namespaces).
