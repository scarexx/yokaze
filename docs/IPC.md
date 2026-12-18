# IPC

The service uses the local pipe `\\.\pipe\yokaze-vpn`. SCM also publishes the v1-compatible `\\.\pipe\nexus-vpn-v1`. Each frame is a little-endian `u32` length followed by a UTF-8 JSON object, with a 1 MiB frame limit (MAX_FRAME in crates/ipc/src/lib.rs). The GUI uses the existing protocol v1 status and subscription.

```json
{"type":"hello","version":1}
{"type":"query","id":1,"command":"get_status"}
```

Status returns the request ID. `subscribe` returns a full snapshot first, then `event` records. The service instance distinguishes restarts, and sequence numbers increase within that instance. Snapshots can be coalesced for slow readers. The client resubscribes and accepts a fresh snapshot after disconnection. The listener bounds the number of simultaneous clients, and each write is time-limited.

The DACL permits scoped access from interactive Windows users and the local service account. Ordinary client handles omit `FILE_CREATE_PIPE_INSTANCE`. Win32 rejects remote clients.

## Managed network control

Start the service with `--network-config` and `--control-sid` to enable v2. This opens a disconnected manager controlled by the named Windows user SID. The control file and IPC management are mutually exclusive. The pipe reads the request first and retrieves the actual caller SID under Windows impersonation before authorizing the operation. The service validates node labels and accepts only preconfigured profile names. Requests carry no profile paths, credentials, or executable strings.

```json
{"type":"hello","version":2}
{"type":"control","id":1,"command":{"action":"connect","outbound":"node-a"}}
```

Before sending the handshake for a control operation, the CLI compares the actual pipe server PID with the running service's PID from SCM. For foreground tests, supply the PID from the trusted process launcher using `--server-pid`. A custom pipe always requires that explicit PID.

Commands are `connect`, `disconnect`, `select`, `profiles`, `use-profile`, and `diagnostics`. Profile selection requires a disconnected service and persists when a settings path is configured. The response exposes the current network and protection states separately. `journal-status PATH` inspects a journal locally and never sends it over IPC. [Named pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)

## Phase 5 additions

Open one verified v2 connection per control request. The SID check covers reads of connection details as well as mutations. The status-only v1 listener never publishes the administrator's network inventory.

| Wire action | Arguments | Result |
|---|---|---|
| connections | after, initially 0 | Up to 16 ascending connection IDs, destination, port, outbound, protocol, timestamps and live bytes. Continue from the last ID while details.more is true. |
| close_connection | session, id | Requests closure of an active registry entry. A new successful connection to the network changes the session ID. |
| groups | offset, initially 0 | Up to 16 member rows, with group type, selection, resolved node and measured delay when available. |
| select_group | group, member | Checks the resolved outbound using health_url before changing a select group. |
| refresh_subscription | none | Starts a background update of the configured default source. Poll diagnostics for published or failed. |
| preferences | gaming, auto_connect | Sets both booleans. A configured settings file is written atomically before memory changes. |

The optional details object distinguishes configured backend and gaming semantics from current network and protection state. The optional flags `has_selector` and `supports_gaming` indicate whether the current configuration supports named outbound selection and Gaming Mode. Older snapshots default both flags to false. The optional `connected_seconds` field reports whole seconds since the service completed the current connection, measured on its monotonic clock. Older services and disconnected sessions omit this value. Metrics are cumulative payload counts for this core session or IP byte counts for AWG. Transition counts span the lifetime of the manager. The last 64 diagnostic events carry only an operation enum, time, outcome, network state and rollback flag. Diagnostic export uses an allowlist and excludes destinations, identities, paths, subscription content, names and URL strings. The CLI creates a new file under the caller's credentials. SCM registration, recovery and WinINet settings are local operations outside privileged pipe control.
