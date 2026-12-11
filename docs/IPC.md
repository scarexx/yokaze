# IPC

The service uses the local pipe `\\.\pipe\yokaze-vpn`. SCM also publishes the v1-compatible `\\.\pipe\nexus-vpn-v1`. Each frame is a little-endian `u32` length followed by a UTF-8 JSON object, with a 64 KiB frame limit. The GUI uses the existing protocol v1 status and subscription.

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

Commands are `connect`, `disconnect`, `select`, `profiles`, `use-profile`, and `diagnostics`. Profile selection requires a disconnected service and applies to the current process. The response exposes the current network and protection states separately. `journal-status PATH` inspects a journal locally and never sends it over IPC. [Named pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
