# IPC

Local pipe `\\.\pipe\nexus-vpn-v1`. Each frame is a little-endian `u32` length followed by a UTF-8 JSON object, with a 64 KiB frame limit. The client presents its protocol version before issuing a request.

```json
{"type":"hello","version":1}
{"type":"query","id":1,"command":"get_status"}
```

Status returns the request ID. `subscribe` returns a full snapshot first, then `event` records. The service instance distinguishes restarts, and sequence numbers increase within that instance. Snapshots can be coalesced for slow readers. The client resubscribes and accepts a fresh snapshot after disconnection. The listener bounds the number of simultaneous clients, and each write is time-limited.

The DACL permits explicitly scoped access from interactive Windows users and the local service account. Ordinary client handles omit `FILE_CREATE_PIPE_INSTANCE` and remote clients are rejected by Win32. The current surface exposes status and subscriptions. Importing credentials or changing machine state requires an authorization policy and server identity verification before adding those commands.
