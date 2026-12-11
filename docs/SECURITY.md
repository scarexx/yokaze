# Threat model and release gates

| Threat | Current or required control |
|---|---|
| Local unauthorized network mutation | Current IPC carries status reads only. Add per-command SID and role checks before privileged operations. |
| Remote or impersonating IPC peer | Explicit DACL, first pipe instance, remote rejection, OS-confirmed local client PID. Privileged clients must independently verify the service identity. |
| Malformed frames or idle clients | Bounded frame size and connection count, deadlines, version negotiation. |
| Secrets in config, log, or diagnostics | Subscription credentials and AWG keys belong to a service-owned DPAPI store. Diagnostics use redacted values. CDN harness reports labels and measurements. |
| Leaks on WFP or transport failure | The optional selected-app block lives in a dynamic BFE session and is removed when its service process exits. A crash-resistant policy and its removal path remain release work. |
| Foreign network configuration | Use a journal and a dedicated Wintun interface. Refuse existing address and route rows and leave existing DNS servers alone. Keep the network config and journal in an operator-owned directory. Verify conflicting edits and interrupted recovery on the isolated test host. |
| Untrusted update | Signed artifacts, a version compatibility gate and rollback with the last eligible signed package. |

Production uses Windows WFP User Mode APIs and the signed Wintun binary. Test configuration changes in the isolated Windows environment with the operating system protections enabled.
