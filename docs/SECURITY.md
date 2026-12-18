# Threat model and release gates

| Threat | Current or required control |
|---|---|
| Local unauthorized network mutation | The v2 control pipe checks the impersonated caller SID against the configured operator. Profile paths and credentials stay local. |
| Remote or impersonating IPC peer | Explicit DACL, first pipe instance, remote rejection, OS-confirmed local client PID. Privileged clients must independently verify the service identity. |
| Malformed frames or idle clients | Bounded frame size and connection count, deadlines, version negotiation. |
| Secrets in config, log, or diagnostics | Alpha reads operator-protected files. A service-owned DPAPI store is still a production requirement. Diagnostics use redacted values. CDN harness reports labels and measurements. |
| Leaks on WFP or transport failure | The optional selected-app block lives in a dynamic BFE session and is removed when its service process exits. The experimental persistent option keeps app blocks when the dynamic permit disappears. Independent recovery verifies ownership. Physical enforcement is unverified. |
| Foreign network configuration | Use a journal and a dedicated Wintun interface. Refuse existing address and route rows and leave existing DNS servers alone. Keep the network config and journal in an operator-owned directory. Verify conflicting edits and interrupted recovery on the isolated test host. |
| Untrusted update | Signed artifacts, a version compatibility gate and rollback with the last eligible signed package. |

Production uses Windows WFP User Mode APIs and the signed Wintun binary. Test configuration changes in the isolated Windows environment with the operating system protections enabled.
