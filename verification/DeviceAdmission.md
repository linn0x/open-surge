# Self-managed device admission

Each incoming HTTP CONNECT verifies its TLS client certificate chain for the client-auth purpose using the roots in the current, immutable configuration. The request carries that configuration by identity into Runtime.Dial. The runtime checks the identity while entering its pending-dial set and once more under the lock before publishing a working flow. Reload can occur while an upstream dial is blocked. A tunnel admitted before reload may finish normally.

DeviceAdmission.tla models the selection, certificate check, dial, publication, profile replacement and stop. It treats the TLS verifier and the initial connection as external. The three-request, three-generation configuration explored 11,286 distinct states (39,783 generated, depth 16). The drain property assumes started dials and admitted connections eventually finish. Cryptography, DNS and the Go scheduler lie outside the model.

Removing the generation comparison in Publish produces a five-state counterexample to AdmissionVerified: Check, StartDial, Reload, Publish. TestDeviceAdmissionRejectsStaleHandshake forces that schedule against an actual TCP proxy. TestSelfManagedDeviceTwoProcesses checks the real TLS implementation with distinct process identities.

```sh
tlc -config verification/DeviceAdmission.cfg -metadir "$(mktemp -d)" -workers 2 verification/DeviceAdmission.tla
(cd NativeCore && go test -race -run '^Test(DeviceAdmissionRejectsStaleHandshake|SelfManagedDeviceTwoProcesses)$')
```
