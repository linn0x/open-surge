# Snell reusable worker

The bounded model checks one immutable policy generation with four requests, two possible physical sockets and two candidate carrier identities. A worker can reuse a ready upstream socket for another destination, allocate a new socket when an overlapping stream needs it, or discard a socket after a failed or incomplete close. Retirement seals admission immediately. The last outstanding stream stops a retired worker. A delayed idle timer may fire after another acquisition.

| Model action | Implementation |
| --- | --- |
| Acquire | `snellPool.dial` reserves the worker under its generation's mutex. `legacyValidate` permits `reuse=true` only on direct carriers in v4–v6. `launchSnellWorker` captures a single immutable endpoint and dial function. Its private socket accepts allocation requests without caller-selected endpoint parameters. |
| Allocate or reuse a physical socket | The helper's `serveReusable` uses the public sing-snell `DialContext` API. The core opens each new physical socket through the previously selected carrier. The protocol library owns the ready/active classification. |
| Release | Once-only `snellLease.Close` releases a lease. For streams that reached peer EOF it waits for a bounded, flow-specific acknowledgement after the library returns the carrier. Broken sockets can be discarded. |
| Fire | The idle timer requires zero leases, the matching acquisition serial and the same worker pointer in the policy table. |
| Retire | Both `Runtime.reload` and `Runtime.Close` retire the configuration's pool. Acquiring a lease fails after retirement. Active leases can finish before the helper exits. |

TLC generated 16,960 states, found 2,438 distinct states and reached depth 10. Removing the idle-timer guard violates `ActiveWorker` in five states. Removing the carrier equality guard violates `CarrierPinned` in two states. Both mutants exited with TLC status 12. Eventual retirement assumes that active callers eventually close each lease.

`verifySnellReuse` in the [reference-peer fixture](../NativeCore/snell_adapter_test.go) counts upstream socket allocations, runs serial and overlapping requests, retires the pool with active streams and waits for child exit. The model abstracts cryptography, byte framing, child crashes, the upstream library's internal state machine, and the one-second acknowledgement timeout. Actual peer checks are recorded in the [interoperability results](../audit/snell-device-interop.md).
