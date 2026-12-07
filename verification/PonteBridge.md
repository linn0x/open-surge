# Ponte bridge publication and forwarding

The model represents one ordinary `.sgponte` proxy, one dedicated `DEVICE:` proxy, an active configuration, and a staged candidate. An endpoint symbol represents an overlapping address and port. Three endpoint symbols include one reserved for a fixed Open Surge listener. The HTTP debugger can independently reserve a free endpoint or stop. A logical request selects local routing, an authorized hostname bridge, or a dedicated policy. Its original Surge peer can accept or reject the request.

`ActiveValid` excludes shared dedicated bridge ports and overlap with fixed or active debugger listeners. `RejectedPreservesActive` checks that a candidate which conflicts at publication cannot replace the active configuration. `NoFailedCloudDirect` excludes local DIRECT fallback for missing bridge mappings and original-client connection failures. An existing flow keeps its selected route when a newer configuration publishes.

| Model operation | Implementation |
| --- | --- |
| Stage and publish | `parseConfig` validates the complete candidate. Under `Runtime.mu`, `Runtime.reload` checks the debugger reservation before replacing the live configuration. `Engine.applyProfile` persists after the controller's successful reply. |
| Detect fixed conflicts | `validatePonteBridge` and `ponteListenerOverlap` check normalized IPv4/IPv6, mapped IPv4, wildcard, unresolved bind names and the configured port-forwarding table. |
| Reserve or release debugger | The authenticated controller serializes debugger registration and reload under one lock. An instance-specific identifier protects against late cleanup from an old debugger. `Engine.startDebugger` obtains a reservation before launching the child. |
| Begin and finish a cloud request | `CoreConfig.DialSelected` returns the `dialPonteBridge` result directly. Hostnames go to the original proxy without public resolution. Unmapped devices fail locally. |

TLC generated 17,489 states, found 2,210 distinct states and reached depth 9. Publishing an unchecked candidate violates `ActiveValid` in three states. Replacing a failed proxy result with local DIRECT violates `NoFailedCloudDirect` in five states. Both negative controls exit with status 12.

`TestPonteBridgeKnownListeners`, `TestPonteBridgeReloadRefusesLoopAndKeepsPriorRoute`, `TestPonteAndHTTPDebuggerReserveDistinctEndpoints` and `TestPonteOriginalBridgeForwarding` cover live code boundaries. The model abstracts TLS, DNS, proxy wire bytes, crash persistence and the original vendor's cloud registration and routing behavior. See the [interoperability notes](../audit/snell-device-interop.md).
