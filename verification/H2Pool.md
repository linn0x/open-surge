# HTTP/2 connection pool verification

The Go pool shares TLS connections across HTTP/2 streams for one profile generation. Retiring a generation closes idle connections immediately and lets admitted streams finish.

## Reproduce

From the project root, run the following commands.

```sh
tlc -config verification/H2Pool.cfg -metadir "$(mktemp -d)" -workers 2 verification/H2Pool.tla
(cd NativeCore && go test -race -count=7 -run '^TestH2Pool')
```

## Correspondence with Go

| Model action | Code in NativeCore/h2.go | Concurrency boundary |
| --- | --- | --- |
| Start, Finish | h2Pool.acquire | TLS setup runs outside the mutex. After setup the pool checks retirement again before publishing a connection. Failed handshakes release the socket. |
| Reserve | h2Pool.acquire | The mutex protects stream count, the HTTP/2 reservation, and cancellation of any idle timer. |
| Release | h2Pool.release | The last stream closes the peer when its generation retired or the connection cannot be reused. Other idle peers receive a fresh timer identity. |
| Fire | h2Pool.expire | A timer callback may already be waiting when cancellation occurs. It may evict only its own idle interval. |
| Retire | h2Pool.retire | Retirement blocks further admissions. Active streams hold their peer until release. |

The TCP and UDP protocol layers, operating-system sockets, TLS, HTTP/2 frame processing and the Go timer implementation are outside this model. Peer failure is represented by a failed handshake or by choosing a nonreusable connection at final release. A timer token stands for a Go pointer identity and may be reused only after its previous callback has drained.

## Checked properties and bounds

TLC 2.19 explored 2,096 distinct reachable states, generated 14,977 states and completed breadth-first search at depth 18. The configuration uses two peers, three clients, two timer identities per peer and two streams per peer. The checks cover reservation counts, stream limits, idle-timer ownership, stale callbacks and retirement. Eventual drainage assumes that pending handshakes complete, clients release their streams and scheduled callbacks run.

Two temporary mutations confirmed that the model distinguishes the repaired behaviors.

| Removed check | TLC counterexample |
| --- | --- |
| Retirement before handshake publication | Start → Retire → Finish violates NoGrantsAfterRetire. |
| Timer identity at expiration | Start → Finish → Release → Reserve → Release → Fire violates StaleCallbackHarmless. |

The Go regressions force both races and run twelve concurrent clients through repeated reservations, releases, retirement and drainage using a local TLS HTTP/2 server.
