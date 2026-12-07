# macOS process lookup on the explicit proxy path

Every local TCP dial, including HTTP, HTTP CONNECT and SOCKS5, resolves the client process before evaluating process rules and recording connection metadata. On Darwin the resolver queries libproc. The baseline remembered the last PID. Every successful lookup enumerated that process's file descriptors, queried its socket descriptors in order and read its executable path.

A bounded cache now remembers a previously matching PID and descriptor for a port tuple. The search retains its existing process order. At the candidate PID it checks that descriptor's live protocol, ports and existing address conditions. A failed hint falls back to the original full descriptor search. A hit still reads the executable path from the kernel. Callers receive a copied path string, and the temporary 4 KiB output buffer can be reused. A cold tuple still requires the descriptor scan.

## Local measurements

Apple M3 Pro, macOS 26.5.2 arm64 and Go 1.24.2. A separate real client process opened either zero or 64 idle Unix sockets, followed by two loopback TCP connections. Each timed operation called the production `localProcess` with a live tuple. The sockets carried no payload during measurement. One case repeatedly looked up the first connection. A second case alternated between both. Each measured operation checked the returned executable path.

| Other sockets | Client tuples | Baseline median | Updated median | Change |
| ---: | --- | ---: | ---: | ---: |
| 0 | One | 3.350 µs | 2.211 µs | −34.0% |
| 0 | Alternating two | 3.744 µs | 2.190 µs | −41.5% |
| 64 | One | 53.551 µs | 2.150 µs | −96.0% |
| 64 | Alternating two | 56.499 µs | 2.118 µs | −96.3% |

Each case used six runs per binary. Run order alternated between baseline-first and updated-first. The Go benchmarks ran with `-benchtime=160ms -benchmem`, separately from the proxy load tests. All four timing comparisons had a two-sided Mann–Whitney p-value of 0.002 in benchstat. On a warm lookup the reported Go heap allocation fell from 4,192 B and two allocations to 96 B and one allocation for this executable path. These data describe process identification for reused TCP tuples. End-to-end proxy response time and first-time lookup of a new client require separate measurements.

### Observed ns/op

| Other sockets | Client tuples | Six baseline observations | Six updated observations |
| ---: | --- | --- | --- |
| 0 | same | 3248, 3335, 3364, 3454, 3679, 3214 | 2521, 2296, 2175, 2045, 2142, 2246 |
| 0 | alternating | 3817, 3693, 3591, 3824, 3619, 3794 | 2176, 2361, 2122, 2167, 2203, 2404 |
| 64 | same | 55923, 53203, 53474, 53628, 60855, 53097 | 2122, 2153, 2146, 2106, 2316, 2299 |
| 64 | alternating | 56649, 55343, 56349, 56789, 56292, 64724 | 2242, 2141, 2090, 2090, 2213, 2095 |

## Reproduction and regression tests

```sh
cd NativeCore
go test -run '^$' -bench '^BenchmarkLocalProcessOwner$' -benchmem -benchtime=160ms -count=6
go test -race -run 'Test(LocalProcessUsesLiveSocket|ProcessMetadataAndRuleUseSameOwner)' -count=3
```

The stale-descriptor regression gives the resolver a live descriptor for a different TCP connection owned by the same PID. It verifies that the incorrect descriptor is rejected and the correct one is rediscovered. Other checks cover a mismatching peer port, a remote source, process-based routing, and the process path recorded for HTTP, CONNECT and SOCKS5 dials.

## Fresh source ports

The next revision also tests the most recently verified PID and descriptor when a new connection has no exact tuple hint. The descriptor must match the current live socket before its process path can be used. A bad hint falls back to enumeration in the existing PID order.

The following are median lookup times across six interleaved runs in microseconds; the previous binary already supported exact tuple hints. The benchmark changes source ports on each lookup. The regression test also closes a real client connection, opens another on a different source port, and checks attribution when the operating system reuses its descriptor.

| Other sockets in client | Descriptor behavior | Previous | Candidate |
| ---: | --- | ---: | ---: |
| 0 | Reused | 2.916 | 2.391 |
| 64 | Reused | 55.753 | 2.281 |
| 0 | Changes each time | 3.423 | 4.589 |
| 64 | Changes each time | 56.770 | 59.220 |

A wrong descriptor hint costs an extra kernel lookup. These measurements do not establish an improvement in end-to-end p95. Reproduce the process benchmark with `go test -run '^$' -bench BenchmarkLocalProcessColdTuple` in NativeCore. [HTTP measurements](loopback-performance.md)
