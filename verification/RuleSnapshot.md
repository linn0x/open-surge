# Rule snapshot verification

A routing decision pins an immutable table of rule sets. A refresh may replace two resources independently while traffic is active. Every predicate in one decision uses the same table, and an admitted request keeps its configuration and manual group choices across a reload.

## Model and implementation

| Model action | Implementation | Observed boundary |
| --- | --- | --- |
| Admit, Choose | `Runtime.Dial`, `Runtime.choose` in `NativeCore/runtime.go` | The registry mutex protects admission and cloning manual selections. A new choice affects subsequent admissions. |
| Pin, First, Second | `CoreConfig.Decide`, `CoreConfig.match` in `NativeCore/routing.go` | Decide loads one atomic snapshot pointer for all predicates and passes the captured choices to policy resolution. A blocking DNS lookup can separate two evaluations of the same rule set. |
| Start, Finish | `setResource.monitor`, `CoreConfig.publishRules` in `NativeCore/ruleset.go` | A worker prepares an index. Successful publication copies the current table under the configuration mutex and replaces its own entry. A failed fetch or parse preserves the active index. |
| BeginReload, FailReload, Reload | `parseConfigInDir`, `Runtime.reload` | The parser assembles a candidate generation and its initial table before it becomes active. Its predecessor retires before the runtime switches generations. |
| Stop | `Runtime.Close`, `CoreConfig.retireRules` | Closing seals admission. Retirement shares the publication mutex, preventing a late worker from changing a retired table. Existing readers can still hold its snapshots. |

The finite instance covers two generations, two independently refreshed resources, two manual selection values and one admitted reader. Each resource can publish one newer revision per generation. A reader may be released at every intermediate stage. A stopped system may finish already admitted work. The model checks in-memory safety. Disk crash consistency, scheduling fairness, resolver correctness, interprocess cache publication and network liveness require separate evidence.

## Results and reproduction

TLC explored 14,262 distinct states to depth 18 and checked seven invariants. Removing snapshot pinning produced a contradiction within one decision. The other negative controls reproduced a publication after retirement, loss of a completed update and use of a newer group choice by an admitted reader.

```sh
tlc -workers 2 -metadir "$(mktemp -d)" -config verification/RuleSnapshot.cfg verification/RuleSnapshot.tla
(cd NativeCore && go test -race -count=3 -run 'TestDecisionPinsSetsAcrossBlockedDNSAndRefresh|TestRemoteRuleSetsCacheAndRefresh|TestFailoverHealthUsesActualRequests')
```

The regression case refreshes a rule set while an IP condition is blocked on DNS. An expression equivalent to `member AND ipMatches AND NOT member` must never match, even if the target leaves the set during the lookup. It also checks that a late worker cannot publish after retirement. The remote resource test uses a local HTTP server, applies a refresh without restarting the runtime, and reopens the final cached version offline.
