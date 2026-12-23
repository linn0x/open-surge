# Smart policy groups and profile modules

## Runtime selection

A new connection to a Smart group combines observations for the registrable domain with probe and connection measurements for its policy. The native core records time to first data, failed dials, early disconnects, and silent UDP relays. On macOS it can sample TCP retransmissions when the transport exposes an underlying TCP socket. Recent failures demote a candidate. A successful connection can keep its site's member while its score stays close to the best alternative. A temporary pin takes precedence over avoidance. A pin and the avoidance list survive compatible profile reloads and clear on core restart. [Smart groups](https://manual.nssurge.com/policy-groups/smart.html) · [Common group parameters](https://manual.nssurge.com/policy-groups/parameters.html)

| Formal model action | Implementation |
| --- | --- |
| Bind, Admit | `smartStore.planWithAvoidance` chooses the member and issues a unique revision under the store mutex. `CoreConfig.dialDecision` gives the opened connection this revision. |
| Retry | `smartStore.retry` can change the member from the caller's revision or join the backup another caller just selected. |
| Feedback | `smartStore.sample` applies a site observation only when both the member and revision match. A stale connection cannot undo a newer choice. |
| Flush, Restart | `smartStore.flush` atomically replaces the cache. `openSmart` reconstructs the next revision from retained entries before admitting traffic. Restart discards live connections. |

[SmartRecovery](SmartRecovery.tla) models a single member and one site in 30-second steps. Consecutive failures increase the global cooldown to 30, 60, 120, 240 and then 300 seconds. An idle interval over ten minutes restarts the sequence. A successful probe clears global cooldown while preserving any site-specific penalty. A success for that site clears both. TLC explored 584 distinct states to depth 27. Three negative controls change the cap, retain cooldown after success, or clear site penalties after a generic probe. This model abstracts time and assumes that feedback has already passed the revision check.

The model bounds one site, two clients, two members, and three revisions. TLC visited 1,499 distinct states through depth 15. Accepting every callback yields a five-state counterexample to current-revision-only feedback. The model checks concurrency and publication. The scoring coefficients, tie breaking, probe peer responses and loss measurements are outside it. A real TCP fixture returns an upstream tunnel error from one member and echoes application data through its replacement. Separate tests exercise site affinity, independent sites, stale feedback, cache reopening, pins and avoidance.

The five Smart validation cases in `audit/check_profiles.py` compare Surge Mac 6.12.0 and Open Surge on member types, weights and first-use evaluation. They cover configuration acceptance. The closed-source scoring coefficients and scheduling choices have not been measured against the original under identical packet traces. UDP silence affects subsequent connections. The implementation retries a TCP dial before sending application data. It does not replay established streams or silently retransmit a previously sent application datagram to another server. Per-site history is bounded to 4,096 entries per group with one-hour expiry. A sudden process loss can discard samples from the last ten-second write interval.

## Module activation

Modules are kept in an ordered catalog distinct from the base profile. The effective source preserves file origins for diagnostics and base-file edits. The compiler supports General replacement and list insertion/appending, Host/Script/Panel named overrides, prepended routing rules, inline rule sets, source-relative file and HTTPS dependencies, argument substitution, and platform and requirement checks on modules and individual statements. Unsupported overlay sections yield an error that names the section. A user can review source and detected updates before applying them. [Modules](https://manual.nssurge.com/profile/module.html) · [Requirements](https://manual.nssurge.com/profile/requirement.html)

| Formal model action | Implementation |
| --- | --- |
| Open, Begin | The module view retains its catalog when opening an editor. `Engine.changeModules` checks that catalog against current state and admits one change at a time. |
| Validate, Accept | The engine builds the proposed effective configuration. It runs the native validation and, when the core is active, awaits the reload acknowledgement. |
| Commit | `ModuleCatalog.save` writes a private temporary file and renames it. The engine publishes the effective profile and catalog after that succeeds. |
| Abort, Start | A validation failure retains the prior catalog. An ambiguous reload or a failed post-reload save stops the helper. A subsequent start uses committed state. |

The bounded model has two editors and three values for the effective profile. TLC visited 757 distinct states through depth 19. Permitting a stale editor produced a seven-state counterexample. Letting the helper run after a possibly acknowledged failure produced a six-state counterexample. Filesystem power-loss guarantees, process-external edits to the ledger and network transport are outside the model.

The packaged CLI implements module list, show, enable and disable, plus a local update command. GET /v1/modules, GET /v1/modules/detail and POST /v1/modules share the application transaction through the native child process’s private parent pipes. A standalone core reports the absent application. Replies use the request ID, with concurrent calls admitted up to a bounded limit. Direct profile file edits and CLI module operations have separate ownership. [HTTP API](https://manual.nssurge.com/tools/http-api.html) · [CLI](https://manual.nssurge.com/tools/cli.html)

Swift tests run the compiled CLI as a separate process against a running app engine, verify the in-memory rules and disk state, update a local source, and ensure a mixed valid/invalid batch leaves the original state intact. They also send a real module reload to a running native core and inspect the active rules. They also exercise priority, arguments, requirement expressions, source-relative rule sets and scripts, panel overrides, CLI validation, update review, stale edits and rollback. Coverage does not establish interoperability for arbitrary third-party modules. Remaining differences include the built-in module library, unverified predicate corner cases, automatic remote dependency inventory and original remote Controller transport. Unsupported sections including packet rewriting and MITM produce explicit diagnostics. Script modules use the same runtime permissions as scripts declared in the active profile.

## Reproduction

```sh
(cd NativeCore && go test -race -count=3 -run 'Test(Smart|AutomaticOverride|FallbackAvoidance)')
swift test --filter ModulesTests
tlc -workers 1 -metadir "$(mktemp -d)" -config verification/SmartAffinity.cfg verification/SmartAffinity.tla
tlc -workers 1 -metadir "$(mktemp -d)" -config verification/ModuleOverlay.cfg verification/ModuleOverlay.tla
python3 audit/check_profiles.py
```
