# Native JavaScript execution on macOS

The `engine=jsc` and `engine=webview` declarations select two real system engines. JavaScriptCore runs a `JSContext` in a single-use helper. WebKit creates a nonpersistent `WKWebView` inside a separate helper and executes the script in a dedicated worker. The worker supports local Web APIs, including TextDecoder and Web Crypto. An in-memory document on a reserved HTTPS origin supplies the secure context. Its content security policy denies network access, and its navigation delegate allows only the initial document. [Surge scripting options](https://manual.nssurge.com/scripting/overview.html) · [JavaScriptCore](https://developer.apple.com/documentation/javascriptcore/jscontext) · [WKWebView](https://developer.apple.com/documentation/webkit/wkwebview)

The script list can change a declaration's engine through the usual profile transaction. The editor can select either engine independently for mock evaluation. Rule jobs, custom DNS resolvers, panels, manual runs, cron and events call the same dispatcher. Existing HTTP script triggers remain scoped to the configured loopback development origin. Script globals, timers, console output, arguments, typed-array bodies and asynchronous completion cross a data-only bridge. Source validation uses JavaScriptCore syntax checking, including during remote script refresh. Local debug scripts are reread before each execution.

## Session lifetime

The native core limits JavaScriptCore to two executing sessions and WebKit to three. Waiting consumes the script's timeout. Two additional slots bound native syntax checks. A job captures its configuration generation at admission. Reload or shutdown cancels that generation. Cancellation reaches the child process even if a synchronous loop prevents the JavaScript event loop from yielding. The helper also has its own deadline and checks its parent's process ID. The caller waits for the helper to exit before releasing the execution slot.

| `NativeScript.tla` action | Corresponding implementation |
| --- | --- |
| Admit | `CoreConfig.executeScript` registers a job and attaches its cancellation to the active session. The editor preview handler registers preview work without granting named-script capabilities. |
| Start | `executeNative` acquires the engine-specific slot and checks the generation. `callNative` launches the packaged helper using the script context. |
| Reap, Publish, Finish | `exec.Cmd.Run` waits for the helper. The core validates the result and checks generation ownership before publication. Deferred cleanup releases the slot and job count. |
| Reload, Stop | `Runtime.reload` and `Runtime.Close` cancel the previous script generation. Close waits for admitted script jobs to finish. |

The finite model checks three competing jobs, two generations, and one slot per engine so either pool can saturate. TLC visited 2,824 distinct states through depth 10. It checks slot ownership, concurrency, stale-result rejection and eventual drain under weakly fair completion. Removing the generation guard produced a six-state counterexample. OS child termination and WebKit’s process implementation are assumptions at this boundary. Integration tests exercise both real engines during wall-clock timeout, reload and shutdown.

## Persistent storage

Named non-HTTP jobs receive a stable snapshot of their accessible script store. A script can read named keys and its source-path default key, stage string values, read its own updates and delete a value by writing `null`. A successful `write()` acknowledges staging. **The transaction commits at successful `$done()`.** An exception, cancellation or timeout discards the staged writes.

At commit, the core holds the runtime mutex and rechecks the session and every key the script read or wrote, including key existence. A conflicting update returns a script error without publishing any part of the batch. Independent updates merge onto the current store. A successful write atomically replaces the store file before the core publishes the new in-memory map. This also keeps the transaction consistent with writes by the compatibility engine. Two successive updates that return a key to its original value compare equal under these value-based checks.

`NativeStore.tla` models an admitted transaction, an independent writer, three keys, three values per key, two generations and shutdown. TLC visited 7,776 distinct states through depth 11. It checks committed memory/disk agreement, consistency with observed key values, and preservation of independent updates. The implementation tests exercise both engines, key deletion, read-your-writes, same-key conflicts, independent writes, stale replies and reopening the store. Power-loss durability and cross-process writers to the same store file are outside the model.

## Compatibility and reproduction

Automatic engine selection currently uses the existing Goja compatibility backend. Native sessions support offline execution and the persistent store. Other Surge host APIs, including native `$httpClient`, `$httpAPI`, `$surge`, `$notification` and `$utils`, are outside the native bridge. WebView uses a worker without a page DOM. A single helper per job incurs system engine startup overhead. These differences affect script compatibility and latency relative to Surge Mac.

```sh
swift build --product ScriptRuntime
(cd NativeCore && go test -race -run 'TestNative|TestWebKit' -count=3)
swift test --filter ScriptProfileTests
tlc -workers 2 -metadir "$(mktemp -d)" -config verification/NativeScript.cfg verification/NativeScript.tla
tlc -workers 2 -metadir "$(mktemp -d)" -config verification/NativeStore.cfg verification/NativeStore.tla
python3 audit/check_profiles.py
```

The Go tests discover the development helper under `.build/debug`, then the packaged helper and release build. `OPENSURGE_SCRIPT_RUNTIME` selects a particular helper for testing. The integration suite exercises a named rule through the router, a named resolver through the DNS path, manual panel invocation, the HTTP mock evaluator, local debug rereads, and WebKit cryptography and text decoding. A loopback HTTP counter confirms that the offline WebKit fetch test sends zero requests. The profile audit checks JavaScriptCore, WebView and invalid engine names against the installed Surge Mac CLI.
