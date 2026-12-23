"""Run exhaustive TLC checks and mutation controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
IMPLEMENTATION = {
    "GeoCountrySwitch": ("NativeCore/geo.go", "NativeCore/routing.go", "NativeCore/runtime.go",
                         "NativeCore/controller.go", "Sources/OpenSurge/Engine.swift"),
    "RemoteIncludeSnapshot": ("Sources/OpenSurge/RemoteProfileIncludes.swift",),
    "HTTPOriginLease": ("NativeCore/http_reuse.go", "NativeCore/transport.go", "NativeCore/runtime.go"),
    "UDPAssociation": ("NativeCore/udp.go",),
    "SubscriptionPublish": ("Sources/OpenSurge/PolicySubscriptionStore.swift",
                            "Sources/OpenSurge/ProfileSubscriptions.swift"),
    "AdvancedPeerLifecycle": ("NativeCore/advanced.go",),
    "DomainRuleOrder": ("NativeCore/domain_run.go", "NativeCore/config.go", "NativeCore/routing.go"),
    "SystemRoutes": ('NativeCore/internal/splitroute/session.go', 'NativeCore/internal/splitroute/darwin.go', 'NativeCore/internal/splitroute/auth.go', 'NativeCore/internal/splitroute/identity_darwin.go', 'NativeCore/system_routes.go', 'NativeCore/system_routes_darwin.go', 'Sources/OpenSurge/SystemRoutes.swift', 'scripts/build.sh'),
    "PonteBridge": ("NativeCore/ponte.go", "NativeCore/outbound.go", "NativeCore/runtime.go", "NativeCore/controller.go", "Sources/OpenSurge/Engine.swift", "Sources/OpenSurge/Debugger.swift"),
    "NativeStore": ("NativeCore/script_native_store.go", "NativeCore/script_jobs.go", "NativeCore/script_native.go", "Sources/ScriptRuntime/main.swift"),
    "NativeScript": ("NativeCore/script_native.go", "NativeCore/script_vm.go", "NativeCore/script_preview.go", "Sources/ScriptRuntime/main.swift"),
    "ScriptCallbacks": ("NativeCore/script_vm.go", "NativeCore/script_httpclient.go", "NativeCore/script_api.go"),
    "PacketGateway": ("NativeCore/packet_gateway.go","NativeCore/packet_bridge.go","NativeCore/packet_dhcp.go"),
    "SnellWorker": ("NativeCore/snell_reuse.go","NativeCore/snell.go","NativeCore/outbound.go","NativeCore/runtime.go","SnellAdapter/reusable.go"),
    "DeviceAdmission": ("NativeCore/managed_device.go", "NativeCore/runtime.go"),
    "EnhancedAttribution": ("Sources/OpenSurge/Engine.swift", "Sources/OpenSurge/EnhancedMode.swift",
                            "Sources/OpenSurgeProxyExtension/main.swift", "Sources/FlowTransport/EnhancedFlowAuthentication.swift",
                            "Sources/FlowTransport/SOCKSFlow.swift", "NativeCore/main.go", "NativeCore/enhanced_flow.go",
                            "NativeCore/transport.go", "NativeCore/udp.go", "NativeCore/runtime.go", "NativeCore/routing.go"),
    "EnhancedFlow": ("Sources/OpenSurge/EnhancedMode.swift", "Sources/OpenSurgeProxyExtension/main.swift", "Sources/FlowTransport/FlowCloseState.swift", "Sources/FlowTransport/SOCKSFlow.swift"),
    "EnhancedDNS": ("NativeCore/explain.go", "NativeCore/virtual_dns_pool.go", "NativeCore/virtual_dns.go", "NativeCore/virtual_dns_wire.go",
                    "NativeCore/runtime.go", "NativeCore/transport.go", "Sources/OpenSurge/EnhancedDNS.swift",
                    "Sources/OpenSurgeProxyExtension/main.swift", "Sources/OpenSurgeProxyExtension/DNSProxyProvider.swift",
                    "Sources/FlowTransport/SOCKSFlow.swift"),
    "SmartRecovery": ("NativeCore/smart.go",),
    "SmartAffinity": ("NativeCore/smart.go","NativeCore/smart_loss_darwin.go","NativeCore/automatic_choices.go","NativeCore/routing.go","NativeCore/runtime.go"),
    "ModuleOverlay": ("Sources/OpenSurge/Modules.swift","Sources/OpenSurge/Engine.swift","Sources/OpenSurge/ProfileSource.swift","Sources/OpenSurge/ModuleControl.swift","NativeCore/module_bridge.go"),
    "ScriptJobs": ("NativeCore/script_jobs.go", "NativeCore/script_vm.go", "NativeCore/script_resources.go", "NativeCore/script_api.go", "NativeCore/runtime.go"),
    "DHCPLease": ("NativeCore/internal/dhcp/leases.go","NativeCore/internal/dhcp/packet.go","NativeCore/internal/dhcp/server.go","NativeCore/gateway.go"),
    "CoreLifecycle": ("NativeCore/main.go", "NativeCore/runtime.go", "NativeCore/controller.go", "NativeCore/transport.go"),
    "H2Pool": ("NativeCore/h2.go", "NativeCore/outbound.go", "NativeCore/runtime.go"),
    "RuleSnapshot": ("NativeCore/routing.go", "NativeCore/ruleset.go", "NativeCore/runtime.go"),
    "ProfileSwitch": ("Sources/OpenSurge/Engine.swift", "Sources/OpenSurge/ProfileStore.swift",
                      "Sources/OpenSurge/ProfileSource.swift", "Sources/OpenSurge/CLI.swift",
                      "Sources/OpenSurge/ModuleControl.swift", "NativeCore/module_bridge.go"),
}

GEO_COUNTRY_CONTROLS = [
    ("valid /\\ jobs[j].base = revision", "valid", "CurrentRevisionOnly"),
    ("valid /\\ jobs[j].base = revision", "valid /\\ (jobs[j].base = revision \\/ country \\in Jobs)", "CurrentRevisionOnly"),
    ("valid /\\ jobs[j].base = revision", "jobs[j].base = revision", "ValidatedOnly"),
    ("THEN /\\ country' = j /\\ revision' = revision + 1", "THEN /\\ country' = j /\\ revision' = revision", "OneWinnerPerRevision"),
    ("![r].second = readers[r].first", "![r].second = country", "DecisionKeepsSnapshot"),
    ("![r].first = country", "![r].first = 0", "PinsCurrentCountry"),
    ("ELSE /\\ country' = country", "ELSE /\\ country' = j", "RejectedPreservesView"),
    ("session' = session /\\ bytes' = bytes", "session' = FALSE /\\ bytes' = bytes", "SessionPreserved"),
    ("session' = session /\\ bytes' = bytes", "session' = session /\\ bytes' = 0", "CounterPreserved"),
]


RECOVERY_CONTROLS = [
    ("THEN 10 ELSE 2^", "THEN 9 ELSE 2^", "Backoff"),
    ("cooldown' = 0", "cooldown' = cooldown", "Recovered"),
    ("IF local THEN 0 ELSE site", "0", "Isolated"),
]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(model, mutation=None):
    with tempfile.TemporaryDirectory(prefix="opensurge-tlc-") as temp:
        work = Path(temp)
        source = (ROOT / f"{model}.tla").read_text()
        if mutation:
            old, new, expected = mutation
            if source.count(old) != 1:
                raise ValueError(f"Mutation site changed in {model}: {old}")
            source = source.replace(old, new)
        (work / f"{model}.tla").write_text(source)
        shutil.copyfile(ROOT / f"{model}.cfg", work / f"{model}.cfg")
        jar = os.environ.get("TLA2TOOLS_JAR")
        cmd = ["java", "-cp", jar, "tlc2.TLC"] if jar else ["tlc"]
        # TLC extracts standard modules into the JVM temp directory and removes
        # them at exit. Concurrent checks must not delete each other's modules.
        (work / "java-tmp").mkdir()
        env = os.environ.copy()
        env["JAVA_TOOL_OPTIONS"] = (env.get("JAVA_TOOL_OPTIONS", "") + " -Djava.io.tmpdir=java-tmp").strip()
        result = subprocess.run(cmd + ["-workers", "1", "-metadir", "states", f"{model}.tla"],
                                cwd=work, env=env, capture_output=True, text=True, timeout=600)
        output = result.stdout + result.stderr
        if mutation:
            if result.returncode not in (12, 13) or not re.search(
                    r"(?:Invariant|Action property) " + re.escape(expected) + r" is violated", output):
                raise RuntimeError(output[-6000:])
            trace = [label.split(" line ", 1)[0] for label in
                     re.findall(r"^State \d+: <(.+)>$", output, re.MULTILINE)]
            if not trace:
                raise RuntimeError(f"{model}: TLC reported {expected} without a counterexample trace")
            print(f"{model} negative control: {expected} violated in {len(trace)} states", flush=True)
            return {"model": model, "violated": expected, "trace_states": len(trace),
                    "before": old, "after": new, "trace_actions": trace}
        match = re.search(r"([\d,]+) states generated, ([\d,]+) distinct states found, 0 states left", output)
        depth = re.search(r"depth of the complete state graph search is (\d+)", output)
        if result.returncode or not match or not depth or "No error has been found" not in output:
            raise RuntimeError(output[-6000:])
        report = {"implementation_sha256": {p: digest(ROOT.parent / p) for p in IMPLEMENTATION[model]},
                  "generated": int(match[1].replace(",", "")), "distinct": int(match[2].replace(",", "")),
                  "depth": int(depth[1]), "spec_sha256": digest(ROOT / f"{model}.tla"),
                  "config_sha256": digest(ROOT / f"{model}.cfg")}
        print(f"{model}: {report['distinct']} reachable states, depth {report['depth']}", flush=True)
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Write the complete acceptance results as JSON.")
    args = parser.parse_args()
    results = {model: run(model) for model in IMPLEMENTATION}
    controls = [
        ('ELSE {"aborted"}', 'ELSE {"aborted","live"}', 'ShutdownSafety'),
        (r'/\ flow[i] = "closing" /\ \A o \in Ops: work[<<i,o>>] # "pending"',
         r'/\ flow[i] = "closing"', 'FinalRecords'),
    ]
    controls = [("CoreLifecycle", m) for m in controls] + [
        ("EnhancedDNS", (r"useFake == live /\ eligible", "useFake == eligible", "LeaseBeforeAnswer")),
        ("EnhancedDNS", ("reserved' = reserved /\\ UNCHANGED", "reserved' = {} /\\ UNCHANGED", "CachedNameUnambiguous")),
        ("EnhancedDNS", ('routed |-> table[s]', 'routed |-> IF table[s] = Empty THEN "virtual" ELSE table[s]', "KnownNameAtDial")),
        ("RemoteIncludeSnapshot", ("IF cache[t] = 0 THEN body ELSE cache[t]", "body", "FirstSnapshot")),
        ("RemoteIncludeSnapshot", ("THEN Target(r) ELSE r", "THEN Target(r) ELSE IF r = 2 THEN 1 ELSE r", "FirstSnapshot")),
        ("HTTPOriginLease", ('Poolable == policy = "DIRECT"', 'Poolable == TRUE', "RouteRespected")),
        ("HTTPOriginLease", ("wanted.generation = transportKey.generation", "TRUE", "OriginMatchesAdmission")),
        ("HTTPOriginLease", ("wanted.authority = transportKey.authority", "TRUE", "OriginMatchesAdmission")),
        ("HTTPOriginLease", ("wanted.address = transportKey.address", "TRUE", "OriginMatchesAdmission")),
        ("HTTPOriginLease", (r'IF Matches /\ oldOpen THEN {"old", "new"}', 'IF oldOpen THEN {"old", "new"}', "OriginMatchesAdmission")),
        ("HTTPOriginLease", ("oldOpen' = oldOpen", "oldOpen' = FALSE", "OldHandleIsolated")),
        ("HTTPOriginLease", ('tracked\' = (read = "pending")', "tracked' = FALSE", "AdmittedReadTracked")),
        ("HTTPOriginLease", (r'stage = "closing" /\ ~tracked', 'stage = "closing"', "ArchiveCountsAdmittedRead")),
        ("UDPAssociation", ("published' = FALSE", "published' = TRUE", "LocalWriteOrder")),
        ("UDPAssociation", (r'Interrupt == /\ cancelled /\ phase = "open" /\ BeginClose',
                            r'Interrupt == /\ cancelled /\ phase = "open" /\ direct = None /\ BeginClose', "CanInterruptBlockedWrite")),
        ("UDPAssociation", (r'Interrupt == /\ cancelled /\ phase = "open" /\ BeginClose',
                            r'Interrupt == /\ cancelled /\ phase = "open" /\ ~flushWriting /\ BeginClose', "CanInterruptBlockedWrite")),
        ("UDPAssociation", ("enqueue == Len(pending) < Capacity", "enqueue == Len(pending) <= Capacity", "QueueBound")),
        ("UDPAssociation", ("enqueue == Len(pending) < Capacity", "enqueue == Len(pending) < Capacity - 1", "DropOnlyAtCapacity")),
        ("UDPAssociation", ("sent' = Append(sent, Head(batch))", "sent' = sent", "Accounted")),
        ("UDPAssociation", (r"~flushDone /\ batch = Empty /\ pending = Empty", r"~flushDone /\ batch = Empty", "FlushComplete")),
        ("SubscriptionPublish", ('[] c.kind = "reused"  -> matches', '[] c.kind = "reused"  -> TRUE', "ReusedSnapshotCurrent")),
        ("SubscriptionPublish", ('[] OTHER              -> matches', '[] OTHER              -> TRUE', "OfflineSnapshotCurrent")),
        ("SubscriptionPublish", (r"(latest[k] /\ matches)", "latest[k]", "FetchedSnapshotCurrent")),
        ("SubscriptionPublish", (r'startedAt[k] # "none" /\ startedAt[k] = manifest[k]',
                                 'startedAt[k] # "none"', "AcceptedFlightSnapshot")),
        ("SubscriptionPublish", (r"(latest[k] /\ matches)", "matches", "CurrentFlightOnly")),
        ("SubscriptionPublish", ("manifest' = manifest", "manifest' = nextCopy", "NoPartialPublication")),
        ("SubscriptionPublish", (r'working[k] = "ours" \/ (latest[k] /\ matches)', r"(latest[k] /\ matches)", "ConflictHasCause")),
        ("SubscriptionPublish", (r"""phase' = "accepted" /\ manifest' = working""", r"""phase' = "accepted" /\ manifest' = atLock""", "CompleteManifest")),
        ("SubscriptionPublish", (r'phase = "staging" /\ keys # {}', r'phase \in {"staging","check1"} /\ keys # {}', "NoPartialPublication")),
        ("AdvancedPeerLifecycle", ("MutexAvailable == TRUE", "MutexAvailable == (Closing = {})", "OtherNodeCanBorrow")),
        ("AdvancedPeerLifecycle", ('IF handoff[i] = "abandoned"', "IF FALSE", "NoCancelledHandoff")),
        ("AdvancedPeerLifecycle", (r"i \in Queued /\ AdapterUsers = {}", r"i \in Queued", "SingleAdapterOpen")),
        ("AdvancedPeerLifecycle", (r'i \in Queued /\ Release(3, FALSE)',
                                  r'i \in Queued /\ AdapterUsers = {} /\ Release(3, FALSE)', "CancelledCallersCanLeave")),
        ("AdvancedPeerLifecycle", ('CancelOpening(i) ==\n    /\\ handoff[i] = "opening"',
                                  'CancelOpening(i) ==\n    /\\ FALSE /\\ handoff[i] = "opening"', "CancelledCallersCanLeave")),
        ("AdvancedPeerLifecycle", (r'''THEN /\ Release(3, FALSE) /\ handoff' = [handoff EXCEPT ![i] = "discarded"]''',
                                  r'''THEN /\ UNCHANGED poolVars /\ handoff' = [handoff EXCEPT ![i] = "discarded"]''',
                                  "CancelledLeaseReleased")),
        ("AdvancedPeerLifecycle", (r'''/\ reaping = {} /\ pool' = "returned"''',
                                  r'''/\ TRUE /\ pool' = "returned"''', "RetirementBarrier")),
        ("AdvancedPeerLifecycle", (r'''reaping' = IF refs[h] = 1 /\ pool = "open" THEN reaping \cup {h} ELSE reaping''',
                                  "reaping' = reaping", "RetirementBarrier")),
        ("AdvancedPeerLifecycle", (r"reaping' = reaping \cup IdlePeers", "reaping' = reaping", "RetirementBarrier")),
        ("AdvancedPeerLifecycle", ("CancelStream(h) == Release(h, FALSE)", "CancelStream(h) == Release(h, TRUE)", "CancellationKeepsPeer")),
        ("AdvancedPeerLifecycle", (r"IF h \in IdlePeers /\ t = idle[h]", r"IF h \in IdlePeers", "StaleTimerHarmless")),
        ("PacketGateway", ('CanAccept == listener = "open"','CanAccept == listener \\in {"open","closing"}','ListenerSealed')),
        ("PacketGateway", ('CanAdmit == peer = "live"','CanAdmit == peer \\in {"live","draining"}','AdmissionSealed')),
        ("PacketGateway", (r'peer = "draining" /\ workers = Idle /\ writing = {}',r'peer = "draining" /\ writing = {}','WorkerBarrier')),
        ("PacketGateway", ('CanWrite == writing = {}','CanWrite == TRUE','FrameIntegrity')),
        ("PacketGateway", (r'listener = "joining" /\ peer = "none"',r'listener = "joining"','Drained')),
        ("SystemRoutes", ('IF valid THEN "authorized"', 'IF TRUE THEN "authorized"', 'Authorized')),
        ("SystemRoutes", ('phase="setup" /\\ ~cancelled /\\ h', 'phase="setup" /\\ h', 'NoLateClaims')),
        ("SystemRoutes", ('IF table[h]="utun" THEN "absent" ELSE table[h]', '"absent"', 'ExternalOwnership')),
        ("SystemRoutes", ('IF table[h]="utun" THEN "absent" ELSE table[h]', 'table[h]', 'Restored')),
        ("SystemRoutes", ('phase="setup" /\\ ~cancelled /\\ writes=Hosts', 'phase="setup" /\\ ~cancelled', 'ReadyAfterSetup')),
        ("PonteBridge", ("IF Usable(pending,debug) THEN pending ELSE active", "pending", "ActiveValid")),
        ("PonteBridge", ('IF ok THEN "proxied" ELSE "failed"', 'IF ok THEN "proxied" ELSE "direct"', "NoFailedCloudDirect")),
        ("NativeStore", (r"accept == live /\ gen=owner /\ unchanged", r"accept == live /\ gen=owner", "FreshReadsAndWrites")),
        ("NativeScript", (r'phase[j]="reaped" /\ (live /\ owner[j]=gen)', r'phase[j]="reaped" /\ TRUE', "CurrentResult")),
        ("DomainRuleOrder", ("IF @=None THEN n+1 ELSE @", "n+1", "SameFirstRule")),
        ("ScriptCallbacks", ("Cardinality(Pending) < Slots", "TRUE", "Capacity")),
        ("ScriptCallbacks", ('live /\\ phase[c] = "queued"', 'phase[c] = "queued"', "NoLateDispatch")),
        ("SnellWorker", (r"LET expired == Active = {} /\ n = serial IN", "LET expired == TRUE IN", "ActiveWorker")),
        ("SnellWorker", (r"/\ k = configured", r"/\ TRUE", "CarrierPinned")),
        ("DeviceAdmission", (r"LET ok == ~stopping /\ verified[r] = generation IN", "LET ok == ~stopping IN", "AdmissionVerified")),
        ("EnhancedAttribution", (r"IF local /\ enabled THEN", "IF enabled THEN", "PrivateListener")),
        ("EnhancedAttribution", ("IF proof = Binding\n", "IF TRUE\n", "TrustedServer")),
        ("EnhancedAttribution", (r"IF proof = Binding /\ body = s.origin", "IF body = s.origin", "TrustedOrigin")),
        ("EnhancedAttribution", (r"IF proof = Binding /\ body = s.origin", "IF proof = Binding", "TrustedOrigin")),
        ("EnhancedAttribution", (r"first == s.pinned = 0 /\ tagged", "first == s.pinned = 0", "AuthenticatedPin")),
        ("EnhancedAttribution", (r"deliver == tagged /\ (first \/ port = s.pinned)", "deliver == tagged", "BoundDatagram")),
        ("EnhancedAttribution", ("Original(subject) == subject", 'Original(subject) == IF subject = "unknown" THEN "relay" ELSE subject', "RoutingIdentity")),
        ("EnhancedFlow", ('IF requests[t]="fresh" THEN (IF ok','IF TRUE THEN (IF ok','StaleSafe')),
        ("EnhancedFlow", ("Once(n) == IF n=0 THEN n+1 ELSE n", "Once(n) == n+1", "OneClose")),
        ("SmartAffinity", ("accepted == valid", "accepted == TRUE", "CurrentFeedbackOnly")),
        ("ModuleOverlay", (r'phase="idle" /\ drafts[e]=visible /\ v', r'phase="idle" /\ drafts[e] # Empty /\ v', "FreshEditor")),
        ("DHCPLease", ("published'=next","published'=published","Persistence")),
        ("ScriptJobs", (r"(live /\ owner[j]=gen)", "TRUE", "CurrentWrites")),
        ("ScriptJobs", (r'live /\ phase[j]="idle"', r'phase[j]="idle"', "Sealed")),
        ("ScriptJobs", ("disk'=value'", "disk'=disk", "AtomicStore")),
        ("H2Pool", ("publish => ~retired", "TRUE", "NoGrantsAfterRetire")),
        ("H2Pool", (r"IF phase[p] = Live /\ count[p] = 0 /\ idle[p] = t",
                    r"IF phase[p] = Live /\ count[p] = 0", "StaleCallbackHarmless")),
        ("RuleSnapshot", (r"reader.resource \subseteq reader.view", r"reader.resource \subseteq versions[reader.gen]", "OneSnapshotPerDecision")),
        ("RuleSnapshot", (r"g=active /\ g \notin retired", "TRUE", "RetiredSnapshotFrozen")),
        ("RuleSnapshot", (r"versions EXCEPT ![g]=@ \cup {r}", "versions EXCEPT ![g]={r}", "NoLostPublications")),
        ("RuleSnapshot", ("!.used=reader.choice", "!.used=selected", "SelectionAtAdmission")),
        ("ProfileSwitch", (r"core' = Off /\ txn' = Blank /\ jobs' = Revoke(jobs,None)",
                           r"core' = core /\ txn' = Blank /\ jobs' = Revoke(jobs,None)", "CoreAgreement")),
        ("ProfileSwitch", (r'IF jobs[i].state = "fresh" /\ txn.phase = "idle"',
                           r'IF txn.phase = "idle"', "StaleSafe")),
    ]
    controls.extend(("GeoCountrySwitch", mutation) for mutation in GEO_COUNTRY_CONTROLS)
    controls.extend(("SmartRecovery", m) for m in RECOVERY_CONTROLS)
    report = {"models": results, "negative_controls": [run(name, mutation) for name, mutation in controls]}
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
