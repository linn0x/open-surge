------------------------- MODULE SubscriptionPublish -------------------------
EXTENDS Naturals

(*
PolicySubscriptionStore.stage/cachedCandidate and commit. One focal batch has
two distinct canonical URLs (ProfileSubscriptions.prepare deduplicates URLs).
The third key is unrelated. Stage reads may interleave with another publisher
between any two candidates or after effective-profile validation. A competing
single-key or multi-key commit is represented at its atomic manifest rename.
Each key has at most one competing rename. "ours" denotes this URL's per-flight
UUID; a second caller sharing that flight may publish the same UUID first.
"startedAt" records the manifest revision when a shared download began. A
late caller may see a different manifest and must start a fresh download.
"other" is distinct even if the downloaded bytes would have the same digest.
A later same-store flight can supersede the focal one without publishing.

The focal publisher takes the directory flock, edits a private copy one key at
a time in one fixed order (key labels are interchangeable), then renames once.
It can fail before rename. The model observes the manifest, not orphaned blobs,
wall time, per-byte validation, IO durability, malicious edits or process death.
Absent cache on a failed download yields no candidate and never reaches commit.
*)
Batch == 1..2
Keys == 1..3
Revisions == {"absent","old","ours","other"}
Modes == {"fetched","reused","offline"}
Empty == [kind |-> "empty", base |-> "absent"]
Blank == [k \in Keys |-> "absent"]

VARIABLES manifest, candidate, latest, startedAt, phase, atLock, working
vars == <<manifest,candidate,latest,startedAt,phase,atLock,working>>

Init == /\ manifest \in [Keys -> {"absent","old"}]
        /\ candidate = [k \in Batch |-> Empty]
        /\ latest = [k \in Batch |-> FALSE]
        /\ startedAt = [k \in Batch |-> "none"]
        /\ phase = "staging" /\ atLock = Blank /\ working = Blank

EarlyDownload(k) ==
    /\ phase = "staging" /\ candidate[k] = Empty /\ startedAt[k] = "none"
    /\ startedAt' = [startedAt EXCEPT ![k] = manifest[k]]
    /\ UNCHANGED <<manifest,candidate,latest,phase,atLock,working>>

Capture(k,m) ==
    /\ phase = "staging" /\ candidate[k] = Empty
    /\ m = "fetched" \/ manifest[k] # "absent"
    /\ candidate' = [candidate EXCEPT ![k] = [kind |-> m, base |-> manifest[k]]]
    /\ latest' = [latest EXCEPT ![k] = (m = "fetched")]
    /\ LET share == startedAt[k] # "none" /\ startedAt[k] = manifest[k]
       IN startedAt' = IF m = "fetched" /\ ~share
                       THEN [startedAt EXCEPT ![k] = manifest[k]] ELSE startedAt
    /\ UNCHANGED <<manifest,phase,atLock,working>>

Supersede(k) ==
    /\ phase = "staging" /\ latest[k]
    /\ latest' = [latest EXCEPT ![k] = FALSE]
    /\ UNCHANGED <<manifest,candidate,startedAt,phase,atLock,working>>

Compete(keys,revs) ==
    /\ phase = "staging" /\ keys # {}
    /\ \A k \in keys : manifest[k] \in {"old","absent"}
    /\ \A k \in keys : revs[k] = "other" \/
          (IF k \in Batch THEN candidate[k].kind = "fetched" /\ latest[k]
                               /\ manifest[k] = candidate[k].base ELSE FALSE)
    /\ manifest' = [k \in Keys |-> IF k \in keys THEN revs[k] ELSE manifest[k]]
    /\ UNCHANGED <<candidate,latest,startedAt,phase,atLock,working>>

Lock == /\ phase = "staging" /\ \A k \in Batch : candidate[k] # Empty
        /\ atLock' = manifest /\ working' = manifest /\ phase' = "check1"
        /\ UNCHANGED <<manifest,candidate,latest,startedAt>>

Check(k) ==
    LET c == candidate[k]
        matches == working[k] = c.base
        ok == CASE c.kind = "fetched" -> working[k] = "ours" \/ (latest[k] /\ matches)
                [] c.kind = "reused"  -> matches
                [] OTHER              -> matches
        nextCopy == IF ok /\ c.kind = "fetched"
                    THEN [working EXCEPT ![k] = "ours"] ELSE working
    IN  /\ phase = IF k=1 THEN "check1" ELSE "check2"
        /\ working' = nextCopy
        /\ manifest' = manifest
        /\ phase' = IF ~ok THEN "conflict" ELSE IF k=1 THEN "check2" ELSE "ready"
        /\ UNCHANGED <<atLock,candidate,latest,startedAt>>

Finish ==
    /\ phase = "ready"
    /\ \/ /\ phase' = "accepted" /\ manifest' = working
       \/ /\ phase' = "ioError" /\ manifest' = atLock /\ working # atLock
    /\ UNCHANGED <<atLock,working,candidate,latest,startedAt>>

Next == (\E k \in Batch, m \in Modes : Capture(k,m))
        \/ (\E k \in Batch : EarlyDownload(k) \/ Supersede(k) \/ Check(k))
        \/ (\E keys \in SUBSET Keys : \E revs \in [keys -> {"ours","other"}] : Compete(keys,revs))
        \/ Lock \/ Finish
Spec == Init /\ [][Next]_vars

TypeOK == /\ manifest \in [Keys -> Revisions] /\ atLock \in [Keys -> Revisions]
          /\ working \in [Keys -> Revisions] /\ latest \in [Batch -> BOOLEAN]
          /\ startedAt \in [Batch -> Revisions \cup {"none"}]
          /\ candidate \in [Batch -> [kind : Modes \cup {"empty"}, base : Revisions]]
          /\ phase \in {"staging","check1","check2","ready","accepted","conflict","ioError"}

NoPartialPublication == phase \notin {"staging","accepted"} => manifest = atLock
ReusedSnapshotCurrent == phase = "accepted" =>
    \A k \in Batch : candidate[k].kind = "reused" => candidate[k].base = atLock[k]
OfflineSnapshotCurrent == phase = "accepted" =>
    \A k \in Batch : candidate[k].kind = "offline" => candidate[k].base = atLock[k]
FetchedSnapshotCurrent == phase = "accepted" =>
    \A k \in Batch : candidate[k].kind = "fetched" => atLock[k] \in {candidate[k].base,"ours"}
AcceptedFlightSnapshot == phase = "accepted" =>
    \A k \in Batch : candidate[k].kind = "fetched" => startedAt[k] = candidate[k].base
CurrentFlightOnly == phase = "accepted" =>
    \A k \in Batch : candidate[k].kind = "fetched" => latest[k] \/ atLock[k] = "ours"
CompleteManifest == phase = "accepted" =>
    manifest = [k \in Keys |-> IF k \in Batch
                                THEN IF candidate[k].kind = "fetched" THEN "ours" ELSE atLock[k]
                                ELSE atLock[k]]
ConflictHasCause == phase = "conflict" =>
    \E k \in Batch :
      IF candidate[k].kind = "fetched"
      THEN atLock[k] # "ours" /\ (~latest[k] \/ atLock[k] # candidate[k].base)
      ELSE atLock[k] # candidate[k].base
=============================================================================
