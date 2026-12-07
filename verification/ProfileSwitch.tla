---------------------------- MODULE ProfileSwitch ----------------------------
EXTENDS Naturals

(*
Maps to Engine.applyProfile, refreshRemoteProfile, beginDownload, start/stop
and ProfileStore.replaceFile. The modeled storage owner is this app instance.
Names A/B and revisions 0/1 are representative, reusable values (including
ABA). Requests one/two can finish in either order. A revoked UUID is abstracted
by "stale": it can never become current again. The core is managed exclusively
by this GUI for configuration reload. HTTP reads and unrelated settings are
outside the model. CLI writes, power-loss durability, hostile file mutation,
and semantics of network traffic are outside these assertions.

A reload can act on the helper before its response returns. GUI and durable
selection move together after acknowledgement; pre-publication 4xx,
validation errors, lost replies and file replacement errors are distinct
outcomes. Disk commit is one atomic rename, followed by synchronously updating
the GUI on the main actor with no await. Close/restart reloads from the durable
pointer. In-flight network work can outlive a stop.
*)
Profiles == {"A", "B"}
Revs == {0, 1}
Requests == {"one", "two"}
Off == [name |-> "off", rev |-> 0]
None == "none"
Version(n,v) == [name |-> n, rev |-> v]
Versions == [name : Profiles, rev : Revs]
Blank == [phase |-> "idle", name |-> "A", rev |-> 0, activate |-> FALSE, write |-> FALSE]
Empty == [state |-> "empty", name |-> "A"]
Phases == {"idle", "validate", "sent", "applied", "invalid"}

VARIABLES disk, selected, ui, core, txn, jobs
vars == <<disk, selected, ui, core, txn, jobs>>
Committed == Version(selected, disk[selected])
Candidate == Version(txn.name, txn.rev)

Init == /\ disk = [n \in Profiles |-> 0]
        /\ selected = "A"
        /\ ui = Committed
        /\ core = Off
        /\ txn = Blank
        /\ jobs = [i \in Requests |-> Empty]

Revoke(j, n) == [i \in Requests |->
   IF j[i].state = "fresh" /\ (n = None \/ j[i].name = n)
   THEN [j[i] EXCEPT !.state = "stale"] ELSE j[i]]
Begin(n,v,activate,write) == [phase |-> "validate", name |-> n, rev |-> v, activate |-> activate, write |-> write]

Start == /\ core = Off /\ txn.phase = "idle"
         /\ core' = Committed /\ jobs' = Revoke(jobs, None)
         /\ UNCHANGED <<disk, selected, ui, txn>>

Stop == /\ core' = Off /\ jobs' = Revoke(jobs, None)
        /\ txn' = IF txn.phase = "idle" THEN Blank ELSE [txn EXCEPT !.phase = "invalid"]
        /\ UNCHANGED <<disk, selected, ui>>

LocalChange == /\ txn.phase = "idle"
               /\ \/ \E n \in Profiles: txn' = Begin(n,disk[n],TRUE,FALSE)
                  \/ \E v \in Revs: txn' = Begin(selected,v,TRUE,TRUE)
               /\ UNCHANGED <<disk, selected, ui, core, jobs>>

Launch(i,n) == /\ txn.phase = "idle" /\ jobs[i].state = "empty"
               /\ jobs' = [Revoke(jobs,n) EXCEPT ![i] = [state |-> "fresh", name |-> n]]
               /\ UNCHANGED <<disk, selected, ui, core, txn>>

DownloadReturn(i) ==
    /\ jobs[i].state # "empty"
    /\ jobs' = [jobs EXCEPT ![i] = Empty]
    /\ IF jobs[i].state = "fresh" /\ txn.phase = "idle"
       THEN \E v \in Revs: txn' = Begin(jobs[i].name,v,jobs[i].name = selected,TRUE)
       ELSE UNCHANGED txn
    /\ UNCHANGED <<disk, selected, ui, core>>

Reject == /\ txn.phase \in {"validate","sent","invalid"}
          /\ txn' = Blank /\ UNCHANGED <<disk, selected, ui, core, jobs>>
Send == /\ txn.phase = "validate" /\ txn.activate /\ core # Off
        /\ txn' = [txn EXCEPT !.phase = "sent"]
        /\ UNCHANGED <<disk, selected, ui, core, jobs>>
ApplyAtCore == /\ txn.phase = "sent"
               /\ core' = Candidate /\ txn' = [txn EXCEPT !.phase = "applied"]
               /\ UNCHANGED <<disk, selected, ui, jobs>>

\* A lost response or failure of the final rename cannot tell the GUI that the
\* previous helper state is still in force. Stop the uncertain helper.
Uncertain == /\ txn.phase \in {"sent", "applied"}
             /\ core' = Off /\ txn' = Blank /\ jobs' = Revoke(jobs,None)
             /\ UNCHANGED <<disk, selected, ui>>

Publish == /\ (txn.phase = "applied" \/ (txn.phase = "validate" /\ (core = Off \/ ~txn.activate)))
           /\ disk' = IF txn.write THEN [disk EXCEPT ![txn.name] = txn.rev] ELSE disk
           /\ selected' = IF txn.activate THEN txn.name ELSE selected
           /\ ui' = IF txn.activate THEN Candidate ELSE ui
           /\ jobs' = IF txn.write THEN Revoke(jobs,txn.name) ELSE jobs
           /\ txn' = Blank /\ UNCHANGED core

Next == Start \/ Stop \/ LocalChange \/ Reject \/ Send \/ ApplyAtCore \/ Publish \/ Uncertain
        \/ (\E i \in Requests, n \in Profiles: Launch(i,n))
        \/ (\E i \in Requests: DownloadReturn(i))
Spec == Init /\ [][Next]_vars

TypeOK == /\ disk \in [Profiles -> Revs] /\ selected \in Profiles /\ ui \in Versions
          /\ core \in Versions \cup {Off}
          /\ txn \in [phase: Phases, name: Profiles, rev: Revs, activate: BOOLEAN, write: BOOLEAN]
          /\ jobs \in [Requests -> [state: {"fresh","stale","empty"},name: Profiles]]

DurableAgreement == ui = Committed
CoreAgreement == core = Off \/ IF txn.phase = "applied" THEN core = Candidate ELSE core = Committed
OneOwner == \A i,j \in Requests:
  (jobs[i].state = "fresh" /\ jobs[j].state = "fresh" /\ jobs[i].name = jobs[j].name) => i = j
StoppedTransactions == txn.phase = "invalid" => core = Off

\* A late callback clears its own slot only. This action property is checked
\* over every transition, including after the GUI has restarted the helper.
StaleSafe == [][(\E i \in Requests: jobs[i].state = "stale" /\ jobs'[i].state = "empty")
                  => UNCHANGED <<disk, selected, ui, core, txn>>]_vars

SessionFencesDownloads == [][((core = Off) # (core' = Off))
    => (\A i \in Requests : jobs[i].state = "fresh" => jobs'[i].state = "stale")]_vars

=============================================================================
