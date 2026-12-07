-------------------------- MODULE GeoCountrySwitch --------------------------
EXTENDS Naturals

Jobs == {1, 2}
Readers == {1, 2}
Countries == 0..3  \* 0 is the initial database, 1/2 are downloads, 3 is the next profile.
EmptyJob == [phase |-> "idle", base |-> 0, finishedAt |-> 0, valid |-> FALSE]
EmptyReader == [phase |-> "idle", first |-> 0, second |-> 0]

VARIABLES revision, reloaded, country, jobs, readers, session, bytes
vars == <<revision, reloaded, country, jobs, readers, session, bytes>>

Init == /\ revision = 1 /\ reloaded = FALSE /\ country = 0
        /\ jobs = [j \in Jobs |-> EmptyJob] /\ readers = [r \in Readers |-> EmptyReader]
        /\ session = FALSE /\ bytes = 0

\* The caller captures /configs.revision before slow download and validation.
Start(j) == /\ jobs[j].phase = "idle"
            /\ jobs' = [jobs EXCEPT ![j].phase = "pending", ![j].base = revision]
            /\ UNCHANGED <<revision, reloaded, country, readers, session, bytes>>

\* The final revision check, pointer store and revision increment are under
\* the runtime lock. "valid" abstracts a verified, uncancelled candidate.
Finish(j, valid) ==
    /\ jobs[j].phase = "pending"
    /\ LET publish == valid /\ jobs[j].base = revision
       IN /\ jobs' = [jobs EXCEPT ![j].phase = IF publish THEN "published" ELSE "rejected",
                                ![j].finishedAt = revision, ![j].valid = valid]
          /\ IF publish
                THEN /\ country' = j /\ revision' = revision + 1
                ELSE /\ country' = country /\ revision' = revision
    /\ session' = session /\ bytes' = bytes
    /\ UNCHANGED <<reloaded, readers>>

\* A competing full configuration reload installs its own default database.
Reload == /\ ~reloaded /\ reloaded' = TRUE /\ revision' = revision + 1 /\ country' = 3
          /\ UNCHANGED <<jobs, readers, session, bytes>>

\* Model two overlapping Decide calls. At the pin point the first lookup
\* observes the current database. A subsequent lookup uses the pinned view.
BeginDecision(r) == /\ readers[r].phase = "idle"
                    /\ readers' = [readers EXCEPT ![r].phase = "reading", ![r].first = country]
                    /\ UNCHANGED <<revision, reloaded, country, jobs, session, bytes>>
EndDecision(r) == /\ readers[r].phase = "reading"
                  /\ readers' = [readers EXCEPT ![r].phase = "done", ![r].second = readers[r].first]
                  /\ UNCHANGED <<revision, reloaded, country, jobs, session, bytes>>

\* One representative live connection and a bounded cumulative byte counter.
ToggleSession == /\ session' = ~session
                 /\ UNCHANGED <<revision, reloaded, country, jobs, readers, bytes>>
Transfer == /\ session /\ bytes = 0 /\ bytes' = 1
            /\ UNCHANGED <<revision, reloaded, country, jobs, readers, session>>

Next == (\E j \in Jobs : Start(j) \/ (\E v \in BOOLEAN : Finish(j, v)))
        \/ (\E r \in Readers : BeginDecision(r) \/ EndDecision(r))
        \/ Reload \/ ToggleSession \/ Transfer
Spec == Init /\ [][Next]_vars

TypeOK == /\ revision \in 1..4 /\ reloaded \in BOOLEAN /\ country \in Countries
          /\ jobs \in [Jobs -> [phase : {"idle", "pending", "published", "rejected"},
                               base : 0..4, finishedAt : 0..4, valid : BOOLEAN]]
          /\ readers \in [Readers -> [phase : {"idle", "reading", "done"}, first : Countries, second : Countries]]
          /\ session \in BOOLEAN /\ bytes \in 0..1
CurrentRevisionOnly == \A j \in Jobs : jobs[j].phase = "published" => jobs[j].base = jobs[j].finishedAt
ValidatedOnly == \A j \in Jobs : jobs[j].phase = "published" => jobs[j].valid
ValidCurrentUpdateAccepted == \A j \in Jobs : jobs[j].phase = "rejected" => ~(jobs[j].valid /\ jobs[j].base = jobs[j].finishedAt)
OneWinnerPerRevision == \A i,j \in Jobs : i # j /\ jobs[i].phase = "published" /\ jobs[j].phase = "published"
                                          => jobs[i].base # jobs[j].base
DecisionKeepsSnapshot == \A r \in Readers : readers[r].phase = "done" => readers[r].second = readers[r].first

CompletesAs(j, outcome) == jobs[j].phase = "pending" /\ jobs'[j].phase = outcome
Completes == \E j \in Jobs : CompletesAs(j, "published") \/ CompletesAs(j, "rejected")
RejectedPreservesView == [][(\E j \in Jobs : CompletesAs(j, "rejected")) => UNCHANGED <<country, revision>>]_vars
SuccessfulInstall == [][\A j \in Jobs : CompletesAs(j, "published") => country' = j]_vars
PinsCurrentCountry == [][\A r \in Readers : readers[r].phase = "idle" /\ readers'[r].phase = "reading"
                                            => readers'[r].first = country]_vars
SessionPreserved == [][Completes => UNCHANGED session]_vars
CounterPreserved == [][Completes => UNCHANGED bytes]_vars
=============================================================================
