----------------------------- MODULE RuleSnapshot ----------------------------
EXTENDS Naturals, FiniteSets, TLC

\* Each resource begins at revision 0 and can advance independently to 1.
\* Membership in a set of resource IDs encodes the corresponding revision 1.
\* This models publication and manual policy selection, not DNS or wire bytes.
CONSTANT Resources
ASSUME Resources # {}
Gens == {1,2}
Leaves == {"Direct","Proxy"}
Idle == [stage |-> "idle", gen |-> 0, choice |-> "Direct", view |-> {},
         resource |-> {}, first |-> FALSE, second |-> FALSE, used |-> "Direct"]

VARIABLES active, selected, versions, committed, frozen, retired, pending, candidate, reader
vars == <<active,selected,versions,committed,frozen,retired,pending,candidate,reader>>

Init == /\ active = 1 /\ selected = "Direct" /\ candidate = FALSE
        /\ versions = [g \in Gens |-> {}] /\ committed = versions /\ frozen = versions
        /\ retired = {} /\ pending = {} /\ reader = Idle

\* Runtime.Dial takes the generation and a cloned selection under its admission lock.
Admit == /\ active # 0 /\ reader.stage = "idle"
         /\ reader' = [reader EXCEPT !.stage="admitted", !.gen=active, !.choice=selected]
         /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,pending,candidate>>

\* Decide loads the generation's immutable map once, after admission.
Pin == /\ reader.stage = "admitted"
       /\ reader' = [reader EXCEPT !.stage="pinned", !.view=versions[reader.gen]]
       /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,pending,candidate>>

First(r) == /\ reader.stage = "pinned" /\ r \in Resources
            /\ reader' = [reader EXCEPT !.stage="first", !.resource={r}, !.first=(r \in reader.view)]
            /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,pending,candidate>>

\* A logical predicate can consult the same resource on both sides of NOT.
\* ResolvePolicy receives the cloned group selection, even when a choice changed.
Second == /\ reader.stage = "first"
          /\ reader' = [reader EXCEPT !.stage="done", !.second= (reader.resource \subseteq reader.view),
                                      !.used=reader.choice]
          /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,pending,candidate>>

Release == /\ reader.stage # "idle" /\ reader'=Idle
           /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,pending,candidate>>

Choose == /\ active # 0 /\ selected' \in Leaves \ {selected}
          /\ UNCHANGED <<active,versions,committed,frozen,retired,pending,candidate,reader>>

\* Fetch and parsing can finish out of order, even after cancellation.
Start(g,r) == /\ active=g /\ r \notin versions[g] /\ <<g,r>> \notin pending
              /\ pending'=pending \cup {<<g,r>>}
              /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,candidate,reader>>

Finish(g,r) == /\ <<g,r>> \in pending /\ pending'=pending \ {<<g,r>>}
               /\ \/ /\ g=active /\ g \notin retired
                     \* The copy-on-write update overlays the latest table under c.mu.
                     /\ versions'=[versions EXCEPT ![g]=@ \cup {r}]
                     /\ committed'=[committed EXCEPT ![g]=@ \cup {r}]
                  \/ UNCHANGED <<versions,committed>> \* failed parse/fetch or stale result
               /\ UNCHANGED <<active,selected,frozen,retired,candidate,reader>>

BeginReload == /\ active = 1 /\ ~candidate /\ candidate'=TRUE
               /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,pending,reader>>

FailReload == /\ candidate /\ candidate'=FALSE
              /\ UNCHANGED <<active,selected,versions,committed,frozen,retired,pending,reader>>

Reload == /\ candidate /\ active=1 /\ active'=2 /\ candidate'=FALSE
          /\ frozen'=[frozen EXCEPT ![active]=versions[active]] /\ retired'=retired \cup {active}
          /\ UNCHANGED <<selected,versions,committed,pending,reader>>

Stop == /\ active # 0 /\ active'=0 /\ candidate'=FALSE
        /\ frozen'=[frozen EXCEPT ![active]=versions[active]] /\ retired'=retired \cup {active}
        /\ UNCHANGED <<selected,versions,committed,pending,reader>>

Next == Admit \/ Pin \/ (\E r \in Resources : First(r)) \/ Second \/ Release \/ Choose
        \/ (\E g \in Gens, r \in Resources : Start(g,r) \/ Finish(g,r))
        \/ BeginReload \/ FailReload \/ Reload \/ Stop
Spec == Init /\ [][Next]_vars

TypeOK == /\ active \in Gens \cup {0} /\ selected \in Leaves /\ candidate \in BOOLEAN
          /\ versions \in [Gens -> SUBSET Resources] /\ committed \in [Gens -> SUBSET Resources]
          /\ frozen \in [Gens -> SUBSET Resources] /\ retired \subseteq Gens
          /\ pending \subseteq (Gens \X Resources)
          /\ reader.stage \in {"idle","admitted","pinned","first","done"}
          /\ reader.gen \in Gens \cup {0} /\ reader.choice \in Leaves /\ reader.used \in Leaves
          /\ reader.view \subseteq Resources /\ reader.resource \subseteq Resources
          /\ reader.first \in BOOLEAN /\ reader.second \in BOOLEAN
NoLostPublications == versions=committed
RetiredSnapshotFrozen == \A g \in retired : versions[g]=frozen[g]
ActiveNotRetired == active \notin retired
ReaderOwnsGeneration == reader.stage # "idle" => reader.gen \in Gens /\ reader.view \subseteq committed[reader.gen]
OneSnapshotPerDecision == reader.stage = "done" => reader.first=reader.second
SelectionAtAdmission == reader.stage = "done" => reader.used=reader.choice
=============================================================================
