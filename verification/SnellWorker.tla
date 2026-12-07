-------------------------- MODULE SnellWorker --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Requests, Carriers, Sockets, None, Idle
VARIABLES retired, process, phase, serial, pending, configured, requested, wire, route
vars == <<retired,process,phase,serial,pending,configured,requested,wire,route>>
Active == {r \in Requests : phase[r] = "open"}
Ready == {s \in Sockets : wire[s] = Idle}
Empty == [s \in Sockets |-> None]
Init == /\ retired = FALSE /\ process = FALSE /\ serial = 0 /\ pending = {}
        /\ configured \in Carriers /\ requested = [r \in Requests |-> None]
        /\ phase = [r \in Requests |-> "new"] /\ wire = Empty /\ route = Empty
Acquire(r,k,s) == /\ ~retired /\ phase[r] = "new" /\ k = configured
                  /\ IF Ready # {} THEN s \in Ready ELSE wire[s] = None
                  /\ requested' = [requested EXCEPT ![r] = k]
                  /\ phase' = [phase EXCEPT ![r] = "open"] /\ serial' = serial+1
                  /\ wire' = [wire EXCEPT ![s] = r]
                  /\ route' = IF wire[s] = None THEN [route EXCEPT ![s] = configured] ELSE route
                  /\ process' = TRUE /\ UNCHANGED <<retired,pending,configured>>
Release(r,s) == /\ r \in Active /\ wire[s] = r /\ phase' = [phase EXCEPT ![r] = "done"]
                /\ LET last == Active = {r} IN
                     /\ process' = IF retired /\ last THEN FALSE ELSE process
                     /\ pending' = IF ~retired /\ last THEN pending \cup {serial} ELSE pending
                     /\ \E available \in BOOLEAN :
                         /\ wire' = IF retired /\ last THEN Empty ELSE [wire EXCEPT ![s] = IF available THEN Idle ELSE None]
                         /\ route' = IF retired /\ last THEN Empty ELSE IF available THEN route ELSE [route EXCEPT ![s] = None]
                /\ UNCHANGED <<retired,serial,configured,requested>>
Fire(n) == /\ n \in pending /\ pending' = pending \ {n}
           /\ LET expired == Active = {} /\ n = serial IN
                 /\ process' = IF expired THEN FALSE ELSE process
                 /\ wire' = IF expired THEN Empty ELSE wire
                 /\ route' = IF expired THEN Empty ELSE route
           /\ UNCHANGED <<retired,phase,serial,configured,requested>>
Retire == /\ ~retired /\ retired' = TRUE
          /\ process' = IF Active = {} THEN FALSE ELSE process
          /\ wire' = IF Active = {} THEN Empty ELSE wire
          /\ route' = IF Active = {} THEN Empty ELSE route
          /\ UNCHANGED <<phase,serial,pending,configured,requested>>
Next == \/ \E r \in Requests, k \in Carriers, s \in Sockets : Acquire(r,k,s) \/ Release(r,s)
        \/ \E n \in pending : Fire(n)
        \/ Retire \/ UNCHANGED vars
Spec == /\ Init /\ [][Next]_vars /\ \A r \in Requests, s \in Sockets : WF_vars(Release(r,s))
TypeOK == /\ retired \in BOOLEAN /\ process \in BOOLEAN /\ wire \in [Sockets -> Requests \cup {None,Idle}]
          /\ phase \in [Requests -> {"new","open","done"}]
          /\ serial \in 0..Cardinality(Requests) /\ pending \subseteq 1..serial
CarrierPinned == \A s \in Sockets : /\ wire[s] # None => route[s] = configured
                                    /\ wire[s] \in Requests => route[s] = requested[wire[s]]
ActiveWorker == /\ Active # {} => process
                /\ \A r \in Active : Cardinality({s \in Sockets : wire[s] = r}) = 1
                /\ ~process => wire = Empty
NoLateLease == [][retired => Active' \subseteq Active]_vars
Drains == retired ~> ~process
=============================================================================
