--------------------------- MODULE ScriptCallbacks --------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Calls, Slots
VARIABLES live, phase
vars == <<live, phase>>
Pending == {c \in Calls : phase[c] \in {"fetch", "queued"}}
Init == /\ live = TRUE /\ phase = [c \in Calls |-> "idle"]
Admit(c) == /\ live /\ phase[c] = "idle" /\ Cardinality(Pending) < Slots
            /\ phase' = [phase EXCEPT ![c] = "fetch"] /\ UNCHANGED live
Enqueue(c) == /\ phase[c] = "fetch"
              /\ phase' = [phase EXCEPT ![c] = "queued"] /\ UNCHANGED live
Invoke(c) == /\ live /\ phase[c] = "queued"
             /\ phase' = [phase EXCEPT ![c] = "delivered"] /\ UNCHANGED live
Cancel == /\ live /\ live' = FALSE /\ UNCHANGED phase
Discard(c) == /\ ~live /\ c \in Pending
              /\ phase' = [phase EXCEPT ![c] = "dropped"] /\ UNCHANGED live
Next == Cancel \/ (\E c \in Calls : Admit(c) \/ Enqueue(c) \/ Invoke(c) \/ Discard(c))
Spec == Init /\ [][Next]_vars /\ (\A c \in Calls : WF_vars(Discard(c)))
Capacity == Cardinality(Pending) <= Slots
NoLateDispatch == [][\A c \in Calls :
                  (phase[c] # "delivered" /\ phase'[c] = "delivered") => live]_vars
Drained == ~live ~> Pending = {}
=============================================================================
