----------------------------- MODULE CoreLifecycle -----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Clients, Ops, MaxReload
VARIABLES phase, bound, generation, flow, snapshot, chosen, work, total,
          archived, sealedWith
vars == <<phase,bound,generation,flow,snapshot,chosen,work,total,archived,sealedWith>>
Listeners == {"proxy","api"}
FlowStates == {"fresh","dialing","live","closing","ended","aborted"}
Workers == Clients \X Ops
Init ==
    /\ phase = "boot" /\ bound = {} /\ generation = 1
    /\ flow = [i \in Clients |-> "fresh"]
    /\ snapshot = [i \in Clients |-> 0] /\ chosen = snapshot
    /\ work = [x \in Workers |-> "idle"]
    /\ total = [o \in Ops |-> 0]
    /\ archived = [i \in Clients |-> {}] /\ sealedWith = {}
Bind ==
    /\ phase = "boot" /\ bound # Listeners
    /\ \E l \in Listeners \ bound: bound' = bound \cup {l}
    /\ UNCHANGED <<phase,generation,flow,snapshot,chosen,work,total,archived,sealedWith>>
Publish ==
    /\ phase = "boot" /\ bound = Listeners /\ phase' = "running"
    /\ UNCHANGED <<bound,generation,flow,snapshot,chosen,work,total,archived,sealedWith>>
AbortBoot ==
    /\ phase = "boot" /\ phase' = "off" /\ bound' = {}
    /\ UNCHANGED <<generation,flow,snapshot,chosen,work,total,archived,sealedWith>>
Admit(i) ==
    /\ phase = "running" /\ flow[i] = "fresh"
    /\ flow' = [flow EXCEPT ![i] = "dialing"]
    /\ snapshot' = [snapshot EXCEPT ![i] = generation]
    /\ UNCHANGED <<phase,bound,generation,chosen,work,total,archived,sealedWith>>
FinishDial(i) ==
    /\ flow[i] = "dialing"
    /\ \E s \in (IF phase = "running" THEN {"live","aborted"} ELSE {"aborted"}):
         /\ flow' = [flow EXCEPT ![i] = s]
         /\ chosen' = [chosen EXCEPT ![i] = IF s="live" THEN snapshot[i] ELSE 0]
    /\ UNCHANGED <<phase,bound,generation,snapshot,work,total,archived,sealedWith>>
Reload ==
    /\ phase = "running" /\ generation <= MaxReload /\ generation' = generation+1
    /\ UNCHANGED <<phase,bound,flow,snapshot,chosen,work,total,archived,sealedWith>>
StartIO(i,o) ==
    /\ flow[i] = "live" /\ work[<<i,o>>] = "idle"
    /\ work' = [work EXCEPT ![<<i,o>>] = "pending"]
    /\ UNCHANGED <<phase,bound,generation,flow,snapshot,chosen,total,archived,sealedWith>>
FinishIO(i,o) ==
    /\ work[<<i,o>>] = "pending"
    /\ \E n \in 0..1:
         /\ work' = [work EXCEPT ![<<i,o>>] = IF n=1 THEN "counted" ELSE "failed"]
         /\ total' = [total EXCEPT ![o] = @+n]
    /\ UNCHANGED <<phase,bound,generation,flow,snapshot,chosen,archived,sealedWith>>
SealFlow(i) ==
    /\ flow[i] = "live" /\ flow' = [flow EXCEPT ![i] = "closing"]
    /\ UNCHANGED <<phase,bound,generation,snapshot,chosen,work,total,archived,sealedWith>>
Counted(i) == {o \in Ops: work[<<i,o>>]="counted"}
Archive(i) ==
    /\ flow[i] = "closing" /\ \A o \in Ops: work[<<i,o>>] # "pending"
    /\ flow' = [flow EXCEPT ![i] = "ended"]
    /\ archived' = [archived EXCEPT ![i] = Counted(i)]
    /\ UNCHANGED <<phase,bound,generation,snapshot,chosen,work,total,sealedWith>>
Stop ==
    /\ phase = "running" /\ phase' = "stopping"
    /\ sealedWith' = {i \in Clients: flow[i] \in {"live","closing"}}
    /\ UNCHANGED <<bound,generation,flow,snapshot,chosen,work,total,archived>>
Stopped ==
    /\ phase = "stopping" /\ \A i \in Clients: flow[i] \in {"fresh","ended","aborted"}
    /\ phase' = "off" /\ bound' = {}
    /\ UNCHANGED <<generation,flow,snapshot,chosen,work,total,archived,sealedWith>>
Terminal == phase = "off" /\ UNCHANGED vars
Next == Bind \/ Publish \/ AbortBoot \/ Reload \/ Stop \/ Stopped \/ Terminal
        \/ \E i \in Clients: Admit(i) \/ FinishDial(i) \/ SealFlow(i) \/ Archive(i)
                            \/ \E o \in Ops: StartIO(i,o) \/ FinishIO(i,o)
\* Go scheduling, socket Close interrupting blocked I/O, finite I/O and dial
\* cancellation are progress assumptions. User activity is never required.
Progress == WF_vars(Stopped)
    /\ \A i \in Clients: WF_vars(FinishDial(i)) /\ WF_vars(Archive(i))
                        /\ WF_vars(phase="stopping" /\ SealFlow(i))
                        /\ \A o \in Ops: WF_vars(FinishIO(i,o))
Spec == Init /\ [][Next]_vars /\ Progress
TypeOK ==
    /\ phase \in {"boot","running","stopping","off"} /\ bound \subseteq Listeners
    /\ generation \in 1..(MaxReload+1) /\ flow \in [Clients -> FlowStates]
    /\ snapshot \in [Clients -> 0..generation] /\ chosen \in [Clients -> 0..generation]
    /\ work \in [Workers -> {"idle","pending","failed","counted"}]
    /\ total \in [Ops -> 0..Cardinality(Clients)] /\ archived \in [Clients -> SUBSET Ops]
    /\ sealedWith \subseteq Clients
ListenerSafety == (phase="running" => bound=Listeners) /\ (phase="off" => bound={})
ShutdownSafety ==
    /\ (phase="stopping" => {i \in Clients: flow[i] \in {"live","closing"}} \subseteq sealedWith)
    /\ (phase="off" => \A i \in Clients: flow[i] \in {"fresh","ended","aborted"})
ConsistentSnapshot == \A i \in Clients: chosen[i] # 0 => chosen[i]=snapshot[i]
Accounted == \A o \in Ops: total[o] = Cardinality({i \in Clients: work[<<i,o>>]="counted"})
FinalRecords == \A i \in Clients: flow[i]="ended" =>
     archived[i] = Counted(i) /\ \A o \in Ops: work[<<i,o>>] # "pending"
Drains == (phase="stopping") ~> (phase="off")
=============================================================================
