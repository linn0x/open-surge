--------------------------- MODULE EnhancedFlow -----------------------------
EXTENDS Naturals
(* Two activation completions and two accepted flow objects. Taking a flow
   out of the registry and closing its native handles are separate steps.
   Per-half EOF, deferred task cleanup and stop can compete to close a handle.
   A reclaimed slot represents a new object after the old callback has ended. *)
Tokens == {1,2}
Flows == {1,2}
Parts == {"read","write","relay"}
VARIABLES mode, requests, phase, closes
vars == <<mode,requests,phase,closes>>
Zero == [p \in Parts |-> 0]
Once(n) == IF n=0 THEN n+1 ELSE n
Init == /\ mode="off" /\ requests=[t \in Tokens |-> "empty"]
        /\ phase=[f \in Flows |-> "free"] /\ closes=[f \in Flows |-> Zero]
Start(t) == /\ mode \in {"off","starting"} /\ requests[t]="empty"
            /\ requests'=[i \in Tokens |-> IF i=t THEN "fresh" ELSE IF requests[i]="fresh" THEN "stale" ELSE requests[i]]
            /\ mode'="starting" /\ UNCHANGED <<phase,closes>>
Callback(t, ok) == /\ requests[t]#"empty"
            /\ mode'=(IF requests[t]="fresh" THEN (IF ok THEN "ready" ELSE "off") ELSE mode)
            /\ requests'=[requests EXCEPT ![t]="empty"] /\ UNCHANGED <<phase,closes>>
Admit(f) == /\ mode="ready" /\ phase[f]="free"
            /\ phase'=[phase EXCEPT ![f]="live"] /\ UNCHANGED <<mode,requests,closes>>
BeginStop == /\ mode#"draining" /\ mode'="draining"
            /\ requests'=[t \in Tokens |-> IF requests[t]="fresh" THEN "stale" ELSE requests[t]]
            /\ phase'=[f \in Flows |-> IF phase[f]="live" THEN "detached" ELSE phase[f]]
            /\ UNCHANGED closes
HalfClose(f,p) == /\ phase[f]#"free" /\ p#"relay"
            /\ closes'=[closes EXCEPT ![f][p]=Once(@)] /\ UNCHANGED <<mode,requests,phase>>
Finish(f) == /\ phase[f]#"free"
            /\ closes'=[closes EXCEPT ![f]=[p \in Parts |-> Once(closes[f][p])]]
            /\ phase'=[phase EXCEPT ![f]="ended"] /\ UNCHANGED <<mode,requests>>
EndStop == /\ mode="draining" /\ (\A f \in Flows: phase[f]#"detached")
           /\ mode'="off" /\ UNCHANGED <<phase,requests,closes>>
Reclaim(f) == /\ phase[f]="ended"
           /\ phase'=[phase EXCEPT ![f]="free"] /\ closes'=[closes EXCEPT ![f]=Zero]
           /\ UNCHANGED <<mode,requests>>
Next == BeginStop \/ EndStop \/ (\E t \in Tokens: Start(t) \/ Callback(t,TRUE) \/ Callback(t,FALSE))
        \/ (\E f \in Flows: Admit(f) \/ Finish(f) \/ Reclaim(f) \/ (\E p \in Parts: HalfClose(f,p)))
Spec == Init /\ [][Next]_vars
OneClose == \A f \in Flows,p \in Parts: closes[f][p]<=1
AdmissionSealed == \A f \in Flows: phase[f]="live" => mode="ready"
AllClosed == \A f \in Flows: phase[f]="ended" => \A p \in Parts: closes[f][p]=1
StopDrained == mode="off" => \A f \in Flows: phase[f] \notin {"live","detached"}
StaleSafe == [][(\E t \in Tokens: requests[t]="stale" /\ requests'[t]="empty") => UNCHANGED <<mode,phase,closes>>]_vars
=============================================================================
