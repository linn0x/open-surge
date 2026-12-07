--------------------------- MODULE DeviceAdmission ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Requests, Generations
ASSUME /\ Requests # {} /\ Generations \in Nat \ {0}

VARIABLES generation, stopping, phase, verified, admitted
vars == <<generation, stopping, phase, verified, admitted>>

Init == /\ generation = 1 /\ stopping = FALSE
        /\ phase = [r \in Requests |-> "new"]
        /\ verified = [r \in Requests |-> 0]
        /\ admitted = [r \in Requests |-> 0]

\* An unsuccessful certificate verification is an immediate denial.
Check(r) == /\ phase[r] = "new" /\ ~stopping
            /\ \E valid \in BOOLEAN :
                 /\ phase' = [phase EXCEPT ![r] = IF valid THEN "checked" ELSE "done"]
                 /\ verified' = [verified EXCEPT ![r] = IF valid THEN generation ELSE 0]
            /\ UNCHANGED <<generation, stopping, admitted>>

StartDial(r) == /\ phase[r] = "checked"
                /\ phase' = [phase EXCEPT ![r] =
                       IF ~stopping /\ verified[r] = generation THEN "dialing" ELSE "done"]
                /\ UNCHANGED <<generation, stopping, verified, admitted>>

Publish(r) == /\ phase[r] = "dialing"
              /\ LET ok == ~stopping /\ verified[r] = generation IN
                    /\ phase' = [phase EXCEPT ![r] = IF ok THEN "active" ELSE "done"]
                    /\ admitted' = [admitted EXCEPT ![r] = IF ok THEN generation ELSE 0]
              /\ UNCHANGED <<generation, stopping, verified>>

Finish(r) == /\ phase[r] = "active" /\ phase' = [phase EXCEPT ![r] = "done"]
             /\ UNCHANGED <<generation,stopping,verified,admitted>>
Reload == /\ generation < Generations /\ ~stopping /\ generation' = generation + 1
          /\ UNCHANGED <<stopping,phase,verified,admitted>>
Stop == /\ ~stopping /\ stopping' = TRUE
        /\ phase' = [r \in Requests |-> IF phase[r] = "new" THEN "done" ELSE phase[r]]
        /\ UNCHANGED <<generation,verified,admitted>>
Next == \/ \E r \in Requests : Check(r) \/ StartDial(r) \/ Publish(r) \/ Finish(r)
        \/ Reload \/ Stop \/ UNCHANGED vars
Spec == /\ Init /\ [][Next]_vars
        /\ \A r \in Requests : WF_vars(StartDial(r)) /\ WF_vars(Publish(r)) /\ WF_vars(Finish(r))
TypeOK == /\ generation \in 1..Generations /\ stopping \in BOOLEAN
          /\ phase \in [Requests -> {"new","checked","dialing","active","done"}]
          /\ verified \in [Requests -> 0..Generations] /\ admitted \in [Requests -> 0..Generations]
AdmissionVerified == \A r \in Requests : admitted[r] # 0 => admitted[r] = verified[r]
NoLateGrant == [][stopping => (\A r \in Requests : admitted[r] = 0 => admitted'[r] = 0)]_vars
Drained == stopping ~> (\A r \in Requests : phase[r] = "done")
=============================================================================
