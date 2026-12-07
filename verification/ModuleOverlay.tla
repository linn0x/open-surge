----------------------------- MODULE ModuleOverlay ---------------------------
EXTENDS Naturals, TLC
CONSTANT Editors
Empty == 3
Values == 0..2
VARIABLES saved, visible, helper, running, drafts, owner, candidate, phase, admitted
vars == <<saved,visible,helper,running,drafts,owner,candidate,phase,admitted>>
Init == /\ saved=0 /\ visible=0 /\ helper=0 /\ running=TRUE
        /\ drafts=[e \in Editors |-> Empty] /\ owner=Empty /\ candidate=Empty /\ phase="idle" /\ admitted=TRUE
Open(e) == /\ drafts'=[drafts EXCEPT ![e]=visible]
           /\ UNCHANGED <<saved,visible,helper,running,owner,candidate,phase,admitted>>
Begin(e,v) == /\ phase="idle" /\ drafts[e]=visible /\ v \in Values \ {visible}
              /\ owner'=e /\ candidate'=v /\ phase'="validate" /\ admitted'=(drafts[e]=visible)
              /\ UNCHANGED <<saved,visible,helper,running,drafts>>
Validate == /\ phase="validate" /\ phase'="send"
            /\ UNCHANGED <<saved,visible,helper,running,drafts,owner,candidate,admitted>>
Accept == /\ phase="send" /\ phase'="ack" /\ helper'=IF running THEN candidate ELSE helper
          /\ UNCHANGED <<saved,visible,running,drafts,owner,candidate,admitted>>
Abort == /\ phase \in {"validate","send","ack"}
         /\ running'=IF phase="validate" THEN running ELSE FALSE
         /\ phase'="idle" /\ owner'=Empty /\ candidate'=Empty
         /\ UNCHANGED <<saved,visible,helper,drafts,admitted>>
Commit == /\ phase="ack" /\ saved'=candidate /\ visible'=candidate
          /\ owner'=Empty /\ candidate'=Empty /\ phase'="idle"
          /\ UNCHANGED <<helper,running,drafts,admitted>>
Start == /\ phase="idle" /\ ~running /\ running'=TRUE /\ helper'=saved
         /\ UNCHANGED <<saved,visible,drafts,owner,candidate,phase,admitted>>
Next == (\E e \in Editors : Open(e) \/ (\E v \in Values : Begin(e,v))) \/ Validate \/ Accept \/ Abort \/ Commit \/ Start
Spec == Init /\ [][Next]_vars
TypeOK == /\ saved \in Values /\ visible \in Values /\ helper \in Values /\ running \in BOOLEAN
          /\ drafts \in [Editors -> (Values \cup {Empty})] /\ owner \in Editors \cup {Empty}
          /\ candidate \in Values \cup {Empty} /\ phase \in {"idle","validate","send","ack"} /\ admitted \in BOOLEAN
CommittedView == saved=visible
QuiescentHelper == phase="idle" /\ running => helper=saved
FreshEditor == admitted
=============================================================================
