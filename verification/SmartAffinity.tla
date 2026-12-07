----------------------------- MODULE SmartAffinity ----------------------------
EXTENDS Naturals, TLC
CONSTANT Clients
Members == {"A","B"}
Empty == [policy |-> "none", rev |-> 0]
VARIABLES binding, seq, tickets, observed, durable, wrote
vars == <<binding,seq,tickets,observed,durable,wrote>>
Init == /\ binding=Empty /\ durable=Empty /\ seq=0 /\ wrote=TRUE
        /\ tickets=[c \in Clients |-> Empty] /\ observed={}
\* A policy change and the token assignment happen under one smartStore mutex.
Bind(m) == /\ m \in Members /\ m # binding.policy /\ seq<3
           /\ seq'=seq+1 /\ binding'=[policy |-> m,rev |-> seq+1]
           /\ UNCHANGED <<tickets,observed,durable,wrote>>
Admit(c) == /\ tickets[c]=Empty /\ binding # Empty
            /\ tickets'=[tickets EXCEPT ![c]=binding]
            /\ UNCHANGED <<binding,seq,observed,durable,wrote>>
Feedback(c) == /\ tickets[c] # Empty
               /\ LET valid == tickets[c].rev = binding.rev /\ tickets[c].policy = binding.policy
                      accepted == valid
                  IN /\ observed'=IF accepted THEN observed \cup {binding.rev} ELSE observed
                     /\ wrote'=IF accepted THEN tickets[c]=binding ELSE TRUE
               /\ tickets'=[tickets EXCEPT ![c]=Empty]
               /\ UNCHANGED <<binding,seq,durable>>
\* A retry either transitions from its own revision, or joins the already-chosen backup.
Retry(c,m) == /\ tickets[c] # Empty /\ m \in Members /\ m # tickets[c].policy
              /\ IF tickets[c]=binding THEN
                    /\ seq<3 /\ seq'=seq+1 /\ binding'=[policy |-> m,rev |-> seq+1]
                 ELSE /\ binding.policy=m /\ UNCHANGED <<seq,binding>>
              /\ tickets'=[tickets EXCEPT ![c]=binding']
              /\ UNCHANGED <<observed,durable,wrote>>
Flush == /\ durable'=binding /\ UNCHANGED <<binding,seq,tickets,observed,wrote>>
Restart == /\ binding'=durable /\ tickets'=[c \in Clients |-> Empty]
           /\ UNCHANGED <<seq,observed,durable,wrote>>
Next == (\E m \in Members : Bind(m)) \/ (\E c \in Clients : Admit(c) \/ Feedback(c) \/ (\E m \in Members : Retry(c,m))) \/ Flush \/ Restart
Spec == Init /\ [][Next]_vars
TypeOK == /\ seq \in 0..3 /\ wrote \in BOOLEAN /\ observed \subseteq 1..3
          /\ \A t \in {binding,durable} \cup {tickets[c]:c \in Clients} :
             t=Empty \/ (t.policy \in Members /\ t.rev \in 1..seq)
CurrentFeedbackOnly == wrote
OneChoicePerRevision == \A a,b \in {binding,durable} \cup {tickets[c]:c \in Clients} : a.rev=b.rev => a.policy=b.policy
=============================================================================
