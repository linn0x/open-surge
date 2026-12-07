------------------------------- MODULE H2Pool ------------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Peers, Clients, Timers, Limit
ASSUME /\ 0 \notin Peers \cup Clients \cup Timers /\ Limit \in Nat \ {0}

VARIABLES phase, opener, owner, count, idle, pending, retired
vars == <<phase, opener, owner, count, idle, pending, retired>>
Free == "free"
Dialing == "dialing"
Live == "live"
Available(c) == /\ owner[c] = 0 /\ \A p \in Peers : opener[p] # c

Init == /\ phase = [p \in Peers |-> Free] /\ retired = FALSE
        /\ opener = [p \in Peers |-> 0] /\ owner = [c \in Clients |-> 0]
        /\ count = [p \in Peers |-> 0] /\ idle = [p \in Peers |-> 0]
        /\ pending = [p \in Peers |-> {}]

\* TLS dial runs outside the Go pool lock. Publish is a second critical section.
Start(p,c) == /\ ~retired /\ phase[p] = Free /\ Available(c)
              /\ phase' = [phase EXCEPT ![p] = Dialing]
              /\ opener' = [opener EXCEPT ![p] = c]
              /\ UNCHANGED <<owner,count,idle,pending,retired>>

Finish(p) == /\ phase[p] = Dialing
             /\ \E publish \in BOOLEAN :
                 /\ publish => ~retired
                 /\ phase' = [phase EXCEPT ![p] = IF publish THEN Live ELSE Free]
                 /\ owner' = IF publish THEN [owner EXCEPT ![opener[p]] = p] ELSE owner
                 /\ count' = [count EXCEPT ![p] = IF publish THEN 1 ELSE 0]
             /\ opener' = [opener EXCEPT ![p] = 0]
             /\ UNCHANGED <<idle,pending,retired>>

Reserve(p,c) == /\ ~retired /\ phase[p] = Live /\ count[p] < Limit /\ Available(c)
                /\ owner' = [owner EXCEPT ![c] = p]
                /\ count' = [count EXCEPT ![p] = @ + 1]
                /\ idle' = [idle EXCEPT ![p] = 0]
                \* Stop can leave a callback waiting for the mutex.
                /\ UNCHANGED <<phase,opener,pending,retired>>

Release(c) == /\ owner[c] # 0
              /\ LET p == owner[c] IN
                 /\ owner' = [owner EXCEPT ![c] = 0]
                 /\ count' = [count EXCEPT ![p] = @ - 1]
                 /\ IF count[p] > 1
                    THEN UNCHANGED <<phase,idle,pending>>
                    ELSE \/ /\ phase' = [phase EXCEPT ![p] = Free]
                            /\ UNCHANGED <<idle,pending>>
                         \/ /\ ~retired
                            /\ \E t \in Timers \ pending[p] :
                                /\ idle' = [idle EXCEPT ![p] = t]
                                /\ pending' = [pending EXCEPT ![p] = @ \cup {t}]
                            /\ UNCHANGED phase
              /\ UNCHANGED <<opener,retired>>

Fire(p,t) == /\ t \in pending[p]
             /\ pending' = [pending EXCEPT ![p] = @ \ {t}]
             /\ IF phase[p] = Live /\ count[p] = 0 /\ idle[p] = t
                THEN /\ phase' = [phase EXCEPT ![p] = Free]
                     /\ idle' = [idle EXCEPT ![p] = 0]
                ELSE UNCHANGED <<phase,idle>>
             /\ UNCHANGED <<owner,opener,count,retired>>

Retire == /\ ~retired /\ retired' = TRUE
          /\ phase' = [p \in Peers |-> IF phase[p] = Live /\ count[p] = 0 THEN Free ELSE phase[p]]
          /\ idle' = [p \in Peers |-> 0]
          /\ UNCHANGED <<owner,opener,count,pending>>

Next == \/ \E p \in Peers,c \in Clients : Start(p,c) \/ Reserve(p,c)
        \/ \E p \in Peers : Finish(p)
        \/ \E c \in Clients : Release(c)
        \/ \E p \in Peers,t \in Timers : Fire(p,t)
        \/ Retire
        \/ UNCHANGED vars

Spec == /\ Init /\ [][Next]_vars
        /\ \A p \in Peers : WF_vars(Finish(p))
        /\ \A c \in Clients : WF_vars(Release(c))
        /\ \A p \in Peers,t \in Timers : WF_vars(Fire(p,t))

TypeOK == /\ phase \in [Peers -> {Free,Dialing,Live}] /\ retired \in BOOLEAN
          /\ opener \in [Peers -> Clients \cup {0}] /\ owner \in [Clients -> Peers \cup {0}]
          /\ count \in [Peers -> 0..Limit] /\ idle \in [Peers -> Timers \cup {0}]
          /\ pending \in [Peers -> SUBSET Timers]

Accounting == /\ \A p \in Peers : count[p] = Cardinality({c \in Clients : owner[c] = p})
              /\ \A p \in Peers : count[p] > 0 => phase[p] = Live
              /\ \A p \in Peers : (phase[p] = Dialing) <=> (opener[p] # 0)
              /\ \A p \in Peers : opener[p] # 0 => owner[opener[p]] = 0

IdleOwnership == \A p \in Peers :
     /\ (idle[p] # 0) <=> (phase[p] = Live /\ count[p] = 0)
     /\ idle[p] # 0 => idle[p] \in pending[p] /\ ~retired

NoGrantsAfterRetire == [][retired => (\A c \in Clients : owner[c] = 0 => owner'[c] = 0)]_vars
StaleCallbackHarmless == [][\A p \in Peers : \A t \in pending[p] \ pending'[p] :
                                          t # idle[p] => phase'[p] = phase[p]]_vars

\* Requires the explicit fairness assumptions above: every handshake eventually
\* finishes, each client releases its stream, and eligible timers are delivered.
DrainsAfterRetire == retired ~> (\A p \in Peers : phase[p] = Free /\ pending[p] = {})
=============================================================================
