----------------------- MODULE AdvancedPeerLifecycle -----------------------
EXTENDS Naturals, FiniteSets

(* Two policy names. Handles 1 and 2 belong to the same policy, so an old
   callback or a last borrower can run after a replacement has been installed.
   Handle 3 represents an independent policy. Each handle is created once. *)
Handles == {1, 2, 3}
Name(h) == IF h = 3 THEN "B" ELSE "A"
Timers == {1, 2}
Limit == 2
Callers == {1, 2}

VARIABLES pool, phase, refs, idle, callbacks, reaping, inherited, handoff
poolVars == <<pool, phase, refs, idle, callbacks, reaping, inherited>>
vars == <<poolVars, handoff>>

Live == {h \in Handles : phase[h] = "live"}
Closing == {h \in Handles : phase[h] = "closing"}
IdlePeers == {h \in Live : refs[h] = 0}

\* Each pool.mu critical section is one transition; OS/helper close may block
\* for arbitrarily long between detach and FinishClose, without pool.mu.
MutexAvailable == TRUE

Init == /\ pool = "open"
        /\ \/ /\ phase = [h \in Handles |-> IF h = 2 THEN "unused" ELSE "live"]
              /\ refs = [h \in Handles |-> IF h = 2 THEN 0 ELSE 1]
           \/ /\ phase = [h \in Handles |-> IF h = 3 THEN "live" ELSE "closed"]
              /\ refs = [h \in Handles |-> IF h = 3 THEN 1 ELSE 0]
        /\ idle = [h \in Handles |-> 0]
        /\ callbacks = [h \in Handles |-> {}]
        /\ reaping = {} /\ inherited = {} /\ handoff = [i \in Callers |-> "unused"]

\* Successful acquire publication after the out-of-lock constructor. A
\* not-yet-published helper is owned by its constructor, outside reaping.
Publish(h) ==
    /\ MutexAvailable /\ pool = "open" /\ phase[h] = "unused"
    /\ \A p \in Live : Name(p) # Name(h)
    /\ phase' = [phase EXCEPT ![h] = "live"]
    /\ refs' = [refs EXCEPT ![h] = 1]
    /\ UNCHANGED <<pool, idle, callbacks, reaping, inherited>>

Borrow(h) ==
    /\ MutexAvailable /\ pool = "open" /\ h \in Live /\ refs[h] < Limit
    /\ refs' = [refs EXCEPT ![h] = @ + 1]
    /\ idle' = [idle EXCEPT ![h] = 0]
    /\ UNCHANGED <<pool, phase, callbacks, reaping, inherited>>

\* A non-cancellation stream error removes the peer by identity from the
\* index. Already-admitted streams can still release their individual leases.
Invalidate(h) ==
    /\ MutexAvailable /\ pool = "open" /\ h \in Live /\ refs[h] > 0
    /\ phase' = [phase EXCEPT ![h] = "draining"]
    /\ UNCHANGED <<pool, refs, idle, callbacks, reaping, inherited>>

\* releaseLocked either arms a new, identity-bearing timer for the live idle
\* entry, or detaches the last borrower of a dead entry. Add precedes unlock.
Release(h, invalidate) ==
    /\ MutexAvailable /\ phase[h] \in {"live", "draining"} /\ refs[h] > 0
    /\ refs' = [refs EXCEPT ![h] = @ - 1]
    /\ IF h \in Live /\ ~invalidate
       THEN /\ UNCHANGED <<phase, reaping>>
            /\ IF refs[h] = 1
               THEN \E t \in Timers \ callbacks[h] :
                       /\ idle' = [idle EXCEPT ![h] = t]
                       /\ callbacks' = [callbacks EXCEPT ![h] = @ \cup {t}]
               ELSE UNCHANGED <<idle, callbacks>>
       ELSE /\ phase' = [phase EXCEPT ![h] = IF refs[h] = 1 THEN "closing" ELSE "draining"]
            /\ reaping' = IF refs[h] = 1 /\ pool = "open" THEN reaping \cup {h} ELSE reaping
            /\ UNCHANGED <<idle, callbacks>>
    /\ UNCHANGED <<pool, inherited>>

CancelStream(h) == Release(h, FALSE)

\* Effective actions for the idle timer callback and LRU eviction. A stopped
\* timer may still be queued for the same handle, even across another borrow.
\* The LRU ranking/capacity itself is abstracted as external eviction pressure.
Evict(h) ==
    /\ MutexAvailable /\ pool = "open" /\ h \in IdlePeers
    /\ phase' = [phase EXCEPT ![h] = "closing"]
    /\ idle' = [idle EXCEPT ![h] = 0]
    /\ reaping' = reaping \cup {h}
    /\ UNCHANGED <<pool, refs, callbacks, inherited>>

Fire(h,t) ==
    /\ MutexAvailable /\ t \in callbacks[h]
    /\ callbacks' = [callbacks EXCEPT ![h] = @ \ {t}]
    /\ IF h \in IdlePeers /\ t = idle[h]
       THEN /\ phase' = [phase EXCEPT ![h] = "closing"]
            /\ idle' = [idle EXCEPT ![h] = 0]
            /\ reaping' = reaping \cup {h}
       ELSE UNCHANGED <<phase, idle, reaping>>
    /\ UNCHANGED <<pool, refs, inherited>>

FinishClose(h) ==
    /\ h \in Closing
    /\ phase' = [phase EXCEPT ![h] = "closed"]
    /\ reaping' = reaping \ {h}
    /\ UNCHANGED <<pool, refs, idle, callbacks, inherited>>

\* inherited is an observation of the obligations at sealing, independent
\* of the WaitGroup represented by reaping. Still-active handles may finish
\* after retire returns. Multiple callers share the same retirement barrier.
Seal ==
    /\ MutexAvailable /\ pool = "open" /\ pool' = "waiting"
    /\ inherited' = Closing \cup IdlePeers
    /\ reaping' = reaping \cup IdlePeers
    /\ phase' = [h \in Handles |-> IF h \in IdlePeers THEN "closing"
                                   ELSE IF h \in Live THEN "draining" ELSE phase[h]]
    /\ idle' = [h \in Handles |-> 0]
    /\ UNCHANGED <<callbacks, refs>>

Return ==
    /\ pool = "waiting" /\ reaping = {} /\ pool' = "returned"
    /\ UNCHANGED <<phase, refs, idle, callbacks, reaping, inherited>>

\* Two callers share the gate of handle 3. Model that per-peer detail when
\* the two unrelated handles are closed with no outstanding callbacks. The
\* first initial state independently explores the multi-policy pool above.
IsolatedGate == \A h \in {1,2} : phase[h] = "closed" /\ callbacks[h] = {}
AdapterUsers == {i \in Callers : handoff[i] \in {"opening","abandoned"}}
Queued == {i \in Callers : handoff[i] = "queued"}
Reserved(h) == IF h = 3 THEN Cardinality(Queued \cup AdapterUsers) ELSE 0

StartHandoff(i) ==
    /\ IsolatedGate /\ handoff[i] = "unused" /\ Borrow(3)
    /\ handoff' = [handoff EXCEPT ![i] = "queued"]

BeginOpen(i) ==
    /\ i \in Queued /\ AdapterUsers = {}
    /\ handoff' = [handoff EXCEPT ![i] = "opening"] /\ UNCHANGED poolVars

CancelQueued(i) ==
    /\ i \in Queued /\ Release(3, FALSE)
    /\ handoff' = [handoff EXCEPT ![i] = "discarded"]

\* The application returns while the worker still owns the reference and
\* the gate. No fairness assumption forces the underlying adapter to finish.
CancelOpening(i) ==
    /\ handoff[i] = "opening"
    /\ handoff' = [handoff EXCEPT ![i] = "abandoned"] /\ UNCHANGED poolVars

SuccessfulOpen(i) ==
    /\ i \in AdapterUsers
    /\ IF handoff[i] = "abandoned"
       THEN /\ Release(3, FALSE) /\ handoff' = [handoff EXCEPT ![i] = "discarded"]
       ELSE /\ UNCHANGED poolVars /\ handoff' = [handoff EXCEPT ![i] = "delivered"]

Ordinary ==
    \/ \E h \in Handles : Publish(h) \/ Borrow(h) \/ Evict(h) \/ FinishClose(h)
                          \/ (refs[h] > Reserved(h) /\
                             (Invalidate(h) \/ Release(h, FALSE) \/ CancelStream(h)))
                          \/ \E t \in Timers : Fire(h,t)
    \/ Seal \/ Return

Next == \/ Ordinary /\ UNCHANGED handoff
        \/ \E i \in Callers : StartHandoff(i) \/ BeginOpen(i) \/ CancelQueued(i)
                              \/ CancelOpening(i) \/ SuccessfulOpen(i)
        \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars /\ WF_vars(Return /\ UNCHANGED handoff)

TypeOK == /\ pool \in {"open", "waiting", "returned"}
          /\ phase \in [Handles -> {"unused", "live", "draining", "closing", "closed"}]
          /\ refs \in [Handles -> 0..Limit] /\ idle \in [Handles -> 0..2]
          /\ callbacks \in [Handles -> SUBSET Timers]
          /\ reaping \subseteq Closing /\ inherited \subseteq Handles
          /\ handoff \in [Callers -> {"unused","queued","opening","abandoned","discarded","delivered"}]

LeaseOwnership ==
    /\ \A h \in Handles : refs[h] > 0 => phase[h] \in {"live","draining"}
    /\ \A h \in Handles : phase[h] = "draining" => refs[h] > 0
    /\ refs[3] >= Reserved(3)
    /\ \A h \in Live : \A p \in Live : Name(h) = Name(p) => h = p
    /\ \A h \in Handles : (idle[h] # 0) <=> (h \in IdlePeers)
    /\ \A h \in IdlePeers : idle[h] \in callbacks[h]
    /\ pool # "open" => Live = {}

\* Nonblocking (enabledness), even on an execution where a helper never exits.
\* This claims no individual caller scheduling fairness.
OtherNodeCanBorrow ==
    \A h \in Live : (pool = "open" /\ refs[h] < Limit /\
                     (\E p \in Closing : Name(p) # Name(h))) => ENABLED Borrow(h)

RetirementBarrier == pool = "returned" => \A h \in inherited : phase[h] = "closed"

CancellationKeepsPeer ==
    [][\A h \in Live : CancelStream(h) => phase'[h] = "live"]_vars

StaleTimerHarmless ==
    [][\A h \in Handles : \A t \in callbacks[h] :
         (t # idle[h] /\ Fire(h,t)) => phase' = phase /\ idle' = idle /\ reaping' = reaping]_vars

NoCancelledHandoff ==
    [][\A i \in Callers : handoff[i] \in {"abandoned","discarded"} => handoff'[i] # "delivered"]_vars

CancelledLeaseReleased ==
    [][\A i \in Callers : (handoff[i] \in {"queued","abandoned"} /\ handoff'[i] = "discarded")
                          => refs'[3] = refs[3] - 1]_vars

SingleAdapterOpen == Cardinality(AdapterUsers) <= 1

\* Even if the underlying operation never returns, an admitted caller can
\* leave it, and waiters can abandon their reservations without entering it.
CancelledCallersCanLeave ==
    /\ \A i \in Callers : handoff[i] = "opening" => ENABLED CancelOpening(i)
    /\ \A i \in Queued : AdapterUsers # {} => ENABLED CancelQueued(i)

ReadyRetirementReturns == (pool = "waiting" /\ reaping = {}) ~> (pool = "returned")
=============================================================================
