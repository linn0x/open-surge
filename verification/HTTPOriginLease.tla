--------------------------- MODULE HTTPOriginLease --------------------------
EXTENDS Naturals

\* One inbound HTTP/1 client. A first DIRECT request returned its socket to
\* the transport and left a logical flow handle in the controller. A second
\* request may have a different plan and may inherit an outstanding idle Peek.
Keys == [generation : 0..1, authority : 0..1, address : 0..1]
OldKey == [generation |-> 0, authority |-> 0, address |-> 0]
Policies == {"DIRECT", "dedicated", "REJECT"}

VARIABLES stage, policy, wanted, transportKey, wire, oldOpen, oldHandle,
          read, tracked, mustCharge, bytes, record
vars == <<stage, policy, wanted, transportKey, wire, oldOpen, oldHandle,
          read, tracked, mustCharge, bytes, record>>

Init == /\ stage = "ready" /\ policy = "DIRECT" /\ wanted = OldKey
        /\ transportKey = OldKey /\ wire = "none" /\ oldOpen = TRUE /\ oldHandle = TRUE
        /\ read = "none" /\ tracked = FALSE /\ mustCharge = FALSE /\ bytes = 0 /\ record = 0

\* planDial captures the routing decision anew. "dedicated" collects all
\* successful plans that canPoolHTTP sends to freshHTTPResponse.
Plan(p, k) == /\ stage = "ready"
              /\ stage' = "planned" /\ policy' = p /\ wanted' = k
              /\ UNCHANGED <<transportKey, wire, oldOpen, oldHandle, read,
                             tracked, mustCharge, bytes, record>>

Poolable == policy = "DIRECT"
Matches == /\ wanted.generation = transportKey.generation
           /\ wanted.authority = transportKey.authority
           /\ wanted.address = transportKey.address

Dispatch == /\ stage = "planned"
            /\ IF Poolable
               THEN /\ stage' = "acquired"
                    /\ transportKey' = IF Matches THEN transportKey ELSE wanted
                    \* Even a matching transport can need a fresh socket.
                    /\ wire' \in (IF Matches /\ oldOpen THEN {"old", "new"} ELSE {"new"})
                    /\ read' \in {"none", "pending"}
               ELSE /\ stage' = IF policy = "REJECT" THEN "denied" ELSE "dedicated"
                    /\ UNCHANGED <<transportKey, wire, read>>
            /\ UNCHANGED <<policy, wanted, oldOpen, oldHandle, tracked, mustCharge, bytes, record>>

\* tracked is a real admission to the flow's ioPending barrier. mustCharge is
\* an independent observer: a read already in flight on bind belongs to this
\* request, just like a read that starts while the lease holds the socket.
Bind == /\ stage = "acquired"
        /\ stage' = "bound"
        /\ tracked' = (read = "pending")
        /\ mustCharge' = (read = "pending")
        /\ UNCHANGED <<policy, wanted, transportKey, wire, oldOpen, oldHandle, read, bytes, record>>

StartRead == /\ stage = "bound" /\ read = "none"
             /\ read' = "pending" /\ tracked' = TRUE /\ mustCharge' = TRUE
             /\ UNCHANGED <<stage, policy, wanted, transportKey, wire, oldOpen, oldHandle, bytes, record>>

\* Model one successful byte from a read. An unowned idle read can finish
\* before bind. Its result is outside the second flow's accounting.
ReturnRead == /\ read = "pending"
              /\ read' = "returned" /\ bytes' = IF tracked THEN bytes + 1 ELSE bytes
              /\ tracked' = FALSE
              /\ UNCHANGED <<stage, policy, wanted, transportKey, wire, oldOpen, oldHandle, mustCharge, record>>

CloseOldHandle == /\ oldHandle
                  /\ oldHandle' = FALSE
                  /\ oldOpen' = oldOpen
                  /\ UNCHANGED <<stage, policy, wanted, transportKey, wire, read, tracked, mustCharge, bytes, record>>

CloseCurrent == /\ stage \in {"acquired", "bound"}
                /\ stage' = "closing"
                /\ UNCHANGED <<policy, wanted, transportKey, wire, oldOpen, oldHandle, read, tracked, mustCharge, bytes, record>>

Archive == /\ stage = "closing" /\ ~tracked
           /\ stage' = "archived" /\ record' = bytes
           /\ UNCHANGED <<policy, wanted, transportKey, wire, oldOpen, oldHandle, read, tracked, mustCharge, bytes>>

Next == \/ \E p \in Policies, k \in Keys : Plan(p, k)
        \/ Dispatch \/ Bind \/ StartRead \/ ReturnRead \/ CloseOldHandle \/ CloseCurrent \/ Archive
Spec == Init /\ [][Next]_vars

RouteRespected == wire # "none" => policy = "DIRECT"
OriginMatchesAdmission == wire # "none" =>
                          (transportKey = wanted /\ (wire = "old" => wanted = OldKey))
OldHandleIsolated == (stage = "bound" /\ wire = "old") => oldOpen
AdmittedReadTracked == (stage = "bound" /\ read = "pending" /\ mustCharge) => tracked
ArchiveCountsAdmittedRead == stage = "archived" => record = (IF mustCharge THEN 1 ELSE 0)
=============================================================================
