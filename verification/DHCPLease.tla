----------------------------- MODULE DHCPLease -------------------------------
EXTENDS Naturals
(*
Finite abstraction of internal/dhcp/leases.go. Distinct clients and addresses
model ownership. time expiry is chosen nondeterministically, instead of
enumerating clock values. A crashed server restarts from committed storage.
Other servers and the host network are outside this loopback transport.
*)
Clients == {"alice","bob"}
IPs == {"ip1","ip2"}
Free == [phase |-> "free", owner |-> "none"]
Hold == [phase |-> "declined", owner |-> "none"]
Owned(c,p) == [phase |-> p,owner |-> c]
VARIABLES disk, leases, online, published
vars == <<disk,leases,online,published>>
Init == /\ leases=[i \in IPs |-> Free] /\ disk=leases /\ online=FALSE /\ published=leases

Start == /\ ~online /\ online'=TRUE /\ leases'=disk /\ UNCHANGED <<disk,published>>
Stop == /\ online /\ online'=FALSE /\ UNCHANGED <<disk,leases,published>>

Commit(next) == /\ disk'=next /\ leases'=next /\ published'=next /\ UNCHANGED online
Offer(i,c) == /\ online /\ leases[i]=Free
              /\ \A j \in IPs : leases[j].owner # c
              /\ Commit([leases EXCEPT ![i]=Owned(c,"offered")])
Bind(i,c) == /\ online /\ leases[i].phase \in {"offered","bound"} /\ leases[i].owner=c
             /\ Commit([leases EXCEPT ![i]=Owned(c,"bound")])
Release(i,c) == /\ online /\ leases[i]=Owned(c,"bound") /\ Commit([leases EXCEPT ![i]=Free])
Decline(i,c) == /\ online /\ leases[i].owner=c /\ Commit([leases EXCEPT ![i]=Hold])
Expire(i) == /\ online /\ leases[i]#Free /\ Commit([leases EXCEPT ![i]=Free])
\* Invalid requests, foreign owners, wrong servers, stale transactions and
\* storage failures send no affirmative answer and leave all state unchanged.
Next == Start \/ Stop \/ (\E i \in IPs: Expire(i) \/ (\E c \in Clients:
           Offer(i,c) \/ Bind(i,c) \/ Release(i,c) \/ Decline(i,c)))
Spec == Init /\ [][Next]_vars
Shape == leases \in [IPs -> {Free,Hold} \cup {Owned(c,p):c \in Clients,p \in {"offered","bound"}}]
UniqueOwner == \A i,j \in IPs: (leases[i].owner \in Clients /\ leases[i].owner=leases[j].owner) => i=j
Persistence == leases=disk /\ published=disk
NoStealing == [][\A i \in IPs: (leases[i].owner \in Clients /\ leases'[i].owner \in Clients) => leases[i].owner=leases'[i].owner]_vars
Quarantine == [][\A i \in IPs: leases[i]=Hold => leases'[i] \in {Hold,Free}]_vars
=============================================================================
