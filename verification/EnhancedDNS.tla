------------------------------ MODULE EnhancedDNS ------------------------------
EXTENDS Naturals
(* Two names share a real destination. Each slot represents a virtual address.
   A reservation survives a core restart until earlier client answers expire.
   This model treats lease authentication and DNS message validation as inputs. *)
Names == {"a", "b"}
Slots == 1..2
Empty == "none"
Clear == [s \in Slots |-> Empty]
VARIABLES live, epoch, table, reserved, cache, issued, dial
vars == <<live,epoch,table,reserved,cache,issued,dial>>
Init == /\ live = FALSE /\ epoch = 1 /\ table = Clear /\ reserved = {}
        /\ cache = [s \in Slots |-> {}] /\ issued = "real"
        /\ dial = [expected |-> Empty, routed |-> Empty]

Lease == /\ live' = ~live /\ UNCHANGED <<epoch,table,reserved,cache,issued,dial>>

Query(n,s,eligible) ==
  LET useFake == live /\ eligible /\ (table[s] = n \/ s \notin reserved)
  IN /\ issued' = IF useFake THEN (IF live THEN "leased" ELSE "unleased") ELSE "real"
     /\ table' = IF useFake THEN [table EXCEPT ![s] = n] ELSE table
     /\ reserved' = IF useFake THEN reserved \cup {s} ELSE reserved
     /\ cache' = IF useFake THEN [cache EXCEPT ![s] = @ \cup {n}] ELSE cache
     /\ UNCHANGED <<live,epoch,dial>>

Connect(s,n) == /\ n \in cache[s]
              /\ dial' = [expected |-> n, routed |-> table[s]]
              /\ UNCHANGED <<live,epoch,table,reserved,cache,issued>>
Restart == /\ epoch = 1 /\ epoch' = 2 /\ live' = FALSE /\ table' = Clear
           /\ reserved' = reserved /\ UNCHANGED <<cache,issued,dial>>
Expire(s) == /\ cache[s] # {} \/ s \in reserved
             /\ cache' = [cache EXCEPT ![s] = {}]
             /\ table' = [table EXCEPT ![s] = Empty]
             /\ reserved' = reserved \ {s} /\ UNCHANGED <<live,epoch,issued,dial>>
Next == Lease \/ Restart \/ (\E n \in Names, s \in Slots, e \in BOOLEAN: Query(n,s,e))
        \/ (\E s \in Slots: Expire(s) \/ (\E n \in Names: Connect(s,n)))
Spec == Init /\ [][Next]_vars
LeaseBeforeAnswer == issued # "unleased"
CachedNameUnambiguous == \A s \in Slots: table[s] = Empty \/ cache[s] \subseteq {table[s]}
KnownNameAtDial == dial.routed = Empty \/ dial.routed = dial.expected
=============================================================================
