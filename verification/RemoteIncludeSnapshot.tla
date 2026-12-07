------------------------ MODULE RemoteIncludeSnapshot ------------------------
EXTENDS Naturals, Sequences

\* Canonical URLs 1 and 2 differ only in their query. Aliases 3 and 4 redirect
\* to URL 1, alias 5 to URL 2. A download can return either revision.
Refs == 1..5
Targets == 1..2
Target(r) == IF r <= 2 THEN r ELSE IF r = 5 THEN 2 ELSE 1
VARIABLES known, cache, firstSeen, reads
vars == <<known, cache, firstSeen, reads>>
Lookup(r) == IF r \in known THEN Target(r) ELSE r

Init == /\ known = {}
        /\ cache = [r \in Refs |-> 0]
        /\ firstSeen = [t \in Targets |-> 0]
        /\ reads = <<>>

Hit(r) == /\ cache[Lookup(r)] # 0
          /\ reads' = Append(reads, <<Target(r), cache[Lookup(r)]>>)
          /\ UNCHANGED <<known, cache, firstSeen>>

Download(r, rev) ==
    /\ cache[Lookup(r)] = 0
    /\ LET t == Target(r)
           body == 10 * t + rev
           use == IF cache[t] = 0 THEN body ELSE cache[t]
       IN /\ cache' = [cache EXCEPT ![t] = use]
          /\ firstSeen' = [firstSeen EXCEPT ![t] = IF @ = 0 THEN body ELSE @]
          /\ reads' = Append(reads, <<t, use>>)
    /\ known' = known \cup {r}

Next == /\ Len(reads) < 3
        /\ \E r \in Refs : Hit(r) \/ (\E v \in 1..2 : Download(r, v))
Spec == Init /\ [][Next]_vars
FirstSnapshot == \A i \in 1..Len(reads) : reads[i][2] = firstSeen[reads[i][1]]
=============================================================================
