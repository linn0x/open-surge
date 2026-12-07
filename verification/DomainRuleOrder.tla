---------------------------- MODULE DomainRuleOrder -------------------------
EXTENDS Naturals
\* A finite exact/suffix index for the indexed part of a single pure run.
\* Hosts 1 and 2 also match both nested suffixes; 3 only the base suffix.
\* Host 4 misses all patterns. Index 4 means no match.
Pos == 1..3
None == 4
Patterns == {"exact1", "exact2", "leafSuffix", "baseSuffix"}
Keys(h) == CASE h=1 -> {"exact1","leafSuffix","baseSuffix"}
             [] h=2 -> {"exact2","leafSuffix","baseSuffix"}
             [] h=3 -> {"baseSuffix"}
             [] OTHER -> {}
First(S) == IF S={} THEN None ELSE CHOOSE k \in S : \A j \in S : k<=j
VARIABLES rules, n, index
vars == <<rules,n,index>>
Init == /\ rules \in [Pos -> Patterns]
        /\ n=0 /\ index=[p \in Patterns |-> None]
Compile == /\ n<3
           /\ LET p == rules[n+1] IN
              index'=[index EXCEPT ![p]=IF @=None THEN n+1 ELSE @]
           /\ n'=n+1 /\ UNCHANGED rules
Spec == Init /\ [][Compile]_vars
Linear(h) == First({j \in Pos : rules[j] \in Keys(h)})
Lookup(h) == First({index[p] : p \in Keys(h)})
SameFirstRule == n=3 => (\A h \in 1..4 : Lookup(h)=Linear(h))
=============================================================================
