----------------------------- MODULE NativeStore -----------------------------
EXTENDS Naturals
Keys == {"read","write","other"}
Values == [Keys -> 0..2]
VARIABLES data, durable, base, active, readKey, gen, owner, live, fresh, preserved
v == <<data,durable,base,active,readKey,gen,owner,live,fresh,preserved>>
Init == /\ data=[k \in Keys |-> 0] /\ durable=data /\ base=data
        /\ active=FALSE /\ gen=1 /\ owner=1 /\ live=TRUE /\ readKey="read"
        /\ fresh=TRUE /\ preserved=TRUE
Open(k) == /\ live /\ ~active /\ k \in Keys
           /\ base'=data /\ active'=TRUE /\ owner'=gen /\ readKey'=k
           /\ UNCHANGED <<data,durable,gen,live,fresh,preserved>>
\* A synchronous writer or another completed transaction on the same store.
Other(k) == /\ live /\ k \in Keys /\ data[k] < 2
            /\ data'=[data EXCEPT ![k]=@+1] /\ durable'=data'
            /\ UNCHANGED <<base,active,readKey,gen,owner,live,fresh,preserved>>
Commit == /\ active
          /\ LET touched == {readKey,"write"}
                 unchanged == \A k \in touched: base[k]=data[k]
                 accept == live /\ gen=owner /\ unchanged
             IN /\ data'=IF accept THEN [data EXCEPT !["write"]=2] ELSE data
                /\ durable'=data' /\ fresh'=(accept => (live /\ gen=owner /\ unchanged))
                /\ preserved'=(\A k \in Keys \ {"write"}: data'[k]=data[k])
          /\ active'=FALSE /\ UNCHANGED <<base,readKey,gen,owner,live>>
Abort == /\ active /\ active'=FALSE /\ UNCHANGED <<data,durable,base,readKey,gen,owner,live,fresh,preserved>>
Reload == /\ live /\ gen=1 /\ gen'=2 /\ UNCHANGED <<data,durable,base,active,readKey,owner,live,fresh,preserved>>
Stop == /\ live /\ live'=FALSE /\ UNCHANGED <<data,durable,base,active,readKey,gen,owner,fresh,preserved>>
Next == Stop \/ Reload \/ Abort \/ Commit \/ (\E k \in Keys : Open(k) \/ Other(k))
Spec == Init /\ [][Next]_v
Shape == /\ data \in Values /\ base \in Values /\ gen \in 1..2 /\ owner \in 1..2 /\ readKey \in Keys
Atomic == data=durable
FreshReadsAndWrites == fresh
PreservesDisjoint == preserved
=============================================================================
