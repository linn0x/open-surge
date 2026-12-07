--------------------------- MODULE NativeScript ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Jobs
Engines == {"jsc","webview"}
Phases == {"idle","queued","worker","reaped"}
VARIABLES live, gen, phase, owner, engine, held, validReply
v == <<live,gen,phase,owner,engine,held,validReply>>
Init == /\ live=TRUE /\ gen=1 /\ validReply=TRUE
        /\ phase=[j \in Jobs |-> "idle"] /\ owner=[j \in Jobs |-> 0]
        /\ engine=[j \in Jobs |-> "none"] /\ held={}
Admit(j,e) == /\ live /\ phase[j]="idle" /\ e \in Engines
              /\ phase'=[phase EXCEPT ![j]="queued"] /\ owner'=[owner EXCEPT ![j]=gen]
              /\ engine'=[engine EXCEPT ![j]=e] /\ UNCHANGED <<live,gen,held,validReply>>
\* One slot per engine in the finite instance. Both engine pools are reachable.
Start(j) == /\ phase[j]="queued" /\ live /\ owner[j]=gen
            /\ ~\E k \in held : engine[k]=engine[j]
            /\ held'=held \cup {j} /\ phase'=[phase EXCEPT ![j]="worker"]
            /\ UNCHANGED <<owner,engine,live,gen,validReply>>
Reap(j) == /\ phase[j]="worker"
           /\ phase'=[phase EXCEPT ![j]="reaped"]
           /\ UNCHANGED <<live,gen,held,engine,owner,validReply>>
Finish(j) == /\ phase[j] \in {"queued","reaped"}
             /\ phase'=[phase EXCEPT ![j]="idle"] /\ held'=held \ {j}
             /\ owner'=[owner EXCEPT ![j]=0] /\ engine'=[engine EXCEPT ![j]="none"]
             /\ UNCHANGED <<live,gen,validReply>>
Publish(j) == /\ phase[j]="reaped" /\ (live /\ owner[j]=gen)
              /\ validReply'=(live /\ owner[j]=gen)
              /\ UNCHANGED <<live,gen,phase,owner,held,engine>>
Reload == /\ live /\ gen=1 /\ gen'=2 /\ UNCHANGED <<live,phase,owner,held,engine,validReply>>
Stop == /\ live /\ live'=FALSE /\ UNCHANGED <<gen,phase,owner,held,engine,validReply>>
Next == Reload \/ Stop \/ (\E j \in Jobs: (\E e \in Engines: Admit(j,e)) \/ Start(j) \/ Reap(j) \/ Finish(j) \/ Publish(j))
Spec == Init /\ [][Next]_v /\ (\A j \in Jobs: WF_v(Reap(j)) /\ WF_v(Finish(j)))
Shape == /\ gen \in {1,2} /\ held \subseteq Jobs /\ phase \in [Jobs -> Phases]
         /\ engine \in [Jobs -> (Engines \cup {"none"})] /\ owner \in [Jobs -> 0..2]
Accounting == \A j \in Jobs : (j \in held) = (phase[j] \in {"worker","reaped"})
Bound == \A e \in Engines : Cardinality({j \in held : engine[j]=e})<=1
CurrentResult == validReply
Drains == ~live ~> (held={} /\ \A j \in Jobs:phase[j]="idle")
=============================================================================
