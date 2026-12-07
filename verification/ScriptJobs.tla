----------------------------- MODULE ScriptJobs -----------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Jobs
VARIABLES live, gen, phase, owner, value, disk
vars == <<live,gen,phase,owner,value,disk>>
Init == /\ live=TRUE /\ gen=1 /\ value=0 /\ disk=0
        /\ phase=[j \in Jobs |-> "idle"] /\ owner=[j \in Jobs |-> 0]
Admit(j) == /\ live /\ phase[j]="idle"
            /\ phase'=[phase EXCEPT ![j]="waiting"] /\ owner'=[owner EXCEPT ![j]=gen]
            /\ UNCHANGED <<live,gen,value,disk>>
Start(j) == /\ live /\ owner[j]=gen /\ phase[j]="waiting"
            /\ Cardinality({i \in Jobs:phase[i]="running"}) < 2
            /\ phase'=[phase EXCEPT ![j]="running"] /\ UNCHANGED <<owner,live,gen,value,disk>>
Commit(j) == /\ phase[j]="running" /\ (live /\ owner[j]=gen)
             /\ value'=owner[j] /\ disk'=value' /\ UNCHANGED <<live,gen,phase,owner>>
Finish(j) == /\ phase[j]#"idle" /\ phase'=[phase EXCEPT ![j]="idle"]
             /\ owner'=[owner EXCEPT ![j]=0] /\ UNCHANGED <<live,gen,value,disk>>
Reload == /\ live /\ gen=1 /\ gen'=2 /\ UNCHANGED <<live,phase,owner,value,disk>>
Close == /\ live /\ live'=FALSE /\ UNCHANGED <<gen,phase,owner,value,disk>>
Next == Reload \/ Close \/ (\E j \in Jobs: Admit(j) \/ Start(j) \/ Commit(j) \/ Finish(j))
Spec == Init /\ [][Next]_vars /\ (\A j \in Jobs: WF_vars(Finish(j)))
Shape == /\ gen \in 1..2 /\ owner \in [Jobs -> 0..2] /\ phase \in [Jobs -> {"idle","waiting","running"}]
         /\ value \in 0..2 /\ Cardinality({i \in Jobs:phase[i]="running"})<=2
AtomicStore == value=disk
CurrentWrites == [][value'#value => (live /\ value'=gen)]_vars
Sealed == [][~live => (\A j \in Jobs: phase[j]="idle" => phase'[j]="idle")]_vars
Drains == ~live ~> (\A j \in Jobs:phase[j]="idle")
=============================================================================
