---------------------------- MODULE SystemRoutes ----------------------------
EXTENDS Naturals
(* Two explicit /32 targets. Unix identity, a pinned signed helper and an
   exact session/plan challenge are represented by one proof bit. Darwin
   detach atomically projects all entries owned by this interface out of
   the route table. A preexisting or subsequently replaced route has a
   distinct owner. Closure may race any part of configuration. *)
Hosts == {1,2}
Owners == {"absent","external","utun"}
VARIABLES phase, table, proved, writes, cancelled
v == <<phase,table,proved,writes,cancelled>>
Init == /\ phase="off" /\ table \in [Hosts->{"absent","external"}]
        /\ proved=FALSE /\ writes={} /\ cancelled=FALSE
Start == /\ phase="off" /\ phase'="requested" /\ proved'=FALSE
         /\ writes'={} /\ cancelled'=FALSE /\ UNCHANGED table
Authenticate(valid) == /\ phase="requested" /\ ~cancelled
         /\ phase'=(IF valid THEN "authorized" ELSE "closing")
         /\ proved'=valid /\ UNCHANGED <<table,writes,cancelled>>
Configure == /\ phase="authorized" /\ ~cancelled /\ phase'="setup"
             /\ UNCHANGED <<table,writes,proved,cancelled>>
Claim(h) == /\ phase="setup" /\ ~cancelled /\ h \notin writes
            /\ table[h]="absent" /\ table'=[table EXCEPT ![h]="utun"]
            /\ writes'=writes \cup {h} /\ UNCHANGED <<phase,proved,cancelled>>
Publish == /\ phase="setup" /\ ~cancelled /\ writes=Hosts
           /\ phase'="active" /\ UNCHANGED <<table,writes,proved,cancelled>>
Revoke == /\ phase \notin {"closing","off"} /\ ~cancelled /\ cancelled'=TRUE
          /\ UNCHANGED <<phase,table,proved,writes>>
BeginClose == /\ phase \notin {"closing","off"}
              /\ phase'="closing" /\ UNCHANGED <<table,writes,proved,cancelled>>
Detach == /\ phase="closing" /\ phase'="off"
          /\ table'=[h \in Hosts |-> IF table[h]="utun" THEN "absent" ELSE table[h]]
          /\ writes'={} /\ proved'=FALSE /\ cancelled'=FALSE
Replace(h) == /\ table[h]#"external" /\ table'=[table EXCEPT ![h]="external"]
              /\ UNCHANGED <<phase,proved,writes,cancelled>>
Next == Start \/ Authenticate(TRUE) \/ Authenticate(FALSE) \/ Configure \/ Publish \/ Revoke
        \/ BeginClose \/ Detach \/ (\E h \in Hosts: Claim(h) \/ Replace(h))
Spec == Init /\ [][Next]_v
Authorized == phase \in {"authorized","setup","active"} => proved
Restored == phase="off" => (\A h \in Hosts: table[h]#"utun")
ExternalOwnership == [][\A h \in Hosts: table[h]="external" => table'[h]="external"]_v
NoLateClaims == [][cancelled => writes' \subseteq writes]_v
ReadyAfterSetup == phase="active" => writes=Hosts
=============================================================================
