--------------------------- MODULE PonteBridge ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Ports, Fixed, Off, Empty
VARIABLES active, pending, debug, kind, flow
vars == <<active,pending,debug,kind,flow>>
PortsWithOff == Ports \cup {Off}
Configs == [1..2 -> PortsWithOff]
\* Index 1 is the .sgponte listener, index 2 is a dedicated DEVICE listener.
\* Each port symbol in this model denotes an overlapping address/port endpoint.
Usable(c,d) == /\ \A i \in 1..2 : c[i] = Off \/ (c[i] \notin Fixed /\ c[i] # d)
               /\ (c[2] = Off \/ c[2] # c[1])
Init == /\ active = <<Off,Off>> /\ pending = Empty /\ debug = Off
        /\ kind = "local" /\ flow = "none"
Stage(c) == /\ pending = Empty /\ pending' = c
            /\ UNCHANGED <<active,debug,kind,flow>>
Publish == /\ pending # Empty
           /\ active' = IF Usable(pending,debug) THEN pending ELSE active
           /\ pending' = Empty /\ UNCHANGED <<debug,kind,flow>>
Debugger(p) == /\ p = Off \/ (debug = Off /\ Usable(active,p))
               /\ debug' = p /\ UNCHANGED <<active,pending,kind,flow>>
Begin(k) == /\ flow = "none" /\ kind' = k
            /\ flow' = CASE k = "local" -> "direct"
                           [] k = "name" -> IF active[1] # Off \/ active[2] # Off THEN "waiting" ELSE "failed"
                           [] k = "device" -> IF active[2] # Off THEN "waiting" ELSE "failed"
            /\ UNCHANGED <<active,pending,debug>>
Result(ok) == /\ flow = "waiting" /\ flow' = IF ok THEN "proxied" ELSE "failed"
              /\ UNCHANGED <<active,pending,debug,kind>>
Finish == /\ flow \in {"failed","direct","proxied"} /\ flow' = "none"
          /\ UNCHANGED <<active,pending,debug,kind>>
Next == \/ \E c \in Configs : Stage(c)
        \/ Publish \/ \E p \in PortsWithOff \ Fixed : Debugger(p)
        \/ \E k \in {"local","name","device"} : Begin(k)
        \/ \E ok \in BOOLEAN : Result(ok)
        \/ Finish \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
TypeOK == /\ active \in Configs /\ pending \in Configs \cup {Empty}
          /\ debug \in PortsWithOff /\ kind \in {"local","name","device"}
          /\ flow \in {"none","failed","direct","proxied","waiting"}
ActiveValid == Usable(active,debug)
NoFailedCloudDirect == (kind # "local") => flow # "direct"
RejectedPreservesActive == [][pending # Empty /\ ~Usable(pending,debug) => active' = active]_vars
=============================================================================
