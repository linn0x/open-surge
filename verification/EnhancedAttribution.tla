--------------------------- MODULE EnhancedAttribution -------------------------
EXTENDS Naturals

(* A token labels one core launch. A pair of nonces distinguishes each
   control connection within it. Proofs and UDP tags are symbolic, scoped
   to their role and this pair; the MAC primitive itself is assumed secure.
   The OS may supply an executable path, only a signing ID, or no identity. *)
Subjects == {"executable", "signer", "unknown"}
Missing == <<0,0>>
Proofs == ((1..2) \X (1..2)) \cup {Missing}
VARIABLES launch, serial, s
vars == <<launch, serial, s>>
Binding == <<launch, serial>>
Blank == [phase |-> "idle", local |-> FALSE, enabled |-> FALSE, origin |-> "unknown",
          server |-> Missing, client |-> Missing, subject |-> "unknown",
          pinned |-> 0, pinnedBy |-> Missing, packet |-> Missing, sender |-> 0,
          routed |-> "none"]
Init == /\ launch = 1 /\ serial = 0 /\ s = Blank

Open(local, enabled, origin) ==
    /\ serial < 2 /\ s.phase = "idle"
    /\ serial' = serial + 1 /\ UNCHANGED launch
    /\ s' = [Blank EXCEPT !.local = local, !.enabled = enabled, !.origin = origin,
                 !.phase = IF local /\ enabled THEN "challenge" ELSE "closed"]

(* Identity is sent only after the extension validates the core's proof. *)
CheckServer(proof) ==
    /\ s.phase = "challenge" /\ UNCHANGED <<launch,serial>>
    /\ s' = IF proof = Binding
            THEN [s EXCEPT !.phase = "sent", !.server = proof]
            ELSE [s EXCEPT !.phase = "closed"]

(* A valid client proof binds both this connection and its OS-supplied
   identity. A different body can arrive but cannot pass the transcript check. *)
CheckClient(proof, body) ==
    /\ s.phase = "sent" /\ UNCHANGED <<launch,serial>>
    /\ s' = IF proof = Binding /\ body = s.origin
            THEN [s EXCEPT !.phase = "bound", !.client = proof, !.subject = body]
            ELSE [s EXCEPT !.phase = "closed"]

Original(subject) == subject
DialTCP == /\ s.phase = "bound" /\ UNCHANGED <<launch,serial>>
           /\ s' = [s EXCEPT !.routed = Original(s.subject)]

(* The relay validates the tag before the first datagram claims its port.
   A later datagram must also arrive from the original pinned source. *)
Datagram(tag, port) ==
    /\ s.phase = "bound" /\ UNCHANGED <<launch,serial>>
    /\ LET tagged == tag = Binding
           first == s.pinned = 0 /\ tagged
           deliver == tagged /\ (first \/ port = s.pinned)
       IN s' = [s EXCEPT !.pinned = IF first THEN port ELSE @,
                        !.pinnedBy = IF first THEN tag ELSE @,
                        !.packet = IF deliver THEN tag ELSE @,
                        !.sender = IF deliver THEN port ELSE @,
                        !.routed = IF deliver THEN Original(s.subject) ELSE @]

Close == /\ s.phase # "idle" /\ s' = Blank /\ UNCHANGED <<launch,serial>>
Restart == /\ launch = 1 /\ launch' = 2 /\ serial' = 0 /\ s' = Blank
Next == (\E l,e \in BOOLEAN, o \in Subjects : Open(l,e,o))
        \/ (\E p \in Proofs : CheckServer(p)
              \/ (\E b \in Subjects : CheckClient(p,b))
              \/ (\E port \in 1..2 : Datagram(p,port)))
        \/ DialTCP \/ Close \/ Restart
Spec == Init /\ [][Next]_vars

PrivateListener == s.phase \in {"challenge","sent","bound"} => s.local /\ s.enabled
TrustedServer == s.phase \in {"sent","bound"} => s.server = Binding
TrustedOrigin == s.phase = "bound" => s.client = Binding /\ s.subject = s.origin
AuthenticatedPin == s.pinned # 0 => s.pinnedBy = Binding
BoundDatagram == s.sender # 0 => s.packet = Binding /\ s.sender = s.pinned
RoutingIdentity == s.routed # "none" => s.routed = s.origin
================================================================================
