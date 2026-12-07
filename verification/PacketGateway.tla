---------------------------- MODULE PacketGateway ----------------------------
EXTENDS Naturals

(* One listener and one representative peer. The accept loop can hold a
   socket from Accept before peers.Add, even after listener.Close starts.
   A TCP and a UDP worker represent independent wait-group participants.
   "releasing" is after count-- but before workers.Done. The two writers
   share one Unix output stream: stack output and intercepted DHCP replies.
   The bridge's reader expects a prefix followed by its exact payload.
   A stream that closes mid-frame may discard that incomplete final frame.

   This safety model abstracts socket I/O and the durations of Go scheduling,
   cancellation, and TCP handshakes. It does not assume bounded stop latency.
   Time, IP packet contents, kernel utun behavior and a second independent
   peer are outside the finite abstraction.
*)
Protocols == {"tcp", "udp"}
Writers == {"ip", "dhcp"}
Empty == "header"
Idle == [p \in Protocols |-> "idle"]

VARIABLES listener, pending, peer, workers, writing, decoder
s == <<listener, pending, peer, workers, writing, decoder>>

Init == /\ listener = "down" /\ pending = FALSE /\ peer = "none"
        /\ workers = Idle /\ writing = {} /\ decoder = Empty

Start == /\ listener = "down" /\ listener' = "open"
         /\ UNCHANGED <<pending,peer,workers,writing,decoder>>

CanAccept == listener = "open"
Accept == /\ CanAccept /\ ~pending /\ peer = "none" /\ pending' = TRUE
          /\ UNCHANGED <<listener,peer,workers,writing,decoder>>

RegisterPeer == /\ pending /\ peer = "none" /\ pending' = FALSE
                /\ peer' = "live" /\ UNCHANGED <<listener,workers,writing,decoder>>

BeginStop == /\ listener = "open" /\ listener' = "closing"
             /\ UNCHANGED <<pending,peer,workers,writing,decoder>>
WaitForPeers == /\ listener = "closing" /\ ~pending /\ listener' = "joining"
                /\ UNCHANGED <<pending,peer,workers,writing,decoder>>
StopComplete == /\ listener = "joining" /\ peer = "none" /\ listener' = "down"
                /\ UNCHANGED <<pending,peer,workers,writing,decoder>>

CanAdmit == peer = "live"
Admit(p) == /\ CanAdmit /\ workers[p] = "idle"
            /\ workers' = [workers EXCEPT ![p] = "admitted"]
            /\ UNCHANGED <<listener,pending,peer,writing,decoder>>
ReleaseSlot(p) == /\ workers[p] = "admitted"
                  /\ workers' = [workers EXCEPT ![p] = "releasing"]
                  /\ UNCHANGED <<listener,pending,peer,writing,decoder>>
WorkerDone(p) == /\ workers[p] = "releasing" /\ workers' = [workers EXCEPT ![p] = "idle"]
                 /\ UNCHANGED <<listener,pending,peer,writing,decoder>>

SealPeer == /\ peer = "live" /\ peer' = "draining"
            /\ UNCHANGED <<listener,pending,workers,writing,decoder>>
JoinPeer == /\ peer = "draining" /\ workers = Idle /\ writing = {}
            /\ peer' = "none"
            /\ UNCHANGED <<listener,pending,workers,writing,decoder>>

(* Model a single serialized Write at byte-stream granularity. The receiver's
   independent decoder observes the prefix before completing its payload. *)
CanWrite == writing = {}
WriteHeader(w) == /\ peer = "live" /\ w \notin writing /\ CanWrite
                  /\ writing' = writing \cup {w}
                  /\ decoder' = (IF decoder = Empty THEN w ELSE "corrupt")
                  /\ UNCHANGED <<listener,pending,peer,workers>>
WritePayload(w) == /\ w \in writing /\ writing' = writing \ {w}
                   /\ decoder' = (IF decoder = w THEN Empty ELSE "corrupt")
                   /\ UNCHANGED <<listener,pending,peer,workers>>
AbortOutput == /\ peer = "draining" /\ writing # {}
               /\ writing' = {} /\ decoder' = Empty
               /\ UNCHANGED <<listener,pending,peer,workers>>

Next == Start \/ Accept \/ RegisterPeer \/ BeginStop \/ WaitForPeers \/ StopComplete
        \/ SealPeer \/ JoinPeer \/ AbortOutput
        \/ (\E p \in Protocols : Admit(p) \/ ReleaseSlot(p) \/ WorkerDone(p))
        \/ (\E w \in Writers : WriteHeader(w) \/ WritePayload(w))
Spec == Init /\ [][Next]_s

Drained == listener = "down" => ~pending /\ peer = "none" /\ workers = Idle /\ writing = {}
WorkerBarrier == peer = "none" => workers = Idle
FrameIntegrity == decoder # "corrupt" /\ (decoder = Empty) = (writing = {})
ListenerSealed == [][(~pending /\ pending') => listener = "open"]_s
AdmissionSealed == [][(\E p \in Protocols : workers[p] = "idle" /\ workers'[p] = "admitted")
                      => peer = "live"]_s
=============================================================================
