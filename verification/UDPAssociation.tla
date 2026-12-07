--------------------------- MODULE UDPAssociation ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

(* NativeCore/udp.go, one admitted destination/flow generation. Packet IDs
   identify valid incoming datagrams in socket receive order, including ones
   with empty payloads. Other source addresses/ports, invalid frames, FRAG,
   and new destinations over maxUDPFlows (128) are filtered before this flow.
   The pending limit is per current queue; a detached batch has its own space.
   "sent" records local upstream Write completions, not network delivery. *)
CONSTANTS Capacity, PacketCount
Packets == 1..PacketCount
None == 0
Empty == <<>>
VARIABLES phase, received, pending, batch, flushWriting, flushDone, published,
          direct, sent, overflow, cancelled
vars == <<phase, received, pending, batch, flushWriting, flushDone, published,
          direct, sent, overflow, cancelled>>

Init == /\ phase = "idle" /\ received = 0 /\ pending = Empty /\ batch = Empty
        /\ flushWriting = FALSE /\ flushDone = FALSE /\ published = FALSE /\ direct = None
        /\ sent = Empty /\ overflow = {} /\ cancelled = FALSE

Receive ==
  /\ phase \in {"idle", "dial", "open"} /\ ~cancelled
  /\ direct = None /\ received < PacketCount
  /\ LET id == received + 1
         enqueue == Len(pending) < Capacity
     IN /\ received' = id
        /\ phase' = IF phase = "idle" THEN "dial" ELSE phase
        /\ direct' = IF published THEN id ELSE None
        /\ pending' = IF ~published /\ enqueue THEN Append(pending, id) ELSE pending
        /\ overflow' = IF ~published /\ ~enqueue THEN overflow \cup {id} ELSE overflow
  /\ UNCHANGED <<batch, flushWriting, flushDone, published, sent, cancelled>>

(* On success AfterFunc is registered even if cancellation raced the dial;
   the flush worker runs independently of the association's receive loop. *)
DialOK ==
  /\ phase = "dial" /\ phase' = "open"
  /\ published' = FALSE
  /\ UNCHANGED <<received, pending, batch, flushWriting, flushDone, direct, sent, overflow, cancelled>>

DetachBatch ==
  /\ phase = "open" /\ ~flushDone /\ batch = Empty /\ pending # Empty
  /\ batch' = pending /\ pending' = Empty
  /\ UNCHANGED <<phase, received, flushWriting, flushDone, published, direct, sent, overflow, cancelled>>

Publish ==
  /\ phase = "open" /\ ~flushDone /\ batch = Empty /\ pending = Empty
  /\ flushDone' = TRUE /\ published' = TRUE
  /\ UNCHANGED <<phase, received, pending, batch, flushWriting, direct, sent, overflow, cancelled>>

StartFlushWrite ==
  /\ phase = "open" /\ batch # Empty /\ ~flushWriting /\ flushWriting' = TRUE
  /\ UNCHANGED <<phase, received, pending, batch, flushDone, published, direct, sent, overflow, cancelled>>

FinishFlushWrite ==
  /\ phase = "open" /\ flushWriting
  /\ sent' = Append(sent, Head(batch)) /\ batch' = Tail(batch) /\ flushWriting' = FALSE
  /\ UNCHANGED <<phase, received, pending, flushDone, published, direct, overflow, cancelled>>

FinishDirectWrite ==
  /\ phase = "open" /\ direct # None
  /\ sent' = Append(sent, direct) /\ direct' = None
  /\ UNCHANGED <<phase, received, pending, batch, flushWriting, flushDone, published, overflow, cancelled>>

Cancel ==
  /\ ~cancelled /\ cancelled' = TRUE
  /\ UNCHANGED <<phase, received, pending, batch, flushWriting, flushDone, published, direct, sent, overflow>>

BeginClose ==
  /\ phase' = "closing"
  /\ UNCHANGED <<received, pending, batch, flushWriting, flushDone, published, direct, sent, overflow, cancelled>>

(* Socket/deadline/peer errors and a failed/cancelled dial can discard every
   outstanding packet in the slot. No fairness assumption forces an I/O error
   or successful Write: the cancellation callback must work on a stuck peer. *)
IOError == /\ phase \in {"dial", "open"} /\ BeginClose
CancelBeforeOpen == /\ cancelled /\ phase \in {"idle", "dial"} /\ BeginClose
Interrupt == /\ cancelled /\ phase = "open" /\ BeginClose

(* Under net.Conn.Close's contract a blocked Write returns. Abstract the
   receive/flush acknowledgements and reader WaitGroup joins into one step. *)
FinishClose ==
  /\ phase = "closing" /\ phase' = "done"
  /\ pending' = Empty /\ batch' = Empty /\ direct' = None /\ flushWriting' = FALSE
  /\ UNCHANGED <<received, flushDone, published, sent, overflow, cancelled>>

Next == Receive \/ DialOK \/ DetachBatch \/ Publish \/ StartFlushWrite \/ FinishFlushWrite
        \/ FinishDirectWrite \/ Cancel \/ IOError \/ CancelBeforeOpen \/ Interrupt \/ FinishClose
Spec == Init /\ [][Next]_vars /\ WF_vars(CancelBeforeOpen) /\ WF_vars(Interrupt) /\ WF_vars(FinishClose)

Members(s) == {s[i] : i \in 1..Len(s)}
TypeOK ==
  /\ phase \in {"idle", "dial", "open", "closing", "done"}
  /\ received \in 0..PacketCount /\ direct \in Packets \cup {None}
  /\ pending \in Seq(Packets) /\ batch \in Seq(Packets) /\ sent \in Seq(Packets)
  /\ overflow \subseteq Packets /\ flushWriting \in BOOLEAN /\ flushDone \in BOOLEAN
  /\ published \in BOOLEAN /\ cancelled \in BOOLEAN
  /\ (flushWriting => batch # Empty)
QueueBound == Len(pending) <= Capacity /\ Len(batch) <= Capacity
FlushComplete == flushDone => (pending = Empty /\ batch = Empty /\ ~flushWriting)
LocalWriteOrder == \A i \in 2..Len(sent): sent[i-1] < sent[i]
(* Live packets are partitioned between successful writes, two queues, the
   synchronous direct Write, and explicitly dropped newest arrivals. *)
Accounted ==
  phase \in {"idle", "dial", "open"} =>
    /\ Members(sent) \cup Members(batch) \cup Members(pending) \cup ({direct} \cap Packets) \cup overflow = 1..received
    /\ Len(sent) + Len(batch) + Len(pending) + Cardinality({direct} \cap Packets) + Cardinality(overflow) = received
DropOnlyAtCapacity == [][(overflow' # overflow) => Len(pending) = Capacity]_vars
CanInterruptBlockedWrite ==
  (cancelled /\ phase = "open" /\ (flushWriting \/ direct # None)) => ENABLED Interrupt
CancellationCompletes == cancelled ~> (phase = "done")
=============================================================================
