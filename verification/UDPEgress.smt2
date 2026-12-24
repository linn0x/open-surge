; z3 verification/UDPEgress.smt2
; New UDP flow in rule mode. One leading guard then a fixed fallback.
; known means the policy host matches claude.ai or a subdomain.
; recognized is the first datagram classifier output, not protocol truth.
(declare-datatypes () ((Guard Domain443 All443 Quic) (Leaf Direct Peer Reject)))
(declare-const guard Guard)
(declare-const fallback Leaf)
(declare-const known Bool)
(declare-const recognized Bool)
(declare-const port443 Bool)
(define-fun blocked () Bool
 (or (and (= guard Domain443) known port443)
     (and (= guard All443) port443)
     (and (= guard Quic) recognized)))
(define-fun direct () Bool (= (ite blocked Reject fallback) Direct))
(assert port443)
; Counterexample even with successful QUIC classification.
(push)
(assert (and direct (= guard Domain443) recognized))
(check-sat)
(get-value (known recognized fallback))
(pop)
; No matching hostname can escape the domain guard.
(push)
(assert (and direct (= guard Domain443) known))
(check-sat)
(pop)
; Classifier-only blocking can miss an unrecognized packet.
(push)
(assert (and direct (= guard Quic)))
(check-sat)
(get-value (recognized fallback))
(pop)
; Port-level rejection is independent of hostname and classification.
(push)
(assert (and direct (= guard All443)))
(check-sat)
(pop)
; No direct route if the only alternate leaf is Peer or Reject.
(assert (and direct (not (= fallback Direct))))
(check-sat)

; Two consecutive datagrams, first plain UDP, then an identified QUIC
; handshake. A preexisting direct slot may be dialing or ready. A new
; QUIC dial is rejected by the leading rule. No live QUIC slot exists.
(reset)
(declare-datatypes () ((Slot Empty Pending Ready)))
(declare-const ordinary Slot)
(declare-const handshake Bool)
(define-fun old-direct () Bool (not (= ordinary Empty)))
(define-fun reused-direct () Bool (and old-direct (not handshake)))
(assert handshake)
(push)
(assert old-direct)
(check-sat) ; sat: destination-only reuse can leak
(pop)
(assert reused-direct)
(check-sat) ; unsat: neither queued nor ready direct slots can take it

; Launch policy is local and constant across reload. A recognized handshake
; and an opaque datagram receive the same protection. The routing result
; below is symbolic: groups, DNS and classifier may choose any leaf.
(reset)
(declare-datatypes () ((Mode Rules Strict Guarded) (Route Direct Proxy Reject)))
(declare-const mode Mode)
(declare-const udp Bool)
(declare-const port443 Bool)
(declare-const route Route)
(declare-const explicitDirect Bool)
(declare-const finalRule Bool)
(declare-const proxyFailure Bool)
(define-fun allow () Bool (and explicitDirect (not finalRule)))
(define-fun effective () Route
  (ite (and udp (or (and (= mode Strict) port443)
                     (and (= mode Guarded) (= route Direct) (not allow))))
       Reject route))
(define-fun outcome () Route
  (ite (and (= effective Proxy) proxyFailure) Reject effective))
(push)
(assert (and udp (= mode Guarded) (not allow) (= outcome Direct)))
(check-sat) ; unsat
(pop)
(push)
(assert (and udp (= mode Strict) port443 (not (= outcome Reject))))
(check-sat) ; unsat
(pop)
(push)
(assert (and (= route Proxy) proxyFailure (= outcome Direct)))
(check-sat) ; unsat
(pop)
(push)
(assert (and (or (not udp) (= mode Rules)) (not (= effective route))))
(check-sat) ; unsat
(pop)
(push)
(assert (and udp (= mode Guarded) allow (= outcome Direct)))
(check-sat) ; sat: preserve explicit exceptions
(pop)
