package splitroute

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

type Approval struct {
	Session, Policy, Egress string
	Hosts                   []string
}

func (a Approval) digest() [32]byte { b, _ := json.Marshal(a); return sha256.Sum256(b) }

// The public key is pinned by the initiating host along with the approved
// plan. The corresponding private key exists only inside this core session.
func VerifyCore(c net.Conn, a Approval, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("invalid session public key")
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	proof := make([]byte, 68)
	copy(proof, "OSQ1")
	plan := a.digest()
	copy(proof[4:], plan[:])
	if _, e := rand.Read(proof[36:]); e != nil {
		return e
	}
	if _, e := c.Write(proof); e != nil {
		return e
	}
	var reply [ed25519.SignatureSize]byte
	if _, e := io.ReadFull(c, reply[:]); e != nil {
		return e
	}
	if !ed25519.Verify(key, proof, reply[:]) {
		return errors.New("core session proof or authorized route plan does not match")
	}
	return nil
}
func AuthorizeHelper(c net.Conn, a Approval, key ed25519.PrivateKey) error {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	var proof [68]byte
	if _, e := io.ReadFull(c, proof[:]); e != nil {
		return e
	}
	target := a.digest()
	if !bytes.Equal(proof[:4], []byte("OSQ1")) || subtle.ConstantTimeCompare(target[:], proof[4:36]) != 1 {
		return errors.New("route helper requested a different plan")
	}
	_, e := c.Write(ed25519.Sign(key, proof[:]))
	return e
}
