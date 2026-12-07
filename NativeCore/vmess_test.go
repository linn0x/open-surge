package main

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"hash/crc32"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

func TestVMessHandshakeSelection(t *testing.T) {
	yes, no := true, false
	id := uuid.Must(uuid.FromString("13e02f57-8ccc-41ca-87a1-002645a270df"))
	for _, tc := range []struct {
		name   string
		aead   *bool
		alter  int
		legacy bool
	}{
		{"unchanged-default", nil, 0, false},
		{"aead", &yes, 0, false},
		{"legacy-primary", &no, 0, true},
		{"legacy-alternate", &no, 16, true},
		{"unchanged-alternate", nil, 16, true},
	} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(tc.name+"-"+network, func(t *testing.T) {
				p := PolicyConfig{Type: "vmess", UUID: id.String(), Cipher: "aes-128-gcm", AlterID: tc.alter, VMessAEAD: tc.aead}
				if err := compileOutbound(&p); err != nil {
					t.Fatal(err)
				}
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()
				peer.SetDeadline(time.Now().Add(2 * time.Second))
				done := make(chan error, 1)
				go func() {
					_, err := p.dialVMess(conn, network, M.ParseSocksaddr("127.0.0.1:80"))
					done <- err
				}()
				packet := make([]byte, 1024)
				start := time.Now().Unix()
				n, err := peer.Read(packet)
				if err != nil || n < 16 {
					t.Fatalf("handshake prefix: %d bytes, %v", n, err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				auth := packet[:16]
				if tc.legacy {
					key := id
					if tc.alter > 0 {
						key = vmess.AlterId(id)
					}
					for ts := start - 1; ts <= time.Now().Unix()+1; ts++ {
						mac := hmac.New(md5.New, key[:])
						mac.Write(binary.BigEndian.AppendUint64(nil, uint64(ts)))
						if hmac.Equal(mac.Sum(nil), auth) {
							return
						}
					}
					t.Fatal("expected a legacy timestamp authenticated with the configured account")
				}
				key := vmess.Key(id)
				cipher, err := aes.NewCipher(vmess.KDF(key[:], vmess.KDFSaltConstAuthIDEncryptionKey)[:16])
				if err != nil {
					t.Fatal(err)
				}
				cipher.Decrypt(auth, auth)
				if crc32.ChecksumIEEE(auth[:12]) != binary.BigEndian.Uint32(auth[12:]) {
					t.Fatal("invalid AEAD AuthID checksum")
				}
			})
		}
	}
}

func TestSubscriptionVMessAuthentication(t *testing.T) {
	const id = "13e02f57-8ccc-41ca-87a1-002645a270df"
	for _, tc := range []struct{ label, input, flag string }{
		{"clash-default", "proxies: [{name: A, type: vmess, server: edge.test, port: 80, uuid: " + id + "}]", "true"},
		{"clash-legacy", "proxies: [{name: A, type: vmess, server: edge.test, port: 80, uuid: " + id + ", alterId: 2}]", "false"},
		{"sing-box", `{"outbounds":[{"type":"vmess","server":"edge.test","server_port":80,"uuid":"` + id + `"}]}`, "true"},
		{"share-link", "vmess://" + id + "@edge.test:80?aid=0", "true"},
		{"quantumult-modern", "vmess=edge.test:80, password=" + id + ", aead=true, tag=Test", "true"},
		{"quantumult-legacy", "vmess=edge.test:80, password=" + id + ", aead=false, tag=Test", "false"},
		{"contradiction", "vmess://" + id + "@edge.test:80?aid=8&aead=true", ""},
		{"xray-legacy", "vmess://" + id + "@edge.test:80?type=grpc&aead=false", ""},
		{"invalid-boolean", "vmess://" + id + "@edge.test:80?aead=bad", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			result := convertedSubscription(t, tc.input)
			if tc.flag == "" {
				if len(result.Warnings) != 1 || len(result.Lines) != 0 {
					t.Fatalf("expected rejected node: %+v", result)
				}
			} else if len(result.Warnings) != 0 || len(result.Lines) != 1 || !strings.Contains(result.Lines[0], "vmess-aead="+tc.flag) {
				t.Fatalf("wrong VMess mode: %+v", result)
			}
		})
	}
}
