package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func deviceTestIdentities(t *testing.T, dir string) {
	t.Helper()
	type item struct {
		name  string
		usage x509.ExtKeyUsage
	}
	var ca *x509.Certificate
	var signer *ecdsa.PrivateKey
	for i, who := range []item{{"ca", 0}, {"server", x509.ExtKeyUsageServerAuth}, {"client", x509.ExtKeyUsageClientAuth}} {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + i)), Subject: pkix.Name{CommonName: who.name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true}
		if i == 0 {
			cert.IsCA = true
			cert.KeyUsage = x509.KeyUsageCertSign
			ca = cert
			signer = k
		} else {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{who.usage}
			cert.KeyUsage = x509.KeyUsageDigitalSignature
			cert.DNSNames = []string{who.name + ".test"}
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, &k.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		for suffix, block := range map[string]*pem.Block{".pem": {Type: "CERTIFICATE", Bytes: der}, ".key": {Type: "EC PRIVATE KEY", Bytes: key}} {
			if err := os.WriteFile(filepath.Join(dir, who.name+suffix), pem.EncodeToMemory(block), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestSelfManagedDeviceTwoProcesses(t *testing.T) {
	if file := os.Getenv("OPEN_SURGE_TEST_DEVICE_PROCESS"); file != "" {
		cfg, err := loadConfig(file)
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		go func() { io.Copy(io.Discard, os.Stdin); stop() }()
		if err = runCore(ctx, cfg, filepath.Dir(file), nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	deviceTestIdentities(t, dir)
	target := forwardEcho(t, "B")
	a, b, mtls := freeForwardAddress(t), freeForwardAddress(t), freeForwardAddress(t)
	hostPort := func(s string) int { _, p, _ := net.SplitHostPort(s); n, _ := strconv.Atoi(p); return n }
	start := func(name, mixed string, cfg map[string]any) {
		cfg["mixed-port"] = hostPort(mixed)
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		config := filepath.Join(dir, name+".json")
		if err = os.WriteFile(config, data, 0600); err != nil {
			t.Fatal(err)
		}
		exe, _ := os.Executable()
		cmd := exec.Command(exe, "-test.run", "^TestSelfManagedDeviceTwoProcesses$")
		cmd.Env = append(os.Environ(), "OPEN_SURGE_TEST_DEVICE_PROCESS="+config)
		var logs bytes.Buffer
		cmd.Stdout = &logs
		cmd.Stderr = &logs
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			input.Close()
			if err := cmd.Wait(); err != nil {
				t.Errorf("%s exited %v: %s", name, err, logs.String())
			}
		})
		for i := 0; i < 200; i++ {
			probe, err := net.DialTimeout("tcp", mixed, 25*time.Millisecond)
			if err == nil {
				probe.Close()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s did not bind", name)
	}
	start("peer", b, map[string]any{"open-surge-device-server": map[string]string{"endpoint": mtls, "ca-file": "ca.pem", "cert-file": "server.pem", "key-file": "server.key"}, "hosts": map[string]string{"private.test": "127.0.0.1"}, "rules": []string{fmt.Sprintf("DST-PORT,%d,DIRECT", hostPort(target)), "MATCH,REJECT"}})
	start("client", a, map[string]any{"open-surge-devices": map[string]any{"home": map[string]string{"endpoint": mtls, "server-name": "server.test", "ca-file": "ca.pem", "cert-file": "client.pem", "key-file": "client.key"}}, "rules": []string{"DOMAIN,private.test,DEVICE:home", "MATCH,REJECT"}})
	for _, host := range []string{"private.test", "home.opensurge-device"} {
		c, err := net.Dial("tcp", a)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		address := net.JoinHostPort(host, strconv.Itoa(hostPort(target)))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", address, address)
		r := bufio.NewReader(c)
		resp, err := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
		if err != nil || resp.StatusCode != 200 {
			c.Close()
			t.Fatalf("%s CONNECT: %+v, %v", host, resp, err)
		}
		io.WriteString(c, " hello")
		c.(*net.TCPConn).CloseWrite()
		reply, err := io.ReadAll(r)
		c.Close()
		if err != nil || string(reply) != "B hello" {
			t.Fatalf("%s got %q, %v", host, reply, err)
		}
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	unauthorized, err := tls.Dial("tcp", mtls, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "server.test"})
	if err == nil {
		defer unauthorized.Close()
		unauthorized.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprintf(unauthorized, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if _, err := http.ReadResponse(bufio.NewReader(unauthorized), &http.Request{Method: "CONNECT"}); err == nil {
			t.Fatal("accepted a client without its own certificate")
		}
	}
}

func TestDeviceAdmissionRejectsStaleHandshake(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dialed, resume := make(chan struct{}), make(chan struct{})
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		if _, e = http.ReadRequest(bufio.NewReader(c)); e != nil {
			return
		}
		close(dialed)
		<-resume
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	}()
	old := routingFixture(t, map[string]any{"proxies": []map[string]any{{"name": "hold", "type": "http", "server": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port}}, "rules": []string{"MATCH,hold"}})
	rt, e := newRuntime(old, t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), deviceAdmissionKey{}, old), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		c, err := rt.Dial(ctx, "tcp", "private.test:80", "127.0.0.1:12000")
		if c != nil {
			c.Close()
		}
		result <- err
	}()
	select {
	case <-dialed:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	err = rt.reload(routingFixture(t, nil))
	close(resume)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("published stale TLS admission: %v", err)
	}
}
