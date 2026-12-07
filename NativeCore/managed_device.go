package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Open Surge devices are an explicitly configured TLS service. Their private
// hostname suffix is separate from the vendor's iCloud device namespace.
type managedDevice struct {
	Endpoint   string
	ServerName string `json:"server-name"`
	CAFile     string `json:"ca-file"`
	CertFile   string `json:"cert-file"`
	KeyFile    string `json:"key-file"`
	security   *tls.Config
}

func (d *managedDevice) compile(dir string, server bool) error {
	host, port, err := net.SplitHostPort(d.Endpoint)
	if err != nil || host == "" {
		return fmt.Errorf("invalid device endpoint %q", d.Endpoint)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return errors.New("invalid device port")
	}
	if d.CAFile == "" || d.CertFile == "" || d.KeyFile == "" {
		return errors.New("device mutual TLS requires ca-file, cert-file and key-file")
	}
	resolve := func(s string) string {
		if filepath.IsAbs(s) {
			return s
		}
		return filepath.Join(dir, s)
	}
	pem, err := os.ReadFile(resolve(d.CAFile))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid device CA file")
	}
	cert, err := tls.LoadX509KeyPair(resolve(d.CertFile), resolve(d.KeyFile))
	if err != nil {
		return err
	}
	d.security = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true}
	if server {
		d.security.ClientCAs = roots
		d.security.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		d.security.RootCAs = roots
		d.security.ServerName = d.ServerName
		if d.security.ServerName == "" {
			d.security.ServerName = host
		}
	}
	return nil
}
func (c *CoreConfig) compileDevices() error {
	peers := make(map[string]*managedDevice)
	for name, peer := range c.ManagedDevices {
		key := normalizedHost(name)
		if key == "" || strings.ContainsAny(key, "./:@ \t\n") || peer == nil || peers[key] != nil || c.localPonteDevice(key) {
			return fmt.Errorf("invalid or duplicate self-managed device name %q", name)
		}
		if err := peer.compile(c.ProfileDirectory, false); err != nil {
			return fmt.Errorf("device %q: %w", name, err)
		}
		peers[key] = peer
	}
	c.ManagedDevices = peers
	if c.DeviceServer != nil {
		return c.DeviceServer.compile(c.ProfileDirectory, true)
	}
	return nil
}
func (c *CoreConfig) deviceBind() string {
	if c.DeviceServer == nil {
		return ""
	}
	return c.DeviceServer.Endpoint
}
func (c *CoreConfig) dialDevice(ctx context.Context, name, network, address string) (net.Conn, error) {
	peer := c.ManagedDevices[normalizedHost(name)]
	if peer == nil {
		return nil, fmt.Errorf("self-managed device %q is not registered", name)
	}
	if network != "tcp" {
		return nil, errors.New("self-managed device tunnels support TCP")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := c.directDial(ctx, "tcp", peer.Endpoint)
	if err != nil {
		return nil, err
	}
	secure := tls.Client(raw, peer.security)
	closeHandshake := context.AfterFunc(ctx, func() { raw.Close() })
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	var result net.Conn
	if err = secure.HandshakeContext(ctx); err == nil {
		result, err = httpTunnel(secure, address, PolicyConfig{})
	}
	if !closeHandshake() || err != nil {
		raw.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return &outboundStream{Conn: result, transport: secure}, nil
}

type deviceAdmissionKey struct{}

func deviceAdmissionValid(ctx context.Context, cfg *CoreConfig) bool {
	checked, _ := ctx.Value(deviceAdmissionKey{}).(*CoreConfig)
	return checked == nil || cfg == checked
}

func (c *CoreConfig) authorizeDevice(state *tls.ConnectionState) error {
	if c.DeviceServer == nil || state == nil || len(state.PeerCertificates) == 0 {
		return errors.New("client certificate required")
	}
	chain := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		chain.AddCert(cert)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: c.DeviceServer.security.ClientCAs, Intermediates: chain, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

func serveDevice(ctx context.Context, l net.Listener, rt *Runtime) error {
	// Obtain the current trust roots and identity for each newly accepted peer.
	tlsListener := tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg, _, _ := rt.snapshot()
		return cfg.DeviceServer.security, nil
	}})
	server := &http.Server{BaseContext: func(net.Listener) context.Context { return ctx }, ReadHeaderTimeout: 12 * time.Second, MaxHeaderBytes: 32 << 10, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", 405)
			return
		}
		checked, _, _ := rt.snapshot()
		if err := checked.authorizeDevice(r.TLS); err != nil {
			http.Error(w, "Client certificate is not trusted by this profile", http.StatusForbidden)
			return
		}
		handleConnect(ctx, w, r, func(dctx context.Context, network, address, source string) (net.Conn, error) {
			dctx = context.WithValue(dctx, deviceAdmissionKey{}, checked)
			return rt.Dial(context.WithValue(dctx, inboundKey{}, "Self-managed device"), network, address, source)
		})
	})}
	stop := context.AfterFunc(ctx, func() { server.Close(); l.Close() })
	defer stop()
	err := server.Serve(tlsListener)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (r *Runtime) deviceStatus(w http.ResponseWriter, _ *http.Request) {
	cfg, _, _ := r.snapshot()
	status := object{"localDevice": cfg.Ponte.LocalName, "registeredPeers": len(cfg.ManagedDevices), "vendorRegistered": false}
	if p := cfg.Ponte.HostnameBridge; p != "" {
		status["vendorBridge"] = object{"policy": p, "endpoint": cfg.bridgeEndpoint(p)}
	}
	status["vendorDevicePolicies"] = len(cfg.Ponte.DeviceBridges)
	if cfg.DeviceServer != nil {
		status["listener"] = cfg.deviceBind()
	}
	reply(w, 200, status)
}
