package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net.opensurge/core/internal/dhcp"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

type gatewayManager struct {
	mu     sync.Mutex
	server *dhcp.Server
	sealed bool
}

func (g *gatewayManager) close(seal bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sealed = g.sealed || seal
	if g.server != nil {
		g.server.Close()
		g.server = nil
	}
}
func (g *gatewayManager) start(directory string, policy dhcp.Policy, lan *dhcp.LANConfig) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sealed {
		return errors.New("engine stopped")
	}
	if g.server != nil {
		return errors.New("stop the current DHCP service before starting another")
	}
	var server *dhcp.Server
	var err error
	if lan == nil {
		server, err = dhcp.Start(directory, policy)
	} else {
		server, err = dhcp.StartLAN(directory, policy, *lan)
	}
	if err == nil {
		g.server = server
	}
	return err
}
func (g *gatewayManager) policy(p dhcp.Policy) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.server != nil {
		g.server.SetPolicy(p)
	}
}
func (g *gatewayManager) status() dhcp.Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.server == nil {
		return dhcp.Status{Leases: []dhcp.Lease{}}
	}
	return g.server.Status()
}
func (g *gatewayManager) client(action string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.server == nil {
		return errors.New("start the isolated DHCP service")
	}
	return g.server.TestClient(action)
}

func (r *Runtime) registerGateway(mux *http.ServeMux) {
	r.registerPacketGateway(mux)
	r.registerSystemRoutes(mux)
	mux.HandleFunc("GET /gateway/dhcp", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, r.gateway.status()) })
	mux.HandleFunc("POST /gateway/dhcp/start", func(w http.ResponseWriter, _ *http.Request) {
		r.mu.RLock()
		err := r.gateway.start(r.stateDir, r.config.DHCP, nil)
		r.mu.RUnlock()
		if err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, r.gateway.status())
	})
	mux.HandleFunc("POST /gateway/dhcp/lan", func(w http.ResponseWriter, req *http.Request) {
		var config dhcp.LANConfig
		if err := readBody(w, req, &config); err != nil {
			bad(w, err)
			return
		}
		r.mu.RLock()
		err := r.gateway.start(r.stateDir, r.config.DHCP, &config)
		r.mu.RUnlock()
		if err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, r.gateway.status())
	})
	mux.HandleFunc("POST /gateway/dhcp/stop", func(w http.ResponseWriter, _ *http.Request) {
		r.gateway.close(false)
		reply(w, 200, r.gateway.status())
	})
	mux.HandleFunc("POST /gateway/dhcp/client/{action}", func(w http.ResponseWriter, req *http.Request) {
		if err := r.gateway.client(req.PathValue("action")); err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, r.gateway.status())
	})
}

// dhcp-serve runs in the foreground under the caller's existing credentials.
// No helper, privilege escalation, route change, or automatic startup occurs.
func serveConfiguredDHCP(args []string) error {
	f := flag.NewFlagSet("dhcp-serve", flag.ContinueOnError)
	path := f.String("config", "", "JSON LAN deployment configuration")
	dir := f.String("state-dir", "", "existing private lease database directory")
	check := f.Bool("check", false, "validate the plan without enumerating interfaces or opening a socket")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *path == "" || (!*check && *dir == "") {
		return errors.New("use dhcp-serve -config plan.json -state-dir <directory>, or add -check for offline validation")
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var plan struct {
		dhcp.LANConfig
		Lease dhcp.Policy `json:"lease"`
	}
	if err = json.Unmarshal(raw, &plan); err != nil {
		return err
	}
	if err = plan.LANConfig.Validate(); err != nil {
		return err
	}
	policy, err := plan.Lease.Normalized()
	if err != nil {
		return err
	}
	if *check {
		fmt.Println("OK")
		return nil
	}
	if fi, e := os.Stat(*dir); e != nil || !fi.IsDir() {
		return errors.New("choose an existing lease state directory")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	server, err := dhcp.StartLAN(*dir, policy, plan.LANConfig)
	if err != nil {
		return err
	}
	defer server.Close()
	fmt.Fprintf(os.Stderr, "DHCPv4 listening on %s using %s\n", plan.Interface, plan.Server)
	<-ctx.Done()
	return nil
}
