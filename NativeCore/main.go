package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "prepare-country-database" {
		digest, err := prepareCountryDownload(os.Stdin, os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(digest)
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "dhcp-serve" || os.Args[1] == "packet-bridge") {
		run := serveConfiguredDHCP
		if os.Args[1] == "packet-bridge" {
			run = runPacketBridge
		}
		if err := run(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	configFile := flag.String("f", "", "JSON engine configuration")
	stateDir := flag.String("d", ".", "application state directory")
	checkOnly := flag.Bool("t", false, "validate the configuration then exit")
	convert := flag.Bool("convert-subscription", false, "convert a subscription on stdin to Surge proxy lines as JSON")
	moduleControl := flag.Bool("module-bridge", false, "use parent pipes for module management")
	enhancedFlow := flag.Bool("enhanced-flow-token-stdin", false, "read the enhanced flow launch key from the parent pipe")
	parentStdin := flag.Bool("parent-stdin", false, "exit when the parent closes stdin")
	protection := flag.String("udp-protection", "rules", "UDP policy: rules, strict or guarded")
	flag.Parse()
	switch *protection {
	case "rules", "strict", "guarded":
	default:
		fmt.Fprintln(os.Stderr, "invalid -udp-protection")
		os.Exit(2)
	}
	if *convert {
		if err := convertSubscription(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *configFile == "" {
		fmt.Fprintln(os.Stderr, "missing -f <config>")
		os.Exit(2)
	}
	cfg, err := loadConfig(*configFile)
	if err == nil {
		cfg.udpProtection.Store(protection)
	}
	if err == nil && *checkOnly {
		fmt.Println("OK")
		return
	}
	if err == nil {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if *moduleControl && !*parentStdin {
			fmt.Fprintln(os.Stderr, "-module-bridge requires -parent-stdin")
			os.Exit(2)
		}
		var flowToken []byte
		if *enhancedFlow {
			if !*parentStdin {
				fmt.Fprintln(os.Stderr, "-enhanced-flow-token-stdin requires -parent-stdin")
				os.Exit(2)
			}
			flowToken, err = readEnhancedFlowToken(os.Stdin)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		if *moduleControl {
			bridge := newModuleBridge(os.Stdout)
			ctx = context.WithValue(ctx, moduleBridgeKey{}, bridge)
		} else if *parentStdin {
			go func() {
				_, _ = io.Copy(io.Discard, os.Stdin)
				cancel()
			}()
		}
		err = runCore(ctx, cfg, *stateDir, flowToken)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runCore(ctx context.Context, cfg *CoreConfig, stateDir string, flowToken []byte) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	bindHost := cfg.BindAddress
	if bindHost == "" || bindHost == "localhost" {
		bindHost = "127.0.0.1"
	}
	mixed, err := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(cfg.MixedPort)))
	if err != nil {
		return fmt.Errorf("mixed listener: %w", err)
	}
	defer mixed.Close()

	// Bind all advertised endpoints before any client can observe a ready core.
	var controller net.Listener
	if cfg.ExternalController != "" {
		host, port, err := net.SplitHostPort(cfg.ExternalController)
		if err != nil {
			return fmt.Errorf("controller address: %w", err)
		}
		if host == "localhost" {
			host = "127.0.0.1"
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return errors.New("controller must listen on loopback")
		}
		controller, err = net.Listen("tcp", net.JoinHostPort(host, port))
		if err != nil {
			return fmt.Errorf("controller listener: %w", err)
		}
		defer controller.Close()
	}

	var snellListener *net.TCPListener
	if address := cfg.SnellServer.address(); address != "" {
		resolved, e := net.ResolveTCPAddr("tcp", address)
		if e != nil {
			return e
		}
		snellListener, e = net.ListenTCP("tcp", resolved)
		if e != nil {
			return fmt.Errorf("Snell listener: %w", e)
		}
		defer snellListener.Close()
	}
	var deviceListener net.Listener
	if address := cfg.deviceBind(); address != "" {
		deviceListener, err = net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("self-managed device listener: %w", err)
		}
		defer deviceListener.Close()
	}
	portListeners, err := bindForwards(cfg)
	if err != nil {
		return err
	}
	defer func() {
		for _, listener := range portListeners {
			listener.Close()
		}
	}()
	rt, err := newRuntime(cfg, stateDir)
	if err != nil {
		return err
	}
	rt.moduleBridge, _ = ctx.Value(moduleBridgeKey{}).(*moduleBridge)
	rt.flowToken = flowToken
	if bridge := rt.moduleBridge; bridge != nil {
		go func() { bridge.readReplies(os.Stdin, rt); cancel() }()
	}
	defer rt.Close()
	exits := make(chan error, 4+len(portListeners))
	servers := 1 + len(portListeners)
	if snellListener != nil {
		servers++
		go func() { exits <- serveSnell(ctx, snellListener, cfg, rt, mixed.Addr()) }()
	}
	if deviceListener != nil {
		servers++
		go func() { exits <- serveDevice(ctx, deviceListener, rt) }()
	}
	for address, listener := range portListeners {
		go func() { exits <- serveForward(ctx, address, listener, rt) }()
	}
	go func() { exits <- serveRuntimeMixed(ctx, mixed, rt) }()
	if controller != nil {
		servers++
		srv := &http.Server{
			Handler: rt.ControllerHandler(), ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout: time.Minute, MaxHeaderBytes: 64 << 10,
			BaseContext: func(net.Listener) context.Context { return ctx },
		}
		defer srv.Close()
		go func() {
			err := srv.Serve(controller)
			if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			exits <- err
		}()
	}
	log.Printf("Open Surge core listening on %s", mixed.Addr())
	var firstErr error
	select {
	case firstErr = <-exits:
		servers--
	case <-ctx.Done():
	}
	cancel()
	rt.Close()
	mixed.Close()
	if controller != nil {
		controller.Close()
	}
	for range servers {
		if err := <-exits; firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
