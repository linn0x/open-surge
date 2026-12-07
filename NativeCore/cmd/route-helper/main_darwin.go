//go:build darwin

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"net.opensurge/core/internal/splitroute"
)

func main() {
	fs := flag.NewFlagSet("Open Surge Route Helper", flag.ExitOnError)
	socket := fs.String("socket", "", "one-time Unix endpoint")
	hosts := fs.String("hosts", "", "selected IPv4 hosts")
	egress := fs.String("egress", "", "physical en interface")
	check := fs.Bool("check", false, "validate the plan without creating an interface")
	sid := fs.String("session", "", "core session ID")
	policy := fs.String("policy", "", "fixed outbound")
	pub := fs.String("public-key", "", "ephemeral session public key")
	pid := fs.Int("core-pid", -1, "initiating core PID")
	uid := fs.Int("core-uid", -1, "initiating account")
	birth := fs.String("core-start", "", "initiating process start time")
	cd := fs.String("core-cdhash", "", "embedded expected core CodeDirectory hash")
	fs.Parse(os.Args[1:])
	run := func() error {
		p, err := splitroute.Parse(strings.Split(*hosts, ","), *egress)
		if err != nil {
			return err
		}
		if *check {
			fmt.Println("OK")
			return nil
		}
		if *socket == "" {
			return fmt.Errorf("a private gateway socket is required")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		c, err := new(net.Dialer).DialContext(ctx, "unix", *socket)
		if err != nil {
			return err
		}
		defer c.Close()
		if *pid <= 0 || *uid < 0 || *birth == "" || !splitroute.VerifyPeer(c, *uid, *pid, *birth, *cd) {
			return fmt.Errorf("Unix peer identity differs from the authorized core")
		}
		k, err := hex.DecodeString(*pub)
		if err != nil {
			return err
		}
		proof := splitroute.Approval{Session: *sid, Policy: *policy, Egress: *egress, Hosts: strings.Split(*hosts, ",")}
		if err = splitroute.VerifyCore(c, proof, ed25519.PublicKey(k)); err != nil {
			return err
		}
		return splitroute.Run(ctx, p, splitroute.Darwin{}, c)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
