package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SlasshyOverhere/warp-sdk/warp"
)

type runOptions struct {
	dataDir        string
	statePath      string
	socks          string
	http           string
	noHTTP         bool
	allowRemote    bool
	license        string
	endpoints      []string
	mtu            int
	debug          bool
	quiet          bool
	simulate       bool
	startupTimeout time.Duration
}

type readyEvent struct {
	Event string `json:"event"`
	daemonState
}

func parseRunOptions(argv []string, stderr io.Writer) (runOptions, bool) {
	var opts runOptions
	fs := newFlagSet("warpd run", stderr)
	fs.StringVar(&opts.dataDir, "data-dir", "", "")
	fs.StringVar(&opts.statePath, "state", "", "")
	fs.StringVar(&opts.socks, "socks", "127.0.0.1:0", "")
	fs.StringVar(&opts.http, "http", "127.0.0.1:0", "")
	fs.BoolVar(&opts.noHTTP, "no-http", false, "")
	fs.BoolVar(&opts.allowRemote, "allow-remote", false, "")
	fs.StringVar(&opts.license, "license", "", "")
	endpoints := fs.String("endpoints", "", "")
	fs.IntVar(&opts.mtu, "mtu", 0, "")
	fs.BoolVar(&opts.debug, "debug", false, "")
	fs.BoolVar(&opts.quiet, "quiet", false, "")
	fs.BoolVar(&opts.simulate, "simulate", false, "")
	fs.DurationVar(&opts.startupTimeout, "startup-timeout", 2*time.Minute, "")
	if !parseFlags(fs, argv, stderr) {
		return opts, false
	}
	if mtu := opts.mtu; mtu < 0 {
		fmt.Fprintln(stderr, "warpd: -mtu must not be negative")
		return opts, false
	}
	for _, ep := range strings.Split(*endpoints, ",") {
		if ep = strings.TrimSpace(ep); ep != "" {
			opts.endpoints = append(opts.endpoints, ep)
		}
	}
	return opts, true
}

func parseAddr(name, raw string, stderr io.Writer) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		fmt.Fprintf(stderr, "warpd: invalid %s address %q: %v\n", name, raw, err)
		return netip.AddrPort{}, false
	}
	return ap, true
}

func newToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func runDaemon(argv []string, stdout, stderr io.Writer) int {
	opts, ok := parseRunOptions(argv, stderr)
	if !ok {
		return 2
	}
	dataDir := opts.dataDir
	if dataDir == "" {
		dir, err := warp.DefaultDataDir()
		if err != nil {
			fmt.Fprintf(stderr, "warpd: %v\n", err)
			return 1
		}
		dataDir = dir
	}
	statePath, err := resolveStatePath(dataDir, opts.statePath)
	if err != nil {
		fmt.Fprintf(stderr, "warpd: %v\n", err)
		return 1
	}
	if prev, err := readState(statePath); err == nil {
		if _, perr := controlRequest(prev.Control, prev.Token, "status", time.Second); perr == nil {
			fmt.Fprintf(stderr, "warpd: already running (pid %d on %s)\n", prev.PID, prev.Control)
			return 1
		}
		os.Remove(statePath)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan struct{})

	var (
		stopOnce sync.Once
		stopCh   = make(chan struct{})
		client   *warp.Client
		ops      daemonOps
		socksAdr string
		httpAdr  string
	)
	stop := func() { stopOnce.Do(func() { close(stopCh) }) }

	if opts.simulate {
		socksLn, err := net.Listen("tcp", opts.socks)
		if err != nil {
			fmt.Fprintf(stderr, "warpd: listen socks: %v\n", err)
			return 1
		}
		defer socksLn.Close()
		socksAdr = socksLn.Addr().String()
		if !opts.noHTTP {
			httpLn, err := net.Listen("tcp", opts.http)
			if err != nil {
				fmt.Fprintf(stderr, "warpd: listen http: %v\n", err)
				return 1
			}
			defer httpLn.Close()
			httpAdr = httpLn.Addr().String()
		}
	} else {
		socksAP, ok := parseAddr("socks", opts.socks, stderr)
		if !ok {
			return 2
		}
		cfg := warp.Config{
			DataDir:     dataDir,
			SOCKS:       &socksAP,
			License:     opts.license,
			Endpoints:   opts.endpoints,
			MTU:         opts.mtu,
			AllowRemote: opts.allowRemote,
			OnReady:     func() { close(ready) },
		}
		if !opts.noHTTP {
			httpAP, ok := parseAddr("http", opts.http, stderr)
			if !ok {
				return 2
			}
			cfg.HTTP = &httpAP
		}
		client, err = warp.NewClient(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "warpd: %v\n", err)
			return 1
		}
		socksAdr = client.SOCKSAddr().String()
		if ap := client.HTTPAddr(); ap.IsValid() {
			httpAdr = ap.String()
		}
	}

	ctlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(stderr, "warpd: listen control: %v\n", err)
		return 1
	}
	defer ctlLn.Close()

	token, err := newToken()
	if err != nil {
		fmt.Fprintf(stderr, "warpd: generate control token: %v\n", err)
		return 1
	}
	info := daemonState{
		PID:       os.Getpid(),
		Protocol:  protocolVersion,
		Version:   version(),
		SOCKS:     socksAdr,
		HTTP:      httpAdr,
		Control:   ctlLn.Addr().String(),
		Token:     token,
		DataDir:   dataDir,
		StartedAt: time.Now(),
	}

	if client != nil {
		ops = &clientOps{c: client, info: info, stopFn: stop}
	} else {
		ops = &simOps{info: info, started: time.Now(), stopFn: stop}
	}
	ctl := &controller{token: token, ops: ops}
	go ctl.serve(ctlLn)

	startDone := make(chan error, 1)
	startReturned := false
	if client == nil {
		close(ready)
	} else {
		go func() { startDone <- client.Start(ctx) }()
	}
	if !opts.quiet {
		fmt.Fprintf(stderr, "warpd: starting WARP tunnel, data dir %s\n", dataDir)
	}

	select {
	case <-ready:
	case err := <-startDone:
		startReturned = true
		if err != nil {
			fmt.Fprintf(stderr, "warpd: %v\n", err)
			return 1
		}
		return 0
	case <-time.After(opts.startupTimeout):
		fmt.Fprintf(stderr, "warpd: tunnel not ready after %s\n", opts.startupTimeout)
		cancel()
		if client != nil {
			client.Stop()
		}
		return 1
	}

	if err := writeState(statePath, info); err != nil {
		fmt.Fprintf(stderr, "warpd: %v\n", err)
		cancel()
		if client != nil {
			client.Stop()
		}
		return 1
	}
	defer removeState(statePath, token)

	if err := json.NewEncoder(stdout).Encode(readyEvent{Event: "ready", daemonState: info}); err != nil {
		fmt.Fprintf(stderr, "warpd: write ready line: %v\n", err)
		cancel()
		if client != nil {
			client.Stop()
		}
		return 1
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	code := 0
	select {
	case <-sigCh:
	case <-stopCh:
	case err := <-startDone:
		startReturned = true
		if err != nil {
			fmt.Fprintf(stderr, "warpd: %v\n", err)
			code = 1
		}
	}

	cancel()
	if client != nil {
		client.Stop()
	}
	if client != nil && !startReturned {
		select {
		case <-startDone:
		case <-time.After(5 * time.Second):
		}
	}
	return code
}

type simOps struct {
	info    daemonState
	started time.Time
	stopFn  func()
}

func (o *simOps) status() ctlResponse {
	return ctlResponse{
		PID:      o.info.PID,
		Protocol: protocolVersion,
		Version:  o.info.Version,
		SOCKS:    o.info.SOCKS,
		HTTP:     o.info.HTTP,
		Control:  o.info.Control,
		Uptime:   time.Since(o.started).Round(time.Millisecond).String(),
		Endpoint: "203.0.113.10:2408",
	}
}

func (o *simOps) rotate(context.Context) (string, string, error) {
	return "203.0.113.10", "203.0.113.11", nil
}

func (o *simOps) egress(context.Context) (string, error) {
	return "203.0.113.10", nil
}

func (o *simOps) stop() { o.stopFn() }

type clientOps struct {
	c      *warp.Client
	info   daemonState
	stopFn func()
}

func addrStrings(addrs []netip.Addr) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func (o *clientOps) status() ctlResponse {
	s := o.c.Stats()
	endpoint := ""
	if s.Endpoint.IsValid() {
		endpoint = s.Endpoint.String()
	}
	uptime := ""
	if s.Uptime > 0 {
		uptime = s.Uptime.Round(time.Millisecond).String()
	}
	return ctlResponse{
		PID:             o.info.PID,
		Protocol:        protocolVersion,
		Version:         o.info.Version,
		SOCKS:           o.info.SOCKS,
		HTTP:            o.info.HTTP,
		Control:         o.info.Control,
		Uptime:          uptime,
		Endpoint:        endpoint,
		ActiveConns:     s.ActiveConns,
		TxBytes:         s.TxBytes,
		RxBytes:         s.RxBytes,
		Rotations:       s.EndpointRotations,
		FailedRotations: s.FailedRotations,
		RecentEgress:    addrStrings(s.RecentEgress),
		UsedEgress:      addrStrings(s.UsedEgress),
	}
}

func (o *clientOps) rotate(ctx context.Context) (string, string, error) {
	old, next, err := o.c.Rotate(ctx)
	if err != nil {
		return "", "", err
	}
	return old.String(), next.String(), nil
}

func (o *clientOps) egress(ctx context.Context) (string, error) {
	ip, err := o.c.EgressIP(ctx)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

func (o *clientOps) stop() { o.stopFn() }
