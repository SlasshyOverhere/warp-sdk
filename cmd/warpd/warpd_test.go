package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stubOps struct {
	statusResp ctlResponse
	rotOld     string
	rotNext    string
	rotErr     error
	egressIP   string
	egressErr  error
	stopped    bool
}

func (s *stubOps) status() ctlResponse { return s.statusResp }

func (s *stubOps) rotate(context.Context) (string, string, error) {
	return s.rotOld, s.rotNext, s.rotErr
}

func (s *stubOps) egress(context.Context) (string, error) { return s.egressIP, s.egressErr }

func (s *stubOps) stop() { s.stopped = true }

func startController(t *testing.T, ops daemonOps) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	token := "test-token"
	ctl := &controller{token: token, ops: ops}
	go ctl.serve(ln)
	return ln.Addr().String(), token
}

func TestControllerCommands(t *testing.T) {
	ops := &stubOps{
		statusResp: ctlResponse{PID: 42, Endpoint: "162.159.192.1:2408"},
		rotOld:     "203.0.113.1",
		rotNext:    "203.0.113.2",
		egressIP:   "203.0.113.1",
	}
	addr, token := startController(t, ops)

	resp, err := controlRequest(addr, token, "status", 2*time.Second)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !resp.OK || resp.PID != 42 || resp.Endpoint != "162.159.192.1:2408" {
		t.Fatalf("unexpected status: %+v", resp)
	}

	resp, err = controlRequest(addr, token, "rotate", 2*time.Second)
	if err != nil || resp.Old != "203.0.113.1" || resp.Next != "203.0.113.2" {
		t.Fatalf("rotate: %+v %v", resp, err)
	}

	resp, err = controlRequest(addr, token, "egress", 2*time.Second)
	if err != nil || resp.Egress != "203.0.113.1" {
		t.Fatalf("egress: %+v %v", resp, err)
	}

	if _, err := controlRequest(addr, token, "bogus", 2*time.Second); err == nil {
		t.Fatal("expected unknown command error")
	}
	if _, err := controlRequest(addr, "wrong", "status", 2*time.Second); err == nil {
		t.Fatal("expected token error")
	}
	if ops.stopped {
		t.Fatal("stop must not run before the stop command")
	}

	resp, err = controlRequest(addr, token, "stop", 2*time.Second)
	if err != nil || !resp.Stopping {
		t.Fatalf("stop: %+v %v", resp, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !ops.stopped && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !ops.stopped {
		t.Fatal("stop did not reach the daemon")
	}
}

func TestControllerErrors(t *testing.T) {
	rotErr := errors.New("warp: rotation failed")
	egressErr := errors.New("warp: trace failed")
	addr, token := startController(t, &stubOps{rotErr: rotErr, egressErr: egressErr})

	if _, err := controlRequest(addr, token, "rotate", 2*time.Second); err == nil || !strings.Contains(err.Error(), "rotation failed") {
		t.Fatalf("rotate error: %v", err)
	}
	if _, err := controlRequest(addr, token, "egress", 2*time.Second); err == nil || !strings.Contains(err.Error(), "trace failed") {
		t.Fatalf("egress error: %v", err)
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, stateFileName)
	st := daemonState{
		PID:       os.Getpid(),
		Protocol:  protocolVersion,
		Version:   "test",
		SOCKS:     "127.0.0.1:1000",
		HTTP:      "127.0.0.1:1001",
		Control:   "127.0.0.1:1002",
		Token:     "abc",
		StartedAt: time.Unix(1_700_000_000, 0).UTC(),
	}
	if err := writeState(path, st); err != nil {
		t.Fatal(err)
	}
	got, err := readState(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != st.PID || got.Control != st.Control || got.SOCKS != st.SOCKS || got.Token != st.Token {
		t.Fatalf("state mismatch: %+v", got)
	}
	if !got.StartedAt.Equal(st.StartedAt) {
		t.Fatalf("startedAt mismatch: %v", got.StartedAt)
	}
	if _, err := readState(filepath.Join(dir, "missing.json")); !errors.Is(err, errNoState) {
		t.Fatalf("missing state: %v", err)
	}

	removeState(path, "wrong-token")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("state removed with the wrong token: %v", err)
	}
	removeState(path, st.Token)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state not removed: %v", err)
	}
}

func TestProxyEnvAndRender(t *testing.T) {
	env := proxyEnv("127.0.0.1:1080", "127.0.0.1:8080")
	want := map[string]string{
		"ALL_PROXY":   "socks5h://127.0.0.1:1080",
		"HTTP_PROXY":  "http://127.0.0.1:8080",
		"HTTPS_PROXY": "http://127.0.0.1:8080",
		"NO_PROXY":    "localhost,127.0.0.1,::1",
	}
	if len(env) != len(want) {
		t.Fatalf("env length: %v", env)
	}
	for _, kv := range env {
		if want[kv[0]] != kv[1] {
			t.Fatalf("env %s = %q, want %q", kv[0], kv[1], want[kv[0]])
		}
	}

	noHTTP := proxyEnv("127.0.0.1:1080", "")
	for _, kv := range noHTTP {
		if strings.HasSuffix(kv[0], "_PROXY") && kv[0] != "ALL_PROXY" && kv[0] != "NO_PROXY" {
			t.Fatalf("unexpected proxy without an HTTP listener: %v", kv)
		}
	}

	cases := []struct {
		shell string
		want  string
	}{
		{"sh", "export ALL_PROXY='socks5h://127.0.0.1:1080'"},
		{"powershell", "$env:ALL_PROXY='socks5h://127.0.0.1:1080'"},
		{"cmd", "set \"ALL_PROXY=socks5h://127.0.0.1:1080\""},
		{"dotenv", "ALL_PROXY=socks5h://127.0.0.1:1080"},
	}
	for _, tc := range cases {
		lines, err := renderEnv(tc.shell, env)
		if err != nil {
			t.Fatalf("%s: %v", tc.shell, err)
		}
		if len(lines) != len(env) || lines[0] != tc.want {
			t.Fatalf("%s: %v", tc.shell, lines)
		}
	}
	if _, err := renderEnv("fish", env); err == nil {
		t.Fatal("expected unknown shell error")
	}
}

func TestParseRunOptions(t *testing.T) {
	var stderr bytes.Buffer
	opts, ok := parseRunOptions([]string{"-endpoints", "a:1, b:2 ,", "-no-http", "-mtu", "1280"}, &stderr)
	if !ok {
		t.Fatalf("parse failed: %s", stderr.String())
	}
	if !opts.noHTTP || opts.mtu != 1280 || len(opts.endpoints) != 2 || opts.endpoints[1] != "b:2" {
		t.Fatalf("unexpected options: %+v", opts)
	}
	if _, ok := parseRunOptions([]string{"-mtu", "-1"}, &stderr); ok {
		t.Fatal("negative MTU accepted")
	}
	if _, ok := parseRunOptions([]string{"-socks"}, &stderr); ok {
		t.Fatal("missing flag value accepted")
	}
}

func startSimDaemon(t *testing.T, dir string) (readyEvent, io.Reader, chan int, *bytes.Buffer) {
	t.Helper()
	pr, pw := io.Pipe()
	stderr := &bytes.Buffer{}
	done := make(chan int, 1)
	go func() {
		done <- runDaemon([]string{"-data-dir", dir, "-simulate", "-quiet"}, pw, stderr)
	}()
	t.Cleanup(func() { pw.Close() })

	type result struct {
		line string
		err  error
	}
	lineCh := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(pr).ReadString('\n')
		lineCh <- result{line, err}
	}()
	select {
	case res := <-lineCh:
		if res.err != nil {
			t.Fatalf("read ready line: %v (stderr: %s)", res.err, stderr.String())
		}
		var ev readyEvent
		if err := json.Unmarshal([]byte(res.line), &ev); err != nil {
			t.Fatalf("decode ready line %q: %v", res.line, err)
		}
		if ev.Event != "ready" || ev.Control == "" || ev.SOCKS == "" || ev.Token == "" {
			t.Fatalf("bad ready line: %s", res.line)
		}
		return ev, pr, done, stderr
	case <-time.After(10 * time.Second):
		t.Fatalf("daemon did not become ready (stderr: %s)", stderr.String())
	}
	return readyEvent{}, nil, nil, nil
}

func TestSimulateDaemonLifecycle(t *testing.T) {
	dir := t.TempDir()
	ev, stdout, done, stderr := startSimDaemon(t, dir)
	if ev.HTTP == "" {
		t.Fatal("HTTP proxy not advertised")
	}

	statePath := filepath.Join(dir, stateFileName)
	st, err := readState(statePath)
	if err != nil {
		t.Fatalf("state file: %v", err)
	}
	if st.PID != ev.PID || st.Control != ev.Control {
		t.Fatalf("state does not match ready line: %+v", st)
	}

	resp, err := controlRequest(ev.Control, ev.Token, "status", 2*time.Second)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if resp.PID != ev.PID || resp.SOCKS != ev.SOCKS || resp.HTTP != ev.HTTP {
		t.Fatalf("status mismatch: %+v", resp)
	}

	if _, err := controlRequest(ev.Control, ev.Token, "rotate", 2*time.Second); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := controlRequest(ev.Control, ev.Token, "egress", 2*time.Second); err != nil {
		t.Fatalf("egress: %v", err)
	}

	if _, err := controlRequest(ev.Control, ev.Token, "stop", 2*time.Second); err != nil {
		t.Fatalf("stop: %v", err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit code %d, stderr: %s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not exit")
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file left behind: %v", err)
	}
	_ = stdout
}

func TestSimulateDaemonRejectsSecondInstance(t *testing.T) {
	dir := t.TempDir()
	ev, _, done, _ := startSimDaemon(t, dir)
	defer func() {
		controlRequest(ev.Control, ev.Token, "stop", 2*time.Second)
		<-done
	}()

	var stderr bytes.Buffer
	code := runDaemon([]string{"-data-dir", dir, "-simulate", "-quiet"}, io.Discard, &stderr)
	if code != 1 {
		t.Fatalf("second instance exit code %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "already running") {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestCLIUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errOut); code != 0 || strings.TrimSpace(out.String()) == "" {
		t.Fatalf("version: code %d out %q", code, out.String())
	}
	if code := runCLI([]string{"nope"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown command: code %d", code)
	}
	if code := runCLI(nil, &out, &errOut); code != 2 {
		t.Fatalf("no command: code %d", code)
	}
}
