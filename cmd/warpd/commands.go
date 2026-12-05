package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

func loadState(dataDir, statePath string) (daemonState, string, error) {
	path, err := resolveStatePath(dataDir, statePath)
	if err != nil {
		return daemonState{}, "", err
	}
	st, err := readState(path)
	if err != nil {
		return st, path, err
	}
	return st, path, nil
}

func runStatus(argv []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("warpd status", stderr)
	dataDir := fs.String("data-dir", "", "")
	statePath := fs.String("state", "", "")
	timeout := fs.Duration("timeout", 5*time.Second, "")
	if !parseFlags(fs, argv, stderr) {
		return 2
	}
	st, _, err := loadState(*dataDir, *statePath)
	if err != nil {
		if errors.Is(err, errNoState) {
			fmt.Fprintln(stderr, "warpd: no running daemon")
			return 3
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	resp, err := controlRequest(st.Control, st.Token, "status", *timeout)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 3
	}
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		fmt.Fprintf(stderr, "warpd: %v\n", err)
		return 1
	}
	return 0
}

func runStop(argv []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("warpd stop", stderr)
	dataDir := fs.String("data-dir", "", "")
	statePath := fs.String("state", "", "")
	timeout := fs.Duration("timeout", 5*time.Second, "")
	if !parseFlags(fs, argv, stderr) {
		return 2
	}
	st, path, err := loadState(*dataDir, *statePath)
	if err != nil {
		if errors.Is(err, errNoState) {
			fmt.Fprintln(stderr, "warpd: no running daemon")
			return 3
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if _, err := controlRequest(st.Control, st.Token, "stop", *timeout); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 3
	}
	deadline := time.Now().Add(*timeout)
	for time.Now().Before(deadline) {
		if _, err := controlRequest(st.Control, st.Token, "status", 500*time.Millisecond); err != nil {
			removeState(path, st.Token)
			fmt.Fprintln(stdout, `{"ok":true,"stopped":true}`)
			return 0
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Fprintf(stderr, "warpd: daemon %d did not stop within %s\n", st.PID, *timeout)
	return 1
}

func proxyEnv(socks, http string) [][2]string {
	env := [][2]string{{"ALL_PROXY", "socks5h://" + socks}}
	if http != "" {
		env = append(env,
			[2]string{"HTTP_PROXY", "http://" + http},
			[2]string{"HTTPS_PROXY", "http://" + http},
		)
	}
	env = append(env, [2]string{"NO_PROXY", "localhost,127.0.0.1,::1"})
	return env
}

func renderEnv(shell string, env [][2]string) ([]string, error) {
	var out []string
	for _, kv := range env {
		k, v := kv[0], kv[1]
		switch shell {
		case "sh":
			out = append(out, fmt.Sprintf("export %s='%s'", k, v))
		case "powershell", "pwsh":
			out = append(out, fmt.Sprintf("$env:%s='%s'", k, v))
		case "cmd":
			out = append(out, fmt.Sprintf("set \"%s=%s\"", k, v))
		case "dotenv", "env":
			out = append(out, k+"="+v)
		default:
			return nil, fmt.Errorf("warpd: unknown shell %q (want sh, powershell, cmd or dotenv)", shell)
		}
	}
	return out, nil
}

func runEnv(argv []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("warpd env", stderr)
	dataDir := fs.String("data-dir", "", "")
	statePath := fs.String("state", "", "")
	timeout := fs.Duration("timeout", 5*time.Second, "")
	shell := fs.String("shell", "sh", "")
	if !parseFlags(fs, argv, stderr) {
		return 2
	}
	st, _, err := loadState(*dataDir, *statePath)
	if err != nil {
		if errors.Is(err, errNoState) {
			fmt.Fprintln(stderr, "warpd: no running daemon")
			return 3
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if _, err := controlRequest(st.Control, st.Token, "status", *timeout); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 3
	}
	lines, err := renderEnv(*shell, proxyEnv(st.SOCKS, st.HTTP))
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}
	for _, line := range lines {
		fmt.Fprintln(stdout, line)
	}
	return 0
}
