package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/SlasshyOverhere/warp-sdk/warp"
)

const stateFileName = "warpd.json"

var errNoState = errors.New("warpd: no running daemon found")

type daemonState struct {
	PID       int       `json:"pid"`
	Protocol  int       `json:"protocol"`
	Version   string    `json:"version"`
	SOCKS     string    `json:"socks"`
	HTTP      string    `json:"http,omitempty"`
	Control   string    `json:"control"`
	Token     string    `json:"token"`
	DataDir   string    `json:"dataDir,omitempty"`
	StartedAt time.Time `json:"startedAt"`
}

func resolveStatePath(dataDir, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if dataDir == "" {
		dir, err := warp.DefaultDataDir()
		if err != nil {
			return "", err
		}
		dataDir = dir
	}
	return filepath.Join(dataDir, stateFileName), nil
}

func readState(path string) (daemonState, error) {
	var st daemonState
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, errNoState
		}
		return st, fmt.Errorf("warpd: read state: %w", err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("warpd: parse state %s: %w", path, err)
	}
	if st.Control == "" || st.Token == "" {
		return st, fmt.Errorf("warpd: state %s is missing control details", path)
	}
	return st, nil
}

func writeState(path string, st daemonState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("warpd: encode state: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("warpd: create state dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".warpd-*.json")
	if err != nil {
		return fmt.Errorf("warpd: write state: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("warpd: write state: %w", err)
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("warpd: write state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("warpd: write state: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("warpd: replace state: %w", err)
	}
	return nil
}

func removeState(path, token string) {
	st, err := readState(path)
	if err != nil || st.Token != token {
		return
	}
	os.Remove(path)
}
