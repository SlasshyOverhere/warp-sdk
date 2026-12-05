package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	controlTimeout = 30 * time.Second
	rotateTimeout  = 20 * time.Second
	egressTimeout  = 30 * time.Second
)

type ctlRequest struct {
	Token string `json:"token"`
	Cmd   string `json:"cmd"`
}

type ctlResponse struct {
	OK              bool     `json:"ok"`
	Error           string   `json:"error,omitempty"`
	PID             int      `json:"pid,omitempty"`
	Protocol        int      `json:"protocol,omitempty"`
	Version         string   `json:"version,omitempty"`
	SOCKS           string   `json:"socks,omitempty"`
	HTTP            string   `json:"http,omitempty"`
	Control         string   `json:"control,omitempty"`
	Uptime          string   `json:"uptime,omitempty"`
	Endpoint        string   `json:"endpoint,omitempty"`
	ActiveConns     int64    `json:"activeConns,omitempty"`
	TxBytes         uint64   `json:"txBytes,omitempty"`
	RxBytes         uint64   `json:"rxBytes,omitempty"`
	Rotations       uint64   `json:"rotations,omitempty"`
	FailedRotations uint64   `json:"failedRotations,omitempty"`
	RecentEgress    []string `json:"recentEgress,omitempty"`
	UsedEgress      []string `json:"usedEgress,omitempty"`
	Old             string   `json:"old,omitempty"`
	Next            string   `json:"next,omitempty"`
	Egress          string   `json:"egress,omitempty"`
	Stopping        bool     `json:"stopping,omitempty"`
}

type daemonOps interface {
	status() ctlResponse
	rotate(ctx context.Context) (string, string, error)
	egress(ctx context.Context) (string, error)
	stop()
}

type controller struct {
	token string
	ops   daemonOps
}

func (ctl *controller) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go ctl.handle(conn)
	}
}

func (ctl *controller) handle(conn net.Conn) {
	defer conn.Close()
	dec := json.NewDecoder(io.LimitReader(conn, 1<<20))
	enc := json.NewEncoder(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(controlTimeout))
		var req ctlRequest
		if err := dec.Decode(&req); err != nil {
			return
		}
		resp := ctl.dispatch(req)
		conn.SetWriteDeadline(time.Now().Add(controlTimeout))
		if err := enc.Encode(resp); err != nil {
			return
		}
		if req.Cmd == "stop" && resp.OK {
			return
		}
	}
}

func (ctl *controller) dispatch(req ctlRequest) ctlResponse {
	if subtle.ConstantTimeCompare([]byte(req.Token), []byte(ctl.token)) != 1 {
		return ctlResponse{OK: false, Error: "invalid control token"}
	}
	switch req.Cmd {
	case "status":
		resp := ctl.ops.status()
		resp.OK = true
		return resp
	case "rotate":
		ctx, cancel := context.WithTimeout(context.Background(), rotateTimeout)
		defer cancel()
		old, next, err := ctl.ops.rotate(ctx)
		if err != nil {
			return ctlResponse{OK: false, Error: err.Error()}
		}
		return ctlResponse{OK: true, Old: old, Next: next}
	case "egress":
		ctx, cancel := context.WithTimeout(context.Background(), egressTimeout)
		defer cancel()
		ip, err := ctl.ops.egress(ctx)
		if err != nil {
			return ctlResponse{OK: false, Error: err.Error()}
		}
		return ctlResponse{OK: true, Egress: ip}
	case "stop":
		resp := ctlResponse{OK: true, Stopping: true}
		ctl.ops.stop()
		return resp
	default:
		return ctlResponse{OK: false, Error: fmt.Sprintf("unknown command %q", req.Cmd)}
	}
}

func controlRequest(addr, token, cmd string, timeout time.Duration) (ctlResponse, error) {
	var resp ctlResponse
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return resp, fmt.Errorf("warpd: connect control %s: %w", addr, err)
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(ctlRequest{Token: token, Cmd: cmd}); err != nil {
		return resp, fmt.Errorf("warpd: send %s: %w", cmd, err)
	}
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return resp, fmt.Errorf("warpd: read %s response: %w", cmd, err)
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "request rejected"
		}
		return resp, fmt.Errorf("warpd: %s", resp.Error)
	}
	return resp, nil
}
