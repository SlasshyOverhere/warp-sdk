# Using warp-sdk from other languages

The Go package in `warp/` is the core implementation. `cmd/warpd` wraps it in a
sidecar daemon, and the SDKs in `sdk/` are thin clients over that daemon. There
is one tunnel implementation and one set of invariants for every language.

## Coverage

| Language | Directory | Runtime | Binding |
| --- | --- | --- | --- |
| Go | `warp/` | Go 1.24+ | in-process library |
| Node.js | `sdk/node` | Node 18+ | spawns `warpd`, control protocol |
| Python | `sdk/python` | Python 3.9+ | spawns `warpd`, control protocol |
| Rust | `sdk/rust` | Rust 1.70+ | spawns `warpd`, control protocol |
| Java | `sdk/java` | Java 17+ | spawns `warpd`, control protocol |
| Anything else | `cmd/warpd` | any | process + JSON over TCP + SOCKS5/HTTP |

The wrappers are dependency-free. Node uses only `node:child_process` and
`node:net`, Python only the standard library, Rust only `std`, Java only the
JDK. Each one starts the daemon, reads the ready line, exposes the proxy URLs
and can attach to a daemon that is already running.

## Install the daemon

```sh
go install github.com/SlasshyOverhere/warp-sdk/cmd/warpd@latest
warpd version
```

The wrappers look for `warpd` on `PATH`, or use `WARPD_BIN` when it is set.

## Quick start from a shell

```sh
warpd run -data-dir ./warp-data &
warpd status -data-dir ./warp-data
warpd env -data-dir ./warp-data -shell sh
warpd stop -data-dir ./warp-data
```

`warpd run` blocks while the tunnel is up. Its first stdout line is a JSON
ready event; all logging goes to stderr. `warpd env` prints proxy variables for
`sh`, `powershell`, `cmd` or `dotenv`.

## The ready line

```json
{"event":"ready","pid":1234,"protocol":1,"version":"0.1.0","socks":"127.0.0.1:53421","http":"127.0.0.1:53422","control":"127.0.0.1:53423","token":"0123456789abcdef0123456789abcdef","dataDir":"C:\\Users\\me\\AppData\\Roaming\\warpsdk","startedAt":"2025-01-02T03:04:05.678Z"}
```

| Field | Meaning |
| --- | --- |
| `event` | Always `ready` |
| `pid` | Daemon process id |
| `protocol` | Control protocol version, currently `1` |
| `version` | Daemon build version |
| `socks` | SOCKS5 listener, remote DNS (`socks5h`) |
| `http` | HTTP proxy listener, omitted with `-no-http` |
| `control` | Loopback control listener |
| `token` | Random 128-bit token for the control listener |
| `dataDir` | Account and state directory |
| `startedAt` | Daemon start time, RFC 3339 |

The ready line is written after registration and the first handshake, so the
proxies are usable as soon as it appears. The daemon also writes the same data
to `warpd.json` in `dataDir`.

## Control protocol

The control listener accepts TCP connections on loopback. Traffic is
newline-delimited JSON: one object per line, one response per line. A single
connection may carry several requests. The daemon closes the connection after
a successful `stop`.

Request:

```json
{"token":"0123456789abcdef0123456789abcdef","cmd":"status"}
```

Response:

```json
{"ok":true,"pid":1234,"protocol":1,"version":"0.1.0","socks":"127.0.0.1:53421","http":"127.0.0.1:53422","control":"127.0.0.1:53423","uptime":"1m2s","endpoint":"162.159.192.1:2408","activeConns":0,"txBytes":0,"rxBytes":0,"rotations":0,"failedRotations":0,"recentEgress":["203.0.113.1"],"usedEgress":["203.0.113.1"]}
```

Errors are `{"ok":false,"error":"..."}`. A bad token returns
`invalid control token`. Unknown commands return `unknown command "..."`.

| Command | Effect | Response fields |
| --- | --- | --- |
| `status` | Snapshot; does not touch the tunnel | `pid`, `protocol`, `version`, `socks`, `http`, `control`, `uptime`, `endpoint`, `activeConns`, `txBytes`, `rxBytes`, `rotations`, `failedRotations`, `recentEgress`, `usedEgress` |
| `rotate` | Move to another handshake-verified ingress | `old`, `next` |
| `egress` | Trace the current exit address | `egress` |
| `stop` | Stop the tunnel and exit | `stopping` |

Fields with zero values may be omitted. `rotate` is bounded at 20 seconds and
`egress` at 30 seconds inside the daemon; the connection itself has a 30 second
read deadline per request.

## Any-language recipe

Any runtime with processes, TCP sockets and JSON can use the daemon. This is
the whole integration, in Python:

```python
import json
import os
import socket
import subprocess

process = subprocess.Popen(
    ["warpd", "run", "-data-dir", "./warp-data"],
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
    text=True,
)
info = json.loads(process.stdout.readline())
host, port = info["control"].rsplit(":", 1)

def control(cmd):
    with socket.create_connection((host, int(port)), timeout=30) as sock:
        request = json.dumps({"token": info["token"], "cmd": cmd}) + "\n"
        sock.sendall(request.encode("utf-8"))
        return json.loads(sock.makefile("rb").readline())

print(control("status")["endpoint"])
print("socks5h://" + info["socks"])
print("http://" + info["http"])

env = {**os.environ, "ALL_PROXY": "socks5h://" + info["socks"]}
# run a proxy-aware client with env, or point it at the SOCKS/HTTP listener

control("stop")
process.wait(timeout=10)
```

Use the SOCKS5 listener with remote DNS (`socks5h`) or the HTTP proxy, which
supports `CONNECT`. Neither proxy authenticates, so keep them on loopback.

## Daemon flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-data-dir` | OS config dir + `warpsdk` | Account and state directory |
| `-state` | `dataDir/warpd.json` | Explicit state file path |
| `-socks` | `127.0.0.1:0` | SOCKS5 bind address; port 0 picks one |
| `-http` | `127.0.0.1:0` | HTTP proxy bind address |
| `-no-http` | off | Do not serve the HTTP proxy |
| `-allow-remote` | off | Allow a non-loopback bind (proxies have no auth) |
| `-license` | empty | WARP+ license key |
| `-endpoints` | empty | Comma-separated WireGuard endpoints to try first |
| `-mtu` | library default | Tunnel MTU |
| `-debug` | off | Verbose WireGuard logging |
| `-quiet` | off | Suppress the startup log line |
| `-simulate` | off | Skip the tunnel; useful for tests |
| `-startup-timeout` | `2m` | Registration and handshake deadline |

Subcommands:

| Command | Meaning |
| --- | --- |
| `warpd run` | Start the tunnel and serve proxies |
| `warpd status` | Print the status response as JSON |
| `warpd stop` | Stop a running daemon |
| `warpd env -shell sh` | Print proxy exports; also `powershell`, `cmd`, `dotenv` |
| `warpd version` | Print the daemon version |

Exit codes: `0` success, `1` runtime error, `2` usage or protocol error, `3` no
running daemon or control failure.

## State file

`warpd.json` holds the listener addresses, the control token, the data dir and
the start time. It is written 0600 through a temp file and rename, and removed
on a clean shutdown. It contains a credential: treat it like `identity.json`
and do not print or commit it.

Wrappers read it for `fromState`/`from_state` and `attach`, and `warpd status`,
`warpd stop` and `warpd env` read it by default.

## Security

- Both proxies bind loopback and have no authentication. `-allow-remote` is an
  explicit opt-in and should stay off unless another layer authenticates.
- The control listener is always `127.0.0.1` and requires the token.
- The token is compared in constant time and written only to the ready line and
  the 0600 state file.
- Accounts are created on first start and persisted in `dataDir`.

## Language wrappers

| Directory | Adds | Tests |
| --- | --- | --- |
| `sdk/node` | ESM client, TypeScript declarations, getters | `npm test` |
| `sdk/python` | typed client, context manager, properties | `python -m unittest discover -s tests -v` |
| `sdk/rust` | builder, typed `Info`/`Stats` records, `Drop` stop | `cargo test` |
| `sdk/java` | builder, Java records, `AutoCloseable` | `./build.ps1` or `sh build.sh` |

All four expose launch/start, stop/shutdown, attach, from-state, stats, rotate,
egress, proxy URLs and proxy environment maps. See each directory README.
