# warp-sdk for Python

Cloudflare WARP client for Python. The Go library ships a small daemon
(`warpd`) that registers a WARP account, runs WireGuard in-process and serves
local SOCKS5 and HTTP proxies. This package starts that daemon for you and
speaks its control protocol.

No TUN device, no admin rights, no cgo, no native extension. Python 3.9 or
newer, standard library only.

## Install

Install the daemon first:

```sh
go install github.com/SlasshyOverhere/warp-sdk/cmd/warpd@latest
pip install warp-sdk
```

`warpd` must be on `PATH`, or set `WARPD_BIN` to its absolute path.

## Usage

```python
from warp_sdk import Warp

with Warp(data_dir="./warp-data") as warp:
    print(warp.socks_url)  # socks5h://127.0.0.1:53421
    print(warp.http_url)   # http://127.0.0.1:53422

    print(warp.egress())   # exit IP seen by Cloudflare
    print(warp.stats())    # bytes, uptime, endpoint, rotations
    warp.rotate()          # move to another WARP ingress
```

`with` stops the daemon on exit. `Warp.launch(...)` returns a started client
without a context manager.

Point a proxy-aware client at `warp.http_url` (HTTP and HTTPS via `CONNECT`) or
`warp.socks_url` (SOCKS5 with remote DNS). `warp.env()` returns `HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` in both cases for subprocesses:

```python
import os, subprocess

with Warp() as warp:
    subprocess.run(
        ["curl", "https://www.cloudflare.com/cdn-cgi/trace"],
        env={**os.environ, **warp.env()},
        check=True,
    )
```

For `requests`, install `requests[socks]` and pass `proxies=warp.env()`; for
`httpx`, pass `proxy=warp.http_url` to the client.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `command` | `WARPD_BIN` or `warpd` | Command used to start the daemon |
| `data_dir` | daemon default | Account and state directory |
| `http` | `True` | Also serve the HTTP proxy |
| `license` | none | WARP+ license key |
| `endpoints` | none | WireGuard endpoints to try first |
| `mtu` | daemon default | Tunnel MTU |
| `allow_remote` | `False` | Allow a non-loopback bind (no auth) |
| `debug` | `False` | Verbose WireGuard logging |
| `args` | `[]` | Extra `warpd run` flags |
| `env` | `{}` | Extra environment for the daemon |
| `startup_timeout` | `120` | Seconds allowed for registration and handshake |
| `on_log` | none | `(line, stream) -> None` for daemon output |

## Attaching to a running daemon

```python
warp = Warp.attach("127.0.0.1:53423", token)
warp = Warp.from_state("./warp-data")  # reads warpd.json
```

`stop()` on an attached instance only detaches. Call `shutdown()` to stop the
daemon itself.

## Notes

- Accounts are created on first start and persisted in `data_dir`.
- The proxies are loopback-only and unauthenticated unless `allow_remote` is set.
- The same daemon powers the Node.js, Rust and Java SDKs and any language with a
  shell. See `docs/languages.md` in the repository.
