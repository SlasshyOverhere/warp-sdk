# warp-sdk for Node.js

Cloudflare WARP client for Node.js. The Go library ships a small daemon
(`warpd`) that registers a WARP account, runs WireGuard in-process and serves
local SOCKS5 and HTTP proxies. This package starts that daemon for you and
speaks its control protocol.

No TUN device, no admin rights, no cgo, no native addons. Node 18 or newer.

## Install

Install the daemon first. It is a single static binary:

```sh
go install github.com/SlasshyOverhere/warp-sdk/cmd/warpd@latest
```

Then:

```sh
npm install warp-sdk
```

`warpd` must be on `PATH`, or set `WARPD_BIN` to its absolute path.

## Usage

```js
import { Warp } from "warp-sdk";

const warp = await Warp.launch({ dataDir: "./warp-data" });
console.log(warp.socksUrl); // socks5h://127.0.0.1:53421
console.log(warp.httpUrl);  // http://127.0.0.1:53422

const egress = await warp.egress();   // exit IP seen by Cloudflare
const stats = await warp.stats();     // bytes, uptime, endpoint, rotations
await warp.rotate();                  // move to another WARP ingress

await warp.stop();
```

Point a proxy-aware client at `warp.httpUrl` (HTTP and HTTPS via `CONNECT`) or
`warp.socksUrl` (SOCKS5 with remote DNS). `warp.env()` returns `HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` in upper and lower case for child
processes:

```js
import { spawn } from "node:child_process";
spawn("curl", ["https://www.cloudflare.com/cdn-cgi/trace"], {
  env: { ...process.env, ...warp.env() },
  stdio: "inherit",
});
```

For `undici`, `fetch` or `axios` pass the proxy explicitly:

```js
import { ProxyAgent, setGlobalDispatcher } from "undici";
setGlobalDispatcher(new ProxyAgent(warp.httpUrl));
```

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `command` | `WARPD_BIN` or `warpd` | Command used to start the daemon |
| `dataDir` | daemon default | Account and state directory |
| `http` | `true` | Also serve the HTTP proxy |
| `license` | none | WARP+ license key |
| `endpoints` | none | WireGuard endpoints to try first |
| `mtu` | daemon default | Tunnel MTU |
| `allowRemote` | `false` | Allow a non-loopback proxy bind (no auth) |
| `debug` | `false` | Verbose WireGuard logging |
| `args` | `[]` | Extra `warpd run` flags |
| `env` | `{}` | Extra environment for the daemon |
| `startupTimeoutMs` | `120000` | Time allowed for registration and handshake |
| `onLog` | none | `(line, stream) => void` for daemon output |

## Attaching to a running daemon

```js
const warp = await Warp.attach("127.0.0.1:53423", process.env.WARPD_TOKEN);
const warp2 = await Warp.fromState("./warp-data"); // reads warpd.json
```

`stop()` on an attached instance only detaches. Call `shutdown()` to stop the
daemon itself.

## Notes

- Accounts are created on first start and persisted in `dataDir`.
- The proxies are loopback-only and unauthenticated unless `allowRemote` is set.
- Bun and Deno can use this package through their Node compatibility layers.
- The same daemon powers the Python, Rust and Java SDKs and any language with a
  shell. See `docs/languages.md` in the repository.
