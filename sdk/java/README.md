# warp-sdk for Java

Cloudflare WARP client for Java. The Go library ships a small daemon
(`warpd`) that registers a WARP account, runs WireGuard in-process and serves
local SOCKS5 and HTTP proxies. This package starts that daemon for you and
speaks its control protocol.

No TUN device, no admin rights, no JNI, no runtime dependencies. Java 17 or
newer.

## Install

Install the daemon first:

```sh
go install github.com/SlasshyOverhere/warp-sdk/cmd/warpd@latest
```

Then build the jar from `sdk/java` with `mvn package`, or compile the sources
directly with `javac`. `warpd` must be on `PATH`, or set `WARPD_BIN` to its
absolute path.

## Usage

```java
import io.warpsdk.Warp;

try (Warp warp = Warp.builder()
        .dataDir(Path.of("./warp-data"))
        .onLog((line, stderr) -> System.err.println(line))
        .start()) {

    System.out.println(warp.socksUrl());
    System.out.println(warp.httpUrl().orElse(""));
    System.out.println(warp.egress());
    System.out.println(warp.stats());
    System.out.println(warp.rotate());
}
```

`close()` stops the daemon. `warp.stop()` does the same and `warp.shutdown()`
reports errors.

Point a proxy-aware client at `warp.httpUrl()` (HTTP and HTTPS via `CONNECT`) or
`warp.socksUrl()` (SOCKS5 with remote DNS). `warp.env()` returns `HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` in both cases for child processes.

## Builder options

| Method | Default | Meaning |
| --- | --- | --- |
| `.command(...)` | `WARPD_BIN` or `warpd` | Command used to start the daemon |
| `.dataDir(path)` | daemon default | Account and state directory |
| `.http(bool)` | `true` | Also serve the HTTP proxy |
| `.license(key)` | none | WARP+ license key |
| `.endpoints(list)` | none | WireGuard endpoints to try first |
| `.mtu(int)` | daemon default | Tunnel MTU |
| `.allowRemote(bool)` | `false` | Allow a non-loopback bind (no auth) |
| `.debug(bool)` | `false` | Verbose WireGuard logging |
| `.args(list)` | empty | Extra `warpd run` flags |
| `.env(key, value)` | none | Extra environment for the daemon |
| `.startupTimeout(Duration)` | 120s | Time allowed for registration and handshake |
| `.onLog(listener)` | none | `(line, stderr) -> void` for daemon output |

## Attaching to a running daemon

```java
Warp warp = Warp.attach("127.0.0.1:53423", token);
Warp warp = Warp.fromState(Path.of("./warp-data"));
```

`stop()` on an attached instance only detaches. Call `shutdown()` to stop the
daemon itself.

## Tests

`./build.sh` (or `build.ps1` on Windows) compiles the sources and runs the
self-test. The test drives an in-process fake daemon over TCP and never touches
the network.

## Notes

- Accounts are created on first start and persisted in the data directory.
- The proxies are loopback-only and unauthenticated unless `allowRemote` is set.
- The same daemon powers the Node.js, Python and Rust SDKs and any language with
  a shell. See `docs/languages.md` in the repository.
