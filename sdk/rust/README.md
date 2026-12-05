# warp-sdk for Rust

Cloudflare WARP client for Rust. The Go library ships a small daemon
(`warpd`) that registers a WARP account, runs WireGuard in-process and serves
local SOCKS5 and HTTP proxies. This crate starts that daemon for you and speaks
its control protocol.

No TUN device, no admin rights, no cgo, no native dependency. The crate is
pure std, so it builds offline.

## Install

Install the daemon first:

```sh
go install github.com/SlasshyOverhere/warp-sdk/cmd/warpd@latest
cargo add warp-sdk
```

`warpd` must be on `PATH`, or set `WARPD_BIN` to its absolute path.

## Usage

```rust
use warp_sdk::Warp;

fn main() -> warp_sdk::Result<()> {
    let mut warp = Warp::builder()
        .data_dir("./warp-data")
        .on_log(|line, stream| eprintln!("{stream:?} {line}"))
        .start()?;

    println!("{}", warp.socks_url()?);
    println!("{:?}", warp.http_url()?);
    println!("{}", warp.egress()?);
    println!("{:?}", warp.stats()?);
    println!("{:?}", warp.rotate()?);

    warp.stop();
    Ok(())
}
```

`warp.stop()` is also called from `Drop`, so a `Warp` that goes out of scope
shuts its daemon down. `warp.shutdown()` does the same but reports errors.

Point a proxy-aware client at `warp.http_url()?` (HTTP and HTTPS via `CONNECT`)
or `warp.socks_url()?` (SOCKS5 with remote DNS). `warp.env()?` returns
`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` in both cases for child
processes.

## Builder options

| Method | Default | Meaning |
| --- | --- | --- |
| `.command(vec![...])` | `WARPD_BIN` or `warpd` | Command used to start the daemon |
| `.data_dir(path)` | daemon default | Account and state directory |
| `.http(bool)` | `true` | Also serve the HTTP proxy |
| `.license(key)` | none | WARP+ license key |
| `.endpoints(vec![...])` | none | WireGuard endpoints to try first |
| `.mtu(u32)` | daemon default | Tunnel MTU |
| `.allow_remote(bool)` | `false` | Allow a non-loopback bind (no auth) |
| `.debug(bool)` | `false` | Verbose WireGuard logging |
| `.args(vec![...])` | empty | Extra `warpd run` flags |
| `.env(key, value)` | none | Extra environment for the daemon |
| `.startup_timeout(Duration)` | 120s | Time allowed for registration and handshake |
| `.on_log(f)` | none | `Fn(&str, LogStream)` for daemon output |

## Attaching to a running daemon

```rust
let warp = Warp::attach("127.0.0.1:53423", token)?;
let warp = Warp::from_state("./warp-data")?;
```

`stop()` on an attached instance only detaches. Call `shutdown()` to stop the
daemon itself.

## Notes

- Accounts are created on first start and persisted in the data directory.
- The proxies are loopback-only and unauthenticated unless `allow_remote` is set.
- The same daemon powers the Node.js, Python and Java SDKs and any language with
  a shell. See `docs/languages.md` in the repository.
