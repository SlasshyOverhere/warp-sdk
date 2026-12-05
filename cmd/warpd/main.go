package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

const protocolVersion = 1

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "run":
		return runDaemon(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "stop":
		return runStop(args[1:], stdout, stderr)
	case "env":
		return runEnv(args[1:], stdout, stderr)
	case "version", "-version", "--version", "-v":
		fmt.Fprintln(stdout, version())
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "warpd: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "0.1.0"
}

func usage(w io.Writer) {
	fmt.Fprint(w, `warpd - run the warp SDK as a local proxy daemon

usage:
  warpd run [flags]     start the tunnel and serve SOCKS5 and HTTP proxies
  warpd status [flags]  print daemon status as JSON
  warpd stop [flags]    stop a running daemon
  warpd env [flags]     print proxy environment variables
  warpd version         print the version

run flags:
  -data-dir dir         account and state directory (default: user config dir/warpsdk)
  -socks addr           SOCKS5 listen address (default 127.0.0.1:0)
  -http addr            HTTP proxy listen address (default 127.0.0.1:0)
  -no-http              do not serve the HTTP proxy
  -allow-remote         allow a non-loopback bind (the proxies have no auth)
  -license key          WARP+ license key
  -endpoints list       comma separated WireGuard endpoints to try
  -mtu int              tunnel MTU (0 uses the default)
  -debug                verbose WireGuard logging
  -quiet                silence startup logging on stderr
  -startup-timeout dur  fail if the tunnel is not up in this time (default 2m)
  -simulate             serve the control protocol without a tunnel (for tests)

common flags:
  -data-dir dir         account and state directory
  -state file           explicit state file path
  -timeout dur          control timeout (default 5s)
`)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string, stderr io.Writer) bool {
	if err := fs.Parse(args); err != nil {
		return false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "warpd: unexpected argument %q\n", fs.Arg(0))
		return false
	}
	return true
}
