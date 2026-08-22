// Command elixirguard is a DDoS-protection proxy for Minecraft servers.
//
// It runs on an address that already has upstream scrubbing — a filtered VPS —
// and relays traffic to an origin server that does not. What it adds on top of
// the provider's filtering is the layer the provider cannot see: it hides the
// origin address, forwards real player addresses over PROXY protocol, answers
// server-list pings without waking the backend, and reports who is connecting
// and with what.
//
// It does not absorb volumetric floods. That is the upstream provider's job,
// and no amount of userspace code replaces it.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

// version is stamped at build time:
//
//	go build -ldflags "-X main.version=1.2.3"
var version = "dev"

// defaultConfigPath is where a packaged install puts the config.
const defaultConfigPath = "/etc/elixirguard/config.yml"

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		if err.Error() != "" {
			fmt.Fprintln(os.Stderr, "elixirguard: "+err.Error())
		}
		os.Exit(1)
	}
}

// run dispatches a subcommand.
func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}

	switch cmd := args[0]; cmd {
	case "run":
		return cmdRun(args[1:])
	case "config":
		return cmdConfig(args[1:])
	case "admin":
		return cmdAdmin(args[1:])
	case "check":
		return cmdCheck(args[1:])
	case "version", "--version", "-v":
		fmt.Println("elixirguard " + version)
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		// A bare flag most likely means someone typed "elixirguard -c ...",
		// expecting the daemon. Treat that as "run" rather than an error.
		if strings.HasPrefix(cmd, "-") {
			return cmdRun(args)
		}
		usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func usage() {
	fmt.Print(`elixirguard — a DDoS-protection proxy for Minecraft servers

Usage:
  elixirguard run [-c FILE]              Start the proxy and the panel
  elixirguard config init [-o FILE]      Write a starter configuration
  elixirguard config check [-c FILE]     Validate a configuration
  elixirguard admin passwd [-c FILE]     Set the panel's administrator password
  elixirguard check backend [-c FILE]    Probe every backend and report what it accepts
  elixirguard version

Flags:
  -c, --config FILE   Configuration file (default ` + defaultConfigPath + `)

The proxy reloads its configuration on SIGHUP. Settings the data plane reads
per connection — MOTDs, offline banners, limits, access lists, hostnames,
backends — apply without disconnecting anyone; changing a listening port needs
a restart.
`)
}

// configFlags adds the shared --config flag to a flag set.
func configFlags(fs *flag.FlagSet) *string {
	path := fs.String("config", defaultConfigPath, "configuration file")
	fs.StringVar(path, "c", defaultConfigPath, "configuration file (shorthand)")
	return path
}

// errQuiet ends the process with a non-zero status without printing anything
// further. Commands that have already reported their own findings in a
// readable form use it so the failure is not repeated as a one-line error.
var errQuiet = errors.New("")
