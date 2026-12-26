// Command geoip-nft keeps nftables maps from address to country up to date, and
// optionally sets of networks to drop.
//
// It has two halves that are meant to run as separate services. "fetch" talks
// to the internet and needs no privileges. "load" changes the firewall and
// needs no internet access. The only thing that passes between them is a list
// of address ranges, and load checks that list again before it uses it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"
)

// version is set by the linker when a package is built.
var version string

func init() {
	// Go records the version of a program that "go install" built.
	if info, ok := debug.ReadBuildInfo(); ok && version == "" {
		version = info.Main.Version
	}
}

const usage = `usage: geoip-nft <command> [flags]

commands:
  fetch      download and check the address ranges (no privileges needed)
  load       load the ranges into nftables (needs CAP_NET_ADMIN)
  defines    print an nftables define for every country
  check      check the configuration file
  countries  list every country: code, number and name
  version    print the version

  fetch-droplist  download and check the list of networks to drop
  load-droplist   load that list into nftables (needs CAP_NET_ADMIN)

Run "geoip-nft <command> -h" for the flags of a command.
`

// Exit statuses. A service manager can retry after exitFailure. After
// exitRejected a retry would download the same data and reject it again.
const (
	exitFailure  = 1
	exitUsage    = 2
	exitRejected = 3
)

// rejectedError marks data that was received in full and is not acceptable.
type rejectedError struct{ err error }

func (e rejectedError) Error() string { return "data rejected: " + e.err.Error() }
func (e rejectedError) Unwrap() error { return e.err }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	name, args := args[0], args[1:]
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "/etc/geoip-nft.toml", "configuration `file`")

	var command func(*Config) error
	switch name {
	case "fetch":
		file := flags.String("file", "", "read this CSV `file` (plain or gzip) instead of downloading")
		accept := flags.Bool("accept-change", false, "accept a change that is larger than the configured limit")
		command = func(c *Config) error {
			return fetch(ctx, c, fetchOptions{file: *file, acceptChange: *accept, now: time.Now()}, stdout)
		}
	case "load":
		dryRun := flags.Bool("dry-run", false, "print the nftables commands and change nothing")
		command = func(c *Config) error { return load(ctx, c, *dryRun, stdout, stderr) }
	case "fetch-droplist":
		command = func(c *Config) error { return fetchDroplist(ctx, c, stdout) }
	case "load-droplist":
		dryRun := flags.Bool("dry-run", false, "print the nftables commands and change nothing")
		command = func(c *Config) error { return loadDroplist(ctx, c, *dryRun, stdout, stderr) }
	case "defines":
		command = func(c *Config) error { return writeDefines(stdout, c) }
	case "check":
		command = func(*Config) error { return nil }
	case "countries":
		if err := writeCountries(stdout); err != nil {
			fmt.Fprintf(stderr, "geoip-nft countries: %v\n", err)
			return exitFailure
		}
		return 0
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", name, usage)
		return exitUsage
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "geoip-nft %s: unexpected argument %q\n", name, flags.Arg(0))
		return exitUsage
	}

	config, err := readConfig(*configPath)
	if err == nil {
		err = command(config)
	}
	if err != nil {
		fmt.Fprintf(stderr, "geoip-nft %s: %v\n", name, err)
		if errors.As(err, new(rejectedError)) {
			return exitRejected
		}
		return exitFailure
	}
	return 0
}
