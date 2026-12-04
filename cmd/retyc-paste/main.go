// Command retyc-paste is a zero-knowledge, encrypted pastebin: server, CLI and
// MCP server in a single binary.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/retyc/retyc-paste/api"
)

// Set at build time with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const usage = `retyc-paste: zero-knowledge encrypted pastebin (https://retyc.com/)

Usage:
  retyc-paste <command> [flags]

Commands:
  serve     run the HTTP server (web UI, REST API, hosted MCP)
  purge     delete expired pastes once and exit (for cron / systemd timers)
  create    encrypt stdin (or a file) locally, upload it and print the share URL
  get       download and decrypt a share URL, print the text
  mcp       run a local MCP server over stdio (zero-knowledge, encrypts locally)
  openapi   print the OpenAPI 3.1 document of the REST API
  version   print version information

Run "retyc-paste <command> -h" for the flags of a command.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "retyc-paste:", err)
		os.Exit(exitCode(err))
	}
}

func exitCode(err error) int {
	if errors.Is(err, errUsage) {
		return 2
	}
	return 1
}

var errUsage = errors.New("invalid usage")

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return cmdServe(ctx, rest, stderr)
	case "purge":
		return cmdPurge(ctx, rest, stdout, stderr)
	case "create":
		return cmdCreate(ctx, rest, stdin, stdout, stderr)
	case "get":
		return cmdGet(ctx, rest, stdout, stderr)
	case "mcp":
		return cmdMCP(ctx, rest, stderr)
	case "openapi":
		doc, err := api.WithVersion(version)
		if err != nil {
			return err
		}
		_, err = stdout.Write(doc)
		return err
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "retyc-paste %s (commit %s, built %s)\n", version, commit, date)
		return nil
	case "help", "-h", "--help", "-help":
		fmt.Fprint(stdout, usage)
		return nil
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return errUsage
	}
}

// newFlagSet returns a FlagSet whose -h output shows a synopsis.
func newFlagSet(name, synopsis string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: retyc-paste %s\n\nFlags:\n", synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parseFlags parses args, marking errors other than -h as usage errors (exit 2).
func parseFlags(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	return err
}

func userAgent() string { return "retyc-paste/" + version }
