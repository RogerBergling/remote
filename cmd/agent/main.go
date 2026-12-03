// Command remote-agent is the Linux support agent.
//
// Phase 0 defines the CLI shape only. Enrollment, outbound mTLS, reverse
// tunnels, screen capture, and input injection arrive in Phase 3 and later.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/RogerBergling/remote/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}

	switch args[0] {
	case "version":
		fmt.Printf("remote-agent %s\n", version.String())
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	case "enroll":
		return enroll(args[1:])
	case "run":
		return runAgent(args[1:])
	case "connect":
		return connect(args[1:])
	case "status":
		return status(args[1:])
	case "forget":
		return forget(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		usage()
		return 2
	}
}

func enroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	server := fs.String("server", "https://agent.bergling.net", "agent gateway URL")
	token := fs.String("token", "", "one-time enrollment token")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *token == "" {
		fmt.Fprintln(os.Stderr, "enroll: --token is required")
		return 2
	}
	fmt.Printf("enroll: server=%s\n", *server)
	fmt.Println("not implemented: enrollment is Phase 3 work")
	return 1
}

func runAgent(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmt.Println("not implemented: the persistent agent loop is Phase 3 work")
	return 1
}

func connect(args []string) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ticket := fs.String("ticket", "", "ticket reference, for example R-7F3K2M")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *ticket == "" {
		fmt.Fprintln(os.Stderr, "connect: --ticket is required")
		return 2
	}
	fmt.Printf("connect: ticket=%s\n", *ticket)
	fmt.Println("not implemented: one-time support sessions are Phase 3 work")
	return 1
}

func status(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	path, err := configPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "status: %v\n", err)
		return 1
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		fmt.Println("not enrolled")
		return 0
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "status: %v\n", err)
		return 1
	}
	fmt.Printf("enrolled: config at %s\n", path)
	fmt.Println("network status: not implemented (Phase 3)")
	return 0
}

func forget(args []string) int {
	fs := flag.NewFlagSet("forget", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	path, err := configPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "forget: %v\n", err)
		return 1
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println("not enrolled")
			return 0
		}
		fmt.Fprintf(os.Stderr, "forget: %v\n", err)
		return 1
	}
	fmt.Printf("removed %s\n", path)
	return 0
}

func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(dir, "remote", "agent.json"), nil
}

func usage() {
	fmt.Fprint(os.Stderr, `remote-agent — Linux support agent

Usage:
  remote-agent enroll --server URL --token TOKEN
  remote-agent run
  remote-agent connect --ticket REF
  remote-agent status
  remote-agent forget
  remote-agent version

The agent is outbound-only. It never listens for inbound connections.
Phase 0 implements this CLI shape; enrollment and tunnels are Phase 3.
`)
}
