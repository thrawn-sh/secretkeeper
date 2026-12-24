// SPDX-License-Identifier: AGPL-3.0-or-later

// Command secretkeeper is an egress proxy for coding agents that injects
// credentials into outgoing requests, so the agent never sees them.
//
// This is the project skeleton; the proxy itself is not implemented yet.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("secretkeeper", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "secretkeeper %s\n", version)
		return 0
	}

	_, _ = fmt.Fprintln(stderr, "secretkeeper: not implemented yet")
	return 1
}
