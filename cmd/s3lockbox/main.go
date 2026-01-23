// Package main provides the CLI entry point for S3 Lockbox v2.
package main

import (
	"os"
)

// Version information set via ldflags at build time
var (
	version   = "2.0.0-dev"
	commit    = "dev"
	buildTime = "unknown"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
