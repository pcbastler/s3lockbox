// Package main provides a standalone decrypt-only CLI for S3 Lockbox.
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// Version information set via ldflags at build time
var (
	version   = "2.0.0-dev"
	commit    = "dev"
	buildTime = "unknown"
)

var rootCmd = &cobra.Command{
	Use:   "s3lockbox-decrypt [input] [output]",
	Short: "Decrypt files encrypted with s3lockbox",
	Long: `Decrypts files encrypted with s3lockbox.

This standalone tool decrypts files that were:
  - Downloaded with 's3lockbox get -u' (raw encrypted download)
  - Encrypted locally with the 's3lockbox encrypt' command
  - Stored in s3lockbox internal format

Typical workflow for offline decryption:
  s3lockbox get -u mybucket/file.txt ./file.enc   # Download raw
  s3lockbox-decrypt -k keyset.json file.enc -     # Decrypt to stdout

Requires either a config file (-c) or direct keyset path (-k).

Input/output can be specified as positional arguments or flags.
Positional arguments take precedence over flags.
Use "-" for stdin/stdout (single file only).
Use -r for recursive decryption of directories.

Examples:
  s3lockbox-decrypt -k keyset.json encrypted.bin decrypted.txt
  s3lockbox-decrypt -c config.yaml encrypted.bin decrypted.txt
  s3lockbox-decrypt -k keyset.json -i encrypted.bin -o decrypted.txt
  s3lockbox-decrypt -c config.yaml encrypted.bin -   # stdout
  s3lockbox-decrypt -k keyset.json -r ./encrypted/ ./decrypted/`,
	Args:         cobra.MaximumNArgs(2),
	RunE:         runDecrypt,
	SilenceUsage: true,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("S3 Lockbox Decrypt %s\n", version)
		fmt.Printf("  Git Commit: %s\n", commit)
		fmt.Printf("  Build Time: %s\n", buildTime)
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)

	// Global flags
	rootCmd.PersistentFlags().StringP("keyset", "k", "", "Path to keyset file")
	rootCmd.PersistentFlags().StringP("config", "c", "", "Path to configuration file")

	// Local flags
	rootCmd.Flags().StringP("input", "i", "", "Input file (default: stdin)")
	rootCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")
	rootCmd.Flags().BoolP("recursive", "r", false, "Recursively decrypt all files in directory")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
