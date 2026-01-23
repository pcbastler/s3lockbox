package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "s3lockbox",
	Short: "S3 Lockbox - Transparent S3 encryption proxy",
	Long: `S3 Lockbox is a transparent encryption proxy for S3-compatible storage.

It encrypts objects on upload and decrypts them on download, using
Google Tink for cryptographic operations. Features include:

  - Streaming encryption with Tink AES-GCM-HKDF
  - Deterministic path encryption for LIST operations
  - Multi-key support with key rotation
  - Efficient range request handling
  - Standalone encrypt/decrypt for local files`,
	SilenceUsage: true,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("S3 Lockbox %s\n", version)
		fmt.Printf("  Git Commit: %s\n", commit)
		fmt.Printf("  Build Time: %s\n", buildTime)
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)

	// Global flags available to commands that need keyset access
	rootCmd.PersistentFlags().StringP("keyset", "k", "", "Path to keyset file (alternative to config)")
}
