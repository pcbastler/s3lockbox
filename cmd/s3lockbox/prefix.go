package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var encryptPrefixCmd = &cobra.Command{
	Use:   "encrypt-prefix [prefix]",
	Short: "Encrypt a path prefix for S3 lifecycle rules",
	Long: `Encrypts a path prefix using the same deterministic encryption as object keys.

This is useful for configuring S3 lifecycle rules on the backend storage.
Since S3 Lockbox encrypts object keys, you need to encrypt the prefix
to create matching lifecycle rules.

Example:
  # Encrypt a prefix for lifecycle rule
  s3lockbox -k keyset.json encrypt-prefix "tmp/"

  # Use the output in your S3 lifecycle configuration
  # The encrypted prefix will match all encrypted keys under tmp/

Requires either a config file (-c) or direct keyset path (-k).`,
	Args: cobra.ExactArgs(1),
	RunE: runEncryptPrefix,
}

var decryptPrefixCmd = &cobra.Command{
	Use:   "decrypt-prefix [encrypted-prefix]",
	Short: "Decrypt an encrypted path prefix",
	Long: `Decrypts an encrypted path prefix back to its original form.

This is useful for debugging or verifying encrypted lifecycle prefixes.

Example:
  # Decrypt a prefix to verify it
  s3lockbox -k keyset.json decrypt-prefix "abc123def456/"

Requires either a config file (-c) or direct keyset path (-k).`,
	Args: cobra.ExactArgs(1),
	RunE: runDecryptPrefix,
}

func runEncryptPrefix(cmd *cobra.Command, args []string) error {
	prefix := args[0]

	// Load keyset via helper (supports -c and -k)
	km, err := initKeyManager(cmd)
	if err != nil {
		return err
	}

	// Create path encryptor
	pathCrypto, err := crypto.NewPathEncryptor(km.PathKey())
	if err != nil {
		return fmt.Errorf("create path encryptor: %w", err)
	}

	// Handle trailing slash
	hasTrailingSlash := strings.HasSuffix(prefix, "/")
	cleanPrefix := strings.TrimSuffix(prefix, "/")

	// Encrypt the prefix
	encrypted, err := pathCrypto.Encrypt(cleanPrefix)
	if err != nil {
		return fmt.Errorf("encrypt prefix: %w", err)
	}

	// Restore trailing slash
	if hasTrailingSlash {
		encrypted += "/"
	}

	// Output the encrypted prefix
	fmt.Println(encrypted)

	// Log to stderr for user info
	fmt.Fprintf(os.Stderr, "Encrypted prefix: %s -> %s\n", prefix, encrypted)

	return nil
}

func runDecryptPrefix(cmd *cobra.Command, args []string) error {
	encryptedPrefix := args[0]

	// Load keyset via helper (supports -c and -k)
	km, err := initKeyManager(cmd)
	if err != nil {
		return err
	}

	// Create path encryptor
	pathCrypto, err := crypto.NewPathEncryptor(km.PathKey())
	if err != nil {
		return fmt.Errorf("create path encryptor: %w", err)
	}

	// Handle trailing slash
	hasTrailingSlash := strings.HasSuffix(encryptedPrefix, "/")
	cleanPrefix := strings.TrimSuffix(encryptedPrefix, "/")

	// Decrypt the prefix
	decrypted, err := pathCrypto.Decrypt(cleanPrefix)
	if err != nil {
		return fmt.Errorf("decrypt prefix: %w", err)
	}

	// Restore trailing slash
	if hasTrailingSlash {
		decrypted += "/"
	}

	// Output the decrypted prefix
	fmt.Println(decrypted)

	// Log to stderr for user info
	fmt.Fprintf(os.Stderr, "Decrypted prefix: %s -> %s\n", encryptedPrefix, decrypted)

	return nil
}

func init() {
	rootCmd.AddCommand(encryptPrefixCmd)
	rootCmd.AddCommand(decryptPrefixCmd)

	// Both commands need keyset access
	encryptPrefixCmd.Flags().StringP("config", "c", "", "Path to configuration file")
	decryptPrefixCmd.Flags().StringP("config", "c", "", "Path to configuration file")
}
