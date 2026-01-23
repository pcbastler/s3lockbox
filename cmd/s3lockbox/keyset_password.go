package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"s3lockbox/internal/crypto"
)

var keysetFromPasswordCmd = &cobra.Command{
	Use:   "generate-from-password",
	Short: "Generate a keyset from a password",
	Long: `Creates a Tink keyset deterministically derived from a password.

The keyset is derived using Argon2id with strong parameters. The same
password will always produce the same keyset, enabling:

  - Reproducible key generation across systems
  - Password-based key recovery (no keyset file backup needed)
  - Memorizable encryption keys

SECURITY NOTES:
  - Use a strong, unique password (12+ characters recommended)
  - Password-derived keys are only as strong as the password
  - For maximum security, prefer random keysets with proper backups

Password can be provided via:
  - --password flag (direct input)
  - --password-file flag (read from file)
  - S3LOCKBOX_PASSWORD environment variable
  - Interactive prompt (if none of the above)`,
	RunE: runKeysetFromPassword,
}

func runKeysetFromPassword(cmd *cobra.Command, args []string) error {
	output, _ := cmd.Flags().GetString("output")
	if output == "" {
		return fmt.Errorf("output path is required")
	}

	// Check if file exists
	if _, err := os.Stat(output); err == nil {
		force, _ := cmd.Flags().GetBool("force")
		if !force {
			return fmt.Errorf("file %s already exists (use --force to overwrite)", output)
		}
	}

	// Get password
	password, err := getPassword(cmd)
	if err != nil {
		return err
	}
	defer clearBytes(password)

	if len(password) < 12 {
		fmt.Fprintln(os.Stderr, "Warning: Password is less than 12 characters. Consider using a stronger password.")
	}

	// Get KDF parameters
	params := crypto.DefaultKDFParams()

	// Allow custom parameters via flags
	if time, _ := cmd.Flags().GetUint32("time"); time > 0 {
		params.Time = time
	}
	if memory, _ := cmd.Flags().GetUint32("memory"); memory > 0 {
		params.Memory = memory
	}
	if parallelism, _ := cmd.Flags().GetUint8("parallelism"); parallelism > 0 {
		params.Parallelism = parallelism
	}

	// Generate keyset
	if err := crypto.GenerateKeysetFromPassword(output, password, params); err != nil {
		return fmt.Errorf("generate keyset: %w", err)
	}

	fmt.Printf("Keyset generated: %s\n", output)
	fmt.Println("The same password will always regenerate this keyset.")

	return nil
}

func getPassword(cmd *cobra.Command) ([]byte, error) {
	// 1. Check --password flag
	if pw, _ := cmd.Flags().GetString("password"); pw != "" {
		return []byte(pw), nil
	}

	// 2. Check --password-file flag
	if pwFile, _ := cmd.Flags().GetString("password-file"); pwFile != "" {
		data, err := os.ReadFile(pwFile)
		if err != nil {
			return nil, fmt.Errorf("read password file: %w", err)
		}
		// Trim trailing newline
		password := strings.TrimSuffix(string(data), "\n")
		password = strings.TrimSuffix(password, "\r")
		return []byte(password), nil
	}

	// 3. Check environment variable
	if pw := os.Getenv("S3LOCKBOX_PASSWORD"); pw != "" {
		return []byte(pw), nil
	}

	// 4. Interactive prompt
	return readPasswordInteractive()
}

func readPasswordInteractive() ([]byte, error) {
	// Check if we have a terminal
	if !term.IsTerminal(int(syscall.Stdin)) {
		// Not a terminal, read from stdin
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read password: %w", err)
		}
		password := strings.TrimSuffix(line, "\n")
		password = strings.TrimSuffix(password, "\r")
		return []byte(password), nil
	}

	fmt.Fprint(os.Stderr, "Enter password: ")
	password, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read password: %w", err)
	}

	// Confirm password
	fmt.Fprint(os.Stderr, "Confirm password: ")
	confirm, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		clearBytes(password)
		return nil, fmt.Errorf("read password confirmation: %w", err)
	}

	if string(password) != string(confirm) {
		clearBytes(password)
		clearBytes(confirm)
		return nil, fmt.Errorf("passwords do not match")
	}

	clearBytes(confirm)
	return password, nil
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func init() {
	keysetCmd.AddCommand(keysetFromPasswordCmd)

	keysetFromPasswordCmd.Flags().StringP("output", "o", "", "Output path for the keyset file (required)")
	keysetFromPasswordCmd.Flags().Bool("force", false, "Overwrite existing file")
	keysetFromPasswordCmd.Flags().StringP("password", "p", "", "Password for key derivation")
	keysetFromPasswordCmd.Flags().String("password-file", "", "File containing the password")
	keysetFromPasswordCmd.Flags().Uint32("time", 0, "Argon2id time parameter (default: 3)")
	keysetFromPasswordCmd.Flags().Uint32("memory", 0, "Argon2id memory parameter in KB (default: 65536 = 64MB)")
	keysetFromPasswordCmd.Flags().Uint8("parallelism", 0, "Argon2id parallelism (default: 4)")

	keysetFromPasswordCmd.MarkFlagRequired("output")
}
