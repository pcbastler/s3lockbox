package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var encryptCmd = &cobra.Command{
	Use:   "encrypt [input] [output]",
	Short: "Encrypt a file locally",
	Long: `Encrypts a file using the same internal format as put/get commands.

This allows you to:
  - Encrypt files locally for manual upload to S3
  - Create encrypted archives compatible with s3lockbox storage
  - Decrypt files later with the 'decrypt' command

Files encrypted with this command can be:
  - Decrypted with: s3lockbox decrypt
  - Uploaded raw to S3 and read via the proxy

Requires either a config file (-c) or direct keyset path (-k).

Input/output can be specified as positional arguments or flags.
Positional arguments take precedence over flags.
Use "-" for stdin/stdout.

Examples:
  s3lockbox -k keyset.json encrypt plaintext.txt encrypted.bin
  s3lockbox -c config.yaml encrypt plaintext.txt encrypted.bin
  s3lockbox -k keyset.json encrypt -i plaintext.txt -o encrypted.bin
  s3lockbox -k keyset.json encrypt - -  # stdin to stdout`,
	Args: cobra.MaximumNArgs(2),
	RunE: runEncrypt,
}

func runEncrypt(cmd *cobra.Command, args []string) error {
	// Get input/output paths: positional args take precedence
	inputPath, _ := cmd.Flags().GetString("input")
	outputPath, _ := cmd.Flags().GetString("output")

	if len(args) >= 1 {
		inputPath = args[0]
	}
	if len(args) >= 2 {
		outputPath = args[1]
	}

	// Load keyset via helper (supports -c and -k)
	km, err := initKeyManager(cmd)
	if err != nil {
		return err
	}

	// Open input
	var input io.Reader = os.Stdin
	if inputPath != "" && inputPath != "-" {
		f, err := os.Open(inputPath)
		if err != nil {
			return fmt.Errorf("open input: %w", err)
		}
		defer f.Close()
		input = f
	}

	// Open output
	var output io.Writer = os.Stdout
	if outputPath != "" && outputPath != "-" {
		f, err := os.Create(outputPath)
		if err != nil {
			return fmt.Errorf("create output: %w", err)
		}
		defer f.Close()
		output = f
	}

	// Create content encryptor (internal format, same as put/get commands)
	contentCrypto, err := crypto.NewContentEncryptor(km.ContentKey())
	if err != nil {
		return fmt.Errorf("create content encryptor: %w", err)
	}

	// Encrypt using streaming reader
	encryptingReader := contentCrypto.EncryptReader(input)

	if _, err := io.Copy(output, encryptingReader); err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	if outputPath != "" && outputPath != "-" {
		inputName := inputPath
		if inputName == "" {
			inputName = "stdin"
		}
		fmt.Fprintf(os.Stderr, "Encrypted: %s -> %s\n", inputName, outputPath)
	}

	return nil
}

func init() {
	rootCmd.AddCommand(encryptCmd)

	encryptCmd.Flags().StringP("config", "c", "", "Path to configuration file")
	encryptCmd.Flags().StringP("input", "i", "", "Input file (default: stdin)")
	encryptCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")
}
