package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var decryptCmd = &cobra.Command{
	Use:   "decrypt [input] [output]",
	Short: "Decrypt a file locally",
	Long: `Decrypts a file encrypted with s3lockbox.

This command decrypts files that were:
  - Downloaded with 'get -u' (raw encrypted download)
  - Encrypted locally with the 'encrypt' command
  - Stored in s3lockbox internal format

Typical workflow for offline decryption:
  s3lockbox get -u mybucket/file.txt ./file.enc   # Download raw
  s3lockbox decrypt -c config.yaml file.enc -     # Decrypt to stdout

Requires either a config file (-c) or direct keyset path (-k).

Input/output can be specified as positional arguments or flags.
Positional arguments take precedence over flags.
Use "-" for stdin/stdout.

Examples:
  s3lockbox -k keyset.json decrypt encrypted.bin decrypted.txt
  s3lockbox -c config.yaml decrypt encrypted.bin decrypted.txt
  s3lockbox -k keyset.json decrypt -i encrypted.bin -o decrypted.txt
  s3lockbox -c config.yaml decrypt encrypted.bin -   # stdout`,
	Args: cobra.MaximumNArgs(2),
	RunE: runDecrypt,
}

func runDecrypt(cmd *cobra.Command, args []string) error {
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

	// Use internal format (same as put/get commands)
	contentCrypto, err := crypto.NewContentEncryptor(km.ContentKey())
	if err != nil {
		return fmt.Errorf("create content encryptor: %w", err)
	}

	reader := contentCrypto.DecryptReader(input)
	if _, err := io.Copy(output, reader); err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}

	if outputPath != "" && outputPath != "-" {
		inputName := inputPath
		if inputName == "" {
			inputName = "stdin"
		}
		fmt.Fprintf(os.Stderr, "Decrypted: %s -> %s\n", inputName, outputPath)
	}

	return nil
}

func init() {
	rootCmd.AddCommand(decryptCmd)

	decryptCmd.Flags().StringP("config", "c", "", "Path to configuration file")
	decryptCmd.Flags().StringP("input", "i", "", "Input file (default: stdin)")
	decryptCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")
}
