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
	Long: `Encrypts a file using Tink Streaming AEAD.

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
	aadStr, _ := cmd.Flags().GetString("aad")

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

	// Create encryptor
	encryptor := crypto.NewTinkContentEncryptor(
		km.StreamingAEAD(),
		km.ContentKey(),
		km.SegmentSize(),
	)

	// Get associated data
	var aad []byte
	if aadStr != "" {
		aad = []byte(aadStr)
	}

	// Encrypt
	writer, err := encryptor.NewEncryptingWriter(output, aad)
	if err != nil {
		return fmt.Errorf("create encrypting writer: %w", err)
	}

	if _, err := io.Copy(writer, input); err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	if err := writer.Close(); err != nil {
		return fmt.Errorf("finalize encryption: %w", err)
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
	encryptCmd.Flags().String("aad", "", "Associated data (authenticated but not encrypted)")
}
