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

Requires either a config file (-c) or direct keyset path (-k).

By default, decrypts files in the internal format (used by put/get commands).
Use --format=tink for files encrypted with Tink Streaming AEAD directly.

Input/output can be specified as positional arguments or flags.
Positional arguments take precedence over flags.
Use "-" for stdin/stdout.

Examples:
  s3lockbox -k keyset.json decrypt encrypted.bin decrypted.txt
  s3lockbox -c config.yaml decrypt encrypted.bin decrypted.txt
  s3lockbox -k keyset.json decrypt -i encrypted.bin -o decrypted.txt
  s3lockbox -k keyset.json decrypt encrypted.bin output.txt --format=tink`,
	Args: cobra.MaximumNArgs(2),
	RunE: runDecrypt,
}

func runDecrypt(cmd *cobra.Command, args []string) error {
	// Get input/output paths: positional args take precedence
	inputPath, _ := cmd.Flags().GetString("input")
	outputPath, _ := cmd.Flags().GetString("output")
	format, _ := cmd.Flags().GetString("format")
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

	switch format {
	case "internal", "":
		// Use internal format (same as put/get commands)
		contentCrypto, err := crypto.NewContentEncryptor(km.ContentKey())
		if err != nil {
			return fmt.Errorf("create content encryptor: %w", err)
		}

		reader := contentCrypto.DecryptReader(input)
		if _, err := io.Copy(output, reader); err != nil {
			return fmt.Errorf("decrypt: %w", err)
		}

	case "tink":
		// Use Tink Streaming AEAD format
		encryptor := crypto.NewTinkContentEncryptor(
			km.StreamingAEAD(),
			km.ContentKey(),
			km.SegmentSize(),
		)

		var aad []byte
		if aadStr != "" {
			aad = []byte(aadStr)
		}

		reader, err := encryptor.NewDecryptingReader(input, aad)
		if err != nil {
			return fmt.Errorf("create decrypting reader: %w", err)
		}

		if _, err := io.Copy(output, reader); err != nil {
			return fmt.Errorf("decrypt: %w", err)
		}

	default:
		return fmt.Errorf("unknown format: %s (use 'internal' or 'tink')", format)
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
	decryptCmd.Flags().StringP("format", "f", "internal", "Encryption format: 'internal' (default, used by put/get) or 'tink'")
	decryptCmd.Flags().String("aad", "", "Associated data (only for tink format)")
}
