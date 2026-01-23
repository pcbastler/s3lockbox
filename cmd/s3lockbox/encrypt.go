package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var encryptCmd = &cobra.Command{
	Use:   "encrypt [input] [output]",
	Short: "Encrypt a file or folder locally",
	Long: `Encrypts files using the same internal format as put/get commands.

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
Use "-" for stdin/stdout (single file only).
Use -r for recursive encryption of directories.

Examples:
  s3lockbox -k keyset.json encrypt plaintext.txt encrypted.bin
  s3lockbox -c config.yaml encrypt plaintext.txt encrypted.bin
  s3lockbox -k keyset.json encrypt -i plaintext.txt -o encrypted.bin
  s3lockbox -k keyset.json encrypt - -  # stdin to stdout
  s3lockbox -k keyset.json encrypt -r ./docs/ ./encrypted/`,
	Args: cobra.MaximumNArgs(2),
	RunE: runEncrypt,
}

func runEncrypt(cmd *cobra.Command, args []string) error {
	// Get input/output paths: positional args take precedence
	inputPath, _ := cmd.Flags().GetString("input")
	outputPath, _ := cmd.Flags().GetString("output")
	recursive, _ := cmd.Flags().GetBool("recursive")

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

	// Create Tink content encryptor
	contentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	// Handle recursive mode
	if recursive {
		if inputPath == "" || inputPath == "-" {
			return fmt.Errorf("recursive mode requires input directory")
		}
		if outputPath == "" || outputPath == "-" {
			return fmt.Errorf("recursive mode requires output directory")
		}
		return encryptRecursive(contentCrypto, inputPath, outputPath)
	}

	// Single file mode
	return encryptFile(contentCrypto, inputPath, outputPath)
}

func encryptFile(contentCrypto *crypto.TinkContentEncryptor, inputPath, outputPath string) error {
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
		// Create parent directories if needed
		dir := filepath.Dir(outputPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("create directory: %w", err)
			}
		}
		f, err := os.Create(outputPath)
		if err != nil {
			return fmt.Errorf("create output: %w", err)
		}
		defer f.Close()
		output = f
	}

	// Encrypt using streaming reader (nil AAD for local encryption)
	encryptingReader := contentCrypto.EncryptReader(input, nil)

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

func encryptRecursive(contentCrypto *crypto.TinkContentEncryptor, inputDir, outputDir string) error {
	var count int
	err := filepath.Walk(inputDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}

		// Compute relative path and output path
		relPath, err := filepath.Rel(inputDir, path)
		if err != nil {
			return fmt.Errorf("compute relative path: %w", err)
		}

		// Add .enc extension
		outPath := filepath.Join(outputDir, relPath+".enc")

		if err := encryptFile(contentCrypto, path, outPath); err != nil {
			return fmt.Errorf("encrypt %s: %w", relPath, err)
		}
		count++
		return nil
	})

	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Encrypted %d files\n", count)
	return nil
}

func init() {
	rootCmd.AddCommand(encryptCmd)

	encryptCmd.Flags().StringP("config", "c", "", "Path to configuration file")
	encryptCmd.Flags().StringP("input", "i", "", "Input file (default: stdin)")
	encryptCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")
	encryptCmd.Flags().BoolP("recursive", "r", false, "Recursively encrypt all files in directory")
}
