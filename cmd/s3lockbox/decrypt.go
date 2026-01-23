package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var decryptCmd = &cobra.Command{
	Use:   "decrypt [input] [output]",
	Short: "Decrypt a file or folder locally",
	Long: `Decrypts files encrypted with s3lockbox.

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
Use "-" for stdin/stdout (single file only).
Use -r for recursive decryption of directories.

Examples:
  s3lockbox -k keyset.json decrypt encrypted.bin decrypted.txt
  s3lockbox -c config.yaml decrypt encrypted.bin decrypted.txt
  s3lockbox -k keyset.json decrypt -i encrypted.bin -o decrypted.txt
  s3lockbox -c config.yaml decrypt encrypted.bin -   # stdout
  s3lockbox -k keyset.json decrypt -r ./encrypted/ ./decrypted/`,
	Args: cobra.MaximumNArgs(2),
	RunE: runDecrypt,
}

func runDecrypt(cmd *cobra.Command, args []string) error {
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
		return decryptRecursive(contentCrypto, inputPath, outputPath)
	}

	// Single file mode
	return decryptFile(contentCrypto, inputPath, outputPath)
}

func decryptFile(contentCrypto *crypto.TinkContentEncryptor, inputPath, outputPath string) error {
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

	// Decrypt using streaming reader (nil AAD for local encryption)
	reader, err := contentCrypto.DecryptReader(input, nil)
	if err != nil {
		return fmt.Errorf("init decrypt: %w", err)
	}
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

func decryptRecursive(contentCrypto *crypto.TinkContentEncryptor, inputDir, outputDir string) error {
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

		// Remove .enc extension if present
		outName := relPath
		if strings.HasSuffix(outName, ".enc") {
			outName = strings.TrimSuffix(outName, ".enc")
		}
		outPath := filepath.Join(outputDir, outName)

		if err := decryptFile(contentCrypto, path, outPath); err != nil {
			return fmt.Errorf("decrypt %s: %w", relPath, err)
		}
		count++
		return nil
	})

	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Decrypted %d files\n", count)
	return nil
}

func init() {
	rootCmd.AddCommand(decryptCmd)

	decryptCmd.Flags().StringP("config", "c", "", "Path to configuration file")
	decryptCmd.Flags().StringP("input", "i", "", "Input file (default: stdin)")
	decryptCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")
	decryptCmd.Flags().BoolP("recursive", "r", false, "Recursively decrypt all files in directory")
}
