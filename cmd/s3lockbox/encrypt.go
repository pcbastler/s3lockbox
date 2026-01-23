package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var encryptCmd = &cobra.Command{
	Use:   "encrypt",
	Short: "Encrypt a file locally",
	Long: `Encrypts a file using Tink Streaming AEAD.
The encrypted output is in Tink's standard format and can be
decrypted using this tool or any Tink-compatible implementation.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		keysetPath, _ := cmd.Flags().GetString("keyset")
		inputPath, _ := cmd.Flags().GetString("input")
		outputPath, _ := cmd.Flags().GetString("output")
		aadStr, _ := cmd.Flags().GetString("aad")

		if keysetPath == "" {
			return fmt.Errorf("keyset path is required")
		}

		// Load keyset
		km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
			KeysetPath: keysetPath,
		})
		if err != nil {
			return fmt.Errorf("load keyset: %w", err)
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
			fmt.Fprintf(os.Stderr, "Encrypted: %s -> %s\n", inputPath, outputPath)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(encryptCmd)

	encryptCmd.Flags().StringP("keyset", "k", "", "Path to keyset file (required)")
	encryptCmd.Flags().StringP("input", "i", "", "Input file (default: stdin)")
	encryptCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")
	encryptCmd.Flags().String("aad", "", "Associated data (authenticated but not encrypted)")
	encryptCmd.MarkFlagRequired("keyset")
}
