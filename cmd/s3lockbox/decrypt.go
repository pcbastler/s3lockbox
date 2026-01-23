package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var decryptCmd = &cobra.Command{
	Use:   "decrypt",
	Short: "Decrypt a file locally",
	Long: `Decrypts a file encrypted with Tink Streaming AEAD.
The input must be in Tink's standard streaming format.`,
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

		// Decrypt
		reader, err := encryptor.NewDecryptingReader(input, aad)
		if err != nil {
			return fmt.Errorf("create decrypting reader: %w", err)
		}

		if _, err := io.Copy(output, reader); err != nil {
			return fmt.Errorf("decrypt: %w", err)
		}

		if outputPath != "" && outputPath != "-" {
			fmt.Fprintf(os.Stderr, "Decrypted: %s -> %s\n", inputPath, outputPath)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(decryptCmd)

	decryptCmd.Flags().StringP("keyset", "k", "", "Path to keyset file (required)")
	decryptCmd.Flags().StringP("input", "i", "", "Input file (default: stdin)")
	decryptCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")
	decryptCmd.Flags().String("aad", "", "Associated data (must match encryption)")
	decryptCmd.MarkFlagRequired("keyset")
}
