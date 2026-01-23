package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"s3lockbox/internal/crypto"
)

var keysetCmd = &cobra.Command{
	Use:   "keyset",
	Short: "Manage Tink keysets",
	Long:  `Commands for creating and managing Tink keysets for encryption.`,
}

var keysetGenerateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate a new keyset",
	Long: `Creates a new Tink keyset with an AES-256-GCM-HKDF streaming key.
The keyset is written as cleartext JSON. For production, consider
encrypting the keyset with a KEK (Key Encryption Key).`,
	RunE: func(cmd *cobra.Command, args []string) error {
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

		if err := crypto.GenerateKeyset(output); err != nil {
			return fmt.Errorf("generate keyset: %w", err)
		}

		fmt.Printf("Keyset generated: %s\n", output)
		return nil
	},
}

var keysetListCmd = &cobra.Command{
	Use:   "list",
	Short: "List keys in a keyset",
	Long:  `Displays information about all keys in a Tink keyset.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		keysetPath, _ := cmd.Flags().GetString("keyset")
		if keysetPath == "" {
			return fmt.Errorf("keyset path is required")
		}

		km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
			KeysetPath: keysetPath,
		})
		if err != nil {
			return fmt.Errorf("load keyset: %w", err)
		}

		keys := km.KeysetInfo()
		fmt.Printf("Keyset: %s\n", keysetPath)
		fmt.Printf("Primary Key ID: %d\n\n", km.PrimaryKeyID())
		fmt.Printf("%-12s %-10s %s\n", "KEY ID", "STATUS", "PRIMARY")
		fmt.Println("----------------------------------------")

		for _, k := range keys {
			primary := ""
			if k.IsPrimary {
				primary = "✓"
			}
			fmt.Printf("%-12d %-10s %s\n", k.KeyID, k.Status, primary)
		}

		return nil
	},
}

var keysetRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Rotate the primary key",
	Long: `Adds a new key to the keyset and sets it as the primary key.
Existing keys remain enabled for decryption of older data.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		keysetPath, _ := cmd.Flags().GetString("keyset")
		if keysetPath == "" {
			return fmt.Errorf("keyset path is required")
		}

		if err := crypto.RotateKeyset(keysetPath); err != nil {
			return fmt.Errorf("rotate keyset: %w", err)
		}

		fmt.Printf("Key rotation complete: %s\n", keysetPath)

		// Show new key info
		km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
			KeysetPath: keysetPath,
		})
		if err != nil {
			return nil // Rotation succeeded, just can't show info
		}

		fmt.Printf("New primary key ID: %d\n", km.PrimaryKeyID())
		fmt.Printf("Total keys: %d\n", len(km.KeysetInfo()))

		return nil
	},
}

var keysetAddKeyCmd = &cobra.Command{
	Use:   "add-key",
	Short: "Add a new key to the keyset",
	Long:  `Adds a new key to an existing keyset without changing the primary.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		keysetPath, _ := cmd.Flags().GetString("keyset")
		if keysetPath == "" {
			return fmt.Errorf("keyset path is required")
		}

		setPrimary, _ := cmd.Flags().GetBool("set-primary")

		if err := crypto.AddKeyToKeyset(keysetPath, setPrimary); err != nil {
			return fmt.Errorf("add key: %w", err)
		}

		if setPrimary {
			fmt.Printf("Key added and set as primary: %s\n", keysetPath)
		} else {
			fmt.Printf("Key added: %s\n", keysetPath)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(keysetCmd)

	// keyset generate
	keysetCmd.AddCommand(keysetGenerateCmd)
	keysetGenerateCmd.Flags().StringP("output", "o", "", "Output path for the keyset file (required)")
	keysetGenerateCmd.Flags().Bool("force", false, "Overwrite existing file")
	keysetGenerateCmd.MarkFlagRequired("output")

	// keyset list
	keysetCmd.AddCommand(keysetListCmd)
	keysetListCmd.Flags().StringP("keyset", "k", "", "Path to keyset file (required)")
	keysetListCmd.MarkFlagRequired("keyset")

	// keyset rotate
	keysetCmd.AddCommand(keysetRotateCmd)
	keysetRotateCmd.Flags().StringP("keyset", "k", "", "Path to keyset file (required)")
	keysetRotateCmd.MarkFlagRequired("keyset")

	// keyset add-key
	keysetCmd.AddCommand(keysetAddKeyCmd)
	keysetAddKeyCmd.Flags().StringP("keyset", "k", "", "Path to keyset file (required)")
	keysetAddKeyCmd.Flags().Bool("set-primary", false, "Set the new key as primary")
	keysetAddKeyCmd.MarkFlagRequired("keyset")
}
