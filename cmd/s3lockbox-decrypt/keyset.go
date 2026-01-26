package main

import (
	"fmt"

	"github.com/spf13/cobra"
	"s3lockbox/internal/config"
	"s3lockbox/internal/crypto"
)

// initKeyManager creates a KeyManager from either -k keyset path or -c config file.
func initKeyManager(cmd *cobra.Command) (*crypto.KeyManager, error) {
	keysetPath, _ := cmd.Flags().GetString("keyset")
	configPath, _ := cmd.Flags().GetString("config")

	// If direct keyset path provided, use it
	if keysetPath != "" {
		return crypto.NewKeyManager(crypto.KeyManagerConfig{
			KeysetPath: keysetPath,
		})
	}

	// Otherwise require config
	if configPath == "" {
		return nil, fmt.Errorf("either -c config.yaml or -k keyset.json is required")
	}

	// Load keyset path from config
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	return crypto.NewKeyManager(crypto.KeyManagerConfig{
		KeysetPath: cfg.Encryption.KeysetFile,
		KEKPath:    cfg.Encryption.KeysetKEKFile,
	})
}
