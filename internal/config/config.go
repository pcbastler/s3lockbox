// Package config handles loading and validation of the proxy configuration.
package config

import (
	"errors"
	"fmt"
	"os"

	"s3lockbox/internal/types"

	"gopkg.in/yaml.v3"
)

// Config represents the complete proxy configuration.
type Config struct {
	Listen     string           `yaml:"listen"`
	PublicURL  string           `yaml:"public_url"`
	Encryption EncryptionConfig `yaml:"encryption"`
	Backend    BackendConfig    `yaml:"backend"`
	Presign    PresignConfig    `yaml:"presign"`
}

// EncryptionConfig holds encryption-related settings.
type EncryptionConfig struct {
	// Tink v2 keyset configuration (preferred)
	KeysetFile    string `yaml:"keyset_file"`     // Path to Tink keyset JSON file
	KeysetKEKFile string `yaml:"keyset_kek_file"` // Optional: KEK file to decrypt keyset

	// Legacy configuration (for backwards compatibility)
	KeyFile  string `yaml:"key_file"`
	SaltFile string `yaml:"salt_file"` // Optional: HKDF salt file for key derivation
	UseHKDF  bool   `yaml:"use_hkdf"`  // Enable HKDF key derivation (default: false for backwards compat)
	Key      []byte `yaml:"-"`         // Loaded at runtime
	Salt     []byte `yaml:"-"`         // Loaded at runtime (optional)

	ChunkSize int `yaml:"chunk_size"` // Plaintext chunk size in bytes (default: 65536)
}

// BackendConfig holds S3 backend connection settings.
type BackendConfig struct {
	Endpoint     string `yaml:"endpoint"`
	Region       string `yaml:"region"`
	AccessKey    string `yaml:"access_key"`     // Direct credential (optional)
	SecretKey    string `yaml:"secret_key"`     // Direct credential (optional)
	AccessKeyEnv string `yaml:"access_key_env"` // Env var name to override access_key
	SecretKeyEnv string `yaml:"secret_key_env"` // Env var name to override secret_key
	Bucket       string `yaml:"bucket"`         // Optional default bucket
}

// PresignConfig holds presigned URL settings.
type PresignConfig struct {
	SecretFile string `yaml:"secret_file"`
	MaxExpiry  int    `yaml:"max_expiry"` // seconds
	Secret     []byte `yaml:"-"`          // Loaded at runtime
}

// Load reads and validates configuration from a YAML file.
// Supports environment variable expansion using ${VAR} or $VAR syntax.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	// Expand environment variables in config
	expanded := os.ExpandEnv(string(data))

	var cfg Config
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	// Set defaults
	cfg.setDefaults()

	// Load encryption key (skip if using Tink keyset)
	if cfg.Encryption.KeysetFile == "" && cfg.Encryption.KeyFile != "" {
		key, err := LoadKey(cfg.Encryption.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load encryption key: %w", err)
		}
		cfg.Encryption.Key = key
	}

	// Load HKDF salt if configured (only for legacy mode)
	if cfg.Encryption.KeysetFile == "" && cfg.Encryption.SaltFile != "" {
		salt, err := os.ReadFile(cfg.Encryption.SaltFile)
		if err != nil {
			return nil, fmt.Errorf("load hkdf salt: %w", err)
		}
		cfg.Encryption.Salt = salt
	}

	// Load presign secret
	if cfg.Presign.SecretFile != "" {
		secret, err := LoadKey(cfg.Presign.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("load presign secret: %w", err)
		}
		cfg.Presign.Secret = secret
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	return &cfg, nil
}

// setDefaults applies default values for optional fields.
func (c *Config) setDefaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:9000"
	}
	if c.Presign.MaxExpiry == 0 {
		c.Presign.MaxExpiry = 86400 // 24 hours
	}
	if c.Backend.Region == "" {
		c.Backend.Region = "us-east-1"
	}
	if c.Encryption.ChunkSize == 0 {
		c.Encryption.ChunkSize = types.ChunkSize // Default: 64KB
	}
}

// Validate checks configuration for completeness and correctness.
func (c *Config) Validate() error {
	// Either keyset_file or key_file must be provided
	if c.Encryption.KeysetFile == "" && len(c.Encryption.Key) != types.AES256KeySize {
		return fmt.Errorf("encryption key must be %d bytes, got %d (or use keyset_file for Tink v2)", types.AES256KeySize, len(c.Encryption.Key))
	}

	// Validate chunk size (min 1KB, max 16MB)
	const minChunkSize = 1024
	const maxChunkSize = 16 * 1024 * 1024
	if c.Encryption.ChunkSize < minChunkSize || c.Encryption.ChunkSize > maxChunkSize {
		return fmt.Errorf("chunk_size must be between %d and %d bytes, got %d", minChunkSize, maxChunkSize, c.Encryption.ChunkSize)
	}

	if c.Backend.Endpoint == "" {
		return errors.New("backend endpoint is required")
	}

	// Check that credentials are available (either direct or via env)
	if c.Backend.GetAccessKey() == "" {
		return errors.New("backend access_key is required (set directly or via access_key_env)")
	}

	if c.Backend.GetSecretKey() == "" {
		return errors.New("backend secret_key is required (set directly or via secret_key_env)")
	}

	if c.PublicURL == "" && c.Presign.SecretFile != "" {
		return errors.New("public_url is required when presign is configured")
	}

	return nil
}

// LoadKey reads a key file and validates its size.
func LoadKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}

	if len(data) < types.AES256KeySize {
		return nil, fmt.Errorf("key file must contain at least %d bytes, got %d", types.AES256KeySize, len(data))
	}

	// Use only first 32 bytes
	return data[:types.AES256KeySize], nil
}

// GetAccessKey returns the S3 access key.
// Environment variable (if configured) takes precedence over direct config value.
func (c *BackendConfig) GetAccessKey() string {
	if c.AccessKeyEnv != "" {
		if val := os.Getenv(c.AccessKeyEnv); val != "" {
			return val
		}
	}
	return c.AccessKey
}

// GetSecretKey returns the S3 secret key.
// Environment variable (if configured) takes precedence over direct config value.
func (c *BackendConfig) GetSecretKey() string {
	if c.SecretKeyEnv != "" {
		if val := os.Getenv(c.SecretKeyEnv); val != "" {
			return val
		}
	}
	return c.SecretKey
}
