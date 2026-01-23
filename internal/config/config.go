// Package config handles loading and validation of the proxy configuration.
package config

import (
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config represents the complete proxy configuration.
type Config struct {
	Listen     string           `yaml:"listen"`
	PublicURL  string           `yaml:"public_url"`
	Encryption EncryptionConfig `yaml:"encryption"`
	Backend    BackendConfig    `yaml:"backend"`
	Presign    PresignConfig    `yaml:"presign"`
	Multipart  MultipartConfig  `yaml:"multipart"`
}

// EncryptionConfig holds encryption-related settings.
type EncryptionConfig struct {
	// Tink keyset configuration
	KeysetFile    string `yaml:"keyset_file"`     // Path to Tink keyset JSON file (required)
	KeysetKEKFile string `yaml:"keyset_kek_file"` // Optional: KEK file to decrypt keyset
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
	BindIP     bool   `yaml:"bind_ip"`    // Bind presigned URLs to client IP
	Secret     []byte `yaml:"-"`          // Loaded at runtime
}

// MultipartConfig holds settings for multipart upload management.
type MultipartConfig struct {
	// TTL in seconds for incomplete multipart uploads (default: 86400 = 24 hours)
	TTL int `yaml:"ttl"`
	// CleanupInterval in seconds for checking expired uploads (default: 3600 = 1 hour)
	CleanupInterval int `yaml:"cleanup_interval"`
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
	if c.Multipart.TTL == 0 {
		c.Multipart.TTL = 86400 // 24 hours
	}
	if c.Multipart.CleanupInterval == 0 {
		c.Multipart.CleanupInterval = 3600 // 1 hour
	}
}

// Validate checks configuration for completeness and correctness.
func (c *Config) Validate() error {
	// keyset_file is required
	if c.Encryption.KeysetFile == "" {
		return errors.New("encryption.keyset_file is required")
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
	const keySize = 32 // AES-256 key size

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}

	if len(data) < keySize {
		return nil, fmt.Errorf("key file must contain at least %d bytes, got %d", keySize, len(data))
	}

	// Use only first 32 bytes
	return data[:keySize], nil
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
