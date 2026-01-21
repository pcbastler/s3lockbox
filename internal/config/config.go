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
	KeyFile string `yaml:"key_file"`
	Key     []byte `yaml:"-"` // Loaded at runtime
}

// BackendConfig holds S3 backend connection settings.
type BackendConfig struct {
	Endpoint     string `yaml:"endpoint"`
	Region       string `yaml:"region"`
	AccessKeyEnv string `yaml:"access_key_env"`
	SecretKeyEnv string `yaml:"secret_key_env"`
	Bucket       string `yaml:"bucket"` // Optional default bucket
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

	// Load encryption key
	if cfg.Encryption.KeyFile != "" {
		key, err := LoadKey(cfg.Encryption.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load encryption key: %w", err)
		}
		cfg.Encryption.Key = key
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
}

// Validate checks configuration for completeness and correctness.
func (c *Config) Validate() error {
	if len(c.Encryption.Key) != types.AES256KeySize {
		return fmt.Errorf("encryption key must be %d bytes, got %d", types.AES256KeySize, len(c.Encryption.Key))
	}

	if c.Backend.Endpoint == "" {
		return errors.New("backend endpoint is required")
	}

	if c.Backend.AccessKeyEnv == "" {
		return errors.New("backend access_key_env is required")
	}

	if c.Backend.SecretKeyEnv == "" {
		return errors.New("backend secret_key_env is required")
	}

	// Check that credentials are available in environment
	if os.Getenv(c.Backend.AccessKeyEnv) == "" {
		return fmt.Errorf("environment variable %s not set", c.Backend.AccessKeyEnv)
	}

	if os.Getenv(c.Backend.SecretKeyEnv) == "" {
		return fmt.Errorf("environment variable %s not set", c.Backend.SecretKeyEnv)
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

// GetAccessKey returns the S3 access key from environment.
func (c *BackendConfig) GetAccessKey() string {
	return os.Getenv(c.AccessKeyEnv)
}

// GetSecretKey returns the S3 secret key from environment.
func (c *BackendConfig) GetSecretKey() string {
	return os.Getenv(c.SecretKeyEnv)
}
