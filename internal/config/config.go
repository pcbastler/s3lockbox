// Package config handles loading and validation of the proxy configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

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
	Logging    LoggingConfig    `yaml:"logging"`
	Server     ServerConfig     `yaml:"server"`
	Metrics    MetricsConfig    `yaml:"metrics"`
	RateLimit  RateLimitConfig  `yaml:"rate_limit"`
	Audit      AuditConfig      `yaml:"audit"`
	Features   FeaturesConfig   `yaml:"features"`
	Auth       AuthConfig       `yaml:"auth"`
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error (default: info)
	Format string `yaml:"format"` // text, json (default: text)
}

// ServerConfig holds server settings.
type ServerConfig struct {
	TrustedProxies []string  `yaml:"trusted_proxies"`  // CIDR ranges for trusted proxies
	MaxRequestBody string    `yaml:"max_request_body"` // e.g., "5GB"
	TLS            TLSConfig `yaml:"tls"`              // Native TLS termination
}

// MetricsConfig holds Prometheus metrics settings.
type MetricsConfig struct {
	Enabled bool   `yaml:"enabled"` // default: false
	Path    string `yaml:"path"`    // default: /_metrics
}

// RateLimitConfig holds rate limiting settings.
type RateLimitConfig struct {
	Enabled           bool    `yaml:"enabled"`             // default: false
	RequestsPerSecond float64 `yaml:"requests_per_second"` // default: 100
	Burst             int     `yaml:"burst"`               // default: 200
}

// AuditConfig holds audit logging settings.
type AuditConfig struct {
	Enabled  bool   `yaml:"enabled"`   // default: false
	Output   string `yaml:"output"`    // "log" (default) or "file"
	FilePath string `yaml:"file_path"` // only used if output: file
}

// FeaturesConfig holds feature toggle settings.
type FeaturesConfig struct {
	CopyObject          FeatureToggle `yaml:"copy_object"`          // S3 CopyObject support (default: enabled)
	ConditionalRequests FeatureToggle `yaml:"conditional_requests"` // If-Match, If-None-Match (default: enabled)
	Lifecycle           FeatureToggle `yaml:"lifecycle"`            // S3 Lifecycle API (default: disabled)
	Versioning          FeatureToggle `yaml:"versioning"`           // S3 Object Versioning (default: disabled)
}

// FeatureToggle represents a simple on/off feature switch.
// Uses *bool to distinguish between "not set" (nil = use default) and "explicitly set to false".
type FeatureToggle struct {
	Enabled *bool `yaml:"enabled"`
}

// IsEnabled returns whether the feature is enabled.
// If not explicitly set, returns the provided default value.
func (f *FeatureToggle) IsEnabled(defaultValue bool) bool {
	if f.Enabled == nil {
		return defaultValue
	}
	return *f.Enabled
}

// CopyObjectEnabled returns whether CopyObject support is enabled (default: true).
func (f *FeaturesConfig) CopyObjectEnabled() bool {
	return f.CopyObject.IsEnabled(true)
}

// ConditionalRequestsEnabled returns whether Conditional Requests are enabled (default: true).
func (f *FeaturesConfig) ConditionalRequestsEnabled() bool {
	return f.ConditionalRequests.IsEnabled(true)
}

// LifecycleEnabled returns whether Lifecycle API is enabled (default: false).
func (f *FeaturesConfig) LifecycleEnabled() bool {
	return f.Lifecycle.IsEnabled(false)
}

// VersioningEnabled returns whether S3 Object Versioning is enabled (default: false).
func (f *FeaturesConfig) VersioningEnabled() bool {
	return f.Versioning.IsEnabled(false)
}

// AuthConfig holds authentication settings.
type AuthConfig struct {
	SigV4 SigV4Config `yaml:"sigv4"` // AWS Signature V4 verification
}

// SigV4Config holds AWS Signature V4 verification settings.
type SigV4Config struct {
	Enabled     bool              `yaml:"enabled"` // default: false
	Credentials []SigV4Credential `yaml:"credentials"`
}

// SigV4Credential represents an AWS access key pair for signature verification.
type SigV4Credential struct {
	AccessKey string `yaml:"access_key"`
	SecretKey string `yaml:"secret_key"`
}

// TLSConfig holds TLS settings for native TLS termination.
type TLSConfig struct {
	Enabled      bool   `yaml:"enabled"`        // default: false
	CertFile     string `yaml:"cert_file"`      // Path to TLS certificate
	KeyFile      string `yaml:"key_file"`       // Path to TLS private key
	ClientCAFile string `yaml:"client_ca_file"` // Optional: CA for mTLS client verification
	MinVersion   string `yaml:"min_version"`    // "1.2" or "1.3" (default: "1.2")
}

// AADConfig holds Additional Authenticated Data settings.
type AADConfig struct {
	Enabled bool `yaml:"enabled"` // default: false - WARNING: breaks CopyObject and existing data!
}

// EncryptionConfig holds encryption-related settings.
type EncryptionConfig struct {
	// Tink keyset configuration
	KeysetFile    string    `yaml:"keyset_file"`     // Path to Tink keyset JSON file (required)
	KeysetKEKFile string    `yaml:"keyset_kek_file"` // Optional: KEK file to decrypt keyset
	AAD           AADConfig `yaml:"aad"`             // Additional Authenticated Data (default: disabled)
}

// BackendConfig holds S3 backend connection settings.
type BackendConfig struct {
	Endpoint     string           `yaml:"endpoint"`
	Region       string           `yaml:"region"`
	AccessKey    string           `yaml:"access_key"`     // Direct credential (optional)
	SecretKey    string           `yaml:"secret_key"`     // Direct credential (optional)
	AccessKeyEnv string           `yaml:"access_key_env"` // Env var name to override access_key
	SecretKeyEnv string           `yaml:"secret_key_env"` // Env var name to override secret_key
	Bucket       string           `yaml:"bucket"`         // Optional default bucket
	Retry        RetryConfig      `yaml:"retry"`
	Connection   ConnectionConfig `yaml:"connection"`
}

// RetryConfig holds retry settings for S3 operations.
type RetryConfig struct {
	Enabled    bool `yaml:"enabled"`       // default: false
	MaxRetries int  `yaml:"max_retries"`   // default: 3
	BaseDelay  int  `yaml:"base_delay_ms"` // milliseconds, default: 100
	MaxDelay   int  `yaml:"max_delay_ms"`  // milliseconds, default: 5000
}

// ConnectionConfig holds HTTP connection pool settings.
type ConnectionConfig struct {
	MaxIdleConns        int `yaml:"max_idle_conns"`          // default: 100
	MaxIdleConnsPerHost int `yaml:"max_idle_conns_per_host"` // default: 100
	IdleConnTimeout     int `yaml:"idle_conn_timeout"`       // seconds, default: 90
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
	// OrphanCleanup configures cleanup of orphaned S3 multipart uploads
	OrphanCleanup OrphanCleanupConfig `yaml:"orphan_cleanup"`
}

// OrphanCleanupConfig holds settings for cleaning up orphaned S3 multipart uploads.
// Orphaned uploads are those that exist on S3 but are not tracked by the proxy
// (e.g., after a crash).
type OrphanCleanupConfig struct {
	// Enabled controls whether orphan cleanup runs (default: true)
	Enabled *bool `yaml:"enabled"`
	// AgeThreshold in seconds - uploads older than this are considered orphaned (default: 86400 = 24h)
	AgeThreshold int `yaml:"age_threshold"`
	// ScanInterval in seconds for periodic S3 scans (0 = startup only, default: 0)
	ScanInterval int `yaml:"scan_interval"`
	// AbortDelay in milliseconds between abort calls for rate limiting (default: 100)
	AbortDelay int `yaml:"abort_delay"`
	// Buckets to scan (empty = auto-detect via ListBuckets)
	Buckets []string `yaml:"buckets"`
}

// IsOrphanCleanupEnabled returns whether orphan cleanup is enabled.
// Returns true by default unless explicitly disabled.
func (c *OrphanCleanupConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true // Default enabled
	}
	return *c.Enabled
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
	if c.Multipart.OrphanCleanup.AgeThreshold == 0 {
		c.Multipart.OrphanCleanup.AgeThreshold = 86400 // 24 hours
	}
	if c.Multipart.OrphanCleanup.AbortDelay == 0 {
		c.Multipart.OrphanCleanup.AbortDelay = 100 // 100ms
	}

	// Logging defaults
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Format == "" {
		c.Logging.Format = "text"
	}

	// Metrics defaults
	if c.Metrics.Path == "" {
		c.Metrics.Path = "/_metrics"
	}

	// Rate limit defaults
	if c.RateLimit.RequestsPerSecond == 0 {
		c.RateLimit.RequestsPerSecond = 100
	}
	if c.RateLimit.Burst == 0 {
		c.RateLimit.Burst = 200
	}

	// Audit defaults
	if c.Audit.Output == "" {
		c.Audit.Output = "log"
	}

	// Backend retry defaults
	if c.Backend.Retry.MaxRetries == 0 {
		c.Backend.Retry.MaxRetries = 3
	}
	if c.Backend.Retry.BaseDelay == 0 {
		c.Backend.Retry.BaseDelay = 100
	}
	if c.Backend.Retry.MaxDelay == 0 {
		c.Backend.Retry.MaxDelay = 5000
	}

	// Backend connection defaults
	if c.Backend.Connection.MaxIdleConns == 0 {
		c.Backend.Connection.MaxIdleConns = 100
	}
	if c.Backend.Connection.MaxIdleConnsPerHost == 0 {
		c.Backend.Connection.MaxIdleConnsPerHost = 100
	}
	if c.Backend.Connection.IdleConnTimeout == 0 {
		c.Backend.Connection.IdleConnTimeout = 90
	}

	// TLS defaults
	if c.Server.TLS.MinVersion == "" {
		c.Server.TLS.MinVersion = "1.2"
	}

	// Note: Feature defaults are handled via IsEnabled() method with default parameter
	// CopyObject: default enabled
	// ConditionalRequests: default enabled
	// Lifecycle: default disabled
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

// ParseSize parses a size string like "5GB", "100MB", "1024KB" into bytes.
// Returns 0 if the string is empty or invalid.
// Rejects negative values and values with internal spaces.
func ParseSize(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}

	s = strings.TrimSpace(strings.ToUpper(s))

	// Reject values with internal spaces (e.g., "100 MB")
	if strings.Contains(s, " ") {
		return 0, fmt.Errorf("invalid size format (no spaces allowed): %s", s)
	}

	// Reject negative values
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("invalid size (negative not allowed): %s", s)
	}

	// Check longer suffixes first to avoid "B" matching before "KB", "MB", etc.
	suffixes := []struct {
		suffix string
		mult   int64
	}{
		{"TB", 1024 * 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KB", 1024},
		{"B", 1},
	}

	for _, s2 := range suffixes {
		if strings.HasSuffix(s, s2.suffix) {
			numStr := strings.TrimSuffix(s, s2.suffix)
			num, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid size number: %s", numStr)
			}
			return num * s2.mult, nil
		}
	}

	// Try parsing as plain number (bytes)
	num, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size format: %s", s)
	}
	return num, nil
}
