package config

import (
	"os"
	"path/filepath"
	"testing"
)

// ============================================================================
// ParseSize Tests
// ============================================================================

func TestParseSize_Bytes(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"0", 0},
		{"1", 1},
		{"1024", 1024},
		{"1000000", 1000000},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseSize(tt.input)
			if err != nil {
				t.Fatalf("ParseSize(%q) error: %v", tt.input, err)
			}
			if got != tt.expected {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

func TestParseSize_KB(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"1KB", 1024},
		{"10KB", 10 * 1024},
		{"100KB", 100 * 1024},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseSize(tt.input)
			if err != nil {
				t.Fatalf("ParseSize(%q) error: %v", tt.input, err)
			}
			if got != tt.expected {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

func TestParseSize_MB(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"1MB", 1024 * 1024},
		{"50MB", 50 * 1024 * 1024},
		{"100MB", 100 * 1024 * 1024},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseSize(tt.input)
			if err != nil {
				t.Fatalf("ParseSize(%q) error: %v", tt.input, err)
			}
			if got != tt.expected {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

func TestParseSize_GB(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"1GB", 1024 * 1024 * 1024},
		{"5GB", 5 * 1024 * 1024 * 1024},
		{"10GB", 10 * 1024 * 1024 * 1024},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseSize(tt.input)
			if err != nil {
				t.Fatalf("ParseSize(%q) error: %v", tt.input, err)
			}
			if got != tt.expected {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

func TestParseSize_TB(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"1TB", 1024 * 1024 * 1024 * 1024},
		{"2TB", 2 * 1024 * 1024 * 1024 * 1024},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseSize(tt.input)
			if err != nil {
				t.Fatalf("ParseSize(%q) error: %v", tt.input, err)
			}
			if got != tt.expected {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

func TestParseSize_Empty(t *testing.T) {
	got, err := ParseSize("")
	if err != nil {
		t.Fatalf("ParseSize(\"\") error: %v", err)
	}
	if got != 0 {
		t.Errorf("ParseSize(\"\") = %d, want 0", got)
	}
}

func TestParseSize_Invalid(t *testing.T) {
	tests := []string{
		"abc",
		"1XB",
		"-100MB",
		"100 MB", // space not allowed
	}

	for _, tt := range tests {
		t.Run(tt, func(t *testing.T) {
			_, err := ParseSize(tt)
			if err == nil {
				t.Errorf("ParseSize(%q) expected error, got nil", tt)
			}
		})
	}
}

func TestParseSize_CaseInsensitive(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"5gb", 5 * 1024 * 1024 * 1024},
		{"5GB", 5 * 1024 * 1024 * 1024},
		{"5Gb", 5 * 1024 * 1024 * 1024},
		{"100mb", 100 * 1024 * 1024},
		{"100MB", 100 * 1024 * 1024},
		{"1kb", 1024},
		{"1KB", 1024},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseSize(tt.input)
			if err != nil {
				t.Fatalf("ParseSize(%q) error: %v", tt.input, err)
			}
			if got != tt.expected {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

// ============================================================================
// Config Defaults Tests
// ============================================================================

func TestConfig_LoggingDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.Logging.Level != "info" {
		t.Errorf("Logging.Level = %q, want 'info'", cfg.Logging.Level)
	}
	if cfg.Logging.Format != "text" {
		t.Errorf("Logging.Format = %q, want 'text'", cfg.Logging.Format)
	}
}

func TestConfig_MetricsDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.Metrics.Path != "/_metrics" {
		t.Errorf("Metrics.Path = %q, want '/_metrics'", cfg.Metrics.Path)
	}
	// Metrics.Enabled should default to false (zero value)
	if cfg.Metrics.Enabled != false {
		t.Errorf("Metrics.Enabled = %v, want false", cfg.Metrics.Enabled)
	}
}

func TestConfig_RateLimitDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.RateLimit.RequestsPerSecond != 100 {
		t.Errorf("RateLimit.RequestsPerSecond = %f, want 100", cfg.RateLimit.RequestsPerSecond)
	}
	if cfg.RateLimit.Burst != 200 {
		t.Errorf("RateLimit.Burst = %d, want 200", cfg.RateLimit.Burst)
	}
	// RateLimit.Enabled should default to false
	if cfg.RateLimit.Enabled != false {
		t.Errorf("RateLimit.Enabled = %v, want false", cfg.RateLimit.Enabled)
	}
}

func TestConfig_AuditDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.Audit.Output != "log" {
		t.Errorf("Audit.Output = %q, want 'log'", cfg.Audit.Output)
	}
	// Audit.Enabled should default to false
	if cfg.Audit.Enabled != false {
		t.Errorf("Audit.Enabled = %v, want false", cfg.Audit.Enabled)
	}
}

func TestConfig_RetryDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.Backend.Retry.MaxRetries != 3 {
		t.Errorf("Backend.Retry.MaxRetries = %d, want 3", cfg.Backend.Retry.MaxRetries)
	}
	if cfg.Backend.Retry.BaseDelay != 100 {
		t.Errorf("Backend.Retry.BaseDelay = %d, want 100", cfg.Backend.Retry.BaseDelay)
	}
	if cfg.Backend.Retry.MaxDelay != 5000 {
		t.Errorf("Backend.Retry.MaxDelay = %d, want 5000", cfg.Backend.Retry.MaxDelay)
	}
	// Retry.Enabled should default to false
	if cfg.Backend.Retry.Enabled != false {
		t.Errorf("Backend.Retry.Enabled = %v, want false", cfg.Backend.Retry.Enabled)
	}
}

func TestConfig_ConnectionDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.Backend.Connection.MaxIdleConns != 100 {
		t.Errorf("Backend.Connection.MaxIdleConns = %d, want 100", cfg.Backend.Connection.MaxIdleConns)
	}
	if cfg.Backend.Connection.MaxIdleConnsPerHost != 100 {
		t.Errorf("Backend.Connection.MaxIdleConnsPerHost = %d, want 100", cfg.Backend.Connection.MaxIdleConnsPerHost)
	}
	if cfg.Backend.Connection.IdleConnTimeout != 90 {
		t.Errorf("Backend.Connection.IdleConnTimeout = %d, want 90", cfg.Backend.Connection.IdleConnTimeout)
	}
}

func TestConfig_ServerDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.Listen != "127.0.0.1:9000" {
		t.Errorf("Listen = %q, want '127.0.0.1:9000'", cfg.Listen)
	}
}

func TestConfig_MultipartDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	if cfg.Multipart.TTL != 86400 {
		t.Errorf("Multipart.TTL = %d, want 86400", cfg.Multipart.TTL)
	}
	if cfg.Multipart.CleanupInterval != 3600 {
		t.Errorf("Multipart.CleanupInterval = %d, want 3600", cfg.Multipart.CleanupInterval)
	}
}

func TestConfig_OrphanCleanupDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaults()

	// AgeThreshold should default to 86400 (24 hours)
	if cfg.Multipart.OrphanCleanup.AgeThreshold != 86400 {
		t.Errorf("Multipart.OrphanCleanup.AgeThreshold = %d, want 86400", cfg.Multipart.OrphanCleanup.AgeThreshold)
	}
	// AbortDelay should default to 100ms
	if cfg.Multipart.OrphanCleanup.AbortDelay != 100 {
		t.Errorf("Multipart.OrphanCleanup.AbortDelay = %d, want 100", cfg.Multipart.OrphanCleanup.AbortDelay)
	}
	// ScanInterval should default to 0 (startup only)
	if cfg.Multipart.OrphanCleanup.ScanInterval != 0 {
		t.Errorf("Multipart.OrphanCleanup.ScanInterval = %d, want 0", cfg.Multipart.OrphanCleanup.ScanInterval)
	}
	// Enabled should default to nil (meaning enabled)
	if cfg.Multipart.OrphanCleanup.Enabled != nil {
		t.Errorf("Multipart.OrphanCleanup.Enabled = %v, want nil", cfg.Multipart.OrphanCleanup.Enabled)
	}
}

func TestOrphanCleanupConfig_IsEnabled(t *testing.T) {
	tests := []struct {
		name     string
		enabled  *bool
		expected bool
	}{
		{"nil (default enabled)", nil, true},
		{"explicitly true", boolPtr(true), true},
		{"explicitly false", boolPtr(false), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &OrphanCleanupConfig{Enabled: tt.enabled}
			got := cfg.IsEnabled()
			if got != tt.expected {
				t.Errorf("IsEnabled() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func boolPtr(b bool) *bool {
	return &b
}

// ============================================================================
// Config Load Tests
// ============================================================================

func TestConfig_LoadMinimal(t *testing.T) {
	// Create a minimal config file
	content := `
encryption:
  keyset_file: /tmp/test-keyset.json
backend:
  endpoint: https://s3.example.com
  access_key: testkey
  secret_key: testsecret
`
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.yaml")
	keysetPath := filepath.Join(tmpDir, "keyset.json")

	// Create a dummy keyset file (needs at least 32 bytes)
	keysetContent := make([]byte, 32)
	for i := range keysetContent {
		keysetContent[i] = byte(i)
	}
	if err := os.WriteFile(keysetPath, keysetContent, 0600); err != nil {
		t.Fatalf("failed to create keyset file: %v", err)
	}

	// Update config to use temp keyset path
	content = `
encryption:
  keyset_file: ` + keysetPath + `
backend:
  endpoint: https://s3.example.com
  access_key: testkey
  secret_key: testsecret
`

	if err := os.WriteFile(configPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to create config file: %v", err)
	}

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	// Check defaults were applied
	if cfg.Logging.Level != "info" {
		t.Errorf("Logging.Level = %q, want 'info'", cfg.Logging.Level)
	}
	if cfg.Backend.Region != "us-east-1" {
		t.Errorf("Backend.Region = %q, want 'us-east-1'", cfg.Backend.Region)
	}
}
