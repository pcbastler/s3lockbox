package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"s3lockbox/internal/backend"
	"s3lockbox/internal/config"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/encryption"
	"s3lockbox/internal/storage"
)

// S3Context holds initialized S3 components for CLI commands.
type S3Context struct {
	Backend backend.S3Backend
	Store   *storage.Store
	Config  *config.Config
}

// InitS3Context initializes all S3 components from config file.
func InitS3Context(cmd *cobra.Command) (*S3Context, error) {
	configPath, _ := cmd.Flags().GetString("config")

	// Load configuration
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	ctx := context.Background()

	// Create S3 backend
	s3Backend, err := backend.NewS3Backend(ctx, &cfg.Backend)
	if err != nil {
		return nil, fmt.Errorf("create S3 backend: %w", err)
	}

	// Create crypto components using Tink keyset
	km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
		KeysetPath: cfg.Encryption.KeysetFile,
		KEKPath:    cfg.Encryption.KeysetKEKFile,
	})
	if err != nil {
		return nil, fmt.Errorf("create key manager: %w", err)
	}

	pathCrypto, err := crypto.NewPathEncryptor(km.PathKey())
	if err != nil {
		return nil, fmt.Errorf("create path encryptor: %w", err)
	}

	// Use Tink Streaming AEAD for content encryption
	tinkContentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	metaCrypto, err := crypto.NewMetadataEncryptor(km.MetadataKey())
	if err != nil {
		return nil, fmt.Errorf("create metadata encryptor: %w", err)
	}

	// Create encryption orchestrator with Tink (no AAD for CLI commands)
	encryptor := encryption.NewOrchestrator(pathCrypto, tinkContentCrypto, metaCrypto, nil)
	store := storage.NewStore(s3Backend, encryptor)

	return &S3Context{
		Backend: s3Backend,
		Store:   store,
		Config:  cfg,
	}, nil
}

// addS3Flags adds common S3 flags to a command.
func addS3Flags(cmd *cobra.Command) {
	cmd.Flags().StringP("config", "c", "config.yaml", "Path to configuration file")
	cmd.Flags().Bool("progress", false, "Show progress bar")

	// Register completion for config flag (filter to .yaml/.yml files)
	cmd.RegisterFlagCompletionFunc("config", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"yaml", "yml"}, cobra.ShellCompDirectiveFilterFileExt
	})
}

// ProgressReader wraps io.Reader with progress tracking.
type ProgressReader struct {
	reader   io.Reader
	total    int64
	current  int64
	name     string
	callback func(name string, current, total int64)
}

// NewProgressReader creates a new progress-tracking reader.
func NewProgressReader(r io.Reader, total int64, name string, callback func(name string, current, total int64)) *ProgressReader {
	return &ProgressReader{
		reader:   r,
		total:    total,
		name:     name,
		callback: callback,
	}
}

// Read implements io.Reader with progress tracking.
func (pr *ProgressReader) Read(p []byte) (n int, err error) {
	n, err = pr.reader.Read(p)
	pr.current += int64(n)
	if pr.callback != nil {
		pr.callback(pr.name, pr.current, pr.total)
	}
	return
}

// ProgressWriter wraps io.Writer with progress tracking.
type ProgressWriter struct {
	writer   io.Writer
	total    int64
	current  int64
	name     string
	callback func(name string, current, total int64)
}

// NewProgressWriter creates a new progress-tracking writer.
func NewProgressWriter(w io.Writer, total int64, name string, callback func(name string, current, total int64)) *ProgressWriter {
	return &ProgressWriter{
		writer:   w,
		total:    total,
		name:     name,
		callback: callback,
	}
}

// Write implements io.Writer with progress tracking.
func (pw *ProgressWriter) Write(p []byte) (n int, err error) {
	n, err = pw.writer.Write(p)
	pw.current += int64(n)
	if pw.callback != nil {
		pw.callback(pw.name, pw.current, pw.total)
	}
	return
}

// formatSize returns human-readable size string.
func formatSize(bytes int64) string {
	const (
		KB = 1024
		MB = 1024 * KB
		GB = 1024 * MB
	)

	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.1f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.1f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.1f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

// progressStartTime tracks when progress started for speed calculation.
var progressStartTime time.Time

// StartProgress initializes progress tracking with current time.
func StartProgress() {
	progressStartTime = time.Now()
}

// printProgress prints a progress bar with speed to stderr.
func printProgress(name string, current, total int64) {
	if total <= 0 {
		fmt.Fprintf(os.Stderr, "\r%s %s", name, formatSize(current))
		return
	}

	percent := float64(current) / float64(total) * 100
	barWidth := 20
	filled := int(float64(barWidth) * float64(current) / float64(total))
	if filled > barWidth {
		filled = barWidth
	}

	bar := strings.Repeat("=", filled)
	if filled < barWidth {
		bar += ">"
		bar += strings.Repeat(" ", barWidth-filled-1)
	}

	// Calculate speed
	elapsed := time.Since(progressStartTime).Seconds()
	var speed string
	if elapsed > 0.1 {
		bytesPerSec := float64(current) / elapsed
		speed = formatSize(int64(bytesPerSec)) + "/s"
	} else {
		speed = "-- B/s"
	}

	fmt.Fprintf(os.Stderr, "\r%s [%s] %.0f%% %s/%s @ %s",
		name, bar, percent, formatSize(current), formatSize(total), speed)
}

// clearProgress clears the progress line.
func clearProgress() {
	fmt.Fprintf(os.Stderr, "\r%s\r", strings.Repeat(" ", 80))
}

// initKeyManager initializes a KeyManager from either -c config or -k keyset flags.
// If -k is provided, it takes precedence. Otherwise loads keyset from config.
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

// parseRemotePath splits "bucket/key/path" into bucket and key components.
func parseRemotePath(remote string) (bucket, key string, err error) {
	parts := strings.SplitN(remote, "/", 2)
	if len(parts) < 2 {
		return "", "", fmt.Errorf("remote path must be in format: bucket/key")
	}
	return parts[0], parts[1], nil
}
