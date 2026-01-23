// Package main provides the entry point for the S3 crypto proxy.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/config"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/encryption"
	"s3lockbox/internal/multipart"
	"s3lockbox/internal/proxy"
	"s3lockbox/internal/storage"
)

// Version information set via ldflags at build time
var (
	commit    = "dev"
	buildTime = "unknown"
)

func main() {
	configPath := flag.String("config", "config.yaml", "Path to configuration file")
	showVersion := flag.Bool("version", false, "Show version information and exit")
	flag.Parse()

	if *showVersion {
		slog.Info("S3 Lockbox", "commit", commit, "built", buildTime)
		return
	}

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	slog.Info("starting S3 Lockbox", "commit", commit)
	slog.Info("configuration", "listen", cfg.Listen, "backend", cfg.Backend.Endpoint)

	ctx := context.Background()

	// Create S3 backend
	s3Backend, err := backend.NewS3Backend(ctx, &cfg.Backend)
	if err != nil {
		slog.Error("failed to create S3 backend", "error", err)
		os.Exit(1)
	}

	// Create crypto components using Tink keyset
	slog.Info("using Tink keyset", "path", cfg.Encryption.KeysetFile)

	km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
		KeysetPath: cfg.Encryption.KeysetFile,
		KEKPath:    cfg.Encryption.KeysetKEKFile,
	})
	if err != nil {
		slog.Error("failed to create key manager", "error", err)
		os.Exit(1)
	}
	defer km.Clear() // Clear sensitive key material on exit

	pathCrypto, err := crypto.NewPathEncryptor(km.PathKey())
	if err != nil {
		slog.Error("failed to create path encryptor", "error", err)
		os.Exit(1)
	}

	// Use Tink Streaming AEAD for content encryption
	tinkContentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	metaCrypto, err := crypto.NewMetadataEncryptor(km.MetadataKey())
	if err != nil {
		slog.Error("failed to create metadata encryptor", "error", err)
		os.Exit(1)
	}

	slog.Info("crypto initialized", "primary_key_id", km.PrimaryKeyID(), "segment_size", km.SegmentSize())

	// Create encryption orchestrator with Tink (no AAD for this entry point)
	encryptor := encryption.NewOrchestrator(pathCrypto, tinkContentCrypto, metaCrypto, nil)

	// Create storage and multipart components
	store := storage.NewStore(s3Backend, encryptor)
	mpManager := multipart.NewManager(s3Backend, encryptor, multipart.Config{
		MinPartSize: multipart.DefaultMinPartSize,
	})

	// Create presign service (optional)
	var presign proxy.PresignService
	if len(cfg.Presign.Secret) > 0 {
		presign = proxy.NewPresignService(cfg.Presign.Secret, cfg.PublicURL, cfg.Presign.MaxExpiry, cfg.Presign.BindIP)
		slog.Info("presigned URLs enabled", "max_expiry_seconds", cfg.Presign.MaxExpiry, "bind_ip", cfg.Presign.BindIP)
	} else {
		// Create a no-op presign service
		presign = &noopPresignService{}
	}

	// Create HTTP handler
	handler := proxy.NewHandler(store, mpManager, presign, cfg)

	// Create server
	server := &http.Server{
		Addr:         cfg.Listen,
		Handler:      handler.Router(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start server in goroutine
	go func() {
		slog.Info("server listening", "address", cfg.Listen)
		if err := server.ListenAndServe(); err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	// Wait for shutdown signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	slog.Info("shutting down server")

	// Stop accepting new connections on keep-alive
	server.SetKeepAlivesEnabled(false)

	// Graceful shutdown with longer timeout (30s) for active uploads
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Warn("graceful shutdown timeout, forcing close", "error", err)
		server.Close()
	}

	slog.Info("server stopped")
}

// noopPresignService is a no-op implementation when presigning is disabled.
type noopPresignService struct{}

func (n *noopPresignService) Generate(bucket, key, method string, expiresIn int, clientIP string) (string, error) {
	return "", nil
}

func (n *noopPresignService) Validate(r *http.Request) (bucket, key, method string, valid bool) {
	return "", "", "", false
}

func (n *noopPresignService) IsPresigned(r *http.Request) bool {
	return false
}
