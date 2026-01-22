// Package main provides the entry point for the S3 crypto proxy.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/config"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/proxy"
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
		log.Printf("S3 Lockbox commit=%s built=%s", commit, buildTime)
		return
	}

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	log.Printf("Starting S3 Lockbox (commit=%s)", commit)
	log.Printf("Listen: %s", cfg.Listen)
	log.Printf("Backend: %s", cfg.Backend.Endpoint)
	log.Printf("Chunk size: %d bytes", cfg.Encryption.ChunkSize)

	ctx := context.Background()

	// Create S3 backend
	s3Backend, err := backend.NewS3Backend(ctx, &cfg.Backend)
	if err != nil {
		log.Fatalf("Failed to create S3 backend: %v", err)
	}

	// Create crypto components
	var pathCrypto crypto.PathEncryptor
	var contentCrypto crypto.ContentEncryptor
	var metaCrypto crypto.MetadataEncryptor

	if cfg.Encryption.UseHKDF {
		// Derive separate keys using HKDF
		keys, err := crypto.DeriveKeys(cfg.Encryption.Key, cfg.Encryption.Salt)
		if err != nil {
			log.Fatalf("Failed to derive encryption keys: %v", err)
		}
		log.Println("Using HKDF key derivation")

		pathCrypto, err = crypto.NewPathEncryptor(keys.PathKey)
		if err != nil {
			log.Fatalf("Failed to create path encryptor: %v", err)
		}

		contentCrypto, err = crypto.NewContentEncryptorWithChunkSize(keys.ContentKey, cfg.Encryption.ChunkSize)
		if err != nil {
			log.Fatalf("Failed to create content encryptor: %v", err)
		}

		metaCrypto, err = crypto.NewMetadataEncryptor(keys.MetadataKey)
		if err != nil {
			log.Fatalf("Failed to create metadata encryptor: %v", err)
		}

		// Clear derived keys from memory (defense in depth)
		keys.Clear()
	} else {
		// Legacy mode: use master key directly (backwards compatible)
		log.Println("Using legacy single-key mode (consider enabling use_hkdf for better security)")

		var err error
		pathCrypto, err = crypto.NewPathEncryptor(cfg.Encryption.Key)
		if err != nil {
			log.Fatalf("Failed to create path encryptor: %v", err)
		}

		contentCrypto, err = crypto.NewContentEncryptorWithChunkSize(cfg.Encryption.Key, cfg.Encryption.ChunkSize)
		if err != nil {
			log.Fatalf("Failed to create content encryptor: %v", err)
		}

		metaCrypto, err = crypto.NewMetadataEncryptor(cfg.Encryption.Key)
		if err != nil {
			log.Fatalf("Failed to create metadata encryptor: %v", err)
		}
	}

	// Create operations layer
	ops := proxy.NewOperations(s3Backend, pathCrypto, contentCrypto, metaCrypto)

	// Create presign service (optional)
	var presign proxy.PresignService
	if len(cfg.Presign.Secret) > 0 {
		presign = proxy.NewPresignService(cfg.Presign.Secret, cfg.PublicURL, cfg.Presign.MaxExpiry)
		log.Printf("Presigned URLs enabled (max expiry: %ds)", cfg.Presign.MaxExpiry)
	} else {
		// Create a no-op presign service
		presign = &noopPresignService{}
	}

	// Create HTTP handler
	handler := proxy.NewHandler(ops, presign)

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
		log.Printf("Server listening on %s", cfg.Listen)
		if err := server.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	// Wait for shutdown signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server...")

	// Graceful shutdown with timeout
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("Server shutdown error: %v", err)
	}

	log.Println("Server stopped")
}

// noopPresignService is a no-op implementation when presigning is disabled.
type noopPresignService struct{}

func (n *noopPresignService) Generate(bucket, key, method string, expiresIn int) (string, error) {
	return "", nil
}

func (n *noopPresignService) Validate(r *http.Request) (bucket, key, method string, valid bool) {
	return "", "", "", false
}

func (n *noopPresignService) IsPresigned(r *http.Request) bool {
	return false
}
