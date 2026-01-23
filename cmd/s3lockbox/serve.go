package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"s3lockbox/internal/backend"
	"s3lockbox/internal/config"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/encryption"
	"s3lockbox/internal/multipart"
	"s3lockbox/internal/proxy"
	"s3lockbox/internal/storage"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the S3 encryption proxy server",
	Long: `Starts the S3 Lockbox proxy server that transparently encrypts
and decrypts objects stored in an S3-compatible backend.

The server requires a configuration file specifying:
  - Listen address
  - S3 backend connection details
  - Encryption key configuration`,
	RunE: func(cmd *cobra.Command, args []string) error {
		configPath, _ := cmd.Flags().GetString("config")

		// Load configuration
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}

		log.Printf("Starting S3 Lockbox %s (commit=%s)", version, commit)
		log.Printf("Listen: %s", cfg.Listen)
		log.Printf("Backend: %s", cfg.Backend.Endpoint)

		ctx := context.Background()

		// Create S3 backend
		s3Backend, err := backend.NewS3Backend(ctx, &cfg.Backend)
		if err != nil {
			return err
		}

		// Create crypto components using Tink keyset
		log.Printf("Using Tink keyset: %s", cfg.Encryption.KeysetFile)

		km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
			KeysetPath: cfg.Encryption.KeysetFile,
			KEKPath:    cfg.Encryption.KeysetKEKFile,
		})
		if err != nil {
			return err
		}

		// Use derived keys with existing encryptors
		pathCrypto, err := crypto.NewPathEncryptor(km.PathKey())
		if err != nil {
			return err
		}

		contentCrypto, err := crypto.NewContentEncryptor(km.ContentKey())
		if err != nil {
			return err
		}

		metaCrypto, err := crypto.NewMetadataEncryptor(km.MetadataKey())
		if err != nil {
			return err
		}

		log.Printf("Primary key ID: %d, Segment size: %d bytes", km.PrimaryKeyID(), km.SegmentSize())

		// Create encryption orchestrator
		encryptor := encryption.NewOrchestrator(pathCrypto, contentCrypto, metaCrypto)

		// Create storage and multipart components
		store := storage.NewStore(s3Backend, encryptor)
		mpManager := multipart.NewManager(s3Backend, encryptor, multipart.Config{
			MinPartSize:     multipart.DefaultMinPartSize,
			UploadTTL:       time.Duration(cfg.Multipart.TTL) * time.Second,
			CleanupInterval: time.Duration(cfg.Multipart.CleanupInterval) * time.Second,
		})
		log.Printf("Multipart upload TTL: %ds, cleanup interval: %ds", cfg.Multipart.TTL, cfg.Multipart.CleanupInterval)

		// Create presign service (optional)
		var presign proxy.PresignService
		if len(cfg.Presign.Secret) > 0 {
			presign = proxy.NewPresignService(cfg.Presign.Secret, cfg.PublicURL, cfg.Presign.MaxExpiry)
			log.Printf("Presigned URLs enabled (max expiry: %ds)", cfg.Presign.MaxExpiry)
		} else {
			presign = &noopPresignService{}
		}

		// Create HTTP handler
		handler := proxy.NewHandler(store, mpManager, presign)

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

		// Stop the multipart upload cleanup goroutine
		mpManager.Stop()

		// Graceful shutdown with timeout
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			return err
		}

		log.Println("Server stopped")
		return nil
	},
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

func init() {
	rootCmd.AddCommand(serveCmd)

	serveCmd.Flags().StringP("config", "c", "config.yaml", "Path to configuration file")
}
