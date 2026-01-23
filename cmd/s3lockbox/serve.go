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
	"s3lockbox/internal/proxy"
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

		// Create crypto components
		var pathCrypto crypto.PathEncryptor
		var contentCrypto crypto.ContentEncryptor
		var metaCrypto crypto.MetadataEncryptor

		// Check if using Tink keyset or legacy key
		if cfg.Encryption.KeysetFile != "" {
			// Tink v2 mode
			log.Printf("Using Tink keyset: %s", cfg.Encryption.KeysetFile)

			km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
				KeysetPath:  cfg.Encryption.KeysetFile,
				KEKPath:     cfg.Encryption.KeysetKEKFile,
				SegmentSize: cfg.Encryption.ChunkSize,
			})
			if err != nil {
				return err
			}

			// Use derived keys with existing encryptors
			// (The existing encryptors maintain format compatibility)
			pathCrypto, err = crypto.NewPathEncryptor(km.PathKey())
			if err != nil {
				return err
			}

			contentCrypto, err = crypto.NewContentEncryptorWithChunkSize(km.ContentKey(), cfg.Encryption.ChunkSize)
			if err != nil {
				return err
			}

			metaCrypto, err = crypto.NewMetadataEncryptor(km.MetadataKey())
			if err != nil {
				return err
			}

			log.Printf("Key ID: %d, Segment size: %d", km.PrimaryKeyID(), km.SegmentSize())
		} else if cfg.Encryption.UseHKDF {
			// Legacy HKDF mode
			keys, err := crypto.DeriveKeys(cfg.Encryption.Key, cfg.Encryption.Salt)
			if err != nil {
				return err
			}
			log.Println("Using HKDF key derivation")

			pathCrypto, err = crypto.NewPathEncryptor(keys.PathKey)
			if err != nil {
				return err
			}

			contentCrypto, err = crypto.NewContentEncryptorWithChunkSize(keys.ContentKey, cfg.Encryption.ChunkSize)
			if err != nil {
				return err
			}

			metaCrypto, err = crypto.NewMetadataEncryptor(keys.MetadataKey)
			if err != nil {
				return err
			}

			keys.Clear()
		} else {
			// Legacy single-key mode
			log.Println("Using legacy single-key mode (consider using keyset_file for better security)")

			pathCrypto, err = crypto.NewPathEncryptor(cfg.Encryption.Key)
			if err != nil {
				return err
			}

			contentCrypto, err = crypto.NewContentEncryptorWithChunkSize(cfg.Encryption.Key, cfg.Encryption.ChunkSize)
			if err != nil {
				return err
			}

			metaCrypto, err = crypto.NewMetadataEncryptor(cfg.Encryption.Key)
			if err != nil {
				return err
			}
		}

		log.Printf("Chunk size: %d bytes", cfg.Encryption.ChunkSize)

		// Create operations layer
		ops := proxy.NewOperations(s3Backend, pathCrypto, contentCrypto, metaCrypto)

		// Create presign service (optional)
		var presign proxy.PresignService
		if len(cfg.Presign.Secret) > 0 {
			presign = proxy.NewPresignService(cfg.Presign.Secret, cfg.PublicURL, cfg.Presign.MaxExpiry)
			log.Printf("Presigned URLs enabled (max expiry: %ds)", cfg.Presign.MaxExpiry)
		} else {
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
