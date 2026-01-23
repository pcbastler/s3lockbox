package main

import (
	"context"
	"log/slog"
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
	"s3lockbox/internal/logging"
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

		// Setup logging based on config
		logging.Setup(&cfg.Logging)

		slog.Info("starting S3 Lockbox", "version", version, "commit", commit)
		slog.Info("configuration", "listen", cfg.Listen, "backend", cfg.Backend.Endpoint)

		ctx := context.Background()

		// Create S3 backend
		s3Backend, err := backend.NewS3Backend(ctx, &cfg.Backend)
		if err != nil {
			return err
		}

		// Create crypto components using Tink keyset
		slog.Info("using Tink keyset", "path", cfg.Encryption.KeysetFile)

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

		slog.Info("crypto initialized", "primary_key_id", km.PrimaryKeyID(), "segment_size", km.SegmentSize())

		// Create encryption orchestrator
		encryptor := encryption.NewOrchestrator(pathCrypto, contentCrypto, metaCrypto)

		// Create storage and multipart components
		store := storage.NewStore(s3Backend, encryptor)
		mpManager := multipart.NewManager(s3Backend, encryptor, multipart.Config{
			MinPartSize:     multipart.DefaultMinPartSize,
			UploadTTL:       time.Duration(cfg.Multipart.TTL) * time.Second,
			CleanupInterval: time.Duration(cfg.Multipart.CleanupInterval) * time.Second,
		})
		slog.Info("multipart config", "ttl_seconds", cfg.Multipart.TTL, "cleanup_interval_seconds", cfg.Multipart.CleanupInterval)

		// Create presign service (optional)
		var presign proxy.PresignService
		if len(cfg.Presign.Secret) > 0 {
			presign = proxy.NewPresignService(cfg.Presign.Secret, cfg.PublicURL, cfg.Presign.MaxExpiry, cfg.Presign.BindIP)
			slog.Info("presigned URLs enabled", "max_expiry_seconds", cfg.Presign.MaxExpiry, "bind_ip", cfg.Presign.BindIP)
		} else {
			presign = &noopPresignService{}
		}

		// Create HTTP handler
		handler := proxy.NewHandler(store, mpManager, presign)

		// Setup audit logger if enabled
		auditLogger, err := logging.SetupAuditLogger(&cfg.Audit)
		if err != nil {
			return err
		}
		if auditLogger != nil {
			slog.Info("audit logging enabled", "output", cfg.Audit.Output)
		}

		// Create router with all middleware
		router := handler.RouterWithOptions(proxy.RouterOptions{
			Config:      cfg,
			Version:     version,
			AuditLogger: auditLogger,
		})

		// Create server
		server := &http.Server{
			Addr:         cfg.Listen,
			Handler:      router,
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

		// Stop the multipart upload cleanup goroutine
		mpManager.Stop()

		// Graceful shutdown with timeout
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			km.Clear()
			return err
		}

		// Clear sensitive key material from memory
		km.Clear()

		slog.Info("server stopped")
		return nil
	},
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

func init() {
	rootCmd.AddCommand(serveCmd)

	serveCmd.Flags().StringP("config", "c", "config.yaml", "Path to configuration file")
}
