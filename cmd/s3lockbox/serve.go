package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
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
	"s3lockbox/internal/middleware"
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

		// Use Tink Streaming AEAD for content encryption
		tinkContentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

		metaCrypto, err := crypto.NewMetadataEncryptor(km.MetadataKey())
		if err != nil {
			return err
		}

		slog.Info("crypto initialized", "primary_key_id", km.PrimaryKeyID(), "segment_size", km.SegmentSize())

		// Log feature states
		slog.Info("features",
			"copy_object", cfg.Features.CopyObjectEnabled(),
			"conditional_requests", cfg.Features.ConditionalRequestsEnabled(),
			"lifecycle_api", cfg.Features.LifecycleEnabled(),
		)

		// Build AAD if enabled
		var aad []byte
		if cfg.Encryption.AAD.Enabled {
			slog.Warn("AAD encryption enabled - CopyObject is disabled, existing data may be incompatible")
			slog.Warn("AAD mode binds encrypted content to object paths for additional security")
			// AAD can be configured or use a default; for now using empty (nil)
			// Individual operations can override with path-specific AAD
		}

		// SigV4 authentication
		if cfg.Auth.SigV4.Enabled {
			slog.Info("AWS Signature V4 verification enabled", "credentials_count", len(cfg.Auth.SigV4.Credentials))
		}

		// Create encryption orchestrator with Tink
		encryptor := encryption.NewOrchestrator(pathCrypto, tinkContentCrypto, metaCrypto, aad)

		// Create storage and multipart components
		store := storage.NewStore(s3Backend, encryptor)

		// Build orphan cleanup config
		var orphanMetrics multipart.OrphanCleanerMetrics
		if cfg.Metrics.Enabled {
			orphanMetrics = middleware.NewOrphanCleanerMetrics()
		}

		orphanCleanupCfg := multipart.OrphanCleanerConfig{
			Enabled:      cfg.Multipart.OrphanCleanup.IsEnabled(),
			AgeThreshold: time.Duration(cfg.Multipart.OrphanCleanup.AgeThreshold) * time.Second,
			ScanInterval: time.Duration(cfg.Multipart.OrphanCleanup.ScanInterval) * time.Second,
			AbortDelay:   time.Duration(cfg.Multipart.OrphanCleanup.AbortDelay) * time.Millisecond,
			Buckets:      cfg.Multipart.OrphanCleanup.Buckets,
		}

		mpManager := multipart.NewManagerWithMetrics(s3Backend, encryptor, multipart.Config{
			MinPartSize:     multipart.DefaultMinPartSize,
			UploadTTL:       time.Duration(cfg.Multipart.TTL) * time.Second,
			CleanupInterval: time.Duration(cfg.Multipart.CleanupInterval) * time.Second,
			OrphanCleanup:   orphanCleanupCfg,
		}, orphanMetrics)

		slog.Info("multipart config",
			"ttl_seconds", cfg.Multipart.TTL,
			"cleanup_interval_seconds", cfg.Multipart.CleanupInterval,
			"orphan_cleanup_enabled", orphanCleanupCfg.Enabled,
			"orphan_age_threshold_seconds", cfg.Multipart.OrphanCleanup.AgeThreshold,
		)

		// Create presign service (optional)
		var presign proxy.PresignService
		if len(cfg.Presign.Secret) > 0 {
			presign = proxy.NewPresignService(cfg.Presign.Secret, cfg.PublicURL, cfg.Presign.MaxExpiry, cfg.Presign.BindIP)
			slog.Info("presigned URLs enabled", "max_expiry_seconds", cfg.Presign.MaxExpiry, "bind_ip", cfg.Presign.BindIP)
		} else {
			presign = &noopPresignService{}
		}

		// Create HTTP handler
		handler := proxy.NewHandler(store, mpManager, presign, cfg)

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

		// Run startup orphan cleanup before accepting requests
		if orphanCleanupCfg.Enabled {
			slog.Info("running startup orphan cleanup")
			cleanupCtx, cleanupCancel := context.WithTimeout(ctx, 5*time.Minute)
			if err := mpManager.RunStartupCleanup(cleanupCtx); err != nil {
				slog.Warn("startup orphan cleanup failed", "error", err)
				// Continue startup - this is not fatal
			}
			cleanupCancel()

			// Start periodic cleanup if configured
			mpManager.StartBackgroundCleanup()
		}

		// Create server
		server := &http.Server{
			Addr:         cfg.Listen,
			Handler:      router,
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 30 * time.Second,
			IdleTimeout:  60 * time.Second,
		}

		// Configure TLS if enabled
		if cfg.Server.TLS.Enabled {
			tlsConfig, err := buildTLSConfig(&cfg.Server.TLS)
			if err != nil {
				return err
			}
			server.TLSConfig = tlsConfig
		}

		// Start server in goroutine
		go func() {
			if cfg.Server.TLS.Enabled {
				slog.Info("server listening with TLS", "address", cfg.Listen, "min_version", cfg.Server.TLS.MinVersion)
				if err := server.ListenAndServeTLS(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile); err != http.ErrServerClosed {
					slog.Error("server error", "error", err)
					os.Exit(1)
				}
			} else {
				slog.Info("server listening", "address", cfg.Listen)
				if err := server.ListenAndServe(); err != http.ErrServerClosed {
					slog.Error("server error", "error", err)
					os.Exit(1)
				}
			}
		}()

		// Wait for shutdown signal
		quit := make(chan os.Signal, 1)
		signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
		<-quit

		slog.Info("shutting down server")

		// Stop accepting new connections on keep-alive
		server.SetKeepAlivesEnabled(false)

		// Stop the multipart upload cleanup goroutine
		mpManager.Stop()

		// Graceful shutdown with longer timeout (30s) for active uploads
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Warn("graceful shutdown timeout, forcing close", "error", err)
			server.Close()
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

// buildTLSConfig creates a TLS configuration from the config settings.
func buildTLSConfig(tlsCfg *config.TLSConfig) (*tls.Config, error) {
	// Determine minimum TLS version
	var minVersion uint16
	switch tlsCfg.MinVersion {
	case "1.3":
		minVersion = tls.VersionTLS13
	case "1.2", "":
		minVersion = tls.VersionTLS12
	default:
		return nil, fmt.Errorf("server.tls.min_version: must be '1.2' or '1.3'")
	}

	tlsConfig := &tls.Config{
		MinVersion: minVersion,
	}

	// Configure mTLS if client CA is specified
	if tlsCfg.ClientCAFile != "" {
		caCert, err := os.ReadFile(tlsCfg.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("server.tls.client_ca_file: %w", err)
		}

		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("server.tls.client_ca_file: failed to parse CA certificate")
		}

		tlsConfig.ClientCAs = caCertPool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		slog.Info("mTLS enabled", "client_ca", tlsCfg.ClientCAFile)
	}

	return tlsConfig, nil
}

func init() {
	rootCmd.AddCommand(serveCmd)

	serveCmd.Flags().StringP("config", "c", "config.yaml", "Path to configuration file")
}
