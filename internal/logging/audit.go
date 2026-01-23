package logging

import (
	"log/slog"
	"os"

	"s3lockbox/internal/config"
)

// SetupAuditLogger creates an audit logger based on the configuration.
// Returns nil if audit logging is disabled.
func SetupAuditLogger(cfg *config.AuditConfig) (*slog.Logger, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	var output *os.File
	var err error

	if cfg.Output == "file" && cfg.FilePath != "" {
		output, err = os.OpenFile(cfg.FilePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			return nil, err
		}
	} else {
		output = os.Stdout
	}

	handler := slog.NewJSONHandler(output, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})

	return slog.New(handler), nil
}
