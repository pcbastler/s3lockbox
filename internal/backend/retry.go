package backend

import (
	"context"
	"errors"
	"time"

	"github.com/aws/smithy-go"
)

// RetryConfig holds retry settings.
type RetryConfig struct {
	MaxRetries int
	BaseDelay  time.Duration
	MaxDelay   time.Duration
}

// isRetryable checks if an error is transient and can be retried.
func isRetryable(err error) bool {
	if err == nil {
		return false
	}

	// Check for AWS API errors
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode()
		// S3 transient error codes
		switch code {
		case "RequestTimeout", "ServiceUnavailable", "SlowDown", "InternalError", "RequestTimeTooSkewed":
			return true
		}
	}

	// Check for context errors (don't retry these)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	return false
}

// withRetry executes a function with retry logic.
func withRetry[T any](ctx context.Context, cfg RetryConfig, fn func() (T, error)) (T, error) {
	var lastErr error
	var zero T

	for attempt := 0; attempt <= cfg.MaxRetries; attempt++ {
		result, err := fn()
		if err == nil {
			return result, nil
		}

		if !isRetryable(err) {
			return zero, err
		}

		lastErr = err

		if attempt < cfg.MaxRetries {
			delay := cfg.BaseDelay * time.Duration(1<<attempt)
			if delay > cfg.MaxDelay {
				delay = cfg.MaxDelay
			}

			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-time.After(delay):
			}
		}
	}

	return zero, lastErr
}

// withRetryNoResult executes a function that returns only an error with retry logic.
func withRetryNoResult(ctx context.Context, cfg RetryConfig, fn func() error) error {
	_, err := withRetry(ctx, cfg, func() (struct{}, error) {
		return struct{}{}, fn()
	})
	return err
}
