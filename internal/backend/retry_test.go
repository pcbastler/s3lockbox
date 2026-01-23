package backend

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/smithy-go"
)

// mockAPIError implements smithy.APIError for testing
type mockAPIError struct {
	code    string
	message string
}

func (e *mockAPIError) ErrorCode() string   { return e.code }
func (e *mockAPIError) ErrorMessage() string { return e.message }
func (e *mockAPIError) ErrorFault() smithy.ErrorFault { return smithy.FaultServer }
func (e *mockAPIError) Error() string       { return e.code + ": " + e.message }

// ============================================================================
// isRetryable Tests
// ============================================================================

func TestIsRetryable_TransientErrors(t *testing.T) {
	transientCodes := []string{
		"RequestTimeout",
		"ServiceUnavailable",
		"SlowDown",
		"InternalError",
		"RequestTimeTooSkewed",
	}

	for _, code := range transientCodes {
		t.Run(code, func(t *testing.T) {
			err := &mockAPIError{code: code, message: "test error"}
			if !isRetryable(err) {
				t.Errorf("expected error code %q to be retryable", code)
			}
		})
	}
}

func TestIsRetryable_PermanentErrors(t *testing.T) {
	permanentCodes := []string{
		"NoSuchBucket",
		"NoSuchKey",
		"AccessDenied",
		"InvalidAccessKeyId",
		"SignatureDoesNotMatch",
	}

	for _, code := range permanentCodes {
		t.Run(code, func(t *testing.T) {
			err := &mockAPIError{code: code, message: "test error"}
			if isRetryable(err) {
				t.Errorf("expected error code %q to NOT be retryable", code)
			}
		})
	}
}

func TestIsRetryable_ContextCanceled(t *testing.T) {
	if isRetryable(context.Canceled) {
		t.Error("expected context.Canceled to NOT be retryable")
	}
}

func TestIsRetryable_ContextDeadlineExceeded(t *testing.T) {
	if isRetryable(context.DeadlineExceeded) {
		t.Error("expected context.DeadlineExceeded to NOT be retryable")
	}
}

func TestIsRetryable_NilError(t *testing.T) {
	if isRetryable(nil) {
		t.Error("expected nil error to NOT be retryable")
	}
}

func TestIsRetryable_GenericError(t *testing.T) {
	err := errors.New("some random error")
	if isRetryable(err) {
		t.Error("expected generic error to NOT be retryable")
	}
}

// ============================================================================
// withRetry Tests
// ============================================================================

func TestWithRetry_SucceedsFirstTry(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 3,
		BaseDelay:  10 * time.Millisecond,
		MaxDelay:   100 * time.Millisecond,
	}

	attempts := 0
	result, err := withRetry(context.Background(), cfg, func() (string, error) {
		attempts++
		return "success", nil
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result != "success" {
		t.Errorf("result = %q, want 'success'", result)
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1", attempts)
	}
}

func TestWithRetry_SucceedsAfterRetry(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 3,
		BaseDelay:  1 * time.Millisecond,
		MaxDelay:   10 * time.Millisecond,
	}

	attempts := 0
	result, err := withRetry(context.Background(), cfg, func() (string, error) {
		attempts++
		if attempts < 3 {
			return "", &mockAPIError{code: "ServiceUnavailable", message: "try again"}
		}
		return "success after retries", nil
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result != "success after retries" {
		t.Errorf("result = %q, want 'success after retries'", result)
	}
	if attempts != 3 {
		t.Errorf("attempts = %d, want 3", attempts)
	}
}

func TestWithRetry_FailsAfterMaxRetries(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 2,
		BaseDelay:  1 * time.Millisecond,
		MaxDelay:   10 * time.Millisecond,
	}

	attempts := 0
	expectedErr := &mockAPIError{code: "ServiceUnavailable", message: "always fails"}

	_, err := withRetry(context.Background(), cfg, func() (string, error) {
		attempts++
		return "", expectedErr
	})

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	// 1 initial attempt + 2 retries = 3 total attempts
	if attempts != 3 {
		t.Errorf("attempts = %d, want 3", attempts)
	}
}

func TestWithRetry_RespectsContext(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 10,
		BaseDelay:  100 * time.Millisecond,
		MaxDelay:   1 * time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())

	attempts := 0
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	_, err := withRetry(ctx, cfg, func() (string, error) {
		attempts++
		return "", &mockAPIError{code: "ServiceUnavailable", message: "try again"}
	})

	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled error, got %v", err)
	}
}

func TestWithRetry_NoRetryOnPermanentError(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 5,
		BaseDelay:  1 * time.Millisecond,
		MaxDelay:   10 * time.Millisecond,
	}

	attempts := 0
	permanentErr := &mockAPIError{code: "NoSuchBucket", message: "bucket not found"}

	_, err := withRetry(context.Background(), cfg, func() (string, error) {
		attempts++
		return "", permanentErr
	})

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	// Should only try once since error is not retryable
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 (no retries for permanent error)", attempts)
	}
}

func TestWithRetry_DisabledRetry(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 0, // Disabled
		BaseDelay:  1 * time.Millisecond,
		MaxDelay:   10 * time.Millisecond,
	}

	attempts := 0
	_, err := withRetry(context.Background(), cfg, func() (string, error) {
		attempts++
		return "", &mockAPIError{code: "ServiceUnavailable", message: "try again"}
	})

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	// With MaxRetries=0, should only try once
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 (retry disabled)", attempts)
	}
}

// ============================================================================
// withRetryNoResult Tests
// ============================================================================

func TestWithRetryNoResult_SucceedsFirstTry(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 3,
		BaseDelay:  10 * time.Millisecond,
		MaxDelay:   100 * time.Millisecond,
	}

	attempts := 0
	err := withRetryNoResult(context.Background(), cfg, func() error {
		attempts++
		return nil
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1", attempts)
	}
}

func TestWithRetryNoResult_SucceedsAfterRetry(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 3,
		BaseDelay:  1 * time.Millisecond,
		MaxDelay:   10 * time.Millisecond,
	}

	attempts := 0
	err := withRetryNoResult(context.Background(), cfg, func() error {
		attempts++
		if attempts < 2 {
			return &mockAPIError{code: "ServiceUnavailable", message: "try again"}
		}
		return nil
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if attempts != 2 {
		t.Errorf("attempts = %d, want 2", attempts)
	}
}

func TestWithRetryNoResult_FailsAfterMaxRetries(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 2,
		BaseDelay:  1 * time.Millisecond,
		MaxDelay:   10 * time.Millisecond,
	}

	attempts := 0
	err := withRetryNoResult(context.Background(), cfg, func() error {
		attempts++
		return &mockAPIError{code: "InternalError", message: "always fails"}
	})

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if attempts != 3 {
		t.Errorf("attempts = %d, want 3", attempts)
	}
}

// ============================================================================
// Exponential Backoff Tests
// ============================================================================

func TestWithRetry_ExponentialBackoff(t *testing.T) {
	cfg := RetryConfig{
		MaxRetries: 3,
		BaseDelay:  10 * time.Millisecond,
		MaxDelay:   1 * time.Second,
	}

	var timestamps []time.Time
	_, _ = withRetry(context.Background(), cfg, func() (string, error) {
		timestamps = append(timestamps, time.Now())
		if len(timestamps) < 4 {
			return "", &mockAPIError{code: "ServiceUnavailable", message: "retry"}
		}
		return "done", nil
	})

	// We should have 4 timestamps (1 initial + 3 retries)
	if len(timestamps) != 4 {
		t.Fatalf("expected 4 timestamps, got %d", len(timestamps))
	}

	// Check that delays are increasing (exponential)
	delay1 := timestamps[1].Sub(timestamps[0])
	delay2 := timestamps[2].Sub(timestamps[1])
	delay3 := timestamps[3].Sub(timestamps[2])

	// delay2 should be roughly 2x delay1, delay3 should be roughly 2x delay2
	// Allow some slack for timing variations
	if delay2 < delay1 {
		t.Errorf("delay2 (%v) should be >= delay1 (%v)", delay2, delay1)
	}
	if delay3 < delay2 {
		t.Errorf("delay3 (%v) should be >= delay2 (%v)", delay3, delay2)
	}
}

func TestWithRetry_MaxDelayRespected(t *testing.T) {
	maxDelay := 20 * time.Millisecond
	cfg := RetryConfig{
		MaxRetries: 10,
		BaseDelay:  10 * time.Millisecond,
		MaxDelay:   maxDelay,
	}

	var timestamps []time.Time
	_, _ = withRetry(context.Background(), cfg, func() (string, error) {
		timestamps = append(timestamps, time.Now())
		if len(timestamps) < 5 {
			return "", &mockAPIError{code: "ServiceUnavailable", message: "retry"}
		}
		return "done", nil
	})

	// Check that no delay exceeds maxDelay (with some tolerance)
	for i := 1; i < len(timestamps); i++ {
		delay := timestamps[i].Sub(timestamps[i-1])
		// Allow 50% tolerance for timing variations
		if delay > maxDelay*3/2 {
			t.Errorf("delay %d (%v) exceeded max delay (%v)", i, delay, maxDelay)
		}
	}
}
