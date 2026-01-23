package proxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/config"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"
)

// Integration test environment variables:
//
//	S3_TEST_ENDPOINT   - S3 endpoint URL (e.g., "https://s3.amazonaws.com")
//	S3_TEST_REGION     - AWS region (e.g., "us-east-1")
//	S3_TEST_ACCESS_KEY - AWS access key ID
//	S3_TEST_SECRET_KEY - AWS secret access key
//	S3_TEST_BUCKET     - Bucket name for testing (must exist)
//	S3_TEST_KEY        - Optional: 32-byte hex encryption key (64 hex chars)
//
// To run integration tests:
//
//	S3_TEST_ENDPOINT=https://s3.us-east-1.amazonaws.com \
//	S3_TEST_REGION=us-east-1 \
//	S3_TEST_ACCESS_KEY=your-access-key \
//	S3_TEST_SECRET_KEY=your-secret-key \
//	S3_TEST_BUCKET=your-test-bucket \
//	go test -v -run TestRange ./internal/proxy/
//
// Or for a local MinIO:
//
//	S3_TEST_ENDPOINT=http://localhost:9000 \
//	S3_TEST_REGION=us-east-1 \
//	S3_TEST_ACCESS_KEY=minioadmin \
//	S3_TEST_SECRET_KEY=minioadmin \
//	S3_TEST_BUCKET=test \
//	go test -v -run TestRange ./internal/proxy/

// testBackendConfig holds the resolved test configuration.
type testBackendConfig struct {
	useRealS3 bool
	endpoint  string
	region    string
	accessKey string
	secretKey string
	bucket    string
	encKey    []byte
}

// getTestConfig reads test configuration from environment variables.
// Returns nil if integration testing is not configured.
func getTestConfig() *testBackendConfig {
	endpoint := os.Getenv("S3_TEST_ENDPOINT")
	region := os.Getenv("S3_TEST_REGION")
	accessKey := os.Getenv("S3_TEST_ACCESS_KEY")
	secretKey := os.Getenv("S3_TEST_SECRET_KEY")
	bucket := os.Getenv("S3_TEST_BUCKET")

	// All required vars must be set to enable real S3 testing
	if endpoint == "" || region == "" || accessKey == "" || secretKey == "" || bucket == "" {
		return nil
	}

	// Generate or use provided encryption key
	encKey := make([]byte, 32)
	if hexKey := os.Getenv("S3_TEST_KEY"); hexKey != "" {
		if len(hexKey) != 64 {
			return nil // Invalid key length
		}
		for i := 0; i < 32; i++ {
			fmt.Sscanf(hexKey[i*2:i*2+2], "%02x", &encKey[i])
		}
	} else {
		// Use deterministic key for reproducible tests
		for i := range encKey {
			encKey[i] = byte(i)
		}
	}

	return &testBackendConfig{
		useRealS3: true,
		endpoint:  endpoint,
		region:    region,
		accessKey: accessKey,
		secretKey: secretKey,
		bucket:    bucket,
		encKey:    encKey,
	}
}

// testOpsSetup holds test infrastructure.
type testOpsSetup struct {
	Ops       *Operations
	Backend   backend.S3Backend
	Ctx       context.Context
	Bucket    string
	UseRealS3 bool

	// For cleanup of real S3 objects
	createdKeys []string
	t           *testing.T
}

// newTestOps creates Operations for testing, using real S3 if configured.
func newTestOps(t *testing.T) *testOpsSetup {
	t.Helper()

	cfg := getTestConfig()
	ctx := context.Background()

	if cfg != nil && cfg.useRealS3 {
		return newRealS3TestOps(t, ctx, cfg, 0, 0)
	}
	return newMockTestOps(t, ctx, 0, 0)
}

// newTestOpsWithChunkSize creates Operations with a custom chunk size.
// Use this to test scenarios where parts are smaller than the chunk size.
func newTestOpsWithChunkSize(t *testing.T, chunkSize int) *testOpsSetup {
	t.Helper()

	cfg := getTestConfig()
	ctx := context.Background()

	if cfg != nil && cfg.useRealS3 {
		return newRealS3TestOps(t, ctx, cfg, chunkSize, 0)
	}
	return newMockTestOps(t, ctx, chunkSize, 0)
}

// newTestOpsWithMinPartSize creates Operations with a custom minimum part size.
// Use this to test the minPartSize buffering logic with smaller thresholds.
// If minPartSize is 0, uses the default (5MB).
func newTestOpsWithMinPartSize(t *testing.T, minPartSize int) *testOpsSetup {
	t.Helper()

	cfg := getTestConfig()
	ctx := context.Background()

	if cfg != nil && cfg.useRealS3 {
		return newRealS3TestOps(t, ctx, cfg, 0, minPartSize)
	}
	return newMockTestOps(t, ctx, 0, minPartSize)
}

// newTestOpsWithStrictMock creates Operations with a strict mock backend that enforces
// minimum part size at the backend level (like real S3). The Operations layer minPartSize
// is set to 0 to disable buffering, so raw parts go directly to the mock backend.
// Use this to verify the buffering logic by testing that it prevents EntityTooSmall errors.
func newTestOpsWithStrictMock(t *testing.T, mockMinPartSize int) *testOpsSetup {
	t.Helper()

	cfg := getTestConfig()
	if cfg != nil && cfg.useRealS3 {
		t.Skip("Skipping strict mock test when running against real S3")
	}

	ctx := context.Background()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	pathCrypto, err := crypto.NewPathEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create path encryptor: %v", err)
	}

	contentCrypto, err := crypto.NewContentEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create content encryptor: %v", err)
	}

	metaCrypto, err := crypto.NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create metadata encryptor: %v", err)
	}

	// Create strict mock backend that enforces minimum part size
	mockBackend := backend.NewMockS3BackendWithMinPartSize(mockMinPartSize)
	mockBackend.CreateBucket("test")

	// Create Operations with default minPartSize (5MB) - the buffering should prevent
	// small parts from reaching the backend
	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)

	return &testOpsSetup{
		Ops:       ops,
		Backend:   mockBackend,
		Ctx:       ctx,
		Bucket:    "test",
		UseRealS3: false,
		t:         t,
	}
}

// newTestOpsWithStrictMockNoBuffering creates Operations with a strict mock backend
// and DISABLES the Operations-level buffering (minPartSize=0). This allows testing
// that the mock correctly rejects small parts when buffering is disabled.
func newTestOpsWithStrictMockNoBuffering(t *testing.T, mockMinPartSize int) *testOpsSetup {
	t.Helper()

	cfg := getTestConfig()
	if cfg != nil && cfg.useRealS3 {
		t.Skip("Skipping strict mock test when running against real S3")
	}

	ctx := context.Background()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	pathCrypto, err := crypto.NewPathEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create path encryptor: %v", err)
	}

	contentCrypto, err := crypto.NewContentEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create content encryptor: %v", err)
	}

	metaCrypto, err := crypto.NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create metadata encryptor: %v", err)
	}

	// Create strict mock backend that enforces minimum part size
	mockBackend := backend.NewMockS3BackendWithMinPartSize(mockMinPartSize)
	mockBackend.CreateBucket("test")

	// Create Operations with minPartSize=0 to DISABLE buffering
	// This allows small parts to reach the backend and trigger EntityTooSmall
	ops := NewOperationsWithMinPartSize(mockBackend, pathCrypto, contentCrypto, metaCrypto, 0)

	return &testOpsSetup{
		Ops:       ops,
		Backend:   mockBackend,
		Ctx:       ctx,
		Bucket:    "test",
		UseRealS3: false,
		t:         t,
	}
}

// newMockTestOps creates Operations using the mock backend.
// If chunkSize is 0, uses the default chunk size.
// If minPartSize is 0, uses the default (5MB).
func newMockTestOps(t *testing.T, ctx context.Context, chunkSize int, minPartSize int) *testOpsSetup {
	t.Helper()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	pathCrypto, err := crypto.NewPathEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create path encryptor: %v", err)
	}

	var contentCrypto crypto.ContentEncryptor
	if chunkSize > 0 {
		contentCrypto, err = crypto.NewContentEncryptorWithChunkSize(key, chunkSize)
	} else {
		contentCrypto, err = crypto.NewContentEncryptor(key)
	}
	if err != nil {
		t.Fatalf("failed to create content encryptor: %v", err)
	}

	metaCrypto, err := crypto.NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create metadata encryptor: %v", err)
	}

	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test")

	var ops *Operations
	if minPartSize > 0 {
		ops = NewOperationsWithMinPartSize(mockBackend, pathCrypto, contentCrypto, metaCrypto, minPartSize)
	} else {
		ops = NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)
	}

	return &testOpsSetup{
		Ops:       ops,
		Backend:   mockBackend,
		Ctx:       ctx,
		Bucket:    "test",
		UseRealS3: false,
		t:         t,
	}
}

// newRealS3TestOps creates Operations using a real S3 backend.
// If chunkSize is 0, uses the default chunk size.
// If minPartSize is 0, uses the default (5MB).
func newRealS3TestOps(t *testing.T, ctx context.Context, cfg *testBackendConfig, chunkSize int, minPartSize int) *testOpsSetup {
	t.Helper()

	t.Logf("Using real S3 backend: endpoint=%s bucket=%s", cfg.endpoint, cfg.bucket)
	if chunkSize > 0 {
		t.Logf("Using custom chunk size: %d bytes", chunkSize)
	}
	if minPartSize > 0 {
		t.Logf("Using custom min part size: %d bytes", minPartSize)
	}

	backendCfg := &config.BackendConfig{
		Endpoint:  cfg.endpoint,
		Region:    cfg.region,
		AccessKey: cfg.accessKey,
		SecretKey: cfg.secretKey,
		Bucket:    cfg.bucket,
	}

	s3Backend, err := backend.NewS3Backend(ctx, backendCfg)
	if err != nil {
		t.Fatalf("failed to create S3 backend: %v", err)
	}

	// Verify bucket is accessible
	if err := s3Backend.HeadBucket(ctx, cfg.bucket); err != nil {
		t.Fatalf("cannot access bucket %q: %v", cfg.bucket, err)
	}

	pathCrypto, err := crypto.NewPathEncryptor(cfg.encKey)
	if err != nil {
		t.Fatalf("failed to create path encryptor: %v", err)
	}

	var contentCrypto crypto.ContentEncryptor
	if chunkSize > 0 {
		contentCrypto, err = crypto.NewContentEncryptorWithChunkSize(cfg.encKey, chunkSize)
	} else {
		contentCrypto, err = crypto.NewContentEncryptor(cfg.encKey)
	}
	if err != nil {
		t.Fatalf("failed to create content encryptor: %v", err)
	}

	metaCrypto, err := crypto.NewMetadataEncryptor(cfg.encKey)
	if err != nil {
		t.Fatalf("failed to create metadata encryptor: %v", err)
	}

	var ops *Operations
	if minPartSize > 0 {
		ops = NewOperationsWithMinPartSize(s3Backend, pathCrypto, contentCrypto, metaCrypto, minPartSize)
	} else {
		ops = NewOperations(s3Backend, pathCrypto, contentCrypto, metaCrypto)
	}

	setup := &testOpsSetup{
		Ops:       ops,
		Backend:   s3Backend,
		Ctx:       ctx,
		Bucket:    cfg.bucket,
		UseRealS3: true,
		t:         t,
	}

	// Register cleanup
	t.Cleanup(func() {
		setup.cleanup()
	})

	return setup
}

// TrackKey records a key for cleanup when using real S3.
func (s *testOpsSetup) TrackKey(key string) {
	if s.UseRealS3 {
		s.createdKeys = append(s.createdKeys, key)
	}
}

// cleanup removes all created objects from real S3.
func (s *testOpsSetup) cleanup() {
	if !s.UseRealS3 || len(s.createdKeys) == 0 {
		return
	}

	s.t.Logf("Cleaning up %d objects from S3...", len(s.createdKeys))
	for _, key := range s.createdKeys {
		if err := s.Ops.DeleteObject(s.Ctx, s.Bucket, key); err != nil {
			s.t.Logf("Warning: failed to delete %q: %v", key, err)
		}
	}
}

// UniqueKey generates a unique key for testing to avoid collisions.
func (s *testOpsSetup) UniqueKey(base string) string {
	if !s.UseRealS3 {
		return base
	}
	// Add test name hash for uniqueness across parallel test runs
	h := sha256.Sum256([]byte(s.t.Name() + base))
	return fmt.Sprintf("test/%x/%s", h[:4], base)
}

// SkipIfRealS3 skips the test if running against real S3.
// Use this for tests that cannot work with real S3 (e.g., <5MB parts).
func (s *testOpsSetup) SkipIfRealS3(reason string) {
	if s.UseRealS3 {
		s.t.Skipf("Skipping on real S3: %s", reason)
	}
}

// =============================================================================
// Shared Test Utilities
// =============================================================================

// hashData computes SHA256 of data and returns hex string.
func hashData(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h)
}

// generateRandomData creates cryptographically random data.
func generateRandomData(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("failed to generate random data: %v", err)
	}
	return data
}

// recoverTest should be deferred at the start of tests to catch panics and mark them as failures.
func recoverTest(t *testing.T) {
	t.Helper()
	if r := recover(); r != nil {
		t.Fatalf("test panicked: %v", r)
	}
}

// findFirstMismatch locates and reports the first byte difference for debugging.
func findFirstMismatch(t *testing.T, expected, actual []byte) {
	t.Helper()
	minLen := len(expected)
	if len(actual) < minLen {
		minLen = len(actual)
	}

	for i := 0; i < minLen; i++ {
		if expected[i] != actual[i] {
			chunk := i / types.ChunkSize
			offset := i % types.ChunkSize
			t.Errorf("first mismatch at byte %d (chunk %d, offset %d): got 0x%02x, want 0x%02x",
				i, chunk, offset, actual[i], expected[i])

			// Show context
			start := i - 5
			if start < 0 {
				start = 0
			}
			end := i + 5
			if end > minLen {
				end = minLen
			}
			t.Errorf("  context expected: %x", expected[start:end])
			t.Errorf("  context actual:   %x", actual[start:end])
			return
		}
	}

	if len(expected) != len(actual) {
		t.Errorf("lengths differ: expected %d, actual %d", len(expected), len(actual))
	}
}

// newTestOpsWithTTL creates Operations with TTL-based cleanup for testing.
// Uses short TTL and cleanup interval for fast testing.
func newTestOpsWithTTL(t *testing.T, ttl, cleanupInterval time.Duration) *testOpsSetup {
	t.Helper()

	cfg := getTestConfig()
	if cfg != nil && cfg.useRealS3 {
		t.Skip("Skipping TTL test when running against real S3")
	}

	ctx := context.Background()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	pathCrypto, err := crypto.NewPathEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create path encryptor: %v", err)
	}

	contentCrypto, err := crypto.NewContentEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create content encryptor: %v", err)
	}

	metaCrypto, err := crypto.NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create metadata encryptor: %v", err)
	}

	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test")

	ops := NewOperationsWithTTL(mockBackend, pathCrypto, contentCrypto, metaCrypto,
		100, // small minPartSize for testing
		ttl,
		cleanupInterval,
	)

	// Ensure cleanup goroutine is stopped when test ends
	t.Cleanup(func() {
		ops.Stop()
	})

	return &testOpsSetup{
		Ops:       ops,
		Backend:   mockBackend,
		Ctx:       ctx,
		Bucket:    "test",
		UseRealS3: false,
		t:         t,
	}
}
