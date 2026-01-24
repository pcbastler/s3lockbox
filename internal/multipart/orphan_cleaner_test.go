package multipart

import (
	"context"
	"testing"
	"time"

	"s3lockbox/internal/backend"
)

// mockMetrics records metrics for testing.
type mockMetrics struct {
	cleanupSuccess int
	cleanupFailed  int
	scanned        int
	durations      []time.Duration
	timestamps     int
}

func (m *mockMetrics) RecordOrphanCleanup(bucket string, success bool) {
	if success {
		m.cleanupSuccess++
	} else {
		m.cleanupFailed++
	}
}

func (m *mockMetrics) RecordOrphanScanned(bucket string, count int) {
	m.scanned += count
}

func (m *mockMetrics) RecordOrphanCleanupDuration(bucket string, duration time.Duration) {
	m.durations = append(m.durations, duration)
}

func (m *mockMetrics) RecordOrphanCleanupTimestamp() {
	m.timestamps++
}

func TestOrphanCleaner_CleansOldUploads(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test-bucket")

	// Create an upload directly on the backend (simulating orphan)
	_, err := mockBackend.CreateMultipartUpload(context.Background(), "test-bucket", "orphan/file.txt", "", nil)
	if err != nil {
		t.Fatalf("failed to create upload: %v", err)
	}

	metrics := &mockMetrics{}
	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		AgeThreshold: 0, // Clean everything
		Buckets:      []string{"test-bucket"},
	}, metrics)

	err = cleaner.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}

	// Verify upload was aborted
	uploads, _, _, err := mockBackend.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploads) != 0 {
		t.Errorf("expected 0 uploads after cleanup, got %d", len(uploads))
	}

	// Verify metrics
	if metrics.cleanupSuccess != 1 {
		t.Errorf("expected 1 cleanup success, got %d", metrics.cleanupSuccess)
	}
	if metrics.scanned != 1 {
		t.Errorf("expected 1 scanned, got %d", metrics.scanned)
	}
	if metrics.timestamps != 1 {
		t.Errorf("expected 1 timestamp, got %d", metrics.timestamps)
	}
}

func TestOrphanCleaner_PreservesNewUploads(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test-bucket")

	// Create an upload (it will have current time as initiated)
	_, err := mockBackend.CreateMultipartUpload(context.Background(), "test-bucket", "new/file.txt", "", nil)
	if err != nil {
		t.Fatalf("failed to create upload: %v", err)
	}

	metrics := &mockMetrics{}
	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		AgeThreshold: 24 * time.Hour, // Only clean uploads older than 24h
		Buckets:      []string{"test-bucket"},
	}, metrics)

	err = cleaner.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}

	// Verify upload was NOT aborted (it's too new)
	uploads, _, _, err := mockBackend.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploads) != 1 {
		t.Errorf("expected 1 upload (preserved), got %d", len(uploads))
	}

	// Verify metrics - scanned but not cleaned
	if metrics.cleanupSuccess != 0 {
		t.Errorf("expected 0 cleanup success, got %d", metrics.cleanupSuccess)
	}
	if metrics.scanned != 1 {
		t.Errorf("expected 1 scanned, got %d", metrics.scanned)
	}
}

func TestOrphanCleaner_Disabled(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test-bucket")

	// Create an upload
	_, err := mockBackend.CreateMultipartUpload(context.Background(), "test-bucket", "file.txt", "", nil)
	if err != nil {
		t.Fatalf("failed to create upload: %v", err)
	}

	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled: false,
	}, nil)

	// Should be a no-op
	err = cleaner.RunOnce(context.Background())
	if err != nil {
		t.Errorf("expected no error when disabled, got: %v", err)
	}

	// Verify upload was NOT touched
	uploads, _, _, _ := mockBackend.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if len(uploads) != 1 {
		t.Errorf("expected 1 upload (untouched), got %d", len(uploads))
	}
}

func TestOrphanCleaner_MultipleBuckets(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("bucket-a")
	mockBackend.CreateBucket("bucket-b")

	// Create uploads in both buckets
	_, _ = mockBackend.CreateMultipartUpload(context.Background(), "bucket-a", "file1.txt", "", nil)
	_, _ = mockBackend.CreateMultipartUpload(context.Background(), "bucket-a", "file2.txt", "", nil)
	_, _ = mockBackend.CreateMultipartUpload(context.Background(), "bucket-b", "file3.txt", "", nil)

	metrics := &mockMetrics{}
	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		AgeThreshold: 0,
		Buckets:      []string{"bucket-a", "bucket-b"},
	}, metrics)

	err := cleaner.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}

	// Verify all uploads were aborted
	uploadsA, _, _, _ := mockBackend.ListMultipartUploads(context.Background(), "bucket-a", "", "", 100)
	uploadsB, _, _, _ := mockBackend.ListMultipartUploads(context.Background(), "bucket-b", "", "", 100)

	if len(uploadsA) != 0 || len(uploadsB) != 0 {
		t.Errorf("expected 0 uploads in both buckets, got %d and %d", len(uploadsA), len(uploadsB))
	}

	if metrics.cleanupSuccess != 3 {
		t.Errorf("expected 3 cleanup successes, got %d", metrics.cleanupSuccess)
	}
}

func TestOrphanCleaner_AutoDetectBuckets(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("auto-bucket")

	// Create an upload
	_, _ = mockBackend.CreateMultipartUpload(context.Background(), "auto-bucket", "file.txt", "", nil)

	metrics := &mockMetrics{}
	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		AgeThreshold: 0,
		Buckets:      []string{}, // Empty = auto-detect
	}, metrics)

	err := cleaner.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}

	// Verify upload was aborted
	uploads, _, _, _ := mockBackend.ListMultipartUploads(context.Background(), "auto-bucket", "", "", 100)
	if len(uploads) != 0 {
		t.Errorf("expected 0 uploads, got %d", len(uploads))
	}
}

func TestOrphanCleaner_ContextCancellation(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test-bucket")

	// Create several uploads
	for i := 0; i < 10; i++ {
		_, _ = mockBackend.CreateMultipartUpload(context.Background(), "test-bucket", "file"+string(rune('0'+i))+".txt", "", nil)
	}

	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		AgeThreshold: 0,
		AbortDelay:   100 * time.Millisecond, // Add delay to make cancellation effective
		Buckets:      []string{"test-bucket"},
	}, nil)

	// Cancel context immediately
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := cleaner.RunOnce(ctx)
	if err != context.Canceled {
		t.Errorf("expected context.Canceled error, got: %v", err)
	}
}

func TestOrphanCleaner_NilMetrics(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test-bucket")

	_, _ = mockBackend.CreateMultipartUpload(context.Background(), "test-bucket", "file.txt", "", nil)

	// Should not panic with nil metrics
	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		AgeThreshold: 0,
		Buckets:      []string{"test-bucket"},
	}, nil)

	err := cleaner.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}
}

func TestOrphanCleaner_StartStop(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()

	cleaner := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		ScanInterval: 100 * time.Millisecond,
	}, nil)

	// Start should not block
	cleaner.Start()

	// Let it run briefly
	time.Sleep(50 * time.Millisecond)

	// Stop should not block
	cleaner.Stop()

	// Double stop should be safe
	cleaner.Stop()
}

func TestOrphanCleaner_StartNotEnabledOrNoInterval(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()

	// Disabled cleaner
	cleaner1 := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      false,
		ScanInterval: 100 * time.Millisecond,
	}, nil)
	cleaner1.Start() // Should be no-op
	cleaner1.Stop()  // Should be safe

	// Zero interval cleaner
	cleaner2 := NewOrphanCleaner(mockBackend, OrphanCleanerConfig{
		Enabled:      true,
		ScanInterval: 0, // Startup only
	}, nil)
	cleaner2.Start() // Should be no-op
	cleaner2.Stop()  // Should be safe
}
