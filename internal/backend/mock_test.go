package backend

import (
	"context"
	"strings"
	"testing"
	"time"

	"s3lockbox/internal/types"
)

// ============================================================================
// ListMultipartUploads Tests
// ============================================================================

func TestMockS3Backend_ListMultipartUploads_Empty(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("test-bucket")

	uploads, keyMarker, uploadIDMarker, err := mock.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploads) != 0 {
		t.Errorf("expected 0 uploads, got %d", len(uploads))
	}
	if keyMarker != "" {
		t.Errorf("expected empty keyMarker, got %q", keyMarker)
	}
	if uploadIDMarker != "" {
		t.Errorf("expected empty uploadIDMarker, got %q", uploadIDMarker)
	}
}

func TestMockS3Backend_ListMultipartUploads_NonExistentBucket(t *testing.T) {
	mock := NewMockS3Backend()

	_, _, _, err := mock.ListMultipartUploads(context.Background(), "nonexistent", "", "", 100)
	if err == nil {
		t.Error("expected error for nonexistent bucket")
	}
}

func TestMockS3Backend_ListMultipartUploads_SingleUpload(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("test-bucket")

	// Create an upload
	uploadID, err := mock.CreateMultipartUpload(context.Background(), "test-bucket", "path/to/file.txt", "text/plain", nil)
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	uploads, _, _, err := mock.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploads) != 1 {
		t.Fatalf("expected 1 upload, got %d", len(uploads))
	}

	if uploads[0].Key != "path/to/file.txt" {
		t.Errorf("Key = %q, want %q", uploads[0].Key, "path/to/file.txt")
	}
	if uploads[0].UploadID != uploadID {
		t.Errorf("UploadID = %q, want %q", uploads[0].UploadID, uploadID)
	}
	if uploads[0].Initiated.IsZero() {
		t.Error("Initiated should not be zero")
	}
}

func TestMockS3Backend_ListMultipartUploads_MultipleUploads(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("test-bucket")

	// Create multiple uploads
	keys := []string{"a/file.txt", "b/file.txt", "c/file.txt"}
	for _, key := range keys {
		_, err := mock.CreateMultipartUpload(context.Background(), "test-bucket", key, "", nil)
		if err != nil {
			t.Fatalf("CreateMultipartUpload failed: %v", err)
		}
	}

	uploads, _, _, err := mock.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploads) != 3 {
		t.Fatalf("expected 3 uploads, got %d", len(uploads))
	}

	// Verify sorted by key
	for i := 0; i < len(uploads)-1; i++ {
		if uploads[i].Key > uploads[i+1].Key {
			t.Errorf("uploads not sorted: %q > %q", uploads[i].Key, uploads[i+1].Key)
		}
	}
}

func TestMockS3Backend_ListMultipartUploads_OnlyCurrentBucket(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("bucket-a")
	mock.CreateBucket("bucket-b")

	// Create uploads in different buckets
	_, _ = mock.CreateMultipartUpload(context.Background(), "bucket-a", "file-a.txt", "", nil)
	_, _ = mock.CreateMultipartUpload(context.Background(), "bucket-a", "file-a2.txt", "", nil)
	_, _ = mock.CreateMultipartUpload(context.Background(), "bucket-b", "file-b.txt", "", nil)

	// List only bucket-a
	uploadsA, _, _, err := mock.ListMultipartUploads(context.Background(), "bucket-a", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploadsA) != 2 {
		t.Errorf("expected 2 uploads in bucket-a, got %d", len(uploadsA))
	}

	// List only bucket-b
	uploadsB, _, _, err := mock.ListMultipartUploads(context.Background(), "bucket-b", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploadsB) != 1 {
		t.Errorf("expected 1 upload in bucket-b, got %d", len(uploadsB))
	}
}

func TestMockS3Backend_ListMultipartUploads_Pagination(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("test-bucket")

	// Create 5 uploads
	for i := 0; i < 5; i++ {
		_, _ = mock.CreateMultipartUpload(context.Background(), "test-bucket", string(rune('a'+i))+".txt", "", nil)
	}

	// Request with max 3
	uploads, nextKey, nextUploadID, err := mock.ListMultipartUploads(context.Background(), "test-bucket", "", "", 3)
	if err != nil {
		t.Fatalf("ListMultipartUploads failed: %v", err)
	}
	if len(uploads) != 3 {
		t.Errorf("expected 3 uploads in first page, got %d", len(uploads))
	}
	if nextKey == "" {
		t.Error("expected nextKey for pagination")
	}
	if nextUploadID == "" {
		t.Error("expected nextUploadID for pagination")
	}
}

func TestMockS3Backend_ListMultipartUploads_AbortRemovesUpload(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("test-bucket")

	// Create and then abort an upload
	uploadID, _ := mock.CreateMultipartUpload(context.Background(), "test-bucket", "file.txt", "", nil)
	_ = mock.AbortMultipartUpload(context.Background(), "test-bucket", "file.txt", uploadID)

	uploads, _, _, _ := mock.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if len(uploads) != 0 {
		t.Errorf("expected 0 uploads after abort, got %d", len(uploads))
	}
}

func TestMockS3Backend_ListMultipartUploads_CompleteRemovesUpload(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("test-bucket")

	// Create upload, upload a part, and complete
	uploadID, _ := mock.CreateMultipartUpload(context.Background(), "test-bucket", "file.txt", "", nil)

	// Upload a part (with actual data)
	etag, _ := mock.UploadPart(context.Background(), "test-bucket", "file.txt", uploadID, 1, strings.NewReader("test data"), 9)

	// Complete
	_ = mock.CompleteMultipartUpload(context.Background(), "test-bucket", "file.txt", uploadID, []types.CompletedPart{
		{PartNumber: 1, ETag: etag},
	})

	uploads, _, _, _ := mock.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if len(uploads) != 0 {
		t.Errorf("expected 0 uploads after complete, got %d", len(uploads))
	}
}

func TestMockS3Backend_ListMultipartUploads_InitiatedTime(t *testing.T) {
	mock := NewMockS3Backend()
	mock.CreateBucket("test-bucket")

	beforeCreate := time.Now()
	_, _ = mock.CreateMultipartUpload(context.Background(), "test-bucket", "file.txt", "", nil)
	afterCreate := time.Now()

	uploads, _, _, _ := mock.ListMultipartUploads(context.Background(), "test-bucket", "", "", 100)
	if len(uploads) != 1 {
		t.Fatalf("expected 1 upload, got %d", len(uploads))
	}

	initiated := uploads[0].Initiated
	if initiated.Before(beforeCreate) {
		t.Errorf("Initiated (%v) should be >= beforeCreate (%v)", initiated, beforeCreate)
	}
	if initiated.After(afterCreate) {
		t.Errorf("Initiated (%v) should be <= afterCreate (%v)", initiated, afterCreate)
	}
}
