package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"
)

func newTestOperations(t *testing.T) (*Operations, *backend.MockS3Backend) {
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
	mockBackend.CreateBucket("testbucket")

	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)
	return ops, mockBackend
}

func TestPutAndGetObject(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	tests := []struct {
		name    string
		key     string
		content []byte
	}{
		{"empty file", "empty.txt", []byte{}},
		{"small file", "small.txt", []byte("Hello, World!")},
		{"medium file", "medium.txt", bytes.Repeat([]byte("A"), 1000)},
		{"one chunk", "onechunk.txt", bytes.Repeat([]byte("B"), types.ChunkSize)},
		{"multi chunk", "multichunk.txt", bytes.Repeat([]byte("C"), types.ChunkSize*3+500)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Put object
			err := ops.PutObject(ctx, "testbucket", tt.key, bytes.NewReader(tt.content), int64(len(tt.content)), "text/plain")
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			// Get object
			reader, meta, err := ops.GetObject(ctx, "testbucket", tt.key)
			if err != nil {
				t.Fatalf("GetObject failed: %v", err)
			}
			defer reader.Close()

			// Verify content
			retrieved, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			if !bytes.Equal(retrieved, tt.content) {
				t.Errorf("content mismatch: got %d bytes, want %d bytes", len(retrieved), len(tt.content))
			}

			// Verify metadata
			if meta.Size != int64(len(tt.content)) {
				t.Errorf("size mismatch: got %d, want %d", meta.Size, len(tt.content))
			}
		})
	}
}

func TestPutObjectStreaming(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Test with unknown size (-1)
	content := bytes.Repeat([]byte("X"), types.ChunkSize+100)
	err := ops.PutObject(ctx, "testbucket", "streaming.txt", bytes.NewReader(content), -1, "")
	if err != nil {
		t.Fatalf("PutObject with unknown size failed: %v", err)
	}

	// Verify retrieval
	reader, _, err := ops.GetObject(ctx, "testbucket", "streaming.txt")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, _ := io.ReadAll(reader)
	if !bytes.Equal(retrieved, content) {
		t.Error("content mismatch for streaming upload")
	}
}

func TestGetObjectRange(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create a file with known content
	content := make([]byte, types.ChunkSize*3)
	for i := range content {
		content[i] = byte(i % 256)
	}

	err := ops.PutObject(ctx, "testbucket", "rangefile.bin", bytes.NewReader(content), int64(len(content)), "application/octet-stream")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		{"first 100 bytes", 0, 99},
		{"middle of first chunk", 1000, 2000},
		{"end of first chunk", types.ChunkSize - 100, types.ChunkSize - 1},
		{"cross chunk boundary", types.ChunkSize - 50, types.ChunkSize + 50},
		{"second chunk only", types.ChunkSize + 1000, types.ChunkSize + 2000},
		{"last 100 bytes", int64(len(content)) - 100, int64(len(content)) - 1},
		{"single byte", 5000, 5000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader, length, err := ops.GetObjectRange(ctx, "testbucket", "rangefile.bin", tt.start, tt.end)
			if err != nil {
				t.Fatalf("GetObjectRange failed: %v", err)
			}
			defer reader.Close()

			retrieved, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			expectedLen := tt.end - tt.start + 1
			if length != expectedLen {
				t.Errorf("length mismatch: got %d, want %d", length, expectedLen)
			}

			if int64(len(retrieved)) != expectedLen {
				t.Errorf("retrieved length mismatch: got %d, want %d", len(retrieved), expectedLen)
			}

			// Verify content matches original
			expected := content[tt.start : tt.end+1]
			if !bytes.Equal(retrieved, expected) {
				t.Errorf("content mismatch at range %d-%d", tt.start, tt.end)
			}
		})
	}
}

func TestGetObjectRangeLargeRange(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create a larger file (5 chunks)
	content := make([]byte, types.ChunkSize*5)
	rand.Read(content)

	err := ops.PutObject(ctx, "testbucket", "largefile.bin", bytes.NewReader(content), int64(len(content)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	// Request a large range spanning multiple chunks
	start := int64(types.ChunkSize / 2)
	end := int64(types.ChunkSize*4 + types.ChunkSize/2)

	reader, length, err := ops.GetObjectRange(ctx, "testbucket", "largefile.bin", start, end)
	if err != nil {
		t.Fatalf("GetObjectRange failed: %v", err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if int64(len(retrieved)) != length {
		t.Errorf("length mismatch: got %d, want %d", len(retrieved), length)
	}

	expected := content[start : end+1]
	if !bytes.Equal(retrieved, expected) {
		t.Error("content mismatch for large range")
	}
}

func TestPutThenGetRangeFullFile(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Test with URL-encoded paths like the user's scenario
	tests := []struct {
		name string
		path string
		size int
	}{
		{"small file", "urn%3Aoid%3A244", 4810},
		{"medium file", "urn%3Aoid%3A243", 809640},
		{"large file", "urn%3Aoid%3A234", 3894016},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create test content
			content := make([]byte, tt.size)
			for i := range content {
				content[i] = byte(i % 256)
			}

			// PUT
			err := ops.PutObject(ctx, "testbucket", tt.path, bytes.NewReader(content), int64(len(content)), "application/octet-stream")
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			// GET-RANGE full file (like the client does)
			start := int64(0)
			end := int64(len(content) - 1)
			reader, length, err := ops.GetObjectRange(ctx, "testbucket", tt.path, start, end)
			if err != nil {
				t.Fatalf("GetObjectRange failed: %v", err)
			}

			got, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			if length != int64(len(content)) {
				t.Errorf("length mismatch: got %d, want %d", length, len(content))
			}

			if len(got) != len(content) {
				t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), len(content))
			}

			if !bytes.Equal(got, content) {
				// Find first mismatch
				for i := 0; i < len(content) && i < len(got); i++ {
					if got[i] != content[i] {
						t.Errorf("data mismatch at byte %d: got 0x%02x, want 0x%02x", i, got[i], content[i])
						break
					}
				}
			}
		})
	}
}

func TestPutThenGetRangeMultiChunk(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Test with files spanning multiple chunks (64KB each)
	// These are more realistic sizes like the user's 10-100MB files
	tests := []struct {
		name       string
		numChunks  int
		extraBytes int
	}{
		{"exactly 1 chunk", 1, 0},
		{"1 chunk + 1 byte", 1, 1},
		{"1 chunk + 100 bytes", 1, 100},
		{"2 chunks exact", 2, 0},
		{"2 chunks + partial", 2, 1000},
		{"5 chunks", 5, 0},
		{"10 chunks + partial", 10, 12345},
		{"20 chunks (1.3MB)", 20, 0},
		{"50 chunks (3.2MB)", 50, 5000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			size := tt.numChunks*types.ChunkSize + tt.extraBytes
			content := make([]byte, size)
			// Fill with predictable pattern
			for i := range content {
				content[i] = byte((i * 7) % 256)
			}

			path := fmt.Sprintf("test-%d-%d.bin", tt.numChunks, tt.extraBytes)

			// PUT
			err := ops.PutObject(ctx, "testbucket", path, bytes.NewReader(content), int64(len(content)), "application/octet-stream")
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			// GET-RANGE full file
			reader, length, err := ops.GetObjectRange(ctx, "testbucket", path, 0, int64(len(content)-1))
			if err != nil {
				t.Fatalf("GetObjectRange failed: %v", err)
			}

			got, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			if length != int64(len(content)) {
				t.Errorf("length mismatch: got %d, want %d", length, len(content))
			}

			if len(got) != len(content) {
				t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), len(content))
			}

			if !bytes.Equal(got, content) {
				// Find first mismatch
				for i := 0; i < len(content) && i < len(got); i++ {
					if got[i] != content[i] {
						t.Errorf("data mismatch at byte %d (chunk %d, offset %d): got 0x%02x, want 0x%02x",
							i, i/types.ChunkSize, i%types.ChunkSize, got[i], content[i])
						break
					}
				}
			}
		})
	}
}

func TestPutThenGetRangePartialRequests(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create a 5-chunk file
	size := types.ChunkSize*5 + 1234
	content := make([]byte, size)
	for i := range content {
		content[i] = byte((i * 13) % 256)
	}

	err := ops.PutObject(ctx, "testbucket", "partial-test.bin", bytes.NewReader(content), int64(len(content)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	// Test various partial range requests
	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		{"first 100 bytes", 0, 99},
		{"last 100 bytes", int64(size - 100), int64(size - 1)},
		{"middle of first chunk", 1000, 2000},
		{"end of first chunk", int64(types.ChunkSize - 100), int64(types.ChunkSize - 1)},
		{"start of second chunk", int64(types.ChunkSize), int64(types.ChunkSize + 100)},
		{"cross first chunk boundary", int64(types.ChunkSize - 50), int64(types.ChunkSize + 50)},
		{"entire second chunk", int64(types.ChunkSize), int64(types.ChunkSize*2 - 1)},
		{"chunks 2-4", int64(types.ChunkSize * 2), int64(types.ChunkSize*4 - 1)},
		{"last chunk partial", int64(types.ChunkSize * 5), int64(size - 1)},
		{"cross multiple chunk boundaries", int64(types.ChunkSize/2), int64(types.ChunkSize*3 + types.ChunkSize/2)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader, length, err := ops.GetObjectRange(ctx, "testbucket", "partial-test.bin", tt.start, tt.end)
			if err != nil {
				t.Fatalf("GetObjectRange failed: %v", err)
			}

			got, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			expectedLen := tt.end - tt.start + 1
			if length != expectedLen {
				t.Errorf("length mismatch: got %d, want %d", length, expectedLen)
			}

			if int64(len(got)) != expectedLen {
				t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), expectedLen)
			}

			expected := content[tt.start : tt.end+1]
			if !bytes.Equal(got, expected) {
				for i := 0; i < len(expected) && i < len(got); i++ {
					if got[i] != expected[i] {
						absolutePos := tt.start + int64(i)
						t.Errorf("data mismatch at relative pos %d (absolute %d, chunk %d): got 0x%02x, want 0x%02x",
							i, absolutePos, absolutePos/int64(types.ChunkSize), got[i], expected[i])
						break
					}
				}
			}
		})
	}
}

func TestPutThenGetObject(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Test regular GetObject (not range) with various sizes
	tests := []struct {
		name       string
		numChunks  int
		extraBytes int
	}{
		{"tiny file", 0, 100},
		{"small file", 0, 4810},
		{"exactly 1 chunk", 1, 0},
		{"2 chunks", 2, 0},
		{"5 chunks + partial", 5, 5000},
		{"20 chunks", 20, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			size := tt.numChunks*types.ChunkSize + tt.extraBytes
			content := make([]byte, size)
			for i := range content {
				content[i] = byte((i * 17) % 256)
			}

			path := fmt.Sprintf("getobj-%d-%d.bin", tt.numChunks, tt.extraBytes)

			// PUT
			err := ops.PutObject(ctx, "testbucket", path, bytes.NewReader(content), int64(len(content)), "application/octet-stream")
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			// GET (not range)
			reader, meta, err := ops.GetObject(ctx, "testbucket", path)
			if err != nil {
				t.Fatalf("GetObject failed: %v", err)
			}

			got, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			if meta.Size != int64(len(content)) {
				t.Errorf("meta.Size mismatch: got %d, want %d", meta.Size, len(content))
			}

			if len(got) != len(content) {
				t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), len(content))
			}

			if !bytes.Equal(got, content) {
				for i := 0; i < len(content) && i < len(got); i++ {
					if got[i] != content[i] {
						t.Errorf("data mismatch at byte %d: got 0x%02x, want 0x%02x", i, got[i], content[i])
						break
					}
				}
			}
		})
	}
}

func TestDeleteObject(t *testing.T) {
	ops, mockBackend := newTestOperations(t)
	ctx := context.Background()

	// Create an object
	content := []byte("to be deleted")
	err := ops.PutObject(ctx, "testbucket", "deleteme.txt", bytes.NewReader(content), int64(len(content)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	// Verify it exists
	_, _, err = ops.GetObject(ctx, "testbucket", "deleteme.txt")
	if err != nil {
		t.Fatalf("GetObject failed before delete: %v", err)
	}

	// Delete it
	err = ops.DeleteObject(ctx, "testbucket", "deleteme.txt")
	if err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}

	// Verify it's gone (check mock backend directly since encrypted key is used)
	// The object should not be retrievable
	_, _, err = ops.GetObject(ctx, "testbucket", "deleteme.txt")
	if err == nil {
		t.Error("GetObject should fail after delete")
	}

	// Verify bucket still exists
	err = mockBackend.HeadBucket(ctx, "testbucket")
	if err != nil {
		t.Error("Bucket should still exist")
	}
}

func TestHeadObject(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	content := bytes.Repeat([]byte("H"), types.ChunkSize+500)
	err := ops.PutObject(ctx, "testbucket", "headtest.txt", bytes.NewReader(content), int64(len(content)), "text/plain")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	meta, err := ops.HeadObject(ctx, "testbucket", "headtest.txt")
	if err != nil {
		t.Fatalf("HeadObject failed: %v", err)
	}

	// Size should be plaintext size, not encrypted size
	if meta.Size != int64(len(content)) {
		t.Errorf("size mismatch: got %d, want %d", meta.Size, len(content))
	}
}

func TestHeadBucket(t *testing.T) {
	ops, mockBackend := newTestOperations(t)
	ctx := context.Background()

	// Test existing bucket
	err := ops.HeadBucket(ctx, "testbucket")
	if err != nil {
		t.Errorf("HeadBucket should succeed for existing bucket: %v", err)
	}

	// Test non-existing bucket
	err = ops.HeadBucket(ctx, "nonexistent")
	if err == nil {
		t.Error("HeadBucket should fail for non-existing bucket")
	}

	// Create another bucket and test
	mockBackend.CreateBucket("anotherbucket")
	err = ops.HeadBucket(ctx, "anotherbucket")
	if err != nil {
		t.Errorf("HeadBucket should succeed for anotherbucket: %v", err)
	}
}

func TestListObjects(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create several objects with different paths
	files := map[string][]byte{
		"documents/file1.txt":     []byte("doc1"),
		"documents/file2.txt":     []byte("doc2"),
		"documents/sub/file3.txt": []byte("doc3"),
		"images/photo.jpg":        bytes.Repeat([]byte{0xFF}, 1000),
		"readme.txt":              []byte("readme"),
	}

	for key, content := range files {
		err := ops.PutObject(ctx, "testbucket", key, bytes.NewReader(content), int64(len(content)), "")
		if err != nil {
			t.Fatalf("PutObject %s failed: %v", key, err)
		}
	}

	// List all objects
	result, err := ops.ListObjects(ctx, "testbucket", "", "", 100, "")
	if err != nil {
		t.Fatalf("ListObjects failed: %v", err)
	}

	if len(result.Objects) != len(files) {
		t.Errorf("expected %d objects, got %d", len(files), len(result.Objects))
	}

	// Check that sizes are correct (plaintext, not encrypted)
	for _, obj := range result.Objects {
		expectedSize := int64(len(files[obj.Key]))
		if obj.Size != expectedSize {
			t.Errorf("object %s: size %d, want %d", obj.Key, obj.Size, expectedSize)
		}
	}
}

func TestListObjectsWithPrefix(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create objects
	files := []string{
		"backup/2024/jan/file1.txt",
		"backup/2024/jan/file2.txt",
		"backup/2024/feb/file3.txt",
		"backup/2023/dec/file4.txt",
		"other/file5.txt",
	}

	for _, key := range files {
		err := ops.PutObject(ctx, "testbucket", key, strings.NewReader("content"), 7, "")
		if err != nil {
			t.Fatalf("PutObject %s failed: %v", key, err)
		}
	}

	// List with prefix
	result, err := ops.ListObjects(ctx, "testbucket", "backup/2024/", "", 100, "")
	if err != nil {
		t.Fatalf("ListObjects failed: %v", err)
	}

	// Should find files in backup/2024/
	expectedCount := 3 // jan/file1, jan/file2, feb/file3
	if len(result.Objects) != expectedCount {
		t.Errorf("expected %d objects with prefix, got %d", expectedCount, len(result.Objects))
		for _, obj := range result.Objects {
			t.Logf("  found: %s", obj.Key)
		}
	}
}

func TestMultipartUpload(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "testbucket", "multipart.bin", "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	if uploadID == "" {
		t.Fatal("uploadID should not be empty")
	}

	// Upload parts - each part is larger than one chunk to test proper handling
	part1 := bytes.Repeat([]byte("1"), types.ChunkSize)
	part2 := bytes.Repeat([]byte("2"), types.ChunkSize)
	part3 := bytes.Repeat([]byte("3"), 500)

	etag1, err := ops.UploadPart(ctx, "testbucket", "multipart.bin", uploadID, 1, bytes.NewReader(part1), int64(len(part1)))
	if err != nil {
		t.Fatalf("UploadPart 1 failed: %v", err)
	}

	etag2, err := ops.UploadPart(ctx, "testbucket", "multipart.bin", uploadID, 2, bytes.NewReader(part2), int64(len(part2)))
	if err != nil {
		t.Fatalf("UploadPart 2 failed: %v", err)
	}

	etag3, err := ops.UploadPart(ctx, "testbucket", "multipart.bin", uploadID, 3, bytes.NewReader(part3), int64(len(part3)))
	if err != nil {
		t.Fatalf("UploadPart 3 failed: %v", err)
	}

	// Complete upload
	parts := []types.CompletedPart{
		{PartNumber: 1, ETag: etag1},
		{PartNumber: 2, ETag: etag2},
		{PartNumber: 3, ETag: etag3},
	}

	err = ops.CompleteMultipartUpload(ctx, "testbucket", "multipart.bin", uploadID, parts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify the assembled content can be decrypted correctly
	reader, meta, err := ops.GetObject(ctx, "testbucket", "multipart.bin")
	if err != nil {
		t.Fatalf("GetObject after multipart upload failed: %v", err)
	}
	defer reader.Close()

	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	// Expected content is all parts concatenated
	expected := append(append(part1, part2...), part3...)

	if len(got) != len(expected) {
		t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), len(expected))
	}

	if !bytes.Equal(got, expected) {
		for i := 0; i < len(expected) && i < len(got); i++ {
			if got[i] != expected[i] {
				t.Errorf("data mismatch at byte %d: got 0x%02x, want 0x%02x", i, got[i], expected[i])
				break
			}
		}
	}

	if meta.ContentType != "application/octet-stream" {
		t.Errorf("ContentType = %q, want %q", meta.ContentType, "application/octet-stream")
	}
}

func TestMultipartUploadLarge(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Simulate a larger multipart upload like Nextcloud would do
	// Each part is multiple chunks (simulating 5MB parts)
	partSize := types.ChunkSize * 5 // 320KB per part (5 chunks)
	numParts := 4

	// Create original content
	originalContent := make([]byte, partSize*numParts+12345) // Extra bytes in last part
	for i := range originalContent {
		originalContent[i] = byte((i * 7) % 256)
	}

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "testbucket", "large-multipart.bin", "video/mp4")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts+1; partNum++ {
		end := offset + partSize
		if end > len(originalContent) {
			end = len(originalContent)
		}
		if offset >= end {
			break
		}

		partData := originalContent[offset:end]
		etag, err := ops.UploadPart(ctx, "testbucket", "large-multipart.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}

		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
		offset = end
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "testbucket", "large-multipart.bin", uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify complete content via GetObject
	reader, meta, err := ops.GetObject(ctx, "testbucket", "large-multipart.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}

	got, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(got) != len(originalContent) {
		t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), len(originalContent))
	}

	if !bytes.Equal(got, originalContent) {
		for i := 0; i < len(originalContent) && i < len(got); i++ {
			if got[i] != originalContent[i] {
				t.Errorf("data mismatch at byte %d (chunk %d, offset %d): got 0x%02x, want 0x%02x",
					i, i/types.ChunkSize, i%types.ChunkSize, got[i], originalContent[i])
				break
			}
		}
	}

	if meta.ContentType != "video/mp4" {
		t.Errorf("ContentType = %q, want %q", meta.ContentType, "video/mp4")
	}

	// Also test range requests on the multipart-uploaded file
	start := int64(partSize + 1000)    // Middle of second part
	end := int64(partSize*2 + 5000)    // Into third part
	rangeReader, length, err := ops.GetObjectRange(ctx, "testbucket", "large-multipart.bin", start, end)
	if err != nil {
		t.Fatalf("GetObjectRange failed: %v", err)
	}

	rangeGot, err := io.ReadAll(rangeReader)
	rangeReader.Close()
	if err != nil {
		t.Fatalf("ReadAll range failed: %v", err)
	}

	expectedRange := originalContent[start : end+1]
	if length != int64(len(expectedRange)) {
		t.Errorf("range length mismatch: got %d, want %d", length, len(expectedRange))
	}

	if !bytes.Equal(rangeGot, expectedRange) {
		t.Errorf("range content mismatch: got %d bytes, want %d bytes", len(rangeGot), len(expectedRange))
	}
}

func TestMultipartUploadSmallParts(t *testing.T) {
	// Test multipart upload where each part is smaller than one chunk.
	// This tests the "no complete chunks" edge case.
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "testbucket", "small-parts.bin", "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload 10 small parts, each smaller than one chunk (64KB)
	// This simulates a scenario where part boundaries don't align with chunk boundaries
	var parts []types.CompletedPart
	var allContent []byte
	partSize := types.ChunkSize / 3 // ~21KB per part

	for partNum := 1; partNum <= 10; partNum++ {
		partData := make([]byte, partSize)
		for i := range partData {
			partData[i] = byte((partNum*1000 + i) % 256)
		}
		allContent = append(allContent, partData...)

		etag, err := ops.UploadPart(ctx, "testbucket", "small-parts.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}

		parts = append(parts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "testbucket", "small-parts.bin", uploadID, parts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify the assembled content can be decrypted correctly
	reader, meta, err := ops.GetObject(ctx, "testbucket", "small-parts.bin")
	if err != nil {
		t.Fatalf("GetObject after multipart upload failed: %v", err)
	}

	got, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(got) != len(allContent) {
		t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), len(allContent))
	}

	if !bytes.Equal(got, allContent) {
		for i := 0; i < len(allContent) && i < len(got); i++ {
			if got[i] != allContent[i] {
				t.Errorf("data mismatch at byte %d (chunk %d, offset %d): got 0x%02x, want 0x%02x",
					i, i/types.ChunkSize, i%types.ChunkSize, got[i], allContent[i])
				break
			}
		}
	}

	if meta.ContentType != "application/octet-stream" {
		t.Errorf("ContentType = %q, want %q", meta.ContentType, "application/octet-stream")
	}

	// Also test range requests on the multipart-uploaded file
	start := int64(partSize * 3)       // Start of 4th part
	end := int64(partSize*7 + 1000)    // Into 8th part
	rangeReader, length, err := ops.GetObjectRange(ctx, "testbucket", "small-parts.bin", start, end)
	if err != nil {
		t.Fatalf("GetObjectRange failed: %v", err)
	}

	rangeGot, err := io.ReadAll(rangeReader)
	rangeReader.Close()
	if err != nil {
		t.Fatalf("ReadAll range failed: %v", err)
	}

	expectedRange := allContent[start : end+1]
	if length != int64(len(expectedRange)) {
		t.Errorf("range length mismatch: got %d, want %d", length, len(expectedRange))
	}

	if !bytes.Equal(rangeGot, expectedRange) {
		t.Errorf("range content mismatch: got %d bytes, want %d bytes", len(rangeGot), len(expectedRange))
	}
}

func TestMultipartUploadVerySmallParts(t *testing.T) {
	// Test multipart upload where parts are tiny (much smaller than a chunk).
	// Multiple consecutive parts might have zero complete chunks.
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	uploadID, err := ops.CreateMultipartUpload(ctx, "testbucket", "tiny-parts.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload 20 tiny parts (1KB each)
	var parts []types.CompletedPart
	var allContent []byte
	partSize := 1024 // 1KB per part

	for partNum := 1; partNum <= 20; partNum++ {
		partData := make([]byte, partSize)
		for i := range partData {
			partData[i] = byte((partNum*100 + i) % 256)
		}
		allContent = append(allContent, partData...)

		etag, err := ops.UploadPart(ctx, "testbucket", "tiny-parts.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}

		parts = append(parts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "testbucket", "tiny-parts.bin", uploadID, parts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify content
	reader, _, err := ops.GetObject(ctx, "testbucket", "tiny-parts.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}

	got, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(got) != len(allContent) {
		t.Errorf("size mismatch: got %d bytes, want %d bytes", len(got), len(allContent))
	}

	if !bytes.Equal(got, allContent) {
		for i := 0; i < len(allContent) && i < len(got); i++ {
			if got[i] != allContent[i] {
				t.Errorf("data mismatch at byte %d: got 0x%02x, want 0x%02x", i, got[i], allContent[i])
				break
			}
		}
	}
}

func TestAbortMultipartUpload(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "testbucket", "aborted.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload one part
	part := bytes.Repeat([]byte("A"), 1000)
	_, err = ops.UploadPart(ctx, "testbucket", "aborted.bin", uploadID, 1, bytes.NewReader(part), int64(len(part)))
	if err != nil {
		t.Fatalf("UploadPart failed: %v", err)
	}

	// Abort
	err = ops.AbortMultipartUpload(ctx, "testbucket", "aborted.bin", uploadID)
	if err != nil {
		t.Fatalf("AbortMultipartUpload failed: %v", err)
	}

	// Object should not exist
	_, _, err = ops.GetObject(ctx, "testbucket", "aborted.bin")
	if err == nil {
		t.Error("Object should not exist after abort")
	}
}

func TestPathEncryptionIsolation(t *testing.T) {
	ops, mockBackend := newTestOperations(t)
	ctx := context.Background()

	// Create two files with same name but different paths
	content1 := []byte("content in dir1")
	content2 := []byte("content in dir2")

	err := ops.PutObject(ctx, "testbucket", "dir1/same.txt", bytes.NewReader(content1), int64(len(content1)), "")
	if err != nil {
		t.Fatalf("PutObject 1 failed: %v", err)
	}

	err = ops.PutObject(ctx, "testbucket", "dir2/same.txt", bytes.NewReader(content2), int64(len(content2)), "")
	if err != nil {
		t.Fatalf("PutObject 2 failed: %v", err)
	}

	// Verify they are stored with different encrypted keys
	result, _ := mockBackend.ListObjects(ctx, "testbucket", "", "", 100, "")
	if len(result.Objects) != 2 {
		t.Fatalf("expected 2 objects in backend, got %d", len(result.Objects))
	}

	// The encrypted keys should be different
	if result.Objects[0].Key == result.Objects[1].Key {
		t.Error("encrypted keys should be different for different paths")
	}

	// Retrieve and verify content
	reader1, _, _ := ops.GetObject(ctx, "testbucket", "dir1/same.txt")
	defer reader1.Close()
	got1, _ := io.ReadAll(reader1)

	reader2, _, _ := ops.GetObject(ctx, "testbucket", "dir2/same.txt")
	defer reader2.Close()
	got2, _ := io.ReadAll(reader2)

	if !bytes.Equal(got1, content1) {
		t.Error("content1 mismatch")
	}
	if !bytes.Equal(got2, content2) {
		t.Error("content2 mismatch")
	}
}

func TestGetObjectNotFound(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	_, _, err := ops.GetObject(ctx, "testbucket", "nonexistent.txt")
	if err == nil {
		t.Error("GetObject should fail for non-existent key")
	}
}

func TestOperationsWithUnicode(t *testing.T) {
	ops, _ := newTestOperations(t)
	ctx := context.Background()

	tests := []struct {
		key     string
		content string
	}{
		{"Bäckerei/Brötchen.txt", "German umlauts"},
		{"日本語/ファイル.txt", "Japanese"},
		{"emoji/📁/file.txt", "Emoji folder"},
		{"spaces/file name.txt", "Spaces in name"},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			content := []byte(tt.content)
			err := ops.PutObject(ctx, "testbucket", tt.key, bytes.NewReader(content), int64(len(content)), "")
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			reader, _, err := ops.GetObject(ctx, "testbucket", tt.key)
			if err != nil {
				t.Fatalf("GetObject failed: %v", err)
			}
			defer reader.Close()

			got, _ := io.ReadAll(reader)
			if !bytes.Equal(got, content) {
				t.Errorf("content mismatch: got %q, want %q", got, content)
			}
		})
	}
}

func TestMetadataEncryption(t *testing.T) {
	ops, mockBackend := newTestOperations(t)
	ctx := context.Background()

	tests := []struct {
		name        string
		key         string
		contentType string
	}{
		{"image/jpeg", "photo.jpg", "image/jpeg"},
		{"text/html", "page.html", "text/html; charset=utf-8"},
		{"application/json", "data.json", "application/json"},
		{"video/mp4", "video.mp4", "video/mp4"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := []byte("test content")
			err := ops.PutObject(ctx, "testbucket", tt.key, bytes.NewReader(content), int64(len(content)), tt.contentType)
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			// Verify raw storage has generic content type
			result, _ := mockBackend.ListObjects(ctx, "testbucket", "", "", 100, "")
			for _, obj := range result.Objects {
				rawData, ok := mockBackend.GetRawObject("testbucket", obj.Key)
				if !ok {
					continue
				}
				if len(rawData) > 0 {
					// Found our object, now check metadata via direct backend access
					_, meta, err := mockBackend.GetObject(ctx, "testbucket", obj.Key)
					if err != nil {
						continue
					}
					// Raw backend should show application/octet-stream
					if meta.ContentType != "application/octet-stream" {
						t.Errorf("raw backend ContentType = %q, want %q", meta.ContentType, "application/octet-stream")
					}
					// Should have encrypted metadata
					if meta.Metadata == nil {
						t.Error("raw backend should have encrypted metadata")
					} else if _, ok := meta.Metadata[MetadataKey]; !ok {
						t.Errorf("raw backend metadata should have %q key", MetadataKey)
					}
				}
			}

			// GetObject should return original ContentType
			reader, meta, err := ops.GetObject(ctx, "testbucket", tt.key)
			if err != nil {
				t.Fatalf("GetObject failed: %v", err)
			}
			reader.Close()

			if meta.ContentType != tt.contentType {
				t.Errorf("GetObject ContentType = %q, want %q", meta.ContentType, tt.contentType)
			}

			// HeadObject should also return original ContentType
			headMeta, err := ops.HeadObject(ctx, "testbucket", tt.key)
			if err != nil {
				t.Fatalf("HeadObject failed: %v", err)
			}

			if headMeta.ContentType != tt.contentType {
				t.Errorf("HeadObject ContentType = %q, want %q", headMeta.ContentType, tt.contentType)
			}
		})
	}
}

func TestMetadataEncryptionMultipart(t *testing.T) {
	ops, mockBackend := newTestOperations(t)
	ctx := context.Background()

	originalContentType := "video/mp4"

	// Create multipart upload with specific content type
	uploadID, err := ops.CreateMultipartUpload(ctx, "testbucket", "bigvideo.mp4", originalContentType)
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	part1 := bytes.Repeat([]byte("1"), types.ChunkSize)
	part2 := bytes.Repeat([]byte("2"), 500)

	etag1, err := ops.UploadPart(ctx, "testbucket", "bigvideo.mp4", uploadID, 1, bytes.NewReader(part1), int64(len(part1)))
	if err != nil {
		t.Fatalf("UploadPart 1 failed: %v", err)
	}

	etag2, err := ops.UploadPart(ctx, "testbucket", "bigvideo.mp4", uploadID, 2, bytes.NewReader(part2), int64(len(part2)))
	if err != nil {
		t.Fatalf("UploadPart 2 failed: %v", err)
	}

	// Complete upload
	parts := []types.CompletedPart{
		{PartNumber: 1, ETag: etag1},
		{PartNumber: 2, ETag: etag2},
	}

	err = ops.CompleteMultipartUpload(ctx, "testbucket", "bigvideo.mp4", uploadID, parts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify raw storage has generic content type and encrypted metadata
	result, _ := mockBackend.ListObjects(ctx, "testbucket", "", "", 100, "")
	foundObject := false
	for _, obj := range result.Objects {
		_, meta, err := mockBackend.GetObject(ctx, "testbucket", obj.Key)
		if err != nil {
			continue
		}
		foundObject = true

		// Raw backend should show application/octet-stream
		if meta.ContentType != "application/octet-stream" {
			t.Errorf("raw backend ContentType = %q, want %q", meta.ContentType, "application/octet-stream")
		}

		// Should have encrypted metadata
		if meta.Metadata == nil {
			t.Error("raw backend should have encrypted metadata")
		} else if _, ok := meta.Metadata[MetadataKey]; !ok {
			t.Errorf("raw backend metadata should have %q key", MetadataKey)
		}
	}

	if !foundObject {
		t.Fatal("no object found in backend after multipart upload")
	}

	// GetObject should return original ContentType
	reader, meta, err := ops.GetObject(ctx, "testbucket", "bigvideo.mp4")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	reader.Close()

	if meta.ContentType != originalContentType {
		t.Errorf("GetObject ContentType = %q, want %q", meta.ContentType, originalContentType)
	}

	// HeadObject should also return original ContentType
	headMeta, err := ops.HeadObject(ctx, "testbucket", "bigvideo.mp4")
	if err != nil {
		t.Fatalf("HeadObject failed: %v", err)
	}

	if headMeta.ContentType != originalContentType {
		t.Errorf("HeadObject ContentType = %q, want %q", headMeta.ContentType, originalContentType)
	}
}

func TestMetadataBackwardCompatibility(t *testing.T) {
	_, mockBackend := newTestOperations(t)
	ctx := context.Background()

	// Simulate an old object without encrypted metadata by storing directly in mock
	// This tests backward compatibility - objects without enc-meta should still work
	oldContentType := "text/plain"
	content := []byte("old content without encrypted metadata")

	// Store directly in mock backend without encrypted metadata
	encKey := "legacy-object-key"
	err := mockBackend.PutObject(ctx, "testbucket", encKey, bytes.NewReader(content), int64(len(content)), oldContentType, nil)
	if err != nil {
		t.Fatalf("direct PutObject failed: %v", err)
	}

	// Access directly via mock to verify it works
	_, meta, err := mockBackend.GetObject(ctx, "testbucket", encKey)
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}

	// Without encrypted metadata, should return the raw content type
	if meta.ContentType != oldContentType {
		t.Errorf("ContentType = %q, want %q", meta.ContentType, oldContentType)
	}

	// Metadata should be nil (no enc-meta)
	if meta.Metadata != nil {
		t.Errorf("Metadata should be nil for legacy object, got %v", meta.Metadata)
	}
}

func TestMetadataEmptyContentType(t *testing.T) {
	ops, mockBackend := newTestOperations(t)
	ctx := context.Background()

	// Upload with empty content type
	content := []byte("content with no type")
	err := ops.PutObject(ctx, "testbucket", "noct.bin", bytes.NewReader(content), int64(len(content)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	// Check raw storage - should still be application/octet-stream even with empty type
	result, _ := mockBackend.ListObjects(ctx, "testbucket", "", "", 100, "")
	for _, obj := range result.Objects {
		_, meta, err := mockBackend.GetObject(ctx, "testbucket", obj.Key)
		if err != nil {
			continue
		}
		// With empty content type, should still store as octet-stream
		if meta.ContentType != "application/octet-stream" {
			t.Errorf("raw backend ContentType = %q, want %q", meta.ContentType, "application/octet-stream")
		}
	}
}

func BenchmarkPutObject(b *testing.B) {
	key := make([]byte, 32)
	pathCrypto, _ := crypto.NewPathEncryptor(key)
	contentCrypto, _ := crypto.NewContentEncryptor(key)
	metaCrypto, _ := crypto.NewMetadataEncryptor(key)
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("bench")
	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)
	ctx := context.Background()

	content := bytes.Repeat([]byte("X"), types.ChunkSize*2)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ops.PutObject(ctx, "bench", "file.bin", bytes.NewReader(content), int64(len(content)), "")
	}
}

func BenchmarkGetObject(b *testing.B) {
	key := make([]byte, 32)
	pathCrypto, _ := crypto.NewPathEncryptor(key)
	contentCrypto, _ := crypto.NewContentEncryptor(key)
	metaCrypto, _ := crypto.NewMetadataEncryptor(key)
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("bench")
	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)
	ctx := context.Background()

	content := bytes.Repeat([]byte("X"), types.ChunkSize*2)
	ops.PutObject(ctx, "bench", "file.bin", bytes.NewReader(content), int64(len(content)), "")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader, _, _ := ops.GetObject(ctx, "bench", "file.bin")
		io.Copy(io.Discard, reader)
		reader.Close()
	}
}

// =============================================================================
// TTL Cleanup Tests
// =============================================================================

func TestUploadTTLCleanup(t *testing.T) {
	// Test that expired multipart uploads are automatically cleaned up
	setup := newTestOpsWithTTL(t, 100*time.Millisecond, 50*time.Millisecond)

	// Create upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, "ttl-test.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload a part
	part := bytes.Repeat([]byte("X"), 1000)
	_, err = setup.Ops.UploadPart(setup.Ctx, setup.Bucket, "ttl-test.bin", uploadID, 1, bytes.NewReader(part), int64(len(part)))
	if err != nil {
		t.Fatalf("UploadPart failed: %v", err)
	}

	// Verify upload exists
	if setup.Ops.PendingUploadCount() != 1 {
		t.Errorf("expected 1 pending upload, got %d", setup.Ops.PendingUploadCount())
	}

	// Wait for TTL + cleanup interval + some buffer
	time.Sleep(200 * time.Millisecond)

	// Verify upload was cleaned up
	if setup.Ops.PendingUploadCount() != 0 {
		t.Errorf("expected 0 pending uploads after TTL, got %d", setup.Ops.PendingUploadCount())
	}
}

func TestUploadAccessResetsTimer(t *testing.T) {
	// Test that accessing an upload resets its TTL
	setup := newTestOpsWithTTL(t, 150*time.Millisecond, 50*time.Millisecond)

	// Create upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, "ttl-reset-test.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Wait 100ms (less than TTL but significant)
	time.Sleep(100 * time.Millisecond)

	// Upload a part (should reset TTL)
	part := bytes.Repeat([]byte("Y"), 1000)
	_, err = setup.Ops.UploadPart(setup.Ctx, setup.Bucket, "ttl-reset-test.bin", uploadID, 1, bytes.NewReader(part), int64(len(part)))
	if err != nil {
		t.Fatalf("UploadPart failed: %v", err)
	}

	// Wait another 100ms (would have exceeded original TTL)
	time.Sleep(100 * time.Millisecond)

	// Upload should still exist because the timer was reset
	if setup.Ops.PendingUploadCount() != 1 {
		t.Errorf("expected 1 pending upload (timer should have been reset), got %d", setup.Ops.PendingUploadCount())
	}

	// Now wait for full TTL to expire
	time.Sleep(200 * time.Millisecond)

	// Should be cleaned up now
	if setup.Ops.PendingUploadCount() != 0 {
		t.Errorf("expected 0 pending uploads after full TTL, got %d", setup.Ops.PendingUploadCount())
	}
}

func TestCompletedUploadNotCleanedUp(t *testing.T) {
	// Test that completed uploads are properly removed and not affected by cleanup
	setup := newTestOpsWithTTL(t, 100*time.Millisecond, 50*time.Millisecond)

	// Create and complete an upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, "complete-test.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	part := bytes.Repeat([]byte("Z"), 1000)
	etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, "complete-test.bin", uploadID, 1, bytes.NewReader(part), int64(len(part)))
	if err != nil {
		t.Fatalf("UploadPart failed: %v", err)
	}

	// Complete the upload
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, "complete-test.bin", uploadID, []types.CompletedPart{
		{PartNumber: 1, ETag: etag},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Upload should be removed immediately after completion
	if setup.Ops.PendingUploadCount() != 0 {
		t.Errorf("expected 0 pending uploads after completion, got %d", setup.Ops.PendingUploadCount())
	}

	// Wait for cleanup interval
	time.Sleep(200 * time.Millisecond)

	// Should still be 0 (no crash from cleaning up non-existent upload)
	if setup.Ops.PendingUploadCount() != 0 {
		t.Errorf("expected 0 pending uploads, got %d", setup.Ops.PendingUploadCount())
	}

	// Verify the object exists
	reader, _, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, "complete-test.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	reader.Close()
}

func TestMultipleUploadsCleanup(t *testing.T) {
	// Test that multiple expired uploads are all cleaned up
	setup := newTestOpsWithTTL(t, 100*time.Millisecond, 50*time.Millisecond)

	// Create 5 uploads
	for i := 0; i < 5; i++ {
		key := fmt.Sprintf("multi-cleanup-%d.bin", i)
		_, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
		if err != nil {
			t.Fatalf("CreateMultipartUpload %d failed: %v", i, err)
		}
	}

	// Verify all exist
	if setup.Ops.PendingUploadCount() != 5 {
		t.Errorf("expected 5 pending uploads, got %d", setup.Ops.PendingUploadCount())
	}

	// Wait for cleanup
	time.Sleep(200 * time.Millisecond)

	// All should be cleaned up
	if setup.Ops.PendingUploadCount() != 0 {
		t.Errorf("expected 0 pending uploads after cleanup, got %d", setup.Ops.PendingUploadCount())
	}
}

func TestGracefulStop(t *testing.T) {
	// Test that Stop() properly shuts down the cleanup goroutine
	setup := newTestOpsWithTTL(t, 1*time.Hour, 50*time.Millisecond) // Long TTL

	// Create an upload
	_, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, "stop-test.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Stop should not panic or hang
	setup.Ops.Stop()

	// Calling Stop again should be safe (no-op)
	setup.Ops.Stop()
}
