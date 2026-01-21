package crypto

import (
	"testing"

	"s3lockbox/internal/types"
)

func TestCalculateChunks(t *testing.T) {
	calc := NewRangeCalculator(types.ChunkSize)

	tests := []struct {
		name        string
		start       int64
		end         int64
		startChunk  int
		endChunk    int
		startOffset int
		endOffset   int
	}{
		{
			name:        "first byte",
			start:       0,
			end:         0,
			startChunk:  0,
			endChunk:    0,
			startOffset: 0,
			endOffset:   1,
		},
		{
			name:        "first chunk",
			start:       0,
			end:         1000,
			startChunk:  0,
			endChunk:    0,
			startOffset: 0,
			endOffset:   1001,
		},
		{
			name:        "end of first chunk",
			start:       0,
			end:         types.ChunkSize - 1,
			startChunk:  0,
			endChunk:    0,
			startOffset: 0,
			endOffset:   types.ChunkSize,
		},
		{
			name:        "cross chunk boundary",
			start:       types.ChunkSize - 100,
			end:         types.ChunkSize + 100,
			startChunk:  0,
			endChunk:    1,
			startOffset: types.ChunkSize - 100,
			endOffset:   101,
		},
		{
			name:        "middle of second chunk",
			start:       types.ChunkSize + 1000,
			end:         types.ChunkSize + 2000,
			startChunk:  1,
			endChunk:    1,
			startOffset: 1000,
			endOffset:   2001,
		},
		{
			name:        "span multiple chunks",
			start:       1000,
			end:         types.ChunkSize*3 + 500,
			startChunk:  0,
			endChunk:    3,
			startOffset: 1000,
			endOffset:   501,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cr := calc.CalculateChunks(tt.start, tt.end)

			if cr.StartChunk != tt.startChunk {
				t.Errorf("StartChunk = %d, want %d", cr.StartChunk, tt.startChunk)
			}
			if cr.EndChunk != tt.endChunk {
				t.Errorf("EndChunk = %d, want %d", cr.EndChunk, tt.endChunk)
			}
			if cr.StartOffset != tt.startOffset {
				t.Errorf("StartOffset = %d, want %d", cr.StartOffset, tt.startOffset)
			}
			if cr.EndOffset != tt.endOffset {
				t.Errorf("EndOffset = %d, want %d", cr.EndOffset, tt.endOffset)
			}
		})
	}
}

func TestEncryptedByteRange(t *testing.T) {
	calc := NewRangeCalculator(types.ChunkSize)
	encChunkSize := types.ChunkSize + types.ChunkOverhead

	tests := []struct {
		name      string
		cr        ChunkRange
		wantStart int64
		wantEnd   int64
	}{
		{
			name:      "first chunk only",
			cr:        ChunkRange{StartChunk: 0, EndChunk: 0},
			wantStart: types.HeaderSize,
			wantEnd:   int64(types.HeaderSize + encChunkSize),
		},
		{
			name:      "second chunk only",
			cr:        ChunkRange{StartChunk: 1, EndChunk: 1},
			wantStart: int64(types.HeaderSize + encChunkSize),
			wantEnd:   int64(types.HeaderSize + 2*encChunkSize),
		},
		{
			name:      "chunks 0-2",
			cr:        ChunkRange{StartChunk: 0, EndChunk: 2},
			wantStart: types.HeaderSize,
			wantEnd:   int64(types.HeaderSize + 3*encChunkSize),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start, end := calc.EncryptedByteRange(tt.cr)

			if start != tt.wantStart {
				t.Errorf("start = %d, want %d", start, tt.wantStart)
			}
			if end != tt.wantEnd {
				t.Errorf("end = %d, want %d", end, tt.wantEnd)
			}
		})
	}
}

func TestCalcPlaintextSize(t *testing.T) {
	tests := []struct {
		encrypted int64
		plaintext int64
	}{
		{0, 0},
		{types.HeaderSize, 0},
		{types.HeaderSize + types.ChunkOverhead, 0},                         // empty content
		{types.HeaderSize + types.ChunkOverhead + 100, 100},                 // 100 bytes
		{types.HeaderSize + types.ChunkOverhead + types.ChunkSize, types.ChunkSize},
		{types.HeaderSize + 2*types.ChunkOverhead + types.ChunkSize + 100, types.ChunkSize + 100},
	}

	for _, tt := range tests {
		result := CalcPlaintextSize(tt.encrypted)
		if result != tt.plaintext {
			t.Errorf("CalcPlaintextSize(%d) = %d, want %d", tt.encrypted, result, tt.plaintext)
		}
	}
}

func TestCalcEncryptedSize(t *testing.T) {
	tests := []struct {
		plaintext int64
		encrypted int64
	}{
		{0, int64(types.HeaderSize + types.ChunkOverhead)},
		{100, int64(types.HeaderSize + types.ChunkOverhead + 100)},
		{types.ChunkSize, int64(types.HeaderSize + types.ChunkOverhead + types.ChunkSize)},
		{types.ChunkSize + 1, int64(types.HeaderSize + 2*types.ChunkOverhead + types.ChunkSize + 1)},
		{types.ChunkSize * 2, int64(types.HeaderSize + 2*types.ChunkOverhead + types.ChunkSize*2)},
	}

	for _, tt := range tests {
		result := CalcEncryptedSize(tt.plaintext)
		if result != tt.encrypted {
			t.Errorf("CalcEncryptedSize(%d) = %d, want %d", tt.plaintext, result, tt.encrypted)
		}
	}
}

func TestSizeConversionRoundTrip(t *testing.T) {
	// For any plaintext size, encrypted -> plaintext should give back original
	sizes := []int64{0, 1, 100, 1000, types.ChunkSize - 1, types.ChunkSize, types.ChunkSize + 1, types.ChunkSize * 5 + 123}

	for _, size := range sizes {
		encrypted := CalcEncryptedSize(size)
		back := CalcPlaintextSize(encrypted)

		if back != size {
			t.Errorf("size %d: encrypted=%d, back=%d", size, encrypted, back)
		}
	}
}

func TestParseRangeHeader(t *testing.T) {
	tests := []struct {
		header        string
		contentLength int64
		wantStart     int64
		wantEnd       int64
		wantOK        bool
	}{
		{"", 1000, 0, 0, false},
		{"bytes=0-99", 1000, 0, 99, true},
		{"bytes=100-199", 1000, 100, 199, true},
		{"bytes=500-", 1000, 500, 999, true},
		{"bytes=-100", 1000, 900, 999, true},
		{"bytes=0-", 1000, 0, 999, true},
		{"bytes=0-9999", 1000, 0, 999, true}, // clamped to content length
		{"bytes=-2000", 1000, 0, 999, true},  // suffix larger than content
		{"invalid", 1000, 0, 0, false},
		{"bytes=abc-def", 1000, 0, 0, false},
		{"bytes=100-50", 1000, 0, 0, false}, // end < start
	}

	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			start, end, ok := ParseRangeHeader(tt.header, tt.contentLength)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && start != tt.wantStart {
				t.Errorf("start = %d, want %d", start, tt.wantStart)
			}
			if ok && end != tt.wantEnd {
				t.Errorf("end = %d, want %d", end, tt.wantEnd)
			}
		})
	}
}

func TestExtractPlaintext(t *testing.T) {
	calc := NewRangeCalculator(100) // Small chunk for easier testing

	// Simulate fetched data: 3 chunks of 100 bytes each
	decrypted := make([]byte, 300)
	for i := range decrypted {
		decrypted[i] = byte(i)
	}

	tests := []struct {
		name           string
		cr             ChunkRange
		requestedStart int64
		requestedEnd   int64
		expectedLen    int
	}{
		{
			name:           "first 50 bytes",
			cr:             ChunkRange{StartChunk: 0, EndChunk: 0},
			requestedStart: 0,
			requestedEnd:   49,
			expectedLen:    50,
		},
		{
			name:           "cross chunk boundary",
			cr:             ChunkRange{StartChunk: 0, EndChunk: 1},
			requestedStart: 50,
			requestedEnd:   149,
			expectedLen:    100,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calc.ExtractPlaintext(decrypted, tt.cr, tt.requestedStart, tt.requestedEnd)
			if len(result) != tt.expectedLen {
				t.Errorf("extracted %d bytes, want %d", len(result), tt.expectedLen)
			}
		})
	}
}
