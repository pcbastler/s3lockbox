package crypto

import "testing"

func TestParseRangeHeader(t *testing.T) {
	totalSize := int64(10000)

	tests := []struct {
		name    string
		header  string
		wantOK  bool
		start   int64
		end     int64
	}{
		// Valid ranges
		{"first 500 bytes", "bytes=0-499", true, 0, 499},
		{"middle range", "bytes=500-999", true, 500, 999},
		{"single byte", "bytes=0-0", true, 0, 0},
		{"last 500 bytes suffix", "bytes=-500", true, 9500, 9999},
		{"from 9500 to end", "bytes=9500-", true, 9500, 9999},
		{"entire file", "bytes=0-9999", true, 0, 9999},
		{"end beyond file", "bytes=0-20000", true, 0, 9999}, // Clamp to file size
		{"suffix larger than file", "bytes=-20000", true, 0, 9999},

		// Invalid ranges
		{"no bytes prefix", "0-499", false, 0, 0},
		{"multiple ranges", "bytes=0-100,200-300", false, 0, 0},
		{"start > end", "bytes=500-100", false, 0, 0},
		{"start beyond file", "bytes=20000-20100", false, 0, 0},
		{"invalid start", "bytes=abc-100", false, 0, 0},
		{"invalid end", "bytes=0-abc", false, 0, 0},
		{"negative suffix", "bytes=-0", false, 0, 0},
		{"empty range", "bytes=", false, 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start, end, ok := ParseRangeHeader(tt.header, totalSize)
			if ok != tt.wantOK {
				t.Errorf("ParseRangeHeader(%q) ok = %v, want %v", tt.header, ok, tt.wantOK)
				return
			}
			if ok && (start != tt.start || end != tt.end) {
				t.Errorf("ParseRangeHeader(%q) = (%d, %d), want (%d, %d)", tt.header, start, end, tt.start, tt.end)
			}
		})
	}
}
