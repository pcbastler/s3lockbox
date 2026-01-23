package crypto

import (
	"strconv"
	"strings"
)

// ParseRangeHeader parses an HTTP Range header and returns the byte range.
// Returns (start, end, ok) where start/end are inclusive byte positions.
// If the header is invalid or unsupported, returns (0, 0, false).
//
// Supported formats:
//   - bytes=0-499    → first 500 bytes (start=0, end=499)
//   - bytes=500-999  → bytes 500-999
//   - bytes=-500     → last 500 bytes (start=totalSize-500, end=totalSize-1)
//   - bytes=9500-    → bytes 9500 to end (start=9500, end=totalSize-1)
func ParseRangeHeader(header string, totalSize int64) (start, end int64, ok bool) {
	if !strings.HasPrefix(header, "bytes=") {
		return 0, 0, false
	}

	rangeSpec := strings.TrimPrefix(header, "bytes=")

	// Handle multiple ranges (not supported - return error)
	if strings.Contains(rangeSpec, ",") {
		return 0, 0, false
	}

	parts := strings.SplitN(rangeSpec, "-", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}

	// Parse suffix range: bytes=-500 (last 500 bytes)
	if parts[0] == "" {
		suffixLen, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || suffixLen <= 0 {
			return 0, 0, false
		}
		if suffixLen >= totalSize {
			return 0, totalSize - 1, true
		}
		return totalSize - suffixLen, totalSize - 1, true
	}

	// Parse start
	start, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || start < 0 {
		return 0, 0, false
	}

	// Prefix range: bytes=9500- (bytes 9500 to end)
	if parts[1] == "" {
		if start >= totalSize {
			return 0, 0, false
		}
		return start, totalSize - 1, true
	}

	// Full range: bytes=0-499
	end, err = strconv.ParseInt(parts[1], 10, 64)
	if err != nil || end < start {
		return 0, 0, false
	}

	// Clamp end to file size
	if end >= totalSize {
		end = totalSize - 1
	}

	// Validate start is within bounds
	if start >= totalSize {
		return 0, 0, false
	}

	return start, end, true
}
