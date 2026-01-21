// Package crypto provides encryption and encoding utilities for the S3 proxy.
package crypto

import (
	"errors"
	"math/big"
)

// Base62 alphabet: 0-9, A-Z, a-z
const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var (
	big0  = big.NewInt(0)
	big62 = big.NewInt(62)

	// Precomputed index lookup for decoding
	base62Index [256]int

	// ErrInvalidBase62 is returned when decoding invalid Base62 input.
	ErrInvalidBase62 = errors.New("invalid base62 character")
)

func init() {
	// Initialize all indices to -1 (invalid)
	for i := range base62Index {
		base62Index[i] = -1
	}
	// Set valid indices
	for i, c := range base62Alphabet {
		base62Index[c] = i
	}
}

// Base62Encode converts bytes to a Base62 encoded string.
// It preserves leading zero bytes as leading '0' characters.
func Base62Encode(data []byte) string {
	if len(data) == 0 {
		return ""
	}

	// Count leading zeros
	leadingZeros := 0
	for _, b := range data {
		if b == 0 {
			leadingZeros++
		} else {
			break
		}
	}

	// Convert bytes to big integer
	num := new(big.Int).SetBytes(data)

	// Convert to base62
	var result []byte
	mod := new(big.Int)

	for num.Cmp(big0) > 0 {
		num.DivMod(num, big62, mod)
		result = append(result, base62Alphabet[mod.Int64()])
	}

	// Reverse the result
	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}

	// Prepend leading zeros
	prefix := make([]byte, leadingZeros)
	for i := range prefix {
		prefix[i] = '0'
	}

	return string(append(prefix, result...))
}

// Base62Decode converts a Base62 encoded string back to bytes.
// Returns an error if the input contains invalid characters.
func Base62Decode(encoded string) ([]byte, error) {
	if len(encoded) == 0 {
		return []byte{}, nil
	}

	// Count leading zeros
	leadingZeros := 0
	for _, c := range encoded {
		if c == '0' {
			leadingZeros++
		} else {
			break
		}
	}

	// Convert from base62 to big integer
	num := new(big.Int)
	for _, c := range encoded {
		idx := base62Index[c]
		if idx < 0 {
			return nil, ErrInvalidBase62
		}
		num.Mul(num, big62)
		num.Add(num, big.NewInt(int64(idx)))
	}

	// Convert big integer to bytes
	result := num.Bytes()

	// Prepend leading zero bytes
	if leadingZeros > 0 {
		prefix := make([]byte, leadingZeros)
		result = append(prefix, result...)
	}

	return result, nil
}

// isValidBase62 checks if a string contains only valid Base62 characters.
func isValidBase62(s string) bool {
	for _, c := range s {
		if base62Index[c] < 0 {
			return false
		}
	}
	return true
}
