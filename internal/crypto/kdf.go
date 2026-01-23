// Package crypto provides encryption primitives for s3lockbox using Google Tink.
package crypto

import (
	"crypto/sha256"
	"encoding/binary"

	"golang.org/x/crypto/argon2"
)

// Salt derivation prefix - MUST never change once deployed
const saltDerivationPrefix = "s3lockbox-password-salt-v1"

// KDFParams holds Argon2id parameters for password-based key derivation.
type KDFParams struct {
	Algorithm   string `json:"algorithm"`
	Time        uint32 `json:"time"`        // iterations
	Memory      uint32 `json:"memory"`      // KB
	Parallelism uint8  `json:"parallelism"` // threads
}

// DefaultKDFParams returns recommended Argon2id parameters.
// Per RFC 9106: time=3, memory=64MB is recommended minimum.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Algorithm:   "argon2id",
		Time:        3,
		Memory:      65536, // 64 MB
		Parallelism: 4,
	}
}

// DeriveSaltFromPassword creates a deterministic 16-byte salt from the password.
// This enables reproducible keyset generation from just the password.
func DeriveSaltFromPassword(password []byte) []byte {
	h := sha256.New()
	h.Write([]byte(saltDerivationPrefix))
	h.Write(password)
	sum := h.Sum(nil)
	return sum[:16]
}

// DeriveKeyFromPassword derives key material using Argon2id.
// Returns 36 bytes: 32 for the key + 4 for the key ID.
func DeriveKeyFromPassword(password []byte, params KDFParams) []byte {
	salt := DeriveSaltFromPassword(password)
	return argon2.IDKey(password, salt, params.Time, params.Memory, params.Parallelism, 36)
}

// DeriveKeyID extracts a deterministic key ID from derived bytes.
func DeriveKeyID(derived []byte) uint32 {
	if len(derived) < 36 {
		return 1 // fallback
	}
	id := binary.BigEndian.Uint32(derived[32:36])
	if id == 0 {
		return 1 // Tink requires non-zero key ID
	}
	return id
}
