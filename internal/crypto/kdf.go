// Package crypto provides HKDF key derivation for s3lockbox.
package crypto

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
	"s3lockbox/internal/types"
)

// Key derivation contexts for HKDF - these MUST never change once deployed
const (
	ContentKeyInfo  = "s3lockbox-content-encryption-v1"
	PathKeyInfo     = "s3lockbox-path-encryption-v1"
	MetadataKeyInfo = "s3lockbox-metadata-encryption-v1"
)

// DerivedKeys holds the three derived encryption keys.
type DerivedKeys struct {
	ContentKey  []byte
	PathKey     []byte
	MetadataKey []byte
}

// DeriveKeys uses HKDF (RFC 5869) to derive three separate keys from a master key.
// The salt parameter is optional but recommended for new deployments.
// If salt is nil, HKDF uses a zero-filled salt of hash length.
func DeriveKeys(masterKey []byte, salt []byte) (*DerivedKeys, error) {
	if len(masterKey) != types.AES256KeySize {
		return nil, errors.New("master key must be 32 bytes")
	}

	dk := &DerivedKeys{
		ContentKey:  make([]byte, types.AES256KeySize),
		PathKey:     make([]byte, types.AES256KeySize),
		MetadataKey: make([]byte, types.AES256KeySize),
	}

	// Derive content key
	contentKDF := hkdf.New(sha256.New, masterKey, salt, []byte(ContentKeyInfo))
	if _, err := io.ReadFull(contentKDF, dk.ContentKey); err != nil {
		return nil, fmt.Errorf("derive content key: %w", err)
	}

	// Derive path key
	pathKDF := hkdf.New(sha256.New, masterKey, salt, []byte(PathKeyInfo))
	if _, err := io.ReadFull(pathKDF, dk.PathKey); err != nil {
		return nil, fmt.Errorf("derive path key: %w", err)
	}

	// Derive metadata key
	metaKDF := hkdf.New(sha256.New, masterKey, salt, []byte(MetadataKeyInfo))
	if _, err := io.ReadFull(metaKDF, dk.MetadataKey); err != nil {
		return nil, fmt.Errorf("derive metadata key: %w", err)
	}

	return dk, nil
}

// Clear zeroes out all key material for defense in depth.
func (dk *DerivedKeys) Clear() {
	for i := range dk.ContentKey {
		dk.ContentKey[i] = 0
	}
	for i := range dk.PathKey {
		dk.PathKey[i] = 0
	}
	for i := range dk.MetadataKey {
		dk.MetadataKey[i] = 0
	}
}
