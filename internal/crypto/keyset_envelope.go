package crypto

import (
	"encoding/json"
	"os"
)

// KeysetEnvelope wraps a Tink keyset with optional KDF parameters.
type KeysetEnvelope struct {
	Version int             `json:"version"`
	KDF     *KDFParams      `json:"kdf,omitempty"` // nil for random keysets
	Keyset  json.RawMessage `json:"keyset"`
}

// IsPasswordDerived returns true if the keyset was derived from a password.
func (e *KeysetEnvelope) IsPasswordDerived() bool {
	return e.KDF != nil
}

// LoadKeysetEnvelope reads a keyset file and returns the envelope.
// Supports both envelope format (version > 0) and plain Tink keyset JSON.
func LoadKeysetEnvelope(path string) (*KeysetEnvelope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// Try envelope format first
	var envelope KeysetEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, err
	}

	// Check if it's envelope format (has version field > 0)
	if envelope.Version > 0 {
		return &envelope, nil
	}

	// Plain keyset format - wrap in envelope with version 0
	return &KeysetEnvelope{
		Version: 0, // Legacy format indicator
		KDF:     nil,
		Keyset:  data,
	}, nil
}

// WriteKeysetEnvelope writes a keyset envelope to a file with secure permissions.
func WriteKeysetEnvelope(path string, envelope *KeysetEnvelope) error {
	data, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}
