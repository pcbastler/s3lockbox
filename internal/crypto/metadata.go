package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"

	"s3lockbox/internal/types"
)

// MetadataEncryptor handles encryption of object metadata.
type MetadataEncryptor interface {
	// Encrypt encrypts metadata map and returns base64-encoded ciphertext.
	Encrypt(metadata map[string]string) (string, error)

	// Decrypt decrypts base64-encoded ciphertext and returns metadata map.
	Decrypt(encrypted string) (map[string]string, error)
}

type metadataEncryptor struct {
	gcm cipher.AEAD
}

// NewMetadataEncryptor creates a new metadata encryptor with the given 32-byte key.
func NewMetadataEncryptor(key []byte) (MetadataEncryptor, error) {
	if len(key) != types.AES256KeySize {
		return nil, errors.New("key must be 32 bytes")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return &metadataEncryptor{gcm: gcm}, nil
}

// Encrypt serializes metadata as JSON, encrypts with AES-GCM, and returns base64.
func (m *metadataEncryptor) Encrypt(metadata map[string]string) (string, error) {
	if metadata == nil || len(metadata) == 0 {
		return "", nil
	}

	// Serialize to JSON
	plaintext, err := json.Marshal(metadata)
	if err != nil {
		return "", err
	}

	// Generate random nonce
	nonce := make([]byte, m.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}

	// Encrypt: nonce + ciphertext (includes auth tag)
	ciphertext := m.gcm.Seal(nonce, nonce, plaintext, nil)

	// Base64 encode for storage in S3 header
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt decodes base64, decrypts with AES-GCM, and deserializes JSON.
func (m *metadataEncryptor) Decrypt(encrypted string) (map[string]string, error) {
	if encrypted == "" {
		return nil, nil
	}

	// Base64 decode
	ciphertext, err := base64.StdEncoding.DecodeString(encrypted)
	if err != nil {
		return nil, err
	}

	nonceSize := m.gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	// Extract nonce and decrypt
	nonce := ciphertext[:nonceSize]
	ciphertextBody := ciphertext[nonceSize:]

	plaintext, err := m.gcm.Open(nil, nonce, ciphertextBody, nil)
	if err != nil {
		return nil, errors.New("decryption failed: authentication error")
	}

	// Deserialize JSON
	var metadata map[string]string
	if err := json.Unmarshal(plaintext, &metadata); err != nil {
		return nil, err
	}

	return metadata, nil
}
