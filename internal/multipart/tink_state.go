package multipart

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"sync"

	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"
)

// TinkMultipartState tracks Tink Streaming AEAD state across multipart upload parts.
// It stores the encryption parameters generated during the first part and uses them
// for consistent segment encryption across all subsequent parts.
type TinkMultipartState struct {
	mu sync.Mutex

	// Tink header components (generated once for first part, reused for all)
	Salt        []byte // 32 bytes - generated randomly for first part
	NoncePrefix []byte // 7 bytes - generated randomly for first part
	DerivedKey  []byte // 32 bytes - HKDF(masterKey, salt, aad)
	AAD         []byte // Associated authenticated data

	// State tracking
	SegmentIndex  uint32 // Current segment counter for nonce generation
	HeaderWritten bool   // Whether the 40-byte Tink header has been written

	// Plaintext buffering for segment alignment
	PendingPlain []byte // Partial segment data (< 4KB)
}

// NewTinkMultipartState creates a new TinkMultipartState.
// The state is uninitialized until InitFromFirstPart is called.
func NewTinkMultipartState() *TinkMultipartState {
	return &TinkMultipartState{
		SegmentIndex: 0,
	}
}

// InitializeForEncryption generates new Salt and NoncePrefix for a new multipart upload.
// This should be called before encrypting the first part.
func (s *TinkMultipartState) InitializeForEncryption(masterKey, aad []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Generate random salt
	s.Salt = make([]byte, types.TinkSaltSize)
	if _, err := rand.Read(s.Salt); err != nil {
		return err
	}

	// Generate random nonce prefix
	s.NoncePrefix = make([]byte, types.TinkNoncePrefixSize)
	if _, err := rand.Read(s.NoncePrefix); err != nil {
		return err
	}

	// Derive encryption key using HKDF-SHA256
	derivedKey, err := crypto.DeriveSegmentKey(masterKey, s.Salt, aad)
	if err != nil {
		return err
	}
	s.DerivedKey = derivedKey
	s.AAD = aad

	return nil
}

// InitFromFirstPart extracts Salt and NoncePrefix from already-encrypted data.
// This is called when the first part was encrypted using Tink's streaming AEAD,
// and we need to continue with manual segment encryption for subsequent parts.
func (s *TinkMultipartState) InitFromFirstPart(encryptedData, masterKey, aad []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(encryptedData) < types.TinkHeaderSize {
		return errors.New("encrypted data too short for Tink header")
	}

	// Parse Tink header: [1 byte length][32 byte salt][7 byte nonce prefix]
	headerLen := int(encryptedData[0])
	if headerLen < types.TinkSaltSize+types.TinkNoncePrefixSize {
		return errors.New("invalid Tink header length")
	}

	// Extract salt
	s.Salt = make([]byte, types.TinkSaltSize)
	copy(s.Salt, encryptedData[1:1+types.TinkSaltSize])

	// Extract nonce prefix
	s.NoncePrefix = make([]byte, types.TinkNoncePrefixSize)
	copy(s.NoncePrefix, encryptedData[1+types.TinkSaltSize:1+types.TinkSaltSize+types.TinkNoncePrefixSize])

	// Derive encryption key
	derivedKey, err := crypto.DeriveSegmentKey(masterKey, s.Salt, aad)
	if err != nil {
		return err
	}
	s.DerivedKey = derivedKey
	s.AAD = aad
	s.HeaderWritten = true

	// Calculate how many segments were in the first encrypted data
	// Header + encrypted segments
	dataSize := len(encryptedData) - types.TinkHeaderSize
	encSegmentSize := types.TinkEncryptedSegmentSize
	s.SegmentIndex = uint32((dataSize + encSegmentSize - 1) / encSegmentSize)

	return nil
}

// BuildHeader creates the 40-byte Tink streaming header.
// Format: [1 byte length = 39][32 byte salt][7 byte nonce prefix]
func (s *TinkMultipartState) BuildHeader() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	header := make([]byte, types.TinkHeaderSize)
	header[0] = byte(types.TinkHeaderSize) // 40 = total header size including this byte (matches Tink)
	copy(header[1:1+types.TinkSaltSize], s.Salt)
	copy(header[1+types.TinkSaltSize:], s.NoncePrefix)
	return header
}

// EncryptSegment encrypts a single 4KB segment using the stored state.
// The segment counter is automatically incremented after each call.
func (s *TinkMultipartState) EncryptSegment(plaintext []byte, isLast bool) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.DerivedKey == nil {
		return nil, errors.New("TinkMultipartState not initialized")
	}

	// Build nonce using shared implementation
	nonce := crypto.BuildSegmentNonce(s.NoncePrefix, s.SegmentIndex, isLast)

	// Create AES-GCM cipher
	block, err := aes.NewCipher(s.DerivedKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Encrypt
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	s.SegmentIndex++

	return ciphertext, nil
}

// SegmentIndex returns the current segment index (for debugging/testing).
func (s *TinkMultipartState) GetSegmentIndex() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.SegmentIndex
}

// SetSegmentIndex sets the segment index (used when resuming from known state).
func (s *TinkMultipartState) SetSegmentIndex(idx uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SegmentIndex = idx
}

