package multipart

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	"golang.org/x/crypto/hkdf"
	"crypto/sha256"

	"s3lockbox/internal/types"
)

func TestTinkMultipartState_New(t *testing.T) {
	state := NewTinkMultipartState()

	if state.HeaderWritten {
		t.Error("HeaderWritten should be false")
	}
	if state.SegmentIndex != 0 {
		t.Errorf("SegmentIndex should be 0, got %d", state.SegmentIndex)
	}
	if state.Salt != nil {
		t.Error("Salt should be nil")
	}
	if state.NoncePrefix != nil {
		t.Error("NoncePrefix should be nil")
	}
	if state.DerivedKey != nil {
		t.Error("DerivedKey should be nil")
	}
}

func TestTinkMultipartState_InitFromFirstPart(t *testing.T) {
	state := NewTinkMultipartState()

	// Create a mock encrypted blob with Tink header format:
	// [1 byte length prefix = 39][32 byte salt][7 byte nonce prefix]
	mockEncrypted := make([]byte, types.TinkHeaderSize+types.TinkEncryptedSegmentSize)
	mockEncrypted[0] = types.TinkSaltSize + types.TinkNoncePrefixSize // 39 = header length byte

	// Fill salt (32 bytes at offset 1)
	for i := 0; i < types.TinkSaltSize; i++ {
		mockEncrypted[1+i] = byte(i)
	}
	// Fill nonce prefix (7 bytes after salt)
	for i := 0; i < types.TinkNoncePrefixSize; i++ {
		mockEncrypted[1+types.TinkSaltSize+i] = byte(100 + i)
	}

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i * 2)
	}

	err := state.InitFromFirstPart(mockEncrypted, masterKey, nil)
	if err != nil {
		t.Fatalf("InitFromFirstPart failed: %v", err)
	}

	// Verify state was initialized
	if !state.HeaderWritten {
		t.Error("HeaderWritten should be true after init")
	}

	if len(state.Salt) != types.TinkSaltSize {
		t.Errorf("Salt length = %d, want %d", len(state.Salt), types.TinkSaltSize)
	}

	if len(state.NoncePrefix) != types.TinkNoncePrefixSize {
		t.Errorf("NoncePrefix length = %d, want %d", len(state.NoncePrefix), types.TinkNoncePrefixSize)
	}

	if len(state.DerivedKey) != 32 {
		t.Errorf("DerivedKey length = %d, want 32", len(state.DerivedKey))
	}

	// Verify salt was extracted correctly
	expectedSalt := make([]byte, types.TinkSaltSize)
	for i := range expectedSalt {
		expectedSalt[i] = byte(i)
	}
	if !bytes.Equal(state.Salt, expectedSalt) {
		t.Error("Salt extraction incorrect")
	}

	// Verify nonce prefix was extracted correctly
	expectedNonce := make([]byte, types.TinkNoncePrefixSize)
	for i := range expectedNonce {
		expectedNonce[i] = byte(100 + i)
	}
	if !bytes.Equal(state.NoncePrefix, expectedNonce) {
		t.Error("NoncePrefix extraction incorrect")
	}
}

func TestTinkMultipartState_InitTooShort(t *testing.T) {
	state := NewTinkMultipartState()

	// Data shorter than header
	shortData := make([]byte, types.TinkHeaderSize-1)
	masterKey := make([]byte, 32)

	err := state.InitFromFirstPart(shortData, masterKey, nil)
	if err == nil {
		t.Error("InitFromFirstPart should fail with too short data")
	}
}

func TestTinkMultipartState_EncryptSegment(t *testing.T) {
	state := NewTinkMultipartState()

	// Initialize state manually for testing
	state.Salt = make([]byte, types.TinkSaltSize)
	state.NoncePrefix = make([]byte, types.TinkNoncePrefixSize)
	for i := range state.NoncePrefix {
		state.NoncePrefix[i] = byte(i)
	}

	// Derive key using HKDF
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i)
	}

	hkdfReader := hkdf.New(sha256.New, masterKey, state.Salt, nil)
	state.DerivedKey = make([]byte, 32)
	hkdfReader.Read(state.DerivedKey)

	state.HeaderWritten = true
	state.SegmentIndex = 0

	// Encrypt a test segment
	plaintext := bytes.Repeat([]byte("X"), types.TinkSegmentSize)

	ciphertext, err := state.EncryptSegment(plaintext, false)
	if err != nil {
		t.Fatalf("EncryptSegment failed: %v", err)
	}

	// Ciphertext should be plaintext + 16 byte tag
	expectedLen := len(plaintext) + types.TinkTagSize
	if len(ciphertext) != expectedLen {
		t.Errorf("ciphertext length = %d, want %d", len(ciphertext), expectedLen)
	}

	// Verify segment index was incremented
	if state.SegmentIndex != 1 {
		t.Errorf("SegmentIndex = %d, want 1", state.SegmentIndex)
	}

	// Encrypt another segment
	ciphertext2, err := state.EncryptSegment(plaintext, false)
	if err != nil {
		t.Fatalf("EncryptSegment 2 failed: %v", err)
	}

	// Ciphertexts should be different (different nonces)
	if bytes.Equal(ciphertext, ciphertext2) {
		t.Error("consecutive segments should have different ciphertext")
	}

	if state.SegmentIndex != 2 {
		t.Errorf("SegmentIndex = %d, want 2", state.SegmentIndex)
	}
}

func TestTinkMultipartState_EncryptLastSegment(t *testing.T) {
	state := NewTinkMultipartState()

	// Initialize state
	state.Salt = make([]byte, types.TinkSaltSize)
	state.NoncePrefix = make([]byte, types.TinkNoncePrefixSize)

	masterKey := make([]byte, 32)
	hkdfReader := hkdf.New(sha256.New, masterKey, state.Salt, nil)
	state.DerivedKey = make([]byte, 32)
	hkdfReader.Read(state.DerivedKey)

	state.HeaderWritten = true
	state.SegmentIndex = 0

	// Encrypt last segment (partial, less than full segment size)
	plaintext := []byte("short last segment")

	ciphertext, err := state.EncryptSegment(plaintext, true)
	if err != nil {
		t.Fatalf("EncryptSegment (last) failed: %v", err)
	}

	// Ciphertext should be plaintext + tag
	expectedLen := len(plaintext) + types.TinkTagSize
	if len(ciphertext) != expectedLen {
		t.Errorf("last segment ciphertext length = %d, want %d", len(ciphertext), expectedLen)
	}
}

func TestTinkMultipartState_SegmentIndexTracking(t *testing.T) {
	state := NewTinkMultipartState()

	if state.GetSegmentIndex() != 0 {
		t.Errorf("initial SegmentIndex = %d, want 0", state.GetSegmentIndex())
	}

	state.SetSegmentIndex(5)
	if state.GetSegmentIndex() != 5 {
		t.Errorf("after SetSegmentIndex(5): got %d, want 5", state.GetSegmentIndex())
	}

	state.SetSegmentIndex(100)
	if state.GetSegmentIndex() != 100 {
		t.Errorf("after SetSegmentIndex(100): got %d, want 100", state.GetSegmentIndex())
	}
}

func TestTinkMultipartState_EncryptDecryptRoundTrip(t *testing.T) {
	// Create state with known values
	state := NewTinkMultipartState()
	state.Salt = make([]byte, types.TinkSaltSize)
	state.NoncePrefix = make([]byte, types.TinkNoncePrefixSize)
	for i := range state.NoncePrefix {
		state.NoncePrefix[i] = byte(i + 10)
	}

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i * 3)
	}

	// Derive key
	hkdfReader := hkdf.New(sha256.New, masterKey, state.Salt, nil)
	state.DerivedKey = make([]byte, 32)
	hkdfReader.Read(state.DerivedKey)

	state.HeaderWritten = true
	state.SegmentIndex = 0

	plaintext := []byte("test data for round-trip encryption")

	// Encrypt
	ciphertext, err := state.EncryptSegment(plaintext, true)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Manually decrypt to verify
	block, err := aes.NewCipher(state.DerivedKey)
	if err != nil {
		t.Fatalf("NewCipher failed: %v", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("NewGCM failed: %v", err)
	}

	// Rebuild nonce for segment 0, isLast=true
	nonce := make([]byte, 12)
	copy(nonce[:7], state.NoncePrefix)
	// counter = 0 (bytes 7-10)
	nonce[11] = 1 // isLast

	decrypted, err := aesGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("round-trip failed: got %q, want %q", decrypted, plaintext)
	}
}

func TestTinkMultipartState_MultipleSegmentsRoundTrip(t *testing.T) {
	state := NewTinkMultipartState()
	state.Salt = make([]byte, types.TinkSaltSize)
	state.NoncePrefix = make([]byte, types.TinkNoncePrefixSize)
	for i := range state.NoncePrefix {
		state.NoncePrefix[i] = byte(i + 20)
	}

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i * 5)
	}

	hkdfReader := hkdf.New(sha256.New, masterKey, state.Salt, nil)
	state.DerivedKey = make([]byte, 32)
	hkdfReader.Read(state.DerivedKey)

	state.HeaderWritten = true
	state.SegmentIndex = 0

	// Encrypt multiple segments
	segments := [][]byte{
		bytes.Repeat([]byte("A"), types.TinkSegmentSize),
		bytes.Repeat([]byte("B"), types.TinkSegmentSize),
		[]byte("last partial segment"),
	}

	ciphertexts := make([][]byte, len(segments))
	for i, seg := range segments {
		isLast := i == len(segments)-1
		ct, err := state.EncryptSegment(seg, isLast)
		if err != nil {
			t.Fatalf("EncryptSegment %d failed: %v", i, err)
		}
		ciphertexts[i] = ct
	}

	// Verify each segment can be decrypted with correct nonce
	block, _ := aes.NewCipher(state.DerivedKey)
	aesGCM, _ := cipher.NewGCM(block)

	for i, ct := range ciphertexts {
		nonce := make([]byte, 12)
		copy(nonce[:7], state.NoncePrefix)
		// Set counter (big-endian as per Tink noncebased format)
		nonce[7] = byte(i >> 24)
		nonce[8] = byte(i >> 16)
		nonce[9] = byte(i >> 8)
		nonce[10] = byte(i)
		// Set last flag
		if i == len(segments)-1 {
			nonce[11] = 1
		}

		decrypted, err := aesGCM.Open(nil, nonce, ct, nil)
		if err != nil {
			t.Fatalf("Decrypt segment %d failed: %v", i, err)
		}

		if !bytes.Equal(segments[i], decrypted) {
			t.Errorf("segment %d mismatch", i)
		}
	}
}
