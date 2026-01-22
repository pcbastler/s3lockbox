package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"

	"s3lockbox/internal/types"
)

func TestDeriveKeys(t *testing.T) {
	masterKey := make([]byte, types.AES256KeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}

	keys, err := DeriveKeys(masterKey, nil)
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}

	// All keys should be 32 bytes
	if len(keys.ContentKey) != types.AES256KeySize {
		t.Errorf("content key should be %d bytes, got %d", types.AES256KeySize, len(keys.ContentKey))
	}
	if len(keys.PathKey) != types.AES256KeySize {
		t.Errorf("path key should be %d bytes, got %d", types.AES256KeySize, len(keys.PathKey))
	}
	if len(keys.MetadataKey) != types.AES256KeySize {
		t.Errorf("metadata key should be %d bytes, got %d", types.AES256KeySize, len(keys.MetadataKey))
	}

	// Keys should all be different from each other
	if bytes.Equal(keys.ContentKey, keys.PathKey) {
		t.Error("content and path keys should differ")
	}
	if bytes.Equal(keys.ContentKey, keys.MetadataKey) {
		t.Error("content and metadata keys should differ")
	}
	if bytes.Equal(keys.PathKey, keys.MetadataKey) {
		t.Error("path and metadata keys should differ")
	}

	// Keys should differ from master key
	if bytes.Equal(keys.ContentKey, masterKey) {
		t.Error("content key should differ from master key")
	}
	if bytes.Equal(keys.PathKey, masterKey) {
		t.Error("path key should differ from master key")
	}
	if bytes.Equal(keys.MetadataKey, masterKey) {
		t.Error("metadata key should differ from master key")
	}
}

func TestDeriveKeysDeterministic(t *testing.T) {
	masterKey := make([]byte, types.AES256KeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}
	salt := []byte("test-salt-for-hkdf")

	keys1, err := DeriveKeys(masterKey, salt)
	if err != nil {
		t.Fatalf("first DeriveKeys failed: %v", err)
	}

	keys2, err := DeriveKeys(masterKey, salt)
	if err != nil {
		t.Fatalf("second DeriveKeys failed: %v", err)
	}

	// Same inputs should produce same outputs
	if !bytes.Equal(keys1.ContentKey, keys2.ContentKey) {
		t.Error("HKDF should be deterministic for content key")
	}
	if !bytes.Equal(keys1.PathKey, keys2.PathKey) {
		t.Error("HKDF should be deterministic for path key")
	}
	if !bytes.Equal(keys1.MetadataKey, keys2.MetadataKey) {
		t.Error("HKDF should be deterministic for metadata key")
	}
}

func TestDeriveKeysSaltAffectsOutput(t *testing.T) {
	masterKey := make([]byte, types.AES256KeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}

	keys1, err := DeriveKeys(masterKey, []byte("salt1"))
	if err != nil {
		t.Fatalf("DeriveKeys with salt1 failed: %v", err)
	}

	keys2, err := DeriveKeys(masterKey, []byte("salt2"))
	if err != nil {
		t.Fatalf("DeriveKeys with salt2 failed: %v", err)
	}

	// Different salts should produce different keys
	if bytes.Equal(keys1.ContentKey, keys2.ContentKey) {
		t.Error("different salts should produce different content keys")
	}
	if bytes.Equal(keys1.PathKey, keys2.PathKey) {
		t.Error("different salts should produce different path keys")
	}
	if bytes.Equal(keys1.MetadataKey, keys2.MetadataKey) {
		t.Error("different salts should produce different metadata keys")
	}
}

func TestDeriveKeysNilSaltVsNoSalt(t *testing.T) {
	masterKey := make([]byte, types.AES256KeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}

	keys1, err := DeriveKeys(masterKey, nil)
	if err != nil {
		t.Fatalf("DeriveKeys with nil salt failed: %v", err)
	}

	keys2, err := DeriveKeys(masterKey, nil)
	if err != nil {
		t.Fatalf("DeriveKeys with nil salt failed: %v", err)
	}

	// nil salt should be deterministic
	if !bytes.Equal(keys1.ContentKey, keys2.ContentKey) {
		t.Error("nil salt should be deterministic")
	}
}

func TestDeriveKeysInvalidMasterKey(t *testing.T) {
	// Too short
	_, err := DeriveKeys([]byte("short"), nil)
	if err == nil {
		t.Error("expected error for short master key")
	}

	// Too long (should still fail)
	longKey := make([]byte, 64)
	_, err = DeriveKeys(longKey, nil)
	if err == nil {
		t.Error("expected error for long master key")
	}

	// Nil
	_, err = DeriveKeys(nil, nil)
	if err == nil {
		t.Error("expected error for nil master key")
	}
}

func TestDerivedKeysClear(t *testing.T) {
	masterKey := make([]byte, types.AES256KeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}

	keys, err := DeriveKeys(masterKey, nil)
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}

	// Verify keys are non-zero before clearing
	allZero := true
	for _, b := range keys.ContentKey {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("content key should not be all zeros before Clear()")
	}

	// Clear the keys
	keys.Clear()

	// Verify all keys are zeroed
	for i, b := range keys.ContentKey {
		if b != 0 {
			t.Errorf("content key byte %d should be 0 after Clear(), got %d", i, b)
		}
	}
	for i, b := range keys.PathKey {
		if b != 0 {
			t.Errorf("path key byte %d should be 0 after Clear(), got %d", i, b)
		}
	}
	for i, b := range keys.MetadataKey {
		if b != 0 {
			t.Errorf("metadata key byte %d should be 0 after Clear(), got %d", i, b)
		}
	}
}
