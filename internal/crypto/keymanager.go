// Package crypto provides encryption primitives for s3lockbox using Google Tink.
package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/keyset"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
	"github.com/tink-crypto/tink-go/v2/streamingaead"
	"github.com/tink-crypto/tink-go/v2/tink"
	"golang.org/x/crypto/hkdf"
	"google.golang.org/protobuf/encoding/protowire"

	"s3lockbox/internal/types"
)

// Key derivation info strings - these MUST never change once deployed
const (
	PathKeyInfoV2     = "s3lockbox-tink-path-v2"
	MetadataKeyInfoV2 = "s3lockbox-tink-metadata-v2"
)

// KeyInfo contains information about a key in the keyset.
type KeyInfo struct {
	KeyID     uint32
	Status    string
	IsPrimary bool
}

// KeyManager handles Tink keyset loading and key derivation.
type KeyManager struct {
	handle *keyset.Handle

	// Tink primitives
	streamingAEAD tink.StreamingAEAD

	// Raw key material extracted from the Tink keyset.
	// This is the actual AES-256 key that Tink's StreamingAEAD uses internally.
	// Used directly for manual segment operations (range decrypt, multipart).
	rawKey []byte

	// HKDF-derived keys for path and metadata encryption (domain separation)
	pathKey     []byte
	metadataKey []byte

	// Configuration
	segmentSize int
}

// KeyManagerConfig holds configuration for the KeyManager.
type KeyManagerConfig struct {
	KeysetPath  string
	KEKPath     string // Optional: path to KEK file for encrypted keysets
	SegmentSize int    // Segment size for streaming AEAD (default: 64KB)
}

// NewKeyManager creates a new KeyManager from a Tink keyset file.
func NewKeyManager(cfg KeyManagerConfig) (*KeyManager, error) {
	if cfg.KeysetPath == "" {
		return nil, errors.New("keyset path is required")
	}

	if cfg.SegmentSize <= 0 {
		cfg.SegmentSize = types.TinkSegmentSize // 4080 bytes (Tink 4KB template: 4096 ciphertext - 16 tag)
	}

	// Load keyset
	handle, err := loadKeyset(cfg.KeysetPath, cfg.KEKPath)
	if err != nil {
		return nil, fmt.Errorf("load keyset: %w", err)
	}

	// Extract the raw AES key from the loaded handle.
	// This is the same key that Tink's StreamingAEAD uses internally,
	// ensuring manual segment operations (range decrypt, multipart) are compatible.
	rawKey, err := extractRawKeyFromHandle(handle)
	if err != nil {
		return nil, fmt.Errorf("extract key material: %w", err)
	}

	// Derive path and metadata keys via HKDF for domain separation.
	// Content encryption uses rawKey directly (matches Tink's internal key).
	pathKey, metadataKey, err := derivePathAndMetadataKeys(rawKey)
	if err != nil {
		return nil, fmt.Errorf("derive keys: %w", err)
	}

	// Create Tink Streaming AEAD primitive for content encryption
	streamingPrimitive, err := streamingaead.New(handle)
	if err != nil {
		return nil, fmt.Errorf("create streaming aead: %w", err)
	}

	return &KeyManager{
		handle:        handle,
		streamingAEAD: streamingPrimitive,
		rawKey:        rawKey,
		pathKey:       pathKey,
		metadataKey:   metadataKey,
		segmentSize:   cfg.SegmentSize,
	}, nil
}

// StreamingAEAD returns the Tink Streaming AEAD primitive for content encryption.
func (km *KeyManager) StreamingAEAD() tink.StreamingAEAD {
	return km.streamingAEAD
}

// ContentKey returns the raw Tink key material for content encryption.
// This is the same key that Tink's StreamingAEAD uses internally,
// ensuring compatibility between Tink-based and manual segment operations.
func (km *KeyManager) ContentKey() []byte {
	return km.rawKey
}

// PathKey returns the derived path key for path encryption.
func (km *KeyManager) PathKey() []byte {
	return km.pathKey
}

// MetadataKey returns the derived metadata key for metadata encryption.
func (km *KeyManager) MetadataKey() []byte {
	return km.metadataKey
}

// SegmentSize returns the configured segment size for streaming encryption.
func (km *KeyManager) SegmentSize() int {
	return km.segmentSize
}

// KeysetInfo returns information about all keys in the keyset.
func (km *KeyManager) KeysetInfo() []KeyInfo {
	info := km.handle.KeysetInfo()
	result := make([]KeyInfo, 0, len(info.KeyInfo))

	for _, ki := range info.KeyInfo {
		result = append(result, KeyInfo{
			KeyID:     ki.KeyId,
			Status:    ki.Status.String(),
			IsPrimary: ki.KeyId == info.PrimaryKeyId,
		})
	}

	return result
}

// PrimaryKeyID returns the ID of the primary key.
func (km *KeyManager) PrimaryKeyID() uint32 {
	return km.handle.KeysetInfo().PrimaryKeyId
}

// Handle returns the underlying keyset handle.
func (km *KeyManager) Handle() *keyset.Handle {
	return km.handle
}

// loadKeyset loads a Tink keyset from file, optionally encrypted with a KEK.
// Supports both envelope format and plain Tink keyset JSON.
func loadKeyset(keysetPath, kekPath string) (*keyset.Handle, error) {
	// Try loading as envelope format first
	envelope, err := LoadKeysetEnvelope(keysetPath)
	if err != nil {
		return nil, fmt.Errorf("load keyset envelope: %w", err)
	}

	// Create reader from keyset bytes
	reader := keyset.NewJSONReader(bytes.NewReader(envelope.Keyset))

	if kekPath != "" {
		// Load encrypted keyset
		kekHandle, err := loadKEK(kekPath)
		if err != nil {
			return nil, fmt.Errorf("load kek: %w", err)
		}

		kekCipher, err := aead.New(kekHandle)
		if err != nil {
			return nil, fmt.Errorf("create kek cipher: %w", err)
		}

		return keyset.Read(reader, kekCipher)
	}

	// Load cleartext keyset
	slog.Warn("loading cleartext keyset - consider using encrypted keyset with KEK for production",
		"path", keysetPath)
	return insecurecleartextkeyset.Read(reader)
}

// loadKEK loads a Key Encryption Key from file.
func loadKEK(kekPath string) (*keyset.Handle, error) {
	f, err := os.Open(kekPath)
	if err != nil {
		return nil, fmt.Errorf("open kek file: %w", err)
	}
	defer f.Close()

	return insecurecleartextkeyset.Read(keyset.NewJSONReader(f))
}

// extractRawKeyFromHandle extracts the raw AES key from the primary key in a loaded keyset handle.
// Works regardless of how the keyset was loaded (cleartext or KEK-encrypted).
// The key value is a base64-encoded protobuf (AesGcmHkdfStreamingKey) where
// field 3 (key_value) contains the actual 32-byte AES key that Tink uses internally.
func extractRawKeyFromHandle(handle *keyset.Handle) ([]byte, error) {
	// Serialize the (decrypted) handle to JSON to access key material
	var buf bytes.Buffer
	if err := insecurecleartextkeyset.Write(handle, keyset.NewJSONWriter(&buf)); err != nil {
		return nil, fmt.Errorf("serialize keyset: %w", err)
	}

	// Parse the JSON keyset
	var ks keysetJSON
	if err := json.Unmarshal(buf.Bytes(), &ks); err != nil {
		return nil, fmt.Errorf("parse keyset json: %w", err)
	}

	// Find primary key
	for _, key := range ks.Key {
		if key.KeyID == ks.PrimaryKeyID {
			// Decode the base64 value to get the raw protobuf bytes
			protoBytes, err := base64.StdEncoding.DecodeString(key.KeyData.Value)
			if err != nil {
				return nil, fmt.Errorf("decode key value: %w", err)
			}

			// Extract field 3 (key_value) from AesGcmHkdfStreamingKey protobuf
			rawKey, err := extractKeyValueFromProto(protoBytes)
			if err != nil {
				return nil, fmt.Errorf("extract key from protobuf: %w", err)
			}

			if len(rawKey) != types.AES256KeySize {
				return nil, fmt.Errorf("unexpected key size: got %d, want %d", len(rawKey), types.AES256KeySize)
			}

			return rawKey, nil
		}
	}

	return nil, errors.New("primary key not found in keyset")
}

// extractKeyValueFromProto extracts the key_value field (field 3) from an
// AesGcmHkdfStreamingKey protobuf. Uses protowire for robust field parsing.
//
// AesGcmHkdfStreamingKey proto structure:
//
//	field 1 (varint):          version (typically 0, may be omitted)
//	field 2 (length-delimited): params (AesGcmHkdfStreamingParams)
//	field 3 (length-delimited): key_value (the raw AES key bytes)
func extractKeyValueFromProto(b []byte) ([]byte, error) {
	for len(b) > 0 {
		num, wtype, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, errors.New("invalid protobuf tag")
		}
		b = b[n:]

		switch wtype {
		case protowire.VarintType:
			_, n = protowire.ConsumeVarint(b)
			if n < 0 {
				return nil, errors.New("invalid protobuf varint")
			}
		case protowire.BytesType:
			val, n2 := protowire.ConsumeBytes(b)
			if n2 < 0 {
				return nil, errors.New("invalid protobuf bytes field")
			}
			if num == 3 { // key_value field
				// Return a copy so we don't hold a reference to the original slice
				result := make([]byte, len(val))
				copy(result, val)
				return result, nil
			}
			n = n2
		default:
			return nil, fmt.Errorf("unexpected protobuf wire type %d for field %d", wtype, num)
		}
		b = b[n:]
	}
	return nil, errors.New("key_value field (field 3) not found in protobuf")
}

// keysetJSON represents the JSON structure of a Tink keyset.
type keysetJSON struct {
	PrimaryKeyID uint32         `json:"primaryKeyId"`
	Key          []keyEntryJSON `json:"key"`
}

type keyEntryJSON struct {
	KeyData struct {
		TypeURL         string `json:"typeUrl"`
		Value           string `json:"value"`
		KeyMaterialType string `json:"keyMaterialType"`
	} `json:"keyData"`
	Status           string `json:"status"`
	KeyID            uint32 `json:"keyId"`
	OutputPrefixType string `json:"outputPrefixType"`
}

// derivePathAndMetadataKeys derives separate keys for path and metadata encryption using HKDF.
// Content encryption uses the raw Tink key directly (not HKDF-derived) to match
// Tink's internal key derivation for segment operations.
func derivePathAndMetadataKeys(rawKey []byte) (pathKey, metadataKey []byte, err error) {
	if len(rawKey) < 16 {
		return nil, nil, errors.New("raw key too short")
	}

	pathKey = make([]byte, types.AES256KeySize)
	metadataKey = make([]byte, types.AES256KeySize)

	// Derive path key
	pathKDF := hkdf.New(sha256.New, rawKey, nil, []byte(PathKeyInfoV2))
	if _, err = io.ReadFull(pathKDF, pathKey); err != nil {
		return nil, nil, fmt.Errorf("derive path key: %w", err)
	}

	// Derive metadata key
	metaKDF := hkdf.New(sha256.New, rawKey, nil, []byte(MetadataKeyInfoV2))
	if _, err = io.ReadFull(metaKDF, metadataKey); err != nil {
		return nil, nil, fmt.Errorf("derive metadata key: %w", err)
	}

	return pathKey, metadataKey, nil
}

// Clear zeroes out sensitive key material.
func (km *KeyManager) Clear() {
	for i := range km.rawKey {
		km.rawKey[i] = 0
	}
	for i := range km.pathKey {
		km.pathKey[i] = 0
	}
	for i := range km.metadataKey {
		km.metadataKey[i] = 0
	}
}

// GenerateKeyset creates a new keyset with AES-GCM-HKDF streaming and writes it to a file.
func GenerateKeyset(outputPath string) error {
	// Create a new keyset handle with AES256-GCM-HKDF-4KB streaming key
	// 4KB segments provide good granularity for range requests
	handle, err := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	if err != nil {
		return fmt.Errorf("generate keyset: %w", err)
	}

	// Write to file
	f, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("create keyset file: %w", err)
	}
	defer f.Close()

	// Write as cleartext JSON
	buf := new(bytes.Buffer)
	if err := insecurecleartextkeyset.Write(handle, keyset.NewJSONWriter(buf)); err != nil {
		return fmt.Errorf("serialize keyset: %w", err)
	}

	if _, err := f.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write keyset: %w", err)
	}

	return nil
}

// AddKeyToKeyset adds a new key to an existing keyset.
func AddKeyToKeyset(keysetPath string, setPrimary bool) error {
	// Load existing keyset
	handle, err := loadKeyset(keysetPath, "")
	if err != nil {
		return fmt.Errorf("load keyset: %w", err)
	}

	// Add new key
	manager := keyset.NewManagerFromHandle(handle)
	keyID, err := manager.Add(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	if err != nil {
		return fmt.Errorf("add key: %w", err)
	}

	if setPrimary {
		if err := manager.SetPrimary(keyID); err != nil {
			return fmt.Errorf("set primary: %w", err)
		}
	}

	// Get updated handle
	newHandle, err := manager.Handle()
	if err != nil {
		return fmt.Errorf("get handle: %w", err)
	}

	// Write back to file
	f, err := os.Create(keysetPath)
	if err != nil {
		return fmt.Errorf("create keyset file: %w", err)
	}
	defer f.Close()

	buf := new(bytes.Buffer)
	if err := insecurecleartextkeyset.Write(newHandle, keyset.NewJSONWriter(buf)); err != nil {
		return fmt.Errorf("serialize keyset: %w", err)
	}

	if _, err := f.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write keyset: %w", err)
	}

	return nil
}

// RotateKeyset adds a new primary key to the keyset.
func RotateKeyset(keysetPath string) error {
	return RotateKeysetWithOptions(keysetPath, -1)
}

// RotateKeysetWithOptions adds a new primary key and optionally disables old keys.
// keepOld specifies how many old keys to keep enabled (-1 = keep all).
func RotateKeysetWithOptions(keysetPath string, keepOld int) error {
	// Load existing keyset
	handle, err := loadKeyset(keysetPath, "")
	if err != nil {
		return fmt.Errorf("load keyset: %w", err)
	}

	// Add new key
	manager := keyset.NewManagerFromHandle(handle)
	keyID, err := manager.Add(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	if err != nil {
		return fmt.Errorf("add key: %w", err)
	}

	// Get old primary before setting new one
	oldPrimaryID := handle.KeysetInfo().PrimaryKeyId

	// Set new key as primary
	if err := manager.SetPrimary(keyID); err != nil {
		return fmt.Errorf("set primary: %w", err)
	}

	// Disable old keys if keepOld is specified
	if keepOld >= 0 {
		info := handle.KeysetInfo()
		enabledKeys := []uint32{}

		// Collect enabled keys (excluding the new primary)
		for _, k := range info.KeyInfo {
			if k.Status == tinkpb.KeyStatusType_ENABLED && k.KeyId != keyID {
				enabledKeys = append(enabledKeys, k.KeyId)
			}
		}

		// Sort by key ID (older keys typically have lower IDs)
		// Keep the most recent ones (highest IDs)
		if len(enabledKeys) > keepOld {
			// Simple approach: keep the most recent keys by ID
			// Note: This assumes newer keys have higher IDs which is typical
			toDisable := len(enabledKeys) - keepOld
			for i := 0; i < toDisable; i++ {
				// Disable oldest keys first (lowest IDs)
				minID := enabledKeys[0]
				minIdx := 0
				for j, id := range enabledKeys {
					if id < minID && id != oldPrimaryID {
						minID = id
						minIdx = j
					}
				}

				if err := manager.Disable(minID); err != nil {
					return fmt.Errorf("disable key %d: %w", minID, err)
				}

				// Remove from slice
				enabledKeys = append(enabledKeys[:minIdx], enabledKeys[minIdx+1:]...)
			}
		}
	}

	// Get updated handle
	newHandle, err := manager.Handle()
	if err != nil {
		return fmt.Errorf("get handle: %w", err)
	}

	// Write back to file
	f, err := os.Create(keysetPath)
	if err != nil {
		return fmt.Errorf("create keyset file: %w", err)
	}
	defer f.Close()

	buf := new(bytes.Buffer)
	if err := insecurecleartextkeyset.Write(newHandle, keyset.NewJSONWriter(buf)); err != nil {
		return fmt.Errorf("serialize keyset: %w", err)
	}

	if _, err := f.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write keyset: %w", err)
	}

	return nil
}

// GenerateKeysetFromPassword creates a deterministic keyset from a password.
// The same password will always produce the same keyset.
func GenerateKeysetFromPassword(outputPath string, password []byte, params KDFParams) error {
	// Derive key material from password
	derived := DeriveKeyFromPassword(password, params)
	keyMaterial := derived[:32]
	keyID := DeriveKeyID(derived)

	// Build Tink keyset with deterministic key material
	keysetData := buildStreamingAEADKeyset(keyMaterial, keyID)

	// Create envelope with KDF params (salt not stored - derived from password)
	envelope := &KeysetEnvelope{
		Version: 1,
		KDF:     &params,
		Keyset:  keysetData,
	}

	return WriteKeysetEnvelope(outputPath, envelope)
}

// buildStreamingAEADKeyset creates a Tink keyset JSON with the given key material.
// This constructs the structure expected by Tink for AES256-GCM-HKDF-4KB.
func buildStreamingAEADKeyset(keyMaterial []byte, keyID uint32) json.RawMessage {
	// Build AesGcmHkdfStreamingKey protobuf manually
	// Structure: params (segment_size=4096, derived_key_size=32, hash=SHA256) + key_value
	keyValueProto := buildAesGcmHkdfStreamingKeyProto(keyMaterial)
	keyValueBase64 := base64.StdEncoding.EncodeToString(keyValueProto)

	// Build keyset JSON
	keyset := map[string]interface{}{
		"primaryKeyId": keyID,
		"key": []map[string]interface{}{
			{
				"keyData": map[string]interface{}{
					"typeUrl":         "type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey",
					"value":           keyValueBase64,
					"keyMaterialType": "SYMMETRIC",
				},
				"status":           "ENABLED",
				"keyId":            keyID,
				"outputPrefixType": "RAW",
			},
		},
	}

	data, _ := json.Marshal(keyset)
	return data
}

// buildAesGcmHkdfStreamingKeyProto builds the protobuf bytes for AesGcmHkdfStreamingKey.
// Format: version=0, params{ciphertext_segment_size=4096, derived_key_size=32, hkdf_hash_type=SHA256}, key_value
func buildAesGcmHkdfStreamingKeyProto(keyMaterial []byte) []byte {
	// Protobuf wire format:
	// Field 2 (params): tag=0x12 (field 2, length-delimited), length, content
	// Field 3 (key_value): tag=0x1a (field 3, length-delimited), length, content
	//
	// AesGcmHkdfStreamingParams:
	// Field 1 (ciphertext_segment_size): 4096 = 0x1000, varint = 0x80 0x20
	// Field 2 (derived_key_size): 32 = 0x20
	// Field 3 (hkdf_hash_type): SHA256 = 3

	// Params content: 08 80 20 10 20 18 03
	// - 08 = field 1, varint
	// - 80 20 = 4096 (varint encoding)
	// - 10 = field 2, varint
	// - 20 = 32
	// - 18 = field 3, varint
	// - 03 = SHA256 (enum value 3)
	params := []byte{0x08, 0x80, 0x20, 0x10, 0x20, 0x18, 0x03}

	// Build full protobuf
	proto := make([]byte, 0, 2+len(params)+2+len(keyMaterial))

	// Field 2 (params): tag + length + content
	proto = append(proto, 0x12)                // tag for field 2, length-delimited
	proto = append(proto, byte(len(params)))   // length
	proto = append(proto, params...)           // content

	// Field 3 (key_value): tag + length + content
	proto = append(proto, 0x1a)                   // tag for field 3, length-delimited
	proto = append(proto, byte(len(keyMaterial))) // length (32)
	proto = append(proto, keyMaterial...)         // content

	return proto
}
