package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"strings"

	"s3lockbox/internal/types"
)

// PathEncryptor handles deterministic path encryption.
type PathEncryptor interface {
	// Encrypt converts a plaintext path to encrypted form.
	Encrypt(path string) (string, error)

	// Decrypt converts an encrypted path back to plaintext.
	Decrypt(encryptedPath string) (string, error)

	// EncryptPrefix encrypts a path prefix for LIST operations.
	// Trailing slash is preserved but not encrypted.
	EncryptPrefix(prefix string) (string, error)
}

// pathEncryptor implements PathEncryptor using AES-CTR with deterministic IV.
// We use a deterministic mode: IV = HMAC(key, context)[:16]
type pathEncryptor struct {
	key    []byte
	block  cipher.Block
}

// NewPathEncryptor creates a new path encryptor with the given 32-byte key.
func NewPathEncryptor(key []byte) (PathEncryptor, error) {
	if len(key) != types.AES256KeySize {
		return nil, errors.New("key must be 32 bytes")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return &pathEncryptor{
		key:   key,
		block: block,
	}, nil
}

// Encrypt encrypts a path segment by segment.
// S3 keys should not have leading slashes.
func (p *pathEncryptor) Encrypt(path string) (string, error) {
	if path == "" {
		return "", nil
	}

	if len(path) > types.MaxPathLength {
		return "", types.ErrPathTooLong
	}

	segments := splitPath(path)
	if len(segments) == 0 {
		return "", nil
	}

	encrypted := make([]string, len(segments))
	var parentHash []byte

	for i, segment := range segments {
		enc, err := p.encryptSegment(segment, i, parentHash)
		if err != nil {
			return "", err
		}
		encrypted[i] = enc
		parentHash = computeParentHash(segment)
	}

	return strings.Join(encrypted, "/"), nil
}

// Decrypt decrypts an encrypted path.
// S3 keys should not have leading slashes.
func (p *pathEncryptor) Decrypt(encryptedPath string) (string, error) {
	if encryptedPath == "" {
		return "", nil
	}

	segments := splitPath(encryptedPath)
	if len(segments) == 0 {
		return "", nil
	}

	decrypted := make([]string, len(segments))
	var parentHash []byte

	for i, segment := range segments {
		dec, err := p.decryptSegment(segment, i, parentHash)
		if err != nil {
			return "", err
		}
		decrypted[i] = dec
		parentHash = computeParentHash(dec)
	}

	return strings.Join(decrypted, "/"), nil
}

// EncryptPrefix encrypts a prefix, preserving trailing slash.
func (p *pathEncryptor) EncryptPrefix(prefix string) (string, error) {
	if prefix == "" {
		return "", nil
	}

	hasTrailingSlash := strings.HasSuffix(prefix, "/")

	// Remove trailing slash for encryption
	path := strings.TrimSuffix(prefix, "/")

	encrypted, err := p.Encrypt(path)
	if err != nil {
		return "", err
	}

	// Restore trailing slash
	if hasTrailingSlash && !strings.HasSuffix(encrypted, "/") {
		encrypted += "/"
	}

	return encrypted, nil
}

// encryptSegment encrypts a single path segment with context.
func (p *pathEncryptor) encryptSegment(segment string, depth int, parentHash []byte) (string, error) {
	if segment == "" {
		return "", nil
	}

	// Build context: segment || depth || parentHash
	input := buildContext(segment, depth, parentHash)

	// Derive deterministic IV from context
	iv := p.deriveIV(input)

	// Encrypt using AES-CTR
	ciphertext := make([]byte, len(input))
	stream := cipher.NewCTR(p.block, iv)
	stream.XORKeyStream(ciphertext, input)

	// Encode as Base62
	return Base62Encode(ciphertext), nil
}

// decryptSegment decrypts a single encrypted path segment.
func (p *pathEncryptor) decryptSegment(encoded string, depth int, parentHash []byte) (string, error) {
	if encoded == "" {
		return "", nil
	}

	// Decode from Base62
	ciphertext, err := Base62Decode(encoded)
	if err != nil {
		return "", err
	}

	// We need to figure out the original plaintext length
	// The context adds: 1 byte (depth) + 8 bytes (parent hash) = 9 bytes
	// So plaintext = ciphertext - 9
	if len(ciphertext) < 9 {
		return "", errors.New("invalid encrypted segment: too short")
	}

	// First decrypt with a placeholder to get the IV
	// We derive IV from context, but context includes plaintext...
	// This is a chicken-and-egg problem with deterministic encryption.
	//
	// Solution: Store the IV deterministically based on depth + parentHash only,
	// then the plaintext is recoverable.

	// Derive IV from depth + parentHash (not including plaintext)
	ivInput := make([]byte, 1+types.ContextHashSize)
	ivInput[0] = byte(depth)
	if len(parentHash) > 0 {
		copy(ivInput[1:], parentHash)
	}
	iv := p.deriveIVSimple(ivInput)

	// Decrypt
	plaintext := make([]byte, len(ciphertext))
	stream := cipher.NewCTR(p.block, iv)
	stream.XORKeyStream(plaintext, ciphertext)

	// Remove context suffix (depth + parentHash)
	if len(plaintext) < 1+types.ContextHashSize {
		return "", errors.New("decrypted segment too short")
	}

	segmentBytes := plaintext[:len(plaintext)-(1+types.ContextHashSize)]
	return string(segmentBytes), nil
}

// buildContext creates the encryption input: segment || depth || parentHash
func buildContext(segment string, depth int, parentHash []byte) []byte {
	segBytes := []byte(segment)

	// context = segment + depth (1 byte) + parentHash (8 bytes)
	context := make([]byte, len(segBytes)+1+types.ContextHashSize)
	copy(context, segBytes)
	context[len(segBytes)] = byte(depth)
	if len(parentHash) > 0 {
		copy(context[len(segBytes)+1:], parentHash)
	}

	return context
}

// deriveIV creates a deterministic IV from the full context.
// We need IV to be derived from depth + parentHash only for decryption to work.
func (p *pathEncryptor) deriveIV(context []byte) []byte {
	// Use only the context suffix (depth + parentHash) for IV derivation
	// This allows decryption without knowing plaintext
	if len(context) < 1+types.ContextHashSize {
		// Short context, hash the whole thing
		h := sha256.Sum256(append(p.key, context...))
		return h[:aes.BlockSize]
	}

	// Extract depth + parentHash from end of context
	suffix := context[len(context)-(1+types.ContextHashSize):]
	return p.deriveIVSimple(suffix)
}

// deriveIVSimple derives IV from depth + parentHash.
func (p *pathEncryptor) deriveIVSimple(input []byte) []byte {
	h := sha256.Sum256(append(p.key, input...))
	return h[:aes.BlockSize]
}

// computeParentHash computes the context hash for the next segment.
func computeParentHash(segment string) []byte {
	h := sha256.Sum256([]byte(segment))
	return h[:types.ContextHashSize]
}

// splitPath splits a path into non-empty segments.
func splitPath(path string) []string {
	parts := strings.Split(path, "/")
	segments := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			segments = append(segments, p)
		}
	}
	return segments
}
