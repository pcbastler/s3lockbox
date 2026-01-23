package encryption

import (
	"io"

	"s3lockbox/internal/crypto"
)

// Orchestrator coordinates path, content, and metadata encryption.
// It provides a unified API for all encryption operations using Tink Streaming AEAD.
type Orchestrator struct {
	pathCrypto crypto.PathEncryptor
	tinkCrypto *crypto.TinkContentEncryptor
	metaCrypto crypto.MetadataEncryptor
	aad        []byte // Associated authenticated data for content encryption
}

// NewOrchestrator creates an Orchestrator with Tink-based content encryption.
func NewOrchestrator(
	pathCrypto crypto.PathEncryptor,
	tinkCrypto *crypto.TinkContentEncryptor,
	metaCrypto crypto.MetadataEncryptor,
	aad []byte,
) *Orchestrator {
	return &Orchestrator{
		pathCrypto: pathCrypto,
		tinkCrypto: tinkCrypto,
		metaCrypto: metaCrypto,
		aad:        aad,
	}
}

// Path encryption

// EncryptPath converts a plaintext path to encrypted form.
func (o *Orchestrator) EncryptPath(path string) (string, error) {
	return o.pathCrypto.Encrypt(path)
}

// DecryptPath converts an encrypted path back to plaintext.
func (o *Orchestrator) DecryptPath(encryptedPath string) (string, error) {
	return o.pathCrypto.Decrypt(encryptedPath)
}

// EncryptPrefix encrypts a path prefix for LIST operations.
func (o *Orchestrator) EncryptPrefix(prefix string) (string, error) {
	return o.pathCrypto.EncryptPrefix(prefix)
}

// Content encryption (Tink Streaming AEAD)

// EncryptReader returns a reader that encrypts on-the-fly with Tink header.
func (o *Orchestrator) EncryptReader(r io.Reader) io.Reader {
	return o.tinkCrypto.EncryptReader(r, o.aad)
}

// NewEncryptingWriter returns a Tink encrypting writer.
func (o *Orchestrator) NewEncryptingWriter(w io.Writer) (io.WriteCloser, error) {
	return o.tinkCrypto.NewEncryptingWriter(w, o.aad)
}

// DecryptReader returns a reader that decrypts on-the-fly.
func (o *Orchestrator) DecryptReader(r io.Reader) (io.Reader, error) {
	return o.tinkCrypto.DecryptReader(r, o.aad)
}

// DecryptRangeFromReaderAt decrypts a specific byte range using random access.
// This is more efficient than streaming for range requests.
func (o *Orchestrator) DecryptRangeFromReaderAt(
	source io.ReaderAt,
	plaintextStart, plaintextEnd int64,
	totalEncryptedSize int64,
) (io.Reader, error) {
	return o.tinkCrypto.DecryptRangeFromReaderAt(source, o.aad, plaintextStart, plaintextEnd, totalEncryptedSize)
}

// Encrypt encrypts plaintext and returns the ciphertext including Tink header.
func (o *Orchestrator) Encrypt(plaintext []byte) ([]byte, error) {
	return o.tinkCrypto.Encrypt(plaintext, o.aad)
}

// Decrypt decrypts ciphertext and returns the plaintext.
func (o *Orchestrator) Decrypt(ciphertext []byte) ([]byte, error) {
	return o.tinkCrypto.Decrypt(ciphertext, o.aad)
}

// Metadata encryption

// EncryptMetadata encrypts metadata map and returns base64-encoded ciphertext.
func (o *Orchestrator) EncryptMetadata(metadata map[string]string) (string, error) {
	return o.metaCrypto.Encrypt(metadata)
}

// DecryptMetadata decrypts base64-encoded ciphertext and returns metadata map.
func (o *Orchestrator) DecryptMetadata(encrypted string) (map[string]string, error) {
	return o.metaCrypto.Decrypt(encrypted)
}

// Size calculations

// SegmentSize returns the Tink plaintext segment size (4KB).
func (o *Orchestrator) SegmentSize() int {
	return o.tinkCrypto.SegmentSize()
}

// ChunkSize returns the segment size (alias for backward compatibility).
func (o *Orchestrator) ChunkSize() int {
	return o.tinkCrypto.SegmentSize()
}

// CalcEncryptedSize converts plaintext size to encrypted size.
func (o *Orchestrator) CalcEncryptedSize(plaintextSize int64) int64 {
	return o.tinkCrypto.CalcEncryptedSize(plaintextSize)
}

// CalcPlaintextSize converts encrypted size to plaintext size.
func (o *Orchestrator) CalcPlaintextSize(encryptedSize int64) int64 {
	return o.tinkCrypto.CalcPlaintextSize(encryptedSize)
}

// Range calculations

// CalculateRangeInfo determines which segments are needed for a plaintext range.
func (o *Orchestrator) CalculateRangeInfo(plaintextStart, plaintextEnd, totalPlaintextSize int64) crypto.RangeInfo {
	return o.tinkCrypto.CalculateRangeInfo(plaintextStart, plaintextEnd, totalPlaintextSize)
}

// Tink-specific accessors for multipart uploads

// MasterKey returns the raw key material for manual segment encryption.
func (o *Orchestrator) MasterKey() []byte {
	return o.tinkCrypto.MasterKey()
}

// AAD returns the associated authenticated data.
func (o *Orchestrator) AAD() []byte {
	return o.aad
}

// TinkContentEncryptor returns the underlying Tink encryptor.
func (o *Orchestrator) TinkContentEncryptor() *crypto.TinkContentEncryptor {
	return o.tinkCrypto
}
