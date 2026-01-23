package encryption

import (
	"io"

	"s3lockbox/internal/crypto"
)

// Orchestrator coordinates path, content, and metadata encryption.
// It provides a unified API for all encryption operations.
type Orchestrator struct {
	pathCrypto    crypto.PathEncryptor
	contentCrypto crypto.ContentEncryptor
	metaCrypto    crypto.MetadataEncryptor
	rangeCalc     *crypto.RangeCalculator
}

// NewOrchestrator creates an Orchestrator from individual encryptors.
func NewOrchestrator(
	pathCrypto crypto.PathEncryptor,
	contentCrypto crypto.ContentEncryptor,
	metaCrypto crypto.MetadataEncryptor,
) *Orchestrator {
	return &Orchestrator{
		pathCrypto:    pathCrypto,
		contentCrypto: contentCrypto,
		metaCrypto:    metaCrypto,
		rangeCalc:     crypto.NewRangeCalculator(contentCrypto.ChunkSize()),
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

// Content encryption

// EncryptReader returns a reader that encrypts on-the-fly with header.
func (o *Orchestrator) EncryptReader(r io.Reader) io.Reader {
	return o.contentCrypto.EncryptReader(r)
}

// EncryptReaderNoHeader returns a reader that encrypts without header.
// Used for multipart upload parts 2+.
func (o *Orchestrator) EncryptReaderNoHeader(r io.Reader) io.Reader {
	return o.contentCrypto.EncryptReaderNoHeader(r)
}

// DecryptReader returns a reader that decrypts on-the-fly.
func (o *Orchestrator) DecryptReader(r io.Reader) io.Reader {
	return o.contentCrypto.DecryptReader(r)
}

// DecryptRangeReader returns a reader for decrypting a range of encrypted chunks.
func (o *Orchestrator) DecryptRangeReader(source io.Reader, startOffset int, length int64) io.Reader {
	return o.contentCrypto.DecryptRangeReader(source, startOffset, length)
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

// ChunkSize returns the plaintext chunk size.
func (o *Orchestrator) ChunkSize() int {
	return o.contentCrypto.ChunkSize()
}

// CalcEncryptedSize converts plaintext size to encrypted size.
func (o *Orchestrator) CalcEncryptedSize(plaintextSize int64) int64 {
	return o.contentCrypto.CalcEncryptedSize(plaintextSize)
}

// CalcPlaintextSize converts encrypted size to plaintext size.
func (o *Orchestrator) CalcPlaintextSize(encryptedSize int64) int64 {
	return o.contentCrypto.CalcPlaintextSize(encryptedSize)
}

// Range calculations

// CalculateChunks determines which chunks contain the requested byte range.
func (o *Orchestrator) CalculateChunks(start, end int64) crypto.ChunkRange {
	return o.rangeCalc.CalculateChunks(start, end)
}

// EncryptedByteRange calculates the byte range in encrypted content.
func (o *Orchestrator) EncryptedByteRange(cr crypto.ChunkRange) (start, end int64) {
	return o.rangeCalc.EncryptedByteRange(cr)
}
