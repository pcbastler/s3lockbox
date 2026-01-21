package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"s3lockbox/internal/types"
)

// ContentEncryptor handles chunk-based content encryption using AES-256-GCM.
type ContentEncryptor interface {
	// Encrypt encrypts plaintext content, returning encrypted bytes.
	Encrypt(plaintext []byte) ([]byte, error)

	// Decrypt decrypts encrypted content, returning plaintext.
	Decrypt(ciphertext []byte) ([]byte, error)

	// EncryptReader returns a reader that encrypts on-the-fly.
	EncryptReader(r io.Reader) io.Reader

	// EncryptReaderNoHeader returns a reader that encrypts on-the-fly without
	// writing the 4-byte header. Used for multipart upload parts 2+.
	EncryptReaderNoHeader(r io.Reader) io.Reader

	// DecryptReader returns a reader that decrypts on-the-fly.
	DecryptReader(r io.Reader) io.Reader

	// DecryptRangeReader returns a reader for decrypting a range of encrypted chunks.
	// The source should contain encrypted chunks (without the 4-byte header).
	// startOffset is the byte offset within the first decrypted chunk to start reading.
	// length is the total number of plaintext bytes to return (-1 for all remaining).
	DecryptRangeReader(source io.Reader, startOffset int, length int64) io.Reader

	// ChunkSize returns the plaintext chunk size.
	ChunkSize() int

	// CalcEncryptedSize converts plaintext size to encrypted size.
	CalcEncryptedSize(plaintextSize int64) int64

	// CalcPlaintextSize converts encrypted size to plaintext size.
	CalcPlaintextSize(encryptedSize int64) int64
}

type contentEncryptor struct {
	key       []byte
	gcm       cipher.AEAD
	chunkSize int
}

// NewContentEncryptor creates a new content encryptor with the given 32-byte key.
// Uses the default chunk size from types.ChunkSize.
func NewContentEncryptor(key []byte) (ContentEncryptor, error) {
	return NewContentEncryptorWithChunkSize(key, types.ChunkSize)
}

// NewContentEncryptorWithChunkSize creates a new content encryptor with a custom chunk size.
func NewContentEncryptorWithChunkSize(key []byte, chunkSize int) (ContentEncryptor, error) {
	if len(key) != types.AES256KeySize {
		return nil, errors.New("key must be 32 bytes")
	}
	if chunkSize <= 0 {
		chunkSize = types.ChunkSize
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return &contentEncryptor{
		key:       key,
		gcm:       gcm,
		chunkSize: chunkSize,
	}, nil
}

// ChunkSize returns the plaintext chunk size.
func (c *contentEncryptor) ChunkSize() int {
	return c.chunkSize
}

// CalcEncryptedSize converts plaintext size to encrypted size.
func (c *contentEncryptor) CalcEncryptedSize(plaintextSize int64) int64 {
	return CalcEncryptedSizeWithChunk(plaintextSize, c.chunkSize)
}

// CalcPlaintextSize converts encrypted size to plaintext size.
func (c *contentEncryptor) CalcPlaintextSize(encryptedSize int64) int64 {
	return CalcPlaintextSizeWithChunk(encryptedSize, c.chunkSize)
}

// Encrypt encrypts the entire plaintext using chunk-based encryption.
func (c *contentEncryptor) Encrypt(plaintext []byte) ([]byte, error) {
	// Calculate output size
	numChunks := (len(plaintext) + c.chunkSize - 1) / c.chunkSize
	if numChunks == 0 {
		numChunks = 1 // At least one chunk for empty content
	}
	outputSize := types.HeaderSize + numChunks*(c.chunkSize+types.ChunkOverhead)

	output := make([]byte, 0, outputSize)

	// Write header (chunk size as uint32)
	header := make([]byte, types.HeaderSize)
	binary.BigEndian.PutUint32(header, uint32(c.chunkSize))
	output = append(output, header...)

	// Handle empty content
	if len(plaintext) == 0 {
		chunk, err := c.encryptChunk([]byte{})
		if err != nil {
			return nil, err
		}
		output = append(output, chunk...)
		return output, nil
	}

	// Encrypt chunks
	for i := 0; i < len(plaintext); i += c.chunkSize {
		end := i + c.chunkSize
		if end > len(plaintext) {
			end = len(plaintext)
		}

		chunk, err := c.encryptChunk(plaintext[i:end])
		if err != nil {
			return nil, err
		}
		output = append(output, chunk...)
	}

	return output, nil
}

// Decrypt decrypts encrypted content.
func (c *contentEncryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < types.HeaderSize {
		return nil, errors.New("ciphertext too short: missing header")
	}

	// Read header - chunk size is stored in the encrypted content for backward compatibility
	chunkSize := binary.BigEndian.Uint32(ciphertext[:types.HeaderSize])
	if chunkSize == 0 || chunkSize > 16*1024*1024 { // Max 16MB
		return nil, errors.New("invalid chunk size in header")
	}

	// Must have at least one chunk (header + minimum chunk overhead)
	if len(ciphertext) < types.HeaderSize+types.ChunkOverhead {
		return nil, errors.New("ciphertext too short: missing chunk data")
	}

	pos := types.HeaderSize
	var output []byte

	for pos < len(ciphertext) {
		// Each encrypted chunk: nonce (12) + ciphertext (variable) + tag (16)
		// Minimum chunk size is nonce + tag = 28 bytes
		if pos+types.ChunkOverhead > len(ciphertext) {
			return nil, errors.New("incomplete chunk")
		}

		// Find chunk end
		remaining := len(ciphertext) - pos
		encChunkSize := int(chunkSize) + types.ChunkOverhead
		if remaining < encChunkSize {
			encChunkSize = remaining
		}

		chunk, err := c.decryptChunk(ciphertext[pos : pos+encChunkSize])
		if err != nil {
			return nil, err
		}
		output = append(output, chunk...)
		pos += encChunkSize
	}

	return output, nil
}

// encryptChunk encrypts a single chunk with a random nonce.
// Format: nonce(12) + ciphertext + tag(16)
func (c *contentEncryptor) encryptChunk(plaintext []byte) ([]byte, error) {
	// Generate random nonce
	nonce := make([]byte, types.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	// Encrypt: nonce + ciphertext + tag
	ciphertext := c.gcm.Seal(nil, nonce, plaintext, nil)

	// Output: nonce || ciphertext (includes tag)
	output := make([]byte, types.NonceSize+len(ciphertext))
	copy(output[:types.NonceSize], nonce)
	copy(output[types.NonceSize:], ciphertext)

	return output, nil
}

// decryptChunk decrypts a single chunk.
// Expected format: nonce(12) + ciphertext + tag(16)
func (c *contentEncryptor) decryptChunk(chunk []byte) ([]byte, error) {
	if len(chunk) < types.ChunkOverhead {
		return nil, errors.New("chunk too short")
	}

	nonce := chunk[:types.NonceSize]
	ciphertext := chunk[types.NonceSize:]

	plaintext, err := c.gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed: authentication error")
	}

	return plaintext, nil
}

// EncryptReader returns a reader that encrypts on-the-fly.
func (c *contentEncryptor) EncryptReader(r io.Reader) io.Reader {
	return &encryptingReader{
		source:    r,
		encryptor: c,
		buffer:    new(bytes.Buffer),
	}
}

// EncryptReaderNoHeader returns a reader that encrypts on-the-fly without the header.
// Used for multipart upload parts 2+ where only the first part should have the header.
func (c *contentEncryptor) EncryptReaderNoHeader(r io.Reader) io.Reader {
	return &encryptingReader{
		source:     r,
		encryptor:  c,
		buffer:     new(bytes.Buffer),
		headerDone: true, // Skip header writing
	}
}

// DecryptReader returns a reader that decrypts on-the-fly.
func (c *contentEncryptor) DecryptReader(r io.Reader) io.Reader {
	return &decryptingReader{
		source:    r,
		encryptor: c,
		buffer:    new(bytes.Buffer),
	}
}

// DecryptRangeReader returns a reader for decrypting a range of encrypted chunks.
// The source should contain encrypted chunks (without the 4-byte header).
// startOffset is the byte offset within the first decrypted chunk to start reading.
// length is the total number of plaintext bytes to return (-1 for all remaining).
func (c *contentEncryptor) DecryptRangeReader(source io.Reader, startOffset int, length int64) io.Reader {
	return &rangeDecryptingReader{
		source:      source,
		encryptor:   c,
		buffer:      new(bytes.Buffer),
		startOffset: startOffset,
		remaining:   length,
		firstChunk:  true,
	}
}

// encryptingReader wraps an io.Reader with encryption.
type encryptingReader struct {
	source     io.Reader
	encryptor  *contentEncryptor
	buffer     *bytes.Buffer
	chunkBuf   []byte // reusable buffer for reading source chunks
	headerDone bool
	done       bool
	err        error
}

func (r *encryptingReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	chunkSize := r.encryptor.chunkSize

	// Write header first
	if !r.headerDone {
		header := make([]byte, types.HeaderSize)
		binary.BigEndian.PutUint32(header, uint32(chunkSize))
		r.buffer.Write(header)
		r.headerDone = true
	}

	// Fill buffer if needed
	for r.buffer.Len() < len(p) && !r.done {
		// Lazy init reusable chunk buffer
		if r.chunkBuf == nil {
			r.chunkBuf = make([]byte, chunkSize)
		}
		n, err := io.ReadFull(r.source, r.chunkBuf)

		if n > 0 {
			encrypted, encErr := r.encryptor.encryptChunk(r.chunkBuf[:n])
			if encErr != nil {
				r.err = encErr
				return 0, encErr
			}
			r.buffer.Write(encrypted)
		}

		if err == io.EOF || err == io.ErrUnexpectedEOF {
			r.done = true
			// If we read nothing and it's EOF, write empty chunk
			if n == 0 && r.buffer.Len() == types.HeaderSize {
				encrypted, encErr := r.encryptor.encryptChunk([]byte{})
				if encErr != nil {
					r.err = encErr
					return 0, encErr
				}
				r.buffer.Write(encrypted)
			}
		} else if err != nil {
			r.err = err
			return 0, err
		}
	}

	// Read from buffer
	n, err := r.buffer.Read(p)
	if err == io.EOF && r.done {
		return n, io.EOF
	}
	return n, nil
}

// decryptingReader wraps an io.Reader with decryption.
// All chunks except the last are exactly encChunkSize bytes.
// The last chunk is smaller and detected via io.ErrUnexpectedEOF.
type decryptingReader struct {
	source     io.Reader
	encryptor  *contentEncryptor
	buffer     *bytes.Buffer
	chunkBuf   []byte // reusable buffer for reading encrypted chunks
	chunkSize  uint32
	headerDone bool
	done       bool
	err        error
}

func (r *decryptingReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	// Read header first
	if !r.headerDone {
		header := make([]byte, types.HeaderSize)
		if _, err := io.ReadFull(r.source, header); err != nil {
			r.err = err
			return 0, err
		}
		r.chunkSize = binary.BigEndian.Uint32(header)
		r.headerDone = true
	}

	encChunkSize := int(r.chunkSize) + types.ChunkOverhead

	// Fill buffer if needed
	for r.buffer.Len() < len(p) && !r.done {
		// Lazy init reusable chunk buffer
		if r.chunkBuf == nil {
			r.chunkBuf = make([]byte, encChunkSize)
		}

		// Read exactly one encrypted chunk
		n, err := io.ReadFull(r.source, r.chunkBuf[:encChunkSize])

		if n > 0 {
			// Decrypt the chunk (full chunk or last partial chunk)
			decrypted, decErr := r.encryptor.decryptChunk(r.chunkBuf[:n])
			if decErr != nil {
				r.err = decErr
				return 0, decErr
			}
			r.buffer.Write(decrypted)
		}

		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// EOF = no more data, ErrUnexpectedEOF = last chunk was smaller than full size
			r.done = true
		} else if err != nil {
			r.err = err
			return 0, err
		}
	}

	// Read from buffer
	n, err := r.buffer.Read(p)
	if err == io.EOF && r.done {
		return n, io.EOF
	}
	return n, nil
}

// rangeDecryptingReader decrypts chunks on-the-fly for range requests.
// It handles skipping bytes at the start and limiting total output.
// All chunks except the last are exactly encChunkSize bytes.
type rangeDecryptingReader struct {
	source      io.Reader
	encryptor   *contentEncryptor
	buffer      *bytes.Buffer
	chunkBuf    []byte // reusable buffer for reading encrypted chunks
	startOffset int    // bytes to skip in first chunk
	remaining   int64  // bytes left to return (-1 = unlimited)
	firstChunk  bool
	done        bool
	err         error
}

func (r *rangeDecryptingReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	// Only return EOF if we've consumed all remaining bytes
	if r.remaining == 0 {
		return 0, io.EOF
	}

	encChunkSize := r.encryptor.chunkSize + types.ChunkOverhead

	// Fill buffer if needed
	for r.buffer.Len() < len(p) && !r.done {
		// Lazy init reusable chunk buffer
		if r.chunkBuf == nil {
			r.chunkBuf = make([]byte, encChunkSize)
		}

		// Read exactly one encrypted chunk
		n, err := io.ReadFull(r.source, r.chunkBuf[:encChunkSize])

		if n > 0 {
			// Decrypt the chunk (full chunk or last partial chunk)
			decrypted, decErr := r.encryptor.decryptChunk(r.chunkBuf[:n])
			if decErr != nil {
				r.err = decErr
				return 0, decErr
			}

			// Handle first chunk: skip startOffset bytes
			if r.firstChunk {
				r.firstChunk = false
				if r.startOffset > 0 {
					if r.startOffset >= len(decrypted) {
						// Skip entire chunk (shouldn't happen with correct range calc)
						r.startOffset -= len(decrypted)
						continue
					}
					decrypted = decrypted[r.startOffset:]
					r.startOffset = 0
				}
			}

			r.buffer.Write(decrypted)
		}

		if err == io.EOF || err == io.ErrUnexpectedEOF {
			r.done = true
		} else if err != nil {
			r.err = err
			return 0, err
		}
	}

	// Determine how much to read
	toRead := len(p)
	if r.remaining >= 0 && int64(toRead) > r.remaining {
		toRead = int(r.remaining)
	}
	if toRead > r.buffer.Len() {
		toRead = r.buffer.Len()
	}

	if toRead == 0 {
		if r.done {
			return 0, io.EOF
		}
		return 0, nil
	}

	// Read from buffer
	n, _ := r.buffer.Read(p[:toRead])

	if r.remaining >= 0 {
		r.remaining -= int64(n)
		if r.remaining <= 0 {
			r.done = true
		}
	}

	return n, nil
}
