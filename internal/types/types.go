// Package types defines shared constants and types used across the s3lockbox proxy.
package types

import (
	"fmt"
	"time"
)

// Encryption constants
const (
	// ChunkSize is the plaintext size per chunk (64 KB)
	ChunkSize = 64 * 1024

	// NonceSize is the GCM nonce size in bytes
	NonceSize = 12

	// TagSize is the GCM authentication tag size in bytes
	TagSize = 16

	// HeaderSize is the chunk size header in bytes
	HeaderSize = 4

	// ChunkOverhead is the encryption overhead per chunk (nonce + tag)
	ChunkOverhead = NonceSize + TagSize

	// EncryptedChunkSize is the total size of one encrypted chunk
	EncryptedChunkSize = ChunkSize + ChunkOverhead

	// MaxPathLength is the maximum plaintext path length
	MaxPathLength = 760

	// ContextHashSize is the truncated parent hash size for path context
	ContextHashSize = 8

	// AES256KeySize is the required key size for AES-256
	AES256KeySize = 32
)

// S3Object represents an object in listing responses.
type S3Object struct {
	Key          string
	Size         int64
	LastModified time.Time
	ETag         string
}

// ListResult represents a ListObjects response.
type ListResult struct {
	Objects       []S3Object
	CommonPrefixes []string
	IsTruncated   bool
	NextToken     string
}

// ObjectMeta contains object metadata.
type ObjectMeta struct {
	Size         int64
	ContentType  string
	ETag         string
	LastModified time.Time
	Metadata     map[string]string // Custom metadata from x-amz-meta-* headers
}

// CompletedPart represents a completed multipart upload part.
type CompletedPart struct {
	PartNumber int
	ETag       string
}

// ProxyError represents an S3-compatible error response.
type ProxyError struct {
	Code       string
	Message    string
	HTTPStatus int
	Cause      error
}

func (e *ProxyError) Error() string {
	if e.Cause != nil {
		return e.Message + ": " + e.Cause.Error()
	}
	return e.Message
}

func (e *ProxyError) Unwrap() error {
	return e.Cause
}

// Predefined errors
var (
	ErrNoSuchKey = &ProxyError{
		Code:       "NoSuchKey",
		Message:    "The specified key does not exist",
		HTTPStatus: 404,
	}
	ErrNoSuchBucket = &ProxyError{
		Code:       "NoSuchBucket",
		Message:    "The specified bucket does not exist",
		HTTPStatus: 404,
	}
	ErrAccessDenied = &ProxyError{
		Code:       "AccessDenied",
		Message:    "Access denied",
		HTTPStatus: 403,
	}
	ErrInvalidRequest = &ProxyError{
		Code:       "InvalidRequest",
		Message:    "Invalid request",
		HTTPStatus: 400,
	}
	ErrPathTooLong = &ProxyError{
		Code:       "KeyTooLongError",
		Message:    "The specified key is too long",
		HTTPStatus: 400,
	}
	ErrInternalError = &ProxyError{
		Code:       "InternalError",
		Message:    "Internal server error",
		HTTPStatus: 500,
	}
	ErrInvalidRange = &ProxyError{
		Code:       "InvalidRange",
		Message:    "The requested range is not satisfiable",
		HTTPStatus: 416,
	}
	ErrPresignExpired = &ProxyError{
		Code:       "AccessDenied",
		Message:    "Request has expired",
		HTTPStatus: 403,
	}
	ErrPresignInvalid = &ProxyError{
		Code:       "SignatureDoesNotMatch",
		Message:    "The request signature does not match",
		HTTPStatus: 403,
	}
	ErrEntityTooSmall = &ProxyError{
		Code:       "EntityTooSmall",
		Message:    "Your proposed upload is smaller than the minimum allowed size",
		HTTPStatus: 400,
	}
)

// NewProxyError creates a new ProxyError with a cause.
func NewProxyError(base *ProxyError, cause error) *ProxyError {
	return &ProxyError{
		Code:       base.Code,
		Message:    base.Message,
		HTTPStatus: base.HTTPStatus,
		Cause:      cause,
	}
}

// NewEntityTooSmallError creates an EntityTooSmall error with part details.
func NewEntityTooSmallError(partNumber int, partSize int, minSize int) *ProxyError {
	return &ProxyError{
		Code:       "EntityTooSmall",
		Message:    fmt.Sprintf("Part %d is too small (%d bytes, minimum %d bytes)", partNumber, partSize, minSize),
		HTTPStatus: 400,
	}
}
