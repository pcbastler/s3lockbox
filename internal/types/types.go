// Package types defines shared constants and types used across the s3lockbox proxy.
package types

import (
	"fmt"
	"time"
)

// Common encryption constants
const (
	// MaxPathLength is the maximum plaintext path length
	MaxPathLength = 760

	// ContextHashSize is the truncated parent hash size for path context
	ContextHashSize = 8

	// AES256KeySize is the required key size for AES-256
	AES256KeySize = 32
)

// Tink Streaming AEAD constants
// Note: Tink's AES256GCMHKDF4KBKeyTemplate uses a ciphertext segment size of 4096 bytes.
// This means each segment contains 4096 - 16 (tag) = 4080 bytes of plaintext.
const (
	// TinkCiphertextSegmentSize is the ciphertext segment size (4KB in Tink 4KB template)
	TinkCiphertextSegmentSize = 4096

	// TinkTagSize is the GCM authentication tag size
	TinkTagSize = 16

	// TinkSegmentSize is the plaintext segment size (ciphertext - tag)
	TinkSegmentSize = TinkCiphertextSegmentSize - TinkTagSize // 4080 bytes

	// TinkHeaderSize is the Tink streaming header size (1 + 32 salt + 7 nonce prefix)
	TinkHeaderSize = 40

	// TinkSaltSize is the HKDF salt size
	TinkSaltSize = 32

	// TinkNoncePrefixSize is the nonce prefix size
	TinkNoncePrefixSize = 7

	// TinkEncryptedSegmentSize is the ciphertext segment size (same as TinkCiphertextSegmentSize)
	TinkEncryptedSegmentSize = TinkCiphertextSegmentSize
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
	Objects        []S3Object
	CommonPrefixes []string
	IsTruncated    bool
	NextToken      string
}

// ObjectVersion represents a specific version of an object.
type ObjectVersion struct {
	Key            string
	VersionId      string
	IsLatest       bool
	LastModified   time.Time
	ETag           string
	Size           int64
	IsDeleteMarker bool
}

// ListVersionsResult represents a ListObjectVersions response.
type ListVersionsResult struct {
	Versions            []ObjectVersion
	DeleteMarkers       []ObjectVersion
	CommonPrefixes      []string
	IsTruncated         bool
	NextKeyMarker       string
	NextVersionIdMarker string
}

// ObjectMeta contains object metadata.
type ObjectMeta struct {
	Size           int64
	ContentType    string
	ETag           string
	LastModified   time.Time
	Metadata       map[string]string // Custom metadata from x-amz-meta-* headers
	VersionId      string            // S3 version ID (empty if versioning not enabled)
	IsDeleteMarker bool              // True if this is a delete marker
}

// DeleteResult contains the result of a delete operation.
type DeleteResult struct {
	VersionId    string // Version ID of the deleted object or delete marker
	DeleteMarker bool   // True if a delete marker was created
}

// CompletedPart represents a completed multipart upload part.
type CompletedPart struct {
	PartNumber int
	ETag       string
}

// MultipartUploadInfo represents an in-progress multipart upload from S3.
type MultipartUploadInfo struct {
	Key       string
	UploadID  string
	Initiated time.Time
}

// Internal error codes for debugging (Format: PROXY-ERR-XXX)
const (
	ErrCodeBackendConnection   = "PROXY-ERR-001" // Backend connection failed
	ErrCodePathEncryption      = "PROXY-ERR-002" // Path encryption failed
	ErrCodeContentDecryption   = "PROXY-ERR-003" // Content decryption failed
	ErrCodeMultipartCorruption = "PROXY-ERR-004" // Multipart state corruption
	ErrCodeRangeCalculation    = "PROXY-ERR-005" // Range calculation error
	ErrCodePresignVerification = "PROXY-ERR-006" // Presign verification failed
	ErrCodeSignatureInvalid    = "PROXY-ERR-007" // AWS Signature invalid
	ErrCodeMetadataDecryption  = "PROXY-ERR-008" // Metadata decryption failed
	ErrCodeKeyNotFound         = "PROXY-ERR-009" // Encryption key not found
	ErrCodeAADMismatch         = "PROXY-ERR-010" // AAD verification failed
	ErrCodePathDecryption      = "PROXY-ERR-011" // Path decryption failed
	ErrCodeContentEncryption   = "PROXY-ERR-012" // Content encryption failed
	ErrCodeMetadataEncryption  = "PROXY-ERR-013" // Metadata encryption failed
	ErrCodeInvalidCopySource   = "PROXY-ERR-014" // Invalid copy source header
	ErrCodeLifecycleConfig     = "PROXY-ERR-015" // Lifecycle configuration error
)

// ProxyError represents an S3-compatible error response.
type ProxyError struct {
	Code       string // S3 error code (e.g., "NoSuchKey")
	Message    string // Human-readable message
	HTTPStatus int    // HTTP status code
	Internal   string // Internal error code for debugging (e.g., "PROXY-ERR-001")
	Cause      error  // Underlying error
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

// InternalCode returns the internal error code, or empty string if not set.
func (e *ProxyError) InternalCode() string {
	return e.Internal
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
		Internal:   ErrCodePathEncryption,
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
		Internal:   ErrCodeRangeCalculation,
	}
	ErrPresignExpired = &ProxyError{
		Code:       "AccessDenied",
		Message:    "Request has expired",
		HTTPStatus: 403,
		Internal:   ErrCodePresignVerification,
	}
	ErrPresignInvalid = &ProxyError{
		Code:       "SignatureDoesNotMatch",
		Message:    "The request signature does not match",
		HTTPStatus: 403,
		Internal:   ErrCodePresignVerification,
	}
	ErrEntityTooSmall = &ProxyError{
		Code:       "EntityTooSmall",
		Message:    "Your proposed upload is smaller than the minimum allowed size",
		HTTPStatus: 400,
	}
	// New errors for extended features
	ErrPreconditionFailed = &ProxyError{
		Code:       "PreconditionFailed",
		Message:    "At least one of the preconditions you specified did not hold",
		HTTPStatus: 412,
	}
	ErrNotImplemented = &ProxyError{
		Code:       "NotImplemented",
		Message:    "The requested functionality is not implemented",
		HTTPStatus: 501,
	}
	ErrNotModified = &ProxyError{
		Code:       "NotModified",
		Message:    "The resource has not been modified",
		HTTPStatus: 304,
	}
	ErrSignatureDoesNotMatch = &ProxyError{
		Code:       "SignatureDoesNotMatch",
		Message:    "The request signature we calculated does not match the signature you provided",
		HTTPStatus: 403,
		Internal:   ErrCodeSignatureInvalid,
	}
	ErrInvalidCopySource = &ProxyError{
		Code:       "InvalidArgument",
		Message:    "Copy source must be in the format /bucket/key",
		HTTPStatus: 400,
		Internal:   ErrCodeInvalidCopySource,
	}
	ErrMethodNotAllowed = &ProxyError{
		Code:       "MethodNotAllowed",
		Message:    "The specified method is not allowed against this resource",
		HTTPStatus: 405,
	}
)

// NewProxyError creates a new ProxyError with a cause, preserving the internal code.
func NewProxyError(base *ProxyError, cause error) *ProxyError {
	return &ProxyError{
		Code:       base.Code,
		Message:    base.Message,
		HTTPStatus: base.HTTPStatus,
		Internal:   base.Internal,
		Cause:      cause,
	}
}

// NewProxyErrorWithInternal creates a new ProxyError with a cause and internal code.
func NewProxyErrorWithInternal(base *ProxyError, internal string, cause error) *ProxyError {
	return &ProxyError{
		Code:       base.Code,
		Message:    base.Message,
		HTTPStatus: base.HTTPStatus,
		Internal:   internal,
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
