// Package proxy provides the HTTP proxy handlers and S3 operations.
package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// PresignService handles presigned URL generation and validation.
type PresignService interface {
	// Generate creates a presigned URL for an operation.
	// clientIP is used when IP binding is enabled.
	Generate(bucket, key, method string, expiresIn int, clientIP string) (string, error)

	// Validate checks if a presigned request is valid.
	// Returns bucket, key, allowed method, and whether the signature is valid.
	Validate(r *http.Request) (bucket, key, method string, valid bool)

	// IsPresigned checks if the request has presign query parameters.
	IsPresigned(r *http.Request) bool
}

type presignService struct {
	secret    []byte
	publicURL string
	maxExpiry int
	bindIP    bool
}

// Query parameter names
const (
	paramToken   = "X-Proxy-Token"
	paramExpires = "X-Proxy-Expires"
	paramMethod  = "X-Proxy-Method"
	paramBoundIP = "X-Proxy-IP"
)

// NewPresignService creates a presign service.
// If bindIP is true, presigned URLs will be bound to the client's IP address.
func NewPresignService(secret []byte, publicURL string, maxExpiry int, bindIP bool) PresignService {
	return &presignService{
		secret:    secret,
		publicURL: publicURL,
		maxExpiry: maxExpiry,
		bindIP:    bindIP,
	}
}

// Generate creates a presigned URL for accessing a resource.
// If IP binding is enabled, the clientIP will be included in the signature.
func (p *presignService) Generate(bucket, key, method string, expiresIn int, clientIP string) (string, error) {
	if expiresIn <= 0 || expiresIn > p.maxExpiry {
		expiresIn = p.maxExpiry
	}

	expires := time.Now().Unix() + int64(expiresIn)

	// Generate HMAC signature (with IP if binding is enabled)
	var token string
	if p.bindIP && clientIP != "" {
		token = p.generateTokenWithIP(method, bucket, key, expires, clientIP)
	} else {
		token = p.generateToken(method, bucket, key, expires)
	}

	// Build URL
	path := "/" + bucket + key
	if key != "" && key[0] != '/' {
		path = "/" + bucket + "/" + key
	}

	params := url.Values{}
	params.Set(paramToken, token)
	params.Set(paramExpires, strconv.FormatInt(expires, 10))
	params.Set(paramMethod, method)
	if p.bindIP && clientIP != "" {
		params.Set(paramBoundIP, clientIP)
	}

	return p.publicURL + path + "?" + params.Encode(), nil
}

// Validate checks if a presigned request is valid.
func (p *presignService) Validate(r *http.Request) (bucket, key, method string, valid bool) {
	query := r.URL.Query()

	token := query.Get(paramToken)
	expiresStr := query.Get(paramExpires)
	method = query.Get(paramMethod)
	boundIP := query.Get(paramBoundIP)

	if token == "" || expiresStr == "" {
		return "", "", "", false
	}

	// Parse expiration
	expires, err := strconv.ParseInt(expiresStr, 10, 64)
	if err != nil {
		return "", "", "", false
	}

	// Check expiration
	if time.Now().Unix() > expires {
		return "", "", "", false
	}

	// Extract bucket and key from path
	bucket, key = extractBucketKey(r.URL.Path)
	if bucket == "" {
		return "", "", "", false
	}

	// If no method specified, use request method
	if method == "" {
		method = r.Method
	}

	// Verify token (with IP check if bound)
	var expectedToken string
	if boundIP != "" {
		// IP-bound URL - verify IP matches
		clientIP := ExtractClientIP(r)
		if clientIP != boundIP {
			return "", "", "", false // IP mismatch
		}
		expectedToken = p.generateTokenWithIP(method, bucket, key, expires, boundIP)
	} else {
		expectedToken = p.generateToken(method, bucket, key, expires)
	}

	if !p.verifyToken(token, expectedToken) {
		return "", "", "", false
	}

	return bucket, key, method, true
}

// IsPresigned checks if the request has presign query parameters.
func (p *presignService) IsPresigned(r *http.Request) bool {
	query := r.URL.Query()
	return query.Has(paramToken) || query.Has(paramExpires)
}

// generateToken creates an HMAC-SHA256 signature.
func (p *presignService) generateToken(method, bucket, key string, expires int64) string {
	data := fmt.Sprintf("%s\n%s\n%s\n%d", method, bucket, key, expires)

	mac := hmac.New(sha256.New, p.secret)
	mac.Write([]byte(data))
	signature := mac.Sum(nil)

	return base64.URLEncoding.EncodeToString(signature)
}

// generateTokenWithIP creates an HMAC-SHA256 signature including the client IP.
func (p *presignService) generateTokenWithIP(method, bucket, key string, expires int64, clientIP string) string {
	data := fmt.Sprintf("%s\n%s\n%s\n%d\n%s", method, bucket, key, expires, clientIP)

	mac := hmac.New(sha256.New, p.secret)
	mac.Write([]byte(data))
	signature := mac.Sum(nil)

	return base64.URLEncoding.EncodeToString(signature)
}

// verifyToken compares tokens in constant time.
func (p *presignService) verifyToken(provided, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// extractBucketKey extracts bucket and key from a URL path.
func extractBucketKey(path string) (bucket, key string) {
	// Remove leading slash
	if len(path) > 0 && path[0] == '/' {
		path = path[1:]
	}

	// Find first slash for bucket separator
	for i, c := range path {
		if c == '/' {
			bucket = path[:i]
			key = path[i:] // includes leading slash
			return
		}
	}

	// No key, just bucket
	bucket = path
	key = ""
	return
}

// ExtractClientIP gets the client IP from request, handling X-Forwarded-For.
func ExtractClientIP(r *http.Request) string {
	// Check X-Forwarded-For header first (for proxied requests)
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// Take the first IP (original client)
		if idx := strings.Index(xff, ","); idx != -1 {
			return strings.TrimSpace(xff[:idx])
		}
		return strings.TrimSpace(xff)
	}

	// Fall back to RemoteAddr
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
