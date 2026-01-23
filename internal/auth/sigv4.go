// Package auth provides authentication and authorization for S3 requests.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// SigV4Verifier verifies AWS Signature Version 4 requests.
type SigV4Verifier struct {
	credentials map[string]string // accessKey -> secretKey
	region      string
	service     string
}

// NewSigV4Verifier creates a new SigV4 verifier.
func NewSigV4Verifier(credentials map[string]string, region string) *SigV4Verifier {
	return &SigV4Verifier{
		credentials: credentials,
		region:      region,
		service:     "s3",
	}
}

// Verify checks if the request has a valid AWS Signature V4.
// Returns the access key if valid, empty string and error if invalid.
func (v *SigV4Verifier) Verify(r *http.Request) (string, error) {
	// Check for Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		// Check for query string authentication
		return v.verifyQueryString(r)
	}

	return v.verifyAuthHeader(r, authHeader)
}

// verifyAuthHeader verifies requests with Authorization header.
func (v *SigV4Verifier) verifyAuthHeader(r *http.Request, authHeader string) (string, error) {
	// Parse Authorization header
	// Format: AWS4-HMAC-SHA256 Credential=AKID/date/region/service/aws4_request,
	//         SignedHeaders=host;x-amz-date, Signature=abc123
	if !strings.HasPrefix(authHeader, "AWS4-HMAC-SHA256 ") {
		return "", fmt.Errorf("unsupported authorization type")
	}

	parts := strings.Split(authHeader[17:], ", ")
	if len(parts) < 3 {
		return "", fmt.Errorf("invalid authorization header format")
	}

	var credential, signedHeaders, providedSig string
	for _, part := range parts {
		if strings.HasPrefix(part, "Credential=") {
			credential = strings.TrimPrefix(part, "Credential=")
		} else if strings.HasPrefix(part, "SignedHeaders=") {
			signedHeaders = strings.TrimPrefix(part, "SignedHeaders=")
		} else if strings.HasPrefix(part, "Signature=") {
			providedSig = strings.TrimPrefix(part, "Signature=")
		}
	}

	if credential == "" || signedHeaders == "" || providedSig == "" {
		return "", fmt.Errorf("missing required authorization components")
	}

	// Parse credential: AKID/20130524/us-east-1/s3/aws4_request
	credParts := strings.Split(credential, "/")
	if len(credParts) != 5 {
		return "", fmt.Errorf("invalid credential format")
	}

	accessKey := credParts[0]
	dateStamp := credParts[1]
	region := credParts[2]
	service := credParts[3]

	// Look up secret key
	secretKey, ok := v.credentials[accessKey]
	if !ok {
		return "", fmt.Errorf("unknown access key")
	}

	// Get request date
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" {
		// Try Date header
		dateHeader := r.Header.Get("Date")
		if dateHeader != "" {
			t, err := time.Parse(time.RFC1123, dateHeader)
			if err == nil {
				amzDate = t.UTC().Format("20060102T150405Z")
			}
		}
	}
	if amzDate == "" {
		return "", fmt.Errorf("missing date header")
	}

	// Verify timestamp is within allowed window (15 minutes)
	requestTime, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return "", fmt.Errorf("invalid date format")
	}
	if time.Since(requestTime).Abs() > 15*time.Minute {
		return "", fmt.Errorf("request timestamp out of range")
	}

	// Build canonical request
	canonicalRequest := v.buildCanonicalRequest(r, signedHeaders)

	// Build string to sign
	stringToSign := v.buildStringToSign(amzDate, dateStamp, region, service, canonicalRequest)

	// Calculate signature
	calculatedSig := v.calculateSignature(secretKey, dateStamp, region, service, stringToSign)

	// Compare signatures
	if !hmac.Equal([]byte(providedSig), []byte(calculatedSig)) {
		return "", fmt.Errorf("signature mismatch")
	}

	return accessKey, nil
}

// verifyQueryString verifies requests with query string authentication.
func (v *SigV4Verifier) verifyQueryString(r *http.Request) (string, error) {
	query := r.URL.Query()

	algorithm := query.Get("X-Amz-Algorithm")
	if algorithm == "" {
		return "", fmt.Errorf("no authentication provided")
	}

	if algorithm != "AWS4-HMAC-SHA256" {
		return "", fmt.Errorf("unsupported algorithm")
	}

	credential := query.Get("X-Amz-Credential")
	signedHeaders := query.Get("X-Amz-SignedHeaders")
	providedSig := query.Get("X-Amz-Signature")
	amzDate := query.Get("X-Amz-Date")
	expires := query.Get("X-Amz-Expires")

	if credential == "" || signedHeaders == "" || providedSig == "" || amzDate == "" {
		return "", fmt.Errorf("missing required query parameters")
	}

	// Parse credential
	credParts := strings.Split(credential, "/")
	if len(credParts) != 5 {
		return "", fmt.Errorf("invalid credential format")
	}

	accessKey := credParts[0]
	dateStamp := credParts[1]
	region := credParts[2]
	service := credParts[3]

	// Look up secret key
	secretKey, ok := v.credentials[accessKey]
	if !ok {
		return "", fmt.Errorf("unknown access key")
	}

	// Verify timestamp and expiry
	requestTime, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return "", fmt.Errorf("invalid date format")
	}

	if expires != "" {
		var expiresSec int
		fmt.Sscanf(expires, "%d", &expiresSec)
		if time.Since(requestTime) > time.Duration(expiresSec)*time.Second {
			return "", fmt.Errorf("request has expired")
		}
	}

	// Build canonical request (for query string auth, remove signature params)
	canonicalRequest := v.buildCanonicalRequestForQuery(r, signedHeaders)

	// Build string to sign
	stringToSign := v.buildStringToSign(amzDate, dateStamp, region, service, canonicalRequest)

	// Calculate signature
	calculatedSig := v.calculateSignature(secretKey, dateStamp, region, service, stringToSign)

	// Compare signatures
	if !hmac.Equal([]byte(providedSig), []byte(calculatedSig)) {
		return "", fmt.Errorf("signature mismatch")
	}

	return accessKey, nil
}

// buildCanonicalRequest builds the canonical request string.
func (v *SigV4Verifier) buildCanonicalRequest(r *http.Request, signedHeaders string) string {
	// HTTPRequestMethod
	method := r.Method

	// CanonicalURI
	canonicalURI := r.URL.Path
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	// URL encode path segments
	canonicalURI = uriEncode(canonicalURI, false)

	// CanonicalQueryString
	canonicalQueryString := v.buildCanonicalQueryString(r.URL.Query())

	// CanonicalHeaders
	headerNames := strings.Split(signedHeaders, ";")
	var canonicalHeaders strings.Builder
	for _, name := range headerNames {
		value := r.Header.Get(name)
		if name == "host" && value == "" {
			value = r.Host
		}
		canonicalHeaders.WriteString(strings.ToLower(name))
		canonicalHeaders.WriteString(":")
		canonicalHeaders.WriteString(strings.TrimSpace(value))
		canonicalHeaders.WriteString("\n")
	}

	// HashedPayload
	hashedPayload := r.Header.Get("X-Amz-Content-Sha256")
	if hashedPayload == "" {
		hashedPayload = "UNSIGNED-PAYLOAD"
	}

	return fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s",
		method,
		canonicalURI,
		canonicalQueryString,
		canonicalHeaders.String(),
		signedHeaders,
		hashedPayload,
	)
}

// buildCanonicalRequestForQuery builds canonical request for query string auth.
func (v *SigV4Verifier) buildCanonicalRequestForQuery(r *http.Request, signedHeaders string) string {
	method := r.Method

	canonicalURI := r.URL.Path
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalURI = uriEncode(canonicalURI, false)

	// Remove signature from query for canonical request
	query := r.URL.Query()
	query.Del("X-Amz-Signature")
	canonicalQueryString := v.buildCanonicalQueryString(query)

	headerNames := strings.Split(signedHeaders, ";")
	var canonicalHeaders strings.Builder
	for _, name := range headerNames {
		value := r.Header.Get(name)
		if name == "host" && value == "" {
			value = r.Host
		}
		canonicalHeaders.WriteString(strings.ToLower(name))
		canonicalHeaders.WriteString(":")
		canonicalHeaders.WriteString(strings.TrimSpace(value))
		canonicalHeaders.WriteString("\n")
	}

	hashedPayload := "UNSIGNED-PAYLOAD"

	return fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s",
		method,
		canonicalURI,
		canonicalQueryString,
		canonicalHeaders.String(),
		signedHeaders,
		hashedPayload,
	)
}

// buildCanonicalQueryString builds the canonical query string.
func (v *SigV4Verifier) buildCanonicalQueryString(values url.Values) string {
	if len(values) == 0 {
		return ""
	}

	// Sort keys
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		for _, val := range values[k] {
			parts = append(parts, uriEncode(k, true)+"="+uriEncode(val, true))
		}
	}

	return strings.Join(parts, "&")
}

// buildStringToSign builds the string to sign.
func (v *SigV4Verifier) buildStringToSign(amzDate, dateStamp, region, service, canonicalRequest string) string {
	algorithm := "AWS4-HMAC-SHA256"
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)

	hash := sha256.Sum256([]byte(canonicalRequest))
	hashedCanonicalRequest := hex.EncodeToString(hash[:])

	return fmt.Sprintf("%s\n%s\n%s\n%s",
		algorithm,
		amzDate,
		credentialScope,
		hashedCanonicalRequest,
	)
}

// calculateSignature calculates the AWS4 signature.
func (v *SigV4Verifier) calculateSignature(secretKey, dateStamp, region, service, stringToSign string) string {
	// kDate = HMAC("AWS4" + kSecret, Date)
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	// kRegion = HMAC(kDate, Region)
	kRegion := hmacSHA256(kDate, []byte(region))
	// kService = HMAC(kRegion, Service)
	kService := hmacSHA256(kRegion, []byte(service))
	// kSigning = HMAC(kService, "aws4_request")
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	// signature = Hex(HMAC(kSigning, StringToSign))
	signature := hmacSHA256(kSigning, []byte(stringToSign))

	return hex.EncodeToString(signature)
}

// hmacSHA256 computes HMAC-SHA256.
func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// uriEncode performs AWS-style URI encoding.
func uriEncode(s string, encodeSlash bool) string {
	var result strings.Builder
	for _, b := range []byte(s) {
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.' || b == '~' {
			result.WriteByte(b)
		} else if b == '/' && !encodeSlash {
			result.WriteByte(b)
		} else {
			result.WriteString(fmt.Sprintf("%%%02X", b))
		}
	}
	return result.String()
}
