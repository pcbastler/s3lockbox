package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newTestPresignService() PresignService {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	return NewPresignService(secret, "https://proxy.example.local", 86400, false)
}

func TestPresignGenerate(t *testing.T) {
	svc := newTestPresignService()

	tests := []struct {
		bucket    string
		key       string
		method    string
		expiresIn int
	}{
		{"mybucket", "/path/to/file.txt", "GET", 3600},
		{"bucket", "/file.txt", "PUT", 7200},
		{"test", "/", "GET", 0}, // Should use max expiry
	}

	for _, tt := range tests {
		t.Run(tt.bucket+tt.key, func(t *testing.T) {
			urlStr, err := svc.Generate(tt.bucket, tt.key, tt.method, tt.expiresIn, "")
			if err != nil {
				t.Fatalf("generate error: %v", err)
			}

			parsed, err := url.Parse(urlStr)
			if err != nil {
				t.Fatalf("invalid URL: %v", err)
			}

			// Check URL structure
			if !strings.HasPrefix(urlStr, "https://proxy.example.local/") {
				t.Errorf("URL should start with public URL: %s", urlStr)
			}

			// Check required parameters
			query := parsed.Query()
			if query.Get(paramToken) == "" {
				t.Error("missing token parameter")
			}
			if query.Get(paramExpires) == "" {
				t.Error("missing expires parameter")
			}
		})
	}
}

func TestPresignValidate(t *testing.T) {
	svc := newTestPresignService()

	// Generate a valid URL
	urlStr, _ := svc.Generate("mybucket", "/file.txt", "GET", 3600, "")
	parsed, _ := url.Parse(urlStr)

	req := &http.Request{
		Method: "GET",
		URL:    parsed,
	}

	bucket, key, method, valid := svc.Validate(req)
	if !valid {
		t.Error("expected valid signature")
	}
	if bucket != "mybucket" {
		t.Errorf("bucket = %q, want %q", bucket, "mybucket")
	}
	if key != "/file.txt" {
		t.Errorf("key = %q, want %q", key, "/file.txt")
	}
	if method != "GET" {
		t.Errorf("method = %q, want %q", method, "GET")
	}
}

func TestPresignValidateExpired(t *testing.T) {
	secret := make([]byte, 32)
	svc := &presignService{
		secret:    secret,
		publicURL: "https://proxy.example.local",
		maxExpiry: 86400,
	}

	// Create an expired URL manually
	expires := time.Now().Unix() - 100 // 100 seconds in the past
	token := svc.generateToken("GET", "bucket", "/file.txt", expires)

	urlStr := "https://proxy.example.local/bucket/file.txt?" +
		paramToken + "=" + url.QueryEscape(token) + "&" +
		paramExpires + "=" + "1" // Very old timestamp

	parsed, _ := url.Parse(urlStr)
	req := &http.Request{Method: "GET", URL: parsed}

	_, _, _, valid := svc.Validate(req)
	if valid {
		t.Error("expired URL should be invalid")
	}
}

func TestPresignValidateInvalidToken(t *testing.T) {
	svc := newTestPresignService()

	// Generate URL then tamper with token
	urlStr, _ := svc.Generate("mybucket", "/file.txt", "GET", 3600, "")
	urlStr = strings.Replace(urlStr, paramToken+"=", paramToken+"=tampered", 1)

	parsed, _ := url.Parse(urlStr)
	req := &http.Request{Method: "GET", URL: parsed}

	_, _, _, valid := svc.Validate(req)
	if valid {
		t.Error("tampered token should be invalid")
	}
}

func TestPresignValidateMissingParams(t *testing.T) {
	svc := newTestPresignService()

	tests := []struct {
		name string
		url  string
	}{
		{"no params", "https://proxy.example.local/bucket/file.txt"},
		{"no token", "https://proxy.example.local/bucket/file.txt?" + paramExpires + "=9999999999"},
		{"no expires", "https://proxy.example.local/bucket/file.txt?" + paramToken + "=abc123"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, _ := url.Parse(tt.url)
			req := &http.Request{Method: "GET", URL: parsed}

			_, _, _, valid := svc.Validate(req)
			if valid {
				t.Error("should be invalid without all required params")
			}
		})
	}
}

func TestPresignIsPresigned(t *testing.T) {
	svc := newTestPresignService()

	tests := []struct {
		url      string
		expected bool
	}{
		{"https://proxy.example.local/bucket/file.txt", false},
		{"https://proxy.example.local/bucket/file.txt?" + paramToken + "=abc", true},
		{"https://proxy.example.local/bucket/file.txt?" + paramExpires + "=123", true},
	}

	for _, tt := range tests {
		parsed, _ := url.Parse(tt.url)
		req := &http.Request{URL: parsed}

		result := svc.IsPresigned(req)
		if result != tt.expected {
			t.Errorf("IsPresigned(%s) = %v, want %v", tt.url, result, tt.expected)
		}
	}
}

func TestExtractBucketKey(t *testing.T) {
	tests := []struct {
		path       string
		wantBucket string
		wantKey    string
	}{
		{"/bucket/key/path.txt", "bucket", "/key/path.txt"},
		{"/bucket/file.txt", "bucket", "/file.txt"},
		{"/bucket/", "bucket", "/"},
		{"/bucket", "bucket", ""},
		{"bucket/file.txt", "bucket", "/file.txt"},
		{"/", "", ""},
		{"", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			bucket, key := extractBucketKey(tt.path)
			if bucket != tt.wantBucket {
				t.Errorf("bucket = %q, want %q", bucket, tt.wantBucket)
			}
			if key != tt.wantKey {
				t.Errorf("key = %q, want %q", key, tt.wantKey)
			}
		})
	}
}
