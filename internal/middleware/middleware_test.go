package middleware

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ============================================================================
// Request-ID Middleware Tests
// ============================================================================

func TestRequestID_GeneratesUUID(t *testing.T) {
	handler := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check that request ID is in context
		reqID := GetRequestID(r.Context())
		if reqID == "" {
			t.Error("expected request ID in context, got empty string")
		}
		// UUID format: 8-4-4-4-12 = 36 characters
		if len(reqID) != 36 {
			t.Errorf("expected UUID format (36 chars), got %d chars: %s", len(reqID), reqID)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Check response header
	respID := rec.Header().Get("X-Request-ID")
	if respID == "" {
		t.Error("expected X-Request-ID in response header")
	}
	if len(respID) != 36 {
		t.Errorf("expected UUID format in response header, got: %s", respID)
	}
}

func TestRequestID_UsesExistingHeader(t *testing.T) {
	existingID := "my-custom-request-id-123"

	handler := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := GetRequestID(r.Context())
		if reqID != existingID {
			t.Errorf("expected request ID %q, got %q", existingID, reqID)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("X-Request-ID", existingID)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Check response header matches input
	respID := rec.Header().Get("X-Request-ID")
	if respID != existingID {
		t.Errorf("expected response header %q, got %q", existingID, respID)
	}
}

func TestRequestID_SetsResponseHeader(t *testing.T) {
	var capturedID string

	handler := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedID = GetRequestID(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	respID := rec.Header().Get("X-Request-ID")
	if respID != capturedID {
		t.Errorf("response header %q doesn't match context ID %q", respID, capturedID)
	}
}

func TestGetRequestID_FromContext(t *testing.T) {
	// Test with request ID in context
	ctx := context.WithValue(context.Background(), RequestIDKey, "test-id-456")
	if got := GetRequestID(ctx); got != "test-id-456" {
		t.Errorf("GetRequestID() = %q, want %q", got, "test-id-456")
	}

	// Test without request ID in context
	if got := GetRequestID(context.Background()); got != "" {
		t.Errorf("GetRequestID() = %q, want empty string", got)
	}
}

func TestGetClientIP_FromContext(t *testing.T) {
	// Test with client IP in context
	ctx := context.WithValue(context.Background(), ClientIPKey, "192.168.1.100")
	if got := GetClientIP(ctx); got != "192.168.1.100" {
		t.Errorf("GetClientIP() = %q, want %q", got, "192.168.1.100")
	}

	// Test without client IP in context
	if got := GetClientIP(context.Background()); got != "" {
		t.Errorf("GetClientIP() = %q, want empty string", got)
	}
}

// ============================================================================
// Panic Recovery Middleware Tests
// ============================================================================

func TestRecovery_CatchesPanic(t *testing.T) {
	handler := Recovery(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("test panic")
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	// Should not panic
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected status 500, got %d", rec.Code)
	}
}

func TestRecovery_ReturnsXMLError(t *testing.T) {
	handler := Recovery(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("test panic")
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Check content type
	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/xml" {
		t.Errorf("expected Content-Type application/xml, got %q", contentType)
	}

	// Parse XML response
	type Error struct {
		XMLName   xml.Name `xml:"Error"`
		Code      string   `xml:"Code"`
		Message   string   `xml:"Message"`
		RequestID string   `xml:"RequestId"`
	}

	var errResp Error
	if err := xml.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode XML response: %v", err)
	}

	if errResp.Code != "InternalError" {
		t.Errorf("expected error code InternalError, got %q", errResp.Code)
	}
	if errResp.Message != "Internal server error" {
		t.Errorf("expected error message 'Internal server error', got %q", errResp.Message)
	}
}

func TestRecovery_Returns500(t *testing.T) {
	handler := Recovery(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected status 500, got %d", rec.Code)
	}
}

func TestRecovery_PassesThrough(t *testing.T) {
	handler := Recovery(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("success"))
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}
	if rec.Body.String() != "success" {
		t.Errorf("expected body 'success', got %q", rec.Body.String())
	}
}

// ============================================================================
// Version Header Middleware Tests
// ============================================================================

func TestVersionHeader_SetsHeader(t *testing.T) {
	version := "1.2.3"
	handler := VersionHeader(version)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	got := rec.Header().Get("X-S3Lockbox-Version")
	if got != version {
		t.Errorf("expected version header %q, got %q", version, got)
	}
}

func TestVersionHeader_CustomVersion(t *testing.T) {
	tests := []struct {
		version string
	}{
		{"0.1.0"},
		{"1.0.0-beta"},
		{"2.0.0+build123"},
		{"dev"},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			handler := VersionHeader(tt.version)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			req := httptest.NewRequest("GET", "/test", nil)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			got := rec.Header().Get("X-S3Lockbox-Version")
			if got != tt.version {
				t.Errorf("expected version %q, got %q", tt.version, got)
			}
		})
	}
}

// ============================================================================
// Rate Limiter Middleware Tests
// ============================================================================

func TestRateLimiter_AllowsNormalTraffic(t *testing.T) {
	handler := RateLimiter(100, 10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Send a few requests - should all succeed
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest("GET", "/test", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("request %d: expected status 200, got %d", i, rec.Code)
		}
	}
}

func TestRateLimiter_BlocksExcessTraffic(t *testing.T) {
	// Very restrictive: 1 request per second, burst of 1
	handler := RateLimiter(1, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// First request should succeed (uses the burst)
	req1 := httptest.NewRequest("GET", "/test", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Errorf("first request: expected 200, got %d", rec1.Code)
	}

	// Second request immediately after should be rate limited
	req2 := httptest.NewRequest("GET", "/test", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Errorf("second request: expected 429, got %d", rec2.Code)
	}
}

func TestRateLimiter_Returns429(t *testing.T) {
	handler := RateLimiter(0.001, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Exhaust burst
	req1 := httptest.NewRequest("GET", "/test", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	// This should be rate limited
	req2 := httptest.NewRequest("GET", "/test", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusTooManyRequests {
		t.Errorf("expected status 429, got %d", rec2.Code)
	}
}

func TestRateLimiter_ReturnsXMLError(t *testing.T) {
	handler := RateLimiter(0.001, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Exhaust burst
	req1 := httptest.NewRequest("GET", "/test", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	// This should return XML error
	req2 := httptest.NewRequest("GET", "/test", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	contentType := rec2.Header().Get("Content-Type")
	if contentType != "application/xml" {
		t.Errorf("expected Content-Type application/xml, got %q", contentType)
	}

	type Error struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}

	var errResp Error
	if err := xml.NewDecoder(rec2.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode XML: %v", err)
	}

	if errResp.Code != "SlowDown" {
		t.Errorf("expected error code SlowDown, got %q", errResp.Code)
	}
}

func TestRateLimiter_SetsRetryAfter(t *testing.T) {
	handler := RateLimiter(0.001, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Exhaust burst
	req1 := httptest.NewRequest("GET", "/test", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	// This should have Retry-After header
	req2 := httptest.NewRequest("GET", "/test", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	retryAfter := rec2.Header().Get("Retry-After")
	if retryAfter != "1" {
		t.Errorf("expected Retry-After '1', got %q", retryAfter)
	}
}

// ============================================================================
// RealIP Middleware Tests
// ============================================================================

func TestParseCIDRs_ValidCIDRs(t *testing.T) {
	cidrs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}

	nets, err := ParseCIDRs(cidrs)
	if err != nil {
		t.Fatalf("ParseCIDRs failed: %v", err)
	}

	if len(nets) != 3 {
		t.Errorf("expected 3 networks, got %d", len(nets))
	}
}

func TestParseCIDRs_SingleIPs(t *testing.T) {
	cidrs := []string{
		"127.0.0.1",
		"192.168.1.1",
	}

	nets, err := ParseCIDRs(cidrs)
	if err != nil {
		t.Fatalf("ParseCIDRs failed: %v", err)
	}

	if len(nets) != 2 {
		t.Errorf("expected 2 networks, got %d", len(nets))
	}

	// Check that single IPs become /32 networks
	for _, net := range nets {
		ones, bits := net.Mask.Size()
		if ones != 32 || bits != 32 {
			t.Errorf("expected /32 mask, got /%d", ones)
		}
	}
}

func TestParseCIDRs_InvalidInput(t *testing.T) {
	cidrs := []string{
		"not-an-ip",
	}

	_, err := ParseCIDRs(cidrs)
	if err == nil {
		t.Error("expected error for invalid input, got nil")
	}
}

func TestRealIP_TrustedProxy(t *testing.T) {
	trustedCIDRs := []string{"10.0.0.0/8"}
	nets, _ := ParseCIDRs(trustedCIDRs)

	var capturedIP string
	handler := RealIP(nets)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedIP = GetClientIP(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "10.0.0.1:12345" // Trusted proxy
	req.Header.Set("X-Forwarded-For", "203.0.113.50, 10.0.0.5")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Should extract the real client IP from X-Forwarded-For
	if capturedIP != "203.0.113.50" {
		t.Errorf("expected client IP '203.0.113.50', got %q", capturedIP)
	}
}

func TestRealIP_UntrustedProxy(t *testing.T) {
	trustedCIDRs := []string{"10.0.0.0/8"}
	nets, _ := ParseCIDRs(trustedCIDRs)

	var capturedIP string
	handler := RealIP(nets)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedIP = GetClientIP(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "203.0.113.100:12345" // Not trusted
	req.Header.Set("X-Forwarded-For", "192.168.1.1") // Should be ignored
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Should use RemoteAddr since proxy is not trusted
	if capturedIP != "203.0.113.100" {
		t.Errorf("expected client IP '203.0.113.100', got %q", capturedIP)
	}
}

func TestRealIP_NoXFF(t *testing.T) {
	trustedCIDRs := []string{"10.0.0.0/8"}
	nets, _ := ParseCIDRs(trustedCIDRs)

	var capturedIP string
	handler := RealIP(nets)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedIP = GetClientIP(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	// No X-Forwarded-For header
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Should use RemoteAddr
	if capturedIP != "10.0.0.1" {
		t.Errorf("expected client IP '10.0.0.1', got %q", capturedIP)
	}
}

// ============================================================================
// Body Limit Middleware Tests
// ============================================================================

func TestBodyLimit_AllowsSmallBody(t *testing.T) {
	maxBytes := int64(1024) // 1KB
	handler := BodyLimit(maxBytes)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		w.Write(body)
	}))

	smallBody := bytes.Repeat([]byte("a"), 100)
	req := httptest.NewRequest("POST", "/test", bytes.NewReader(smallBody))
	req.ContentLength = int64(len(smallBody))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}
}

func TestBodyLimit_RejectsLargeBody(t *testing.T) {
	maxBytes := int64(100) // 100 bytes
	handler := BodyLimit(maxBytes)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	largeBody := bytes.Repeat([]byte("a"), 200)
	req := httptest.NewRequest("POST", "/test", bytes.NewReader(largeBody))
	req.ContentLength = int64(len(largeBody))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected status 413, got %d", rec.Code)
	}
}

func TestBodyLimit_Returns413(t *testing.T) {
	handler := BodyLimit(10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("POST", "/test", strings.NewReader("this is too long"))
	req.ContentLength = 16
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected status 413, got %d", rec.Code)
	}
}

func TestBodyLimit_ReturnsXMLError(t *testing.T) {
	handler := BodyLimit(10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("POST", "/test", strings.NewReader("this is too long"))
	req.ContentLength = 16
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/xml" {
		t.Errorf("expected Content-Type application/xml, got %q", contentType)
	}

	type Error struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}

	var errResp Error
	if err := xml.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode XML: %v", err)
	}

	if errResp.Code != "EntityTooLarge" {
		t.Errorf("expected error code EntityTooLarge, got %q", errResp.Code)
	}
}

// ============================================================================
// Metrics Middleware Tests
// ============================================================================

func TestMetrics_CapturesStatus(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
	}{
		{"success", http.StatusOK},
		{"not found", http.StatusNotFound},
		{"error", http.StatusInternalServerError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := Metrics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.statusCode)
			}))

			req := httptest.NewRequest("GET", "/test", nil)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tt.statusCode {
				t.Errorf("expected status %d, got %d", tt.statusCode, rec.Code)
			}
		})
	}
}

func TestMetrics_PassesThrough(t *testing.T) {
	handler := Metrics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("hello"))
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}
	if rec.Body.String() != "hello" {
		t.Errorf("expected body 'hello', got %q", rec.Body.String())
	}
}

// ============================================================================
// Audit Middleware Tests
// ============================================================================

func TestAudit_LogsRequest(t *testing.T) {
	var logBuffer bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuffer, nil))

	handler := Audit(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("response"))
	}))

	// Add request ID to context for audit
	req := httptest.NewRequest("GET", "/test/path", nil)
	ctx := context.WithValue(req.Context(), RequestIDKey, "test-req-id")
	ctx = context.WithValue(ctx, ClientIPKey, "192.168.1.100")
	req = req.WithContext(ctx)
	req.Header.Set("User-Agent", "test-agent")

	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Check that something was logged
	logOutput := logBuffer.String()
	if logOutput == "" {
		t.Error("expected audit log output, got empty string")
	}

	// Check for expected fields in log
	expectedFields := []string{"audit", "method", "path", "status"}
	for _, field := range expectedFields {
		if !strings.Contains(logOutput, field) {
			t.Errorf("expected log to contain %q", field)
		}
	}
}

func TestAudit_CapturesAllFields(t *testing.T) {
	var logBuffer bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuffer, nil))

	handler := Audit(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte("created"))
	}))

	body := strings.NewReader("request body")
	req := httptest.NewRequest("POST", "/bucket/key", body)
	req.ContentLength = int64(body.Len())
	ctx := context.WithValue(req.Context(), RequestIDKey, "req-123")
	ctx = context.WithValue(ctx, ClientIPKey, "10.0.0.1")
	req = req.WithContext(ctx)
	req.Header.Set("User-Agent", "TestClient/1.0")

	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	logOutput := logBuffer.String()

	// Verify key fields are present
	checks := []string{
		"request_id",
		"method",
		"path",
		"client_ip",
		"user_agent",
		"status",
		"bytes_in",
		"bytes_out",
		"duration_ms",
	}

	for _, check := range checks {
		if !strings.Contains(logOutput, check) {
			t.Errorf("expected log to contain field %q, log: %s", check, logOutput)
		}
	}
}
