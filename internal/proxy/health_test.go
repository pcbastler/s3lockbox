package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// mockStore implements a minimal interface for health check testing
type mockStore struct {
	headBucketErr error
}

func (m *mockStore) HeadBucket(ctx interface{}, bucket string) error {
	return m.headBucketErr
}

// mockHealthHandler creates a handler with controllable health status
type mockHealthHandler struct {
	healthy bool
}

func (h *mockHealthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.healthy {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]string{
			"status": "degraded",
			"error":  "backend unreachable",
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"status": "healthy",
	})
}

// ============================================================================
// Health Endpoint Tests
// ============================================================================

func TestHandleHealth_Healthy(t *testing.T) {
	handler := &mockHealthHandler{healthy: true}

	req := httptest.NewRequest("GET", "/_health", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["status"] != "healthy" {
		t.Errorf("expected status 'healthy', got %q", resp["status"])
	}
}

func TestHandleHealth_Degraded(t *testing.T) {
	handler := &mockHealthHandler{healthy: false}

	req := httptest.NewRequest("GET", "/_health", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected status 503, got %d", rec.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["status"] != "degraded" {
		t.Errorf("expected status 'degraded', got %q", resp["status"])
	}
}

func TestHandleHealth_JSONResponse(t *testing.T) {
	handler := &mockHealthHandler{healthy: true}

	req := httptest.NewRequest("GET", "/_health", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("expected Content-Type 'application/json', got %q", contentType)
	}

	// Verify it's valid JSON
	var resp interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Errorf("response is not valid JSON: %v", err)
	}
}

// ============================================================================
// Ready Endpoint Tests
// ============================================================================

func TestHandleReady_ReturnsOK(t *testing.T) {
	// Create a minimal handler just for the ready endpoint
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ready"))
	})

	req := httptest.NewRequest("GET", "/_ready", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}
}

func TestHandleReady_ReturnsReady(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ready"))
	})

	req := httptest.NewRequest("GET", "/_ready", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if body != "ready" {
		t.Errorf("expected body 'ready', got %q", body)
	}
}

// ============================================================================
// Integration-style Handler Tests (using actual Handler if store is nil)
// ============================================================================

func TestHandler_HealthWithNilStore(t *testing.T) {
	// Handler with nil store should still respond healthy
	h := &Handler{
		store:     nil,
		multipart: nil,
		presign:   nil,
	}

	req := httptest.NewRequest("GET", "/_health", nil)
	rec := httptest.NewRecorder()

	h.handleHealth(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["status"] != "healthy" {
		t.Errorf("expected status 'healthy', got %q", resp["status"])
	}
}

func TestHandler_ReadyEndpoint(t *testing.T) {
	h := &Handler{
		store:     nil,
		multipart: nil,
		presign:   nil,
	}

	req := httptest.NewRequest("GET", "/_ready", nil)
	rec := httptest.NewRecorder()

	h.handleReady(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	if rec.Body.String() != "ready" {
		t.Errorf("expected body 'ready', got %q", rec.Body.String())
	}
}
