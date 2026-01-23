package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// handleHealth handles GET /_health
// It checks backend connectivity and returns the health status.
func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// Try to reach backend using HeadBucket
	// Use an empty bucket name or default bucket for connectivity check
	bucket := ""
	if h.store != nil {
		// Just check if we can reach the backend
		if err := h.store.HeadBucket(ctx, bucket); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(map[string]string{
				"status": "degraded",
				"error":  "backend unreachable",
			})
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"status": "healthy",
	})
}

// handleReady handles GET /_ready
// Simple readiness check for Kubernetes probes.
func (h *Handler) handleReady(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ready"))
}
