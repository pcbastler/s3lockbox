package multipart

import (
	"sync"
	"time"
)

// Registry provides thread-safe access to upload state.
type Registry struct {
	mu      sync.RWMutex
	uploads map[string]*UploadState
}

// NewRegistry creates a new upload registry.
func NewRegistry() *Registry {
	return &Registry{
		uploads: make(map[string]*UploadState),
	}
}

// Create adds a new upload state to the registry.
func (r *Registry) Create(state *UploadState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.uploads[state.UploadID] = state
}

// Get retrieves an upload state by ID.
// Returns the state and true if found, nil and false otherwise.
func (r *Registry) Get(uploadID string) (*UploadState, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	state, ok := r.uploads[uploadID]
	return state, ok
}

// GetAndTouch retrieves an upload state and updates its last access time.
func (r *Registry) GetAndTouch(uploadID string) (*UploadState, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	state, ok := r.uploads[uploadID]
	if ok {
		state.Touch()
	}
	return state, ok
}

// Delete removes an upload state from the registry.
// Returns the removed state, or nil if not found.
func (r *Registry) Delete(uploadID string) *UploadState {
	r.mu.Lock()
	defer r.mu.Unlock()
	state, ok := r.uploads[uploadID]
	if ok {
		delete(r.uploads, uploadID)
	}
	return state
}

// DeleteIfExpired removes an upload if it's expired.
// Returns the state if it was expired and deleted, nil otherwise.
func (r *Registry) DeleteIfExpired(uploadID string, ttl time.Duration) *UploadState {
	r.mu.Lock()
	defer r.mu.Unlock()
	state, ok := r.uploads[uploadID]
	if !ok {
		return nil
	}
	if state.IsExpired(ttl) {
		delete(r.uploads, uploadID)
		return state
	}
	return nil
}

// ListExpired returns all upload states that have exceeded the TTL.
// Returns a slice of upload IDs and their states.
func (r *Registry) ListExpired(ttl time.Duration) []*UploadState {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var expired []*UploadState
	for _, state := range r.uploads {
		if state.IsExpired(ttl) {
			expired = append(expired, state)
		}
	}
	return expired
}

// Count returns the number of active uploads.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.uploads)
}

// All returns all upload states (for shutdown cleanup).
func (r *Registry) All() []*UploadState {
	r.mu.Lock()
	defer r.mu.Unlock()

	states := make([]*UploadState, 0, len(r.uploads))
	for _, state := range r.uploads {
		states = append(states, state)
	}
	r.uploads = make(map[string]*UploadState)
	return states
}
