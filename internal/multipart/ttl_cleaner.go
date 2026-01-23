package multipart

import (
	"context"
	"log"
	"time"

	"s3lockbox/internal/backend"
)

// TTLCleaner periodically cleans up expired multipart uploads.
type TTLCleaner struct {
	registry *Registry
	backend  backend.S3Backend
	ttl      time.Duration

	ticker *time.Ticker
	stopCh chan struct{}
	doneCh chan struct{}
}

// NewTTLCleaner creates a cleaner but does not start it.
// Call Start() to begin periodic cleanup.
func NewTTLCleaner(registry *Registry, backend backend.S3Backend, ttl time.Duration) *TTLCleaner {
	return &TTLCleaner{
		registry: registry,
		backend:  backend,
		ttl:      ttl,
	}
}

// Start begins the periodic cleanup goroutine.
func (c *TTLCleaner) Start(interval time.Duration) {
	c.ticker = time.NewTicker(interval)
	c.stopCh = make(chan struct{})
	c.doneCh = make(chan struct{})

	go c.loop()
}

// Stop gracefully stops the cleanup goroutine.
// Safe to call multiple times.
func (c *TTLCleaner) Stop() {
	if c.stopCh == nil {
		return
	}
	close(c.stopCh)
	<-c.doneCh
	c.stopCh = nil
	c.doneCh = nil
}

// CleanupAll aborts all pending uploads.
// Use this during shutdown.
func (c *TTLCleaner) CleanupAll(ctx context.Context) {
	states := c.registry.All()
	if len(states) == 0 {
		return
	}

	log.Printf("[SHUTDOWN] Cleaning up %d pending uploads", len(states))

	for _, state := range states {
		err := c.backend.AbortMultipartUpload(ctx, state.Bucket, state.EncKey, state.UploadID)
		if err != nil {
			log.Printf("[SHUTDOWN] Failed to abort upload %s: %v", state.UploadID, err)
		} else {
			log.Printf("[SHUTDOWN] Aborted pending upload %s", state.UploadID)
		}
	}
}

func (c *TTLCleaner) loop() {
	defer close(c.doneCh)

	for {
		select {
		case <-c.ticker.C:
			c.cleanupExpired()
		case <-c.stopCh:
			c.ticker.Stop()
			return
		}
	}
}

func (c *TTLCleaner) cleanupExpired() {
	// Get expired uploads (read lock)
	expired := c.registry.ListExpired(c.ttl)
	if len(expired) == 0 {
		return
	}

	log.Printf("[CLEANUP] Found %d expired multipart uploads", len(expired))

	for _, state := range expired {
		// Try to delete if still expired (write lock, brief)
		deleted := c.registry.DeleteIfExpired(state.UploadID, c.ttl)
		if deleted == nil {
			continue // Was accessed or already removed
		}

		// Abort on S3 backend (outside of lock)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := c.backend.AbortMultipartUpload(ctx, state.Bucket, state.EncKey, state.UploadID)
		cancel()

		if err != nil {
			log.Printf("[CLEANUP] Failed to abort upload %s: %v", state.UploadID, err)
		} else {
			log.Printf("[CLEANUP] Aborted expired upload %s (bucket=%s)", state.UploadID, state.Bucket)
		}
	}
}
