package multipart

import (
	"context"
	"log/slog"
	"time"

	"s3lockbox/internal/backend"
)

// OrphanCleanerConfig holds configuration for orphan cleanup.
type OrphanCleanerConfig struct {
	Enabled      bool          // Whether orphan cleanup is enabled
	AgeThreshold time.Duration // Minimum age before an upload is considered orphaned
	ScanInterval time.Duration // How often to scan S3 for orphans (0 = startup only)
	AbortDelay   time.Duration // Delay between abort calls for rate limiting
	Buckets      []string      // Buckets to scan (empty = use backend.ListBuckets)
}

// OrphanCleanerMetrics provides an interface for recording cleanup metrics.
type OrphanCleanerMetrics interface {
	RecordOrphanCleanup(bucket string, success bool)
	RecordOrphanScanned(bucket string, count int)
	RecordOrphanCleanupDuration(bucket string, duration time.Duration)
	RecordOrphanCleanupTimestamp()
}

// OrphanCleaner scans S3 for incomplete multipart uploads not tracked by the proxy.
type OrphanCleaner struct {
	backend backend.S3Backend
	config  OrphanCleanerConfig
	metrics OrphanCleanerMetrics

	ticker *time.Ticker
	stopCh chan struct{}
	doneCh chan struct{}
}

// NewOrphanCleaner creates a new orphan cleaner.
func NewOrphanCleaner(backend backend.S3Backend, config OrphanCleanerConfig, metrics OrphanCleanerMetrics) *OrphanCleaner {
	return &OrphanCleaner{
		backend: backend,
		config:  config,
		metrics: metrics,
	}
}

// RunOnce performs a single scan and cleanup of orphaned uploads.
// Safe to call at startup before Start().
func (c *OrphanCleaner) RunOnce(ctx context.Context) error {
	if !c.config.Enabled {
		slog.Debug("orphan cleanup disabled, skipping")
		return nil
	}
	return c.scanAndCleanup(ctx)
}

// Start begins periodic orphan scanning (if ScanInterval > 0).
func (c *OrphanCleaner) Start() {
	if !c.config.Enabled || c.config.ScanInterval <= 0 {
		return
	}

	c.ticker = time.NewTicker(c.config.ScanInterval)
	c.stopCh = make(chan struct{})
	c.doneCh = make(chan struct{})

	go c.loop()
	slog.Info("orphan cleaner started", "scan_interval", c.config.ScanInterval)
}

// Stop gracefully stops the periodic scanning.
func (c *OrphanCleaner) Stop() {
	if c.stopCh == nil {
		return
	}
	close(c.stopCh)
	<-c.doneCh
	c.stopCh = nil
	c.doneCh = nil
	slog.Info("orphan cleaner stopped")
}

func (c *OrphanCleaner) loop() {
	defer close(c.doneCh)

	for {
		select {
		case <-c.ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			if err := c.scanAndCleanup(ctx); err != nil {
				slog.Error("orphan cleanup scan failed", "error", err)
			}
			cancel()
		case <-c.stopCh:
			c.ticker.Stop()
			return
		}
	}
}

func (c *OrphanCleaner) scanAndCleanup(ctx context.Context) error {
	buckets := c.config.Buckets

	// If no buckets specified, try to list them
	if len(buckets) == 0 {
		var err error
		buckets, err = c.backend.ListBuckets(ctx)
		if err != nil {
			slog.Error("failed to list buckets for orphan cleanup", "error", err)
			return err
		}
	}

	if len(buckets) == 0 {
		slog.Debug("no buckets found for orphan cleanup")
		return nil
	}

	slog.Info("orphan cleanup scan starting", "buckets", len(buckets))

	var totalAborted, totalScanned int
	startTime := time.Now()

	for _, bucket := range buckets {
		select {
		case <-ctx.Done():
			slog.Warn("orphan cleanup cancelled", "scanned", totalScanned, "aborted", totalAborted)
			return ctx.Err()
		default:
		}

		scanned, aborted, err := c.cleanupBucket(ctx, bucket)
		if err != nil {
			slog.Warn("failed to cleanup bucket", "bucket", bucket, "error", err)
			continue
		}
		totalScanned += scanned
		totalAborted += aborted
	}

	duration := time.Since(startTime)

	if c.metrics != nil {
		c.metrics.RecordOrphanCleanupTimestamp()
	}

	slog.Info("orphan cleanup completed",
		"total_scanned", totalScanned,
		"total_aborted", totalAborted,
		"duration", duration.Round(time.Millisecond),
	)

	return nil
}

func (c *OrphanCleaner) cleanupBucket(ctx context.Context, bucket string) (scanned, aborted int, err error) {
	cutoff := time.Now().Add(-c.config.AgeThreshold)
	startTime := time.Now()

	slog.Info("orphan cleanup starting", "bucket", bucket, "age_threshold", c.config.AgeThreshold)

	var keyMarker, uploadIDMarker string
	const maxUploadsPerPage = 1000

	for {
		select {
		case <-ctx.Done():
			return scanned, aborted, ctx.Err()
		default:
		}

		uploads, nextKeyMarker, nextUploadIDMarker, err := c.backend.ListMultipartUploads(ctx, bucket, keyMarker, uploadIDMarker, maxUploadsPerPage)
		if err != nil {
			return scanned, aborted, err
		}

		if c.metrics != nil {
			c.metrics.RecordOrphanScanned(bucket, len(uploads))
		}

		for _, upload := range uploads {
			scanned++

			// Skip if too recent
			if upload.Initiated.After(cutoff) {
				continue
			}

			// Abort the orphaned upload
			slog.Info("aborting orphaned upload",
				"bucket", bucket,
				"key", upload.Key,
				"upload_id", upload.UploadID,
				"initiated", upload.Initiated,
				"age", time.Since(upload.Initiated).Round(time.Minute),
			)

			abortErr := c.backend.AbortMultipartUpload(ctx, bucket, upload.Key, upload.UploadID)
			if abortErr != nil {
				slog.Error("failed to abort orphaned upload",
					"bucket", bucket,
					"key", upload.Key,
					"upload_id", upload.UploadID,
					"error", abortErr,
				)
				if c.metrics != nil {
					c.metrics.RecordOrphanCleanup(bucket, false)
				}
			} else {
				aborted++
				if c.metrics != nil {
					c.metrics.RecordOrphanCleanup(bucket, true)
				}
			}

			// Rate limit between aborts
			if c.config.AbortDelay > 0 {
				select {
				case <-ctx.Done():
					return scanned, aborted, ctx.Err()
				case <-time.After(c.config.AbortDelay):
				}
			}

			// Progress logging every 100 aborted
			if aborted > 0 && aborted%100 == 0 {
				slog.Info("orphan cleanup progress",
					"bucket", bucket,
					"scanned", scanned,
					"aborted", aborted,
				)
			}
		}

		// Check if there are more pages
		if nextKeyMarker == "" || len(uploads) < maxUploadsPerPage {
			break
		}
		keyMarker = nextKeyMarker
		uploadIDMarker = nextUploadIDMarker
	}

	duration := time.Since(startTime)
	if c.metrics != nil {
		c.metrics.RecordOrphanCleanupDuration(bucket, duration)
	}

	slog.Info("orphan cleanup completed",
		"bucket", bucket,
		"scanned", scanned,
		"aborted", aborted,
		"duration", duration.Round(time.Millisecond),
	)

	return scanned, aborted, nil
}
