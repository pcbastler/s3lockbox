// Package backend provides the S3 backend client interface and implementation.
package backend

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"time"

	"s3lockbox/internal/config"
	"s3lockbox/internal/types"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// S3Backend abstracts S3 operations.
type S3Backend interface {
	// Object operations
	PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string, metadata map[string]string) error
	GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error)
	GetObjectRange(ctx context.Context, bucket, key string, start, end int64) (io.ReadCloser, error)
	DeleteObject(ctx context.Context, bucket, key string) error
	HeadObject(ctx context.Context, bucket, key string) (*types.ObjectMeta, error)
	CopyObject(ctx context.Context, srcBucket, srcKey, dstBucket, dstKey string) error

	// Bucket operations
	HeadBucket(ctx context.Context, bucket string) error
	ListBuckets(ctx context.Context) ([]string, error)

	// Listing
	ListObjects(ctx context.Context, bucket, prefix, delimiter string, maxKeys int, token string) (*types.ListResult, error)

	// Multipart
	CreateMultipartUpload(ctx context.Context, bucket, key, contentType string, metadata map[string]string) (string, error)
	UploadPart(ctx context.Context, bucket, key, uploadID string, partNum int, body io.Reader, size int64) (string, error)
	CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []types.CompletedPart) error
	AbortMultipartUpload(ctx context.Context, bucket, key, uploadID string) error

	// Lifecycle
	PutBucketLifecycle(ctx context.Context, bucket string, config []byte) error
	GetBucketLifecycle(ctx context.Context, bucket string) ([]byte, error)
	DeleteBucketLifecycle(ctx context.Context, bucket string) error
}

type s3Backend struct {
	client   *s3.Client
	retryCfg RetryConfig
}

// NewS3Backend creates a new S3 backend from configuration.
func NewS3Backend(ctx context.Context, cfg *config.BackendConfig) (S3Backend, error) {
	// Create credentials provider from environment variables
	creds := credentials.NewStaticCredentialsProvider(
		cfg.GetAccessKey(),
		cfg.GetSecretKey(),
		"",
	)

	// Create custom HTTP transport with connection pooling
	transport := &http.Transport{
		MaxIdleConns:        cfg.Connection.MaxIdleConns,
		MaxIdleConnsPerHost: cfg.Connection.MaxIdleConnsPerHost,
		IdleConnTimeout:     time.Duration(cfg.Connection.IdleConnTimeout) * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	// Load AWS config with custom HTTP client
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(cfg.Region),
		awsconfig.WithCredentialsProvider(creds),
		awsconfig.WithHTTPClient(httpClient),
	)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}

	// Create S3 client with custom endpoint
	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
		o.UsePathStyle = true // Use path-style for compatibility
	})

	// Build retry config
	retryCfg := RetryConfig{
		MaxRetries: 0, // disabled by default
		BaseDelay:  time.Duration(cfg.Retry.BaseDelay) * time.Millisecond,
		MaxDelay:   time.Duration(cfg.Retry.MaxDelay) * time.Millisecond,
	}
	if cfg.Retry.Enabled {
		retryCfg.MaxRetries = cfg.Retry.MaxRetries
	}

	return &s3Backend{client: client, retryCfg: retryCfg}, nil
}

// PutObject uploads an object to S3.
func (b *s3Backend) PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string, metadata map[string]string) error {
	input := &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   body,
	}

	if size > 0 {
		input.ContentLength = aws.Int64(size)
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	if len(metadata) > 0 {
		input.Metadata = metadata
	}

	_, err := b.client.PutObject(ctx, input)
	return err
}

// CopyObject copies an object within S3 using server-side copy.
func (b *s3Backend) CopyObject(ctx context.Context, srcBucket, srcKey, dstBucket, dstKey string) error {
	copySource := fmt.Sprintf("%s/%s", srcBucket, srcKey)

	_, err := b.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:            aws.String(dstBucket),
		Key:               aws.String(dstKey),
		CopySource:        aws.String(copySource),
		MetadataDirective: s3types.MetadataDirectiveCopy,
	})
	return err
}

// GetObject retrieves an object from S3.
func (b *s3Backend) GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error) {
	output, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, nil, err
	}

	meta := &types.ObjectMeta{
		Size: aws.ToInt64(output.ContentLength),
		ETag: aws.ToString(output.ETag),
	}
	if output.ContentType != nil {
		meta.ContentType = *output.ContentType
	}
	if output.LastModified != nil {
		meta.LastModified = *output.LastModified
	}
	if len(output.Metadata) > 0 {
		meta.Metadata = output.Metadata
	}

	return output.Body, meta, nil
}

// GetObjectRange retrieves a byte range of an object.
func (b *s3Backend) GetObjectRange(ctx context.Context, bucket, key string, start, end int64) (io.ReadCloser, error) {
	rangeHeader := fmt.Sprintf("bytes=%d-%d", start, end)

	output, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Range:  aws.String(rangeHeader),
	})
	if err != nil {
		return nil, err
	}

	return output.Body, nil
}

// DeleteObject removes an object from S3.
func (b *s3Backend) DeleteObject(ctx context.Context, bucket, key string) error {
	return withRetryNoResult(ctx, b.retryCfg, func() error {
		_, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		})
		return err
	})
}

// HeadObject retrieves object metadata without the body.
func (b *s3Backend) HeadObject(ctx context.Context, bucket, key string) (*types.ObjectMeta, error) {
	return withRetry(ctx, b.retryCfg, func() (*types.ObjectMeta, error) {
		output, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		})
		if err != nil {
			return nil, err
		}

		meta := &types.ObjectMeta{
			Size: aws.ToInt64(output.ContentLength),
			ETag: aws.ToString(output.ETag),
		}
		if output.ContentType != nil {
			meta.ContentType = *output.ContentType
		}
		if output.LastModified != nil {
			meta.LastModified = *output.LastModified
		}
		if len(output.Metadata) > 0 {
			meta.Metadata = output.Metadata
		}

		return meta, nil
	})
}

// HeadBucket checks if a bucket exists and is accessible.
func (b *s3Backend) HeadBucket(ctx context.Context, bucket string) error {
	return withRetryNoResult(ctx, b.retryCfg, func() error {
		_, err := b.client.HeadBucket(ctx, &s3.HeadBucketInput{
			Bucket: aws.String(bucket),
		})
		return err
	})
}

// ListBuckets returns a list of all bucket names.
func (b *s3Backend) ListBuckets(ctx context.Context) ([]string, error) {
	return withRetry(ctx, b.retryCfg, func() ([]string, error) {
		output, err := b.client.ListBuckets(ctx, &s3.ListBucketsInput{})
		if err != nil {
			return nil, err
		}

		var buckets []string
		for _, bucket := range output.Buckets {
			if bucket.Name != nil {
				buckets = append(buckets, *bucket.Name)
			}
		}
		return buckets, nil
	})
}

// ListObjects lists objects in a bucket with optional prefix filtering.
func (b *s3Backend) ListObjects(ctx context.Context, bucket, prefix, delimiter string, maxKeys int, token string) (*types.ListResult, error) {
	return withRetry(ctx, b.retryCfg, func() (*types.ListResult, error) {
		input := &s3.ListObjectsV2Input{
			Bucket: aws.String(bucket),
		}

		if prefix != "" {
			input.Prefix = aws.String(prefix)
		}
		if delimiter != "" {
			input.Delimiter = aws.String(delimiter)
		}
		if maxKeys > 0 {
			input.MaxKeys = aws.Int32(int32(maxKeys))
		}
		if token != "" {
			input.ContinuationToken = aws.String(token)
		}

		output, err := b.client.ListObjectsV2(ctx, input)
		if err != nil {
			return nil, err
		}

		result := &types.ListResult{
			IsTruncated: aws.ToBool(output.IsTruncated),
		}

		if output.NextContinuationToken != nil {
			result.NextToken = *output.NextContinuationToken
		}

		for _, obj := range output.Contents {
			s3Obj := types.S3Object{
				Key:  aws.ToString(obj.Key),
				Size: aws.ToInt64(obj.Size),
				ETag: aws.ToString(obj.ETag),
			}
			if obj.LastModified != nil {
				s3Obj.LastModified = *obj.LastModified
			}
			result.Objects = append(result.Objects, s3Obj)
		}

		for _, p := range output.CommonPrefixes {
			if p.Prefix != nil {
				result.CommonPrefixes = append(result.CommonPrefixes, *p.Prefix)
			}
		}

		return result, nil
	})
}

// CreateMultipartUpload initiates a multipart upload.
func (b *s3Backend) CreateMultipartUpload(ctx context.Context, bucket, key, contentType string, metadata map[string]string) (string, error) {
	input := &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}

	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	if len(metadata) > 0 {
		input.Metadata = metadata
	}

	output, err := b.client.CreateMultipartUpload(ctx, input)
	if err != nil {
		return "", err
	}

	return aws.ToString(output.UploadId), nil
}

// UploadPart uploads a part of a multipart upload.
func (b *s3Backend) UploadPart(ctx context.Context, bucket, key, uploadID string, partNum int, body io.Reader, size int64) (string, error) {
	input := &s3.UploadPartInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String(key),
		UploadId:   aws.String(uploadID),
		PartNumber: aws.Int32(int32(partNum)),
		Body:       body,
	}

	if size > 0 {
		input.ContentLength = aws.Int64(size)
	}

	output, err := b.client.UploadPart(ctx, input)
	if err != nil {
		return "", err
	}

	return aws.ToString(output.ETag), nil
}

// CompleteMultipartUpload finalizes a multipart upload.
func (b *s3Backend) CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []types.CompletedPart) error {
	s3Parts := make([]s3types.CompletedPart, len(parts))
	for i, p := range parts {
		s3Parts[i] = s3types.CompletedPart{
			PartNumber: aws.Int32(int32(p.PartNumber)),
			ETag:       aws.String(p.ETag),
		}
	}

	_, err := b.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String(key),
		UploadId: aws.String(uploadID),
		MultipartUpload: &s3types.CompletedMultipartUpload{
			Parts: s3Parts,
		},
	})

	return err
}

// AbortMultipartUpload cancels a multipart upload.
func (b *s3Backend) AbortMultipartUpload(ctx context.Context, bucket, key, uploadID string) error {
	_, err := b.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String(key),
		UploadId: aws.String(uploadID),
	})
	return err
}

// PutBucketLifecycle sets the lifecycle configuration for a bucket.
func (b *s3Backend) PutBucketLifecycle(ctx context.Context, bucket string, config []byte) error {
	// Parse the lifecycle configuration XML
	var lc types.LifecycleConfiguration
	if err := xml.Unmarshal(config, &lc); err != nil {
		return fmt.Errorf("parse lifecycle config: %w", err)
	}

	// Convert to SDK types
	rules := make([]s3types.LifecycleRule, len(lc.Rules))
	for i, rule := range lc.Rules {
		sdkRule := s3types.LifecycleRule{
			ID:     aws.String(rule.ID),
			Status: s3types.ExpirationStatus(rule.Status),
		}

		// Handle filter (SDK v2 uses union types)
		if rule.Filter != nil {
			if rule.Filter.And != nil {
				// Combined filter with And
				and := &s3types.LifecycleRuleAndOperator{}
				if rule.Filter.And.Prefix != "" {
					and.Prefix = aws.String(rule.Filter.And.Prefix)
				}
				for _, tag := range rule.Filter.And.Tags {
					and.Tags = append(and.Tags, s3types.Tag{
						Key:   aws.String(tag.Key),
						Value: aws.String(tag.Value),
					})
				}
				sdkRule.Filter = &s3types.LifecycleRuleFilterMemberAnd{Value: *and}
			} else if rule.Filter.Tag != nil {
				// Tag filter
				sdkRule.Filter = &s3types.LifecycleRuleFilterMemberTag{
					Value: s3types.Tag{
						Key:   aws.String(rule.Filter.Tag.Key),
						Value: aws.String(rule.Filter.Tag.Value),
					},
				}
			} else if rule.Filter.Prefix != "" {
				// Prefix filter
				sdkRule.Filter = &s3types.LifecycleRuleFilterMemberPrefix{Value: rule.Filter.Prefix}
			}
		}

		// Handle legacy prefix (deprecated but still used)
		if rule.Prefix != "" && sdkRule.Filter == nil {
			sdkRule.Filter = &s3types.LifecycleRuleFilterMemberPrefix{Value: rule.Prefix}
		}

		// Handle expiration
		if rule.Expiration != nil {
			sdkRule.Expiration = &s3types.LifecycleExpiration{
				Days:                      aws.Int32(int32(rule.Expiration.Days)),
				ExpiredObjectDeleteMarker: aws.Bool(rule.Expiration.ExpiredObjectDeleteMarker),
			}
		}

		// Handle transition
		if rule.Transition != nil {
			sdkRule.Transitions = []s3types.Transition{{
				Days:         aws.Int32(int32(rule.Transition.Days)),
				StorageClass: s3types.TransitionStorageClass(rule.Transition.StorageClass),
			}}
		}

		// Handle abort incomplete multipart upload
		if rule.AbortIncompleteMultipartUpload != nil {
			sdkRule.AbortIncompleteMultipartUpload = &s3types.AbortIncompleteMultipartUpload{
				DaysAfterInitiation: aws.Int32(int32(rule.AbortIncompleteMultipartUpload.DaysAfterInitiation)),
			}
		}

		// Handle noncurrent version expiration
		if rule.NoncurrentVersionExpiration != nil {
			sdkRule.NoncurrentVersionExpiration = &s3types.NoncurrentVersionExpiration{
				NoncurrentDays: aws.Int32(int32(rule.NoncurrentVersionExpiration.NoncurrentDays)),
			}
		}

		rules[i] = sdkRule
	}

	_, err := b.client.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
		LifecycleConfiguration: &s3types.BucketLifecycleConfiguration{
			Rules: rules,
		},
	})
	return err
}

// GetBucketLifecycle retrieves the lifecycle configuration for a bucket.
func (b *s3Backend) GetBucketLifecycle(ctx context.Context, bucket string) ([]byte, error) {
	output, err := b.client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
	})
	if err != nil {
		return nil, err
	}

	// Convert SDK types back to our types
	lc := types.LifecycleConfiguration{
		Rules: make([]types.LifecycleRule, len(output.Rules)),
	}

	for i, rule := range output.Rules {
		lcRule := types.LifecycleRule{
			ID:     aws.ToString(rule.ID),
			Status: string(rule.Status),
		}

		// Handle filter (SDK v2 uses union types)
		if rule.Filter != nil {
			filter := &types.LifecycleFilter{}
			switch v := rule.Filter.(type) {
			case *s3types.LifecycleRuleFilterMemberPrefix:
				filter.Prefix = v.Value
			case *s3types.LifecycleRuleFilterMemberTag:
				filter.Tag = &types.LifecycleTag{
					Key:   aws.ToString(v.Value.Key),
					Value: aws.ToString(v.Value.Value),
				}
			case *s3types.LifecycleRuleFilterMemberAnd:
				and := &types.LifecycleAnd{
					Prefix: aws.ToString(v.Value.Prefix),
				}
				for _, tag := range v.Value.Tags {
					and.Tags = append(and.Tags, types.LifecycleTag{
						Key:   aws.ToString(tag.Key),
						Value: aws.ToString(tag.Value),
					})
				}
				filter.And = and
			}
			lcRule.Filter = filter
		}

		// Handle expiration
		if rule.Expiration != nil {
			lcRule.Expiration = &types.LifecycleExpiration{
				Days:                      int(aws.ToInt32(rule.Expiration.Days)),
				ExpiredObjectDeleteMarker: aws.ToBool(rule.Expiration.ExpiredObjectDeleteMarker),
			}
		}

		// Handle transitions (take first one)
		if len(rule.Transitions) > 0 {
			lcRule.Transition = &types.LifecycleTransition{
				Days:         int(aws.ToInt32(rule.Transitions[0].Days)),
				StorageClass: string(rule.Transitions[0].StorageClass),
			}
		}

		// Handle abort incomplete multipart upload
		if rule.AbortIncompleteMultipartUpload != nil {
			lcRule.AbortIncompleteMultipartUpload = &types.AbortIncompleteMultipartUpload{
				DaysAfterInitiation: int(aws.ToInt32(rule.AbortIncompleteMultipartUpload.DaysAfterInitiation)),
			}
		}

		// Handle noncurrent version expiration
		if rule.NoncurrentVersionExpiration != nil {
			lcRule.NoncurrentVersionExpiration = &types.NoncurrentVersionExpiration{
				NoncurrentDays: int(aws.ToInt32(rule.NoncurrentVersionExpiration.NoncurrentDays)),
			}
		}

		lc.Rules[i] = lcRule
	}

	// Marshal back to XML
	return xml.Marshal(lc)
}

// DeleteBucketLifecycle removes the lifecycle configuration from a bucket.
func (b *s3Backend) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	_, err := b.client.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{
		Bucket: aws.String(bucket),
	})
	return err
}
