// Package backend provides the S3 backend client interface and implementation.
package backend

import (
	"context"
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
)

// S3Backend abstracts S3 operations.
type S3Backend interface {
	// Object operations
	PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string, metadata map[string]string) error
	GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error)
	GetObjectRange(ctx context.Context, bucket, key string, start, end int64) (io.ReadCloser, error)
	DeleteObject(ctx context.Context, bucket, key string) (*types.DeleteResult, error)
	HeadObject(ctx context.Context, bucket, key string) (*types.ObjectMeta, error)
	CopyObject(ctx context.Context, srcBucket, srcKey, dstBucket, dstKey string) error

	// Version-aware operations
	GetObjectVersion(ctx context.Context, bucket, key, versionId string) (io.ReadCloser, *types.ObjectMeta, error)
	HeadObjectVersion(ctx context.Context, bucket, key, versionId string) (*types.ObjectMeta, error)
	DeleteObjectVersion(ctx context.Context, bucket, key, versionId string) (*types.DeleteResult, error)

	// Bucket operations
	HeadBucket(ctx context.Context, bucket string) error
	ListBuckets(ctx context.Context) ([]string, error)

	// Listing
	ListObjects(ctx context.Context, bucket, prefix, delimiter string, maxKeys int, token string) (*types.ListResult, error)
	ListObjectVersions(ctx context.Context, bucket, prefix, keyMarker, versionIdMarker string, maxKeys int) (*types.ListVersionsResult, error)

	// Multipart
	CreateMultipartUpload(ctx context.Context, bucket, key, contentType string, metadata map[string]string) (string, error)
	UploadPart(ctx context.Context, bucket, key, uploadID string, partNum int, body io.Reader, size int64) (string, error)
	CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []types.CompletedPart) error
	AbortMultipartUpload(ctx context.Context, bucket, key, uploadID string) error
	ListMultipartUploads(ctx context.Context, bucket, keyMarker, uploadIDMarker string, maxUploads int) ([]types.MultipartUploadInfo, string, string, error)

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
