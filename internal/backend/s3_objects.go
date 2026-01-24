package backend

import (
	"context"
	"fmt"
	"io"

	"s3lockbox/internal/types"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// lengthReader wraps an io.Reader and provides Len() method.
// AWS SDK v2 requires the body to implement Len() int to set Content-Length
// when the body is not seekable (see github.com/aws/aws-sdk-go-v2/issues/2511).
type lengthReader struct {
	io.Reader
	length int
}

func (r *lengthReader) Len() int {
	return r.length
}

// PutObject uploads an object to S3.
func (b *s3Backend) PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string, metadata map[string]string) error {
	// Wrap body in lengthReader if size is known.
	// AWS SDK v2 checks for Len() int method to set Content-Length header
	// when the body is not seekable.
	var wrappedBody io.Reader = body
	if size > 0 {
		wrappedBody = &lengthReader{Reader: body, length: int(size)}
	}

	input := &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   wrappedBody,
	}

	// Also set ContentLength in input for completeness
	if size > 0 {
		input.ContentLength = aws.Int64(size)
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	if len(metadata) > 0 {
		input.Metadata = metadata
	}

	// Use UNSIGNED-PAYLOAD for streaming compatibility with S3-compatible backends.
	// This allows io.Pipe-based streaming without pre-computing Content-SHA256.
	// Also disable retries since our encrypted stream is not seekable and cannot be rewound.
	_, err := b.client.PutObject(ctx, input, func(o *s3.Options) {
		o.APIOptions = append(o.APIOptions, v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware)
		o.RetryMaxAttempts = 1 // Disable retries - stream is not seekable
	})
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
		Size:      aws.ToInt64(output.ContentLength),
		ETag:      aws.ToString(output.ETag),
		VersionId: aws.ToString(output.VersionId),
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

// GetObjectVersion retrieves a specific version of an object from S3.
func (b *s3Backend) GetObjectVersion(ctx context.Context, bucket, key, versionId string) (io.ReadCloser, *types.ObjectMeta, error) {
	output, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String(key),
		VersionId: aws.String(versionId),
	})
	if err != nil {
		return nil, nil, err
	}

	meta := &types.ObjectMeta{
		Size:           aws.ToInt64(output.ContentLength),
		ETag:           aws.ToString(output.ETag),
		VersionId:      aws.ToString(output.VersionId),
		IsDeleteMarker: aws.ToBool(output.DeleteMarker),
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
func (b *s3Backend) DeleteObject(ctx context.Context, bucket, key string) (*types.DeleteResult, error) {
	return withRetry(ctx, b.retryCfg, func() (*types.DeleteResult, error) {
		output, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		})
		if err != nil {
			return nil, err
		}
		return &types.DeleteResult{
			VersionId:    aws.ToString(output.VersionId),
			DeleteMarker: aws.ToBool(output.DeleteMarker),
		}, nil
	})
}

// DeleteObjectVersion removes a specific version of an object from S3.
func (b *s3Backend) DeleteObjectVersion(ctx context.Context, bucket, key, versionId string) (*types.DeleteResult, error) {
	return withRetry(ctx, b.retryCfg, func() (*types.DeleteResult, error) {
		output, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket:    aws.String(bucket),
			Key:       aws.String(key),
			VersionId: aws.String(versionId),
		})
		if err != nil {
			return nil, err
		}
		return &types.DeleteResult{
			VersionId:    aws.ToString(output.VersionId),
			DeleteMarker: aws.ToBool(output.DeleteMarker),
		}, nil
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
			Size:      aws.ToInt64(output.ContentLength),
			ETag:      aws.ToString(output.ETag),
			VersionId: aws.ToString(output.VersionId),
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

// HeadObjectVersion retrieves metadata for a specific version of an object.
func (b *s3Backend) HeadObjectVersion(ctx context.Context, bucket, key, versionId string) (*types.ObjectMeta, error) {
	return withRetry(ctx, b.retryCfg, func() (*types.ObjectMeta, error) {
		output, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket:    aws.String(bucket),
			Key:       aws.String(key),
			VersionId: aws.String(versionId),
		})
		if err != nil {
			return nil, err
		}

		meta := &types.ObjectMeta{
			Size:           aws.ToInt64(output.ContentLength),
			ETag:           aws.ToString(output.ETag),
			VersionId:      aws.ToString(output.VersionId),
			IsDeleteMarker: aws.ToBool(output.DeleteMarker),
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
