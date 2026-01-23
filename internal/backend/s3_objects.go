package backend

import (
	"context"
	"fmt"
	"io"

	"s3lockbox/internal/types"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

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
