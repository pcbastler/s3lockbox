package backend

import (
	"context"
	"io"

	"s3lockbox/internal/types"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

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
	// Wrap body in lengthReader if size is known (same as PutObject).
	var wrappedBody io.Reader = body
	if size > 0 {
		wrappedBody = &lengthReader{Reader: body, length: int(size)}
	}

	input := &s3.UploadPartInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String(key),
		UploadId:   aws.String(uploadID),
		PartNumber: aws.Int32(int32(partNum)),
		Body:       wrappedBody,
	}

	if size > 0 {
		input.ContentLength = aws.Int64(size)
	}

	// Use UNSIGNED-PAYLOAD and disable retries for streaming compatibility.
	output, err := b.client.UploadPart(ctx, input, func(o *s3.Options) {
		o.APIOptions = append(o.APIOptions, v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware)
		o.RetryMaxAttempts = 1 // Disable retries - stream is not seekable
	})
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

// ListMultipartUploads lists in-progress multipart uploads.
// Returns uploads, nextKeyMarker, nextUploadIDMarker for pagination.
func (b *s3Backend) ListMultipartUploads(ctx context.Context, bucket, keyMarker, uploadIDMarker string, maxUploads int) ([]types.MultipartUploadInfo, string, string, error) {
	input := &s3.ListMultipartUploadsInput{
		Bucket: aws.String(bucket),
	}

	if keyMarker != "" {
		input.KeyMarker = aws.String(keyMarker)
	}
	if uploadIDMarker != "" {
		input.UploadIdMarker = aws.String(uploadIDMarker)
	}
	if maxUploads > 0 {
		input.MaxUploads = aws.Int32(int32(maxUploads))
	}

	output, err := b.client.ListMultipartUploads(ctx, input)
	if err != nil {
		return nil, "", "", err
	}

	uploads := make([]types.MultipartUploadInfo, 0, len(output.Uploads))
	for _, u := range output.Uploads {
		uploads = append(uploads, types.MultipartUploadInfo{
			Key:       aws.ToString(u.Key),
			UploadID:  aws.ToString(u.UploadId),
			Initiated: aws.ToTime(u.Initiated),
		})
	}

	nextKeyMarker := aws.ToString(output.NextKeyMarker)
	nextUploadIDMarker := aws.ToString(output.NextUploadIdMarker)

	return uploads, nextKeyMarker, nextUploadIDMarker, nil
}
