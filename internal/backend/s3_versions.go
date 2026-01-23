package backend

import (
	"context"

	"s3lockbox/internal/types"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// ListObjectVersions lists all versions of objects in a bucket.
func (b *s3Backend) ListObjectVersions(ctx context.Context, bucket, prefix, keyMarker, versionIdMarker string, maxKeys int) (*types.ListVersionsResult, error) {
	return withRetry(ctx, b.retryCfg, func() (*types.ListVersionsResult, error) {
		input := &s3.ListObjectVersionsInput{
			Bucket: aws.String(bucket),
		}

		if prefix != "" {
			input.Prefix = aws.String(prefix)
		}
		if keyMarker != "" {
			input.KeyMarker = aws.String(keyMarker)
		}
		if versionIdMarker != "" {
			input.VersionIdMarker = aws.String(versionIdMarker)
		}
		if maxKeys > 0 {
			input.MaxKeys = aws.Int32(int32(maxKeys))
		}

		output, err := b.client.ListObjectVersions(ctx, input)
		if err != nil {
			return nil, err
		}

		result := &types.ListVersionsResult{
			IsTruncated:         aws.ToBool(output.IsTruncated),
			NextKeyMarker:       aws.ToString(output.NextKeyMarker),
			NextVersionIdMarker: aws.ToString(output.NextVersionIdMarker),
		}

		// Map versions
		for _, v := range output.Versions {
			result.Versions = append(result.Versions, types.ObjectVersion{
				Key:          aws.ToString(v.Key),
				VersionId:    aws.ToString(v.VersionId),
				IsLatest:     aws.ToBool(v.IsLatest),
				LastModified: aws.ToTime(v.LastModified),
				ETag:         aws.ToString(v.ETag),
				Size:         aws.ToInt64(v.Size),
			})
		}

		// Map delete markers
		for _, dm := range output.DeleteMarkers {
			result.DeleteMarkers = append(result.DeleteMarkers, types.ObjectVersion{
				Key:            aws.ToString(dm.Key),
				VersionId:      aws.ToString(dm.VersionId),
				IsLatest:       aws.ToBool(dm.IsLatest),
				LastModified:   aws.ToTime(dm.LastModified),
				IsDeleteMarker: true,
			})
		}

		// Map common prefixes
		for _, cp := range output.CommonPrefixes {
			result.CommonPrefixes = append(result.CommonPrefixes, aws.ToString(cp.Prefix))
		}

		return result, nil
	})
}
