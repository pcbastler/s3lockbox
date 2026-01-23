package backend

import (
	"context"
	"encoding/xml"
	"fmt"

	"s3lockbox/internal/types"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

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
