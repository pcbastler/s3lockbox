package main

import (
	"context"
	"strings"

	"github.com/spf13/cobra"
)

// completeBuckets returns bucket names for shell completion.
func completeBuckets(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	buckets, err := s3ctx.Backend.ListBuckets(context.Background())
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	// Filter by prefix
	var matches []string
	for _, b := range buckets {
		if strings.HasPrefix(b, toComplete) {
			matches = append(matches, b)
		}
	}

	return matches, cobra.ShellCompDirectiveNoFileComp
}

// completeKeys returns object keys for shell completion.
func completeKeys(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) < 1 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	bucket := args[0]

	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	// List objects with prefix, using delimiter for directory-style completion
	result, err := s3ctx.Ops.ListObjects(context.Background(), bucket, toComplete, "/", 100, "")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	var completions []string

	// Add common prefixes (directories)
	for _, prefix := range result.CommonPrefixes {
		completions = append(completions, prefix)
	}

	// Add object keys
	for _, obj := range result.Objects {
		completions = append(completions, obj.Key)
	}

	return completions, cobra.ShellCompDirectiveNoFileComp
}

// completeRemotePath returns bucket/key completions for shell completion.
// Handles the combined "bucket/key" format.
func completeRemotePath(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	// Check if we have a bucket prefix (contains /)
	if idx := strings.Index(toComplete, "/"); idx >= 0 {
		// We have a bucket, complete keys
		bucket := toComplete[:idx]
		keyPrefix := toComplete[idx+1:]

		result, err := s3ctx.Ops.ListObjects(context.Background(), bucket, keyPrefix, "/", 100, "")
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		var completions []string

		// Add common prefixes (directories)
		for _, prefix := range result.CommonPrefixes {
			completions = append(completions, bucket+"/"+prefix)
		}

		// Add object keys
		for _, obj := range result.Objects {
			completions = append(completions, bucket+"/"+obj.Key)
		}

		return completions, cobra.ShellCompDirectiveNoFileComp
	}

	// No slash yet, complete bucket names
	buckets, err := s3ctx.Backend.ListBuckets(context.Background())
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	var matches []string
	for _, b := range buckets {
		if strings.HasPrefix(b, toComplete) {
			// Add trailing slash to indicate more completion needed
			matches = append(matches, b+"/")
		}
	}

	return matches, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
}
