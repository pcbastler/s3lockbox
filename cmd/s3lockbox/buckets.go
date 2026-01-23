package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
)

var bucketsCmd = &cobra.Command{
	Use:   "buckets",
	Short: "List all buckets",
	Long: `Lists all available buckets in the S3-compatible storage.

Example:
  s3lockbox buckets -c config.yaml`,
	Args: cobra.NoArgs,
	RunE: runBuckets,
}

func runBuckets(cmd *cobra.Command, args []string) error {
	// Initialize S3 context
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return err
	}

	ctx := context.Background()

	buckets, err := s3ctx.Backend.ListBuckets(ctx)
	if err != nil {
		return fmt.Errorf("list buckets: %w", err)
	}

	if len(buckets) == 0 {
		fmt.Println("No buckets found")
		return nil
	}

	for _, bucket := range buckets {
		fmt.Println(bucket)
	}

	return nil
}

func init() {
	rootCmd.AddCommand(bucketsCmd)
	addS3Flags(bucketsCmd)
}
