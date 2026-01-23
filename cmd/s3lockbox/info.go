package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
)

var infoCmd = &cobra.Command{
	Use:   "info BUCKET KEY",
	Short: "Show object information",
	Long: `Displays metadata for an encrypted object.

Shows decrypted metadata including original size, content-type,
last modified date, and ETag.

Example:
  s3lockbox info -c config.yaml mybucket path/to/file.txt`,
	Args: cobra.ExactArgs(2),
	RunE: runInfo,
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return completeBuckets(cmd, args, toComplete)
		case 1:
			return completeKeys(cmd, args, toComplete)
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	},
}

func runInfo(cmd *cobra.Command, args []string) error {
	bucket := args[0]
	key := args[1]

	// Initialize S3 context
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return err
	}

	ctx := context.Background()

	// Get object metadata
	meta, err := s3ctx.Ops.HeadObject(ctx, bucket, key)
	if err != nil {
		return fmt.Errorf("get object info: %w", err)
	}

	// Display metadata
	fmt.Printf("Object: %s\n", key)
	fmt.Printf("Bucket: %s\n", bucket)
	fmt.Printf("  Size: %d bytes (%s)\n", meta.Size, formatSize(meta.Size))
	fmt.Printf("  Type: %s\n", meta.ContentType)
	fmt.Printf("  Modified: %s\n", meta.LastModified.Format("2006-01-02 15:04:05 UTC"))
	fmt.Printf("  ETag: %s\n", meta.ETag)

	return nil
}

func init() {
	rootCmd.AddCommand(infoCmd)
	addS3Flags(infoCmd)
}
