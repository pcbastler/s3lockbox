package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
)

var listCmd = &cobra.Command{
	Use:   "list BUCKET [PREFIX]",
	Short: "List objects in bucket",
	Long: `Lists objects in an encrypted S3 bucket.

By default, shows directory-style listing with common prefixes.
Use --recursive to list all objects without grouping.
Use --long for detailed output including size and date.

Examples:
  s3lockbox list -c config.yaml mybucket
  s3lockbox list -c config.yaml mybucket data/
  s3lockbox list -c config.yaml -l mybucket
  s3lockbox list -c config.yaml -lr mybucket data/`,
	Args: cobra.RangeArgs(1, 2),
	RunE: runList,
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

func runList(cmd *cobra.Command, args []string) error {
	bucket := args[0]
	prefix := ""
	if len(args) > 1 {
		prefix = args[1]
	}

	long, _ := cmd.Flags().GetBool("long")
	recursive, _ := cmd.Flags().GetBool("recursive")
	human, _ := cmd.Flags().GetBool("human")

	// Initialize S3 context
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return err
	}

	ctx := context.Background()

	// Determine delimiter
	delimiter := "/"
	if recursive {
		delimiter = ""
	}

	// List objects with pagination
	token := ""
	for {
		result, err := s3ctx.Ops.ListObjects(ctx, bucket, prefix, delimiter, 1000, token)
		if err != nil {
			return fmt.Errorf("list objects: %w", err)
		}

		// Print common prefixes (directories)
		for _, p := range result.CommonPrefixes {
			if long {
				fmt.Printf("%12s %s\n", "PRE", p)
			} else {
				fmt.Println(p)
			}
		}

		// Print objects
		for _, obj := range result.Objects {
			if long {
				size := formatSizeFixed(obj.Size, human)
				date := obj.LastModified.Format("2006-01-02 15:04")
				fmt.Printf("%s %10s  %s\n", date, size, obj.Key)
			} else {
				fmt.Println(obj.Key)
			}
		}

		// Check for more results
		if !result.IsTruncated || result.NextToken == "" {
			break
		}
		token = result.NextToken
	}

	return nil
}

// formatSizeFixed formats size with fixed width for alignment.
func formatSizeFixed(bytes int64, human bool) string {
	if human {
		return formatSize(bytes)
	}
	return fmt.Sprintf("%d", bytes)
}

func init() {
	rootCmd.AddCommand(listCmd)
	addS3Flags(listCmd)

	listCmd.Flags().BoolP("long", "l", false, "Use long listing format")
	listCmd.Flags().BoolP("recursive", "r", false, "List recursively (no common prefixes)")
	listCmd.Flags().Bool("human", false, "Human-readable sizes")
}
