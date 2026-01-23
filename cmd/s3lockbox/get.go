package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

var getCmd = &cobra.Command{
	Use:   "get BUCKET KEY LOCAL_PATH",
	Short: "Download and decrypt file or folder from S3",
	Long: `Downloads and decrypts files from encrypted S3 storage.

Use - as LOCAL_PATH to write to stdout (single file only).
Use --recursive for downloading entire prefixes.

Examples:
  s3lockbox get -c config.yaml mybucket path/to/file.txt ./output.txt
  s3lockbox get -c config.yaml mybucket path/to/file.txt -
  s3lockbox get -c config.yaml --recursive mybucket folder/ ./local/`,
	Args: cobra.ExactArgs(3),
	RunE: runGet,
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return completeBuckets(cmd, args, toComplete)
		case 1:
			return completeKeys(cmd, args, toComplete)
		default:
			return nil, cobra.ShellCompDirectiveDefault // Local file completion
		}
	},
}

func runGet(cmd *cobra.Command, args []string) error {
	bucket := args[0]
	key := args[1]
	localPath := args[2]

	recursive, _ := cmd.Flags().GetBool("recursive")
	showProgress, _ := cmd.Flags().GetBool("progress")

	// Initialize S3 context
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return err
	}

	ctx := context.Background()

	if recursive {
		return downloadRecursive(ctx, s3ctx, bucket, key, localPath, showProgress)
	}

	return downloadFile(ctx, s3ctx, bucket, key, localPath, showProgress)
}

func downloadFile(ctx context.Context, s3ctx *S3Context, bucket, key, localPath string, showProgress bool) error {
	// Get object
	reader, meta, err := s3ctx.Ops.GetObject(ctx, bucket, key)
	if err != nil {
		return fmt.Errorf("get object: %w", err)
	}
	defer reader.Close()

	// Determine output
	var output io.Writer
	if localPath == "-" {
		output = os.Stdout
		showProgress = false // No progress for stdout
	} else {
		// Create parent directories if needed
		dir := filepath.Dir(localPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("create directory: %w", err)
			}
		}

		f, err := os.Create(localPath)
		if err != nil {
			return fmt.Errorf("create file: %w", err)
		}
		defer f.Close()
		output = f
	}

	// Copy with optional progress
	if showProgress {
		name := filepath.Base(key)
		pw := NewProgressWriter(output, meta.Size, name, printProgress)
		_, err = io.Copy(pw, reader)
		clearProgress()
		if err == nil {
			fmt.Fprintf(os.Stderr, "Downloaded %s (%s)\n", key, formatSize(meta.Size))
		}
	} else {
		_, err = io.Copy(output, reader)
	}

	if err != nil {
		return fmt.Errorf("download: %w", err)
	}

	return nil
}

func downloadRecursive(ctx context.Context, s3ctx *S3Context, bucket, prefix, localDir string, showProgress bool) error {
	// Ensure prefix ends with / for directory-like behavior
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	// List all objects with prefix
	var objects []struct {
		key  string
		size int64
	}

	token := ""
	for {
		result, err := s3ctx.Ops.ListObjects(ctx, bucket, prefix, "", 1000, token)
		if err != nil {
			return fmt.Errorf("list objects: %w", err)
		}

		for _, obj := range result.Objects {
			objects = append(objects, struct {
				key  string
				size int64
			}{key: obj.Key, size: obj.Size})
		}

		if !result.IsTruncated || result.NextToken == "" {
			break
		}
		token = result.NextToken
	}

	if len(objects) == 0 {
		return fmt.Errorf("no objects found with prefix: %s", prefix)
	}

	// Download each object
	var totalSize int64
	for i, obj := range objects {
		// Compute relative path
		relPath := strings.TrimPrefix(obj.key, prefix)
		if relPath == "" {
			relPath = filepath.Base(obj.key)
		}
		localPath := filepath.Join(localDir, relPath)

		if showProgress {
			fmt.Fprintf(os.Stderr, "[%d/%d] %s\n", i+1, len(objects), obj.key)
		}

		if err := downloadFile(ctx, s3ctx, bucket, obj.key, localPath, showProgress); err != nil {
			return fmt.Errorf("download %s: %w", obj.key, err)
		}

		totalSize += obj.size
	}

	if showProgress {
		fmt.Fprintf(os.Stderr, "Downloaded %d files (%s)\n", len(objects), formatSize(totalSize))
	}

	return nil
}

func init() {
	rootCmd.AddCommand(getCmd)
	addS3Flags(getCmd)

	getCmd.Flags().BoolP("recursive", "r", false, "Download all objects with prefix")
}
