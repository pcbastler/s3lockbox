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
	Use:   "get <remote> <local>",
	Short: "Download and decrypt file or folder from S3",
	Long: `Downloads and decrypts files from encrypted S3 storage.

Remote path comes first (bucket/key format), then local path.
If local path is a directory, the file is saved with the decrypted remote filename.
Use "-" as local path to write to stdout (single file only).
Use --recursive for downloading entire prefixes.

Examples:
  s3lockbox -c config.yaml get mybucket/path/to/file.txt ./output.txt
  s3lockbox -c config.yaml get mybucket/path/to/file.txt ./downloads/
  s3lockbox -c config.yaml get mybucket/path/to/file.txt -
  s3lockbox -c config.yaml get -r mybucket/folder/ ./local/`,
	Args: cobra.ExactArgs(2),
	RunE: runGet,
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return completeRemotePath(cmd, args, toComplete)
		case 1:
			return nil, cobra.ShellCompDirectiveDefault // Local file completion
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	},
}

func runGet(cmd *cobra.Command, args []string) error {
	remotePath := args[0]
	localPath := args[1]

	bucket, key, err := parseRemotePath(remotePath)
	if err != nil {
		return err
	}

	recursive, _ := cmd.Flags().GetBool("recursive")
	showProgress, _ := cmd.Flags().GetBool("progress")
	unencrypted, _ := cmd.Flags().GetBool("unencrypted")

	// Initialize S3 context
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return err
	}

	ctx := context.Background()

	if recursive {
		return downloadRecursive(ctx, s3ctx, bucket, key, localPath, showProgress, unencrypted)
	}

	if unencrypted {
		return downloadFileRaw(ctx, s3ctx, bucket, key, localPath, showProgress)
	}

	return downloadFile(ctx, s3ctx, bucket, key, localPath, showProgress)
}

// downloadFileRaw downloads a file without decrypting the content.
// If localPath is a directory, the file is saved with .enc extension.
func downloadFileRaw(ctx context.Context, s3ctx *S3Context, bucket, key, localPath string, showProgress bool) error {
	// Get raw object (no decryption)
	reader, meta, err := s3ctx.Store.GetRaw(ctx, bucket, key)
	if err != nil {
		return fmt.Errorf("get object: %w", err)
	}
	defer reader.Close()

	// Determine final output path
	var finalPath string
	if localPath == "-" {
		finalPath = "-"
	} else {
		info, err := os.Stat(localPath)
		if err == nil && info.IsDir() {
			// Directory: use decrypted filename with .enc extension
			finalPath = filepath.Join(localPath, filepath.Base(key)+".enc")
		} else {
			finalPath = localPath
		}
	}

	// Determine output
	var output io.Writer
	if finalPath == "-" {
		output = os.Stdout
		showProgress = false
	} else {
		dir := filepath.Dir(finalPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("create directory: %w", err)
			}
		}

		f, err := os.Create(finalPath)
		if err != nil {
			return fmt.Errorf("create file: %w", err)
		}
		defer f.Close()
		output = f
	}

	// Copy with optional progress
	if showProgress {
		StartProgress()
		name := filepath.Base(key) + ".enc"
		pw := NewProgressWriter(output, meta.Size, name, printProgress)
		_, err = io.Copy(pw, reader)
		clearProgress()
		if err == nil {
			fmt.Fprintf(os.Stderr, "Downloaded (raw) %s/%s -> %s (%s)\n", bucket, key, finalPath, formatSize(meta.Size))
		}
	} else {
		_, err = io.Copy(output, reader)
	}

	if err != nil {
		return fmt.Errorf("download: %w", err)
	}

	return nil
}

func downloadFile(ctx context.Context, s3ctx *S3Context, bucket, key, localPath string, showProgress bool) error {
	// Get object
	reader, meta, err := s3ctx.Store.Get(ctx, bucket, key)
	if err != nil {
		return fmt.Errorf("get object: %w", err)
	}
	defer reader.Close()

	// Determine final output path
	var finalPath string
	if localPath == "-" {
		finalPath = "-"
	} else {
		// Check if localPath is a directory
		info, err := os.Stat(localPath)
		if err == nil && info.IsDir() {
			// Local is a directory: use decrypted filename from key
			finalPath = filepath.Join(localPath, filepath.Base(key))
		} else {
			// Local is a file path (or doesn't exist yet)
			finalPath = localPath
		}
	}

	// Determine output
	var output io.Writer
	if finalPath == "-" {
		output = os.Stdout
		showProgress = false // No progress for stdout
	} else {
		// Create parent directories if needed
		dir := filepath.Dir(finalPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("create directory: %w", err)
			}
		}

		f, err := os.Create(finalPath)
		if err != nil {
			return fmt.Errorf("create file: %w", err)
		}
		defer f.Close()
		output = f
	}

	// Copy with optional progress
	if showProgress {
		StartProgress()
		name := filepath.Base(key)
		pw := NewProgressWriter(output, meta.Size, name, printProgress)
		_, err = io.Copy(pw, reader)
		clearProgress()
		if err == nil {
			fmt.Fprintf(os.Stderr, "Downloaded %s/%s -> %s (%s)\n", bucket, key, finalPath, formatSize(meta.Size))
		}
	} else {
		_, err = io.Copy(output, reader)
	}

	if err != nil {
		return fmt.Errorf("download: %w", err)
	}

	return nil
}

func downloadRecursive(ctx context.Context, s3ctx *S3Context, bucket, prefix, localDir string, showProgress, unencrypted bool) error {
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
		result, err := s3ctx.Store.List(ctx, bucket, prefix, "", 1000, token)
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

		var err error
		if unencrypted {
			err = downloadFileRaw(ctx, s3ctx, bucket, obj.key, localPath, showProgress)
		} else {
			err = downloadFile(ctx, s3ctx, bucket, obj.key, localPath, showProgress)
		}
		if err != nil {
			return fmt.Errorf("download %s: %w", obj.key, err)
		}

		totalSize += obj.size
	}

	if showProgress {
		if unencrypted {
			fmt.Fprintf(os.Stderr, "Downloaded %d files (raw) (%s)\n", len(objects), formatSize(totalSize))
		} else {
			fmt.Fprintf(os.Stderr, "Downloaded %d files (%s)\n", len(objects), formatSize(totalSize))
		}
	}

	return nil
}

func init() {
	rootCmd.AddCommand(getCmd)
	addS3Flags(getCmd)

	getCmd.Flags().BoolP("recursive", "r", false, "Download all objects with prefix")
	getCmd.Flags().BoolP("unencrypted", "u", false, "Download without decryption (raw encrypted data)")
}
