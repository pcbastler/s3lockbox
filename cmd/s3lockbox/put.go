package main

import (
	"context"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

var putCmd = &cobra.Command{
	Use:   "put <local> <remote>",
	Short: "Upload file or folder to encrypted S3 storage",
	Long: `Uploads and encrypts files to S3-compatible storage.

Local path comes first, then remote path in bucket/key format.
For folders, use --recursive.

Examples:
  s3lockbox -c config.yaml put ./local.txt mybucket/remote/path.txt
  s3lockbox -c config.yaml put -r ./local/ mybucket/folder/`,
	Args: cobra.ExactArgs(2),
	RunE: runPut,
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return nil, cobra.ShellCompDirectiveDefault // Local file completion
		case 1:
			return completeRemotePath(cmd, args, toComplete)
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	},
}

func runPut(cmd *cobra.Command, args []string) error {
	localPath := args[0]
	remotePath := args[1]

	bucket, key, err := parseRemotePath(remotePath)
	if err != nil {
		return err
	}

	recursive, _ := cmd.Flags().GetBool("recursive")
	showProgress, _ := cmd.Flags().GetBool("progress")
	contentType, _ := cmd.Flags().GetString("content-type")

	// Initialize S3 context
	s3ctx, err := InitS3Context(cmd)
	if err != nil {
		return err
	}

	ctx := context.Background()

	// Check if local path is a directory
	info, err := os.Stat(localPath)
	if err != nil {
		return fmt.Errorf("stat local path: %w", err)
	}

	if info.IsDir() {
		if !recursive {
			return fmt.Errorf("local path is a directory; use --recursive to upload folders")
		}
		return uploadRecursive(ctx, s3ctx, bucket, key, localPath, showProgress)
	}

	return uploadFile(ctx, s3ctx, bucket, key, localPath, contentType, showProgress)
}

func uploadFile(ctx context.Context, s3ctx *S3Context, bucket, key, localPath, contentType string, showProgress bool) error {
	// Open file
	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	// Get file size
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat file: %w", err)
	}
	size := info.Size()

	// Detect content type if not specified
	if contentType == "" {
		contentType = detectContentType(localPath)
	}

	// Create reader with optional progress
	var reader io.Reader = f
	if showProgress {
		StartProgress()
		name := filepath.Base(localPath)
		reader = NewProgressReader(f, size, name, printProgress)
	}

	// Upload (no user metadata from CLI)
	if err := s3ctx.Store.Put(ctx, bucket, key, reader, size, contentType, nil); err != nil {
		if showProgress {
			clearProgress()
		}
		return fmt.Errorf("upload: %w", err)
	}

	if showProgress {
		clearProgress()
		fmt.Fprintf(os.Stderr, "Uploaded %s -> %s/%s (%s)\n", localPath, bucket, key, formatSize(size))
	}

	return nil
}

func uploadRecursive(ctx context.Context, s3ctx *S3Context, bucket, prefix, localDir string, showProgress bool) error {
	// Ensure prefix ends with / for directory-like behavior
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	// Collect files to upload
	var files []struct {
		localPath string
		key       string
		size      int64
	}

	err := filepath.Walk(localDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}

		// Compute relative path
		relPath, err := filepath.Rel(localDir, path)
		if err != nil {
			return err
		}

		// Convert to forward slashes for S3 key
		key := prefix + filepath.ToSlash(relPath)

		files = append(files, struct {
			localPath string
			key       string
			size      int64
		}{localPath: path, key: key, size: info.Size()})

		return nil
	})
	if err != nil {
		return fmt.Errorf("walk directory: %w", err)
	}

	if len(files) == 0 {
		return fmt.Errorf("no files found in: %s", localDir)
	}

	// Upload each file
	var totalSize int64
	for i, file := range files {
		if showProgress {
			fmt.Fprintf(os.Stderr, "[%d/%d] %s\n", i+1, len(files), file.localPath)
		}

		if err := uploadFile(ctx, s3ctx, bucket, file.key, file.localPath, "", showProgress); err != nil {
			return fmt.Errorf("upload %s: %w", file.localPath, err)
		}

		totalSize += file.size
	}

	if showProgress {
		fmt.Fprintf(os.Stderr, "Uploaded %d files (%s)\n", len(files), formatSize(totalSize))
	}

	return nil
}

// detectContentType guesses MIME type from file extension.
func detectContentType(path string) string {
	ext := filepath.Ext(path)
	if ext == "" {
		return "application/octet-stream"
	}

	mimeType := mime.TypeByExtension(ext)
	if mimeType == "" {
		return "application/octet-stream"
	}

	return mimeType
}

func init() {
	rootCmd.AddCommand(putCmd)
	addS3Flags(putCmd)

	putCmd.Flags().BoolP("recursive", "r", false, "Upload folder recursively")
	putCmd.Flags().StringP("content-type", "t", "", "Content-Type (auto-detected if not set)")
}
