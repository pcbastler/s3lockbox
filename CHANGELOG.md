# Changelog

All notable changes to S3 Lockbox are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **CI build**: Fix CI build issues by switching to shell commands and ensuring Docker CLI availability.
- **Changelog CI**: Install `jq` dependency in the changelog workflow to prevent execution errors.
- **Tink encryption**: Fix critical issues in Tink encryption, including header validation, key extraction, and segment layout, ensuring reliable encryption and decryption processes.
- **Multipart upload state**: Correct multipart upload state handling to prevent data corruption during uploads.
- **S3 streaming uploads**: Correct Content-Length handling for streaming uploads to S3.
- **Tink segment size calculation**: Fix calculation for range requests to ensure accurate data retrieval.
- **Upload-artifact version**: Resolve compatibility issues with Gitea by fixing the upload-artifact version.

### Changed
- **README disclaimer**: Add a critical bug warning to the README, advising against using the software in production due to potential data corruption issues.
- **Release workflow**: Enhance the release process with automatic updates to the CHANGELOG for new releases, ensuring consistent documentation of changes.
- **Configuration file relocation**: Move configuration files from `configs/` to `config/`.
- **README restructuring**: Update README with an introductory sentence and improved structure.
- **Security documentation**: Update SECURITY.md for clarity and completeness.

### Added
- **Standalone decrypt-only CLI tool**: Introduce `s3lockbox-decrypt`, a standalone command-line tool for decrypting files encrypted with S3 Lockbox, supporting both single file and recursive directory decryption.
- **Automatic CHANGELOG release conversion**: Implement automatic conversion of [Unreleased] changes to a new version section during the release workflow.
- **AI-powered changelog workflow**: Automate changelog generation with AI assistance.
- **User metadata support**: Allow custom user metadata (`x-amz-meta-*`) for S3 objects.
- **ListBuckets API support**: Enable listing of available S3 buckets.
- **Comprehensive integration test suite**: Introduce extensive integration tests for enhanced reliability.
- **Integration test framework**: Implement Docker-based isolation for integration tests.
- **Manual trigger for build and integration test workflows**: Allow manual execution of CI/CD workflows.
- Orphaned multipart upload cleanup at startup and during operation

---

## [0.1.4] - 2026-01-24

### Added
- **S3 Object Versioning**: Full support for S3 object versioning
- **Recursive operations**: `encrypt`, `decrypt`, and `get` commands now support recursive directory processing (`-r` flag)
- **Enterprise-readiness features**:
  - Middleware architecture for extensible request processing
  - Observability with structured logging and metrics
  - Resilience patterns for robust error handling
- **SigV4 authentication**: Native AWS Signature Version 4 support
- **Extended configuration options**: New enterprise features in config.example.yaml
- **Comprehensive Tink Streaming AEAD tests**: Full test coverage for encryption implementation

### Changed
- **Migrated to Tink Streaming AEAD**: Content encryption now uses Tink's native Streaming AEAD instead of custom chunk-based approach
- **Modular code structure**: Refactored large files into smaller, focused modules
- **Immutable config refactoring**: Configuration is immutable after startup

### Fixed
- **S3 SignatureDoesNotMatch**: Fixed streaming uploads that caused signature errors with AWS S3

---

## [0.1.3] - 2026-01-23

### Added
- **Fuzz testing**: Extended tests with fuzzing for improved robustness
- **IP-binding security**: Improved control over allowed IP addresses

### Changed
- **Structured logging (slog)**: Migrated from fmt/log to Go's structured logging
- **Code review improvements**: Various security enhancements and optimizations based on code review

---

## [0.1.2] - 2026-01-23

### Added
- **TTL-based multipart cleanup**: Automatic cleanup of incomplete multipart uploads after configurable time
- **Verbose build flag**: `--verbose` option for release builds

### Changed
- **Modular architecture**: Refactored monolithic `Operations` struct into focused components
- **New packages**:
  - `encryption`: Isolated encryption logic
  - `storage`: S3 backend operations
  - `multipart`: Multipart upload handling
- **Clean Architecture**: Improved code organization following Clean Architecture principles

---

## [0.1.1] - 2026-01-22

### ⚠️ BREAKING CHANGES
- **Legacy encryption removed**: Support for the old encryption mode has been removed. New Tink v2 keysets are required.

### Added
- **Tink v2 streaming encryption**: New encryption using AES-256-GCM-HKDF via Google Tink
- **HKDF key derivation**: Separate keys for content, paths, and metadata derived from master key
- **Password-based keyset generation**:
  - `keyset generate-from-password` command
  - Argon2id with strong defaults (64MB memory, 3 iterations)
  - Reproducible: Same password = same keyset (no backup needed)
- **Direct S3 CLI commands**:
  - `put`: Upload files directly to S3 with encryption
  - `get`: Download and decrypt files from S3
  - `list`: List objects in buckets
  - `info`: Display object information
  - `buckets`: List available buckets
- **Unified encrypt/decrypt format**: Local encryption/decryption uses the same format as S3 operations
- **Progress bar**: `--progress` flag for upload/download with speed display
- **Multi-format decrypt**: Support for various encrypted formats

### Changed
- **Dockerfile updated**: Go 1.24 for go.mod compatibility
- **Documentation**: README updated with password-keyset documentation
- **.gitignore**: Tink keysets and test files excluded

---

## [0.1.0] - 2026-01-22

### Initial Release 🎉

#### Core Features
- **S3-compatible proxy**: Transparent encryption of all data between client and S3 backend
- **Path encryption**: Object paths are encrypted, hiding directory structure
- **Content encryption**: All object data encrypted using AES-256-GCM
- **Metadata encryption**: ContentType and other metadata encrypted in S3 custom metadata field

#### S3 Operations
- List Objects (`GET /{bucket}`)
- Get Object (`GET /{bucket}/{key}`)
- Put Object (`PUT /{bucket}/{key}`)
- Delete Object (`DELETE /{bucket}/{key}`)
- Head Object (`HEAD /{bucket}/{key}`)
- Head Bucket (`HEAD /{bucket}`)

#### Multipart Upload Support
- Full support for S3 multipart uploads
- Correct chunk alignment for reliable downloads
- Configurable chunk size via config/environment variables
- Fix for parts without complete chunks
- S3 retry support through buffered encrypted data

#### Range Requests
- Efficient partial reads of encrypted content
- EOF handling fix in rangeDecryptingReader
- Range request logging

#### Presigned URLs
- Generation of temporary access URLs
- Configurable max expiry
- Separate presign secret key

#### Configuration
- YAML configuration file
- Environment variables for Docker/container deployments
- Direct credentials in config or via env var reference
- Configurable listen address and public URL

#### Multi-Provider Support
- AWS S3
- Hetzner Object Storage
- Wasabi
- Backblaze B2
- Cloudflare R2
- MinIO
- Any S3-compatible provider

#### Deployment
- Docker support with docker-compose
- Gitea CI/CD workflow
- Docker container build pipeline
- Version info in builds
- Gitea release workflow with AI-generated release notes

#### Testing
- Comprehensive unit tests
- PUT/GET tests with various file sizes
- Range request tests
- Multipart upload tests
- Real S3 integration test support via environment variables
- S3 compatibility test targets

#### Performance
- Optimized streaming readers with reusable chunk buffers
- Plaintext size stored in encrypted metadata for exact reporting

---

[Unreleased]: https://github.com/user/s3lockbox/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/user/s3lockbox/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/user/s3lockbox/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/user/s3lockbox/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/user/s3lockbox/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/user/s3lockbox/releases/tag/v0.1.0
