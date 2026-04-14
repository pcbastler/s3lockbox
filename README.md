# S3 Lockbox

> ⚠️ **Note:** This project is under active development. APIs may change without notice.

> **Disclaimer:** This software is provided "as is", without warranty of any kind, express or
> implied, including but not limited to the warranties of merchantability, fitness for a particular
> purpose, correctness, or completeness. Use at your own risk. The author assumes no liability for
> any damages, including data loss, arising from the use of this software.

> This software may contain bugs that could produce **corrupted or defective encrypted data**. Data may become unrecoverable or impossible to decrypt. Use at your own risk.

S3 Lockbox is an on-premises encrypting proxy for S3-compatible storage services.

## The Problem

Cloud storage providers can access your data. Even with server-side encryption (SSE), the provider holds the keys and can decrypt your files at any time - for maintenance, legal requests, or in case of a breach. Your sensitive data is only as secure as you trust your provider to be.

## The Solution

**S3 Lockbox encrypts everything before it leaves your infrastructure:**

- The storage provider sees only encrypted blobs with random-looking names
- Even if the provider is compromised, your data remains unreadable
- You control the keys - not the cloud provider
- Works with any S3-compatible storage (AWS, Hetzner, Wasabi, Backblaze, MinIO, etc.)

```
┌─────────────────────────────────────────────────────────────────────────┐
│ YOUR INFRASTRUCTURE (trusted)                                           │
│                                                                         │
│   ┌────────┐              ┌─────────────────┐                           │
│   │ Client │  Plaintext   │   S3 LOCKBOX    │                           │
│   │        │ ───────────► │                 │                           │
│   │ aws s3 │              │ Encrypts:       │                           │
│   │ rclone │              │  - Paths        │                           │
│   │ etc.   │              │  - Contents     │                           │
│   └────────┘              │  - Metadata     │                           │
│                           └────────┬────────┘                           │
│                                    │                                    │
│                              Keys stay here                             │
└────────────────────────────────────┼────────────────────────────────────┘
                                     │
                              Only ciphertext
                                     │
                                     ▼
                    ┌────────────────────────────────┐
                    │     S3 PROVIDER (untrusted)    │
                    │                                │
                    │  - Cannot read file names      │
                    │  - Cannot read file contents   │
                    │  - Cannot read metadata        │
                    │  - Sees only encrypted blobs   │
                    └────────────────────────────────┘
```

## Features

### Encryption
- **Path Encryption**: Object keys are encrypted and Base62-encoded, hiding your directory structure
- **Content Encryption**: AES-256-GCM-HKDF streaming encryption via [Google Tink](https://github.com/google/tink)
- **Metadata Encryption**: Content-Type and custom headers encrypted in S3 metadata
- **Key Rotation**: Add new keys anytime; old data remains decryptable

### S3 Compatibility
- **Full S3 API**: Works with aws-cli, rclone, any S3 SDK
- **Multipart Uploads**: Large file support with automatic cleanup of abandoned uploads
- **Range Requests**: Efficient partial reads of encrypted content
- **Presigned URLs**: Temporary access without exposing credentials
- **Object Versioning**: Support for S3 versioning (when enabled on backend)
- **Lifecycle Rules**: Manage lifecycle through proxy with automatic prefix encryption

### Operations
- **CLI Tool**: Direct S3 operations without running the proxy
- **Local Encryption**: Offline encrypt/decrypt for backup and recovery
- **Multi-Provider**: AWS S3, Hetzner, Wasabi, Backblaze B2, Cloudflare R2, MinIO, DigitalOcean Spaces, Scaleway

### Enterprise
- **SigV4 Authentication**: AWS Signature V4 request verification
- **TLS/mTLS**: Native TLS termination with optional client certificates
- **Rate Limiting**: Protection against excessive requests
- **Prometheus Metrics**: Monitoring endpoint for observability
- **Audit Logging**: Request logging for compliance

## Quick Start

### 1. Build

```bash
make build-cli
```

### 2. Generate Encryption Keyset

**Random keyset (requires secure backup):**
```bash
./bin/s3lockbox keyset generate --output keyset.json
chmod 600 keyset.json
```

**Or from password (reproducible, no backup needed):**
```bash
./bin/s3lockbox keyset generate-from-password --output keyset.json
# Enter password when prompted (use 12+ characters)
```

The same password always generates the same keyset, enabling recovery without backups.

### 3. Configure

```bash
cp config/config.example.yaml config.yaml
# Edit config.yaml with your S3 backend settings
```

Minimal configuration:
```yaml
listen: "127.0.0.1:9000"

encryption:
  keyset_file: "./keyset.json"

backend:
  endpoint: "https://s3.eu-central-1.amazonaws.com"
  region: "eu-central-1"
  access_key_env: "AWS_ACCESS_KEY_ID"
  secret_key_env: "AWS_SECRET_ACCESS_KEY"
```

### 4. Run

**Start proxy:**
```bash
export AWS_ACCESS_KEY_ID="your-key"
export AWS_SECRET_ACCESS_KEY="your-secret"
./bin/s3lockbox serve -c config.yaml
```

**Use with any S3 client:**
```bash
# Upload (transparently encrypted)
aws s3 cp secret.pdf s3://mybucket/documents/ --endpoint-url http://localhost:9000

# Download (transparently decrypted)
aws s3 cp s3://mybucket/documents/secret.pdf ./downloaded.pdf --endpoint-url http://localhost:9000

# List (paths automatically decrypted)
aws s3 ls s3://mybucket/documents/ --endpoint-url http://localhost:9000
```

### Docker

```bash
cp config/.env.example .env
# Edit .env with your settings
docker-compose up -d
```

## CLI Commands

S3 Lockbox provides a CLI for direct operations without running the proxy.

### Direct S3 Operations

```bash
# Upload files (with optional progress bar)
s3lockbox put -c config.yaml ./local.txt mybucket/path/file.txt
s3lockbox put -c config.yaml --progress -r ./folder/ mybucket/backup/

# Download files
s3lockbox get -c config.yaml mybucket/path/file.txt ./output.txt
s3lockbox get -c config.yaml -r mybucket/folder/ ./local/

# List objects
s3lockbox list -c config.yaml mybucket
s3lockbox list -c config.yaml -lr mybucket prefix/   # recursive + long format

# Object info
s3lockbox info -c config.yaml mybucket path/to/file.txt

# List buckets
s3lockbox buckets -c config.yaml
```

### Local Encryption/Decryption

Encrypt and decrypt files locally without S3 access - useful for offline recovery.

```bash
# Encrypt locally
s3lockbox encrypt -c config.yaml plaintext.txt encrypted.bin

# Decrypt locally
s3lockbox decrypt -c config.yaml encrypted.bin plaintext.txt

# Streaming
cat file.txt | s3lockbox encrypt -k keyset.json > encrypted.bin
s3lockbox decrypt -k keyset.json encrypted.bin -   # output to stdout
```

**Offline recovery workflow:**
```bash
# Download raw encrypted file from S3 (bypassing proxy)
aws s3 cp s3://mybucket/encrypted-path ./encrypted.bin

# Decrypt offline with your keyset
s3lockbox decrypt -k keyset.json encrypted.bin recovered.txt
```

### Keyset Management

```bash
# Generate random keyset
s3lockbox keyset generate --output keyset.json

# Generate from password (reproducible)
s3lockbox keyset generate-from-password -o keyset.json --password "your-password"
s3lockbox keyset generate-from-password -o keyset.json --password-file /path/to/pw
s3lockbox keyset generate-from-password -o keyset.json  # interactive prompt

# List keys in keyset
s3lockbox keyset list --keyset keyset.json

# Rotate keys (add new primary, keep old for decryption)
s3lockbox keyset rotate --keyset keyset.json
```

### Path Encryption Helpers

For manual S3 lifecycle rule configuration:

```bash
# Encrypt a prefix for use in S3 lifecycle rules
s3lockbox encrypt-prefix -c config.yaml "tmp/"

# Decrypt an encrypted prefix
s3lockbox decrypt-prefix -c config.yaml "aB3xkL9m/"
```

## Configuration

See [config/config.example.yaml](config/config.example.yaml) for all options.

### Environment Variables

| Variable | Description |
|----------|-------------|
| `S3LOCKBOX_LISTEN` | Listen address (e.g., `0.0.0.0:9000`) |
| `S3LOCKBOX_KEYSET_FILE` | Path to Tink keyset |
| `S3LOCKBOX_ENDPOINT` | S3 endpoint URL |
| `S3LOCKBOX_REGION` | S3 region |
| `AWS_ACCESS_KEY_ID` | S3 access key |
| `AWS_SECRET_ACCESS_KEY` | S3 secret key |

### Provider Examples

```yaml
# AWS S3
backend:
  endpoint: "https://s3.eu-central-1.amazonaws.com"
  region: "eu-central-1"

# Hetzner Object Storage
backend:
  endpoint: "https://fsn1.your-objectstorage.com"
  region: "fsn1"

# Wasabi
backend:
  endpoint: "https://s3.eu-central-1.wasabisys.com"
  region: "eu-central-1"

# Backblaze B2
backend:
  endpoint: "https://s3.us-west-004.backblazeb2.com"
  region: "us-west-004"

# Cloudflare R2
backend:
  endpoint: "https://<account-id>.r2.cloudflarestorage.com"
  region: "auto"

# MinIO
backend:
  endpoint: "http://minio:9000"
  region: "us-east-1"
```

### Optional Features

Enable in config as needed:

```yaml
# Presigned URLs
presign:
  secret_file: "/path/to/presign.key"
  max_expiry: 86400

# Multipart cleanup
multipart:
  ttl: 86400
  cleanup_interval: 3600
  orphan_cleanup:
    enabled: true

# Rate limiting
rate_limit:
  enabled: true
  requests_per_second: 100
  burst: 200

# Prometheus metrics
metrics:
  enabled: true
  path: "/_metrics"

# Audit logging
audit:
  enabled: true
  output: "log"

# SigV4 authentication
auth:
  sigv4:
    enabled: true
    credentials:
      - access_key: "AKIAPROXYUSER1"
        secret_key: "secret-for-user-1"

# S3 versioning support
features:
  versioning:
    enabled: true

# TLS termination
server:
  tls:
    enabled: true
    cert_file: "/path/to/cert.pem"
    key_file: "/path/to/key.pem"
```

## S3 API Support

| Operation | Status |
|-----------|--------|
| ListBuckets | Supported |
| HeadBucket | Supported |
| ListObjects (v1 & v2) | Supported |
| GetObject | Supported |
| PutObject | Supported |
| DeleteObject | Supported |
| HeadObject | Supported |
| CopyObject | Supported |
| Multipart Upload | Supported |
| Range Requests | Supported |
| Presigned URLs | Supported |
| Object Versioning | Optional |
| Lifecycle Rules | Optional |

## Security

See [SECURITY.md](SECURITY.md) for the complete threat model.

**Key points:**
- **Keyset = Access**: Lost keyset means lost data. Back it up securely, or use password-derived keysets.
- **Password strength**: Password-derived keysets are only as secure as the password (use 12+ characters).
- **File permissions**: Keyset files should be `chmod 600`.
- **Never commit**: Keys, keysets, and `.env` files should never be in version control.
- **TLS recommended**: Use TLS between clients and proxy (native or via reverse proxy).

## Development

```bash
make test           # Run unit tests
make test-coverage  # Run with coverage report
make lint           # Run linter
make fmt            # Format code
make build-all      # Build for all platforms
```

### S3 Compatibility Testing

Test against a real S3 backend:

```bash
export S3_TEST_ENDPOINT="https://s3.amazonaws.com"
export S3_TEST_REGION="us-east-1"
export S3_TEST_ACCESS_KEY="your-key"
export S3_TEST_SECRET_KEY="your-secret"
export S3_TEST_BUCKET="your-test-bucket"
make test-s3-compat
```

### Integration Testing

Docker-based integration tests using AWS CLI against the proxy with MinIO backend:

```bash
# Run all integration tests
make test-integration

# Run tests in parallel (4 workers by default)
make test-integration-parallel PARALLELISM=8

# Run specific test suite
make test-integration-suite SUITE=test-range.sh
```

Available test suites:
- `test-basic-ops.sh` - PUT/GET/HEAD/DELETE operations
- `test-multipart.sh` - Multipart upload workflows
- `test-range.sh` - Range request handling
- `test-listing.sh` - Bucket listing with pagination
- `test-copy.sh` - Server-side copy operations
- `test-integrity.sh` - Data integrity verification
- `test-edge-cases.sh` - Boundary conditions (4KB segments, 5MB threshold)

Tests run in isolated Docker containers with no external network access.

## Development

This project was developed with AI assistance.

## License

This software is proprietary. See [LICENSE](LICENSE) for details.
