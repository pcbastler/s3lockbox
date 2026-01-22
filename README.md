# S3 Lockbox

An S3-compatible proxy that transparently encrypts all data (paths and contents) before storing it in any S3-compatible backend.

```
┌──────────┐             ┌─────────────────┐             ┌──────────┐
│  Client  │  Plaintext  │  CRYPTO PROXY   │  Ciphertext │    S3    │
│          │ ──────────► │                 │ ──────────► │  Backend │
│          │   (local)   │  - Paths        │  (always)   │          │
│          │             │  - Contents     │             │          │
└──────────┘             └─────────────────┘             └──────────┘
                                 │
                          Key stays here
```

## Features

- **Path Encryption**: Object keys are encrypted and encoded, hiding your directory structure
- **Content Encryption**: All object data is encrypted using AES-256-GCM
- **S3-Compatible API**: Works with existing S3 clients and tools
- **Multipart Upload Support**: Handle large files with encrypted multipart uploads
- **Range Requests**: Efficient partial reads of encrypted content
- **Presigned URLs**: Generate temporary access URLs without exposing credentials
- **Multi-Provider Support**: Works with AWS S3, Hetzner, Wasabi, Backblaze B2, Cloudflare R2, MinIO, and more

## Quick Start

### 1. Generate encryption keys

```bash
make generate-keys
```

This creates `keys/master.key` and `keys/presign.key` with proper permissions.

For new deployments with HKDF enabled (recommended), also generate a salt:

```bash
head -c 32 /dev/urandom > keys/hkdf.salt && chmod 600 keys/hkdf.salt
```

### 2. Configure

Copy and edit the example configuration:

```bash
cp configs/config.example.yaml config.yaml
```

Or use environment variables with Docker (see `.env.example`).

### 3. Run

**Local:**

```bash
make build
./bin/s3proxy -config config.yaml
```

**Docker:**

```bash
cp .env.example .env
# Edit .env with your settings
docker-compose up -d
```

## Configuration

See [configs/config.example.yaml](configs/config.example.yaml) for all options with detailed documentation.

Key settings:

| Setting | Description |
|---------|-------------|
| `listen` | Address and port to bind (e.g., `127.0.0.1:9000`) |
| `public_url` | Public URL for presigned URLs |
| `encryption.key_file` | Path to 32-byte master encryption key |
| `encryption.use_hkdf` | Enable HKDF key derivation (recommended for new deployments) |
| `encryption.salt_file` | Path to HKDF salt file (optional, recommended with `use_hkdf`) |
| `backend.endpoint` | S3-compatible endpoint URL |
| `backend.region` | S3 region |
| `presign.secret_file` | Path to presign HMAC secret (optional) |

## API

S3 Lockbox exposes a standard S3-compatible API:

| Operation | Endpoint |
|-----------|----------|
| List Objects | `GET /{bucket}` |
| Get Object | `GET /{bucket}/{key}` |
| Put Object | `PUT /{bucket}/{key}` |
| Delete Object | `DELETE /{bucket}/{key}` |
| Head Object | `HEAD /{bucket}/{key}` |
| Head Bucket | `HEAD /{bucket}` |
| Multipart Upload | Standard S3 multipart API |

### Presigned URLs

Generate temporary access URLs:

```bash
curl -X POST http://localhost:9000/_presign \
  -H "Content-Type: application/json" \
  -d '{"bucket": "mybucket", "key": "path/to/file.txt", "method": "GET", "expires_in": 3600}'
```

## Development

```bash
# Run tests
make test

# Run with coverage
make test-coverage

# Format code
make fmt

# Run linter
make lint

# Build for all platforms
make build-all
```

## Testing

### Unit Tests

Unit tests run against a mock backend and require no external infrastructure:

```bash
make test
```

### S3 Compatibility Testing

To verify compatibility with a real S3 backend, you can run all tests against an actual S3 endpoint. This is useful to ensure a specific S3 provider (AWS, Hetzner, Wasabi, MinIO, etc.) is fully supported.

**Prerequisites:**

- An S3-compatible endpoint with valid credentials
- An existing bucket for testing (not created automatically)
- Tests create and delete temporary objects in the bucket

**Environment Variables:**

| Variable | Description | Example |
|----------|-------------|---------|
| `S3_TEST_ENDPOINT` | S3 endpoint URL | `https://s3.us-east-1.amazonaws.com` |
| `S3_TEST_REGION` | AWS region | `us-east-1` |
| `S3_TEST_ACCESS_KEY` | Access Key ID | `AKIAIOSFODNN7EXAMPLE` |
| `S3_TEST_SECRET_KEY` | Secret Access Key | `wJalrXUtnFEMI/K7MDENG/...` |
| `S3_TEST_BUCKET` | Bucket name for testing | `my-test-bucket` |

**Run with compatibility report:**

```bash
S3_TEST_ENDPOINT=https://s3.us-east-1.amazonaws.com \
S3_TEST_REGION=us-east-1 \
S3_TEST_ACCESS_KEY=your-key \
S3_TEST_SECRET_KEY=your-secret \
S3_TEST_BUCKET=your-bucket \
make test-s3-compat
```

This runs all tests and generates a compatibility report showing:
- Number of passed/failed/skipped tests
- List of failed tests (if any)
- Summary of supported features

**Run without report (raw output):**

```bash
S3_TEST_ENDPOINT=https://s3.us-east-1.amazonaws.com \
S3_TEST_REGION=us-east-1 \
S3_TEST_ACCESS_KEY=your-key \
S3_TEST_SECRET_KEY=your-secret \
S3_TEST_BUCKET=your-bucket \
make test-s3-all
```

**Tip:** Store environment variables in a `.env` file and load them with `source .env` before running tests.

## Security

- **Master Key**: Back up your master key securely. Lost key = lost data (unrecoverable).
- **HKDF Key Derivation**: New deployments should enable `use_hkdf: true` for best practice key separation.
- **Key Isolation**: Use separate keys for encryption and presigning.
- **File Permissions**: Key files should be `chmod 600`.
- Never commit keys or `.env` files to version control.

## License

This software is proprietary. See [LICENSE](LICENSE) for details.
