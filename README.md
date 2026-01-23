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
- **Content Encryption**: All object data is encrypted using Google Tink Streaming AEAD (AES-256-GCM-HKDF)
- **S3-Compatible API**: Works with existing S3 clients and tools
- **Multipart Upload Support**: Handle large files with encrypted multipart uploads
- **Range Requests**: Efficient partial reads of encrypted content
- **Presigned URLs**: Generate temporary access URLs without exposing credentials
- **Key Rotation**: Multi-key support with seamless key rotation via Tink keysets
- **Local Decryption**: CLI tool for offline decryption without the proxy
- **Multi-Provider Support**: Works with AWS S3, Hetzner, Wasabi, Backblaze B2, Cloudflare R2, MinIO, and more

## Quick Start

### 1. Generate encryption keyset

**Using the CLI (recommended):**

```bash
make build-cli
./bin/s3lockbox keyset generate --output keys/keyset.json
chmod 600 keys/keyset.json
```

**Or using make:**

```bash
make generate-keyset
```

This creates a Tink keyset with AES-256-GCM-HKDF streaming encryption.

Also generate a presign secret (optional, for presigned URLs):

```bash
head -c 32 /dev/urandom > keys/presign.key && chmod 600 keys/presign.key
```

### 2. Configure

Copy and edit the example configuration:

```bash
cp configs/config.example.yaml config.yaml
```

Or use environment variables with Docker (see `.env.example`).

### 3. Run

**Using the CLI (recommended):**

```bash
make build-cli
./bin/s3lockbox serve -config config.yaml
```

**Using the legacy binary:**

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
| `encryption.keyset_file` | Path to Tink keyset JSON file (recommended) |
| `encryption.key_file` | Path to 32-byte master key (legacy mode) |
| `backend.endpoint` | S3-compatible endpoint URL |
| `backend.region` | S3 region |
| `presign.secret_file` | Path to presign HMAC secret (optional) |

### Encryption Modes

**Tink Mode (recommended for new deployments):**

```yaml
encryption:
  keyset_file: "/etc/s3lockbox/keyset.json"
```

**Legacy Mode (for existing deployments):**

```yaml
encryption:
  key_file: "/etc/s3lockbox/master.key"
  use_hkdf: true
  salt_file: "/etc/s3lockbox/hkdf.salt"
```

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

## CLI Tool

The `s3lockbox` CLI provides keyset management and local encryption/decryption:

```bash
# Keyset management
s3lockbox keyset generate --output keyset.json   # Create new keyset
s3lockbox keyset list --keyset keyset.json       # Show keys in keyset
s3lockbox keyset rotate --keyset keyset.json     # Add new primary key
s3lockbox keyset add-key --keyset keyset.json    # Add non-primary key

# Local encryption/decryption
s3lockbox encrypt -k keyset.json -i plain.txt -o encrypted.bin
s3lockbox decrypt -k keyset.json -i encrypted.bin -o plain.txt

# Streaming (stdin/stdout)
cat file.txt | s3lockbox encrypt -k keyset.json > encrypted.bin
s3lockbox decrypt -k keyset.json < encrypted.bin

# Start proxy server
s3lockbox serve -config config.yaml
```

## Security

- **Keyset Backup**: Back up your keyset file securely. Lost keyset = lost data (unrecoverable).
- **Key Rotation**: Use `keyset rotate` to add new keys. Old keys remain for decryption.
- **Key Isolation**: Use separate keys for encryption and presigning.
- **File Permissions**: Keyset and key files should be `chmod 600`.
- Never commit keys, keysets, or `.env` files to version control.

## License

This software is proprietary. See [LICENSE](LICENSE) for details.
