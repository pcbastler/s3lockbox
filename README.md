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

**Or from a password (reproducible, no backup needed):**

```bash
./bin/s3lockbox keyset generate-from-password --output keys/keyset.json --password "your-strong-password"
```

The same password always generates the same keyset, enabling recovery without backups.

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

```bash
make build-cli
./bin/s3lockbox serve -config config.yaml
```

**Docker:**

```bash
cp .env.example .env
# Edit .env with your settings
docker-compose up -d
```

## Configuration

S3 Lockbox can be configured via YAML file or environment variables.

### Config File

See [configs/config.example.yaml](configs/config.example.yaml) for all options.

```yaml
listen: "127.0.0.1:9000"
public_url: "https://s3proxy.example.local"

encryption:
  keyset_file: "/etc/s3lockbox/keyset.json"
  # keyset_kek_file: "/etc/s3lockbox/keyset-kek.json"  # optional KEK

backend:
  endpoint: "https://s3.eu-central-1.amazonaws.com"
  region: "eu-central-1"
  access_key: ""                    # or set directly
  secret_key: ""
  access_key_env: "AWS_ACCESS_KEY_ID"      # read from env (recommended)
  secret_key_env: "AWS_SECRET_ACCESS_KEY"

presign:  # optional
  secret_file: "/etc/s3lockbox/presign.key"
  max_expiry: 86400  # 24 hours
```

### Environment Variables

For Docker or containerized deployments, use environment variables (see [.env.example](.env.example)):

| Variable | Description | Example |
|----------|-------------|---------|
| `S3LOCKBOX_LISTEN` | Listen address | `0.0.0.0:9000` |
| `S3LOCKBOX_PUBLIC_URL` | Public URL for presigned URLs | `https://s3proxy.example.local` |
| `S3LOCKBOX_KEYSET_FILE` | Path to Tink keyset | `/keys/keyset.json` |
| `S3LOCKBOX_KEYSET_KEK_FILE` | Path to KEK file (optional) | `/keys/keyset-kek.json` |
| `S3LOCKBOX_ENDPOINT` | S3 endpoint URL | `https://s3.eu-central-1.amazonaws.com` |
| `S3LOCKBOX_REGION` | S3 region | `eu-central-1` |
| `AWS_ACCESS_KEY_ID` | S3 access key | `AKIAIOSFODNN7EXAMPLE` |
| `AWS_SECRET_ACCESS_KEY` | S3 secret key | `wJalrXUtnFEMI/...` |
| `S3LOCKBOX_PRESIGN_SECRET_FILE` | Presign secret path | `/keys/presign.key` |
| `S3LOCKBOX_PRESIGN_MAX_EXPIRY` | Max presign expiry (seconds) | `86400` |

### Provider Examples

```bash
# AWS S3
S3LOCKBOX_ENDPOINT=https://s3.eu-central-1.amazonaws.com
S3LOCKBOX_REGION=eu-central-1

# Hetzner Object Storage
S3LOCKBOX_ENDPOINT=https://fsn1.your-objectstorage.com
S3LOCKBOX_REGION=fsn1

# Wasabi
S3LOCKBOX_ENDPOINT=https://s3.eu-central-1.wasabisys.com
S3LOCKBOX_REGION=eu-central-1

# Backblaze B2
S3LOCKBOX_ENDPOINT=https://s3.us-west-004.backblazeb2.com
S3LOCKBOX_REGION=us-west-004

# Cloudflare R2
S3LOCKBOX_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
S3LOCKBOX_REGION=auto

# MinIO
S3LOCKBOX_ENDPOINT=http://minio:9000
S3LOCKBOX_REGION=us-east-1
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

The `s3lockbox` CLI provides keyset management, local encryption/decryption, and direct S3 operations.

### Keyset Management

```bash
# Random keyset (requires backup)
s3lockbox keyset generate --output keyset.json

# Password-derived keyset (reproducible, no backup needed)
s3lockbox keyset generate-from-password -o keyset.json --password "your-password"
s3lockbox keyset generate-from-password -o keyset.json --password-file /path/to/pw
s3lockbox keyset generate-from-password -o keyset.json  # interactive prompt

# Keyset operations
s3lockbox keyset list --keyset keyset.json       # Show keys in keyset
s3lockbox keyset rotate --keyset keyset.json     # Add new primary key
s3lockbox keyset add-key --keyset keyset.json    # Add non-primary key
```

**Password-derived keysets** use Argon2id with strong defaults (64MB memory, 3 iterations). The same password always produces the same keyset, so you can regenerate it anytime without backups.

### Local Encryption/Decryption

Encrypt and decrypt files locally without the proxy server. Uses the same internal format as put/get commands, so files are fully compatible.

**Typical workflow - offline decryption of S3 data:**
```bash
# Download raw encrypted file from S3
s3lockbox get -u -c config.yaml mybucket/secret.txt ./secret.enc

# Decrypt locally (on a different machine, offline, etc.)
s3lockbox decrypt -c config.yaml secret.enc secret.txt
s3lockbox decrypt -c config.yaml secret.enc -          # to stdout
```

**Local encryption for manual upload:**
```bash
# Encrypt locally
s3lockbox encrypt -c config.yaml plaintext.txt encrypted.bin

# Upload raw to S3 (readable via proxy)
aws s3 cp encrypted.bin s3://mybucket/path/file.txt
```

**General usage:**
```bash
# Using config file (reads keyset path from config)
s3lockbox encrypt -c config.yaml input.txt output.enc
s3lockbox decrypt -c config.yaml output.enc decrypted.txt

# Using keyset directly
s3lockbox encrypt -k keyset.json input.txt output.enc
s3lockbox decrypt -k keyset.json output.enc decrypted.txt

# Streaming (stdin/stdout)
cat file.txt | s3lockbox encrypt -k keyset.json > encrypted.bin
s3lockbox decrypt -k keyset.json < encrypted.bin
```

### Direct S3 Operations

Interact directly with encrypted S3 storage without running the proxy:

```bash
# Upload files
s3lockbox put -c config.yaml ./local.txt mybucket/remote/path.txt
s3lockbox put -c config.yaml --progress ./large.bin mybucket/data/large.bin
s3lockbox put -c config.yaml -r ./folder/ mybucket/backup/     # recursive

# Download files
s3lockbox get -c config.yaml mybucket/path/file.txt ./output.txt
s3lockbox get -c config.yaml mybucket/path/file.txt ./downloads/  # auto-name
s3lockbox get -c config.yaml mybucket/path/file.txt -             # stdout
s3lockbox get -c config.yaml -r mybucket/folder/ ./local/         # recursive
s3lockbox get -c config.yaml -u mybucket/path/file.txt ./raw.enc  # unencrypted

# List objects
s3lockbox list -c config.yaml mybucket                    # list root
s3lockbox list -c config.yaml mybucket data/              # list prefix
s3lockbox list -c config.yaml -l mybucket                 # long format
s3lockbox list -c config.yaml -lr mybucket                # recursive + long

# Show object info
s3lockbox info -c config.yaml mybucket path/to/file.txt

# List buckets
s3lockbox buckets -c config.yaml
```

**Command Flags:**

| Flag | Commands | Description |
|------|----------|-------------|
| `-c, --config` | all | Path to config file (default: `config.yaml`) |
| `-r, --recursive` | put, get, list | Process directories/prefixes recursively |
| `--progress` | put, get | Show progress bar with transfer speed |
| `-u, --unencrypted` | get | Download raw encrypted data without decryption |
| `-l, --long` | list | Long listing format (size, date) |
| `-t, --content-type` | put | Override Content-Type (auto-detected by default) |

### Proxy Server

Start the S3-compatible proxy server:

```bash
s3lockbox serve -c config.yaml
```

## Security

- **Keyset Backup**: Back up your keyset file securely. Lost keyset = lost data (unrecoverable).
  - Alternative: Use password-derived keysets (`generate-from-password`) - regenerate anytime with the same password.
- **Password Strength**: For password-derived keysets, use strong passwords (12+ characters). The keyset is only as secure as the password.
- **Key Rotation**: Use `keyset rotate` to add new keys. Old keys remain for decryption.
- **Key Isolation**: Use separate keys for encryption and presigning.
- **File Permissions**: Keyset and key files should be `chmod 600`.
- Never commit keys, keysets, or `.env` files to version control.

## License

This software is proprietary. See [LICENSE](LICENSE) for details.
