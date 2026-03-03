# Security Policy

## Reporting Security Vulnerabilities

If you discover a security vulnerability in S3 Lockbox, please report it responsibly:

1. **Do not** open a public GitHub issue
2. Email the maintainers directly with details
3. Allow reasonable time for a fix before public disclosure


---

# Threat Model

This document describes the security architecture, threat model, and trust boundaries of S3 Lockbox.

## Overview

S3 Lockbox is a transparent encryption proxy that encrypts all data (paths, content, metadata) before storing it in an S3-compatible backend. The goal is to provide confidentiality for data at rest without trusting the storage provider.

```
┌─────────────────────────────────────────────────────────────────┐
│                     PLAINTEXT ZONE                              │
│  ┌────────┐         ┌─────────────────┐                         │
│  │ Client │ ◄─────► │   S3 Lockbox    │                         │
│  └────────┘  TLS    │     Proxy       │                         │
│              (opt)  │                 │                         │
│                     │  ┌───────────┐  │                         │
│                     │  │   Keys    │  │  ← Keys in memory       │
│                     │  └───────────┘  │                         │
│                     └────────┬────────┘                         │
└──────────────────────────────┼──────────────────────────────────┘
                               │
                    ═══════════╧═══════════  ENCRYPTION BOUNDARY
                               │
┌──────────────────────────────┼──────────────────────────────────┐
│                     CIPHERTEXT ZONE                             │
│                     ┌────────▼────────┐                         │
│                     │   S3 Backend    │                         │
│                     │   (Untrusted)   │                         │
│                     └─────────────────┘                         │
│                                                                 │
│  - Encrypted paths (Base62-encoded ciphertext)                  │
│  - Encrypted content (Tink Streaming AEAD)                      │
│  - Encrypted metadata (AES-256-GCM in custom header)            │
└─────────────────────────────────────────────────────────────────┘
```

## Trust Model

### What We Trust

| Component | Trust Level | Rationale |
|-----------|-------------|-----------|
| Proxy Server | **Fully Trusted** | Holds keys in memory, performs encryption/decryption |
| Proxy Host OS | **Fully Trusted** | Can access process memory, key files |
| Tink Library | **Trusted** | Google's well-audited cryptographic library |
| Go Runtime | **Trusted** | Memory safety, cryptographic implementations |

### What We Do NOT Trust

| Component | Trust Level | Rationale |
|-----------|-------------|-----------|
| S3 Backend | **Untrusted** | Data encrypted before upload; provider cannot read content |
| Network (Proxy↔S3) | **Untrusted** | All data encrypted in transit (ciphertext only) |
| Network (Client↔Proxy) | **Conditionally Trusted** | TLS recommended; plaintext transmitted |

## Cryptographic Design

### Algorithms Used

| Purpose | Algorithm | Key Size | Notes |
|---------|-----------|----------|-------|
| Content Encryption | AES-256-GCM-HKDF (Tink Streaming AEAD) | 256-bit | Random salt per file |
| Path Encryption | AES-256-CTR | 256-bit | Deterministic IV from context |
| Metadata Encryption | AES-256-GCM | 256-bit | Random nonce per operation |
| Key Derivation | HKDF-SHA256 | - | Separate keys for content/path/metadata |
| Password KDF | Argon2id | - | 64MB memory, 3 iterations |
| Signatures (Presign) | HMAC-SHA256 | 256-bit | Constant-time verification |

### Key Hierarchy

```
                    ┌─────────────────────┐
                    │   Master Keyset     │
                    │   (Tink JSON)       │
                    └──────────┬──────────┘
                               │
              ┌────────────────┼────────────────┐
              │                │                │
              ▼                ▼                ▼
       ┌──────────┐     ┌──────────┐     ┌──────────┐
       │ Content  │     │   Path   │     │ Metadata │
       │   Key    │     │   Key    │     │   Key    │
       └──────────┘     └──────────┘     └──────────┘
            │
            │ HKDF (per-file salt)
            ▼
       ┌──────────┐
       │ Segment  │
       │   Keys   │
       └──────────┘
```

**Key Derivation Details:**

- **Master Key**: Extracted from Tink keyset via SHA256 of key material
- **Content Key**: `HKDF(master, nil, "s3lockbox-tink-content-v2")`
- **Path Key**: `HKDF(master, nil, "s3lockbox-tink-path-v2")`
- **Metadata Key**: `HKDF(master, nil, "s3lockbox-tink-metadata-v2")`

### Content Encryption (Tink Streaming AEAD)

Each file is encrypted using Tink's AES-256-GCM-HKDF Streaming AEAD:

```
┌────────────────────────────────────────────────────────────┐
│ Header (40 bytes)                                          │
│ ┌──────────┬──────────────────┬───────────────────────┐    │
│ │ Len (1B) │ Salt (32 bytes)  │ Nonce Prefix (7B)     │    │
│ └──────────┴──────────────────┴───────────────────────┘    │
├────────────────────────────────────────────────────────────┤
│ Segment 0: Ciphertext (4KB) + GCM Tag (16B)                │
├────────────────────────────────────────────────────────────┤
│ Segment 1: Ciphertext (4KB) + GCM Tag (16B)                │
├────────────────────────────────────────────────────────────┤
│ ...                                                        │
├────────────────────────────────────────────────────────────┤
│ Segment N: Ciphertext (≤4KB) + GCM Tag (16B) [last=true]   │
└────────────────────────────────────────────────────────────┘
```

- **Segment size**: 4KB plaintext → 4KB + 16 bytes ciphertext
- **Nonce structure**: 7-byte prefix + 4-byte counter + 1-byte last flag
- **Random salt**: 32 bytes per file (prevents rainbow tables)

#### Tink Streaming Header Format

The first byte of the Tink streaming header (`header[0]`) is the **total header size including itself** = 40. This was verified empirically against Tink's own `NewEncryptingWriter` and the Tink Go source (`headerLen = 1 + noncePrefixSize + keySize`).

| Byte(s) | Field | Size | Value |
|---------|-------|------|-------|
| 0 | Total header size (incl. this byte) | 1 | **40** |
| 1–32 | HKDF salt | 32 | random |
| 33–39 | Nonce prefix | 7 | random |

**Caution:** Some external documentation describes `header[0]` as 39 (content length excluding the length byte). This is incorrect. Tink's decrypting reader rejects any value other than 40.

#### Tink Segment Layout

The first segment has reduced plaintext capacity because the header occupies space within the first ciphertext segment boundary:

| Segment | Plaintext capacity | Ciphertext size |
|---------|--------------------|-----------------|
| First (seg 0) | 4040 bytes (= 4080 − 40 header) | 4056 bytes (+ 16 tag) |
| Normal (seg 1+) | 4080 bytes | 4096 bytes (+ 16 tag) |
| Last | ≤ 4080 bytes | ≤ 4096 bytes (+ 16 tag) |

This ensures that `header (40) + first ciphertext segment (4056) = 4096`, aligning to the ciphertext segment size boundary.

### Path Encryption

Paths are encrypted segment-by-segment to enable prefix matching:

```
Plaintext:  docs/secrets/passwords.txt
            ↓
Segments:   [docs] [secrets] [passwords.txt]
            ↓ encrypt each with context
Encrypted:  [aB3x] [kL9m]   [pQ2rS7tU]
            ↓
Ciphertext: aB3x/kL9m/pQ2rS7tU
```

**Context binding** prevents segment reordering attacks:
- IV = HMAC-SHA256(key, depth || parent_hash)[:16]
- parent_hash = SHA256(previous_plaintext_segment)[:8]

### Metadata Encryption

S3 metadata (Content-Type, custom headers) is encrypted as JSON:

```
Original:     {"Content-Type": "text/plain", "x-custom": "value"}
Encrypted:    AES-256-GCM(metadata_key, random_nonce, JSON)
Stored as:    x-amz-meta-enc-meta: <base64>
```

## Threat Analysis

### Threats Mitigated

| Threat | Attack Vector | Mitigation |
|--------|---------------|------------|
| **Data breach at S3 provider** | Provider employee, hack, subpoena | All data encrypted client-side |
| **Path pattern analysis** | Directory structure reveals information | Paths encrypted with context binding |
| **Content analysis** | File contents readable | AES-256-GCM encryption |
| **Metadata leakage** | Content-Type reveals file type | Metadata encrypted separately |
| **Credential theft (presign)** | URL forwarding | Optional IP binding |
| **Timing attacks** | Signature verification timing | Constant-time comparison |
| **Rainbow table attacks** | Precomputed decryption | Random per-file salt |
| **Segment reordering** | Rearrange encrypted segments | Parent hash in IV derivation |

### Threats NOT Mitigated

| Threat | Why Not Mitigated | Recommendation |
|--------|-------------------|----------------|
| **File size disclosure** | Encrypted size ≈ plaintext size + overhead | Accept or use padding (not implemented) |
| **Access pattern analysis** | S3 logs show which keys accessed | Use S3 access logging restrictions |
| **Timing of operations** | Operation timestamps visible | Accept (inherent to any storage) |
| **Proxy compromise** | Proxy holds keys in memory | Secure proxy infrastructure |
| **Key file theft** | Attacker with file access | Use KEK, file permissions 0600 |
| **Weak passwords** | Password-derived keysets | Enforce strong passwords (12+ chars) |
| **Denial of service** | Rate limiting optional | Enable rate limiting in production |
| **Integrity verification** | No ETag validation | Accept (S3 provides checksums) |

### Attack Surface

```
┌─────────────────────────────────────────────────────────────┐
│                    ATTACK SURFACE                           │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────────┐                                            │
│  │ HTTP API    │ ← Unauthenticated access (if auth off)     │
│  │ (Port 9000) │ ← Request smuggling                        │
│  └─────────────┘ ← Large request DoS                        │
│                                                             │
│  ┌─────────────┐                                            │
│  │ Keyset File │ ← File permission bypass                   │
│  │             │ ← Backup exposure                          │
│  └─────────────┘ ← Memory dump                              │
│                                                             │
│  ┌─────────────┐                                            │
│  │ Config File │ ← Credential exposure (if embedded)        │
│  │             │ ← Path traversal                           │
│  └─────────────┘                                            │
│                                                             │
│  ┌─────────────┐                                            │
│  │ S3 Backend  │ ← Credential theft (access/secret key)     │
│  │ Credentials │                                            │
│  └─────────────┘                                            │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## Security Boundaries

### Encryption Boundary

All data is encrypted before crossing the proxy→S3 boundary:

| Data Type | Encrypted | Format |
|-----------|-----------|--------|
| Object paths | Yes | AES-256-CTR, Base62 encoded |
| Object content | Yes | Tink Streaming AEAD |
| Metadata | Yes | AES-256-GCM, Base64 in header |
| Bucket names | **No** | Plaintext (S3 requirement) |
| Object count | **No** | Visible via LIST |
| Object sizes | **No** | Approximate from encrypted size |

### Authentication Boundary

```
                    ┌──────────────────────┐
   Unauthenticated  │                      │  Authenticated
        Zone        │    Authentication    │      Zone
                    │      Middleware      │
    ┌─────────┐     │                      │     ┌─────────┐
    │ Client  │────►│  - SigV4 (optional)  │────►│ Proxy   │
    │         │     │  - Presigned URLs    │     │ Handler │
    └─────────┘     │  - IP allowlist      │     └─────────┘
                    │                      │
                    └──────────────────────┘
```

## Secure Configuration

### Minimum Security Configuration

```yaml
# Listen only on localhost if behind reverse proxy
listen: "127.0.0.1:9000"

encryption:
  keyset_file: "/etc/s3lockbox/keyset.json"
  # Consider KEK for keyset encryption at rest
  # keyset_kek_file: "/etc/s3lockbox/kek.json"

backend:
  endpoint: "https://s3.example.local"
  region: "us-east-1"
  access_key_env: "AWS_ACCESS_KEY_ID"      # Use env vars
  secret_key_env: "AWS_SECRET_ACCESS_KEY"  # Not inline creds

# Enable authentication
auth:
  sigv4:
    enabled: true
    credentials:
      - access_key_env: "PROXY_ACCESS_KEY"
        secret_key_env: "PROXY_SECRET_KEY"
```

### File Permissions

```bash
# Keyset files: owner read/write only
chmod 600 /etc/s3lockbox/keyset.json
chmod 600 /etc/s3lockbox/kek.json
chmod 600 /etc/s3lockbox/presign.key

# Config file: owner read only
chmod 400 /etc/s3lockbox/config.yaml

# Ownership
chown s3lockbox:s3lockbox /etc/s3lockbox/*
```

### Production Recommendations

1. **Enable TLS** or run behind a TLS-terminating reverse proxy
2. **Enable authentication** (SigV4 or presigned URLs with IP binding)
3. **Use KEK encryption** for keyset files at rest
4. **Use environment variables** for credentials, not config files
5. **Enable rate limiting** to prevent DoS
6. **Restrict network access** to proxy port
7. **Monitor access logs** for anomalies
8. **Rotate keys periodically** using `keyset rotate`

## Known Limitations

### Cryptographic Limitations

| Limitation | Impact | Workaround |
|------------|--------|------------|
| Deterministic path encryption | Same path always encrypts identically | Accepted for LIST prefix matching |
| No forward secrecy | Key compromise exposes all data | Rotate keys; re-encrypt data |
| File size visible | Encrypted size reveals approximate plaintext size | Accept or pad files externally |
| Bucket names unencrypted | Bucket naming visible to provider | Use non-descriptive bucket names |

### Operational Limitations

| Limitation | Impact | Workaround |
|------------|--------|------------|
| AAD breaks CopyObject | Server-side copy fails if AAD enabled | Don't enable AAD |
| Single key per proxy | All data uses same key hierarchy | Run separate proxies for isolation |
| No per-object keys | Key rotation requires re-encryption | Use Tink multi-key support |

## Security Checklist

Before deploying to production:

- [ ] Keyset file permissions are 0600
- [ ] Keyset file is backed up securely (or using password derivation)
- [ ] Config file does not contain inline credentials
- [ ] Authentication is enabled (SigV4 or presigned)
- [ ] TLS is enabled or proxy is behind TLS terminator
- [ ] Rate limiting is configured
- [ ] S3 backend credentials use minimal permissions
- [ ] Access logs are enabled and monitored
- [ ] Proxy runs as non-root user
- [ ] Host firewall restricts proxy port access

## Cryptographic Agility

S3 Lockbox uses Google Tink which supports cryptographic agility:

- **Key rotation**: Add new keys without re-encrypting existing data
- **Algorithm updates**: Tink keysets can contain multiple key types
- **Deprecation path**: Old keys can be disabled after data migration

To rotate keys:
```bash
s3lockbox keyset rotate --keyset keyset.json
```

Old data remains decryptable; new data uses the new primary key.

## References

- [Google Tink](https://github.com/google/tink) - Cryptographic library
- [AES-GCM-SIV](https://datatracker.ietf.org/doc/html/rfc8452) - AEAD construction
- [HKDF](https://datatracker.ietf.org/doc/html/rfc5869) - Key derivation
- [Argon2](https://datatracker.ietf.org/doc/html/rfc9106) - Password hashing
- [AWS SigV4](https://docs.aws.amazon.com/general/latest/gr/signature-version-4.html) - Request signing
