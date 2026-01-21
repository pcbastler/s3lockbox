# S3 Crypto Proxy – Technisches Konzept

## Überblick

Ein lokaler S3-kompatibler Proxy, der alle Daten (Pfade und Inhalte) verschlüsselt, bevor sie das lokale Netzwerk verlassen. Der Remote-S3-Server sieht nur Ciphertext.

```
┌──────────┐             ┌─────────────────┐             ┌──────────┐
│  Client  │  Klartext   │  CRYPTO PROXY   │  Ciphertext │    S3    │
│          │ ──────────► │                 │ ──────────► │  Backend │
│          │   (lokal)   │  - Pfade        │   (immer)   │          │
│          │             │  - Inhalte      │             │          │
└──────────┘             └─────────────────┘             └──────────┘
                                 │
                         Schlüssel bleibt hier
```

---

## Tech-Stack

- **Sprache:** Go
- **S3 Backend:** `aws-sdk-go-v2`
- **Encryption:** `crypto/aes`, `crypto/cipher`
- **Presigned URLs:** `crypto/hmac`
- **HTTP Server:** `net/http` oder `chi`

---

## Konfiguration

```yaml
listen: "127.0.0.1:9000"
public_url: "https://proxy.example.com"

encryption:
  key_file: "/etc/s3proxy/master.key"

backend:
  endpoint: "https://s3.eu-central-1.amazonaws.com"
  access_key_env: "AWS_ACCESS_KEY"
  secret_key_env: "AWS_SECRET_KEY"

presign:
  secret_file: "/etc/s3proxy/presign.key"
  max_expiry: 86400  # 24h
```

---

## Komponente 1: HTTP Server (S3 API Frontend)

### Zu implementierende S3 Operationen

| Operation | Methode | Pfad |
|-----------|---------|------|
| PutObject | PUT | `/{bucket}/{key+}` |
| GetObject | GET | `/{bucket}/{key+}` |
| DeleteObject | DELETE | `/{bucket}/{key+}` |
| HeadObject | HEAD | `/{bucket}/{key+}` |
| HeadBucket | HEAD | `/{bucket}` |
| ListObjectsV2 | GET | `/{bucket}?list-type=2` |
| ListObjects | GET | `/{bucket}` |
| CreateMultipartUpload | POST | `/{bucket}/{key+}?uploads` |
| UploadPart | PUT | `/{bucket}/{key+}?partNumber=N&uploadId=X` |
| CompleteMultipartUpload | POST | `/{bucket}/{key+}?uploadId=X` |
| AbortMultipartUpload | DELETE | `/{bucket}/{key+}?uploadId=X` |

### Range-Requests

GetObject muss den `Range`-Header unterstützen:
```
Range: bytes=start-end
```

---

## Komponente 2: Pfad-Verschlüsselung

### Methode

```
UTF-8 Bytes → AES (deterministisch) → Base62
```

### Alphabet

- **Input:** Alles was S3 erlaubt (volles UTF-8)
- **Output:** `a-z A-Z 0-9` (62 Zeichen)
- **Trenner:** `/` bleibt unverschlüsselt

### Kontext-basierte Verschlüsselung

Um Dictionary-Attacks zu verhindern, wird jedes Segment mit Kontext verschlüsselt:

```
Segment-Input = UTF-8(Segment) || Tiefe || Parent-Hash
```

### Algorithmus: Pfad verschlüsseln

```
func EncryptPath(path string, key []byte) string:
    segments = split(path, "/")
    encrypted_segments = []
    parent_hash = ""
    
    for i, segment in segments:
        if segment == "":
            continue
        
        // Kontext aufbauen
        input = bytes(segment) || byte(i) || bytes(parent_hash)
        
        // AES verschlüsseln (deterministisch, z.B. AES-SIV oder AES-ECB+HMAC)
        ciphertext = AES_Encrypt_Deterministic(input, key)
        
        // Base62 enkodieren
        encoded = Base62_Encode(ciphertext)
        encrypted_segments.append(encoded)
        
        // Parent-Hash für nächstes Segment
        parent_hash = SHA256(segment)[:8]  // 8 Bytes reichen
    
    return "/" + join(encrypted_segments, "/")
```

### Algorithmus: Pfad entschlüsseln

```
func DecryptPath(encrypted_path string, key []byte) string:
    segments = split(encrypted_path, "/")
    decrypted_segments = []
    parent_hash = ""
    
    for i, segment in segments:
        if segment == "":
            continue
        
        // Base62 dekodieren
        ciphertext = Base62_Decode(segment)
        
        // AES entschlüsseln
        input = AES_Decrypt_Deterministic(ciphertext, key)
        
        // Kontext entfernen (Tiefe + Parent-Hash)
        original = input[:-9]  // Letzte 9 Bytes = 1 Tiefe + 8 Hash
        
        decrypted_segments.append(string(original))
        
        // Parent-Hash für nächstes Segment
        parent_hash = SHA256(original)[:8]
    
    return "/" + join(decrypted_segments, "/")
```

### Beispiel

```
Eingabe: /backup/2024/januar/gehalt.pdf

Segment 0: "backup"
  Input: "backup" || 0x00 || ""
  → AES → Base62 → "Qr7TzXw"

Segment 1: "2024"
  Input: "2024" || 0x01 || SHA256("backup")[:8]
  → AES → Base62 → "xK9mQpL"

Segment 2: "januar"
  Input: "januar" || 0x02 || SHA256("2024")[:8]
  → AES → Base62 → "pL3nMwR"

Segment 3: "gehalt.pdf"
  Input: "gehalt.pdf" || 0x03 || SHA256("januar")[:8]
  → AES → Base62 → "Yw7KmNzBx4"

Ausgabe: /Qr7TzXw/xK9mQpL/pL3nMwR/Yw7KmNzBx4
```

### Overhead

~34% Längenzuwachs (konstant)

### Pfadlängen-Validierung

```
if len(encrypted_path) > 1024:
    return Error 400 "Pfad zu lang (max ~760 Zeichen)"
```

---

## Komponente 3: Content-Verschlüsselung

### Methode

AES-256-GCM, Chunk-basiert für Range-Request-Support

### Chunk-Format

```
[Header: 4 Bytes - Chunk-Größe (z.B. 65536)]
[Chunk 0: Nonce 12B | Ciphertext ≤64KB | Tag 16B]
[Chunk 1: Nonce 12B | Ciphertext ≤64KB | Tag 16B]
...
[Chunk N: Nonce 12B | Ciphertext Rest | Tag 16B]
```

### Konstanten

```go
const (
    ChunkSize     = 64 * 1024  // 64 KB Klartext pro Chunk
    NonceSize     = 12
    TagSize       = 16
    HeaderSize    = 4
    ChunkOverhead = NonceSize + TagSize  // 28 Bytes pro Chunk
)
```

### Algorithmus: Verschlüsseln

```
func EncryptContent(plaintext []byte, key []byte) []byte:
    output = []
    
    // Header: Chunk-Größe
    output.append(uint32_to_bytes(ChunkSize))
    
    chunks = split_into_chunks(plaintext, ChunkSize)
    
    for chunk in chunks:
        nonce = random_bytes(12)
        ciphertext, tag = AES_GCM_Encrypt(chunk, key, nonce)
        
        output.append(nonce)
        output.append(ciphertext)
        output.append(tag)
    
    return output
```

### Algorithmus: Entschlüsseln

```
func DecryptContent(encrypted []byte, key []byte) []byte:
    chunk_size = bytes_to_uint32(encrypted[0:4])
    encrypted_chunk_size = chunk_size + ChunkOverhead
    
    output = []
    pos = HeaderSize
    
    while pos < len(encrypted):
        nonce = encrypted[pos:pos+12]
        pos += 12
        
        // Letzter Chunk kann kleiner sein
        remaining = len(encrypted) - pos
        ciphertext_len = min(chunk_size, remaining - TagSize)
        
        ciphertext = encrypted[pos:pos+ciphertext_len]
        pos += ciphertext_len
        
        tag = encrypted[pos:pos+16]
        pos += 16
        
        plaintext = AES_GCM_Decrypt(ciphertext, key, nonce, tag)
        output.append(plaintext)
    
    return concat(output)
```

---

## Komponente 4: Range-Requests

### Ablauf

```
1. Client sendet: GET /file.txt mit Header "Range: bytes=70000-80000"

2. Proxy berechnet benötigte Chunks:
   - Chunk-Größe: 64KB = 65536 Bytes
   - Chunk 1 enthält Bytes 65536-131071
   - Also: Chunk 1 wird gebraucht

3. Proxy berechnet Byte-Range im verschlüsselten File:
   - Header: 4 Bytes
   - Chunk 0: 65536 + 28 = 65564 Bytes (Position 4-65567)
   - Chunk 1: Position 65568 - ...

4. Proxy holt Chunk 1 vom Backend (Range-Request auf verschlüsseltes File)

5. Proxy entschlüsselt Chunk 1

6. Proxy extrahiert Bytes 70000-80000 (relativ: 4464-14464 in Chunk 1)

7. Proxy sendet Klartext-Bytes an Client
```

### Hilfsfunktionen

```
func calc_chunk_index(byte_offset int, chunk_size int) int:
    return byte_offset / chunk_size

func calc_encrypted_chunk_offset(chunk_index int, chunk_size int) int:
    return HeaderSize + chunk_index * (chunk_size + ChunkOverhead)
```

---

## Komponente 5: ListObjects

### Ablauf

```
1. Client: ListObjects mit prefix="/backup/2024/"

2. Proxy: Verschlüsselt Prefix segmentweise
   "/backup/2024/" → "/Qr7TzXw/xK9mQpL/"

3. Proxy: ListObjects auf Backend mit verschlüsseltem Prefix

4. Proxy: Für jeden Key in Response:
   - Entschlüsselt den Key
   - Passt Size an (entfernt Encryption-Overhead)

5. Client: Bekommt Klartext-Liste
```

### Size-Korrektur

```
func calc_plaintext_size(encrypted_size int, chunk_size int) int:
    if encrypted_size <= HeaderSize:
        return 0
    
    data_size = encrypted_size - HeaderSize
    encrypted_chunk_size = chunk_size + ChunkOverhead
    
    full_chunks = data_size / encrypted_chunk_size
    remaining = data_size % encrypted_chunk_size
    
    plaintext_size = full_chunks * chunk_size
    
    if remaining > ChunkOverhead:
        plaintext_size += remaining - ChunkOverhead
    
    return plaintext_size
```

---

## Komponente 6: Presigned URLs

### Generierung

```
POST /_presign
Content-Type: application/json

{
    "bucket": "mybucket",
    "key": "/backup/file.txt",
    "method": "GET",
    "expires_in": 3600
}
```

**Response:**
```json
{
    "url": "https://proxy.example.com/mybucket/backup/file.txt?X-Proxy-Token=abc123&X-Proxy-Expires=1699999999"
}
```

### Token-Generierung

```
func GeneratePresignedURL(bucket, key, method string, expires_in int) string:
    expires = now() + expires_in
    
    // Zu signierende Daten
    data = method + "\n" + bucket + "\n" + key + "\n" + string(expires)
    
    // HMAC-SHA256 Signatur
    token = HMAC_SHA256(data, presign_secret)
    token_b64 = Base64URL_Encode(token)
    
    // URL zusammenbauen
    return public_url + "/" + bucket + key + 
           "?X-Proxy-Token=" + token_b64 + 
           "&X-Proxy-Expires=" + string(expires)
```

### Validierung

```
func ValidatePresignedRequest(request) bool:
    token = request.query["X-Proxy-Token"]
    expires = request.query["X-Proxy-Expires"]
    
    // Abgelaufen?
    if int(expires) < now():
        return false
    
    // Token prüfen
    data = request.method + "\n" + bucket + "\n" + key + "\n" + expires
    expected_token = HMAC_SHA256(data, presign_secret)
    
    return constant_time_compare(Base64URL_Decode(token), expected_token)
```

---

## Komponente 7: Base62 Encoding

### Alphabet

```
0-9:  0-9   (10 Zeichen)
10-35: A-Z  (26 Zeichen)
36-61: a-z  (26 Zeichen)
```

### Encode

```
func Base62_Encode(data []byte) string:
    if len(data) == 0:
        return ""
    
    // Bytes als große Zahl interpretieren
    num = BigInt_FromBytes(data)
    
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    result = ""
    
    while num > 0:
        remainder = num % 62
        result = alphabet[remainder] + result
        num = num / 62
    
    // Führende Nullbytes erhalten
    for byte in data:
        if byte == 0:
            result = "0" + result
        else:
            break
    
    return result
```

### Decode

```
func Base62_Decode(encoded string) []byte:
    if len(encoded) == 0:
        return []
    
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    
    num = BigInt(0)
    for char in encoded:
        num = num * 62 + index_of(alphabet, char)
    
    result = BigInt_ToBytes(num)
    
    // Führende Nullbytes wiederherstellen
    leading_zeros = 0
    for char in encoded:
        if char == '0':
            leading_zeros++
        else:
            break
    
    return bytes(leading_zeros) + result
```

---

## Sicherheits-Eigenschaften

| Komponente | Verschlüsselung | Auth-Tag |
|------------|-----------------|----------|
| Pfade | AES + Kontext (deterministisch) | Nein |
| Inhalte | AES-256-GCM (Chunk-basiert) | Ja |
| Presigned URLs | HMAC-SHA256 | – |

| Angriff | Geschützt? |
|---------|------------|
| Schlüssel berechnen | ✅ Ja |
| Dictionary-Attack auf Pfade | ✅ Ja (durch Kontext) |
| Content lesen | ✅ Ja |
| Content manipulieren | ✅ Ja (Auth-Tag) |
| Presigned URL fälschen | ✅ Ja (HMAC) |
| Pfad manipulieren | ⚠️ Führt zu "File not found" |

---

## Nicht unterstützt

- Bucket-Policies / ACLs (Passthrough an Backend)

---

## Projektstruktur (Vorschlag)

```
s3-crypto-proxy/
├── cmd/
│   └── s3proxy/
│       └── main.go              # Entrypoint
├── internal/
│   ├── config/
│   │   └── config.go            # YAML Config laden
│   ├── crypto/
│   │   ├── path.go              # Pfad-Verschlüsselung
│   │   ├── content.go           # Content-Verschlüsselung (Chunks)
│   │   └── base62.go            # Base62 Encoding
│   ├── proxy/
│   │   ├── handler.go           # HTTP Handler
│   │   ├── operations.go        # S3 Operationen
│   │   └── presign.go           # Presigned URLs
│   └── backend/
│       └── s3.go                # S3 Backend Client
├── configs/
│   └── config.example.yaml
├── go.mod
├── go.sum
└── README.md
```

---

## Testfälle

### Pfad-Verschlüsselung

1. Einfacher Pfad: `/test.txt`
2. Tiefer Pfad: `/a/b/c/d/e/f/g.txt`
3. Unicode: `/Bäckerei/Brötchen.pdf`
4. Emoji: `/📁/file.txt`
5. Gleiche Segmente in verschiedenen Pfaden: `/a/2024/` vs `/b/2024/` (müssen unterschiedlich sein!)
6. Maximale Länge: 760 Zeichen Input

### Content-Verschlüsselung

1. Kleine Datei: < 64KB (1 Chunk)
2. Exakt 64KB
3. Große Datei: mehrere Chunks
4. Leere Datei: 0 Bytes

### Range-Requests

1. Erster Chunk: `Range: bytes=0-1000`
2. Mittlerer Chunk: `Range: bytes=70000-80000`
3. Chunk-Grenze überschreitend: `Range: bytes=60000-70000`
4. Letzter Chunk: `Range: bytes=-1000` (letzte 1000 Bytes)

### Presigned URLs

1. Gültiger Token, nicht abgelaufen
2. Gültiger Token, abgelaufen
3. Ungültiger Token
4. Fehlender Token
