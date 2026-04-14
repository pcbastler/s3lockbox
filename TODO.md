# TODO

## Security

- [ ] **IP spoofing on presigned URLs** — `ExtractClientIP` in `presign.go:203` reads `X-Forwarded-For` without trusted proxy validation. IP-binding can be bypassed by any client setting the header directly. Needs a trusted proxy configuration or strip the header when not behind a known proxy.

- [ ] **Multipart complete without state** — `manager.go:257` calls `CompleteMultipartUpload` with empty parts list when upload state is gone (e.g. TTL expired). The S3 backend rejects it, but the error path is unclear and leaves a zombie upload. Should fail explicitly with a descriptive error before reaching the backend.

- [ ] **BodyLimit middleware applies globally including data uploads** — `router.go:62` applies `BodyLimit` to all routes via `r.Use()`. This means `max_request_body` limits PutObject and multipart UploadPart the same as control requests (lifecycle XML, presign API, etc.). Either the limit is unset (no protection on control routes) or it's set and breaks large file uploads. Should apply selectively: small limit on control routes (lifecycle, presign, bucket ops), no limit (or a separate larger limit) on data routes (PUT object, multipart upload).

## Code Quality

- [ ] **Ignored json.Marshal error** — `keymanager.go:566` discards the error from `json.Marshal`. Practically unlikely to fail on a simple map, but should propagate the error.

- [ ] **Unchecked xml.Encode errors** — 10 call sites use `xml.NewEncoder(w).Encode()` without checking the returned error (ratelimit.go, recovery.go, body_limit.go, handler.go, handler_bucket.go, handler_objects.go, handler_versions.go, handler_multipart.go).

- [ ] **Unused cache field** — `S3ReaderAt.cache` in `tink_content.go:574` is allocated in `NewS3ReaderAt` but never read or written. Dead code, remove it.
