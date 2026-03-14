# Build stage
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

# Build arguments for version info
ARG COMMIT=dev
ARG BUILD_TIME=unknown

# Target platform args (set by docker buildx)
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache ca-certificates

WORKDIR /build

# Copy go mod files first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Cross-compile using Go's native cross-compilation (no QEMU needed)
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" \
    -o s3proxy ./cmd/s3proxy

# Create minimal passwd file for nobody user
RUN echo "nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin" > /etc/passwd.minimal

# Runtime stage
FROM scratch

# Copy CA certificates for HTTPS
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Copy passwd file for USER directive
COPY --from=builder /etc/passwd.minimal /etc/passwd

# Copy binary
COPY --from=builder /build/s3proxy /s3proxy

# Use non-root user
USER nobody

# Default config location
VOLUME ["/config"]

EXPOSE 9000

ENTRYPOINT ["/s3proxy"]
CMD ["-config", "/config/config.yaml"]
