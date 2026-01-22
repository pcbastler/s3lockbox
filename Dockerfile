# Build stage
FROM golang:1.24-alpine AS builder

# Build arguments for version info
ARG COMMIT=dev
ARG BUILD_TIME=unknown

RUN apk add --no-cache ca-certificates

WORKDIR /build

# Copy go mod files first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build static binary with version info
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" \
    -o s3proxy ./cmd/s3proxy

# Runtime stage
FROM scratch

# Copy CA certificates for HTTPS
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Copy binary
COPY --from=builder /build/s3proxy /s3proxy

# Default config location
VOLUME ["/config"]

EXPOSE 9000

ENTRYPOINT ["/s3proxy"]
CMD ["-config", "/config/config.yaml"]
