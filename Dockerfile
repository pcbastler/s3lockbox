# Build stage
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

ARG COMMIT=dev
ARG BUILD_TIME=unknown
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache ca-certificates

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" \
    -o s3lockbox ./cmd/s3lockbox

# Create minimal passwd file for nobody user
RUN echo "nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin" > /etc/passwd.minimal

# Runtime stage
FROM scratch

# Copy CA certificates for HTTPS
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Copy passwd file for USER directive
COPY --from=builder /etc/passwd.minimal /etc/passwd

# Copy binary
COPY --from=builder /build/s3lockbox /s3lockbox

# Use non-root user
USER nobody

# Default config location
VOLUME ["/config"]

EXPOSE 9000

ENTRYPOINT ["/s3lockbox"]
CMD ["serve", "--config", "/config/config.yaml"]
