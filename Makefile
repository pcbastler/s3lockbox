.PHONY: build test clean run deps lint container test-s3-compat test-s3-all

# Binary name
BINARY=s3proxy

# Container settings
IMAGE_NAME=s3lockbox
IMAGE_TAG ?= latest

# Build directory
BUILD_DIR=bin

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod
GOFMT=$(GOCMD) fmt
GOVET=$(GOCMD) vet

# Version info
COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME=$(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS=-ldflags "-X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)"

# Build the project
build:
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) ./cmd/s3proxy

# Build for multiple platforms
build-all:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-linux-amd64 ./cmd/s3proxy
	GOOS=linux GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-linux-arm64 ./cmd/s3proxy
	GOOS=darwin GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-darwin-amd64 ./cmd/s3proxy
	GOOS=darwin GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-darwin-arm64 ./cmd/s3proxy
	GOOS=windows GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-windows-amd64.exe ./cmd/s3proxy

# Run tests
test:
	$(GOTEST) -v ./...

# Run tests with coverage
test-coverage:
	$(GOTEST) -v -coverprofile=coverage.out ./...
	$(GOCMD) tool cover -html=coverage.out -o coverage.html

# Run benchmarks
bench:
	$(GOTEST) -bench=. -benchmem ./...

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR)
	rm -f coverage.out coverage.html

# Download dependencies
deps:
	$(GOMOD) download
	$(GOMOD) tidy

# Format code
fmt:
	$(GOFMT) ./...

# Run go vet
vet:
	$(GOVET) ./...

# Run linter (requires golangci-lint)
lint:
	golangci-lint run

# Run the proxy with example config
run: build
	./$(BUILD_DIR)/$(BINARY) -config config.yaml

# Generate encryption keys
generate-keys:
	@mkdir -p keys
	@head -c 32 /dev/urandom > keys/master.key
	@head -c 32 /dev/urandom > keys/presign.key
	@chmod 600 keys/*.key
	@echo "Keys generated in keys/ directory"

# Development: run with auto-reload (requires air)
dev:
	air

# Build Docker container
container:
	docker build \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		-t $(IMAGE_NAME):$(IMAGE_TAG) .

# S3 compatibility test - runs tests against a real S3 backend
# Required environment variables:
#   S3_TEST_ENDPOINT   - S3 endpoint URL (e.g., "https://s3.amazonaws.com")
#   S3_TEST_REGION     - AWS region (e.g., "us-east-1")
#   S3_TEST_ACCESS_KEY - AWS access key ID
#   S3_TEST_SECRET_KEY - AWS secret access key
#   S3_TEST_BUCKET     - Bucket name for testing (must exist)
test-s3-compat:
	@if [ -z "$$S3_TEST_ENDPOINT" ] || [ -z "$$S3_TEST_REGION" ] || [ -z "$$S3_TEST_ACCESS_KEY" ] || [ -z "$$S3_TEST_SECRET_KEY" ] || [ -z "$$S3_TEST_BUCKET" ]; then \
		echo ""; \
		echo "S3 Compatibility Test"; \
		echo "====================="; \
		echo ""; \
		echo "ERROR: Missing required environment variables."; \
		echo ""; \
		echo "Required variables:"; \
		echo "  S3_TEST_ENDPOINT   - S3 endpoint URL"; \
		echo "  S3_TEST_REGION     - AWS region"; \
		echo "  S3_TEST_ACCESS_KEY - Access key ID"; \
		echo "  S3_TEST_SECRET_KEY - Secret access key"; \
		echo "  S3_TEST_BUCKET     - Test bucket name"; \
		echo ""; \
		echo "Example:"; \
		echo "  S3_TEST_ENDPOINT=https://s3.us-east-1.amazonaws.com \\"; \
		echo "  S3_TEST_REGION=us-east-1 \\"; \
		echo "  S3_TEST_ACCESS_KEY=your-key \\"; \
		echo "  S3_TEST_SECRET_KEY=your-secret \\"; \
		echo "  S3_TEST_BUCKET=your-bucket \\"; \
		echo "  make test-s3-compat"; \
		echo ""; \
		exit 1; \
	fi
	@echo ""
	@echo "S3 Compatibility Test"
	@echo "====================="
	@echo ""
	@echo "Endpoint: $$S3_TEST_ENDPOINT"
	@echo "Bucket:   $$S3_TEST_BUCKET"
	@echo ""
	@echo "Running ALL tests against real S3 backend..."
	@echo ""
	@# Run ALL tests and capture output (30 minute timeout)
	@$(GOTEST) -v -count=1 -timeout 30m ./internal/proxy/ 2>&1 | tee /tmp/s3-compat-test.log || true
	@echo ""
	@echo "============================================"
	@echo "S3 COMPATIBILITY REPORT"
	@echo "============================================"
	@echo ""
	@PASSED=0; grep -q "^--- PASS:" /tmp/s3-compat-test.log 2>/dev/null && PASSED=$$(grep -c "^--- PASS:" /tmp/s3-compat-test.log); \
	FAILED=0; grep -q "^--- FAIL:" /tmp/s3-compat-test.log 2>/dev/null && FAILED=$$(grep -c "^--- FAIL:" /tmp/s3-compat-test.log); \
	SKIPPED=0; grep -q "^--- SKIP:" /tmp/s3-compat-test.log 2>/dev/null && SKIPPED=$$(grep -c "^--- SKIP:" /tmp/s3-compat-test.log); \
	PANICKED=0; grep -q "^panic:" /tmp/s3-compat-test.log 2>/dev/null && PANICKED=$$(grep -c "^panic:" /tmp/s3-compat-test.log); \
	TIMEDOUT=0; grep -q "test timed out" /tmp/s3-compat-test.log 2>/dev/null && TIMEDOUT=$$(grep -c "test timed out" /tmp/s3-compat-test.log); \
	if tail -1 /tmp/s3-compat-test.log 2>/dev/null | grep -q "^FAIL"; then \
		if [ "$$FAILED" = "0" ]; then FAILED=1; fi; \
	fi; \
	echo "Test Results:"; \
	echo "  Passed:  $$PASSED"; \
	echo "  Failed:  $$FAILED"; \
	echo "  Skipped: $$SKIPPED"; \
	if [ "$$PANICKED" -gt 0 ]; then echo "  Panics:  $$PANICKED"; fi; \
	if [ "$$TIMEDOUT" -gt 0 ]; then echo "  Timeouts: $$TIMEDOUT"; fi; \
	echo ""; \
	if [ "$$FAILED" -gt 0 ]; then \
		echo "Failed Tests:"; \
		grep "^--- FAIL:" /tmp/s3-compat-test.log | sed 's/^--- FAIL: /  - /' | sed 's/ (.*//' || true; \
		echo ""; \
	fi; \
	echo "--------------------------------------------"; \
	if [ "$$PANICKED" -gt 0 ] || [ "$$TIMEDOUT" -gt 0 ]; then \
		echo ""; \
		echo "ERROR: Tests did not complete successfully."; \
		if [ "$$PANICKED" -gt 0 ]; then \
			echo "  - $$PANICKED test(s) panicked"; \
		fi; \
		if [ "$$TIMEDOUT" -gt 0 ]; then \
			echo "  - $$TIMEDOUT test(s) timed out"; \
		fi; \
		echo ""; \
		echo "Cannot determine S3 compatibility. Check the output above for details."; \
		echo ""; \
		exit 1; \
	elif [ "$$FAILED" -gt 0 ]; then \
		echo ""; \
		echo "INCOMPATIBLE: $$FAILED test(s) failed."; \
		echo "Check the output above for details."; \
		echo ""; \
		exit 1; \
	elif [ "$$PASSED" -gt 0 ]; then \
		echo ""; \
		echo "COMPATIBLE: Your S3 storage is compatible with s3lockbox."; \
		echo ""; \
		echo "Your storage supports:"; \
		echo "  - Simple PUT/GET operations with encryption"; \
		echo "  - Multipart uploads (all tests use S3-compliant 5MB+ parts)"; \
		echo "  - Range requests (byte-range reads)"; \
		echo ""; \
	else \
		echo ""; \
		echo "ERROR: No tests ran. Check configuration."; \
		echo ""; \
		exit 1; \
	fi

# Run ALL tests against real S3 (raw output, no compatibility report)
test-s3-all:
	@if [ -z "$$S3_TEST_ENDPOINT" ]; then \
		echo "ERROR: S3_TEST_ENDPOINT not set. See 'make test-s3-compat' for required variables."; \
		exit 1; \
	fi
	@echo "Running ALL tests against real S3 backend (raw output)..."
	@echo "Note: Tests with <5MB parts will fail on strict S3 implementations."
	@echo "Tip: Use 'make test-s3-compat' for a compatibility report."
	@echo ""
	$(GOTEST) -v -count=1 -timeout 30m ./internal/proxy/

# Help
help:
	@echo "Available targets:"
	@echo "  build          - Build the binary"
	@echo "  build-all      - Build for all platforms"
	@echo "  test           - Run tests"
	@echo "  test-coverage  - Run tests with coverage report"
	@echo "  test-s3-compat - Run S3 compatibility check with report (requires S3 env vars)"
	@echo "  test-s3-all    - Run ALL tests against real S3 (raw output, no report)"
	@echo "  bench          - Run benchmarks"
	@echo "  clean          - Remove build artifacts"
	@echo "  deps           - Download and tidy dependencies"
	@echo "  fmt            - Format code"
	@echo "  vet            - Run go vet"
	@echo "  lint           - Run linter"
	@echo "  run            - Build and run with config.yaml"
	@echo "  generate-keys  - Generate encryption keys"
	@echo "  dev            - Run with auto-reload (requires air)"
	@echo "  container      - Build Docker container"
