.PHONY: build build-cli build-decrypt test clean run deps lint container test-s3-compat test-s3-all generate-keyset \
	test-integration test-integration-minio test-integration-parallel test-integration-setup \
	test-integration-suite test-integration-config test-integration-build test-integration-clean

# Binary names
BINARY=s3proxy
CLI_BINARY=s3lockbox
DECRYPT_BINARY=s3lockbox-decrypt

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

# Build the legacy proxy binary
build:
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) ./cmd/s3proxy

# Build the CLI tool (recommended)
build-cli:
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(CLI_BINARY) ./cmd/s3lockbox

# Build both binaries
build-both: build build-cli

# Build for multiple platforms
build-all:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(CLI_BINARY)-linux-amd64 ./cmd/s3lockbox
	GOOS=linux GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(CLI_BINARY)-linux-arm64 ./cmd/s3lockbox
	GOOS=darwin GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(CLI_BINARY)-darwin-amd64 ./cmd/s3lockbox
	GOOS=darwin GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(CLI_BINARY)-darwin-arm64 ./cmd/s3lockbox
	GOOS=windows GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(CLI_BINARY)-windows-amd64.exe ./cmd/s3lockbox

# Build the decrypt-only CLI tool
build-decrypt:
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(DECRYPT_BINARY) ./cmd/s3lockbox-decrypt

# Build decrypt-only CLI for multiple platforms
build-all-decrypt:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(DECRYPT_BINARY)-linux-amd64 ./cmd/s3lockbox-decrypt
	GOOS=linux GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(DECRYPT_BINARY)-linux-arm64 ./cmd/s3lockbox-decrypt
	GOOS=darwin GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(DECRYPT_BINARY)-darwin-amd64 ./cmd/s3lockbox-decrypt
	GOOS=darwin GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(DECRYPT_BINARY)-darwin-arm64 ./cmd/s3lockbox-decrypt
	GOOS=windows GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(DECRYPT_BINARY)-windows-amd64.exe ./cmd/s3lockbox-decrypt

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

# Generate Tink keyset and presign key
generate-keyset: build-cli
	@mkdir -p keys
	@./$(BUILD_DIR)/$(CLI_BINARY) keyset generate --output keys/keyset.json
	@chmod 600 keys/keyset.json
	@head -c 32 /dev/urandom > keys/presign.key
	@chmod 600 keys/presign.key
	@echo "Keyset and presign key generated in keys/ directory"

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

# =============================================================================
# Integration Tests
# =============================================================================

# Integration test directory
INTEGRATION_DIR=tests/integration

# Generate test keys for integration tests
# Note: Using 644 permissions so Docker containers can read the keys
test-integration-setup: build-cli
	@mkdir -p $(INTEGRATION_DIR)/keys
	@./$(BUILD_DIR)/$(CLI_BINARY) keyset generate --output $(INTEGRATION_DIR)/keys/keyset.json --force
	@chmod 644 $(INTEGRATION_DIR)/keys/keyset.json
	@head -c 32 /dev/urandom > $(INTEGRATION_DIR)/keys/presign.key
	@chmod 644 $(INTEGRATION_DIR)/keys/presign.key
	@echo "Integration test keys generated in $(INTEGRATION_DIR)/keys/"

# Build integration test containers
test-integration-build:
	@echo "Building integration test containers..."
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml build

# Run integration tests with MinIO backend
test-integration-minio: test-integration-setup test-integration-build
	@echo ""
	@echo "Running integration tests with MinIO backend..."
	@echo ""
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml down -v --remove-orphans 2>/dev/null || true
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml run --rm minio-setup
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml up \
		--abort-on-container-exit \
		--exit-code-from testrunner \
		--scale testrunner=1 \
		testrunner; \
	EXIT_CODE=$$?; \
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml down -v --remove-orphans; \
	exit $$EXIT_CODE

# Run integration tests with specific configuration
# Usage: make test-integration-config CONFIG=auth-enabled
test-integration-config: test-integration-setup test-integration-build
	@if [ -z "$(CONFIG)" ]; then \
		echo "ERROR: CONFIG not set. Usage: make test-integration-config CONFIG=auth-enabled"; \
		exit 1; \
	fi
	@echo ""
	@echo "Running integration tests with config: $(CONFIG)"
	@echo ""
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml down -v --remove-orphans 2>/dev/null || true
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml run --rm minio-setup
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml \
		-f $(INTEGRATION_DIR)/configs/$(CONFIG).yml \
		up --abort-on-container-exit --exit-code-from testrunner --scale testrunner=1 testrunner; \
	EXIT_CODE=$$?; \
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml down -v --remove-orphans; \
	exit $$EXIT_CODE

# Run a specific test suite
# Usage: make test-integration-suite SUITE=test-basic-ops.sh
test-integration-suite: test-integration-setup test-integration-build
	@if [ -z "$(SUITE)" ]; then \
		echo "ERROR: SUITE not set. Usage: make test-integration-suite SUITE=test-basic-ops.sh"; \
		exit 1; \
	fi
	@echo ""
	@echo "Running integration test suite: $(SUITE)"
	@echo ""
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml down -v --remove-orphans 2>/dev/null || true
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml run --rm minio-setup
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml run --rm \
		-e RUN_SUITE=$(SUITE) \
		testrunner; \
	EXIT_CODE=$$?; \
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml down -v --remove-orphans; \
	exit $$EXIT_CODE

# Default integration test target (uses MinIO)
test-integration: test-integration-minio

# Run integration tests in parallel with isolated backends
# Usage: make test-integration-parallel PARALLELISM=4
test-integration-parallel: test-integration-setup test-integration-build
	@echo ""
	@echo "Running integration tests in parallel..."
	@echo ""
	PARALLELISM=$(or $(PARALLELISM),4) $(INTEGRATION_DIR)/scripts/run-parallel.sh

# Clean integration test artifacts
test-integration-clean:
	@echo "Stopping and removing integration test containers..."
	docker compose -f $(INTEGRATION_DIR)/docker-compose.yml down -v --remove-orphans --rmi local 2>/dev/null || true
	@echo "Removing integration test images..."
	docker rmi integration-s3lockbox integration-testrunner 2>/dev/null || true
	@echo "Cleaning local files (using Docker for root-owned files)..."
	docker run --rm -v $(PWD)/$(INTEGRATION_DIR):/work alpine sh -c "rm -rf /work/results/* /work/data/* /work/keys/*" 2>/dev/null || true
	rm -rf $(INTEGRATION_DIR)/results/* $(INTEGRATION_DIR)/data/* $(INTEGRATION_DIR)/keys/* 2>/dev/null || true
	@echo "Integration test artifacts cleaned"

# Help
help:
	@echo "Available targets:"
	@echo "  build          - Build the s3proxy binary"
	@echo "  build-cli      - Build the CLI tool (recommended)"
	@echo "  build-decrypt  - Build the decrypt-only CLI tool"
	@echo "  build-both     - Build both binaries"
	@echo "  build-all      - Build CLI for all platforms"
	@echo "  build-all-decrypt - Build decrypt-only CLI for all platforms"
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
	@echo "  generate-keyset- Generate Tink keyset and presign key"
	@echo "  dev            - Run with auto-reload (requires air)"
	@echo "  container      - Build Docker container"
	@echo ""
	@echo "Integration Tests:"
	@echo "  test-integration          - Run integration tests (default: MinIO backend)"
	@echo "  test-integration-minio    - Run integration tests with MinIO backend"
	@echo "  test-integration-parallel - Run tests in parallel (PARALLELISM=4)"
	@echo "  test-integration-setup    - Generate test keys"
	@echo "  test-integration-suite    - Run specific suite (SUITE=test-basic-ops.sh)"
	@echo "  test-integration-config   - Run with config (CONFIG=auth-enabled)"
	@echo "  test-integration-clean    - Clean integration test artifacts"
