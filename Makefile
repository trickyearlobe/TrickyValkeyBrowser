VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= docker.io/trickyearlobe/trickyvalkeybrowser

.PHONY: build test test-integration vet fmt-check run-local image

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/trickyvalkeybrowser ./cmd/trickyvalkeybrowser

test:
	go test -race -count=1 ./...

# Needs a disposable Valkey/Redis, e.g. `docker run --rm -p 6379:6379 valkey/valkey`.
test-integration:
	TVB_TEST_VALKEY_ADDR=$${TVB_TEST_VALKEY_ADDR:-localhost:6379} go test -count=1 -run Integration ./internal/store/

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)

# Local try-out without an identity provider. Never expose this mode.
run-local: build
	TVB_AUTH=none TVB_ACCESS='*=*' TVB_LISTEN=127.0.0.1:8080 ./bin/trickyvalkeybrowser

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .
