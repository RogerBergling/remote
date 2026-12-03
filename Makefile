SHELL := /bin/bash
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo local)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/RogerBergling/remote/internal/version.Version=$(VERSION) \
	-X github.com/RogerBergling/remote/internal/version.Commit=$(COMMIT) \
	-X github.com/RogerBergling/remote/internal/version.BuildDate=$(BUILD_DATE)

.PHONY: build test vet fmt fmt-check run run-agent check clean

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/remote ./cmd/remote
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/remote-agent ./cmd/agent

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

fmt-check:
	@out="$$(gofmt -l $$(find . -name '*.go' -not -path './vendor/*'))"; \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

run:
	go run ./cmd/remote

run-agent:
	go run ./cmd/agent

check: fmt-check vet test

clean:
	rm -rf bin data
