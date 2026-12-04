.DEFAULT_GOAL := help
BINARY  := retyc-paste
PKG     := ./cmd/retyc-paste
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: help generate web build test lint fmt run docker-build snapshot clean

help: ## List available targets
	@awk 'BEGIN{FS=":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

generate: ## Regenerate generated files (api/openapi.json)
	go generate ./...

web: ## Build the frontend with bun into web/dist
	cd web && bun install --frozen-lockfile && bun run build

build: web ## Build the static binary into ./bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

test: ## Run Go (race) and frontend tests
	go test -race ./...
	cd web && bun test

lint: ## Run golangci-lint and frontend checks
	golangci-lint run
	cd web && bun run check

fmt: ## Format Go code
	golangci-lint fmt

run: build ## Build and run the server locally
	./bin/$(BINARY) serve

docker-build: ## Build the image from source (Dockerfile.dev)
	docker build -f Dockerfile.dev --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t retyc-paste:dev .

snapshot: ## Local goreleaser snapshot (no publish)
	goreleaser release --snapshot --clean

clean: ## Remove build artifacts
	rm -rf bin dist coverage.out
	find web/dist -mindepth 1 ! -name .gitkeep -delete 2>/dev/null || true
