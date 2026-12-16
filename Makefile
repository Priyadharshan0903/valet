.DEFAULT_GOAL := help

STATICCHECK_VERSION := 2026.2.2
GOVULNCHECK_VERSION := v1.11.0

VALET_ADDR ?= 127.0.0.1:8787
export VALET_ADDR
DEV_ENV := VALET_ENV=dev VALET_LOCAL=1 VALET_KEY_PROVIDER=local

.PHONY: help dev db-up db-down run test cover vet lint vuln build check

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

dev: db-up run ## Start DynamoDB Local and run Valet

db-up: ## Start DynamoDB Local on 127.0.0.1:8000
	docker compose up -d dynamodb

db-down: ## Stop DynamoDB Local (its data is in memory and is lost)
	docker compose down

run: ## Run Valet locally without Docker
	$(DEV_ENV) go run ./cmd/valet

test: ## Run all tests with the race detector
	go test -race ./...

cover: ## Run tests and open the coverage report
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out

vet: ## go vet
	go vet ./...

lint: vet ## gofmt, go vet and staticcheck
	@test -z "$$(gofmt -s -l .)" || { echo "needs gofmt -s -w:"; gofmt -s -l .; exit 1; }
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...

vuln: ## Check dependencies and stdlib for known vulnerabilities
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

build: ## Build binaries into bin/
	go build -trimpath -o bin/ ./cmd/...

check: build test lint vuln ## Everything CI runs
