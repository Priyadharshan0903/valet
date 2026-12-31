.DEFAULT_GOAL := help

STATICCHECK_VERSION := 2026.2.2
GOVULNCHECK_VERSION := v1.11.0

VALET_ADDR ?= 127.0.0.1:8787
export VALET_ADDR
DEV_ENV := VALET_ENV=dev VALET_LOCAL=1 VALET_KEY_PROVIDER=local

DYNAMODB_ENDPOINT := http://127.0.0.1:8000

.PHONY: help dev db-up db-down run test test-db test-browser contract cover vet lint vuln build build-lambda infra-check check

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

dev: db-up ## Start DynamoDB Local and run Valet on it
	$(DEV_ENV) VALET_STORE=dynamodb VALET_DYNAMODB_ENDPOINT=$(DYNAMODB_ENDPOINT) go run ./cmd/valet

# Without a fixed master key, nothing from an earlier run can be decrypted, not
# even the token signing key, so start with an empty database.
db-up: ## Start DynamoDB Local on 127.0.0.1:8000
	docker compose up -d $(if $(VALET_LOCAL_MASTER_KEY),,--force-recreate) dynamodb

db-down: ## Stop DynamoDB Local (its data is in memory and is lost)
	docker compose down

run: ## Run Valet locally without Docker, with secrets in memory
	$(DEV_ENV) VALET_STORE=memory go run ./cmd/valet

test: ## Run all tests with the race detector (DynamoDB tests need test-db)
	go test -race ./...

test-db: db-up ## Run all tests, including the ones that need DynamoDB Local
	VALET_TEST_DYNAMODB_ENDPOINT=$(DYNAMODB_ENDPOINT) go test -race ./...

# Needs Chrome, and CHROMEWEBDRIVER set to the directory of chromedriver.
test-browser: ## Build the dashboard and try it in a real browser
	cd web && VITE_USE_MOCK=false VITE_API_URL=http://localhost:18787 npm run build
	VALET_TEST_BROWSER=1 go test -count=1 -v ./internal/browsertest

contract: ## Record the dashboard's API calls, after a change in web/src/api
	cd web && npm run -s contract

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

build-lambda: ## Build bin/lambda/bootstrap for AWS Lambda (arm64)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -tags lambda.norpc -ldflags="-s -w" -o bin/lambda/bootstrap ./cmd/valet

infra-check: ## Check the Terraform files without touching AWS
	terraform -chdir=infra fmt -check -recursive
	terraform -chdir=infra init -backend=false -input=false -lockfile=readonly
	terraform -chdir=infra validate
	terraform -chdir=infra test

check: build test lint vuln ## Everything CI runs
