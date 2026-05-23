# NetPass build automation.
# Requires: Go 1.25+, sqlc (go install github.com/sqlc-dev/sqlc/cmd/sqlc@latest),
# bun (frontend), golangci-lint (optional, lint).

BIN        := bin/netpass
PKG        := ./cmd/netpass
LDFLAGS    := -s -w
GO_BUILD   := CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)"

.PHONY: all gen web build run dev-api dev-web lint test docker clean

all: build

gen:            ## Regenerate sqlc code from sql/queries
	sqlc generate

web:            ## Build the frontend SPA into web/dist
	cd web && bun install && bun run build

build:          ## Build the Go binary (uses committed sqlc code; run `make gen` after editing queries)
	$(GO_BUILD) -o $(BIN) $(PKG)

run: build      ## Build and run with local config.json
	./$(BIN) -config config.json

dev-api:        ## Run the backend directly (no rebuild step)
	go run $(PKG) -config config.json

dev-web:        ## Run the Vite dev server (proxies /api and /auth to :8080)
	cd web && bun run dev

lint:           ## Vet + golangci-lint
	go vet ./...
	golangci-lint run

test:           ## Run Go tests
	go test ./...

docker:         ## Build the container image
	docker build -t netpass:latest .

clean:
	rm -rf bin web/dist
