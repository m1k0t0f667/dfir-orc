IMAGE ?= dfirlab
TAG ?= latest
PLATFORMS ?= linux/amd64,linux/arm64

.PHONY: up down logs build image-multiarch push test web dev-backend dev-web

## Local stack (builds for the host architecture)
up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f app

build:
	docker compose build

## Multi-architecture image (amd64 + arm64). Requires a buildx builder:
##   docker buildx create --use --name dfirlab
## GITHUB_TOKEN (optional) is passed as a build secret to avoid API rate limits.
image-multiarch:
	docker buildx build --platform $(PLATFORMS) \
		$(if $(GITHUB_TOKEN),--secret id=github_token,env=GITHUB_TOKEN) \
		-t $(IMAGE):$(TAG) .

push:
	docker buildx build --platform $(PLATFORMS) \
		$(if $(GITHUB_TOKEN),--secret id=github_token,env=GITHUB_TOKEN) \
		-t $(IMAGE):$(TAG) --push .

## MCP server binaries (dist/mcp/) for macOS, Linux and Windows
MCP_TARGETS ?= darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64
mcp:
	@mkdir -p dist/mcp
	@for t in $(MCP_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
		echo "dfirlab-mcp $$os/$$arch"; \
		(cd backend && CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="-s -w" \
			-o ../dist/mcp/dfirlab-mcp-$$os-$$arch$$ext ./cmd/dfirlab-mcp) || exit 1; \
	done
	@cd dist/mcp && shasum -a 256 dfirlab-mcp-* > SHA256SUMS

## Tests
test:
	cd backend && go vet ./... && go test ./...
	cd frontend && npm run typecheck

## Development (backend on :8080, Vite dev server on :5173 proxying /api)
dev-backend:
	cd backend && DATA_DIR=../.devdata STATIC_DIR=../frontend/dist go run ./cmd/dfirlab

dev-web:
	cd frontend && npm run dev
