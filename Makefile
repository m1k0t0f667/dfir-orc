IMAGE ?= dfirlab
TAG ?= latest
PLATFORMS ?= linux/amd64,linux/arm64
# Deployment from the images published by the CI (no local build).
GHCR ?= ghcr.io/m1k0t0f667/dfir-orc
PROJECT ?= dfir-orc
ENV_FILE ?= .env
COMPOSE = docker compose -p $(PROJECT) --env-file $(ENV_FILE)

.PHONY: up down logs build image-multiarch push deploy test web dev-backend dev-web

## Local stack (builds for the host architecture)
up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f app

build:
	docker compose build

## Deploy an image published by the CI on ghcr.io, without building:
##   make deploy                 # latest (main)
##   make deploy TAG=pr-25       # a pull request
##   make deploy TAG=sha-8edd534 # an exact commit
## Refuses while jobs are queued or running (FORCE=1 to override).
## Migrations apply when the new container starts.
deploy:
	@busy=$$($(COMPOSE) exec -T db psql -U dfirlab -d dfirlab -Atc \
		"SELECT count(*) FROM jobs WHERE status IN ('queued','running')" 2>/dev/null || echo 0); \
	if [ "$${busy:-0}" != "0" ] && [ "$(FORCE)" != "1" ]; then \
		echo "$$busy job(s) en attente ou en cours : relancez quand la file est vide, ou FORCE=1"; exit 1; \
	fi
	DFIRLAB_IMAGE=$(GHCR):$(TAG) $(COMPOSE) pull app
	DFIRLAB_IMAGE=$(GHCR):$(TAG) $(COMPOSE) up -d --no-build app
	@$(COMPOSE) ps app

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
