.PHONY: help build-backend test-backend hub web build-frontend typecheck-frontend clean

GO_ENV := CGO_ENABLED=0

help:
	@echo "TRUSTMESH M0 targets:"
	@echo "  make build-backend      Build Go hub binary (CGO_ENABLED=0)"
	@echo "  make test-backend       Run Go tests"
	@echo "  make hub                Run TRUSTMESH hub on 127.0.0.1:8080"
	@echo "  make web                Run Next.js dev server on localhost:3000"
	@echo "  make build-frontend     Build Next.js production bundle"
	@echo "  make typecheck-frontend Run TypeScript type check"
	@echo "  make clean              Remove build artifacts and local dev DBs"

build-backend:
	mkdir -p backend/bin
	cd backend && $(GO_ENV) go build -trimpath -o bin/hub ./cmd/hub

test-backend:
	cd backend && $(GO_ENV) go test -v ./...

hub:
	cd backend && $(GO_ENV) go run ./cmd/hub

web:
	cd frontend && npm run dev

build-frontend:
	cd frontend && npm run build

typecheck-frontend:
	cd frontend && npx tsc --noEmit

clean:
	rm -rf backend/bin frontend/.next backend/data/*.db backend/data/*.db-wal backend/data/*.db-shm
