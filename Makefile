GO          ?= /home/xu/.local/go/bin/go
GOTOOLCHAIN := local
GOPATH      ?= $(HOME)/go
GOMODCACHE  ?= $(GOPATH)/pkg/mod
GOCACHE     ?= $(HOME)/.cache/go-build

export GOTOOLCHAIN GOPATH GOMODCACHE GOCACHE

BUILD_ID    ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X evertrace/internal/buildinfo.BuildID=$(BUILD_ID)
BIN_DIR     ?= bin

.PHONY: build test test-race vet check-deps

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/evertrace ./cmd/evertrace
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/evertraced ./cmd/evertraced
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/evertrace-mcp ./cmd/evertrace-mcp
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/evertrace-hook ./cmd/evertrace-hook

test:
	CGO_ENABLED=0 $(GO) test ./...

test-race:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

vet:
	CGO_ENABLED=0 $(GO) vet ./...

check-deps:
	@set -eu; \
	forbid_sql='^(github\.com/ncruces/go-sqlite3|modernc\.org/sqlite|github\.com/mattn/go-sqlite3)(/|$$)|^database/sql$$|(^|/)[^/]*sqlite[^/]*(/|$$)'; \
	forbid_net_int='^(net/http|evertrace/internal/(store|sqliteutil|adapter|vector|llm|web))(/|$$)'; \
	forbidden="$$forbid_sql|$$forbid_net_int"; \
	failed=0; \
	checked=0; \
	for target in cmd/evertrace-hook cmd/evertrace-mcp internal/hostwire; do \
		if [ ! -d "$$target" ] || ! find "$$target" -name '*.go' ! -name '*_test.go' | grep -q .; then \
			echo "check-deps: skipping $$target (no non-test Go packages yet)"; \
			continue; \
		fi; \
		pkgs=$$(CGO_ENABLED=0 $(GO) list "./$$target/..."); \
		for pkg in $$pkgs; do \
			checked=$$((checked + 1)); \
			deps=$$(CGO_ENABLED=0 $(GO) list -f '{{range .Imports}}{{println .}}{{end}}{{range .Deps}}{{println .}}{{end}}' "$$pkg"); \
			bad=$$(printf '%s\n' "$$deps" | sort -u | grep -E "$$forbidden" || true); \
			if [ -n "$$bad" ]; then \
				echo "FAIL: $$pkg imports forbidden package(s):"; \
				printf '  - %s\n' $$bad; \
				failed=1; \
			fi; \
		done; \
	done; \
	if [ "$$failed" -ne 0 ]; then exit 1; fi; \
	echo "check-deps: OK ($$checked package(s) verified)"
