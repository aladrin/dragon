.POSIX:
.PHONY: all build check check-cgo check-hygiene test fmt tidy hooks install uninstall clean help

GOTOOLCHAIN ?= auto
GO          ?= go
GOFMT       ?= gofmt
INSTALL     ?= install
PREFIX      ?= /usr/local
SBINDIR     ?= $(PREFIX)/sbin
MANDIR      ?= $(PREFIX)/share/man
BINARY      ?= dragon
LDFLAGS     ?= -s -w

VET_TARGETS = \
	linux/amd64 \
	linux/arm64 \
	openbsd/amd64 \
	openbsd/arm64 \
	freebsd/amd64 \
	netbsd/amd64 \
	dragonfly/amd64 \
	illumos/amd64

all: build

hooks:
	-@if [ -d .git ] && [ -d .githooks ]; then git config --local core.hooksPath .githooks 2>/dev/null || true; fi

build: hooks
	GOTOOLCHAIN="$(GOTOOLCHAIN)" GOOS="$(GOOS)" GOARCH="$(GOARCH)" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 \
		"$(GO)" build -trimpath -ldflags="$(LDFLAGS)" -o "$(BINARY)" ./cmd/dragon
	chmod 0755 "$(BINARY)"

check-cgo:
	@for target in $(VET_TARGETS); do \
		os="$${target%/*}"; \
		arch="$${target#*/}"; \
		deps=$$(GOTOOLCHAIN="$(GOTOOLCHAIN)" GOOS="$$os" GOARCH="$$arch" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 \
			"$(GO)" list -f '{{.ImportPath}}' -deps ./cmd/dragon) || exit 1; \
		if printf '%s\n' "$$deps" | grep -qx 'runtime/cgo'; then \
			echo "ERROR: runtime/cgo linked into dependency graph on $$target" >&2; \
			exit 1; \
		fi; \
	done

check-hygiene:
	@pat_sops='ENC\[AES256''_GCM,data:'; \
	pat_vault='^\$$ANSIBLE''_VAULT;[0-9]'; \
	pat_pkey='^-----BEGIN [A-Z0-9 ]*''PRIVATE KEY-----'; \
	pat_age_sec='AGE-SECRET''-KEY-(PQ-)?1'; \
	pat_age_pub='age1''(pq1[02-9ac-hj-np-z]{100,}|[02-9ac-hj-np-z]{58})'; \
	bad=$$(find . \
		\( -name .git -o -name vendor -o -name bin -o -name dist \) -prune \
		-o -type f ! -name "$(BINARY)" -print | \
		while IFS= read -r f; do \
			if grep -Eq "$${pat_sops}|$${pat_vault}|$${pat_pkey}|$${pat_age_sec}|$${pat_age_pub}" "$$f" 2>/dev/null; then \
				printf '  %s\n' "$$f"; \
			fi; \
		done); \
	if [ -n "$$bad" ]; then \
		echo "ERROR: secret, key, or encrypted payload detected in workspace:" >&2; \
		printf '%s\n' "$$bad" >&2; \
		exit 1; \
	fi

test:
	GOTOOLCHAIN="$(GOTOOLCHAIN)" GOFLAGS="$(GOFLAGS)" "$(GO)" test -race ./...

check:
	@echo "[1/6] Checking formatting (gofmt -l .)..."
	@if "$(GOFMT)" -l . | grep -q .; then echo "Unformatted Go files (run 'make fmt'):" >&2; "$(GOFMT)" -l . >&2; exit 1; fi
	@echo "[2/6] Verifying repository secret & hygiene guardrails..."
	@"$(MAKE)" check-hygiene
	@echo "[3/6] Verifying CGO_ENABLED=0 dependency purity..."
	@"$(MAKE)" check-cgo
	@echo "[4/6] Running multi-target go vet..."
	@for target in $(VET_TARGETS); do \
		os="$${target%/*}"; \
		arch="$${target#*/}"; \
		echo "  -> go vet ($$os/$$arch)"; \
		GOTOOLCHAIN="$(GOTOOLCHAIN)" GOOS="$$os" GOARCH="$$arch" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 \
			"$(GO)" vet ./... || exit 1; \
	done
	@echo "[5/6] Running CGO_ENABLED=0 unit tests..."
	GOTOOLCHAIN="$(GOTOOLCHAIN)" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" test ./...
	@echo "[6/6] Running race-detector test suite..."
	GOTOOLCHAIN="$(GOTOOLCHAIN)" GOFLAGS="$(GOFLAGS)" "$(GO)" test -race ./...

fmt:
	"$(GOFMT)" -w .

tidy:
	GOTOOLCHAIN="$(GOTOOLCHAIN)" "$(GO)" mod tidy

install:
	@if [ ! -f "$(BINARY)" ]; then "$(MAKE)" build; fi
	"$(INSTALL)" -d -m 0755 "$(DESTDIR)$(SBINDIR)"
	"$(INSTALL)" -m 0755 "$(BINARY)" "$(DESTDIR)$(SBINDIR)/$(BINARY)"
	"$(INSTALL)" -d -m 0755 "$(DESTDIR)$(MANDIR)/man4" "$(DESTDIR)$(MANDIR)/man5" "$(DESTDIR)$(MANDIR)/man8"
	"$(INSTALL)" -m 0644 man/dragonfs.4 "$(DESTDIR)$(MANDIR)/man4/dragonfs.4"
	"$(INSTALL)" -m 0644 man/jobfile.5 "$(DESTDIR)$(MANDIR)/man5/jobfile.5"
	"$(INSTALL)" -m 0644 man/dragon.8 "$(DESTDIR)$(MANDIR)/man8/dragon.8"

uninstall:
	rm -f "$(DESTDIR)$(SBINDIR)/$(BINARY)"
	rm -f "$(DESTDIR)$(MANDIR)/man4/dragonfs.4"
	rm -f "$(DESTDIR)$(MANDIR)/man5/jobfile.5"
	rm -f "$(DESTDIR)$(MANDIR)/man8/dragon.8"

clean:
	rm -f "$(BINARY)"
	rm -rf bin dist coverage.txt

help:
	@echo "Usage: make [target] [GOOS=linux|openbsd|freebsd|netbsd|dragonfly|illumos] [GOARCH=amd64|arm64] [PREFIX=/usr/local] [DESTDIR=...]"
	@echo ""
	@echo "Targets:"
	@echo "  all, build     Compile static dragon binary (default)"
	@echo "  check          Verify gofmt, hygiene, CGO_ENABLED=0 purity, 8-target go vet, and go test (-race)"
	@echo "  check-cgo      Verify zero runtime/cgo linkage across target platforms"
	@echo "  check-hygiene  Verify zero secrets, private keys, or SOPS ciphertext in workspace"
	@echo "  test           Run go test -race ./..."
	@echo "  fmt            Format Go sources in place with gofmt"
	@echo "  tidy           Synchronize go.mod and go.sum via go mod tidy"
	@echo "  hooks          Configure Git core.hooksPath = .githooks"
	@echo "  install        Install dragon and manpages to DESTDIR/PREFIX"
	@echo "  uninstall      Remove dragon and manpages from DESTDIR/PREFIX"
	@echo "  clean          Remove compiled dragon binary and scratch artifacts"
