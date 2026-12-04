SHELL := sh

VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || printf unknown)
GOEXE = $(shell go env GOEXE)
CLI_PACKAGE := github.com/FinzyPHINZY/lagtrace/internal/cli

.PHONY: build test lint integration

build:
	mkdir -p dist
	go build -ldflags "-X $(CLI_PACKAGE).Version=$(VERSION) -X $(CLI_PACKAGE).Commit=$(COMMIT)" -o dist/lagtrace$(GOEXE) ./cmd/lagtrace

test:
	go test -race ./...

lint:
	go vet ./...
	@unformatted=$$(gofmt -l .) || exit $$?; \
		if [ -n "$$unformatted" ]; then printf '%s\n' "$$unformatted"; exit 1; fi

integration:
ifeq ($(wildcard integration),)
	@printf '%s\n' 'No integration tests yet.'
else
	go test -race -tags integration ./integration/...
endif
