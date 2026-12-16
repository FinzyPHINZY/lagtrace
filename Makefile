SHELL := sh

VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || printf unknown)
GOEXE = $(shell go env GOEXE)
CLI_PACKAGE := github.com/FinzyPHINZY/lagtrace/internal/cli

.PHONY: build test lint integration demo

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

LAB_COMPOSE := docker compose -f examples/lab/docker-compose.yml

demo: build
	mkdir -p examples/lab/bin
	rm -f examples/lab/bin/ca.pem
	CGO_ENABLED=0 go build -o examples/lab/bin/lab ./examples/lab/server
	$(LAB_COMPOSE) up -d --build --pull never
	@i=0; until [ -s examples/lab/bin/ca.pem ]; do \
		i=$$((i+1)); if [ $$i -gt 50 ]; then echo 'lab CA not written'; $(LAB_COMPOSE) down; exit 1; fi; sleep 0.2; done
	vhs examples/demo/demo.tape; status=$$?; $(LAB_COMPOSE) down; exit $$status
