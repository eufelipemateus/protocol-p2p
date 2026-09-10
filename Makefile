GO := $(shell command -v go 2>/dev/null)
GO_RUN := $(if $(GO),$(GO),docker run --rm --user $$(id -u):$$(id -g) -e GOCACHE=/tmp/go-build -e GOPATH=/tmp/go -v "$$(pwd):/src" -w /src golang:1.25-bookworm /usr/local/go/bin/go)

.PHONY: build test race vet clean
build:
	mkdir -p bin
	$(GO_RUN) build -o bin/p6dpd ./cmd/p6dpd
	$(GO_RUN) build -o bin/p6dpctl ./cmd/p6dpctl
test:
	$(GO_RUN) test ./...
race:
	$(GO_RUN) test -race ./...
vet:
	$(GO_RUN) vet ./...
clean:
	rm -f bin/p6dpd bin/p6dpctl
