GO ?= go
VERSION ?= dev
BIN_DIR ?= bin

.PHONY: all build test race vet fmt fmt-check verify check clean

all: check build

build:
	mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN_DIR)/pcap-sampler ./cmd/pcap-sampler

test:
	$(GO) test -count=1 ./...

race:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$(find cmd internal tests -name '*.go' -type f)

fmt-check:
	@files="$$(gofmt -l $$(find cmd internal tests -name '*.go' -type f))"; \
	if [ -n "$$files" ]; then echo "Files need formatting:"; echo "$$files"; echo "Run make fmt"; exit 1; fi

verify:
	$(GO) mod verify

check: fmt-check verify vet test

clean:
	rm -rf $(BIN_DIR) dist
