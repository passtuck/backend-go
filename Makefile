VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: run build test vet fmt check docker

run:
	go run ./cmd/passtuck

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/passtuck ./cmd/passtuck

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

check: vet test
	@test -z "$$(gofmt -l .)" || (echo "run make fmt" && exit 1)

docker:
	docker build --build-arg VERSION=$(VERSION) -t passtuck/server:$(VERSION) .
