# Secure64 CLI. The release (packages, checksums, signature) is put together in .github/workflows/ci.yml.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
override VERSION := $(VERSION:v%=%)
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: build test dist clean

build:
	$(GOBUILD) -o secure64 ./cmd/secure64

test:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	go vet ./...
	go test ./... -count=1

# All release platforms: dist/secure64_linux_<arch>. armv6 (Raspberry Pi 1/Zero) is also the program inside the armhf
# package (packaging/deb/build.sh); 386 without SSE2 so that old boards (Geode, Pentium III) can run it.
dist:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o dist/secure64_linux_amd64 ./cmd/secure64
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o dist/secure64_linux_arm64 ./cmd/secure64
	GOOS=linux GOARCH=arm GOARM=7 $(GOBUILD) -o dist/secure64_linux_armv7 ./cmd/secure64
	GOOS=linux GOARCH=arm GOARM=6 $(GOBUILD) -o dist/secure64_linux_armv6 ./cmd/secure64
	GOOS=linux GOARCH=386 GO386=softfloat $(GOBUILD) -o dist/secure64_linux_386 ./cmd/secure64

clean:
	rm -rf dist secure64
