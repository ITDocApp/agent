# ITDoc agent build.
#   make test                       unit tests
#   make oui                        refresh the MAC vendor table from IEEE
#   make dist VERSION=1.2.0 RELEASE_PUBLIC_KEY=...   binaries for every platform
#   make sign VERSION=1.2.0 BASE_URL=https://... KEY=release.key   signed manifest
#   make image VERSION=1.2.0

VERSION ?= 0.0.0-dev
RELEASE_PUBLIC_KEY ?=
CHANNEL ?= stable
KEY ?= release.key
BASE_URL ?=
PKG := github.com/itdocapp/agent/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).ReleasePublicKey=$(RELEASE_PUBLIC_KEY)
PLATFORMS := windows/amd64 windows/arm64 linux/amd64 linux/arm64 linux/arm

.PHONY: test oui dist sign image clean

test:
	go vet ./...
	go test ./...

oui:
	go run ./tools/ouigen -out internal/oui/oui.txt

dist:
	@mkdir -p dist
	@for platform in $(PLATFORMS); do \
		os=$${platform%/*}; arch=$${platform#*/}; ext=; \
		if [ $$os = windows ]; then ext=.exe; fi; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/itdoc-agent_$${os}_$${arch}$$ext ./cmd/itdoc-agent || exit 1; \
	done

sign:
	go run ./cmd/itdoc-release sign -key $(KEY) -version $(VERSION) -channel $(CHANNEL) \
		-base-url $(BASE_URL) -manifest dist/manifest.json dist/itdoc-agent_*

image:
	docker build --build-arg VERSION=$(VERSION) -t ghcr.io/itdocapp/agent:$(VERSION) .

clean:
	rm -rf dist
