# Сборка gias со встроенным sing-box.
SINGBOX := $(shell go list -m -f '{{.Version}}' github.com/sagernet/sing-box | sed 's/^v//')
VERSION ?= 0.3.3
TAGS    := with_gvisor,with_quic,with_utls,with_clash_api,with_wireguard,badlinkname,tfogo_checklinkname0
LDFLAGS := -X 'github.com/sagernet/sing-box/constant.Version=$(SINGBOX)' -X 'gias/internal/gias.Version=$(VERSION)' \
	-X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid=
GO      := CGO_ENABLED=0 go build -trimpath -tags "$(TAGS)" -ldflags "$(LDFLAGS)"
OUT     := build

.PHONY: all linux windows darwin dist-linux vet test clean
all: linux

linux:
	GOOS=linux GOARCH=amd64 $(GO) -o $(OUT)/linux-amd64/gias ./cmd/gias

# служба для Windows и macOS кладётся и в desktop/binaries: установщик окна (Tauri) везёт её с собой
SIDECAR := desktop/binaries

windows:
	GOOS=windows GOARCH=amd64 $(GO) -o $(OUT)/windows-amd64/gias.exe ./cmd/gias
	mkdir -p $(SIDECAR) && cp $(OUT)/windows-amd64/gias.exe $(SIDECAR)/gias-x86_64-pc-windows-msvc.exe

darwin:
	GOOS=darwin GOARCH=arm64 $(GO) -o $(OUT)/darwin-arm64/gias ./cmd/gias
	GOOS=darwin GOARCH=amd64 $(GO) -o $(OUT)/darwin-amd64/gias ./cmd/gias
	mkdir -p $(SIDECAR) && cp $(OUT)/darwin-arm64/gias $(SIDECAR)/gias-aarch64-apple-darwin \
		&& cp $(OUT)/darwin-amd64/gias $(SIDECAR)/gias-x86_64-apple-darwin

# архив для GitHub Releases: служба, окно и установщик — без Go и Rust у пользователя.
# Окно собирается заранее: cd desktop && cargo build --release
DISTNAME := gias-$(VERSION)-linux-amd64
dist-linux: linux
	test -x desktop/target/release/gias-app || { echo "сначала: cd desktop && cargo build --release"; exit 1; }
	rm -rf $(OUT)/$(DISTNAME) && mkdir -p $(OUT)/$(DISTNAME)
	cp $(OUT)/linux-amd64/gias desktop/target/release/gias-app dist/linux/* web/gias.svg web/title-OFL.txt licenses/amneziawg-go.txt LICENSE $(OUT)/$(DISTNAME)/
	tar -C $(OUT) -czf $(OUT)/$(DISTNAME).tar.gz $(DISTNAME)
	@echo "→ $(OUT)/$(DISTNAME).tar.gz"

vet:
	go vet -tags "$(TAGS)" ./...

test:
	go test -tags "$(TAGS)" -ldflags=-checklinkname=0 ./...

clean:
	rm -rf $(OUT) $(SIDECAR)
