VERSION ?= 0.1.0

.PHONY: build test generate deb rpm clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/ariadne ./cmd/ariadne

# Tests that load BPF programs need root and skip without it.
test:
	go vet ./...
	go test ./...

# Only needed after changing bpf/*.c. Requires clang.
generate:
	go generate ./...

deb:
	scripts/build-deb.sh $(VERSION) amd64
	scripts/build-deb.sh $(VERSION) arm64

# Needs rpmbuild (the "rpm" package on Debian and Ubuntu).
rpm:
	scripts/build-rpm.sh $(VERSION) amd64
	scripts/build-rpm.sh $(VERSION) arm64

clean:
	rm -rf bin dist
