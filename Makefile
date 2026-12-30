# SPDX-License-Identifier: GPL-2.0-or-later
# Ackuity rogueguard — BPF-LSM sensor build
#
# Prereqs (on the build/target node):
#   clang >= 12, llvm, libbpf-dev, bpftool, and a kernel with BTF
#   (/sys/kernel/btf/vmlinux present).  Debian/Ubuntu:
#     sudo apt-get install -y clang llvm libbpf-dev linux-tools-common \
#          linux-tools-$(uname -r) libelf-dev
#
# Build:   make
# Result:  ./rogueguard   (statically links the BPF skeleton)
#
# Everything else a contributor runs is a target below (make help); CI runs
# the same targets. Tools that are not installed run from their containers.

CLANG    ?= clang
BPFTOOL  ?= bpftool
ARCH     := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
SRC      := src
OUT      := build

CFLAGS   := -g -O2 -Wall
# -fno-merge-all-constants: clang -O2 otherwise emits mergeable .rodata.str1.1,
# which Ubuntu 22.04 libbpf/bpftool cannot relocate (bad map relo).
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
              -fno-merge-all-constants -fno-stack-protector \
              -I$(OUT) -I$(SRC) -I/usr/include/$(shell uname -m)-linux-gnu

.PHONY: all clean help image smoke test lint fmt chart-lint bump-version
all: rogueguard

# 1. kernel type definitions for CO-RE
$(OUT)/vmlinux.h: | $(OUT)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# 2. compile the BPF object
# Skip `bpftool gen object`: it is only needed to statically link multiple BPF
# .o files, and Ubuntu 22.04's kernel bpftool linker rejects clang's BPF ELF
# (libelf "invalid Elf handle", -22) even with separate input/output paths.
$(OUT)/rogueguard.bpf.o: $(SRC)/rogueguard.bpf.c $(OUT)/vmlinux.h | $(OUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	@if command -v llvm-readelf >/dev/null && llvm-readelf -S $@ | grep -q '\.rodata\.str'; then \
		echo "error: $@ still has .rodata.str* (Ubuntu 22.04 libbpf cannot load it)"; \
		llvm-readelf -S $@; \
		exit 1; \
	fi

# 3. generate the loader skeleton
$(OUT)/rogueguard.skel.h: $(OUT)/rogueguard.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# 4. build the userspace loader
rogueguard: $(SRC)/rogueguard.c $(OUT)/rogueguard.skel.h
	$(CLANG) $(CFLAGS) -I$(OUT) $< -o $@ -lbpf -lelf -lz

$(OUT):
	mkdir -p $(OUT)

clean:
	rm -rf $(OUT) rogueguard

# ---- developer tasks -------------------------------------------------------

IMAGE        ?= rogueguard:dev
GO           ?= $(if $(shell command -v go 2>/dev/null),go,docker run --rm -v "$(CURDIR):/src" -w /src -e GOFLAGS=-buildvcs=false golang:1.27 go)
GOLANGCI     ?= $(if $(shell command -v golangci-lint 2>/dev/null),golangci-lint,docker run --rm -v "$(CURDIR):/src" -w /src golangci/golangci-lint:v2.16.0 golangci-lint)
HELM         ?= $(if $(shell command -v helm 2>/dev/null),helm,docker run --rm -v "$(CURDIR):/src" -w /src alpine/helm:3.22.1)
KUBECONFORM  ?= $(if $(shell command -v kubeconform 2>/dev/null),kubeconform,docker run --rm -i ghcr.io/yannh/kubeconform:v0.8.0)
CLANG_FORMAT ?= clang-format
CHART        := charts/rogueguard

help:
	@echo "make              build ./rogueguard natively (clang, libbpf, bpftool, BTF)"
	@echo "make image        build the container image ($(IMAGE))"
	@echo "make smoke        scripts/smoke.sh against $(IMAGE): binaries + load test"
	@echo "make test         gofmt check, go vet, go test"
	@echo "make lint         golangci-lint, helm lint, kubeconform (clang-format advisory)"
	@echo "make fmt          clang-format the C sources, gofmt the Go sources"
	@echo "make chart-lint   helm lint + template (job and daemonset modes, example values) + kubeconform"
	@echo "make bump-version VERSION=X.Y.Z   write the version everywhere (scripts/bump-version.sh)"

image:
	docker build -t $(IMAGE) .

smoke:
	scripts/smoke.sh $(IMAGE)

test:
	test -z "$$($(GO)fmt -l ./cmd ./pkg)" || { echo "gofmt: run make fmt"; exit 1; }
	$(GO) vet ./...
	$(GO) test ./...

lint: chart-lint
	$(GOLANGCI) run ./...
	@if command -v $(CLANG_FORMAT) >/dev/null; then n=$$($(CLANG_FORMAT) $(SRC)/rogueguard.c | diff $(SRC)/rogueguard.c - | grep -c "^[<>]" || true); echo "clang-format (advisory): $$n lines of $(SRC)/rogueguard.c differ from .clang-format"; fi

fmt:
	$(CLANG_FORMAT) -i $(SRC)/rogueguard.c
	$(GO)fmt -w ./cmd ./pkg

chart-lint:
	$(HELM) lint $(CHART)
	$(HELM) lint $(CHART) -f examples/values-openai.yaml
	$(HELM) template rogueguard $(CHART) -n ackuity-system --set "job.nodes={node-a,node-b}" | $(KUBECONFORM) -strict -summary
	$(HELM) template rogueguard $(CHART) -n ackuity-system --set installMode=daemonset --set namespace.create=true | $(KUBECONFORM) -strict -summary
	$(HELM) template rogueguard $(CHART) -n ackuity-system -f examples/values-openai.yaml --set "job.nodes={node-a}" --set loader.dns=10.0.0.10 | $(KUBECONFORM) -strict -summary
	for f in deploy/kubernetes/daemonset.yaml; do $(KUBECONFORM) -strict -summary < $$f; done

bump-version:
	@test -n "$(VERSION)" || { echo "usage: make bump-version VERSION=X.Y.Z"; exit 2; }
	scripts/bump-version.sh $(VERSION)
