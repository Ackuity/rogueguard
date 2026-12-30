# Build the rogueguard eBPF sensor. Build context = repo root (rogueguard/).
# The BPF object is embedded in the binary via the libbpf skeleton, so the
# runtime image only needs libbpf + BTF (mounted from the host at runtime).

# ---- builder ----
# Ubuntu 24.04 (libbpf 1.x): 22.04's libbpf 0.5 cannot parse the BTF of the
# 6.8 kernels on AKS Ubuntu 24.04 nodes ("failed to find valid kernel BTF").
FROM ubuntu:24.04 AS build
ENV DEBIAN_FRONTEND=noninteractive
# Ubuntu 22.04 has no installable 'bpftool' package (it is virtual). The real
# binary ships in linux-tools-generic; symlink it because the
# linux-tools-common wrapper looks up uname -r, which does not match inside
# ACR/Docker build VMs.
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev zlib1g-dev make \
      linux-tools-common linux-tools-generic ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && BPFTOOL_BIN="$(find /usr/lib -type f -name bpftool | head -n1)" \
    && test -n "$BPFTOOL_BIN" \
    && ln -sf "$BPFTOOL_BIN" /usr/local/bin/bpftool \
    && bpftool version
WORKDIR /src
COPY Makefile ./
COPY src ./src
RUN make

# ---- Go: the Kubernetes discovery driver ----
FROM golang:1.27 AS gobuild
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY pkg ./pkg
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/rogueguard-k8s ./cmd/rogueguard-k8s

# ---- runtime ----
FROM ubuntu:24.04
LABEL org.opencontainers.image.title="Rogue Guard" \
      org.opencontainers.image.description="eBPF agent sensor: BPF-LSM action hooks, a syscall denylist and a DNS-aware domain allowlist enforced in the kernel, no proxy" \
      org.opencontainers.image.source="https://github.com/Ackuity/rogueguard" \
      org.opencontainers.image.licenses="GPL-2.0-or-later AND (GPL-2.0-only OR MIT)" \
      org.opencontainers.image.version="0.1.0"
RUN apt-get update && apt-get install -y --no-install-recommends \
      libbpf1 libelf1t64 zlib1g ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/rogueguard /usr/local/bin/rogueguard
COPY --from=gobuild /out/rogueguard-k8s /usr/local/bin/rogueguard-k8s
ENTRYPOINT ["/usr/local/bin/rogueguard"]
