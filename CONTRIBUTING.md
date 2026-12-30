# Contributing

Thank you for helping. Bug reports, kernel compatibility reports (including
"it works on X"), documentation fixes and code are all welcome. By
participating you agree to the [code of conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Security problems**: do not open an issue. Follow [`SECURITY.md`](SECURITY.md).
- **Questions**: [GitHub Discussions](https://github.com/Ackuity/rogueguard/discussions).
- **Larger changes** (a new hook, a new layer, a new platform such as ARM64):
  open an issue first so the design can be discussed before you write code.
- Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
  [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) (the known gaps and what is
  deliberately out of scope) and [`AGENTS.md`](AGENTS.md), the short list of
  rules every change must satisfy.

### Issue labels

| Label | Meaning |
|---|---|
| `needs-triage` | new; a maintainer has not read it yet (templates add it) |
| `help wanted` | scoped and open for an outside contribution |
| `bug`, `enhancement`, `compatibility` | set by the issue templates |

## Repository layout

| Path | What it is | License |
|---|---|---|
| [`src/rogueguard.bpf.c`](src/rogueguard.bpf.c) | the eBPF program: action hooks, syscall denylist, DNS-aware network allowlist | GPL-2.0-only OR MIT |
| [`src/rogueguard.c`](src/rogueguard.c) | the loader: `install`, `serve`, `run`, `status`, `events`, `uninstall` | GPL-2.0-or-later |
| [`cmd/rogueguard-k8s`](cmd/rogueguard-k8s) | the Kubernetes driver (Go): one-shot install Jobs or a resident DaemonSet | GPL-2.0-or-later |
| [`pkg/serve`](pkg/serve), [`pkg/discovery`](pkg/discovery) | importable Go packages: the `serve` protocol client; pod watch and cgroup lookup | GPL-2.0-or-later |
| [`Dockerfile`](Dockerfile), [`Makefile`](Makefile), [`scripts/`](scripts/) | build, smoke test, version bump, release notes | GPL-2.0-or-later |
| [`charts/rogueguard`](charts/rogueguard) | Helm chart | GPL-2.0-or-later |
| [`deploy/`](deploy/) | the deployment guide and the raw manifest for DaemonSet mode | GPL-2.0-or-later |
| [`examples/`](examples/) | worked allowlist values, the Azure one-shot script, seccomp profile | GPL-2.0-or-later |
| [`docs/`](docs/) | capabilities, architecture, protocol and schema, threat model, compatibility | GPL-2.0-or-later |

## Building and testing

The BPF object compiles against the build host's kernel BTF, so everything
builds on Linux; on other systems use the container build. Every task is a
`make` target (`make help`), and tools that are not installed run from their
containers.

```bash
make image        # container build (Ubuntu 24.04, libbpf 1.x) -> rogueguard:dev
make smoke        # binaries answer; programs load and attach on this kernel
make test         # gofmt check, go vet, go test
make lint         # golangci-lint, clang-format, helm lint + template, kubeconform
make              # native build on a Linux host with clang, llvm, libbpf-dev >= 1.0, bpftool, libelf-dev
```

Running on a cluster is in [`deploy/DEPLOY.md`](deploy/DEPLOY.md).

### The container build

```bash
docker build -t rogueguard:dev .
docker run --rm rogueguard:dev version          # rogueguard 0.1.0
docker run --rm rogueguard:dev help
```

The root `Dockerfile` has three stages:

1. **BPF + loader** on Ubuntu 24.04: `clang`, `llvm`, `libbpf-dev` (1.x),
   `bpftool` from `linux-tools-generic`, then `make`.
2. **Go driver**: `golang:1.27`, `CGO_ENABLED=0`, produces `rogueguard-k8s`.
3. **Runtime** on Ubuntu 24.04 with `libbpf1`, `libelf1t64`, `zlib1g`; both
   binaries under `/usr/local/bin`; entrypoint `rogueguard`.

Ubuntu 22.04's libbpf 0.5 cannot parse the BTF of 6.x kernels (`failed to find
valid kernel BTF`), which is why the build and runtime images are 24.04.

`make` generates `build/vmlinux.h` from the **build host's** kernel BTF
(`bpftool btf dump file /sys/kernel/btf/vmlinux format c`). Because the program
uses CO-RE, the resulting object still loads on other kernels: field offsets are
relocated at load time from the target kernel's BTF. The build host therefore
needs `/sys/kernel/btf/vmlinux` (Docker Desktop's and GitHub's kernels have it),
and two builds on different hosts are not byte-identical. The build fails with a
clear error if any `.rodata.str*` section slipped in, since older libbpf cannot
relocate it.

### The native build

On a Linux host (Ubuntu 24.04 shown):

```bash
sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev make \
     linux-tools-common linux-tools-generic
make            # -> ./rogueguard
```

Requirements: clang ≥ 12, libbpf ≥ 1.0, bpftool, a kernel with BTF. `make
clean` removes `build/` and the binary.

### Go

The module is `github.com/ackuity/rogueguard`; `pkg/serve` and
`pkg/discovery` have no dependency on the C code and can be imported by other
drivers. The Go version in `go.mod` is set by the Kubernetes client libraries;
any newer toolchain builds it. `make test` runs `gofmt -l ./cmd ./pkg` (must be
empty), `go vet ./...` and `go test ./...`.

### Running locally without a cluster

`run` loads, attaches and prints events in the foreground and pins nothing, so
stopping it removes every hook. Point it at any cgroup v2 directory; the
simplest is a container's own cgroup:

```bash
docker run --rm -it --privileged \
  -v /sys/kernel/btf:/sys/kernel/btf:ro -v /sys/kernel/debug:/sys/kernel/debug \
  --entrypoint rogueguard rogueguard:dev run --mode observe --cgroup /sys/fs/cgroup
```

The banner shows which paths were chosen (`BPF-LSM: active|NOT active`,
`syscall denylist: N hooks enabled, M skipped`, `network policy (DNS-aware allowlist):
…`). Processes started in that container now produce events. `make smoke`
(`scripts/smoke.sh`) does exactly this, plus the binary checks, and CI runs it
on every pull request. The load needs a kernel with
`CONFIG_FUNCTION_ERROR_INJECTION` for the `fmod_ret` hooks (stock Ubuntu,
Debian and RHEL kernels have it; Docker Desktop's kernel does not, so there
`SMOKE_SKIP_LOAD=1 make smoke` runs the binary checks only).

### Make targets

`make help` lists them. `image`, `smoke`, `test`, `lint` (golangci-lint,
clang-format, helm lint, kubeconform), `fmt`, `chart-lint` and `bump-version`
use the tools on your `PATH` when present and their containers otherwise, so a
Linux host with only Docker can run all of them. `make` with no target is the
native build above. Releases: [`RELEASING.md`](RELEASING.md).

Changes to `src/rogueguard.bpf.c` or `src/rogueguard.c` must be loaded on a
real kernel before you open the pull request: the verifier is the test. Say in
the PR which kernel you used (`uname -r`), whether `bpf` was in
`/sys/kernel/security/lsm`, and paste the startup banner and the event lines
that show the change working. `rogueguard run --mode observe --cgroup <path>`
needs no cluster; `make smoke` does exactly that in a container.

## Style

- C: Linux kernel style, `snake_case`, short comments that say why.
  `.clang-format` describes the style for new code; the existing files are
  not reflowed wholesale, so format only the lines you touch (`make lint`
  reports the distance, it does not fail on it). Keep BPF-side work O(1) per
  hook; the hooks sit on the syscall path.
- Go: `gofmt`, `.golangci.yml` clean; no new dependencies without a reason in
  the PR.
- YAML: 2 spaces; chart values and the raw manifest stay equivalent.
- Documentation: plain language, one idea per sentence, commands copied from a
  real run.

## Pull requests

- One change per PR, with a clear title and the "what and why" in the body.
- Every commit is signed off (`git commit -s`) to certify the
  [Developer Certificate of Origin](https://developercertificate.org/). The
  sign-off line is `Signed-off-by: Your Name <you@example.com>`.
- Contributions are accepted under the license of the file they change
  (GPL-2.0-or-later, or GPL-2.0-only OR MIT for the BPF program); see
  [`LICENSING.md`](LICENSING.md).
- CI must be green: the `go`, `lint` and `image` jobs of
  [`ci.yml`](.github/workflows/ci.yml) (the image job runs `scripts/smoke.sh`
  on the runner kernel).
- Add a line to `CHANGELOG.md` under *Unreleased* for user-visible changes.
  Versions are bumped only at release time (`RELEASING.md`).

## Reporting a kernel or distribution result

Use the "Kernel or distribution compatibility report" issue template. Even a
successful load on a kernel not listed in `docs/COMPATIBILITY.md` is useful.
