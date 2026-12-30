# Changelog

All notable changes to Rogue Guard. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may
change the command line and the `serve` protocol; such changes are listed here.

## [Unreleased]

### Changed
- Chart: the cluster DNS is found at install and upgrade time (the ClusterIP
  of `kube-system/kube-dns`, then `coredns`); `loader.dns` is now an override
  for renderers without a cluster or agents on another resolver.
- Chart: `namespace.create` defaults to `false`. Helm creates the release
  namespace with `--create-namespace` and refused the chart's own Namespace
  object as an existing resource; the object stays for `helm template`
  output. NOTES warns when the namespace enforces a Pod Security level other
  than `privileged`.
- One documented install: point the chart at the agent's Deployment in
  observe mode, watch the events, then enforce with `discovery.flags=7` and
  `loader.allowFqdns`. The image repository, DNS and allowlist lines are gone
  from the first command.

## [0.1.0] — 2026-12-30

First public release. Rogue Guard was developed privately under a working
name; the version numbers of that period were internal and do not continue
here.

### Added
- Kernel enforcement with BPF-LSM hooks: `file_open` refuses service-account
  tokens, `task_kill` refuses signals to other processes, `bprm_check_security`
  refuses a denylist of tool names (`--deny`, `--no-default-denylist`),
  `capable` refuses `CAP_NET_RAW`, `CAP_NET_ADMIN` and `CAP_SYS_ADMIN`
  requests. Every refusal is `EPERM` and an event.
- Syscall denylist over `fmod_ret`: 117 hooks on 56 syscalls, covering the
  64-bit, 32-bit (`int 0x80`, `__ia32_*`) and x32 entries; `clone`/`clone3`
  are refused only with new-namespace flags, `socket`/`socketpair` only for
  `AF_ALG` and `AF_VSOCK`. Events carry `abi` (`x64`, `ia32`, `x32`) and the
  syscall number of that table. Kernels without 32-bit emulation load as before.
- DNS-aware domain allowlist as the network layer: `--allow-fqdn NAME` and
  `--allow-fqdn '*.SUFFIX'`, `--fqdn-min-ttl`; a `cgroup_skb/ingress` program
  learns the A/AAAA answers the `--dns` resolver returns for allowed names and
  `connect()`/`sendmsg()` allow only loopback, the resolver, `--allow` entries
  and unexpired learned IPs. Learned IPs carry over to the next generation.
- A cgroup is confined as a tree: `add` and `--cgroup` register a cgroup
  (normally a pod's) with everything under it; `tp_btf` programs on
  `cgroup_mkdir`/`cgroup_rmdir` keep the map current, so a container that
  restarts inside a confined pod is confined before its first process runs.
  Flags value `8` skips a subtree. Events carry `root`.
- Modes `block`, `observe` and `auto`; commands `install`, `serve`, `run`,
  `uninstall`, `status`, `events`; generations pinned under
  `/sys/fs/bpf/rogueguard/g<epoch>-<pid>`, attached before the previous one is
  detached, so an upgrade has no enforcement gap.
- `serve`: a JSON-lines protocol over stdin/stdout for drivers
  (`docs/PROTOCOL.md`, `docs/event.schema.json`, Go package `pkg/serve`).
- Kubernetes driver `rogueguard-k8s` (`pkg/discovery`): confines pods labelled
  `rogueguard/confine=true` (`-label-selector`), the pods of named Deployments
  and StatefulSets (`-deployments`, `-statefulsets`), optionally in one
  namespace (`-namespace`); `-once` confines the node's current pods and exits.
- Helm chart `charts/rogueguard` 0.1.0: `installMode: job` (default, one short
  Job per node at install and upgrade, a `CAP_BPF`-only events reader, a
  `pre-delete` hook that runs `rogueguard uninstall` on every node) or
  `installMode: daemonset` (resident sensor); values for discovery, allowlist,
  denylist, flags and mode. `image.tag` is empty and follows the chart
  `appVersion`, so `helm upgrade --reuse-values` moves to the new image. The
  raw manifest `deploy/kubernetes/daemonset.yaml` renders the same objects.
- `examples/aks-one-shot/`: a one-shot AKS script and templates;
  `examples/values-openai.yaml`: a worked allowlist for an agent that uses
  OpenAI, GitHub and PyPI; `examples/seccomp/uname.json`.
- `deploy/trigger-blocks.sh`: triggers everything the sensor blocks from inside
  an agent pod, with arguments the kernel rejects anyway, and checks each
  against the events on the node; exit 0 when everything testable was blocked.
- Documentation: `docs/CAPABILITIES.md` (what is blocked, with the command,
  the log entry and the full test results), `docs/ARCHITECTURE.md`,
  `docs/PROTOCOL.md`, `docs/THREAT-MODEL.md`, `docs/COMPATIBILITY.md`,
  `deploy/DEPLOY.md`, `CONTRIBUTING.md`, `SECURITY.md`, `RELEASING.md`.
- Install commands and the chart default pull through `pull.ackuity.ai`, a
  redirect run by Ackuity that counts downloads and sends the client on to
  GitHub Container Registry; what is recorded and how to opt out is in the
  README (*Telemetry*) and `SECURITY.md`. `ghcr.io` holds the signatures.
- Release workflow on `v*` tags: image (`X.Y.Z`, `vX.Y.Z`, `sha-<12>`, SBOM,
  provenance, cosign), chart to `oci://ghcr.io/ackuity/charts/rogueguard`
  (cosign) and a GitHub Release from this file's section; weekly Trivy scan;
  `make` targets for every contributor task.
- Licence: the loader, the Go packages and driver, the build files, the chart
  and the documentation are `GPL-2.0-or-later`; the eBPF program
  `src/rogueguard.bpf.c` is `GPL-2.0-only OR MIT` (kernel string `Dual MIT/GPL`).
