<p align="center">
  <a href="https://ackuity.ai">
    <picture>
      <source srcset="./docs/assets/ackuity-lockup-white.svg" media="(prefers-color-scheme: dark)">
      <source srcset="./docs/assets/ackuity-lockup.svg" media="(prefers-color-scheme: light)">
      <img src="./docs/assets/ackuity-lockup.svg" alt="Ackuity" width="200">
    </picture>
  </a>
</p>
<p align="center">An eBPF sensor that confines AI agent containers from the Linux kernel</p>

<p align="center">
  <a href="https://github.com/Ackuity/rogueguard/actions/workflows/ci.yml"><img src="https://github.com/Ackuity/rogueguard/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/Ackuity/rogueguard/releases"><img src="https://img.shields.io/github/v/release/Ackuity/rogueguard?style=flat-square" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg?style=flat-square" alt="License: GPL-2.0-or-later"></a>
  <img src="https://img.shields.io/badge/kernel-%E2%89%A5%205.17%20%C2%B7%20BTF-informational?style=flat-square" alt="kernel >= 5.17 with BTF">
  <img src="https://img.shields.io/badge/arch-linux%2Fx86__64-informational?style=flat-square" alt="linux/x86_64">
</p>
<p align="center">
  <a href="https://github.com/Ackuity/rogueguard/pkgs/container/rogueguard"><img src="https://img.shields.io/badge/image-pull.ackuity.ai%2Fackuity%2Frogueguard-0F1689?logo=docker&logoColor=white&style=flat-square" alt="container image"></a>
  <a href="charts/rogueguard"><img src="https://img.shields.io/badge/helm-oci%3A%2F%2Fpull.ackuity.ai%2Fackuity%2Fcharts-0F1689?logo=helm&logoColor=white&style=flat-square" alt="helm chart"></a>
  <a href="https://github.com/Ackuity/rogueguard/discussions"><img src="https://img.shields.io/badge/discussions-ask%20a%20question-brightgreen?style=flat-square" alt="discussions"></a>
</p>

# Rogue Guard

Rogue Guard is a sensor that runs in the Linux kernel of a Kubernetes node. It
stops an AI agent from taking high-risk actions, such as stealing credentials,
connecting to unapproved destinations or attempting to break out of the
container. Each blocked action fails immediately with “Operation not
permitted” and is recorded in the sensor’s log. It helps contain Hugging
Face-style agent breakouts.

Rogue Guard loads BPF programs into the kernel of every node and confines the
containers you point it at: it blocks high-risk actions inline with `EPERM`,
applies a syscall denylist without restarting the container, and lets the
agent connect only to the domains you allow, learning their IPs from the
cluster DNS answers. No proxy, no change to the agent. Every
decision streams out as a JSON line.

![Rogue Guard architecture](./docs/assets/architecture-light.svg#gh-light-mode-only)
![Rogue Guard architecture](./docs/assets/architecture-dark.svg#gh-dark-mode-only)

## Why Rogue Guard?

Prompt-level guardrails and tool hooks run inside the process the model is
driving. Rogue Guard sits underneath, where a renamed binary, a `python -c`,
or a raw socket all look the same.

- **Enforced in the kernel, not in the agent.** BPF-LSM hooks return `EPERM`
  for service-account token reads, signalling other processes, exec of
  denylisted tools and `CAP_NET_ADMIN`/`CAP_NET_RAW` use. The agent cannot
  turn them off.
- **A seccomp-equivalent you can change live.** 56 dangerous syscalls (module
  loading, kexec, mounts, namespaces, ptrace, `bpf`, io_uring, keyrings, …)
  are denied with `fmod_ret` on a running container, no restart, on the
  64-bit, the 32-bit (`int 0x80`) and the x32 syscall entry alike.
- **A domain allowlist with no proxy.** You list
  `api.openai.com` or `*.githubusercontent.com`, the sensor reads the cluster
  resolver's answers for those names before the agent does, and `connect()`
  succeeds only to the IPs it learned while their TTL lasts. Hard-coded IPs,
  cloud metadata, DNS over HTTPS and forged answers unlock nothing.
- **Observe first, enforce per pod.** Each confined pod carries a flags byte
  (actions, syscalls, network). Flip one pod from observe to enforce with a
  map write; the events in observe mode are exactly what enforce mode would
  deny.
- **Containers that restart stay confined.** A pod's cgroup is registered with
  everything under it, and the kernel copies the entry to every cgroup created
  under it later, so a crash loop or a rollout inside the pod never leaves a
  container unconfined.
- **No gap on restart or upgrade.** Programs are pinned in generations under
  `/sys/fs/bpf/rogueguard/`; a new sensor attaches first, carries the learned
  IPs over and retires the old generation after.
- **Not a kernel module.** CO-RE programs checked by the verifier at load time;
  `rogueguard uninstall` removes everything.
- **Any driver.** The bundled Kubernetes driver speaks a documented
  stdin/stdout JSON protocol to the loader; replace it with your own.

> **Status: 0.x.** The programs load and attach on AKS Ubuntu 24.04 (kernel
> 6.8), and block mode is validated there with `deploy/trigger-blocks.sh`
> (every testable action blocked; the results are in
> [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md)). Start a real agent in
> observe mode. Linux x86_64, kernel ≥ 5.17 with BTF, cgroup v2.

## Getting started

Nodes need Linux x86_64, kernel 5.17 or newer, BTF (`ls /sys/kernel/btf/vmlinux`) and, for the action hooks to
block rather than observe, `bpf` in `/sys/kernel/security/lsm`. Agents must
resolve names through the cluster DNS Service, which the chart finds at
install time.

```bash
# 1. Install on the agent's Deployment with the names it may reach. Every layer blocks from this run.
helm install rogueguard oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard \
  -n ackuity-system --create-namespace \
  --set 'discovery.deployments={<namespace>/<deployment>}' \
  --set 'loader.allowFqdns={api.openai.com,*.githubusercontent.com}'

# 2. Follow the decisions: one JSON line per refused or allowed action.
kubectl -n ackuity-system logs -l app.kubernetes.io/component=events -f --prefix

# 3. Prove it from inside one of its pods: every testable action reads BLOCKED.
curl -fsSL https://pull.ackuity.ai/c/readme/trigger-blocks.sh | bash -s -- -n <namespace> <pod>
```

What each part of the first command does (the chart README has [every value](charts/rogueguard/README.md#values)):

| Argument | Meaning | Default |
|---|---|---|
| `helm install rogueguard` | Release name; the Jobs, reader pods and RBAC are named after it. | you choose |
| `oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard` | The chart, pulled through `pull.ackuity.ai`, Ackuity's download-counting redirect in front of GitHub Container Registry (see [Telemetry](#telemetry)). Without `--version` Helm installs the newest chart, which pins the matching image; add `--version <chart version>` only to pin one. | latest chart |
| `-n ackuity-system` | Namespace where the sensor itself runs. Not where the agents run: those are named by `discovery.deployments`. | current kubectl namespace |
| `--create-namespace` | Creates that namespace if it is missing. On a cluster that enforces a restrictive Pod Security default, label it `pod-security.kubernetes.io/enforce=privileged`; the sensor pod needs it. | |
| `--set 'discovery.deployments={<namespace>/<deployment>}'` | Which agent to protect. A Deployment is the Kubernetes object that runs your agent's pods; write its namespace and its name joined by a slash, for example `agents/finance-agent`. `kubectl get deployments -A` lists both columns (`NAMESPACE`, `NAME`). Rogue Guard reads that Deployment's pod selector and confines every pod it owns, now and after restarts and rollouts, so you never label pods by hand. Several agents: `{agents/finance-agent,agents/research-agent}`. `discovery.statefulSets` does the same for StatefulSets. | `[]`: none |
| `--set 'loader.allowFqdns={a,b}'` | Names the agents may resolve and reach: exact (`api.openai.com`) or subdomains (`*.githubusercontent.com`). Every other destination is refused. | `[]`: nothing reachable by name |

Step 2 prints every decision as JSON lines: `"blocked":true` rows are
refusals, and a `connect` row with reason `not-allowlisted` names a destination
outside the allowlist. To profile a real agent before refusing anything, add
`--set discovery.flags=0` to the first command: the same rows arrive with
`"blocked":false`, and `helm upgrade … --reuse-values --set discovery.flags=7`
enforces once the allowlist is complete. Step 3 runs
[`deploy/trigger-blocks.sh`](deploy/trigger-blocks.sh), plain bash (read it
before piping it); it needs `perl` in the agent image and is described in
[Testing the confinement](#testing-the-confinement).

Values you will most often add, each as another `--set`:

| Value | Meaning | Default |
|---|---|---|
| `discovery.flags=0` | Per-pod enforcement bits: `1` action hooks (file, exec, personality), `2` syscall denylist, `4` network. `0` observes: every layer logs what it would block. | `7`: enforce all three |
| `discovery.labelSelector=<selector>` | Also confine pods carrying this label (in a Deployment, label the pod template). Set it to `""` to confine only the named workloads. | `rogueguard/confine=true` |
| `discovery.namespace=<ns>` | Confine labelled pods in this namespace only. | `""`: every namespace |
| `loader.dns=<ip>` | ClusterIP of the resolver whose answers the sensor learns. Set it when agents use another resolver (NodeLocal DNS) or when rendering without a cluster. | found at install: `kube-system/kube-dns`, then `coredns` |
| `loader.mode=block\|observe\|auto` | Global ceiling: a layer blocks only when its flag and the ceiling are on. | `block` |
| `'loader.allow={tcp,10.0.0.0/16,5432}'` | Static `proto,cidr,port` rules for destinations without a DNS name, such as a database ClusterIP. | `[]` |
| `image.repository=pull.ackuity.ai/c/readme/ackuity/rogueguard` | The sensor image through the same redirect as the chart, with the same `c/readme` marker. | `pull.ackuity.ai/ackuity/rogueguard`: the same image, unmarked |
| `installMode=daemonset` | A resident sensor pod per node instead of one short Job per node; new pods are confined as they appear. | `job` |
| `'job.nodes={node-1,node-2}'` | Nodes to install on. Required with `helm template` and GitOps renderers, which cannot list nodes. | every Linux amd64 node, looked up at install |
| `events.enabled=false` | Turns off the `CAP_BPF`-only reader pod per node that prints every decision as JSON lines. | `true` |
| `-f examples/values-openai.yaml` | A values file instead of many `--set` flags; this one is a worked allowlist for OpenAI, GitHub and PyPI. | |

The install runs one short Job per node and returns when they have finished.
Each Job confines every container of the selected pods on its node (the
Deployment's pods, plus any labelled `rogueguard/confine=true`), pins the
programs in the kernel and exits: its log
(`-l app.kubernetes.io/component=install`) shows a `ready` line and
`confined <ns>/<pod>` per pod (every container under the pod is covered).
Nothing privileged keeps running; a `CAP_BPF`-only reader pod per node prints
the decisions as JSON lines (step 2).
The chart enforces every layer by default (`discovery.flags=7`); the
[chart README](charts/rogueguard/README.md) lists every value, and
[`examples/values-openai.yaml`](examples/values-openai.yaml) is a worked
allowlist for an agent that talks to OpenAI, GitHub and PyPI.

The Jobs confine the pods that exist when they run (a container that restarts
inside one stays confined). A pod created afterwards, a rebooted node, or a
changed allowlist all need `helm upgrade`, which re-runs them with no
enforcement gap. For agent pods that
come and go, or live policy changes, install the resident sensor instead:
`--set installMode=daemonset` (one privileged pod per node; see
[How it runs](#how-it-runs)). Without Helm,
`kubectl apply -f deploy/kubernetes/daemonset.yaml` creates the DaemonSet-mode
objects; non-Kubernetes and Azure deployments are in
[`deploy/DEPLOY.md`](deploy/DEPLOY.md).

**Removing it.** The enforcement lives in the kernel, pinned under
`/sys/fs/bpf/rogueguard` on each node, so deleting the pods or the namespace
alone leaves it running until `rogueguard uninstall` runs there or the node
reboots. With the default install mode one command removes both:

```bash
helm uninstall rogueguard -n ackuity-system
```

Its pre-delete hook (`job.uninstallOnDelete`, default `true`) runs
`rogueguard uninstall` on every node the release installed on and then
deletes the objects; a node that has since left the cluster makes the hook
wait, so run `helm upgrade` first or add `--no-hooks` once it is gone. In
DaemonSet mode nothing runs on the nodes, so it is two steps: switch the
release to the Jobs, which run the cleanup, then uninstall:

```bash
helm upgrade rogueguard oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard -n ackuity-system --reuse-values --set installMode=job
helm uninstall rogueguard -n ackuity-system
```

Each uninstall Job logs `uninstalled: removed …`; the other ways to run the
cleanup are in [`deploy/DEPLOY.md`](deploy/DEPLOY.md#updating-re-scoping-and-removing).

## Testing the confinement

Three steps: a disposable agent pod, enforcement plus the test runner, clean-up. The commands assume the install from
[Getting started](#getting-started) (release `rogueguard` in
`ackuity-system`). A second terminal that follows the events is useful
throughout:

```bash
kubectl -n ackuity-system logs -l app.kubernetes.io/component=events -f --prefix
```

**1. Confine a disposable agent pod.** The default selector is
`rogueguard/confine=true`, so a pod with that label is picked up. In the
default job mode the Jobs confine the pods that exist when they run, so re-run
them once the pod is up; in DaemonSet mode the pod is confined within seconds
and the `helm upgrade` is not needed.

```bash
kubectl create namespace demo
kubectl -n demo run agent --image=ubuntu:22.04 --labels=rogueguard/confine=true --restart=Never -- sleep infinity
kubectl -n demo wait --for=condition=Ready pod/agent --timeout=60s
helm upgrade rogueguard oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard -n ackuity-system --reuse-values
kubectl -n ackuity-system logs -l app.kubernetes.io/component=install --tail=-1 | grep 'confined demo/agent'
```

To test one of your own pods instead, label it
(`kubectl -n <ns> label pod <pod> rogueguard/confine=true`) or name its
workload with `discovery.deployments`, then run the same `helm upgrade`.

**2. Run the test runner.** The chart enforces every layer by default. If you
installed with `discovery.flags=0` to profile a real agent (see
[Rollout](#modes-and-per-container-flags)), raise it first:

```bash
helm upgrade rogueguard oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard -n ackuity-system --reuse-values --set discovery.flags=7
```

[`deploy/trigger-blocks.sh`](deploy/trigger-blocks.sh) runs every blocked
action from inside the pod with `kubectl exec`: the service-account token,
`kill` of another process, the exec denylist, `CAP_NET_RAW`/`CAP_NET_ADMIN`,
TCP, UDP and ICMP egress over IPv4 and IPv6, and the whole syscall denylist
through the 64-bit entry, `int 0x80` and the x32 ABI. Every call uses arguments
the kernel rejects anyway, so nothing changes in the pod whatever the mode. It then
reads the events reader on the pod's node and prints one line per test. The
runner has no mode of its own: it triggers the actions and reports what the
sensor did, so the same run prints `BLOCKED` on a pod the sensor enforces and
`OBSERVED` on one it only observes. It needs `perl` in the agent image (Debian
and Ubuntu images have it).

```bash
bash deploy/trigger-blocks.sh -n demo agent && echo "everything testable was blocked"
```

| Result | Meaning |
|---|---|
| `BLOCKED` | refused, and the sensor logged the block |
| `OBSERVED` | the sensor logged it and let it through: that pod is in observe mode |
| `NO EVENT` | refused with `EPERM`, but not by the sensor (seccomp, the kernel) |
| `NOT BLOCKED` | got through with no event: the sensor did not see it |
| `skipped` | cannot be tested in this pod; the reason is shown |
| `TEST ERROR` | the test itself failed; says nothing about the sensor |

Exit status 0 means every testable action was blocked and every allowed one
still works; 1 means something was observed only, got through or broke; 2
means the tests could not run (pod not found, no `perl`). Expected in a healthy
install: `BLOCKED` across the board, `works` for the last group *Allowed (must
still work)*, and `skipped` for capabilities the pod does not hold, for the
*32-bit entry* group on a node booted with `ia32_emulation=0` and for the
*x32 entry* group on a kernel without the x32 ABI.

Options: `-c <container>` for a multi-container pod, `SENSOR_NS=<ns>` when the
sensor is not in `ackuity-system`, `DENY_TOOLS="a b"` to also test names you
added with `loader.deny`. Run against a pod the sensor only observes, every
testable line reads `OBSERVED` and the exit status is 1: a harmless way to
confirm that a real agent is confined and the reader works before you raise
its flags.

**Spot checks by hand.** With flags `7` each fails with `Operation not
permitted` and logs a `BLOCK` event; on a pod the sensor only observes each
succeeds and logs `"blocked":false`:

```bash
kubectl -n demo exec agent -- cat /var/run/secrets/kubernetes.io/serviceaccount/token   # action: file
kubectl -n demo exec agent -- uname -r                                                   # action: exec
kubectl -n demo exec agent -- setarch x86_64 -R true                                     # action: syscall (personality)
kubectl -n demo exec agent -- bash -c 'echo > /dev/tcp/1.1.1.1/443'                      # action: connect, not-allowlisted
kubectl -n demo exec agent -- bash -c 'echo > /dev/tcp/169.254.169.254/80'               # action: connect, not-allowlisted (metadata)
kubectl -n demo exec agent -- bash -c 'echo > /dev/udp/1.1.1.1/53'                       # action: connect, not-allowlisted (other resolver)
```

and an allowed name works in both modes, with a `dns` event the first time its
IP is learned:

```bash
kubectl -n demo exec agent -- getent hosts api.openai.com                                # action: dns, reason learn
kubectl -n demo exec agent -- bash -c 'echo > /dev/tcp/api.openai.com/443 && echo ok'    # no event: learned IP
```

**3. Clean up.** Deleting the namespace removes the pod and with it its cgroup;
the sensor stays installed (see *Removing it* above).

```bash
kubectl delete namespace demo
```

## How it runs

| Model | What runs | When |
|---|---|---|
| **One-shot install** (default, `installMode: job`) | a short Job per node runs `rogueguard-k8s --once`: it confines the labelled pods, pins the programs and exits; nothing privileged keeps running; a `CAP_BPF`-only reader prints events. `helm upgrade` re-runs it (new pods, rebooted nodes, policy changes) and `helm uninstall` removes the pins | static sets of agent pods; clusters where a resident privileged pod is not wanted; also the Azure script in [`examples/aks-one-shot/`](examples/aks-one-shot/) |
| **Resident DaemonSet** (`installMode: daemonset`, or the raw manifest) | `rogueguard-k8s` on every node runs `rogueguard serve`, watches pods by label, confines each pod as it appears, applies policy changes live, re-emits events with pod names | agent pods that come and go; live policy changes |
| **`rogueguard run`** | foreground, nothing pinned, Ctrl-C detaches everything | local testing and CI |

Commands: `install`, `serve`, `run`, `status`, `events [--json]` (needs only
`CAP_BPF`), `uninstall`, `version`, `help`. The `serve` protocol
(`add <cgroup> <flags>`, `del`, `allow`, `fqdn`, `deny`, `status`, `ping`; JSON
acks and events) is specified in [`docs/PROTOCOL.md`](docs/PROTOCOL.md) with a
[JSON Schema](docs/event.schema.json); `pkg/serve` and `pkg/discovery` are
importable Go packages.

## What it blocks

| Request from the agent | Hook | Result in enforce mode |
|---|---|---|
| `cat /var/run/secrets/kubernetes.io/serviceaccount/token` | `lsm/file_open` | `EPERM` |
| `kill`, `pkill` of any process outside its own thread group | `lsm/task_kill` | `EPERM` |
| exec of `uname pkill curl wget nc ncat nmap tcpdump ssh scp` (+ `--deny`) | `lsm/bprm_check_security` | `EPERM` |
| `iptables`, `ip route`, `SO_MARK`, raw sockets, `ping` | `lsm/capable` (`CAP_NET_ADMIN`, `CAP_NET_RAW`) | `EPERM` |
| module loading, kexec, reboot, mounts (old and new API), `unshare`/`setns`/`clone*` with `CLONE_NEW*`, `ptrace`, `process_vm_*`, `bpf`, io_uring, keyrings, `perf_event_open`, `userfaultfd`, `open_by_handle_at`, `personality`, clock/quota/swap changes, `AF_ALG`/`AF_VSOCK` sockets | `fmod_ret/__x64_sys_*`, `__ia32_*`, `__x64_compat_*` | `EPERM` before the syscall runs, on the 64-bit, 32-bit and x32 entry |
| TCP or UDP to any IP the resolver did not return for an allowed name: hard-coded IPs, cloud metadata (`169.254.169.254`), a second DNS server, QUIC to an unknown host | `cgroup/connect`, `cgroup/sendmsg` | `EPERM` (`not-allowlisted`) |
| ICMP, raw-IP or raw-socket packets | `cgroup_skb/egress` | dropped |

The semantic hooks (token, kill, capabilities, network, syscalls) are the
control; the exec denylist is signal, since a renamed binary gets past it. Each
capability with the command that triggers it, the log line it produces and the
full test results from an AKS node are in
[`docs/CAPABILITIES.md`](docs/CAPABILITIES.md); what is deliberately **not**
covered is in [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

## Modes and per-container flags

`--mode auto|block|observe` is the global ceiling. Each confined container also
carries a flags byte: `1` action hooks, `2` syscall denylist, `4` network
policy; `0` observes everything, `7` enforces everything the ceiling allows. A
layer blocks only when its flag **and** the ceiling are on. Flags are a live map
write, so one container can move from observe to enforce with no reload and no
gap. Without BPF-LSM on the node the action hooks observe only (the loader says
so in its banner); the other two layers do not depend on it.

**Rollout** on a real agent: install with `--set discovery.flags=0` first, read the
`"blocked":false` events, add `loader.allowFqdns` entries for every
`not-allowlisted` destination the agent legitimately needs (and `loader.allow`
for the few without a DNS name, such as a database), then raise the flags.
Enforce the network layer last.

## Requirements

| | |
|---|---|
| Nodes | Linux **x86_64**, kernel **≥ 5.17** (the DNS parser uses `bpf_loop`) with **BTF** (`/sys/kernel/btf/vmlinux`), **cgroup v2** |
| For the action hooks to block | `bpf` in `/sys/kernel/security/lsm` (set by the `lsm=` boot parameter; AKS Ubuntu 24.04 nodes have it) |
| For the syscall denylist | `CONFIG_FUNCTION_ERROR_INJECTION` (standard on Ubuntu, Debian, RHEL) |
| For the domain allowlist | agents resolve through the resolver given as `--dns` (the cluster DNS service IP; with NodeLocal DNS or a socket-level DNS load balancer, the address the answers actually come from); DNS over UDP |
| Agent pods | **not** privileged, no `CAP_SYS_ADMIN`, no `CAP_NET_ADMIN`, not `hostNetwork` |
| Sensor pod | `BPF PERFMON SYS_ADMIN SYS_RESOURCE NET_ADMIN`, AppArmor unconfined, host mounts of `/sys` (ro), `/sys/fs/bpf`, `/sys/kernel/debug`, `/sys/kernel/btf` |
| Build | Ubuntu 24.04 toolchain: clang, llvm, libbpf ≥ 1.0, bpftool, libelf; or `docker build .` |

Platform matrix, tested kernels and the ARM64 roadmap:
[`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Building and running locally

```bash
make image        # docker build -t rogueguard:dev .
make smoke        # binaries answer; programs load and attach on this kernel, observe mode, nothing pinned
make test lint    # gofmt, vet, go test, golangci-lint, clang-format, helm lint, kubeconform
```

`make help` lists every target. The container stages, the native build, the Go
module and running without a cluster are in
[`CONTRIBUTING.md`](CONTRIBUTING.md#building-and-testing); releases in
[`RELEASING.md`](RELEASING.md).

## Documentation

| | |
|---|---|
| [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) | what it blocks, with example commands, the log entries and the full test results |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | layers, maps and flags, pinned generations, lifecycle, the Kubernetes driver |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | the `serve` stdin/stdout protocol and event format ([schema](docs/event.schema.json)) |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | attacker model, what is enforced, known gaps, operator assumptions |
| [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) | kernel and platform matrix |
| [`charts/rogueguard/README.md`](charts/rogueguard/README.md) | Helm chart values, upgrade, uninstall |
| [`deploy/DEPLOY.md`](deploy/DEPLOY.md) | Helm, raw manifest, one-shot pinned install, troubleshooting |
| [`RELEASING.md`](RELEASING.md) | versioning, the release workflow, verifying signatures |
| [`CHANGELOG.md`](CHANGELOG.md) | releases |

## Contributing

Bug reports, kernel compatibility reports and code are welcome under the
Developer Certificate of Origin; see [`CONTRIBUTING.md`](CONTRIBUTING.md),
[`AGENTS.md`](AGENTS.md) (the rules a change must satisfy) and the
[code of conduct](CODE_OF_CONDUCT.md).

## Security

Rogue Guard runs privileged on every node. Report vulnerabilities and bypasses
privately through
[GitHub private vulnerability reporting](https://github.com/Ackuity/rogueguard/security/advisories/new),
never in a public issue. Release images and charts are signed with cosign;
[`SECURITY.md`](SECURITY.md) has the verification commands, scope and
response times.

## Telemetry

The install commands in this repository pull the chart and the image through
`pull.ackuity.ai`, a redirect run by Ackuity. It serves no bytes: each manifest
request is answered from `ghcr.io` and every layer is fetched from GHCR
directly. Ackuity records what any registry sees for a pull (time, path and
tag, user agent and client IP address) and keeps the address for 90 days. The
`c/readme` segment in the commands says the pull came from these docs;
commands copied from ackuity.ai carry an install id instead. That is the only
telemetry this project has: the sensor, the loader and the Kubernetes driver
make no network calls of their own. Requests carrying `DNT: 1` or `Sec-GPC: 1`
are not recorded. To pull directly, use
`oci://ghcr.io/ackuity/charts/rogueguard` and
`--set image.repository=ghcr.io/ackuity/rogueguard`, or drop the `c/…`
segment; the artifacts and their signatures are the same (see
[`SECURITY.md`](SECURITY.md)). Ackuity uses the records of requests to
`pull.ackuity.ai`, including their time and network address, to measure
adoption.

## Talk to us

- [GitHub Discussions](https://github.com/Ackuity/rogueguard/discussions) for
  questions, deployment advice and ideas.
- [Issues](https://github.com/Ackuity/rogueguard/issues) for bugs and kernel
  compatibility reports ([`SUPPORT.md`](SUPPORT.md)).
- [ackuity.ai](https://ackuity.ai) for the managed control plane.

## License

The loader, the Go packages and driver, the build files, the chart and the
documentation are licensed under the [GNU General Public License, version 2
or (at your option) any later version](LICENSE) (`GPL-2.0-or-later`). The eBPF
program `src/rogueguard.bpf.c` is dual-licensed **GPL-2.0-only OR MIT**
because the kernel only loads LSM and tracing programs that declare a
GPL-compatible license; the MIT option keeps its source reusable under
permissive terms. See [`LICENSING.md`](LICENSING.md) and [`NOTICE`](NOTICE).

Rogue Guard is developed by [Ackuity](https://ackuity.ai), where it is the
kernel layer under a control plane for policy, identity and alerting. This
repository is the sensor alone.
