# Deploying Rogue Guard

Two deployment models share the same programs and the same pins:

| Model | What runs | When to use |
|---|---|---|
| **One-shot install** (default; Helm `installMode: job`, or the AKS script) | a short Job per node runs `rogueguard-k8s --once`: it confines the node's labelled pods, pins the programs and exits; nothing privileged keeps running. A `CAP_BPF`-only reader pod prints the decisions. The Jobs confine the pods that exist when they run (a container that restarts inside one stays confined): new pods, rebooted nodes and policy changes are picked up by the next run (`helm upgrade`) | static sets of agent pods; clusters where a resident privileged pod is not wanted |
| **Resident DaemonSet** (Helm `installMode: daemonset`, or the raw manifest) | `rogueguard-k8s` on every node runs `rogueguard serve`, watches the node's agent pods by label and confines each pod as it appears; policy changes apply live; events carry pod names | agent pods that come and go; live policy changes |

In both, the pins hold the enforcement: deleting the Kubernetes objects does
**not** remove it; `rogueguard uninstall` on the node does (in job mode the
chart runs it for you on `helm uninstall`).

## Helm chart (recommended)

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

To profile a real agent before refusing anything, add `--set discovery.flags=0`
to the first command (every layer logs what it would block, nothing is refused)
and enforce later with `helm upgrade … --reuse-values --set discovery.flags=7`.
Step 3 is [`deploy/trigger-blocks.sh`](trigger-blocks.sh), plain bash; read it
before piping it.

The chart finds the cluster DNS Service (`kube-system/kube-dns`, then
`coredns`) at install and upgrade time and passes its ClusterIP as `--dns`;
`loader.dns` overrides it for renderers without a cluster or agents on another
resolver.

By default this runs one Job per node and returns when they have finished;
`kubectl -n ackuity-system logs -l app.kubernetes.io/component=install --prefix`
shows what each node confined, and the reader pods
(`-l app.kubernetes.io/component=events`) stream the decisions from then on.
The chart lists the nodes through the API at install and upgrade time;
`helm template` and GitOps renderers cannot, so name them with
`--set 'job.nodes={node-1,node-2}'` there. Add `--set installMode=daemonset`
for the resident sensor.

The chart ([`charts/rogueguard`](../charts/rogueguard/README.md)) exposes
every argument as a value: `discovery.*` are the `rogueguard-k8s` flags,
`loader.*` the `rogueguard serve` options, shared by both modes. The defaults
enforce every layer (`discovery.flags=7`; `0` observes);
[`examples/values-openai.yaml`](../examples/values-openai.yaml) is a worked
allowlist for an agent that talks to OpenAI, GitHub and PyPI.

**Lifecycle in job mode.** `helm upgrade` re-runs the Jobs: that is how a pod
created after the install, a rebooted or new node, a new image or a changed
allowlist get covered. Each run installs a new generation attach-first and
carries the learned IPs over, so a re-run never leaves a gap. A container that
restarts or rolls out inside a confined pod needs no re-run: the pod's cgroup
is registered with everything under it and the kernel copies the entry to new
cgroups under it. Until a re-run, a **new pod** is not confined. `helm
uninstall` runs `rogueguard uninstall` on every node first
(`job.uninstallOnDelete`), which removes the enforcement.

**Lifecycle in daemonset mode.** A recreated pod is confined within the
kubelet's status latency (a restarted container immediately, as above); a rebooted node reinstalls when its
pod starts; `helm upgrade` rolls the DaemonSet with no enforcement gap;
`helm uninstall` removes the pod but not the pins (see *Updating, re-scoping
and removing* below).

## Raw manifest (DaemonSet mode)

`deploy/kubernetes/daemonset.yaml` creates the namespace `ackuity-system`
(Pod Security `privileged`), a service account with a ClusterRole that may
`get`/`list`/`watch` pods and `get` nodes, and a DaemonSet with one sensor pod
per Linux amd64 node.

Edit the `args` before applying:

| Arg | Chart value | Default in the manifest | Meaning |
|---|---|---|---|
| `--label-selector` | `discovery.labelSelector` | `rogueguard/confine=true` | which pods to confine |
| `--namespace` | `discovery.namespace` | all namespaces | confine only labelled pods in this namespace |
| `--deployments`, `--statefulsets` | `discovery.deployments`, `discovery.statefulSets` | none | comma-separated `<namespace>/<name>`; their pods are confined too, matched by the workload's own pod selector so a replaced pod stays covered. The ClusterRole grants `get` on them. An empty `--label-selector` then confines only these |
| `--skip-containers` | `discovery.skipContainers` | none | containers of those pods that are left out of the confinement, for example a helper container that needs its own egress; registered once the container runs, so it is confined like the rest for the seconds in between (in job mode: a helper that restarts after the Jobs ran stays confined until the next run) |
| `--require-container` | `discovery.requireContainer` | none | when set, pods without a container of this name are skipped and logged |
| `--flags` | `discovery.flags` | `7` (enforce all) | per-container enforcement bits: 1 actions, 2 syscalls, 4 network; `0` observes |
| after `--` | `loader.*` | `--mode block` | `rogueguard serve` load options; uncomment `--dns <cluster DNS IP>` (`kubectl -n kube-system get svc kube-dns`) so answers from the cluster resolver are learned, add one `--allow-fqdn <name>` per domain the agents may reach (`*.suffix` for subdomains), and `--allow proto,cidr,port` for destinations without a DNS name |

```bash
kubectl apply -f deploy/kubernetes/daemonset.yaml
kubectl -n ackuity-system get pods -l app=rogueguard -o wide
kubectl -n ackuity-system logs -l app=rogueguard -f --prefix     # ready line, confined …, JSON events
```

Expect, per node, a `{"type":"ready",…,"bpfLsm":true,…}` line, then `confined
<ns>/<pod>/<container> cgid=… flags=…` for every target, then events. Pods
without the `--require-container`, when one is set, are logged as skipped.

**Privileges** (see the manifest): `appArmorProfile: Unconfined` (the default
containerd profile hides `/sys/kernel/security`, which would make the loader
report `BPF-LSM: NOT active`); capabilities `BPF`, `PERFMON`, `SYS_ADMIN`,
`SYS_RESOURCE`, `NET_ADMIN` (the kernel requires `NET_ADMIN` to attach
`cgroup_skb` programs); host mounts of `/sys` (read-only), `/sys/fs/bpf`
(where the pins go; must be the host's BPF filesystem), `/sys/kernel/debug`
(error-injection list) and `/sys/kernel/btf`. `hostPID` is not needed.

**Lifecycle**: a restarted container is confined from its first process (the
pod cgroup is registered as a tree); a recreated pod within the kubelet's
status latency. A node reboot clears `/sys/fs/bpf`; the pod reinstalls
when it starts. Upgrading the image rolls the DaemonSet; each new pod installs a
new generation attach-first, so there is no enforcement gap. Deleting the
DaemonSet stops updates but **not** enforcement.

**Removing enforcement**: run `rogueguard uninstall` on every node, for example
with a one-off DaemonSet:

```bash
kubectl -n ackuity-system delete ds rogueguard
kubectl -n ackuity-system apply -f - <<'YAML'
apiVersion: apps/v1
kind: DaemonSet
metadata: { name: rogueguard-uninstall, namespace: ackuity-system }
spec:
  selector: { matchLabels: { app: rogueguard-uninstall } }
  template:
    metadata: { labels: { app: rogueguard-uninstall } }
    spec:
      tolerations: [{ operator: Exists }]
      nodeSelector: { kubernetes.io/os: linux, kubernetes.io/arch: amd64 }
      containers:
        - name: uninstall
          image: pull.ackuity.ai/ackuity/rogueguard:0.1.0
          command: ["sh", "-c", "rogueguard uninstall; sleep infinity"]
          securityContext: { capabilities: { add: ["BPF", "SYS_ADMIN"] } }
          volumeMounts: [{ name: bpffs, mountPath: /sys/fs/bpf }]
      volumes: [{ name: bpffs, hostPath: { path: /sys/fs/bpf, type: Directory } }]
YAML
kubectl -n ackuity-system logs -l app=rogueguard-uninstall --prefix   # "uninstalled: removed …" per node
kubectl -n ackuity-system delete ds rogueguard-uninstall
```

## Azure authentication for the AKS example (do this yourself, never paste a password)

```bash
az login                      # your account, with MFA
az login --tenant <tenantId>  # if the subscription lives in a specific tenant
# or for CI:
az login --service-principal -u <appId> -p <secret|cert> --tenant <tenantId>
```

Use a service principal or managed identity for automation, scoped with least
privilege (Contributor on the target resource group is enough to create the
cluster). Do not use a human "super.user" account for provisioning, and do not
put secrets in scripts or chat.

If `az` fails with `InvalidAuthenticationTokenTenant` ("The access token is from
the wrong issuer"), the subscription has moved to another tenant: log in again
with `az login --tenant <tenant from the error>`.

## Azure example: build the image and install with the AKS script (`examples/aks-one-shot/deploy-aks.sh`)

This is an Azure (AKS + ACR) script for the same one-shot model the chart
installs by default, with Azure extras: it can create a cluster, build the
image in ACR, pick the agent pods from menus and run the loader Jobs itself.
Use the chart when you already have an image. Run from the repo root
(`rogueguard/`).

**How it deploys.** There is no resident sensor pod. For each node that runs
agent pods, the script runs a short **loader Job**. The Job loads the eBPF
programs, pins them in that node's `/sys/fs/bpf/rogueguard` and exits;
enforcement stays in the kernel. The node gets the label
`ackuity.io/rogueguard=installed`. Optionally, a low-privilege **events
reader** (`CAP_BPF` only) runs on the labelled nodes and prints every decision.

| `ACTION` | Effect |
|---|---|
| `install` (default) | Install, upgrade (new image) or re-scope (agents recreated, policy changed); no enforcement gap. |
| `status` | Show what is installed on each node. |
| `uninstall` | Remove the pins (detaching everything) and the events reader. |

For install the script only needs to know which pods are the agents
(`AGENT_SELECTOR`, a label selector).

**Interactive (easiest)** — run it with no settings in a terminal:

```bash
bash examples/aks-one-shot/deploy-aks.sh          # or ./examples/aks-one-shot/deploy-aks.sh
```

It looks up what it can and asks the rest as numbered menus (Enter accepts the
[default]):

1. **What to do** — install or update, status, or uninstall.
2. **Where** — the current kubectl context, an AKS cluster or context from a
   list, or (install only) a new AKS cluster.
3. **Sensor image** — images of this version already built in your registries,
   or build a new one (you pick the registry and tag).
4. **Agent pods** (install) — namespaces with workloads, their running pods and
   containers, and the labels they share; pick a label (best: re-runs find
   recreated pods) or specific pods.
5. **Mode** (install) — observe (recommended first) or block.
6. **Allowed domains** (install) — the exact names and `*.suffix` wildcards
   the agents may reach.
7. **Events reader** (install) — run it or not.

Found automatically: the cluster DNS IP, Linux x86_64 nodes and an image pull
secret already in `ackuity-system`. It then prints the equivalent one-line
command and deploys only after you confirm. Lookups use a temporary kubeconfig,
so answering questions doesn't change your kubectl context. Combine with
`DRY_RUN=1` to preview without deploying. Any setting given as an environment
variable is not asked; `INTERACTIVE=0` never asks (for CI).

**Existing cluster** — builds the image and deploys the sensor; never creates or
changes Azure infrastructure:

```bash
# AKS: fetch credentials for the named cluster, build in an existing registry
EXISTING=1 RG=<rg> AKS=<cluster> ACR=<registry> \
  AGENT_SELECTOR=app=<agent> bash examples/aks-one-shot/deploy-aks.sh

# any cluster in the current kubectl context, with a prebuilt image
EXISTING=1 IMAGE=<registry>/rogueguard:pin-0.4 \
  AGENT_SELECTOR=app=<agent> bash examples/aks-one-shot/deploy-aks.sh
```

**Status and uninstall** — need an existing cluster and any built image of
this version:

```bash
ACTION=status    EXISTING=1 IMAGE=<registry>/rogueguard:pin-0.4 bash examples/aks-one-shot/deploy-aks.sh
ACTION=uninstall EXISTING=1 IMAGE=<registry>/rogueguard:pin-0.4 bash examples/aks-one-shot/deploy-aks.sh
```

They act on the nodes labelled `ackuity.io/rogueguard=installed`. If no node is
labelled, they act on every Linux amd64 node; `TARGET_NODES="<node> …"` chooses
the nodes explicitly.

**New cluster** — creates the resource group, registry and AKS cluster if they
don't exist (reusing any that do), builds the image and deploys the sensor:

```bash
AGENT_SELECTOR=app=<agent> bash examples/aks-one-shot/deploy-aks.sh
```

A brand-new cluster has no agent pods yet, so the script stops with "no agent
containers found" after creating it. Deploy your agents, then re-run the same
command; it reuses everything and deploys only the sensor.

**Preview without changing anything** — prints the rendered manifest:

```bash
DRY_RUN=1 EXISTING=1 AGENT_SELECTOR=app=<agent> bash examples/aks-one-shot/deploy-aks.sh > rogueguard.yaml
```

### What the script does

1. **Infrastructure** (new-cluster mode only): creates what's missing — resource
   group, registry, cluster — and reuses what exists. With `ACR` unset it reuses
   an `ackuityacr*` registry in the group before creating a new one.
2. **Image**: `az acr build` of the repository `Dockerfile` as `rogueguard:<IMG_TAG>`,
   unless `IMAGE` is given.
3. **Cluster access**: `az aks get-credentials` in new-cluster mode, or in
   existing mode when `AKS` is set; otherwise the current kubectl context (or
   `KUBE_CONTEXT`, used via `--context` without switching your context).
4. **Node check**: lists the Linux x86_64 nodes with kernel and OS, and stops if
   there are none.
5. **Agent discovery**: finds running pods matching `AGENT_SELECTOR` and computes
   each container's cgroup path from its UID, QoS class and container ID (see
   [Agent scoping](#agent-scoping)).
6. **DNS and allowlist**: passes the cluster DNS service IP as `--dns`,
   `ALLOW_FQDNS` as `--allow-fqdn` entries, `FQDN_MIN_TTL` and
   `ALLOW_RULES` / `ALLOW_IPS` as `--allow`.
7. **Loader Jobs**: applies the namespace and service account (with the pull
   secret, if any), then one Job per target node, pinned to that node with
   `nodeName`. Each install Job gets only the cgroups of the agents on its
   node.
8. **Results**: waits for each Job, prints its log, and labels (install) or
   unlabels (uninstall) the node. It exits non-zero if any node failed.
9. **Events reader**: on install, applies or restarts the `rogueguard-events`
   DaemonSet on the labelled nodes; on uninstall, deletes it.

It warns if a resident `rogueguard` DaemonSet from the earlier design is still
running, because both would enforce at once.

### Settings

| Variable | Default | Notes |
|---|---|---|---|
| `AGENT_SELECTOR` | — | Label selector of the agent pods, e.g. `app=agent`. Required (or `AGENT_PODS` / `AGENT_CGROUPS`) unless you answer the interactive questions. |
| `AGENT_NAMESPACE` | all namespaces | Limit discovery to one namespace (chart: `discovery.namespace`). |
| `AGENT_PODS` | — | Specific pod names in `AGENT_NAMESPACE`, space-separated (instead of `AGENT_SELECTOR`). |
| `AGENT_CGROUPS` | — | Extra cgroups as `<node>=<path>`, space-separated, e.g. for non-containerd runtimes. |
| `ACTION` | `install` | `install`, `status` or `uninstall`. |
| `EVENTS` | `1` | `1` runs the low-privilege events reader; `0` enforces only. |
| `TARGET_NODES` | labelled nodes | Status/uninstall: nodes to act on, space-separated. |
| `SENSOR_MODE` | `observe` | `observe`, `block` or `auto`. Start with `observe`. |
| `AGENT_CONTAINER` | — | Only protect containers with this name. |
| `SKIP_CONTAINERS` | none | Container names never protected, space-separated (a helper container that needs its own egress). |
| `ALLOW_RULES` | — | Static allowlist, space-separated `proto,cidr,port` entries, e.g. `"tcp,10.0.0.0/16,5432 udp,10.0.0.10,53"` (port `0` = any). |
| `ALLOW_IPS` | — | Shorthand: IPv4 addresses allowed on any port. |
| `ALLOW_DNS` | `1` | `0` to not pass the cluster DNS IP as `--dns` (then no name is learned). |
| `ALLOW_FQDNS` | — | Allowed names, space-separated: exact (`api.openai.com`) or subdomain wildcard (`'*.githubusercontent.com'`, which does not match the bare domain). |
| `FQDN_MIN_TTL` | `60` | Shortest time in seconds a learned IP stays allowed, whatever the record's TTL. |
| `DENY_TOOLS` | — | Extra tool names for the exec denylist. |
| `NO_DEFAULT_DENYLIST` | `0` | `1` drops the built-in exec denylist (`curl`, `wget`, …). |
| `EXISTING` | `0` | `1` = existing cluster; never creates infrastructure. |
| `RG` / `AKS` | `ackuity-rg-1` / `ackuity-aks` | In existing mode, credentials are fetched only if `AKS` is set. |
| `ACR` | see above | Existing mode: must already exist, unless `IMAGE` is set. |
| `IMAGE` | — | Prebuilt image reference; skips the build. |
| `IMG_TAG` | `pin-0.4` | Use a new tag for every code change (nodes don't re-pull a cached tag). |
| `ATTACH_ACR` | `0` | Existing AKS: `1` grants the cluster pull access to `ACR` (needs Owner or User Access Administrator on the registry). |
| `PULL_SECRET` | — | Image pull secret in `ackuity-system` to attach to the sensor's service account. |
| `KUBE_CONTEXT` | current | kubectl context to target. |
| `LOC` / `NODES` / `VMSIZE` | `eastus2` / `2` / `Standard_D4s_v6` | New cluster only. `VMSIZE` must be a family you have vCPU quota for. |
| `DRY_RUN` | `0` | `1` prints the rendered manifests (base, one Job per node, events reader) and changes nothing. |
| `INTERACTIVE` | `auto` | `auto` asks in a terminal when the target, agents or image aren't given; `1` always asks; `0` never asks. |

`examples/aks-one-shot/rogueguard-base.yaml`, `rogueguard-job.yaml` and
`rogueguard-events.yaml` are templates; apply them only through the script (or
its `DRY_RUN=1` output).

## Modes: what blocks and what needs BPF-LSM

The sensor has three layers, all controlled by `--mode` and, under `serve`, per pod by the flags byte (see the README):

- **Action hooks** (token read, kill, tool exec, capability use). Two program sets over
  one detection core:
  - **`lsm/*`** — enforce-capable (returns `EPERM` to **block**). Requires
    BPF-LSM: `bpf` in the kernel's active LSM list.
  - **`fentry/security_*`** — observe-only (logs would-block events, cannot
    deny). Attaches **without** BPF-LSM.
- **Network policy** (cgroup hooks) — allows the resolver, `--allow` entries
  and IPs the resolver returned for an allowed name; denies everything else at
  `connect()`. Does **not** need BPF-LSM (the DNS parser needs kernel 5.17).
- **Syscall denylist** (`fmod_ret` on the 64-bit, 32-bit and x32 syscall
  entries) — blocks dangerous syscalls
  (mount, setns, ptrace, bpf, io_uring, keyctl, module loading …). Does **not**
  need BPF-LSM. See the README for the full list.

| `--mode` | Action hooks | Syscall denylist | Network policy |
|---|---|---|---|
| `auto` | block if BPF-LSM is active, else observe | block | block |
| `block` | block if BPF-LSM is active, else observe (logged note) | block | block |
| `observe` | log only | log only | log only |

The startup banner prints what it chose.

### BPF-LSM on managed AKS

`bpf` in the LSM list is set by the `lsm=` **kernel boot parameter**, not a
sysctl, and on managed AKS you do not control GRUB. AKS Ubuntu 24.04 nodes
(kernel 6.8) already include it. Confirm per node:

```bash
kubectl get nodes
kubectl debug node/<node-name> -it --image=busybox -- cat /host/sys/kernel/security/lsm
# expected: lockdown,capability,landlock,yama,apparmor,bpf
```

Each run leaves a completed `node-debugger-*` pod in the current namespace;
delete it with `kubectl delete pod <name>`.

If `bpf` is absent, the action hooks run observe-only (the syscall denylist still
blocks); to get action-hook enforcement you need a node image / AKS node
configuration with `lsm=...,bpf`, or a self-managed node pool.

## Turn off 32-bit syscalls on the nodes (optional, stronger)

The sensor hooks the 32-bit syscall entry (`int 0x80`), but removing that entry
is stronger. Kernels 6.7 and later accept the boot parameter
`ia32_emulation=0`. **32-bit programs stop working on the node**, so check that
no workload needs them.

Each install log says what the node does now: `32-bit syscalls: enabled on
this node; covered by the __ia32_* hooks …` or `32-bit syscalls: disabled on
this node`.

AKS has no setting for kernel boot parameters, so this edits the node directly.
Try it on one node first. For each node:

```bash
NODE=<node-name>
kubectl debug node/$NODE -it --image=ubuntu:24.04 --profile=sysadmin -- chroot /host bash -c '
  echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX ia32_emulation=0\"" > /etc/default/grub.d/99-ia32.cfg
  update-grub && grep -c ia32_emulation=0 /boot/grub/grub.cfg'      # must print 1 or more

kubectl drain $NODE --ignore-daemonsets --delete-emptydir-data
kubectl debug node/$NODE -it --image=ubuntu:24.04 --profile=sysadmin -- chroot /host systemctl reboot
kubectl wait --for=condition=Ready node/$NODE --timeout=10m         # once it has gone NotReady
kubectl debug node/$NODE -it --image=busybox -- cat /host/proc/cmdline   # contains ia32_emulation=0
kubectl uncordon $NODE
```

Then **re-run the sensor install**: the reboot cleared its pins, and the drained
agents have new cgroups. `deploy/trigger-blocks.sh` then reports the *32-bit
entry* group as `skipped`.

## Privileges

**Loader** (the chart's install Jobs and the script's Jobs run for a few seconds per node, then exit; the DaemonSet-mode sensor pod keeps the same privileges while it runs):

- **`appArmorProfile: { type: Unconfined }`** on the loader container. The
  default containerd AppArmor profile denies `/sys/kernel/security/**`, which
  hides the LSM list; the loader then reports `BPF-LSM: NOT active` and never
  blocks.
- **Capabilities** `BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_RESOURCE`, `NET_ADMIN`.
  The kernel requires `NET_ADMIN` to attach the packet (`cgroup_skb`) programs;
  without it the install fails with `attach … Operation not permitted`.
- **Host mounts** `/sys` (read-only), `/sys/fs/bpf` (where the pins go; it must
  be the host's BPF filesystem), `/sys/kernel/debug` (the error-injection list
  used to pick syscall hooks) and `/sys/kernel/btf`.
- The chart's install Jobs and the DaemonSet mount the service-account token
  (they list the node's pods); the script's Jobs do not.

**Events reader** (job mode; long-running, optional):

- Only `CAP_BPF`: all other capabilities dropped, no privilege escalation,
  read-only root filesystem, no service-account token.
- One host mount: `/sys/fs/bpf/rogueguard/events`, read-only. It cannot open
  the policy maps, which live outside that directory, and enforcement does not
  depend on it.

## Agent scoping

The script groups the agent containers by node and runs one install Job on
each node that has agents, passing only that node's cgroup paths. Nodes without
agents get nothing installed.

Every container of a matching pod is protected except those named in
`SKIP_CONTAINERS` (none by default), or only `AGENT_CONTAINER` if set.

The script derives each container's cgroup path (containerd with the systemd
cgroup driver, as on AKS):

```
/sys/fs/cgroup/kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid_with_underscores>.slice/cri-containerd-<container-id>.scope
```

`Guaranteed` pods sit directly under `kubepods.slice`
(`kubepods-pod<uid>.slice`). Other runtimes or the cgroupfs driver use different
paths: find them from the container's main process
(`cat /proc/<pid>/cgroup` on the node) and pass them in `AGENT_CGROUPS`.

Limits:

These limits apply to the one-shot model (the chart's default job mode and
the script); `installMode: daemonset` removes the first three.

- **Pods are fixed at install time.** A recreated agent pod gets a new pod
  cgroup and is **not protected** until you re-run (`helm upgrade`, or the
  script); a container that restarts inside an existing pod stays protected.
  Don't delete agent pods during testing.
- **Pins don't survive a reboot.** After a node reboots or is reimaged, re-run;
  an agent scheduled onto a new node is covered only after the next run.
- At most **64** agent containers per Job (`--cgroup` arguments).
- **One policy for all agents**: mode, allowlist and denylist are shared. With
  `serve`, each cgroup carries its own flags byte (see the README's Modes).
- Agent pods must not run privileged or with `CAP_SYS_ADMIN`, or the syscall
  denylist exempts them.

## Updating, re-scoping and removing

**With the chart.** In job mode, `helm upgrade … --reuse-values` (with any
changed `--set`) re-runs the Jobs; in daemonset mode it rolls the pods. Both
install a new generation attach-first, so enforcement never lapses. In job
mode `helm uninstall` runs `rogueguard uninstall` on every node and then
removes the objects; in daemonset mode it removes the objects only, so run
`rogueguard uninstall` on each node first: switch the release to job mode
(`helm upgrade … --set installMode=job`) and then `helm uninstall`, whose
pre-delete Jobs run it on every node, or run a one-off DaemonSet with that
command.

**With the script.** Re-run the install with a new `IMG_TAG` (code changes) or the same settings
(agents recreated, node rebooted, mode or allowlist changed):

```bash
EXISTING=1 RG=<rg> AKS=<cluster> ACR=<registry> IMG_TAG=pin-0.4-next \
  AGENT_SELECTOR=app=<agent> SENSOR_MODE=block bash examples/aks-one-shot/deploy-aks.sh
```

To change only the mode or scope without rebuilding, pass the current image as
`IMAGE=<registry>/rogueguard:<tag>`. Each install attaches a new generation
before removing the old one, so enforcement never lapses. If a node's Job
fails, that node keeps its previous generation and the script exits non-zero.

To remove rogueguard:

```bash
ACTION=uninstall EXISTING=1 IMAGE=<registry>/rogueguard:pin-0.4 bash examples/aks-one-shot/deploy-aks.sh
kubectl delete namespace ackuity-system        # optional: also remove the namespace
```

Deleting the namespace alone does **not** remove enforcement: the pins stay in
each node's kernel until `uninstall` runs or the node reboots.

## Test against a demo workload

```bash
kubectl create ns demo
kubectl -n demo run agent --image=ubuntu:22.04 --restart=Never -- sleep infinity
```

Deploy the sensor scoped to it (`kubectl run` labels the pod `run=agent`):

```bash
# with the chart (image from the registry):
helm install rogueguard oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard -n ackuity-system --create-namespace \
  --set discovery.labelSelector=run=agent \
  --set 'loader.allowFqdns={api.github.com}'
# or with the AKS script (builds the image too):
EXISTING=1 RG=<rg> AKS=<cluster> ACR=<registry> \
  AGENT_NAMESPACE=demo AGENT_SELECTOR=run=agent SENSOR_MODE=block \
  ALLOW_FQDNS=api.github.com bash examples/aks-one-shot/deploy-aks.sh
```

then in one terminal watch events (chart: `-l app.kubernetes.io/component=events`;
script: `-l app=rogueguard-events`):

```bash
kubectl -n ackuity-system logs -l app.kubernetes.io/component=events -f --prefix
```

and in another exercise the blocked actions:

```bash
kubectl -n demo exec agent -- cat /var/run/secrets/kubernetes.io/serviceaccount/token  # FILE/sa-token
kubectl -n demo exec agent -- uname -r                                                 # EXEC/denylist
kubectl -n demo exec agent -- getent hosts api.github.com                              # DNS/learn (allowed name)
kubectl -n demo exec agent -- bash -c 'echo > /dev/tcp/api.github.com/443 && echo ok'   # allowed: learned IP
kubectl -n demo exec agent -- bash -c 'echo > /dev/tcp/169.254.169.254/80'             # NET/connect not-allowlisted (metadata)
kubectl -n demo exec agent -- bash -c 'echo > /dev/tcp/1.1.1.1/443'                     # NET/connect not-allowlisted
kubectl -n demo exec agent -- pkill -f something                                       # KILL
kubectl -n demo exec agent -- setarch x86_64 -R true                                   # SYSCALL/deny personality
kubectl -n demo exec agent -- mount -t tmpfs none /mnt                                 # SYSCALL/deny mount
```

In block mode each fails with `Operation not permitted` and logs a `BLOCK` line.

Or let [`trigger-blocks.sh`](trigger-blocks.sh) do all of it: it runs every
blocked action (files, kill, the exec denylist, capabilities, network, the
syscall denylist through the 64-bit, the `int 0x80` and the x32 entry) from
inside the pod with arguments the kernel rejects anyway, then reads the events
reader on that node and prints `BLOCKED`, `OBSERVED` (observe mode),
`NO EVENT` (refused, but not by the sensor), `NOT BLOCKED` or `skipped` per
test; exit 0 means everything testable was blocked. It understands both the
chart reader (JSON lines) and the AKS script reader (text), and needs `perl`
in the agent image (Debian and Ubuntu images have it). On a node booted with
`ia32_emulation=0` the *32-bit entry* group is `skipped`.

```bash
bash deploy/trigger-blocks.sh -n demo agent
```

- `ubuntu:22.04` has no `curl`; the `/dev/tcp` form tests egress with bash alone.
- Only `api.github.com` is allowed, so in block mode every other destination
  is denied at `connect()` (`NET/connect … not-allowlisted`). The `DNS/learn`
  line shows the IP the resolver returned; the connection to it succeeds
  because the sensor learned that IP before the agent saw the answer.
- `setarch` is the cleanest syscall test: `personality()` normally succeeds, so
  the failure is the sensor's doing.
- The container can't `mount` anyway (no capability), so for `mount` the log
  line is the evidence, not the error.
- Plain `mount` with no arguments only lists mounts and is not blocked.
- `kubectl exec` itself keeps working: the container runtime is exempt from the
  syscall denylist (see README).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|---|
| `helm install` succeeded but nothing is confined; NOTES warned that no node was found | The chart could not list nodes (`helm template`, a GitOps renderer, or an installer without `list nodes`). | `--set 'job.nodes={node-1,node-2}'`, or install with an account that may list nodes. |
| `helm install` failed: `Job … rogueguard-install-<node> … failed` | The install Job on that node failed; the node keeps its previous generation, if any. | `kubectl -n ackuity-system logs job/rogueguard-install-<node>` shows the loader's error (kernel too old, missing capability, no BPF filesystem: see the rows below); fix it and `helm upgrade`. |
| The events reader pod on one node stays in `ContainerCreating` (`hostPath type check failed`) | Nothing is pinned on that node, so `/sys/fs/bpf/rogueguard/events` does not exist: its install Job failed or never ran. | Fix the Job (row above); the pod starts on its own once the pins exist. |
| An agent pod was recreated (deleted, rescheduled, a Deployment rollout) and its actions are no longer logged or blocked (job mode) | The Jobs confine the pods that existed when they ran; a recreated pod has a new pod cgroup. A container restarting inside an existing pod is still covered. | `helm upgrade … --reuse-values` re-runs them. For pods that come and go, use `installMode: daemonset`. |
| `ErrCode_InsufficientVCPUQuota … family standardDSv5Family` during `az aks create` | No vCPU quota for that VM family in the region. | Pick a size you have quota for: `az vm list-usage -l <region> -o table`, and check it isn't restricted: `az vm list-skus -l <region> --resource-type virtualMachines --query "[?name=='<size>'].restrictions"`. Set `VMSIZE=...`, or request a quota increase in Portal → Quotas → Compute. |
| Script stops: `no agent containers found; nothing to protect` | No running pod matches `AGENT_SELECTOR` (in `AGENT_NAMESPACE`). | Check the label: `kubectl get pods -A -l <selector>`. On a new cluster, deploy the agents first. |
| A node's install log shows `no listed cgroup exists on this node; idle` | The computed path doesn't exist: non-containerd runtime, cgroupfs driver, or the agent was recreated after discovery. | Re-run; for other runtimes pass `AGENT_CGROUPS=<node>=<path>`. |
| `the loader pod cannot start (ImagePullBackOff)` | The node can't pull the image: wrong tag, or no way to authenticate to the registry. On a cluster with a broken managed identity, deleting `ackuity-system` also deletes the `acr-pull` pull secret. | Check the tag (`az acr repository show-tags`). Recreate the pull secret (below); the script picks it up automatically on the next run. |
| `<node>: FAILED` and the script exits non-zero | The loader Job failed on that node; its log is printed above. That node keeps its previous generation, if any. | Fix the cause shown in the log and re-run. `kubectl -n ackuity-system describe job <name>` shows scheduling or image errors. |
| `… is not on a BPF filesystem` | The node's `/sys/fs/bpf` isn't a mounted BPF filesystem, so pins can't be created. | Mount it on the node (`mount -t bpf bpf /sys/fs/bpf`); AKS nodes have it by default. |
| Events reader logs `waiting for …/events/events` | Nothing is installed on that node, or it was uninstalled. | Run the install; the script restarts the reader afterwards. |
| `a resident sensor DaemonSet (rogueguard) … is running` | The earlier, non-pinned design is still deployed. | Remove it (`kubectl -n ackuity-system delete ds rogueguard`) so only one copy enforces. |
| Enforcement gone after a node reboot | Pins live in memory. | Re-run the install. |
| Script stops: `no nodes to act on` | No Linux x86_64 nodes (or `TARGET_NODES` empty). | The sensor is x86_64-only (see README limitations). |
| `Error from server (Forbidden)` … `violates PodSecurity` | Namespace label missing (older manifest) or a policy engine blocks privileged pods. | The template labels `ackuity-system` `privileged`; for Azure Policy / Gatekeeper add an exemption for `ackuity-system`. |
| `NET/connect … reason=not-allowlisted` for a name in `ALLOW_FQDNS`, with no `DNS/learn` before it | The answer did not come from a `--dns` address: NodeLocal DNS, a socket-level DNS load balancer that answers from CoreDNS pod IPs, DNS over HTTPS or TCP, or a cached answer from before the install. | Pass the address the answers actually come from as `--dns` (check the pod's `/etc/resolv.conf`); retry after the agent's resolver cache expires. |
| `rogueguard_bpf__load … the DNS parser needs bpf_loop (kernel >= 5.17)` | The node kernel is older than 5.17. | Use a node image with kernel 5.17 or newer (AKS Ubuntu 24.04 has 6.8). |
| `attach … to … Operation not permitted` | The loader lacks `CAP_NET_ADMIN`. | Keep `NET_ADMIN` in the loader Job's capabilities. |
| `libbpf: failed to find valid kernel BTF` | Image built with libbpf 0.5 (Ubuntu 22.04), which can't parse 6.x kernel BTF. | Build with the repository `Dockerfile` (Ubuntu 24.04, libbpf 1.x). |
| `BPF-LSM: NOT active` on a node whose LSM list contains `bpf` | AppArmor hides `/sys/kernel/security` from the container. | Keep `appArmorProfile: { type: Unconfined }` on the loader container. |
| `syscall hook skipped (not on this kernel): …` | That syscall is compiled out or removed on the running kernel. | Expected for `lookup_dcookie` on 6.8. Nothing to do. |
| `syscall hook skipped (no ftrace site, fmod_ret cannot attach): …` or `attach deny_… : Device or resource busy; syscall hook skipped` | The syscall exists but its kernel function carries no ftrace site, so the BPF trampoline cannot attach. | Expected for `perf_event_open` before kernel 5.16 (Ubuntu 22.04). The other hooks enforce; the `ready` line reports `syscallHooksSkipped`. A newer node image removes it. |
| `ErrImagePull` with `401 Unauthorized` from `…azurecr.io/oauth2/token`; `az aks check-acr` reports `Identity not found` | The cluster's kubelet managed identity no longer exists — typically after the subscription moved to another tenant. Managed identities do not survive a tenant transfer. | Lasting fix: repair the cluster identity or recreate the cluster. Workaround for the sensor: a pull-only registry token as an image pull secret (below). |

### Pull-secret workaround for a broken cluster identity

```bash
PW=$(az acr token create -n rogueguard-pull -r <acr> \
       --repository rogueguard content/read \
       --query "credentials.passwords[0].value" -o tsv)
kubectl -n ackuity-system create secret docker-registry acr-pull \
  --docker-server=<acr>.azurecr.io --docker-username=rogueguard-pull --docker-password="$PW"
unset PW
# then deploy with the secret attached to the sensor's service account:
PULL_SECRET=acr-pull EXISTING=1 ... bash examples/aks-one-shot/deploy-aks.sh
```

If the token already exists (for example after the namespace was deleted, which
deletes the secret), generate a new password instead of creating the token:

```bash
PW=$(az acr token credential generate -n rogueguard-pull -r <acr> --password1 \
       --query "passwords[0].value" -o tsv)
```

then run the same `kubectl … create secret` command.

The secret must exist before the script runs (`ackuity-system` must exist too:
`kubectl create namespace ackuity-system`). This fixes pulls for the sensor
only; other workloads pulling from the registry fail the same way until the
cluster identity is repaired. It is not part of the default deployment, so a fresh cluster (with a working identity) doesn't need it. Remove
it with `az acr token delete -n rogueguard-pull -r <acr>` and
`kubectl -n ackuity-system delete secret acr-pull`.

## Tear down

```bash
az group delete -n ackuity-rg-1 --yes --no-wait
```

This deletes the cluster, every registry in the group and any registry tokens.
To remove only Rogue Guard, use `ACTION=uninstall` (see above).
