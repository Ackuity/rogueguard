# Rogue Guard Helm chart

Installs the Rogue Guard sensor on every Linux x86_64 node. One value selects
how:

| `installMode` | What runs | Best for |
|---|---|---|
| `job` (default) | one short Job per node at install and upgrade: `rogueguard-k8s --once` confines the labelled pods at their pod cgroup (every container under it, also one that restarts later), pins the programs and exits. Nothing privileged stays resident. A `CAP_BPF`-only reader pod per node prints the decisions (`events.enabled`). `helm upgrade` re-runs the Jobs; `helm uninstall` runs `rogueguard uninstall` on every node | static sets of agent pods; clusters where a resident privileged pod is not wanted |
| `daemonset` | one resident pod per node runs `rogueguard-k8s`, which starts `rogueguard serve`, watches the node's agent pods by label and confines each pod as it appears; policy changes apply live and events carry pod names. Renders the same objects as [`deploy/kubernetes/daemonset.yaml`](../../deploy/kubernetes/daemonset.yaml) | agent pods that come and go; live policy changes |

Job mode is static: a pod created after the Jobs ran is not confined until
`helm upgrade` re-runs them, and the same goes for a rebooted or new node. A
container that restarts inside a confined pod stays confined. Each run installs
a new generation attach-first, so a re-run never leaves a gap.

## Install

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

The install returns when every node's Job has finished; the Job logs
(`-l app.kubernetes.io/component=install`) show `confined <ns>/<pod>` per
pod, and the reader pods then stream JSON events. To profile a real agent
before refusing anything, add `--set discovery.flags=0`: every layer logs what
it would block and nothing is refused; `helm upgrade … --reuse-values --set
discovery.flags=7` enforces once the allowlist is complete. Step 3 runs
[`deploy/trigger-blocks.sh`](../../deploy/trigger-blocks.sh), plain bash
(read it first); it needs `perl` in the agent image.
Add `--set installMode=daemonset` for the resident sensor.

The chart lists the nodes through the API at install and upgrade time
(`job.nodeSelector` filters them). `helm template`, GitOps renderers and
installers that may not list nodes render no Job unless the nodes are named:
`--set 'job.nodes={node-1,node-2}'`.

The defaults enforce every layer (`discovery.flags=7`) on pods labelled
`rogueguard/confine=true`; `discovery.flags=0` observes: every layer logs what
it would deny and nothing is blocked. Pods can also be picked by workload: `--set
'discovery.deployments={agents/finance-agent}'` (and `discovery.statefulSets`)
confines the pods of that Deployment through its own pod selector, so
restarts and rollouts stay covered; the driver reads the selector at each
run (and every resync in daemonset mode). The chart finds the cluster DNS
Service at install time (`loader.dns` overrides it); the names in
`loader.allowFqdns` (exact, or `*.suffix` for subdomains) are the only
destinations the agents can reach by name once you enforce. A worked example
is [`examples/values-openai.yaml`](../../examples/values-openai.yaml).

Charts are published to `oci://ghcr.io/ackuity/charts/rogueguard` on every
release and signed with cosign (see [`SECURITY.md`](../../SECURITY.md)); the
documented commands pull them through `oci://pull.ackuity.ai/…`, Ackuity's
download-counting redirect (see the root README, *Telemetry*).
Chart `version` and `appVersion` are explained in [`RELEASING.md`](../../RELEASING.md).

## Values

| Key | Default | Meaning |
|---|---|---|
| `installMode` | `job` | `job`: one short Job per node, nothing resident; `daemonset`: resident sensor pod per node |
| `image.repository` | `pull.ackuity.ai/ackuity/rogueguard` | sensor image |
| `image.tag` | `""` = chart `appVersion` | the loader `VERSION`; leave it empty so `helm upgrade --reuse-values` picks up the new chart's image. Set it only to pin one image |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | attached to the service account |
| `namespace.create` | `false` | render a Namespace object for the release namespace with the Pod Security `privileged` label, for `helm template` output applied with kubectl. `helm install` needs the namespace to exist (`--create-namespace`) and fails on an object for it; label the namespace yourself where a restrictive Pod Security default applies |
| `namespace.podSecurityEnforce` | `privileged` | the sensor pod needs it |
| `rbac.create` | `true` | ClusterRole (`get/list/watch` pods, `get` nodes) and binding |
| `serviceAccount.create` / `.name` / `.annotations` | `true` / release name / `{}` | |
| `discovery.labelSelector` | `rogueguard/confine=true` | pods to confine |
| `discovery.namespace` | `""` | only pods in this namespace; empty confines labelled pods in every namespace |
| `discovery.deployments` | `[]` | Deployments (`<namespace>/<name>`) whose pods are confined too, by the Deployment's own pod selector, so a replaced pod keeps matching; needs `get` on `deployments.apps` (in the ClusterRole) |
| `discovery.statefulSets` | `[]` | same for StatefulSets. With either list, `discovery.labelSelector: ""` turns the label path off and only the listed workloads' pods are confined |
| `discovery.agentLabelKey` | `""` | pod label naming the agent in events |
| `discovery.skipContainers` | `[]` | container names never confined (a log shipper, a proxy) |
| `discovery.requireContainer` | `""` | skip selected pods lacking this container; empty confines all |
| `discovery.flags` | `7` | per-container bits: 1 actions, 2 syscalls, 4 network; `7` enforces all, `0` observes |
| `discovery.resync` | `""` | full reconcile period (Go duration) |
| `loader.mode` | `block` | global ceiling: `block`, `observe`, `auto` |
| `loader.dns` | `""` = found at install | ClusterIP of the resolver whose answers are learned. Empty looks up `kube-system/kube-dns`, then `coredns`, at install and upgrade; set it for `helm template` and GitOps renderers, or when agents use another resolver |
| `loader.allowFqdns` | `[]` | names the agents may resolve and reach: `api.example.com` or `*.example.com` |
| `loader.fqdnMinTtl` | `""` (60) | shortest time a learned IP stays allowed, seconds |
| `loader.allow` | `[]` | static `proto,cidr,port` entries for destinations not resolved by name |
| `loader.deny` | `[]` | extra exec-denylist tool names |
| `loader.extraArgs` | `[]` | anything else for `rogueguard serve` |
| `job.nodes` | `[]` | nodes to install on; empty: every node matching `job.nodeSelector`, looked up at install/upgrade (required for `helm template` and GitOps) |
| `job.nodeSelector` | linux / amd64 | which looked-up nodes get a Job; also the events reader's node selector |
| `job.tolerations` | `[{operator: Exists}]` | run on every node |
| `job.ttlSecondsAfterFinished` | `86400` | how long finished Jobs and their logs are kept |
| `job.uninstallOnDelete` | `true` | `helm uninstall` runs `rogueguard uninstall` on every node (pre-delete hook) |
| `job.podAnnotations` / `.podLabels` | `{}` | |
| `job.resources` | 20m / 64Mi, limit 256Mi | |
| `events.enabled` | `true` | job mode only: a `CAP_BPF`-only reader per node prints every decision as JSON lines |
| `events.podAnnotations` / `.podLabels` | `{}` | |
| `events.resources` | 10m / 16Mi, limit 64Mi | |
| `daemonset.priorityClassName` | `system-node-critical` | daemonset mode |
| `daemonset.nodeSelector` | linux / amd64 | the sensor is x86_64 only |
| `daemonset.tolerations` | `[{operator: Exists}]` | run on every node |
| `daemonset.affinity` / `.podAnnotations` / `.podLabels` | `{}` | |
| `daemonset.updateStrategy` | `RollingUpdate` | each new pod installs a new generation attach-first: no gap, learned IPs carry over |
| `daemonset.terminationGracePeriodSeconds` | `10` | |
| `daemonset.resources` | 20m / 64Mi, limit 256Mi | |
| `securityContext.appArmorUnconfined` | `true` | the default profile hides `/sys/kernel/security` |
| `securityContext.capabilities` | `BPF PERFMON SYS_ADMIN SYS_RESOURCE NET_ADMIN` | all others dropped |
| `hostPaths.*` | `/sys`, `/sys/fs/bpf`, `/sys/kernel/debug`, `/sys/kernel/btf` | `bpffs` must be the host BPF filesystem |

## Upgrade

```bash
helm upgrade rogueguard oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard -n ackuity-system --reuse-values
```

In job mode this re-runs the Jobs: new pods, new or rebooted nodes and policy
changes are all picked up here. In daemonset mode it
rolls the pods. Either way each run installs a new pinned generation before
the old one is retired, so enforcement never lapses, and the learned DNS
answers are carried over so live destinations stay reachable.

## Uninstall

In job mode `helm uninstall` first runs `rogueguard uninstall` on every node
(`job.uninstallOnDelete`), which removes the enforcement, then deletes the
reader, RBAC and (if the chart created it) the namespace.

In daemonset mode it removes the DaemonSet, RBAC and namespace but **not** the
enforcement: the pins stay in each node's kernel. Run `rogueguard uninstall`
on every node first (see [`deploy/DEPLOY.md`](../../deploy/DEPLOY.md)).
