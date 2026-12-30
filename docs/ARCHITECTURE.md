# Architecture

Rogue Guard confines the processes of selected containers from the Linux
kernel. It is three sets of eBPF programs, one small userspace loader, and an
Kubernetes driver that tells the loader which containers to confine, either
once per install (a short Job per node, the default) or continuously (a
resident DaemonSet).

```
 node
 ┌──────────────────────────────────────────────────────────────────────────┐
 │ agent pod                           sensor (Job per node, or DaemonSet)   │
 │ ┌─────────────┐                     ┌──────────────────┐ stdin/stdout    │
 │ │ agent       │  DNS answers from   │ rogueguard-k8s  │◄──────────────┐ │
 │ │ container   │  the --dns resolver │ (watch pods,     │               │ │
 │ │ (confined)  │  for allowed names  │  find cgroups)   │  JSON lines   │ │
 │ └──────┬──────┘        │            └────────┬─────────┘               │ │
 │        │ syscalls,     │                     │ add/del cgroup+flags    │ │
 │        │ connect(),    │ learned             ▼                         │ │
 │        │ packets       │ IP + TTL   ┌──────────────────┐               │ │
 │ ═══════╪═══════════════╪════════════│ rogueguard serve│═══════════════╪═│ kernel
 │        ▼               ▼            └────────┬─────────┘               │ │ boundary
 │  lsm/* · fmod_ret/__{x64,ia32}_* · cgroup/connect · cgroup_skb in/egress  │ │
 │  maps: agent_cgroups{cgid→flags} fqdn_exact fqdn_wild learned4/6 allow4 … │ │
 │  ring buffer: events ───────────────────────────────────────────────────┘ │
 │  pins: /sys/fs/bpf/rogueguard/g<epoch>-<pid>/{links,maps}  events/events │
 └──────────────────────────────────────────────────────────────────────────┘
```

## The three layers

| Layer | Programs | Decides | Needs |
|---|---|---|---|
| **Action hooks** | `lsm/file_open`, `lsm/task_kill`, `lsm/bprm_check_security`, `lsm/capable` (or the observe-only `fentry/security_*` twins) | service-account token reads, signals to other processes, exec of denylisted tools, use of `CAP_NET_ADMIN`/`CAP_NET_RAW` | BPF-LSM (`bpf` in the kernel's LSM list) to **block**; without it the `fentry` set observes |
| **Syscall denylist** | `fmod_ret` on the `__x64_sys_*`, `__ia32_*` and `__x64_compat_*` entries of 56 syscalls (117 hooks) | returns `-EPERM` before the syscall body runs | BPF trampolines and `CONFIG_FUNCTION_ERROR_INJECTION` (standard on Ubuntu); no BPF-LSM |
| **Network policy** | `cgroup_skb/ingress`, `cgroup/connect4,6`, `cgroup/sendmsg4,6`, `cgroup_skb/egress`, attached to each **registered cgroup** (a pod's), so every container under it is covered | ingress: parse the `--dns` resolver's answers and learn the A/AAAA records of allowed names (`fqdn_exact`, `fqdn_wild`) into `learned4`/`learned6` with their TTL; at `connect()`/`sendmsg()`: allow loopback, the resolver on 53, `--allow` entries and unexpired learned IPs, deny the rest; at egress: drop raw-socket and non-TCP/UDP packets | `CAP_NET_ADMIN` in the loader to attach packet programs; kernel ≥ 5.17 for `bpf_loop` in the DNS parser |

All three share one identity test: `bpf_get_current_cgroup_id()` (or
`bpf_skb_cgroup_id()` for packets) looked up in the `agent_cgroups` hash map,
one exact-match lookup per hook. The map holds a **tree**, not single
cgroups: `add` writes the registered cgroup, normally the pod's
(`kubepods-…-pod<uid>.slice`), and every cgroup under it, and two small
`tp_btf` programs on `cgroup_mkdir` and `cgroup_rmdir` keep the tree in sync
afterwards. A container that restarts gets a new cgroup under the same pod and
is in the map before its first process runs. Each entry records its root; an
event carries both (`cgid`, the caller's cgroup, and `root`). An entry with
the skip flag (`8`) exempts one container of the pod, and everything under it,
from all three layers.

Callers that hold `CAP_SYS_ADMIN` in the initial user namespace are exempt from
the syscall denylist. This is what lets `kubectl exec` (runc calls `setns()` and
`keyctl()` inside the container's cgroup before handing over) keep working, and
it is why agent containers must not be privileged.

## Policy: ceiling and flags

`--mode` (`auto`, `block`, `observe`) sets three read-only globals in the BPF
object at load time (`enforce_mode`, `syscall_enforce`, `net_enforce`). Each
confined cgroup also carries a **flags byte** in `agent_cgroups`
(1 actions, 2 syscall, 4 net). A layer blocks when its global **and** its flag
are set; otherwise it emits an observe event. Flags are a map write, so a
driver can move one container from observe to enforce without reloading
anything and without a gap. Only `--dns` and `--fqdn-min-ttl` are fixed at load
time; the domain rules, the static allowlist and the exec denylist are maps and
change live (`fqdn add|del`, `allow add|del`, `deny add|del`).

## Pins and generations

`install` and `serve` do not keep enforcement alive by staying resident. They
**pin** every link and map in the BPF filesystem:

```
/sys/fs/bpf/rogueguard/
  g1794599746-1/              one generation per install: g<epoch>-<pid>
    links/  guard_exec, deny_mount, …, <program>@<cgroup-id> for network hooks
    maps/   agent_cgroups, exec_denylist, allow4, fqdn_exact, learned4, …, events
  events/
    events                    the current generation's ring buffer
    fqdn_names                rule index → name, for the events reader
```

A pin holds a kernel reference: as long as it exists the program stays
attached. Each new `install`/`serve` loads and attaches a **new generation
while the old one is still attached**, copies the learned IPs (`learned4`, `learned6`)
from the previous generation so allowed names stay reachable, re-points
`events/events`, then removes the older generations. Upgrades and re-scoping therefore never have a moment
with no enforcement (events may appear twice for a moment). A failed install
removes its own partial generation and leaves the previous one in place.

| Situation | Effect |
|---|---|
| `serve`/the sensor pod exits | nothing changes: the pins keep enforcing |
| container restarted | its new cgroup is created under the same pod cgroup: `cgroup_mkdir` copies the pod's entry, so it is confined from its first process on, in both install modes; the old cgroup's entry goes away with the cgroup |
| pod recreated | a new pod cgroup: the resident DaemonSet registers it within kubelet status latency; in job mode (the default) nothing does until the Jobs are re-run with `helm upgrade`; the old pod's links go away with its cgroup |
| node reboot or reimage | `/sys/fs/bpf` is in memory: all pins and enforcement are gone until the sensor runs again (the DaemonSet pod reinstalls at start; in job mode `helm upgrade` re-runs the Jobs) |
| `rogueguard uninstall` | removes the pin root; the kernel detaches every hook and frees every map |

Removing the sensor's Kubernetes objects does **not** remove enforcement. Only
`uninstall` or root on the node does. A confined agent cannot: it has no mount
of `/sys/fs/bpf` and the `bpf(2)` syscall is on its denylist.

## Commands

| Command | Role |
|---|---|
| `install` | load, attach, pin, exit (the one-shot model; the chart's install Jobs use `serve` with `--once` for the same effect) |
| `serve` | `install` that stays resident and speaks the [protocol](PROTOCOL.md) on stdin/stdout |
| `run` | load and attach without pinning; print events; stopping it removes the hooks (local testing) |
| `status` | list generations, links and confined cgroups with flags |
| `events [--json]` | follow the pinned ring buffer; needs only `CAP_BPF` and the `events/` directory |
| `uninstall` | remove the pin root |

## The Kubernetes driver

`cmd/rogueguard-k8s` is a thin driver around `pkg/discovery` and `pkg/serve`:

1. lists and watches the pods on `$NODE_NAME` matching `--label-selector` or
   the pod selector of a Deployment or StatefulSet named in `--deployments` /
   `--statefulsets` (read from the API, re-read every resync; in
   `--namespace` when set), resyncing every `--resync` (60 s); with `--once` (the chart's install
   Jobs) it lists them one time, confines them and exits, and the pins keep
   enforcing;
2. for each pod, every running container, init container and ephemeral
   container is a target unless its name is in `--skip-containers`; when
   `--require-container` is set, a pod without that container is skipped and
   logged;
3. finds the container's cgroup as the first directory under
   `/sys/fs/cgroup/kubepods*/` whose name contains the container id (works for
   containerd with the systemd or cgroupfs driver and for CRI-O);
4. sends `add <path> <flags>` for new targets and `del cgid:<n>` for vanished
   ones;
5. re-emits every event with `namespace`, `pod`, `container` and `agentLabel`.

Everything after `--` on its command line is passed to `rogueguard serve` as
load options. Both packages are importable for drivers that get their policy
from somewhere else.

## Boundaries for integrators

- **Decision in the kernel, escalation outside.** The sensor decides
  observe/deny per operation. Anything slower (quarantine a pod, page someone)
  belongs in the driver or in whatever consumes the event stream.
- **Events are telemetry.** The ring buffer is lossy under extreme rates;
  aggregate or forward them, but do not treat them as a complete audit trail.
- **Identity is the cgroup id.** Keep a `cgid → container` map in the driver;
  the kernel side never sees pod names.
- **Names, not IPs, are the policy.** The driver or operator supplies domain
  rules and static entries; the kernel side turns DNS answers into allowed IPs
  and never sees URLs, paths or methods. Anything at that layer belongs in the
  agent's tooling or in an application-level proxy of your own.
