# Threat model

## What is protected, from whom

**Asset**: the node, the cluster and the data an AI agent can reach, when the
agent process in a container is compromised or misbehaves (prompt injection, a
malicious tool call, a supply-chain payload, or simply a bug).

**Attacker**: code running as the agent, inside the agent container, with the
container's normal privileges (non-root or root in the container, default
capabilities including `CAP_NET_RAW`, no `CAP_SYS_ADMIN`, not privileged). The
attacker may run any binary it can bring or write, rename tools, make raw
syscalls, and try every network path.

**Not the attacker**: the node operator, the kubelet, the container runtime,
the cluster DNS resolver, or anyone with root on the node. Rogue Guard does not defend
against them and is itself removable by them.

## Enforced in block mode

| Attacker action | Hook | Result | Notes |
|---|---|---|---|
| read the service-account token | `lsm/file_open` | `EPERM` | matched by name: `token` under a dir or mount named `serviceaccount` |
| signal another process (`kill`, `pkill`) | `lsm/task_kill` | `EPERM` | own thread group allowed |
| exec `uname`, `curl`, `wget`, `nc`, `ncat`, `nmap`, `tcpdump`, `ssh`, `scp`, `pkill` (+ `--deny`) | `lsm/bprm_check_security` | `EPERM` | by basename; a convenience layer, see gaps |
| change iptables / routing, set socket marks | `lsm/capable(CAP_NET_ADMIN)` | `EPERM` | containers normally lack it anyway |
| open raw sockets, forge packets, `ping` | `lsm/capable(CAP_NET_RAW)` | `EPERM` | containers hold it by default; this is where the guard matters |
| load kernel modules, kexec, reboot, mounts (old and new API), namespaces (`unshare`, `setns`, `clone*` with `CLONE_NEW*`), `ptrace`, `process_vm_*`, `bpf`, io_uring, keyrings, `perf_event_open`, `userfaultfd`, `open_by_handle_at`, `personality`, clock and quota changes, `AF_ALG`/`AF_VSOCK` sockets | `fmod_ret/__x64_sys_*`, `__ia32_*`, `__x64_compat_*` | `EPERM` before the syscall body | 56 syscalls on the 64-bit, 32-bit (`int 0x80`) and x32 entries, 117 hooks; the full list is in [CAPABILITIES.md](CAPABILITIES.md#6-dangerous-system-calls) |
| connect to any IP the resolver did not return for an allowed name: hard-coded IPs, IPs from DNS over HTTPS, IPs whose TTL expired | `cgroup/connect4,6`, `cgroup/sendmsg4,6` | `EPERM` | `not-allowlisted`; unless in `--allow` |
| reach the cloud metadata service (`169.254.169.254`) | `cgroup/connect4` | `EPERM` | it has no allowed name; unless in `--allow` |
| send UDP other than to a `--dns` resolver on 53 or `--allow` (second DNS server, QUIC to an unknown host, UDP exfiltration) | `cgroup/connect4,6`, `cgroup/sendmsg4,6` | `EPERM` | |
| forge a DNS answer to make the sensor learn an attacker IP | `lsm/capable(CAP_NET_RAW)` + `cgroup_skb/egress` + resolver check | `EPERM` / drop | answers are accepted only from a `--dns` address on source port 53, and the agent cannot send raw packets |
| send ICMP or raw-IP packets | `cgroup_skb/egress` | drop | `raw-socket`, `proto` |
| disable the sensor from inside | `bpf(2)` denied; no `/sys/fs/bpf` mount; pins are root-owned | not possible without root on the node | |

## Known gaps (by design or not yet implemented)

| Gap | Why | Mitigation |
|---|---|---|
| **`clone3` and `socketcall` arguments are read from user memory** | the flags (`clone3`) and the address family (`socketcall`) sit behind a pointer the hook reads before the kernel copies it; a second thread can rewrite them in between | an unreadable argument is denied; `unshare`, `setns` and the plain `clone`/`socket` entries have their arguments in registers; boot the nodes with `ia32_emulation=0` (see DEPLOY.md) to remove `socketcall` with the rest of the 32-bit entry |
| **exec denylist is by basename** | `bprm_check_security` sees the file name | a renamed or statically embedded `curl` runs; rely on the semantic hooks (network, token, capabilities, syscalls), treat `exec` events as signal |
| **`uname(2)` itself is allowed** | only the `uname` tool is denylisted | add `newuname` to the denylist (one line in the BPF program) or use `examples/seccomp/uname.json`; audit first, some runtimes call it |
| **token match is by path name** | any file called `token` under a mount or directory named `serviceaccount` | a token projected to another path is not caught; pin the secret's inode/superblock for a stronger match |
| **`task_kill` allows only the own thread group** | simplest safe rule | agents that legitimately signal children need the rule widened to the same cgroup |
| **loopback is open** | pods often talk to co-located containers | keep only the agent in the pod, or treat the pod as one trust domain |
| **a learned IP is allowed on any port** and shared by every confined container on the node | the allowlist is by IP once learned | an allowed name that resolves to a shared front end (a CDN, a cloud load balancer) also opens the other services behind that IP; prefer names with dedicated addresses |
| **wildcards on shared-tenant domains** (`*.github.io`, `*.azurewebsites.net`, `*.amazonaws.com`) | anyone who can create a subdomain can point it at any IP | list exact names instead |
| **capability guard needs BPF-LSM** | `lsm/capable` only | without `bpf` in the LSM list `CAP_NET_ADMIN`/`CAP_NET_RAW` use is observed, not denied; the egress check still drops raw-socket packets, so answers still cannot be forged from the container |
| **privileged or `CAP_SYS_ADMIN` agent containers are exempt** from the syscall denylist | needed so the container runtime's own `setns`/`keyctl` during `kubectl exec` keep working | never grant agent pods `privileged: true` or `SYS_ADMIN`; the operator must enforce this (e.g. Pod Security Admission) |
| **`hostNetwork` pods** | the per-cgroup network programs assume a pod network namespace | out of scope |
| **pins live in memory** | `/sys/fs/bpf` is a RAM filesystem | a reboot or reimage removes enforcement until the sensor runs again; the resident DaemonSet covers this on restart, the default job mode only on the next `helm upgrade` |
| **job mode is static** | the install Jobs register the pods that exist when they run | a pod created afterwards is unconfined until `helm upgrade` re-runs the Jobs. A container that restarts or rolls out inside a confined pod stays confined: the pod cgroup is registered as a tree and the kernel copies its entry to new cgroups under it. Re-run after new pods, or use `installMode: daemonset` |
| **skipped containers are registered after they start** | the driver learns a container's cgroup from the kubelet status | a helper named in `--skip-containers` is confined like the rest of its pod for the seconds between its start and the driver's next reconcile; in job mode a helper that restarts after the Jobs ran is confined until the next `helm upgrade` (fail-closed, not open) |
| **root on the node** can `uninstall` or delete pins | by design: operators must be able to remove it | not a defence against a compromised node |
| **kernel 0-days** | the sensor runs in the kernel it protects | it stops observable behaviour inline; a kernel escape is not *contained*; pair with gVisor/Kata or hardware isolation where that threat is in scope |
| **the resolver is trusted** | the sensor learns whatever a `--dns` address answers | a compromised or poisoned cluster resolver can open any IP; protect CoreDNS as you would the API server, and consider DNSSEC-validating upstreams |
| **DNS trust** | the resolver on port 53 is always reachable | DNS tunnelling to the configured resolver is possible; monitor DNS at the resolver |
| **DNS over TCP and DNS over HTTPS are not parsed** | only UDP answers from the resolver are read | agents that use them cannot reach allowed names; they fail closed, not open |
| **the network layer needs kernel 5.17** | the DNS parser uses `bpf_loop` | on older kernels the load fails with a hint and nothing is pinned; the node keeps its previous generation, if any |
| **x86_64 only** | entry-point names and register reads are x86 | ARM64 nodes are not covered (see [COMPATIBILITY.md](COMPATIBILITY.md)) |

## Operator assumptions

For the guarantees above to hold, the deployment must satisfy:

1. Agent containers are **not privileged** and do not have `CAP_SYS_ADMIN`.
2. Agent containers do not have `CAP_NET_ADMIN` (the sensor denies its use
   where BPF-LSM is active; drop it from the pod spec regardless).
3. Agents resolve names through the resolver given as `--dns`, and that is
   the address their answers come from (the kube-dns ClusterIP with
   kube-proxy; NodeLocal DNS's address or the CoreDNS pod IPs where those
   answer instead).
4. Every domain the agents need is in `--allow-fqdn`, and every destination
   without a DNS name (a database) is in `--allow`; otherwise those flows are
   denied in enforce mode.
5. Nodes are x86_64, kernel ≥ 5.17 with BTF; `bpf` is in the LSM list where
   action-hook enforcement is required.
6. The sensor pod's own privileges (`BPF`, `PERFMON`, `SYS_ADMIN`,
   `SYS_RESOURCE`, `NET_ADMIN`, host mounts of `/sys/fs/bpf`, `/sys/kernel/btf`,
   `/sys/kernel/debug`) are acceptable in the namespace it runs in; it is a
   node-level security component and should be treated like a CNI or a
   runtime-security agent.

## Rollout advice

Start every workload in observe mode (`--flags 0` or `--mode observe`), run its
normal traffic, and read the `"blocked":false` events: they are exactly what
block mode would deny. Add `--allow-fqdn` rules for every `not-allowlisted`
destination the agent legitimately needs and `--allow` entries for the few
without a name, then switch to enforce. Enforce the network layer last.
