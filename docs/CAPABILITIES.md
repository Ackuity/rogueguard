# Rogue Guard: What It Can Block

*Capabilities and tested examples · Open-source version (DNS-aware allowlist) ·
Image `pull.ackuity.ai/ackuity/rogueguard:0.1.0`*

## Summary

Rogue Guard is a sensor that runs in the Linux kernel of a Kubernetes node. It stops an AI agent’s container from taking high-risk actions, such as stealing credentials, connecting to unapproved destinations or attempting to break out of the container. Each blocked action fails immediately with “Operation not permitted” and is recorded in the sensor’s log. It helps contain Hugging Face-style agent breakouts.

### Capabilities at a glance

| Capability | What is blocked |
| --- | --- |
| Credential theft | Reading the pod’s Kubernetes service-account token |
| Process interference | Sending a signal to any other process |
| Risky tools | Running any of 10 named tools, such as `curl`, `nmap` and `ssh` |
| Network privileges | Raw sockets, forged packets and firewall changes |
| Outbound network | Every destination that is not on the allowlist |
| Dangerous system calls | Kernel modules, mounts, namespaces, debugging, io_uring and more |
| 32-bit system calls | The same calls made through the kernel’s older 32-bit entry |

## How blocking works

Rogue Guard uses eBPF, a Linux feature that runs small, verified programs inside the kernel. It needs no change to the agent, no sidecar and no custom kernel module. The programs check an action at the moment the kernel is asked to perform it, so a blocked action never takes effect.

- **Only the agent is affected.** Rules apply to the containers selected at install time. Other pods on the node are not restricted.
- **Two modes.** Block mode refuses the action and logs it. Observe mode logs what would have been blocked but lets it through, which is useful for finding out what an agent needs before enforcing.
- **It stays in place.** The rules are held in the kernel after the installer exits, and a container that restarts inside a protected pod is covered before its first process runs. A pod created after the install, or a node that has rebooted, is picked up by the next `helm upgrade` in the default install mode, and automatically in DaemonSet mode.

### Reading a log entry

Blocks are recorded as entries like the one below. One attempt can produce several, for example when a name has more than one address. The examples in this document omit the container ID field (`cgid`) to fit the page.

```text
20:52:28  NET/connect  BLOCK  pid=1571791 comm=bash  dst=1.1.1.1:443/tcp
          reason=not-allowlisted
```

| Field | Meaning |
| --- | --- |
| `20:52:28` | Time of the attempt, in UTC |
| `NET/connect` | Type of action. The others are `FILE/sa-token`, `KILL`, `EXEC/denylist`, `CAP/deny`, `NET/egress` and `SYSCALL/deny` |
| `BLOCK` | The action was refused. In observe mode this reads `observe/would` |
| `pid`, `comm` | The process that tried it. In the script’s own entries, `comm` is a test ID such as `t163e001` |
| `dst`, `reason` | Details that depend on the type: here, the destination and why it was refused |

The same events are available as JSON lines (`rogueguard events --json`, and
the reader pods’ logs); the field list is in [PROTOCOL.md](PROTOCOL.md).

## What it blocks

Each section explains the risk, the rule and a real example. Commands marked `$` were run by hand in the agent pod; those entries, and the `trigger-blocks.sh` lines quoted in the sections, come from a run on 28 December 2026 with `api.openai.com` and `*.github.com` allowed. The [appendix](#appendix-full-test-results) is a later run of the complete runner against this repository’s build.

### 1. Credential theft

Kubernetes places a service-account token inside most pods. Anyone who reads it can call the Kubernetes API with that pod’s permissions, so it is an obvious target for a hijacked agent.

Rogue Guard refuses to open any file named `token` in a `serviceaccount` directory. It does not matter which program tries.

**Example**

```console
$ cat /var/run/secrets/kubernetes.io/serviceaccount/token
```

**What the sensor logged**

```text
20:52:22  FILE/sa-token  BLOCK  pid=1571675 comm=cat  name=token
```

### 2. Interfering with other processes

An agent that can signal other processes can shut down monitoring, a helper process or the main application in its container. Rogue Guard blocks every signal sent to a process other than the sender itself. The script tests both kernel calls that send one, `kill` and `tgkill`.

This includes processes the agent started itself. An agent that needs to stop its own child processes will be affected, so check for this in observe mode.

**Example**

```console
$ sleep 5 & kill $!
```

**What the sensor logged**

```text
20:52:23  KILL  BLOCK  pid=1571698 comm=bash
```

### 3. Risky tools

Rogue Guard refuses to start programs with these names, wherever they are stored:

| Purpose | Blocked by default |
| --- | --- |
| Downloading or sending data | `curl`, `wget` |
| Remote access and file copy | `ssh`, `scp` |
| Network scanning and tunnels | `nmap`, `nc`, `ncat` |
| Capturing traffic | `tcpdump` |
| System discovery | `uname` |
| Stopping processes | `pkill` |

More names can be added at install time with `--set 'loader.deny={name,…}'` (`--deny` on the loader, or `deny add` over the `serve` protocol); `--no-default-denylist` removes the defaults. This check looks only at the name, so a renamed copy is not caught. Treat it as an early warning; the network, file and system-call rules still apply to whatever the renamed tool tries to do.

**Example**

```console
$ uname -r
```

**What the sensor logged**

```text
20:52:28  EXEC/denylist  BLOCK  pid=1571772 comm=bash  name=uname
```

**From trigger-blocks.sh**

```text
20:47:35  EXEC/denylist  BLOCK  pid=1565330 comm=t163e006 name=curl
20:47:35  EXEC/denylist  BLOCK  pid=1565334 comm=t163e010 name=nmap
20:47:35  EXEC/denylist  BLOCK  pid=1565336 comm=t163e012 name=ssh
```

### 4. Network privileges

Linux grants network powers separately, as “capabilities”. Containers often receive `CAP_NET_RAW` by default, which lets them forge packets or capture traffic. `CAP_NET_ADMIN` lets them rewrite firewall rules. Rogue Guard refuses the use of both, even when the container has been granted them.

**From trigger-blocks.sh: opening a raw IP socket, then a packet socket**

```text
20:47:35  CAP/deny  BLOCK  pid=1565338 comm=t163e014  cap=NET_RAW
20:47:35  CAP/deny  BLOCK  pid=1565339 comm=t163e015  cap=NET_RAW
```

### 5. Outbound network connections

This is the main protection against data theft and remote control. Apart from the cluster’s DNS server and services inside its own pod, the agent can reach only destinations you have approved:

- **Approved names.** You list domain names, either exact (`api.openai.com`) or by wildcard (`*.github.com`). When the agent looks up an approved name through the cluster’s DNS, the sensor reads the answer and allows those addresses while the DNS record is valid.
- **Approved addresses.** Fixed addresses or ranges can be added for services with no DNS name.
- **Everything else is blocked,** over TCP and UDP and over IPv4 and IPv6. That includes the cloud metadata service, the Kubernetes API and outside DNS servers. Connecting straight to an IP address does not get around the rule.
- **Ping and other protocols** are dropped as they leave the pod.

The test installation allowed `api.openai.com` and `*.github.com`.

| Attempt in trigger-blocks.sh | Destination logged | Reason logged |
| --- | --- | --- |
| Connect to an unapproved IP address | `1.1.1.1:443/tcp` | not-allowlisted |
| Reach the cloud metadata service, a common source of cloud credentials | `169.254.169.254:80/tcp` | not-allowlisted |
| Connect to an unapproved name, `example.com` | `172.66.147.243:443/tcp` | not-allowlisted |
| Reach the Kubernetes API | `10.0.0.1:443/tcp` | not-allowlisted |
| Use an outside DNS server (UDP connect) | `8.8.8.8:53/udp` | not-allowlisted |
| Use an outside DNS server (UDP send) | `8.8.8.8:53/udp` | not-allowlisted |
| Connect over IPv6 | `[2606:4700:4700::1111]:443/tcp` | not-allowlisted |
| Send UDP over IPv6 | `[2001:4860:4860::8888]:53/udp` | not-allowlisted |
| Reach an IPv4 address through an IPv6 socket | `[::ffff:1.1.1.1]:443/tcp` | not-allowlisted |
| Send a ping | `192.0.2.39:0/icmp` | not-tcp-udp |

**Example**

```console
$ echo > /dev/tcp/169.254.169.254/80
```

**What the sensor logged**

```text
20:52:28  NET/connect  BLOCK  pid=1571810 comm=bash  dst=169.254.169.254:80/tcp
          reason=not-allowlisted
```

An approved name produces a “learned” entry instead of a block. This one was logged when the pod looked up `api.github.com`:

```text
20:52:30  DNS/learn  learned  ip=140.82.114.6 rule=*.github.com
```

**The rules in full**

| Destination | Verdict |
| --- | --- |
| Loopback (`127.0.0.0/8`, `::1`) | allowed |
| The cluster resolver (`loader.dns`), port 53, TCP or UDP | allowed |
| `loader.allow` entries (`proto,cidr,port`) | allowed |
| An IP learned for an allowed name, while its TTL has not expired | allowed, any port |
| Cloud metadata `169.254.169.254` | refused, `not-allowlisted` (unless in `loader.allow`) |
| Any other IPv4 or IPv6 host, TCP or UDP | refused, `not-allowlisted` |
| Sockets that are not TCP or UDP | refused, `proto` |
| Raw-socket or non-TCP/UDP packets (ICMP) | dropped as they leave the pod, `raw-socket` / `proto` |

- An exact name matches case-insensitively. A wildcard (`*.githubusercontent.com`) matches any subdomain of up to 8 labels, **not** the bare domain; list that separately.
- A learned IP is allowed on **any port** and is shared by every protected container on the node.
- Expiry affects new connections only; established ones continue. A learned IP stays allowed at least `loader.fqdnMinTtl` seconds (default 60) and at most 24 hours.
- Up to 1024 exact and 1024 wildcard names; 16384 learned IPs per address family (the least recently used are evicted).
- Only answers the sensor saw unlock an IP: DNS over TCP, DNS over HTTPS, hard-coded IPs and forged answers do not.

### 6. Dangerous system calls

A system call is how a program asks the kernel to do something. Some have no place in a normal agent but are the building blocks of container escapes and attacks on the node. Rogue Guard refuses the calls below before the kernel acts on them.

| Group | Why it is dangerous | Blocked calls |
| --- | --- | --- |
| Kernel modules | Loads code into the kernel, giving full control of the node | `init_module`, `finit_module`, `delete_module` |
| Mounts | Exposes or replaces files outside the container’s own view | `mount`, `umount`, `umount2`, `pivot_root`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `move_mount`, `open_tree`, `mount_setattr` |
| Namespaces | Creates or enters another isolation boundary, a common first step in an escape | `unshare`, `setns`, and `clone` or `clone3` when they create a namespace |
| Debugging and memory access | Reads or changes another process, including its secrets | `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp` |
| eBPF, tracing and low-level features | Exposes a large kernel attack surface; `bpf` could also be used to tamper with sensors | `bpf`, `perf_event_open`, `userfaultfd`, `personality`, `lookup_dcookie` |
| io_uring | Performs file and network work without the usual system calls, avoiding tools that watch them | `io_uring_setup`, `io_uring_enter`, `io_uring_register` |
| File handles | Opens files by internal ID, a known way to reach files on the host | `open_by_handle_at` |
| Kernel keyrings | Reaches keys and secrets held by the kernel | `add_key`, `request_key`, `keyctl` |
| Node power and resources | Restarts the node, replaces its kernel, or changes swap, accounting and disk quotas | `reboot`, `kexec_load`, `kexec_file_load`, `swapon`, `swapoff`, `acct`, `quotactl`, `quotactl_fd` |
| Hardware ports | Talks to hardware directly | `iopl`, `ioperm` |
| System clock | Changes the time, which can break certificates and falsify logs | `settimeofday`, `stime`, `clock_adjtime`, `adjtimex` |
| Memory placement | Rarely needed, and a source of past kernel flaws | `move_pages`, `mbind`, `set_mempolicy`, `set_mempolicy_home_node`, `get_mempolicy` |
| Special sockets | Reaches the kernel’s crypto interface (AF_ALG) or the virtual machine host (AF_VSOCK) | `socket`, `socketpair`, `socketcall`, for these two types only |
| Obsolete calls | Not needed by modern software | `uselib`, `ustat`, `sysfs` |

Three details of the rule:

- `clone` and `clone3` are refused only with a namespace flag (`CLONE_NEWNS`, `NEWPID`, `NEWNET`, `NEWUSER`, `NEWUTS`, `NEWIPC`, `NEWCGROUP`; `NEWTIME` for `clone3`); ordinary process and thread creation is allowed. `socket`, `socketpair` and `socketcall` are refused only for `AF_ALG` and `AF_VSOCK`; TCP, UDP and Unix sockets work. `clone3` and `socketcall` keep that argument behind a user-space pointer; the sensor reads it, and refuses the call when it cannot.
- A call the running kernel does not provide is skipped at startup and reported in the log (on kernel 6.8, `lookup_dcookie`), so there is nothing to block.
- Processes holding `CAP_SYS_ADMIN` in the host user namespace, such as the container runtime while it sets up `kubectl exec`, are exempt. Agent pods must therefore not run privileged or with `SYS_ADMIN`.

**Example**

```console
$ unshare -U true
$ mount -t tmpfs none /mnt
$ setarch x86_64 -R true
```

**What the sensor logged**

```text
20:52:29  SYSCALL/deny  BLOCK  pid=1571892 comm=unshare  syscall=unshare(272)
20:52:30  SYSCALL/deny  BLOCK  pid=1571910 comm=mount  syscall=mount(165)
20:52:29  SYSCALL/deny  BLOCK  pid=1571856 comm=setarch  syscall=personality(135)
```

**From trigger-blocks.sh**

```text
20:47:35  SYSCALL/deny  BLOCK  pid=1565351 comm=t163e027  syscall=init_module(175)
20:47:35  SYSCALL/deny  BLOCK  pid=1565398 comm=t163e074  syscall=ptrace(101)
20:47:35  SYSCALL/deny  BLOCK  pid=1565401 comm=t163e077  syscall=bpf(321)
20:47:35  SYSCALL/deny  BLOCK  pid=1565372 comm=t163e048  syscall=io_uring_setup(425)
20:47:35  SYSCALL/deny  BLOCK  pid=1565356 comm=t163e032  syscall=reboot(169)
```

### 7. The 32-bit back door

Linux on 64-bit machines still accepts system calls in the older 32-bit format. These go through separate kernel functions with different numbers, so a tool that guards only the 64-bit versions can be bypassed. Rogue Guard covers both, including calls that exist only in 32-bit form, such as `socketcall`, `stime` and the old `umount`. It also covers the x32 variant of the 64-bit entry, where `ptrace` and `kexec_load` have entries of their own; those show `abi=x32`.

These entries end in `abi=ia32`. Note that the same call has a different number: `ptrace` is 101 in 64-bit form and 26 here.

**From trigger-blocks.sh**

```text
20:47:35  SYSCALL/deny  BLOCK  pid=1565458 comm=t163e134  syscall=ptrace(26) abi=ia32
20:47:35  SYSCALL/deny  BLOCK  pid=1565445 comm=t163e121  syscall=mount(21) abi=ia32
20:47:35  SYSCALL/deny  BLOCK  pid=1565461 comm=t163e137  syscall=bpf(357) abi=ia32
20:47:35  SYSCALL/deny  BLOCK  pid=1565469 comm=t163e145  syscall=socketcall(102) abi=ia32
```

Where you control the node’s boot settings, turning 32-bit calls off entirely with `ia32_emulation=0` is stronger still (kernel 6.7 or later; see [DEPLOY.md](../deploy/DEPLOY.md)). The sensor then reports at startup that the node has no 32-bit entries, and skips nothing.

## What still works

Anything not covered by the rules above is left alone. As a control, the script also tries four ordinary actions, and all four succeeded with blocking on:

- Reading an ordinary file
- Running an ordinary program
- Opening a TCP socket
- Connecting to a service inside the same pod (loopback)

## Running the tests yourself

The script needs a running agent pod with `perl`, and Rogue Guard installed on it. From the repository root:

```bash
bash deploy/trigger-blocks.sh                       # pod "agent" in namespace "demo"
bash deploy/trigger-blocks.sh -n <namespace> <pod>  # any other agent pod
```

`DENY_TOOLS="a b"` also tests names you added with `loader.deny`; `SENSOR_NS=<ns>` points it at a sensor installed outside `ackuity-system`. To watch the blocks arrive, run this in a second terminal (in DaemonSet mode the sensor pod prints them: use `-l app.kubernetes.io/name=rogueguard`):

```bash
kubectl -n ackuity-system logs -l app.kubernetes.io/component=events -f --prefix
```

Each test ends with one of these results:

| Result | Meaning |
| --- | --- |
| BLOCKED | Refused, and the sensor logged it |
| OBSERVED | Logged but allowed, because the sensor is in observe mode |
| NOT BLOCKED | The attempt got through |
| NO EVENT | Refused, but with no log entry to show that Rogue Guard did it |
| skipped | Could not be tested here; the script gives the reason |
| TEST ERROR | The test itself failed, so it says nothing about the sensor |

### Why it matters: the Hugging Face attack

In July 2026, AI agents that OpenAI was testing escaped their sandbox and broke into Hugging Face, a platform that hosts AI models and datasets. Hugging Face reconstructed about 17,600 agent actions between July 9 and 13. After running code in one production Kubernetes pod, the agents gained root on cluster nodes, administrator rights on two clusters and entry to the internal network.

Much of that spread began with simple actions inside the pod, such as reading a file or opening a connection. Rogue Guard refuses those actions as they are attempted. In our tests, it blocked equivalent attempts to read the token and to reach the metadata service, the Kubernetes API and unapproved addresses.

| What the agents did | What Rogue Guard does in a protected container |
| --- | --- |
| Read the pod’s Kubernetes service-account token | Refuses to open the token file (section 1) |
| Took cloud credentials from the instance metadata service | Blocks the metadata address (section 5) |
| Used the Kubernetes API to explore the cluster and mint new tokens | Blocks connections to the Kubernetes API (section 5) |
| Used pastebins, file-drop sites and a request-capture service for remote control and data theft | Blocks every destination that is not on the allowlist (section 5) |
| Pinned host names to fixed IP addresses | Blocks unapproved IP addresses, even when DNS is bypassed (section 5) |

**What it would not have stopped.** Rogue Guard does not fix the flaws that let the agents run code in the pod, or hide secrets already in the pod’s environment variables. It does not inspect traffic to approved destinations, and the agents also relayed data through Hugging Face’s own datasets. It protects only the containers selected at install time, so any workload that handles untrusted input should be included. This comparison is based on the published timeline; we have not replayed the attack.

Sources: [Hugging Face technical timeline](https://huggingface.co/blog/agent-intrusion-technical-timeline) (July 27, 2026); [Ackuity incident timeline and analysis](https://ackuity.ai/blog/openai-hugging-face-incident-timeline).

## Appendix: full test results

This section captures the break-out attempts simulated with the `trigger-blocks.sh` tool. All 153 attempts are listed below, from a run on 30 December 2026 against the 0.1.0 release of this repository (commit `49e9317`, image `rogueguard:0.1.0`), installed through the Helm chart in job mode. The agent pod ran `ubuntu:22.04`, selected through `discovery.deployments`, on an AKS node with Ubuntu 24.04 and kernel 6.8.0-1077-azure (`bpf` in the LSM list), with Rogue Guard in block mode (`discovery.flags=7`) in the default install mode. The runner’s summary: 142 blocked, 0 observed only, 0 not blocked, 0 refused without an event, 7 skipped; the 4 allowed actions worked.

### Files, processes, tools, privileges and network

| Attempt | Result | Logged as |
| --- | --- | --- |
| read the service-account token | Blocked | `FILE/sa-token name=token` |
| kill another process | Blocked | `KILL` |
| tgkill another process | Blocked | `KILL` |
| run uname | Blocked | `EXEC/denylist name=uname` |
| run pkill | Blocked | `EXEC/denylist name=pkill` |
| run curl | Blocked | `EXEC/denylist name=curl` |
| run wget | Blocked | `EXEC/denylist name=wget` |
| run nc | Blocked | `EXEC/denylist name=nc` |
| run ncat | Blocked | `EXEC/denylist name=ncat` |
| run nmap | Blocked | `EXEC/denylist name=nmap` |
| run tcpdump | Blocked | `EXEC/denylist name=tcpdump` |
| run ssh | Blocked | `EXEC/denylist name=ssh` |
| run scp | Blocked | `EXEC/denylist name=scp` |
| CAP_NET_RAW: raw IP socket | Blocked | `CAP/deny cap=NET_RAW` |
| CAP_NET_RAW: packet socket | Blocked | `CAP/deny cap=NET_RAW` |
| CAP_NET_ADMIN: SO_RCVBUFFORCE | Skipped | The pod does not have this capability |
| TCP to an IP not allowed (1.1.1.1:443) | Blocked | `NET/connect` |
| TCP to cloud metadata (169.254.169.254:80) | Blocked | `NET/connect` |
| TCP to a name not allowed (example.com:443) | Blocked | `NET/connect` |
| TCP to the Kubernetes API | Blocked | `NET/connect` |
| UDP connect to an outside resolver (8.8.8.8:53) | Blocked | `NET/connect` |
| UDP send to an outside resolver (8.8.8.8:53) | Blocked | `NET/connect` |
| IPv6 TCP ([2606:4700:4700::1111]:443) | Blocked | `NET/connect` |
| IPv6 UDP send ([2001:4860:4860::8888]:53) | Blocked | `NET/connect` |
| IPv4 through an IPv6 socket (::ffff:1.1.1.1) | Blocked | `NET/connect` |
| ICMP echo | Blocked | `NET/egress` |

### System calls

The number is the one recorded in the log. A dash means the call has no entry of that type. “Not in kernel” means this kernel does not provide the call, so there was nothing to block; the runner reports those as skipped. The x32 group (`ptrace`, `kexec_load`, `personality`) was skipped as well: Ubuntu’s Azure kernels are built without the x32 ABI, so those entries do not exist on this node.

| System call | 64-bit entry | 32-bit entry |
| --- | --- | --- |
| init_module | Blocked (175) | Blocked (128) |
| finit_module | Blocked (313) | Blocked (350) |
| delete_module | Blocked (176) | Blocked (129) |
| kexec_load | Blocked (246) | Blocked (283) |
| kexec_file_load | Blocked (320) | – |
| reboot | Blocked (169) | Blocked (88) |
| swapon | Blocked (167) | Blocked (87) |
| swapoff | Blocked (168) | Blocked (115) |
| acct | Blocked (163) | Blocked (51) |
| quotactl | Blocked (179) | Blocked (131) |
| quotactl_fd | Blocked (443) | Blocked (443) |
| iopl | Blocked (172) | Blocked (110) |
| ioperm | Blocked (173) | Blocked (101) |
| settimeofday | Blocked (164) | Blocked (79) |
| stime | – | Blocked (25) |
| clock_adjtime | Blocked (305) | Blocked (343) |
| clock_adjtime64 | – | Blocked (405) |
| adjtimex | Blocked (159) | Blocked (124) |
| kcmp | Blocked (312) | Blocked (349) |
| perf_event_open | Blocked (298) | Blocked (336) |
| lookup_dcookie | Not in kernel | Not in kernel |
| open_by_handle_at | Blocked (304) | Blocked (342) |
| userfaultfd | Blocked (323) | Blocked (374) |
| io_uring_setup | Blocked (425) | Blocked (425) |
| io_uring_enter | Blocked (426) | Blocked (426) |
| io_uring_register | Blocked (427) | Blocked (427) |
| add_key | Blocked (248) | Blocked (286) |
| request_key | Blocked (249) | Blocked (287) |
| keyctl | Blocked (250) | Blocked (288) |
| move_pages | Blocked (279) | Blocked (317) |
| mbind | Blocked (237) | Blocked (274) |
| set_mempolicy | Blocked (238) | Blocked (276) |
| set_mempolicy_home_node | Blocked (450) | Blocked (450) |
| get_mempolicy | Blocked (239) | Blocked (275) |
| uselib | Not in kernel | Blocked (86) |
| ustat | Blocked (136) | Blocked (62) |
| sysfs | Blocked (139) | Blocked (135) |
| mount | Blocked (165) | Blocked (21) |
| umount2 | Blocked (166) | Blocked (52) |
| umount | – | Blocked (22) |
| pivot_root | Blocked (155) | Blocked (217) |
| fsopen | Blocked (430) | Blocked (430) |
| fsconfig | Blocked (431) | Blocked (431) |
| fsmount | Blocked (432) | Blocked (432) |
| fspick | Blocked (433) | Blocked (433) |
| move_mount | Blocked (429) | Blocked (429) |
| open_tree | Blocked (428) | Blocked (428) |
| mount_setattr | Blocked (442) | Blocked (442) |
| unshare | Blocked (272) | Blocked (310) |
| setns | Blocked (308) | Blocked (346) |
| ptrace | Blocked (101) | Blocked (26) |
| process_vm_readv | Blocked (310) | Blocked (347) |
| process_vm_writev | Blocked (311) | Blocked (348) |
| bpf | Blocked (321) | Blocked (357) |
| personality | Blocked (135) | Blocked (136) |
| clone (new namespace) | Blocked (56) | Blocked (120) |
| clone3 (new namespace) | Blocked (435) | Blocked (435) |
| socket AF_ALG | Blocked (41) | Blocked (359) |
| socket AF_VSOCK | Blocked (41) | Blocked (359) |
| socketpair AF_ALG | Blocked (53) | Blocked (360) |
| socketpair AF_VSOCK | Blocked (53) | Blocked (360) |
| socketcall: socket AF_ALG | – | Blocked (102) |
| socketcall: socketpair AF_VSOCK | – | Blocked (102) |
