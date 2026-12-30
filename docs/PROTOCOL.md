# The `serve` protocol

`rogueguard serve` is the integration point for anything that wants to drive
the sensor: the bundled Kubernetes driver (`cmd/rogueguard-k8s`), a vendor
control-plane agent, or a shell script. It is a line protocol over the process's
standard streams, so a driver needs no shared library, no gRPC and no Go.

| Stream | Content |
|---|---|
| stdin | one command per line, UTF-8, `\n`-terminated |
| stdout | one JSON object per line: a `ready` line first, then `ack`/`status` replies and `event` records |
| stderr | human-readable logs (the startup banner, warnings) |

The Go package [`pkg/serve`](../pkg/serve) implements the client side and is the
reference for the types below.

## Starting

```
rogueguard serve [load options]
```

Load options are the same as `install`: `--mode auto|block|observe` (the
global ceiling), `--dns IPV4` (repeatable; the resolver whose answers are
learned), `--allow-fqdn NAME|*.SUFFIX` (repeatable), `--fqdn-min-ttl SECONDS`,
`--allow proto,cidr,port` (repeatable), `--deny NAME` (repeatable),
`--no-default-denylist`, `--pin-root DIR`, and optionally `--cgroup PATH`
(repeatable) with `--flags 0-7` for cgroups to confine from the start.

`serve` installs a new pinned generation attach-first (see
[ARCHITECTURE.md](ARCHITECTURE.md)), retires older generations, then prints the
ready line:

```json
{"type":"ready","generation":"g1765123456-4321","kernel":"6.8.0-1021-azure","bpfLsm":true,"syscallHooksSkipped":0,"pinRoot":"/sys/fs/bpf/rogueguard","version":"0.3.0"}
```

| Field | Meaning |
|---|---|
| `generation` | the pin directory created by this process, `g<epoch>-<pid>` |
| `kernel` | `uname -r` of the node |
| `bpfLsm` | `true` when the enforce-capable `lsm/*` programs attached. `false` when the node's LSM list lacks `bpf` (the observe-only `fentry` hooks were attached instead) or when the `lsm/*` programs failed to attach (then no action hooks are attached at all). The syscall denylist and the network policy work either way; the capability guard needs `true`. |
| `syscallHooksSkipped` | denylist syscalls not hooked on this kernel: absent, or present without an ftrace site (`perf_event_open` before 5.16), or refused at attach. `0` on current kernels. The other hooks enforce as usual |
| `pinRoot` | where the generation lives |
| `version` | loader version |

## Commands

Tokens are separated by single spaces. A reply is always one line and always
has `"type":"ack"` (or `"status"`), so a driver can match replies to commands in
order. Replies to a command are written before any later event, but events may
arrive at any time between a command and its reply.

| Command | Effect | Reply |
|---|---|---|
| `add <cgroup-path> <flags>` | Confine the cgroup at `<cgroup-path>`, normally a pod's, with the flags byte (below). The entry covers the cgroup and everything under it, the cgroups that exist now and those created later (a container that restarts), and the six network programs are attached to it; the links are pinned under the generation. Repeating `add` for a cgroup already confined only updates the flags of its tree (live map writes). With flags `8` the cgroup is **skipped**: it and everything under it are left alone although an ancestor is confined, for a helper container of the pod that keeps its own egress; nothing is attached. | `{"type":"ack","cmd":"add","ok":true,"path":"<cgroup-path>","cgid":1234,"flags":7}` |
| `del <cgroup-path>` or `del cgid:<n>` | Detach, unpin and forget the cgroup and every entry under it. A path that no longer exists is acknowledged `ok` (the kernel already dropped the links and the entries with the cgroup). | `{"type":"ack","cmd":"del","ok":true,"cgid":1234}` |
| `allow add <proto>,<cidr>,<port>` / `allow del …` | One static allowlist entry in `--allow` syntax. `proto` is `tcp`, `udp` or `any`; `port` `0` means any port. | `{"type":"ack","cmd":"allow","ok":true}` |
| `fqdn add <name>` / `fqdn del <name>` | One domain rule in `--allow-fqdn` syntax: an exact name (`api.openai.com`) or a subdomain wildcard (`*.githubusercontent.com`). Takes effect for the next DNS answer; IPs already learned for a deleted rule stay allowed until their TTL expires. | `{"type":"ack","cmd":"fqdn","ok":true}` |
| `deny add <basename>` / `deny del <basename>` | One exec-denylist entry (program file name, 15 bytes max). | `{"type":"ack","cmd":"deny","ok":true}` |
| `status` | Generation, confined cgroups with flags, link and map entry counts, domain rules and learned IPs. | `{"type":"status","generation":"g…","cgroups":[{"cgid":1234,"flags":7}],"links":6,"allow":3,"deny":12,"fqdn":{"exact":2,"wild":1,"learned":9}}` |
| `ping` | Liveness. | `{"type":"ack","cmd":"ping","ok":true}` |

A failed command answers `"ok":false` with an `error` string, for example
`{"type":"ack","cmd":"add","ok":false,"path":"…","error":"stat: No such file or directory"}`.
An unknown command or an over-long line (more than the 4 KiB buffer) answers
`{"type":"ack","cmd":"?","ok":false,"error":"…"}`. An `ack` may carry a `note`
with non-fatal information.

### Flags byte

| Bit | Name | Layer that blocks when set |
|---|---|---|
| 1 | `AG_ENFORCE_ACTIONS` | action hooks: token read, kill, exec denylist, capability use |
| 2 | `AG_ENFORCE_SYSCALL` | syscall denylist |
| 4 | `AG_ENFORCE_NET` | connect / sendmsg denies and egress drops (DNS answers are learned in every mode) |
| 8 | `AG_SKIP` | none: the cgroup and everything under it are exempt from all three layers and emit no events. Alone, never combined, and only for a cgroup under a confined one |

`0` observes every layer (events are still emitted, with `"blocked":false`).
`7` enforces every layer. A layer blocks only when its flag **and** the global
ceiling (`--mode`) allow it, so a driver that wants per-cgroup control starts
`serve` with `--mode block` and uses the flags.

## Events

Every ring-buffer record is written as it is read:

```json
{"type":"event","tsNs":1765123456789012345,"pid":4242,"tgid":4242,"cgid":1234,"root":1200,"action":"connect","blocked":true,"arg":1,"abi":"x64","reason":"not-allowlisted","proto":"tcp","family":4,"daddr":"1.1.1.1","dport":443,"comm":"python3","name":""}
{"type":"event","tsNs":1765123456789500000,"pid":4250,"tgid":4250,"cgid":1234,"root":1200,"action":"syscall","blocked":true,"arg":136,"abi":"ia32","reason":"personality","proto":"","family":0,"daddr":"","dport":0,"comm":"setarch","name":""}
{"type":"event","tsNs":1765123456790000000,"pid":0,"tgid":0,"cgid":1234,"root":1200,"action":"dns","blocked":false,"arg":0,"abi":"x64","reason":"learn","proto":"udp","family":4,"daddr":"140.82.112.6","dport":0,"comm":"","name":""}
```

| Field | Type | Meaning |
|---|---|---|
| `tsNs` | integer | wall-clock time in nanoseconds when the loader read the record |
| `pid`, `tgid` | integer | thread and thread-group id of the caller; `0` for packet-level events (`egress`, `dns`), which fire outside process context |
| `cgid` | integer | cgroup id of the caller's own cgroup (the inode number of its cgroup directory), normally the container's |
| `root` | integer | cgroup id of the registered cgroup that `cgid` descends from, the one `add` acknowledged (normally the pod's); equal to `cgid` when the caller runs in the registered cgroup itself. The key a driver maps back to a pod |
| `action` | string | `file`, `kill`, `exec`, `connect`, `syscall`, `egress`, `cap`, `dns` |
| `blocked` | boolean | `true` when the operation was denied or the packet dropped; `false` in observe mode (the operation went ahead) |
| `arg` | integer | action-specific number: syscall number for `syscall` (in the table named by `abi`), signal number for `kill`, capability number for `cap`, network reason code for `connect`/`egress`, the domain rule's index for `dns` (its name is in `<pin-root>/events/fqdn_names`) |
| `abi` | string | the syscall entry a `syscall` event came through: `x64`, `ia32` (`int 0x80` or 32-bit `sysenter`; `arg` is then an i386 table number, `personality` is 136 there and 135 on x86_64) or `x32` (the x32 ABI, marker bit removed from `arg`). `x64` on every other event. Name a call from `reason`, or from `arg` only together with `abi` |
| `reason` | string | see the table below |
| `proto` | string | `tcp`, `udp`, or `""` for non-network events |
| `family` | integer | `4` or `6` for network events, else `0` |
| `daddr`, `dport` | string, integer | destination of a network event (the destination at `connect`, the packet's destination at `egress`); for `dns`, the learned IP and `0` |
| `comm` | string | the caller's `comm` (15 bytes), `""` for packet-level events |
| `name` | string | the denylisted basename for `exec`, `token` for `file`, else `""` |

| `action` | `reason` values |
|---|---|
| `connect`, `egress` | `not-allowlisted` (1: not loopback, a resolver, an `--allow` entry or a learned IP), `proto` (2: not TCP/UDP), `raw-socket` (3) |
| `dns` | `learn` (an IP from a resolver answer for an allowed name was stored; `blocked` is always `false`) |
| `syscall` | the syscall name, e.g. `mount`, `personality`, `clone3` |
| `exec` | the denylisted basename, e.g. `curl` |
| `cap` | `NET_ADMIN` or `NET_RAW` |
| `file` | `token` |
| `kill` | the signal number as a string |

The same shape is printed by `rogueguard events --json` from the pinned ring
buffer. The bundled Kubernetes driver re-emits each event with four extra
fields from its pod cache: `namespace`, `pod`, `container` and `agentLabel`.
A JSON Schema for both forms is in [`event.schema.json`](event.schema.json).

Events can be dropped under extreme rates (the ring buffer is 256 KiB); a
driver should treat the stream as best-effort telemetry, not as an audit log
with guaranteed delivery.

## Stopping

`SIGTERM`, `SIGINT` or closing stdin makes `serve` exit `0` **without
uninstalling**: the pins keep the maps, links and therefore the enforcement in
place. A restarted `serve` installs a new generation attach-first and removes
the previous one, so a driver restart has no enforcement gap. Only `rogueguard
uninstall` (or deleting the pin root) removes enforcement.

## Compatibility

Before 1.0 the protocol may change between minor versions; changes are listed
in `CHANGELOG.md`. Drivers should read the `version` field of the ready line and
ignore JSON fields they do not know. Fields added to an event in a later
version are listed in the changelog entry for that version.
