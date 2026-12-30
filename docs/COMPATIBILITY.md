# Compatibility

## Requirements

| Requirement | Why | How to check on a node |
|---|---|---|
| **x86_64** | the syscall hooks use the `__x64_sys_*`, `__ia32_*` and `__x64_compat_*` entry points and x86 registers | `uname -m` → `x86_64` |
| **Linux ≥ 5.17** | `bpf_loop()` (5.17) in the DNS answer parser; `bpf_get_current_task_btf()` (5.11), BPF ring buffer (5.8), BPF-LSM (5.7), trampolines for `fentry`/`fmod_ret` and `tp_btf` on `cgroup_mkdir`/`cgroup_rmdir` (5.5) | `uname -r` |
| **BTF** | CO-RE relocations read the running kernel's types at load time | `ls /sys/kernel/btf/vmlinux` |
| **cgroup v2** | the network programs attach to cgroup v2 directories; the discovery code looks under `/sys/fs/cgroup/kubepods*` | `stat -f -c %T /sys/fs/cgroup` → `cgroup2fs` |
| **`bpf` in the active LSM list** (for the action hooks to *block*) | `lsm/*` programs attach only then; otherwise the observe-only `fentry` twins are used | `cat /sys/kernel/security/lsm` contains `bpf` |
| **Error injection** (for the syscall denylist) | `fmod_ret` attaches only to functions on the kernel's error-injection list (`CONFIG_FUNCTION_ERROR_INJECTION`, standard on Ubuntu, Debian, RHEL) | `/sys/kernel/debug/error_injection/list` exists (the loader falls back to kernel BTF when debugfs is absent) |
| **Not in `confidentiality` lockdown** | lockdown forbids BPF from reading kernel memory | `cat /sys/kernel/security/lockdown` |
| **Sensor privileges** | `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_SYS_RESOURCE`, `CAP_NET_ADMIN` (packet programs); host mounts of `/sys/fs/bpf` (a mounted BPF filesystem), `/sys/kernel/btf`, `/sys/kernel/debug`; AppArmor unconfined (the default containerd profile hides `/sys/kernel/security`). The optional events reader needs only `CAP_BPF` and the events pin | see `charts/rogueguard/values.yaml` (`securityContext`, `hostPaths`) |

If `bpf` is missing from the LSM list it has to be added to the kernel command
line (`lsm=lockdown,capability,landlock,yama,apparmor,bpf`) and the node
rebooted; on managed Kubernetes that means a node image that ships it.

## Tested

| Platform | Kernel | BTF | BPF-LSM | Result |
|---|---|---|---|---|
| AKS, Ubuntu 24.04 node image | 6.8.0-azure | yes | yes (`lockdown,capability,landlock,yama,apparmor,bpf`) | all programs pass the verifier and attach; 113 of 117 syscall hooks enabled (`lookup_dcookie` does not exist on 6.8, on either entry; the kernel has no x32 ABI, so its 2 hooks do not apply). Block-mode results from `trigger-blocks.sh` are in [CAPABILITIES.md](CAPABILITIES.md#appendix-full-test-results). |
| GitHub Actions `ubuntu-24.04` runner | 7.0.0-azure | yes | yes (`lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`) | CI load test on every push: all programs load and attach in observe mode; 111 of 117 syscall hooks enabled (`lookup_dcookie` and `uselib` do not exist on 7.0, on either entry; no x32 ABI). |

## Expected to work, not yet verified

Reports through the *Compatibility report* issue template are welcome.

| Platform | Kernel | Notes |
|---|---|---|
| EKS, Amazon Linux 2023 | 6.1 | BTF present; check the LSM list |
| EKS, Bottlerocket | 6.1 / 6.12 | BTF present; check the LSM list and that `/sys/kernel/debug` can be mounted |
| GKE, Container-Optimized OS | 6.1 / 6.6 | BTF present; COS enables the `bpf` LSM on recent milestones, verify per node pool |
| Ubuntu 24.04 self-managed | 6.8 | as AKS above; add `lsm=…,bpf` to GRUB for action-hook enforcement |
| Debian 12 | 6.1 | BTF present |
| RHEL 9 / Rocky 9 / Alma 9 | 5.14 with backports | BTF and BPF-LSM available; `bpf` must be added to `lsm=`; the kernel must carry the `bpf_loop` backport, otherwise the load fails with a hint |

## Not supported

| Platform | Why |
|---|---|
| ARM64 nodes (Graviton, Ampere, Azure Cobalt) | x86-only entry points and registers; the top item on the roadmap below |
| kernels < 5.17 (Ubuntu 22.04's 5.15, RHEL 8) or without BTF (Ubuntu 18.04, CentOS 7) | the DNS answer parser needs `bpf_loop` (5.17): the load fails with `the DNS parser needs bpf_loop (kernel >= 5.17)` and nothing is pinned; before 5.11 helpers are missing as well; no external-BTF support |
| cgroup v1 | network programs and discovery assume cgroup v2 |
| gVisor / Kata / Firecracker sandboxes | the agent's syscalls do not reach the host kernel's hooks |
| node-less runtimes (App Service, Container Apps, Fargate, Cloud Run) | no node to run the install Job or the DaemonSet on |
| `hostNetwork` pods, privileged pods, pods with `CAP_SYS_ADMIN` | see [THREAT-MODEL.md](THREAT-MODEL.md) |
| Windows nodes | Linux only |

## Already handled

- Struct layout differences between kernels: CO-RE relocations.
- BPF-LSM absent: the loader attaches the observe-only `fentry/security_*`
  twins instead of failing.
- Syscalls missing on the running kernel: skipped individually
  (`syscall hook skipped (not on this kernel): …`).
- Syscalls present but without an ftrace site, which `fmod_ret` cannot attach
  to (`perf_event_open` before kernel 5.16, whose `kernel/events/core.c` is
  built without ftrace): skipped individually
  (`syscall hook skipped (no ftrace site, fmod_ret cannot attach): …`). A
  `fmod_ret` attach that fails anyway is skipped and counted, never fatal; the
  `ready` line reports the total as `syscallHooksSkipped`.
- Verifiers that enforce the LSM return range [-4095, 0] (upstream 6.12;
  Ubuntu backported it into its 6.8 kernels, linux-azure since 6.8.0-1022) but
  do not yet track `BPF_NEG` (6.17): every hook returns its verdict through a
  compare-and-branch with a constant on each path (`verdict()`), never through
  a negate the verifier cannot bound.
- `kernel_cap_t` layout change in 6.3: the runtime-exemption check reads the
  capability bytes identically for both layouts.
- `.rodata.str` sections, which older libbpf cannot relocate: strings are
  emitted as char arrays.

## Roadmap for wider coverage (not implemented)

1. **ARM64**: `__arm64_sys_*` hook names and ARM64 register reads next to the
   x86 ones; one image per architecture.
2. **Feature probing at startup**: disable only the missing feature (ring
   buffer, trampolines, BPF-LSM, error injection) instead of failing the load.
3. **Kernels 5.11–5.16**: an unrolled DNS answer parser that does not need
   `bpf_loop`, so Ubuntu 22.04 nodes (5.15) are covered.
4. **Kernels without BTF**: ship BTFHub type files (`btf_custom_path`); reaches
   back to roughly 4.18 for observation.
