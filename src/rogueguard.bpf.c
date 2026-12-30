// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * rogueguard.bpf.c  —  Ackuity BPF-LSM agent sensor
 *
 * Licensed "Dual MIT/GPL": reusable under MIT; the GPL option is what lets the
 * kernel load this program's GPL-only helpers / LSM hooks. See LICENSING.md.
 *
 * Two attachment paths over the SAME detection logic:
 *
 *   - lsm/...            : enforce-capable. Can return -EPERM to BLOCK. Requires
 *                          BPF-LSM (kernel >= 5.7, 'bpf' in the lsm= boot list).
 *   - fentry/security_...: observe-only. Attaches WITHOUT BPF-LSM; logs the same
 *                          events but cannot deny.
 *
 * The userspace loader detects BPF-LSM and enables exactly one set:
 *   BPF-LSM present -> lsm/... (block or observe, per --mode)
 *   BPF-LSM absent  -> fentry/... (observe only)
 *
 * Actions covered (confined cgroups only: a registered cgroup, normally a
 * pod's, and everything under it, also cgroups created later):
 *   1. read of the K8s service-account token           -> file_open
 *   2. killing a process outside the agent's own group  -> task_kill
 *   3. exec of a denylisted tool (uname, curl, pkill...) -> bprm_check
 *   4. network egress policy: a DNS-aware domain allowlist -> cgroup hooks
 *      (connect4/6, sendmsg4/6, cgroup_skb ingress/egress) attached to each
 *      registered cgroup, so every container under it is covered; see the
 *      network section at the end of this file
 *   5. dangerous syscalls (module load, kexec, mount, ptrace, bpf, io_uring,
 *      keyctl, new namespaces, AF_ALG/AF_VSOCK sockets ...) -> fmod_ret on
 *      the __x64_sys_* entry points. Seccomp-equivalent deny (-EPERM before
 *      the syscall body runs) that needs no BPF-LSM and no pod restart.
 *   6. use of CAP_NET_ADMIN / CAP_NET_RAW (iptables changes, raw sockets,
 *      spoofed packets)                                -> lsm/capable
 */
#include "vmlinux.h"
#include "vmlinux_compat.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define EPERM     1
#define AF_INET   2
#define AF_INET6  10
#define NAME_LEN  16

/*
 * Char arrays, not C string literals. Clang puts literals in .rodata.str1.1,
 * which Ubuntu 22.04 libbpf cannot relocate (bad map relo / skipping section).
 */
char LICENSE[] SEC("license") = {
	'D', 'u', 'a', 'l', ' ', 'M', 'I', 'T', '/', 'G', 'P', 'L', '\0'
};
static const char k_token[6] SEC(".rodata") = {
	't', 'o', 'k', 'e', 'n', '\0'
};
static const char k_svcacct[15] SEC(".rodata") = {
	's', 'e', 'r', 'v', 'i', 'c', 'e', 'a', 'c', 'c', 'o', 'u', 'n', 't', '\0'
};

/* ------------------------------------------------------------------ config */

/* 0 = observe (log only), 1 = block. Set from userspace before load. Only the
 * lsm/... path honours block; the fentry/... path always observes. */
const volatile int enforce_mode = 1;
/* Same, for the syscall denylist. fmod_ret can deny without BPF-LSM, so this
 * follows --mode alone. */
const volatile int syscall_enforce = 1;
/* Same, for the network hooks. cgroup programs can deny without BPF-LSM, so
 * this also follows --mode alone. */
const volatile int net_enforce = 1;

/*
 * Per-cgroup flags, part of the agent_cgroups value. A layer blocks only when
 * its flag is set here AND the matching global above is on; 0 = observe every
 * layer. Userspace changes a cgroup's mode with a plain map write.
 */
#define AG_ENFORCE_ACTIONS	1
#define AG_ENFORCE_SYSCALL	2
#define AG_ENFORCE_NET		4
/* the cgroup and everything under it are left alone although an ancestor is
 * confined (a helper container in the pod that keeps its own egress) */
#define AG_SKIP			8

/* value of agent_cgroups: the flags, and the registered cgroup this entry
 * descends from (itself for a registered one), so userspace can release a
 * whole tree and an event names the pod a container belongs to */
struct ag_cg {
	__u64 root;
	__u8 flags;
};

/* keyed by the exact cgroup a task runs in: one lookup decides every hook.
 * Holds the registered cgroups and all their descendants (see the cgroup tree
 * section below). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct ag_cg);
} agent_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__uint(key_size, NAME_LEN);
	__uint(value_size, 1);
} exec_denylist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

enum action { ACT_FILE_TOKEN = 1, ACT_KILL, ACT_EXEC_DENY, ACT_CONNECT, ACT_SYSCALL,
	       ACT_EGRESS, ACT_CAP, ACT_DNS_LEARN };

struct event {
	__u32 pid;
	__u32 tgid;
	__u64 cgid;
	__u64 root;      /* registered cgroup that cgid descends from */
	__u32 action;
	__u32 blocked;   /* 1 = denied, 0 = observed/would-block */
	__u32 arg;       /* signal, syscall nr, capability, net reason, fqdn rule */
	__u16 dport;     /* network byte order; network events only */
	__u8  proto;     /* IPPROTO_*; network events only */
	__u8  family;    /* AF_INET / AF_INET6; network events only */
	__u8  daddr[16]; /* IPv4 in the first 4 bytes */
	__u8  abi;       /* ABI_X64 / ABI_IA32 / ABI_X32; syscall events only */
	char  comm[NAME_LEN];
	char  name[NAME_LEN];
};

/* ------------------------------------------------------------------ helpers */

/* entry of the calling task's cgroup, or NULL when it is not confined */
static __always_inline struct ag_cg *agent_flags(__u64 *cgid_out)
{
	__u64 cg = bpf_get_current_cgroup_id();
	if (cgid_out)
		*cgid_out = cg;
	struct ag_cg *v = bpf_map_lookup_elem(&agent_cgroups, &cg);
	if (v && (v->flags & AG_SKIP))
		return NULL;
	return v;
}

/* network layer for this cgroup: 1 enforce, 0 observe, -1 skipped (allow
 * silently). *root gets the registered cgroup. A cgroup with the hooks
 * attached but no map entry keeps the whole-cgroup policy of the global
 * switch. */
static __always_inline int net_on(__u64 cgid, __u64 *root)
{
	struct ag_cg *v = bpf_map_lookup_elem(&agent_cgroups, &cgid);
	*root = cgid;
	if (!v)
		return net_enforce;
	if (v->flags & AG_SKIP)
		return -1;
	*root = v->root;
	return net_enforce && (v->flags & AG_ENFORCE_NET);
}

static __always_inline int streq(const char *a, const char *b, int n)
{
	for (int i = 0; i < n; i++) {
		if (a[i] != b[i])
			return 0;
		if (a[i] == '\0')
			return 1;
	}
	return 1;
}

static __always_inline void read_dname(struct dentry *d, char *dst)
{
	const unsigned char *n = BPF_CORE_READ(d, d_name.name);
	bpf_probe_read_kernel_str(dst, NAME_LEN, n);
}

/* emit one event; returns the block decision (1 if this call should deny) */
/* which syscall entry a syscall event came through; the i386 table has its
 * own numbering, so a consumer needs this before it can name the call */
enum abi { ABI_X64 = 0, ABI_IA32 = 1, ABI_X32 = 2 };

static __always_inline int decide_abi(__u32 act, int enforcing, __u32 arg,
				      __u64 cgid, __u64 root, __u8 flags,
				      const char *nm16, __u8 abi)
{
	int on = act == ACT_SYSCALL ? (syscall_enforce && (flags & AG_ENFORCE_SYSCALL))
				    : (enforce_mode && (flags & AG_ENFORCE_ACTIONS));
	int block = (enforcing && on) ? 1 : 0;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		__u64 id = bpf_get_current_pid_tgid();
		e->tgid = id >> 32;
		e->pid  = (__u32)id;
		e->cgid = cgid;
		e->root = root;
		e->action = act;
		e->blocked = block;
		e->arg = arg;
		e->dport = 0;
		e->proto = 0;
		e->family = 0;
		e->abi = abi;
		__builtin_memset(e->daddr, 0, sizeof(e->daddr));
		bpf_get_current_comm(&e->comm, sizeof(e->comm));
		__builtin_memset(e->name, 0, sizeof(e->name));
		if (nm16)
			__builtin_memcpy(e->name, nm16, NAME_LEN);
		bpf_ringbuf_submit(e, 0);
	}
	return block;
}

static __always_inline int decide(__u32 act, int enforcing, __u32 arg,
				  __u64 cgid, __u64 root, __u8 flags, const char *nm16)
{
	return decide_abi(act, enforcing, arg, cgid, root, flags, nm16, ABI_X64);
}

/* ------------------------------------------------------------- cgroup tree */

/*
 * Userspace registers a cgroup (a pod's) with its existing descendants; these
 * two hooks keep the tree in sync afterwards: a cgroup created under an entry
 * inherits it (a container that restarts gets a new cgroup under the same
 * pod and is confined before its first process runs), a removed one drops
 * out. Only the default hierarchy counts: bpf_get_current_cgroup_id() returns
 * its ids, and a v1 hierarchy's ids may collide with them.
 */
#ifndef container_of
#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - __builtin_offsetof(type, member)))
#endif

static __always_inline int on_default_hierarchy(struct cgroup *cgrp)
{
	return BPF_CORE_READ(cgrp, root, hierarchy_id) == 0;
}

SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(cg_mkdir, struct cgroup *cgrp, const char *path)
{
	if (!on_default_hierarchy(cgrp))
		return 0;
	struct cgroup_subsys_state *pcss = BPF_CORE_READ(cgrp, self.parent);
	if (!pcss)
		return 0;
	struct cgroup *parent = container_of(pcss, struct cgroup, self);
	__u64 pid = BPF_CORE_READ(parent, kn, id);
	struct ag_cg *v = bpf_map_lookup_elem(&agent_cgroups, &pid);
	if (!v)
		return 0;
	__u64 id = BPF_CORE_READ(cgrp, kn, id);
	bpf_map_update_elem(&agent_cgroups, &id, v, BPF_ANY);
	return 0;
}

SEC("tp_btf/cgroup_rmdir")
int BPF_PROG(cg_rmdir, struct cgroup *cgrp, const char *path)
{
	if (!on_default_hierarchy(cgrp))
		return 0;
	__u64 id = BPF_CORE_READ(cgrp, kn, id);
	bpf_map_delete_elem(&agent_cgroups, &id);
	return 0;
}

/* -------------------------------------------------------- detection (shared) */

/* .../serviceaccount/token (parent dir, grandparent dir or mountpoint is
 * "serviceaccount") */
static __always_inline int match_token(struct file *file, char nm[NAME_LEN])
{
	struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
	if (!d)
		return 0;
	char name[NAME_LEN] = {};
	read_dname(d, name);
	if (!streq(name, k_token, 6))
		return 0;

	struct dentry *p = BPF_CORE_READ(d, d_parent);
	struct dentry *g = BPF_CORE_READ(p, d_parent);
	char pn[NAME_LEN] = {}, gn[NAME_LEN] = {}, mn[NAME_LEN] = {};
	read_dname(p, pn);
	read_dname(g, gn);
	/* Kubelet mounts the token as its own tmpfs on .../serviceaccount, so the
	 * dentry walk ends at that tmpfs root ("/"); check the mountpoint too. */
	struct vfsmount *vm = BPF_CORE_READ(file, f_path.mnt);
	struct mount *m = (void *)vm - bpf_core_field_offset(struct mount, mnt);
	read_dname((struct dentry *)BPF_CORE_READ(m, mnt_mountpoint), mn);
	if (streq(pn, k_svcacct, 15) || streq(gn, k_svcacct, 15) ||
	    streq(mn, k_svcacct, 15)) {
		__builtin_memset(nm, 0, NAME_LEN);
		__builtin_memcpy(nm, k_token, 6);
		return 1;
	}
	return 0;
}

static __always_inline int match_kill(struct task_struct *p, int sig)
{
	if (sig == 0)
		return 0;
	__u32 my  = bpf_get_current_pid_tgid() >> 32;
	__u32 tgt = BPF_CORE_READ(p, tgid);
	return tgt != my;
}

static __always_inline int match_exec(struct linux_binprm *bprm, char base[NAME_LEN])
{
	const char *fname = BPF_CORE_READ(bprm, filename);
	char buf[64] = {};
	bpf_probe_read_kernel_str(buf, sizeof(buf), fname);

	/* Find the basename offset, then copy it straight from the kernel string.
	 * Writing b[bi++] in the scan loop makes clang OR the index into the stack
	 * pointer, which the verifier rejects. */
	__u32 start = 0;
#pragma unroll
	for (int i = 0; i < 63; i++) {
		char ch = buf[i];
		if (ch == '\0')
			break;
		if (ch == '/')
			start = i + 1;
	}
	char b[NAME_LEN] = {};
	bpf_probe_read_kernel_str(b, sizeof(b), fname + start);
	if (bpf_map_lookup_elem(&exec_denylist, b)) {
		__builtin_memcpy(base, b, NAME_LEN);
		return 1;
	}
	return 0;
}

/* Turn a block decision into a hook return value without a negate.
 * clang compiles `block ? -EPERM : 0` on a known 0/1 value to BPF_NEG, and a
 * verifier that checks the LSM return range (6.12; Ubuntu's 6.8 carries it)
 * but does not track BPF_NEG (before 6.17) then sees an unknown scalar at exit
 * and refuses the load. The asm hides the 0/1 range, so clang branches and
 * each path returns a constant. */
static __always_inline int verdict(int block)
{
	asm volatile("" : "+r"(block));
	if (block)
		return -EPERM;
	return 0;
}

/* ------------------------------------------------- enforce path (lsm) ------ */

SEC("lsm/file_open")
int BPF_PROG(guard_file_open, struct file *file)
{
	__u64 c; char nm[NAME_LEN];
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (match_token(file, nm))
		return verdict(decide(ACT_FILE_TOKEN, 1, 0, c, fl->root, fl->flags, nm));
	return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(guard_task_kill, struct task_struct *p, struct kernel_siginfo *info,
	     int sig, const struct cred *cred)
{
	__u64 c;
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (match_kill(p, sig))
		return verdict(decide(ACT_KILL, 1, (__u32)sig, c, fl->root, fl->flags, 0));
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(guard_exec, struct linux_binprm *bprm)
{
	__u64 c; char b[NAME_LEN];
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (match_exec(bprm, b))
		return verdict(decide(ACT_EXEC_DENY, 1, 0, c, fl->root, fl->flags, b));
	return 0;
}

/* ----------------------------------- observe path (fentry/security_*) ------ */
/* Attaches without BPF-LSM; logs would-block events but cannot deny.         */

SEC("fentry/security_file_open")
int BPF_PROG(obs_file_open, struct file *file)
{
	__u64 c; char nm[NAME_LEN];
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (match_token(file, nm))
		decide(ACT_FILE_TOKEN, 0, 0, c, fl->root, fl->flags, nm);
	return 0;
}

SEC("fentry/security_task_kill")
int BPF_PROG(obs_task_kill, struct task_struct *p, struct kernel_siginfo *info,
	     int sig, const struct cred *cred)
{
	__u64 c;
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (match_kill(p, sig))
		decide(ACT_KILL, 0, (__u32)sig, c, fl->root, fl->flags, 0);
	return 0;
}

SEC("fentry/security_bprm_check")
int BPF_PROG(obs_exec, struct linux_binprm *bprm)
{
	__u64 c; char b[NAME_LEN];
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (match_exec(bprm, b))
		decide(ACT_EXEC_DENY, 0, 0, c, fl->root, fl->flags, b);
	return 0;
}

/* ------------- syscall denylist (fmod_ret/__x64_sys_*, __ia32_*, x32) --- */
/*
 * A non-zero return from an fmod_ret program skips the syscall body and
 * becomes the syscall's return value, so returning -EPERM behaves like a
 * seccomp SCMP_ACT_ERRNO(EPERM) rule. Only syscalls on the kernel's
 * error-injection list can be hooked; the loader disables any program whose
 * target is missing on the running kernel.
 *
 * A 64-bit process can also enter the kernel through the 32-bit ABI
 * (int $0x80, 32-bit sysenter), which dispatches to separate __ia32_*
 * functions, and through the x32 ABI, which reuses __x64_sys_* except for a
 * few __x64_compat_sys_* entries. Every denied syscall is therefore hooked at
 * each entry it has. The 32-bit targets follow the kernel's
 * arch/x86/entry/syscalls/syscall_32.tbl, NOT the 64-bit names: some calls go
 * to compat_sys_* or *_time32 variants, and a few (socketcall, stime, the old
 * umount) exist only there. Check that table when adding a syscall.
 *
 * Event arg = the number as the caller passed it (orig_ax); event abi says
 * which table it belongs to (the i386 table has its own numbering).
 */

#define CLONE_NEWTIME	0x00000080	/* clone3/unshare only; CSIGNAL bit in clone */
#define CLONE_NEWNS	0x00020000
#define CLONE_NEWCGROUP	0x02000000
#define CLONE_NEWUTS	0x04000000
#define CLONE_NEWIPC	0x08000000
#define CLONE_NEWUSER	0x10000000
#define CLONE_NEWPID	0x20000000
#define CLONE_NEWNET	0x40000000
#define CLONE_NEW_ANY	(CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | \
			 CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)

#define AF_ALG		38
#define AF_VSOCK	40

#define CAP_SYS_ADMIN	21

/*
 * Caller holds CAP_SYS_ADMIN in the initial user namespace. Inside the agent
 * cgroup that is only the container runtime: for `kubectl exec`, runc joins
 * the cgroup first and then calls setns()/keyctl() before handing over. Real
 * seccomp is installed after that setup, so exempting it matches seccomp
 * semantics; a non-privileged container cannot hold this capability.
 */
static __always_inline int host_admin(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	const struct cred *cr = BPF_CORE_READ(t, cred);
	if (BPF_CORE_READ(cr, user_ns, level) != 0)
		return 0;
	/* kernel_cap_t is u64 since 6.3 and u32[2] before; same 8 bytes on LE */
	__u64 eff = 0;
	bpf_core_read(&eff, sizeof(eff), &cr->cap_effective);
	return (eff >> CAP_SYS_ADMIN) & 1;
}

static __always_inline long deny_syscall(const struct pt_regs *regs, __u8 abi)
{
	__u64 c;
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (host_admin())
		return 0;
	__u32 nr = BPF_CORE_READ(regs, orig_ax);
	return verdict(decide_abi(ACT_SYSCALL, 1, nr, c, fl->root, fl->flags, 0, abi));
}

/* deny unconditionally: the 64-bit entry, one 32-bit entry function, or both */
#define DENY_X64(sc)							\
SEC("fmod_ret/__x64_sys_" #sc)						\
long BPF_PROG(deny_##sc, const struct pt_regs *regs)			\
{									\
	return deny_syscall(regs, ABI_X64);				\
}

#define DENY_IA32(sc, entry)						\
SEC("fmod_ret/__ia32_" #entry)						\
long BPF_PROG(deny32_##sc, const struct pt_regs *regs)			\
{									\
	return deny_syscall(regs, ABI_IA32);				\
}

#define DENY_SYSCALL(sc)	DENY_X64(sc) DENY_IA32(sc, sys_##sc)

/* the 32-bit entry is a compat_sys_* function */
#define DENY_SYSCALL_COMPAT(sc)	DENY_X64(sc) DENY_IA32(sc, compat_sys_##sc)

/* kernel modules */
DENY_SYSCALL(init_module)
DENY_SYSCALL(finit_module)
DENY_SYSCALL(delete_module)
/* kexec / power / swap / accounting / quotas */
DENY_SYSCALL_COMPAT(kexec_load)
DENY_X64(kexec_file_load)	/* no 32-bit entry */
DENY_SYSCALL(reboot)
DENY_SYSCALL(swapon)
DENY_SYSCALL(swapoff)
DENY_SYSCALL(acct)
DENY_SYSCALL(quotactl)
DENY_SYSCALL(quotactl_fd)
/* raw I/O ports */
DENY_SYSCALL(iopl)
DENY_SYSCALL(ioperm)
/* clock (adjtimex == clock_adjtime(CLOCK_REALTIME)) */
DENY_SYSCALL_COMPAT(settimeofday)
DENY_SYSCALL(clock_adjtime)	/* 32-bit: clock_adjtime64 (405) */
DENY_IA32(clock_adjtime32, sys_clock_adjtime32)	/* 32-bit clock_adjtime (343) */
DENY_X64(adjtimex)
DENY_IA32(adjtimex, sys_adjtimex_time32)
DENY_IA32(stime, sys_stime32)	/* 32-bit only; same effect as settimeofday */
/* kernel introspection / handle-based escapes */
DENY_SYSCALL(kcmp)
DENY_SYSCALL(perf_event_open)
DENY_SYSCALL_COMPAT(lookup_dcookie)
DENY_SYSCALL_COMPAT(open_by_handle_at)
DENY_SYSCALL(userfaultfd)
/* io_uring (bypasses per-syscall hooks) */
DENY_SYSCALL(io_uring_setup)
DENY_SYSCALL(io_uring_enter)
DENY_SYSCALL(io_uring_register)
/* keyrings */
DENY_SYSCALL(add_key)
DENY_SYSCALL(request_key)
DENY_SYSCALL_COMPAT(keyctl)
/* NUMA / memory policy */
DENY_SYSCALL(move_pages)
DENY_SYSCALL(mbind)
DENY_SYSCALL(set_mempolicy)
DENY_SYSCALL(set_mempolicy_home_node)
DENY_SYSCALL(get_mempolicy)
/* obsolete */
DENY_SYSCALL(uselib)
DENY_SYSCALL_COMPAT(ustat)
DENY_SYSCALL(sysfs)
/* mounts, including the new mount API */
DENY_SYSCALL(mount)
DENY_SYSCALL(umount)		/* umount2(2): kernel entry is sys_umount */
DENY_IA32(oldumount, sys_oldumount)	/* 32-bit umount(2) without flags (22) */
DENY_SYSCALL(pivot_root)
DENY_SYSCALL(fsopen)
DENY_SYSCALL(fsconfig)
DENY_SYSCALL(fsmount)
DENY_SYSCALL(fspick)
DENY_SYSCALL(move_mount)
DENY_SYSCALL(open_tree)
DENY_SYSCALL(mount_setattr)
/* namespaces, cross-process access */
DENY_SYSCALL(unshare)
DENY_SYSCALL(setns)
DENY_SYSCALL_COMPAT(ptrace)
DENY_SYSCALL(process_vm_readv)
DENY_SYSCALL(process_vm_writev)
DENY_SYSCALL(bpf)
DENY_SYSCALL(personality)

/*
 * x32 ABI (CONFIG_X86_X32_ABI; the 64-bit entry with bit 30 set in the
 * number): it shares __x64_sys_* except where the x32 table names a compat
 * entry, which for this denylist is only these two.
 */
SEC("fmod_ret/__x64_compat_sys_ptrace")
long BPF_PROG(denyx32_ptrace, const struct pt_regs *regs)
{
	return deny_syscall(regs, ABI_X32);
}

SEC("fmod_ret/__x64_compat_sys_kexec_load")
long BPF_PROG(denyx32_kexec_load, const struct pt_regs *regs)
{
	return deny_syscall(regs, ABI_X32);
}

/*
 * Conditional denies. The first argument is di on the 64-bit entry and bx on
 * the 32-bit one, where the kernel uses only the low 32 bits; truncate as it
 * does, since the caller may leave garbage in the high half.
 */

/* clone: only when creating new namespaces. flags is the first argument. */
static __always_inline long check_clone(const struct pt_regs *regs, __u64 flags, __u8 abi)
{
	if (!(flags & CLONE_NEW_ANY))
		return 0;
	return deny_syscall(regs, abi);
}

SEC("fmod_ret/__x64_sys_clone")
long BPF_PROG(deny_clone, const struct pt_regs *regs)
{
	return check_clone(regs, BPF_CORE_READ(regs, di), ABI_X64);
}

SEC("fmod_ret/__ia32_compat_sys_ia32_clone")
long BPF_PROG(deny32_clone, const struct pt_regs *regs)
{
	return check_clone(regs, (__u32)BPF_CORE_READ(regs, bx), ABI_IA32);
}

/*
 * clone3: flags is the first u64 of the user struct clone_args. This program
 * cannot fault pages in, so a failed read does not mean the kernel's own copy
 * will fail: a page that is mapped but not resident reads fine there. Deny
 * when the flags cannot be inspected.
 */
static __always_inline long check_clone3(const struct pt_regs *regs, __u64 uargs, __u8 abi)
{
	__u64 flags = 0;
	if (!bpf_probe_read_user(&flags, sizeof(flags), (const void *)uargs) &&
	    !(flags & (CLONE_NEW_ANY | CLONE_NEWTIME)))
		return 0;
	return deny_syscall(regs, abi);
}

SEC("fmod_ret/__x64_sys_clone3")
long BPF_PROG(deny_clone3, const struct pt_regs *regs)
{
	return check_clone3(regs, BPF_CORE_READ(regs, di), ABI_X64);
}

SEC("fmod_ret/__ia32_sys_clone3")
long BPF_PROG(deny32_clone3, const struct pt_regs *regs)
{
	return check_clone3(regs, (__u32)BPF_CORE_READ(regs, bx), ABI_IA32);
}

/* socket: only AF_ALG and AF_VSOCK. family is the first argument. socketpair
 * accepts the same families; block it too so it is not a bypass. */
static __always_inline long check_family(const struct pt_regs *regs, int family, __u8 abi)
{
	if (family != AF_ALG && family != AF_VSOCK)
		return 0;
	return deny_syscall(regs, abi);
}

SEC("fmod_ret/__x64_sys_socket")
long BPF_PROG(deny_socket, const struct pt_regs *regs)
{
	return check_family(regs, (int)BPF_CORE_READ(regs, di), ABI_X64);
}

SEC("fmod_ret/__ia32_sys_socket")
long BPF_PROG(deny32_socket, const struct pt_regs *regs)
{
	return check_family(regs, (int)(__u32)BPF_CORE_READ(regs, bx), ABI_IA32);
}

SEC("fmod_ret/__x64_sys_socketpair")
long BPF_PROG(deny_socketpair, const struct pt_regs *regs)
{
	return check_family(regs, (int)BPF_CORE_READ(regs, di), ABI_X64);
}

SEC("fmod_ret/__ia32_sys_socketpair")
long BPF_PROG(deny32_socketpair, const struct pt_regs *regs)
{
	return check_family(regs, (int)(__u32)BPF_CORE_READ(regs, bx), ABI_IA32);
}

/* socketcall(call, u32 *args), 32-bit only: multiplexes socket (1) and
 * socketpair (8) with the family in args[0]. Unreadable args are denied for
 * the same reason as in check_clone3(). */
#define SOCKETCALL_SOCKET	1
#define SOCKETCALL_SOCKETPAIR	8

SEC("fmod_ret/__ia32_compat_sys_socketcall")
long BPF_PROG(deny32_socketcall, const struct pt_regs *regs)
{
	__u32 call = (__u32)BPF_CORE_READ(regs, bx);
	__u64 uargs = (__u32)BPF_CORE_READ(regs, cx);
	__u32 family = 0;
	if (call != SOCKETCALL_SOCKET && call != SOCKETCALL_SOCKETPAIR)
		return 0;
	if (bpf_probe_read_user(&family, sizeof(family), (const void *)uargs))
		return deny_syscall(regs, ABI_IA32);
	return check_family(regs, (int)family, ABI_IA32);
}

/* ------------------------------------------- capabilities (lsm/capable) ---- */
/*
 * CAP_NET_ADMIN would let the agent rewrite the pod's routing and iptables,
 * set SO_MARK or bind transparently; CAP_NET_RAW would let it open raw
 * sockets and forge packets, including fake DNS answers that the learner
 * would otherwise trust. Containers get CAP_NET_RAW by default.
 * The hook only runs when the capability is actually held (commoncap denies
 * first otherwise), so it logs real use only. Needs BPF-LSM; the container
 * runtime is exempt as for the syscall denylist.
 */
#define CAP_NET_ADMIN	12
#define CAP_NET_RAW	13

SEC("lsm/capable")
int BPF_PROG(guard_capable, const struct cred *cred, struct user_namespace *ns,
	     int cap, unsigned int opts)
{
	__u64 c;
	if (cap != CAP_NET_ADMIN && cap != CAP_NET_RAW)
		return 0;
	struct ag_cg *fl = agent_flags(&c);
	if (!fl)
		return 0;
	if (host_admin())
		return 0;
	return verdict(decide(ACT_CAP, 1, (__u32)cap, c, fl->root, fl->flags, 0));
}

/* ------------------------------------------------ network: shared helpers --- */

#define ETH_P_IP	0x0800
#define ETH_P_IPV6	0x86DD
#define F_NO_PREALLOC	1	/* BPF_F_NO_PREALLOC */
#define SK_GET_CREATE	1	/* BPF_SK_STORAGE_GET_F_CREATE */
#define UPDATE_ANY	0	/* BPF_ANY; not in every vmlinux.h */

enum net_reason {
	R_NOT_ALLOWED = 1,	/* destination is neither allowlisted nor learned */
	R_PROTO,		/* not TCP/UDP (ICMP, raw IP) */
	R_RAW_SOCKET,		/* raw socket leaving the pod */
};

/* Static allowlist: --allow proto,cidr,port. LPM data = proto, pad, port,
 * address, so a CIDR is the trailing prefix; port 0 means any port. */
struct lpm4 {
	__u32 prefixlen;
	__u8  proto;
	__u8  pad;
	__u16 port;	/* network byte order */
	__u32 addr;
};

struct lpm6 {
	__u32 prefixlen;
	__u8  proto;
	__u8  pad;
	__u16 port;
	__u8  addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, struct lpm4);
	__type(value, __u8);
} allow4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, struct lpm6);
	__type(value, __u8);
} allow6 SEC(".maps");

/* per-socket flags: packet verdict already logged for this socket */
struct sk_flags {
	__u8 logged;
	__u8 pad[7];
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sk_flags);
} sk_flags_map SEC(".maps");

static __always_inline int static_allow4(__u8 proto, __u16 port, __u32 addr)
{
	struct lpm4 k = { .prefixlen = 64, .proto = proto, .port = port, .addr = addr };
	if (bpf_map_lookup_elem(&allow4, &k))
		return 1;
	k.port = 0;
	return bpf_map_lookup_elem(&allow4, &k) != 0;
}

static __always_inline int static_allow6(__u8 proto, __u16 port, const __u32 *a)
{
	struct lpm6 k = { .prefixlen = 160, .proto = proto, .port = port };
	__builtin_memcpy(k.addr, a, 16);
	if (bpf_map_lookup_elem(&allow6, &k))
		return 1;
	k.port = 0;
	return bpf_map_lookup_elem(&allow6, &k) != 0;
}

static __always_inline int is_loop4(__u32 a)      { return (a & 0xff) == 127; }

static __always_inline int is_loop6(const __u32 *a)
{
	return !a[0] && !a[1] && !a[2] && a[3] == bpf_htonl(1);
}

static __always_inline int is_v4mapped(const __u32 *a)
{
	return !a[0] && !a[1] && a[2] == bpf_htonl(0x0000ffff);
}

/* emit a network event. task = 1 in process context (connect/sendmsg): fill
 * pid/comm; packet hooks may run in softirq, so they leave them empty. */
static __always_inline void net_event(__u32 act, int block, __u32 arg, __u64 cgid,
				      __u64 root, __u8 family, __u8 proto,
				      const void *addr, __u16 port, int task)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	e->pid = 0;
	e->tgid = 0;
	__builtin_memset(e->comm, 0, sizeof(e->comm));
	if (task) {
		__u64 id = bpf_get_current_pid_tgid();
		e->tgid = id >> 32;
		e->pid  = (__u32)id;
		bpf_get_current_comm(&e->comm, sizeof(e->comm));
	}
	e->cgid = cgid;
	e->root = root;
	e->action = act;
	e->blocked = block;
	e->arg = arg;
	e->dport = port;
	e->proto = proto;
	e->family = family;
	__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	if (family == AF_INET6)
		__builtin_memcpy(e->daddr, addr, 16);
	else
		__builtin_memcpy(e->daddr, addr, 4);
	__builtin_memset(e->name, 0, sizeof(e->name));
	bpf_ringbuf_submit(e, 0);
}

/* connect/sendmsg verdict: 1 = allow, 0 = deny (-EPERM to the caller) */
static __always_inline int sock_verdict(__u32 reason, __u8 family, __u8 proto,
					const void *addr, __u16 port)
{
	if (!reason)
		return 1;
	__u64 cg = bpf_get_current_cgroup_id(), root;
	int on = net_on(cg, &root);
	if (on < 0)
		return 1;
	net_event(ACT_CONNECT, on, reason, cg, root, family, proto, addr, port, 1);
	return on ? 0 : 1;
}

/* packet verdict: 1 = pass, 0 = drop; logs once per socket */
static __always_inline int skb_verdict(struct __sk_buff *skb, struct bpf_sock *sk,
				       __u32 reason, __u8 family, __u8 proto,
				       const void *addr, __u16 port)
{
	if (!reason)
		return 1;
	__u64 cg = bpf_skb_cgroup_id(skb), root;
	int on = net_on(cg, &root);
	if (on < 0)
		return 1;
	struct sk_flags *f = bpf_sk_storage_get(&sk_flags_map, sk, 0, SK_GET_CREATE);
	if (!f || !f->logged) {
		if (f)
			f->logged = 1;
		net_event(ACT_EGRESS, on, reason, cg, root, family, proto, addr, port, 0);
	}
	return on ? 0 : 1;
}

/* Parsed outbound packet: L3/L4 addressing after any NAT. */
struct pkt {
	__u32 daddr[4];	/* IPv4 in daddr[0] */
	__u16 dport;
	__u8  proto;
	__u8  family;
};

/* 0 = parsed, -1 = not IPv4/IPv6 or unreadable */
static __always_inline int parse_pkt(struct __sk_buff *skb, struct pkt *p)
{
	__builtin_memset(p, 0, sizeof(*p));
	__u32 l4;
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 vihl;
		if (bpf_skb_load_bytes(skb, 0, &vihl, 1) ||
		    bpf_skb_load_bytes(skb, 9, &p->proto, 1) ||
		    bpf_skb_load_bytes(skb, 16, &p->daddr[0], 4))
			return -1;
		p->family = AF_INET;
		l4 = (vihl & 0x0f) * 4;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		if (bpf_skb_load_bytes(skb, 6, &p->proto, 1) ||
		    bpf_skb_load_bytes(skb, 24, p->daddr, 16))
			return -1;
		p->family = AF_INET6;
		l4 = 40;	/* extension headers count as "not TCP/UDP" */
	} else {
		return -1;
	}
	if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
		__u16 ports[2];
		if (bpf_skb_load_bytes(skb, l4, ports, 4))
			return -1;
		p->dport = ports[1];
	}
	return 0;
}

/* ------------------------------- network: DNS-aware (FQDN) egress allowlist --- */
/*
 * Like Cilium toFQDNs: the agent may connect only to IPs that the configured
 * resolver returned for an allowed name, while the DNS record is valid.
 *
 *   cgroup_skb/ingress: parses DNS responses from --dns resolvers (UDP, src
 *     port 53) BEFORE they are queued to the agent's socket. If the question
 *     matches an allowed name (exact, or *.suffix), every A/AAAA answer is
 *     added to learned4/learned6 with expiry = now + TTL (clamped). Because
 *     this runs before the agent can read the answer, there is no race
 *     between resolving and connecting.
 *   connect4/6, sendmsg4/6: allow loopback, resolver:53, --allow entries and
 *     unexpired learned IPs; everything else gets -EPERM.
 *   cgroup_skb/egress: drops raw-socket and non-TCP/UDP packets (ICMP)
 *     leaving the pod, which the socket hooks do not see.
 *
 * Only answers the sensor itself saw unlock an IP, so DNS-over-HTTPS, a
 * hard-coded IP or a spoofed answer cannot. Wildcards match subdomains only:
 * *.example.com matches a.example.com and a.b.example.com, not example.com.
 * Rules and learned IPs are one policy for every confined cgroup on the node.
 */

#define DNS_NAME_MAX	128	/* wire-format name incl. terminator */
#define DNS_MAX_LABELS	8	/* suffixes tried for wildcard rules */
#define DNS_MAX_ANSWERS	16
#define DNS_PORT	53
#define NS_PER_SEC	1000000000ULL

const volatile __u64 fqdn_min_ttl_ns = 60 * NS_PER_SEC;	/* --fqdn-min-ttl */
const volatile __u64 fqdn_max_ttl_ns = 86400 * NS_PER_SEC;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);	/* resolver IPv4, be32 */
	__type(value, __u8);
} resolvers4 SEC(".maps");

/* allowed names, wire format (len-prefixed labels, lower case), zero padded;
 * value = rule index for logging */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__uint(key_size, DNS_NAME_MAX);
	__uint(value_size, sizeof(__u32));
} fqdn_exact SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__uint(key_size, DNS_NAME_MAX);
	__uint(value_size, sizeof(__u32));
} fqdn_wild SEC(".maps");

struct learned {
	__u64 expires;	/* bpf_ktime_get_ns() */
	__u32 rule;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct learned);
} learned4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__uint(key_size, 16);
	__uint(value_size, sizeof(struct learned));
} learned6 SEC(".maps");

/* per-CPU scratch: names do not fit the 512-byte BPF stack comfortably */
struct dns_scratch {
	__u8 name[DNS_NAME_MAX];
	__u8 key[DNS_NAME_MAX];
	__u8 starts[DNS_MAX_LABELS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dns_scratch);
} scratch SEC(".maps");

static __always_inline int learned_ok(struct learned *l)
{
	return l && l->expires > bpf_ktime_get_ns();
}

static __always_inline __u32 fq_check4(__u8 proto, __u32 addr, __u16 port)
{
	if (is_loop4(addr))
		return 0;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return R_PROTO;
	if (port == bpf_htons(DNS_PORT) && bpf_map_lookup_elem(&resolvers4, &addr))
		return 0;
	if (static_allow4(proto, port, addr))
		return 0;
	if (learned_ok(bpf_map_lookup_elem(&learned4, &addr)))
		return 0;
	return R_NOT_ALLOWED;
}

static __always_inline __u32 fq_check6(__u8 proto, const __u32 *a, __u16 port)
{
	if (is_v4mapped(a))
		return fq_check4(proto, a[3], port);
	if (is_loop6(a))
		return 0;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return R_PROTO;
	if (static_allow6(proto, port, a))
		return 0;
	if (learned_ok(bpf_map_lookup_elem(&learned6, a)))
		return 0;
	return R_NOT_ALLOWED;
}

SEC("cgroup/connect4")
int fq_connect4(struct bpf_sock_addr *ctx)
{
	__u32 addr = ctx->user_ip4;
	__u16 port = (__u16)ctx->user_port;
	__u8 proto = ctx->protocol;
	return sock_verdict(fq_check4(proto, addr, port), AF_INET, proto, &addr, port);
}

SEC("cgroup/connect6")
int fq_connect6(struct bpf_sock_addr *ctx)
{
	__u32 a[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
	__u16 port = (__u16)ctx->user_port;
	__u8 proto = ctx->protocol;
	return sock_verdict(fq_check6(proto, a, port), AF_INET6, proto, a, port);
}

/* unconnected UDP: sendto()/sendmsg() with an address */
SEC("cgroup/sendmsg4")
int fq_sendmsg4(struct bpf_sock_addr *ctx)
{
	__u32 addr = ctx->user_ip4;
	__u16 port = (__u16)ctx->user_port;
	__u8 proto = ctx->protocol;
	return sock_verdict(fq_check4(proto, addr, port), AF_INET, proto, &addr, port);
}

SEC("cgroup/sendmsg6")
int fq_sendmsg6(struct bpf_sock_addr *ctx)
{
	__u32 a[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
	__u16 port = (__u16)ctx->user_port;
	__u8 proto = ctx->protocol;
	return sock_verdict(fq_check6(proto, a, port), AF_INET6, proto, a, port);
}

/* raw sockets and ICMP never pass through connect/sendmsg hooks */
SEC("cgroup_skb/egress")
int fq_egress(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;
	if (!sk)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	struct pkt p;
	if (parse_pkt(skb, &p))
		return 1;
	if (p.family == AF_INET ? is_loop4(p.daddr[0]) : is_loop6(p.daddr))
		return 1;
	__u32 r = 0;
	if (sk->type == SOCK_RAW)
		r = R_RAW_SOCKET;
	else if (p.proto != IPPROTO_TCP && p.proto != IPPROTO_UDP)
		r = R_PROTO;
	return skb_verdict(skb, sk, r, p.family, p.proto, p.daddr, p.dport);
}

struct dns_hdr {
	__u16 id;
	__u16 flags;
	__u16 qdcount;
	__u16 ancount;
	__u16 nscount;
	__u16 arcount;
};

struct dns_rr {		/* fixed part after the owner name; 10 bytes on the wire */
	__u16 type;
	__u16 class;
	__u32 ttl;
	__u16 rdlen;
};

static __always_inline void learn(void *map, const void *key, __u8 family,
				  __u64 now, __u64 ttl, __u32 rule, __u64 cgid, __u64 root)
{
	struct learned *cur = bpf_map_lookup_elem(map, key);
	struct learned v = { .expires = now + ttl, .rule = rule };
	int fresh = !cur || cur->expires <= now;
	if (cur && cur->expires > v.expires)
		v.expires = cur->expires;
	bpf_map_update_elem(map, key, &v, UPDATE_ANY);
	if (fresh)
		net_event(ACT_DNS_LEARN, 0, rule, cgid, root, family, 0, key, 0, 0);
}

/*
 * The parser runs its loops through bpf_loop() (kernel >= 5.17): each callback
 * is verified once instead of once per iteration, which keeps the verifier
 * well under its 1M-instruction limit. Values read back from the shared
 * context are unknown to the verifier, hence the explicit bounds and masks.
 */
/* Keep clang from dropping an index mask it can prove redundant: the verifier
 * cannot see that proof inside a bpf_loop callback and needs the mask. */
#define BARRIER_VAR(v) asm volatile("" : "+r"(v))

struct dns_ctx {
	struct __sk_buff *skb;
	struct dns_scratch *s;
	__u64 now;
	__u64 cgid;
	__u64 root;
	__u32 qoff;	/* question name offset */
	__u32 next;	/* offset of the next length byte in the name */
	__u32 len;	/* name length incl. terminator; 0 = not parsed */
	__u32 nlabels;
	__u32 st;	/* suffix start being copied for a wildcard lookup */
	__u32 off;	/* current answer record offset */
	__u32 ancount;
	__u32 rule;
	__u32 bad;
};

/* question name -> s->name, lower-cased; length bytes are <= 63 so the A-Z
 * fold never touches them */
static long qname_cb(__u32 i, void *data)
{
	struct dns_ctx *c = data;
	__u8 b;
	if (i >= DNS_NAME_MAX)
		return 1;
	if (bpf_skb_load_bytes(c->skb, c->qoff + i, &b, 1)) {
		c->bad = 1;
		return 1;
	}
	if (i == c->next) {
		if (b == 0) {
			c->len = i + 1;
			return 1;
		}
		if (b > 63) {		/* compression in a question: ignore */
			c->bad = 1;
			return 1;
		}
		__u32 l = c->nlabels;
		if (l < DNS_MAX_LABELS) {
			BARRIER_VAR(l);
			c->s->starts[l & (DNS_MAX_LABELS - 1)] = i;
		}
		c->nlabels++;
		c->next = i + 1 + b;
	} else if (b >= 'A' && b <= 'Z') {
		b += 'a' - 'A';
	}
	__u32 idx = i;
	BARRIER_VAR(idx);
	c->s->name[idx & (DNS_NAME_MAX - 1)] = b;
	return 0;
}

/* s->key = s->name[st..len), for a *.suffix lookup */
static long suffix_cb(__u32 j, void *data)
{
	struct dns_ctx *c = data;
	__u32 src = c->st + j;
	if (j >= DNS_NAME_MAX || src >= c->len)
		return 1;
	BARRIER_VAR(j);
	BARRIER_VAR(src);
	c->s->key[j & (DNS_NAME_MAX - 1)] = c->s->name[src & (DNS_NAME_MAX - 1)];
	return 0;
}

/* one answer record: learn it if it is A or AAAA (incl. those reached
 * through a CNAME in the same response) */
static long answer_cb(__u32 a, void *data)
{
	struct dns_ctx *c = data;
	__u32 off = c->off;
	__u8 b;
	if (a >= c->ancount)
		return 1;
	if (bpf_skb_load_bytes(c->skb, off, &b, 1))
		return 1;
	if ((b & 0xC0) == 0xC0) {
		off += 2;		/* compression pointer */
	} else {
		for (__u32 k = 0; k < 64; k++) {
			if (bpf_skb_load_bytes(c->skb, off, &b, 1))
				return 1;
			if (b == 0) {
				off += 1;
				break;
			}
			if ((b & 0xC0) == 0xC0) {
				off += 2;
				break;
			}
			off += 1 + b;
		}
	}
	struct dns_rr rr = {};
	if (bpf_skb_load_bytes(c->skb, off, &rr, 10))
		return 1;
	off += 10;
	__u16 type = bpf_ntohs(rr.type);
	__u16 rdlen = bpf_ntohs(rr.rdlen);
	__u64 ttl = (__u64)bpf_ntohl(rr.ttl) * NS_PER_SEC;
	if (ttl < fqdn_min_ttl_ns)
		ttl = fqdn_min_ttl_ns;
	if (ttl > fqdn_max_ttl_ns)
		ttl = fqdn_max_ttl_ns;
	if (type == 1 && rdlen == 4) {
		__u32 ip4;
		if (bpf_skb_load_bytes(c->skb, off, &ip4, 4))
			return 1;
		learn(&learned4, &ip4, AF_INET, c->now, ttl, c->rule, c->cgid, c->root);
	} else if (type == 28 && rdlen == 16) {
		__u32 ip6[4];
		if (bpf_skb_load_bytes(c->skb, off, ip6, 16))
			return 1;
		learn(&learned6, ip6, AF_INET6, c->now, ttl, c->rule, c->cgid, c->root);
	}
	c->off = off + rdlen;
	return 0;
}

SEC("cgroup_skb/ingress")
int fq_dns_ingress(struct __sk_buff *skb)
{
	if (skb->protocol != bpf_htons(ETH_P_IP))
		return 1;
	__u8 vihl, proto;
	__u32 saddr;
	if (bpf_skb_load_bytes(skb, 0, &vihl, 1) ||
	    bpf_skb_load_bytes(skb, 9, &proto, 1) ||
	    bpf_skb_load_bytes(skb, 12, &saddr, 4))
		return 1;
	if (proto != IPPROTO_UDP || !bpf_map_lookup_elem(&resolvers4, &saddr))
		return 1;
	__u64 cgid = bpf_skb_cgroup_id(skb), root;
	if (net_on(cgid, &root) < 0)
		return 1;	/* a skipped container's answers are not learned */
	__u32 ihl = (vihl & 0x0f) * 4;
	__u16 sport;
	if (bpf_skb_load_bytes(skb, ihl, &sport, 2) || sport != bpf_htons(DNS_PORT))
		return 1;

	__u32 dns = ihl + 8;
	struct dns_hdr h;
	if (bpf_skb_load_bytes(skb, dns, &h, sizeof(h)))
		return 1;
	__u16 flags = bpf_ntohs(h.flags);
	__u16 ancount = bpf_ntohs(h.ancount);
	/* a successful response with one question and some answers */
	if (!(flags & 0x8000) || (flags & 0x000f) || bpf_ntohs(h.qdcount) != 1 || !ancount)
		return 1;

	__u32 zero = 0;
	struct dns_scratch *s = bpf_map_lookup_elem(&scratch, &zero);
	if (!s)
		return 1;
	__builtin_memset(s, 0, sizeof(*s));

	struct dns_ctx c = {
		.skb = skb, .s = s, .qoff = dns + sizeof(h), .ancount = ancount,
	};
	bpf_loop(DNS_NAME_MAX, qname_cb, &c, 0);
	if (c.bad || !c.len)
		return 1;

	__u32 *rule = bpf_map_lookup_elem(&fqdn_exact, s->name);
	if (!rule) {
		/* *.suffix rules: try each suffix after the first label */
		for (__u32 l = 1; l < DNS_MAX_LABELS; l++) {
			if (l >= c.nlabels)
				break;
			c.st = s->starts[l];
			__builtin_memset(s->key, 0, DNS_NAME_MAX);
			bpf_loop(DNS_NAME_MAX, suffix_cb, &c, 0);
			rule = bpf_map_lookup_elem(&fqdn_wild, s->key);
			if (rule)
				break;
		}
	}
	if (!rule)
		return 1;

	c.rule = *rule;
	c.cgid = cgid;
	c.root = root;
	c.now = bpf_ktime_get_ns();
	c.off = c.qoff + c.len + 4;	/* skip QTYPE, QCLASS */
	bpf_loop(DNS_MAX_ANSWERS, answer_cb, &c, 0);
	return 1;	/* never drop DNS; this hook only learns */
}
