// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * rogueguard.c  —  userspace loader for the Ackuity BPF-LSM agent sensor.
 *
 * GPL-2.0-or-later. Links libbpf (LGPL-2.1 OR BSD-2-Clause) and talks to the BPF
 * program (GPL-2.0-only OR MIT) over the map/ring-buffer ABI. See LICENSING.md.
 *
 * Mode selection:
 *   --mode auto     (default) : BLOCK if BPF-LSM is active, else OBSERVE.
 *   --mode block              : enforce; falls back to observe if BPF-LSM is off.
 *   --mode observe            : log only, deny nothing.
 *
 * Program set is chosen from BPF-LSM availability:
 *   BPF-LSM present -> lsm/ programs (enforce-capable)
 *   BPF-LSM absent  -> fentry/security_* programs (observe only, no deny)
 *
 * The syscall denylist (fmod_ret/__x64_sys_* programs) and the network
 * policy (cgroup programs) do not need BPF-LSM: they block in --mode
 * block/auto and only log in --mode observe.
 *
 * --mode sets the global ceiling. Each confined cgroup also carries a flags
 * byte (AG_ENFORCE_ACTIONS 1, SYSCALL 2, NET 4; 0 = observe) in the
 * agent_cgroups map; a layer blocks only when both its flag and the ceiling
 * are on. The flags are a plain map write, so a cgroup's mode changes without
 * a reload.
 *
 * A cgroup is confined as a tree: registering one (normally a pod's) covers
 * everything under it, including cgroups created later, so a container that
 * restarts under the pod stays confined (the BPF side mirrors cgroup mkdir
 * and rmdir into the map). A cgroup under it added with flags 8 (AG_SKIP) is
 * left alone, for a helper container that keeps its own egress.
 *
 * Network policy: a DNS-aware allowlist, like Cilium toFQDNs. The agent may
 * connect only to loopback, the --dns resolvers, the --allow entries, and IPs
 * the resolver returned for an --allow-fqdn name (exact, or *.suffix for
 * subdomains) while the DNS record is valid. No proxy is involved.
 *
 * Commands (first argument; options as below):
 *   install    load, attach and PIN everything under --pin-root, then exit.
 *              Enforcement stays in the kernel with no resident process. Each
 *              install is a new generation g<epoch>-<pid>: it attaches first,
 *              then removes older generations, so upgrades and re-scoping have
 *              no gap.
 *   serve      install, then stay resident: agent cgroups, allowlists and the
 *              exec denylist are changed over stdin and every decision is
 *              written to stdout as one JSON object per line (protocol below).
 *              Exiting leaves the pins, and so the enforcement, in place.
 *   uninstall  remove --pin-root; the kernel detaches and frees everything.
 *   status     list installed generations, pinned links and agent cgroups.
 *   events     print events from the pinned ring buffer; needs only CAP_BPF
 *              and the <pin-root>/events directory. --json for JSON lines.
 *   run        (default) load, attach and print events in the foreground;
 *              nothing is pinned, so stopping the process removes the hooks.
 *
 * serve protocol (stdin -> stdout, one line each; stderr carries logs):
 *   first line   {"type":"ready","generation":"g…","kernel":"…","bpfLsm":true,
 *                 "syscallHooksSkipped":0,"pinRoot":"…","version":"…"}
 *   add <cgroup-path> <flags>        confine the cgroup tree with AG_* flags (8 = skip)
 *   del <cgroup-path> | del cgid:<n> release it (and everything under it)
 *   allow add|del <proto>,<cidr>,<port>
 *   fqdn add|del <name>|*.<suffix>
 *   deny add|del <basename>
 *   status | ping
 *   replies      {"type":"ack","cmd":"add","ok":true,...} / {"type":"status",...}
 *   events       {"type":"event","tsNs":…,"action":"connect","blocked":true,...}
 *
 * Usage:
 *   sudo ./rogueguard [install|serve|run] [--mode auto|block|observe] \
 *        [--cgroup /sys/fs/cgroup/.../<agent-pod> ...] [--flags 0-7] \
 *        --dns <resolver-ipv4> [--dns ...] \
 *        [--allow-fqdn api.example.com] [--allow-fqdn '*.example.org' ...] \
 *        [--fqdn-min-ttl SECONDS] [--allow proto,cidr,port ...] \
 *        [--deny <tool> ...] [--no-default-denylist] [--pin-root DIR]
 *   sudo ./rogueguard uninstall|status [--pin-root DIR]
 *   sudo ./rogueguard events [--json] [--pin-root DIR]
 */
#define _GNU_SOURCE		/* nftw() */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "rogueguard.skel.h"

#define NAME_LEN 16
#define MAX_ITEMS 64
#define MAX_LINKS 4096
#define BPF_FS_MAGIC 0xcafe4a11
#define DEFAULT_PIN_ROOT "/sys/fs/bpf/rogueguard"
#define VERSION "0.1.0"
#define MAX_FQDN_RULES 1024
#define FQDN_WIRE_LEN 128	/* DNS_NAME_MAX in rogueguard.bpf.c */

/* agent_cgroups flags byte; must match rogueguard.bpf.c */
#define AG_ENFORCE_ACTIONS	1
#define AG_ENFORCE_SYSCALL	2
#define AG_ENFORCE_NET		4
#define AG_FLAGS_ALL		7
#define AG_SKIP			8

/* agent_cgroups value; must match rogueguard.bpf.c */
struct ag_cg {
	unsigned long long root;	/* registered cgroup this entry descends from */
	unsigned char flags;
};

/* network programs attached to each agent cgroup */
#define SERVE_LINKS 6

enum action { ACT_FILE_TOKEN = 1, ACT_KILL, ACT_EXEC_DENY, ACT_CONNECT, ACT_SYSCALL,
	       ACT_EGRESS, ACT_CAP, ACT_DNS_LEARN };

struct event {
	unsigned int pid, tgid;
	unsigned long long cgid;
	unsigned long long root;
	unsigned int action, blocked, arg;
	unsigned short dport;			/* network byte order */
	unsigned char proto, family;
	unsigned char daddr[16];
	unsigned char abi;			/* ABI_* below; syscall events only */
	char comm[NAME_LEN];
	char name[NAME_LEN];
};

/* informational output: stdout, or stderr under serve (stdout is the protocol) */
static FILE *logout;
#define note(...) fprintf(logout, __VA_ARGS__)

/* events as JSON lines (serve, events --json) instead of the text form */
static int json_events;

static volatile sig_atomic_t stop;
static void on_sigint(int s) { (void)s; stop = 1; }

static const char *action_str(unsigned int a)
{
	switch (a) {
	case ACT_FILE_TOKEN: return "FILE/sa-token";
	case ACT_KILL:       return "KILL";
	case ACT_EXEC_DENY:  return "EXEC/denylist";
	case ACT_CONNECT:    return "NET/connect";
	case ACT_SYSCALL:    return "SYSCALL/deny";
	case ACT_EGRESS:     return "NET/egress";
	case ACT_CAP:        return "CAP/deny";
	case ACT_DNS_LEARN:  return "DNS/learn";
	default:             return "?";
	}
}

/* JSON action names (serve protocol) */
static const char *action_key(unsigned int a)
{
	switch (a) {
	case ACT_FILE_TOKEN: return "file";
	case ACT_KILL:       return "kill";
	case ACT_EXEC_DENY:  return "exec";
	case ACT_CONNECT:    return "connect";
	case ACT_SYSCALL:    return "syscall";
	case ACT_EGRESS:     return "egress";
	case ACT_CAP:        return "cap";
	case ACT_DNS_LEARN:  return "dns";
	default:             return "?";
	}
}

/* x86_64 numbers of the syscalls hooked in rogueguard.bpf.c */
static const struct { int nr; const char *name; } syscall_names[] = {
#define SC(n) { __NR_##n, #n }
	SC(init_module), SC(finit_module), SC(delete_module),
	SC(kexec_load), SC(kexec_file_load), SC(reboot),
	SC(swapon), SC(swapoff), SC(acct), SC(quotactl), SC(quotactl_fd),
	SC(iopl), SC(ioperm), SC(settimeofday), SC(clock_adjtime), SC(adjtimex),
	SC(kcmp), SC(perf_event_open), SC(lookup_dcookie),
	SC(open_by_handle_at), SC(userfaultfd),
	SC(io_uring_setup), SC(io_uring_enter), SC(io_uring_register),
	SC(add_key), SC(request_key), SC(keyctl),
	SC(move_pages), SC(mbind), SC(set_mempolicy),
	SC(set_mempolicy_home_node), SC(get_mempolicy),
	SC(uselib), SC(ustat), SC(sysfs),
	SC(mount), SC(umount2), SC(pivot_root), SC(fsopen), SC(fsconfig),
	SC(fsmount), SC(fspick), SC(move_mount), SC(open_tree), SC(mount_setattr),
	SC(unshare), SC(setns), SC(ptrace),
	SC(process_vm_readv), SC(process_vm_writev), SC(bpf), SC(personality),
	SC(clone), SC(clone3), SC(socket), SC(socketpair),
#undef SC
	/* x32-only numbers (the x32 table entries that are not shared) */
	{ 521, "ptrace" }, { 528, "kexec_load" },
};

/* i386 numbers (arch/x86/entry/syscalls/syscall_32.tbl) of the same syscalls */
static const struct { int nr; const char *name; } syscall_names32[] = {
	{ 21, "mount" }, { 22, "umount" }, { 25, "stime" }, { 26, "ptrace" },
	{ 51, "acct" }, { 52, "umount2" }, { 62, "ustat" }, { 79, "settimeofday" },
	{ 86, "uselib" }, { 87, "swapon" }, { 88, "reboot" }, { 101, "ioperm" },
	{ 102, "socketcall" }, { 110, "iopl" }, { 115, "swapoff" }, { 120, "clone" },
	{ 124, "adjtimex" }, { 128, "init_module" }, { 129, "delete_module" },
	{ 131, "quotactl" }, { 135, "sysfs" }, { 136, "personality" },
	{ 217, "pivot_root" }, { 253, "lookup_dcookie" }, { 274, "mbind" },
	{ 275, "get_mempolicy" }, { 276, "set_mempolicy" }, { 283, "kexec_load" },
	{ 286, "add_key" }, { 287, "request_key" }, { 288, "keyctl" },
	{ 310, "unshare" }, { 317, "move_pages" }, { 336, "perf_event_open" },
	{ 342, "open_by_handle_at" }, { 343, "clock_adjtime" }, { 346, "setns" },
	{ 347, "process_vm_readv" }, { 348, "process_vm_writev" }, { 349, "kcmp" },
	{ 350, "finit_module" }, { 357, "bpf" }, { 359, "socket" },
	{ 360, "socketpair" }, { 374, "userfaultfd" }, { 405, "clock_adjtime64" },
	{ 425, "io_uring_setup" }, { 426, "io_uring_enter" },
	{ 427, "io_uring_register" }, { 428, "open_tree" }, { 429, "move_mount" },
	{ 430, "fsopen" }, { 431, "fsconfig" }, { 432, "fsmount" }, { 433, "fspick" },
	{ 435, "clone3" }, { 442, "mount_setattr" }, { 443, "quotactl_fd" },
	{ 450, "set_mempolicy_home_node" },
};

/* which syscall entry an event came through (struct event abi) */
enum abi { ABI_X64 = 0, ABI_IA32 = 1, ABI_X32 = 2 };
#define NR_X32 0x40000000U	/* the x32 ABI sets bit 30 in the number itself */

static const char *abi_key(unsigned int abi)
{
	return abi == ABI_IA32 ? "ia32" : abi == ABI_X32 ? "x32" : "x64";
}

static const char *syscall_name(unsigned int nr, unsigned int abi)
{
	if (abi == ABI_IA32) {
		for (size_t i = 0; i < sizeof(syscall_names32) / sizeof(syscall_names32[0]); i++)
			if (syscall_names32[i].nr == (int)nr)
				return syscall_names32[i].name;
		return "?";
	}
	nr &= ~NR_X32;
	for (size_t i = 0; i < sizeof(syscall_names) / sizeof(syscall_names[0]); i++)
		if (syscall_names[i].nr == (int)nr)
			return syscall_names[i].name;
	return "?";
}

/* syscall hooks disabled before load or dropped at attach; reported in the ready line */
static int syscall_hooks_skipped;

#define MAX_SYSCALL_HOOKS 256

/*
 * Mark which of the fmod_ret targets have an ftrace site, by streaming the
 * kernel's list of traceable functions (one name per line, module functions
 * carry a " [mod]" suffix). A BPF trampoline attaches to a function without
 * a site by patching its first bytes, which fails with EBUSY when they are
 * not a nop: kernel/events/core.c is built without ftrace before 5.16, so
 * __x64_sys_perf_event_open cannot take fmod_ret there. Returns 0 when no
 * list is readable (then nothing is marked and the caller keeps the hook).
 */
static int mark_traceable(const char *const names[], int found[], int n)
{
	static const char *const paths[] = {
		"/sys/kernel/tracing/available_filter_functions",
		"/sys/kernel/debug/tracing/available_filter_functions",
	};
	FILE *f = NULL;
	for (size_t p = 0; p < sizeof(paths) / sizeof(paths[0]) && !f; p++)
		f = fopen(paths[p], "r");
	if (!f)
		return 0;
	char line[256];
	while (fgets(line, sizeof(line), f)) {
		char *end = strpbrk(line, " \t\n");
		if (end)
			*end = '\0';
		for (int i = 0; i < n; i++)
			if (!found[i] && !strcmp(line, names[i])) {
				found[i] = 1;
				break;
			}
	}
	fclose(f);
	return 1;
}

/*
 * Whether this node accepts 32-bit syscalls at all: make one (getpid, i386
 * number 20) through int $0x80 from a child. With ia32_emulation=0 on the
 * kernel command line, or CONFIG_IA32_EMULATION off, the child dies with
 * SIGSEGV instead.
 */
static void report_ia32(void)
{
#if defined(__x86_64__)
	int st = 0;
	pid_t pid = fork();
	if (pid == 0) {
		long ret;
		asm volatile("int $0x80" : "=a"(ret) : "a"(20)
			     : "r8", "r9", "r10", "r11", "memory", "cc");
		_exit((int)ret > 0 ? 0 : 1);
	}
	if (pid < 0 || waitpid(pid, &st, 0) != pid)
		note("32-bit syscalls: unknown (probe failed)\n");
	else if (WIFSIGNALED(st))
		note("32-bit syscalls: disabled on this node\n");
	else if (WEXITSTATUS(st) == 0)
		note("32-bit syscalls: enabled on this node; covered by the __ia32_* hooks "
		     "(boot with ia32_emulation=0 to remove the entry)\n");
	else
		note("32-bit syscalls: unknown (probe blocked, e.g. by seccomp)\n");
#endif
}

/*
 * Disable fmod_ret programs whose target the kernel cannot hook (syscall
 * compiled out or removed, or present but without an ftrace site), so one
 * such syscall does not fail the whole load. The authority for "present" is
 * the error-injection list (fall back to kernel BTF); for "hookable" the
 * traceable-function list.
 */
static void select_syscall_hooks(struct bpf_object *obj)
{
	static char list[1 << 20];
	size_t n = 0;
	FILE *f = fopen("/sys/kernel/debug/error_injection/list", "r");
	if (f) {
		n = fread(list, 1, sizeof(list) - 1, f);
		fclose(f);
	}
	list[n] = '\0';
	if (!n)
		note("note: error_injection list unreadable; checking syscall hooks "
		     "against kernel BTF only\n");

	struct bpf_program *progs[MAX_SYSCALL_HOOKS];
	const char *names[MAX_SYSCALL_HOOKS];
	int traceable[MAX_SYSCALL_HOOKS] = {0};
	int count = 0;
	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		const char *sec = bpf_program__section_name(prog);
		if (strncmp(sec, "fmod_ret/", 9) || count >= MAX_SYSCALL_HOOKS)
			continue;
		progs[count] = prog;
		names[count] = sec + 9;
		count++;
	}
	int have_trace_list = mark_traceable(names, traceable, count);
	if (!have_trace_list)
		note("note: traceable-function list unreadable; a syscall hook without "
		     "an ftrace site is skipped at attach instead\n");

	int on = 0, off = 0, on64 = 0, on32 = 0, onx32 = 0, off32 = 0, offx32 = 0;
	char skipped32[2048] = "";
	for (int i = 0; i < count; i++) {
		const char *fn = names[i];
		int ia32 = !strncmp(fn, "__ia32_", 7);
		int x32 = !strncmp(fn, "__x64_compat_", 13);
		int ok;
		if (n) {
			/* lines are "<func>\t<type>" */
			char key[96];
			snprintf(key, sizeof(key), "\n%s\t", fn);
			ok = strstr(list, key) != NULL ||
			     (!strncmp(list, key + 1, strlen(key + 1)));
		} else {
			ok = libbpf_find_vmlinux_btf_id(fn, BPF_MODIFY_RETURN) >= 0;
		}
		const char *why = "not on this kernel";
		if (ok && have_trace_list && !traceable[i]) {
			ok = 0;
			why = "no ftrace site, fmod_ret cannot attach";
		}
		bpf_program__set_autoload(progs[i], ok);
		if (ok) {
			on++;
			if (ia32)
				on32++;
			else if (x32)
				onx32++;
			else
				on64++;
		} else if (ia32) {
			/* reported together below: all of them absent means the
			 * kernel has no 32-bit entry at all, which is not a gap */
			size_t used = strlen(skipped32);
			off32++;
			snprintf(skipped32 + used, sizeof(skipped32) - used, " %s", fn);
		} else if (x32) {
			offx32++;
		} else {
			off++;
			note("syscall hook skipped (%s): %s\n", why, fn);
		}
	}
	if (off32 && !on32)
		note("no 32-bit syscall entry points on this kernel\n");
	else if (off32) {
		off += off32;
		note("syscall hook skipped (32-bit entry not on this kernel):%s\n", skipped32);
	}
	if (offx32 && onx32)	/* the x32 ABI exists but one of its entries is missing */
		off += offx32;
	syscall_hooks_skipped += off;
	note("syscall denylist: %d hooks enabled (%d 64-bit, %d 32-bit, %d x32), %d skipped\n",
	     on, on64, on32, onx32, off);
	report_ia32();
}


static const char *net_reason(unsigned int r)
{
	switch (r) {
	case 1:  return "not-allowlisted";
	case 2:  return "not-tcp-udp";
	case 3:  return "raw-socket";
	default: return "?";
	}
}

/* JSON reason names (serve protocol) */
static const char *net_reason_key(unsigned int r)
{
	switch (r) {
	case 1:  return "not-allowlisted";
	case 2:  return "proto";
	case 3:  return "raw-socket";
	default: return "?";
	}
}

static const char *proto_str(unsigned char p)
{
	return p == IPPROTO_TCP ? "tcp" : p == IPPROTO_UDP ? "udp" :
	       p == IPPROTO_ICMP ? "icmp" : p == IPPROTO_ICMPV6 ? "icmp6" : "ip";
}

/* --allow-fqdn patterns in the order they were added; the event arg of a
 * dns event indexes this table */
static const char *fqdn_rules[MAX_FQDN_RULES];
static int n_fqdn;

static const char *rule_name(unsigned int id)
{
	return id < (unsigned int)n_fqdn ? fqdn_rules[id] : "?";
}

/* "API.Example.com." -> "\3api\7example\3com\0", zero padded */
static int fqdn_wire(const char *name, unsigned char out[FQDN_WIRE_LEN])
{
	size_t o = 0;
	memset(out, 0, FQDN_WIRE_LEN);
	while (*name) {
		const char *dot = strchr(name, '.');
		size_t l = dot ? (size_t)(dot - name) : strlen(name);
		if (l == 0 || l > 63 || o + 1 + l + 1 > FQDN_WIRE_LEN)
			return -1;
		out[o++] = (unsigned char)l;
		for (size_t i = 0; i < l; i++) {
			unsigned char c = (unsigned char)tolower((unsigned char)name[i]);
			if (!isalnum(c) && c != '-' && c != '_')
				return -1;
			out[o++] = c;
		}
		if (!dot)
			break;
		name = dot + 1;
	}
	return o ? 0 : -1;
}

/* one JSON string, escaped; s is at most max bytes and may lack a NUL */
static void json_str(FILE *f, const char *s, size_t max)
{
	fputc('"', f);
	for (size_t i = 0; i < max && s[i]; i++) {
		unsigned char ch = (unsigned char)s[i];
		if (ch == '"' || ch == '\\') {
			fputc('\\', f);
			fputc(ch, f);
		} else if (ch < 0x20) {
			fprintf(f, "\\u%04x", ch);
		} else {
			fputc(ch, f);
		}
	}
	fputc('"', f);
}

static void print_event_json(const struct event *e)
{
	struct timespec ts;
	char a[INET6_ADDRSTRLEN] = "", reason[32] = "";
	clock_gettime(CLOCK_REALTIME, &ts);
	if (e->family)
		inet_ntop(e->family == AF_INET6 ? AF_INET6 : AF_INET, e->daddr, a, sizeof(a));
	switch (e->action) {
	case ACT_CONNECT:
	case ACT_EGRESS:
		snprintf(reason, sizeof(reason), "%s", net_reason_key(e->arg));
		break;
	case ACT_SYSCALL:
		snprintf(reason, sizeof(reason), "%s", syscall_name(e->arg, e->abi));
		break;
	case ACT_EXEC_DENY:
		snprintf(reason, sizeof(reason), "%.*s", NAME_LEN, e->name);
		break;
	case ACT_CAP:
		snprintf(reason, sizeof(reason), "%s", e->arg == 12 ? "NET_ADMIN" :
			 e->arg == 13 ? "NET_RAW" : "?");
		break;
	case ACT_FILE_TOKEN:
		snprintf(reason, sizeof(reason), "token");
		break;
	case ACT_KILL:
		snprintf(reason, sizeof(reason), "%u", e->arg);
		break;
	case ACT_DNS_LEARN:
		snprintf(reason, sizeof(reason), "learn");
		break;
	default:
		break;
	}
	printf("{\"type\":\"event\",\"tsNs\":%lld,\"pid\":%u,\"tgid\":%u,\"cgid\":%llu,"
	       "\"root\":%llu,\"action\":\"%s\",\"blocked\":%s,\"arg\":%u,\"abi\":\"%s\",\"reason\":",
	       (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec, e->pid, e->tgid, e->cgid,
	       e->root, action_key(e->action), e->blocked ? "true" : "false",
	       e->arg & ~NR_X32, abi_key(e->abi));
	json_str(stdout, reason, sizeof(reason));
	printf(",\"proto\":\"%s\",\"family\":%u,\"daddr\":\"%s\",\"dport\":%u,\"comm\":",
	       e->family ? proto_str(e->proto) : "",
	       e->family == AF_INET6 ? 6 : e->family == AF_INET ? 4 : 0, a, ntohs(e->dport));
	json_str(stdout, e->comm, NAME_LEN);
	printf(",\"name\":");
	json_str(stdout, e->name, NAME_LEN);
	printf("}\n");
}

static int handle_event(void *ctx, void *data, size_t sz)
{
	const struct event *e = data;
	(void)ctx; (void)sz;
	if (json_events) {
		print_event_json(e);
		return 0;
	}
	char ts[16], extra[128] = "";
	time_t now = time(NULL);
	strftime(ts, sizeof(ts), "%H:%M:%S", localtime(&now));
	if (e->family) {
		char a[INET6_ADDRSTRLEN] = "";
		int v6 = e->family == AF_INET6;
		inet_ntop(v6 ? AF_INET6 : AF_INET, e->daddr, a, sizeof(a));
		if (e->action == ACT_DNS_LEARN)
			snprintf(extra, sizeof(extra), " ip=%s rule=%s", a, rule_name(e->arg));
		else
			snprintf(extra, sizeof(extra), " dst=%s%s%s:%u/%s reason=%s",
				 v6 ? "[" : "", a, v6 ? "]" : "", ntohs(e->dport),
				 proto_str(e->proto), net_reason(e->arg));
	} else if (e->action == ACT_SYSCALL) {
		snprintf(extra, sizeof(extra), " syscall=%s(%u)%s%s", syscall_name(e->arg, e->abi),
			 e->arg & ~NR_X32, e->abi ? " abi=" : "", e->abi ? abi_key(e->abi) : "");
	} else if (e->action == ACT_CAP) {
		snprintf(extra, sizeof(extra), " cap=%s", e->arg == 12 ? "NET_ADMIN" :
			 e->arg == 13 ? "NET_RAW" : "?");
	}
	printf("%s  %-14s  %-11s  pid=%u comm=%-15s cgid=%llu %s%s%s\n",
	       ts, action_str(e->action),
	       e->action == ACT_DNS_LEARN ? "learned" :
	       e->blocked ? "BLOCK" : "observe/would",
	       e->pid, e->comm[0] ? e->comm : "-", e->cgid,
	       e->name[0] ? "name=" : "", e->name, extra);
	return 0;
}

/* --allow proto,cidr,port: proto tcp|udp|any, port 0 = any port, e.g.
 *   tcp,10.0.0.0/16,5432   udp,10.0.0.10,53   any,2001:db8::/32,0
 * del = 1 removes the entry instead. */
struct lpm4 { unsigned int prefixlen; unsigned char proto, pad; unsigned short port; unsigned int addr; };
struct lpm6 { unsigned int prefixlen; unsigned char proto, pad; unsigned short port; unsigned char addr[16]; };

static int set_allow(struct rogueguard_bpf *skel, const char *spec, int del)
{
	char buf[128], *end;
	unsigned char protos[2], one = 1;
	int np = 0;
	if (strlen(spec) >= sizeof(buf))
		goto bad;
	strcpy(buf, spec);
	char *proto_s = strtok(buf, ","), *cidr = strtok(NULL, ","), *port_s = strtok(NULL, ",");
	if (!proto_s || !cidr || !port_s || strtok(NULL, ","))
		goto bad;
	if (!strcmp(proto_s, "tcp") || !strcmp(proto_s, "any"))
		protos[np++] = IPPROTO_TCP;
	if (!strcmp(proto_s, "udp") || !strcmp(proto_s, "any"))
		protos[np++] = IPPROTO_UDP;
	if (!np)
		goto bad;
	long port = strtol(port_s, &end, 10);
	if (*end || port < 0 || port > 65535)
		goto bad;
	long prefix = -1;
	char *slash = strchr(cidr, '/');
	if (slash) {
		*slash = '\0';
		prefix = strtol(slash + 1, &end, 10);
		if (*end || prefix < 0)
			goto bad;
	}
	struct in_addr a4;
	struct in6_addr a6;
	if (inet_pton(AF_INET, cidr, &a4) == 1) {
		if (prefix < 0)
			prefix = 32;
		if (prefix > 32)
			goto bad;
		for (int i = 0; i < np; i++) {
			struct lpm4 k = { .prefixlen = 32 + prefix, .proto = protos[i],
					  .port = htons(port), .addr = a4.s_addr };
			int fd = bpf_map__fd(skel->maps.allow4);
			if (del ? bpf_map_delete_elem(fd, &k) && errno != ENOENT
				: bpf_map_update_elem(fd, &k, &one, BPF_ANY))
				goto fail;
		}
	} else if (inet_pton(AF_INET6, cidr, &a6) == 1) {
		if (prefix < 0)
			prefix = 128;
		if (prefix > 128)
			goto bad;
		for (int i = 0; i < np; i++) {
			struct lpm6 k = { .prefixlen = 32 + prefix, .proto = protos[i],
					  .port = htons(port) };
			memcpy(k.addr, &a6, 16);
			int fd = bpf_map__fd(skel->maps.allow6);
			if (del ? bpf_map_delete_elem(fd, &k) && errno != ENOENT
				: bpf_map_update_elem(fd, &k, &one, BPF_ANY))
				goto fail;
		}
	} else {
		goto bad;
	}
	note("%s %s\n", del ? "allow removed" : "allow", spec);
	return 0;
bad:
	fprintf(stderr, "bad --allow '%s' (want proto,cidr,port e.g. tcp,10.0.0.0/16,443)\n", spec);
	return -1;
fail:
	fprintf(stderr, "--allow %s: %s\n", spec, strerror(errno));
	return -1;
}

static int set_deny(struct rogueguard_bpf *skel, const char *name, int del)
{
	char key[NAME_LEN] = {}; unsigned char one = 1;
	int fd = bpf_map__fd(skel->maps.exec_denylist);
	if (!name[0] || strlen(name) >= NAME_LEN) {
		fprintf(stderr, "bad --deny '%s' (basename, at most %d chars)\n", name, NAME_LEN - 1);
		return -1;
	}
	strncpy(key, name, NAME_LEN - 1);
	if (del ? bpf_map_delete_elem(fd, key) && errno != ENOENT
		: bpf_map_update_elem(fd, key, &one, BPF_ANY)) {
		fprintf(stderr, "--deny %s: %s\n", name, strerror(errno));
		return -1;
	}
	return 0;
}

/* --allow-fqdn NAME or *.SUFFIX. Rules get a stable index for event logging;
 * a removed rule keeps its index, so the table never shrinks. */
static int set_fqdn(struct rogueguard_bpf *skel, const char *pat, int del)
{
	int wild = !strncmp(pat, "*.", 2);
	unsigned char key[FQDN_WIRE_LEN];
	if (fqdn_wire(wild ? pat + 2 : pat, key)) {
		fprintf(stderr, "bad --allow-fqdn '%s' (want name or *.suffix)\n", pat);
		return -1;
	}
	int fd = bpf_map__fd(wild ? skel->maps.fqdn_wild : skel->maps.fqdn_exact);
	if (del) {
		if (bpf_map_delete_elem(fd, key) && errno != ENOENT) {
			fprintf(stderr, "--allow-fqdn %s: %s\n", pat, strerror(errno));
			return -1;
		}
		note("allow fqdn removed %s\n", pat);
		return 0;
	}
	unsigned int id = n_fqdn;
	for (int i = 0; i < n_fqdn; i++)
		if (!strcasecmp(fqdn_rules[i], pat))
			id = i;		/* re-added: keep the old index */
	if (id == (unsigned int)n_fqdn && n_fqdn >= MAX_FQDN_RULES) {
		fprintf(stderr, "--allow-fqdn %s: too many rules (max %d)\n", pat, MAX_FQDN_RULES);
		return -1;
	}
	if (bpf_map_update_elem(fd, key, &id, BPF_ANY)) {
		fprintf(stderr, "--allow-fqdn %s: %s\n", pat, strerror(errno));
		return -1;
	}
	if (id == (unsigned int)n_fqdn)
		fqdn_rules[n_fqdn++] = strdup(pat);
	note("allow fqdn %s\n", pat);
	return 0;
}

/* every link we create, with the name it is pinned under */
static struct bpf_link *links[MAX_LINKS];
static char link_names[MAX_LINKS][96];
static int n_links;

static int add_link(struct bpf_link *l, const char *name)
{
	if (n_links >= MAX_LINKS) {
		bpf_link__destroy(l);
		fprintf(stderr, "too many links\n");
		return -1;
	}
	snprintf(link_names[n_links], sizeof(link_names[0]), "%s", name);
	links[n_links++] = l;
	return 0;
}

static int attach_cg(struct bpf_program *prog, int fd, const char *path,
		     unsigned long long cgid)
{
	char name[96];
	struct bpf_link *l = bpf_program__attach_cgroup(prog, fd);
	if (!l) {
		fprintf(stderr, "attach %s to %s: %s\n", bpf_program__name(prog), path,
			strerror(errno));
		return -1;
	}
	snprintf(name, sizeof(name), "%s@%llu", bpf_program__name(prog), cgid);
	return add_link(l, name);
}

static int is_cgroup_prog(const struct bpf_program *prog)
{
	enum bpf_prog_type t = bpf_program__type(prog);
	return t == BPF_PROG_TYPE_CGROUP_SKB || t == BPF_PROG_TYPE_CGROUP_SOCK_ADDR;
}

/* set when an lsm/ program could not attach under serve (BPF-LSM refused) */
static int lsm_attach_failed;

/* LSM, fentry and fmod_ret programs: attach to their hook (not per cgroup).
 * tolerate_lsm: skip lsm/ programs that fail instead of failing the load.
 * A fmod_ret (syscall denylist) program that fails to attach is always
 * skipped and counted: one unhookable syscall must not leave the node
 * fail-open. */
static int attach_global(struct bpf_object *obj, int tolerate_lsm)
{
	int attach_skipped = 0;
	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		if (!bpf_program__autoload(prog) || is_cgroup_prog(prog))
			continue;
		struct bpf_link *l = bpf_program__attach(prog);
		if (!l) {
			const char *sec = bpf_program__section_name(prog);
			if (!strncmp(sec, "fmod_ret/", 9)) {
				fprintf(stderr, "attach %s: %s; syscall hook skipped\n",
					bpf_program__name(prog), strerror(errno));
				attach_skipped++;
				continue;
			}
			fprintf(stderr, "attach %s: %s (BPF-LSM may be required for lsm/* hooks)\n",
				bpf_program__name(prog), strerror(errno));
			if (tolerate_lsm && !strncmp(sec, "lsm/", 4)) {
				lsm_attach_failed = 1;
				continue;
			}
			return -1;
		}
		if (add_link(l, bpf_program__name(prog)))
			return -1;
	}
	if (attach_skipped) {
		syscall_hooks_skipped += attach_skipped;
		note("syscall denylist: %d hook(s) skipped at attach\n", attach_skipped);
	}
	return 0;
}

/* is 'bpf' in the active LSM list? -> BPF-LSM enforcement is available */
static int bpf_lsm_active(void)
{
	FILE *f = fopen("/sys/kernel/security/lsm", "r");
	if (!f)
		return 0;
	char buf[256] = {0};
	if (!fgets(buf, sizeof(buf), f)) { fclose(f); return 0; }
	fclose(f);
	for (char *p = strtok(buf, ",\n"); p; p = strtok(NULL, ",\n"))
		if (!strcmp(p, "bpf"))
			return 1;
	return 0;
}

static int attach_net(struct rogueguard_bpf *skel, int fd, const char *path,
		      unsigned long long cgid)
{
	return attach_cg(skel->progs.fq_connect4, fd, path, cgid) ||
	       attach_cg(skel->progs.fq_connect6, fd, path, cgid) ||
	       attach_cg(skel->progs.fq_sendmsg4, fd, path, cgid) ||
	       attach_cg(skel->progs.fq_sendmsg6, fd, path, cgid) ||
	       attach_cg(skel->progs.fq_egress,   fd, path, cgid) ||
	       attach_cg(skel->progs.fq_dns_ingress, fd, path, cgid) ? -1 : 0;
}

/* ------------------------------------------------------------ pinned mode */

static const char *pin_root = DEFAULT_PIN_ROOT;

/* ---------------------------------------------------------- cgroup trees */

/* nftw() has no context argument; the loader is single-threaded */
static int walk_map, walk_count;
static struct ag_cg walk_val;

static int walk_cb(const char *p, const struct stat *sb, int flag, struct FTW *ftw)
{
	(void)p;
	if (flag != FTW_D || ftw->level == 0)
		return 0;
	unsigned long long id = sb->st_ino;
	struct ag_cg cur;
	/* a registration nested under this one (a skipped container) keeps its
	 * own entry, and so does everything under it */
	if (!bpf_map_lookup_elem(walk_map, &id, &cur) && cur.root != walk_val.root)
		return 0;
	if (!bpf_map_update_elem(walk_map, &id, &walk_val, BPF_ANY))
		walk_count++;
	return 0;
}

/* Register the cgroup at path as root with flags, and every cgroup under it
 * (cgroup-v2 id == directory inode, as bpf_get_current_cgroup_id()). The BPF
 * side adds cgroups created later. Returns the number of entries, -1 on a
 * failed root write. */
static int tree_register(int map, const char *path, unsigned long long root,
			 unsigned char flags)
{
	walk_map = map;
	walk_val = (struct ag_cg){ .root = root, .flags = flags };
	if (bpf_map_update_elem(map, &root, &walk_val, BPF_ANY))
		return -1;
	walk_count = 1;
	nftw(path, walk_cb, 16, FTW_PHYS);
	return walk_count;
}

/* delete root and every entry that descends from it; returns the count */
static int tree_release(int map, unsigned long long root)
{
	unsigned long long key, next, *del = NULL;
	struct ag_cg v;
	int n = 0, cap = 0, first = 1;
	while (!bpf_map_get_next_key(map, first ? NULL : &key, &next)) {
		first = 0;
		key = next;
		if (bpf_map_lookup_elem(map, &next, &v) || v.root != root)
			continue;
		if (n == cap) {
			cap = cap ? cap * 2 : 64;
			unsigned long long *grown = realloc(del, cap * sizeof(*del));
			if (!grown) {
				free(del);
				return -1;
			}
			del = grown;
		}
		del[n++] = next;
	}
	for (int i = 0; i < n; i++)
		bpf_map_delete_elem(map, &del[i]);
	free(del);
	return n;
}

/* maps whose contents a new generation inherits from the previous one: the
 * learned DNS answers, so an upgrade does not cut off every live destination
 * until the agent resolves again */
static const char *carry_maps[] = { "learned4", "learned6", NULL };

static int rm_cb(const char *p, const struct stat *sb, int flag, struct FTW *ftw)
{
	(void)sb; (void)flag; (void)ftw;
	if (remove(p) && errno != ENOENT) {
		fprintf(stderr, "remove %s: %s\n", p, strerror(errno));
		return -1;
	}
	return 0;
}

static int rm_rf(const char *path)
{
	struct stat st;
	if (lstat(path, &st))
		return errno == ENOENT ? 0 : -1;
	return nftw(path, rm_cb, 16, FTW_DEPTH | FTW_PHYS);
}

static int mkdir_ok(const char *path)
{
	return mkdir(path, 0700) && errno != EEXIST ? -1 : 0;
}

/* pins only work on a BPF filesystem; anything else would vanish or fail */
static int check_bpffs(const char *path)
{
	char parent[PATH_MAX];
	struct statfs fs;
	snprintf(parent, sizeof(parent), "%s", path);
	char *slash = strrchr(parent, '/');
	if (slash && slash != parent)
		*slash = '\0';
	if (statfs(parent, &fs) || (unsigned long)fs.f_type != BPF_FS_MAGIC) {
		fprintf(stderr, "%s is not on a BPF filesystem (mount the host's /sys/fs/bpf)\n",
			parent);
		return -1;
	}
	return 0;
}

/* generation directories g<epoch>-<pid>, newest last when sorted */
static int list_gens(char gens[][64], int max)
{
	int n = 0;
	DIR *d = opendir(pin_root);
	if (!d)
		return 0;
	for (struct dirent *e; (e = readdir(d)) && n < max; )
		if (e->d_name[0] == 'g')
			snprintf(gens[n++], 64, "%s", e->d_name);
	closedir(d);
	for (int i = 1; i < n; i++)		/* insertion sort, n is tiny */
		for (int j = i; j > 0 && strcmp(gens[j - 1], gens[j]) > 0; j--) {
			char t[64];
			memcpy(t, gens[j], 64); memcpy(gens[j], gens[j - 1], 64); memcpy(gens[j - 1], t, 64);
		}
	return n;
}

static int count_entries(const char *dir)
{
	int n = 0;
	DIR *d = opendir(dir);
	if (!d)
		return 0;
	for (struct dirent *e; (e = readdir(d)); )
		if (e->d_name[0] != '.')
			n++;
	closedir(d);
	return n;
}

/* copy carry_maps from the newest existing generation into the new maps */
static void carry_over(struct bpf_object *obj)
{
	char gens[64][64], path[PATH_MAX];
	int n = list_gens(gens, 64);
	if (!n)
		return;
	for (const char **m = carry_maps; *m; m++) {
		struct bpf_map *map = bpf_object__find_map_by_name(obj, *m);
		snprintf(path, sizeof(path), "%s/%s/maps/%s", pin_root, gens[n - 1], *m);
		int old = bpf_obj_get(path);
		if (!map || old < 0)
			continue;
		struct bpf_map_info info = {};
		__u32 len = sizeof(info);
		if (bpf_map_get_info_by_fd(old, &info, &len) ||
		    info.key_size != bpf_map__key_size(map) ||
		    info.value_size != bpf_map__value_size(map) ||
		    info.key_size > 64 || info.value_size > 64) {
			note("carry-over: %s layout changed, starting empty\n", *m);
			close(old);
			continue;
		}
		unsigned char key[64], next[64], val[64];
		int copied = 0, first = 1;
		while (!bpf_map_get_next_key(old, first ? NULL : key, next)) {
			first = 0;
			if (!bpf_map_lookup_elem(old, next, val) &&
			    !bpf_map_update_elem(bpf_map__fd(map), next, val, BPF_ANY))
				copied++;
			memcpy(key, next, info.key_size);
		}
		close(old);
		note("carry-over: %d entries of %s from %s\n", copied, *m, gens[n - 1]);
	}
}

/* domain-rule names for the events reader, which cannot see the loader's argv */
static int pin_rule_names(const char *path)
{
	int n = n_fqdn ? n_fqdn : 1;
	int fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "fqdn_names", 4, FQDN_WIRE_LEN, n, NULL);
	if (fd < 0)
		return -1;
	for (int i = 0; i < n_fqdn; i++) {
		char name[FQDN_WIRE_LEN] = {};
		unsigned int k = i;
		snprintf(name, sizeof(name), "%s", fqdn_rules[i]);
		bpf_map_update_elem(fd, &k, name, BPF_ANY);
	}
	unlink(path);
	int rc = bpf_obj_pin(fd, path);
	close(fd);
	return rc;
}

static char rule_buf[MAX_FQDN_RULES][FQDN_WIRE_LEN];

static void load_rule_names(void)
{
	char path[PATH_MAX];
	snprintf(path, sizeof(path), "%s/events/fqdn_names", pin_root);
	LIBBPF_OPTS(bpf_obj_get_opts, o, .file_flags = BPF_F_RDONLY);
	int fd = bpf_obj_get_opts(path, &o);
	if (fd < 0)
		return;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);
	n_fqdn = 0;
	if (!bpf_map_get_info_by_fd(fd, &info, &len))
		for (unsigned int k = 0; k < info.max_entries && k < MAX_FQDN_RULES; k++)
			if (!bpf_map_lookup_elem(fd, &k, rule_buf[k]) && rule_buf[k][0]) {
				fqdn_rules[k] = rule_buf[k];
				n_fqdn = k + 1;
			}
	close(fd);
}

/* pin maps and links of a freshly attached object as generation gen */
static int pin_generation(struct bpf_object *obj, const char *gen)
{
	char dir[PATH_MAX], path[PATH_MAX];
	struct bpf_map *map;
	snprintf(dir, sizeof(dir), "%s/%s", pin_root, gen);
	if (mkdir_ok(pin_root) || mkdir(dir, 0700))
		return -1;
	snprintf(path, sizeof(path), "%s/maps", dir);
	if (mkdir(path, 0700))
		return -1;
	snprintf(path, sizeof(path), "%s/links", dir);
	if (mkdir(path, 0700))
		return -1;
	bpf_object__for_each_map(map, obj) {
		if (bpf_map__is_internal(map))
			continue;
		snprintf(path, sizeof(path), "%s/maps/%s", dir, bpf_map__name(map));
		if (bpf_map__pin(map, path)) {
			fprintf(stderr, "pin %s: %s\n", path, strerror(errno));
			return -1;
		}
	}
	for (int i = 0; i < n_links; i++) {
		snprintf(path, sizeof(path), "%s/links/%s", dir, link_names[i]);
		if (bpf_link__pin(links[i], path)) {
			fprintf(stderr, "pin %s: %s\n", path, strerror(errno));
			return -1;
		}
	}
	/* stable location for the events reader: <root>/events/events */
	snprintf(path, sizeof(path), "%s/events", pin_root);
	if (mkdir_ok(path))
		return -1;
	snprintf(path, sizeof(path), "%s/events/events", pin_root);
	unlink(path);
	map = bpf_object__find_map_by_name(obj, "events");
	if (!map || bpf_obj_pin(bpf_map__fd(map), path)) {
		fprintf(stderr, "pin %s: %s\n", path, strerror(errno));
		return -1;
	}
	snprintf(path, sizeof(path), "%s/events/fqdn_names", pin_root);
	return pin_rule_names(path);
}

static void remove_other_gens(const char *keep)
{
	char gens[64][64], path[PATH_MAX];
	int n = list_gens(gens, 64);
	for (int i = 0; i < n; i++) {
		if (!strcmp(gens[i], keep))
			continue;
		snprintf(path, sizeof(path), "%s/%s", pin_root, gens[i]);
		if (!rm_rf(path))
			note("removed previous generation %s\n", gens[i]);
	}
}

static int cmd_uninstall(void)
{
	char gens[64][64];
	int n = list_gens(gens, 64);
	struct stat st;
	if (lstat(pin_root, &st)) {
		printf("nothing installed at %s\n", pin_root);
		return 0;
	}
	if (rm_rf(pin_root)) {
		fprintf(stderr, "uninstall: could not remove %s\n", pin_root);
		return 1;
	}
	printf("uninstalled: removed %s (%d generation%s); all rogueguard hooks detached\n",
	       pin_root, n, n == 1 ? "" : "s");
	return 0;
}

static int cmd_status(void)
{
	char gens[64][64], path[PATH_MAX];
	int n = list_gens(gens, 64);
	if (!n) {
		printf("not installed (no generation under %s)\n", pin_root);
		return 0;
	}
	for (int i = 0; i < n; i++) {
		snprintf(path, sizeof(path), "%s/%s/links", pin_root, gens[i]);
		printf("generation %s: %d pinned links%s\n", gens[i], count_entries(path),
		       i == n - 1 ? " (current)" : "");
	}
	snprintf(path, sizeof(path), "%s/%s/maps/agent_cgroups", pin_root, gens[n - 1]);
	int fd = bpf_obj_get(path);
	if (fd >= 0) {
		unsigned long long key, next;
		struct ag_cg v;
		int first = 1, cnt = 0, roots = 0;
		while (!bpf_map_get_next_key(fd, first ? NULL : &key, &next)) {
			if (bpf_map_lookup_elem(fd, &next, &v))
				v = (struct ag_cg){ 0 };
			printf("agent cgroup id %llu root=%llu flags=%u%s\n", next, v.root,
			       v.flags & AG_FLAGS_ALL, v.flags & AG_SKIP ? " (skipped)" : "");
			key = next;
			first = 0;
			cnt++;
			if (v.root == next)
				roots++;
		}
		printf("%d agent cgroup%s enforced (%d registered, the rest under them)\n",
		       cnt, cnt == 1 ? "" : "s", roots);
		close(fd);
	}
	snprintf(path, sizeof(path), "%s/events/events", pin_root);
	printf("events ring buffer: %s\n", access(path, F_OK) ? "missing" : path);
	return 0;
}

/* events reader: follows the pinned ring buffer across upgrades */
static int cmd_events(void)
{
	char path[PATH_MAX];
	snprintf(path, sizeof(path), "%s/events/events", pin_root);
	signal(SIGINT, on_sigint);
	signal(SIGTERM, on_sigint);
	int waiting = 0;
	while (!stop) {
		struct stat st;
		int fd = stat(path, &st) ? -1 : bpf_obj_get(path);
		if (fd < 0) {
			if (!waiting++)
				note("waiting for %s (run 'rogueguard install' on this node)\n", path);
			sleep(5);
			continue;
		}
		waiting = 0;
		load_rule_names();
		struct ring_buffer *rb = ring_buffer__new(fd, handle_event, NULL, NULL);
		if (!rb) {
			fprintf(stderr, "ring buffer %s: %s\n", path, strerror(errno));
			close(fd);
			return 1;
		}
		note("reading events from %s\n", path);
		ino_t ino = st.st_ino;
		for (int tick = 0; !stop; tick++) {
			int err = ring_buffer__poll(rb, 500);
			if (err < 0 && err != -EINTR) {
				fprintf(stderr, "poll: %d\n", err);
				break;
			}
			struct stat now;
			if (tick % 8 == 7 && (stat(path, &now) || now.st_ino != ino)) {
				note("ring buffer replaced (new generation); reopening\n");
				break;
			}
		}
		ring_buffer__free(rb);
		close(fd);
	}
	return 0;
}

/* ---------------------------------------------------------------- serve */

/* one cgroup tree confined over the serve protocol */
struct cg_entry {
	unsigned long long cgid;
	int fd;
	unsigned char flags;
	struct bpf_link *l[SERVE_LINKS];
	char pin[SERVE_LINKS][PATH_MAX];
};

static struct cg_entry *cgs;
static int n_cgs, cap_cgs;
static char gen_dir[PATH_MAX];		/* <pin-root>/<generation> */

static struct cg_entry *find_cg(unsigned long long cgid)
{
	for (int i = 0; i < n_cgs; i++)
		if (cgs[i].cgid == cgid)
			return &cgs[i];
	return NULL;
}

static void serve_detach(struct cg_entry *e)
{
	for (int i = 0; i < SERVE_LINKS; i++) {
		if (!e->l[i])
			continue;
		if (e->pin[i][0])
			bpf_link__unpin(e->l[i]);
		bpf_link__destroy(e->l[i]);
		e->l[i] = NULL;
	}
}

/* attach the network programs to e->fd and pin them under the generation */
static int serve_attach(struct rogueguard_bpf *skel, struct cg_entry *e)
{
	struct bpf_program *progs[SERVE_LINKS] = {
		skel->progs.fq_connect4, skel->progs.fq_connect6, skel->progs.fq_sendmsg4,
		skel->progs.fq_sendmsg6, skel->progs.fq_egress, skel->progs.fq_dns_ingress,
	};
	for (int i = 0; i < SERVE_LINKS; i++) {
		e->l[i] = bpf_program__attach_cgroup(progs[i], e->fd);
		if (!e->l[i]) {
			fprintf(stderr, "attach %s to cgroup %llu: %s\n",
				bpf_program__name(progs[i]), e->cgid, strerror(errno));
			serve_detach(e);
			return -1;
		}
		snprintf(e->pin[i], PATH_MAX, "%s/links/%s@%llu", gen_dir,
			 bpf_program__name(progs[i]), e->cgid);
		if (bpf_link__pin(e->l[i], e->pin[i])) {
			fprintf(stderr, "pin %s: %s\n", e->pin[i], strerror(errno));
			e->pin[i][0] = '\0';
			serve_detach(e);
			return -1;
		}
	}
	return 0;
}

/* confine path with flags; errbuf gets the reason on failure. Returns the
 * entry, or NULL. An already confined cgroup only gets its flags updated. */
static struct cg_entry *serve_add(struct rogueguard_bpf *skel, const char *path,
				  unsigned char flags, char *errbuf, size_t errlen)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_DIRECTORY);
	if (fd < 0 || fstat(fd, &st)) {
		snprintf(errbuf, errlen, "stat: %s", strerror(errno));
		if (fd >= 0)
			close(fd);
		return NULL;
	}
	/* cgroup-v2 id == cgroup dir inode, as bpf_get_current_cgroup_id() */
	unsigned long long id = st.st_ino;
	int map = bpf_map__fd(skel->maps.agent_cgroups);
	struct cg_entry *e = find_cg(id);
	if (e) {
		close(fd);
		if (tree_register(map, path, id, flags) < 0) {
			snprintf(errbuf, errlen, "map update: %s", strerror(errno));
			return NULL;
		}
		e->flags = flags;
		return e;
	}
	if (n_cgs == cap_cgs) {
		int ncap = cap_cgs ? cap_cgs * 2 : 16;
		struct cg_entry *n = realloc(cgs, ncap * sizeof(*cgs));
		if (!n) {
			snprintf(errbuf, errlen, "out of memory");
			close(fd);
			return NULL;
		}
		cgs = n;
		cap_cgs = ncap;
	}
	int n = tree_register(map, path, id, flags);
	if (n < 0) {
		snprintf(errbuf, errlen, "map update: %s", strerror(errno));
		close(fd);
		return NULL;
	}
	e = &cgs[n_cgs];
	memset(e, 0, sizeof(*e));
	e->cgid = id;
	e->fd = fd;
	e->flags = flags;
	/* a skipped cgroup sits under a registered one whose programs already
	 * see it; it needs no links of its own */
	if (!(flags & AG_SKIP) && serve_attach(skel, e)) {
		snprintf(errbuf, errlen, "attach failed (see stderr)");
		tree_release(map, id);
		close(fd);
		return NULL;
	}
	note("cgroup %s: %d entr%s (with the cgroups under it)\n", path, n, n == 1 ? "y" : "ies");
	n_cgs++;
	return e;
}

static int serve_del(struct rogueguard_bpf *skel, unsigned long long cgid)
{
	struct cg_entry *e = find_cg(cgid);
	if (!e)
		return 0;
	serve_detach(e);
	tree_release(bpf_map__fd(skel->maps.agent_cgroups), cgid);
	close(e->fd);
	*e = cgs[--n_cgs];
	return 1;
}

static int map_count(const struct bpf_map *map)
{
	unsigned char key[FQDN_WIRE_LEN], next[FQDN_WIRE_LEN];
	int fd = bpf_map__fd(map), first = 1, n = 0;
	if (bpf_map__key_size(map) > sizeof(key))
		return -1;
	while (!bpf_map_get_next_key(fd, first ? NULL : key, next)) {
		memcpy(key, next, bpf_map__key_size(map));
		first = 0;
		n++;
	}
	return n;
}

static void ack_err(const char *cmd, const char *err)
{
	printf("{\"type\":\"ack\",\"cmd\":\"%s\",\"ok\":false,\"error\":", cmd);
	json_str(stdout, err, strlen(err));
	printf("}\n");
}

/* one stdin line */
static void serve_command(struct rogueguard_bpf *skel, const char *gen, char *line)
{
	char *tok[4] = { NULL, NULL, NULL, NULL };
	int nt = 0;
	for (char *p = strtok(line, " \t\r"); p && nt < 4; p = strtok(NULL, " \t\r"))
		tok[nt++] = p;
	if (!nt)
		return;
	const char *cmd = tok[0];
	char err[256];

	if (!strcmp(cmd, "ping") && nt == 1) {
		printf("{\"type\":\"ack\",\"cmd\":\"ping\",\"ok\":true}\n");
	} else if (!strcmp(cmd, "add") && nt == 3) {
		char *end;
		long flags = strtol(tok[2], &end, 10);
		if (*end || flags < 0 || (flags > AG_FLAGS_ALL && flags != AG_SKIP)) {
			ack_err("add", "flags must be 0-7, or 8 to skip");
			return;
		}
		struct cg_entry *e = serve_add(skel, tok[1], (unsigned char)flags, err, sizeof(err));
		if (!e) {
			printf("{\"type\":\"ack\",\"cmd\":\"add\",\"ok\":false,\"path\":");
			json_str(stdout, tok[1], strlen(tok[1]));
			printf(",\"error\":");
			json_str(stdout, err, strlen(err));
			printf("}\n");
			return;
		}
		note("%s cgroup %s (id=%llu flags=%u)\n",
		     e->flags & AG_SKIP ? "skipping" : "confining", tok[1], e->cgid, e->flags);
		printf("{\"type\":\"ack\",\"cmd\":\"add\",\"ok\":true,\"path\":");
		json_str(stdout, tok[1], strlen(tok[1]));
		printf(",\"cgid\":%llu,\"flags\":%u}\n", e->cgid, e->flags);
	} else if (!strcmp(cmd, "del") && nt == 2) {
		unsigned long long id;
		if (!strncmp(tok[1], "cgid:", 5)) {
			char *end;
			id = strtoull(tok[1] + 5, &end, 10);
			if (*end || !id) {
				ack_err("del", "bad cgid");
				return;
			}
		} else {
			struct stat st;
			if (stat(tok[1], &st)) {
				/* the directory is usually gone with the container; nothing
				 * to detach that the kernel has not already dropped */
				printf("{\"type\":\"ack\",\"cmd\":\"del\",\"ok\":true,\"cgid\":0,"
				       "\"note\":\"path gone\"}\n");
				return;
			}
			id = st.st_ino;
		}
		if (serve_del(skel, id))
			note("released cgroup id %llu\n", id);
		printf("{\"type\":\"ack\",\"cmd\":\"del\",\"ok\":true,\"cgid\":%llu}\n", id);
	} else if (!strcmp(cmd, "allow") && nt == 3 &&
		   (!strcmp(tok[1], "add") || !strcmp(tok[1], "del"))) {
		if (set_allow(skel, tok[2], !strcmp(tok[1], "del")))
			ack_err("allow", "bad or failed allow entry (see stderr)");
		else
			printf("{\"type\":\"ack\",\"cmd\":\"allow\",\"ok\":true}\n");
	} else if (!strcmp(cmd, "fqdn") && nt == 3 &&
		   (!strcmp(tok[1], "add") || !strcmp(tok[1], "del"))) {
		if (set_fqdn(skel, tok[2], !strcmp(tok[1], "del")))
			ack_err("fqdn", "bad or failed fqdn rule (see stderr)");
		else
			printf("{\"type\":\"ack\",\"cmd\":\"fqdn\",\"ok\":true}\n");
	} else if (!strcmp(cmd, "deny") && nt == 3 &&
		   (!strcmp(tok[1], "add") || !strcmp(tok[1], "del"))) {
		if (set_deny(skel, tok[2], !strcmp(tok[1], "del")))
			ack_err("deny", "bad or failed deny entry (see stderr)");
		else
			printf("{\"type\":\"ack\",\"cmd\":\"deny\",\"ok\":true}\n");
	} else if (!strcmp(cmd, "status") && nt == 1) {
		int attached = 0;
		for (int i = 0; i < n_cgs; i++)
			if (!(cgs[i].flags & AG_SKIP))
				attached++;
		printf("{\"type\":\"status\",\"generation\":\"%s\",\"cgroups\":[", gen);
		for (int i = 0; i < n_cgs; i++)
			printf("%s{\"cgid\":%llu,\"flags\":%u}", i ? "," : "", cgs[i].cgid, cgs[i].flags);
		printf("],\"links\":%d,\"allow\":%d,\"deny\":%d,"
		       "\"fqdn\":{\"exact\":%d,\"wild\":%d,\"learned\":%d}}\n",
		       n_links + attached * SERVE_LINKS,
		       map_count(skel->maps.allow4) + map_count(skel->maps.allow6),
		       map_count(skel->maps.exec_denylist),
		       map_count(skel->maps.fqdn_exact), map_count(skel->maps.fqdn_wild),
		       map_count(skel->maps.learned4) + map_count(skel->maps.learned6));
	} else {
		printf("{\"type\":\"ack\",\"cmd\":");
		json_str(stdout, cmd, strlen(cmd));
		printf(",\"ok\":false,\"error\":\"unknown command\"}\n");
	}
}

/* stdin commands and ring-buffer events until EOF or a signal */
static void serve_loop(struct rogueguard_bpf *skel, struct ring_buffer *rb, const char *gen)
{
	struct pollfd pfd[2] = {
		{ .fd = STDIN_FILENO, .events = POLLIN },
		{ .fd = ring_buffer__epoll_fd(rb), .events = POLLIN },
	};
	static char buf[8192];
	size_t len = 0;

	while (!stop) {
		int n = poll(pfd, 2, 500);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "poll: %s\n", strerror(errno));
			break;
		}
		if (pfd[1].revents & POLLIN) {
			int err = ring_buffer__consume(rb);
			if (err < 0 && err != -EINTR) {
				fprintf(stderr, "ring buffer: %d\n", err);
				break;
			}
		}
		if (!(pfd[0].revents & (POLLIN | POLLHUP | POLLERR)))
			continue;
		ssize_t r = read(STDIN_FILENO, buf + len, sizeof(buf) - 1 - len);
		if (r == 0) {
			note("stdin closed; exiting, enforcement stays pinned\n");
			break;
		}
		if (r < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "stdin: %s\n", strerror(errno));
			break;
		}
		len += r;
		buf[len] = '\0';
		char *start = buf, *nl;
		while ((nl = strchr(start, '\n'))) {
			*nl = '\0';
			serve_command(skel, gen, start);
			start = nl + 1;
		}
		len -= start - buf;
		memmove(buf, start, len + 1);
		if (len == sizeof(buf) - 1) {	/* no newline in a full buffer */
			ack_err("?", "line too long");
			len = 0;
		}
	}
}

static const char *default_denylist[] = {
	"uname", "pkill", "curl", "wget", "nc",
	"ncat", "nmap", "tcpdump", "ssh", "scp", NULL
};

static void usage(FILE *f)
{
	fprintf(f,
"rogueguard %s\n"
"\n"
"usage: rogueguard [install|serve|run] [options]\n"
"       rogueguard uninstall|status [--pin-root DIR]\n"
"       rogueguard events [--json] [--pin-root DIR]\n"
"       rogueguard version|help\n"
"\n"
"commands:\n"
"  install    load, attach and pin under --pin-root, then exit (enforcement stays)\n"
"  serve      install, then stay resident: cgroups/allow/fqdn/deny over stdin, JSON on stdout\n"
"  run        (default) load, attach, print events; nothing pinned\n"
"  uninstall  remove --pin-root and with it every hook\n"
"  status     list generations, links and agent cgroups\n"
"  events     follow the pinned ring buffer (CAP_BPF only)\n"
"\n"
"options:\n"
"  --mode auto|block|observe   global ceiling (default auto)\n"
"  --cgroup PATH               cgroup to confine with everything under it, normally a pod's\n"
"                              (repeatable; required for install/run)\n"
"  --flags 0-7                 flags for --cgroup entries: 1 actions, 2 syscall, 4 net (default 7)\n"
"  --dns IPV4                  resolver whose answers are learned (repeatable; required for names)\n"
"  --allow-fqdn NAME|*.SUFFIX  name the agent may resolve and reach (repeatable, up to %d)\n"
"  --fqdn-min-ttl SECONDS      shortest time a learned IP stays allowed (default 60, max 86400)\n"
"  --allow proto,cidr,port     static allowlist entry (repeatable)\n"
"  --deny NAME                 extra exec denylist basename (repeatable)\n"
"  --no-default-denylist       drop the built-in exec denylist\n"
"  --pin-root DIR              pin location (default %s)\n"
"  --json                      events: JSON lines instead of text\n",
	VERSION, MAX_FQDN_RULES, DEFAULT_PIN_ROOT);
}

int main(int argc, char **argv)
{
	const char *cgroups[MAX_ITEMS]; int n_cg = 0;
	const char *allows[MAX_ITEMS];  int n_allow = 0;
	const char *denies[MAX_ITEMS];  int n_deny = 0;
	const char *dns[MAX_ITEMS];     int n_dns = 0;
	int cg_fd[MAX_ITEMS], n_fd = 0;
	unsigned long long cg_id[MAX_ITEMS];
	const char *cg_path[MAX_ITEMS];
	int default_deny = 1;
	const char *mode = "auto";
	int rc = 1;
	static const char *fqdns[MAX_FQDN_RULES]; int n_fqdns = 0;
	long min_ttl = 60;
	long cg_flags = AG_FLAGS_ALL;
	struct ring_buffer *rb = NULL;

	logout = stdout;
	/* stdout is a pipe under kubectl logs; line-buffer so events show up live */
	setvbuf(stdout, NULL, _IOLBF, 0);

	const char *cmd = "run";
	int argi = 1;
	if (argc > 1 && argv[1][0] != '-') {
		cmd = argv[1];
		argi = 2;
	}
	if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
		usage(stdout);
		return 0;
	}
	if (!strcmp(cmd, "version") || !strcmp(cmd, "--version")) {
		printf("rogueguard %s\n", VERSION);
		return 0;
	}
	if (strcmp(cmd, "run") && strcmp(cmd, "install") && strcmp(cmd, "serve") &&
	    strcmp(cmd, "uninstall") && strcmp(cmd, "status") && strcmp(cmd, "events")) {
		fprintf(stderr, "unknown command '%s' (install, serve, uninstall, status, events, run)\n", cmd);
		return 1;
	}
	int serve = !strcmp(cmd, "serve");
	int install = !strcmp(cmd, "install") || serve;
	if (serve) {
		logout = stderr;
		json_events = 1;
	}

	for (int i = argi; i < argc; i++) {
		if (!strcmp(argv[i], "--pin-root") && i + 1 < argc)
			pin_root = argv[++i];
		else if (!strcmp(argv[i], "--mode") && i + 1 < argc)
			mode = argv[++i];
		else if (!strcmp(argv[i], "--cgroup") && i + 1 < argc && n_cg < MAX_ITEMS)
			cgroups[n_cg++] = argv[++i];
		else if (!strcmp(argv[i], "--flags") && i + 1 < argc) {
			char *end;
			cg_flags = strtol(argv[++i], &end, 10);
			if (*end || cg_flags < 0 || cg_flags > AG_FLAGS_ALL) {
				fprintf(stderr, "bad --flags '%s' (want 0-7)\n", argv[i]);
				return 1;
			}
		}
		else if (!strcmp(argv[i], "--allow") && i + 1 < argc && n_allow < MAX_ITEMS)
			allows[n_allow++] = argv[++i];
		else if (!strcmp(argv[i], "--deny") && i + 1 < argc && n_deny < MAX_ITEMS)
			denies[n_deny++] = argv[++i];
		else if (!strcmp(argv[i], "--dns") && i + 1 < argc && n_dns < MAX_ITEMS)
			dns[n_dns++] = argv[++i];
		else if (!strcmp(argv[i], "--no-default-denylist"))
			default_deny = 0;
		else if (!strcmp(argv[i], "--allow-fqdn") && i + 1 < argc && n_fqdns < MAX_FQDN_RULES)
			fqdns[n_fqdns++] = argv[++i];
		else if (!strcmp(argv[i], "--fqdn-min-ttl") && i + 1 < argc) {
			char *end;
			min_ttl = strtol(argv[++i], &end, 10);
			if (*end || min_ttl < 1 || min_ttl > 86400) {
				fprintf(stderr, "bad --fqdn-min-ttl '%s' (want 1..86400 seconds)\n", argv[i]);
				return 1;
			}
		}
		else if (!strcmp(argv[i], "--json"))
			json_events = 1;
		else {
			fprintf(stderr, "unknown/incomplete arg: %s\n", argv[i]);
			return 1;
		}
	}
	if (!strcmp(cmd, "uninstall"))
		return cmd_uninstall();
	if (!strcmp(cmd, "status"))
		return cmd_status();
	if (!strcmp(cmd, "events"))
		return cmd_events();
	if (n_cg == 0 && !serve) {
		fprintf(stderr, "at least one --cgroup is required\n");
		return 1;
	}
	if (install && check_bpffs(pin_root))
		return 1;

	int lsm = bpf_lsm_active();

	/* resolve effective enforcement */
	int want_block;
	if (!strcmp(mode, "observe"))      want_block = 0;
	else if (!strcmp(mode, "block"))   want_block = 1;
	else                               want_block = 1;  /* auto */
	int enforce = lsm && want_block;    /* only lsm/ progs can actually deny */

	note("rogueguard %s | BPF-LSM: %s | requested mode: %s | effective: %s (%s path)\n",
	     VERSION, lsm ? "active" : "NOT active", mode,
	     enforce ? "BLOCK" : "OBSERVE",
	     lsm ? "lsm" : "fentry");
	if (!lsm && want_block)
		note("note: 'bpf' is not in the kernel LSM list, so inline block is "
		     "unavailable on this node; running observe-only via fentry.\n");
	note("syscall denylist: %s\n", want_block ? "BLOCK" : "OBSERVE");
	note("network policy (DNS-aware allowlist): %s | fqdn min ttl: %lds\n",
	     want_block ? "BLOCK" : "OBSERVE", min_ttl);
	if (n_cg)
		note("cgroup flags: %ld\n", cg_flags);

	struct rogueguard_bpf *skel = rogueguard_bpf__open();
	if (!skel) { fprintf(stderr, "open failed\n"); return 1; }

	skel->rodata->enforce_mode = enforce;
	skel->rodata->syscall_enforce = want_block;
	skel->rodata->net_enforce = want_block;
	skel->rodata->fqdn_min_ttl_ns = (unsigned long long)min_ttl * 1000000000ULL;

	/* enable exactly one program set */
	bpf_program__set_autoload(skel->progs.guard_file_open, lsm);
	bpf_program__set_autoload(skel->progs.guard_task_kill, lsm);
	bpf_program__set_autoload(skel->progs.guard_exec,      lsm);
	bpf_program__set_autoload(skel->progs.guard_capable,   lsm);
	bpf_program__set_autoload(skel->progs.obs_file_open, !lsm);
	bpf_program__set_autoload(skel->progs.obs_task_kill, !lsm);
	bpf_program__set_autoload(skel->progs.obs_exec,      !lsm);
	select_syscall_hooks(skel->obj);

	if (rogueguard_bpf__load(skel)) {
		struct utsname u;
		int maj = 0, min = 0;
		if (!uname(&u) && sscanf(u.release, "%d.%d", &maj, &min) == 2 &&
		    (maj < 5 || (maj == 5 && min < 17)))
			fprintf(stderr, "kernel %s: the DNS parser needs bpf_loop (kernel >= 5.17)\n",
				u.release);
		fprintf(stderr, "load failed\n");
		goto cleanup;
	}

	/*
	 * One DaemonSet passes every agent's cgroup to every node, so a path that
	 * is not on this node is normal: skip it rather than exit. Under serve the
	 * list is applied after pinning, through the same path as stdin adds.
	 */
	for (int i = 0; i < n_cg && !serve; i++) {
		struct stat st;
		int fd = open(cgroups[i], O_RDONLY | O_DIRECTORY);
		if (fd < 0 || fstat(fd, &st)) {
			note("cgroup not on this node, skipped: %s (%s)\n",
			     cgroups[i], strerror(errno));
			if (fd >= 0)
				close(fd);
			continue;
		}
		/* cgroup-v2 id == cgroup dir inode, as bpf_get_current_cgroup_id() */
		unsigned long long id = st.st_ino;
		note("enforcing on cgroup %s (id=%llu flags=%ld)\n", cgroups[i], id, cg_flags);
		cg_path[n_fd] = cgroups[i];
		cg_id[n_fd] = id;
		cg_fd[n_fd++] = fd;
	}
	if (!n_fd && !serve)
		note("no listed cgroup exists on this node; idle (nothing enforced)\n");
	char gen[64] = "";
	for (int i = 0; i < n_allow; i++)
		if (set_allow(skel, allows[i], 0))
			goto cleanup;
	for (int i = 0; i < n_dns; i++) {
		struct in_addr a;
		unsigned char one = 1;
		if (inet_pton(AF_INET, dns[i], &a) != 1 ||
		    bpf_map_update_elem(bpf_map__fd(skel->maps.resolvers4), &a.s_addr, &one, BPF_ANY)) {
			fprintf(stderr, "bad --dns '%s' (want an IPv4 resolver address)\n", dns[i]);
			goto cleanup;
		}
		note("dns resolver: %s (port 53 allowed; answers from it are learned)\n", dns[i]);
	}
	if (!n_dns)
		note("note: no --dns resolver; DNS is denied and no name can be learned\n");
	for (int i = 0; i < n_fqdns; i++)
		if (set_fqdn(skel, fqdns[i], 0))
			goto cleanup;
	if (!n_fqdns)
		note("note: no --allow-fqdn rules; only --allow entries are reachable\n");
	for (const char **d = default_denylist; default_deny && *d; d++)
		set_deny(skel, *d, 0);
	for (int i = 0; i < n_deny; i++)
		if (set_deny(skel, denies[i], 0))
			goto cleanup;

	if (install)
		carry_over(skel->obj);

	if (attach_global(skel->obj, serve))
		goto cleanup;
	/* the trees are registered once the mkdir/rmdir hooks are attached, so
	 * a cgroup created meanwhile is not missed. The network programs attach
	 * to the registered cgroup (the pod's): every container under it is
	 * covered, also one created later. */
	for (int i = 0; i < n_fd; i++) {
		int n = tree_register(bpf_map__fd(skel->maps.agent_cgroups), cg_path[i],
				      cg_id[i], (unsigned char)cg_flags);
		if (n < 0) {
			fprintf(stderr, "register %s: %s\n", cg_path[i], strerror(errno));
			goto cleanup;
		}
		note("cgroup %s: %d entr%s (with the cgroups under it)\n", cg_path[i], n,
		     n == 1 ? "y" : "ies");
		if (attach_net(skel, cg_fd[i], cg_path[i], cg_id[i]))
			goto cleanup;
	}

	if (install) {
		/* the new generation is attached before the old one is removed, so
		 * enforcement never lapses; for a moment both run the same policy */
		snprintf(gen, sizeof(gen), "g%010ld-%d", (long)time(NULL), (int)getpid());
		snprintf(gen_dir, sizeof(gen_dir), "%s/%s", pin_root, gen);
		if (pin_generation(skel->obj, gen)) {
			rm_rf(gen_dir);
			fprintf(stderr, "install failed; generation %s rolled back\n", gen);
			goto cleanup;
		}
		remove_other_gens(gen);
		note("installed generation %s: %d links pinned under %s\n",
		     gen, n_links, gen_dir);
		/* drop our references without detaching: the pins keep them alive */
		for (int i = 0; i < n_links; i++)
			bpf_link__disconnect(links[i]);
	}

	if (install && !serve) {
		note("enforcement stays active after this process exits; "
		     "remove it with 'rogueguard uninstall'\n");
		rc = 0;
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) { fprintf(stderr, "ringbuf failed\n"); goto cleanup; }

	signal(SIGINT, on_sigint);
	signal(SIGTERM, on_sigint);

	if (serve) {
		struct utsname u;
		char err[256];
		if (uname(&u))
			snprintf(u.release, sizeof(u.release), "?");
		for (int i = 0; i < n_cg; i++) {
			struct cg_entry *e = serve_add(skel, cgroups[i], (unsigned char)cg_flags,
						       err, sizeof(err));
			if (e)
				note("confining cgroup %s (id=%llu flags=%u)\n", cgroups[i], e->cgid, e->flags);
			else
				note("cgroup skipped: %s (%s)\n", cgroups[i], err);
		}
		if (lsm_attach_failed)
			note("note: lsm/ programs did not attach; action hooks are absent "
			     "(bpfLsm=false) until the node enables BPF-LSM\n");
		printf("{\"type\":\"ready\",\"generation\":\"%s\",\"kernel\":", gen);
		json_str(stdout, u.release, sizeof(u.release));
		printf(",\"bpfLsm\":%s,\"syscallHooksSkipped\":%d,\"pinRoot\":",
		       lsm && !lsm_attach_failed ? "true" : "false", syscall_hooks_skipped);
		json_str(stdout, pin_root, strlen(pin_root));
		printf(",\"version\":\"%s\"}\n", VERSION);
		serve_loop(skel, rb, gen);
		/* leave every pinned link attached */
		for (int i = 0; i < n_cgs; i++)
			for (int j = 0; j < SERVE_LINKS; j++)
				if (cgs[i].l[j])
					bpf_link__disconnect(cgs[i].l[j]);
		note("serve exiting; generation %s stays installed\n", gen);
		rc = 0;
		goto cleanup;
	}

	note("rogueguard running. Ctrl-C to stop.\n");
	while (!stop) {
		int err = ring_buffer__poll(rb, 200);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "poll: %d\n", err);
			break;
		}
	}
	rc = 0;
cleanup:
	if (rb)
		ring_buffer__free(rb);
	for (int i = 0; i < n_cgs; i++) {
		for (int j = 0; j < SERVE_LINKS; j++)
			if (cgs[i].l[j])
				bpf_link__destroy(cgs[i].l[j]);
		close(cgs[i].fd);
	}
	free(cgs);
	for (int i = 0; i < n_links; i++)
		bpf_link__destroy(links[i]);
	for (int i = 0; i < n_fd; i++)
		close(cg_fd[i]);
	rogueguard_bpf__destroy(skel);
	return rc;
}
