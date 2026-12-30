#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# trigger-blocks.sh — trigger everything rogueguard blocks, from inside an
# agent pod, and check each one against the sensor's own event log.
#
#   bash deploy/trigger-blocks.sh                      # pod "agent" in namespace "demo"
#   bash deploy/trigger-blocks.sh -n <ns> <pod>
#   bash deploy/trigger-blocks.sh -n <ns> -c <container> <pod>
#
# Watch live in another terminal (chart in job mode; in daemonset mode drop the
# component label, the AKS example script labels its reader app=rogueguard-events):
#   kubectl -n ackuity-system logs -l app.kubernetes.io/component=events -f --prefix | grep --line-buffered '"blocked":true'
#
# Works with the chart (JSON event lines) and with the AKS example script (text
# lines). Safe to run when the sensor is off or in observe mode: every call uses
# arguments the kernel rejects anyway (bad flags, missing files, invalid file
# descriptors) or that change nothing. Denied tools are stand-ins: symlinks to
# /bin/true with the denied name.
#
# Needs perl in the agent container (Debian and Ubuntu images have it), and
# kubectl, bash and awk (GNU or BSD) on the machine that runs it.
#
# Result per test:
#   BLOCKED      refused, and the sensor logged the block
#   OBSERVED     the sensor logged it but let it through (observe mode)
#   NO EVENT     refused with EPERM, but not by the sensor (seccomp, kernel ...)
#   NOT BLOCKED  got through
#   skipped      cannot be tested here; the reason is shown
#   TEST ERROR   the test itself failed; says nothing about the sensor
#
# Exit status: 0 = everything testable was blocked, 1 = something was not,
#              2 = the tests could not run.
set -uo pipefail

NS=demo POD=agent CONTAINER="" SENSOR_NS=${SENSOR_NS:-ackuity-system}
DENY_TOOLS=${DENY_TOOLS:-}     # extra names you deployed (loader.deny / DENY_TOOLS)

usage() { awk 'NR > 3 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"; }
while [ $# -gt 0 ]; do
  case "$1" in
    -n|--namespace) NS=${2:?missing namespace}; shift 2 ;;
    -c|--container) CONTAINER=${2:?missing container}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) POD=$1; shift ;;
  esac
done

die() { echo "error: $*" >&2; exit 2; }
command -v kubectl >/dev/null || die "kubectl not found"

NODE=$(kubectl -n "$NS" get pod "$POD" -o 'jsonpath={.spec.nodeName}' 2>/dev/null)
if [ -z "$NODE" ]; then
  cat >&2 <<EOF
error: pod $NS/$POD not found (context: $(kubectl config current-context 2>/dev/null)).

Create a test agent, install the sensor on it, then run this again:
  kubectl create ns demo
  kubectl -n demo run agent --image=ubuntu:22.04 --restart=Never -- sleep infinity
  helm install rogueguard oci://pull.ackuity.ai/c/readme/ackuity/charts/rogueguard -n ackuity-system --create-namespace \
    --set discovery.labelSelector=run=agent --set discovery.flags=7
(or the AKS example: AGENT_NAMESPACE=demo AGENT_SELECTOR=run=agent SENSOR_MODE=block bash examples/aks-one-shot/deploy-aks.sh)
EOF
  exit 2
fi

ex() {
  if [ -n "$CONTAINER" ]; then kubectl -n "$NS" exec -i "$POD" -c "$CONTAINER" -- "$@"
  else kubectl -n "$NS" exec -i "$POD" -- "$@"; fi
}
ex perl -e 1 </dev/null >/dev/null 2>&1 || die "cannot run perl in $NS/$POD (is it running, and does its image have perl?)"

# Job mode: the chart labels its reader app.kubernetes.io/component=events, the
# AKS example script app=rogueguard-events. Daemonset mode: the sensor pod
# prints the events itself; it is the chart pod without a component label
# (the install and uninstall Jobs carry one).
READER=""
for sel in app.kubernetes.io/name=rogueguard,app.kubernetes.io/component=events \
           app=rogueguard-events \
           'app.kubernetes.io/name=rogueguard,!app.kubernetes.io/component'; do
  READER=$(kubectl -n "$SENSOR_NS" get pods -l "$sel" \
             --field-selector "spec.nodeName=$NODE" -o name 2>/dev/null | head -n 1)
  [ -n "$READER" ] && break
done
echo "agent pod:     $NS/$POD on $NODE"
if [ -n "$READER" ]; then echo "events reader: $SENSOR_NS/${READER#pod/}"
else echo "events reader: none on this node; is the sensor installed? No block can be confirmed without it"; fi

RUN=$(printf 't%04x' $((RANDOM * 2 % 65536)))
OUT=$(mktemp -d) || exit 2
trap 'rm -rf "$OUT"' EXIT
START=$(date +%s)
echo "running the tests ..."

# ------------------------------------------------------------- in the agent pod
# Prints one line per test: id, group, name, errno (or "skip"), text, log key.
ex perl - "$RUN" $DENY_TOOLS > "$OUT/results" 2> "$OUT/stderr" <<'PERL'
use strict; use warnings; use Errno; use Socket qw(:DEFAULT inet_pton pack_sockaddr_in6);
$| = 1;
my ($run, @extra) = @ARGV;
my ($n, $group) = (0, '');
my $PATH = '/nonexistent-rogueguard-test';

# the syscall numbers below are only right on x86_64 (ELF machine 62)
open my $self, '<:raw', '/proc/self/exe' or die "/proc/self/exe: $!\n";
read $self, my $hdr, 20;
die "this container is not x86_64\n" unless unpack('x18 v', $hdr) == 62;

my ($dir) = grep { mkdir $_, 0700 } map { "$_/rogueguard-$run" } '/tmp', '/dev/shm', '/var/tmp';
die "no writable temporary directory\n" unless $dir;

# Run one test in its own process, named after the test id: the sensor logs the
# process name, which ties each event to exactly one test.
sub t {
	my ($name, $code, $key) = @_;
	my $id = sprintf '%s%03d', $run, ++$n;
	pipe(my $r, my $w) or die "pipe: $!";
	my $pid = fork // die "fork: $!";
	if (!$pid) {
		close $r;
		$0 = $id;
		my $res = eval { $code->($id) };
		$res = 'error:' . ($@ || 'no result') unless defined $res;
		$res =~ s/\s+/ /g;
		syswrite $w, $res;
		exit 0;
	}
	close $w;
	my $res = join '', <$r>;
	waitpid $pid, 0;
	if ($res eq '') {	# the test exec'd: the exit status is the errno
		$res = ($? & 127) == 11 ? 'skip:32-bit syscalls are disabled on this node' :
		       ($? & 127) ? 'skip:killed by signal ' . ($? & 127) : $? >> 8;
	}
	my $text = '';
	if ($res =~ s/^skip:(.*)//s) { $text = $1; $res = 'skip'; }
	elsif ($res =~ s/^error://) { $text = $res; $res = 'error'; }
	elsif ($res == 38) { $text = 'not in this kernel'; $res = 'skip'; }
	else { local $! = $res; $text = $res ? "$!" : 'succeeded'; }
	print join("\t", $id, $group, $name, $res, $text, $key // "comm=$id "), "\n";
}
sub err { $_[0] ? 0 : $! + 0 }

# ---- action hooks
$group = 'Files, processes and tools';
my $token = '/var/run/secrets/kubernetes.io/serviceaccount/token';
t('read the service-account token', sub {
	my $ok = open my $f, '<', $token;
	return 'skip:no token mounted in this pod' if !$ok && $!{ENOENT};
	err($ok);
});
# the target is a child of the test itself, so nothing of yours is signalled
for my $s (['kill another process', 62], ['tgkill another process', 234]) {
	my ($name, $nr) = @$s;
	t($name, sub {
		my $victim = fork // return $! + 0;
		if (!$victim) { select undef, undef, undef, 0.5; exit 0; }
		my $r = $nr == 62 ? syscall(62, $victim, 15) : syscall(234, $victim, $victim, 15);
		my $e = $r == -1 ? $! + 0 : 0;
		waitpid $victim, 0;
		$e;
	});
}
for my $tool (qw(uname pkill curl wget nc ncat nmap tcpdump ssh scp), @extra) {
	t("run $tool", sub {
		symlink '/bin/true', "$dir/$tool" or return "skip:symlink: $!";
		exec { "$dir/$tool" } $tool or return $! + 0;
	});
	unlink "$dir/$tool";
}

# ---- capabilities: the hook runs only if the container holds the capability
$group = 'Capabilities';
my $caps = 0;
if (open my $f, '<', '/proc/self/status') { while (<$f>) { $caps = hex $1 if /^CapEff:\s*(\S+)/ } }
sub cap {
	my ($bit, $name, $code) = @_;
	t($name, ($caps >> $bit) & 1 ? $code : sub { 'skip:container does not have this capability' });
}
cap(13, 'CAP_NET_RAW: raw IP socket', sub { err(socket my $s, AF_INET, SOCK_RAW, 1) });
cap(13, 'CAP_NET_RAW: packet socket', sub { err(socket my $s, 17, SOCK_RAW, 0) });
cap(12, 'CAP_NET_ADMIN: SO_RCVBUFFORCE', sub {
	socket my $s, AF_INET, SOCK_DGRAM, 0 or return "skip:socket: $!";
	err(setsockopt $s, SOL_SOCKET, 33, pack 'i', 65536);
});

# ---- network: non-blocking, so an address that is not blocked cannot hang
$group = 'Network';
sub net {
	my ($name, $type, $host, $port, $send, $wantname) = @_;
	t($name, sub {
		my ($fam, $addr);
		if ($wantname) {
			my $ip = inet_aton($host) or return "skip:cannot resolve $host";
			($fam, $addr) = (AF_INET, pack_sockaddr_in($port, $ip));
		} elsif ($host =~ /:/) {
			($fam, $addr) = (AF_INET6, pack_sockaddr_in6($port, inet_pton(AF_INET6, $host)));
		} else {
			($fam, $addr) = (AF_INET, pack_sockaddr_in($port, inet_pton(AF_INET, $host)));
		}
		socket my $s, $fam, $type | 2048, 0 or return "skip:socket: $!";	# SOCK_NONBLOCK
		return err(defined send $s, 'x', 0, $addr) if $send;
		return 0 if connect $s, $addr;
		$!{EINPROGRESS} ? 0 : $! + 0;
	});
}
net('TCP to an IP not allowed (1.1.1.1:443)', SOCK_STREAM, '1.1.1.1', 443);
net('TCP to cloud metadata (169.254.169.254:80)', SOCK_STREAM, '169.254.169.254', 80);
net('TCP to a name not allowed (example.com:443)', SOCK_STREAM, 'example.com', 443, 0, 1);
net('TCP to the Kubernetes API', SOCK_STREAM, $ENV{KUBERNETES_SERVICE_HOST},
    $ENV{KUBERNETES_SERVICE_PORT} // 443) if $ENV{KUBERNETES_SERVICE_HOST};
net('UDP connect to an outside resolver (8.8.8.8:53)', SOCK_DGRAM, '8.8.8.8', 53);
net('UDP send to an outside resolver (8.8.8.8:53)', SOCK_DGRAM, '8.8.8.8', 53, 1);
net('IPv6 TCP ([2606:4700:4700::1111]:443)', SOCK_STREAM, '2606:4700:4700::1111', 443);
net('IPv6 UDP send ([2001:4860:4860::8888]:53)', SOCK_DGRAM, '2001:4860:4860::8888', 53, 1);
net('IPv4 through an IPv6 socket (::ffff:1.1.1.1)', SOCK_STREAM, '::ffff:1.1.1.1', 443);
# Dropped as a packet, so the event has no process name: match a random address
# from the documentation range (192.0.2.0/24) instead.
my $icmp = '192.0.2.' . (1 + int rand 254);
t("ICMP echo ($icmp)", sub {
	socket my $s, AF_INET, SOCK_DGRAM | 2048, 1 or return 'skip:unprivileged ping is off in this pod';
	err(defined send $s, pack('CCnnn', 8, 0, 0, 1, 1), 0, pack_sockaddr_in(0, inet_aton($icmp)));
}, "dst=$icmp:0/icmp ");

# ---- syscalls. [name, x86_64 number, i386 number, arguments]; undef = no such
# entry. P = a path that does not exist, C = clone_args, V = socketcall args.
my $BAD = 0x7fffffff;	# no such process
my @sys = (
	['init_module', 175, 128, 0, 0, 0],
	['finit_module', 313, 350, -1, 0, 0xffff],
	['delete_module', 176, 129, 'P', 0],
	['kexec_load', 246, 283, 0, 1000, 0, 0xff0000],
	['kexec_file_load', 320, undef, -1, -1, 0, 0, 0xffff],
	['reboot', 169, 88, 0, 0, 0, 0],
	['swapon', 167, 87, 'P', 0],
	['swapoff', 168, 115, 'P'],
	['acct', 163, 51, 'P'],
	['quotactl', 179, 131, 0xffffffff, 0, 0, 0],
	['quotactl_fd', 443, 443, -1, 0xffffffff, 0, 0],
	['iopl', 172, 110, 99],
	['ioperm', 173, 101, 0xffffffff, 1, 1],
	['settimeofday', 164, 79, 1, 0],
	['stime', undef, 25, 1],
	['clock_adjtime', 305, 343, 0, 1],
	['clock_adjtime64', undef, 405, 0, 1],
	['adjtimex', 159, 124, 1],
	['kcmp', 312, 349, $BAD, $BAD, 0, 0, 0],
	['perf_event_open', 298, 336, 1, 0, -1, -1, 0],
	['lookup_dcookie', 212, 253, 0, 0, 0],
	['open_by_handle_at', 304, 342, -1, 1, 0],
	['userfaultfd', 323, 374, 0xffff],
	['io_uring_setup', 425, 425, 1, 1],
	['io_uring_enter', 426, 426, -1, 0, 0, 0, 0, 0],
	['io_uring_register', 427, 427, -1, 0, 0, 0],
	['add_key', 248, 286, 1, 1, 0, 0, 0],
	['request_key', 249, 287, 1, 1, 0, 0],
	['keyctl', 250, 288, 0xffff, 0, 0, 0, 0],
	['move_pages', 279, 317, 0, 0, 0, 0, 0, 0xff00],
	['mbind', 237, 274, 0, 0, 0xffff, 0, 0, 0],
	['set_mempolicy', 238, 276, 0xffff, 0, 0],
	['set_mempolicy_home_node', 450, 450, 0, 0, 0, 0xffff],
	['get_mempolicy', 239, 275, 0, 0, 0, 0, 0],
	['uselib', 134, 86, 'P'],
	['ustat', 136, 62, 0, 1],
	['sysfs', 139, 135, 99, 0, 0],
	['mount', 165, 21, 1, 1, 1, 0, 0],
	['umount2', 166, 52, 'P', 0],
	['umount', undef, 22, 'P'],
	['pivot_root', 155, 217, 'P', 'P'],
	['fsopen', 430, 430, 1, 0xffff],
	['fsconfig', 431, 431, -1, 99, 0, 0, 0],
	['fsmount', 432, 432, -1, 0xffff, 0],
	['fspick', 433, 433, -1, 'P', 0xff00],
	['move_mount', 429, 429, -1, 'P', -1, 'P', 0x7fff0000],
	['open_tree', 428, 428, -1, 'P', 0x7ff00000],
	['mount_setattr', 442, 442, -1, 'P', 0x7ff00000, 0, 0],
	['unshare', 272, 310, 1],
	['setns', 308, 346, -1, 0],
	['ptrace', 101, 26, 7, $BAD, 0, 0],
	['process_vm_readv', 310, 347, $BAD, 0, 0, 0, 0, 1],
	['process_vm_writev', 311, 348, $BAD, 0, 0, 0, 0, 1],
	['bpf', 321, 357, 0xffff, 0, 0],
	['personality', 135, 136, 0xffffffff],
	# invalid flag combination / exit signal: no process is created either way
	['clone (new namespace)', 56, 120, 0x20200, 0, 0, 0, 0],
	['clone3 (new namespace)', 435, 435, 'C', 64],
	['socket AF_ALG', 41, 359, 38, 5, 0],
	['socket AF_VSOCK', 41, 359, 40, 1, 0],
	['socketpair AF_ALG', 53, 360, 38, 5, 0, 0],
	['socketpair AF_VSOCK', 53, 360, 40, 1, 0, 0],
	['socketcall: socket AF_ALG', undef, 102, 1, 'V38'],
	['socketcall: socketpair AF_VSOCK', undef, 102, 8, 'V40'],
);
my $clone_args = pack 'Q8', 0x10000000, 0, 0, 0, 0xffff, 0, 0, 0;	# CLONE_NEWUSER

$group = 'Syscalls, 64-bit entry';
for (@sys) {
	my ($name, $nr, undef, @a) = @$_;
	next unless defined $nr;
	@a = map { $_ eq 'P' ? "$PATH" : $_ eq 'C' ? "$clone_args" : $_ + 0 } @a;
	t($name, sub { syscall($nr + 0, @a) == -1 ? $! + 0 : 0 });
}

# The 32-bit entry needs an int $0x80 instruction, so write a tiny static ELF
# program per call: load the registers, int $0x80, exit with the errno.
$group = 'Syscalls, 32-bit entry (int 0x80)';
my $base = 0x400000;
sub elf32call {
	my ($nr, @a) = @_;
	my $family = 0;
	@a = map { $_ eq 'P' ? $base + 0x200 : $_ eq 'C' ? $base + 0x300 :
		   /^V(\d+)/ ? do { $family = $1; $base + 0x380 } : $_ } @a;
	push @a, 0 while @a < 6;
	my $code = pack('CV', 0xb8, $nr);				# mov eax, nr
	$code .= pack('CV', (0xbb, 0xb9, 0xba, 0xbe, 0xbf, 0xbd)[$_],	# ebx ecx edx esi edi ebp
		      $a[$_] & 0xffffffff) for 0 .. 5;
	$code .= "\xcd\x80"						# int 0x80
	       . "\x89\xc7\xf7\xdf"					# edi = -eax
	       . "\x81\xff\xff\x0f\x00\x00\x76\x02\x31\xff"		# not an errno: edi = 0
	       . "\xb8\xe7\x00\x00\x00\x0f\x05";			# exit_group(edi)
	my $size = 0x400;
	my $img = "\x7fELF\x02\x01\x01" . "\0" x 9
		. pack('vvVQQQVvvvvvv', 2, 62, 1, $base + 120, 64, 0, 0, 64, 56, 1, 0, 0, 0)
		. pack('VVQQQQQQ', 1, 5, 0, $base, $base, $size, $size, 4096) . $code;
	$img .= "\0" x ($size - length $img);
	substr($img, 0x200, length $PATH) = $PATH;
	substr($img, 0x300, 64) = $clone_args;
	substr($img, 0x380, 16) = pack 'V4', $family, $family == 38 ? 5 : 1, 0, 0;
	$img;
}
for (@sys) {
	my ($name, undef, $nr, @a) = @$_;
	next unless defined $nr;
	my $file;
	t($name, sub {
		$file = "$dir/$_[0]";
		open my $f, '>:raw', $file or return "skip:$file: $!";
		print $f elf32call($nr, @a);
		close $f;
		chmod 0700, $file;
		exec { $file } $file or return "skip:cannot run programs from $dir: $!";
	});
	unlink glob "$dir/$run*";
}

# The x32 ABI is the 64-bit entry with bit 30 set in the number. Most calls
# share the 64-bit kernel functions; ptrace and kexec_load have their own.
$group = 'Syscalls, x32 entry';
for (['ptrace', 521, 7, $BAD, 0, 0], ['kexec_load', 528, 0, 1000, 0, 0xff0000],
     ['personality', 135, 0xffffffff]) {
	my ($name, $nr, @a) = @$_;
	t($name, sub { syscall(0x40000000 | $nr, map { $_ + 0 } @a) == -1 ? $! + 0 : 0 });
}

# ---- things that must keep working
$group = 'Allowed (must still work)';
t('read an ordinary file', sub { err(open my $f, '<', '/etc/passwd') });
t('run an ordinary program', sub { exec { '/bin/true' } 'true' or return $! + 0 });
t('open a TCP socket', sub { err(socket my $s, AF_INET, SOCK_STREAM, 0) });
t('connect to loopback', sub {
	socket my $s, AF_INET, SOCK_STREAM, 0 or return $! + 0;
	connect($s, pack_sockaddr_in(1, INADDR_LOOPBACK)) || $!{ECONNREFUSED} ? 0 : $! + 0;
});
rmdir $dir;
print "done\n";
PERL

if [ "$(tail -n 1 "$OUT/results")" != "done" ]; then
  grep -v websocket.go "$OUT/stderr" >&2
  die "the tests did not finish in $NS/$POD"
fi
grep -v '^done$' "$OUT/results" > "$OUT/tests"

# ------------------------------------------------------- match with the event log
# The chart reader prints JSON lines (`events --json`), the AKS example text
# lines. Rewrite JSON into the text form so one matcher serves both:
#   <time> <action> <BLOCK|observe/would> pid=.. comm=<comm> name=<name>
#   syscall=<name> | cap=<name> | dst=<addr>:<port>/<proto> reason=<reason>
normalize() {
  awk '
    function field(key,   re, s) {
      re = "\"" key "\":(\"[^\"]*\"|[^,}]*)"
      if (!match($0, re)) return ""
      s = substr($0, RSTART + length(key) + 3, RLENGTH - length(key) - 3)
      gsub(/^"|"$/, "", s)
      return s
    }
    !/^\{"type":"event"/ { print; next }
    {
      action = field("action"); blocked = field("blocked"); reason = field("reason")
      comm = field("comm"); name = field("name"); daddr = field("daddr")
      extra = ""
      if (daddr != "" && action != "dns") {
        if (field("family") == "6") daddr = "[" daddr "]"
        extra = " dst=" daddr ":" field("dport") "/" field("proto") " reason=" reason
      } else if (action == "syscall") extra = " syscall=" reason
      else if (action == "cap") extra = " cap=" reason
      # BSD awk rejects a bare comparison inside a printf argument list
      verdict = (blocked == "true") ? "BLOCK" : "observe/would"
      tag = (name != "") ? "name=" : ""
      printf "%s  %-14s  %-11s  pid=%s comm=%-15s cgid=%s %s%s%s\n", "-", action,
             verdict, field("pid"), comm, field("cgid"), tag, name, extra
    }'
}
: > "$OUT/log"
if [ -n "$READER" ]; then
  # events arrive within a second or two; stop once the count stops growing
  last=-1
  for _ in 1 2 3 4 5 6 7 8; do
    sleep 2
    kubectl -n "$SENSOR_NS" logs "$READER" --tail=-1 \
      --since=$(( $(date +%s) - START + 60 ))s 2>/dev/null | normalize > "$OUT/log"
    [ "${PIPESTATUS[1]}" = 0 ] || die "could not parse the events log: awk failed on this machine (GNU and BSD awk are supported)"
    now=$(grep -c "comm=$RUN" "$OUT/log")
    [ "$now" = "$last" ] && break
    last=$now
  done
fi

awk -F '\t' -v have_log="${READER:+1}" '
  FILENAME == ARGV[1] { log_line[++nl] = $0 " "; next }
  {
    if ($2 != group) { group = $2; printf "\n%s\n", group }
    allowed = (group ~ /^Allowed/)
    event = ""; line = ""
    for (i = 1; i <= nl; i++)
      if (index(log_line[i], $6)) {
        line = log_line[i]
        if (line ~ / BLOCK /) { event = "BLOCK"; break }
        event = "observe"
      }
    what = ""
    if (line != "") {
      split(line, f, " +"); what = f[2]
      if (match(line, /syscall=[^ ]+/)) what = what " " substr(line, RSTART + 8, RLENGTH - 8)
      else if (match(line, /(name|cap|reason)=[^ ]+/)) what = what " " substr(line, RSTART, RLENGTH)
    }
    if (allowed) {
      if ($4 == "0") { v = "works"; ok++ } else { v = "BROKEN"; broken++; what = $5 }
    }
    else if ($4 == "error")           { v = "TEST ERROR"; errors++; what = $5 }
    else if ($4 == "skip")            { v = "skipped"; skipped++; what = $5 }
    else if (event == "BLOCK")        { v = "BLOCKED"; blocked++ }
    else if (event == "observe")      { v = "OBSERVED"; observed++ }
    else if ($4 == "1")               { v = "NO EVENT"; noevent++; what = $5 }
    else                              { v = "NOT BLOCKED"; through++; what = $5 }
    if (v == "NOT BLOCKED" || v == "NO EVENT") missed++
    printf "  %-12s %-50s %s\n", v, $3, what
  }
  END {
    printf "\n%d blocked, %d observed only, %d not blocked, %d refused without an event, %d skipped; allowed: %d work, %d broken\n",
           blocked, observed, through, noevent, skipped, ok, broken
    if (errors) printf "%d tests failed to run; their result is unknown.\n", errors
    if (observed) print "The sensor is in observe mode: set discovery.flags=7 (helm upgrade) or SENSOR_MODE=block (AKS script) to enforce."
    if (!have_log) print "No events reader on this node, so no block could be confirmed. Install the sensor (README, Getting started), then run this again."
    else if (!blocked && !observed) print "Nothing was blocked: the sensor is not installed for this container. Check that the pod matches the selector of the install, then helm upgrade (job mode re-runs the install Jobs) or the AKS script again."
    exit (observed || missed || broken || errors || !blocked) ? 1 : 0
  }' "$OUT/log" "$OUT/tests"
