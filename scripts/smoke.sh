#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Smoke-test a built rogueguard image: the binaries answer, and the BPF
# programs pass the verifier and attach on the kernel this script runs on.
# CI runs it on every pull request; `make smoke` runs it locally.
#
#   scripts/smoke.sh [image]        default image: rogueguard:dev
#
# The load test needs a kernel with BTF and CONFIG_FUNCTION_ERROR_INJECTION
# (any stock Ubuntu, Debian or RHEL kernel; GitHub runners) and Docker able to
# run a privileged container. securityfs is mounted so the loader can see the
# LSM list and take the lsm/* path when the kernel has bpf in it. The
# container's own cgroup is the confined cgroup; SIGINT after 15 s detaches
# everything, nothing is pinned. A skipped syscall hook is reported and
# allowed; a program that fails to load or attach fails the test.
#
# The cgroup tree test then installs on a cgroup created under the
# container's, creates another cgroup under that one, and checks that
# `status` lists the new one (the cgroup_mkdir hook copied the entry) and
# drops it again after rmdir; `uninstall` removes the pins.
#
# SMOKE_SKIP_LOAD=1 runs only the binary checks, for hosts whose kernel cannot
# take fmod_ret programs (Docker Desktop's kernel has no error injection).
set -euo pipefail

IMAGE=${1:-rogueguard:dev}
LOG=${SMOKE_LOG:-$(mktemp)}

echo "== binaries"
docker run --rm "$IMAGE" version
# capture first: with pipefail, `grep -q` closing the pipe early would make
# the docker client exit non-zero before the help text is fully written
help_out=$(docker run --rm "$IMAGE" help 2>&1 || true)
grep -q '^  serve' <<<"$help_out" || { echo "help does not list serve"; exit 1; }
k8s_out=$(docker run --rm --entrypoint /usr/local/bin/rogueguard-k8s "$IMAGE" --help 2>&1 || true)
grep -q -- '-label-selector' <<<"$k8s_out" \
  || { echo "rogueguard-k8s --help does not list -label-selector"; exit 1; }

if [[ "${SMOKE_SKIP_LOAD:-0}" == 1 ]]; then
  echo "== load test skipped (SMOKE_SKIP_LOAD=1)"
  exit 0
fi

echo "== load test (observe mode, nothing pinned)"
uname -r || true
docker run --rm --privileged \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v /sys/kernel/security:/sys/kernel/security:ro \
  --entrypoint sh "$IMAGE" -c \
  'cat /sys/kernel/security/lsm 2>/dev/null || true; timeout -s INT 15 rogueguard run --mode observe --cgroup /sys/fs/cgroup 2>&1; true' \
  | tee "$LOG"

grep -q 'syscall denylist: .* hooks enabled' "$LOG" || { echo "loader did not report the syscall denylist"; exit 1; }
if grep -qE 'failed to load|load failed' "$LOG"; then
  echo "the BPF object failed to load on this kernel"
  grep -q 'error_injection list unreadable' "$LOG" && echo "(no CONFIG_FUNCTION_ERROR_INJECTION here; on such a host run with SMOKE_SKIP_LOAD=1)"
  exit 1
fi
if grep -q 'failed to attach' "$LOG"; then echo "a program failed to attach"; exit 1; fi
grep -qE 'enforcing on cgroup|confining cgroup' "$LOG" || { echo "loader never confined the cgroup"; exit 1; }

echo "== cgroup tree test (install, mkdir under the confined cgroup, status, uninstall)"
docker run --rm --privileged \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v /sys/kernel/security:/sys/kernel/security:ro \
  --entrypoint sh "$IMAGE" -c '
set -e
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
PIN=/sys/fs/bpf/rogueguard-smoke
CG=/sys/fs/cgroup/ag-smoke
mkdir -p "$CG/existing"
echo "root=$(stat -c %i "$CG")"
rogueguard install --mode observe --cgroup "$CG" --pin-root "$PIN"
mkdir "$CG/created-later"
echo "--- status after mkdir"
rogueguard status --pin-root "$PIN"
rmdir "$CG/created-later" "$CG/existing"
echo "--- status after rmdir"
rogueguard status --pin-root "$PIN"
rogueguard uninstall --pin-root "$PIN"
rmdir "$CG"
' 2>&1 | tee "$LOG"
root=$(sed -n 's/^root=//p' "$LOG")
[[ -n "$root" ]] || { echo "tree test did not run"; exit 1; }
after_mkdir=$(sed -n '/--- status after mkdir/,/--- status after rmdir/p' "$LOG" | grep -c "^agent cgroup id .* root=$root ") || true
after_rmdir=$(sed -n '/--- status after rmdir/,$p' "$LOG" | grep -c '^agent cgroup id ') || true
[[ "$after_mkdir" == 3 ]] || { echo "expected 3 entries after mkdir (root, existing, created-later), got $after_mkdir"; exit 1; }
[[ "$after_rmdir" == 1 ]] || { echo "expected 1 entry after rmdir, got $after_rmdir"; exit 1; }
grep -q '^uninstalled:' "$LOG" || { echo "uninstall did not report"; exit 1; }
echo "== smoke test passed"
