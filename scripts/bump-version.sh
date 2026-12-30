#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Set the release version everywhere it is written down, and turn the
# CHANGELOG's Unreleased section into the release section.
#
#   scripts/bump-version.sh X.Y.Z
#
# The loader's VERSION, the image tag and the chart appVersion are the same
# number (see RELEASING.md). Every file below must change, or the script fails:
# that keeps this list honest when a file is renamed. Chart `version` is not
# touched; bump it by hand in charts/rogueguard/Chart.yaml.
set -euo pipefail

NEW=${1:-}
[[ "$NEW" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "usage: $0 X.Y.Z"; exit 2; }
cd "$(dirname "$0")/.."

OLD=$(sed -nE 's/^#define VERSION[[:space:]]+"([^"]+)"/\1/p' src/rogueguard.c)
[[ -n "$OLD" ]] || { echo "cannot read VERSION from src/rogueguard.c"; exit 1; }
[[ "$OLD" != "$NEW" ]] || { echo "already at $NEW"; exit 1; }
echo "$OLD -> $NEW"

# file:pattern ; pattern is a sed -E expression with OLD and NEW substituted
edit() {
  local file=$1 expr=$2 before after
  before=$(sha1sum "$file")
  sed -i -E "$expr" "$file"
  after=$(sha1sum "$file")
  [[ "$before" != "$after" ]] || { echo "no change in $file (pattern stale?)"; exit 1; }
  echo "  $file"
}

o=$(printf '%s' "$OLD" | sed 's/\./\\./g')
edit src/rogueguard.c                     "s/^(#define VERSION[[:space:]]+)\"$o\"/\1\"$NEW\"/"
edit Dockerfile                            "s/(org\.opencontainers\.image\.version=)\"$o\"/\1\"$NEW\"/"
edit deploy/kubernetes/daemonset.yaml      "s#(pull\.ackuity\.ai/ackuity/rogueguard:)$o#\1$NEW#"
edit deploy/DEPLOY.md                      "s#(pull\.ackuity\.ai/ackuity/rogueguard:)$o#\1$NEW#g"
edit docs/CAPABILITIES.md                  "s#(pull\.ackuity\.ai/ackuity/rogueguard:)$o#\1$NEW#"
edit CONTRIBUTING.md                       "s/(rogueguard )$o/\1$NEW/"
edit charts/rogueguard/Chart.yaml         "s/^(appVersion:[[:space:]]+)\"$o\"/\1\"$NEW\"/"

edit CHANGELOG.md                          "s/^## \[Unreleased\]\$/## [Unreleased]\n\n## [$NEW] — $(date -u +%Y-%m-%d)/"

echo "done. Review with: git diff"
