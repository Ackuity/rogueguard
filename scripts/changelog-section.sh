#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Print one version's section of CHANGELOG.md (without its heading), for use as
# GitHub Release notes.
#
#   scripts/changelog-section.sh X.Y.Z
set -euo pipefail

VER=${1:?usage: $0 X.Y.Z}
cd "$(dirname "$0")/.."

awk -v ver="$VER" '
  /^## \[/ { if (found) exit; found = index($0, "## [" ver "]") == 1; next }
  found    { print }
' CHANGELOG.md | sed -e '1{/^$/d}' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'

# non-zero when the section does not exist
grep -q "^## \[$VER\]" CHANGELOG.md
