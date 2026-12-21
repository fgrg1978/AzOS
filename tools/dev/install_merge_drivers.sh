#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Register the repo's git merge drivers in this clone's config (shared by every worktree of
# the clone). .gitattributes names them; this gives them a command.
#   tools/dev/install_merge_drivers.sh [repo]     (default: the repo of this script)
set -eu
repo="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
# The driver runs in the top of the worktree being merged. A branch that predates
# tools/dev/merge_gate_rows.py falls back to git's own line merge.
# $1 is the driver's extra flags.
cmd() {
    printf '%s' 's="$(git rev-parse --show-toplevel)/tools/dev/merge_gate_rows.py"; if [ -f "$s" ]; then python3 "$s" '"$1"' %O %A %B %P; else git merge-file -L ours -L base -L theirs %A %O %B; fi'
}
git -C "$repo" config merge.gaterows.name "gate area manifests: merge by row key, deps as a set (tools/dev/merge_gate_rows.py)"
git -C "$repo" config merge.gaterows.driver "$(cmd --deps-union)"
git -C "$repo" config merge.hookrows.name "per-area compile_time_hooks.tsv: merge by row key (tools/dev/merge_gate_rows.py)"
git -C "$repo" config merge.hookrows.driver "$(cmd '')"
echo "install_merge_drivers: merge.gaterows and merge.hookrows registered in $(git -C "$repo" rev-parse --git-common-dir)/config"
