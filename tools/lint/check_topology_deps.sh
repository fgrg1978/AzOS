#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Fails if a Rust source under crates/core/topology/src (any depth) is missing from
# the prerequisites of any signed-topology CAPS.TOM target or of
# board_elfs.list: a changed service grant must rebuild CAPS.TOM and its signature.
#
# Usage: bash tools/lint/check_topology_deps.sh
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2

db=$(mktemp "${TMPDIR:-/tmp}/topo_deps.XXXXXX") || exit 2
trap 'rm -f "${db:?}"' EXIT
make -np help >"$db" || exit 1

emit=$(awk '$1 ~ /\/CAPS\.TOM:$/ {print}' "$db")
board=$(awk '$1 ~ /\/board_elfs\.list:$/ {print; exit}' "$db")
[ -n "$emit" ] && [ -n "$board" ] || { echo "[TOPODEPS] CAPS.TOM or board_elfs.list rule not found"; exit 1; }

sources=$(find crates/core/topology/src -name '* [0-9]*' -prune -o -name '*.rs' -print | sort) || exit 1
[ -n "$sources" ] || { echo "[TOPODEPS] no topology sources found"; exit 1; }
bad=0; n=0
while IFS= read -r f; do
    n=$((n + 1))
    while IFS= read -r w; do
        # Order-only prerequisites do not rebuild an existing output.
        prereqs=${w#*:}
        case " ${prereqs%%|*} " in *" $f "*) ;; *) echo "[TOPODEPS] $f is not a normal prerequisite of ${w%%:*}"; bad=1 ;; esac
    done <<< "$emit
$board"
done <<< "$sources"
[ $bad = 0 ] && echo "[TOPODEPS] ok: $n topology sources tracked by the emitter and board_elfs.list"
exit $bad
