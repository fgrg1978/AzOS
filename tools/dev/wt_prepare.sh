#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# What a fresh worktree of this repository needs before its first build, all untracked:
#   config/Kconfig.userspace   tools/build/gen_userspace_kconfig.py
#   .config                    `make defconfig-<name>`: the gate's defconfig with the Linux personality
#                              (GATE_LX_DEFC_RV of tools/gate/ci_check.sh), or WT_DEFCONFIG=<name>
#   tools/keys/test_{priv,pub}.bin, test_module_{priv,pub}.bin   tools/sign/gen_test_key.py, those pairs only
# A file already there is left as it is. Usage: tools/dev/wt_prepare.sh <worktree>
set -uo pipefail
refuse() { echo "wt_prepare: $1"; exit 2; }
[ $# = 1 ] || refuse "usage: tools/dev/wt_prepare.sh <worktree>"
here="$(cd "$(dirname "$0")/../.." && pwd -P)"
wt="$(cd "$1" 2>/dev/null && pwd -P)" || refuse "$1 is not a directory"
common() { (cd "$1" && cd "$(git rev-parse --git-common-dir 2>/dev/null)" 2>/dev/null && pwd -P); }
[ "$(cd "$wt" && git rev-parse --show-toplevel 2>/dev/null)" = "$wt" ] || refuse "$wt is not the top of a git worktree"
[ "$(common "$wt")" = "$(common "$here")" ] || refuse "$wt is not a worktree of $(common "$here")"
cd "$wt" || exit 2
rc=0

if [ -f config/Kconfig.userspace ]; then
    echo "present  config/Kconfig.userspace"
elif python3 tools/build/gen_userspace_kconfig.py; then
    echo "created  config/Kconfig.userspace"
else
    echo "FAILED   config/Kconfig.userspace"; rc=1
fi

defc="${WT_DEFCONFIG:-$(for v in GATE_LX_DEFC_RV GATE_DEFC_RV; do sed -n "s/^$v=//p" tools/gate/ci_check.sh; done | sed -n 1p)}"
if [ -f .config ]; then
    echo "present  .config"
elif [ -n "$defc" ] && out="$(make -s "defconfig-$defc" 2>&1)" && [ -f .config ]; then
    echo "created  .config ($defc)"
else
    echo "FAILED   .config (${defc:-no defconfig name})"; printf '%s\n' "${out:-}" | sed -n 1,5p | sed 's/^/         /'; rc=1
fi

for stem in test test_module; do
    pair="tools/keys/${stem}_priv.bin, ${stem}_pub.bin"
    had=0; [ -s "tools/keys/${stem}_priv.bin" ] && [ -s "tools/keys/${stem}_pub.bin" ] && had=1
    if out="$(python3 tools/sign/gen_test_key.py --dir "$wt/tools/keys" --stem "$stem" 2>&1)"; then
        [ "$had" = 1 ] && echo "present  $pair" || echo "created  $pair"
    else
        echo "FAILED   $pair"; printf '%s\n' "$out" | sed 's/^/         /'; rc=1
    fi
done
exit "$rc"
