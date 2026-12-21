#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Syscall-number single source of truth: no .rs file outside
# crates/core/abi/src/syscall_nr.rs may assign a numeric literal to a const/static
# carrying one of that file's exact SYS_* names. The Linux ABI table of the vsbench
# comparison is excluded on purpose. A name that is not canonical (a buffer-size
# limit such as SYS_SERVICE_NAME_MAX) is not a hit.
#
#     bash tools/gate/sysnr_scan.sh [ROOT]     # 0 clean, 1 findings, 2 scan broken
#
# Not caught: a number restated under another local name, a literal in a match arm
# or enum discriminant, and restatements outside Rust.
#
# One grep -r over the tree, no process per file. Any grep status above 1, a count
# of canonical names or scanned files below the floor, or a failed awk is "broken":
# a scan that did not run must never read as clean.
set -u
ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
MIN_CANON="${SYSNR_MIN_CANON:-30}"
MIN_FILES="${SYSNR_MIN_FILES:-100}"
canon_file="crates/core/abi/src/syscall_nr.rs"
linux_abi="./userspace/bench/vsbench/src/abi_linux.rs"
pat='^[[:space:]]*(pub[[:space:]]+)?(const|static)[[:space:]]+SYS_[A-Za-z0-9_]+[[:space:]]*:[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*(0x)?[0-9]'

work="$(mktemp -d "${TMPDIR:-/tmp}/sysnr_scan.XXXXXX")" || { echo "broken: no scratch dir"; exit 2; }
trap 'rm -rf "${work:?}"' EXIT
cd "$ROOT" || { echo "broken: cannot enter $ROOT"; exit 2; }

grep -oE 'pub const (SYS_[A-Za-z0-9_]+)' "$canon_file" 2>/dev/null | awk '{print $3}' | sort -u > "$work/canon"
canon_count=$(grep -c . "$work/canon")
if [ "$canon_count" -lt "$MIN_CANON" ]; then
    echo "broken: extracted only $canon_count canonical names from $canon_file"
    echo "(expected ~34). Either that file moved or changed shape, or this"
    echo "check's own extraction regex broke - fix before trusting it."
    exit 2
fi

# Top-level hidden directories drop out of the glob; target/build at any depth are pruned.
set -- ./*
scan() {
    grep -rE --include='*.rs' --exclude-dir=target --exclude-dir=build \
        --exclude-dir='target 2' --exclude-dir='build 2' "$@"
}
scan -n -e "$pat" -- "$@" > "$work/hits" 2>/dev/null
rc=$?
if [ "$rc" -gt 1 ]; then
    echo "broken: the scan grep exited $rc"
    exit 2
fi
scan -c -e '^' -- "$@" > "$work/count" 2>/dev/null
rc=$?
if [ "$rc" -gt 1 ]; then
    echo "broken: the file count grep exited $rc"
    exit 2
fi
scanned=$(grep -c . "$work/count")
if [ "$scanned" -lt "$MIN_FILES" ]; then
    echo "broken: scanned only $scanned .rs files - the exclusion filters likely ate"
    echo "the tree. A check that scans nothing reports ok for the wrong reason."
    exit 2
fi

awk -v cf="./$canon_file" -v ex="$linux_abi" '
    NR == FNR { known[$0] = 1; next }
    !match($0, /:[0-9]+:/) { next }
    { path = substr($0, 1, RSTART - 1); line = substr($0, RSTART + 1) }
    path == cf || path == ex { next }
    match(line, /SYS_[A-Za-z0-9_]+/) && (substr(line, RSTART, RLENGTH) in known) { print }
' "$work/canon" "$work/hits" > "$work/found"
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "broken: the hit filter exited $rc"
    exit 2
fi
if [ -s "$work/found" ]; then
    cat "$work/found"
    echo "each restates a name $canon_file already"
    echo "defines. Import it from azos_abi::syscall_nr instead of hardcoding the value."
    exit 1
fi
exit 0
