#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Self-test for tools/gate/sysnr_scan.sh on a scratch tree.
#
#     bash tools/gate/sysnr_scan_selftest.sh                       # expect: ok
#     SYSNR_SELFTEST_CANARY=1 bash tools/gate/sysnr_scan_selftest.sh   # expect: FAIL (2 lines)
#
# Checks: a clean tree passes (excluded paths and a non-canonical name are not hits);
# a planted duplicate literal is reported by file and line; a scan whose grep is
# killed fails instead of reading clean; a tree below the file floor fails.
# The canary swaps the scan for one that always says clean. Exit 0 ok, 1 FAIL.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sysnr_selftest.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
SCAN="$ROOT/tools/gate/sysnr_scan.sh"
if [ "${SYSNR_SELFTEST_CANARY:-0}" = 1 ]; then
    printf '#!/bin/bash\nexit 0\n' > "$WORK/always_clean.sh"
    SCAN="$WORK/always_clean.sh"
fi
fail=0
expect_fail() { echo "FAIL: $1"; fail=1; }

T="$WORK/tree"
mkdir -p "$T/crates/core/abi/src" "$T/crates/x/src" "$T/userspace/bench/vsbench/src" \
    "$T/crates/x/target" "$T/crates/x/build" "$T/crates/x/target 2" "$T/.hidden"
for i in $(seq 1 31); do echo "pub const SYS_N$i: u64 = $i;"; done > "$T/crates/core/abi/src/syscall_nr.rs"
echo 'pub const SYS_N3: u64 = 3;' > "$T/userspace/bench/vsbench/src/abi_linux.rs"
for d in crates/x/target crates/x/build "crates/x/target 2" .hidden; do
    echo 'const SYS_N4: u64 = 4;' > "$T/$d/skipped.rs"
done
{ echo 'use azos_abi::syscall_nr::SYS_N5;'; echo 'pub const SYS_SERVICE_NAME_MAX: usize = 64;'; } > "$T/crates/x/src/lib.rs"

run() { SYSNR_MIN_FILES=3 bash "$@" 2>&1; }

out="$(run "$SCAN" "$T")"; rc=$?
[ "$rc" -eq 0 ] || expect_fail "a clean tree must pass (rc $rc): $out"

printf 'pub const SYS_N7: u64 = 7;\n\nconst SYS_N8: u32 = 0x8;\n' > "$T/crates/x/src/dup.rs"
out="$(run "$SCAN" "$T")"; rc=$?
if [ "$rc" -ne 1 ] || ! printf '%s\n' "$out" | grep -q '^\./crates/x/src/dup\.rs:1:pub const SYS_N7' \
    || ! printf '%s\n' "$out" | grep -q '^\./crates/x/src/dup\.rs:3:const SYS_N8'; then
    expect_fail "a planted duplicate literal must be reported with file and line (rc $rc): $out"
fi
rm -f "${T:?}/crates/x/src/dup.rs"

real_grep="$(command -v grep)"
for flag in -n -c; do
    mkdir -p "$WORK/shim$flag"
    cat > "$WORK/shim$flag/grep" <<EOF
#!/bin/bash
case " \$* " in *" -rE "*" $flag "*) kill -TRAP \$\$ ;; esac
exec $real_grep "\$@"
EOF
    chmod +x "$WORK/shim$flag/grep"
    out="$(PATH="$WORK/shim$flag:$PATH" run "$SCAN" "$T")"; rc=$?
    [ "$rc" -ne 0 ] || expect_fail "a killed scan ($flag pass) must not read clean: $out"
done

out="$(SYSNR_MIN_FILES=1000 bash "$SCAN" "$T" 2>&1)"; rc=$?
[ "$rc" -ne 0 ] || expect_fail "a tree below the file floor must not read clean: $out"

[ "$fail" -eq 0 ] && echo ok
exit "$fail"
