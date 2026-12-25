#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# The speed alarm: boots the gate kernel on vsbench under -icount at one hart and hands the log to
# tools/bench/bench_alarm.py, which holds every lane to the base in tools/bench/base/.
#
#   vsbench_alarm.sh check  <isa>...       riscv64 and aarch64 share one run; x86_64 has its own
#   vsbench_alarm.sh canary <isa>...       a kernel slowed on purpose must be red
#   vsbench_alarm.sh boot   <isa>...       only the logs, whose paths are printed: for `bench_alarm.py record` and `diff`
#
# The configuration is the pinned one of each ISA (robot-sbc-<isa>-dev+qemu+native+gui), never the caller's.
# ALARM_WORK: the logs (default $AZOS_OUT/build/bench-alarm-<mode>). WAIT_SECS: one boot (default 240).
set -u
MODE="${1:-}"
case "$MODE" in check|canary|boot) shift ;; *) sed -n '6,13p' "$0" >&2; exit 2 ;; esac
[ $# -gt 0 ] || set -- riscv64 aarch64 x86_64
AZOS_OUT="${AZOS_OUT:-$(python3 "$(dirname "$0")/../lib/out_dir.py")}"; export AZOS_OUT
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${ALARM_WORK:-$AZOS_OUT/build/bench-alarm-$MODE}"
TARGET="$AZOS_OUT/target/bench-alarm" FEATURES=""
[ "$MODE" = canary ] && { TARGET="$TARGET-slow"; FEATURES=bench-slow-canary; }
export WAIT_SECS="${WAIT_SECS:-240}" VSBENCH_ICOUNT=1 VSBENCH_SMP=1 VSBENCH_GATE_ONLY=1 VSBENCH_AZOS_EXTRA_FEATURES="$FEATURES"
unset KCONFIG_CONFIG VSBENCH_LANES VSBENCH_BENCH_FEATURES
mkdir -p "$WORK"

log_of() { case "$1" in x86_64) echo "$WORK/x86/x86_64.log" ;; *) echo "$WORK/rv-arm/$1.log" ;; esac; }

rc=0 rv_arm="" x86=""
for isa in "$@"; do
    case "$isa" in
        riscv64|aarch64) rv_arm=1 ;;
        x86_64) x86=1 ;;
        *) echo "vsbench_alarm: unknown ISA $isa" >&2; exit 2 ;;
    esac
done
# The scripts' own verdict covers what the alarm does not judge; its FAIL lines are in the logs, which the alarm reads.
if [ -n "$rv_arm" ]; then
    VSBENCH_TCP=0 VSBENCH_AARCH64_WORK="$WORK/rv-arm" VSBENCH_AARCH64_TARGET="$TARGET-rv-arm" \
        VSBENCH_AARCH64_LINUX_IMAGE=/nonexistent \
        bash "$REPO_ROOT/tools/bench/vsbench_aarch64.sh" >"$WORK/rv-arm.out" 2>&1 || echo "vsbench_alarm: vsbench_aarch64.sh ended with an error ($WORK/rv-arm.out)" >&2
fi
if [ -n "$x86" ]; then
    VSBENCH_X86_64_WORK="$WORK/x86" VSBENCH_X86_64_TARGET="$TARGET-x86" \
        VSBENCH_LANES=ipc,mem,proc,disk,uaccess,thread,vdso,ioring,shell,chain,timer,sched,switch \
        bash "$REPO_ROOT/tools/bench/vsbench_x86_64.sh" >"$WORK/x86.out" 2>&1 || echo "vsbench_alarm: vsbench_x86_64.sh ended with an error ($WORK/x86.out)" >&2
fi
for isa in "$@"; do
    log="$(log_of "$isa")"
    if [ ! -s "$log" ]; then
        echo "vsbench_alarm: $isa: no log at $log" >&2; rc=1
    elif [ "$MODE" = boot ]; then
        echo "$isa $log"
    else
        python3 -I "$REPO_ROOT/tools/bench/bench_alarm.py" "$MODE" "$isa" "$log" || rc=1
    fi
done
exit $rc
