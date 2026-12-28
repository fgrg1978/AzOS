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
#   vsbench_alarm.sh time   <isa>...       ALARM_RUNS boots (default 3) without -icount, judged by `bench_alarm.py time`
#   vsbench_alarm.sh time-boot <isa>...    those boots' logs only: for `bench_alarm.py record-time`
#
# The configuration is the pinned one of each ISA (robot-sbc-<isa>-dev+qemu+native+gui), never the caller's.
# ALARM_WORK: the logs (default $AZOS_OUT/build/bench-alarm-<mode>). WAIT_SECS: one boot (default 240).
set -u
MODE="${1:-}"
case "$MODE" in check|canary|boot|time|time-boot) shift ;; *) sed -n '6,15p' "$0" >&2; exit 2 ;; esac
[ $# -gt 0 ] || set -- riscv64 aarch64 x86_64
AZOS_OUT="${AZOS_OUT:-$(python3 "$(dirname "$0")/../lib/out_dir.py")}"; export AZOS_OUT
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${ALARM_WORK:-$AZOS_OUT/build/bench-alarm-$MODE}"
TARGET="$AZOS_OUT/target/bench-alarm" FEATURES=""
[ "$MODE" = canary ] && { TARGET="$TARGET-slow"; FEATURES=bench-slow-canary; }
RUNS=1 ICOUNT=1
case "$MODE" in time|time-boot) RUNS="${ALARM_RUNS:-3}" ICOUNT=0 ;; esac
case "$RUNS" in [1-9]|[1-9][0-9]) ;; *) echo "vsbench_alarm: ALARM_RUNS=$RUNS is not a count of boots" >&2; exit 2 ;; esac
export WAIT_SECS="${WAIT_SECS:-240}" VSBENCH_ICOUNT="$ICOUNT" VSBENCH_SMP=1 VSBENCH_GATE_ONLY=1 VSBENCH_AZOS_EXTRA_FEATURES="$FEATURES"
unset KCONFIG_CONFIG VSBENCH_LANES VSBENCH_BENCH_FEATURES
mkdir -p "$WORK"

log_of() { case "$1" in x86_64) echo "$WORK/x86/x86_64.log" ;; *) echo "$WORK/rv-arm/$1.log" ;; esac; }
kept_log() { echo "$WORK/run-$2/$(basename "$(log_of "$1")")"; }

rc=0 rv_arm="" x86=""
for isa in "$@"; do
    case "$isa" in
        riscv64|aarch64) rv_arm=1 ;;
        x86_64) x86=1 ;;
        *) echo "vsbench_alarm: unknown ISA $isa" >&2; exit 2 ;;
    esac
done
# The scripts' own verdict covers what the alarm does not judge; its FAIL lines are in the logs, which the alarm reads.
for run in $(seq 1 "$RUNS"); do
    for isa in "$@"; do
        f="$(log_of "$isa")"; [ ! -e "$f" ] || mv -f "$f" "$f.before"
    done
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
    [ "$RUNS" = 1 ] && break
    mkdir -p "$WORK/run-$run"
    for isa in "$@"; do
        f="$(log_of "$isa")"; [ ! -s "$f" ] || mv -f "$f" "$(kept_log "$isa" "$run")"
    done
done
for isa in "$@"; do
    logs=()
    if [ "$RUNS" = 1 ]; then
        logs=("$(log_of "$isa")")
    else
        for run in $(seq 1 "$RUNS"); do logs+=("$(kept_log "$isa" "$run")"); done
    fi
    missing=""
    for log in "${logs[@]}"; do [ -s "$log" ] || missing="$log"; done
    if [ -n "$missing" ]; then
        echo "vsbench_alarm: $isa: no log at $missing" >&2; rc=1
    elif [ "$MODE" = boot ] || [ "$MODE" = time-boot ]; then
        echo "$isa ${logs[*]}"
    else
        python3 -I "$REPO_ROOT/tools/bench/bench_alarm.py" "$MODE" "$isa" "${logs[@]}" || rc=1
    fi
done
exit $rc
