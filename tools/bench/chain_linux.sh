#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# chain_linux.sh -- the Linux side of the deadline-chain lanes.
#
#   tools/bench/chain_linux.sh [--smp N]
#
# Boots vsbench's Linux column under QEMU (tools/bench/vsbench_compare.sh, which
# builds the Linux kernel image and the Linux build of vsbench) and keeps the
# lines that pair with what AzOS measures:
#
#   ipc-call-v2      the pipe ping-pong (AzOS: a descriptor SYS_IPC_CALL)
#   ipc-call-v2-dl   the same with the pinger under SCHED_DEADLINE (AzOS: the
#                    same call with a deadline one millisecond ahead). The
#                    deadline is the policy's own: nothing carries it to the
#                    child that answers.
#   pipe-chain-3     three stages calling one another over pipes (the pipe pair
#                    of a task-served call chain)
#   chain-late       the cascade of the demonstrator as processes and pipes: a
#                    loop under SCHED_DEADLINE (6 ms in 20 ms), a SCHED_OTHER
#                    filter and actuator, a SCHED_OTHER flooder; the number is
#                    the periods whose answer took more than 1.5 ms. On AzOS the
#                    loop's deadline reaches the actuator and the ktest
#                    ipc_chain_demonstrator asserts none is late.
#
# SCHED_DEADLINE needs CAP_SYS_NICE and Linux's own admission can refuse it
# (EBUSY): the lane then prints "could not set the scheduling policy rc=..." and
# no number, never a zero. Run on a machine whose Linux column is built; this
# script does not build one that is missing and runs nothing on the host.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SMP="${VSBENCH_SMP:-1}"
while [ $# -gt 0 ]; do
    case "$1" in
        --smp) SMP="$2"; shift 2 ;;
        *) echo "usage: $0 [--smp N]" >&2; exit 2 ;;
    esac
done

AZOS_OUT="${AZOS_OUT:-$(python3 "$REPO_ROOT/tools/lib/out_dir.py")}"; export AZOS_OUT
OUT="$AZOS_OUT/build/chain-linux"
mkdir -p "$OUT"

# The `ipc` section carries ipc-call-v2 and ipc-call-v2-dl on both sides, the
# `chain` section pipe-chain-3 and chain-late. Both columns run (the compare
# script pairs the lanes by label); the Linux numbers are read from its table.
VSBENCH_LANES="ipc,chain" VSBENCH_SMP="$SMP" VSBENCH_WORK="$OUT/work" \
    bash "$REPO_ROOT/tools/bench/vsbench_compare.sh" >"$OUT/compare.out" 2>&1 || true

grep -E "^\[VSBENCH\] linux (ipc-call-v2|ipc-call-v2-dl|pipe-chain-3|chain-late)|ipc-call-v2.*could not set|chain-late.*could not set" \
    "$OUT/work/linux.log" 2>/dev/null | tr -d '\r' || {
    echo "chain_linux: no chain lane in $OUT/work/linux.log (see $OUT/compare.out)" >&2
    exit 1
}
