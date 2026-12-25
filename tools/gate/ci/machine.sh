# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh before it writes anything: what the gate is told about the machine it runs on.

# All come from the environment and none is guessed, so two runs differ only where their callers did:
#   ACCEL=kvm          the x86_64 rows boot under KVM, except the ones that say X86_TCG=<reason> or whose arguments
#                      need TCG (tools/gate/qemu_x86.py); TCG otherwise. Refused where /dev/kvm is not usable.
#   GATE_QEMU_MAX=<n>  how many QEMUs run at once on the host (default 4). At least 2: a row starts two on one link.
#   GATE_BUILD_JOBS=<n>  how many rows of a CI_TIER=rows run build at once (default 1), each lane in an output directory
#                      of its own (tools/gate/gate_lanes.py). The lanes share out GATE_JOBS, so it is at least that many.
X86_ACCEL="$(python3 "$QEMU_X86" --setting)" || { echo "ci_check: no x86_64 accelerator (ACCEL=${ACCEL:-auto})"; exit 2; }
GATE_QEMU_MAX="${GATE_QEMU_MAX:-4}"
case "$GATE_QEMU_MAX" in
    0*|1|*[!0-9]*) echo "ci_check: GATE_QEMU_MAX must be a whole number from 2, not '$GATE_QEMU_MAX'"; exit 2 ;;
esac
export GATE_QEMU_MAX
CI_MACHINE="x86_64 rows under $X86_ACCEL, at most $GATE_QEMU_MAX QEMUs at once"
GATE_BUILD_JOBS="${GATE_BUILD_JOBS:-1}"
case "$GATE_BUILD_JOBS" in
    0*|*[!0-9]*) echo "ci_check: GATE_BUILD_JOBS must be a whole number from 1, not '$GATE_BUILD_JOBS'"; exit 2 ;;
esac
if [ "$GATE_BUILD_JOBS" -gt 1 ]; then
    GATE_JOBS="${GATE_JOBS:-${CI_JOBS:-4}}"
    [ "$GATE_JOBS" -le "$GATE_QEMU_MAX" ] 2>/dev/null || GATE_JOBS="$GATE_QEMU_MAX"
    [ "$GATE_JOBS" -ge "$GATE_BUILD_JOBS" ] || { echo "ci_check: GATE_BUILD_JOBS=$GATE_BUILD_JOBS needs GATE_JOBS and GATE_QEMU_MAX of at least as many: each lane boots one row or more"; exit 2; }
    [ "${CI_TIER:-full}" = rows ] && [ "${CI_FAST:-0}" != 1 ] || { echo "ci_check: GATE_BUILD_JOBS shares out the rows of CI_TIER=rows (CI_ROWS_FILE), not of '${CI_TIER:-full}${CI_FAST:+, CI_FAST}'"; exit 2; }
    CI_MACHINE="$CI_MACHINE, $GATE_BUILD_JOBS builds at once"
    export GATE_JOBS GATE_BUILD_JOBS CI_MACHINE
fi
echo "ci_check: $CI_MACHINE"
