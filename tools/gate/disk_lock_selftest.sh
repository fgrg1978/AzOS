#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Self-test for disk_locked and make_disk (tools/gate/ci/disk.sh).
#
#     bash tools/gate/disk_lock_selftest.sh                         # expect: ok
#     CI_DISK_LOCK_CANARY=1 bash tools/gate/disk_lock_selftest.sh   # expect: FAIL (overlap)
#
# 1. Two contenders: the second runs only after the first has finished, and says
#    whom it waited for. 2. A holder killed with SIGKILL leaves its lock file with
#    a dead pid in it; the next contender takes the lock at once. 3. A failed
#    make stops make_disk with its log kept and the last 15 lines printed.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/disk_lock_selftest.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
par_shared() { return 0; }
. "$ROOT/tools/gate/ci/disk.sh"
L="$WORK/lock"
verdict=ok
fail() { echo "FAIL: $*"; verdict=FAIL; }

until_file() { # until_file <path> <seconds>
    local end=$(( $(date +%s) + $2 ))
    while [ ! -s "$1" ] && [ "$(date +%s)" -lt "$end" ]; do sleep 0.05; done
    [ -s "$1" ]
}

disk_locked "$L" bash -c "echo A-in >>'$WORK/order'; sleep 1; echo A-out >>'$WORK/order'" &
a=$!
until_file "$WORK/order" 5 || fail "the first contender never started"
disk_locked "$L" bash -c "echo B-in >>'$WORK/order'; echo B-out >>'$WORK/order'" >"$WORK/b.out" 2>&1
wait "$a"
order="$(tr '\n' ' ' <"$WORK/order")"
[ "$order" = "A-in A-out B-in B-out " ] || fail "the contenders overlapped: $order"
[ "${CI_DISK_LOCK_CANARY:-}" = 1 ] || grep -q "^disk_locked: waiting for $L (held by pid [0-9]" "$WORK/b.out" \
    || fail "the second contender did not name the holder: $(cat "$WORK/b.out")"

{ disk_locked "$L" bash -c "echo \$PPID \$\$ >'$WORK/holder'; exec sleep 300"; } 2>/dev/null &
c=$!
until_file "$WORK/holder" 5 || fail "the holder never started"
read -r hpy hsh <"$WORK/holder"
kill -KILL "$hpy" "$hsh" 2>/dev/null
wait "$c" 2>/dev/null
[ "$(cat "$L" 2>/dev/null)" = "$hpy" ] || fail "$L does not hold the killed holder's pid alone"
t0=$(date +%s)
CI_DISK_LOCK_WAIT=5 disk_locked "$L" true >"$WORK/d.out" 2>&1 || fail "the lock of a dead holder was not taken: $(cat "$WORK/d.out")"
[ $(( $(date +%s) - t0 )) -le 2 ] || fail "the lock of a dead holder took $(( $(date +%s) - t0 )) s"

mkdir -p "$WORK/bin" "$WORK/out/build"
printf '#!/bin/sh\nfor i in $(seq 1 20); do echo "make line $i"; done\nexit 2\n' >"$WORK/bin/make"
chmod +x "$WORK/bin/make"
out="$(PATH="$WORK/bin:$PATH" CI_LOG_DIR="$WORK/logs" AZOS_OUT="$WORK/out" PAR_JOB="" MADE_DISKS=" " \
    bash -c ". '$ROOT/tools/gate/ci/disk.sh'; par_shared() { return 0; }; make_disk '$WORK/out/build/disk-x.img'; echo returned")"
rc=$?
[ "$rc" = 1 ] || fail "make_disk exited $rc on a failed make, not 1"
printf '%s\n' "$out" | grep -q "FATAL: disk image build failed" || fail "no FATAL line"
printf '%s\n' "$out" | grep -q "| make line 20$" || fail "the log's last line was not printed"
printf '%s\n' "$out" | grep -q "| make line 6$" || fail "the log's 15th line from the end was not printed"
printf '%s\n' "$out" | grep -q "| make line 5$" && fail "more than 15 log lines were printed"
[ -f "$WORK/logs/make-disk-disk-x.img.log" ] || fail "no make log under CI_LOG_DIR"

[ "$verdict" = ok ] && echo "ok: contenders serialised, a dead holder's lock taken, a failed make printed its log end"
[ "$verdict" = ok ]
