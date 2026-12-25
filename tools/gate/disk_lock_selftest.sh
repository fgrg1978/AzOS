#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Self-test for the volumes gate rows share (tools/gate/ci/disk.sh, tools/gate/gate_out.py), on a `make` that
# writes its image in two halves a second apart.
#
#     bash tools/gate/disk_lock_selftest.sh                         # expect: ok
#     CI_DISK_LOCK_CANARY=1 bash tools/gate/disk_lock_selftest.sh   # expect: FAIL (overlap)
#
# 1. Two rows take one volume at once: one make at a time, and each row's copy is whole. 2. A holder killed with
#    SIGKILL leaves a dead pid in the lock file; the next row takes the lock at once. 3. A failed make stops
#    make_disk with its log kept and the last 15 lines printed.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/disk_lock_selftest.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
export AZOS_OUT="$WORK/out" CI_LOG_DIR="$WORK/logs" CI_CHECK_DIR="$ROOT/tools" CI_GATE_SRC="$WORK/run" KCONFIG_CONFIG="$WORK/config"
mkdir -p "$AZOS_OUT/build" "$CI_LOG_DIR" "$WORK/bin"
: >"$KCONFIG_CONFIG"
PAR_JOB=""
par_shared() { return 0; }
logged() { "$@" >>"$CI_LOG_DIR/build.log" 2>&1; }
. "$ROOT/tools/gate/ci/disk.sh"
IMG="$AZOS_OUT/build/disk-x.img"
verdict=ok
fail() { echo "FAIL: $*"; verdict=FAIL; }

until_file() { # until_file <path> <seconds>
    local end=$(( $(date +%s) + $2 ))
    while [ ! -s "$1" ] && [ "$(date +%s)" -lt "$end" ]; do sleep 0.05; done
    [ -s "$1" ]
}

cat >"$WORK/bin/make" <<EOF
#!/bin/sh
echo in >>"$WORK/order"
[ ! -f "$IMG" ] || { echo out >>"$WORK/order"; exit 0; }
echo first >"$IMG"; sleep 1; echo second >>"$IMG"
echo out >>"$WORK/order"
EOF
chmod +x "$WORK/bin/make"
OLDPATH="$PATH"; PATH="$WORK/bin:$PATH"

( row_disk "$IMG" "$WORK/a.img" ) &
a=$!
until_file "$WORK/order" 10 || fail "the first row never ran make"
( make_disk "$IMG"; row_disk "$IMG" "$WORK/b.img" )
wait "$a"
order="$(tr '\n' ' ' <"$WORK/order")"
[ "$order" = "in out in out " ] || fail "the two rows overlapped: $order"
for copy in a b; do
    [ "$(tr '\n' ' ' <"$WORK/$copy.img" 2>/dev/null)" = "first second " ] || fail "row $copy booted a part of the image"
done

L="$AZOS_OUT/build/.make_disk.lock"
python3 -c 'import fcntl, os, sys, time
f = open(sys.argv[1], "w"); fcntl.flock(f, fcntl.LOCK_EX); f.write("pid %d\n" % os.getpid()); f.flush()
open(sys.argv[2], "w").write(str(os.getpid())); time.sleep(300)' "$L" "$WORK/holder" &
c=$!
until_file "$WORK/holder" 10 || fail "the holder never started"
if [ "${CI_DISK_LOCK_CANARY:-}" != 1 ] && CI_DISK_LOCK_WAIT=1 row_disk "$IMG" "$WORK/c.img"; then
    fail "the lock was taken from a holder that lives"
fi
{ kill -KILL "$c"; wait "$c"; } 2>/dev/null
CI_DISK_LOCK_WAIT=5 row_disk "$IMG" "$WORK/c.img" || fail "the lock of a dead holder was not taken"

printf '#!/bin/sh\nfor i in $(seq 1 20); do echo "make line $i"; done\nexit 2\n' >"$WORK/bin/make"
out="$(make_disk "$AZOS_OUT/build/disk-y.img"; echo returned)"
printf '%s\n' "$out" | grep -q "^returned" && fail "make_disk returned after a failed make"
printf '%s\n' "$out" | grep -q "FATAL: disk image build failed" || fail "no FATAL line"
printf '%s\n' "$out" | grep -q "| make line 20$" || fail "the log's last line was not printed"
printf '%s\n' "$out" | grep -q "| make line 6$" || fail "the log's 15th line from the end was not printed"
printf '%s\n' "$out" | grep -q "| make line 5$" && fail "more than 15 log lines were printed"
[ -f "$CI_LOG_DIR/make-disk-disk-y.img.log" ] || fail "no make log under CI_LOG_DIR"
PATH="$OLDPATH"

# 4. A real make takes the directory its command line names, with no AZOS_OUT in the environment.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
printf 'include %s/mk/lock.mk\nt:\n\t@echo held\n' "$ROOT" >"$WORK/held.mk"
out="$(env -u AZOS_OUT -u AZOS_OUT_HELD make -f "$WORK/held.mk" t AZOS_OUT="$WORK/named" 2>&1)"
[ "$out" = held ] && grep -q "a make" "$WORK/named/build/.gate.lock" || fail "a make did not take the directory of its command line: $out"

[ "$verdict" = ok ] && echo "ok: two rows took one volume in turn, a dead holder's lock was taken, a failed make printed its log end"
[ "$verdict" = ok ]
