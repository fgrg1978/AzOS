#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Self-test for tools/gate/step_timeout.py.
#
#     bash tools/gate/step_timeout_selftest.sh                          # expect: ok
#     GATE_STEP_TIMEOUT_CANARY=1 bash tools/gate/step_timeout_selftest.sh   # expect: FAIL
#
# A fake step that sleeps past its limit must end RED (exit 124) within the limit plus a
# few seconds, name the step, and leave no process behind. A fake `cargo test` whose
# test binary hangs must have the unfinished test named in the report. A step that
# finishes in time must pass through untouched.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ST="$ROOT/tools/gate/step_timeout.py"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/step_timeout_selftest.XXXXXX")"
verdict=ok
cleanup() {
    local f p
    for f in "$WORK"/*.pid; do
        [ -e "$f" ] || continue
        p="$(cat "$f")"; kill -KILL "$p" 2>/dev/null
    done
    rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; verdict=FAIL; }

# 1. A step that sleeps past its limit, with a child that must die with it.
start=$(date +%s)
out="$(cd "$WORK" && python3 "$ST" --name fake-sleep --build 2 -- bash -c 'sleep 300 & echo $! >"$0/child.pid"; echo $$ >"$0/parent.pid"; sleep 300' "$WORK" 2>&1)"
rc=$?
took=$(( $(date +%s) - start ))
[ "$rc" = 124 ] || fail "timed-out step exited $rc, not 124"
[ "$took" -le 8 ] || fail "timed-out step took ${took} s for a 2 s limit"
printf '%s\n' "$out" | grep -q "^GATE TIMEOUT: step 'fake-sleep'" || fail "the report does not name the step: $out"
sleep 0.3
for f in child parent; do
    pid="$(cat "$WORK/$f.pid" 2>/dev/null)"
    if [ -z "$pid" ]; then fail "the fake step never started ($f)"
    elif kill -0 "$pid" 2>/dev/null && [ "$(ps -o stat= -p "$pid" | cut -c1)" != Z ]; then fail "$f process $pid survived the timeout"; fi
done

# 2. A fake `cargo test`: one test finished, then the binary hangs; the other is named.
mkdir -p "$WORK/bin" "$WORK/suite"
cat >"$WORK/bin/hung_tests" <<'BIN'
#!/usr/bin/env bash
if [ "${1:-}" = --list ]; then printf 'quick::passes: test\nlock::deadlocks: test\n'; exit 0; fi
echo "test quick::passes ... ok"
sleep 300 & echo $! >"${0%/*}/../hung.pid"
wait
BIN
cat >"$WORK/bin/cargo" <<CARGO
#!/usr/bin/env bash
echo "     Running tests/hung.rs ($WORK/bin/hung_tests)" >&2
exec "$WORK/bin/hung_tests"
CARGO
chmod +x "$WORK/bin/hung_tests" "$WORK/bin/cargo"
out="$(cd "$WORK/suite" && python3 "$ST" --name fake-suite --build 5 --run 2 -- "$WORK/bin/cargo" test --release 2>&1)"
rc=$?
[ "$rc" = 124 ] || fail "hung test binary exited $rc, not 124"
printf '%s\n' "$out" | grep -q "unfinished tests.*lock::deadlocks" || fail "the report does not name the hung test: $out"
printf '%s\n' "$out" | grep -q "unfinished tests.*quick::passes" && fail "the report names a test that finished"
sleep 0.3
pid="$(cat "$WORK/hung.pid" 2>/dev/null)"
[ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && [ "$(ps -o stat= -p "$pid" | cut -c1)" != Z ] && fail "hung binary's child $pid survived"

# 3. A step inside its limit passes through with its status and output.
out="$(python3 "$ST" --build 5 -- bash -c 'echo hello; exit 3' 2>&1)"; rc=$?
[ "$rc" = 3 ] && [ "$out" = hello ] || fail "in-time step changed: rc=$rc out=$out"

[ "$verdict" = ok ] && echo "ok: a sleeping step and a hung test binary ended RED within the limit, named, and left nothing running"
[ "$verdict" = ok ]
