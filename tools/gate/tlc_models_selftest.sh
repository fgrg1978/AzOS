#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Self-test for tools/gate/tlc_models.sh, with a fake `tlc` and specs of its own.
#
#     bash tools/gate/tlc_models_selftest.sh                         # expect: ok
#     TLC_MODELS_CANARY=1 bash tools/gate/tlc_models_selftest.sh     # expect: FAIL: --require ...
#
# A negative the checker rejects for its invariant passes; one it accepts, or a spec with no
# negative, is red; no checker is a skip (exit 2) and, with --require, red.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TM="$ROOT/tools/gate/tlc_models.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/tlc_models_selftest.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
verdict=ok
fail() { echo "FAIL: $*"; verdict=FAIL; }

mkdir -p "$WORK/bin" "$WORK/tla" "$WORK/none"
cat >"$WORK/bin/tlc" <<'FAKE'
#!/usr/bin/env bash
cfg=""
while [ $# -gt 0 ]; do [ "$1" = -config ] && cfg="$2"; shift; done
want="$(sed -n 's/^\\\* expect: //p' "$cfg")"
if [ -n "$want" ] && ! grep -q ACCEPTED "$cfg"; then
    echo "Error: Invariant $want is violated."
else
    echo "Model checking completed. No error has been found."
fi
FAKE
chmod +x "$WORK/bin/tlc"
for s in good bad bare; do printf -- '---- MODULE %s ----\n====\n' "$s" >"$WORK/tla/$s.tla"; : >"$WORK/tla/$s.cfg"; done
printf '\\* expect: Safe\n' >"$WORK/tla/good_mut_one.cfg"
printf '\\* expect: Safe\n' >"$WORK/tla/bad_mut_one.cfg"
printf '\\* expect: Safe\n\\* ACCEPTED\n' >"$WORK/tla/bad_mut_two.cfg"
run() { env -u TLA2TOOLS_JAR TLA_DIR="$WORK/tla" PATH="$1:/usr/bin:/bin" bash "$TM" "${@:2}" 2>&1; }

out="$(run "$WORK/bin" good)"; rc=$?
[ "$rc" = 0 ] || fail "a rejected negative did not pass: rc=$rc $out"
out="$(run "$WORK/bin" bad)"; rc=$?
[ "$rc" = 1 ] || fail "an accepted negative passed: rc=$rc"
printf '%s\n' "$out" | grep -q "bad_mut_two.cfg" || fail "the accepted negative is not named: $out"
printf '%s\n' "$out" | grep -q "bad_mut_one.cfg" && fail "a rejected negative is named: $out"
out="$(run "$WORK/bin" bare)"; rc=$?
[ "$rc" = 1 ] || fail "a spec with no negative passed: rc=$rc"
out="$(run "$WORK/bin" --all)"; rc=$?
for s in good bad bare; do printf '%s\n' "$out" | grep -q "^$s: " || fail "--all left out $s: $out"; done
[ "$rc" = 1 ] || fail "--all with red specs passed: rc=$rc"
out="$(run "$WORK/none" good)"; rc=$?
[ "$rc" = 2 ] || fail "no checker is not a skip: rc=$rc $out"
out="$(run "$WORK/none" --require good)"; rc=$?
[ "$rc" = 1 ] || fail "--require passed a missing checker: rc=$rc"

[ "$verdict" = ok ] && echo "ok: rejected negatives pass, an accepted one or none is red, no checker skips and is red under --require"
[ "$verdict" = ok ]
