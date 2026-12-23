#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Model-check TLA+ specs of formal/tla with TLC.
#
#     bash tools/gate/tlc_models.sh [--require] <spec>...   # e.g. estop_gate
#     bash tools/gate/tlc_models.sh [--require] --all       # every <spec>.tla with a <spec>.cfg
#
# A spec passes when its <spec>.cfg finds no error and every <spec>_mut_*.cfg (one injected defect
# each; at least one) is rejected for the invariant named on its `expect:` line.
# The checker is `tlc` on PATH, or `java -jar $TLA2TOOLS_JAR` with a Java that runs.
# Exit 0: every spec passed. 1: a spec did not behave, or --require and no checker. 2: no checker.
# TLA_DIR overrides the directory of the specs (the self-test points it at its own).
# TLC_MODELS_CANARY=1 lets --require pass a missing checker: tools/gate/tlc_models_selftest.sh must fail.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIR="${TLA_DIR:-$ROOT/formal/tla}"
require=0
all=0
specs=()
for a in "$@"; do
    case "$a" in
        --require) require=1 ;;
        --all) all=1 ;;
        -*) echo "tlc_models: unknown option $a" >&2; exit 1 ;;
        *) specs+=("$a") ;;
    esac
done
if [ "$all" = 1 ]; then
    for t in "$DIR"/*.tla; do
        [ -f "${t%.tla}.cfg" ] && specs+=("$(basename "${t%.tla}")")
    done
fi
[ "${#specs[@]}" -gt 0 ] || { echo "tlc_models: no spec named" >&2; exit 1; }

if command -v tlc >/dev/null 2>&1; then
    tlc_run() { tlc "$@"; }
elif [ -n "${TLA2TOOLS_JAR:-}" ] && [ -f "$TLA2TOOLS_JAR" ] && command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
    tlc_run() { java -jar "$TLA2TOOLS_JAR" "$@"; }
else
    echo "no TLC: neither tlc on PATH nor a runnable java -jar \$TLA2TOOLS_JAR"
    [ "$require" = 1 ] && [ -z "${TLC_MODELS_CANARY:-}" ] && exit 1
    exit 2
fi

meta="$(mktemp -d "${TMPDIR:-/tmp}/tlc_models.XXXXXX")"
trap 'rm -rf "${meta:?}"' EXIT
red=0
for spec in "${specs[@]}"; do
    wrong=""
    if [ ! -f "$DIR/$spec.tla" ] || [ ! -f "$DIR/$spec.cfg" ]; then
        echo "$spec: no $spec.tla with its $spec.cfg"; red=1; continue
    fi
    out="$(cd "$DIR" && tlc_run -workers auto -metadir "$meta/$spec" -config "$spec.cfg" "$spec.tla" 2>&1)"
    printf '%s\n' "$out" | grep -qF "No error has been found" || wrong="$spec.cfg"
    n=0
    for cfg in "$DIR/${spec}"_mut_*.cfg; do
        [ -f "$cfg" ] || continue
        n=$((n + 1))
        name="$(basename "$cfg")"
        want="$(sed -n 's/^\\\* expect: //p' "$cfg")"
        out="$(cd "$DIR" && tlc_run -workers auto -metadir "$meta/$name" -config "$name" "$spec.tla" 2>&1)"
        printf '%s\n' "$out" | grep -qF "Invariant ${want:-<no expect line>} is violated" || wrong="$wrong $name"
    done
    [ "$n" -gt 0 ] || wrong="$wrong (no ${spec}_mut_*.cfg)"
    if [ -n "$wrong" ]; then
        echo "$spec: TLC did not behave as expected for: ${wrong# }"; red=1
    else
        echo "$spec: ok, $n negatives rejected"
    fi
done
exit "$red"
