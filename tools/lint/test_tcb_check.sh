#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Host test of tools/lint/tcb_check.sh on a copy of the workspace manifests: the clean tree passes and each
# planted fault turns the lint red with the edge or crate it names.
#
#     bash tools/lint/test_tcb_check.sh      (exit 0 = all pass)

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export AZOS_PYTHON="${AZOS_PYTHON:-$(sh "$ROOT/tools/build/pick_python.sh" "${AZOS_OUT:+$AZOS_OUT/venv/build/bin/python}")}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/tcb-test.XXXXXX")"
trap 'rm -rf "${tmp:?}"' EXIT
fails=0

fresh() { # fresh <dir>: manifests, the off-image table and the lint itself
    local d="$1" f
    mkdir -p "$d/tools/lint"
    cp "$ROOT/Cargo.toml" "$d/Cargo.toml"
    cp "$ROOT/tools/lint/tcb_check.sh" "$ROOT/tools/lint/tcb_off_image.tsv" "$d/tools/lint/"
    while IFS= read -r f; do
        mkdir -p "$d/${f%/*}"
        cp "$ROOT/$f" "$d/$f"
    done < <(cd "$ROOT" && find crates arch -name Cargo.toml -type f)
}

expect() { # expect <name> <dir> <want rc> <pattern>
    local name="$1" d="$2" want="$3" pat="$4" out rc
    out="$(bash "$d/tools/lint/tcb_check.sh" 2>&1)"; rc=$?
    if [ "$rc" -eq "$want" ] && printf '%s\n' "$out" | grep -q -- "$pat"; then
        echo "ok   $name"
    else
        echo "FAIL $name (rc=$rc want $want, pattern '$pat')"
        printf '%s\n' "$out" | sed 's/^/     /' | sed -n 1,12p
        fails=$((fails + 1))
    fi
}

add_dep() { # add_dep <dir> <crate dir> <line>: a line right under [dependencies]
    local toml="$1/$2/Cargo.toml"
    awk -v l="$3" '{print} /^\[dependencies\]$/ && !d {print l; d=1}' "$toml" > "$toml.new" && mv "$toml.new" "$toml"
    grep -qF -- "$3" "$toml" || { echo "FAIL planting into $toml landed nowhere"; fails=$((fails + 1)); }
}

fresh "$tmp/clean"
expect "clean tree passes" "$tmp/clean" 0 "ok: certified-partition check passed"

fresh "$tmp/scaf"
add_dep "$tmp/scaf" crates/core/abi 'azos_ktest = { path = "../ktest" }'
expect "core -> scaffold edge is red" "$tmp/scaf" 1 "azos_abi -> azos_ktest"

fresh "$tmp/scafopt"
add_dep "$tmp/scafopt" crates/core/abi 'azos_ktest = { path = "../ktest", optional = true }'
expect "optional core -> scaffold edge is not counted" "$tmp/scafopt" 0 "scaffold violations found: 0"

fresh "$tmp/prof"
add_dep "$tmp/prof" crates/core/abi 'azos_relobj = { path = "../relobj" }'
expect "core -> profile edge is red" "$tmp/prof" 1 "azos_abi -> azos_relobj"

fresh "$tmp/target"
printf '\n[ target."x86_64-unknown-none".build-dependencies ]\nrenamed = { package = "azos_ktest", path = "../../crates/core/ktest" }\n' >> "$tmp/target/arch/x86_64/Cargo.toml"
expect "target build dependency alias is red" "$tmp/target" 1 "azos_arch_x86_64 -> azos_ktest"

fresh "$tmp/arch"
printf '\nazos_ktest = { path = "../../crates/core/ktest" }\n' >> "$tmp/arch/arch/x86_64/Cargo.toml"
expect "existing x86 target dependency table is checked" "$tmp/arch" 1 "azos_arch_x86_64 -> azos_ktest"

fresh "$tmp/build"
printf '\n[build-dependencies.renamed]\npackage = "azos_ktest"\npath = "../ktest"\n' >> "$tmp/build/crates/core/abi/Cargo.toml"
expect "expanded build dependency is red" "$tmp/build" 1 "azos_abi -> azos_ktest"

fresh "$tmp/dev"
printf '\n[dev-dependencies]\nazos_ktest = { path = "../ktest" }\n' >> "$tmp/dev/crates/core/abi/Cargo.toml"
expect "dev dependency is red" "$tmp/dev" 1 "azos_abi -> azos_ktest"

fresh "$tmp/unlisted"
mkdir -p "$tmp/unlisted/crates/core/newcrate"
printf '[package]\nname = "azos_newcrate"\n' > "$tmp/unlisted/crates/core/newcrate/Cargo.toml"
expect "unclassified crate is red" "$tmp/unlisted" 1 "not classified on any list"

fresh "$tmp/stale"
rm -rf "${tmp:?}/stale/crates/core/ktest"
expect "listed crate that left the tree is red" "$tmp/stale" 1 "no crate in the tree"

fresh "$tmp/twice"
printf 'abi\t-\n' >> "$tmp/twice/tools/lint/tcb_off_image.tsv"
expect "crate on two lists is red" "$tmp/twice" 1 "classified on more than one list"

[ "$fails" -eq 0 ] && echo "tcb_check: all cases pass"
exit "$fails"
