#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Type-check every ring-3 program mk/userspace.mk builds, on each ISA given, with the cargo line of
# its own rule (target spec, features, flags) and a configuration that turns every program on, plus
# the build variants its Cargo metadata names, and compile the C test programs:
#   tools/build/userspace_check.sh [--list] <riscv64|aarch64|x86_64>...
# The units come from make's rule database and the program metadata (tools/build/optional_programs.py),
# so a program that only an option builds (lxrt, lxsrv, stress, the bench variants) is checked
# whatever the caller's configuration, and a program no rule builds is red. Nothing is linked or copied
# for a Rust program. std programs check against the SDK `make sdk` builds. The board variants
# (build/board/) are left out: they are the same crates under the fleet's own key, which only a
# release build names. --list prints the units and runs none.
# Exit 0 green, 1 a unit failed or a program has no unit, 2 usage or a rule that prints no cargo line.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
. tools/lib/kconfiglib.sh
usage="usage: tools/build/userspace_check.sh [--list] <riscv64|aarch64|x86_64>..."
list=0
[ "${1:-}" = --list ] && { list=1; shift; }
[ "$#" -gt 0 ] || { echo "$usage"; exit 2; }
for isa in "$@"; do
    case "$isa" in riscv64|aarch64|x86_64) ;; *) echo "$usage"; exit 2 ;; esac
done
AZOS_OUT="${AZOS_OUT:-$(python3 tools/lib/out_dir.py)}"; export AZOS_OUT
mkdir -p "$AZOS_OUT/build"
fail=0 pairs="" ctargets="" nrules=0
for isa in "$@"; do
    cfg="$AZOS_OUT/build/userspace-all-$isa.config"
    { cat "config/defconfigs/generic-sbc-$isa-dev+qemu+linux+gui.config"; python3 tools/build/gen_userspace_kconfig.py --all-on; } > "$cfg.new" || exit 2
    KCONFIG_CONFIG="$cfg.new" python3 -m olddefconfig >/dev/null 2>&1 || exit 2
    rm -f "${cfg:?}.new.old"
    if cmp -s "$cfg.new" "$cfg"; then rm -f "${cfg:?}.new"; else mv -f "$cfg.new" "$cfg"; fi
    # The riscv64 recipes normally read qemu-dev.config, which make sdk for
    # a later ISA overwrites before we run the collected cargo lines. Use the
    # already expanded riscv64 configuration for its SDK and user flags.
    mk_args=("ARCH=$isa")
    if [ "$isa" = riscv64 ]; then
        mk_args+=("RV_USER_KCONFIG=$cfg")
    fi
    mk() { KCONFIG_CONFIG="$cfg" make --no-print-directory "${mk_args[@]}" "$@"; }
    # A recipe reads the key's choice from the ISA's configuration when it is printed.
    [ "$isa" = riscv64 ] || mk "$AZOS_OUT/build/$isa.config" >/dev/null 2>&1 || { echo "userspace check: cannot make the $isa configuration"; exit 2; }
    db="$(mk -pqn 2>/dev/null)"   # -q exits 1 when anything is out of date
    targets="$(python3 tools/build/userspace_elfs.py "$isa" <<< "$db" | grep -v /board/)"
    [ -n "$targets" ] || { echo "userspace check: no ring-3 rule for $isa"; exit 2; }
    nrules=$((nrules + $(wc -l <<< "$targets")))
    # shellcheck disable=SC2086  # one word per target
    lines="$(mk -n -B $targets 2>/dev/null | grep -E ' build --release ' | grep -E '^cd [^ ]+ && |sdk_cargo\.py' | sort -u)"
    [ -n "$lines" ] || { echo "userspace check: no cargo line for the $isa rules"; exit 2; }
    # A line that reads a made file (`$(cat '<dir>/vsbench.features')`, `KCONFIG_CONFIG='<user config>'`)
    # needs it made first: nothing else here runs a prerequisite.
    stamps="$(grep -oE "cat '[^']+\.features'|KCONFIG_CONFIG='[^']+'" <<< "$lines" | sed -E "s/^(cat |KCONFIG_CONFIG=)'//; s/'\$//" | sort -u)"
    if [ "$list" = 0 ] && [ -n "$stamps" ]; then
        # shellcheck disable=SC2086  # one word per stamp
        mk $stamps >/dev/null 2>&1 || { echo "userspace check: cannot make the $isa feature stamps"; exit 2; }
    fi
    if [ "$list" = 0 ] && grep -q 'sdk_cargo\.py' <<< "$lines"; then
        mk sdk >/dev/null 2>&1 || { echo "userspace check: make sdk failed for $isa"; exit 2; }
    fi
    pairs="$pairs$(sed "s/^/$isa	/" <<< "$lines")"$'\n'
    c="$(python3 tools/build/optional_programs.py c-targets <<< "$db" 2>"$AZOS_OUT/build/userspace-c-$isa.err")" || fail=1
    ctargets="$ctargets$(sed "s/^/$isa	/" <<< "$c")"$'\n'
done
units="$(printf '%s' "$pairs" | python3 tools/build/optional_programs.py units 2>"$AZOS_OUT/build/userspace-units.err")" || fail=1
# The C rules are the same in every ISA's database: each target is compiled once.
cunits="$(awk -F'\t' 'NF == 3 && !seen[$3]++ { print "c " $2 "\t" $1 "\t" $3 }' <<< "$ctargets")"
errs="$(cat "$AZOS_OUT/build/userspace-units.err" "$AZOS_OUT/build/userspace-c-$1.err" | sort -u)"
[ -z "$errs" ] || printf '%s\n' "$errs"
if [ "$list" = 1 ]; then
    printf '%s\n' "$units"
    [ -z "$cunits" ] || awk -F'\t' '{ print $1 "\tmake ARCH=" $2 " " $3 }' <<< "$cunits"
    exit "$fail"
fi
n=0
run() { # run <label> <isa> <command>
    n=$((n + 1))
    printf "  %-60s" "$1..."
    if out="$(KCONFIG_CONFIG="$AZOS_OUT/build/userspace-all-$2.config" bash -c "$3" 2>&1 </dev/null)"; then echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed 's/^/      /'
    fi
}
while IFS=$'\t' read -r label cmd; do
    [ -n "$label" ] && run "$label" "${label%% *}" "$cmd"
done <<< "$units"
while IFS=$'\t' read -r label isa target; do
    [ -n "$label" ] && run "$label" "$isa" "make --no-print-directory ARCH=$isa '$target'"
done <<< "$cunits"
echo "userspace check: $n units for $nrules rules, $*"
exit "$fail"
