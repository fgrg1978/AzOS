#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# The configuration a host test suite (tests/host/<suite>) builds against, outside the gate.
#
#   tools/test/host_env.sh CMD...   run CMD with KCONFIG_CONFIG, TOPOLOGY_PUBKEY_PATH, AZOS_OUT and PYTHONPATH set, e.g. in tests/host/<suite>: ../../../tools/test/host_env.sh cargo test --release
#   tools/test/host_env.sh          print the `export ...` line
#   HOST_ENV_LINES=CONFIG_X=y[+CONFIG_Y=n...] tools/test/host_env.sh ...
#                                   the same configuration with those lines set, for the tests that need an option the cell has
#                                   off (the lines a test's `host_needs!` names); fails when a line does not survive olddefconfig
#   HOST_ENV_PRESET=NAME            the shipped preset NAME (tools/build/gen_defconfigs.py) in the robot cell's place, for an option the
#                                   robot cell cannot have; HOST_ENV_LINES apply on it
#
# The file is the gate's robot cell with the Linux personality (ci_check.sh GATE_LX_ROBOT_DEFC_RV + GATE_KCONFIG_EXTRA, which host_cargo gives
# the suites), expanded into $AZOS_OUT/build/host-tests.config of this checkout, or host-tests[-<preset>][-<checksum of the lines>].config.
set -eu
repo="$(cd "$(dirname "$0")/../.." && pwd)" here="$PWD"
cd "$repo"
. tools/lib/kconfiglib.sh
out="${AZOS_OUT:-$(python3 tools/lib/out_dir.py)}"
defc="$(sed -n 's/^GATE_LX_ROBOT_DEFC_RV=//p' tools/gate/ci_check.sh)"
preset="${HOST_ENV_PRESET:-}"
extra="$(sed -n '/^GATE_KCONFIG_EXTRA="/,/"$/p' tools/gate/ci_check.sh)"
[ -n "$defc" ] && [ -n "$extra" ] || { echo "host_env: ci_check.sh no longer names the robot cell" >&2; exit 1; }
REPO_ROOT="$repo" GATE_KCONFIG_EXTRA=""
eval "$extra"
lines="${HOST_ENV_LINES:-}" wants=""
case "$lines" in
    "") kc="$out/build/host-tests${preset:+-$preset}.config" ;;
    *[!A-Za-z0-9_=+]* | +* | *+ | *++*) echo "host_env: HOST_ENV_LINES is CONFIG_X=val joined by +, not '$lines'" >&2; exit 1 ;;
    *) kc="$out/build/host-tests${preset:+-$preset}-$(printf '%s' "$lines" | cksum | cut -d' ' -f1).config" ;;
esac
for one in ${lines//+/ }; do
    case "$one" in
        CONFIG_?*=n) wants="$wants# ${one%%=*} is not set"$'\n' ;;
        CONFIG_?*=?*) wants="$wants$one"$'\n' ;;
        *) echo "host_env: '$one' is not CONFIG_X=val" >&2; exit 1 ;;
    esac
done
mkdir -p "$out/build"
# A file of this run's own: two suites may ask for the same lines at once.
new="$kc.$$"
trap 'rm -f "${new:?}" "${new:?}.old"' EXIT
if [ -n "$preset" ]; then
    defc="$preset"
    python3 tools/build/gen_defconfigs.py --print "$preset" >"$new" || { echo "host_env: no preset $preset" >&2; exit 1; }
else
    { cat "config/defconfigs/$defc.config"; echo "$GATE_KCONFIG_EXTRA"; } >"$new"
fi
printf '%s' "$wants" >>"$new"
KCONFIG_CONFIG="$new" python3 -m olddefconfig >/dev/null 2>&1 || { echo "host_env: olddefconfig failed on $defc" >&2; exit 1; }
rm -f "${new:?}.old"
while IFS= read -r want; do
    [ -z "$want" ] || grep -qxF "$want" "$new" || { echo "host_env: $defc lost '$want' (a symbol it depends on is off)" >&2; exit 1; }
done <<<"$wants"
cmp -s "$new" "$kc" && rm -f "${new:?}" || mv -f "$new" "$kc"
[ -f tools/keys/test_pub.bin ] || python3 tools/sign/gen_test_key.py >/dev/null
export KCONFIG_CONFIG="$kc" TOPOLOGY_PUBKEY_PATH="$repo/tools/keys/test_pub.bin" AZOS_OUT="$out"
[ $# -gt 0 ] || { echo "export KCONFIG_CONFIG=$kc TOPOLOGY_PUBKEY_PATH=$TOPOLOGY_PUBKEY_PATH AZOS_OUT=$out PYTHONPATH=$PYTHONPATH"; exit 0; }
cd "$here" && exec "$@"
