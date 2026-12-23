#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# The configuration a host test suite (tests/host/<suite>) builds against, outside the gate.
#
#   tools/test/host_env.sh CMD...   run CMD with KCONFIG_CONFIG, TOPOLOGY_PUBKEY_PATH, AZOS_OUT and PYTHONPATH set, e.g. in tests/host/<suite>: ../../../tools/test/host_env.sh cargo test --release
#   tools/test/host_env.sh          print the `export ...` line
#
# The file is the gate's robot cell with the Linux personality (ci_check.sh GATE_LX_ROBOT_DEFC_RV + GATE_KCONFIG_EXTRA, which host_cargo gives
# the suites), expanded into $AZOS_OUT/build/host-tests.config of this checkout.
set -eu
repo="$(cd "$(dirname "$0")/../.." && pwd)" here="$PWD"
cd "$repo"
. tools/lib/kconfiglib.sh
out="${AZOS_OUT:-$(python3 tools/lib/out_dir.py)}"
defc="$(sed -n 's/^GATE_LX_ROBOT_DEFC_RV=//p' tools/gate/ci_check.sh)"
extra="$(sed -n '/^GATE_KCONFIG_EXTRA="/,/"$/p' tools/gate/ci_check.sh)"
[ -n "$defc" ] && [ -n "$extra" ] || { echo "host_env: ci_check.sh no longer names the robot cell" >&2; exit 1; }
REPO_ROOT="$repo" GATE_KCONFIG_EXTRA=""
eval "$extra"
kc="$out/build/host-tests.config"
mkdir -p "$out/build"
{ cat "config/defconfigs/$defc.config"; echo "$GATE_KCONFIG_EXTRA"; } >"$kc.new"
KCONFIG_CONFIG="$kc.new" python3 -m olddefconfig >/dev/null 2>&1 || { echo "host_env: olddefconfig failed on $defc" >&2; exit 1; }
rm -f "${kc:?}.new.old"
cmp -s "$kc.new" "$kc" && rm -f "${kc:?}.new" || mv -f "$kc.new" "$kc"
[ -f tools/keys/test_pub.bin ] || python3 tools/sign/gen_test_key.py >/dev/null
export KCONFIG_CONFIG="$kc" TOPOLOGY_PUBKEY_PATH="$repo/tools/keys/test_pub.bin" AZOS_OUT="$out"
[ $# -gt 0 ] || { echo "export KCONFIG_CONFIG=$kc TOPOLOGY_PUBKEY_PATH=$TOPOLOGY_PUBKEY_PATH AZOS_OUT=$out PYTHONPATH=$PYTHONPATH"; exit 0; }
cd "$here" && exec "$@"
