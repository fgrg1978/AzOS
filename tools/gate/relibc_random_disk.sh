#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Stage the C probe on a private native volume. The signed package supplies
# its image binding and the component manager lends its output console.
set -euo pipefail
isa=$1 fat=$2 output=$3 cfg=$4 select=$5
work=$(mktemp -d "${fat%/*}/relibc-random.XXXXXX")
trap 'rm -rf "$work"' EXIT
pkg() { python3 tools/image/azpkg.py "$@"; }

make relibc-one ISA="$isa" RELIBC_PROGS=random "RELIBC_KCONFIG_$isa=$cfg" "RELIBC_OUT_$isa=$work/out"
cp "$work/out/$isa/random.elf" "$work/random.elf"
cat >"$work/package.toml" <<'EOF'
[package]
name = "random-probe"
version = "1.0"
hardware = ["sbc"]
licence = "Apache-2.0"
rows = "rows.toml"
[image."CRANDOM.ELF"]
path = "random.elf"
licence = "Apache-2.0"
EOF
cat >"$work/rows.toml" <<'EOF'
format = 1
[task.CRANDOM.ELF]
class = "best_effort"
priority = 20
mem_pages = 512
start = true
caps = [
    { kind = "endpoint", target = "entropy", perm = "r" },
]
EOF

make topo-volume TOPO_ISA="$isa" TOPO_IMAGE="$fat" TOPO_SELECT="$select" "TOPO_KCONFIG_$(printf '%s' "$isa" | tr '[:lower:]' '[:upper:]')=$cfg"
mcopy -i "$fat" ::CAPS.TOM "$work/caps"
cat >>"$work/caps" <<'EOF'

[volume.pkg]
partition = 2
mount = "/pkg"
[signer.random]
EOF
pkg keygen "$work/author" >/dev/null
signer=$(pkg keyid "$work/author.pub")
printf 'key_id = "%s"\n' "$signer" >>"$work/caps"
printf 'mem_pages_max = 512\nwarrants = ["endpoint:entropy"]\n' >>"$work/caps"
python3 tools/sign/gen_config_sig.py "$work/caps" --priv tools/keys/test_priv.bin --out "$work/caps.sig"
mcopy -o -i "$fat" "$work/caps" ::CAPS.TOM
mcopy -o -i "$fat" "$work/caps.sig" ::CAPS.SIG

pkg build "$work/package.toml" -o "$work/probe.pkg"
pkg sign "$work/probe.pkg" --key "$work/author.priv"
id=$(pkg verify "$work/probe.pkg" --signer "$signer" | awk '{print $NF}')
[[ "$id" =~ ^[0-9a-f]{64}$ ]]
mkdir "$work/stage"
mv "$work/probe.pkg" "$work/stage/$(printf '%.8s' "$id" | tr a-f A-F).PKG"
python3 tools/image/mkazvol.py create "$work/volume" --size 16M --root "$work/stage"
python3 tools/image/make_parted_disk.py --part1 "$work/volume" "$fat" "$output"
