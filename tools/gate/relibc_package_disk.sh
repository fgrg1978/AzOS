#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Stage a C program linked with relibc on a private native volume, as a signed package: the
# package supplies its image binding and the component manager lends its output console.
# relibc_package_disk.sh ISA FAT OUTPUT CONFIG SELECT [PROGRAM [MODE]]: PROGRAM is a
# source of userspace/tests/relibc (random). With a MODE the signed topology also
# carries the probe's row as a deferred row, and the package fills it: `fill`
# names the signer, `bad-filler` names a digest no package has.
set -euo pipefail
isa=$1 fat=$2 output=$3 cfg=$4 select=$5 prog=${6:-random} mode=${7:-}
work=$(mktemp -d "${fat%/*}/relibc-package.XXXXXX")
trap 'rm -rf "$work"' EXIT
pkg() { python3 tools/image/azpkg.py "$@"; }

make relibc-one ISA="$isa" RELIBC_PROGS="$prog" "RELIBC_KCONFIG_$isa=$cfg" "RELIBC_OUT_$isa=$work/out"
cp "$work/out/$isa/$prog.elf" "$work/probe.elf"
cat >"$work/package.toml" <<'EOF'
[package]
name = "c-probe"
version = "1.0"
hardware = ["sbc"]
licence = "Apache-2.0"
rows = "rows.toml"
[image."CPROBE.ELF"]
path = "probe.elf"
licence = "Apache-2.0"
EOF
cat >"$work/rows.toml" <<'EOF'
format = 1
[task.CPROBE.ELF]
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
case "$mode" in
    "") ;;
    fill) filler='{ signer = "random" }' ;;
    bad-filler) filler="{ image_sha256 = \"$(printf '0%.0s' $(seq 64))\" }" ;;
    *) echo "relibc_package_disk.sh: unknown mode $mode" >&2; exit 2 ;;
esac
if [ -n "$mode" ]; then
    cat >>"$work/caps" <<EOF

[task.CPROBE.ELF]
class = "best_effort"
priority = 20
mem_pages = 512
install = "deferred"
filled_by = $filler
start = true
caps = [
    { kind = "endpoint", target = "entropy", perm = "r" },
]
EOF
fi
cat >>"$work/caps" <<'EOF'

[volume.pkg]
partition = "gpt:40e71ca6-7360-5493-8fa9-468140fbf1b4"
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
python3 tools/image/make_parted_disk.py --gpt --id relibc-pkg --vol "$work/volume" "$fat" "$output"
