#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# A volume whose signed topology carries ROWPROBE.ELF as a deferred row, and a signed package that brings that image.
# package_row_disk.sh ELF FAT OUTPUT MODE: ELF is the program packaged; FAT already holds its bound CAPS.TOM (`make topo-volume`)
# and is changed in place. MODE `fill`: the row names the package's signer; `bad-filler`: it names a digest no package has;
# `unwarranted`: as `fill`, but the signer's warrants do not cover the row's grant.
set -euo pipefail
elf=$1 fat=$2 output=$3 mode=$4 warrant=endpoint:entropy
part=40e71ca6-7360-5493-8fa9-468140fbf1b4
case "$mode" in
    fill) filler='{ signer = "rowprobe" }' ;;
    unwarranted) filler='{ signer = "rowprobe" }' warrant=endpoint:endpoint.names ;;
    bad-filler) filler="{ image_sha256 = \"$(printf '0%.0s' $(seq 64))\" }" ;;
    *) echo "package_row_disk.sh: unknown mode $mode" >&2; exit 2 ;;
esac
[ -f "$elf" ] || { echo "package_row_disk.sh: no $elf" >&2; exit 1; }
work=$(mktemp -d "${fat%/*}/package-row.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT
pkg() { python3 tools/image/azpkg.py "$@"; }

# The build knows this program's digest: the bytes after it make an image that only the package binds.
{ cat "$elf"; printf 'package row probe'; } >"$work/probe.elf"
cat >"$work/package.toml" <<'EOF'
[package]
name = "row-probe"
version = "1.0"
hardware = ["sbc"]
licence = "Apache-2.0"
rows = "rows.toml"
[image."ROWPROBE.ELF"]
path = "probe.elf"
licence = "Apache-2.0"
EOF
cat >"$work/rows.toml" <<'EOF'
format = 1
[task.ROWPROBE.ELF]
class = "best_effort"
priority = 20
mem_pages = 512
start = true
caps = [
    { kind = "endpoint", target = "entropy", perm = "r" },
]
EOF

pkg keygen "$work/author" >/dev/null
signer=$(pkg keyid "$work/author.pub")
mcopy -i "$fat" ::CAPS.TOM "$work/caps"
cat >>"$work/caps" <<EOF

[task.ROWPROBE.ELF]
class = "best_effort"
priority = 20
mem_pages = 512
install = "deferred"
filled_by = $filler
start = true
caps = [
    { kind = "endpoint", target = "entropy", perm = "r" },
]

[volume.pkg]
partition = "gpt:$part"
mount = "/pkg"
[signer.rowprobe]
key_id = "$signer"
mem_pages_max = 512
warrants = ["$warrant"]
EOF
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
python3 tools/image/make_parted_disk.py --gpt --packages "$part" "$work/volume" "$fat" "$output"
