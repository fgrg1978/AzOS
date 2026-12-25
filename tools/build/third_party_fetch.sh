#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Fetch third-party source trees (.gitmodules) at their pins: each one is a
# gitlink under third_party/, checked out at its path, shallow (one commit, no
# history), and verified (HEAD == the gitlink, the tag peels to it, no local
# change). Nothing fetched is run here: only `git fetch` and
# `git checkout`.
#
#   tools/build/third_party_fetch.sh <name>...   limine linux lvgl u-boot
#   tools/build/third_party_fetch.sh --all
#   add --force-icloud to fetch into a checkout inside iCloud Drive anyway
#
# Why not `git submodule update --init`: every entry is `update = none`, so a
# plain clone never pulls these trees (Linux alone is about 300 MB of pack for
# one shallow commit) into a checkout that does not build them, and above all
# not into the iCloud-synced main checkout, where iCloud duplicates files
# (build inputs included). This script is the one way in, and it refuses an
# iCloud checkout: fetch in a worktree outside it. Builds read the trees in
# place and never write into them (they copy, or build out of tree).
#
# A tree with a `tag` in .gitmodules is fetched by that tag (a server
# may serve no commit by id) and the tag must peel to the gitlink; one without
# is fetched by commit.
#
# LVGL is sparse too (third_party/lvgl: src/, lvgl.h, lv_conf_template.h, the licence files).
# Linux is sparse: the top-level files, the licences and the register-level references of two
# native drivers. The build of vsbench's Linux images streams the full tree from the object
# store (tools/build/lx_kbuild/run.sh), which the depth-1 fetch of the commit brings whole.
#   * drivers/net/ethernet/intel/igc and igb (1.4 MB): the native Intel NIC driver
#     (crates/drivers/net/src/igc.rs) is checked against them; its host tests cite
#     igc_regs.h, igc_defines.h, igc_hw.h and igb's e1000_regs.h by name.
#   * drivers/i2c/busses/i2c-k1.c (24 KB): the same for the native SpacemiT K1 I2C
#     master (crates/drivers/bus/src/i2c_k1.rs).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
gm="$root/.gitmodules"
die() { echo "third_party_fetch: $*" >&2; exit 1; }

linux_sparse() {
    cat <<'SPARSE'
/*
!/*/
/LICENSES/
/drivers/net/ethernet/intel/igc/
/drivers/net/ethernet/intel/igb/
/drivers/i2c/busses/i2c-k1.c
SPARSE
}

lvgl_sparse() {
    cat <<'SPARSE'
/*
!/*/
/src/
/lvgl.h
/lv_conf_template.h
/LICENCE.txt
/LICENSE*
/COPYING*
SPARSE
}

fetch_one() {
    local name="$1" sparse=0 key="submodule.third_party/$1" url tag commit dir got
    url="$(git config -f "$gm" "$key.url")" || die "no third_party/$name in .gitmodules"
    tag="$(git config -f "$gm" "$key.tag" || true)"
    commit="$(git -C "$root" ls-files -s "third_party/$name" | awk '$1 == "160000" { print $2 }')"
    [ -n "$commit" ] || die "third_party/$name is not a gitlink in the index"
    dir="$root/third_party/$name"

    mkdir -p "$dir"
    if [ ! -e "$dir/.git" ]; then
        git -C "$dir" init -q
        git -C "$dir" remote add origin "$url"
    fi
    git -C "$dir" remote set-url origin "$url"
    case "$name" in linux | lvgl)
        sparse=1
        git -C "$dir" config core.sparseCheckout true
        git -C "$dir" sparse-checkout init --no-cone
        "${name}_sparse" >"$(git -C "$dir" rev-parse --absolute-git-dir)/info/sparse-checkout" ;;
    esac
    if [ -n "$tag" ]; then
        git -C "$dir" rev-parse -q --verify "refs/tags/$tag" >/dev/null \
            || git -C "$dir" fetch -q --depth 1 --no-tags origin "refs/tags/$tag:refs/tags/$tag"
        got="$(git -C "$dir" rev-parse "refs/tags/$tag^{commit}")"
        [ "$got" = "$commit" ] || die "$name: tag $tag is $got upstream, the gitlink is $commit"
    elif ! git -C "$dir" cat-file -e "$commit^{commit}" 2>/dev/null; then
        git -C "$dir" fetch -q --depth 1 --no-tags origin "$commit"
    fi
    git -C "$dir" checkout -q -f --detach "$commit"
    case "$name" in linux | lvgl) git -C "$dir" sparse-checkout reapply ;; esac

    got="$(git -C "$dir" rev-parse HEAD)"
    [ "$got" = "$commit" ] || die "$name: HEAD is $got, the gitlink is $commit"
    [ -z "$(git -C "$dir" status --porcelain --untracked-files=no)" ] \
        || die "$name: the checkout differs from $commit"
    echo "third_party_fetch: third_party/$name at ${tag:+$tag }($commit), shallow$([ "$sparse" = 0 ] || echo ' + sparse')"
}

icloud_ok=0 names=()
for a in "$@"; do
    case "$a" in
        --force-icloud) icloud_ok=1 ;;
        --all) while read -r p; do names+=("${p#third_party/}"); done \
                   < <(git config -f "$gm" --get-regexp '^submodule\..*\.path$' | awk '{ print $2 }') ;;
        -*) die "unknown option $a" ;;
        *) names+=("$a") ;;
    esac
done
[ "${#names[@]}" -gt 0 ] || die "usage: tools/build/third_party_fetch.sh <name>... | --all [--force-icloud]"
case "$root" in
    *"Mobile Documents"*)
        [ "$icloud_ok" = 1 ] || die "$root is inside iCloud Drive; fetch in a worktree outside it (or pass --force-icloud)" ;;
esac
for n in "${names[@]}"; do fetch_one "$n"; done
