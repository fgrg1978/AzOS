# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# `exec: package set picks its row (<isa>)`. The device and the author of the update rows (`pkgup_volume`), with a package
# of two programs and one row: PKGHELLO.ELF leads and PKGPLUS.ELF runs under its row. Boot 1 installs it; boot 2 applies
# it, starts the leader by a spawn and PKGPLUS.ELF by autorun, which takes the row's frame budget; boot 3 autoruns
# a file called PKGPLUS.ELF that is not the one the package lists, and it has no row to start under.
# Written without a QEMU run: `CI_PKGUP=1` runs them, as it does the update rows.

# gate-slot: pkgup_row 20
gate_rows_pkgset_row() {
pkgset_package() { # pkgset_package <work>: the old build again, with a second program under the row of the first
    local p="$1/p1.0.0"
    { cat "$p/pkghello.elf"; printf ' pkg-plus'; } >"$p/pkgplus.elf"
    printf '[image."PKGPLUS.ELF"]\npath = "pkgplus.elf"\nlicence = "Apache-2.0"\nrow = "PKGHELLO.ELF"\n' >>"$p/package.toml"
    pkgup_tool tools/image/azpkg.py build "$p/package.toml" -o "$p/p.azpkg" \
      && pkgup_tool tools/image/azpkg.py sign "$p/p.azpkg" --key "$1/author.priv" \
      && cp "$p/p.azpkg" "$1/tftp/ACMEV1.PKG"
}
pkgset_autorun() { # pkgset_autorun <disk> <path>: `autorun` of its CONFIG.INI, signed again
    local ini="$1.set.ini" fat="$1@@1M" rc=0 # the boot volume is partition 1, at LBA 2048
    mcopy -n -i "$fat" ::CONFIG.INI "$ini.in" 2>/dev/null \
      && { printf 'autorun=%s\n' "$2"; sed -e '/^autorun=/d' "$ini.in"; } >"$ini" \
      && mcopy -o -i "$fat" "$ini" ::CONFIG.INI 2>/dev/null \
      && pkgup_tool tools/sign/gen_config_sig.py "$ini" --config-sidecar --counter 1 --image "$1" --out "$ini.sig" \
      && mcopy -o -i "$fat" "$ini.sig" ::CONFIG.SIG || rc=1
    rm -f "${ini:?}" "${ini:?}.in" "${ini:?}.sig"
    return $rc
}
pkgset_judge() { # pkgset_judge <boot 2 log> <boot 3 log> <the row's mem_pages>: why the row fails, nothing when it does not
    if otae2e_trap "$1" "$2"; then echo "a boot stopped"
    elif ! grep -aqF '[PKG] 1 package(s) applied' "$1"; then echo "the boot did not apply the package"
    elif ! grep -aqF '[PKG] 2 of 2 package program(s) bound by SHA-256 to their rows' "$1"; then echo "a program of the set has no row"
    elif ! grep -aqE '\[AUTORUN\] /pkg/APPS/PKGPLUS.ELF \([0-9]+ bytes\) is PKGHELLO.ELF by its SHA-256' "$1"; then echo "PKGPLUS.ELF is not of the set's row"
    elif ! grep -aqE '\[AUTORUN\]\[MEM\] .* row=PKGHELLO.ELF budget='"$3"' pages' "$1"; then echo "PKGPLUS.ELF did not take the row's budget"
    elif ! grep -aqE '\[AUTORUN\] tid=[0-9]+ is init' "$1"; then echo "PKGPLUS.ELF did not start"
    elif ! grep -aqF '[compmgr] start PKGHELLO.ELF' "$1"; then echo "the leader of the set did not start"
    elif ! grep -aqE '\[AUTORUN\] REFUSED: /fat/PKGPLUS.ELF .* matches no seccomp image profile' "$2"; then echo "bytes the package does not list were not refused"; fi
}
pkgset_row() { # pkgset_row <riscv64|aarch64|x86_64>
    local isa="$1" label="exec: package set picks its row ($1)" why="" work="$ROW_DIR/pkgset" kimg disk fifo log n path vol
    printf "  %-26s" "${label}..."
    mkdir -p "$work/tftp"
    kimg="$work/kernel"; disk="$work/disk.img"; fifo="$work/in.fifo"; log="$work/boot1.log"
    case "$isa" in
        riscv64) vol=$AZOS_OUT/build/disk-sh.img; kbuild "qemu,CONFIG_PKG_VOLUME=y" && cp "$KERNEL" "$kimg" ;;
        x86_64)  vol=$AZOS_OUT/build/disk-x86_64.img; x86_kbuild "CONFIG_PKG_VOLUME=y" "$kimg" ;;
        *)       vol=$AZOS_OUT/build/disk-aarch64-sh.img; a64_kbuild "qemu,CONFIG_PKG_VOLUME=y" && cp "$A64_IMG" "$kimg" ;;
    esac || { bad; echo "      the $isa kernel did not build"; return; }
    PKGUP_SELECT="CONFIG_PKG_VOLUME=y"
    if ! { row_disk "$vol" "$disk" && pkgup_volume "$isa" "$disk" "$work" &&
           pkgset_package "$work" && mkfifo "$fifo"; } >"$work/prepare.log" 2>&1; then
        bad; echo "      could not prepare the volume and the package ($work/prepare.log)"; tail -5 "$work/prepare.log"; return
    fi
    par_ready
    OTABUN_LOG="$log"
    otabun_qemu "$isa" "$kimg" "$disk" "$log" "$fifo" "$work/tftp" || { bad; echo "      QEMU did not start (log: $log)"; return; }
    exec 9>"$fifo"
    otae2e_wait "$log" 'azos\$ ' 150 && otae2e_wait "$log" '\[pkgd\] AzOS package installer' 90 \
      && otae2e_wait "$log" '\[OTA\] Boot marked good' 300 && otabun_cmd "azpkg fetch" 'installed: package|refused: ' 60
    exec 9>&-; otae2e_stop
    if ! grep -aq 'installed: package' "$log"; then
        bad; echo "      boot 1: the package was not installed: $(grep -a 'refused: ' "$log" | tr -d '\r' | sed -n '$p') (log: $log)"; return
    fi
    { cat "$work/p1.0.0/pkgplus.elf"; printf 'x'; } >"$work/other.elf"
    mcopy -o -i "$disk@@1M" "$work/other.elf" ::PKGPLUS.ELF 2>/dev/null || { bad; echo "      could not write the other program"; return; }
    n=2
    for path in /pkg/APPS/PKGPLUS.ELF /fat/PKGPLUS.ELF; do
        log="$work/boot$n.log"
        if ! pkgset_autorun "$disk" "$path" || ! otabun_qemu "$isa" "$kimg" "$disk" "$log" /dev/null "$work/tftp"; then
            bad; echo "      boot $n did not start (log: $log)"; return
        fi
        otae2e_wait "$log" '\[AUTORUN\] (REFUSED|File not found|tid=[0-9]+ is init)|KERNEL PANIC|\[FATAL\]' 150
        [ "$n" = 2 ] && otae2e_wait "$log" '\[compmgr\] start PKGHELLO.ELF' 60
        otae2e_stop
        n=$((n + 1))
    done
    why="$(pkgset_judge "$work/boot2.log" "$work/boot3.log" "$(sed -n 's/^mem_pages = //p' "$work/p1.0.0/rows.toml")")"
    if [ -z "$why" ]; then ok; rm -rf "${work:?}"; return; fi
    bad; echo "      $why"
    grep -ahE '\[PKG\]|\[AUTORUN\]|PANIC|FATAL' "$work/boot2.log" "$work/boot3.log" | tr -d '\r' | sed -n '1,16p' | sed 's/^/        /'
    echo "      logs kept: $work"
}
} # gate rows

# gate-slot: aarch64_pkg_outdated_and_upgrade 20
gate_rows_aarch64_package_set_picks_its_row() {
    par "exec: package set picks its row (aarch64)" pkgset_row aarch64
} # gate rows

# gate-slot: riscv64_pkg_outdated_and_upgrade 20
gate_rows_riscv64_package_set_picks_its_row() {
    par "exec: package set picks its row (riscv64)" pkgset_row riscv64
} # gate rows

# gate-slot: x86_64_pkg_outdated_and_upgrade 20
gate_rows_x86_64_package_set_picks_its_row() {
# The x86_64 twin, on the microvm and the kernel of `x86_64: azpkg outdated and upgrade`: three boots.
    par "exec: package set picks its row (x86_64)" pkgset_row x86_64
} # gate rows
