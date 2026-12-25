# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: net_rx_bulk_row 20
gate_rows_dhcp_boot_row() {
# ── The boot asks for its lease (`dhcp=1`) ──
#
# `net: first lease at boot (<isa>)`. CONFIG.INI says dhcp=1 and a static address the lease does not have, so the
# bound address can only come from SLIRP's server. The canary (`canary=dhcp-boot-unasked`) sends no DISCOVER: the
# machine must say that it has no lease, a minute after its boot, and stay on the static address.
dhcp_image() { # dhcp_image <disk>: dhcp=1 and net_ip=10.0.2.99 in its CONFIG.INI, signed again
    local ini="$1.dhcp.ini" rc=0
    mcopy -n -i "$1" ::CONFIG.INI "$ini.in" 2>/dev/null \
      && { printf 'net_ip=10.0.2.99\ndhcp=1\n'; sed -e '/^net_ip=/d' -e '/^dhcp=/d' "$ini.in"; } >"$ini" \
      && mcopy -o -i "$1" "$ini" ::CONFIG.INI 2>/dev/null \
      && python3 tools/sign/gen_config_sig.py "$ini" --config-sidecar --counter 1 --image "$1" --out "$ini.sig" >/dev/null 2>&1 \
      && mcopy -o -i "$1" "$ini.sig" ::CONFIG.SIG 2>/dev/null || rc=1
    rm -f "$ini" "$ini.in" "$ini.sig"
    return $rc
}
dhcp_boot_row() { # dhcp_boot_row <riscv64|aarch64|x86_64> <pass|canary>
    local isa="$1" want="$2" label="net: first lease at boot ($1)" why="" vol
    [ "$want" = canary ] && label="net: first lease at boot canary ($1)"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local work="$ROW_DIR/dhcp-boot-$isa-$want"
    local log="$work/boot.log" kimg="$work/kernel" disk="$work/disk.img"
    local stop='\[NET-CLIENTS\] (DHCP lease kept|no DHCP lease yet)|KERNEL PANIC|\[FATAL\]'
    local OTAE2E_APPEND=""; [ "$want" = canary ] && OTAE2E_APPEND="canary=dhcp-boot-unasked"
    rm -rf "${work:?}"; mkdir -p "$work"
    case "$isa" in
        riscv64) vol=$AZOS_OUT/build/disk.img
            kbuild "qemu" && cp "$KERNEL" "$kimg" ;;
        aarch64) vol=$AZOS_OUT/build/disk-aarch64.img
            a64_kbuild "qemu" && cp "$A64_IMG" "$kimg" ;;
        x86_64) vol=$AZOS_OUT/build/disk-x86_64.img
            x86_kbuild "" "$kimg" ;;
    esac || { bad; echo "      the $isa kernel did not build"; return; }
    if ! fresh_disk "$vol" || ! row_disk "$vol" "$disk" || ! dhcp_image "$disk"; then
        bad; echo "      could not prepare the volume $disk (dhcp=1)"; return
    fi
    par_ready
    if [ "$isa" = x86_64 ]; then
        x86_qemu "$kimg" "$log" 240 "$stop" -smp 2 ${OTAE2E_APPEND:+-append "$OTAE2E_APPEND"} \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            -netdev user,id=net0 -device virtio-net-device,netdev=net0 || return
    else
        if ! otae2e_qemu "$isa" "$kimg" "$disk" "$log" net; then
            bad; echo "      QEMU did not start (log: $log)"; return
        fi
        otae2e_wait "$log" "$stop" 240
        otae2e_stop
    fi
    why="$(dhcp_boot_judge "$log" "$want")"
    if [ -z "$why" ]; then ok; rm -rf "${work:?}"; return; fi
    bad; echo "      $why"
    grep -aE '\[DHCP\]|\[CFG\] net|\[NET-CLIENTS\]|\[NET\] (Stack|VirtIO)|PANIC|FATAL' "$log" | tr -d '\r' | sed -n '1,14p' | sed 's/^/        /'
    echo "      log kept: $log"
}
dhcp_boot_judge() { # dhcp_boot_judge <log> <pass|canary>: why the boot fails the row, nothing when it does not
    if grep -aqE 'KERNEL PANIC|\[FATAL\]' "$1"; then echo "the kernel stopped"
    elif ! grep -aqF '[CFG] net: 10.0.2.99 gw' "$1"; then echo "the boot did not read the row's CONFIG.INI: the row proves nothing"
    elif [ "$2" = canary ]; then
        if ! grep -aqF '[NET-CLIENTS] no DHCP lease yet' "$1"; then echo "canary: the machine does not say that it has no lease"
        elif grep -aqF '[DHCP] DISCOVER sent' "$1"; then echo "canary: a DISCOVER went out, so it broke nothing"; fi
    elif ! grep -aqF '[DHCP] DISCOVER sent' "$1"; then echo "the boot sent no DISCOVER"
    elif ! grep -aqF '[DHCP] ACK: bound to 10.0.2.15 ' "$1"; then echo "no lease was bound"
    elif ! grep -aqE '\[DHCP\] lease [0-9]+ s: renew at [0-9]+ s' "$1"; then echo "the lease has no renewal"
    elif ! grep -aqF '[NET-CLIENTS] DHCP lease kept' "$1"; then echo "nobody keeps the lease"; fi
}
} # gate rows

# gate-slot: aarch64_ota_boot_good 25
gate_rows_aarch64_first_lease_at_boot() {
par "net: first lease at boot (aarch64)" dhcp_boot_row aarch64 pass
par "net: first lease at boot canary (aarch64)" dhcp_boot_row aarch64 canary
} # gate rows

# gate-slot: riscv64_tcp_receive_1_mib_slow_reader 20
gate_rows_riscv64_first_lease_at_boot() {
par "net: first lease at boot (riscv64)" dhcp_boot_row riscv64 pass
par "net: first lease at boot canary (riscv64)" dhcp_boot_row riscv64 canary
} # gate rows

# gate-slot: x86_panic_splice_row 20
gate_rows_x86_64_first_lease_at_boot() {
    par "net: first lease at boot (x86_64)" dhcp_boot_row x86_64 pass
    par "net: first lease at boot canary (x86_64)" dhcp_boot_row x86_64 canary
} # gate rows
