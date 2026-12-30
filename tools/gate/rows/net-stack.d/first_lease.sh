# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: net_rx_bulk_row 20
gate_rows_dhcp_boot_row() {
# ── The boot asks for its lease (`dhcp=1`) ──
#
# `net: first lease at boot (<isa>)`. CONFIG.INI says dhcp=1 and a static address the lease does not have, so the
# bound address can only come from SLIRP's server. The canary (`canary=dhcp-boot-unasked`) sends no DISCOVER: the
# machine must say that it has no lease, a minute after its boot, and stay on the static address.
dhcp_image() { # dhcp_image <disk>[@@<offset of its FAT>] [lines]: a dhcp=1 and net_ip=10.0.2.99, or the lines, in its CONFIG.INI, signed again
    local disk="${1%%@@*}" lines="${2:-net_ip=10.0.2.99 dhcp=1}" ini rc=0
    ini="$disk.dhcp.ini"
    mcopy -n -i "$1" ::CONFIG.INI "$ini.in" 2>/dev/null \
      && { printf '%s\n' $lines; sed -e '/^net_ip=/d' -e '/^dhcp=/d' "$ini.in"; } >"$ini" \
      && mcopy -o -i "$1" "$ini" ::CONFIG.INI 2>/dev/null \
      && python3 tools/sign/gen_config_sig.py "$ini" --config-sidecar --counter 1 --image "$disk" --out "$ini.sig" >/dev/null 2>&1 \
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

# `net: a lease with no dhcp line (server <isa>)`: the server preset as it is. Its CONFIG.INI says nothing of dhcp and the
# address it names is the built-in one, so the lease is asked for by NET_DHCP_DEFAULT alone. The canary gives the machine an
# address of its own, still with no dhcp line: it must keep it and ask nobody. `off` is `pass` in a build without
# NET_DHCP_DEFAULT: nobody asks for a lease.
lease_unsaid_row() { # lease_unsaid_row <riscv64|aarch64|x86_64> <pass|canary|off>
    local isa="$1" want="$2" label="net: a lease with no dhcp line (server $1)" medium pid why="" i
    [ "$want" = canary ] && label="net: an address of its own asks for no lease canary (server $1)"
    [ "$want" = off ] && label="net: no lease by default canary (server $1)"
    local cfg="$ROW_DIR/server.config" log="$ROW_DIR/console.log" vol="$ROW_DIR/server.img" own="$ROW_DIR/medium.img" ini="$ROW_DIR/CONFIG.INI"
    printf "  %-26s" "${label}..."
    preset_gated server "$isa" || return
    preset_cell_build server "$isa" "$cfg" "$ROW_DIR/make.log" || { bad; echo "      $PRESET_WHY"; return; }
    grep -qx 'CONFIG_NET_DHCP_DEFAULT=y' "$cfg" || { bad; echo "      the server preset lost NET_DHCP_DEFAULT on $isa"; return; }
    local mk=(env AZOS_OUT="$AZOS_OUT" KCONFIG_CONFIG="$cfg" make -C "$REPO_ROOT")
    if [ "$want" = off ]; then
        preset_cell_lines "$cfg" "$ROW_DIR/make.log" CONFIG_NET_DHCP_DEFAULT=n || { bad; echo "      $PRESET_WHY"; return; }
        "${mk[@]}" build </dev/null >"$ROW_DIR/make.log" 2>&1 || { bad; echo "      make build failed (log kept: $ROW_DIR/make.log)"; return; }
    fi
    medium="$("${mk[@]}" -s --no-print-directory print-QEMU_MEDIUM)"
    # The server has a package volume, so its system volume is partition 1, at LBA 2048.
    if ! cp "$medium" "$own" || { [ "$want" = canary ] && ! dhcp_image "$own@@1M" net_ip=10.0.2.99; } || ! mcopy -n -i "$own@@1M" ::CONFIG.INI "$ini"; then
        bad; echo "      could not read or write the CONFIG.INI of $medium"; return
    fi
    if grep -aq '^dhcp=' "$ini"; then bad; echo "      the volume's CONFIG.INI has a dhcp line: the row proves nothing"; return; fi
    : >"$log"
    qemu_wait
    par_ready
    (exec python3 -c 'import os, sys; os.setpgid(0, 0); os.execvp(sys.argv[1], sys.argv[1:])' "${mk[@]}" qemu QEMU_SSH_PORT="$(free_tcp_port)" \
        QEMU_MEDIUM="$own" QEMU_VOLUME="$vol" QEMU_ACCEL=tcg QEMU_EXTRA="-display none") </dev/null >"$log" 2>&1 &
    pid=$!
    : >"$GATE_PGROUP_DIR/$pid"
    for i in $(seq 1 480); do
        grep -aqE '\[NET-CLIENTS\] (DHCP lease kept|no DHCP lease yet)|KERNEL PANIC|\[FATAL\]' "$log" && break
        # Nobody says that no lease is asked for: long after the machine is up, none was.
        [ "$want" != pass ] && grep -aqE '\[compmgr\] settled ' "$log" && { sleep 30; break; }
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.5
    done
    gate_pgroup_kill "$pid"; wait "$pid" 2>/dev/null
    rm -f "${GATE_PGROUP_DIR:?}/$pid"
    rm -f "${vol:?}" "${own:?}"
    why="$(lease_unsaid_judge "$log" "$want")"
    if [ -z "$why" ]; then ok; return; fi
    bad; echo "      $why"
    grep -aE '\[DHCP\]|\[CFG\]|\[NET-CLIENTS\]|\[NET\] (Stack|VirtIO)|PANIC|FATAL' "$log" | tr -d '\r' | sed -n '1,14p' | sed 's/^/        /'
    echo "      log kept: $log"
}
lease_unsaid_judge() { # lease_unsaid_judge <log> <pass|canary|off>: why the boot fails the row, nothing when it does not
    local at=10.0.2.15
    [ "$2" = canary ] && at=10.0.2.99
    if grep -aqE 'KERNEL PANIC|\[FATAL\]' "$1"; then echo "the kernel stopped"
    elif ! grep -aqF 'CONFIG.SIG v2 verified' "$1"; then echo "the boot did not take its CONFIG.INI: the row proves nothing"
    elif ! grep -aqF "[CFG] net: $at gw" "$1"; then echo "the machine does not begin at $at"
    elif [ "$2" != pass ]; then
        if ! grep -aqF '[compmgr] settled ' "$1"; then echo "canary: the machine did not come up"
        elif grep -aqF '[DHCP] ' "$1"; then echo "canary: a machine that was not to ask for a lease asked"; fi
    elif ! grep -aqF '[DHCP] DISCOVER sent' "$1"; then echo "the boot sent no DISCOVER"
    elif ! grep -aqF "[DHCP] ACK: bound to $at " "$1"; then echo "no lease was bound"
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

# gate-slot: sup_row 25
gate_rows_dhcp_capture_judge() {
host_job tools_test_row "net: DHCP capture judge" test_dhcp_capture.py
} # gate rows

# gate-slot: usb_mount_row 45
gate_rows_usb_lease_row() {
    # `net: lease over USB, card replaced (<isa>)`: the only network card is QEMU's usb-net, CONFIG.INI says dhcp=1 and an
    # address the lease does not have. After the lease a `config set` of another key applies the whole table, then the card
    # is pulled out and another, with a MAC of its own, plugged in. The capture says who asked and that the configured
    # address never came back (tools/gate/dhcp_capture.py). The canary (`canary=dhcp-replug-unasked`) asks for no lease on
    # a card that comes: the capture must say exactly that.
    usb_lease_row() { # usb_lease_row <label> <rv|arm> <features> <pass|canary>
        local label="$1" isa="$2" feats="$3" want="$4" why=""
        local dir="$ROW_DIR/lease" vol=disk-sh first=52:54:00:12:34:61 second=52:54:00:12:34:62
        local again='#count 2 \[DHCP\] Configuration complete' app=""
        [ "$isa" = arm ] && vol=disk-aarch64-sh
        [ "$want" = canary ] && { again='#sleep 20'; app="-append canary=dhcp-replug-unasked"; }
        mkdir -p "$dir"
        if ! cp "$AZOS_OUT/build/$vol.img.pristine" "$dir/disk.img" || ! dhcp_image "$dir/disk.img"; then
            printf "  %-26s" "$label..."; bad; echo "      could not prepare the shell volume (dhcp=1)"; return
        fi
        USH_MON=1 USH_IMG="$dir/disk.img" USH_FORBID="$RECOVERY_PROMPT_RE|PAGE FAULT|serial function up" \
            USH_QEMU_EXTRA="-device qemu-xhci,id=xhci -netdev user,id=net0 -object filter-dump,id=wire,netdev=net0,file=$dir/wire.pcap -device usb-net,bus=xhci.0,netdev=net0,id=card1,mac=$first $app" \
            ushell_row "$label" "$isa" "$feats" PASS \
            "#wait \[DHCP\] Configuration complete
config get net_ip
config set wheel_base_mm 200
#mon device_del id=card1
#wait \[USB-NET\] network function removed
#mon device_add driver=usb-net id=card2 bus=xhci.0 netdev=net0 mac=$second
#count 2 \[USB-NET\] network function up
$again
echo after-replug-ok" 240 \
            "net_ip=10.0.2.99" "[CFG] set by tid" "after-replug-ok"
        printf "  %-26s" "$label, on the wire..."
        why="$(python3 tools/gate/dhcp_capture.py "$dir/wire.pcap" --configured 10.0.2.99 "$first" "$second" 2>&1)"
        if [ "$want" = canary ]; then
            [ "$why" = "no DISCOVER from the second card" ] && why="" || why="canary: the capture says: ${why:-nothing wrong}"
        fi
        if [ -z "$why" ]; then ok; rm -rf "${dir:?}"; return; fi
        bad; echo "      $why"; echo "      capture kept: $dir/wire.pcap"
    }
} # gate rows

# gate-slot: sh_prompt_exclusive_reader_ush_isa 55
gate_rows_net_lease_over_usb_ush_isa() {
        par_row usb_lease_row "net: lease over USB, card replaced ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-cdc" pass
        par_row usb_lease_row "net: lease over USB, card replaced canary ($ush_isa)" "$ush_isa" "$ush_feat,pci,usb-xhci,usb-cdc" canary
} # gate rows

# gate-slot: preset_boot_generic_aarch64_hvf_canary 70
gate_rows_net_lease_with_no_dhcp_line() {
# covers: CONFIG_NET_DHCP_DEFAULT boot
par -s "net: a lease with no dhcp line (server riscv64)" lease_unsaid_row riscv64 pass
par -s "net: a lease with no dhcp line (server aarch64)" lease_unsaid_row aarch64 pass
par -s "net: a lease with no dhcp line (server x86_64)" lease_unsaid_row x86_64 pass
# covers: CONFIG_NET_DHCP_DEFAULT red
par -s "net: no lease by default canary (server aarch64)" lease_unsaid_row aarch64 off
par -s "net: an address of its own asks for no lease canary (server riscv64)" lease_unsaid_row riscv64 canary
par -s "net: an address of its own asks for no lease canary (server aarch64)" lease_unsaid_row aarch64 canary
par -s "net: an address of its own asks for no lease canary (server x86_64)" lease_unsaid_row x86_64 canary
} # gate rows
