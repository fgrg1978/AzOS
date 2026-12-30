# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 35
gate_rows_nic_helpers() {
NIC_TRAP='EXCEPTION\]|AARCH64-TRAP\] unhandled|\[X86-TRAP\]|KERNEL PANIC'

# An Intel NIC on `virt` (riscv64 AIA IMSIC, aarch64 GICv3 ITS), beside x86_64's
# `x86_igc_row`: the driver binds, its MSI is routed (`mode=irq`), and a host
# datagram raises an RX MSI that net-poll sees. The canary (`canary=nic-msi-off`,
# the same kernel) leaves every cause masked: `mode=irq`, and no MSI.
nic_msi_row() { # nic_msi_row <label> <riscv64|aarch64> <e1000e|igb> <PASS|CANARY> <host UDP port>
    local label="$1" isa="$2" nic="$3" expect="$4" port="$5" drv="$3" id="8086:10d3" why="" w i=0 n pid
    [ "$nic" = igb ] && drv=igc id="8086:10c9"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    if lsof -iUDP:"$port" >/dev/null 2>&1; then
        bad; echo "      host UDP port $port is in use; row not run"; return
    fi
    local log="$CI_LOG_DIR/nic-msi-$isa-$nic-$expect.log" kcopy="$CI_LOG_DIR/kernel-nic-msi-$isa-$nic-$expect" stop='NET-POLL\] RX MSI (woke|taken)'
    local dev=(-netdev "user,id=n0,hostfwd=udp:127.0.0.1:${port}-:7777" -device "$nic,netdev=n0,mac=52:54:00:12:34:56")
    [ "$expect" = CANARY ] && dev+=(-append canary=nic-msi-off)
    rm -f "$log"
    if [ "$isa" = riscv64 ]; then
        kbuild "qemu,pci,e1000e,igc" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy"
        par_ready
        "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -smp 2 -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
    else
        a64_kbuild "qemu,pci,e1000e,igc" || { bad; echo "      the aarch64 kernel did NOT build (row not run)"; return; }
        a64_kernel_check || return; cp "$A64_IMG" "$kcopy"
        par_ready
        "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
    fi
    pid=$!
    while [ "$i" -lt 90 ]; do
        grep -aqE "NET-POLL\] Phase U1|$NIC_TRAP" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    sleep 3
    for n in 1 2 3; do printf 'nic-%s' "$n" | nc -u -w1 127.0.0.1 "$port" 2>/dev/null; done
    i=0
    while [ "$i" -lt 20 ]; do
        grep -aqE "$stop|$NIC_TRAP" "$log" 2>/dev/null && break
        i=$((i + 1)); sleep 1
    done
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kcopy"
    for w in " $id " "[NET] $drv " ' mode=irq ' "[NET] $drv: MAC 52:54:00:12:34:56" 'NET-POLL] Phase U1'; do
        grep -aqF -- "$w" "$log" || { why="missing: $w"; break; }
    done
    if grep -aqE "$NIC_TRAP" "$log"; then why="$(grep -aE "$NIC_TRAP" "$log" | sed -n 1p)"
    elif [ -n "$why" ]; then :
    elif [ "$expect" = CANARY ]; then
        grep -aqF '[CANARY] nic-msi-off' "$log" || why="the canary was not armed"
        grep -aqE "$stop" "$log" && why="canary did not bite: an RX MSI came with every cause masked"
    elif ! grep -aqE 'NET-POLL\] RX MSI (woke this task|taken but no ISR wake dispatched): rx [0-9]+ -> [0-9]+' "$log"; then
        why="no RX MSI from the datagrams"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}

# A ring-3 program on an Intel NIC's queue: PTPD.ELF takes the igb (eth1; the
# e1000e is eth0, the primary, which is never handed over), hears the
# grandmaster of tools/gate/ptp_l2_peer.py on it and measures an offset, which
# takes a frame each way with its stamp, and both stamps must be the igb's own
# (NET_HW_TIMESTAMP). The canary's peer leaves every Delay_Req unanswered: a
# master is followed and no offset is measured. The clockless canary has an
# e1000e in the igb's place: the offset has the kernel's stamps.
nicq_ptp_row() { # nicq_ptp_row <label> <riscv64|aarch64|x86_64> <PASS|CANARY|CLOCKLESS|OFF: no NET_HW_TIMESTAMP>
    local label="$1" isa="$2" expect="$3" why="" cfg def i=0 l pid ppid qport pport card=igb stop='\[ptpd\] offset .* stamped by the NIC'
    local hw=CONFIG_NET_HW_TIMESTAMP=y
    case "$expect" in CLOCKLESS) card=e1000e stop='\[ptpd\] offset ' ;; OFF) hw='# CONFIG_NET_HW_TIMESTAMP is not set' stop='\[ptpd\] offset ' ;; esac
    local tag="nicq-ptp-$isa-$expect" deaf=()
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/$tag.log" plog="$CI_LOG_DIR/$tag-peer.log" disk="$CI_LOG_DIR/$tag.img" kcopy="$CI_LOG_DIR/kernel-$tag"
    local want=(CONFIG_PTPD=y CONFIG_PTPD_NIC_QUEUE=2 CONFIG_NET_NIC_QUEUES=y CONFIG_NET_NICQ_ETH_NAMES=y CONFIG_DRV_PCI=y CONFIG_DRV_IGC=y "$hw")
    python3 tools/gate/ptp_l2_peer.py --self-test >"$plog" 2>&1 || { bad; echo "      ptp_l2_peer.py --self-test failed: $plog"; return; }
    case "$isa" in
        riscv64)
            cfg="$(gate_config_plus rv "$tag" "${want[@]}")" || { bad; echo "      no riscv64 Kconfig with ${want[*]}"; return; }
            local -x KCONFIG_CONFIG="$cfg"
            kbuild "qemu,pci,e1000e,igc" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy"
            row_disk "$AZOS_OUT/build/disk-sh.img" "$disk" \
                || { bad; echo "      disk-sh.img did not build"; return; } ;;
        aarch64)
            cfg="$(gate_config_plus a64 "$tag" "${want[@]}")" || { bad; echo "      no aarch64 Kconfig with ${want[*]}"; return; }
            local AARCH64_CONFIG="$cfg"
            a64_kbuild "qemu,pci,e1000e,igc" || { bad; echo "      the aarch64 kernel did NOT build (row not run)"; return; }
            a64_kernel_check || return; cp "$A64_IMG" "$kcopy"
            row_disk "$AZOS_OUT/build/disk-aarch64-sh.img" "$disk" \
                || { bad; echo "      disk-aarch64-sh.img did not build"; return; } ;;
        x86_64)
            def="$CI_LOG_DIR/$tag.defconfig"
            { cat config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config; printf '%s\n' "${want[@]}"; } >"$def"
            rm -f "$kcopy" "$kcopy.features"
            logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$AZOS_OUT/build/x86_64-$tag.config" \
                X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-nicq-ptp" X86_64_IMG="$kcopy" \
                && builtin printf '\n' >"$kcopy.features" || { bad; echo "      make x86_64 did not build"; return; }
            for l in "${want[@]}"; do
                grep -qxF "$l" "$AZOS_OUT/build/x86_64-$tag.config" || { bad; echo "      the x86_64 Kconfig lost $l"; return; }
            done
            row_disk "$AZOS_OUT/build/disk-x86_64.img" "$disk" \
                || { bad; echo "      disk-x86_64.img did not build"; return; } ;;
    esac
    read -r qport pport <<<"$(python3 -c 'import socket
s = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
for x in s: x.bind(("127.0.0.1", 0))
print(*(x.getsockname()[1] for x in s))')"
    [ "$expect" = CANARY ] && deaf=(--deaf)
    par_ready
    python3 tools/gate/ptp_l2_peer.py --listen "$pport" --qemu "$qport" ${deaf[@]+"${deaf[@]}"} >"$plog" 2>&1 &
    ppid=$!
    local nics=(-netdev user,id=n0 -device e1000e,netdev=n0,mac=52:54:00:12:34:56
        -netdev "dgram,id=n1,local.type=inet,local.host=127.0.0.1,local.port=$qport,remote.type=inet,remote.host=127.0.0.1,remote.port=$pport"
        -device "$card,netdev=n1,mac=52:54:00:12:34:57")
    local mmio=(-global virtio-mmio.force-legacy=false -drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0)
    rm -f "$log"
    if [ "$isa" = x86_64 ]; then
        X86_MACHINE=microvm,pcie=on x86_qemu "$kcopy" "$log" 120 "$stop|$NIC_TRAP" -smp 1 \
            -drive "file=$disk,if=none,format=raw,id=pcinvme0" -device nvme,serial=deadbeef,drive=pcinvme0 "${nics[@]}" \
            || why="the kernel image was refused"
    else
        if [ "$isa" = riscv64 ]; then
            "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -smp 2 -kernel "$kcopy" "${mmio[@]}" "${nics[@]}" </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" "${mmio[@]}" "${nics[@]}" </dev/null >"$log" 2>&1 &
        fi
        pid=$!
        while [ "$i" -lt 120 ]; do
            grep -aqE "$stop|$NIC_TRAP" "$log" 2>/dev/null && break
            # The canary runs as long as it takes the daemon to ask three times.
            [ "$expect" = CANARY ] && [ "$(grep -acF 'left unanswered' "$plog")" -ge 3 ] && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    fi
    kill "$ppid" 2>/dev/null; wait "$ppid" 2>/dev/null
    rm -f "$kcopy" "$kcopy.features" "$disk"
    [ -n "$why" ] || why="$(nicq_ptp_judge "$log" "$plog" "$expect")"
    if [ -z "$why" ]; then ok; rm -f "$log" "$plog"; return; fi
    bad; echo "      $why — logs kept: $log $plog"
}
nicq_ptp_judge() { # nicq_ptp_judge <log> <the peer's log> <PASS|CANARY|CLOCKLESS>: why the boot fails the row, nothing when it does not
    if grep -aqE "$NIC_TRAP" "$1"; then grep -aE "$NIC_TRAP" "$1" | sed -n 1p
    elif ! grep -aqF "IEEE 1588 over Ethernet on the row's NIC queue ([52, 54, 00, 12, 34, 57])" "$1"; then echo "the daemon does not run on the card's queue"
    elif ! grep -aqF '[ptpd] following grandmaster' "$1"; then echo "no Announce reached the daemon through its receive ring"
    elif [ "$3" = CANARY ]; then
        if ! grep -aqF 'left unanswered' "$2"; then echo "no Delay_Req left the queue"
        elif grep -aqF '[ptpd] offset ' "$1"; then echo "canary did not bite: an offset with every Delay_Req unanswered"; fi
    elif ! grep -aqF ' answered' "$2"; then echo "no Delay_Req left the queue"
    elif ! grep -aqF '[ptpd] offset ' "$1"; then echo "no offset from an answered Delay_Req"
    elif [ "$3" = CLOCKLESS ] || [ "$3" = OFF ]; then
        if ! grep -aqE '\[ptpd\] offset .* stamped at the driver' "$1"; then echo "canary: no offset has the kernel's stamps"
        elif grep -aqE '\[ptpd\] offset .* stamped by the NIC' "$1"; then echo "canary: a frame has the stamp of a card with no clock, or not asked for one"; fi
    elif ! grep -aqE '\[ptpd\] offset .* stamped by the NIC' "$1"; then echo "every offset has the kernel's stamps and none the card's"; fi
}

# An Intel NIC behind the IOMMU of a kernel that fails closed: held from boot,
# translating once its driver enables its domain, and leasing over DHCP with no
# fault. The canary (`azos_iommu/declared-dma-ignored-canary`) reads its
# hwbus.ids lines as if they had no `dma`: a driver that does not declare that
# it maps its DMA is not probed there, and no NIC comes up.
nic_iommu_row() { # nic_iommu_row <label> <riscv64|aarch64|x86_64> <e1000e|igb> <PASS|CANARY>
    local label="$1" isa="$2" nic="$3" expect="$4" drv="$3" unit feats="dhcp-smoke" stop='DHCPSMOKE\]' why="" cfg def tdir=fc bdf pid i=0
    [ "$nic" = igb ] && drv=igc
    if [ "$expect" = CANARY ]; then
        feats="$feats,azos_iommu/declared-dma-ignored-canary" stop='IOMMU\] [0-9]+ function\(s\) translating' tdir=fc-undeclared
    fi
    local tag="nic-iommu-$isa-$nic-$expect"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/$tag.log" kcopy="$CI_LOG_DIR/kernel-$tag"
    local dev=(-netdev user,id=n0 -device "$nic,netdev=n0")
    rm -f "$log" "$kcopy" "$kcopy.features"
    case "$isa" in
        riscv64)
            unit=riscv-iommu
            cfg="$(gate_config_plus rv "$tag" CONFIG_DEVICE_FAIL_CLOSED=y)" || { bad; echo "      no riscv64 Kconfig with DEVICE_FAIL_CLOSED=y"; return; }
            local -x KCONFIG_CONFIG="$cfg"
            kbuild "qemu,pci,e1000e,igc,$feats" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy" ;;
        aarch64)
            unit=smmuv3
            cfg="$(gate_config_plus a64 "$tag" CONFIG_DEVICE_FAIL_CLOSED=y)" || { bad; echo "      no aarch64 Kconfig with DEVICE_FAIL_CLOSED=y"; return; }
            local AARCH64_CONFIG="$cfg"
            a64_kbuild "qemu,pci,e1000e,igc,$feats" || { bad; echo "      the aarch64 kernel did NOT build (row not run)"; return; }
            a64_kernel_check || return; cp "$A64_IMG" "$kcopy" ;;
        x86_64)
            unit=vt-d def="$(x86_fc_defconfig)"
            logged make x86_64 X86_64_DEFCONFIG="$def" X86_64_KCONFIG="$AZOS_OUT/build/x86_64-$tag.config" X86_64_SELECT="$feats" \
                X86_64_TARGET_DIR="$AZOS_OUT/target/x86_64-iommu-$tdir" X86_64_IMG="$kcopy" \
                && builtin printf '%s\n' "$feats" >"$kcopy.features" || { bad; echo "      make x86_64 ($feats) did not build"; return; }
            grep -qx 'CONFIG_DEVICE_FAIL_CLOSED=y' "$AZOS_OUT/build/x86_64-$tag.config" || { bad; echo "      the x86_64 Kconfig lost DEVICE_FAIL_CLOSED=y"; return; } ;;
    esac
    par_ready
    if [ "$isa" = x86_64 ]; then
        X86_TCG="unverified: the IOMMU model beside the interrupt chip of KVM" X86_MACHINE=q35 x86_qemu "$kcopy" "$log" 90 "$stop|$NIC_TRAP" -smp 1 -nic none -device intel-iommu "${dev[@]}" \
            || { rm -f "$kcopy" "$kcopy.features"; return; }
    else
        if [ "$isa" = riscv64 ]; then
            "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -kernel "$kcopy" -device riscv-iommu-pci "${dev[@]}" </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3,iommu=smmuv3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
        fi
        pid=$!
        while [ "$i" -lt 90 ]; do
            grep -aqE "$stop|$NIC_TRAP" "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    fi
    rm -f "$kcopy" "$kcopy.features"
    if grep -aqE "$NIC_TRAP" "$log"; then why="$(grep -aE "$NIC_TRAP" "$log" | sed -n 1p)"
    elif ! grep -aqF "[IOMMU] $unit at " "$log"; then why="the $unit was not brought up"
    elif [ "$expect" = CANARY ]; then
        bdf="$(grep -aE "IOMMU\] [0-9a-f:.]+ $drv: DMA blocked: " "$log" | sed -n 's/.*IOMMU\] \([0-9a-f:.]*\) .*/\1/p' | sed -n 1p)"
        if [ -z "$bdf" ]; then why="canary did not bite: the $nic was not held blocked"
        elif ! grep -aqF "[PCI] $bdf not probed: the IOMMU blocks its DMA" "$log"; then why="the blocked $nic at $bdf was probed"
        elif grep -aqF "[NET] $drv: MAC" "$log"; then why="canary did not bite: the $nic came up"
        fi
    elif ! grep -aqE "IOMMU\] [0-9a-f:.]+ $drv: domain ready, DMA blocked until its driver enables it" "$log"; then why="the $nic did not start blocked"
    elif ! grep -aqE "IOMMU\] [0-9a-f:.]+ $drv: translating" "$log"; then why="the $nic does not translate"
    elif ! grep -aqE "NET\] $drv [0-9a-f:.]+ mode=irq " "$log"; then why="the $nic has no MSI route behind the $unit"
    elif ! grep -aqF '[DHCPSMOKE] PASS' "$log"; then why="no DHCP lease through the translating domain"
    elif grep -aqF '[IOMMU] fault' "$log"; then why="the unit refused a DMA: $(grep -aF '[IOMMU] fault' "$log" | sed -n 1p)"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}
} # gate rows

# gate-slot: iommu_net_row_aarch64
gate_rows_nic_msi_row_aarch64() {
    par "nic: e1000e takes an RX MSI (aarch64)" nic_msi_row "nic: e1000e takes an RX MSI (aarch64)" aarch64 e1000e PASS 47130
    par "nic: igb takes an RX MSI (aarch64)" nic_msi_row "nic: igb takes an RX MSI (aarch64)" aarch64 igb PASS 47131
    par "nic: e1000e no MSI canary (aarch64)" nic_msi_row "nic: e1000e no MSI canary (aarch64)" aarch64 e1000e CANARY 47132
    # covers: CONFIG_NET_HW_TIMESTAMP test
    # covers: CONFIG_NET_HW_TIMESTAMP boot
    # covers: CONFIG_NET_NICQ_ETH_NAMES boot
    par "nicq: ptpd measures on an igb queue (aarch64)" nicq_ptp_row "nicq: ptpd measures on an igb queue (aarch64)" aarch64 PASS
    par "nicq: ptpd on a card with no clock canary (aarch64)" nicq_ptp_row "nicq: ptpd on a card with no clock canary (aarch64)" aarch64 CLOCKLESS
    par "nic: e1000e translates, closed boot (aarch64)" nic_iommu_row "nic: e1000e translates, closed boot (aarch64)" aarch64 e1000e PASS
    par "nic: igb translates, closed boot (aarch64)" nic_iommu_row "nic: igb translates, closed boot (aarch64)" aarch64 igb PASS
    par "nic: e1000e without dma canary (aarch64)" nic_iommu_row "nic: e1000e without dma canary (aarch64)" aarch64 e1000e CANARY
} # gate rows

# gate-slot: iommu_net_row_riscv64
gate_rows_nic_msi_row_riscv64() {
    par "nic: e1000e takes an RX MSI (riscv64)" nic_msi_row "nic: e1000e takes an RX MSI (riscv64)" riscv64 e1000e PASS 47133
    par "nic: igb takes an RX MSI (riscv64)" nic_msi_row "nic: igb takes an RX MSI (riscv64)" riscv64 igb PASS 47134
    par "nic: e1000e no MSI canary (riscv64)" nic_msi_row "nic: e1000e no MSI canary (riscv64)" riscv64 e1000e CANARY 47135
    # covers: CONFIG_NET_NICQ_ETH_NAMES boot
    par "nicq: ptpd measures on an igb queue (riscv64)" nicq_ptp_row "nicq: ptpd measures on an igb queue (riscv64)" riscv64 PASS
    par "nicq: ptpd on a card with no clock canary (riscv64)" nicq_ptp_row "nicq: ptpd on a card with no clock canary (riscv64)" riscv64 CLOCKLESS
    par "nicq: deaf grandmaster canary (riscv64)" nicq_ptp_row "nicq: deaf grandmaster canary (riscv64)" riscv64 CANARY
    par "nic: e1000e translates, closed boot (riscv64)" nic_iommu_row "nic: e1000e translates, closed boot (riscv64)" riscv64 e1000e PASS
    par "nic: igb translates, closed boot (riscv64)" nic_iommu_row "nic: igb translates, closed boot (riscv64)" riscv64 igb PASS
    par "nic: e1000e without dma canary (riscv64)" nic_iommu_row "nic: e1000e without dma canary (riscv64)" riscv64 e1000e CANARY
} # gate rows

# gate-slot: x86_blk_idle_row
gate_rows_nicq_ptp_row_x86_64() {
    # covers: CONFIG_NET_NICQ_ETH_NAMES boot
    par "nicq: ptpd measures on an igb queue (x86_64)" nicq_ptp_row "nicq: ptpd measures on an igb queue (x86_64)" x86_64 PASS
    par "nicq: ptpd on a card with no clock canary (x86_64)" nicq_ptp_row "nicq: ptpd on a card with no clock canary (x86_64)" x86_64 CLOCKLESS
    par "nic: e1000e translates, closed boot (x86_64)" nic_iommu_row "nic: e1000e translates, closed boot (x86_64)" x86_64 e1000e PASS
    par "nic: igb translates, closed boot (x86_64)" nic_iommu_row "nic: igb translates, closed boot (x86_64)" x86_64 igb PASS
    par "nic: e1000e without dma canary (x86_64)" nic_iommu_row "nic: e1000e without dma canary (x86_64)" x86_64 e1000e CANARY
} # gate rows

# gate-slot: host_cfg_row 830
gate_rows_nicq_authority_mutants() {
host_job mutant_row "nicq: replaced NIC canary" nic-generation-kept
host_job mutant_row "nicq: NIC generation wrap canary" nic-generation-wraps
} # gate rows

# gate-slot: host_cfg_row 840
gate_rows_nic_backpressure_mutants() {
# A full transmit ring: the poller is woken, the write-back interrupt says when there is room, and a TCP sender waits for it.
host_job mutant_row "nic: full ring arms nothing canary" nic-tx-room-unarmed
host_job mutant_row "nic: room vector not armed canary" nic-room-vector-unarmed
host_job mutant_row "nic: ring drained unseen canary" nic-tx-room-forgotten
host_job mutant_row "virtio-net: one slot wakes the senders canary" virtio-net-room-at-once
host_job mutant_row "nic: full ring told to nobody canary" nic-stall-silent
host_job mutant_row "nic: stall ended after the look canary" nic-stall-ends-late
host_job mutant_row "tcp: full ring taken for a dead NIC canary" tcp-full-ring-is-dead
host_job mutant_row "udp: full ring taken for a dead NIC canary" datagram-full-is-dead
} # gate rows

# gate-slot: host_cfg_row 845
gate_rows_nic_memory_mutants() {
# A NIC's rings and buffers lie where its bus address width and its host bridge let it reach, and are let go only once unmapped.
host_job mutant_row "kit dma: device limit ignored canary" kit-dma-mask-ignored
host_job mutant_row "kit dma: kept pages out of reach canary" kit-dma-kept-pages-anywhere
host_job mutant_row "kit dma: refused unmap forgotten canary" kit-dma-refused-unmap-forgotten
} # gate rows

# gate-slot: host_cfg_row 850
gate_rows_nicq_need_wakeup_mutants() {
host_job mutant_row "nicq: poller spins on a full NIC canary" nicq-full-ring-spins
} # gate rows
