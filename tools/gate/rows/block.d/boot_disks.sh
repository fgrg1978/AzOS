# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: nvme_boot_row 20
gate_rows_boot_disks() {
    # ── The disks a person's machine has, on every ISA ──
    #
    # `disks: NVMe and SATA carry the volume (<isa>)`: one kernel with both drivers, one boot from an NVMe
    # disk and one from a SATA disk behind `ich9-ahci`. Each must be the block device by interrupt, mount
    # the volume and flush. The machine has a second AHCI controller with no disk, which the driver refuses: the first keeps its
    # interrupts, idle and busy. The control is the other boot's log: it must fail the checks of this one.
    boot_disks_why() { # boot_disks_why <nvme|sata> <log>: why the log does not show that disk at work
        local disk="$1" log="$2" w
        local -a want
        if [ "$disk" = nvme ]; then
            want=('NVME\] controller [0-9a-f:.]+ ns1 [0-9]+ sectors mode=irq'
                'NVME\] by interrupt: [1-9][0-9]* taken, [1-9][0-9]* waits slept \(read ok, flush Ok\(\(\)\), sig 55aa\)'
                'NVME\] prp selftest PASS')
        else
            want=('AHCI\] port [0-9]+ .*: [0-9]+ sectors mode=irq'
                'AHCI\] by interrupt: [1-9][0-9]* taken, [1-9][0-9]* waits slept \(read ok, flush Ok\(\(\)\), sig 55aa\)'
                'AHCI\] controller [0-9a-f:.]+ not used: Taken'
                'AHCI\] by interrupt, busy: [1-9][0-9]* taken'
                'AHCI\] queue: .*scratch file write ok remove ok')
        fi
        want+=('FS\] FAT32 mounted at /fat')
        for w in "${want[@]}"; do
            grep -aqE -- "$w" "$log" || { echo "$disk: no line '$w'"; return; }
        done
        grep -aE -m1 'KERNEL PANIC|\[FATAL\]|EXCEPTION\]|\[X86-TRAP\]|AARCH64-TRAP\] unhandled' "$log" | tr -d '\r'
    }
    boot_disks_boot() { # boot_disks_boot <riscv64|aarch64|x86_64> <nvme|sata> <kernel> <volume> <log>
        local isa="$1" kimg="$3" img="$4" log="$5" stop='AHCI\] queue: ' i=0 pid X86_MACHINE=q35
        local -a dev=(-drive "file=$img,if=none,format=raw,id=bd0")
        if [ "$2" = nvme ]; then
            dev+=(-device nvme,serial=azos,drive=bd0); X86_MACHINE=microvm,pcie=on
            stop='NVME\] prp selftest (PASS|FAIL)|NVME\] controller .* not used'
        else
            dev+=(-device ich9-ahci,id=ahci -device ide-hd,drive=bd0,bus=ahci.0)
            # q35 has a second one of its own.
            [ "$isa" = x86_64 ] || dev+=(-device ich9-ahci,id=spare)
        fi
        stop="$stop|KERNEL PANIC|\[FATAL\]"
        if [ "$isa" = x86_64 ]; then x86_qemu "$kimg" "$log" 90 "$stop" -smp 1 "${dev[@]}"; return; fi
        qemu_wait
        if [ "$isa" = riscv64 ]; then
            "$QEMU_RV" -machine virt,aia=aplic-imsic -nographic -bios default -smp 1 -m 256M -kernel "$kimg" \
                "${dev[@]}" </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -m 256M -nographic -kernel "$kimg" \
                "${dev[@]}" </dev/null >"$log" 2>&1 &
        fi
        pid=$!
        while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE "$stop" "$log" 2>/dev/null && break
            i=$((i + 1)); sleep 0.5
        done
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    }
    boot_disks_row() { # boot_disks_row <label> <riscv64|aarch64|x86_64>
        local label="$1" isa="$2" feats="pci,nvme,ahci" vol="$ROW_DIR/nvme.img" kimg="$ROW_DIR/kernel" d why=""
        printf "  %-26s" "${label}..."
        case "$isa" in
            riscv64) kbuild "qemu,$feats" && cp "$KERNEL" "$kimg" ;;
            aarch64) a64_kbuild "qemu,$feats" && cp "$A64_IMG" "$kimg" ;;
            *) x86_kbuild "$feats,CONFIG_X86_PCI_ECAM_BASE=0xE0000000" "$kimg" ;;
        esac || { bad; echo "      the $isa kernel ($feats) did not build"; return; }
        case "$isa" in
            riscv64) row_disk "$AZOS_OUT/build/disk.img" "$vol" ;;
            aarch64) row_disk "$AZOS_OUT/build/disk-aarch64.img" "$vol" ;;
            *) row_disk "$AZOS_OUT/build/disk-x86_64.img" "$vol" ;;
        esac && cp "$vol" "$ROW_DIR/sata.img" || { bad; echo "      the $isa volume did not build"; return; }
        par_ready
        for d in nvme sata; do
            boot_disks_boot "$isa" "$d" "$kimg" "$ROW_DIR/$d.img" "$ROW_DIR/$d.log"
            if [ -s "$ROW_DIR/$d.log" ]; then why="$(boot_disks_why "$d" "$ROW_DIR/$d.log")"; else why="$d: the boot left no log"; fi
            [ -z "$why" ] || break
        done
        if [ -z "$why" ] && { [ -z "$(boot_disks_why sata "$ROW_DIR/nvme.log")" ] || [ -z "$(boot_disks_why nvme "$ROW_DIR/sata.log")" ]; }; then
            why="the checks of one disk pass on the other's boot: they prove nothing"
        fi
        rm -f "${ROW_DIR:?}/nvme.img" "${ROW_DIR:?}/sata.img" "${ROW_DIR:?}/kernel"
        if [ -z "$why" ]; then ok; rm -f "${ROW_DIR:?}/nvme.log" "${ROW_DIR:?}/sata.log"; return; fi
        bad; echo "      $why"; echo "      logs kept: $ROW_DIR"
    }
    par "disks: NVMe and SATA carry the volume (riscv64)" boot_disks_row "disks: NVMe and SATA carry the volume (riscv64)" riscv64
    par "disks: NVMe and SATA carry the volume (aarch64)" boot_disks_row "disks: NVMe and SATA carry the volume (aarch64)" aarch64
    par "disks: NVMe and SATA carry the volume (x86_64)" boot_disks_row "disks: NVMe and SATA carry the volume (x86_64)" x86_64
} # gate rows
