# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: toposign_row 70
gate_rows_topology_device_allow() {
    # [device_allow.NAME] behind an IOMMU with one domain, which the boot disk takes: both NICs are blocked in the bring-up, and
    # the signed row names the one in slot 3. Only that one is let through and bound. The canary counts every function as named.
    device_allow_row() { # device_allow_row <label> <PASS|CANARY>
        local label="$1" expect="$2" cfg img="$ROW_DIR/vol.img" kimg="$ROW_DIR/kernel.img" log="$ROW_DIR/boot.log" i=0 qpid
        local -a armed=(); [ "$expect" = CANARY ] && armed=(-append canary=device-allow-any)
        printf "  %-26s" "${label}..."
        cfg="$(gate_config_plus a64 device-allow-$expect CONFIG_DEVICE_FAIL_CLOSED=y CONFIG_IOMMU_DOMAINS=1 CONFIG_TOPOLOGY_DEVICE_ALLOW=y)" \
            || { bad; echo "      no aarch64 Kconfig with one domain and [device_allow] rows (row not run)"; return; }
        local AARCH64_CONFIG="$cfg"
        a64_kbuild "qemu,pci,nvme" || { bad; echo "      qemu,pci,nvme aarch64 kernel ($cfg) did NOT build (row not run)"; return; }
        a64_kernel_check || return
        cp "$A64_IMG" "$kimg"
        topo_prep arm "$img" TOPO_SELECT="qemu,pci,nvme" || { bad; echo "      the volume got no signed topology (row not run)"; return; }
        mcopy -n -i "$img" ::CAPS.TOM "$ROW_DIR/CAPS.TOM" \
            && printf '\n[device_allow.nic]\nmatch = "pci-id:1af4:1041@03.0"\nreason = "a NIC past the domain pool"\nmode = "passthrough"\n' >>"$ROW_DIR/CAPS.TOM" \
            && python3 tools/sign/gen_config_sig.py "$ROW_DIR/CAPS.TOM" --kconfig "$cfg" --priv tools/keys/test_priv.bin --out "$ROW_DIR/CAPS.SIG" >/dev/null \
            && mcopy -o -i "$img" "$ROW_DIR/CAPS.TOM" ::CAPS.TOM && mcopy -o -i "$img" "$ROW_DIR/CAPS.SIG" ::CAPS.SIG \
            || { bad; echo "      the topology with the row was not signed (row not run)"; return; }
        par_ready
        "$QEMU_A64" -M virt,gic-version=3,iommu=smmuv3 -cpu max,pauth=on -smp 2 -m 256M -nographic -kernel "$kimg" ${armed[@]+"${armed[@]}"} \
            -drive file="$img",if=none,format=raw,id=nv -device nvme,serial=x,drive=nv,addr=0x1 \
            -netdev user,id=net0 -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on,addr=0x2 \
            -netdev user,id=net1 -device virtio-net-pci,netdev=net1,disable-legacy=on,iommu_platform=on,addr=0x3 \
            </dev/null >"$log" 2>&1 &
        qpid=$!
        while [ "$i" -lt 240 ]; do
            grep -aqE 'BOOT\] build type|KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" 2>/dev/null && break
            kill -0 "$qpid" 2>/dev/null || break
            i=$((i + 1)); sleep 0.5
        done
        kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        rm -f "${img:?}" "${kimg:?}"
        device_allow_verdict "$log" "$expect"
    }
    par_row device_allow_row "topology: signed device allowance (arm)" PASS
    par_row device_allow_row "topology: signed device allowance canary (arm)" CANARY
} # gate rows
