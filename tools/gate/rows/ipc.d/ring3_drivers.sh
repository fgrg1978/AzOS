# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: aarch64_ring3_drivers_row 10
gate_rows_aarch64_ring3_drivers_row() {
# aarch64 DRV1: the buzzer and INA219 ring-3 drivers on this ISA.
# The riscv64 rows `drivers: buzzer` / `drivers: INA219 power monitor` state
# the test; this is the same kernel smoke (`ring3-drv-smoke`) on the aarch64
# `build/disk-aarch64-drv.img` (the one aarch64 image carrying the two driver
# images; their rows say `start = true`), one boot, both verdicts read from
# its log. Rebuilds the plain `qemu` kernel after,
# so no later aarch64 row boots the smoke kernel.
aarch64_ring3_drivers_row() {
    local label="aarch64 ring-3 drivers"
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local log="$CI_LOG_DIR/aarch64-ring3-drivers.log"
    rm -f "$log"
    if ! a64_kbuild "qemu,ring3-drv-smoke"; then
        bad; echo "      aarch64 kernel (--features qemu,ring3-drv-smoke) did not build"; return
    fi
    local img_copy="$CI_LOG_DIR/kernel-aarch64-drv.img"
    local disk_copy="$CI_LOG_DIR/disk-aarch64-drv-run.img"
    cp "$A64_IMG" "$img_copy"
    row_disk $AZOS_OUT/build/disk-aarch64-drv.img "$disk_copy" || { bad; echo "      disk image build failed: make $AZOS_OUT/build/disk-aarch64-drv.img"; return; }
    par_ready
    "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 4 -nographic \
        -kernel "$img_copy" \
        -global virtio-mmio.force-legacy=false \
        -drive file="$disk_copy",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$log" 2>&1 &
    local pid=$! i=0
    while [ "$i" -lt 240 ]; do
        grep -aqE "DRV1\] ina219 (PASS|FAIL)" "$log" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$img_copy" "$disk_copy"
    if grep -aqiE "panic|\[FATAL\]|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null; then
        bad; echo "      the kernel crashed — log kept: $log"; return
    fi
    if grep -aqE "DRV1\] (buzzer|ina219) FAIL" "$log"; then
        bad; grep -aE "DRV1\] (buzzer|ina219) FAIL" "$log" | tr -d '\r' | sed 's|^|      |'
        echo "      log kept: $log"; return
    fi
    if grep -aqF "[DRV1] buzzer PASS" "$log" && grep -aqF "[DRV1] ina219 PASS" "$log"; then
        ok; rm -f "$log"
    else
        bad; echo "      no verdict for both drivers — log kept: $log"
    fi
}
par "aarch64 ring-3 drivers" aarch64_ring3_drivers_row
} # gate rows

# gate-slot: rng3_row 10
gate_rows_rng3_row() {
rng3_row() { # rng3_row rv|a64 <label> <extra kernel features or ""> fed|silent|refused|map-refused|killed|suspended|unasked|pci|pci-killed|pci-iommu
    local isa="$1" label="$2" feats="qemu${3:+,$3}" want="$4" why=""
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug; slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    local log="$CI_LOG_DIR/${slug}.log" kimg="$CI_LOG_DIR/kernel-${slug}" disk="$CI_LOG_DIR/disk-${slug}.img"
    local cfg disk_target table drvfeat="" append="" smp=2 suspend="" pci=""
    local -a rng=(-device virtio-rng-device)
    # Behind a root port the function has a PCI Express capability and a Function Level Reset: what its stop needs.
    case "$want" in
        pci) want=fed; pci=pci ;;
        pci-killed) want=killed; pci=pci ;;
        pci-iommu) want=held; pci=pci-iommu ;;
    esac
    [ -n "$pci" ] && rng=(-device pcie-root-port,id=rp0 -device virtio-rng-pci,bus=rp0)
    local rv_machine=virt a64_machine=virt,gic-version=3
    if [ "$pci" = pci-iommu ]; then
        rv_machine=virt,aia=aplic-imsic a64_machine=virt,gic-version=3,iommu=smmuv3
        rng=(-device pcie-root-port,id=rp0 -device virtio-rng-pci,bus=rp0,disable-legacy=on,iommu_platform=on)
        [ "$isa" = rv ] && rng=(-device riscv-iommu-pci "${rng[@]}")
    fi
    [ "$want" = killed ] && drvfeat=exit-mid-request
    [ "$want" = refused ] && append="canary=dma-ring3-refusal"
    [ "$want" = map-refused ] && append="canary=dma-ring3-refusal,dma-ring3-window-anyway"
    # A system suspend wants the other CPUs off.
    case "$want" in suspended|unasked) smp=1; suspend=suspend; append="canary=suspend-notice-run" ;; esac
    [ "$want" = unasked ] && append="$append,suspend-notice-skip"
    rm -f "$log"
    # One configuration per row: a parallel row removes its own after its boot.
    case "$isa" in
        rv)  cfg="${PRIMARY_DIR}/${slug}.config"; disk_target=$AZOS_OUT/build/disk-drv.img; table=$AZOS_OUT/build/image_hashes.rs
             rng3_config "$PRIMARY_CONFIG" "$cfg" $suspend$pci || { bad; echo "      no ring-3 virtio-rng configuration from $PRIMARY_CONFIG"; return; } ;;
        a64) cfg="${AARCH64_DIR}/${slug}.config"; disk_target=$AZOS_OUT/build/disk-aarch64-drv.img; table=$AZOS_OUT/build/image_hashes_aarch64.rs
             rng3_config "$AARCH64_CONFIG" "$cfg" $suspend$pci || { bad; echo "      no ring-3 virtio-rng configuration from $AARCH64_CONFIG"; return; } ;;
    esac
    # The kernel includes the digests of the images this configuration enables
    # (RNGDRV.ELF as the disk carries it), so the table is made with the disk,
    # before the kernel; the gate's table is made again after it.
    if ! KCONFIG_CONFIG="$cfg" try_disk "$disk_target" "$table" RNG_DRV_FEATURES="$drvfeat"; then
        why="make $disk_target $table did not build"
    else
        KCONFIG_CONFIG="$cfg" row_disk "$disk_target" "$disk" RNG_DRV_FEATURES="$drvfeat" || why="no copy of $disk_target"
        case "$isa" in
            rv)  { KCONFIG_CONFIG="$cfg" kbuild "$feats" && cp "$KERNEL" "$kimg"; } \
                     || why="riscv64 kernel (--features $feats) did not build" ;;
            a64) { AARCH64_CONFIG="$cfg" a64_kbuild "$feats" && cp "$A64_IMG" "$kimg"; } \
                     || why="aarch64 kernel (--features $feats) did not build" ;;
        esac
    fi
    logged make "$table" || why="${why:-$table was not made again for the gate configuration}"
    if [ -n "$why" ]; then bad; echo "      $why"; rm -f "${kimg:?}" "${disk:?}" "${cfg:?}"; return; fi
    par_ready
    qemu_wait
    case "$isa" in
        rv)  "$QEMU_RV" -machine "$rv_machine" -nographic -bios default -cpu "$QEMU_RV_ZKR_CPU" -smp "$smp" -kernel "$kimg" \
                 ${append:+-append "$append"} -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
                 "${rng[@]}" >"$log" 2>&1 & ;;
        a64) "$QEMU_A64" --tcg -M "$a64_machine" -cpu max -smp "$smp" -nographic -kernel "$kimg" \
                 ${append:+-append "$append"} -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
                 "${rng[@]}" >"$log" 2>&1 & ;;
    esac
    local pid=$! i=0 stop='\[rngdrv\] (fed the pool 3 times|FAIL)'
    [ -n "$suspend" ] && stop='\[NOTICE\] (PASS|FAIL)'
    [ "$want" = killed ] && stop='kept from the allocator|\[compmgr\] give-up RNGDRV'
    while [ "$i" -lt 180 ]; do
        grep -aqE "$stop" "$log" 2>/dev/null && break
        [ "$want" = killed ] && [ "$(grep -acF '[rngdrv] fed the pool from the device' "$log" 2>/dev/null)" -ge 2 ] && break
        grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg" "$kimg.features" "$disk" "$cfg"
    if grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log"; then
        why="the kernel crashed"
    else
        why="$(rng3_verdict "$log" "$want" "$isa")"
        [ -z "$why" ] && [ -n "$pci" ] && ! grep -aqF '[rngdrv] virtio-rng-pci up: BAR named by the configuration space' "$log" \
            && why="the driver did not find its registers through the configuration space"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}
# covers: svc:rng_drv good
par "aarch64 ring-3 virtio-rng" rng3_row a64 "aarch64 ring-3 virtio-rng" "" fed
# covers: svc:rng_drv red
par "aarch64 ring-3 virtio-rng, ACK canary" rng3_row a64 "aarch64 ring-3 virtio-rng, ACK canary" irq-ack-canary silent
par "aarch64 ring-3 virtio-rng, refused" rng3_row a64 "aarch64 ring-3 virtio-rng, refused" "" refused
# covers: svc:rng_drv death
par "aarch64 ring-3 virtio-rng, killed mid-request" rng3_row a64 "aarch64 ring-3 virtio-rng, killed mid-request" "" killed
# covers: svc:rng_drv good
par "riscv64 ring-3 virtio-rng" rng3_row rv "riscv64 ring-3 virtio-rng" "" fed
par "riscv64 ring-3 virtio-rng, ACK canary" rng3_row rv "riscv64 ring-3 virtio-rng, ACK canary" irq-ack-canary silent
par "riscv64 ring-3 virtio-rng, refused" rng3_row rv "riscv64 ring-3 virtio-rng, refused" "" refused
par "riscv64 ring-3 virtio-rng, refused, window canary" rng3_row rv "riscv64 ring-3 virtio-rng, refused, window canary" "" map-refused
par "riscv64 ring-3 virtio-rng, system suspend" rng3_row rv "riscv64 ring-3 virtio-rng, system suspend" "" suspended
par "riscv64 ring-3 virtio-rng, suspend notice canary" rng3_row rv "riscv64 ring-3 virtio-rng, suspend notice canary" "" unasked
par "aarch64 ring-3 virtio-rng, system suspend" rng3_row a64 "aarch64 ring-3 virtio-rng, system suspend" "" suspended
par "aarch64 ring-3 virtio-rng, suspend notice canary" rng3_row a64 "aarch64 ring-3 virtio-rng, suspend notice canary" "" unasked
par "riscv64 ring-3 virtio-rng-pci" rng3_row rv "riscv64 ring-3 virtio-rng-pci" "" pci
par "riscv64 ring-3 virtio-rng-pci, killed mid-request" rng3_row rv "riscv64 ring-3 virtio-rng-pci, killed mid-request" "" pci-killed
par "aarch64 ring-3 virtio-rng-pci" rng3_row a64 "aarch64 ring-3 virtio-rng-pci" "" pci
par "riscv64 ring-3 virtio-rng-pci, IOMMU" rng3_row rv "riscv64 ring-3 virtio-rng-pci, IOMMU" "" pci-iommu
par "aarch64 ring-3 virtio-rng-pci, SMMU" rng3_row a64 "aarch64 ring-3 virtio-rng-pci, SMMU" "" pci-iommu
par "aarch64 ring-3 virtio-rng-pci, killed mid-request" rng3_row a64 "aarch64 ring-3 virtio-rng-pci, killed mid-request" "" pci-killed
} # gate rows

# gate-slot: rtc3_row 10
gate_rows_rtc3_row() {
rtc3_row() { # rtc3_row rv|a64 <label> fed|absent
    local isa="$1" label="$2" want="$3" why="" wait=30
    [ "$want" = absent ] && wait=2
    printf "  %-26s" "${label}..."
    mkdir -p "$CI_LOG_DIR"
    local slug; slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    local log="$CI_LOG_DIR/${slug}.log" kimg="$CI_LOG_DIR/kernel-${slug}" disk="$CI_LOG_DIR/disk-${slug}.img"
    local cfg disk_target kernel_src
    rm -f "$log"
    case "$isa" in
        rv)  cfg="${PRIMARY_DIR}/rtc3-${slug}.config"; disk_target=$AZOS_OUT/build/disk-drv.img
             rtc3_config "$PRIMARY_CONFIG" "$cfg" "$wait" || { bad; echo "      no ring-3 RTC configuration from $PRIMARY_CONFIG"; return; }
             KCONFIG_CONFIG="$cfg" kbuild "qemu" || { bad; echo "      riscv64 kernel (--features qemu) did not build"; return; }
             kernel_src="$KERNEL" ;;
        a64) cfg="${AARCH64_DIR}/rtc3-${slug}.config"; disk_target=$AZOS_OUT/build/disk-aarch64-drv.img
             rtc3_config "$AARCH64_CONFIG" "$cfg" "$wait" || { bad; echo "      no ring-3 RTC configuration from $AARCH64_CONFIG"; return; }
             AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      aarch64 kernel (--features qemu) did not build"; return; }
             kernel_src="$A64_IMG" ;;
    esac
    if ! ci_clone "$kernel_src" "$kimg" || ! KCONFIG_CONFIG="$cfg" row_disk "$disk_target" "$disk"; then
        bad; echo "      could not copy the RTC kernel and disk"; rm -f "${kimg:?}" "${disk:?}" "${cfg:?}"; return
    fi
    if [ "$want" = absent ] && ! rtc3_without_driver "$disk"; then
        bad; echo "      RTCDRV.ELF could not be taken off the row's disk"; rm -f "${kimg:?}" "${disk:?}" "${cfg:?}"; return
    fi
    par_ready
    qemu_wait
    case "$isa" in
        rv)  "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -kernel "$kimg" \
                 -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 & ;;
        # TCG's max CPU supplies RNDRRS even when the HVF host has no FEAT_RNG.
        a64) "$QEMU_A64" --tcg -M virt,gic-version=3 -cpu max -smp 2 -nographic -kernel "$kimg" \
                 -global virtio-mmio.force-legacy=false \
                 -drive file="$disk",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 >"$log" 2>&1 & ;;
    esac
    local pid=$! i=0
    while [ "$i" -lt 120 ]; do
        if grep -aqE '\[RTC\] ring 3: (.*the wall clock starts there|.*no answer from the driver|.*stays unset)' "$log" 2>/dev/null; then
            if [ "$want" != absent ] || rtc3_manager_saw_absence "$log"; then break; fi
        fi
        grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 1
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    rm -f "$kimg" "$kimg.features" "$disk" "$cfg"
    if grep -aqiE 'panic|\[FATAL\]|TRAP\] unhandled' "$log"; then
        why="the kernel crashed"
    else
        why="$(rtc3_verdict "$log" "$want" "$wait")"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why"; echo "      log kept: $log"
}
par "riscv64 ring-3 RTC" rtc3_row rv "riscv64 ring-3 RTC" fed
par "riscv64 ring-3 RTC, driver absent" rtc3_row rv "riscv64 ring-3 RTC, driver absent" absent
par "aarch64 ring-3 RTC" rtc3_row a64 "aarch64 ring-3 RTC" fed
par "aarch64 ring-3 RTC, driver absent" rtc3_row a64 "aarch64 ring-3 RTC, driver absent" absent
} # gate rows

# gate-slot: x86_user_shell_row 20
gate_rows_x86_rng3_row() {
    # The ring-3 virtio-rng driver on x86_64 (`rng3_row`, beside the aarch64
    # ring-3 drivers row, says what it checks): `-M microvm`'s virtio-mmio
    # slot, the disk that carries every image, a configuration derived from
    # the gate's x86_64 cell.
    x86_rng3_row() { # x86_rng3_row <label> <extra kernel features or ""> fed|silent|refused|suspended|unasked|pci|pci-silent|pci-killed
        local label="$1" feats="$2" want="$3" why="" append="" smp=2 suspend="" pci="" drvfeat="" stop='\[rngdrv\] (fed the pool 3 times|FAIL)'
        local -a machine=(-M microvm -device virtio-blk-device,drive=d0 -device virtio-rng-device)
        case "$want" in
            pci) want=fed; pci=pci ;;
            pci-silent) want=silent; pci=pci ;;
            pci-killed) want=killed; pci=pci; drvfeat=exit-mid-request; stop='kept from the allocator|\[compmgr\] give-up RNGDRV' ;;
        esac
        [ -n "$pci" ] && machine=(-M q35 -nic none -device nvme,serial=d0,drive=d0 -device pcie-root-port,id=rp0 -device virtio-rng-pci,bus=rp0)
        [ "$want" = refused ] && append="canary=dma-ring3-refusal"
        case "$want" in suspended|unasked) smp=1; suspend=suspend; append="canary=suspend-notice-run"; stop='\[NOTICE\] (PASS|FAIL)' ;; esac
        [ "$want" = unasked ] && append="$append,suspend-notice-skip"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local slug; slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
        local log="$CI_LOG_DIR/${slug}.log" kimg="$CI_LOG_DIR/kernel-${slug}" disk="$CI_LOG_DIR/disk-${slug}.img"
        local def; def="$(gate_defc x86 "$feats")"
        # The row's configuration is the defconfig its expansion is made from
        # (make re-expands an X86_64_KCONFIG whose defconfig changed), one
        # pair per row: a parallel row removes its own after its boot.
        local base="$AZOS_OUT/build/x86_64-$def.config" src="$AZOS_OUT/build/${slug}-src.config" cfg="$AZOS_OUT/build/${slug}.config"
        rng3_config "$base" "$src" $suspend$pci || { bad; echo "      no ring-3 virtio-rng configuration from $base"; return; }
        # `make x86_64` makes the digest table under KCONFIG_CONFIG: this
        # configuration's, with RNGDRV.ELF; the gate's is made again after.
        local table="$AZOS_OUT/build/image_hashes_x86_64.rs" kargs="X86_64_DEFCONFIG=$src X86_64_KCONFIG=$cfg RNG_DRV_FEATURES=$drvfeat"
        if ! KCONFIG_CONFIG="$src" X86_KBUILD_ARGS="$kargs" x86_kbuild "$feats" "$kimg"; then
            why="x86_64 kernel (${feats:-plain}) did not build"
        elif ! try_disk $AZOS_OUT/build/disk-x86_64.img $kargs; then
            why="make $AZOS_OUT/build/disk-x86_64.img did not build"
        else
            row_disk $AZOS_OUT/build/disk-x86_64.img "$disk" $kargs
        fi
        logged make $(x86_cell "$feats") "$table" || why="${why:-$table was not made again for the gate configuration}"
        if [ -n "$why" ]; then bad; echo "      $why"; rm -f "${kimg:?}" "${disk:?}" "${src:?}" "${cfg:?}"; return; fi
        par_ready
        qemu_wait
        qemu-system-x86_64 "${machine[@]}" -cpu max -m 256M -nographic -no-reboot -smp "$smp" \
            -drive "file=$disk,if=none,format=raw,id=d0" -kernel "$kimg" ${append:+-append "$append"} >"$log" 2>&1 &
        local pid=$! i=0
        while [ "$i" -lt 180 ]; do
            grep -aqE "$stop" "$log" 2>/dev/null && break
            [ "$want" = killed ] && [ "$(grep -acF '[rngdrv] fed the pool from the device' "$log" 2>/dev/null)" -ge 2 ] && break
            grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" 2>/dev/null && break
            kill -0 "$pid" 2>/dev/null || break
            i=$((i + 1)); sleep 1
        done
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg" "$kimg.features" "$disk" "${src:?}" "$cfg"
        if grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log"; then
            why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        else
            why="$(rng3_verdict "$log" "$want" x86)"
            # The local APIC takes a message, so the driver never looks at the queue unasked.
            [ -z "$why" ] && [ -n "$pci" ] && ! grep -aqF 'queue in a DMA object, message on a port' "$log" \
                && why="the driver got no message-signalled interrupt"
            [ -z "$why" ] && [ -n "$pci" ] && ! grep -aqF '[rngdrv] virtio-rng-pci up: BAR named by the configuration space' "$log" \
                && why="the driver did not find its registers through the configuration space"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "x86_64 ring-3 virtio-rng" x86_rng3_row "x86_64 ring-3 virtio-rng" "" fed
    par "x86_64 ring-3 virtio-rng, ACK canary" x86_rng3_row "x86_64 ring-3 virtio-rng, ACK canary" irq-ack-canary silent
    par "x86_64 ring-3 virtio-rng, refused" x86_rng3_row "x86_64 ring-3 virtio-rng, refused" "" refused
    par "x86_64 ring-3 virtio-rng, system suspend" x86_rng3_row "x86_64 ring-3 virtio-rng, system suspend" "" suspended
    par "x86_64 ring-3 virtio-rng, suspend notice canary" x86_rng3_row "x86_64 ring-3 virtio-rng, suspend notice canary" "" unasked
    par "x86_64 ring-3 virtio-rng-pci" x86_rng3_row "x86_64 ring-3 virtio-rng-pci" "" pci
    par "x86_64 ring-3 virtio-rng-pci, masked message canary" x86_rng3_row "x86_64 ring-3 virtio-rng-pci, masked message canary" pci,azos_pci/msix-armed-masked-canary pci-silent
    par "x86_64 ring-3 virtio-rng-pci, killed mid-request" x86_rng3_row "x86_64 ring-3 virtio-rng-pci, killed mid-request" "" pci-killed
    # The INA219 placement rows of riscv64 (`drivers: INA219 placed in kernel`,
    # `... wrong-value canary`) and aarch64, on x86_64. x86_64, like them, reads the QEMU simulation of
    # the INA219 (crates/drivers/bus/src/i2c.rs: no controller driver is
    # compiled for QEMU). `ring3-drv-smoke` boots build/disk-x86_64.img, which
    # carries INADRV.ELF and the component manager; the kinds and their
    # verdicts are `drvplace_row`'s:
    #   ina-kernel  `[DRV1] ina219 PASS 7400 mV 1500 mA .. (kernel tid=`: the
    #               kernel host answered, no ring-3 owner of the power monitor
    #   ina-wrong   `canary=ina219-wrong-value` on the ring-3 placement: must
    #               fail on `bus voltage is not the simulated 7400 mV`
    #   ina-idle    `canary=ina219-idle-busy` on the ring-3 placement: must
    #               fail on `idle, the ring-3 host woke more than`
    x86_drvplace_row() { # x86_drvplace_row <label> <features> <ina-kernel|ina-wrong|ina-idle>
        local label="$1" feats="$2" kind="$3" why="" canary=""
        [ "$kind" = ina-wrong ] && canary="canary=ina219-wrong-value"
        [ "$kind" = ina-idle ] && canary="canary=ina219-idle-busy"
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        local tag; tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        local log="$CI_LOG_DIR/x86-${tag}.log" kimg="$CI_LOG_DIR/kernel-x86-${tag}" disk="$CI_LOG_DIR/disk-x86-${tag}.img"
        x86_disk_prep $AZOS_OUT/build/disk-x86_64.img "$kimg" "$disk" "$feats" || return
        par_ready
        x86_qemu "$kimg" "$log" 240 "DRV1\] ina219 (PASS|FAIL)|KERNEL PANIC|\[X86-TRAP\]" -smp 4 \
            -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 \
            ${canary:+-append "$canary"} \
            || { rm -f "$kimg" "$kimg.features" "$disk"; return; }
        rm -f "$kimg" "$kimg.features" "$disk"
        case "$kind" in
            ina-kernel)
                grep -aqE "\[DRV1\] ina219 PASS 7400 mV 1500 mA [0-9]+ mAh \(kernel tid=" "$log" \
                    || why="no '[DRV1] ina219 PASS 7400 mV 1500 mA .. (kernel tid=' line"
                grep -aqF "[DRV1] ina219 FAIL" "$log" && why="an ina219 FAIL line"
                ;;
            ina-wrong)
                grep -aqF "[DRV1] ina219 FAIL: bus voltage is not the simulated 7400 mV" "$log" \
                    || why="the canary did not fail on the wrong voltage"
                ;;
            ina-idle)
                grep -aqF "[DRV1] ina219 FAIL: idle, the ring-3 host woke more than" "$log" \
                    || why="the canary did not fail on the idle wake-ups"
                ;;
        esac
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then
            ok
            grep -a "ina219 read path" "$log" | sed -n '1s|^|      |p'
            rm -f "$log"; return
        fi
        bad; echo "      $why"
        grep -aE "\[DRV1\] (ina219|buzzer)|\[INA219\]|\[SUP\]" "$log" | sed -n '1,12p' | sed 's|^|        |'
        echo "      log kept: $log"
    }
    par "x86_64 INA219 placed in kernel" x86_drvplace_row "x86_64 INA219 placed in kernel" "ring3-drv-smoke,ina219-kernel" ina-kernel
    par "x86_64 INA219 wrong-value canary" x86_drvplace_row "x86_64 INA219 wrong-value canary" "ring3-drv-smoke" ina-wrong
} # gate rows
