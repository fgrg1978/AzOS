# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# ── The ring-3 virtio-rng driver (Kconfig DRV_VIRTIO_RNG_PLACEMENT = ring3) ──
#
# RNGDRV.ELF (userspace/drivers/rng_drv) drives QEMU's virtio-rng (a
# virtio-mmio slot) from ring 3: its queue and the buffer the device writes
# are one DMA memory object bound to the device (`DEVICE_DMA_MAP`), its line
# is a port source (`PORT_SRC_IRQ`), and what the device delivered is fed to
# the kernel pool through the `entropy` endpoint. The row's configuration is
# the gate's with the device placed in ring 3, a feed every second, and the
# acceptance that placement needs: virtio-mmio is behind no IOMMU, so
# `DMA_RING3_WITHOUT_IOMMU` (ring 3 masters the bus, kernel-trust; the boot
# says so). The feed is mix-only (`ENTROPY_RING3_FEED`'s default), so the
# pool needs another credited source: the CPU instruction (`-cpu max` on
# aarch64 and x86_64, Zkr on riscv64), whose seed line the row reads too;
# aarch64 runs under TCG for it (a host without FEAT_RNG has no RNDRRS).
# The drivers disk carries the image and the component manager that starts it.
#
# Pass: the acceptance line, the CPU's seed, the ring-3 feed mixed and not
# credited, and three feeds (every read waits for the device's interrupt, so
# the line was acknowledged and delivered again twice). ACK canary row:
# `irq-ack-canary` (the ACK does not unmask): the second interrupt never
# comes and the driver reports the device silent. Refusal row:
# `canary=dma-ring3-refusal` (the acceptance withheld for the boot): the
# device's registers are refused to ring 3 (riscv64: the writable-master
# `[DMA]` line; aarch64 and x86_64, whose slots share a page with
# virtio-blk's: the rng window's `[HWBUS]` SharedPage line), the driver says
# so and feeds nothing. Its canary row (riscv64 only: a shared page stays
# refused) adds `dma-ring3-window-anyway`: the map is then refused instead
# and the `[DMA]` line is absent. Killed row (aarch64): the
# driver built to exit with its second request in the device; the kernel
# resets the device at the exit and gives the pages back, and the restarted
# driver feeds again; no page is kept.
rng3_config() { # rng3_config <base> <out> [suspend|pci|pci-iommu]: virtio-rng in ring 3, the acceptance, a feed a second, Zkr probed; suspend to idle too, or the device on PCI and the disk an NVMe, behind an IOMMU without the acceptance
    local accept=y; [ "${3:-}" = pci-iommu ] && accept=n
    # Two passes: the image's symbol depends on the placement the first sets.
    { grep -vE '^(# )?CONFIG_(DRV_VIRTIO_RNG_PLACEMENT_(KERNEL|RING3)|DMA_RING3_WITHOUT_IOMMU|RV_ZKR_(NEVER|PROBE|REQUIRE)|DRV_VIRTIO_RNG_FEED_S)[= ]' "$1"
      printf '%s\n' CONFIG_DRV_VIRTIO_RNG_PLACEMENT_RING3=y CONFIG_DMA_RING3_WITHOUT_IOMMU=$accept CONFIG_DRV_VIRTIO_RNG_FEED_S=1
      if grep -q '^CONFIG_ARCH_RISCV64=y$' "$1"; then printf '%s\n' CONFIG_RV_ZKR_PROBE=y; fi
      case "${3:-}" in pci*) printf '%s\n' CONFIG_DRV_PCI=y CONFIG_DRV_NVME=y CONFIG_RNGDRV_PCI=y ;; esac
      if [ "${3:-}" = pci-iommu ]; then
          if grep -q '^CONFIG_ARCH_RISCV64=y$' "$1"; then printf '%s\n' CONFIG_IOMMU_RISCV=y; else printf '%s\n' CONFIG_IOMMU_SMMUV3=y; fi
      fi
      if [ "${3:-}" = suspend ]; then printf '%s\n' CONFIG_ENERGY=y CONFIG_SYSTEM_SUSPEND=y CONFIG_SUSPEND_FREEZER=y CONFIG_SUSPEND_TO_IDLE=y; fi
    } >"$2" \
        && KCONFIG_CONFIG="$2" python3 -m olddefconfig Kconfig >/dev/null 2>&1 \
        && KCONFIG_CONFIG="$2" python3 -m olddefconfig Kconfig >/dev/null 2>&1 \
        && case "${3:-}" in
               suspend) grep -q '^CONFIG_SUSPEND_TO_IDLE=y$' "$2" ;;
               pci-iommu) grep -qE '^CONFIG_IOMMU_(RISCV|SMMUV3)=y$' "$2" && grep -q '^CONFIG_RNGDRV_PCI=y$' "$2" ;;
               pci) grep -q '^CONFIG_RNGDRV_PCI=y$' "$2" && grep -q '^CONFIG_DRV_NVME=y$' "$2" ;;
           esac \
        && if [ "$accept" = y ]; then grep -q '^CONFIG_DMA_RING3_WITHOUT_IOMMU=y$' "$2"; else ! grep -q '^CONFIG_DMA_RING3_WITHOUT_IOMMU=y$' "$2"; fi \
        && grep -q '^CONFIG_DRV_VIRTIO_RNG_PLACEMENT_RING3=y$' "$2" \
        && grep -q '^CONFIG_ENTROPY_RING3_FEED_MIX=y$' "$2" \
        && grep -q '^CONFIG_ENTROPY_CPU_SOURCE_CREDIT=y$' "$2" \
        && grep -q '^CONFIG_USERSPACE_RNGDRV=y$' "$2"
}

# rng3_verdict <log> held|fed|silent|refused|map-refused|killed|suspended|unasked rv|a64|x86: the row's reason to fail, "" for none.
rng3_verdict() {
    local log="$1" want="$2" isa="$3" why="" dev
    case "$want" in
        fed|silent|killed|suspended|unasked)
            grep -aqF '[DMA] ring 3 may master the bus without an IOMMU (DMA_RING3_WITHOUT_IOMMU)' "$log" \
                || why="the boot never said ring 3 masters the bus without an IOMMU" ;;
        held|refused|map-refused)
            grep -aqF '[DMA] ring 3 masters the bus only behind an IOMMU' "$log" \
                || why="the boot never said ring 3 is refused an unconfined device" ;;
    esac
    [ -n "$why" ] && { printf '%s' "$why"; return; }
    case "$want" in
        fed|held)
            [ "$want" = held ] && ! grep -aqE '\[IOMMU\] 0x[0-9a-f]+: translating for (its|the) ring-3 driver' "$log" \
                && why="no translating domain for the ring-3 driver"
            [ -z "$why" ] && [ "$want" = held ] && ! grep -aqF 'queue in a DMA object, message on a port' "$log" \
                && why="the driver got no message-signalled interrupt behind the IOMMU"
            [ -z "$why" ] && grep -aqF '[rngdrv] FAIL' "$log" && why="$(grep -aF '[rngdrv] FAIL' "$log" | tr -d '\r' | sed -n 1p)"
            [ -z "$why" ] && ! grep -aqE '\[ENTROPY\] pool seeded: [0-9]+ bytes from ' "$log" \
                && why="no credited source seeded the pool before the ring-3 feed"
            [ -z "$why" ] && ! grep -aqE '\[ENTROPY\] [0-9]+ bytes fed from ring 3 \(tid [0-9]+\), mixed, not credited' "$log" \
                && why="no mix-only feed from ring 3"
            [ -z "$why" ] && ! grep -aqF '[rngdrv] fed the pool 3 times' "$log" && why="fewer than three feeds"
            [ -z "$why" ] && grep -aqF 'from virtio-rng' "$log" && why="the kernel read the device itself" ;;
        silent)
            grep -aqF '[rngdrv] fed the pool 3 times' "$log" && why="three feeds with the ACK not unmasking: the line is not what the reads wait on"
            [ -z "$why" ] && ! grep -aqF '[rngdrv] FAIL: no answer from the device' "$log" && why="no 'no answer from the device' verdict" ;;
        refused)
            grep -aqF '[rngdrv] fed the pool' "$log" && why="a refused driver fed the pool"
            case "$isa" in
                rv)
                    [ -z "$why" ] && ! grep -aqE '\[DMA\] device [0-9]+: its registers refused to ring 3: it masters the bus' "$log" \
                        && why="no refusal of the registers of a bus master" ;;
                a64|x86) # virtio-mmio slots 0x200 apart: the rng's window shares a page with another device
                    dev="$(grep -aoE '\[HWBUS\] virtio@[0-9a-f]+ virtio:4 ' "$log" | sed -n '1s/^\[HWBUS\] \([^ ]*\) .*/\1/p')"
                    [ -z "$why" ] && { [ -z "$dev" ] || ! grep -aqE "\\[HWBUS\\] $dev window 0x[0-9a-f]+\\+0x[0-9a-f]+ is refused to ring 3: it is or overlaps SharedPage" "$log"; } \
                        && why="no refusal of the rng's window, which shares its page with another device" ;;
                *) why="unknown isa $isa" ;;
            esac
            [ -z "$why" ] && ! grep -aqF '[rngdrv] FAIL: the row grants the device or its line not' "$log" \
                && why="the driver held the device's registers" ;;
        map-refused)
            grep -aqF '[rngdrv] fed the pool' "$log" && why="a refused driver fed the pool"
            [ -z "$why" ] && grep -aqF 'its registers refused to ring 3' "$log" && why="the window canary did not grant the window"
            [ -z "$why" ] && ! grep -aqF '[rngdrv] FAIL: the device may not reach the queue memory' "$log" \
                && why="no refusal of the map" ;;
        suspended) # a kernel task suspends the machine: the driver's device is down before the programs stop, and back after
            grep -aqF '[NOTICE] PASS' "$log" || why="$(grep -aF '[NOTICE] FAIL' "$log" | tr -d '\r' | sed -n 1p)"
            [ -z "$why" ] && ! grep -aqF '[NOTICE] PASS' "$log" && why="no [NOTICE] verdict"
            [ -z "$why" ] && ! awk '/\[rngdrv\] pm: suspended/ { down = 1 }
                                    /\[NOTICE\] programs frozen/ && down { frozen = 1 }
                                    /\[rngdrv\] pm: resumed/ && frozen { back = 1 }
                                    END { exit !back }' "$log" \
                && why="the device did not go down before the freeze and come back after it" ;;
        unasked)
            grep -aqF '[NOTICE] FAIL: the machine slept and nobody asked the driver' "$log" \
                || why="the canary did not fail on a driver nobody asked" ;;
        killed)
            grep -aqF 'bytes kept from the allocator' "$log" && why="$(grep -aF 'bytes kept from the allocator' "$log" | tr -d '\r' | sed -n 1p)"
            [ -z "$why" ] && ! grep -aqE '\[DMA\] device [0-9]+: the exit of tid [0-9]+ ended its binding' "$log" \
                && why="the exit did not end the binding"
            [ -z "$why" ] && [ "$(grep -acF '[rngdrv] fed the pool from the device' "$log")" -lt 2 ] \
                && why="the restarted driver did not feed again" ;;
    esac
    printf '%s' "$why"
}

# ── the real-time clock in ring 3 (Kconfig DRV_RTC_PLACEMENT, both QEMU `virt` ISAs) ────────
#
# The chip is RTCDRV.ELF's (userspace/drivers/rtc_drv, over the same crates/drivers/rtc
# source the kernel placement compiles); the kernel hosts the Clock interface's RTC ops over
# a call to endpoint.rtc and seeds the wall clock from the driver's first answer
# (kernel/src/boot/rtc/ring3.rs). Verdicts: `fed` = the driver serves, the kernel asks it and
# seeds the wall clock, and the kernel never read the chip itself; `absent` = the volume has no driver
# image, so the kernel gives up after RTC_RING3_WAIT_S with the wall clock unset (the
# fallback: nothing seeded, nothing hung, no date until a reference sets it).
rtc3_config() { # rtc3_config <base> <out> <wait_s>
    [ -f "$1" ] && [ -r "$1" ] || return 1
    { sed -E '/^(# )?CONFIG_(DRV_RTC_PLACEMENT_(KERNEL|RING3)|RTC_RING3_WAIT_S|USERSPACE_RTCDRV)[= ]/d' "$1" &&
      printf '%s\n' CONFIG_DRV_RTC_PLACEMENT_RING3=y "CONFIG_RTC_RING3_WAIT_S=$3" CONFIG_USERSPACE_RTCDRV=y
    } >"$2" \
        && KCONFIG_CONFIG="$2" python3 -m olddefconfig Kconfig >/dev/null 2>&1 \
        && KCONFIG_CONFIG="$2" python3 -m olddefconfig Kconfig >/dev/null 2>&1 \
        && grep -qxF CONFIG_DRV_RTC_PLACEMENT_RING3=y "$2" \
        && grep -qxF "CONFIG_RTC_RING3_WAIT_S=$3" "$2" \
        && grep -qxF CONFIG_USERSPACE_RTCDRV=y "$2" \
        && rm -f "${2}.old"
}

# rtc3_verdict <log> fed|absent <wait_s>: the row's reason to fail, "" for none.
rtc3_verdict() {
    local log="$1" want="$2" why=""
    grep -aqE '\[RTC\] (goldfish-rtc|pl031) \(' "$log" && why="the kernel read the chip itself"
    case "$want" in
        fed)
            [ -z "$why" ] && ! grep -aqE '\[rtcdrv\] (goldfish-rtc|pl031): serving the RtcChip interface' "$log" && why="the driver never served"
            [ -z "$why" ] && ! grep -aqE '\[RTC\] ring 3: [0-9T:Z-]+, the wall clock starts there' "$log" && why="the wall clock was not seeded from the driver"
            [ -z "$why" ] && grep -aqF 'wall clock stays unset' "$log" && why="the kernel gave up on a driver that served" ;;
        absent)
            [ -z "$why" ] && grep -aqF '[rtcdrv]' "$log" && why="a driver ran that the row did not start"
            [ -z "$why" ] && ! rtc3_manager_saw_absence "$log" && why="the component manager never reported RTCDRV.ELF unstartable"
            [ -z "$why" ] && grep -aqF 'the wall clock starts there' "$log" && why="the wall clock was seeded with no driver"
            [ -z "$why" ] && ! grep -aqE "\\[RTC\\] ring 3: no answer from the driver in $3 s \\([^)]+\\): the wall clock stays unset" "$log" \
                && why="the kernel did not give up on a driver that never came" ;;
    esac
    printf '%s' "$why"
}

# ── The INA219 as a native module (Kconfig DRV_INA219_PLACEMENT_MODULE) ───
#
# `drvaz_row` builds, in an output directory of its own (the image table and
# the drivers disk depend on the placement), the configuration the gate's
# kernel has plus AZ_MODULES, BOARD_IO and the module placement: INADRV.ELF as
# the module host, INA219.AZ on the disk, the kernel with `az-modules`. Kinds:
#   load     `[AZ] module verified`, `[inadrv] INA219.AZ loaded` and the
#            ring-3 row's readings (`[DRV1] ina219 PASS 7400 mV 1500 mA`):
#            the chip logic ran from the module.
#   tamper   the same disk with the last byte of INA219.AZ flipped: the kernel
#            refuses it (`[AZ] module verify REFUSED`), the host ends
#            (`[inadrv] FAILED: INA219.AZ refused`) and no reading passes.
#   topokey  the same payload signed with the topology key (test_priv.bin):
#            refused as a key of another role (`KeyRole`), and no reading.
#   retext   the module's text changed after relocation (runtime canary
#            `module-text-tamper` flips a bit of it): MAP_X freezes the text,
#            hashes it against the binding record, unmaps it and ends the
#            host, and no reading. Two controls boot the same kernel: with the
#            compare skipped (`module-text-skip`) the changed text is mapped,
#            and with the text made executable first (`module-text-commit-first`)
#            the frozen line is missing.
#   wx       a kernel that leaves the text writable (`module-wx-canary`): the
#            read-back refuses it (`W^X VIOLATED`) and no reading passes.
#   rollback with BOOT_SLOTS, four boots of one disk. The module re-signed at
#            epoch 2 loads and the machine stops before boot-good: its floor
#            did not rise, so epoch 1 still loads. Epoch 1 and epoch 2 are then
#            each confirmed, which raises the floor in BOOTMETA, and epoch 1 is
#            refused (`Rollback(1, 2)`), with no reading. Boots 2 and 4 differ
#            in the confirmations alone: each is the other's canary.
drvaz_resign() { # drvaz_resign <img> <work> <key file> <epoch>: INA219.AZ on <img> re-signed
    mcopy -o -i "$1" ::INA219.AZ "$2/INA219.AZ.orig" \
        && python3 -c 'import sys; sys.path[:0] = [sys.argv[1] + "/tools/lib", sys.argv[1] + "/tools/sign"]; import sigalg
from pathlib import Path
f = Path(sys.argv[2]).read_bytes(); payload = f[48 + int.from_bytes(f[6:8], "little"):]
s = sigalg.signer(Path(sys.argv[3]))
Path(sys.argv[4]).write_bytes(sigalg.rsig(s, payload, int(sys.argv[5]), kind="module") + payload)' \
             "$REPO_ROOT" "$2/INA219.AZ.orig" "$3" "$2/INA219.AZ.new" "$4" \
        && mcopy -o -i "$1" "$2/INA219.AZ.new" ::INA219.AZ
}

drvaz_boot() { # drvaz_boot <kernel> <img> <log> <append> [until]: one boot, until a reading or a refusal
    "$QEMU_RV" -machine virt -nographic -bios default -kernel "$1" -smp 4 \
        ${4:+-append "$4"} \
        -global virtio-mmio.force-legacy=false \
        -drive file="$2",if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 >"$3" 2>&1 &
    local pid=$! i=0 until="${5:-DRV1\] ina219 (PASS|FAIL)|\[inadrv\] FAILED|TERMINATED the server}"
    while [ "$i" -lt 480 ]; do
        grep -aqE "$until" "$3" 2>/dev/null && break
        grep -aqiE "panic|\[FATAL\]" "$3" 2>/dev/null && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    sleep 1
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
}
