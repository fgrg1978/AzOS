# AzOS — U-Boot boot script for A/B OTA slot selection + R recovery.
#
# Compile to boot.scr with:
#   mkimage -C none -A riscv -T script -d tools/image/boot.cmd build/boot.scr
#
# Copy boot.scr + KERN_A.BIN + BOOTMETA to the FAT32 boot partition.
# OT04 — KERN_R.BIN is the immutable recovery slot. It is never written
# by OTA; the only way to update it is to physically reflash the FAT32
# boot partition. If both A and B fail to load, U-Boot falls back to R.
# U-Boot will execute boot.scr automatically if configured.
# `booti` takes the flat KERN_*.BIN because its `_start` opens with the
# Linux RISC-V Image header (kernel/src/entry/riscv64/asm/boot.S).

echo "[ROTA] Reading boot metadata..."
# BOOTMETA here is the plain, unauthenticated file: only `active_slot` is taken
# from it, so nothing else it holds can reach this script's environment.
if fatload mmc 0:1 ${loadaddr} BOOTMETA 2>/dev/null; then
    env import -t ${loadaddr} ${filesize} active_slot
else
    echo "[ROTA] No BOOTMETA found — defaulting to slot A"
    setenv active_slot a
fi

# Each booti below tells the kernel which slot it loaded (`azos.slot=` in
# /chosen/bootargs): the kernel judges the running image by that, not by the
# BOOTMETA this script read, which can disagree with it. The base is taken
# after the import, so a `bootargs` line in the file is never part of it.
setenv base_bootargs "${bootargs}"

# The partition all of this is read from (`azos.part=`): the kernel takes the disk
# that has it and mounts it, instead of searching. `part uuid` answers
# `<disk signature>-<number>` for an MBR disk and nothing for a card with no table.
# Neither is a GUID, so the kernel takes the first disk it finds; if it finds none, it
# knows that a card was here and is gone. A U-Boot without `part uuid` says nothing:
# the kernel then only searches.
if part uuid mmc 0:1 boot_part; then
    setenv base_bootargs "${base_bootargs} azos.part=${boot_part}"
    # The disk's own GUID tells it from another disk with a copy of the partition.
    if gpt guid mmc 0 boot_disk; then
        setenv base_bootargs "${base_bootargs} azos.disk=${boot_disk}"
    fi
fi

# Try the active slot first.
if test "${active_slot}" = "b"; then
    echo "[ROTA] Booting slot B (KERN_B.BIN)"
    if fatload mmc 0:1 ${kernel_addr_r} KERN_B.BIN; then
        setenv bootargs "${base_bootargs} azos.slot=b"
        booti ${kernel_addr_r} - ${fdt_addr}
    fi
    echo "[ROTA] Slot B failed to load — trying slot A"
    if fatload mmc 0:1 ${kernel_addr_r} KERN_A.BIN; then
        setenv bootargs "${base_bootargs} azos.slot=a"
        booti ${kernel_addr_r} - ${fdt_addr}
    fi
elif test "${active_slot}" = "r"; then
    # OT04 — kernel-side steered NEXT boot to the recovery slot (CRC
    # verified R after both A and B failed on a previous boot). Try it
    # directly instead of falling through the A/B branch below, which
    # would silently default to A for any unrecognized active_slot value.
    echo "[ROTA] Booting recovery slot (KERN_R.BIN)"
    if fatload mmc 0:1 ${kernel_addr_r} KERN_R.BIN; then
        setenv bootargs "${base_bootargs} azos.slot=r"
        booti ${kernel_addr_r} - ${fdt_addr}
    fi
    echo "[ROTA] Recovery slot failed to load — trying slot A"
    if fatload mmc 0:1 ${kernel_addr_r} KERN_A.BIN; then
        setenv bootargs "${base_bootargs} azos.slot=a"
        booti ${kernel_addr_r} - ${fdt_addr}
    fi
else
    echo "[ROTA] Booting slot A (KERN_A.BIN)"
    if fatload mmc 0:1 ${kernel_addr_r} KERN_A.BIN; then
        setenv bootargs "${base_bootargs} azos.slot=a"
        booti ${kernel_addr_r} - ${fdt_addr}
    fi
    echo "[ROTA] Slot A failed to load — trying slot B"
    if fatload mmc 0:1 ${kernel_addr_r} KERN_B.BIN; then
        setenv bootargs "${base_bootargs} azos.slot=b"
        booti ${kernel_addr_r} - ${fdt_addr}
    fi
fi

# OT04 — last resort: immutable recovery slot.
echo "[ROTA] Both A and B failed — booting recovery slot (KERN_R.BIN)"
if fatload mmc 0:1 ${kernel_addr_r} KERN_R.BIN; then
    setenv bootargs "${base_bootargs} azos.slot=r"
    booti ${kernel_addr_r} - ${fdt_addr}
fi

echo "[ROTA] FATAL: no bootable kernel found. Reflash the SD card."
