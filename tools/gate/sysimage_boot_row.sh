#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Boot a system built with Kconfig SHARED_SYSIMAGE and judge the sealed system
# image from its console.
#
#   tools/gate/sysimage_boot_row.sh <riscv64|aarch64|x86_64> <kernel> <volume> shared
#   tools/gate/sysimage_boot_row.sh <riscv64|aarch64|x86_64> <kernel> <volume> tampered
#
# shared:   the boot prints `[SYSIMG] /fat/SYSIMG.ELF sealed`, and the first two
#           clients report their window: each `client window <va> -> PA <pa>,
#           text <va> -> PA <pa>` read back from its own page table, the two
#           lines equal (two processes, the same physical frames). No client is
#           refused, no program faults, and the boot reaches the user shell.
# tampered: one byte of SYSIMG.ELF's text is flipped on a copy of the volume.
#           The boot must refuse the file by its digest, leave a decision record
#           of it (`refusal recorded (BootChain stage 7, receipt N)`), refuse a
#           client by name (`it names a system image and this kernel maps none`),
#           and still start the component manager, which is always static. A
#           kernel built with `sysimage-boot-unverified-canary` keeps the file,
#           one booted with `SYSIMG_APPEND=canary=sysimage-unrecorded` records
#           nothing: both fail.
#
# Exit status 0 = the judgement holds. SYSIMG_WAIT_S bounds the boot (default
# 120 s); the log is kept in $SYSIMG_LOG_DIR (default: a fresh directory under
# $TMPDIR). SYSIMG_RAM is the machine's RAM, the configuration's RAM_SIZE (default
# 256M). One QEMU at a time; needs no `timeout`.

set -u

isa="${1:-}"; kernel="${2:-}"; volume="${3:-}"; mode="${4:-}"
case "$isa" in riscv64|aarch64|x86_64) ;; *) echo "usage: $0 <riscv64|aarch64|x86_64> <kernel> <volume> <shared|tampered>" >&2; exit 2 ;; esac
case "$mode" in shared|tampered) ;; *) echo "usage: $0 <isa> <kernel> <volume> <shared|tampered>" >&2; exit 2 ;; esac
[ -f "$kernel" ] && [ -f "$volume" ] || { echo "sysimage row ($isa): no kernel or volume" >&2; exit 2; }

logdir="${SYSIMG_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/sysimg-$isa.XXXXXX")}"
mkdir -p "$logdir"
disk="$logdir/disk.img"
cp "$volume" "$disk"
if [ "$mode" = tampered ]; then
    mcopy -o -i "$disk" ::SYSIMG.ELF "$logdir/SYSIMG.ELF" || { echo "sysimage row: the volume has no SYSIMG.ELF"; exit 1; }
    # Flip the last byte of the file: inside the window, so the layout holds
    # and only the digest tells.
    python3 - "$logdir/SYSIMG.ELF" <<'EOF'
import sys
p = sys.argv[1]
d = bytearray(open(p, "rb").read())
d[-1] ^= 0xff
open(p, "wb").write(d)
EOF
    mcopy -o -i "$disk" "$logdir/SYSIMG.ELF" ::SYSIMG.ELF
fi

blk=(-drive "file=$disk,if=none,format=raw,id=hd0" -device virtio-blk-device,drive=hd0 -device virtio-rng-device)
case "$isa" in
    riscv64) qemu="$(dirname "$0")/qemu_rv.py"; args=(-machine virt -nographic -bios default -m "${SYSIMG_RAM:-256M}" -smp 4 -global virtio-mmio.force-legacy=false "${blk[@]}" -kernel "$kernel") ;;
    aarch64) qemu="$(dirname "$0")/qemu_a64.py"; args=(-M virt,gic-version=3 -cpu max -smp 2 -m "${SYSIMG_RAM:-256M}" -nographic -global virtio-mmio.force-legacy=false "${blk[@]}" -kernel "$kernel") ;;
    x86_64) qemu="$(dirname "$0")/qemu_x86.py"; args=(--tcg -M microvm -cpu max -smp 2 -m "${SYSIMG_RAM:-256M}" -nographic -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04 "${blk[@]}" -kernel "$kernel") ;;
esac

log="$logdir/$isa-$mode.log"
[ -n "${SYSIMG_APPEND:-}" ] && args+=(-append "$SYSIMG_APPEND")
"$qemu" "${args[@]}" </dev/null >"$log" 2>&1 &
pid=$!
wait_s="${SYSIMG_WAIT_S:-120}"
i=0
done_re='\[SYSIMG\] REFUSED|names a system image and this kernel maps none|azos>|\$ $|login:'
while [ "$i" -lt $((wait_s * 2)) ]; do
    if [ "$mode" = shared ]; then
        grep -aq 'azos\$ ' "$log" 2>/dev/null && break
    else
        grep -aq 'names a system image and this kernel maps none' "$log" 2>/dev/null && break
    fi
    grep -aqE 'EXCEPTION\]|\[FATAL\]|PANIC' "$log" 2>/dev/null && break
    sleep 0.5
    i=$((i + 1))
done
sleep 2
kill "$pid" 2>/dev/null
wait "$pid" 2>/dev/null

fail=0
say() { echo "sysimage row ($isa, $mode): $*"; fail=1; }
if [ "$mode" = shared ]; then
    grep -aq '\[SYSIMG\] /fat/SYSIMG.ELF sealed' "$log" || say "the image was not sealed at boot"
    lines="$(grep -a '\[SYSIMG\] client window' "$log" | tr -d '\r' | sed -n 1,2p)"
    [ "$(printf '%s\n' "$lines" | grep -c .)" -eq 2 ] || say "fewer than two clients mapped the window"
    [ "$(printf '%s\n' "$lines" | sort -u | grep -c .)" -eq 1 ] || say "two clients map different frames: $lines"
    printf '%s\n' "$lines" | grep -q 'PA 0x0,' && say "a window page read back unmapped"
    grep -aq 'names a system image\|\[SYSIMG\] REFUSED' "$log" && say "a client or the image was refused"
    grep -aq 'azos\$ ' "$log" || say "the boot did not reach the user shell"
    grep -aq 'Killing user task' "$log" && say "a program faulted: $(grep -a 'PAGE FAULT\] CPU' "$log" | sed -n 1p)"
else
    grep -aq '\[SYSIMG\] REFUSED: SYSIMG.ELF is not the image this build sealed' "$log" || say "the tampered image was not refused by its digest"
    grep -aq '\[SYSIMG\] client window' "$log" && say "a client mapped the tampered image"
    grep -aq 'names a system image and this kernel maps none' "$log" || say "no client was refused by name"
    grep -aqE 'refusal recorded \(BootChain stage [0-9]+, receipt [1-9]' "$log" || say "the refusal left no decision record"
    grep -aq '\[compmgr\] AzOS component manager' "$log" || say "the component manager did not start"
fi
[ "$fail" = 0 ] || echo "  log: $log"
exit "$fail"
