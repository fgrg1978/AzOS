#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# QEMU row, written and not yet run: a lazy row is dormant after boot and
# starts on the first call that carries a deadline (Kconfig LAZY_START).
#
# Judged on one boot of the whole system, built the way a user builds it:
#   on:  the manager never starts <image> at boot; when the console shows a
#        call to its endpoint (a caller image with a deadline), exactly one
#        `[compmgr] wake <image>` follows, then one `[compmgr] start <image>`,
#        and the wake comes first.
#   off: the topology that says `start = "lazy"` is refused at parse, so the
#        row never reaches the plan: no wake and no start of <image>.
# The caller is not in the tree yet: a topology needs a lazy row and a task
# that calls its endpoint with `MsgDesc::deadline` set, and that is built
# with the row. Until then the row proves the first half only (dormant after
# boot), and says so.
#
# Usage: tools/gate/lazy_start_row.sh <defconfig name> <lazy image, e.g. LAZYSRV.ELF> <on|off> [qemu seconds]
. "$(dirname "$0")/../lib/qemu_count.sh"
set -u
defc="${1:?defconfig name}"; image="${2:?lazy image}"; mode="${3:?on|off}"; secs="${4:-90}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tools/lib/kconfiglib.sh"
out="${LAZY_START_OUT:-${AZOS_OUT:?AZOS_OUT}/lazy-start-$mode}"
log="$out/boot.log"; cfg="$out/row.config"
mkdir -p "$out"; unset CARGO_TARGET_DIR; cd "$root" || exit 1
want=y; [ "$mode" = off ] && want=n
env AZOS_OUT="$out" KCONFIG_CONFIG="$cfg" make "defconfig-$defc" >"$out/defconfig.log" 2>&1 \
    || { echo "lazy start: make defconfig-$defc failed"; exit 1; }
sed -i.bak '/CONFIG_LAZY_START/d' "$cfg" && rm -f "$cfg.bak"
if [ "$want" = y ]; then echo 'CONFIG_LAZY_START=y' >>"$cfg"; else echo '# CONFIG_LAZY_START is not set' >>"$cfg"; fi
env AZOS_OUT="$out" KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1
grep -qx "CONFIG_LAZY_START=$want" "$cfg" 2>/dev/null || [ "$want" = n ] \
    || { echo "lazy start: $defc cannot hold LAZY_START=y: the row would prove nothing"; exit 1; }
env AZOS_OUT="$out" KCONFIG_CONFIG="$cfg" make build >"$out/build.log" 2>&1 \
    || { echo "lazy start: make build failed, log: $out/build.log"; exit 1; }
kernel="$out/build/kernel-aarch64.img"; volume="$out/build/disk-aarch64-system.img"
[ -f "$kernel" ] && [ -f "$volume" ] || { echo "lazy start: no kernel or volume under $out/build"; exit 1; }
cp "$volume" "$out/boot.img"
while [ $(qemu_count) -ge 4 ]; do sleep 2; done
"$(dirname "$0")/qemu_a64.py" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -m 1G -nographic \
    -global virtio-mmio.force-legacy=false \
    -drive file="$out/boot.img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
    -device virtio-rng-device -kernel "$kernel" </dev/null >"$log" 2>&1 &
pid=$!
i=0
while [ "$i" -lt $((secs * 2)) ] && kill -0 "$pid" 2>/dev/null; do
    grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled" "$log" 2>/dev/null && break
    grep -aqE "\[CONSOLE\] user shell tid=[0-9]+ has the console" "$log" 2>/dev/null && [ "$i" -ge 60 ] && break
    i=$((i + 1)); sleep 0.5
done
sleep 10
kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
rm -f "$out/boot.img"; tr -d '\r' <"$log" >"$log.t" && mv "$log.t" "$log"

fail=0
wakes="$(grep -ac "\[compmgr\] wake $image" "$log")"
starts="$(grep -ac "\[compmgr\] start $image" "$log")"
if [ "$mode" = on ]; then
    if [ "$wakes" -eq 0 ]; then
        [ "$starts" -eq 0 ] || { echo "lazy start: $image started with no call"; fail=1; }
        echo "lazy start: no caller in this build: only 'dormant after boot' was judged"
    else
        [ "$wakes" -eq 1 ] && [ "$starts" -eq 1 ] || { echo "lazy start: $wakes wakes, $starts starts, want 1 and 1"; fail=1; }
        w="$(grep -an "\[compmgr\] wake $image" "$log" | sed -n 1p | cut -d: -f1)"
        s="$(grep -an "\[compmgr\] start $image" "$log" | sed -n 1p | cut -d: -f1)"
        [ -n "$s" ] && [ "$w" -lt "$s" ] || { echo "lazy start: the start did not follow the wake"; fail=1; }
    fi
else
    [ "$wakes" -eq 0 ] && [ "$starts" -eq 0 ] || { echo "lazy start: the option is off and $image was woken or started"; fail=1; }
fi
grep -aqE "!!! KERNEL PANIC !!!|AARCH64-TRAP\] unhandled" "$log" && { echo "lazy start: the kernel panicked"; fail=1; }
[ "$fail" -eq 0 ] && { echo "lazy start ($defc, $mode): ok"; rm -f "$log"; exit 0; }
echo "lazy start: log kept: $log"; exit 1
