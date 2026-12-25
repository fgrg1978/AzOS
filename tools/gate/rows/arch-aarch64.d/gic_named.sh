# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# The interrupt controller the device tree names is the one its distributor says it is (GICD_PIDR2), or the boot stops
# with both names (`gic_named_or_halt`, kernel/src/entry/aarch64/boot_hooks.rs). QEMU cannot give a tree that lies, so
# `canary=gic-named-wrong` reads it as naming the other version: on either GIC the boot must stop there.

# gate-slot: ktest_cpu_row 16
gate_rows_a64_gic_named() {
    a64_gic_named_row() { # a64_gic_named_row <label> <gic version 2|3> <fits|canary>
        local label="$1" v="$2" mode="$3" why="" tag log kimg pid i=0 other
        other=$((5 - v))
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        log="$ROW_DIR/ktest-${tag}.log"; kimg="$ROW_DIR/kernel"
        rm -f "$log" "$kimg"
        a64_kbuild "$KTEST_FEATS" || { bad; echo "      the ktest kernel did not build"; return; }
        a64_kernel_check || return
        cp "$A64_IMG" "$kimg"
        local -a app=(); [ "$mode" = canary ] && app=(-append "canary=gic-named-wrong")
        par_ready
        while [ $(qemu_count) -ge 4 ]; do sleep 2; done
        "$QEMU_A64" -M "virt,gic-version=$v" -cpu max,pauth=on -smp 1 -nographic \
            -semihosting-config enable=on,target=native -kernel "$kimg" "${app[@]}" </dev/null >"$log" 2>&1 &
        pid=$!
        while [ "$i" -lt 240 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE '\[GIC\] FAILED|GICD_PIDR2 architecture revision [0-9]+ fits|KERNEL PANIC' "$log" && break
            i=$((i + 1)); sleep 0.5
        done
        sleep 1
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        tr -d '\r' < "$log" > "$log.t" && mv "$log.t" "$log"
        if [ "$mode" = fits ]; then
            grep -aqF "[GIC] GICD_PIDR2 architecture revision $v fits the GICv$v the device tree names" "$log" \
                || why="the GICv$v boot did not find its distributor's revision fitting"
            grep -aqF '[GIC] FAILED' "$log" && why="the GICv$v boot stopped on its interrupt controller"
        elif ! grep -aqF "[GIC] FAILED: the device tree names a GICv$other but GICD_PIDR2 says architecture revision $v; halting" "$log"; then
            why="the canary's mismatch did not stop the boot with both names"
        elif grep -aqE '\[GIC\] (GICv2 )?distributor .*initialized' "$log"; then
            why="the boot went on past the mismatch"
        fi
        if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
        bad; echo "      $why"
        grep -aE '^\[GIC\]|KERNEL PANIC' "$log" | sed -n '1,6p' | sed 's/^/      /'
        echo "      log kept: $log"
    }
    par "aarch64: GICv3 the tree names fits its distributor" a64_gic_named_row "aarch64: GICv3 the tree names fits its distributor" 3 fits
    par "aarch64: GICv2 the tree names fits its distributor" a64_gic_named_row "aarch64: GICv2 the tree names fits its distributor" 2 fits
    par "aarch64: GIC named wrong canary (v3)" a64_gic_named_row "aarch64: GIC named wrong canary (v3)" 3 canary
    par "aarch64: GIC named wrong canary (v2)" a64_gic_named_row "aarch64: GIC named wrong canary (v2)" 2 canary
} # gate rows
