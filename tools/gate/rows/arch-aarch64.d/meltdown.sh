# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# QEMU names no Cortex-A75. Its A64FX has no CSV3 and is on no safe list: the `unknown` verdict, which `require` refuses
# as it refuses an A75 (tests/host/cfi-tests/src/mitigations.rs holds the table itself).

# gate-slot: ktest_cpu_row 12
gate_rows_a64_meltdown() {
    a64_meltdown_row() { # a64_meltdown_row <label> <require|probe|never>
        local label="$1" mode="$2" tag log cfg kimg pid i=0 want=unknown
        [ "$mode" = never ] && want=off
        printf "  %-26s" "${label}..."
        mkdir -p "$CI_LOG_DIR"
        tag="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-')"
        log="$ROW_DIR/$tag.log"; kimg="$ROW_DIR/kernel"; cfg="$ROW_DIR/kernel.config"
        rm -f "$log" "$kimg"
        { grep -v -E '^(# )?CONFIG_A64_MIT_MELTDOWN_' "$GATE_AARCH64_CONFIG"
          case "$mode" in
              require) echo CONFIG_A64_MIT_MELTDOWN_REQUIRE=y ;;
              probe) echo CONFIG_A64_MIT_MELTDOWN_PROBE=y ;;
              never) echo CONFIG_A64_MIT_MELTDOWN_NEVER=y ;;
          esac; } >"$cfg" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -qx "CONFIG_A64_MIT_MELTDOWN_$(printf '%s' "$mode" | tr a-z A-Z)=y" "$cfg" \
            || { bad; echo "      could not make the Kconfig ($cfg)"; return; }
        AARCH64_CONFIG="$cfg" a64_kbuild "qemu" || { bad; echo "      aarch64 kernel did not build"; return; }
        cp "$A64_IMG" "$kimg"
        par_ready
        qemu_wait
        "$QEMU_A64" -M virt,gic-version=3 -cpu a64fx -smp 2 -nographic -kernel "$kimg" </dev/null >"$log" 2>&1 &
        pid=$!
        while [ "$i" -lt 120 ] && kill -0 "$pid" 2>/dev/null; do
            grep -aqE '\[MITIGATE\] REFUSED|\[MITIGATE\] spectre_v2=|KERNEL PANIC' "$log" 2>/dev/null && break
            i=$((i + 1)); sleep 1
        done
        sleep 2; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -f "$kimg"
        if [ "$mode" = require ]; then
            if grep -aqE '\[MITIGATE\] REFUSED: meltdown is vulnerable \(no CSV3 and a core on no list\); Kconfig A64_MIT_MELTDOWN=require' "$log" \
                && ! grep -aqF '[MITIGATE] spectre_v2=' "$log"; then ok; rm -f "$log"
            else bad; echo "      the A64FX was not refused by A64_MIT_MELTDOWN=require; log kept: $log"; fi
        elif grep -aqE '\[MITIGATE\] cpu .* csv3=false .*' "$log" && grep -aqE "\[MITIGATE\] spectre_v2=[a-z-]+ ssb=[a-z-]+ bhb=[a-z-]+ meltdown=$want " "$log" \
            && ! grep -aqF '[MITIGATE] REFUSED' "$log"; then ok; rm -f "$log"
        else bad; echo "      $mode did not say meltdown=$want of the A64FX and boot on; log kept: $log"; fi
    }
    par "aarch64: Meltdown require refuses a core without CSV3" a64_meltdown_row "aarch64: Meltdown require refuses a core without CSV3" require
    # The canary: the same CPU under `probe` names it and boots on.
    # covers: CONFIG_A64_MIT_MELTDOWN_PROBE boot
    # covers: CONFIG_A64_MIT_MELTDOWN_REQUIRE red
    par "aarch64: Meltdown probe canary" a64_meltdown_row "aarch64: Meltdown probe canary" probe
    # And under `never` nobody looks: the answer `probe` gives must be gone.
    # covers: CONFIG_A64_MIT_MELTDOWN_PROBE red
    par "aarch64: Meltdown never canary" a64_meltdown_row "aarch64: Meltdown never canary" never
} # gate rows
