# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: boot_x86_64_desktop_reaches_the_shell 95
gate_rows_agent_power() {
agent_power_row() { # <label> <isa> <agent|person|canary>
    local label="$1" isa="$2" mode="$3" work="$ROW_DIR/agent-power"
    local disk="$work/disk.img" kernel="$work/kernel" log="$work/console.log" fifo="$work/in.fifo"
    local select="CONFIG_BOOT_SLOTS=y,CONFIG_IPC_LABELS=y,CONFIG_EFFECT_WRITE_AHEAD=y,CONFIG_OTA_BOOT_GOOD_DELAY_S=3600"
    local reason rc=0 exited=no bol=$'^\r?'  # the console ends a line with LF, CR
    printf "  %-26s" "${label}..."
    mkdir -p "$work"
    # QEMU supplies the running kernel. BOOTMETA makes it a trial of B with a way back to A.
    printf 'format=1\nfactory=1\nactive_slot=b\nlast_good=a\nboot_count=0\nfw_version_a=1\nfw_version_b=2\n' >"$work/BOOTMETA"
    if ! {
        floor_kernel "$isa" ",$select" "$kernel" && floor_volume "$isa" "$disk" \
            && floor_set "$isa" "$disk" TOPO_SELECT="$select" \
            && mcopy -n -i "$disk" ::CAPS.TOM "$work/CAPS.TOM" && mcopy -n -i "$disk" ::SCHED.TOM "$work/SCHED.TOM" \
            && python3 tools/gate/agent_power.py topology "$mode" "$work" \
            && python3 tools/sign/gen_config_sig.py "$work/CAPS.TOM" \
                --kconfig "$AZOS_OUT/build/topo/vol-$isa.kconfig" --priv "$OTAE2E_PRIV" --out "$work/CAPS.SIG" \
            && mcopy -o -i "$disk" "$work/CAPS.TOM" "$work/CAPS.SIG" "$work/SCHED.TOM" "$work/BOOTMETA" :: \
            && mkfifo "$fifo"
    } >"$work/prepare.log" 2>&1; then
        bad; echo "      agent power fixture failed (log: $work/prepare.log)"; tail -5 "$work/prepare.log"; return
    fi

    volume_vm "$isa" "$kernel" "$disk"
    par_ready
    qemu_wait
    "${VOLUME_VM[@]}" -device virtio-rng-device <"$fifo" >"$log" 2>&1 &
    local OTAE2E_PID=$! OTABUN_LOG="$log"
    exec 9>"$fifo"
    if otae2e_wait "$log" 'azos\$ ' 150 \
        && otabun_cmd 'ota status' "$bol"'ota: active ' 60 \
        && otabun_cmd 'ota rollback' "$bol"'ota: (rollback refused:|rolled back|already on)' 60 \
        && otabun_cmd 'power shutdown' '\[POWER\] shutdown (REFUSED|by tid)' 60; then
        if [ "$mode" = agent ]; then
            otabun_cmd 'echo agent-stayed-up' "$bol"'agent-stayed-up[[:space:]]*$' 60 || rc=1
        elif otae2e_wait "$log" '\[ORDERLY\] disk: flush' 60; then
            local i
            for ((i = 0; i < 120; i++)); do
                kill -0 "$OTAE2E_PID" 2>/dev/null || { exited=yes; break; }
                sleep 0.5
            done
            if [ "$exited" = yes ]; then
                wait "$OTAE2E_PID" || rc=$?
                [ "$isa:$rc" != x86_64:1 ] || rc=0  # isa-debug-exit
            fi
        else
            rc=1
        fi
    else
        rc=1
    fi
    exec 9>&-
    if [ "$exited" = no ]; then
        if ! kill -0 "$OTAE2E_PID" 2>/dev/null; then exited=yes; fi
        otae2e_stop
    fi
    if [ "$rc" -ne 0 ] || otae2e_trap "$log"; then
        bad; echo "      agent power scenario failed to finish (log: $log)"; return
    fi
    if reason="$(python3 tools/gate/agent_power.py verdict "$mode" "$log" "$(otae2e_field "$disk" active_slot)" "$exited")"; then
        ok; rm -rf "${work:?}"; return
    fi
    bad; echo "      $reason (log: $log)"
}

for agent_isa in riscv64 aarch64 x86_64; do
    par_row agent_power_row "sh: agent cannot shut down or roll back ($agent_isa)" "$agent_isa" agent
    par_row agent_power_row "sh: person can shut down and roll back ($agent_isa)" "$agent_isa" person
done
par_row agent_power_row "sh: agent power principal canary (aarch64)" aarch64 canary
} # gate rows
