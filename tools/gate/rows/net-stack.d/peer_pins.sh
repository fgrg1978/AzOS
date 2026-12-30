# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: link_auth_rejects_missing_key 10
gate_rows_link_auth_rejects_missing_key() {
    # Companion-link key gate (`link-provisioning-enforced`), BOTH directions. build/disk.img
    # carries no link key, so the enforced kernel must refuse; build/disk-linkkey.img
    # carries one, so the same kernel must boot past the gate. Testing only the
    # refusal would pass just as happily on a gate wired to always refuse.
    par "link auth rejects missing key" kq "qemu,use-robot,link-provisioning-enforced" "link auth rejects missing key" "SECCHAN] FATAL" 120 \
        -smp 4 -global virtio-mmio.force-legacy=false \
        -drive file=$AZOS_OUT/build/disk.img,if=none,format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0
    # mcpd and zenohd built without a signed peer pin must refuse to start.
    service_pin_boot() {
        local label="$1" marker="$2" cfg
        cfg="$(gate_config_plus rv peer-pin CONFIG_MCP_BRIDGE=y CONFIG_ZENOH_GW=y)" || { bad; return; }
        local -x KCONFIG_CONFIG="$cfg" AZOS_OUT="$CI_LOG_DIR/peer-pin-build"
        local KERNEL="$AZOS_OUT/target/riscv64imac-unknown-none-elf/release/kernel"
        make RISCV64_SELECT=qemu kernel-riscv64 >"$ROW_DIR/build.log" 2>&1 || { bad; return; }
        printf '%s\n' qemu >"$KERNEL.features"
        row_disk "$AZOS_OUT/build/disk-sh.img" "$ROW_DIR/volume.img" || { bad; return; }
        qemu_run "$label" "$marker" 120 -smp 4 -global virtio-mmio.force-legacy=false \
            -drive file="$ROW_DIR/volume.img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0
    }
    par "mcpd: missing peer pin" service_pin_boot "mcpd: missing peer pin" "mcpd] signed peer pin unavailable"
    par "zenohd: missing peer pin" service_pin_boot "zenohd: missing peer pin" "zenohd] signed peer pin unavailable"
    # Both services dial a peer on this host that the signed topology pins, prove a key each and speak their protocol under it.
    # Canary: the peer holds another key, and neither service talks to it. The two rows of an ISA share one build and one pair
    # of ports, which the configuration holds: the row never says par_ready, so the next one starts when it is over.
    service_peer_boot() { # <rv|arm> <mcp port> <zenoh port> [--stranger]
        local isa="$1" mcp="$2" zenoh="$3"; shift 3
        local cfg pin pid peer i cell=rv kernel built disk img="$ROW_DIR/volume.img" log="$ROW_DIR/boot.log" plog="$ROW_DIR/peer.log"
        local fatal='panic|\[FATAL\]|unhandled'
        local bin="$AZOS_OUT/host-service-peer/release/service_peer"
        printf "  %-26s" "${PAR_KEY}..."
        (cd "$REPO_ROOT/tests/host/mcpd-tests" && CARGO_TARGET_DIR="$AZOS_OUT/host-service-peer" cargo build -q --release --bin service_peer) \
            && pin="$("$bin" --print-pin)" && [ "${#pin}" = 64 ] || { bad; echo "      the host peer does not build"; return; }
        [ "$isa" = rv ] || cell=a64
        cfg="$(gate_config_plus "$cell" "service-peer-$isa" CONFIG_MCP_BRIDGE=y CONFIG_ZENOH_GW=y CONFIG_MCP_PEER_NODE=2 \
            CONFIG_ZENOH_ROUTER_NODE=2 "CONFIG_MCP_PORT=$mcp" "CONFIG_ZENOH_ROUTER_PORT=$zenoh")" \
            || { bad; echo "      no $isa configuration with both services and their peer"; return; }
        local -x KCONFIG_CONFIG="$cfg" AZOS_OUT="$CI_LOG_DIR/service-peer-build-$isa"
        local -a goal=(RISCV64_SELECT=qemu kernel-riscv64) topo=(TOPO_ISA=riscv64 "TOPO_KCONFIG_RISCV64=$cfg")
        local -a machine=("$QEMU_RV" -machine virt -bios default -smp 4)
        kernel="$AZOS_OUT/target/riscv64imac-unknown-none-elf/release/kernel"; disk="$AZOS_OUT/build/disk-sh.img"
        if [ "$isa" = arm ]; then
            goal=(AARCH64_SELECT=qemu kernel-aarch64); topo=(TOPO_ISA=aarch64 "TOPO_KCONFIG_AARCH64=$cfg")
            machine=("$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2)
            built="$AZOS_OUT/build/kernel-aarch64.img"; kernel="$ROW_DIR/kernel.img"; disk="$AZOS_OUT/build/disk-aarch64-sh.img"
        fi
        { make "${goal[@]}" && row_disk "$disk" "$img" && { [ "$isa" = rv ] || row_disk "$built" "$kernel"; } \
            && make topo-volume TOPO_IMAGE="$img" "${topo[@]}" TOPO_SELECT=qemu \
            && mcopy -n -i "$img" ::CAPS.TOM "$ROW_DIR/CAPS.TOM" \
            && printf '\n[peer.services]\nnodes = [2]\nnoise_pk = ["%s"]\n' "$pin" >>"$ROW_DIR/CAPS.TOM" \
            && python3 tools/sign/gen_config_sig.py "$ROW_DIR/CAPS.TOM" --priv "$REPO_ROOT/tools/keys/test_priv.bin" --out "$ROW_DIR/CAPS.SIG" \
            && mcopy -o -i "$img" "$ROW_DIR/CAPS.TOM" ::CAPS.TOM && mcopy -o -i "$img" "$ROW_DIR/CAPS.SIG" ::CAPS.SIG \
            && python3 tools/sign/companion_pin_provision.py "$img" random; } >"$ROW_DIR/build.log" 2>&1 \
            || { bad; sed -n '$p' "$ROW_DIR/build.log" | cut -c1-300; return; }
        "$bin" "$mcp" "$zenoh" "$@" >"$plog" 2>&1 &
        peer=$!
        qemu_wait
        "${machine[@]}" -global virtio-mmio.force-legacy=false -nographic -kernel "$kernel" \
            -drive file="$img",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 -device virtio-rng-device \
            -netdev user,id=n0 -device virtio-net-device,netdev=n0 </dev/null >"$log" 2>&1 &
        pid=$!; i=0
        while [ "$i" -lt 1200 ] && kill -0 "$peer" 2>/dev/null && kill -0 "$pid" 2>/dev/null; do
            grep -aqiE "$fatal" "$log" && break
            # A stranger is refused by both: nothing more is to come.
            [ -n "${1:-}" ] && [ "$(grep -cE '^\[service-peer\] (mcp|zenoh): ' "$plog")" -ge 4 ] && break
            i=$((i + 1)); sleep 0.25
        done
        kill "$peer" "$pid" 2>/dev/null; wait "$peer" "$pid" 2>/dev/null
        if grep -aqiE "$fatal" "$log"; then bad; grep -aiE -m1 "$fatal" "$log"; return; fi
        if [ -n "${1:-}" ]; then
            # Both dialled, and neither was met.
            if grep -qE '^\[service-peer\] mcp: ' "$plog" && grep -qE '^\[service-peer\] zenoh: ' "$plog" && ! grep -qF ': met' "$plog"; then ok
            else bad; sed -n '$p' "$plog"; fi
        elif grep -qxF '[service-peer] PASS' "$plog"; then ok
        else bad; echo "      peer: $(sed -n '$p' "$plog")"; grep -aE '\[(mcpd|zenohd)\]' "$log" | sed -n '$p'; fi
    }
    local mcp zenoh
    mcp="$(free_tcp_port)"; zenoh="$(free_tcp_port)"
    par "mcpd, zenohd: pinned host peer" service_peer_boot rv "$mcp" "$zenoh"
    par "mcpd, zenohd: stranger host peer canary" service_peer_boot rv "$mcp" "$zenoh" --stranger
    par "mcpd, zenohd: pinned host peer (arm)" service_peer_boot arm "$mcp" "$zenoh"
    par "mcpd, zenohd: stranger host peer canary (arm)" service_peer_boot arm "$mcp" "$zenoh" --stranger
} # gate rows
